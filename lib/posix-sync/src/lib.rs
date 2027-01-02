// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Waits by address in the POSIX layer, without a call of the kernel of
//! their own (spec 2, 3.4): what relibc's `Pal::futex_wait` and
//! `futex_wake` become, the critical sections of the layer, and its lock.
//!
//! A table of 64 buckets by the hash of the address. A bucket holds the
//! count of the threads that wait in it or are about to, the word of its
//! lock, and a doubly linked list of the nodes of the waiting threads (in
//! their blocks, posix-thread), by level, first come first among equals.
//! A thread waits in `receive` on its own channel; its timer (on the same
//! channel) bounds the wait. A waker unlinks nodes under the lock and
//! notifies each thread's channel with bit 0 there, so that a thread that
//! sees its node gone knows the notification is in its slot already and
//! nothing touches its channel after it left.
//!
//! The lock of a bucket never spins: the thread marks itself in a critical
//! section, raises itself to the ceiling of its process (immediate
//! ceiling) and takes the word with a CAS, or yields to the holder. No
//! thread holds two locks of buckets. An entry of signals that comes inside
//! a critical section only marks itself deferred; the end of the section
//! delivers it (`configure`).
//!
//! Wakeups are not lost: the waiter counts itself in the bucket before it
//! compares the word, the waker changed the word before it reads the count
//! (SeqCst on both sides), and a notification stays in the slot of the
//! channel until the waiter's `receive`. A WAKE left in the slot (after
//! `resume_wait`, or after a wait that ended by its deadline) gives the
//! next wait a spurious wakeup, which `futex_wait` allows: harmless.

#![no_std]

use abi::{Error, Policy, Source};
use core::ptr;
use core::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU8, AtomicU16, AtomicU32, AtomicUsize, Ordering, fence,
};
use posix_thread::{Block, flag};
use rt::handle::{Channel, Handle, Thread, Timer};
use rt::sys;

pub const EINVAL: i32 = 22;
pub const EAGAIN: i32 = 11;
pub const EINTR: i32 = 4;
pub const ETIMEDOUT: i32 = 110;
/// The clocks of a deadline (spec 2, 3.4): MONOTONIC now; the clock patch
/// of relibc adds the clock of the caller without changing the call.
pub const CLOCK_MONOTONIC: u32 = 1;

/// Bits of the slot of label 0 of a thread's channel.
pub mod bit {
    /// A waker unlinked the thread's node, or someone asks it to look again.
    pub const WAKE: u64 = 1 << 0;
    /// Cancellation was asked for (posix-abi).
    pub const CANCEL: u64 = 1 << 2;
}

pub mod fast_bank;
mod preparation;
mod raising;
pub mod receiver;
pub use preparation::DeliveryPreparation;

static CEILING: AtomicU8 = AtomicU8::new(0);
/// The process has had no thread but its first (`raising`): its raising locks leave the level
/// of the holder alone. Goes false at the first `pthread_create` and stays.
static SOLO: AtomicBool = AtomicBool::new(true);
static DEFERRED: AtomicUsize = AtomicUsize::new(0);

/// The ceiling of the process, which the lock of a bucket raises its holder
/// to, and the function that delivers an entry deferred by a critical
/// section. Called once at the start of the process.
pub fn configure(ceiling: u8, deferred: fn()) {
    CEILING.store(ceiling, Ordering::Relaxed);
    DEFERRED.store(deferred as usize, Ordering::Release);
}

/// Whether the process has had one thread so far (a lock of the layer has no rival then).
pub fn solo() -> bool {
    SOLO.load(Ordering::SeqCst)
}

/// Whether the thread of `block` runs at the ceiling of the process for a section of the layer,
/// so that the change of its level waits for the section's end (`posix_abi::sched`).
pub fn at_ceiling(block: &Block) -> bool {
    // With no ceiling to rise to, a section holds no level back.
    CEILING.load(Ordering::Relaxed) != 0 && raising::at_ceiling(in_section(block), solo())
}

/// The changes of a thread's level from outside, counted for all threads
/// (`raising::Levels::changes`): such changes are rare.
static LEVEL_CHANGES: AtomicU32 = AtomicU32::new(0);

/// One side of a change of a level (`raising::Levels`) over the block of a thread.
struct Sides<'a, F: FnMut(u8)> {
    block: &'a Block,
    /// Sets the level of the block's thread.
    set: F,
}

impl<F: FnMut(u8)> raising::Levels for Sides<'_, F> {
    fn fence(&mut self) {
        fence(Ordering::SeqCst);
    }

    fn inside(&mut self) -> bool {
        CEILING.load(Ordering::Relaxed) != 0 && at_ceiling(self.block)
    }

    fn own(&mut self) -> u8 {
        posix_thread::effective_level(self.block)
    }

    fn changes(&mut self) -> u32 {
        LEVEL_CHANGES.load(Ordering::Acquire)
    }

    fn changed(&mut self) {
        LEVEL_CHANGES.fetch_add(1, Ordering::Release);
    }

    fn ceiling(&mut self) -> u8 {
        CEILING.load(Ordering::Relaxed)
    }

    fn set(&mut self, level: u8) {
        (self.set)(level);
    }
}

/// Puts the thread of `block` at the level its block now says, once the caller has written it
/// there; `set` sets a level of that thread. A thread in a section of the layer takes its level
/// at the section's end.
pub fn settle_level(block: &Block, set: impl FnMut(u8)) {
    raising::settle(&mut Sides { block, set });
}

/// Puts the calling thread, with `block`, back at its own level after the mark of its last
/// section went.
#[inline(always)]
fn restore_level(block: &Block) {
    raising::leave(&mut Sides {
        block,
        set: |level| set_level(block, level),
    });
}

/// Whether the thread of `block` is in a section of the layer: it holds or waits for a raising
/// lock, or holds the lock of a bucket.
fn in_section(block: &Block) -> bool {
    block.flags.load(Ordering::SeqCst) & (flag::RAISED_MASK | flag::BUCKET) != 0
}

/// The process makes its second thread: called by the creator before the new thread exists. From
/// here the raising locks lift their holders, and a section of the creator that stands is lifted
/// now (the new thread may wait for the lock it holds).
pub fn second_thread() {
    if !SOLO.swap(false, Ordering::SeqCst) {
        return;
    }
    if let Some(block) = current()
        && raising::lifts_at_second_thread(in_section(block), CEILING.load(Ordering::Relaxed))
    {
        set_level(block, CEILING.load(Ordering::Relaxed));
    }
}

fn current() -> Option<&'static Block> {
    // SAFETY: a block lives while its thread runs (posix-thread).
    unsafe { posix_thread::block().as_ref() }
}

/// Starts a critical section of the calling thread: an entry of signals
/// waits for the end of the outermost one.
pub fn enter() {
    if let Some(block) = current() {
        block.flags.fetch_add(flag::DEPTH_ONE, Ordering::SeqCst);
    }
}

/// Ends a critical section; the end of the outermost one delivers an entry
/// that came inside it, with no call of the kernel.
pub fn leave() {
    let Some(block) = current() else {
        return;
    };
    if preparation::leave_block(block) {
        deliver();
    }
}

/// `leave` for a section whose depth its owner counted itself in the block's
/// flags (relibc's allocator), once the depth is back at zero and an entry was
/// deferred.
pub fn deliver_deferred() {
    if current().is_some_and(preparation::take_deferred) {
        deliver();
    }
}

fn deliver() {
    let deferred = DEFERRED.load(Ordering::Acquire);
    if deferred != 0 {
        // SAFETY: configure stored a fn() there.
        let deliver: fn() = unsafe { core::mem::transmute(deferred) };
        deliver();
    }
}

/// Whether the calling thread is in a critical section.
pub fn critical() -> bool {
    current().is_some_and(|b| b.flags.load(Ordering::SeqCst) >> flag::DEPTH_SHIFT != 0)
}

/// For the entry of signals: inside a critical section it marks itself
/// deferred and says so, and the dispatcher returns at once.
pub fn defer_entry() -> bool {
    match current() {
        Some(block) if block.flags.load(Ordering::SeqCst) >> flag::DEPTH_SHIFT != 0 => {
            block.flags.fetch_or(flag::ENTRY_DEFERRED, Ordering::SeqCst);
            true
        }
        _ => false,
    }
}

/// The table of waits by address is empty again, its locks free: in a
/// forked child the nodes of its parent's other threads are not threads
/// of the child (spec 2, 3.2). The child's only thread waits in none.
pub fn after_fork() {
    for bucket in &TABLE {
        bucket.head.store(ptr::null_mut(), Ordering::Relaxed);
        bucket.tail.store(ptr::null_mut(), Ordering::Relaxed);
        bucket.waiters.store(0, Ordering::Relaxed);
        bucket.next.store(0, Ordering::Relaxed);
        bucket.serving.store(0, Ordering::Release);
    }
}

/// Runs `run` holding the lock of the bucket of `address`, for the probes
/// of a fork while another thread holds it.
pub fn hold_bucket(address: usize, run: impl FnOnce()) {
    let _held = lock(bucket(address));
    run();
}

/// A bucket: the count of its waiters, the word of its lock and its list.
#[repr(C, align(32))]
struct Bucket {
    waiters: AtomicU32,
    /// The lock of the bucket, a ticket lock: the ticket the next taker
    /// gets, and the ticket that holds the lock now.
    next: AtomicU16,
    serving: AtomicU16,
    head: AtomicPtr<Block>,
    tail: AtomicPtr<Block>,
}

const BUCKETS: usize = 64;
static TABLE: [Bucket; BUCKETS] = [const {
    Bucket {
        waiters: AtomicU32::new(0),
        next: AtomicU16::new(0),
        serving: AtomicU16::new(0),
        head: AtomicPtr::new(ptr::null_mut()),
        tail: AtomicPtr::new(ptr::null_mut()),
    }
}; BUCKETS];
const _: () = assert!(core::mem::size_of::<Bucket>() == 32);

fn bucket(address: usize) -> &'static Bucket {
    let hash = ((address >> 2) as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 58;
    &TABLE[hash as usize]
}

fn own_thread(block: &Block) -> Option<core::mem::ManuallyDrop<Handle<Thread>>> {
    match block.thread.load(Ordering::Relaxed) {
        0 => None,
        raw => Some(Handle::borrowed(abi::Handle(raw))),
    }
}

/// The lock of `bucket` for the calling thread, which has `block`.
struct Held<'a> {
    bucket: &'a Bucket,
    block: Option<&'a Block>,
}

/// Whether `block`'s thread holds or waits for a raising lock of the
/// layer, and so stays at the ceiling.
fn raised(block: &Block) -> bool {
    block.flags.load(Ordering::Relaxed) & flag::RAISED_MASK != 0
}

/// Moves the thread of `block` to `level` through its own handle.
fn set_level(block: &Block, level: u8) {
    if let Some(thread) = own_thread(block) {
        let policy =
            Policy::from_raw(block.policy.load(Ordering::Relaxed)).unwrap_or(Policy::RoundRobin);
        let _ = sys::thread_set_priority(&thread, level, policy);
    }
}

/// The looks at a bucket's lock between two yields.
const LOOKS: u32 = 16;

fn lock(bucket: &'static Bucket) -> Held<'static> {
    enter();
    let block = current();
    if let Some(block) = block {
        let before = block.flags.fetch_or(flag::BUCKET, Ordering::Relaxed);
        debug_assert!(before & flag::BUCKET == 0, "one lock of a bucket at a time");
        let ceiling = CEILING.load(Ordering::Relaxed);
        if ceiling != 0 && !raised(block) && !solo() {
            set_level(block, ceiling);
        }
    }
    // Takers are served in the order of their tickets. The holder runs at
    // the ceiling (rule 3 of the ABI): a waiter on another CPU looks
    // LOOKS times, then yields, which runs a holder preempted on its own
    // CPU. A waiter never blocks here: its channel carries the wakes,
    // timers and requests of cancellation a receive would take.
    let ticket = bucket.next.fetch_add(1, Ordering::Relaxed);
    let mut looks = 0u32;
    while bucket.serving.load(Ordering::Acquire) != ticket {
        looks += 1;
        if looks < LOOKS {
            core::hint::spin_loop();
        } else {
            looks = 0;
            let _ = sys::yield_now();
        }
    }
    Held { bucket, block }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        // Only the holder writes `serving`.
        let serving = self.bucket.serving.load(Ordering::Relaxed);
        self.bucket
            .serving
            .store(serving.wrapping_add(1), Ordering::Release);
        if let Some(block) = self.block {
            let before = block.flags.fetch_and(!flag::BUCKET, Ordering::Relaxed);
            debug_assert!(before & flag::BUCKET != 0);
            // A holder of a raising lock of the layer stays at the ceiling.
            if CEILING.load(Ordering::Relaxed) != 0 && !raised(block) && !solo() {
                restore_level(block);
            }
        }
        leave();
    }
}

fn node(block: &Block) -> *mut Block {
    ptr::from_ref(block).cast_mut()
}

/// Links `block` into the held bucket after the last node of its level or
/// a higher one: at most one step for each waiting thread of the process.
fn insert(held: &Held<'_>, block: &Block) {
    let level = block.level.load(Ordering::Relaxed);
    let mut before = held.bucket.head.load(Ordering::Relaxed);
    let mut after: *mut Block = ptr::null_mut();
    // SAFETY: the nodes of a held bucket are blocks of waiting threads.
    while let Some(next) = unsafe { before.as_ref() } {
        if next.level.load(Ordering::Relaxed) < level {
            break;
        }
        after = before;
        before = next.next.load(Ordering::Relaxed) as *mut Block;
    }
    block.previous.store(after as usize, Ordering::Relaxed);
    block.next.store(before as usize, Ordering::Relaxed);
    // SAFETY: as above.
    match unsafe { after.as_ref() } {
        Some(after) => after.next.store(node(block) as usize, Ordering::Relaxed),
        None => held.bucket.head.store(node(block), Ordering::Relaxed),
    }
    // SAFETY: as above.
    match unsafe { before.as_ref() } {
        Some(before) => before
            .previous
            .store(node(block) as usize, Ordering::Relaxed),
        None => held.bucket.tail.store(node(block), Ordering::Relaxed),
    }
}

/// Unlinks `block` from the held bucket in O(1) and marks it gone.
fn remove(held: &Held<'_>, block: &Block) {
    unlink(held, block);
    gone(block);
}

/// Says that the node is linked no more. After this store nothing more of the
/// block is read through the list: `abandon` of its thread takes no lock.
fn gone(block: &Block) {
    block.address.store(0, Ordering::Release);
}

/// Unlinks `block` from the held bucket in O(1); `gone` follows.
fn unlink(held: &Held<'_>, block: &Block) {
    let previous = block.previous.load(Ordering::Relaxed) as *mut Block;
    let next = block.next.load(Ordering::Relaxed) as *mut Block;
    // SAFETY: neighbours are nodes of the held bucket.
    match unsafe { previous.as_ref() } {
        Some(previous) => previous.next.store(next as usize, Ordering::Relaxed),
        None => held.bucket.head.store(next, Ordering::Relaxed),
    }
    // SAFETY: as above.
    match unsafe { next.as_ref() } {
        Some(next) => next.previous.store(previous as usize, Ordering::Relaxed),
        None => held.bucket.tail.store(previous, Ordering::Relaxed),
    }
    held.bucket.waiters.fetch_sub(1, Ordering::SeqCst);
}

static PROBE: AtomicUsize = AtomicUsize::new(0);

/// The function a probe runs in every wait by address after the node is
/// linked and before the wait receives (for the probe of a park there).
pub fn set_probe(hook: fn()) {
    PROBE.store(hook as usize, Ordering::Release);
}

fn probe() {
    let hook = PROBE.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: only `set_probe` stores a value, a `fn()`.
        let hook: fn() = unsafe { core::mem::transmute::<usize, fn()>(hook) };
        hook();
    }
}

/// How long a wait on a word of a shared mapping lasts at most when the
/// service cannot take it, in ns: no waker in another process can reach the
/// bucket of this one, so such a wait looks at its word again every
/// millisecond (`set_shared`).
const SHARED_POLL_NS: u64 = 1_000_000;
static SHARED: AtomicUsize = AtomicUsize::new(0);
/// Set when the process has made a shared mapping: only then does a wake
/// look at whether its word lies in one.
static SHARED_EVER: AtomicBool = AtomicBool::new(false);

/// The function that says whether an address lies in a mapping other
/// processes share (MAP_SHARED). Called once at the start of the process.
pub fn set_shared(hook: fn(usize) -> bool) {
    SHARED.store(hook as usize, Ordering::Release);
}

/// The process has a shared mapping (a wake by address then asks the layer).
pub fn note_shared() {
    SHARED_EVER.store(true, Ordering::Relaxed);
}

fn shared(address: usize) -> bool {
    let hook = SHARED.load(Ordering::Acquire);
    if hook == 0 {
        return false;
    }
    // SAFETY: only `set_shared` stores a value, a `fn(usize) -> bool`.
    let hook: fn(usize) -> bool = unsafe { core::mem::transmute::<usize, fn(usize) -> bool>(hook) };
    hook(address)
}

/// The waits on words of shared mappings that went to the poll at 1 ms
/// because the service could not hold them (no key, or its table full).
static POLLED: AtomicU32 = AtomicU32::new(0);

/// How many waits on shared words fell back to the poll (for probes).
pub fn polled() -> u32 {
    POLLED.load(Ordering::Relaxed)
}

/// How a wait through the service ended.
pub enum Remote {
    /// The service woke the wait.
    Woken,
    /// The word differs from the value (the `still` function said so).
    Changed,
    /// An entry of signals or a request of cancellation came.
    Entry,
    /// The deadline passed.
    TimedOut,
    /// The service cannot take this wait (the word has no key, or the table
    /// of waiters is full): the wait polls.
    Unavailable,
}

type RemoteWait = fn(usize, &dyn Fn() -> bool, Option<u64>) -> Remote;
type RemoteWake = fn(usize, u32) -> Option<u32>;
static REMOTE_WAIT: AtomicUsize = AtomicUsize::new(0);
static REMOTE_WAKE: AtomicUsize = AtomicUsize::new(0);

/// The functions that wait and wake by address through the service for words
/// of shared mappings: `wait(address, still, deadline)` and `wake(address,
/// count)`, which says None when the word has no key. Called once at the
/// start of the process.
pub fn set_remote(wait: RemoteWait, wake: RemoteWake) {
    REMOTE_WAKE.store(wake as usize, Ordering::Release);
    REMOTE_WAIT.store(wait as usize, Ordering::Release);
}

fn remote_wait() -> Option<RemoteWait> {
    let hook = REMOTE_WAIT.load(Ordering::Acquire);
    // SAFETY: only `set_remote` stores a value, a `RemoteWait`.
    (hook != 0).then(|| unsafe { core::mem::transmute::<usize, RemoteWait>(hook) })
}

fn remote_wake() -> Option<RemoteWake> {
    let hook = REMOTE_WAKE.load(Ordering::Acquire);
    // SAFETY: only `set_remote` stores a value, a `RemoteWake`.
    (hook != 0).then(|| unsafe { core::mem::transmute::<usize, RemoteWake>(hook) })
}

/// Clears the NO_RESTART mark of the calling thread (a handler without
/// SA_RESTART ran) and returns whether it was set, for a wait that reports
/// EINTR when such a handler ran during it (`interrupted`).
pub fn clear_no_restart() -> bool {
    current().is_some_and(|block| {
        block.flags.fetch_and(!flag::NO_RESTART, Ordering::SeqCst) & flag::NO_RESTART != 0
    })
}

/// Whether a handler without SA_RESTART ran in the calling thread since
/// `clear_no_restart`; `before` is what that returned, and a mark that was
/// set then is set again, for the long operation around the wait.
pub fn interrupted(before: bool) -> bool {
    let Some(block) = current() else {
        return false;
    };
    let ran = block.flags.load(Ordering::SeqCst) & flag::NO_RESTART != 0;
    if before {
        block.flags.fetch_or(flag::NO_RESTART, Ordering::SeqCst);
    }
    ran
}

/// How a wait ended without an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Woken {
    /// A waker, or a spurious wakeup: the caller looks at its word again.
    Woken,
    /// An entry of signals or a request of cancellation came; the caller
    /// checks for cancellation and looks again.
    Entry,
}

/// The raw handle of the calling thread's timer for the deadline of a wait
/// it starts: the timer fires at the level it was made at (the level of its
/// slot), and a thread whose base level changed since, by itself or by
/// another thread (pthread_setschedparam), would have its deadline served
/// at the old one. The timer is made again, on the same channel, at the
/// base level (or the higher one the thread keeps, `posix_thread::levels::KEPT`)
/// when they differ, and the old one closes; a refusal (quota,
/// table) leaves the old timer, whose firing is only late or early in
/// priority. Only the thread itself calls this, so nothing races it; a
/// wait that is started after another thread raised this one runs on the
/// new level, while one begun before keeps the old (stafeto-design, the
/// remainder of the wait channel). A handler that runs during a wait may
/// call this and close the number the wait holds, so a wait that a handler
/// can interrupt reads `block.timer` at each use.
pub fn wait_timer(block: &Block) -> u64 {
    let timer = block.timer.load(Ordering::Relaxed);
    let kept = posix_thread::levels::kept(block.protect.load(Ordering::Relaxed));
    let want = block.base_level.load(Ordering::Relaxed).max(kept.into());
    if timer == 0 || want == 0 || block.timer_level.load(Ordering::Relaxed) == want {
        return timer;
    }
    let channel = Handle::<Channel>::borrowed(abi::Handle(block.channel.load(Ordering::Relaxed)));
    let Ok(made) = sys::timer_create(&channel, want as u8) else {
        return timer;
    };
    let Ok(_guard) = rt::upcall::defer_entries() else {
        return timer;
    };
    let raw = made.into_raw().0;
    let old = block.timer.swap(raw, Ordering::SeqCst);
    block.timer_level.store(want, Ordering::Relaxed);
    drop(Handle::<rt::handle::Any>::from_raw(abi::Handle(old)));
    raw
}

/// Waits while `*word == value`, until `futex_wake`, an entry of signals or
/// the absolute deadline on `clock` (ns of CLOCK_MONOTONIC). EAGAIN when the
/// word differs, ETIMEDOUT when the deadline passed, EINVAL for another
/// clock or a thread without its channel. Spurious wakeups come back as
/// `Woken::Woken`.
pub fn futex_wait(
    word: &AtomicU32,
    value: u32,
    clock: u32,
    deadline: Option<u64>,
) -> Result<Woken, i32> {
    if clock != CLOCK_MONOTONIC {
        return Err(EINVAL);
    }
    let Some(block) = current() else {
        return Err(EINVAL);
    };
    let channel = block.channel.load(Ordering::Relaxed);
    let timer = if deadline.is_some() {
        wait_timer(block)
    } else {
        block.timer.load(Ordering::Relaxed)
    };
    if channel == 0 || (deadline.is_some() && timer == 0) {
        return Err(EINVAL);
    }
    let address = ptr::from_ref(word) as usize;
    // A word in a mapping other processes share: the service holds the wait,
    // so that a waker in any process reaches it, in the order of levels.
    let in_shared = SHARED_EVER.load(Ordering::Relaxed) && shared(address);
    if in_shared && let Some(wait) = remote_wait() {
        if word.load(Ordering::SeqCst) != value {
            return Err(EAGAIN);
        }
        let changed = core::cell::Cell::new(false);
        let still = || {
            let same = word.load(Ordering::SeqCst) == value;
            changed.set(!same);
            same
        };
        match wait(address, &still, deadline) {
            Remote::Woken => return Ok(Woken::Woken),
            Remote::Changed => return Err(EAGAIN),
            Remote::Entry => return Ok(Woken::Entry),
            Remote::TimedOut => return Err(ETIMEDOUT),
            Remote::Unavailable if changed.get() => return Err(EAGAIN),
            Remote::Unavailable => {
                POLLED.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    // A word in a mapping the service cannot hold a wait for: the wait polls.
    let poll =
        (timer != 0 && in_shared).then(|| rt::time::ticks_to_ns(rt::time::now()) + SHARED_POLL_NS);
    park(block, channel, timer, word, value, deadline, poll)
}

/// The wait in the buckets of this process, on the channel and the timer of
/// `block`: the end of `futex_wait`, and the whole wait of an `OwnWord`. It
/// takes the lock of the word's bucket alone and calls no hook of the layer.
fn park(
    block: &Block,
    channel: u64,
    timer: u64,
    word: &AtomicU32,
    value: u32,
    deadline: Option<u64>,
    poll: Option<u64>,
) -> Result<Woken, i32> {
    let address = ptr::from_ref(word) as usize;
    let wake_at = match (deadline, poll) {
        (Some(d), Some(p)) => Some(d.min(p)),
        (d, p) => d.or(p),
    };
    // One node a thread: a second link would cross the lists of two waits.
    // Every delivery ends the wait it enters (`abandon`) before it can wait
    // itself.
    assert!(
        block.address.load(Ordering::Acquire) == 0
            && block.flags.load(Ordering::SeqCst) & flag::WAITING == 0,
        "wait by address inside a wait by address"
    );
    let bucket = bucket(address);
    // Counted before the comparison: a waker that changed the word sees it.
    bucket.waiters.fetch_add(1, Ordering::SeqCst);
    {
        let held = lock(bucket);
        if word.load(Ordering::SeqCst) != value {
            bucket.waiters.fetch_sub(1, Ordering::SeqCst);
            return Err(EAGAIN);
        }
        block.address.store(address, Ordering::Relaxed);
        block.level.store(
            u32::from(posix_thread::effective_level(block)),
            Ordering::Relaxed,
        );
        insert(&held, block);
        block.flags.fetch_or(flag::WAITING, Ordering::SeqCst);
    }
    let channel = Handle::<Channel>::borrowed(abi::Handle(channel));
    let timer = Handle::<Timer>::borrowed(abi::Handle(timer));
    if let Some(deadline) = wake_at {
        let _ = sys::timer_set(&timer, deadline);
    }
    probe();
    let outcome = loop {
        match receiver::receive(&channel) {
            Ok(sys::Received::Notification {
                source: Source::Unlabeled,
                bits,
                ..
            }) => {
                break if bits & bit::CANCEL != 0 {
                    Ok(Woken::Entry)
                } else {
                    Ok(Woken::Woken)
                };
            }
            Ok(sys::Received::Notification {
                source: Source::Timer,
                ..
            }) => {
                if deadline.is_some_and(rt::time::reached) {
                    break Err(ETIMEDOUT);
                }
                if poll.is_some_and(rt::time::reached) {
                    break Ok(Woken::Woken);
                }
            }
            Ok(_) => {}
            Err(Error::Interrupted) => break Ok(Woken::Entry),
            Err(error) => panic!("wait by address: {error:?}"),
        }
    };
    if wake_at.is_some() {
        // A handler may have made the timer again meanwhile.
        let current = Handle::<Timer>::borrowed(abi::Handle(block.timer.load(Ordering::Relaxed)));
        let _ = sys::timer_cancel(&current);
    }
    let held = lock(bucket);
    block.flags.fetch_and(!flag::WAITING, Ordering::SeqCst);
    if block.address.load(Ordering::Relaxed) == address {
        remove(&held, block);
        outcome
    } else {
        // A waker unlinked the node, or an entry did (`abandon`): the wait
        // was answered.
        Ok(outcome.unwrap_or(Woken::Woken))
    }
}

/// For the entry of signals, before the delivery takes any lock: when the
/// calling thread is in a wait by address, the wait ends here. Its node
/// leaves the bucket, if a waker has not unlinked it already, so that
/// whatever waits by address afterwards with the same block (a lock of the
/// layer on the way, a handler, a cleanup handler) finds no node of it
/// linked, and no wake meant for the wait is eaten unnoticed. Returns
/// whether the thread was in a wait; `resume_wait` with it at the end of the
/// delivery.
pub fn abandon() -> bool {
    let Some(block) = current() else {
        return false;
    };
    if block.flags.fetch_and(!flag::WAITING, Ordering::SeqCst) & flag::WAITING == 0 {
        return false;
    }
    let address = block.address.load(Ordering::Acquire);
    if address != 0 {
        let held = lock(bucket(address));
        if block.address.load(Ordering::Relaxed) == address {
            remove(&held, block);
        }
    }
    true
}

/// Unlink a resident wait node after its genuine kernel Thread ended.
/// # Safety
/// The caller holds the resident Block mapping through this operation and
/// proved ThreadState::Ended. The ended thread cannot mutate its node again.
pub unsafe fn abandon_ended(block: &Block) {
    let address = block.address.load(Ordering::Acquire);
    if address != 0 {
        let held = lock(bucket(address));
        if block.address.load(Ordering::Relaxed) == address {
            remove(&held, block);
        }
    }
    block.flags.fetch_and(!flag::WAITING, Ordering::SeqCst);
}

/// After the handlers of an entry that `abandon` ended a wait for: the wait
/// goes on as one that was woken, with WAKE in its slot (a spurious wakeup,
/// which `futex_wait` allows): its caller looks at its word again.
pub fn resume_wait(abandoned: bool) {
    let Some(block) = current().filter(|_| abandoned) else {
        return;
    };
    block.flags.fetch_or(flag::WAITING, Ordering::SeqCst);
    let channel = Handle::<Channel>::borrowed(abi::Handle(block.channel.load(Ordering::Relaxed)));
    let _ = sys::notify(&channel, bit::WAKE);
}

/// A word of a lock of the layer: private to this process by construction,
/// so its waits and wakes stay in the process and never ask which mappings
/// are shared (`set_shared`). That question takes the heap's lock, itself a
/// lock of the layer: a wait that asked it while the heap's lock was held
/// would ask again for every wait it made, to the end of the stack.
pub struct OwnWord(AtomicU32);

impl OwnWord {
    pub const fn new(value: u32) -> Self {
        OwnWord(AtomicU32::new(value))
    }

    /// Takes the word from `from` to `to`, with acquire ordering.
    pub fn take(&self, from: u32, to: u32) -> bool {
        self.0
            .compare_exchange(from, to, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    pub fn swap(&self, value: u32, order: Ordering) -> u32 {
        self.0.swap(value, order)
    }

    pub fn store(&self, value: u32, order: Ordering) {
        self.0.store(value, order);
    }

    /// Waits while the word holds `value`, until `wake` or an entry of
    /// signals; it may come back early. A thread without its channel yields.
    pub fn wait(&self, value: u32) {
        let parked = match self.park_once(value) {
            // Under a deferral a requested entry cannot run, and the kernel
            // ends every receive at once with it: the loop of the lock would
            // spin at its level, and the holder might never run again. With
            // the entries masked the wait sleeps, and the request enters when
            // the deferral ends. Deliberate breakage `break-lock-wait-spin`:
            // the wait goes back as it came.
            Ok(Woken::Entry)
                if !cfg!(feature = "break-lock-wait-spin") && rt::upcall::entries_deferred() =>
            {
                let was_masked = rt::upcall::mask().unwrap_or(true);
                let parked = self.park_once(value);
                if !was_masked {
                    // SAFETY: the entries were open when the wait began, and
                    // the deferral still holds a pending request back.
                    let _ = unsafe { rt::upcall::enable() };
                }
                parked
            }
            parked => parked,
        };
        if parked == Err(EINVAL) {
            let _ = sys::yield_now();
        }
    }

    fn park_once(&self, value: u32) -> Result<Woken, i32> {
        #[cfg(feature = "break-lock-hook")]
        let parked = futex_wait(&self.0, value, CLOCK_MONOTONIC, None);
        #[cfg(not(feature = "break-lock-hook"))]
        let parked = match current() {
            Some(block) => match block.channel.load(Ordering::Relaxed) {
                0 => Err(EINVAL),
                channel => {
                    let timer = block.timer.load(Ordering::Relaxed);
                    park(block, channel, timer, &self.0, value, None, None)
                }
            },
            None => Err(EINVAL),
        };
        parked
    }

    /// Wakes up to `count` threads that wait on the word.
    pub fn wake(&self, count: u32) {
        #[cfg(feature = "break-lock-hook")]
        futex_wake(&self.0, count);
        #[cfg(not(feature = "break-lock-hook"))]
        wake_local(&self.0, count);
    }
}

/// Wakes up to `count` threads that wait on `word`, the highest level
/// first; returns how many. Never fails (relibc unwraps its result). With
/// no waiter in the bucket it makes no call of the kernel.
///
/// For a word of a shared mapping it asks the layer for the key of the word,
/// which takes the heap's lock (`mmap::wait_word`): it is never called with
/// that lock held (the allocation's own code does not wake by address).
pub fn futex_wake(word: *const AtomicU32, count: u32) -> u32 {
    let local = wake_local(word, count);
    // The waiters of the word in other processes wait in the service.
    if local < count
        && SHARED_EVER.load(Ordering::Relaxed)
        && shared(word as usize)
        && let Some(wake) = remote_wake()
        && let Some(woken) = wake(word as usize, count - local)
    {
        return local + woken;
    }
    local
}

fn wake_local(word: *const AtomicU32, count: u32) -> u32 {
    let address = word as usize;
    let bucket = bucket(address);
    if bucket.waiters.load(Ordering::SeqCst) == 0 || count == 0 {
        return 0;
    }
    let held = lock(bucket);
    let mut woken = 0;
    let mut cursor = held.bucket.head.load(Ordering::Relaxed);
    // SAFETY: the nodes of a held bucket are blocks of waiting threads.
    while let Some(block) = unsafe { cursor.as_ref() } {
        if woken == count {
            break;
        }
        cursor = block.next.load(Ordering::Relaxed) as *mut Block;
        if block.address.load(Ordering::Relaxed) != address {
            continue;
        }
        unlink(&held, block);
        // The node is gone only after the notify: the thread may end, and
        // its block with it, once it sees the node gone without the lock.
        let channel =
            Handle::<Channel>::borrowed(abi::Handle(block.channel.load(Ordering::Relaxed)));
        let _ = sys::notify(&channel, bit::WAKE);
        gone(block);
        woken += 1;
    }
    drop(held);
    woken
}

/// Wakes the first thread that waits on `word` (the highest level, the
/// oldest among equals) and returns its thread number (`Block::thread_id`);
/// `None` when nobody waits.
pub fn futex_wake_first(word: *const AtomicU32) -> Option<u64> {
    let address = word as usize;
    let bucket = bucket(address);
    if bucket.waiters.load(Ordering::SeqCst) == 0 {
        return None;
    }
    let held = lock(bucket);
    let mut cursor = held.bucket.head.load(Ordering::Relaxed);
    let mut first = None;
    // SAFETY: the nodes of a held bucket are blocks of waiting threads.
    while let Some(block) = unsafe { cursor.as_ref() } {
        cursor = block.next.load(Ordering::Relaxed) as *mut Block;
        if block.address.load(Ordering::Relaxed) != address {
            continue;
        }
        unlink(&held, block);
        // As in `futex_wake`.
        let channel =
            Handle::<Channel>::borrowed(abi::Handle(block.channel.load(Ordering::Relaxed)));
        let _ = sys::notify(&channel, bit::WAKE);
        first = Some(block.thread_id);
        gone(block);
        break;
    }
    drop(held);
    first
}

/// Whether the thread of `block` waits by address now (its node is linked).
pub fn waiting(block: &Block) -> bool {
    block.address.load(Ordering::Acquire) != 0
}

/// The bucket of `word`, for measurements that need two words of one.
pub fn bucket_of(word: *const AtomicU32) -> usize {
    let found = bucket(word as usize);
    TABLE
        .iter()
        .position(|b| ptr::eq(b, found))
        .expect("a bucket of the table")
}

/// The waiters counted in the bucket of `word`, for tests.
pub fn bucket_waiters(word: *const AtomicU32) -> u32 {
    bucket(word as usize).waiters.load(Ordering::SeqCst)
}

/// The waiters counted in all the buckets, for tests.
pub fn waiters_total() -> u32 {
    TABLE
        .iter()
        .map(|bucket| bucket.waiters.load(Ordering::SeqCst))
        .sum()
}

/// The lock of the layer (spec 2, 3.4): a word 0 (free), 1 (held), 2 (held,
/// with waiters) over the table, the holder in a critical section for as
/// long as it holds it.
pub struct LayerLock {
    word: OwnWord,
    raise: bool,
}

impl LayerLock {
    /// A lock whose holder stays at its own level: no call of the kernel
    /// with no rival.
    pub const fn new() -> Self {
        LayerLock {
            word: OwnWord::new(0),
            raise: false,
        }
    }

    /// A lock whose holder runs at the ceiling of the process from before
    /// it takes the word until after it lets it go, as the holder of the
    /// lock of a bucket (immediate ceiling): no application thread delays
    /// it. Two calls of the kernel a section, none for a thread already at
    /// the ceiling through another such lock.
    pub const fn raising() -> Self {
        LayerLock {
            word: OwnWord::new(0),
            raise: true,
        }
    }

    /// The word the lock's waiters wait on, for the probes.
    pub fn word(&self) -> &AtomicU32 {
        &self.word.0
    }

    /// Try one acquisition without registering a waiter or waiting recursively.
    pub fn try_lock(&self) -> Option<LayerGuard<'_>> {
        enter();
        let raised = self.raise && raise();
        if self.word.take(0, 1) {
            Some(LayerGuard { lock: self, raised })
        } else {
            if raised {
                lower();
            }
            leave();
            None
        }
    }

    pub fn lock(&self) -> LayerGuard<'_> {
        enter();
        let raised = self.raise && raise();
        if !self.word.take(0, 1) {
            while self.word.swap(2, Ordering::Acquire) != 0 {
                self.word.wait(2);
            }
        }
        LayerGuard { lock: self, raised }
    }
}

/// A critical section at the ceiling of the process with no word of a lock:
/// what a holder of a raising lock has, for a stretch of work that other
/// threads do not wait for but that must neither be left by a jump out of a
/// handler nor be delayed by threads of a lower level than its waiters.
pub struct Raised {
    raised: bool,
}

/// Enters a critical section at the ceiling; it ends when the guard drops.
/// Nests with raising locks (no call of the kernel for a thread already
/// raised).
pub fn raise_section() -> Raised {
    enter();
    Raised { raised: raise() }
}

/// The two halves of `raise_section` for a caller that cannot keep the
/// guard in a variable (relibc's platform hook, which holds a lock across
/// calls): `section_enter` enters the section and keeps the guard,
/// `section_leave` ends the section of the same thread, in the reverse order
/// of the enters.
pub fn section_enter() {
    core::mem::forget(raise_section());
}

/// Ends the section `section_enter` began on this thread.
///
/// # Safety
/// The calling thread has one `section_enter` that no `section_leave` ended.
pub unsafe fn section_leave() {
    drop(Raised {
        raised: current().is_some(),
    });
}

impl Drop for Raised {
    fn drop(&mut self) {
        if self.raised {
            lower();
        }
        leave();
    }
}

/// The calling thread enters a raising lock: at the ceiling from the first.
fn raise() -> bool {
    let Some(block) = current() else {
        return false;
    };
    let ceiling = CEILING.load(Ordering::Relaxed);
    let old = block.flags.fetch_add(flag::RAISED_ONE, Ordering::SeqCst);
    debug_assert!(
        old & flag::RAISED_MASK != flag::RAISED_MASK,
        "raising locks nest too deep"
    );
    if raising::lifts_at_enter(old & flag::RAISED_MASK != 0, solo(), ceiling) {
        set_level(block, ceiling);
    }
    true
}

/// The calling thread leaves a raising lock: back to its base level after
/// the last.
fn lower() {
    let Some(block) = current() else {
        return;
    };
    let old = block.flags.fetch_sub(flag::RAISED_ONE, Ordering::SeqCst);
    debug_assert!(old & flag::RAISED_MASK != 0, "balanced raising locks");
    if raising::lowers_at_leave(
        old & flag::RAISED_MASK == flag::RAISED_ONE,
        solo(),
        CEILING.load(Ordering::Relaxed),
    ) {
        restore_level(block);
    }
}

impl Default for LayerLock {
    fn default() -> Self {
        Self::new()
    }
}

pub struct LayerGuard<'a> {
    lock: &'a LayerLock,
    raised: bool,
}

impl Drop for LayerGuard<'_> {
    fn drop(&mut self) {
        if self.lock.word.swap(0, Ordering::Release) == 2 {
            self.lock.word.wake(1);
        }
        if self.raised {
            lower();
        }
        leave();
    }
}
