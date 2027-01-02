// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The threads of a program on relibc (spec 2, 3.5; 5a′): relibc keeps
//! each thread's pthread state, its TLS and the layer's block in a TCB it
//! made, and the layer keeps a table of 64 places of 64 bytes, one a
//! thread: its handle, its block, the memory of its TCB and of its stack.
//! A thread's number is its place plus 1 (relibc's OsTid; the owner word
//! of a relibc mutex); the main thread is number 1.
//!
//! The layer makes a thread (`create`) with its channel, timer and handle
//! in its block before it runs, so a lack of them is EAGAIN from
//! pthread_create. The thread's end comes as the kernel's notification on
//! the table's exit channel; the layer frees its TCB and stack once the
//! kernel told of its end and relibc gave it up (`release`: joined, or
//! detached and ended), so neither its joiner nor a late entry of signals
//! touches freed memory. The next `create`, or an exit, collects them.

#[path = "relibc/exit_intent.rs"]
mod exit_intent;
#[path = "relibc/router.rs"]
mod router;
pub(crate) use router::{ensure_router, is_router};
#[cfg(feature = "thread-probe")]
pub use router::{probe_router_hook, probe_router_making};

use crate::{allocation, constants::*};
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use posix_thread::{Block, flag};
use rt::abi::{Rights, ThreadState};
use rt::handle::{Channel, Handle, Thread};
use rt::sys;

/// Places, the main thread's among them.
pub const PLACES: usize = 64;
const PAGE: usize = 4096;
/// The IPC buffers of the threads: a page each from here (place 0 is the
/// main thread's own, given by the loader).
const BUFFERS: usize = 0x200_0000;

// Admission hint only: full lifetime state remains the authority for row reuse.
static FREE_EPOCH: AtomicU32 = AtomicU32::new(0);

/// The caller holds TABLE_LOCK after completing exact detach and resource cleanup.
/// The places a pass of `collect` took out of the table and is still
/// freeing (outside the lock).
static FREEING: AtomicU64 = AtomicU64::new(0);

/// The longest time the collector held TABLE_LOCK in one section, in
/// counter ticks (probes).
#[cfg(feature = "thread-probe")]
static COLLECT_HOLD_MAX: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "thread-probe")]
struct HoldTimer(u64);

#[cfg(feature = "thread-probe")]
impl HoldTimer {
    fn new() -> Self {
        HoldTimer(rt::time::now())
    }
}

#[cfg(feature = "thread-probe")]
impl Drop for HoldTimer {
    fn drop(&mut self) {
        let held = rt::time::now().saturating_sub(self.0);
        COLLECT_HOLD_MAX.fetch_max(held, Ordering::Relaxed);
    }
}

/// The longest hold of TABLE_LOCK by one section of `collect` since the
/// last call, in counter ticks (probes); the maximum starts again.
#[cfg(feature = "thread-probe")]
pub fn probe_collect_hold() -> u64 {
    COLLECT_HOLD_MAX.swap(0, Ordering::Relaxed)
}

fn publish_free(place: &Place) {
    let index =
        (place as *const Place as usize - TABLE.as_ptr() as usize) / core::mem::size_of::<Place>();
    STACK_AT[index].store(0, Ordering::Relaxed);
    LEFT.fetch_and(!(1 << index), Ordering::SeqCst);
    FREEING.fetch_and(!(1 << index), Ordering::SeqCst);
    place.state.free();
    FREE_EPOCH.fetch_add(1, Ordering::SeqCst);
    posix_sync::futex_wake(&FREE_EPOCH, u32::MAX);
}

mod lifetime;
pub(crate) mod native;
mod native_owner;
pub use lifetime::OwnerStatus;
use lifetime::{Claim, DETACHED, DETACHING, EXITED, FREE, LIVE, Lifetime, RELEASED, Stopped};

/// A place of the table: 64 bytes.
#[repr(C, align(64))]
struct Place {
    state: Lifetime,
    /// The thread's handle (all rights): for its state, interrupts and
    /// entries. The main thread's is borrowed.
    native: AtomicU64,
    /// Its block, in the TCB relibc made.
    block: AtomicUsize,
    /// relibc's mapping of the TCB (ABI page, TLS, TCB page).
    tcb: AtomicUsize,
    tcb_len: AtomicUsize,
    /// relibc's mapping of the stack, from exit_thread.
    stack: AtomicUsize,
    stack_len: AtomicUsize,
    /// The creator's floating-point environment, FPCR low and FPSR high,
    /// which the thread takes on at its start (POSIX: inherited).
    floating: AtomicU64,
}
const _: () = assert!(core::mem::size_of::<Place>() == 64);
const _: () = assert!(core::mem::offset_of!(Place, native) == 8);
const _: () = assert!(core::mem::offset_of!(Place, block) == 16);
const _: () = assert!(core::mem::offset_of!(Place, floating) == 56);

static TABLE: [Place; PLACES] = [const {
    Place {
        state: Lifetime::new(),
        native: AtomicU64::new(0),
        block: AtomicUsize::new(0),
        tcb: AtomicUsize::new(0),
        tcb_len: AtomicUsize::new(0),
        stack: AtomicUsize::new(0),
        stack_len: AtomicUsize::new(0),
        floating: AtomicU64::new(0),
    }
}; PLACES];

/// The stack pointer each thread that relibc made started with, 0 for a place
/// that holds none: an address in the thread's stack, which `commit_stack`
/// finds the stack's piece by. Not a field of `Place`, whose size is the
/// layer's interface.
static STACK_AT: [AtomicUsize; PLACES] = [const { AtomicUsize::new(0) }; PLACES];

/// Gives the pages of the stack of thread `id` that have no frame their
/// frames (`mem_commit`): a thread goes to a policy of real time, and the
/// stack of such a thread takes no fault. The main thread (number 1) has the
/// stack the loader made. EAGAIN when the quota falls short; nothing for a
/// thread whose stack is no lazy object of the layer's.
pub(crate) fn commit_stack(id: u64) -> Result<(), i32> {
    let Some(index) = (id as usize).checked_sub(1).filter(|i| *i < PLACES) else {
        return Ok(());
    };
    match STACK_AT[index].load(Ordering::Relaxed) {
        0 if id == 1 => crate::mmap::commit_main_stack(),
        0 => Ok(()),
        sp => crate::mmap::commit_stack(sp - 1),
    }
}

/// An address in the stack of each thread that is past its life for the
/// process: relibc released it (joined or detached, which it does before
/// `pthread_join` returns) or the collector claimed its place. The thread may
/// still be running its last steps; its stack is to be unmapped, and
/// `mlockall` takes no frames for it.
pub(crate) fn dead_stacks() -> impl Iterator<Item = usize> {
    TABLE.iter().enumerate().filter_map(|(index, place)| {
        let flags = place.state.flags();
        let dead = flags != FREE && (flags & RELEASED != 0 || flags & LIVE == 0);
        let sp = STACK_AT[index].load(Ordering::Relaxed);
        (dead && sp != 0).then(|| sp - 1)
    })
}

/// How many senders (`pthread_kill`, `pthread_cancel`) pinned each place:
/// the collector never frees a pinned place and tries again on its next
/// pass. A place is 64 bytes, so the counts are a table of their own.
static PINS: [AtomicU32; PLACES] = [const { AtomicU32::new(0) }; PLACES];

/// The places that the collector passed over because a sender pinned them:
/// the sender whose release empties such a place wakes `reserve`.
static PIN_WAIT: AtomicU64 = AtomicU64::new(0);

/// The places whose thread `create` made and `start` has not yet run.
static STOPPED: Stopped = Stopped::new();

/// Whether a sender pins place `index`. When one does, the place is marked
/// for the wake of the last sender and the count is read once more: a
/// sender that left between the two reads has nobody left to wake us.
fn pinned(index: usize) -> bool {
    if PINS[index].load(Ordering::SeqCst) == 0 {
        return false;
    }
    PIN_WAIT.fetch_or(1 << index, Ordering::SeqCst);
    if PINS[index].load(Ordering::SeqCst) != 0 {
        return true;
    }
    PIN_WAIT.fetch_and(!(1 << index), Ordering::SeqCst);
    false
}

/// The wakes `pin_released` made for a `reserve` that waits (probes).
#[cfg(feature = "thread-probe")]
static PIN_WAKES: AtomicUsize = AtomicUsize::new(0);

/// When the wake of the last of those releases returned, in nanoseconds.
#[cfg(feature = "thread-probe")]
static PIN_RELEASED_AT: AtomicU64 = AtomicU64::new(0);
/// The deadline of the last wait of `reserve` that ended by its deadline.
#[cfg(feature = "thread-probe")]
static TIMED_OUT_DEADLINE: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "thread-probe")]
fn probe_now() -> u64 {
    rt::time::ticks_to_ns(rt::time::now())
}

/// Whether a `reserve` found a pinned place and waits for its release
/// (probes: the wait is under way, so that a release now wakes it).
#[cfg(feature = "thread-probe")]
pub fn probe_pin_waited() -> bool {
    PIN_WAIT.load(Ordering::SeqCst) != 0
}

/// How many times the release of a pin woke a waiting `reserve`.
#[cfg(feature = "thread-probe")]
pub fn probe_pin_wakes() -> usize {
    PIN_WAKES.load(Ordering::Relaxed)
}

/// Whether the last release of a pin met a wait of `reserve` that then
/// ended by its deadline: a wait whose deadline lay after the wake call
/// returned was not woken by it. A wait that timed out before the wake
/// call has an earlier deadline and does not count. When the host delays
/// the releasing thread between `futex_wake` and `probe_now` for longer than
/// the deadline `D`, a wake lost in that round is not noticed; a wake that
/// is lost every time is caught by the other rounds.
#[cfg(feature = "thread-probe")]
pub fn probe_pin_wake_missed() -> bool {
    TIMED_OUT_DEADLINE.load(Ordering::SeqCst) > PIN_RELEASED_AT.load(Ordering::SeqCst)
}

/// The release of the last pin of place `index`: wakes `reserve` when the
/// collector passed the place over.
fn pin_released(index: usize) {
    let bit = 1u64 << index;
    if PIN_WAIT.load(Ordering::SeqCst) & bit != 0 {
        PIN_WAIT.fetch_and(!bit, Ordering::SeqCst);
        #[cfg(feature = "thread-probe")]
        {
            PIN_WAKES.fetch_add(1, Ordering::Relaxed);
        }
        FREE_EPOCH.fetch_add(1, Ordering::SeqCst);
        posix_sync::futex_wake(&FREE_EPOCH, u32::MAX);
        #[cfg(feature = "thread-probe")]
        PIN_RELEASED_AT.store(probe_now(), Ordering::SeqCst);
    }
}

/// The channel every thread's end is told on (thread_create x7).
static EXITS: AtomicU64 = AtomicU64::new(0);

/// The function that takes back a mapping of relibc (posix-platform's
/// munmap).
static UNMAP: AtomicUsize = AtomicUsize::new(0);

/// Called once by posix-platform: how to free relibc's mappings.
pub fn configure(unmap: fn(usize, usize)) {
    UNMAP.store(unmap as usize, Ordering::Release);
}

fn unmap(address: usize, length: usize) {
    let function = UNMAP.load(Ordering::Acquire);
    if function != 0 && address != 0 && length != 0 {
        // SAFETY: `configure` stored a `fn(usize, usize)` there.
        let unmap: fn(usize, usize) = unsafe { core::mem::transmute(function) };
        unmap(address, length);
    }
}

fn borrowed<K>(raw: u64) -> core::mem::ManuallyDrop<Handle<K>> {
    Handle::borrowed(rt::abi::Handle(raw))
}

fn close_raw(raw: u64) {
    if raw != 0 {
        drop(Handle::<rt::handle::Any>::from_raw(rt::abi::Handle(raw)));
    }
}

/// The calling thread's number (relibc's OsTid): 0 for a thread the layer
/// did not attach.
pub fn current() -> u64 {
    // SAFETY: a block lives while its thread runs.
    unsafe { posix_thread::block().as_ref() }.map_or(0, |block| block.thread_id)
}

/// Already published custody only; the jump callback cannot admit a native row.
pub(crate) fn jump_owner() -> Option<u64> {
    let pointer = posix_thread::block();
    // SAFETY: installed TLS keeps this current thread's Block alive.
    let block = unsafe { pointer.as_ref() }?;
    let index = usize::try_from(block.thread_id).ok()?.checked_sub(1)?;
    let place = TABLE.get(index)?;
    (place.block.load(Ordering::Acquire) == pointer as usize)
        .then(|| place.state.owner(index))
        .flatten()
}

/// Fixed callbacks installed by shared initialization before its Ready state.
static OPEN_DETACH: AtomicUsize = AtomicUsize::new(0);
static OPEN_HELP: AtomicUsize = AtomicUsize::new(0);

/// Register the file layer callbacks once, before any resident Open exists.
/// Fork preserves these code pointers; child initialization discards records.
pub fn configure_open_lifetime(detach: fn(u64) -> bool, help: fn()) {
    let known = OPEN_DETACH.load(Ordering::Acquire);
    assert!(known == 0 || known == detach as usize);
    let known_help = OPEN_HELP.load(Ordering::Acquire);
    assert!(known_help == 0 || known_help == help as usize);
    OPEN_HELP.store(help as usize, Ordering::Release);
    OPEN_DETACH.store(detach as usize, Ordering::Release);
}

pub(crate) fn owner_token(id: u64) -> Option<u64> {
    let index = usize::try_from(id).ok()?.checked_sub(1)?;
    TABLE.get(index)?.state.token(index)
}

/// The exact current lifetime, after the file layer registered its callbacks.
pub fn open_owner() -> Result<u64, i32> {
    if let Some(block) = unsafe { posix_thread::block().as_ref() }
        && let Some(error) = native::admission_error(block)
    {
        return Err(error);
    }
    if OPEN_DETACH.load(Ordering::Acquire) == 0 {
        return Err(EIO);
    }
    let index = usize::try_from(current())
        .ok()
        .and_then(|id| id.checked_sub(1))
        .ok_or(EIO)?;
    TABLE
        .get(index)
        .and_then(|place| place.state.owner(index))
        .ok_or(EIO)
}

fn detach_open_owner(owner: u64) -> bool {
    let place = &TABLE[(owner & 63) as usize];
    match place.state.begin_detach(owner) {
        OwnerStatus::Gone | OwnerStatus::Detached => return true,
        OwnerStatus::Alive => unreachable!(),
        OwnerStatus::Detaching => {}
    }
    let function = OPEN_DETACH.load(Ordering::Acquire);
    if function != 0 {
        // SAFETY: initialization stores this immutable fn(u64) code pointer.
        let detach: fn(u64) -> bool = unsafe { core::mem::transmute(function) };
        // The callback locally removes owner/helper references and preserves
        // pending cleanup in the prepaid resident records. It is idempotent.
        if !detach(owner) {
            return false;
        }
    }
    place.state.finish_detach(owner);
    true
}

/// Recover an ended owner before relibc join/release permits memory collection.
/// The syscall under TABLE_LOCK reads native state; callbacks run after unlock.
pub fn detach_ended_open_owner(owner: u64) -> OwnerStatus {
    if owner >> 6 == 0 {
        return OwnerStatus::Gone;
    }
    let place = &TABLE[(owner & 63) as usize];
    {
        let _guard = TABLE_LOCK.lock();
        match place.state.status(owner) {
            OwnerStatus::Gone => return OwnerStatus::Gone,
            OwnerStatus::Detached => return OwnerStatus::Detached,
            OwnerStatus::Detaching => {}
            OwnerStatus::Alive => {
                // A MAKING place has no published native handle yet.
                if place.state.flags() & LIVE == 0 {
                    return OwnerStatus::Alive;
                }
                let native = place.native.load(Ordering::Relaxed);
                if native == 0
                    || !sys::thread_info(&borrowed::<Thread>(native))
                        .is_ok_and(|info| info.state == ThreadState::Ended)
                {
                    return OwnerStatus::Alive;
                }
                place.state.begin_detach(owner);
            }
        }
    }
    detach_open_owner(owner);
    place.state.status(owner)
}

fn help_open_recovery() {
    let function = OPEN_HELP.load(Ordering::Acquire);
    if function != 0 {
        // SAFETY: initialization stores this immutable fn() code pointer.
        let help: fn() = unsafe { core::mem::transmute(function) };
        help();
    }
}

/// Old-image owners detach after exec quiesced their threads, before fd export.
pub(crate) fn detach_for_exec() -> bool {
    let mut complete = true;
    for (index, place) in TABLE.iter().enumerate() {
        if let Some(owner) = place.state.token(index) {
            complete &= detach_open_owner(owner);
        }
    }
    help_open_recovery();
    complete
}

/// The number of the live thread whose relibc `pthread_t` is `pthread`,
/// 0 for none: relibc's thread record lies in its TCB, whose page begins
/// `BLOCK_OFFSET` before the block. For the guest probes.
#[cfg(feature = "thread-probe")]
pub fn number_of(pthread: u64) -> u64 {
    let pthread = pthread as usize;
    for (index, place) in TABLE.iter().enumerate() {
        if place.state.flags() & LIVE == 0 {
            continue;
        }
        let (tcb, length) = if place.stack.load(Ordering::Acquire) == 1 {
            (
                place.tcb.load(Ordering::Acquire),
                place.tcb_len.load(Ordering::Acquire),
            )
        } else {
            (
                place.block.load(Ordering::Relaxed) - posix_thread::BLOCK_OFFSET,
                PAGE,
            )
        };
        if (tcb..tcb + length).contains(&pthread) {
            return index as u64 + 1;
        }
    }
    0
}

/// The main thread's place, from stafeto_init once relibc built its TCB.
///
/// # Safety
/// `block` is the main thread's block, in its TCB for its life.
pub unsafe fn attach_main(block: *mut Block) {
    let place = &TABLE[0];
    place
        .native
        .store(crate::threads::main_handle().raw().0, Ordering::Relaxed);
    // SAFETY: the caller's promise.
    unsafe { (*block).thread_id = 1 };
    router::made_on(0, 0);
    crate::signals::reset_taken_before_live(1);
    crate::inflight::reset_place(1);
    place.block.store(block as usize, Ordering::Relaxed);
    place.state.main();
    // The page's mask of live threads: the main thread alone (an exec
    // starts it again).
    crate::process::page().threads.store(1, Ordering::Release);
}

/// The table of a forked child (spec 2, 3.2): its only thread, number
/// `id` with the native handle `native`, keeps its place; every other
/// place is free, its handles and memory the parent's (the copies of the
/// other threads' TCBs and stacks stay in the child's heap); the exit
/// channel comes anew when a thread is made, and the child's thread routes
/// the process's signals.
///
/// # Safety
/// The child's only thread, before anything else of the layer runs.
pub unsafe fn after_fork(id: u64, native: u64) {
    for (index, place) in TABLE.iter().enumerate() {
        if index as u64 + 1 == id {
            place.native.store(native, Ordering::Relaxed);
            let block = unsafe { &*(place.block.load(Ordering::Relaxed) as *const Block) };
            if native::is_resident(block) {
                place.stack.store(1, Ordering::Relaxed);
                place.stack_len.store(0, Ordering::Relaxed);
                place.floating.store(0, Ordering::Relaxed);
            } else {
                place.stack.store(0, Ordering::Relaxed);
                place.stack_len.store(0, Ordering::Relaxed);
            }
            place.state.after_fork(true);
            continue;
        }
        place.native.store(0, Ordering::Relaxed);
        place.block.store(0, Ordering::Relaxed);
        place.tcb.store(0, Ordering::Relaxed);
        place.tcb_len.store(0, Ordering::Relaxed);
        place.stack.store(0, Ordering::Relaxed);
        place.stack_len.store(0, Ordering::Relaxed);
        place.state.after_fork(false);
    }
    EXITS.store(0, Ordering::Release);
    router::after_fork(id);
    // The child's page is its own: its one thread's place.
    if let Some(bit) = 1u64.checked_shl((id as u32).wrapping_sub(1)) {
        crate::process::page().threads.store(bit, Ordering::Release);
    }
    // The child has no other thread: the pins of the parent's senders mean
    // nothing in it.
    for pins in &PINS {
        pins.store(0, Ordering::Relaxed);
    }
    crate::close_record::after_fork();
    PIN_WAIT.store(0, Ordering::Relaxed);
    // A thread of the parent that was made and not yet started has no
    // child of its own.
    STOPPED.clear();
    LEFT.store(0, Ordering::Release);
    ROUTER.store(id, Ordering::Release);
}

/// The block and the handle of live thread `id`, without the lock of the
/// table and without a pin on the place: nothing keeps `collect` from
/// freeing the place while the caller uses the result. Safe only for the
/// calling thread itself, the only thread of a child of `fork` and the guest
/// probes, which keep the thread alive. A sender to another thread takes
/// `with_target`, which pins the place; a detached or native thread can end
/// and be collected while its `pthread_t` is still in use, so "no longer
/// valid after release" does not protect a caller of this function.
pub fn target(id: u64) -> Result<(&'static Block, core::mem::ManuallyDrop<Handle<Thread>>), i32> {
    let place = usize::try_from(id)
        .ok()
        .and_then(|id| id.checked_sub(1))
        .and_then(|index| TABLE.get(index))
        .ok_or(ESRCH)?;
    if place.state.flags() & LIVE == 0 {
        return Err(ESRCH);
    }
    let block = place.block.load(Ordering::Relaxed) as *const Block;
    // SAFETY: a live place names a block in a TCB that is not freed.
    Ok((
        unsafe { &*block },
        borrowed(place.native.load(Ordering::Relaxed)),
    ))
}

/// A target's resident page and native capability stay held through this
/// callback, without the table's lock: the sender pins the place (one
/// atomic increment of `PINS`), looks at the word of the place once more
/// (same generation, LIVE, not MAKING) and only then reads the block and
/// the handle. The collector writes the word (`claim_collect`) and then
/// reads the pin; both are SeqCst, so either the sender sees the claim and
/// leaves with ESRCH or the collector sees the pin and gives the place back
/// until the sender's release. The sender waits for nothing. For a row of
/// relibc it calls the kernel for nothing either (the release of the last
/// pin wakes `reserve` only when the collector passed the place over); for
/// a thread of the program's own (`stack == 1`) it makes one `thread_info`
/// call, to see that the thread has not ended. A critical section keeps a
/// handler of signals from leaving the callback with the pin held. A long
/// jump out of a handler of the program through this callback is outside
/// the contract (the layer's callbacks return) and would leave the pin
/// held, so that the place is never freed. The higher-ranked borrow cannot
/// escape into the callback result.
pub(crate) fn with_target<R>(
    id: u64,
    f: impl for<'a> FnOnce(&'a Block, &'a Handle<Thread>) -> R,
) -> Result<R, i32> {
    let index = usize::try_from(id)
        .ok()
        .and_then(|id| id.checked_sub(1))
        .ok_or(ESRCH)?;
    let place = TABLE.get(index).ok_or(ESRCH)?;
    posix_sync::enter();
    let _critical = Critical;
    let _pin = place
        .state
        .try_pin(&PINS[index], index, pin_released)
        .ok_or(ESRCH)?;
    let native = borrowed::<Thread>(place.native.load(Ordering::Acquire));
    if place.stack.load(Ordering::Acquire) == 1
        && !sys::thread_info(&native).is_ok_and(|i| i.state != ThreadState::Ended)
    {
        return Err(ESRCH);
    }
    // SAFETY: the pin keeps this exact LIVE place and its resident page: the
    // collector does not free a pinned place.
    let block = unsafe { &*(place.block.load(Ordering::Acquire) as *const Block) };
    #[cfg(feature = "thread-probe")]
    target_pin_window(id);
    Ok(f(block, &native))
}

/// Ends the section its owner began with `posix_sync::enter`.
pub(crate) struct Critical;
impl Drop for Critical {
    fn drop(&mut self) {
        posix_sync::leave();
    }
}

#[cfg(feature = "thread-probe")]
static TARGET_PIN_WINDOW: AtomicUsize = AtomicUsize::new(0);

/// A one-shot guest hook in `with_target`, after the block was read and
/// before the callback: the place is pinned there.
#[cfg(feature = "thread-probe")]
pub fn probe_target_pin_window(hook: Option<extern "C" fn(u64)>) {
    TARGET_PIN_WINDOW.store(hook.map_or(0, |f| f as usize), Ordering::Release);
}

#[cfg(feature = "thread-probe")]
fn target_pin_window(id: u64) {
    let hook = TARGET_PIN_WINDOW.swap(0, Ordering::AcqRel);
    if hook != 0 {
        // SAFETY: probe_target_pin_window stores a C function of this signature.
        let hook = unsafe { core::mem::transmute::<usize, extern "C" fn(u64)>(hook) };
        hook(id);
    }
}

/// Held while a block of the table is read (`each_block`, `each_live`) and
/// while `collect` frees a place, so that no block is read after its TCB
/// went. The senders of `with_target` pin their place instead.
static TABLE_LOCK: posix_sync::LayerLock = posix_sync::LayerLock::raising();

/// Runs `run` holding TABLE_LOCK, which the routing of a signal takes, for
/// the guest probes.
#[cfg(feature = "thread-probe")]
pub fn probe_hold_table(run: impl FnOnce()) {
    let _guard = TABLE_LOCK.lock();
    run();
}
/// The threads that wait by address for TABLE_LOCK, and the bucket they
/// wait in.
#[cfg(feature = "thread-probe")]
pub fn probe_table_waiters() -> usize {
    posix_sync::bucket_waiters(TABLE_LOCK.word()) as usize
}
#[cfg(feature = "thread-probe")]
pub fn probe_table_bucket() -> usize {
    posix_sync::bucket_of(TABLE_LOCK.word())
}

/// The longest time `each_block` held TABLE_LOCK, in counter ticks (the benchmark and the probes).
#[cfg(any(feature = "thread-probe", feature = "rtbench"))]
static WALK_HOLD_MAX: AtomicU64 = AtomicU64::new(0);

#[cfg(any(feature = "thread-probe", feature = "rtbench"))]
struct WalkTimer(u64);

#[cfg(any(feature = "thread-probe", feature = "rtbench"))]
impl Drop for WalkTimer {
    fn drop(&mut self) {
        WALK_HOLD_MAX.fetch_max(rt::time::now().saturating_sub(self.0), Ordering::Relaxed);
    }
}

/// The longest hold of TABLE_LOCK by one walk of `each_block` since the last call, in counter
/// ticks; the maximum starts again. 0 in a build without the probes.
pub fn probe_walk_hold() -> u64 {
    #[cfg(any(feature = "thread-probe", feature = "rtbench"))]
    return WALK_HOLD_MAX.swap(0, Ordering::Relaxed);
    #[cfg(not(any(feature = "thread-probe", feature = "rtbench")))]
    0
}

/// Runs `f` on the block of every live thread.
pub fn each_block(mut f: impl FnMut(&Block)) {
    let _guard = TABLE_LOCK.lock();
    #[cfg(any(feature = "thread-probe", feature = "rtbench"))]
    let _walk = WalkTimer(rt::time::now());
    for place in &TABLE {
        if place.state.flags() & LIVE != 0 {
            // SAFETY: as in `target`.
            f(unsafe { &*(place.block.load(Ordering::Relaxed) as *const Block) });
        }
    }
}

/// Runs `f` on the place, native handle and block of every live thread,
/// under the lock of the table, so that no block is freed meanwhile.
pub fn each_live(mut f: impl FnMut(usize, u64, &Block)) {
    let _guard = TABLE_LOCK.lock();
    for (index, place) in TABLE.iter().enumerate() {
        if place.state.flags() & LIVE != 0 {
            let native = place.native.load(Ordering::Relaxed);
            // SAFETY: as in `target`.
            f(index, native, unsafe {
                &*(place.block.load(Ordering::Relaxed) as *const Block)
            });
        }
    }
}

/// How many places hold a thread of the program, for the probes and their measurements: the
/// routing thread of the library is none of them (`routers`).
pub fn occupied() -> usize {
    TABLE
        .iter()
        .enumerate()
        .filter(|(index, place)| place.state.flags() != FREE && !is_router(*index as u64 + 1))
        .count()
}

/// How many places the routing thread holds, 0 or 1.
pub fn routers() -> usize {
    router::count()
}

/// The places that hold a thread: index, flags and the kernel state of
/// the thread (a number), for a probe's report.
pub fn occupied_report(out: &mut [[u64; 3]]) -> usize {
    let mut n = 0;
    for (index, place) in TABLE.iter().enumerate() {
        let flags = place.state.flags();
        if flags != FREE && n < out.len() {
            let native = place.native.load(Ordering::Relaxed);
            let kernel = if native == 0 {
                99
            } else {
                sys::thread_info(&borrowed::<Thread>(native)).map_or(98, |i| match i.state {
                    ThreadState::Ended => 1,
                    ThreadState::Ready => 2,
                    ThreadState::Running => 3,
                    _ => 4,
                })
            };
            out[n] = [index as u64, flags, kernel];
            n += 1;
        }
    }
    n
}

/// What a pass of `collect` left: `deferred` when an owner's recovery waits
/// for a detach, `pinned` when a place was passed over because a sender
/// pins it (the next pass frees it).
struct Collected {
    deferred: bool,
    pinned: bool,
}

/// Frees what the threads that ended and were released held: their TCB,
/// stack and handles; drains the exit channel. Whether an owner's recovery
/// is still deferred.
pub fn collect() -> bool {
    collect_pass().deferred
}

fn collect_pass() -> Collected {
    let mut deferred = false;
    let mut pinned_any = false;
    let exits = EXITS.load(Ordering::Acquire);
    if exits != 0 {
        let channel = borrowed::<Channel>(exits);
        while sys::try_receive(&channel).is_ok() {}
    }
    // Owner recovery precedes relibc release and stack/TCB reclamation.
    for (index, place) in TABLE.iter().enumerate() {
        if let Some(owner) = place.state.token(index) {
            deferred |= detach_ended_open_owner(owner) == OwnerStatus::Detaching;
        }
    }
    help_open_recovery();
    for (index, place) in TABLE.iter().enumerate().skip(1) {
        if place.stack.load(Ordering::Acquire) == 1 {
            let _guard = TABLE_LOCK.lock();
            #[cfg(feature = "thread-probe")]
            let _held = HoldTimer::new();
            pinned_any |= native::collect_row(index, place) == native::Row::Pinned;
            continue;
        }
        if place.state.flags() != LIVE | EXITED | RELEASED | DETACHED {
            continue;
        }
        let Some(taken) = claim_ended(index, place, &mut pinned_any) else {
            continue;
        };
        for raw in taken.handles {
            close_raw(raw);
        }
        unmap(taken.stack, taken.stack_len);
        // SAFETY: relibc released the ended thread; no reader uses its TCB.
        unsafe { core::ptr::write_bytes(taken.tcb as *mut u8, 0xA5, taken.tcb_len) };
        unmap(taken.tcb, taken.tcb_len);
        let _guard = TABLE_LOCK.lock();
        #[cfg(feature = "thread-probe")]
        let _held = HoldTimer::new();
        publish_free(place);
    }
    // A place that another pass is freeing now comes free soon: the wait of
    // `reserve` for the epoch covers it.
    pinned_any |= FREEING.load(Ordering::SeqCst) != 0;
    Collected {
        deferred,
        pinned: pinned_any,
    }
}

/// What an ended thread of relibc owned, taken out of its place by the
/// collector that claimed the place.
struct Taken {
    /// The caller stays in a critical section at the ceiling from the claim
    /// until `publish_free`, so that no handler jumps out of the window and a
    /// preempted collector does not hold up a creator of a higher level.
    _raised: posix_sync::Raised,
    handles: [u64; 4],
    stack: usize,
    stack_len: usize,
    tcb: usize,
    tcb_len: usize,
}

/// The claim of the collector on the place of an ended, released thread of
/// relibc, under TABLE_LOCK: the read of the word, `thread_info`, the claim
/// and the take of the place's fields, a few hundred ticks. The claimed
/// place is MAKING | DETACHED without LIVE: `each_live`, `each_block` and
/// `try_pin` do not read it and no other pass takes it, so that the caller
/// closes and unmaps what it took after the lock went (each is a call of the
/// kernel) and frees the place with `publish_free`, again under the lock.
fn claim_ended(index: usize, place: &Place, pinned_any: &mut bool) -> Option<Taken> {
    let _guard = TABLE_LOCK.lock();
    #[cfg(feature = "thread-probe")]
    let _held = HoldTimer::new();
    if place.state.flags() != LIVE | EXITED | RELEASED | DETACHED {
        return None;
    }
    let native = place.native.load(Ordering::Relaxed);
    let ended = sys::thread_info(&borrowed::<Thread>(native))
        .is_ok_and(|info| info.state == ThreadState::Ended);
    if !ended {
        return None;
    }
    // A sender that pinned the place keeps it until its release.
    match place.state.claim_collect_unpinned(|| pinned(index)) {
        Claim::Taken => {}
        Claim::Unready => return None,
        Claim::Pinned => {
            *pinned_any = true;
            return None;
        }
    }
    FREEING.fetch_or(1 << index, Ordering::SeqCst);
    // SAFETY: the TCB is mapped until the caller's unmap.
    let block = unsafe { &*(place.block.load(Ordering::Relaxed) as *const Block) };
    Some(Taken {
        _raised: posix_sync::raise_section(),
        handles: [
            block.timer.swap(0, Ordering::Relaxed),
            block.channel.swap(0, Ordering::Relaxed),
            block.thread.swap(0, Ordering::Relaxed),
            native,
        ],
        stack: place.stack.swap(0, Ordering::Relaxed),
        stack_len: place.stack_len.swap(0, Ordering::Relaxed),
        tcb: place.tcb.swap(0, Ordering::Relaxed),
        tcb_len: place.tcb_len.swap(0, Ordering::Relaxed),
    })
}

/// Whether some place holds a thread relibc released (joined, or detached):
/// its end, which the exit channel tells, frees the place.
fn future_exit() -> bool {
    let _guard = TABLE_LOCK.lock();
    TABLE.iter().enumerate().skip(1).any(|(index, place)| {
        let state = place.state.load();
        if index as u64 + 1 == current()
            || state & (LIVE | RELEASED | EXITED | DETACHING) != LIVE | RELEASED | EXITED
        {
            return false;
        }
        let native = place.native.load(Ordering::Acquire);
        native != 0
            && sys::thread_info(&borrowed::<Thread>(native)).is_ok_and(|info| {
                matches!(info.state, ThreadState::Ready | ThreadState::Running)
                    && place.state.load() == state
            })
    })
}

fn exits() -> Result<u64, i32> {
    let known = EXITS.load(Ordering::Acquire);
    if known != 0 {
        return Ok(known);
    }
    let ceiling = crate::ceiling().map_err(|_| EIO)?;
    let channel = sys::channel_create_wait(ceiling).map_err(|_| EAGAIN)?;
    let raw = channel.raw().0;
    match EXITS.compare_exchange(0, raw, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => {
            core::mem::forget(channel);
            Ok(raw)
        }
        Err(other) => Ok(other),
    }
}

/// A free place, reserved (MAKING): after collecting, and waiting for an
/// exiting thread's end when all are taken; EAGAIN when none will come.
fn reserve() -> Result<usize, i32> {
    loop {
        let snapshot = FREE_EPOCH.load(Ordering::SeqCst);
        let Collected { deferred, pinned } = collect_pass();
        for (index, place) in TABLE.iter().enumerate().skip(1) {
            if place.state.reserve() {
                return Ok(index);
            }
        }
        // A pinned place frees itself on a later pass: the sender's section
        // ends soon, and its last release wakes this wait (a short deadline
        // backs it). `pthread_create` on a full table can wait for the end
        // of another thread's `pthread_kill` or `pthread_cancel` here.
        if !(pinned && !posix_sync::critical()) {
            if deferred || posix_sync::critical() || !future_exit() {
                return Err(EAGAIN);
            }
            // Recheck admission and exact deferred debt before registering an Exit wait.
            for (index, place) in TABLE.iter().enumerate().skip(1) {
                if place.state.reserve() {
                    return Ok(index);
                }
            }
            if TABLE
                .iter()
                .any(|place| place.state.flags() & DETACHING != 0)
                || posix_sync::critical()
                || !future_exit()
            {
                return Err(EAGAIN);
            }
        }
        let deadline = rt::time::ticks_to_ns(rt::time::now())
            .checked_add(1_000_000)
            .ok_or(EAGAIN)?;
        match posix_sync::futex_wait(
            &FREE_EPOCH,
            snapshot,
            posix_sync::CLOCK_MONOTONIC,
            Some(deadline),
        ) {
            Ok(_) | Err(EAGAIN) => {}
            Err(ETIMEDOUT) => {
                #[cfg(feature = "thread-probe")]
                TIMED_OUT_DEADLINE.fetch_max(deadline, Ordering::SeqCst);
            }
            Err(_) => return Err(EAGAIN),
        }
    }
}

/// Makes a thread that starts in `entry` on `stack` with argument
/// `argument`, its block `block` (zeroed, in the TCB relibc made, 32 bytes
/// in), with the caller's signal mask, level and files; returns its
/// number. The thread is made and stopped: `start` runs it, once relibc
/// has entered it in its own table (the creator needs nothing from the new
/// thread, so no level of the new thread can delay it).
///
/// # Safety
/// `block` is the block of a TCB relibc mapped for the new thread alone;
/// `stack` is that thread's, set up for `entry`.
pub unsafe fn create(
    entry: extern "C" fn(u64) -> !,
    stack: usize,
    block: *mut Block,
) -> Result<u64, i32> {
    debug_assert!(!posix_sync::critical(), "a thread is made inside a section");
    let me = crate::threads::own_block();
    // relibc maps the ABI page, the TLS and the TCB page in one piece
    // (`Tcb::os_new`) and gives it to the platform: the layer frees it
    // after the thread's end, or now if no thread comes of it.
    // SAFETY: relibc wrote the generic part of the TCB, 32 bytes before
    // the block.
    let (tcb, tcb_len) = unsafe {
        let generic = block
            .cast::<u8>()
            .sub(posix_thread::BLOCK_OFFSET)
            .cast::<posix_thread::GenericTcb>();
        let (end, tls, page) = (
            (*generic).tls_end as usize,
            (*generic).tls_len,
            (*generic).tcb_len,
        );
        (end - tls - PAGE, PAGE + tls + page)
    };
    // The thread's scheduling: its creator's, or what the attribute object
    // of pthread_create gave (EINVAL for a policy or priority out of range).
    let (sched_word, base, policy) = match crate::sched::for_new_thread(me) {
        Ok(taken) => taken,
        Err(errno) => {
            unmap(tcb, tcb_len);
            return Err(errno);
        }
    };
    let reserved = exits().and_then(|exits| reserve().map(|index| (exits, index)));
    let Ok((exits, index)) = reserved else {
        unmap(tcb, tcb_len);
        return Err(EAGAIN);
    };
    let place = &TABLE[index];
    let id = index as u64 + 1;
    let undo = |native: u64, channel: u64, timer: u64, own: u64| {
        undo_place(index, (tcb, tcb_len), [native, channel, timer, own]);
    };
    let ceiling = match crate::ceiling() {
        Ok(ceiling) => ceiling,
        Err(_) => {
            undo(0, 0, 0, 0);
            return Err(EIO);
        }
    };
    // The routing thread of the library (router.rs) stands at the ceiling.
    let router = router::being_made_by(me.thread_id);
    let router_level = if cfg!(feature = "break-router-low") {
        // The level of the ordinary programs.
        2
    } else {
        ceiling
    };
    let (sched_word, base, policy) = match router {
        Some(_) => (
            crate::sched::pack(crate::sched::SCHED_FIFO, 32),
            router_level,
            // The kernel gives no FIFO thread at the ceiling of a user.
            if router_level <= levels::ORDINARY {
                rt::abi::Policy::RoundRobin
            } else {
                rt::abi::Policy::Fifo
            },
        ),
        None => (sched_word, base, policy),
    };
    let policy_raw = policy as u64;
    // Its channel takes the wakes of its waits and its timer their
    // deadlines (posix-sync); made at its level.
    let Ok(channel) = sys::channel_create_wait(base) else {
        undo(0, 0, 0, 0);
        return Err(EAGAIN);
    };
    let Ok(timer) = sys::timer_create(&channel, base) else {
        undo(0, channel.into_raw().0, 0, 0);
        return Err(EAGAIN);
    };
    // From here the process has more than one thread: the raising locks of the layer lift their
    // holders (a section of this thread that stands is lifted now), before the new thread runs.
    posix_sync::second_thread();
    // A stack of real time takes no fault.
    if router.is_some() && crate::mmap::commit_stack(stack - 1).is_err() {
        undo(0, channel.into_raw().0, timer.into_raw().0, 0);
        return Err(EAGAIN);
    }
    // By turns over the CPUs of the process's mask; a thread of real time
    // stays with its creator.
    let cpu =
        router.unwrap_or_else(|| crate::cpus::new_thread_cpu(crate::sched::real_time(sched_word)));
    // SAFETY: the caller's promise: the stack and entry are the thread's.
    let made = unsafe {
        sys::thread_create_on(
            allocation::process(),
            entry,
            stack,
            id,
            base,
            policy,
            BUFFERS + index * PAGE,
            Some((&borrowed::<Channel>(exits), ceiling)),
            cpu,
        )
    };
    let Ok(native) = made else {
        undo(0, channel.into_raw().0, timer.into_raw().0, 0);
        return Err(EAGAIN);
    };
    let Ok(own) = sys::handle_duplicate(&native, Rights::MANAGE) else {
        undo(
            native.into_raw().0,
            channel.into_raw().0,
            timer.into_raw().0,
            0,
        );
        return Err(EAGAIN);
    };
    // SAFETY: the caller's promise; the thread does not run yet.
    unsafe {
        let block = &mut *block;
        let mask = match router {
            Some(_) => router::BLOCKED,
            None => me.mask.load(Ordering::SeqCst),
        };
        block.mask.store(mask, Ordering::Relaxed);
        block.base_level.store(u32::from(base), Ordering::Relaxed);
        block.timer_level.store(u32::from(base), Ordering::Relaxed);
        block.thread.store(own.into_raw().0, Ordering::Relaxed);
        block.timer.store(timer.into_raw().0, Ordering::Relaxed);
        block.channel.store(channel.into_raw().0, Ordering::Relaxed);
        block.thread_id = id;
        block.policy.store(policy_raw, Ordering::Relaxed);
        block.sched.store(sched_word, Ordering::Relaxed);
        block.cancel_point.store(0, Ordering::Relaxed);
    }
    place.tcb.store(tcb, Ordering::Relaxed);
    place.tcb_len.store(tcb_len, Ordering::Relaxed);
    place.block.store(block as usize, Ordering::Relaxed);
    place.native.store(native.raw().0, Ordering::Relaxed);
    place.stack.store(0, Ordering::Relaxed);
    place.stack_len.store(0, Ordering::Relaxed);
    place.floating.store(floating(), Ordering::Relaxed);
    STACK_AT[index].store(stack, Ordering::Relaxed);
    crate::signals::reset_taken_before_live(id);
    crate::inflight::reset_place(id);
    router::made_on(index, cpu);
    place.state.set_flags(LIVE);
    // The routing thread is none of the program's threads.
    match router {
        Some(_) => router::made(id),
        None => {
            crate::process::page()
                .threads
                .fetch_or(1 << index, Ordering::AcqRel);
        }
    }
    STOPPED.mark(index);
    // The handle stays in the place: `start` borrows it, the rollback and
    // the collector close it.
    core::mem::forget(native);
    if router.is_none() {
        router::ensure_router();
    }
    Ok(id)
}

/// Gives back what a place of a thread that never ran holds: its handles,
/// its TCB, then the place itself.
fn undo_place(index: usize, (tcb, tcb_len): (usize, usize), handles: [u64; 4]) {
    let place = &TABLE[index];
    if let Some(owner) = place.state.token(index) {
        // This exact reserved target has never executed user code. START_WINDOW
        // executes in the creator and must not start the target independently.
        place.state.begin_detach(owner);
        assert!(
            place.state.finish_detach(owner) || place.state.status(owner) == OwnerStatus::Detached
        );
    }
    let [native, channel, timer, own] = handles;
    close_raw(timer);
    close_raw(channel);
    close_raw(own);
    close_raw(native);
    unmap(tcb, tcb_len);
    let _guard = TABLE_LOCK.lock();
    publish_free(place);
}

/// Runs the thread `id`, made stopped by `create`, once its creator is done
/// with its part (relibc has written the thread's number into its own
/// block, entered it in its table of threads and marked it registered). A
/// refused start rolls the place back as `create` did before the split: the
/// place leaves the table, the pins drain, the handles and the TCB go, and
/// the caller (relibc) takes the thread out of its table again. EINVAL for a
/// number that `create` did not just give.
pub fn start(id: u64) -> Result<(), i32> {
    let index = (id as usize).wrapping_sub(1);
    if index == 0 || index >= PLACES || !STOPPED.claim(index) {
        return Err(EINVAL);
    }
    let place = &TABLE[index];
    let native = place.native.load(Ordering::Relaxed);
    let hook = START_WINDOW.swap(0, Ordering::AcqRel);
    if hook != 0 {
        // SAFETY: only probe_start_window stores a C function with this signature.
        let hook = unsafe { core::mem::transmute::<usize, extern "C" fn(u64)>(hook) };
        let creator = current();
        hook(id);
        assert_eq!(current(), creator, "start hook preserves creator identity");
        assert!(
            sys::thread_info(&borrowed::<Thread>(native))
                .is_ok_and(|info| info.state == ThreadState::Stopped),
            "start hook leaves the target never started"
        );
    }
    if start_fails() || sys::thread_start(&borrowed::<Thread>(native)).is_err() {
        // A hook must not independently start this target. An unproved state
        // ends the process before relibc can reclaim a potentially live TCB.
        if !sys::thread_info(&borrowed::<Thread>(native))
            .is_ok_and(|info| info.state == ThreadState::Stopped)
        {
            sys::process_exit(127);
        }
        // SAFETY: the block is the new thread's, which never ran.
        let block = unsafe { &*(place.block.load(Ordering::Relaxed) as *const Block) };
        // The place was LIVE: a sender may have pinned it and a walk of the
        // table may be reading its block. The rollback goes under the lock
        // (a walk in progress ends first, none starts after it sees LIVE),
        // then the pins drain, as the collector does, before the TCB goes.
        {
            let _guard = TABLE_LOCK.lock();
            place.state.rollback();
        }
        crate::process::page()
            .threads
            .fetch_and(!(1 << index), Ordering::AcqRel);
        wait_unpinned(index);
        router::refused(id);
        undo_place(
            index,
            (
                place.tcb.load(Ordering::Relaxed),
                place.tcb_len.load(Ordering::Relaxed),
            ),
            [
                native,
                block.channel.swap(0, Ordering::Relaxed),
                block.timer.swap(0, Ordering::Relaxed),
                block.thread.swap(0, Ordering::Relaxed),
            ],
        );
        return Err(EAGAIN);
    }
    // The break: the creator waits for the new thread to set itself up, as
    // `pthread_create` did before the creator entered the thread itself.
    #[cfg(feature = "break-create-waits-child")]
    {
        while CHILD_UP[index].load(Ordering::SeqCst) == 0 {
            let _ = posix_sync::futex_wait(&CHILD_UP[index], 0, posix_sync::CLOCK_MONOTONIC, None);
        }
        CHILD_UP[index].store(0, Ordering::SeqCst);
    }
    Ok(())
}

/// Waits until no sender holds place `index` pinned: the last release wakes
/// this wait through `FREE_EPOCH`, a short deadline backs it. The wait is
/// bounded by one section of a sender (`with_target` runs in a critical
/// section that no handler leaves); it belongs to the failure path of
/// `pthread_create`, which is no path of a real-time thread.
fn wait_unpinned(index: usize) {
    loop {
        let snapshot = FREE_EPOCH.load(Ordering::SeqCst);
        if !pinned(index) {
            return;
        }
        let Some(deadline) = rt::time::ticks_to_ns(rt::time::now()).checked_add(1_000_000) else {
            return;
        };
        let _ = posix_sync::futex_wait(
            &FREE_EPOCH,
            snapshot,
            posix_sync::CLOCK_MONOTONIC,
            Some(deadline),
        );
    }
}

#[cfg(feature = "thread-probe")]
static FAIL_START: AtomicUsize = AtomicUsize::new(0);

/// Probes: the next `pthread_create` that reaches the start of its thread
/// finds the start refused.
#[cfg(feature = "thread-probe")]
pub fn probe_fail_start() {
    FAIL_START.store(1, Ordering::Release);
}

#[cfg(feature = "thread-probe")]
fn start_fails() -> bool {
    FAIL_START.swap(0, Ordering::AcqRel) != 0
}

#[cfg(not(feature = "thread-probe"))]
fn start_fails() -> bool {
    false
}

static START_WINDOW: AtomicUsize = AtomicUsize::new(0);
pub fn probe_start_window(hook: Option<extern "C" fn(u64)>) {
    START_WINDOW.store(hook.map_or(0, |f| f as usize), Ordering::Release);
}

/// The new thread's part of its start, once relibc installed its TCB: its
/// entry of signals.
pub fn started() -> Result<(), i32> {
    let id = crate::threads::own_block().thread_id;
    if let Some(place) = (id as usize).checked_sub(1).and_then(|i| TABLE.get(i)) {
        set_floating(place.floating.load(Ordering::Relaxed));
    }
    let attached = crate::signals::attach();
    #[cfg(feature = "thread-probe")]
    {
        let hook = STARTED_HOOK.load(Ordering::Acquire);
        if hook != 0 {
            // SAFETY: only probe_started_hook stores a C function with this signature.
            unsafe { core::mem::transmute::<usize, extern "C" fn()>(hook)() };
        }
    }
    #[cfg(feature = "break-create-waits-child")]
    if let Some(ack) = (id as usize).checked_sub(1).and_then(|i| CHILD_UP.get(i)) {
        ack.store(1, Ordering::SeqCst);
        posix_sync::futex_wake(ack, 1);
    }
    attached
}

/// Probes: a function that runs in each new thread once its TCB is set up,
/// before its start routine (0: none).
#[cfg(feature = "thread-probe")]
static STARTED_HOOK: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "thread-probe")]
pub fn probe_started_hook(hook: Option<extern "C" fn()>) {
    STARTED_HOOK.store(hook.map_or(0, |f| f as usize), Ordering::Release);
}

/// The break `break-create-waits-child`: set by a new thread when it is set up.
#[cfg(feature = "break-create-waits-child")]
static CHILD_UP: [AtomicU32; PLACES] = [const { AtomicU32::new(0) }; PLACES];

/// The calling thread's floating-point environment: FPCR, FPSR above.
fn floating() -> u64 {
    let (control, status): (u64, u64);
    // SAFETY: reading the floating-point control and status registers.
    unsafe {
        core::arch::asm!(
            "mrs {c}, fpcr",
            "mrs {s}, fpsr",
            c = out(reg) control,
            s = out(reg) status,
            options(nomem, nostack, preserves_flags)
        );
    }
    (control & 0xffff_ffff) | (status << 32)
}

/// Sets the calling thread's floating-point environment from `floating`.
fn set_floating(environment: u64) {
    // SAFETY: writing the floating-point control and status registers;
    // the values are another thread's, so valid.
    unsafe {
        core::arch::asm!(
            "msr fpcr, {c}",
            "msr fpsr, {s}",
            c = in(reg) environment & 0xffff_ffff,
            s = in(reg) environment >> 32,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// The calling thread leaves: every signal masked, cancellation disabled,
/// so no handler runs past its destructors. Its place in the routing of the
/// process's signals goes in this order (spec 2, 3.3):
/// 1. every signal of the thread blocked;
/// 2. the process signals it took go back to the page;
/// 3. under TABLE_LOCK the thread marks itself as leaving (EXITING) and
///    learns whether it was the router and whether any thread remains;
/// 4. a router takes ROUTER_LOCK, chooses its successor under TABLE_LOCK
///    and tells the process service (Router) outside TABLE_LOCK;
/// 5. the thread ends (ThreadExit), or the process does with the last one.
pub fn leaving() {
    let block = crate::threads::own_block();
    // Native deferral survives libc retval publication/release until ThreadExit.
    // Managed exit preserves its existing interruptible cleanup path.
    if !exit_intent::hold_native(
        native::is_resident(block),
        rt::upcall::defer_entries,
        || {
            let own = current();
            if let Some(place) = usize::try_from(own)
                .ok()
                .and_then(|id| id.checked_sub(1))
                .and_then(|index| TABLE.get(index))
            {
                place.state.add_flags(EXITED);
            }
        },
    ) {
        sys::process_exit(127);
    }
    #[cfg(feature = "leaving-hook")]
    probe_window(&LEAVING_PROBE);
    block_signals(block);
    // This path hands the role over itself: the exit hook has nothing left to do. A handler
    // that ended the thread before the signals were blocked found the hook in place.
    rt::upcall::set_exit_hook(None);
    #[cfg(feature = "thread-probe")]
    crate::signals::probe_queue_native_primary_after_intent(block);
    let own = current();
    leave_task_list(own);
    detach_if_the_break_says(own);
    crate::signals::leaving();
    // The records of the calls a handler's `pthread_exit` left, before the opens are paid.
    crate::inflight::abandon_thread();
    end_own_opens(own);
    if !leave_table(own) {
        // No other thread lives: the process ends as exit(0) ends it
        // (POSIX: the last thread's pthread_exit), atexit handlers and
        // stdio included. The thread keeps its owner: they open and change files.
        end_process();
    }
    detach_own(own);
}

/// Thread `own`, the caller, pays the cancel of the opens it still holds: after
/// a handler ended it inside one.
fn end_own_opens(own: u64) {
    crate::close_record::pay_own();
    // A thread with no open in flight has nothing to pay and asks for no lock.
    if let Some(opens) = opens_of(own)
        && opens.load(Ordering::Relaxed) != 0
        && OPEN_DETACH.load(Ordering::Acquire) != 0
        && let Some(owner) = owner_token(own)
    {
        crate::open_driver::end_own(owner);
        opens.store(0, Ordering::Relaxed);
    }
}

/// The opens of each thread that have not returned, by its place. A thread ended
/// inside an open, or one that jumped out of it, leaves the count above zero. A
/// count too high costs the thread a look at the table at its end.
static OPENS_IN_FLIGHT: [AtomicUsize; PLACES] = [const { AtomicUsize::new(0) }; PLACES];

fn opens_of(id: u64) -> Option<&'static AtomicUsize> {
    OPENS_IN_FLIGHT.get(usize::try_from(id).ok()?.checked_sub(1)?)
}

/// One open of the calling thread, from before its record to its return.
pub(crate) struct OpenInFlight(Option<&'static AtomicUsize>);

impl OpenInFlight {
    pub(crate) fn enter() -> Self {
        let opens = opens_of(current());
        if let Some(opens) = opens {
            opens.fetch_add(1, Ordering::Relaxed);
        }
        Self(opens)
    }
}

impl Drop for OpenInFlight {
    fn drop(&mut self) {
        if let Some(opens) = self.0 {
            opens.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// The records of opens and changes of thread `own` lose their owner.
fn detach_own(own: u64) {
    if let Some(owner) = owner_token(own) {
        detach_open_owner(owner);
    }
}

/// The deliberate break `break-last-detaches-owner`: the last thread gives its owner up too, and
/// the handlers of `exit(0)` fail with EIO.
fn detach_if_the_break_says(own: u64) {
    if cfg!(feature = "break-last-detaches-owner") {
        detach_own(own);
    }
}

#[cfg(feature = "leaving-hook")]
static LEAVING_PROBE: AtomicUsize = AtomicUsize::new(0);
#[cfg(feature = "leaving-hook")]
static EXIT_HOOK_PROBE: AtomicUsize = AtomicUsize::new(0);

/// Probes: a function that runs once, in the next thread that leaves, before its signals are
/// blocked.
#[cfg(feature = "leaving-hook")]
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_probe_leaving_hook(hook: extern "C" fn()) {
    LEAVING_PROBE.store(hook as usize, Ordering::SeqCst);
}

/// Probes: the same for the next exit hook of a thread, before it blocks the signals.
#[cfg(feature = "leaving-hook")]
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_probe_exit_hook(hook: extern "C" fn()) {
    EXIT_HOOK_PROBE.store(hook as usize, Ordering::SeqCst);
}

/// Probes: the records of opens that a thread still owns.
#[cfg(feature = "leaving-hook")]
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_probe_owned_opens() -> usize {
    crate::shared::with_files(|files| {
        Ok(files
            .open_tokens()
            .filter(|&token| {
                files
                    .open_snapshot(token)
                    .is_ok_and(|snapshot| snapshot.owner.is_some())
            })
            .count())
    })
    .unwrap_or(usize::MAX)
}

#[cfg(feature = "leaving-hook")]
fn probe_window(site: &AtomicUsize) {
    let hook = site.swap(0, Ordering::SeqCst);
    if hook != 0 {
        // SAFETY: only the two probes above store a value, such a function.
        let hook: extern "C" fn() = unsafe { core::mem::transmute::<usize, extern "C" fn()>(hook) };
        hook();
    }
}

/// Thread `own` no longer counts among the live ones of /proc/<pid>/task.
fn leave_task_list(own: u64) {
    if let Some(index) = usize::try_from(own).ok().and_then(|id| id.checked_sub(1))
        && index < PLACES
    {
        crate::process::page()
            .threads
            .fetch_and(!(1 << index), Ordering::AcqRel);
    }
}

/// The end of the process by relibc's `exit(0)`.
fn end_process() -> ! {
    #[cfg(feature = "thread-probe")]
    EXIT_CALLS.fetch_add(1, Ordering::SeqCst);
    // SAFETY: relibc's exit, with its atexit handlers and stdio.
    unsafe { exit(0) }
}

/// Step 1 of the way out: every signal that can be blocked, and
/// cancellation disabled; EXITING is the thread's mark as leaving.
fn block_signals(block: &Block) {
    block.mask.store(
        posix_signals::VALID & !posix_signals::UNBLOCKABLE,
        Ordering::SeqCst,
    );
    block
        .flags
        .fetch_or(flag::EXITING | flag::CANCEL_DISABLED, Ordering::SeqCst);
}

/// Steps 3 and 4 for thread `own`, past step 2; false when no other thread
/// lives (the caller ends the process).
fn leave_table(own: u64) -> bool {
    #[cfg(feature = "thread-probe")]
    probe_before_table(own);
    let (was_router, others) = {
        let _table = TABLE_LOCK.lock();
        #[cfg(feature = "thread-probe")]
        let _held = TableHeld::new(own);
        // A leaving thread is LIVE until its place goes (the main thread's
        // never does); its block says EXITING from here on and no choice of
        // a router takes it.
        if let Some(block) = usize::try_from(own)
            .ok()
            .and_then(|id| id.checked_sub(1))
            .and_then(|index| TABLE.get(index))
            .and_then(|place| {
                // SAFETY: a LIVE place's block lives until the place goes,
                // and only `collect` frees a place, under this lock.
                unsafe { (place.block.load(Ordering::Acquire) as *const Block).as_ref() }
            })
        {
            block.flags.fetch_or(flag::EXITING, Ordering::SeqCst);
        }
        // The thread is out of the table of the living from here on. The
        // last one to take this lock finds no thread that still has to
        // leave and ends the process; of the last two leaving at once,
        // exactly one does.
        if let Some(bit) = usize::try_from(own)
            .ok()
            .and_then(|id| id.checked_sub(1))
            .filter(|&index| index < PLACES)
        {
            LEFT.fetch_or(1 << bit, Ordering::SeqCst);
        }
        (
            ROUTER.load(Ordering::Acquire) == own,
            successor(own).is_some() || leaving_pending(own),
        )
    };
    #[cfg(feature = "thread-probe")]
    probe_marked(own);
    if !others {
        return false;
    }
    if was_router {
        hand_over(own);
    }
    true
}

/// Places whose thread took its leave of the table (`leave_table`), under
/// TABLE_LOCK; a place is cleared when it is free again.
static LEFT: AtomicU64 = AtomicU64::new(0);

/// Whether a thread other than `own` is on its way out but has not left the
/// table yet: it decides whether it is the last. The caller holds TABLE_LOCK.
fn leaving_pending(own: u64) -> bool {
    let left = LEFT.load(Ordering::SeqCst);
    TABLE.iter().enumerate().any(|(index, place)| {
        index as u64 + 1 != own
            && !is_router(index as u64 + 1)
            && left & (1 << index) == 0
            && place.state.flags() & LIVE != 0
            // SAFETY: a LIVE place's block lives until the place goes, and
            // only `collect` frees a place, under TABLE_LOCK.
            && unsafe { (place.block.load(Ordering::Acquire) as *const Block).as_ref() }
                .is_some_and(|block| {
                    place.state.flags() & EXITED != 0
                        || block.flags.load(Ordering::SeqCst) & flag::EXITING != 0
                })
    })
}

/// The router `own` leaves: the next thread of the process routes its
/// signals. The handoffs of leaving routers go one at a time under
/// ROUTER_LOCK, each choosing its successor under it, so the last message
/// the service gets names a thread that does not leave. The service is
/// told outside TABLE_LOCK. The caller is the leaving thread itself.
fn hand_over(own: u64) {
    let _order = ROUTER_LOCK.lock();
    let copy = {
        let _table = TABLE_LOCK.lock();
        #[cfg(feature = "thread-probe")]
        let _held = TableHeld::new(own);
        // Only a router passes the role on; this one still is, since the
        // role leaves a thread only through this function.
        if ROUTER.load(Ordering::Acquire) != own {
            return;
        }
        let Some(index) = successor(own) else {
            return;
        };
        // The copy comes first: when it fails (the quota of the handle
        // table) the role stays where the service has it, and the signals
        // of the process wait on the page for the next `route` of any
        // thread.
        let native = borrowed::<Thread>(TABLE[index].native.load(Ordering::Acquire));
        match crate::process::router_copy(&native) {
            Ok(copy) => {
                ROUTER.store(index as u64 + 1, Ordering::Release);
                copy
            }
            Err(_) => {
                #[cfg(feature = "thread-probe")]
                rt::println!("router handoff failed: no copy of the successor");
                return;
            }
        }
    };
    #[cfg(feature = "thread-probe")]
    probe_in_handover(own);
    // The calling thread is the one that leaves: no entry has anything
    // to deliver to it. A request of its entry (the service asks for it
    // when a signal comes) would interrupt this exchange, also under a
    // deferral of entries, and the handoff would be lost; the mask of
    // the kernel keeps the exchange whole.
    let _ = rt::upcall::mask();
    let sent = crate::process::send_router(copy);
    #[cfg(feature = "thread-probe")]
    if sent.is_err() {
        rt::println!("router handoff failed: the service did not take the router");
    }
    let _ = sent;
}

/// The thread that takes the routing of the process's signals once `own`
/// leaves, as the index of its place: a thread of the layer (the main thread
/// or a pthread) of the highest base level, the first in the table among
/// equals; a native thread of a program only when no thread of the layer
/// lives. A thread whose entry is not bound yet comes after all that have
/// one. A thread that marked itself as leaving is no choice. The caller
/// holds TABLE_LOCK; the choice reads at most 64 places and calls no
/// kernel.
fn successor(own: u64) -> Option<usize> {
    let mut best: Option<(usize, (bool, bool, u32))> = None;
    for (index, place) in TABLE.iter().enumerate() {
        let id = index as u64 + 1;
        if id == own || is_router(id) || place.state.flags() & (LIVE | EXITED) != LIVE {
            continue;
        }
        // SAFETY: a LIVE place's block lives until the place goes, and only
        // `collect` frees a place, under TABLE_LOCK, after EXITED.
        let Some(block) =
            (unsafe { (place.block.load(Ordering::Acquire) as *const Block).as_ref() })
        else {
            continue;
        };
        if block.flags.load(Ordering::SeqCst) & flag::EXITING != 0 {
            continue;
        }
        // A thread whose entry is not bound yet cannot take the request of
        // the service; it comes last, and takes the page when it binds.
        let key = (
            block.flags.load(Ordering::SeqCst) & flag::SIGNALS_READY == 0,
            place.stack.load(Ordering::Acquire) == 1,
            u32::MAX - block.base_level.load(Ordering::Relaxed),
        );
        if best.is_none_or(|(_, kept)| key < kept) {
            best = Some((index, key));
        }
    }
    best.map(|(index, _)| index)
}

/// The exit hook of a thread of the process (`rt::upcall::set_exit_hook`), run by
/// `rt::sys::thread_exit` before its call: the way out of `leaving`, steps
/// 1 to 4, for a thread that ends without pthread_exit. Cleanup handlers and key
/// destructors do not run and a joiner gets no value. When no other thread
/// lives the process ends as `exit(0)` ends it (atexit handlers, stdio).
/// The hook stays set until the signals are blocked, here and in `leaving`: a handler that ends
/// the thread before that runs this whole way and never returns. It is removed right after, so
/// the end of a thread that went through either runs nothing here, before its place, stack or
/// TCB can go to another thread.
pub(crate) fn exit_hook() {
    crate::tls::with_process(|| {
        let block = crate::threads::own_block();
        let own = block.thread_id;
        if own == 0 || block.flags.load(Ordering::SeqCst) & flag::EXITING != 0 {
            return;
        }
        #[cfg(feature = "leaving-hook")]
        probe_window(&EXIT_HOOK_PROBE);
        block_signals(block);
        rt::upcall::set_exit_hook(None);
        // A handler that ends the thread inside a call on /data leaves its cell and lease to be
        // given up here. Of epoll only what is kept between two calls ends: in the middle of a
        // wait the state is BUSY and this call leaves it.
        crate::data::abandon_thread();
        crate::epoll::thread_ended(own);
        leave_task_list(own);
        detach_if_the_break_says(own);
        crate::signals::leaving();
        end_own_opens(own);
        if !leave_table(own) {
            // The last thread of the process ends it as `exit(0)` does
            // (POSIX: the last thread's pthread_exit), atexit handlers and
            // stdio included.
            end_process();
        }
        // A handler that ends the thread inside an open leaves its record: it loses its owner
        // here and waits for the next `collect`, which pays its cancel and frees the place.
        detach_own(own);
    });
}

/// The number of the thread that routes the process's signals: the main
/// thread first (`leave_table`).
static ROUTER: AtomicU64 = AtomicU64::new(1);

/// Orders the handoffs of the router role (`hand_over`). It lifts no
/// holder: a leaving thread holds it across one exchange with the process
/// service, and the holders of the table never wait for it.
static ROUTER_LOCK: posix_sync::LayerLock = posix_sync::LayerLock::new();

/// The number of the thread that holds TABLE_LOCK on its way out, for the
/// probes: the process service is never asked under the lock.
#[cfg(feature = "thread-probe")]
static TABLE_HELD: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "thread-probe")]
struct TableHeld;

#[cfg(feature = "thread-probe")]
impl TableHeld {
    fn new(own: u64) -> Self {
        TABLE_HELD.store(own, Ordering::SeqCst);
        TableHeld
    }
}

#[cfg(feature = "thread-probe")]
impl Drop for TableHeld {
    fn drop(&mut self) {
        TABLE_HELD.store(0, Ordering::SeqCst);
    }
}

/// Whether the calling thread is on its way out and holds TABLE_LOCK.
#[cfg(feature = "thread-probe")]
pub(crate) fn probe_table_held_by_caller() -> bool {
    let held = TABLE_HELD.load(Ordering::SeqCst);
    held != 0 && held == current()
}

/// How many threads went on to relibc's exit, for the probes: one.
#[cfg(feature = "thread-probe")]
static EXIT_CALLS: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "thread-probe")]
pub fn probe_exit_calls() -> usize {
    EXIT_CALLS.load(Ordering::SeqCst)
}

/// Hooks of the probes inside the way out: before the thread takes the
/// table (every thread), and in the handoff between the choice of the
/// successor and the message to the service.
#[cfg(feature = "thread-probe")]
static PROBE_BEFORE_TABLE: AtomicUsize = AtomicUsize::new(0);
#[cfg(feature = "thread-probe")]
static PROBE_IN_HANDOVER: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "thread-probe")]
pub fn probe_before_table_hook(hook: Option<fn(u64)>) {
    PROBE_BEFORE_TABLE.store(hook.map_or(0, |f| f as usize), Ordering::Release);
}

#[cfg(feature = "thread-probe")]
pub fn probe_in_handover_hook(hook: Option<fn(u64)>) {
    PROBE_IN_HANDOVER.store(hook.map_or(0, |f| f as usize), Ordering::Release);
}

#[cfg(feature = "thread-probe")]
fn run_probe_hook(word: &AtomicUsize, own: u64) {
    let hook = word.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: only the setters above store a `fn(u64)`.
        let hook: fn(u64) = unsafe { core::mem::transmute(hook) };
        hook(own);
    }
}

#[cfg(feature = "thread-probe")]
fn probe_before_table(own: u64) {
    run_probe_hook(&PROBE_BEFORE_TABLE, own);
}

#[cfg(feature = "thread-probe")]
fn probe_in_handover(own: u64) {
    run_probe_hook(&PROBE_IN_HANDOVER, own);
}

/// A hook that runs in `leaving` once the thread marked itself as leaving,
/// before it passes the role on: the guest probes hold a thread there.
#[cfg(feature = "thread-probe")]
static PROBE_MARKED: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "thread-probe")]
pub fn probe_marked_hook(hook: Option<fn(u64)>) {
    PROBE_MARKED.store(hook.map_or(0, |f| f as usize), Ordering::Release);
}

#[cfg(feature = "thread-probe")]
fn probe_marked(own: u64) {
    let hook = PROBE_MARKED.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: only `probe_marked_hook` stores a `fn(u64)`.
        let hook: fn(u64) = unsafe { core::mem::transmute(hook) };
        hook(own);
    }
}

unsafe extern "C" {
    /// relibc's exit.
    fn exit(status: core::ffi::c_int) -> !;
}

/// relibc gave thread `id` up.
pub fn release(id: u64) {
    if let Some(place) = usize::try_from(id)
        .ok()
        .and_then(|id| id.checked_sub(1))
        .filter(|&index| index != 0)
        .and_then(|index| TABLE.get(index))
    {
        place.state.add_flags(RELEASED);
    }
}

/// Ends the calling thread; its stack, `stack` and `length` bytes as relibc
/// mapped it, goes with its TCB after its end.
pub fn exit_thread(stack: usize, length: usize) -> ! {
    // A call of parts on `/data` that a handler's `pthread_exit` leaves gives its cell and lease up.
    crate::data::abandon_thread();
    let id = current();
    crate::epoll::thread_ended(id);
    if let Some(place) = usize::try_from(id)
        .ok()
        .and_then(|id| id.checked_sub(1))
        .filter(|&index| index != 0)
        .and_then(|index| TABLE.get(index))
    {
        if place.stack.load(Ordering::Acquire) != 1 {
            place.stack.store(stack, Ordering::Relaxed);
            place.stack_len.store(length, Ordering::Relaxed);
        }
        place.state.add_flags(EXITED);
    }
    collect();
    sys::thread_exit()
}

/// pthread_cancel of thread `id`: the request in its block; when its
/// cancellation is enabled, bit CANCEL in its channel (a wait by address or
/// a sleep returns to its point), and, inside a cancellation point of the
/// layer or with the asynchronous type, an entry and an interrupt of its IPC
/// wait. 0 or an error number.
pub fn cancel(id: u64) -> i32 {
    with_target(id, |block, native| {
        let flags = block.flags.fetch_or(flag::CANCEL_PENDING, Ordering::SeqCst);
        if flags & (flag::CANCEL_DISABLED | flag::EXITING) != 0 {
            return 0;
        }
        let channel = block.channel.load(Ordering::Relaxed);
        if channel != 0 {
            let _ = sys::notify(&borrowed::<Channel>(channel), posix_sync::bit::CANCEL);
        }
        let at_point = block.cancel_point.load(Ordering::SeqCst) != 0;
        let asynchronous =
            flags & flag::CANCEL_ASYNCHRONOUS != 0 && !cfg!(feature = "break-async-cancel");
        if at_point || asynchronous {
            if flags & flag::SIGNALS_READY != 0 {
                let _ = sys::thread_upcall_request(native);
            }
            let _ = sys::thread_interrupt(native);
        }
        0
    })
    .unwrap_or_else(|code| code)
}

/// What ends the calling thread for a request of cancellation, in the form
/// of relibc's pthread_exit(PTHREAD_CANCELED): the platform gives it at the
/// start of the process.
static CANCEL_EXIT: AtomicUsize = AtomicUsize::new(0);

pub fn configure_cancel(exit: fn() -> !) {
    CANCEL_EXIT.store(exit as usize, Ordering::Release);
}

/// Whether the calling thread has asynchronous cancellation enabled and a
/// request waits (XSH 2.9.5.1: such a thread may act on it at any time).
pub fn async_cancel_due() -> bool {
    let flags = crate::threads::own_block().flags.load(Ordering::SeqCst);
    flags
        & (flag::CANCEL_PENDING | flag::CANCEL_DISABLED | flag::CANCEL_ASYNCHRONOUS | flag::EXITING)
        == flag::CANCEL_PENDING | flag::CANCEL_ASYNCHRONOUS
}

/// Ends the calling thread as a cancelled one does (its cleanup handlers
/// run, its keys' destructors).
pub fn cancel_exit() -> ! {
    let exit = CANCEL_EXIT.load(Ordering::Acquire);
    assert!(exit != 0, "no exit for a cancelled thread");
    // SAFETY: only `configure_cancel` stores a value, a `fn() -> !`.
    let exit: fn() -> ! = unsafe { core::mem::transmute(exit) };
    exit()
}

/// Whether the calling thread's cancellation point acts now.
pub fn testcancel() -> bool {
    crate::threads::cancel::requested()
}

/// pthread_setcancelstate: whether cancellation is enabled; the old state.
/// A request waits for the next cancellation point.
pub fn set_cancel_enabled(enabled: bool) -> Result<bool, i32> {
    let block = crate::threads::own_block();
    if enabled && block.flags.load(Ordering::SeqCst) & flag::EXITING != 0 {
        return Err(EINVAL);
    }
    let old = if enabled {
        block
            .flags
            .fetch_and(!flag::CANCEL_DISABLED, Ordering::SeqCst)
    } else {
        block
            .flags
            .fetch_or(flag::CANCEL_DISABLED, Ordering::SeqCst)
    };
    Ok(old & flag::CANCEL_DISABLED == 0)
}

/// pthread_setcanceltype: whether the type is asynchronous; the old type.
/// The asynchronous type acts at cancellation points too until the
/// layer's asynchronous cancellation (5h), and an entry interrupts the
/// thread's IPC wait then even outside a point.
pub fn set_cancel_asynchronous(asynchronous: bool) -> bool {
    let block = crate::threads::own_block();
    let old = if asynchronous {
        block
            .flags
            .fetch_or(flag::CANCEL_ASYNCHRONOUS, Ordering::SeqCst)
    } else {
        block
            .flags
            .fetch_and(!flag::CANCEL_ASYNCHRONOUS, Ordering::SeqCst)
    };
    old & flag::CANCEL_ASYNCHRONOUS != 0
}

/// Observe the exact paid native lifetime after collect, before libc join releases it.
#[cfg(feature = "thread-probe")]
pub fn probe_native_retained(saved: &crate::signals::NativeStopSnapshot) -> bool {
    let _guard = TABLE_LOCK.lock();
    let index = (saved.owner & 63) as usize;
    let place = &TABLE[index];
    if place.state.token(index) != Some(saved.owner)
        || place.state.flags() != LIVE | EXITED | DETACHED
        || place.stack.load(Ordering::Acquire) != 1
        || place.native.load(Ordering::Acquire) != saved.native
        || place.tcb.load(Ordering::Acquire) != saved.page
        || place.tcb_len.load(Ordering::Acquire) != PAGE
        || place.block.load(Ordering::Acquire) != saved.block
        || saved.block < saved.page
        || saved
            .block
            .checked_add(core::mem::size_of::<Block>())
            .is_none_or(|end| end > saved.page + PAGE)
    {
        return false;
    }
    // SAFETY: the exact LIVE page and Block were checked under TABLE before dereference.
    let block = unsafe { &*(saved.block as *const Block) };
    block.thread_id == index as u64 + 1
        && block.thread.load(Ordering::Acquire) == saved.native
        && block.channel.load(Ordering::Acquire) == saved.channel
        && block.timer.load(Ordering::Acquire) == saved.timer
        && saved.native != 0
        && saved.channel != 0
        && saved.timer != 0
}

/// The selected generation is fully reclaimed after the real join/release.
#[cfg(feature = "thread-probe")]
pub fn probe_native_freed(owner: u64) -> bool {
    let _guard = TABLE_LOCK.lock();
    let place = &TABLE[(owner & 63) as usize];
    place.state.flags() == FREE
        && place.state.load() >> 6 == owner >> 6
        && place.native.load(Ordering::Acquire) == 0
        && place.tcb.load(Ordering::Acquire) == 0
        && place.block.load(Ordering::Acquire) == 0
        && place.stack.load(Ordering::Acquire) == 0
        && place.stack_len.load(Ordering::Acquire) == 0
        && place.floating.load(Ordering::Acquire) == 0
}
