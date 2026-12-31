// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The timers of programs (spec 10); arch::timer is the kernel's own. A
//! timer is a source of notifications on a channel (spec 6.5): it lies in
//! the pool of timers of the process that made it, which pays for it by the
//! page (spec 7.8), counts it toward abi::MAX_TIMERS and holds its shell
//! until the timer's place goes back. It is a source of the channel
//! (channel::Source): it holds the channel with a counted reference and one
//! of the channel's slots, and its own slot of the priority timer_create
//! gave, with the label of the handle it was made through. An armed timer
//! stands in the heap of its level, the priority of its slot, its node
//! inside the timer (kcore::timer::Levels): arming and cancelling take
//! O(log n) and allocate nothing, and the nearest deadline of the levels
//! whose firing is not queued, O(1), joins the end of a quantum in the
//! kernel's timer (sched::decide). The replenishment event of a time budget
//! (budget.rs) stands in the same heaps: a timer and a budget each embed an
//! `Entry`, the node of the heap, and the portion of a level fires an entry
//! of a budget as it fires one of a timer. The kernel's timer interrupt takes no
//! timer off: each level whose top expired queues its own item of the
//! cleanup queue at that level (`expire`), and the item's portion takes up
//! to FIRE_PORTION expired timers of the level, each posting bit 0 into its
//! slot at that level (`fire`, spec 7.7, 10). A timer lives while
//! references to it are left: its handles, the one `create` hands out, and
//! its slot's while the slot stands in the channel's queue. The last one
//! marks it dying and queues it (spec 7.7): a dying timer fires no more,
//! and its portion takes it off its heap and lets the channel and the
//! payer's shell go. The levels of timers belong to the CPU that arms them
//! (local.rs): they take no lock, and a post enters its own section under
//! OBJ.

use crate::arch::cpu::MAX_CPUS;
use crate::arch::timer as clock;
use crate::channel::{self, Channel, Owner, Source};
use crate::cleanup::{self, Item, Work};
use crate::local::local;
use crate::object::{Live, Object, Refs};
use crate::process::{self, Process};
use abi::{Error, MAX_SYSTEM_TIMERS};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use kcore::sync::Bounded;
pub(crate) use kcore::timer::LEVELS;
use kcore::timer::{Firing, HeapLink, HeapNode, Levels, deadline_of};

/// The entries a portion of a level's firing takes, the same in every image.
/// Each post under OBJ may wake a receiver whose budget puts an event into the
/// heap, which only the post itself finds out, so the portion is fixed
/// (#1325).
pub(crate) const FIRE_PORTION: usize = kcore::timer::FIRE_PORTION;

/// `Timer::cpu` of a timer that was never armed.
const NO_CPU: u8 = u8::MAX;

/// The bits of an expiry (spec 6.5): bit 0, once.
const TIMER_BITS: u64 = 1;

/// What stands in the heaps of the levels: the node, with the deadline in
/// ticks, and the kind of the object that embeds it, a timer or the budget
/// of a thread.
pub struct Entry {
    node: HeapLink<Entry>,
    budget: bool,
}

impl Entry {
    pub const fn new(budget: bool) -> Entry {
        Entry {
            node: HeapLink::new(),
            budget,
        }
    }

    /// Whether a budget embeds the entry.
    pub fn is_budget(&self) -> bool {
        self.budget
    }

    /// Whether the entry stands in a heap.
    pub fn is_linked(&self) -> bool {
        self.node.is_linked()
    }

    /// The deadline the entry was put in a heap for last.
    #[cfg(feature = "ktest")]
    pub fn deadline(&self) -> u64 {
        self.node.deadline()
    }
}

// SAFETY: the node is a field of the entry.
unsafe impl HeapNode for Entry {
    fn heap_link(this: NonNull<Entry>) -> NonNull<HeapLink<Entry>> {
        // SAFETY: `this` points at a live entry.
        unsafe { NonNull::new_unchecked(&raw mut (*this.as_ptr()).node) }
    }

    fn weight(this: NonNull<Entry>) -> usize {
        // SAFETY: as above; the kind is set at construction.
        if unsafe { this.as_ref() }.budget {
            kcore::timer::LIFT_WEIGHT
        } else {
            1
        }
    }
}

pub struct Timer {
    /// Its entry in the heap while it is armed, with the deadline in ticks.
    entry: Entry,
    /// Its source of notifications: the slot of its expiries, the label of
    /// the handle it was made through (spec 5.3) and the channel.
    source: Source,
    /// Its handles, the reference `create` hands out, and its slot's while
    /// the slot is queued: the references that keep it.
    refs: Refs,
    /// The process whose pool of timers holds it, and whose shell it
    /// holds.
    payer: NonNull<Process>,
    /// Its last reference went: it fires no more, and its portion takes it
    /// off the heap.
    dying: bool,
    /// The CPU whose heap the timer is armed in, from its first
    /// `timer_set` for good: NO_CPU before. Only that CPU sets, cancels and
    /// fires it, and takes its portion (SMP stage 4).
    cpu: u8,
    /// The level of the cleanup its last release started, for the CPU that
    /// owns it when another one let it go (`reap`).
    cause: u8,
    /// The next timer in the chain of the dying timers that wait for the
    /// CPU that owns them (`REAPED`), 0 for none; under OBJ.
    next_reaped: usize,
    /// Its place in the cleanup queue once nothing refers to it.
    cleanup: Item,
}

// SAFETY: timers are reached under the kernel's rules (spec 8.1): the OBJ
// section guards their state, interrupts are masked inside the kernel.
unsafe impl Send for Timer {}

/// The entry of `t`.
fn entry(t: NonNull<Timer>) -> NonNull<Entry> {
    // SAFETY: the caller holds a reference to the timer, or the heap does;
    // only the field's address is taken.
    unsafe { NonNull::new_unchecked(&raw mut (*t.as_ptr()).entry) }
}

/// The timer whose entry is `e`, which no budget embeds.
///
/// # Safety
/// `e` is the entry of a live timer.
unsafe fn timer_of(e: NonNull<Entry>) -> NonNull<Timer> {
    // SAFETY: the caller's promise; the entry is a field of the timer.
    unsafe {
        NonNull::new_unchecked(
            e.as_ptr()
                .byte_sub(core::mem::offset_of!(Timer, entry))
                .cast(),
        )
    }
}

/// Puts the entry `e` of a budget in the heap of level `to` for the counter
/// value `at`, or takes it out for None, wherever it stands now (in the heap
/// of level `from` while it is linked): O(log n), up to 13 steps, for the
/// budget of the thread of this CPU (budget.rs).
///
/// # Safety
/// `e` is the entry of a live budget of a thread of this CPU, in the heap of
/// `from` if it is linked.
pub unsafe fn rearm(e: NonNull<Entry>, from: u8, to: u8, at: Option<u64>) {
    let mut g = local().timers.lock();
    // SAFETY: the caller's promise.
    unsafe {
        if (*e.as_ptr()).node.is_linked() {
            g.levels.remove(from, e);
        }
        if let Some(at) = at {
            g.levels.insert(to, e, at);
        }
    }
}

/// The armed timers of the system by level, and the longest portion of
/// firings so far in ticks, for KSTATS.
pub(crate) struct Timers {
    levels: Levels<Entry>,
    longest_firing: u64,
}

impl Timers {
    pub(crate) const fn new() -> Timers {
        Timers {
            levels: Levels::new(),
            longest_firing: 0,
        }
    }
}

/// The item of the firings of `level` (1-63) in this CPU's cleanup queue
/// (`Local::firings`): queued from the interrupt that found the level's top
/// expired until its last portion settles it, while the level is pending
/// (kcore::timer::Levels::expired). Only `expire` and `fire` queue it, and
/// only while the level is not pending and from its own portion.
fn firing(level: u8) -> NonNull<Item> {
    let item = &local().firings[usize::from(level) - 1];
    // SAFETY: a field is never null, and `local::of` made the item.
    unsafe { NonNull::new_unchecked(item.get().cast()) }
}

/// Timers whose places have not gone back.
static LIVE: Live = Live::new();

/// Timers of the whole system whose places have not gone back, at most
/// abi::MAX_SYSTEM_TIMERS (spec 10): with them the heap of a level is at
/// most 13 deep, and arming or cancelling takes at most 13 steps. Read and
/// changed atomically (the count is atomic, see `kcore::sync::Bounded`).
static CREATED: Bounded = Bounded::new();

/// A place in the system's count of timers for a time budget, whose event
/// stands in the same heaps (budget.rs): false when the count is full.
pub fn take_place() -> bool {
    CREATED.take(MAX_SYSTEM_TIMERS)
}

/// Gives the place of a budget back.
pub fn give_place() {
    CREATED.give();
}

/// A timer of `payer`, the process of the thread that makes it, on `c`,
/// an open channel, whose slot has `priority` and `label`, as timer_create
/// checked them (spec 10): LIMIT_REACHED when the payer has
/// abi::MAX_TIMERS, then when the system holds abi::MAX_SYSTEM_TIMERS
/// (`CREATED`), then when the channel has no slot left (spec 6.5),
/// NO_MEMORY when the payer's quota falls short for a page of its pool of
/// timers (spec 7.8). The timer is not armed; it holds the channel and the
/// payer's shell. The caller gets the first reference.
pub fn create(
    payer: NonNull<Process>,
    c: NonNull<Channel>,
    label: u64,
    priority: u8,
) -> Result<NonNull<Timer>, Error> {
    process::timer_room(payer)?;
    // The place comes off the share of the payer's payer before the
    // system's count (spec 7.5), and goes back with `CREATED.give()`.
    process::charge_timer(payer)?;
    // The check and the count are one step (`Bounded::take`), so cores that
    // race for the last place cannot both get it. The bound is shared by
    // all: 43 processes of 192 timers reach it. A refusal below gives the
    // place back.
    if !CREATED.take(MAX_SYSTEM_TIMERS) {
        process::refund_timer(payer);
        return Err(Error::LimitReached);
    }
    channel::reserve_source(c).inspect_err(|_| {
        CREATED.give();
        process::refund_timer(payer);
    })?;
    let timer = Timer {
        entry: Entry::new(false),
        source: Source::new(c),
        refs: Refs::one(),
        payer,
        dying: false,
        cpu: NO_CPU,
        cause: 0,
        next_reaped: 0,
        cleanup: Item::new(),
    };
    let t = process::paid_alloc(payer, timer).inspect_err(|_| {
        channel::remove_source(c);
        CREATED.give();
        process::refund_timer(payer);
    })?;
    // SAFETY: the timer was just made, and nothing else refers to it.
    unsafe {
        (*t.as_ptr())
            .source
            .attach(Owner::Timer(t), priority, label)
    };
    process::retain_shell(payer);
    LIVE.made();
    Ok(t)
}

/// The count of references to `t`, through the raw pointer.
///
/// # Safety
/// `t` is alive, and nothing else borrows the count.
#[must_use]
unsafe fn refs<'a>(t: NonNull<Timer>) -> &'a mut Refs {
    // SAFETY: the caller's promise; only the field is borrowed.
    unsafe { &mut (*t.as_ptr()).refs }
}

/// The source of `t`, which lives as long as the timer.
fn source(t: NonNull<Timer>) -> NonNull<Source> {
    // SAFETY: the caller holds a reference to the timer, or the heap does;
    // only the field's address is taken.
    unsafe { NonNull::new_unchecked(&raw mut (*t.as_ptr()).source) }
}

/// The level of `t`: the priority of its slot, which never changes.
fn level(t: NonNull<Timer>) -> u8 {
    // SAFETY: the caller holds a reference to the timer, or the heap does;
    // only the slot is read.
    unsafe { (*t.as_ptr()).source.priority() }
}

/// The label of `t`, which receive reports with its slot.
pub fn label(t: NonNull<Timer>) -> u64 {
    // SAFETY: the slot of the timer is being taken, and it holds the timer;
    // only the field is read.
    unsafe { (*t.as_ptr()).source.label() }
}

/// Adds a reference to `t`: a new handle, or its slot's when the slot just
/// went into the channel's queue (channel::post), which holds the timer
/// until receive or the stage Close takes the slot (spec 6.5).
pub fn retain(t: NonNull<Timer>) {
    // SAFETY: the caller holds a reference to the timer; only the count is
    // touched.
    unsafe { refs(t) }.retain();
}

/// Drops a reference to `t`. The last one marks the timer dying, so that
/// it fires no more, and queues it for cleanup at `cause` (spec 7.7); its
/// portion takes it off the heap. O(1).
///
/// # Safety
/// The reference is the caller's, and the caller does not use it
/// afterwards.
pub unsafe fn release(t: NonNull<Timer>, cause: u8) {
    // SAFETY: the caller's promise.
    unsafe { release_on(t, cause, crate::arch::cpu::this().index()) }
}

/// `release` on the CPU `me`: the tests name another CPU than the one that holds the timer.
///
/// # Safety
/// As `release`.
#[inline(always)]
pub unsafe fn release_on(t: NonNull<Timer>, cause: u8, me: usize) {
    // SAFETY: the caller's reference keeps the timer alive until here; the
    // pool keeps it in place until its portion.
    unsafe {
        if refs(t).release() {
            let p = t.as_ptr();
            (*p).dying = true;
            let owner = (*p).cpu;
            if owner != NO_CPU && usize::from(owner) != me {
                // The heap that holds it is another CPU's: that CPU takes
                // it off and queues it (`reap`).
                (*p).cause = cause;
                post_reap(t, usize::from(owner));
                return;
            }
            let item = NonNull::new_unchecked(&raw mut (*p).cleanup);
            cleanup::enqueue(item, Object::Timer(t), cause);
        }
    }
}

/// timer_set (spec 10) of `t`, which the caller's handle holds, for the
/// counter value `deadline`, which the call rounded up from nanoseconds:
/// PEER_CLOSED once the channel closed, and the timer stays as it was.
/// Otherwise an armed timer leaves the heap of its level first; a deadline
/// the counter reached fires in the call, bit 0 into the slot at `cause`,
/// the caller's priority, and any other goes into the heap. O(log n), and
/// up to 63 comparisons when the top of the level changes.
pub fn set(t: NonNull<Timer>, deadline: u64, cause: u8) -> Result<(), Error> {
    // SAFETY: the caller's handle holds the timer, which holds its channel;
    // only the field is read.
    let c = unsafe { (*t.as_ptr()).source.channel() };
    if channel::is_closed(c) {
        return Err(Error::PeerClosed);
    }
    bind(t)?;
    let now = clock::now();
    let level = level(t);
    {
        let mut g = local().timers.lock();
        // SAFETY: the timer is alive; one in the heap of its level stays in
        // place until it leaves, and its portion takes it out first.
        unsafe {
            if (*t.as_ptr()).entry.is_linked() {
                g.levels.remove(level, entry(t));
            }
            if deadline > now {
                g.levels.insert(level, entry(t), deadline);
                return Ok(());
            }
        }
    }
    crate::stamps::origin(abi::WAKE_TIMER);
    // SAFETY: the caller's handle holds the timer, which is attached; the
    // slot lives as long as the timer. The channel is open: a closed one
    // would only drop the post.
    let _ = unsafe { Source::post(source(t), TIMER_BITS, cause) };
    crate::stamps::origin(0);
    Ok(())
}

/// timer_cancel (spec 10) of `t`, which the caller's handle holds: an
/// armed timer leaves the heap of its level, and what it posted stays in
/// its slot. A timer that is not armed is left as it is. O(log n), and up
/// to 63 comparisons when the top of the level changes.
pub fn cancel(t: NonNull<Timer>) -> Result<(), Error> {
    if !owned(t) {
        return Err(Error::BadState);
    }
    let level = level(t);
    let mut g = local().timers.lock();
    // SAFETY: the timer is alive and, if linked, in the heap of its level.
    unsafe {
        if (*t.as_ptr()).entry.is_linked() {
            g.levels.remove(level, entry(t));
        }
    }
    Ok(())
}

/// Whether this CPU may touch the heap entry of `t`: it is the one that
/// armed it first, or nobody did.
fn owned(t: NonNull<Timer>) -> bool {
    // SAFETY: the caller's handle holds the timer; only the field is read.
    let owner = unsafe { (*t.as_ptr()).cpu };
    owner == NO_CPU || usize::from(owner) == crate::arch::cpu::this().index()
}

/// Binds `t` to this CPU at its first arming; BAD_STATE when another CPU
/// armed it before: a timer is armed, cancelled and fired by one CPU.
fn bind(t: NonNull<Timer>) -> Result<(), Error> {
    if !owned(t) {
        return Err(Error::BadState);
    }
    // SAFETY: as above; the caller's handle is the only way to arm it.
    unsafe { (*t.as_ptr()).cpu = crate::arch::cpu::this().index() as u8 };
    Ok(())
}

/// The dying timers whose last reference went on another CPU, by the CPU
/// whose heap holds them, linked through `Timer::next_reaped` (0 ends a
/// chain). OBJ guards every access, the owner's and the others', so plain
/// loads and stores do; the chain needs no queue between CPUs, and any number
/// of timers fits.
static REAPED: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];

/// Puts `t` in the chain of CPU `owner`, under OBJ, and asks that CPU in
/// (cmd::kick_reap) when the chain was empty: a chain that was not has an SGI on
/// its way, or its owner has seen it and looks again at a turn of its way out
/// (cmd::ordinary_turn).
///
/// # Safety
/// `t` is dying, in no queue, and only its pool holds it.
unsafe fn post_reap(t: NonNull<Timer>, owner: usize) {
    crate::obj::assert_held();
    let first = REAPED[owner].load(Relaxed);
    // SAFETY: the caller's promise; the field is the chain's.
    unsafe { (*t.as_ptr()).next_reaped = first };
    REAPED[owner].store(t.as_ptr() as usize, Relaxed);
    if first == 0 {
        crate::cmd::kick_reap(owner);
    }
}

/// Whether a dying timer waits for this CPU (cmd::ordinary_turn): a hint read
/// outside OBJ, which the SGI of the kick follows.
pub fn reaps_waiting() -> bool {
    REAPED[crate::arch::cpu::this().index()].load(Relaxed) != 0
}

/// Up to `n` dying timers of this CPU's chain, whose last reference went on
/// another CPU, go to this CPU's cleanup queue at the level of the release,
/// and their portions take them off the heap; under OBJ. True when timers
/// stay in the chain.
pub fn reap(n: usize) -> bool {
    crate::obj::assert_held();
    let head = &REAPED[crate::arch::cpu::this().index()];
    for _ in 0..n {
        let Some(t) = NonNull::new(head.load(Relaxed) as *mut Timer) else {
            return false;
        };
        // SAFETY: the timer is dying and in no queue but the chain; its
        // slot holds the pool.
        unsafe {
            let p = t.as_ptr();
            head.store((*p).next_reaped, Relaxed);
            let item = NonNull::new_unchecked(&raw mut (*p).cleanup);
            cleanup::enqueue(item, Object::Timer(t), (*p).cause);
        }
    }
    head.load(Relaxed) != 0
}

/// The nearest deadline of the levels whose firing is not queued, in O(1),
/// for the kernel's timer (sched::decide, spec 8), and the watchdog's: every
/// place that arms the timer takes its minimum here.
#[cfg(feature = "locked-decide")]
pub fn first() -> Option<u64> {
    let guard = local().timers.lock();
    // SAFETY: the levels are alive and locked.
    let word = unsafe { Levels::word_unlocked(&raw const guard.levels) };
    drop(guard);
    with_watchdog(word)
}

/// The nearest deadline on the fast path of send, without the lock, as in
/// `first_for_decide`. The two readers carry a break each, which tells the
/// two ways apart.
pub fn first_for_hand_off() -> Option<u64> {
    // SAFETY: the timers are a static; only the atomic field is read.
    let word = unsafe { Levels::word_unlocked(&raw const (*local().timers.as_ptr()).levels) };
    if cfg!(feature = "break-watchdog-decide-only") {
        return deadline_of(word);
    }
    with_watchdog(word)
}

/// The nearer of the levels' deadline and the watchdog's: the greater of
/// their words (kcore::watchdog).
#[inline(always)]
fn with_watchdog(levels: u64) -> Option<u64> {
    deadline_of(levels.max(crate::watchdog::word()))
}

/// The nearest deadline during the scheduler's decision, without the
/// lock: one relaxed load (`Levels::nearest_unlocked`), which a holder of
/// the lock on another core may change meanwhile. The decision arms the
/// timer from it, and an update that comes later re-arms it.
#[cfg(not(feature = "locked-decide"))]
pub fn first_for_decide() -> Option<u64> {
    // SAFETY: the timers are a static; only the atomic field is read.
    let word = unsafe { Levels::word_unlocked(&raw const (*local().timers.as_ptr()).levels) };
    if cfg!(feature = "break-watchdog-no-decide") {
        return deadline_of(word);
    }
    with_watchdog(word)
}

/// The pending levels and the nearest deadline (0 for none) of the levels of
/// the CPU whose data `local` is, each one load with no lock (object_info
/// CPU_TIMERS).
pub fn unlocked(local: &crate::local::Local) -> (u64, u64) {
    // SAFETY: the timers are a static; only atomic fields are read.
    unsafe {
        let levels = &raw const (*local.timers.as_ptr()).levels;
        let nearest = deadline_of(Levels::word_unlocked(levels));
        (Levels::pending_unlocked(levels), nearest.unwrap_or(0))
    }
}

/// Holds `deadline` among the nearest deadlines of this CPU (`first_for_decide`) until
/// `expire` finds that it came: the end of a closed gate of LPIs
/// (sched::lpi_arrived).
pub fn hold(deadline: u64) {
    local().timers.lock().levels.hold(deadline);
}

/// Holds the end of a window of deferred commands (sched::command_turn)
/// among the nearest deadlines of this CPU, or lets it go: a walk of up to
/// 63 levels, when the window changes.
pub fn window(end: Option<u64>) {
    local().timers.lock().levels.set_window(end);
}

/// The end of a window of deferred commands that is held (kernel tests).
#[cfg(feature = "ktest")]
pub fn window_end() -> Option<u64> {
    local().timers.lock().levels.window()
}

/// Lets the held deadline of this CPU go (kernel tests).
#[cfg(feature = "ktest")]
pub fn release_held() {
    local().timers.lock().levels.release();
}

/// The kernel's timer interrupt at `now`, before its EOI
/// (sched::timer_fired): each level whose top expired and whose firing is
/// not queued yet queues its item at the tail of that level of the cleanup
/// queue (spec 7.7, 10). No timer leaves a heap here, and the nearest
/// deadline leaves those levels out until their firing settles. Up to 63
/// levels.
pub fn expire(now: u64) {
    let mut due = local().timers.lock().levels.expired(now);
    while due != 0 {
        let level = due.trailing_zeros() as u8;
        due &= due - 1;
        // SAFETY: the level was not pending, so its item is in no queue.
        unsafe { cleanup::enqueue(firing(level), Work::Timers, level) };
    }
}

/// The portion of the firing of `level` (cleanup::portion): `fire_at`
/// with the counter read once, as the portion begins.
pub fn fire(level: u8) {
    fire_at(level, clock::now());
}

/// The portion of the firing of `level` at `now`: up to
/// FIRE_PORTION timers of the level whose deadlines are not
/// after `now` leave its heap, the earliest first; each that is not dying
/// posts bit 0 into its slot at `level`, its slot's priority, which is the
/// level of whatever the post lets go (spec 7.7); a dying one nothing. The
/// timers leave the heap first, outside any section, and one section posts
/// them all. With timers left that
/// expired by `now`, the item goes back to the head of the level, and the
/// next portion takes them and those that expired meanwhile; otherwise the
/// level settles, and its next top counts for the kernel's timer again.
/// The portion's time counts for KSTATS. O(FIRE_PORTION log n). The
/// level's item is in no queue: its portion took it out, or the level is
/// not pending.
pub fn fire_at(level: u8, now: u64) {
    let start = clock::now();
    let mut step = Firing::new(level);
    // The timers leave the heap, which is this CPU's own, outside any
    // section.
    let mut batch: [Option<NonNull<Entry>>; FIRE_PORTION] = [None; FIRE_PORTION];
    let mut n = 0;
    while let Some(t) = step.next(&mut local().timers.lock().levels, now) {
        batch[n] = Some(t);
        n += 1;
    }
    if n > 0 {
        post_fired(&batch, level);
    }
    #[cfg(feature = "stamps-detail")]
    let finished;
    let more = {
        let mut g = local().timers.lock();
        let more = step.finish(&mut g.levels, now);
        let tick = clock::now();
        #[cfg(feature = "stamps-detail")]
        {
            finished = tick;
        }
        let took = tick.saturating_sub(start);
        g.longest_firing = g.longest_firing.max(took);
        more
    };
    #[cfg(feature = "stamps-detail")]
    {
        const _: () = ::core::assert!(FIRE_PORTION <= 7 && LEVELS <= 63);
        crate::stamps::detail(
            finished,
            abi::STAMP_TIMER,
            abi::stamp_timer(level, n as u8, more, finished.saturating_sub(start)),
        );
    }
    if more {
        // SAFETY: the level's item is in no queue, by the contract of
        // this function.
        unsafe { cleanup::requeue(firing(level), Work::Timers, level) };
    }
}

/// The posts of a portion of firings in one section: bit 0 into the slot of
/// each timer of `batch` that is not dying, at `level`.
#[inline(never)]
fn post_fired(batch: &[Option<NonNull<Entry>>; FIRE_PORTION], level: u8) {
    crate::obj::serving(crate::obj::CLEAN_FIRE);
    let _section = crate::obj::lock();
    for e in batch.iter().flatten() {
        // SAFETY: the entry is alive, off its heap: a budget's, whose thread
        // the budget names while it is bound, or a timer's.
        if unsafe { e.as_ref() }.is_budget() {
            // SAFETY: as above; the section is OBJ.
            unsafe { crate::budget::fire(*e) };
            continue;
        }
        // SAFETY: as above.
        let t = &unsafe { timer_of(*e) };
        // SAFETY: a timer off its heap is alive until its portion, which
        // runs on this CPU after this one and needs a reference gone and
        // no queue; a timer that is not dying holds its channel and has
        // a reference left. `dying` changes under OBJ.
        unsafe {
            if (*t.as_ptr()).dying {
                continue;
            }
            crate::stamps::origin(abi::WAKE_TIMER);
            let _ = Source::post(source(*t), TIMER_BITS, level);
            crate::stamps::origin(0);
        }
    }
}

/// The longest portion of firings so far in ticks, for KSTATS (spec 16).
pub fn longest_firing() -> u64 {
    local().timers.lock().longest_firing
}

/// The portion of a timer nothing refers to (cleanup::portion), at
/// `level`: it leaves its heap, if it is armed, its source goes, which
/// gives its slot in the channel back and lets the channel go
/// (Source::detach), its place goes back to the payer's pool, and then the
/// reference to the payer's shell goes; each may queue what it held at
/// `level`. Its slot is in no queue: a queued slot holds the timer.
/// O(log n).
///
/// # Safety
/// Nothing refers to the timer, and it is in no queue.
pub unsafe fn clean(t: NonNull<Timer>, level: u8) {
    {
        let own = self::level(t);
        let mut g = local().timers.lock();
        // SAFETY: the caller's promise; the timer is in the heap of its
        // level if linked.
        unsafe {
            if (*t.as_ptr()).entry.is_linked() {
                g.levels.remove(own, entry(t));
            }
        }
    }
    // SAFETY: as above; nothing uses the timer afterwards; the payer's
    // pool is there, since the timer holds the payer's shell, whose
    // reference goes last.
    unsafe {
        let payer = (*t.as_ptr()).payer;
        (*t.as_ptr()).source.detach(level);
        process::paid_free(payer, t);
        CREATED.give();
        process::refund_timer(payer);
        LIVE.gone(t);
        process::release_shell(payer, level);
    }
}

// The poison of a timer that went (Live::gone) reaches its count.
const _: () = ::core::assert!(core::mem::offset_of!(Timer, refs) >= 8);

#[cfg(feature = "ktest")]
pub use test_access::{deadline, in_use, payer, posted, reset_longest_firing};

/// What the kernel tests read and steer here (crate::ktest).
#[cfg(feature = "ktest")]
mod test_access {
    use super::*;

    /// Timers whose places have not gone back.
    pub fn in_use() -> usize {
        LIVE.count()
    }

    /// The deadline of `t`, which the test knows alive, in ticks while it is
    /// armed.
    pub fn deadline(t: NonNull<Timer>) -> Option<u64> {
        // SAFETY: the test knows the timer alive; only the entry is read.
        let entry = unsafe { &(*t.as_ptr()).entry };
        entry.is_linked().then(|| entry.deadline())
    }

    /// Whether the slot of `t`, which is alive, stands in its channel's queue:
    /// the timer posted, and nothing took the slot since.
    pub fn posted(t: NonNull<Timer>) -> bool {
        // SAFETY: the test knows the timer alive; only the slot is read.
        unsafe { (*t.as_ptr()).source.is_queued() }
    }

    /// The process that pays for `t`, which the test holds.
    pub fn payer(t: NonNull<Timer>) -> NonNull<Process> {
        // SAFETY: the test holds a reference to the timer; only the field is
        // read.
        unsafe { (*t.as_ptr()).payer }
    }

    /// Forgets the longest portion of firings, so that a test measures its
    /// own.
    pub fn reset_longest_firing() {
        local().timers.lock().longest_firing = 0;
    }
}
