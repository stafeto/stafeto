// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The worker thread of the layer service (the layered file system, step C4 part A, C5 part C): the
//! bytes of the copies up and the writes of COMPOSITION. No step of the loop may hold a copy, so a
//! lower file is copied here, on CPU 1 under the budget `copy` of the record (0.5 ms of each 10 ms),
//! at the floor of the services (33, above the POSIX programs) and at the level of the highest
//! request it serves while work is queued for it (`rt::lend`, from the loop: the level of the
//! program that waits for a copy, of the FREEZE, ROLLBACK or REMOVE whose write is ordered, of the
//! change that waits for the lock). With no budget (a table with no CPU 1, or a budget the kernel
//! refuses) the thread stands at the level of the ordinary programs on the CPUs of the service, and the level a
//! waiting program lends is what keeps it from starving behind programs that poll on one CPU. A
//! write of COMPOSITION holds the lock of the changes for its data calls, and a thread that spent
//! its budget and fell to the level 1 in the middle of one holds every change of a name and every
//! copy up that a program waits for for the rest of the period, 9.5 ms at most; the hashing, which
//! is what made the budget of the hasher long, is the hasher's (`hasher.rs`), so this thread takes
//! the short budget.
//!
//! The thread has sessions of its own: with the data file service (the label `SERVICE`) and with the
//! RAM file service (the boot profile), and one window of `WINDOW_BYTES`, given to the data file
//! service with WINDOW and to the RAM file service with each read: the first cell of it is the place
//! a piece of the lower file is read into and the part the data file service writes from. The bytes
//! cross two copies (the RAM file service into the cell, the data file service from the cell into
//! littlefs) and none in this service. Its own work is a few calls for each 64 KiB; the work of the
//! RAM file service goes on at its level under its step of 12 KiB, and the work of the data file
//! service under its budget.
//!
//! The thread takes the writes of COMPOSITION (FREEZE, ROLLBACK, REMOVE, SQUASH, the counter of
//! file numbers, the seal and the flags the hasher's jobs lead to) first, then the copies. The loop
//! and the thread share a table of the orders (one place for each place of the table of copies,
//! `layerd::copy`): the loop writes an order and marks the place ORDERED and kicks the thread; the
//! thread takes it, runs it (`layerd::copy::Copier`, one unit of one copy in each turn, round
//! robin) and writes how it ended, marks the place ENDED and notifies the loop. Each change of a
//! state is a release store and each look at it an acquire load.

use crate::data::Data;
use crate::moves::Moves;
use abi::{Access, Rights};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering::Acquire, Ordering::Release};
use layerd::copy::{Copier, Ended, Order, PLACES};
use layerd::freeze;
use layerd::turns::{Turn, copy_turn};
use proto_data as p;
use rt::fs::Files;
use rt::handle::{Channel, Process, Thread};
use rt::{Handle, sys};

/// The base of the thread under its budget (see the top of the file).
pub const LEVEL: u8 = levels::LAYERD_WORKER.level;
/// The base of the thread with no budget: the level of the ordinary programs.
pub const LEVEL_UNBUDGETED: u8 = levels::LAYERD_WORKER.other;
/// The base the thread is built with. The break `break-layerd-lend-off` puts it one level below
/// the ordinary programs, where a program that spins holds it back.
const START_LEVEL: u8 = if cfg!(feature = "break-layerd-lend-off") {
    LEVEL_UNBUDGETED - 1
} else {
    LEVEL_UNBUDGETED
};
/// The name of the worker's budget in the start data (init's table, `LAYERD_BUDGETS`).
pub const BUDGET: &str = "copy";
/// The thread's handle (0 before it starts), and the base level it stands at.
static WORKER_THREAD: AtomicU64 = AtomicU64::new(0);
static BASE: AtomicU8 = AtomicU8::new(START_LEVEL);

/// The base level the thread stands at, which `lend` is made with.
pub fn base() -> u8 {
    BASE.load(Acquire)
}

/// Whether the thread stands at the base `lend` assumes (read back from the kernel); true when
/// there is no thread.
pub fn verify(lend: &rt::lend::Lend) -> bool {
    let raw = WORKER_THREAD.load(Acquire);
    raw == 0 || lend.verify(&Handle::<Thread>::borrowed(abi::Handle(raw)))
}

/// The thread, for the probe of the cost of a change of level.
#[cfg(feature = "probe-lend")]
pub fn thread() -> Option<core::mem::ManuallyDrop<Handle<Thread>>> {
    let raw = WORKER_THREAD.load(Acquire);
    (raw != 0).then(|| Handle::<Thread>::borrowed(abi::Handle(raw)))
}

/// Gives the thread the level `lend` asks for (the highest level of the requests it serves, never
/// below its base): the call is made by the loop, which owns the counts, and only on a change. The
/// break `break-layerd-lend-off` lends nothing and leaves the thread below the programs, and the break
/// `break-layerd-copy-in-loop` has no thread.
pub fn lend(lend: &mut rt::lend::Lend) -> bool {
    let raw = WORKER_THREAD.load(Acquire);
    if raw == 0 || cfg!(feature = "break-layerd-lend-off") {
        return true;
    }
    lend.apply(&Handle::<Thread>::borrowed(abi::Handle(raw)))
}
/// The thread's message buffer: the page after the registrar's.
const MSGBUF: usize = abi::INIT_MSGBUF as usize + 2 * 4096;
/// Where the window is mapped.
const WINDOW_AT: usize = 0x58_4000_0000;
/// The label of the kick the loop gives the thread.
const LABEL_KICK: u64 = 1;

static STACK: rt::GuardedStack<{ 64 * 1024 }> = rt::GuardedStack::new();

const FREE: u8 = 0;
const ORDERED: u8 = 1;
const TAKEN: u8 = 2;
const ENDED: u8 = 3;

struct Place {
    state: AtomicU8,
    order: UnsafeCell<Option<Order>>,
    ended: UnsafeCell<Option<Ended>>,
}

struct Orders([Place; PLACES]);

// SAFETY: a place's cells are written by the thread that owns its state (the loop for FREE and
// ENDED, the worker for ORDERED and TAKEN) and read by the other after the release store of the
// state that follows the write.
unsafe impl Sync for Orders {}

static ORDERS: Orders = Orders(
    [const {
        Place {
            state: AtomicU8::new(FREE),
            order: UnsafeCell::new(None),
            ended: UnsafeCell::new(None),
        }
    }; PLACES],
);

/// The place of the one FREEZE job: the loop writes the order and marks the place ORDERED; the
/// thread takes it (TAKEN), runs it and writes how it ended (ENDED); the loop collects it.
struct FreezePlace {
    state: AtomicU8,
    order: UnsafeCell<Option<freeze::Order>>,
    ended: UnsafeCell<Option<freeze::Ended>>,
}

// SAFETY: as `Orders`: the state says who owns the cells, with release stores and acquire loads.
unsafe impl Sync for FreezePlace {}

static FREEZE: FreezePlace = FreezePlace {
    state: AtomicU8::new(FREE),
    order: UnsafeCell::new(None),
    ended: UnsafeCell::new(None),
};

/// The loop's side: the order of a write of COMPOSITION for the thread, made in the place with one
/// copy of the composition; false when the place is not free.
pub fn publish_commit(
    composition: &layerd::composition::Composition,
    kind: layerd::commit::Kind,
) -> bool {
    if FREEZE.state.load(Acquire) != FREE {
        return false;
    }
    COMMIT_KIND.store(kind_index(&kind), Release);
    // SAFETY: the place is FREE: the thread does not look at it before the store below. The order
    // is written where it lies (one copy of the composition: it is a few kilobytes, and a step of
    // the loop is short).
    unsafe {
        match &mut *FREEZE.order.get() {
            Some(order) => {
                order.composition = *composition;
                order.kind = kind;
            }
            slot => {
                *slot = Some(freeze::Order {
                    composition: *composition,
                    kind,
                })
            }
        }
    };
    FREEZE.state.store(ORDERED, Release);
    // The break `break-layerd-commit-budgeted` has the hasher write COMPOSITION.
    #[cfg(feature = "break-layerd-commit-budgeted")]
    crate::hasher::kick();
    // The break `break-layerd-copy-in-loop` has no copy thread: the loop writes COMPOSITION in the
    // step that ordered it.
    #[cfg(feature = "break-layerd-copy-in-loop")]
    if let Some(order) = take_commit() {
        let mut moves = moves();
        let ended = freeze::commit(&mut moves, &order);
        core::mem::forget(moves);
        finish_commit(ended);
    }
    true
}

/// The loop's side: the order is taken back while the thread has not taken it.
pub fn withdraw_freeze() -> bool {
    FREEZE
        .state
        .compare_exchange(ORDERED, FREE, Acquire, Acquire)
        .is_ok()
}

/// How a write of COMPOSITION ended, read where it lies: the place goes back to the thread when
/// the loop lets go of it.
pub struct EndedRef(&'static freeze::Ended);

impl core::ops::Deref for EndedRef {
    type Target = freeze::Ended;
    fn deref(&self) -> &freeze::Ended {
        self.0
    }
}

impl Drop for EndedRef {
    fn drop(&mut self) {
        FREEZE.state.store(FREE, Release);
    }
}

/// The loop's side: how the FREEZE ended, once; None while it has not. The record stays in its
/// place (no copy of the composition) until the guard is dropped.
pub fn collect_freeze() -> Option<EndedRef> {
    if FREEZE.state.load(Acquire) != ENDED {
        return None;
    }
    // SAFETY: ENDED is the thread's last word on the place, after its write; the place is not given
    // back (FREE) before the guard goes.
    let ended = unsafe { (*FREEZE.ended.get()).as_ref() }?;
    Some(EndedRef(ended))
}

/// The kind of the last write ordered, as an index into `KIND_NAMES`.
static COMMIT_KIND: AtomicU8 = AtomicU8::new(0);

/// The names of the kinds of write the hold of the lock is told by.
pub const KIND_NAMES: [&str; 9] = [
    "Freeze", "Seal", "Damaged", "Raise", "Ino", "Rollback", "Remove", "Dropped", "Squash",
];

fn kind_index(kind: &layerd::commit::Kind) -> u8 {
    use layerd::commit::Kind as K;
    match kind {
        K::Freeze(_) => 0,
        K::Seal { .. } => 1,
        K::Damaged { .. } => 2,
        K::Raise { .. } => 3,
        K::Ino { .. } => 4,
        K::Rollback { .. } => 5,
        K::Remove { .. } => 6,
        K::Dropped { .. } => 7,
        _ => 8,
    }
}

/// The index of the kind of the last write ordered.
pub fn commit_kind() -> usize {
    usize::from(COMMIT_KIND.load(Acquire))
}

/// When the thread took the last order of a write of COMPOSITION (ticks of the counter).
static COMMIT_TAKEN: AtomicU64 = AtomicU64::new(0);

/// When the last write of COMPOSITION was taken: the end of its wait in the queue of the thread.
pub fn commit_taken() -> u64 {
    COMMIT_TAKEN.load(Acquire)
}

/// The thread's side: the order of a write of COMPOSITION, taken.
pub fn take_commit() -> Option<freeze::Order> {
    FREEZE
        .state
        .compare_exchange(ORDERED, TAKEN, Acquire, Acquire)
        .ok()?;
    COMMIT_TAKEN.store(rt::time::now(), Release);
    // SAFETY: the loop wrote the order before the release store of ORDERED, and does not look at the
    // place while it is TAKEN.
    unsafe { (*FREEZE.order.get()).as_ref().copied() }
}

/// Whether a write of COMPOSITION is ordered and not taken.
pub fn commit_ordered() -> bool {
    FREEZE.state.load(Acquire) == ORDERED
}

/// The thread's side: how the write ended, and the loop is told.
pub fn finish_commit(ended: freeze::Ended) {
    // SAFETY: the place is TAKEN: the loop does not look at it before the store below.
    unsafe { *FREEZE.ended.get() = Some(ended) };
    FREEZE.state.store(ENDED, Release);
    let done = Handle::<Channel>::borrowed(abi::Handle(DONE.load(Acquire)));
    let _ = sys::notify(&done, 1);
}

/// Whether a write of COMPOSITION is ordered or under way: the hasher makes no new call to the data
/// file service meanwhile, so the write waits for at most the call the hasher has in progress.
pub fn commit_busy() -> bool {
    matches!(FREEZE.state.load(Acquire), ORDERED | TAKEN)
}

/// Whether the place of the commits is free for the loop's order.
pub fn commit_free() -> bool {
    FREEZE.state.load(Acquire) == FREE
}

/// The raw handles the thread works with, set before it starts.
static DONE: AtomicU64 = AtomicU64::new(0);
static JOBS: AtomicU64 = AtomicU64::new(0);
static FILES: AtomicU64 = AtomicU64::new(0);
static DATA: AtomicU64 = AtomicU64::new(0);
static MEMORY: AtomicU64 = AtomicU64::new(0);

/// The loop's side: an order for the thread. The place is free, since the table of copies hands
/// out a place only after its outcome was taken.
pub fn publish(order: &Order) {
    let place = &ORDERS.0[usize::from(order.place)];
    debug_assert_eq!(place.state.load(Acquire), FREE);
    // SAFETY: the place is FREE: the thread does not look at it before the store below.
    unsafe { *place.order.get() = Some(*order) };
    place.state.store(ORDERED, Release);
}

/// The loop's side: how a copy ended, once for each; None when none has.
pub fn collect() -> Option<Ended> {
    for place in &ORDERS.0 {
        if place.state.load(Acquire) == ENDED {
            // SAFETY: ENDED is the thread's last word on the place, after its write.
            let ended = unsafe { (*place.ended.get()).take() };
            place.state.store(FREE, Release);
            if ended.is_some() {
                return ended;
            }
        }
    }
    None
}

/// What the thread starts with: its sessions and its window, made by the loop's thread (the
/// connections wait for init), and the handle of the notification.
pub struct Start<'a> {
    pub process: &'a Handle<Process>,
    pub files: Files,
    pub data: Handle<Channel>,
    /// The loop's channel and level: the notification that says a copy ended.
    pub done: Handle<Channel>,
    /// The budget `copy` of init's table, if the record has one.
    pub budget: Option<Handle<rt::handle::Budget>>,
}

/// Starts the thread: the window made and given to the data file service, the thread created. The
/// handle the loop kicks it with; None when the data file service has no volume (it answers the
/// window NOT_READY): there is no layer to copy into, the service passes every path to the RAM file
/// service (`Core::passes_all`), and no thread starts.
pub fn start(start: Start<'_>) -> Result<Option<Handle<Channel>>, &'static str> {
    let memory = sys::mem_create(p::WINDOW_BYTES as u64).map_err(|_| "no memory for the window")?;
    sys::mem_map(
        start.process,
        &memory,
        0,
        p::WINDOW_BYTES as u64,
        WINDOW_AT,
        Access::ReadWrite,
    )
    .map_err(|_| "the window did not map")?;
    let mut data = Data::new(start.data);
    match data.window(&memory) {
        Ok(()) => {}
        Err(proto_wire::Status::Unknown(p::NOT_READY)) => return Ok(None),
        Err(_) => return Err("the window was refused"),
    }
    // The Files and the data session are kept for the thread's life.
    FILES.store(start.files.sessions().0.raw().0, Release);
    core::mem::forget(start.files);
    DATA.store(data.session.into_raw().0, Release);
    MEMORY.store(memory.into_raw().0, Release);
    // A thread with a budget stands on CPU 1 (the budget's CPU); one with none on the CPUs of the
    // service.
    let on = if start.budget.is_some() { 2 } else { 0 };
    // SAFETY: STACK is the thread's alone, and the page after the registrar's message buffer is
    // free.
    let create = |cpu: u8| unsafe {
        sys::thread_create_on(
            start.process,
            run,
            STACK.guard(start.process)?,
            0,
            START_LEVEL,
            abi::Policy::RoundRobin,
            MSGBUF,
            None,
            cpu,
        )
    };
    let (thread, budget) = match create(on) {
        Ok(thread) => (thread, start.budget),
        Err(_) if on != 0 => (create(0).map_err(|_| "no thread")?, None),
        Err(_) => return Err("no thread"),
    };
    // The budget is bound before the thread begins, and with it the thread goes up to its base:
    // above the programs only under a budget. The break `break-layerd-lend-off` leaves it below them.
    let base = if matches!(
        rt::budget::bind("layerd", "the worker", budget, &thread),
        Ok(Some(_))
    ) && !cfg!(feature = "break-layerd-lend-off")
        && sys::thread_set_priority(&thread, LEVEL, abi::Policy::RoundRobin).is_ok()
    {
        LEVEL
    } else {
        START_LEVEL
    };
    rt::println!("layerd: the worker stands at level {base}");
    BASE.store(base, Release);
    // The channel and the kick of the thread stand at its base. A wait channel: an expiry of the
    // timer of the pauses, which stands higher, lends the thread nothing for the work after it.
    let jobs = sys::channel_create_wait(base).map_err(|_| "no channel for the thread")?;
    let kick = sys::handle_label(&jobs, Rights::NOTIFY, LABEL_KICK, base)
        .map_err(|_| "no kick for the thread")?;
    DONE.store(start.done.into_raw().0, Release);
    // The loop's kick, for the calls that order work from where the handle is not at hand.
    JOBS.store(jobs.into_raw().0, Release);
    // The break `break-layerd-copy-in-loop` has no thread: the loop copies in its own steps.
    if cfg!(feature = "break-layerd-copy-in-loop") {
        return Ok(Some(kick));
    }
    sys::thread_start(&thread).map_err(|_| "the thread did not start")?;
    WORKER_THREAD.store(thread.raw().0, Release);
    core::mem::forget(thread);
    Ok(Some(kick))
}

fn moves() -> Moves {
    Moves::from_raw(
        FILES.load(Acquire),
        DATA.load(Acquire),
        MEMORY.load(Acquire),
        WINDOW_AT,
    )
}

extern "C" fn run(_: u64) -> ! {
    let jobs = Handle::<Channel>::borrowed(abi::Handle(JOBS.load(Acquire)));
    let done = Handle::<Channel>::borrowed(abi::Handle(DONE.load(Acquire)));
    let mut moves = moves();
    // The pauses before WRITERS is asked again (`commit::WRITERS_PAUSES_MS`): with no timer the
    // order is decided at once.
    // At the ceiling: the kernel serves an expiry at the level of the timer, and one at the base
    // would wait for a busy real-time thread also while this thread is lent a higher level.
    if let Ok(timer) = sys::timer_create(&jobs, levels::LAYERD_WORKER.ceiling) {
        moves.pause_on(jobs.raw().0, timer);
    }
    let mut copier = Copier::new();
    #[cfg(feature = "probe-slow-copy")]
    let mut slow = Slow::new(&jobs);
    loop {
        #[cfg(feature = "probe-slow-copy")]
        slow.release(&done);
        take_orders(&mut copier);
        // The break `break-layerd-commit-budgeted` leaves the writes to the hasher.
        let commit = !cfg!(feature = "break-layerd-commit-budgeted") && commit_ordered();
        match copy_turn(commit, copier.busy() > 0) {
            // A write of COMPOSITION goes first.
            Turn::Commit => {
                let Some(order) = take_commit() else {
                    continue;
                };
                // The write of COMPOSITION does not wait for the walk of the data service: it comes
                // back with WALKING, the thread is free, and the loop sends the write again
                // (`break-layerd-worker-walk-waits` keeps the thread waiting).
                moves.walk_waits(cfg!(feature = "break-layerd-worker-walk-waits"));
                let ended = freeze::commit(&mut moves, &order);
                moves.walk_waits(true);
                finish_commit(ended);
            }
            Turn::Copy => {
                if let Some(ended) = copier.turn(&mut moves) {
                    // `probe-slow-copy`: the end of each copy is held back 7 s by a timer, so
                    // that a copy of the probe outlasts the window of 6.2 s that TCG's fast copies
                    // stay under; the thread goes on with the other copies meanwhile.
                    #[cfg(feature = "probe-slow-copy")]
                    {
                        slow.hold(ended);
                        continue;
                    }
                    #[cfg(not(feature = "probe-slow-copy"))]
                    publish_ended(&done, ended);
                }
            }
            Turn::Idle => {
                // Nothing to do: wait for the loop's kick. A kick that came since the look at the
                // orders is still pending.
                #[cfg(feature = "probe-slow-copy")]
                slow.arm();
                let _ = sys::receive(&jobs);
            }
        }
    }
}

/// The end of a copy goes to the loop: the place says ENDED and the loop is notified.
fn publish_ended(done: &Handle<Channel>, ended: Ended) {
    let place = &ORDERS.0[usize::from(ended.place)];
    // SAFETY: the place is TAKEN: the loop does not look at it before the store below.
    unsafe { *place.ended.get() = Some(ended) };
    place.state.store(ENDED, Release);
    let _ = sys::notify(done, 1);
}

/// `probe-slow-copy`: the ends of the copies that wait for their time (7 s after the last byte) and
/// the timer that wakes the thread for the first of them.
#[cfg(feature = "probe-slow-copy")]
struct Slow {
    held: [Option<(Ended, u64)>; PLACES],
    timer: Option<Handle<rt::handle::Timer>>,
}

#[cfg(feature = "probe-slow-copy")]
impl Slow {
    const HOLD_NS: u64 = 7_000_000_000;

    fn new(jobs: &Handle<Channel>) -> Self {
        Slow {
            held: [None; PLACES],
            timer: sys::timer_create(jobs, base()).ok(),
        }
    }

    fn hold(&mut self, ended: Ended) {
        let due = sys::clock_now().unwrap_or(0) + Self::HOLD_NS;
        if let Some(at) = self.held.iter_mut().find(|h| h.is_none()) {
            *at = Some((ended, due));
        }
    }

    /// The copies whose time has come end now.
    fn release(&mut self, done: &Handle<Channel>) {
        let now = sys::clock_now().unwrap_or(0);
        for at in &mut self.held {
            if let Some((ended, due)) = *at
                && due <= now
            {
                *at = None;
                publish_ended(done, ended);
            }
        }
    }

    /// Before the thread waits for a kick: the timer is set for the first end that waits.
    fn arm(&mut self) {
        let first = self.held.iter().flatten().map(|(_, due)| *due).min();
        if let (Some(due), Some(timer)) = (first, &self.timer) {
            let _ = sys::timer_set(timer, due);
        }
    }
}

/// The orders the loop has written become copies of the copier, while it has a place for them.
fn take_orders(copier: &mut Copier) {
    for place in &ORDERS.0 {
        if place.state.load(Acquire) != ORDERED {
            continue;
        }
        // SAFETY: ORDERED is the loop's last word on the place, after its write.
        let Some(order) = (unsafe { *place.order.get() }) else {
            continue;
        };
        if copier.add(order) {
            place.state.store(TAKEN, Release);
        }
    }
}

/// The break `break-layerd-copy-in-loop`: the loop's own thread runs the copier to the end, in the
/// step that handed the orders out, as the worker thread would have.
#[cfg(feature = "break-layerd-copy-in-loop")]
pub fn inline() {
    let mut moves = moves();
    let mut copier = Copier::new();
    take_orders(&mut copier);
    while copier.busy() > 0 {
        if let Some(ended) = copier.turn(&mut moves) {
            let place = &ORDERS.0[usize::from(ended.place)];
            // SAFETY: the place is TAKEN: the loop collects it only after the store below.
            unsafe { *place.ended.get() = Some(ended) };
            place.state.store(ENDED, Release);
        }
    }
    core::mem::forget(moves);
}
