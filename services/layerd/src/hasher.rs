// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The hasher thread of the layer service (the layered file system, step C5 part C): the hash jobs,
//! the load of a sealed layer from its MANIFEST at the start, the merge of a SQUASH and the
//! removal of layers. The thread stands at the floor of the services (33) under the budget `work`
//! (2 ms of each 10 ms on CPU 1, above the POSIX programs, at the level of the worker thread of the
//! data file service, which it calls), so that a seal or a check (hours of hashing in units of 2.2
//! M ticks) never holds the CPU against the data file service the loop waits for in the calls it
//! makes, and a program that spins never holds the thread back; once the budget is spent it works
//! at the level 1 with the rest. While a long operation of a client runs (a seal after a FREEZE, a
//! check, a SQUASH, a REMOVE) the loop lends it the level of the request of that client
//! (`rt::lend`, `lent`). A thread with no budget stands at the level 29, below the programs.
//!
//! The copies up and the writes of COMPOSITION are the other thread's (`worker.rs`), which has no
//! budget: a write of COMPOSITION holds the lock of the changes for its data calls, and a thread
//! that dropped to the level 1 in the middle of it would hold every change of a name and every copy
//! a program waits for behind the programs. This thread has its own sessions with the data file
//! service, its own window of `WINDOW_BYTES` (the second cell of it holds the bytes it hashes) and
//! its own notification of the loop; the loop writes an order into one of `turns::PLACES` places
//! and kicks the thread, which takes the job the table orders (`turns::pick`: a seal before a
//! check), runs it a unit a turn, and writes how it ended. Each change of a state is a release
//! store and each look at it an acquire load.

use crate::data::Data;
use crate::moves::Moves;
use abi::{Access, Rights};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering::Acquire, Ordering::Release};
use layerd::check::Check;
use layerd::feed::{Chunk, Feeder, Opaque, Out};
use layerd::hashing::{JobEnded, JobOrder, JobResult};
use layerd::remove::Remove;
use layerd::seal::Seal;
use layerd::squash::{Join, Merge};
use layerd::turns::{self, HashTurn, Kind};
use layerd::walk::Walk;
use proto_data as p;
use rt::handle::{Channel, Process};
use rt::{Handle, sys};

/// The base of the thread under its budget: the floor of the services, with the worker thread of
/// the data file service it calls (`datafs::worker::LEVEL_BUDGETED`, in another program). The
/// budget (2 ms of each 10 ms on CPU 1) limits what it takes from the programs; a hasher below
/// them would wait for the whole time they spin, and the clients of the layer service would be
/// answered STARTING for as long.
pub const LEVEL: u8 = levels::LAYERD_HASHER.level;
/// The base of the thread with no budget: below the programs, whose ceiling is 31 (the
/// `SERVICE_FREE` of the table of init).
pub const LEVEL_UNBUDGETED: u8 = levels::LAYERD_HASHER.other;
const _: () = assert!(LEVEL > 31 && LEVEL_UNBUDGETED < 31);
/// The thread's handle (0 before it starts), and the base level it stands at.
static HASHER_THREAD: AtomicU64 = AtomicU64::new(0);
static BASE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(LEVEL_UNBUDGETED);

/// The base level the thread stands at, which `lend` is made with.
pub fn base() -> u8 {
    BASE.load(Acquire)
}

/// Whether the thread stands at the base `lend` assumes (read back from the kernel); true when
/// there is no thread.
pub fn verify(lend: &rt::lend::Lend) -> bool {
    let raw = HASHER_THREAD.load(Acquire);
    raw == 0 || lend.verify(&Handle::<rt::handle::Thread>::borrowed(abi::Handle(raw)))
}

/// The thread, for the probe of the cost of a change of level.
#[cfg(feature = "probe-lend")]
pub fn thread() -> Option<core::mem::ManuallyDrop<Handle<rt::handle::Thread>>> {
    let raw = HASHER_THREAD.load(Acquire);
    (raw != 0).then(|| Handle::<rt::handle::Thread>::borrowed(abi::Handle(raw)))
}

/// Gives the thread the level `lend` asks for (the call is made by the loop, which owns the
/// counts, and only on a change). The break `break-layerd-hasher-below-programs` leaves the thread
/// at its base below the programs.
pub fn lend(lend: &mut rt::lend::Lend) -> bool {
    let raw = HASHER_THREAD.load(Acquire);
    if raw == 0 || cfg!(feature = "break-layerd-hasher-below-programs") {
        return true;
    }
    lend.apply(&Handle::<rt::handle::Thread>::borrowed(abi::Handle(raw)))
}
/// The thread's message buffer: the page after the one of the copy thread.
const MSGBUF: usize = abi::INIT_MSGBUF as usize + 3 * 4096;
/// Where the window is mapped (the copy thread's is at 0x58_4000_0000).
const WINDOW_AT: usize = 0x58_6000_0000;
/// The label of the kick the loop gives the thread.
const LABEL_KICK: u64 = 1;

static STACK: rt::GuardedStack<{ 64 * 1024 }> = rt::GuardedStack::new();

const FREE: u8 = 0;
const ORDERED: u8 = 1;
const TAKEN: u8 = 2;
const ENDED: u8 = 3;

/// A place of the table of the hash jobs: the order, how it ended, and the loop's word to stop.
struct JobPlace {
    state: AtomicU8,
    order: UnsafeCell<Option<JobOrder>>,
    ended: UnsafeCell<Option<JobEnded>>,
    cancel: AtomicBool,
}

struct JobPlaces([JobPlace; turns::PLACES]);

// SAFETY: as `Orders`: the state says who owns the cells, with release stores and acquire loads.
unsafe impl Sync for JobPlaces {}

static JOB_PLACES: JobPlaces = JobPlaces(
    [const {
        JobPlace {
            state: AtomicU8::new(FREE),
            order: UnsafeCell::new(None),
            ended: UnsafeCell::new(None),
            cancel: AtomicBool::new(false),
        }
    }; turns::PLACES],
);

/// The kind and file count of the job the thread runs, for STATUS: 0 for none, 1 a seal, 2 a check.
static RUNNING: AtomicU8 = AtomicU8::new(0);
static PROGRESS: AtomicU64 = AtomicU64::new(0);

/// What STATUS says of the running job: its kind (`proto_layer::JOB_*`) and the files it has done.
pub fn running() -> (u32, u64) {
    let kind = match RUNNING.load(Acquire) {
        1 => proto_layer::JOB_SEAL,
        2 => proto_layer::JOB_CHECK,
        3 => proto_layer::JOB_REMOVE,
        4 => proto_layer::JOB_SQUASH,
        _ => proto_layer::JOB_NONE,
    };
    (kind, PROGRESS.load(Acquire))
}

/// The loop's side: a hash job for the thread, in the place the loop's table gave it.
pub fn publish_job(order: &JobOrder) -> bool {
    let place = &JOB_PLACES.0[order.place];
    if place.state.load(Acquire) != FREE {
        return false;
    }
    place.cancel.store(false, Release);
    // SAFETY: the place is FREE: the thread does not look at it before the store below.
    unsafe { *place.order.get() = Some(*order) };
    place.state.store(ORDERED, Release);
    true
}

/// The loop's side: the order is taken back while the thread has not taken it.
pub fn withdraw_job(place: usize) -> bool {
    JOB_PLACES.0[place]
        .state
        .compare_exchange(ORDERED, FREE, Acquire, Acquire)
        .is_ok()
}

/// The loop's side: the thread is to stop the job in `place`.
pub fn cancel_job(place: usize) {
    JOB_PLACES.0[place].cancel.store(true, Release);
}

/// Whether the thread has taken the job in `place`.
pub fn job_taken(place: usize) -> bool {
    JOB_PLACES.0[place].state.load(Acquire) == TAKEN
}

/// The loop's side: how a hash job ended, once; None while none has.
pub fn collect_job() -> Option<JobEnded> {
    for place in &JOB_PLACES.0 {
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

// The load of a sealed layer from its MANIFEST (`layerd::feed`): the loop orders it with
// `load_begin`, the thread reads the MANIFEST twice and gives the loop a chunk of lines at a time
// (state FULL, until the loop has copied it), and says how it ended. The loop waits for the
// notification the thread gives when it has a chunk or an end.
// The load of a sealed layer from its MANIFEST (`layerd::feed`): the loop orders it with
// `load_begin`, the thread reads the MANIFEST twice and gives the loop a chunk of lines at a time
// (state FULL, until the loop has copied it), and says how it ended. The loop waits for the
// notification the thread gives when it has a chunk or an end.
const LOAD_NONE: u8 = 0;
const LOAD_ORDERED: u8 = 1;
const LOAD_RUNNING: u8 = 2;
const LOAD_FULL: u8 = 3;
const LOAD_DONE: u8 = 4;
const LOAD_MISMATCH: u8 = 5;
const LOAD_FAILED: u8 = 6;
const LOAD_CHANGED: u8 = 7;

static LOAD_STATE: AtomicU8 = AtomicU8::new(LOAD_NONE);
static LOAD_CANCEL: AtomicBool = AtomicBool::new(false);
static LOAD_LAYER: AtomicU8 = AtomicU8::new(0);
static LOAD_ROOT: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

struct LoadStatics {
    feeder: UnsafeCell<Feeder>,
    chunk: UnsafeCell<Chunk>,
    opaque: UnsafeCell<Opaque>,
}

// SAFETY: the thread owns the statics while the state is ORDERED or RUNNING, the loop while it is
// FULL (the chunk) or at rest (the notes of the opaque directories, which the thread wrote before
// the first chunk and does not touch again until the next load).
unsafe impl Sync for LoadStatics {}

static LOAD: LoadStatics = LoadStatics {
    feeder: UnsafeCell::new(Feeder::new()),
    chunk: UnsafeCell::new(Chunk::new()),
    opaque: UnsafeCell::new(Opaque::new()),
};

/// The loop's side: orders the load of the sealed layer `layer` whose root is `root`; false when
/// there is no thread to do it.
pub fn load_begin(layer: u8, root: &[u8; 32]) -> bool {
    if KICK.load(Acquire) == 0 || LOAD_STATE.load(Acquire) != LOAD_NONE {
        return false;
    }
    for (i, word) in LOAD_ROOT.iter().enumerate() {
        let bytes: [u8; 8] = root[8 * i..8 * i + 8].try_into().unwrap_or([0; 8]);
        word.store(u64::from_le_bytes(bytes), Release);
    }
    LOAD_LAYER.store(layer, Release);
    LOAD_CANCEL.store(false, Release);
    LOAD_STATE.store(LOAD_ORDERED, Release);
    kick();
    true
}

/// The loop's side: how the load stands. A chunk (state FULL) stays the loop's, to read in place
/// (`load_chunk`), until `load_release`.
pub fn load_poll() -> layerd::volume::LoadPoll {
    use layerd::volume::LoadPoll;
    match LOAD_STATE.load(Acquire) {
        LOAD_FULL => LoadPoll::Chunk,
        LOAD_DONE => {
            LOAD_STATE.store(LOAD_NONE, Release);
            LoadPoll::Done
        }
        LOAD_MISMATCH => {
            LOAD_STATE.store(LOAD_NONE, Release);
            LoadPoll::Mismatch
        }
        LOAD_FAILED => {
            LOAD_STATE.store(LOAD_NONE, Release);
            LoadPoll::Failed
        }
        LOAD_CHANGED => {
            LOAD_STATE.store(LOAD_NONE, Release);
            LoadPoll::Changed
        }
        _ => LoadPoll::Wait,
    }
}

/// The chunk of the state FULL.
pub fn load_chunk() -> Option<&'static Chunk> {
    if LOAD_STATE.load(Acquire) != LOAD_FULL {
        return None;
    }
    // SAFETY: FULL is the thread's word that the chunk is whole; it does not touch it before
    // `load_release`.
    Some(unsafe { &*LOAD.chunk.get() })
}

/// The loop's side: the chunk is taken, and the thread goes on.
pub fn load_release() {
    if LOAD_STATE.load(Acquire) == LOAD_FULL {
        LOAD_STATE.store(LOAD_RUNNING, Release);
        kick();
    }
}

pub fn load_opaque(line: u64) -> bool {
    // SAFETY: see `LoadStatics`: the notes are whole when the first chunk is.
    unsafe { (*LOAD.opaque.get()).get(line) }
}

pub fn load_root_opaque() -> bool {
    // SAFETY: as `load_opaque`.
    unsafe { (*LOAD.opaque.get()).root }
}

/// The loop's side: the load stops. The thread lets go of what it holds at its next turn.
pub fn load_cancel() {
    if LOAD_STATE.load(Acquire) != LOAD_NONE {
        LOAD_CANCEL.store(true, Release);
        kick();
    }
}

/// Whether the load has work for the thread (not while a chunk waits for the loop).
fn load_active() -> bool {
    matches!(LOAD_STATE.load(Acquire), LOAD_ORDERED | LOAD_RUNNING) || LOAD_CANCEL.load(Acquire)
}

/// One unit of the load; true when the thread has told the loop something.
fn load_turn(moves: &mut Moves) -> bool {
    // SAFETY: the thread owns the statics while the load is ORDERED or RUNNING.
    let (feeder, chunk, opaque) = unsafe {
        (
            &mut *LOAD.feeder.get(),
            &mut *LOAD.chunk.get(),
            &mut *LOAD.opaque.get(),
        )
    };
    if LOAD_CANCEL.swap(false, Acquire) {
        feeder.abort(moves);
        LOAD_STATE.store(LOAD_NONE, Release);
        return false;
    }
    if LOAD_STATE.load(Acquire) == LOAD_ORDERED {
        let mut root = [0u8; 32];
        for (i, word) in LOAD_ROOT.iter().enumerate() {
            root[8 * i..8 * i + 8].copy_from_slice(&word.load(Acquire).to_le_bytes());
        }
        feeder.start(LOAD_LAYER.load(Acquire), root, opaque);
        LOAD_STATE.store(LOAD_RUNNING, Release);
        return false;
    }
    let told = |state: u8| {
        LOAD_STATE.store(state, Release);
        true
    };
    match feeder.step(moves, chunk, opaque) {
        Ok(Out::More) => false,
        Ok(Out::Chunk) => told(LOAD_FULL),
        Ok(Out::Loaded) => told(LOAD_DONE),
        Ok(Out::Mismatch) => told(LOAD_MISMATCH),
        Ok(Out::Changed) => told(LOAD_CHANGED),
        Err(_) => told(LOAD_FAILED),
    }
}

/// The state of the hash jobs the thread runs, in statics because of its size: the walk of a layer
/// (a listing of 1,024 names), the seal and the check.
struct HashState {
    walk: UnsafeCell<Walk>,
    seal: UnsafeCell<Seal>,
    check: UnsafeCell<Check>,
    remove: UnsafeCell<Remove>,
    merge: UnsafeCell<Merge>,
    join: UnsafeCell<Join>,
}

// SAFETY: the worker thread is the only one that touches it.
unsafe impl Sync for HashState {}

static HASH: HashState = HashState {
    walk: UnsafeCell::new(Walk::new()),
    seal: UnsafeCell::new(Seal::new()),
    check: UnsafeCell::new(Check::new()),
    remove: UnsafeCell::new(Remove::new()),
    merge: UnsafeCell::new(Merge::new()),
    join: UnsafeCell::new(Join::new()),
};

/// The job the thread has taken and runs a unit at a time.
#[derive(Clone, Copy)]
struct Running {
    place: usize,
    order: JobOrder,
}

/// The raw handles the thread works with, set before it starts.
static DONE: AtomicU64 = AtomicU64::new(0);
static JOBS: AtomicU64 = AtomicU64::new(0);
static DATA: AtomicU64 = AtomicU64::new(0);
static MEMORY: AtomicU64 = AtomicU64::new(0);
/// The raw handle of the kick, for the loop's calls that have none at hand.
static KICK: AtomicU64 = AtomicU64::new(0);

/// Wakes the thread.
pub fn kick() {
    let raw = KICK.load(Acquire);
    if raw != 0 {
        let kick = Handle::<Channel>::borrowed(abi::Handle(raw));
        let _ = sys::notify(&kick, 1);
    }
}

/// What the thread starts with: its session and its window, made by the loop's thread (the
/// connection waits for init), and the notification it gives the loop.
pub struct Start<'a> {
    pub process: &'a Handle<Process>,
    pub data: Handle<Channel>,
    /// The loop's channel and level: the notification that says a job ended.
    pub done: Handle<Channel>,
    /// The budget `work` of init's table, if the record has one.
    pub budget: Option<Handle<rt::handle::Budget>>,
}

/// Starts the thread: the window made and given to the data file service, the thread created.
pub fn start(start: Start<'_>) -> Result<(), &'static str> {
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
    data.window(&memory).map_err(|_| "the window was refused")?;
    DONE.store(start.done.into_raw().0, Release);
    DATA.store(data.session.into_raw().0, Release);
    MEMORY.store(memory.into_raw().0, Release);
    // The thread that has the budget stands on CPU 1 (the budget's CPU, which init gives only to an
    // instance that may use it); a thread with none stands on the CPU of the loop.
    let on = if start.budget.is_some() { 2 } else { 0 };
    // SAFETY: STACK is the thread's alone, and the page after the copy thread's message buffer is
    // free.
    let create = |cpu: u8| unsafe {
        sys::thread_create_on(
            start.process,
            run,
            STACK.guard(start.process)?,
            0,
            LEVEL_UNBUDGETED,
            abi::Policy::RoundRobin,
            MSGBUF,
            None,
            cpu,
        )
    };
    let (thread, budget) = match create(on) {
        Ok(thread) => (thread, start.budget),
        // CPU 1 is not up for this process: the thread stands on the loop's CPU and the budget,
        // which is for CPU 1, goes unused.
        Err(_) if on != 0 => (create(0).map_err(|_| "no thread")?, None),
        Err(_) => return Err("no thread"),
    };
    // The budget is bound before the thread begins. A kernel that refuses it leaves the thread at
    // its level with no limit: the line says so.
    let level = if matches!(
        rt::budget::bind("layerd", "the hasher", budget, &thread),
        Ok(Some(_))
    ) && !cfg!(feature = "break-layerd-hasher-below-programs")
        && sys::thread_set_priority(&thread, LEVEL, abi::Policy::RoundRobin).is_ok()
    {
        LEVEL
    } else {
        LEVEL_UNBUDGETED
    };
    rt::println!("layerd: the hasher stands at level {level}");
    BASE.store(level, Release);
    // The channel and the kick of the thread stand at its level.
    let jobs = sys::channel_create(level).map_err(|_| "no channel for the thread")?;
    let kick = sys::handle_label(&jobs, Rights::NOTIFY, LABEL_KICK, level)
        .map_err(|_| "no kick for the thread")?;
    JOBS.store(jobs.into_raw().0, Release);
    sys::thread_start(&thread).map_err(|_| "the thread did not start")?;
    HASHER_THREAD.store(thread.raw().0, Release);
    core::mem::forget(thread);
    KICK.store(kick.raw().0, Release);
    core::mem::forget(kick);
    Ok(())
}

/// `probe-slow-check`: the first check job waits this long before it starts, so that the check of
/// the service, which begins at a quiet moment, runs for longer than the window of the calls that
/// wait for the ROLLBACK queued behind it (`cargo xtask layer-posix restartloop breaks`).
#[cfg(feature = "probe-slow-check")]
const PROBE_SLOW_CHECK_NS: u64 = 15_000_000_000;
#[cfg(feature = "probe-slow-check")]
static SLOWED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// A pause of `ns` nanoseconds on a timer of a channel of the thread's own.
#[cfg(feature = "probe-slow-check")]
fn pause(ns: u64) {
    let level = levels::LAYERD_HASHER.level;
    let Ok(channel) = sys::channel_create(level) else {
        let _ = sys::yield_now();
        return;
    };
    let Ok(timer) = sys::timer_create(&channel, level) else {
        let _ = sys::yield_now();
        return;
    };
    let until = rt::time::ticks_to_ns(rt::time::now()) + ns;
    if sys::timer_set(&timer, until).is_err() {
        let _ = sys::yield_now();
        return;
    }
    while !rt::time::reached(until) {
        if sys::receive(&channel).is_err() {
            break;
        }
    }
}

fn moves() -> Moves {
    Moves::from_raw(0, DATA.load(Acquire), MEMORY.load(Acquire), WINDOW_AT)
}

extern "C" fn run(_: u64) -> ! {
    let jobs = Handle::<Channel>::borrowed(abi::Handle(JOBS.load(Acquire)));
    let done = Handle::<Channel>::borrowed(abi::Handle(DONE.load(Acquire)));
    let mut moves = moves();
    let mut running: Option<Running> = None;
    loop {
        // The break `break-layerd-commit-budgeted` has this thread write COMPOSITION, once the jobs
        // it has are done (a thread that spent its budget gets its turn when the programs let it).
        if cfg!(feature = "break-layerd-commit-budgeted")
            && running.is_none()
            && waiting_job().is_none()
            && let Some(order) = crate::worker::take_commit()
        {
            let ended = layerd::freeze::commit(&mut moves, &order);
            crate::worker::finish_commit(ended);
            continue;
        }
        // The break `break-layerd-hash-in-loop` leaves the hash jobs to the loop (`inline_turn`).
        let job = !cfg!(feature = "break-layerd-hash-in-loop")
            && (running.is_some() || waiting_job().is_some());
        // A write of COMPOSITION is ordered or under way: no new call to the data file service goes
        // out from here until it ends (the loop kicks this thread then). The break
        // `break-layerd-commit-budgeted` writes it from this thread, so it has no pause.
        let paused =
            !cfg!(feature = "break-layerd-commit-budgeted") && crate::worker::commit_busy();
        let told = match turns::hash_turn(load_active() && !paused, job && !paused) {
            // The loop waits for a load: it goes first.
            HashTurn::Load => load_turn(&mut moves),
            HashTurn::Job => hash_turn(&mut moves, &mut running),
            HashTurn::Idle => {
                // Nothing to do: wait for the loop's kick. A kick that came since the look at the
                // orders is still pending.
                let _ = sys::receive(&jobs);
                false
            }
        };
        if told {
            let _ = sys::notify(&done, 1);
        }
    }
}

/// The place of the job to take next: a seal before a check, each in the order they came.
fn waiting_job() -> Option<usize> {
    let waiting: [Option<(Kind, u64)>; turns::PLACES] = core::array::from_fn(|i| {
        let place = &JOB_PLACES.0[i];
        if place.state.load(Acquire) != ORDERED {
            return None;
        }
        // SAFETY: ORDERED is the loop's last word on the place, after its write.
        unsafe { (*place.order.get()).as_ref() }.map(|o| (o.kind, o.seq))
    });
    turns::pick(&waiting)
}

/// One unit of the hash job (taking one first when none runs); true when a job ended.
fn hash_turn(moves: &mut Moves, running: &mut Option<Running>) -> bool {
    // SAFETY: only this thread touches the state of the hash jobs.
    let (walk, seal, check, remove, merge, join) = unsafe {
        (
            &mut *HASH.walk.get(),
            &mut *HASH.seal.get(),
            &mut *HASH.check.get(),
            &mut *HASH.remove.get(),
            &mut *HASH.merge.get(),
            &mut *HASH.join.get(),
        )
    };
    let Some(job) = *running else {
        let Some(place) = waiting_job() else {
            return false;
        };
        let slot = &JOB_PLACES.0[place];
        if slot
            .state
            .compare_exchange(ORDERED, TAKEN, Acquire, Acquire)
            .is_err()
        {
            return false;
        }
        // SAFETY: the loop wrote the order before the release store of ORDERED, and does not look
        // at the place while it is TAKEN.
        let Some(order) = (unsafe { (*slot.order.get()).take() }) else {
            slot.state.store(FREE, Release);
            return false;
        };
        if slot.cancel.load(Acquire) {
            end_job(place, &order, JobResult::Cancelled, &[]);
            return true;
        }
        match order.kind {
            Kind::Seal => {
                seal.start(order.layer);
                RUNNING.store(1, Release);
            }
            Kind::Check => {
                // The first check job waits, so the check of the service is still in work when the
                // probe sends its ROLLBACK, whatever the speed of the host (`probe-slow-check`).
                #[cfg(feature = "probe-slow-check")]
                if !SLOWED.swap(true, Release) {
                    pause(PROBE_SLOW_CHECK_NS);
                }
                check.start(order.layer, order.root);
                check.set_chain(&order.roots[..usize::from(order.roots_n)], order.chain);
                RUNNING.store(2, Release);
            }
            Kind::Remove => {
                remove.start(order.layer);
                remove.with_list(order.layers[..usize::from(order.layers_n)].first().copied());
                RUNNING.store(3, Release);
            }
            Kind::Merge => {
                merge.start(&order.layers[..usize::from(order.layers_n)]);
                RUNNING.store(4, Release);
            }
            Kind::Join => {
                join.start(order.layer);
                RUNNING.store(4, Release);
            }
        }
        PROGRESS.store(0, Release);
        *running = Some(Running { place, order });
        return false;
    };
    let slot = &JOB_PLACES.0[job.place];
    // A check that runs keeps its turn when a seal is ordered: the seal goes ahead of the checks that
    // wait, between two layers (`turns::pick`). Only the loop's word to stop ends it early.
    if job.order.kind == Kind::Seal && slot.cancel.load(Acquire) {
        seal.abort(walk, moves);
        *running = None;
        RUNNING.store(0, Release);
        end_job(job.place, &job.order, JobResult::Cancelled, &[]);
        return true;
    }
    if job.order.kind == Kind::Check && slot.cancel.load(Acquire) {
        check.abort(walk, moves);
        *running = None;
        RUNNING.store(0, Release);
        end_job(job.place, &job.order, JobResult::Cancelled, &[]);
        return true;
    }
    match job.order.kind {
        Kind::Seal => match seal.step(walk, moves) {
            Ok(layerd::seal::Progress::More) => {
                PROGRESS.store(walk.files, Release);
                false
            }
            Ok(layerd::seal::Progress::Done { root, bytes, .. }) => {
                *running = None;
                RUNNING.store(0, Release);
                end_job(
                    job.place,
                    &job.order,
                    JobResult::Sealed { root, bytes },
                    &[],
                );
                true
            }
            Err(status) => {
                *running = None;
                RUNNING.store(0, Release);
                let code = layerd::commit::code_of(status);
                end_job(job.place, &job.order, JobResult::Failed(code), &[]);
                true
            }
        },
        Kind::Merge => match merge.step(moves) {
            Ok(layerd::squash::Progress::More) => false,
            Ok(layerd::squash::Progress::Done { lines }) => {
                *running = None;
                RUNNING.store(0, Release);
                end_job(job.place, &job.order, JobResult::Merged { lines }, &[]);
                true
            }
            Err(status) => {
                *running = None;
                RUNNING.store(0, Release);
                let code = layerd::commit::code_of(status);
                end_job(job.place, &job.order, JobResult::Failed(code), &[]);
                true
            }
        },
        Kind::Join => match join.step(moves) {
            Ok(layerd::squash::Joined::More) => false,
            Ok(layerd::squash::Joined::Done { root, bytes, lines }) => {
                *running = None;
                RUNNING.store(0, Release);
                end_job(
                    job.place,
                    &job.order,
                    JobResult::Joined { root, bytes, lines },
                    &[],
                );
                true
            }
            Err(status) => {
                *running = None;
                RUNNING.store(0, Release);
                let code = layerd::commit::code_of(status);
                end_job(job.place, &job.order, JobResult::Failed(code), &[]);
                true
            }
        },
        Kind::Remove => match remove.step(moves) {
            Ok(layerd::remove::Progress::More) => {
                PROGRESS.store(remove.files, Release);
                false
            }
            Ok(layerd::remove::Progress::Done) => {
                *running = None;
                RUNNING.store(0, Release);
                let files = remove.files;
                end_job(job.place, &job.order, JobResult::Removed { files }, &[]);
                true
            }
            Err(status) => {
                *running = None;
                RUNNING.store(0, Release);
                let code = layerd::commit::code_of(status);
                end_job(job.place, &job.order, JobResult::Failed(code), &[]);
                true
            }
        },
        Kind::Check => match check.step(walk, moves) {
            Ok(layerd::check::Progress::More) => {
                PROGRESS.store(walk.files, Release);
                false
            }
            Ok(layerd::check::Progress::Clean { files }) => {
                *running = None;
                RUNNING.store(0, Release);
                end_job(job.place, &job.order, JobResult::Clean { files }, &[]);
                true
            }
            Ok(layerd::check::Progress::Bad) => {
                *running = None;
                RUNNING.store(0, Release);
                let path = check.bad();
                end_job(job.place, &job.order, JobResult::Bad, path);
                true
            }
            Err(status) => {
                *running = None;
                RUNNING.store(0, Release);
                let code = layerd::commit::code_of(status);
                end_job(job.place, &job.order, JobResult::Failed(code), &[]);
                true
            }
        },
    }
}

/// Writes how a job ended and marks the place ENDED.
fn end_job(place: usize, order: &JobOrder, result: JobResult, path: &[u8]) {
    let mut ended = JobEnded {
        place,
        kind: order.kind,
        layer: order.layer,
        seq: order.seq,
        result,
        path: [0; layerd::manifest::PATH_MAX],
        path_len: 0,
    };
    let n = path.len().min(ended.path.len());
    ended.path[..n].copy_from_slice(&path[..n]);
    ended.path_len = n;
    let slot = &JOB_PLACES.0[place];
    // SAFETY: the place is TAKEN: the loop does not look at it before the store below.
    unsafe { *slot.ended.get() = Some(ended) };
    slot.state.store(ENDED, Release);
}

/// The break `break-layerd-hash-in-loop`: the loop's own thread runs a unit of the hash job that was
/// ordered in each step it takes, as the worker thread would have; true while the job goes on
/// (`cargo xtask layer-steps breaks`). A unit of the seal is a cell of 64 KiB hashed, so the step
/// is long and the gate of the steps names it.
#[cfg(feature = "break-layerd-hash-in-loop")]
pub fn inline_turn() -> bool {
    struct Held(UnsafeCell<Option<Running>>);
    // SAFETY: the loop's thread is the only one that touches it.
    unsafe impl Sync for Held {}
    static HELD: Held = Held(UnsafeCell::new(None));
    let mut moves = moves();
    // SAFETY: as above.
    let running = unsafe { &mut *HELD.0.get() };
    hash_turn(&mut moves, running);
    core::mem::forget(moves);
    running.is_some() || waiting_job().is_some()
}
