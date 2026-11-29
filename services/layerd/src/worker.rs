// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The worker thread of the layer service (the layered file system, step C4 part A): the bytes of
//! the copies up. No step of the loop may hold a copy, so a lower file is copied here, at the level 29
//! (below the POSIX programs and the worker thread of the data file service, which share the level
//! 30), raised to 30 by `press` while a program waits for a copy or for a place in the table of the
//! copies (a level below that of the programs that poll on one CPU would starve the thread then),
//! with the budget `work` where init gave one,
//! on the CPUs of the service (`GENERAL_CPUS`), as the
//! worker thread of the data file service is. The thread has sessions of its own: with the data file
//! service (the label `SERVICE`)
//! and with the RAM file service (the boot profile), and one window of `WINDOW_BYTES`, given to the
//! data file service with WINDOW and to the RAM file service with each read: the first cell of it
//! is the place a piece of the lower file is read into and the part the data file service writes
//! from. The bytes cross two copies (the RAM file service into the cell, the data file service from
//! the cell into littlefs) and none in this service. Its own work is a few calls for each 64 KiB;
//! the work of the RAM file service goes on at its level under its step of 12 KiB, and the work of
//! the data file service under its budget.
//!
//! The thread has a second kind of work, the hash jobs (the seal of a frozen layer and the check of
//! a sealed one, step C5 part B). The loop writes an order into one of `turns::PLACES` places and
//! kicks the thread; the thread takes the job the table orders (`turns::pick`: a seal before a
//! check), runs it a unit a turn, and writes how it ended. The thread works under a budget of its
//! own on CPU 1 when init gave one (`Start::budget`). Its turns go to a FREEZE (or another write of
//! COMPOSITION) first, then to copies and hash jobs by `turns::Turns`.
//!
//! The loop and the thread share a table of the orders (one place for each place of the table of
//! copies, `layerd::copy`): the loop writes an order and marks the place ORDERED and kicks the
//! thread; the thread takes it, runs it (`layerd::copy::Copier`, one unit of one copy in each
//! turn, round robin) and writes how it ended, marks the place ENDED and notifies the loop. Each
//! change of a state is a release store and each look at it an acquire load.

use crate::data::Data;
use abi::{Access, Rights};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering::Acquire, Ordering::Release};
use layerd::check::Check;
use layerd::copy::{Copier, Ended, Order, PLACES};
use layerd::feed::{Chunk, Feeder, Opaque, Out};
use layerd::freeze;
use layerd::hashing::{JobEnded, JobOrder, JobResult};
use layerd::seal::Seal;
use layerd::turns::{self, Kind, Turn, Turns};
use layerd::volume::{BATCH_BYTES, Bulk, CELL, R, Volume};
use layerd::walk::Walk;
use proto_data as p;
use rt::fs::Files;
use rt::handle::{Channel, Memory, Process, Thread};
use rt::{Handle, sys};

/// The level of the thread: one below the worker thread of the data file service and the POSIX
/// programs, so that a seal or a check (hours of hashing in units of 2.2 M ticks) never holds the
/// CPU against the data file service the loop waits for in the calls it makes.
pub const LEVEL: u8 = 29;
/// The level of the thread while a program waits for a copy: the thread then shares the level of the
/// programs, which poll on a CPU that has no other (`press`).
pub const LEVEL_PRESSED: u8 = 30;
/// The thread's handle (0 before it starts), and whether it stands at `LEVEL_PRESSED`.
static WORKER_THREAD: AtomicU64 = AtomicU64::new(0);
static PRESSED: AtomicBool = AtomicBool::new(false);

/// Raises the thread to `LEVEL_PRESSED` while `on` (a program waits for a copy, or the table of the
/// copies is full and a program is asked again), and lowers it to `LEVEL` when no program waits:
/// the priority a waiter lends to the thread it waits for. The call is made by the loop and only
/// on a change. The break `break-layerd-copy-in-loop` has no thread.
pub fn press(on: bool) {
    let raw = WORKER_THREAD.load(Acquire);
    if raw == 0 || PRESSED.load(Acquire) == on {
        return;
    }
    let thread = Handle::<Thread>::borrowed(abi::Handle(raw));
    let level = if on { LEVEL_PRESSED } else { LEVEL };
    if sys::thread_set_priority(&thread, level, abi::Policy::RoundRobin).is_ok() {
        PRESSED.store(on, Release);
    }
}
/// The thread's message buffer: the page after the registrar's.
const MSGBUF: usize = abi::INIT_MSGBUF as usize + 2 * 4096;
/// Where the window is mapped.
const WINDOW_AT: usize = 0x58_4000_0000;
/// The label of the kick the loop gives the thread.
const LABEL_KICK: u64 = 1;

static STACK: rt::Stack<{ 64 * 1024 }> = rt::Stack::new();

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
    // SAFETY: the place is FREE: the thread does not look at it before the store below.
    unsafe {
        *FREEZE.order.get() = Some(freeze::Order {
            composition: *composition,
            kind,
        })
    };
    FREEZE.state.store(ORDERED, Release);
    true
}

/// The loop's side: the order is taken back while the thread has not taken it.
pub fn withdraw_freeze() -> bool {
    FREEZE
        .state
        .compare_exchange(ORDERED, FREE, Acquire, Acquire)
        .is_ok()
}

/// The loop's side: how the FREEZE ended, once; None while it has not.
pub fn collect_freeze() -> Option<freeze::Ended> {
    if FREEZE.state.load(Acquire) != ENDED {
        return None;
    }
    // SAFETY: ENDED is the thread's last word on the place, after its write.
    let ended = unsafe { (*FREEZE.ended.get()).take() };
    FREEZE.state.store(FREE, Release);
    ended
}

/// The thread's side: the order of a FREEZE, taken.
fn take_freeze() -> Option<freeze::Order> {
    FREEZE
        .state
        .compare_exchange(ORDERED, TAKEN, Acquire, Acquire)
        .ok()?;
    // SAFETY: the loop wrote the order before the release store of ORDERED, and does not look at the
    // place while it is TAKEN.
    unsafe { (*FREEZE.order.get()).take() }
}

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

/// Whether the place of the commits is free for the loop's order.
pub fn commit_free() -> bool {
    FREEZE.state.load(Acquire) == FREE
}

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

/// The raw handle of the kick, for the loop's calls that have none at hand.
static KICK: AtomicU64 = AtomicU64::new(0);

fn kick() {
    let raw = KICK.load(Acquire);
    if raw != 0 {
        let kick = Handle::<Channel>::borrowed(abi::Handle(raw));
        let _ = sys::notify(&kick, 1);
    }
}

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
}

// SAFETY: the worker thread is the only one that touches it.
unsafe impl Sync for HashState {}

static HASH: HashState = HashState {
    walk: UnsafeCell::new(Walk::new()),
    seal: UnsafeCell::new(Seal::new()),
    check: UnsafeCell::new(Check::new()),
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
/// connections wait for init), and the handles of the two notifications.
pub struct Start<'a> {
    pub process: &'a Handle<Process>,
    pub files: Files,
    pub data: Handle<Channel>,
    /// The loop's channel and level: the notification that says a copy ended.
    pub done: Handle<Channel>,
    /// The budget `work` of init's table, if the record has one.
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
    let jobs = sys::channel_create(LEVEL).map_err(|_| "no channel for the thread")?;
    let kick = sys::handle_label(&jobs, Rights::NOTIFY, LABEL_KICK, LEVEL)
        .map_err(|_| "no kick for the thread")?;
    DONE.store(start.done.into_raw().0, Release);
    // The loop's kick, for the calls that order work from where the handle is not at hand.
    JOBS.store(jobs.into_raw().0, Release);
    // The Files and the data session are kept for the thread's life.
    FILES.store(start.files.sessions().0.raw().0, Release);
    core::mem::forget(start.files);
    DATA.store(data.session.into_raw().0, Release);
    MEMORY.store(memory.into_raw().0, Release);
    // The break `break-layerd-copy-in-loop` has no thread: the loop copies in its own steps.
    if cfg!(feature = "break-layerd-copy-in-loop") {
        return Ok(Some(kick));
    }
    // The thread that has the budget stands on CPU 1 (the budget's CPU, which init gives only to an
    // instance that may use it); a thread with none stands on the CPU of the loop.
    let on = if start.budget.is_some() { 2 } else { 0 };
    // SAFETY: STACK is the thread's alone, and the page after the registrar's message buffer is
    // free.
    let create = |cpu: u8| unsafe {
        sys::thread_create_on(
            start.process,
            run,
            STACK.top(),
            0,
            LEVEL,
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
    // its level with no limit, as it ran before the budget: the line says so.
    let _ = rt::budget::bind("layerd", "the worker", budget, &thread);
    sys::thread_start(&thread).map_err(|_| "the thread did not start")?;
    WORKER_THREAD.store(thread.raw().0, Release);
    core::mem::forget(thread);
    KICK.store(kick.raw().0, Release);
    Ok(Some(kick))
}

/// The calls of a copy: the sessions, the window, and the cell, the first of the window.
pub struct Moves {
    files: Files,
    data: Data,
    memory: Handle<Memory>,
}

impl Moves {
    /// The calls from the raw handles `start` left.
    fn from_statics() -> Moves {
        Moves {
            files: Files::from_sessions(Handle::from_raw(abi::Handle(FILES.load(Acquire))), None),
            data: Data::new(Handle::from_raw(abi::Handle(DATA.load(Acquire)))),
            memory: Handle::from_raw(abi::Handle(MEMORY.load(Acquire))),
        }
    }

    /// The part of the cell the data file service writes: one part with no lease.
    fn pwrite_cell(&mut self, handle: u32, offset: u64, count: usize) -> R<usize> {
        self.data.part(handle, offset, count)
    }
}

impl Bulk for Moves {
    fn open_lower(&mut self, path: &[u8]) -> R<u32> {
        self.files
            .open_marked_bytes(path, proto_fs::READ_ONLY)
            .map(|(fd, _)| fd)
    }

    fn read_lower(&mut self, fd: u32, offset: u64, at: usize, len: usize) -> R<usize> {
        self.files
            .read_into(fd, Some(offset), len, &self.memory, at as u64)
    }

    fn cut(&mut self, point: u8) {
        crate::data::stop(point)
    }

    fn cell(&self) -> &[u8] {
        // SAFETY: the window is mapped at `WINDOW_AT` for `WINDOW_BYTES`; this thread reads the cell
        // between its calls, when neither service moves bytes of it.
        unsafe { core::slice::from_raw_parts(WINDOW_AT as *const u8, CELL) }
    }

    fn second_cell(&self) -> &[u8] {
        // SAFETY: as `cell`: the second cell of the window, which no copy uses.
        unsafe { core::slice::from_raw_parts((WINDOW_AT + CELL) as *const u8, CELL) }
    }

    fn close_lower(&mut self, fd: u32) {
        let _ = self.files.close(fd);
    }

    fn open_frozen(&mut self, path: &[u8]) -> R<u32> {
        self.data.open(path, p::READ, 0)
    }

    fn read_frozen(&mut self, handle: u32, offset: u64, at: usize, len: usize) -> R<usize> {
        // The cell is the page `at` of the window: cell 0 is the first `CELL` bytes.
        debug_assert!(at == 0 || at == CELL);
        self.data
            .pread_cell(handle, offset, (at / CELL) as u32, len)
    }

    fn close_frozen(&mut self, handle: u32) {
        let _ = self.data.close(handle);
    }

    fn open_work(&mut self, path: &[u8], mode: u32, ino: u64) -> R<u32> {
        self.data
            .open_numbered(path, p::WRITE | p::CREATE | p::EXCLUSIVE, mode, ino)
    }

    fn write_cell(&mut self, handle: u32, offset: u64, count: usize) -> R<usize> {
        self.pwrite_cell(handle, offset, count)
    }

    fn fsync(&mut self, handle: u32) -> R<()> {
        self.data.fsync(handle)
    }

    fn chown(&mut self, path: &[u8], uid: u32, gid: u32) -> R<()> {
        self.data.chown(path, uid, gid)
    }

    fn chmod(&mut self, path: &[u8], mode: u32) -> R<()> {
        self.data.chmod(path, mode)
    }

    fn utimens(&mut self, path: &[u8], atime: i64, mtime: i64) -> R<()> {
        self.data.utimens(path, atime, mtime)
    }

    fn close(&mut self, handle: u32) -> R<()> {
        self.data.close(handle)
    }

    fn mkdir(&mut self, path: &[u8], mode: u32) -> R<()> {
        self.data.mkdir(path, mode)
    }

    fn stat(&mut self, path: &[u8]) -> R<p::Stat> {
        self.data.stat(path)
    }

    fn open(&mut self, path: &[u8], flags: u32, mode: u32) -> R<u32> {
        self.data.open(path, flags, mode)
    }

    fn write(&mut self, handle: u32, bytes: &[u8]) -> R<usize> {
        self.data.write(handle, bytes)
    }

    fn writers(&mut self, path: &[u8]) -> R<u32> {
        Volume::writers(&mut self.data, path)
    }

    fn read_only(&mut self, path: &[u8]) -> R<()> {
        Volume::read_only(&mut self.data, path)
    }

    fn read_write(&mut self, path: &[u8]) -> R<()> {
        Volume::read_write(&mut self.data, path)
    }

    fn rename(&mut self, from: &[u8], to: &[u8]) -> R<()> {
        self.data.rename(from, to)
    }

    fn unlink(&mut self, path: &[u8]) -> R<()> {
        self.data.unlink(path)
    }

    fn rmdir(&mut self, path: &[u8]) -> R<()> {
        self.data.rmdir(path)
    }

    fn read_dir_attr(&mut self, handle: u32, out: &mut [u8; BATCH_BYTES]) -> R<(usize, bool)> {
        Volume::read_dir_attr_raw(&mut self.data, handle, out)
    }

    fn read(&mut self, handle: u32, out: &mut [u8]) -> R<usize> {
        Volume::read(&mut self.data, handle, out)
    }
}

extern "C" fn run(_: u64) -> ! {
    let jobs = Handle::<Channel>::borrowed(abi::Handle(JOBS.load(Acquire)));
    let done = Handle::<Channel>::borrowed(abi::Handle(DONE.load(Acquire)));
    let mut moves = Moves::from_statics();
    let mut copier = Copier::new();
    let mut turns = Turns::new();
    let mut running: Option<Running> = None;
    loop {
        take_orders(&mut copier);
        // A write of COMPOSITION goes first.
        if let Some(order) = take_freeze() {
            let ended = freeze::commit(&mut moves, &order);
            // SAFETY: the place is TAKEN: the loop does not look at it before the store below.
            unsafe { *FREEZE.ended.get() = Some(ended) };
            FREEZE.state.store(ENDED, Release);
            let _ = sys::notify(&done, 1);
            continue;
        }
        // The break `break-layerd-hash-in-loop` leaves the hash jobs to the loop (`inline_hash`).
        let hash = load_active()
            || (!cfg!(feature = "break-layerd-hash-in-loop")
                && (running.is_some() || waiting_job().is_some()));
        match turns.next(copier.busy() > 0, hash) {
            Turn::Idle => {
                // Nothing to do: wait for the loop's kick. A kick that came since the look at the
                // orders is still pending.
                let _ = sys::receive(&jobs);
            }
            Turn::Hash => {
                // The loop waits for a load: it goes first.
                let told = if load_active() {
                    load_turn(&mut moves)
                } else {
                    hash_turn(&mut moves, &mut running)
                };
                if told {
                    let _ = sys::notify(&done, 1);
                }
            }
            Turn::Copy => {
                if let Some(ended) = copier.turn(&mut moves) {
                    let place = &ORDERS.0[usize::from(ended.place)];
                    // SAFETY: the place is TAKEN: the loop does not look at it before the store
                    // below.
                    unsafe { *place.ended.get() = Some(ended) };
                    place.state.store(ENDED, Release);
                    let _ = sys::notify(&done, 1);
                }
            }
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
    let (walk, seal, check) = unsafe {
        (
            &mut *HASH.walk.get(),
            &mut *HASH.seal.get(),
            &mut *HASH.check.get(),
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
                check.start(order.layer, order.root);
                check.set_chain(&order.roots[..usize::from(order.roots_n)], order.chain);
                RUNNING.store(2, Release);
            }
        }
        PROGRESS.store(0, Release);
        *running = Some(Running { place, order });
        return false;
    };
    let slot = &JOB_PLACES.0[job.place];
    // A check that runs keeps its turn when a seal is ordered: the seal goes ahead of the checks that
    // wait, between two layers (`turns::pick`). Only the loop's word to stop ends it early.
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
    let mut moves = Moves::from_statics();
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
    let mut moves = Moves::from_statics();
    // SAFETY: as above.
    let running = unsafe { &mut *HELD.0.get() };
    hash_turn(&mut moves, running);
    core::mem::forget(moves);
    running.is_some() || waiting_job().is_some()
}
