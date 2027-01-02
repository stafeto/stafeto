// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the two threads share: the table of jobs. The main thread (the loop of the service) fills a
//! free job with a request and marks it QUEUED; the worker thread takes the oldest QUEUED job, runs it
//! on the volume, fills the reply and marks it DONE; the main thread sends the reply and frees the job.
//! Each state change is a release store and each look at it an acquire load, so the thread that sees a
//! state sees the bytes that went before it.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use proto_data as p;

/// A static the threads share by the rules above.
pub struct Shared<T>(UnsafeCell<T>);
// SAFETY: the rules above give each access one thread at a time.
unsafe impl<T> Sync for Shared<T> {}

impl<T> Shared<T> {
    pub const fn new(value: T) -> Shared<T> {
        Shared(UnsafeCell::new(value))
    }

    pub fn get(&self) -> *mut T {
        self.0.get()
    }
}

pub use datafs::admit::JOBS;

pub const FREE: u8 = 0;
pub const QUEUED: u8 = 1;
pub const DONE: u8 = 2;
/// A job the worker found held back (it waits for a lease): the worker marks and unmarks it, the
/// request thread counts it with the queued jobs. A PARKED job is still in the queue.
pub const PARKED: u8 = 3;

/// What a job is: a request of a session, or the close of what a session held.
pub const REQUEST: u8 = 0;
pub const GONE: u8 = 1;
/// The binding of a session that passed VERIFY_SESSION ends (`Server::unbind`): the request thread
/// queues it with no reply to send, before it answers the loader.
pub const UNBIND: u8 = 2;

pub struct Job {
    pub state: AtomicU8,
    /// The order of arrival: the worker takes the lowest.
    pub ticket: AtomicU64,
    /// The instant the job was queued, in nanoseconds (`datafs::watch`).
    pub queued_at: AtomicU64,
    /// The loop's stalled time when the job was queued (`loop_stalled`), for the client time of a
    /// lease.
    pub stalled: AtomicU64,
    /// The program of the request has ended (`gone`, stafeto#1950): the worker answers it without
    /// running it. Set by the request thread while the job is in flight, cleared when it is queued.
    pub ended: AtomicBool,
    pub kind: u8,
    pub owner: u64,
    /// The root the owner counts under (`roots`), as the request thread read it when it queued
    /// the job: its number and whether it is an expenditure root.
    pub root: u64,
    pub expense: bool,
    /// The label the request thread made for the call (CLONE, EXPORT) or read from the pass the call
    /// brought (ADOPT); 0 for the rest.
    pub aux: u64,
    /// The raw handle of the identity session (BIND, SESSION) or the offered session
    /// (VERIFY_SESSION) the request brought, which the request thread keeps open until the job is
    /// done; 0 for the rest.
    pub carried: u64,
    pub request_len: usize,
    pub request: [u8; abi::MESSAGE_MAX],
    pub reply_len: usize,
    pub reply: [u8; abi::MESSAGE_MAX],
}

impl Job {
    const fn new() -> Job {
        Job {
            state: AtomicU8::new(FREE),
            ticket: AtomicU64::new(0),
            queued_at: AtomicU64::new(0),
            stalled: AtomicU64::new(0),
            ended: AtomicBool::new(false),
            kind: REQUEST,
            owner: 0,
            root: 0,
            expense: false,
            aux: 0,
            carried: 0,
            request_len: 0,
            request: [0; abi::MESSAGE_MAX],
            reply_len: 0,
            reply: [0; abi::MESSAGE_MAX],
        }
    }
}

pub static TABLE: Shared<[Job; JOBS]> = Shared::new([const { Job::new() }; JOBS]);

/// The jobs, through a raw pointer so that the two threads never hold a reference to the whole
/// table at once: each looks only at the jobs its state names.
pub fn job(i: usize) -> *mut Job {
    // SAFETY: `i` is within the table; the pointer is not dereferenced here.
    unsafe { core::ptr::addr_of_mut!((*TABLE.get())[i]) }
}

pub fn state(i: usize) -> &'static AtomicU8 {
    // SAFETY: the atomic is read and written through shared references only.
    unsafe { &(*job(i)).state }
}

pub fn ended_flag(i: usize) -> &'static AtomicBool {
    // SAFETY: as in `state`.
    unsafe { &(*job(i)).ended }
}

/// A walk of the volume is on, or owed to a client that was told WALKING: the worker sets it before
/// the reply that says WALKING goes out and clears it first when the walk is over, and only then
/// wakes the request thread (`datafs::walkwait`).
pub static WALK_PENDING: AtomicBool = AtomicBool::new(false);
/// The request thread raises the worker to its ceiling while this is set, for one job: a request above
/// the programs or the look at the worker's progress sets it (`queue`, `watch_worker`), the worker
/// ends it after a unit of work of that job and wakes the request thread.
pub static BOOST: datafs::watch::Raise = datafs::watch::Raise::new();
/// True until the worker has opened the volume or given up.
pub static STARTING: AtomicBool = AtomicBool::new(true);
/// Whose the held jobs are while the start goes on (`datafs::start`).
pub static START: datafs::start::Gate = datafs::start::Gate::new();
/// The volume is mounted: requests may be served.
pub static READY: AtomicBool = AtomicBool::new(false);

/// The stop notice came: no new request is taken, the worker drains its queue. The stuck-job
/// watch does not fire while this is set (`datafs::watch::must_exit`): a drain that waits on the
/// disk is the stop at work. The disk calls of the stop still stamp `PROGRESS`.
pub static STOPPING: AtomicBool = AtomicBool::new(false);
/// The exit code when the disk refused a commit: a new instance mounts the volume
/// again, and init never marks the service broken for it (`follows_exit` of its record).
pub const REFUSED_COMMIT: u64 = 7;
/// The disk refused a part of a commit (`Fs::commit_failed`): the tree in memory is not to be trusted, and
/// the service ends once the replies are out, so that init starts one that mounts the volume again.
pub static REFUSED: AtomicBool = AtomicBool::new(false);
/// The disk is lost until the machine starts again. No mount brings the volume back, so a refused commit does not
/// end the service: it stays and answers IO.
pub static DISK_LOST: AtomicBool = AtomicBool::new(false);
/// The counter tick of the stop notice, stored before `STOPPING`; 0 means not yet.
pub static STOP_AT: AtomicU64 = AtomicU64::new(0);
/// The jobs the worker finished since the stop notice.
pub static STOP_JOBS: AtomicU64 = AtomicU64::new(0);
/// The worker put the volume away.
pub static UNMOUNTED: AtomicBool = AtomicBool::new(false);

/// The worker is in a walk of the volume (the first one after the mount, or a refresh in the idle):
/// it runs for as long as the volume needs, and every disk call of it stamps `PROGRESS`, so the
/// look at the worker (`datafs::watch`) sees steady progress while it lasts. A stop notice ends it
/// at its next disk call.
pub static WALKING: AtomicBool = AtomicBool::new(false);
/// The walk in progress may give way to a job that is queued: its next read fails, the job is
/// served, and the walk is tried again after the queue has been quiet for a while (`YIELDED` says it was
/// this).
pub static YIELD_OK: AtomicBool = AtomicBool::new(false);
pub static YIELDED: AtomicBool = AtomicBool::new(false);

/// The numbers of the leases held, which the worker publishes after each job and the request thread
/// reads to admit the part of a live lease outside the shares (0: a free slot).
pub static LIVE_LEASES: [AtomicU32; p::LEASES] = [const { AtomicU32::new(0) }; p::LEASES];
/// The session that holds each lease of `LIVE_LEASES`, written before its number.
pub static LIVE_OWNERS: [AtomicU64; p::LEASES] = [const { AtomicU64::new(0) }; p::LEASES];

/// A job waits in the queue, runnable or parked.
pub fn waiting_job(i: usize) -> bool {
    matches!(state(i).load(Ordering::Acquire), QUEUED | PARKED)
}

/// The job with `ticket` is QUEUED: it waits for nothing but the worker, by the worker's last look at
/// the queue.
pub fn ready_ticket(ticket: u64) -> bool {
    (0..JOBS).any(|i| {
        state(i).load(Ordering::Acquire) == QUEUED
            // SAFETY: the ticket is set before the state is released and read through the atomic.
            && unsafe { (*job(i)).ticket.load(Ordering::Acquire) } == ticket
    })
}

/// A job is QUEUED: the main thread has queued it and the worker has not finished it. The job the
/// worker is in keeps this state until it is DONE.
pub fn queued_job() -> bool {
    (0..JOBS).any(|i| state(i).load(Ordering::Acquire) == QUEUED)
}

/// The server's tables (descriptions, open files, sessions, the memory of directories): about 50 KiB,
/// too much for the worker's stack, which overflowed when they lived there. The worker's alone.
pub static SERVER: Shared<datafs::server::Server> = Shared::new(datafs::server::Server::new());

/// The memory of the volume: littlefs's state, its caches and the buffers of the open files.
pub static STORAGE: Shared<datafs::Storage> = Shared::new(datafs::Storage::new());

/// The instant of the last disk call or job the worker completed (`datafs::watch`).
pub static PROGRESS: datafs::watch::Progress = datafs::watch::Progress::new();

/// The number of the next request.
pub static TICKET: AtomicU64 = AtomicU64::new(1);

pub fn next_ticket() -> u64 {
    TICKET.fetch_add(1, Ordering::Relaxed)
}

/// The root each session counts under, which the worker publishes after each job and the request
/// thread reads to count the jobs by root (`datafs::roots`).
pub static ROOTS: datafs::roots::Roots<{ datafs::server::SESSIONS }> = datafs::roots::Roots::new();

/// The label of the notification the worker gives the main thread (a job is done), and of the kick
/// the main thread gives the worker (a job is queued).
pub const LABEL_DONE: u64 = 0x4446_0001;
pub const LABEL_KICK: u64 = 1;

/// The status of a reply for a request the service cannot take now.
pub fn busy() -> proto_wire::Status {
    proto_wire::Status::Kernel(abi::Error::WouldBlock)
}

pub const NOT_READY: u32 = p::NOT_READY;

/// The raw handle of the loop's own budget (0 while it has none).
pub static SERVE_BUDGET: AtomicU64 = AtomicU64::new(0);

/// The time the loop has stood stalled so far, in nanoseconds on a counter that only grows: its
/// budget (100 us in each 10 ms) ran out as many times as the kernel counted overruns, and each one
/// kept the loop at its low level up to a period, which delays its replies and its take of the next
/// part. The builds of the probes read it for the line of a call in parts (`Server::set_stalled`):
/// one call of the kernel; 0 with no budget, and 0 in every other build.
pub fn loop_stalled() -> u64 {
    if !cfg!(any(feature = "steps", feature = "probe-lapse")) {
        return 0;
    }
    let raw = SERVE_BUDGET.load(Ordering::Acquire);
    if raw == 0 {
        return 0;
    }
    let budget = rt::Handle::<rt::handle::Budget>::borrowed(abi::Handle(raw));
    let Ok(info) = rt::sys::budget_info(&budget) else {
        return 0;
    };
    info.overruns
        .saturating_mul(rt::time::ticks_to_ns(info.period))
}
