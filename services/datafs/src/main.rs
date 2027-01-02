// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The data file service: the files of the volume mounted at `/data` (proto_data), two threads of one
//! process. The main thread is the loop of a service (rt::service): it takes a request, copies it into
//! a job and defers the reply, so a step is a copy of at most 1 KiB and stays short whatever the disk
//! does; it answers the heartbeat and sends the reply of each job the worker has finished. The worker
//! thread (`worker.rs`, level 33 under its budget, 30 without one) picks the data partition, mounts
//! littlefs on it and runs the jobs in the order they came, waiting in calls to the disk service. A
//! session that goes has what it held closed by a job of the worker.

#![no_std]
#![no_main]

mod clock;
mod identity;
#[cfg(feature = "read-cost")]
mod readcost;
mod shared;
mod stats;
mod window;
mod worker;

use abi::{Rights, Source};
use core::sync::atomic::Ordering::{Acquire, Release};
use datafs::admit::{self, Adopt, Fifo, Forgotten, Held, Wait};
// `OWN` marks the labels the service gives itself (the clones of CLONE and the passes of EXPORT),
// which no label of init has; the rest of such a label is a count that is never used twice. The
// server makes no session for one that has ended.
use proto_data::{METHODS as DATA_METHODS, Method, OWN, VERSION};
use proto_init::ServiceArgs;
use proto_wire::Status;
use rt::handle::{Any, Channel, Memory, Outgoing, Process};
use rt::service::{Answer, Config, Heartbeat, Notice, Pending, Request, Service, Session};
use rt::{Handle, sys};
use shared::*;

rt::entry!(main);

/// The sessions the loop keeps: the processes of POSIX that use `/data`, and the services beside,
/// and the root channel, which holds a session of its own like any label that sends.
const SESSIONS: usize = datafs::server::SESSIONS + 1;

/// The codes of a start that failed.
const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 3;
const BUDGET: u64 = 4;
const STOPPED: u64 = 5;
const STUCK: u64 = 6;

/// Under the feature `steps`, at each heartbeat in which the loop's budget overran again: the CPU
/// the loop's budget has charged since the last line, the time since it, and the overruns the kernel
/// counted, `datafs: serve ran <us> us in <ms> ms, <n> overruns, <m> in this span`. The share the
/// loop takes of its CPU is `ran` over the span; the budget is 100 us in each 10 ms (1 %).
#[cfg(feature = "steps")]
fn serve_line() {
    use core::sync::atomic::AtomicU64;
    static LAST: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    let raw = SERVE_BUDGET.load(Acquire);
    if raw == 0 {
        return;
    }
    let budget = Handle::<rt::handle::Budget>::borrowed(abi::Handle(raw));
    let Ok(info) = sys::budget_info(&budget) else {
        return;
    };
    let now = rt::time::ticks_to_ns(rt::time::now());
    let before = LAST[2].load(Acquire);
    if info.overruns == before {
        return;
    }
    let (ran, at) = (LAST[0].load(Acquire), LAST[1].load(Acquire));
    LAST[0].store(info.ran, Release);
    LAST[1].store(now, Release);
    LAST[2].store(info.overruns, Release);
    rt::println!(
        "datafs: serve ran {} us in {} ms, {} overruns, {} in this span",
        rt::time::ticks_to_ns(info.ran.saturating_sub(ran)) / 1000,
        now.saturating_sub(at) / 1_000_000,
        info.overruns,
        info.overruns - before
    );
}

/// No session: the worker makes it (`worker::connect_disk`). The break connects here, before
/// REGISTER, where init's hold of the call keeps this thread from registering and beating.
fn early_session(_parent: &Handle<Channel>) -> abi::Handle {
    #[cfg(feature = "break-datafs-connect-first")]
    if let Ok(session) = rt::service::connect(_parent, "datadisk") {
        return session.into_raw();
    }
    abi::Handle(0)
}

fn main(_: u64) -> u64 {
    let Ok(mut s) = rt::startup() else {
        return NO_START_DATA;
    };
    if let Ok(console) = s.take::<rt::handle::Resource>("console") {
        rt::console::set(console);
    }
    let serve = rt::budget::take(&mut s, rt::budget::SERVE);
    #[cfg(feature = "probe-disk-delay")]
    rt::println!("datafs: read floor {} us", worker::PROBE_DISK_DELAY_US);
    let work = rt::budget::take(&mut s, worker::WORK);
    let args = ServiceArgs::read(s.args()).ok();
    let level = sys::thread_info(&s.thread).map_or(1, |info| info.base);
    let Ok(channel) = sys::channel_create(1) else {
        return NOT_REGISTERED;
    };
    if rt::service::register(&s.parent, &channel).is_err() {
        return NOT_REGISTERED;
    }
    // The notification the worker gives when a job is done, and the channel it waits on for a kick.
    let Ok(done) = sys::handle_label(
        &channel,
        Rights::NOTIFY | Rights::TRANSFER,
        LABEL_DONE,
        level,
    ) else {
        return NOT_REGISTERED;
    };
    // The same notification for the service itself, when it leaves finished jobs for a later step.
    let Ok(again) = sys::handle_label(
        &channel,
        Rights::NOTIFY | Rights::TRANSFER,
        LABEL_DONE,
        level,
    ) else {
        return NOT_REGISTERED;
    };
    // The worker is made first: its level is known when its budget is bound, and its channel and
    // kick stand at that level.
    let Ok(thread) = worker::prepare(&s.process, work) else {
        return NOT_REGISTERED;
    };
    let Ok(jobs) = sys::channel_create(worker::level()) else {
        return NOT_REGISTERED;
    };
    let Ok(kick) = sys::handle_label(&jobs, Rights::NOTIFY, LABEL_KICK, worker::level()) else {
        return NOT_REGISTERED;
    };
    for (i, raw) in [
        (worker::PROCESS, s.process.raw()),
        // The worker connects to the disk service: init holds that call until the service is
        // ready, and this thread registers and beats meanwhile (stafeto#431).
        (worker::BLK_SESSION, early_session(&s.parent)),
        (worker::WAKE, done.into_raw()),
        (worker::PARENT, s.parent.raw()),
    ] {
        worker::RAW[i].store(raw.0, Release);
    }
    worker::INSTANCE.store(args.map_or(0, |a| a.instance), Release);
    worker::JOBS_CHANNEL.store(jobs.into_raw().0, Release);
    // The loop works under a budget from here on: the first touch of a page of the table of jobs
    // or of the volume's memory is a fault the kernel serves, and it must not land in a step.
    touch(
        TABLE.get().cast::<u8>(),
        core::mem::size_of::<[Job; JOBS]>(),
    );
    touch(
        STORAGE.get().cast::<u8>(),
        core::mem::size_of::<datafs::Storage>(),
    );
    let generations = generation_page(&s.process);
    if worker::begin(&thread).is_err() {
        return NOT_REGISTERED;
    }
    // The break `break-datafs-worker-at-programs` lends nothing either: the level of the layer
    // service's requests would take the worker back above the programs.
    let ceiling = if cfg!(feature = "break-datafs-worker-at-programs") {
        worker::level()
    } else {
        levels::DATAFS_WORKER.ceiling
    };
    let lend = rt::lend::Lend::new(worker::level(), ceiling);
    #[cfg(feature = "steps")]
    {
        rt::service::report_steps(17);
        rt::service::table_steps_from(16);
    }
    let mut service = Datafs {
        generations,
        parent: Handle::borrowed(s.parent.raw()),
        channel: Handle::borrowed(channel.raw()),
        level,
        next_label: 1,
        kick,
        again,
        pending: [const { None }; JOBS],
        outgoing: [const { None }; JOBS],
        // The handle stays for the life of the service: the loop changes the worker's level.
        worker: core::mem::ManuallyDrop::new(thread),
        lend,
        lent: 0,
        asked: [0; JOBS],
        carried: [const { None }; JOBS],
        outside: [0; JOBS],
        forgotten: Forgotten::new(),
        waiting: Fifo::new(),
        walkers: datafs::walkwait::Waiters::new(),
        shed_count: (0, 0, 0),
        lends: datafs::lends::Lends::new(),
        made: 0,
        ready: false,
        since: 0,
        raised_at: 0,
        beats: datafs::watch::Beats::new(),
        started_ns: rt::time::ticks_to_ns(rt::time::now()),
    };
    let config = Config {
        issued: 0,
        heartbeat: Some(Heartbeat {
            to: &s.parent,
            period_ns: args.map_or(0, |a| a.period_ns),
            priority: level,
        }),
    };
    // The loop is this thread: it works under its budget from here on, and a budget the kernel
    // refuses is a start error, since the thread would run without a limit.
    match rt::budget::bind("datafs", rt::budget::SERVE, serve, &s.thread) {
        Err(_) => return BUDGET,
        Ok(Some(kept)) => {
            SERVE_BUDGET.store(kept.raw().0, Release);
            core::mem::forget(kept);
        }
        Ok(_) => {}
    }
    // The root of the service goes to the process service, which gives a copy of it to every
    // process that asks (TakeRoot) and to the loader of a set-ID program (LoaderRoot). A thread
    // registers it: the connection to the process service waits in init until it has started, and
    // the loop must not wait for it.
    PARENT.store(s.parent.raw().0, core::sync::atomic::Ordering::Release);
    CHANNEL.store(channel.raw().0, core::sync::atomic::Ordering::Release);
    LEVEL.store(u64::from(level), core::sync::atomic::Ordering::Release);
    // SAFETY: REGISTRAR is the registrar's alone, and the page after the worker's message buffer
    // is free.
    let registrar = unsafe {
        sys::thread_create(
            &s.process,
            register_root,
            REGISTRAR
                .guard(&s.process)
                .expect("the guard of a thread\'s stack"),
            0,
            level,
            abi::Policy::Fifo,
            REGISTRAR_BUFFER,
        )
    };
    match registrar {
        Ok(thread) if sys::thread_start(&thread).is_ok() => core::mem::forget(thread),
        _ => rt::println!(
            "datafs: no thread to register the root; programs get no session until it is registered"
        ),
    }
    let _ = rt::service::run::<Datafs, SESSIONS, 0>(&channel, &mut service, config);
    STOPPED
}

/// The registrar thread: the connection to init, the loop's channel and its level, which the root
/// is made from, and the thread's stack and message buffer (the page after the worker's).
static PARENT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static CHANNEL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static LEVEL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
static REGISTRAR: rt::GuardedStack<{ 16 * 1024 }> = rt::GuardedStack::new();
const REGISTRAR_BUFFER: usize = abi::INIT_MSGBUF as usize + 2 * 4096;

extern "C" fn register_root(_: u64) -> ! {
    let parent = Handle::<Channel>::borrowed(abi::Handle(
        PARENT.load(core::sync::atomic::Ordering::Acquire),
    ));
    let channel = Handle::<Channel>::borrowed(abi::Handle(
        CHANNEL.load(core::sync::atomic::Ordering::Acquire),
    ));
    let level = LEVEL.load(core::sync::atomic::Ordering::Acquire) as u8;
    rt::roots::keep(&parent, &channel, proto_data::ROOT, level, "datafs")
}

/// Writes a zero into each page of the `len` bytes at `base`, so that every page is mapped. It runs
/// before the worker thread starts: no one else uses the memory yet, and the bytes are zeros.
fn touch(base: *mut u8, len: usize) {
    let mut at = 0;
    while at < len {
        // SAFETY: `at` is within the static; the bytes are zeros and no other thread runs yet.
        unsafe { base.add(at).write(0) };
        at += PAGE;
    }
    // The memory may be read through the pointer from here on: the writes stay.
    core::hint::black_box(base);
}

const PAGE: usize = 4096;

/// The labels whose close waits for a free job: everything that can close while the table is full
/// (`admit::closers`). A label that does not fit is lost, and with it a session's descriptions.
const FORGOTTEN: usize = admit::closers(SESSIONS, datafs::server::PASSES, JOBS);
const _: () = assert!(SESSIONS == datafs::server::SESSIONS + 1);
const _: () = assert!(FORGOTTEN >= SESSIONS + datafs::server::PASSES + 3 * JOBS);

/// The finished jobs the main thread answers in one step; the rest follow in later steps.
const SETTLE_AT_ONCE: usize = 4;

fn generation_page(process: &Handle<Process>) -> Option<Handle<Memory>> {
    // The page after the credential generations, separate from client windows.
    const AT: usize = 0x58_3000_2000;
    let memory = sys::mem_create(4096).ok()?;
    sys::mem_map(process, &memory, 0, 4096, AT, abi::Access::ReadWrite).ok()?;
    // SAFETY: a fresh zeroed aligned page mapped for the service lifetime.
    // Only this thread accesses SERVER before worker::begin.
    unsafe {
        (*SERVER.get()).publish_generations(&*(AT as *const proto_data::generations::Page));
    }
    Some(memory)
}

struct Datafs {
    /// The start of this instance, the monotonic clock: STATS counts from it.
    started_ns: u64,
    generations: Option<Handle<Memory>>,
    parent: core::mem::ManuallyDrop<Handle<Channel>>,
    /// The service's own channel, for the labelled copies it gives away.
    channel: core::mem::ManuallyDrop<Handle<Channel>>,
    /// The priority of the slots of those copies: the thread's base priority.
    level: u8,
    next_label: u64,
    kick: Handle<Channel>,
    /// The worker thread, and the levels lent to it (`relend`): `asked` is the level of each
    /// job's request, `lent` the highest of them that `lend` counts now.
    worker: core::mem::ManuallyDrop<Handle<rt::handle::Thread>>,
    lend: rt::lend::Lend,
    lent: u8,
    asked: [u8; JOBS],
    /// A notification of the service to itself with the label of the worker's.
    again: Handle<Channel>,
    /// The deferred reply of each job in flight.
    pending: [Option<Pending>; JOBS],
    /// The handle a job's reply carries when the worker says yes: the session of CLONE, the pass of
    /// EXPORT. A job the worker refuses lets it go.
    outgoing: [Option<(Held, Handle<Any>)>; JOBS],
    /// The handle a request brought for its job to use (the identity session of BIND and SESSION),
    /// open until the job is done: the worker works on the raw handle, so the thread keeps it.
    carried: [Option<Handle<Channel>>; JOBS],
    /// The lease whose part a job was admitted for outside the shares, 0 for any other job.
    outside: [u32; JOBS],
    /// The labels that went while every job was in use: what they held closes when a job is free.
    forgotten: Forgotten<FORGOTTEN>,
    /// The SESSION requests of the root channel that wait for a job, first in, first out.
    waiting: Fifo<Waiting, { admit::WAITING_MAX }>,
    /// The notifications of the clients that wait for the end of a walk (`datafs::walkwait`).
    walkers: datafs::walkwait::Waiters<(u8, Handle<Channel>), { datafs::walkwait::WAITERS }>,
    /// The shed of a start past its limit: the requests refused, the steps and the longest of them
    /// in nanoseconds.
    shed_count: (u32, u32, u64),
    /// The levels the service clients lend with LEND (`datafs::lends`).
    lends: datafs::lends::Lends<{ admit::SERVICE_SESSIONS }>,
    /// The sessions and clones of process trees made and not yet closed: the last places of the
    /// table stay for the native clients (`admit::may_make`).
    made: usize,
    /// READY went to init (once the worker's start is over, the volume mounted or not).
    ready: bool,
    /// The instant the worker's start was over (0 while it is not), for the look at the oldest job.
    since: u64,
    /// The instant of the last raise of the worker (`raise`).
    raised_at: u64,
    /// The look of the heartbeats at the raise.
    beats: datafs::watch::Beats,
}

/// A SESSION request of the root channel that waits for a job: the answer to give, the identity
/// session it brought, and the request as it came (a header, `WAITING_BYTES` at most).
struct Waiting {
    pending: Pending,
    brought: Handle<Channel>,
    owner: u64,
    /// The level of the request (`Request::level`), which the worker is lent for its job.
    level: u8,
    request: [u8; WAITING_BYTES],
    len: usize,
}

const WAITING_BYTES: usize = 16;

/// Whether a job of the session is in the table.
fn session_has_job(owner: u64) -> bool {
    // SAFETY: the owner is written before the job is QUEUED and stays until it is FREE.
    (0..JOBS).any(|i| state(i).load(Acquire) != FREE && unsafe { (*job(i)).owner } == owner)
}

/// Whether a job of the session is still to be done.
fn session_has_work(owner: u64) -> bool {
    (0..JOBS).any(|i| {
        !matches!(state(i).load(Acquire), FREE | DONE)
            // SAFETY: as in `session_has_job`.
            && unsafe { (*job(i)).owner } == owner
    })
}

/// The highest level of a program: a request above it raises the worker for one unit of work.
const PROGRAMS_TOP: u8 = levels::POSIX_CEILING - 1;

/// The clock in nanoseconds.
fn now_ns() -> u64 {
    rt::time::ticks_to_ns(rt::time::now())
}

impl Datafs {
    /// The heartbeat proves the worker as well as the request thread: while a job is in the table
    /// and no disk call and no job has completed for `STUCK_NS`, the service ends, and init starts a new one.
    fn watch_worker(&mut self) {
        let now = now_ns();
        // A stop looks at the disk calls alone.
        let progress = PROGRESS.last();
        // While the service stops the check is another: each heartbeat gives it more time at init, so it
        // ends by itself once the disk is silent, during the mount too (a stuck exit outside a stop is unchanged).
        let stopping = STOPPING.load(Acquire);
        if stopping {
            let noticed = rt::time::ticks_to_ns(STOP_AT.load(Acquire));
            if datafs::stop::silent(now, noticed, progress) && !UNMOUNTED.load(Acquire) {
                rt::println!("datafs: the disk does not answer, the stop is given up");
                sys::process_exit(STUCK);
            }
        }
        if STARTING.load(Acquire) {
            return;
        }
        let progress = PROGRESS.seen(now);
        if self.since == 0 {
            self.since = now;
        }
        let queued = (0..JOBS)
            .filter(|&i| waiting_job(i))
            // SAFETY: the instant is written before the job is QUEUED; it is read through the atomic.
            .map(|i| unsafe { (*job(i)).queued_at.load(Acquire) });
        let queued: [Option<u64>; JOBS] = {
            let mut it = queued;
            core::array::from_fn(|_| it.next())
        };
        let queued = queued.into_iter().flatten();
        // A worker kept off the CPU by a busy real-time thread is raised until a unit of work
        // of its oldest job is made: a long job does not run at the ceiling. A unit that takes longer (a walk
        // made in one piece) loses the raise at the first beat that sees a disk call of it, or at
        // the second when the raised job still waits behind it (`datafs::watch::Beats`).
        if BOOST.is_set() {
            if self
                .beats
                .must_end(&BOOST, progress > self.raised_at, ready_ticket)
            {
                BOOST.clear();
                self.relend();
            }
        } else if datafs::watch::must_boost(stopping, now, self.since, progress, queued.clone()) {
            // For the oldest job: a step of idle work that was kept off the CPU leaves the raise to it.
            let oldest = (0..JOBS)
                .filter(|&i| waiting_job(i))
                // SAFETY: as above.
                .map(|i| unsafe { (*job(i)).ticket.load(Acquire) })
                .min();
            if let Some(ticket) = oldest {
                self.raise(ticket);
            }
            self.relend();
        }
        if datafs::watch::must_exit(
            stopping,
            now,
            self.since,
            progress,
            queued,
            datafs::watch::STUCK_NS,
        ) {
            rt::println!(
                "datafs: no disk call and no job completed in 20 s with a job waiting, the service ends"
            );
            sys::process_exit(STUCK);
        }
    }

    fn free_job(&self) -> Option<usize> {
        (0..JOBS).find(|&i| state(i).load(Acquire) == FREE && self.pending[i].is_none())
    }

    /// Raises the worker to its ceiling until a unit of work of the job `ticket`, or of any
    /// for `Raise::ANY` (`BOOST`).
    fn raise(&mut self, ticket: u64) {
        self.raised_at = now_ns();
        if !BOOST.is_set() {
            self.beats.restart();
        }
        BOOST.set(ticket);
    }

    /// Lends the worker the highest level among the requests whose jobs are not done, and takes it
    /// back when they are (`rt::lend`, `admit::worker_level`). A job with no client has level 0 and
    /// lends nothing.
    fn relend(&mut self) {
        let jobs = admit::lent_level((0..JOBS).map(|i| {
            let to_do = !matches!(state(i).load(Acquire), FREE | DONE);
            (to_do, self.asked[i])
        }));
        let waiters = self.walkers.highest(|(level, _)| *level);
        let lend = self.lends.level(
            session_has_work,
            WALK_PENDING.load(core::sync::atomic::Ordering::SeqCst),
        );
        // Nobody waits: a raise set as the last work ended goes.
        if waiters == 0
            && lend == 0
            && (0..JOBS).all(|i| matches!(state(i).load(Acquire), FREE | DONE))
        {
            BOOST.clear();
        }
        let boost = BOOST.is_set().then_some(levels::DATAFS_WORKER.ceiling);
        let want = admit::worker_level(jobs, waiters, lend, boost, PROGRAMS_TOP);
        if want != self.lent {
            self.lend.remove(self.lent);
            self.lend.add(want);
            self.lent = want;
        }
        self.lend.apply(&self.worker);
    }

    /// Fills job `i` and hands it to the worker; `level` is the level of the request.
    fn queue(&mut self, i: usize, kind: u8, owner: u64, aux: u64, level: u8, bytes: &[u8]) {
        // SAFETY: the job is FREE: the worker does not touch it until it is QUEUED.
        let job = unsafe { &mut *job(i) };
        job.kind = kind;
        job.owner = owner;
        job.ended.store(false, Release);
        self.outside[i] = 0;
        (job.root, job.expense) = ROOTS.root_of(owner);
        job.aux = aux;
        job.carried = self.carried[i].as_ref().map_or(0, |h| h.raw().0);
        job.request_len = bytes.len();
        job.request[..bytes.len()].copy_from_slice(bytes);
        let ticket = next_ticket();
        job.ticket.store(ticket, Release);
        // The loop's stalled time at the arrival, when a lease is live: the client time of a part
        // leaves it out. One call of the kernel, and only while a call in parts runs.
        let live = LIVE_LEASES.iter().any(|l| l.load(Acquire) != 0);
        job.stalled
            .store(if live { loop_stalled() } else { 0 }, Release);
        job.queued_at.store(now_ns(), Release);
        state(i).store(QUEUED, Release);
        // The level goes to the worker before the kick, and the raise after the job is in the table
        // (`Raise::end_of_idle_step`).
        self.asked[i] = level;
        if level > PROGRAMS_TOP {
            self.raise(ticket);
        }
        self.relend();
        stats::kicked();
        let _ = sys::notify(&self.kick, 1);
    }

    /// The closes of the sessions that went and found no job free. At most `SETTLE_AT_ONCE` go in one
    /// step; when more wait and jobs are free, the service tells itself again and the rest follow.
    fn close_forgotten(&mut self) {
        let mut queued = 0;
        while !self.forgotten.is_empty() {
            let Some(i) = self.free_job() else { return };
            if queued == SETTLE_AT_ONCE {
                let _ = sys::notify(&self.again, 1);
                return;
            }
            queued += 1;
            if let Some(owner) = self.forgotten.pop() {
                self.queue(i, GONE, owner, 0, 0, &[]);
            }
        }
    }

    /// A new label of the service's own and a copy of its channel that carries it, with `rights`.
    fn make(&mut self, rights: Rights, pass: bool) -> Result<(u64, Handle<Any>), Status> {
        if !pass && !admit::may_make(self.made, SESSIONS) {
            // The last places of the table are the native clients': the answer is the service's
            // own TABLE_FULL, which the layer maps like a full table.
            return Err(proto_data::code(proto_data::TABLE_FULL));
        }
        let label = if pass {
            proto_data::PASS | self.next_label
        } else {
            OWN | self.next_label
        };
        let copy =
            sys::handle_label(&self.channel, rights, label, self.level).map_err(Status::Kernel)?;
        self.next_label += 1;
        self.made += usize::from(!pass);
        Ok((label, copy.erase()))
    }

    /// A free job for a request of `owner`: None when the table is full, the session has its share
    /// in flight, or its root has (the sessions of one process tree share `ROOT_JOBS`: no session
    /// and no tree fills the table alone).
    fn job_for(&self, owner: u64, holder: bool) -> Option<usize> {
        let (root, expense) = ROOTS.root_of(owner);
        let (mut mine, mut tree) = (0, 0);
        for j in (0..JOBS).filter(|&j| state(j).load(Acquire) != FREE) {
            // SAFETY: the owner and the root are written before the job is QUEUED and stay until
            // it is FREE.
            let (o, r, e) = unsafe { ((*job(j)).owner, (*job(j)).root, (*job(j)).expense) };
            mine += usize::from(o == owner);
            tree += usize::from(r == root && e == expense);
        }
        let free = (0..JOBS)
            .filter(|&j| state(j).load(Acquire) == FREE && self.pending[j].is_none())
            .count();
        admit::admit(admit::Load {
            free_job: self.free_job(),
            free,
            mine,
            tree,
            native: proto_data::is_service(owner),
            holder,
        })
    }

    /// ADOPT: the handle of the request is a pass of the service; its label goes to the worker, which
    /// knows the description. The thread keeps the pass until the worker answers: a refusal for a
    /// limit leaves the pass unspent and it goes back in the reply (`admit::carries`), and so does
    /// the pass of a request that found no job free.
    fn adopt(&mut self, r: &mut Request<'_>) -> Answer {
        let owner = r.label();
        let job = self.job_for(owner, false);
        match admit::adopt_plan(r.handles.len(), job.is_some()) {
            Adopt::BadSize => return Answer::Status(Status::BadSize),
            Adopt::GiveBack | Adopt::Queue => {}
        }
        let Ok(pass) = r.handles.take::<Channel>(0) else {
            return Answer::Status(Status::Kernel(abi::Error::WrongType));
        };
        let Ok(label) = sys::copy_label(&self.channel, &pass) else {
            return Answer::Status(proto_data::code(proto_data::BAD_HANDLE));
        };
        let Some(i) = job else {
            if r.reply().u32(busy().code()).is_err() {
                return Answer::Status(busy());
            }
            return Answer::Reply([pass.erase()].into());
        };
        let Some(pending) = r.defer() else {
            return Answer::Status(Status::Kernel(abi::Error::BadState));
        };
        self.pending[i] = Some(pending);
        self.outgoing[i] = Some((Held::Spent, pass.erase()));
        self.queue(i, REQUEST, owner, label, r.level(), r.bytes());
        Answer::Deferred
    }

    /// WINDOW: the one handle of the request is a memory object. The root channel has no window.
    /// The handle goes to the worker in the job's `aux` (raw), which keeps it or closes it; a
    /// request that finds no job free is busy and the handle stays with the request.
    fn window(&mut self, r: &mut Request<'_>, owner: u64) -> Answer {
        if proto_data::is_root(owner) {
            return Answer::Status(proto_data::code(proto_data::IS_ROOT));
        }
        if r.handles.len() != 1 {
            return Answer::Status(Status::BadSize);
        }
        // The kind and the rights come with the message: a device window (the kernel's `Memory`
        // accepts one) or a handle that cannot be mapped both ways is no window.
        match r.handles.info(0) {
            Some((kind, rights)) if admit::window_offered(kind, rights) => {}
            _ => return Answer::Status(proto_data::code(proto_data::INVALID)),
        }
        let Some(i) = self.job_for(owner, false) else {
            return Answer::Status(busy());
        };
        let Ok(memory) = r.handles.take::<Memory>(0) else {
            return Answer::Status(Status::Kernel(abi::Error::WrongType));
        };
        let Some(pending) = r.defer() else {
            return Answer::Status(Status::Kernel(abi::Error::BadState));
        };
        self.pending[i] = Some(pending);
        self.outgoing[i] = None;
        self.carried[i] = None;
        self.queue(i, REQUEST, owner, memory.into_raw().0, r.level(), r.bytes());
        Answer::Deferred
    }

    /// BIND, SESSION and VERIFY_SESSION: the one handle of the request. For BIND it is the caller's
    /// identity session (kept for the job); for SESSION it is that too, and the reply carries a new
    /// session of the service (a label of its own and a copy of the channel); for VERIFY_SESSION it
    /// is the session offered, which goes back in the reply when the worker says it is live. The
    /// result is what `request` takes: the label for the worker, the handle the reply may carry, and
    /// the handle the job uses.
    #[allow(clippy::type_complexity)]
    fn identity_call(
        &mut self,
        r: &mut Request<'_>,
    ) -> Result<(u64, (Option<(Held, Handle<Any>)>, Option<Handle<Channel>>)), Answer> {
        if r.handles.len() != 1 {
            return Err(Answer::Status(Status::BadSize));
        }
        let Ok(brought) = r.handles.take::<Channel>(0) else {
            return Err(Answer::Status(Status::Kernel(abi::Error::WrongType)));
        };
        match Method::from_number(r.method()) {
            Some(Method::Bind) => Ok((0, (None, Some(brought)))),
            Some(Method::Session) => match self.make(Rights::SEND | Rights::TRANSFER, false) {
                Ok(made) => Ok((made.0, (Some((Held::Made, made.1)), Some(brought)))),
                Err(e) => Err(Answer::Status(e)),
            },
            _ => Err(Answer::Status(proto_data::code(proto_data::INVALID))),
        }
    }

    /// VERIFY_SESSION (rule 15, root channel only): the offered session itself comes back when it is
    /// a live session of this service, BAD_HANDLE with no handle otherwise. A handle of this
    /// service's channel has a label here (`copy_label` fails for any other channel), and a handle
    /// held is a channel that lives; the root channel is not a session.
    fn verify_session(&mut self, r: &mut Request<'_>) -> Answer {
        if !proto_data::is_root(r.label()) {
            return Answer::Status(proto_data::code(proto_data::IS_ROOT));
        }
        if r.handles.len() != 1 {
            return Answer::Status(Status::BadSize);
        }
        let Ok(offered) = r.handles.take::<Channel>(0) else {
            return Answer::Status(proto_data::code(proto_data::BAD_HANDLE));
        };
        match sys::copy_label(&self.channel, &offered) {
            // A pass and the session of a native client are not sessions a POSIX client holds.
            Ok(label) if admit::verifiable(label) => {
                // The session came from a loader, for a set-ID program: the identity it was
                // bound to is the parent's, so the worker ends the binding before the program's
                // first request (the queue keeps the order). With no job admitted the session is not
                // vouched for: the loader leaves the slot empty.
                // The job is admitted under the rules of every request, for the label of the
                // session verified: a loop of VERIFY_SESSION on one session takes its share and no
                // more, and leaves the native places and the other roots' alone.
                let Some(i) = self.job_for(label, false) else {
                    return Answer::Status(proto_data::code(proto_data::BAD_HANDLE));
                };
                if r.reply().u32(0).is_err() {
                    return Answer::Status(Status::BadSize);
                }
                self.queue(i, UNBIND, label, 0, r.level(), &[]);
                Answer::Reply([offered.erase()].into())
            }
            _ => Answer::Status(proto_data::code(proto_data::BAD_HANDLE)),
        }
    }

    /// WAIT with `WALK_TICKET`: 0 when no walk is on (the client sends its request again), WALKING
    /// while it is, with the copy of the client's channel held for the end. A table with no place for
    /// the client answers WALKING with nothing held: it asks again after a pause, as before.
    /// STATS: counts of the whole volume, for every session but the root channel.
    fn stats(&mut self, r: &mut Request<'_>) -> Answer {
        if proto_data::is_root(r.label()) {
            return Answer::Status(proto_data::code(proto_data::IS_ROOT));
        }
        if r.body().left() != 0 || !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        if worker::TALLY
            .stats(self.started_ns)
            .write(r.reply())
            .is_err()
        {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply(Outgoing::new())
    }

    fn walk_wait(&mut self, r: &mut Request<'_>, owner: u64) -> Answer {
        let mut body = proto_wire::Reader::new(r.bytes());
        let ticket = proto_wire::Header::read(&mut body)
            .and_then(|_| proto_data::read_wait(body))
            .ok();
        if ticket != Some(proto_data::WALK_TICKET) {
            return Answer::Status(proto_data::code(proto_data::INVALID));
        }
        if r.handles.len() > 1 {
            return Answer::Status(Status::BadSize);
        }
        let brought = if r.handles.len() == 1 {
            match r.handles.take::<Channel>(0) {
                Ok(h) => Some(h),
                Err(_) => return Answer::Status(proto_data::code(proto_data::BAD_HANDLE)),
            }
        } else {
            None
        };
        let level = r.level();
        let brought = brought.map(|h| (level, h));
        let walking = match datafs::walkwait::wait(&mut self.walkers, &WALK_PENDING, owner, brought)
        {
            datafs::walkwait::Plan::Over(_) => false,
            datafs::walkwait::Plan::Held | datafs::walkwait::Plan::Full(_) => true,
        };
        // A client held lends the worker its level (the walk has no job of its own).
        if walking && level > PROGRAMS_TOP {
            self.raise(datafs::watch::Raise::ANY);
        }
        self.relend();
        let code = if walking { proto_data::WALKING } else { 0 };
        if r.reply().u32(code).is_err() {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply(Outgoing::new())
    }

    /// The walk is over (the worker cleared the flag and woke this thread): every client held is told.
    fn tell_walkers(&mut self) {
        if WALK_PENDING.load(core::sync::atomic::Ordering::SeqCst) {
            return;
        }
        self.lends.walk_over(session_has_job);
        while let Some((_, held)) = self.walkers.take() {
            // `break-datafs-walk-wake-lost`: the service drops the copy and tells nobody, so the
            // clients end their waits by the recheck timer.
            if !cfg!(feature = "break-datafs-walk-wake-lost") {
                let _ = sys::notify(&held, 1);
            }
        }
        self.relend();
    }

    /// Sends the reply of every finished job and frees it.
    /// At most `SETTLE_AT_ONCE` replies go in one step, so that a step stays short whatever the worker
    /// has finished; when more are done, the service tells itself again and the rest follow.
    fn settle(&mut self) {
        #[cfg(feature = "read-cost")]
        let cost_from = readcost::now();
        let mut sent = 0;
        let mut more = false;
        for i in 0..JOBS {
            if state(i).load(Acquire) != DONE {
                continue;
            }
            if sent == SETTLE_AT_ONCE {
                more = true;
                break;
            }
            sent += 1;
            // SAFETY: the job is DONE: the worker has finished with it.
            let job = unsafe { &*job(i) };
            let held = self.outgoing[i].take();
            if let Some(pending) = self.pending[i].take() {
                // `admit::carries` says whether the handle goes with the reply or closes.
                let reply = &job.reply[..job.reply_len];
                let handles = match held {
                    Some((how, h)) if admit::carries(how, reply) => [h].into(),
                    _ => Outgoing::new(),
                };
                let _ = pending.answer(reply, handles);
            }
            // The identity session the request brought closes with the job (the worker kept a copy
            // of it for a session that stays bound).
            self.carried[i] = None;
            let owner = job.owner;
            state(i).store(FREE, Release);
            self.lends.job_ended(
                owner,
                session_has_job(owner),
                WALK_PENDING.load(core::sync::atomic::Ordering::SeqCst),
            );
        }
        if more {
            let _ = sys::notify(&self.again, 1);
        }
        self.relend();
        self.release_waiting();
        self.close_forgotten();
        #[cfg(feature = "read-cost")]
        if sent > 0 {
            readcost::add(readcost::SETTLE, cost_from);
            readcost::settled();
        }
    }

    /// LEND: the level of who waits for the requests of a service client (`datafs::lends`).
    fn lend_level(&mut self, r: &mut Request<'_>) -> Answer {
        let mut body = proto_wire::Reader::new(r.bytes());
        let Ok(asked) =
            proto_wire::Header::read(&mut body).and_then(|_| proto_data::read_lend(body))
        else {
            return Answer::Status(Status::BadSize);
        };
        let Some(level) = datafs::lends::accepted(r.label(), asked, r.level()) else {
            return Answer::Status(proto_data::code(proto_data::PERMISSION));
        };
        let walking = WALK_PENDING.load(core::sync::atomic::Ordering::SeqCst);
        self.lends.set(r.label(), level, walking);
        self.relend();
        if r.reply().u32(0).is_err() {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply(Outgoing::new())
    }

    /// Keeps a SESSION request of the root channel until a job is admitted: the answer is deferred
    /// and the identity session it brought is held with it. A request that does not fit the queue
    /// gets busy.
    fn wait(&mut self, r: &mut Request<'_>, owner: u64) -> Answer {
        if r.handles.len() != 1 {
            return Answer::Status(Status::BadSize);
        }
        let bytes = r.bytes();
        if bytes.len() > WAITING_BYTES {
            return Answer::Status(busy());
        }
        let Ok(brought) = r.handles.take::<Channel>(0) else {
            return Answer::Status(Status::Kernel(abi::Error::WrongType));
        };
        let Some(pending) = r.defer() else {
            return Answer::Status(Status::Kernel(abi::Error::BadState));
        };
        let mut request = [0; WAITING_BYTES];
        request[..bytes.len()].copy_from_slice(bytes);
        let waiting = Waiting {
            pending,
            brought,
            owner,
            level: r.level(),
            request,
            len: bytes.len(),
        };
        if let Err(back) = self.waiting.push(waiting) {
            let _ = back
                .pending
                .answer(&busy().code().to_le_bytes(), Outgoing::new());
        }
        Answer::Deferred
    }

    /// A step of the shed of a start past its limit (`datafs::start`): a few held requests get
    /// NOT_READY, the jobs of clients first and then the SESSION requests that wait for a job. The
    /// jobs the service made itself (a close, an unbind) stay for the worker.
    fn shed(&mut self) {
        let from = now_ns();
        let mut answered = 0;
        let code = proto_data::code(proto_data::NOT_READY).code().to_le_bytes();
        let more = START.shed(SETTLE_AT_ONCE, || {
            let held = (0..JOBS).find(|&i| {
                state(i).load(Acquire) == QUEUED
                    // SAFETY: the kind is written before the job is QUEUED.
                    && unsafe { (*job(i)).kind } == REQUEST
            });
            if let Some(i) = held {
                // SAFETY: a QUEUED job is not the worker's while the gate is shut.
                let queued = unsafe { &mut *job(i) };
                let owner = queued.owner;
                let request = &queued.request[..queued.request_len];
                if let Some(raw) = admit::held_window(true, request, queued.aux) {
                    // Closes here: the worker never sees this job.
                    drop(Handle::<Memory>::from_raw(abi::Handle(raw)));
                    queued.aux = 0;
                }
                state(i).store(FREE, Release);
                self.outgoing[i] = None;
                self.carried[i] = None;
                self.outside[i] = 0;
                if let Some(pending) = self.pending[i].take() {
                    let _ = pending.answer(&code, Outgoing::new());
                    answered += 1;
                }
                self.lends.job_ended(
                    owner,
                    session_has_job(owner),
                    WALK_PENDING.load(core::sync::atomic::Ordering::SeqCst),
                );
                return true;
            }
            match self.waiting.pop() {
                Some(waiting) => {
                    let _ = waiting.pending.answer(&code, Outgoing::new());
                    answered += 1;
                    true
                }
                None => false,
            }
        });
        self.relend();
        let (refused, steps, longest) = self.shed_count;
        self.shed_count = (
            refused + answered,
            steps + 1,
            longest.max(now_ns().saturating_sub(from)),
        );
        if more {
            let _ = sys::notify(&self.again, 1);
        } else {
            let _ = sys::notify(&self.kick, 1);
            let (refused, steps, longest) = self.shed_count;
            rt::println!(
                "datafs: {refused} held requests refused in {steps} steps, the longest {} us",
                longest / 1000
            );
        }
    }

    /// The waiting requests go to the worker in the order they came, while jobs are admitted.
    fn release_waiting(&mut self) {
        if START.refuses() {
            return;
        }
        while let Some(front) = self.waiting.front() {
            let Some(i) = self.job_for(front.owner, false) else {
                break;
            };
            let Some(waiting) = self.waiting.pop() else {
                break;
            };
            match self.make(Rights::SEND | Rights::TRANSFER, false) {
                Ok((label, copy)) => {
                    self.pending[i] = Some(waiting.pending);
                    self.outgoing[i] = Some((Held::Made, copy));
                    self.carried[i] = Some(waiting.brought);
                    self.queue(
                        i,
                        REQUEST,
                        waiting.owner,
                        label,
                        waiting.level,
                        &waiting.request[..waiting.len],
                    );
                }
                Err(e) => {
                    let code = e.code().to_le_bytes();
                    let _ = waiting.pending.answer(&code, Outgoing::new());
                }
            }
        }
    }

    /// The service stops: nothing waits for a job any more.
    #[cfg_attr(feature = "break-datafs-stop-ignored", allow(dead_code))]
    fn refuse_waiting(&mut self) {
        let code = Status::Kernel(abi::Error::BadState).code().to_le_bytes();
        while let Some(waiting) = self.waiting.pop() {
            let _ = waiting.pending.answer(&code, Outgoing::new());
        }
    }
}

impl Service<0> for Datafs {
    const VERSION: u16 = VERSION;
    const METHODS: &'static [u16] = &DATA_METHODS;
    type Data = ();

    fn request(&mut self, _: &mut Session<(), 0>, r: &mut Request<'_>) -> Answer {
        #[cfg(feature = "read-cost")]
        let cost_from = readcost::now();
        if STOPPING.load(Acquire) {
            return Answer::Status(Status::Kernel(abi::Error::BadState));
        }
        // The method is looked up once: the list of methods is searched in order.
        let method = Method::from_number(r.method());
        // A start past its limit holds no request (`datafs::start`).
        if START.refuses() && !method.is_some_and(admit::answers_at_once) {
            return Answer::Status(proto_data::code(proto_data::NOT_READY));
        }
        // ADOPT first: a refusal for want of a job gives the pass back.
        if method == Some(Method::Adopt) {
            return self.adopt(r);
        }
        // VERIFY_SESSION needs no disk and no table of the volume: the kernel says whether the
        // offered handle is a session of this service.
        // STATS is answered from the words the worker keeps: a worker that is busy, walks the
        // volume or waits for the disk holds up nothing.
        match method {
            Some(m) if admit::answers_at_once(m) => {
                return match m {
                    Method::Stats => self.stats(r),
                    _ => self.verify_session(r),
                };
            }
            _ => {}
        }
        let owner = r.label();
        // WAIT for the end of a walk is answered here, with no job: it brings the notification the
        // service keeps until the walk is over.
        if method == Some(Method::Wait) {
            return self.walk_wait(r, owner);
        }
        // LEND too: it says who waits for what the session has here.
        if method == Some(Method::Lend) {
            return self.lend_level(r);
        }
        // A part of a call that holds a lease takes a job outside the shares.
        let part = admit::holder_part(
            r.bytes(),
            owner,
            |number| {
                (0..LIVE_LEASES.len())
                    .find(|&slot| LIVE_LEASES[slot].load(Acquire) == number)
                    .map(|slot| LIVE_OWNERS[slot].load(Acquire))
            },
            |number| (0..JOBS).any(|j| self.outside[j] == number && state(j).load(Acquire) != FREE),
        );
        let holder = part.is_some();
        // WINDOW brings the memory object of the session's cells. It goes to the worker, which owns
        // it from here (it keeps it or closes it), in the `aux` of the job.
        if method == Some(Method::Window) {
            return self.window(r, owner);
        }
        let job = self.job_for(owner, holder);
        // Every SESSION arrives with the one root label and shares its jobs: over the share the
        // request waits its turn, and busy answers only a full queue.
        if method == Some(Method::Session) && proto_data::is_root(owner) {
            match admit::wait_plan(job.is_some(), self.waiting.len()) {
                Wait::Run => {}
                Wait::Defer => return self.wait(r, owner),
                Wait::Busy => return Answer::Status(busy()),
            }
        }
        let Some(i) = job else {
            return Answer::Status(busy());
        };
        // The calls that bring or make a handle are the request thread's: a kernel call each, no disk.
        let (aux, handle) = match method {
            Some(Method::Generation) => {
                let Some(page) = &self.generations else {
                    return Answer::Status(Status::UnknownMethod);
                };
                // DUPLICATE for the fork of a client inside a read, which copies the page
                // for its child.
                let rights = Rights::MAP_READ | Rights::DUPLICATE | Rights::TRANSFER;
                let copy = match sys::handle_duplicate(page, rights) {
                    Ok(copy) => copy,
                    Err(e) => return Answer::Status(Status::Kernel(e)),
                };
                (0, (Some((Held::Made, copy.erase())), None))
            }
            Some(Method::Clone) => match self.make(Rights::SEND | Rights::TRANSFER, false) {
                Ok(made) => (made.0, (Some((Held::Made, made.1)), None)),
                Err(e) => return Answer::Status(e),
            },
            Some(Method::Export) => match self.make(Rights::TRANSFER, true) {
                Ok(made) => (made.0, (Some((Held::Made, made.1)), None)),
                Err(e) => return Answer::Status(e),
            },
            // BIND, SESSION and VERIFY_SESSION bring one handle: the identity session of the caller
            // (a copy for the worker to vouch for) or the session offered for verification.
            Some(Method::Bind | Method::Session) => match self.identity_call(r) {
                Ok(made) => made,
                Err(answer) => return answer,
            },
            _ => (0, (None, None)),
        };
        let Some(pending) = r.defer() else {
            return Answer::Status(Status::Kernel(abi::Error::BadState));
        };
        self.pending[i] = Some(pending);
        self.outgoing[i] = handle.0;
        self.carried[i] = handle.1;
        self.queue(i, REQUEST, owner, aux, r.level(), r.bytes());
        self.outside[i] = part.unwrap_or(0);
        #[cfg(feature = "read-cost")]
        {
            readcost::add(readcost::REQUEST, cost_from);
            readcost::requested();
        }
        Answer::Deferred
    }

    fn gone(&mut self, s: &mut Session<(), 0>) {
        let label = s.label();
        self.walkers.forget_owner(label);
        self.lends.forget(label);
        self.relend();
        // A job of the session still in flight finishes with no one to tell, and a request the
        // worker has not begun is not run (stafeto#1950). The flag goes to these jobs, by their
        // place in the table: a request that a new program sends under the same label later runs.
        let mut dropped = false;
        for i in 0..JOBS {
            let mine = state(i).load(Acquire) != FREE
                // SAFETY: the owner is written before the job is QUEUED and stays until it is FREE.
                && unsafe { (*job(i)).owner } == label;
            if mine {
                self.pending[i] = None;
                self.outgoing[i] = None;
                // SAFETY: the kind is written before the job is QUEUED and stays until it is FREE.
                if unsafe { (*job(i)).kind } == REQUEST {
                    ended_flag(i).store(true, Release);
                    dropped = true;
                }
            }
        }
        // A request that waits for a lease is looked at again at once and leaves its place.
        if dropped {
            let _ = sys::notify(&self.kick, 1);
        }
    }

    /// The last copy of the handle of `label` went, whether it had a session or not (a session, a
    /// clone's or a client's, or a pass): what it held closes in a job of the worker.
    fn closed(&mut self, label: u64) {
        // A session or clone made for a process tree: its place of the count is free again.
        if label & OWN != 0 && !proto_data::is_pass(label) && !proto_data::is_root(label) {
            self.made = self.made.saturating_sub(1);
        }
        match self.free_job() {
            Some(i) => self.queue(i, GONE, label, 0, 0, &[]),
            None => {
                // The size of the list covers every label that can close at once.
                let kept = self.forgotten.push(label);
                debug_assert!(kept);
            }
        }
    }

    fn maintenance(&mut self, _: &mut [Option<Session<(), 0>>], notice: Notice) {
        if notice.source == Source::Timer && notice.label == 0 {
            self.watch_worker();
            if START.expire(now_ns().saturating_sub(self.started_ns)) {
                rt::println!(
                    "datafs: the data volume is not mounted after {} s, requests are refused until it is",
                    datafs::start::LIMIT_NS / 1_000_000_000
                );
                self.shed();
            }
            // A job that waits for a lease is looked at again each beat, whatever the worker's own
            // timer did: no wake is lost for good.
            if (0..JOBS).any(|i| state(i).load(Acquire) == PARKED) {
                stats::kicked();
                let _ = sys::notify(&self.kick, 1);
            }
            #[cfg(feature = "steps")]
            serve_line();
        }
    }

    fn notification(&mut self, n: Notice) {
        rt::service::step_own();
        if n.source == Source::Session && n.label == LABEL_DONE {
            if !self.ready && !STARTING.load(Acquire) {
                self.ready = true;
                // The time of the machine at READY, to be read against the one of the layer
                // service (`layerd: index of ...`): the build of its index starts after this.
                rt::println!(
                    "datafs: READY at {} ms of uptime, room for {} sessions, {} descriptions, {} open files",
                    rt::time::ticks_to_ns(rt::time::now()) / 1_000_000,
                    datafs::server::SESSIONS,
                    datafs::server::DESCRIPTIONS,
                    datafs::FILES
                );
                if let Err(why) = rt::service::ready(&self.parent) {
                    rt::println!("datafs: READY refused: {why:?}");
                }
            }
            if START.shedding() {
                self.shed();
            }
            self.settle();
            self.tell_walkers();
            // The worker may have ended a raise with no job done (a step of the walk).
            self.relend();
            if REFUSED.load(Acquire) && (0..JOBS).all(|i| state(i).load(Acquire) != DONE) {
                rt::println!(
                    "datafs: the disk refused a commit, the service ends to mount the volume again"
                );
                sys::process_exit(REFUSED_COMMIT);
            }
            // The worker put the volume away and every reply it made has gone: the service ends.
            if UNMOUNTED.load(Acquire) && (0..JOBS).all(|i| state(i).load(Acquire) != DONE) {
                rt::println!("datafs: stopped, {} jobs finished", STOP_JOBS.load(Acquire));
                sys::process_exit(0);
            }
        }
    }

    /// The stop notice of init: no new request, the worker runs the queued jobs and puts the volume
    /// away, and `notification` ends the process when that is done. Init kills the service at its
    /// deadline should the disk not answer.
    fn stop(&mut self) {
        // The break image exits at once, as the default handler of rt::service does: the probe of
        // the stop handlers (xtask nvme-persist stop-handlers breaks) must catch it.
        #[cfg(feature = "break-datafs-stop")]
        sys::process_exit(0);
        // The other break image hangs at the notice, heartbeats and all: init waits for its deadline and kills the
        // service (the probe of the stop handlers judges that wait by the instruction count).
        #[cfg(feature = "break-datafs-stop-ignored")]
        if let Ok(hole) = sys::channel_create(1) {
            loop {
                let _ = sys::receive(&hole);
            }
        }
        // The time first: the worker reads it as soon as it sees the flag.
        #[cfg(not(any(feature = "break-datafs-stop", feature = "break-datafs-stop-ignored")))]
        {
            if STOPPING.load(Acquire) {
                return;
            }
            STOP_AT.store(rt::time::now().max(1), Release);
            STOPPING.store(true, Release);
            self.refuse_waiting();
            stats::kicked();
            let _ = sys::notify(&self.kick, 1);
        }
    }
}

const _: fn() = || {
    let _: Option<Handle<Process>> = None;
};
