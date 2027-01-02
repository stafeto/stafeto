// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The worker thread: everything that waits for the disk. It connects to the disk service, picks the
//! data partition (`datafs::volume`), mounts the volume, and then takes the jobs of the main thread
//! one at a time in the order they came, runs each on the volume (`datafs::server`) and says it is
//! done. littlefs calls the disk in straight lines that wait in calls, so the main thread never waits
//! for the disk and keeps answering its clients and its heartbeat.

use crate::clock::Clock;
use crate::identity::{Identities, Notary};
#[cfg(feature = "read-cost")]
use crate::readcost;
use crate::shared::*;
use crate::stats;
use crate::window::{self, Windows};
use abi::{Access, MESSAGE_MAX, Rights, Source};
use core::sync::atomic::AtomicBool;
#[cfg(feature = "steps")]
use core::sync::atomic::Ordering::Relaxed;
use core::sync::atomic::Ordering::{Acquire, Release};
use datafs::follow::{self, Connect, End, Fault, Identity, Link};
use datafs::gpt::Found;
use datafs::server::Server;
use datafs::stop::Drain;
use datafs::volume::{self, Did, Refusal};
use datafs::{Device, DeviceError, SECTOR};
use proto_blk::{CELL_BYTES, CELLS, Info, Key as BlkKey, Method as Blk};
use proto_wire::{Status, Writer, long};
use rt::Handle;
use rt::handle::{Any, Channel, Memory, Process};
use rt::sys::{self, Received};

/// The thread's stack: the volume's calls and the 1 KiB buffers of a request. The stack is an object
/// of its own with no mapping on the page below it, so an overflow faults and ends the process.
const STACK_SIZE: usize = 128 * 1024;
const STACK_AT: usize = 0x58_2000_0000;
/// The thread's message buffer: the page after the main thread's.
const MSGBUF: usize = abi::INIT_MSGBUF as usize + 4096;
/// Where the thread maps the disk service's buffer.
const BUFFER_AT: usize = 0x58_1000_0000;

/// The raw handles of the main thread's, kept for this thread.
pub const HANDLES: usize = 4;
pub static RAW: [core::sync::atomic::AtomicU64; HANDLES] =
    [const { core::sync::atomic::AtomicU64::new(0) }; HANDLES];
pub const PROCESS: usize = 0;
pub const BLK_SESSION: usize = 1;
/// The notification that wakes the main thread.
pub const WAKE: usize = 2;
/// The service's channel to init, for the connections the worker makes itself (the notary session
/// and the clock).
pub const PARENT: usize = 3;
/// The instance count init gave the service (`proto_init::ServiceArgs::instance`): the epoch of
/// the instance when the volume keeps none.
pub static INSTANCE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// The channel the worker waits on for a kick; the main thread holds a notify handle to it.
pub static JOBS_CHANNEL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn view<K>(i: usize) -> core::mem::ManuallyDrop<Handle<K>> {
    Handle::borrowed(abi::Handle(RAW[i].load(Acquire)))
}

/// The level of the thread without a budget: below the disk service (39) it calls, at the level of
/// the POSIX programs (their ceiling is 31). A thread that stood here with a budget would wait out
/// the quantum of a program that spins on its CPU at every wake-up.
pub const LEVEL: u8 = levels::DATAFS_WORKER.level;
/// The level of the thread with its budget bound: above the ceiling of the POSIX programs (31, the
/// `SERVICE_FREE` of the table of init) and the `SERVICE_LOW` (32) of the loops that spent their
/// budgets, below the loop of the layer service (34) and the loop of this service (36), which wait
/// for its work. The budget (3 ms of 10 ms on CPU 1) limits the time it takes from the programs.
pub const LEVEL_BUDGETED: u8 = levels::DATAFS_WORKER.other;

// The ceiling of the POSIX programs is 31 (`SERVICE_FREE` of the table of init); the loop of the layer
// service stands at 34. The compiler holds the level between them.
const _: () = assert!(LEVEL_BUDGETED > 31 && LEVEL_BUDGETED < 34 && LEVEL < LEVEL_BUDGETED);

/// The level the thread stands at now, `LEVEL` until the budget is bound.
static LEVEL_NOW: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(LEVEL);

/// The level of the thread, and of the channels, notifications and timers it waits on.
pub fn level() -> u8 {
    LEVEL_NOW.load(Acquire)
}

/// The ticks the worker has spent in the reads of the disk (the request, the disk service's work
/// and the answer), the steps build: a walk's own work is its time less this.
#[cfg(feature = "steps")]
static WAITED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The steps build measures the stretches in which the worker only computes: from the end of a wait
/// for the disk (or the pick-up of a job) to the start of the next wait (or the end of the job).
/// The longest of each method of the request in hand is a report line, `datafs: worker wall stretch
/// <method> <ticks> ticks`. The ticks are wall time, preemptions and the work the volume needs
/// included: a report and no gate.
#[cfg(feature = "steps")]
mod stretch {
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

    /// The tick the stretch in progress began, and the method it belongs to (0 for none).
    static FROM: AtomicU64 = AtomicU64::new(0);
    static METHOD: AtomicU64 = AtomicU64::new(0);
    static LONGEST: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];

    /// A stretch begins: a job was picked up for `method`, or a wait for the disk ended.
    pub fn begin(method: u16) {
        METHOD.store(u64::from(method), Relaxed);
        FROM.store(rt::time::now(), Relaxed);
    }

    /// A wait begins, or the job ended: the stretch is over.
    pub fn end() {
        let from = FROM.swap(0, Relaxed);
        if from == 0 {
            return;
        }
        let took = rt::time::now().saturating_sub(from);
        let number = METHOD.load(Relaxed);
        let slot = &LONGEST[number as usize % LONGEST.len()];
        if took > slot.load(Relaxed) {
            slot.store(took, Relaxed);
            match proto_data::Method::from_number(number as u16) {
                Some(method) => {
                    rt::println!("datafs: worker wall stretch {method:?} {took} ticks")
                }
                None if number == u64::from(super::TAIL_STEP_KIND) => {
                    rt::println!("datafs: worker wall stretch TailStep {took} ticks")
                }
                None => rt::println!("datafs: worker wall stretch other {took} ticks"),
            }
        }
    }

    /// A wait ended: the next stretch begins, for the same method.
    pub fn resume() {
        FROM.store(rt::time::now(), Relaxed);
    }
}

/// The steps build measures what the worker spends on a part of a full cell (64 KiB): the CPU time
/// by the budget of the worker (`BudgetInfo.ran` before the pick-up and after the job, the disk
/// waits spend nothing), and the time of the job less the time in the disk calls (`own`, on any
/// number of CPUs, preemptions included). `report` says the totals of each direction, `datafs:
/// parts write|read n N cpu mean M us max X us total T us own mean M us max X us span S us`: the
/// span is from the pick-up of the first part to the end of the last one, so `cpu total / span` is
/// the share of the CPU the worker took while the parts ran. `cpu` is 0 for a worker with no budget
/// (a machine with one CPU).
#[cfg(feature = "steps")]
mod parts {
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

    pub struct Stat {
        n: AtomicU64,
        cpu: AtomicU64,
        cpu_max: AtomicU64,
        own: AtomicU64,
        own_max: AtomicU64,
        first: AtomicU64,
        last: AtomicU64,
        said: AtomicU64,
    }

    impl Stat {
        const fn new() -> Stat {
            Stat {
                n: AtomicU64::new(0),
                cpu: AtomicU64::new(0),
                cpu_max: AtomicU64::new(0),
                own: AtomicU64::new(0),
                own_max: AtomicU64::new(0),
                first: AtomicU64::new(0),
                last: AtomicU64::new(0),
                said: AtomicU64::new(0),
            }
        }
    }

    pub static WRITE: Stat = Stat::new();
    pub static READ: Stat = Stat::new();

    /// A part of a full cell ended: its CPU ticks, its own ticks, and the ticks it began and ended.
    /// Every 256th part says the totals (the machine may stop at any time, and the quiet that
    /// `report` waits for may not come).
    pub fn note(name: &str, stat: &Stat, cpu: u64, own: u64, (began, ended): (u64, u64)) {
        let n = stat.n.fetch_add(1, Relaxed) + 1;
        stat.cpu.fetch_add(cpu, Relaxed);
        stat.cpu_max.fetch_max(cpu, Relaxed);
        stat.own.fetch_add(own, Relaxed);
        stat.own_max.fetch_max(own, Relaxed);
        let _ = stat.first.compare_exchange(0, began, Relaxed, Relaxed);
        stat.last.store(ended, Relaxed);
        if n.is_multiple_of(256) {
            say(name, stat);
        }
    }

    fn say(name: &str, stat: &Stat) {
        let n = stat.n.load(Relaxed);
        stat.said.store(n, Relaxed);
        let us = |ticks: u64| rt::time::ticks_to_ns(ticks) / 1000;
        let (cpu, own) = (stat.cpu.load(Relaxed), stat.own.load(Relaxed));
        rt::println!(
            "datafs: parts {name} n {n} cpu mean {} us max {} us total {} us own mean {} us max {} us span {} us",
            us(cpu / n),
            us(stat.cpu_max.load(Relaxed)),
            us(cpu),
            us(own / n),
            us(stat.own_max.load(Relaxed)),
            us(stat
                .last
                .load(Relaxed)
                .saturating_sub(stat.first.load(Relaxed)))
        );
    }

    /// The lines of the directions that changed since the last line.
    pub fn report() {
        for (name, stat) in [("write", &WRITE), ("read", &READ)] {
            let n = stat.n.load(Relaxed);
            if n != 0 && stat.said.load(Relaxed) != n {
                say(name, stat);
            }
        }
    }
}

/// The reads, writes and flushes of the disk when the conversion job took its first step.
static CONVERSION_BASE: [core::sync::atomic::AtomicU64; 3] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 3];

/// The instant the conversion job took its first step, in nanoseconds (0 before it).
static CONVERSION_BEGAN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The handle of the worker's budget, 0 when it has none.
static WORK_BUDGET: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The ticks the worker's budget has charged so far and the overruns the kernel has counted (the
/// steps build, for the line of a walk).
#[cfg(feature = "steps")]
fn work_ran() -> (u64, u64) {
    match WORK_BUDGET.load(Acquire) {
        0 => (0, 0),
        raw => {
            let budget = Handle::<rt::handle::Budget>::borrowed(abi::Handle(raw));
            sys::budget_info(&budget).map_or((0, 0), |info| (info.ran, info.overruns))
        }
    }
}

/// The name of the worker's budget in the start data (init's table, `DATAFS_BUDGETS`).
pub const WORK: &str = "work";

/// Creates the thread and binds its budget; the thread does not begin (`begin`) before the caller
/// has made the channels at `level()`, which is known from here on.
pub fn prepare(
    process: &Handle<Process>,
    budget: Option<Handle<rt::handle::Budget>>,
) -> Result<Handle<rt::handle::Thread>, abi::Error> {
    let stack = sys::mem_create(STACK_SIZE as u64)?;
    sys::mem_map(
        process,
        &stack,
        0,
        STACK_SIZE as u64,
        STACK_AT,
        Access::ReadWrite,
    )?;
    // The thread that has the budget stands on CPU 1 (the budget's CPU, which init gives only to an
    // instance that may use it); a thread with none stands on the CPU of the loop.
    let on = if budget.is_some() { 2 } else { 0 };
    // SAFETY: the stack is the thread's alone; the page below `STACK_AT` is never mapped.
    let create = |cpu: u8| unsafe {
        sys::thread_create_on(
            process,
            work,
            STACK_AT + STACK_SIZE,
            0,
            LEVEL,
            abi::Policy::RoundRobin,
            MSGBUF,
            None,
            cpu,
        )
    };
    let (thread, budget) = match create(on) {
        Ok(thread) => (thread, budget),
        // CPU 1 is not up for this process: the thread stands on the loop's CPU and the budget,
        // which is for CPU 1, goes unused.
        Err(_) if on != 0 => (create(0)?, None),
        Err(e) => return Err(e),
    };
    // The budget is bound before the thread begins. A kernel that refuses it leaves the worker at 30
    // with no limit, as it ran before the budget: the line says so, and the service goes on (the
    // request thread's budget, which the service does not start without, holds its own 1 %).
    if let Ok(Some(kept)) = rt::budget::bind("datafs", "the worker", budget, &thread) {
        // The handle stays for the life of the service: the steps build reads the ticks the budget
        // has charged around a walk (`walk`).
        WORK_BUDGET.store(kept.raw().0, Release);
        core::mem::forget(kept);
        // The thread under its budget stands above the programs: a program that spins on its CPU
        // then gives way at once at each wake-up. The loops that wait for its work stand above it.
        // The break `break-datafs-worker-at-programs` leaves the thread at the level of the programs.
        if !cfg!(feature = "break-datafs-worker-at-programs")
            && sys::thread_set_priority(&thread, LEVEL_BUDGETED, abi::Policy::RoundRobin).is_ok()
        {
            LEVEL_NOW.store(LEVEL_BUDGETED, Release);
        }
        rt::println!("datafs: the worker stands at level {}", level());
    }
    Ok(thread)
}

/// The thread begins.
pub fn begin(thread: &Handle<rt::handle::Thread>) -> Result<(), abi::Error> {
    sys::thread_start(thread)
}

/// How long the thread waits for the disk service to answer one request it took: a read or a write
/// of 16 KiB or a flush takes milliseconds; ten seconds is a service that is gone.
const DISK_WAIT_NS: u64 = 10_000_000_000;
/// How often the wait asks again. A service that ended sends no notification, and its session
/// tells only a request that is sent.
const DISK_ASK_NS: u64 = 50_000_000;
/// The pause before the next try of a connection to a disk service that is starting again.
const DISK_PAUSE_NS: u64 = 20_000_000;
/// The cell of the buffer the looks at a new instance read into. The requests of the volume use
/// cell 0, whose bytes a WRITE that is sent again still needs.
const LOOK_CELL: u32 = 1;

/// The point the build for the crash tests stops at, 0 for none: the host writes the number after
/// the mark in the boot image of each run, so that the runs share one build.
#[cfg(feature = "crash")]
static CRASH_AT_CELL: [u8; 40] = *b"STAFETO-DATAFS-CRASH-AT=0000000000000000";

#[cfg(feature = "crash")]
fn crash_at() -> u64 {
    let mut n = 0u64;
    // The host changes the bytes in the image: `black_box` keeps the compiler from using the ones
    // it wrote.
    for &byte in &core::hint::black_box(&CRASH_AT_CELL)[24..] {
        if !byte.is_ascii_digit() {
            break;
        }
        n = n * 10 + u64::from(byte - b'0');
    }
    n
}

/// The sectors written since the volume came up (the crash build counts them).
#[cfg(feature = "crash")]
static WRITTEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The crash build counts from the moment the volume is ready.
#[cfg(feature = "crash")]
static ARMED: AtomicBool = AtomicBool::new(false);

/// The figures STATS answers: this thread writes them, the request thread reads them.
pub(crate) static TALLY: datafs::tally::Tally = datafs::tally::Tally::new();

/// The space is counted at most this often: the count goes over the bits of the whole window.
const SPACE_EVERY_NS: u64 = 1_000_000_000;

/// What the last count of the space saw: the writes of the disk and the window, and when it was.
#[derive(Default)]
struct SpaceSeen {
    what: Option<(u64, u32, bool)>,
    at: u64,
}

/// The free blocks for STATS, from the bits of the window: no read of the device and no walk. A
/// window that holds part of the volume, or the longest free runs of the last stop alone
/// (`truncated`), gives none. `Some(when)` when a change waits for the next count.
fn count_space(fs: &mut Volume, truncated: bool, seen: &mut SpaceSeen, now: u64) -> Option<u64> {
    let what = (fs.device().device.writes, fs.window_state().2, truncated);
    if seen.what == Some(what) {
        return None;
    }
    if seen.what.is_some() && now < seen.at + SPACE_EVERY_NS {
        return Some(seen.at + SPACE_EVERY_NS);
    }
    TALLY.space(fs.free_known().filter(|_| !truncated));
    *seen = SpaceSeen {
        what: Some(what),
        at: now,
    };
    None
}

/// The disk service as a `Device`: one run of at most a cell at a time, with its own channel for the
/// notifications of the operations.
pub struct Disk {
    session: core::mem::ManuallyDrop<Handle<Channel>>,
    own: Handle<Channel>,
    timer: Handle<rt::handle::Timer>,
    /// No request goes to the disk service any more: it did not answer in time (a request may still
    /// be with it, and its cell will be written whenever it answers), or it ended and was not
    /// followed (`follow`).
    dead: AtomicBool,
    /// The memory object of the shared buffer, for the BUFFER of a new instance.
    buffer: Handle<Memory>,
    /// What the disk showed when the volume was opened.
    known: Option<Identity>,
    /// Whether the volume is open (the crash probes count from then), and their sends.
    #[cfg(any(
        feature = "probe-disk-crash",
        feature = "probe-disk-crash-every",
        feature = "probe-disk-crash-stop"
    ))]
    known_opened: bool,
    /// Set at the stop notice: the next request of the disk crashes its service first.
    #[cfg(any(
        feature = "probe-disk-crash",
        feature = "probe-disk-crash-every",
        feature = "probe-disk-crash-stop"
    ))]
    stop_crash: bool,
    /// Set by a request that names `.disk-die`: the disk service crashes once this service waits
    /// for the answer to a request of the disk.
    #[cfg(feature = "probe-disk-crash-stop")]
    waited_crash: AtomicBool,
    #[cfg(any(
        feature = "probe-disk-crash",
        feature = "probe-disk-crash-every",
        feature = "probe-disk-crash-stop"
    ))]
    probe_sends: [u32; 3],
    notify: Handle<Channel>,
    sectors: u64,
    pub flush: bool,
    /// The reads of the volume since the start, for the line of a walk.
    pub reads: u64,
    /// The writes (a call each, up to a cell) and the flushes since the start, for the line of the
    /// conversion job: each commit of littlefs is some writes and a flush.
    pub writes: u64,
    pub flushes: u64,
}

/// What a send to an instance that is looked at says: the instance ended, or it refuses.
fn ended(status: Status) -> Connect {
    if status == Status::Kernel(abi::Error::PeerClosed) {
        Connect::Gone
    } else {
        Connect::Refused
    }
}

impl Link for Disk {
    fn now_ns(&self) -> u64 {
        rt::time::ticks_to_ns(rt::time::now())
    }

    /// CONNECT through init, which makes the call wait while the service starts again and refuses
    /// one that broke; the old session goes.
    fn connect(&mut self) -> Result<Identity, Connect> {
        // Init may hold the CONNECT while it stops the device and starts the service again, and
        // the new instance answers its first request after its controller came up.
        PROGRESS.connect_sent(self.now_ns());
        let found = self.connect_disk_anew();
        PROGRESS.connect_answered(self.now_ns());
        found
    }

    fn accepted(&mut self) {
        rt::println!("datafs: connected to the disk service again");
    }

    fn pause(&mut self) {
        self.sleep(DISK_PAUSE_NS);
    }
}

impl Disk {
    /// CONNECT, the buffer handed over and the disk asked what it is.
    fn connect_disk_anew(&mut self) -> Result<Identity, Connect> {
        let parent = view::<Channel>(PARENT);
        let session = rt::service::connect(&parent, "datadisk").map_err(|status| {
            if status == Status::Kernel(abi::Error::LimitReached) {
                Connect::Gone
            } else {
                Connect::Refused
            }
        })?;
        let old = core::mem::replace(&mut self.session, core::mem::ManuallyDrop::new(session));
        drop(core::mem::ManuallyDrop::into_inner(old));
        self.hand_buffer().map_err(ended)?;
        self.describe()
    }
}

impl Disk {
    /// Waits `ns` on the timer of the disk.
    fn sleep(&mut self, ns: u64) {
        let until = now_ns() + ns;
        if sys::timer_set(&self.timer, until).is_err() {
            return;
        }
        while let Ok(got) = sys::receive(&self.own) {
            if matches!(
                got,
                Received::Notification {
                    source: Source::Timer,
                    ..
                }
            ) && rt::time::reached(until)
            {
                break;
            }
        }
    }
}

enum Got {
    Ready,
    Wait(u64),
    Armed,
}

/// The TAKE of one request, asked again until its answer is there (`proto_blk::answered`).
struct Taking<'a> {
    disk: &'a Disk,
    request: &'a [u8],
    /// Goes with the first ask.
    notify: Option<Handle<Any>>,
}

impl proto_blk::Asked for Taking<'_> {
    type Error = Status;

    fn now_ns(&self) -> u64 {
        now_ns()
    }

    fn ask(&mut self) -> Result<bool, Status> {
        let got = self.disk.call(self.request, self.notify.take())?;
        #[cfg(feature = "probe-disk-crash-stop")]
        if self
            .disk
            .waited_crash
            .swap(false, core::sync::atomic::Ordering::AcqRel)
        {
            self.disk.crash_disk_service(0, 0);
            // The device of QEMU has often answered by now: that answer and its notice go, so that
            // the timer alone ends the wait.
            while sys::try_receive(&self.disk.own).is_ok() {}
            return Ok(false);
        }
        match got {
            Got::Ready => Ok(true),
            Got::Armed => Ok(false),
            Got::Wait(_) => Err(Status::BadSize),
        }
    }

    fn sleep(&mut self, until: u64) -> Result<(), Status> {
        sys::timer_set(&self.disk.timer, until)?;
        loop {
            match sys::receive(&self.disk.own)? {
                Received::Notification {
                    source: Source::Session,
                    label,
                    bits,
                    ..
                } if label == 1 && bits & 1 != 0 => return Ok(()),
                // An expiry before the deadline is a stale one of an earlier wait.
                Received::Notification {
                    source: Source::Timer,
                    ..
                } if rt::time::reached(until) => return Ok(()),
                _ => {}
            }
        }
    }
}

impl Disk {
    fn call(&self, request: &[u8], handle: Option<Handle<Any>>) -> Result<Got, Status> {
        if self.dead.load(Acquire) {
            return Err(Status::Kernel(abi::Error::PeerClosed));
        }
        let reply = match handle {
            None => sys::send(&self.session, request)?,
            Some(h) => sys::send_handles(&self.session, request, [h]).map_err(|r| r.error)?,
        };
        let mut buffer = [0; MESSAGE_MAX];
        match long::Reply::read(reply.bytes(&mut buffer))? {
            long::Reply::Ready(_) => Ok(Got::Ready),
            long::Reply::Wait(key) => Ok(Got::Wait(key)),
            long::Reply::Armed => Ok(Got::Armed),
            long::Reply::Cancelled => Err(Status::BadSize),
        }
    }

    fn io(&self, method: Blk, cell: u32, count: u32, sector: u64) -> Result<u64, Status> {
        let mut w = Writer::new();
        method.header().write(&mut w)?;
        w.u32(cell)?;
        w.u32(count)?;
        w.u64(sector)?;
        match self.call(w.as_bytes(), None)? {
            Got::Wait(key) => Ok(key),
            _ => Err(Status::BadSize),
        }
    }

    /// The first FLUSH of this service's connection, before the volume is opened. A disk service
    /// that was started again may answer it IO, for writes of the client before; this service has
    /// written nothing yet, so the debt ends here (stafeto#1712). A disk that fails for real says
    /// so again at the next FLUSH.
    fn settle_flush(&mut self) {
        let done = match self.call(&Blk::Flush.header().bytes(), None) {
            Ok(Got::Wait(key)) => self.finish(key),
            Ok(_) => Err(Status::BadSize),
            Err(status) => Err(status),
        };
        if done.is_err() {
            rt::println!("datafs: the disk failed the FLUSH before the volume is opened");
        }
    }

    /// TAKE of `key` until it is READY, with a deadline for the wait.
    /// Waits for the disk call `key` and stamps the instant it completed, for the look of the request
    /// thread at the worker's progress.
    fn finish(&self, key: u64) -> Result<(), Status> {
        let done = self.finish_call(key);
        stats::job_disk_call();
        PROGRESS.disk_call(rt::time::ticks_to_ns(rt::time::now()));
        done
    }

    fn finish_call(&self, key: u64) -> Result<(), Status> {
        let mut w = Writer::new();
        BlkKey { key }.write(Blk::Take, &mut w)?;
        let notify =
            Some(sys::handle_duplicate(&self.notify, Rights::NOTIFY | Rights::TRANSFER)?.erase());
        let mut take = Taking {
            disk: self,
            request: w.as_bytes(),
            notify,
        };
        let done = match proto_blk::answered(&mut take, DISK_WAIT_NS, DISK_ASK_NS) {
            Ok(true) => Ok(()),
            Ok(false) => {
                self.dead.store(true, Release);
                rt::println!("datafs: the disk service did not answer in time");
                Err(Status::Kernel(abi::Error::WouldBlock))
            }
            Err(status) => Err(status),
        };
        let _ = sys::timer_cancel(&self.timer);
        done
    }

    /// One send of a request and the wait for its answer.
    fn once(&mut self, method: Blk, cell: u32, count: u32, sector: u64) -> Result<(), Fault> {
        let done = match method {
            Blk::Flush => match self.call(&Blk::Flush.header().bytes(), None) {
                Ok(Got::Wait(key)) => self.finish(key),
                Ok(_) => Err(Status::BadSize),
                Err(status) => Err(status),
            },
            _ => self
                .io(method, cell, count, sector)
                .and_then(|key| self.finish(key)),
        };
        done.map_err(|status| self.fault(status))
    }

    /// What a failed send says about the service.
    fn fault(&self, status: Status) -> Fault {
        if status == Status::Kernel(abi::Error::PeerClosed) && !self.dead.load(Acquire) {
            Fault::Gone
        } else {
            Fault::Failed
        }
    }

    /// A request of the volume, sent again to a new instance of the disk service when its service
    /// ended with it (`follow`).
    fn request(&mut self, method: Blk, count: u32, sector: u64) -> Result<(), DeviceError> {
        let known = self.known.take();
        let done = follow::request(self, known.as_ref(), |disk| {
            #[cfg(any(
                feature = "probe-disk-crash",
                feature = "probe-disk-crash-every",
                feature = "probe-disk-crash-stop"
            ))]
            if disk.known_opened {
                return disk.once_crashed(method, count, sector);
            }
            disk.once(method, 0, count, sector)
        });
        self.known = known;
        match done {
            Ok(()) => Ok(()),
            Err(End::Failed) => Err(DeviceError),
            Err(End::Lost(why)) => {
                if !self.dead.swap(true, Release) {
                    DISK_LOST.store(true, Release);
                    rt::println!(
                        "datafs: the disk is lost until the machine starts again: {}",
                        why.text()
                    );
                }
                Err(DeviceError)
            }
        }
    }

    /// `once`, with the disk service crashed (its method CRASH) before the send or after it at the
    /// points of the probe: every send with `probe-disk-crash-every`, else one read after it went,
    /// one write after it went, one flush before and one after.
    #[cfg(any(
        feature = "probe-disk-crash",
        feature = "probe-disk-crash-every",
        feature = "probe-disk-crash-stop"
    ))]
    fn once_crashed(&mut self, method: Blk, count: u32, sector: u64) -> Result<(), Fault> {
        let kind = match method {
            Blk::Flush => 2,
            Blk::Write => 1,
            _ => 0,
        };
        self.probe_sends[kind] += 1;
        let n = self.probe_sends[kind];
        if cfg!(feature = "probe-disk-crash-stop") {
            if self.stop_crash {
                self.stop_crash = false;
                self.crash_disk_service(kind, n);
            }
            return self.once(method, 0, count, sector);
        }
        let every = cfg!(feature = "probe-disk-crash-every");
        let after = !every && matches!((kind, n), (0, 2) | (1, 3) | (2, 4));
        if every || (kind, n) == (2, 2) {
            self.crash_disk_service(kind, n);
        }
        if !after {
            return self.once(method, 0, count, sector);
        }
        let key = match method {
            Blk::Flush => match self.call(&Blk::Flush.header().bytes(), None) {
                Ok(Got::Wait(key)) => Ok(key),
                Ok(_) => Err(Status::BadSize),
                Err(status) => Err(status),
            },
            _ => self.io(method, 0, count, sector),
        };
        let done = key.and_then(|key| {
            self.crash_disk_service(kind, n);
            self.finish(key)
        });
        done.map_err(|status| self.fault(status))
    }

    #[cfg(any(
        feature = "probe-disk-crash",
        feature = "probe-disk-crash-every",
        feature = "probe-disk-crash-stop"
    ))]
    fn crash_disk_service(&self, kind: usize, n: u32) {
        rt::println!(
            "datafs: probe: the disk service is crashed at {} {n}",
            ["read", "write", "flush"][kind]
        );
        // The service faults and answers nothing: the call ends with its session.
        let _ = sys::send(&self.session, &Blk::Crash.header().bytes());
    }

    /// BUFFER: the shared buffer, for the instance the session is with.
    fn hand_buffer(&self) -> Result<(), Status> {
        let mut buffer = [0; MESSAGE_MAX];
        let copy = sys::handle_duplicate(
            &self.buffer,
            Rights::MAP_READ | Rights::MAP_WRITE | Rights::TRANSFER,
        )
        .map_err(Status::Kernel)?;
        let mut w = Writer::new();
        proto_blk::write_buffer(proto_blk::BUFFER_SIZE, &mut w)?;
        let reply =
            sys::send_handles(&self.session, w.as_bytes(), [copy.erase()]).map_err(|r| r.error)?;
        match Status::from_code(proto_wire::Reader::new(reply.bytes(&mut buffer)).u32()?) {
            Status::Ok => Ok(()),
            refused => Err(refused),
        }
    }

    /// INFO, the name and the table of the instance the session is with.
    fn describe(&mut self) -> Result<Identity, Connect> {
        let mut buffer = [0; MESSAGE_MAX];
        let reply =
            sys::send(&self.session, &Blk::Info.header().bytes()).map_err(|e| ended(e.into()))?;
        let info = Info::read(reply.bytes(&mut buffer)).map_err(|_| Connect::Refused)?;
        let reply =
            sys::send(&self.session, &Blk::Id.header().bytes()).map_err(|e| ended(e.into()))?;
        let mut r = proto_wire::Reader::new(reply.bytes(&mut buffer));
        let mut name = [0; follow::NAME_BYTES];
        match r.u32().map(Status::from_code) {
            Ok(Status::Ok) => {
                let len = name.len();
                name.copy_from_slice(r.bytes(len).map_err(ended)?);
            }
            // The driver still asks its device: the next try finds the answer.
            Ok(Status::Unknown(proto_blk::BUSY)) => return Err(Connect::Gone),
            // A service without ID gives no name.
            Ok(Status::UnknownMethod) => {}
            _ => return Err(Connect::Refused),
        }
        let mut table = [0; follow::TABLE_BYTES];
        self.once(Blk::Read, LOOK_CELL, (table.len() / SECTOR) as u32, 1)
            .map_err(|fault| match fault {
                Fault::Gone => Connect::Gone,
                Fault::Failed => Connect::Refused,
            })?;
        // SAFETY: cell LOOK_CELL of the mapped buffer; READY: the disk service wrote it, and no
        // request of it is in flight.
        unsafe {
            core::ptr::copy_nonoverlapping(
                Self::cell().add((LOOK_CELL * CELL_BYTES) as usize),
                table.as_mut_ptr(),
                table.len(),
            )
        };
        Ok(Identity {
            sectors: info.sectors,
            block: info.block,
            flags: info.flags,
            name,
            table,
        })
    }

    /// Keeps what the disk shows now: the volume is open, and a new instance of the disk service is
    /// taken for the same disk when it shows this.
    fn remember(&mut self) {
        #[cfg(any(
            feature = "probe-disk-crash",
            feature = "probe-disk-crash-every",
            feature = "probe-disk-crash-stop"
        ))]
        {
            self.known_opened = true;
        }
        // A driver that still asks its device for the name answers BUSY: a few tries.
        for _ in 0..3 {
            match self.describe() {
                Ok(found) => {
                    self.known = Some(found);
                    return;
                }
                Err(Connect::Gone) => self.pause(),
                Err(Connect::Refused) => break,
            }
        }
        rt::println!("datafs: the disk is not known again after a restart");
    }

    fn cell() -> *mut u8 {
        BUFFER_AT as *mut u8
    }

    /// Sleeps on the timer of the disk until `PROBE_DISK_DELAY_US` after `sent` (the sleep of a read of
    /// an EBS volume: the CPU is free meanwhile).
    #[cfg(feature = "probe-disk-delay")]
    fn delay_until(&self, sent: u64) {
        if cfg!(feature = "probe-stop-slow") && !STOPPING.load(Acquire) {
            return;
        }
        let until = rt::time::ticks_to_ns(sent) + PROBE_DISK_DELAY_US * 1000;
        if rt::time::reached(until) || sys::timer_set(&self.timer, until).is_err() {
            return;
        }
        loop {
            match sys::receive(&self.own) {
                Ok(Received::Notification {
                    source: Source::Timer,
                    ..
                }) if rt::time::reached(until) => break,
                Err(_) => break,
                _ => {}
            }
        }
    }
}

/// How long a read of the disk takes at the least in a build with `probe-disk-delay`, in microseconds
/// from the request that goes out (a gp3 volume answers in about 600).
#[cfg(feature = "probe-disk-delay")]
pub(crate) const PROBE_DISK_DELAY_US: u64 = if cfg!(feature = "probe-stop-silent") {
    60_000_000
} else if cfg!(feature = "probe-stop-slow") {
    // The stop takes more than 33 s, so it passes the end init gives a stop in which the file
    // service shows no work.
    32_000
} else {
    600
};

impl Device for Disk {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn walk_marks(&mut self, on: bool) {
        // A walk of a request ends at the stop notice; `YIELD_OK` stays as the idle walk set it.
        WALKING.store(on, Release);
    }

    fn checkpoint(&mut self) -> Result<(), DeviceError> {
        // A stop notice ends a walk at its next read, and so does a queued job when the walk may
        // give way to one: the walk only reads, nothing is lost, and the glue leaves the caches of
        // littlefs without the block of the failed read. A read the cache of metadata blocks
        // answers asks the same (`Device::checkpoint`).
        if WALKING.load(Acquire) {
            if STOPPING.load(Acquire) {
                return Err(DeviceError);
            }
            if YIELD_OK.load(Acquire) && queued_job() {
                YIELDED.store(true, Release);
                return Err(DeviceError);
            }
        }
        Ok(())
    }

    fn read(&mut self, sector: u64, out: &mut [u8]) -> Result<(), DeviceError> {
        self.checkpoint()?;
        self.reads += 1;
        #[cfg(feature = "probe-disk-delay")]
        let sent = rt::time::now();
        #[cfg(feature = "steps")]
        stretch::end();
        for (i, chunk) in out.chunks_mut(CELL_BYTES as usize).enumerate() {
            let at = sector + (i * CELL_BYTES as usize / SECTOR) as u64;
            #[cfg(feature = "steps")]
            let asked = rt::time::now();
            self.request(Blk::Read, (chunk.len() / SECTOR) as u32, at)?;
            TALLY.read(chunk.len() as u64);
            #[cfg(feature = "probe-disk-delay")]
            self.delay_until(sent);
            #[cfg(feature = "steps")]
            WAITED.fetch_add(rt::time::now().saturating_sub(asked), Relaxed);
            #[cfg(feature = "steps")]
            stretch::resume();
            // SAFETY: cell 0 of the mapped buffer; READY: the disk service wrote it, and no
            // request of it is in flight.
            unsafe {
                core::ptr::copy_nonoverlapping(Self::cell(), chunk.as_mut_ptr(), chunk.len())
            };
        }
        Ok(())
    }

    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), DeviceError> {
        self.writes += 1;
        if cfg!(feature = "probe-writes-refused") {
            return Err(DeviceError);
        }
        #[cfg(feature = "steps")]
        stretch::end();
        for (i, chunk) in data.chunks(CELL_BYTES as usize).enumerate() {
            let at = sector + (i * CELL_BYTES as usize / SECTOR) as u64;
            #[cfg_attr(not(feature = "crash"), allow(unused_mut))]
            let mut count = (chunk.len() / SECTOR) as u32;
            #[cfg(feature = "crash")]
            let stop = crash_budget(&mut count);
            // SAFETY: cell 0 of the mapped buffer; no request of it is in flight.
            unsafe { core::ptr::copy_nonoverlapping(chunk.as_ptr(), Self::cell(), chunk.len()) };
            if count > 0 {
                #[cfg(feature = "steps")]
                let asked = rt::time::now();
                self.request(Blk::Write, count, at)?;
                TALLY.wrote(u64::from(count) * SECTOR as u64);
                #[cfg(feature = "steps")]
                WAITED.fetch_add(rt::time::now().saturating_sub(asked), Relaxed);
                #[cfg(feature = "steps")]
                stretch::resume();
                // The deliberate break of `data-posix fast-break`: a flush of the disk after every
                // 16th write, which the count of flushes of the write phase must catch.
                #[cfg(feature = "break-datafs-flush-each")]
                if self.writes.is_multiple_of(16) {
                    self.flush()?;
                }
            }
            #[cfg(feature = "crash")]
            if stop {
                crash_now();
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), DeviceError> {
        self.flushes += 1;
        #[cfg(feature = "probe-restart")]
        if REFUSE_FLUSH.swap(false, core::sync::atomic::Ordering::AcqRel) {
            return Err(DeviceError);
        }
        if cfg!(feature = "probe-flush-refused") {
            return Err(DeviceError);
        }
        #[cfg(feature = "steps")]
        stretch::end();
        let done = self.request(Blk::Flush, 0, 0);
        #[cfg(feature = "steps")]
        stretch::resume();
        done
    }
}

/// The sectors of this write that may still go to the disk before the crash point, lowered in
/// `count`; true when the point falls in this write (it is torn at the sector).
// The point is a constant of the build, 0 in a build that names none.
#[allow(clippy::absurd_extreme_comparisons)]
#[cfg(feature = "crash")]
fn crash_budget(count: &mut u32) -> bool {
    if !ARMED.load(Acquire) {
        return false;
    }
    let before = WRITTEN.load(Acquire);
    let after = before + u64::from(*count);
    WRITTEN.store(after, Release);
    let at = crash_at();
    if at == 0 || after < at {
        return false;
    }
    *count = at.saturating_sub(before) as u32;
    true
}

/// The build for the crash tests prints the line of its point and stops there for good: the host
/// kills the machine on the line and starts it again on the same disk.
#[cfg(feature = "crash")]
fn crash_now() -> ! {
    rt::println!("datafs: crash point {}", crash_at());
    let held = sys::channel_create(level());
    loop {
        if let Ok(channel) = &held {
            let _ = sys::receive(channel);
        }
    }
}

/// The disk service: the buffer of four cells and its INFO.
/// The probe of a service that ends during its start: 5 s in, past the first looks of the clients.
#[cfg(feature = "probe-end-once-in-start")]
fn end_in_start() {
    let until = rt::time::ticks_to_ns(rt::time::now()) + 5_000_000_000;
    let armed = sys::channel_create(level()).and_then(|channel| {
        let timer = sys::timer_create(&channel, level())?;
        sys::timer_set(&timer, until)?;
        while !rt::time::reached(until) {
            sys::receive(&channel)?;
        }
        Ok(())
    });
    rt::println!("datafs: probe: this instance ends in its start ({armed:?})");
    sys::process_exit(1);
}

fn connect_disk(process: &Handle<Process>) -> Result<Disk, &'static str> {
    // The record `datadisk` is optional: a machine without a data volume has none, and the service
    // answers every request with "not mounted". Init answers the CONNECT once the disk service is
    // ready, however long its controller takes: the worker waits here and the request thread goes
    // on with its heartbeats.
    if !cfg!(feature = "break-datafs-connect-first") {
        match rt::service::connect(&view::<Channel>(PARENT), "datadisk") {
            Ok(session) => RAW[BLK_SESSION].store(session.into_raw().0, Release),
            Err(_) => return Err("no data volume on this machine"),
        }
    }
    if RAW[BLK_SESSION].load(Acquire) == 0 {
        return Err("no data volume on this machine");
    }
    let session = view::<Channel>(BLK_SESSION);
    let object = sys::mem_create(u64::from(proto_blk::BUFFER_SIZE)).map_err(|_| "no memory")?;
    sys::mem_map(
        process,
        &object,
        0,
        u64::from(proto_blk::BUFFER_SIZE),
        BUFFER_AT,
        Access::ReadWrite,
    )
    .map_err(|_| "the buffer is not mapped")?;
    // A wait channel, whose slots never lend their level to the worker.
    let own = sys::channel_create_wait(level()).map_err(|_| "no channel")?;
    let notify = sys::handle_label(
        &own,
        Rights::NOTIFY | Rights::TRANSFER | Rights::DUPLICATE,
        1,
        level(),
    )
    .map_err(|_| "no notification")?;
    // The kernel serves an expiry at the level of the timer: one at the worker's own level would
    // wait for a busy real-time thread also while the worker is lent a higher level.
    let at = if cfg!(feature = "break-datafs-disk-timer-low") {
        level()
    } else {
        levels::DATAFS_WORKER.ceiling
    };
    let timer = sys::timer_create(&own, at).map_err(|_| "no timer")?;
    let _ = CELLS;
    let mut disk = Disk {
        session,
        notify,
        own,
        timer,
        dead: AtomicBool::new(false),
        buffer: object,
        known: None,
        #[cfg(any(
            feature = "probe-disk-crash",
            feature = "probe-disk-crash-every",
            feature = "probe-disk-crash-stop"
        ))]
        known_opened: false,
        #[cfg(any(
            feature = "probe-disk-crash",
            feature = "probe-disk-crash-every",
            feature = "probe-disk-crash-stop"
        ))]
        stop_crash: false,
        #[cfg(feature = "probe-disk-crash-stop")]
        waited_crash: AtomicBool::new(false),
        #[cfg(any(
            feature = "probe-disk-crash",
            feature = "probe-disk-crash-every",
            feature = "probe-disk-crash-stop"
        ))]
        probe_sends: [0; 3],
        sectors: 0,
        flush: false,
        reads: 0,
        writes: 0,
        flushes: 0,
    };
    disk.hand_buffer().map_err(|status| match status {
        Status::BadVersion => "the disk service speaks another version of proto/blk",
        _ => "the disk service refused the buffer",
    })?;
    let mut buffer = [0; MESSAGE_MAX];
    let reply = sys::send(&disk.session, &Blk::Info.header().bytes()).map_err(|_| "INFO")?;
    let info = Info::read(reply.bytes(&mut buffer)).map_err(|_| "INFO reply")?;
    if info.block as usize != SECTOR {
        return Err("the disk has blocks of other than 512 bytes");
    }
    disk.sectors = info.sectors;
    disk.flush = info.flush();
    if disk.flush && !cfg!(feature = "break-datafs-open-flush") {
        disk.settle_flush();
    }
    Ok(disk)
}

type Volume = datafs::Fs<'static, datafs::Window<Disk>>;

extern "C" fn work(_: u64) -> ! {
    let process = view::<Process>(PROCESS);
    let began = rt::time::ticks_to_ns(rt::time::now());
    let mut disk = false;
    let mut tries = 0;
    #[cfg(feature = "probe-end-once-in-start")]
    if INSTANCE.load(core::sync::atomic::Ordering::Relaxed) == 0 {
        end_in_start();
    }
    let volume = match connect_disk(&process) {
        Ok(found) => {
            disk = true;
            open_volume(found, &mut tries)
        }
        Err(why) => {
            rt::println!("datafs: no disk: {why}");
            None
        }
    };
    let mut volume = volume;
    let mut clock = Clock::new();
    if !clock.attach(&view::<Channel>(PARENT), &process) {
        rt::println!("datafs: no clock service, the times of files are the count since boot");
    }
    mount_work(&mut volume, &mut clock, began);
    // A disk that reads and refuses every write mounts, and the first commit of the start fails. A new instance
    // would meet the same, for ever: the volume is mounted again here, and after the tries there is none.
    while mount_again(&volume) && !cfg!(feature = "break-datafs-start-refused-ends") {
        let Some(fs) = volume.take() else { break };
        let mut found = fs.into_device().device;
        if !another_try(&mut found, &mut tries) {
            rt::println!("datafs: the disk refuses the first change of the volume, no data volume");
            break;
        }
        volume = open_volume(found, &mut tries);
        mount_work(&mut volume, &mut clock, began);
    }
    let blocks = volume.as_ref().map(|fs| fs.blocks());
    tell_pairs();
    if let Some(fs) = volume.as_mut() {
        // The time from the connection to the disk service to READY: the mount of littlefs and the
        // mount work (orphans, attributes, epoch). The count of the reads is the device's.
        let ms = rt::time::ticks_to_ns(rt::time::now()).saturating_sub(began) / 1_000_000;
        rt::println!(
            "datafs: ready after {ms} ms, {} reads",
            fs.device().device.reads
        );
    }
    // A start past its limit sheds the held requests: the worker takes no job until that is done
    // (the request thread kicks then).
    let kicks = Handle::<Channel>::borrowed(abi::Handle(JOBS_CHANNEL.load(Acquire)));
    while !START.open() {
        let _ = sys::receive(&kicks);
    }
    // STATS says `starting` until the gate is open, so that a client that waits for that word never
    // meets the refusal of a start past its limit.
    TALLY.started(disk, blocks);
    // A volume of a later format is refused: every request answers NOT_READY.
    READY.store(volume.is_some(), Release);
    STARTING.store(false, Release);
    #[cfg(feature = "crash")]
    ARMED.store(true, Release);
    let wake = view::<Channel>(WAKE);
    let _ = sys::notify(&wake, 1);
    serve(volume, clock, &wake)
}

/// Whether the start tries the disk once more after a failure, and the pause before it: five times in about 3 s
/// for one instance.
fn another_try(disk: &mut Disk, tries: &mut u32) -> bool {
    *tries += 1;
    if *tries > 5 || DISK_LOST.load(Acquire) || STOPPING.load(Acquire) {
        return false;
    }
    disk.sleep(50_000_000 << *tries);
    true
}

fn open_volume(disk: Disk, tries: &mut u32) -> Option<Volume> {
    if !disk.flush {
        rt::println!("datafs: the disk has no flush, no data volume");
        return None;
    }
    // The GUIDs of a new table come from the clock: unique enough for a table that is written once.
    let seed = rt::time::now() ^ disk.sectors;
    // SAFETY: the storage is the worker's alone, and lives for the life of the process.
    let storage = unsafe { &mut *STORAGE.get() };
    // A disk that fails the mount gets more tries. After them the service stays with no volume and answers
    // NOT_READY, so the layered root goes on in memory (stafeto#1702).
    match volume::open_again(disk, storage, seed, |disk| another_try(disk, tries)) {
        Ok((mut fs, did, part)) => {
            fs.device().device.remember();
            // No count of the blocks in use here: that is a walk of the whole volume, which the
            // worker makes after READY, once its queue has been quiet (`idle_walk`).
            let how = match did {
                Did::Partitioned => "partition table written, data volume formatted",
                Did::Formatted => "data volume formatted",
                Did::Mounted => "data volume mounted",
                Did::Relocated => {
                    "backup partition table moved to the end of the disk, data volume mounted"
                }
            };
            rt::println!(
                "datafs: {how}, {} blocks, partition at sector {}, {} reads",
                fs.blocks(),
                part.first,
                fs.device().device.reads
            );
            Some(fs)
        }
        Err(refusal) => {
            if let Refusal::Foreign(found) = refusal {
                say_foreign(&found);
            }
            rt::println!("datafs: {}", refusal.text());
            None
        }
    }
}

/// The two lines of a refusal of a disk that holds something else: where the first byte that is
/// not zero is, and whether the two sectors that a table would be in hold anything. No byte of the
/// disk is printed: on the disk of a user they are the user's data.
fn say_foreign(found: &Found) {
    let word = |zero: bool| if zero { "zero" } else { "non-zero" };
    rt::println!(
        "datafs: foreign at sector {} offset {}",
        found.sector,
        found.offset
    );
    rt::println!(
        "datafs: lba1 {} lba-last {}",
        word(found.lba1_zero),
        word(found.last_zero)
    );
}

/// The mount work, before READY and so before the first request: the clock, the hidden directory of
/// the orphans, what a stop or a cut left in it, the attributes of the volume (`Server::mount_work`:
/// a volume of version 2 gets its records, a later format is refused) and the epoch of this instance,
/// a count kept on the volume (the handles of an earlier instance answer STALE). The server starts
/// with nothing remembered of directories. Without a volume the epoch comes from the instance count init gave (`INSTANCE`). A conversion
/// of the volume of the first release is a few commits (three entries); READY waits for them, and
/// no request has been taken yet.
fn mount_work(volume: &mut Option<Volume>, clock: &mut Clock, began: u64) {
    // SAFETY: the server is the worker's alone and lives for the life of the process.
    let server: &mut Server = unsafe { &mut *SERVER.get() };
    let mut epoch = u32::from(proto_init::instance_epoch(
        INSTANCE.load(core::sync::atomic::Ordering::Relaxed),
    ));
    if let Some(fs) = volume.as_mut() {
        // The time of the first job, and of the records the mount work writes, is not 0.
        server.set_now(clock.now_ns());
        // The directory of the orphans is made after READY (see `Server::start_work`).
        let start = server.start_work(fs);
        // How far the mount work got and at what cost, for a machine whose disk is slow to read
        // (a volume made from a snapshot reads each block from the snapshot the first time): a
        // boot that stops here shows the stage and the count of reads of the device.
        let ms = rt::time::ticks_to_ns(rt::time::now()).saturating_sub(began) / 1_000_000;
        rt::println!(
            "datafs: mount work done after {ms} ms, {} reads",
            fs.device().device.reads
        );
        match start.recovered {
            Ok(done) if done.removed + done.restored + done.failed == 0 => {}
            Ok(done) => rt::println!(
                "datafs: orphans: {} removed, {} put back, {} left",
                done.removed,
                done.restored,
                done.failed
            ),
            Err(_) => rt::println!("datafs: the orphans could not be dealt with"),
        }
        match start.mounted {
            Ok(done) if done.refused => {
                rt::println!(
                    "datafs: the volume's format is newer than this service's: left alone and refused"
                )
            }
            Ok(done) if done.pending => rt::println!(
                "datafs: the volume has no mark 4: the records and the inline files are done after READY, one entry a step"
            ),
            Ok(_) => {}
            Err(_) => rt::println!("datafs: the attributes of the volume could not be made"),
        }
        match start.epoch {
            Ok(count) => epoch = count,
            Err(_) => {
                rt::println!("datafs: the epoch could not be kept, the instance count's is used")
            }
        }
    }
    server.set_epoch(epoch);
}

/// The loop of the thread: wait for a kick, run the queued jobs in order, say each is done.
fn serve(mut volume: Option<Volume>, mut clock: Clock, wake: &Handle<Channel>) -> ! {
    // SAFETY: as in `mount_work`.
    let server: &mut Server = unsafe { &mut *SERVER.get() };
    // The notary session and the identity copies of the bound sessions.
    let parent = view::<Channel>(PARENT);
    let process = view::<Process>(PROCESS);
    let mut notary = Notary::new();
    let mut identities = Identities::new();
    let mut windows = Windows::new();
    let kicks = Handle::<Channel>::borrowed(abi::Handle(JOBS_CHANNEL.load(Acquire)));
    #[cfg(feature = "read-cost")]
    datafs::cost::set_clock(readcost::now);
    // The idle work: the first walk after READY, and the walk that finds the blocks removals gave
    // back. A timer on the kick channel wakes the thread when the queue has been empty for
    // `datafs::idle::QUIET_NS` (the first walk and the refresh walk alike); without one (the kernel
    // refused it) the first walk starts at once and the refresh does not happen.
    let timer = sys::timer_create(&kicks, level()).ok();
    let mut idle = Idle {
        first_pending: volume.is_some(),
        orphans_pending: volume.is_some(),
        last_job: rt::time::ticks_to_ns(rt::time::now()),
        refresh_failed: false,
        tries: 0,
        filled_at_mount: volume
            .as_ref()
            .is_some_and(|fs| u64::from(fs.window_state().2) == fs.blocks()),
        truncated: false,
    };
    // The walk of the volume in steps: it starts now, for a window that the mount work did not fill,
    // and the jobs that change the tree wait for its end (`Server::set_walking`).
    let mut vwalk = VolumeWalk::new();
    if let Some(fs) = volume.as_mut()
        && u64::from(fs.window_state().2) != fs.blocks()
    {
        // The record of the last clean stop is the window when it is there: the volume is not walked,
        // and the first change marks the record dirty. With no record (the stop was not clean) the
        // volume is walked in steps and the requests that change it are answered WALKING.
        match fs.restore_window() {
            Ok(datafs::fs::Restored::Whole) => {
                rt::println!("datafs: the window of the last clean stop is the volume's");
                idle.first_pending = false;
            }
            Ok(datafs::fs::Restored::Truncated) => {
                rt::println!(
                    "datafs: the window of the last clean stop is the volume's, with its longest free runs only"
                );
                idle.first_pending = false;
                idle.truncated = true;
            }
            _ => {
                rt::println!("datafs: no window of a clean stop: the volume is walked");
                fs.walk_begin();
                server.set_walking(true);
                vwalk.begin();
                idle.first_pending = false;
            }
        }
    }
    let mut space_seen = SpaceSeen::default();
    // What the report of the disk counters said last.
    #[cfg(feature = "count")]
    let mut said = (0u64, 0u64, 0u64, 0u64, 0u64);
    // The jobs the worker has taken, and its own thread (the CPU it has used is read from it).
    #[cfg(feature = "count")]
    let mut jobs = 0u64;
    #[cfg(feature = "count")]
    let mut preads = 0u64;
    #[cfg(feature = "count")]
    let own_thread = sys::self_thread().ok();
    // The timer that wakes the worker when a lease lapses: the jobs that wait for it go then.
    let lease_timer = sys::timer_create(&kicks, level()).ok();
    loop {
        if let Some(fs) = volume.as_ref() {
            publish_walk(server, fs, wake);
        }
        // With `read-cost` off the stage timer lines vanish and the loop reads as a `while let`;
        // it stays a `loop` so the timer can start before `next_job` is called.
        // `raised` is the raise before the look at the queue that finds nothing to run.
        let mut raised;
        #[cfg_attr(not(feature = "read-cost"), allow(clippy::while_let_loop))]
        loop {
            raised = BOOST.seen();
            #[cfg(feature = "read-cost")]
            let cost_next = readcost::now();
            if mount_again(&volume) {
                break;
            }
            let Some(i) = next_job(server, &mut volume) else {
                break;
            };
            #[cfg(feature = "read-cost")]
            readcost::add(readcost::NEXT, cost_next);
            #[cfg(feature = "read-cost")]
            let cost_pre = readcost::now();
            if STOPPING.load(Acquire) && stop_decision() == Drain::GiveUp {
                break;
            }
            // SAFETY: the job is QUEUED: the main thread has finished with it and does not touch it
            // until it is DONE.
            let job = unsafe { &mut *job(i) };
            // The raise this unit of work ends (`Raise::end_of_unit`): a step gives the job a new ticket.
            let ticket = job.ticket.load(Acquire);
            BOOST.unit_begins(ticket);
            let request = &job.request[..job.request_len];
            // The request of a program that has ended is answered without running (stafeto#1950):
            // what a step before began ends below (`grow_end`, `prewalk_end`).
            let dropped = dropped_request(i, job.kind);
            // The time of this job, and the look at the binding of its session (rule 1): a moved
            // generation of the client's record asks Vouch again with the stored copy.
            #[cfg(feature = "read-cost")]
            let cost_a = readcost::now();
            if volume.is_some() {
                server.set_now(clock.now_ns());
                #[cfg(feature = "read-cost")]
                readcost::add(readcost::PRE_NOW, cost_a);
                #[cfg(feature = "read-cost")]
                let cost_v = readcost::now();
                if job.kind == REQUEST && !dropped {
                    let looked = datafs::vouching::looked_at(server, job.owner, request);
                    for owner in looked.into_iter().flatten() {
                        datafs::vouching::before_job(
                            server,
                            owner,
                            |index| notary.generation(index),
                            || identities.get(owner).and_then(|copy| notary.vouch(copy)),
                        );
                    }
                    #[cfg(feature = "probe-place-lapse")]
                    lapse_once(server, request);
                }
                #[cfg(feature = "read-cost")]
                readcost::add(readcost::PRE_VOUCH, cost_v);
            }
            #[cfg(feature = "read-cost")]
            let cost_r = readcost::now();
            server.set_job_queued(job.queued_at.load(Acquire));
            server.set_job_stalled(job.stalled.load(Acquire));
            stats::job_begin(job.kind, request, job.owner);
            #[cfg(feature = "count")]
            {
                jobs += 1;
                if job.kind == REQUEST && request.len() >= 2 {
                    let number = u16::from_le_bytes([request[0], request[1]]);
                    if number == proto_data::Method::Pread.number()
                        || number == proto_data::Method::PreadInto.number()
                    {
                        preads += 1;
                    }
                }
            }
            #[cfg(feature = "steps")]
            let began = rt::time::now();
            #[cfg(feature = "steps")]
            let reads_before = volume.as_mut().map_or(0, |fs| fs.device().device.reads);
            #[cfg(feature = "steps")]
            stretch::begin(
                request
                    .get(..2)
                    .map_or(0, |b| u16::from_le_bytes([b[0], b[1]])),
            );
            #[cfg(feature = "probe-lapse")]
            let disk_before = volume.as_mut().map(|fs| {
                let d = &fs.device().device;
                (d.reads, d.writes)
            });
            // A job with a path too deep for one step is walked in steps first (`Server::prewalk`,
            // each under a budget of device reads); after a step the job goes to the end of the
            // queue, so that the jobs that came meanwhile run between the steps.
            if job.kind == REQUEST
                && !dropped
                && !STOPPING.load(Acquire)
                && !proto_data::is_root(job.owner)
                && let Some(fs) = volume.as_mut()
                && server.prewalk(fs, job.owner, request, i) == datafs::server::Prewalk::More
            {
                #[cfg(feature = "steps")]
                {
                    let reads = fs.device().device.reads.saturating_sub(reads_before);
                    job_step(request, i, began, reads, false);
                    stretch::end();
                }
                job.ticket.store(next_ticket(), Release);
                stats::job_end();
                end_raise(wake, |raise| raise.end_of_unit(ticket, ready_ticket));
                continue;
            }
            // A growth of a file by a gap runs in steps too (`Server::grow_step`, stafeto#1671):
            // after each the job goes to the end of the queue.
            let mut refused = None;
            if job.kind == REQUEST
                && !dropped
                && !proto_data::is_root(job.owner)
                && let Some(fs) = volume.as_mut()
            {
                let stopping = STOPPING.load(Acquire);
                match server.grow_step(fs, job.owner, request, i, stopping) {
                    datafs::server::Growth::More => {
                        #[cfg(feature = "steps")]
                        stretch::end();
                        job.ticket.store(next_ticket(), Release);
                        stats::job_end();
                        end_raise(wake, |raise| raise.end_of_unit(ticket, ready_ticket));
                        continue;
                    }
                    datafs::server::Growth::Refused(status) => refused = Some(status),
                    datafs::server::Growth::Run => {}
                }
            }
            // The handle of a WINDOW the request thread passed on is the worker's from here: it is
            // kept, or it closes at the end of this job.
            let offered = datafs::admit::held_window(job.kind == REQUEST, request, job.aux)
                .map(|raw| Handle::<Memory>::from_raw(abi::Handle(raw)));
            #[cfg(feature = "read-cost")]
            let mut cost_reply = 0u64;
            #[cfg(feature = "probe-slow-change")]
            if job.kind == REQUEST && !dropped {
                slow_change(request);
            }
            match (&mut volume, job.kind) {
                // Nobody waits for the reply. A window the request brought closes with the job.
                (_, REQUEST) if dropped => {
                    job.reply_len = 0;
                    #[cfg(feature = "probe-lapse")]
                    if server.lease_count() > 0 && is_read(request) {
                        rt::println!(
                            "datafs: probe-lapse: a waiting read of an ended program dropped"
                        );
                    }
                }
                (Some(_), REQUEST) if refused.is_some() => {
                    if let Some(status) = refused.take() {
                        let bytes = proto_wire::reply(status);
                        job.reply[..bytes.len()].copy_from_slice(&bytes);
                        job.reply_len = bytes.len();
                    }
                }
                // After a refused commit the tree in memory is not to be trusted: at the stop, which goes
                // on to its end, the jobs left get the status of every request after the notice, and on a
                // lost disk every request gets IO.
                (Some(fs), REQUEST) if fs.commit_failed() => {
                    let bytes = proto_wire::reply(if STOPPING.load(Acquire) {
                        Status::Kernel(abi::Error::BadState)
                    } else {
                        Status::Unknown(proto_data::IO)
                    });
                    job.reply[..bytes.len()].copy_from_slice(&bytes);
                    job.reply_len = bytes.len();
                }
                // At the stop a job that would take blocks from an empty window would walk the
                // whole volume inside the time of the stop (a walk that wrote and was aborted leaves the window empty):
                // it gets the status the service gives every request after the notice.
                (Some(fs), REQUEST)
                    if STOPPING.load(Acquire)
                        && fs.window_state().2 == 0
                        && datafs::server::needs_blocks(request) =>
                {
                    let bytes = proto_wire::reply(Status::Kernel(abi::Error::BadState));
                    job.reply[..bytes.len()].copy_from_slice(&bytes);
                    job.reply_len = bytes.len();
                }
                // WINDOW: the memory object of the session's cells, checked and kept.
                (Some(_), REQUEST) if offered.is_some() && !proto_data::is_root(job.owner) => {
                    let bytes =
                        window_job(server, &mut windows, &process, job.owner, request, offered);
                    job.reply[..bytes.len()].copy_from_slice(&bytes);
                    job.reply_len = bytes.len();
                }
                // BIND, and the methods of the root channel: the worker vouches (it waits in calls).
                (Some(_), REQUEST)
                    if proto_data::is_root(job.owner) || identity_method(request) =>
                {
                    let ready = notary.ready(&parent, &process);
                    let bytes = identity_job(
                        server,
                        &mut identities,
                        ready,
                        &notary,
                        (request, job.owner, job.aux, job.carried),
                    );
                    job.reply[..bytes.len()].copy_from_slice(&bytes);
                    job.reply_len = bytes.len();
                }
                (Some(fs), REQUEST) => {
                    #[cfg(feature = "probe-restart")]
                    if request.len() > 12
                        && u16::from_le_bytes([request[0], request[1]]) == 1
                        && request.ends_with(b"/.die")
                    {
                        rt::println!(
                            "datafs: probe-restart: the service ends with the exit code 1"
                        );
                        sys::process_exit(1);
                    }
                    // The next flush of the disk fails, which is that of the next commit.
                    #[cfg(feature = "probe-restart")]
                    if request.len() > 12
                        && u16::from_le_bytes([request[0], request[1]]) == 1
                        && request.ends_with(b"/.refuse")
                    {
                        REFUSE_FLUSH.store(true, Release);
                    }
                    // The flush of the next CLOSE fails, for a probe whose program makes commits
                    // of its own before it closes.
                    #[cfg(feature = "probe-restart")]
                    if request.len() > 12
                        && u16::from_le_bytes([request[0], request[1]]) == 1
                        && request.ends_with(b"/.refuse-close")
                    {
                        REFUSE_AT_CLOSE.store(true, Release);
                    }
                    #[cfg(feature = "probe-restart")]
                    if request.len() > 2
                        && u16::from_le_bytes([request[0], request[1]])
                            == proto_data::Method::Close.number()
                        && REFUSE_AT_CLOSE.swap(false, core::sync::atomic::Ordering::AcqRel)
                    {
                        REFUSE_FLUSH.store(true, Release);
                    }
                    // The service ends between the parts of the next large write: at the second
                    // part it is asked for.
                    #[cfg(feature = "probe-restart")]
                    if request.len() > 12
                        && u16::from_le_bytes([request[0], request[1]]) == 1
                        && request.ends_with(b"/.die-at-part")
                    {
                        PARTS_TO_LIVE.store(2, Release);
                    }
                    #[cfg(feature = "probe-restart")]
                    if request.len() > 2
                        && [
                            proto_data::Method::WriteFrom,
                            proto_data::Method::PwriteFrom,
                        ]
                        .iter()
                        .any(|m| u16::from_le_bytes([request[0], request[1]]) == m.number())
                        && PARTS_TO_LIVE.fetch_update(
                            core::sync::atomic::Ordering::AcqRel,
                            Acquire,
                            |left| left.checked_sub(1),
                        ) == Ok(1)
                    {
                        rt::println!("datafs: probe-restart: the service ends between two parts");
                        sys::process_exit(1);
                    }
                    // The next CLOSE is carried out and answered NO_SPACE.
                    #[cfg(feature = "probe-restart")]
                    if request.len() > 12
                        && u16::from_le_bytes([request[0], request[1]]) == 1
                        && request.ends_with(b"/.full-close")
                    {
                        FULL_AT_CLOSE.store(true, Release);
                    }
                    // The probe of a clean stop: the volume is put away as at the stop of init (the
                    // window is saved and the volume unmounted) and the service ends with the exit
                    // code 1, so that init starts it again.
                    #[cfg(feature = "probe-restart")]
                    if request.len() > 12
                        && u16::from_le_bytes([request[0], request[1]]) == 1
                        && request.ends_with(b"/.die-clean")
                    {
                        rt::println!("datafs: probe-restart: the service ends clean");
                        put_volume(server, fs);
                        sys::process_exit(1);
                    }
                    // The first change of a mount tells the reads it made: after a clean stop the saved
                    // window serves it and the count is the job's own, a few tens; with no window the
                    // volume is walked and the changes are answered WALKING (probe image only).
                    #[cfg(feature = "probe-restart")]
                    let first_change = (datafs::server::changes_tree(request)
                        && !FIRST_CHANGE_TOLD.load(core::sync::atomic::Ordering::Relaxed))
                    .then(|| (fs.device().device.reads, rt::time::now()));
                    #[cfg(feature = "steps")]
                    let before = (work_ran().0, WAITED.load(Relaxed));
                    #[cfg(feature = "read-cost")]
                    {
                        readcost::add(readcost::PRE, cost_pre);
                        readcost::add(readcost::PRE_REST, cost_r);
                    }
                    #[cfg(feature = "read-cost")]
                    let cost_handle = readcost::now();
                    let reply = match datafs::server::part_of(request) {
                        // A part with a cell: the worker maps the cell for the job.
                        Some((method, cell, count))
                            if cell != proto_data::INLINE && server.has_window(job.owner) =>
                        {
                            cell_job(
                                (server, fs),
                                &windows,
                                &process,
                                job.owner,
                                request,
                                (method, cell, count as usize),
                            )
                        }
                        _ => server.handle(fs, job.owner, job.aux, request),
                    };
                    #[cfg(feature = "read-cost")]
                    {
                        let _ = cost_handle;
                        cost_reply = readcost::now();
                    }
                    #[cfg(feature = "probe-restart")]
                    if let Some((reads, began)) = first_change
                        && !server.walking()
                        && !FIRST_CHANGE_TOLD.swap(true, core::sync::atomic::Ordering::Relaxed)
                    {
                        let took = rt::time::ticks_to_ns(rt::time::now().saturating_sub(began));
                        rt::println!(
                            "datafs: the first change of this mount read {} blocks of the device in {} us",
                            fs.device().device.reads.saturating_sub(reads),
                            took / 1000
                        );
                    }
                    #[cfg(feature = "steps")]
                    if let Some((method, cell, count)) = datafs::server::part_of(request)
                        && cell != proto_data::INLINE
                        && count as usize == proto_data::CELL_BYTES
                    {
                        let ended = rt::time::now();
                        let wall = ended.saturating_sub(began);
                        let waited = WAITED.load(Relaxed).saturating_sub(before.1);
                        let (name, stat) = if matches!(
                            method,
                            proto_data::Method::WriteFrom | proto_data::Method::PwriteFrom
                        ) {
                            ("write", &parts::WRITE)
                        } else {
                            ("read", &parts::READ)
                        };
                        parts::note(
                            name,
                            stat,
                            work_ran().0.saturating_sub(before.0),
                            wall.saturating_sub(waited),
                            (began, ended),
                        );
                    }
                    #[cfg(feature = "probe-disk-crash-stop")]
                    if request.ends_with(b"/.disk-die") {
                        fs.device().device.waited_crash.store(true, Release);
                    }
                    // The probe of a change the service carried out and did not answer: the
                    // volume has the change, the program has no reply. A request that changes and
                    // ends in `/.data-die-after` (a create with CREATE alone is no change by the
                    // classification, and does not end the service).
                    #[cfg(feature = "probe-restart")]
                    if request.ends_with(b"/.data-die-after")
                        && proto_data::replay_of(request) == proto_wire::Replay::Change
                        && reply.as_bytes().starts_with(&[0; 4])
                    {
                        rt::println!(
                            "datafs: probe-restart: the service ends after the change, before the answer"
                        );
                        sys::process_exit(1);
                    }
                    let bytes = reply.as_bytes();
                    job.reply[..bytes.len()].copy_from_slice(bytes);
                    job.reply_len = bytes.len();
                    #[cfg(feature = "probe-restart")]
                    if request.len() > 2
                        && u16::from_le_bytes([request[0], request[1]])
                            == proto_data::Method::Close.number()
                        && FULL_AT_CLOSE.swap(false, core::sync::atomic::Ordering::AcqRel)
                    {
                        let full = proto_data::code(proto_data::NO_SPACE).code();
                        job.reply[..4].copy_from_slice(&full.to_le_bytes());
                        job.reply_len = 4;
                    }
                    #[cfg(feature = "read-cost")]
                    readcost::add(readcost::RP_COPY, cost_reply);
                    if let Some(peaks) = server.take_peaks() {
                        rt::println!(
                            "datafs: peak {} of {} sessions, {} of {} descriptions, {} of {} open files",
                            peaks.sessions,
                            datafs::server::SESSIONS,
                            peaks.descriptions,
                            datafs::server::DESCRIPTIONS,
                            peaks.files,
                            datafs::FILES
                        );
                    }
                    #[cfg(feature = "crash")]
                    report(request);
                }
                // The session passed VERIFY_SESSION: the identity of its old holder is not its own.
                (Some(fs), UNBIND) => {
                    server.leases_end_of(fs, job.owner);
                    server.unbind(job.owner);
                    identities.remove(job.owner);
                    windows.remove(job.owner);
                    job.reply_len = 0;
                }
                (Some(fs), _) => {
                    // A session with many files goes a few at a step, and the jobs of other
                    // sessions run between the steps.
                    if !server.gone_step(fs, job.owner) {
                        #[cfg(feature = "steps")]
                        stretch::end();
                        job.ticket.store(next_ticket(), Release);
                        stats::job_end();
                        end_raise(wake, |raise| raise.end_of_unit(ticket, ready_ticket));
                        continue;
                    }
                    // The session's identity copy and its window close with it.
                    identities.remove(job.owner);
                    windows.remove(job.owner);
                    job.reply_len = 0;
                }
                (None, _) => {
                    let bytes = proto_wire::reply(Status::Unknown(NOT_READY));
                    job.reply[..bytes.len()].copy_from_slice(&bytes);
                    job.reply_len = bytes.len();
                }
            }
            // An error answered after the growth of the file for this request gives the old size back.
            if job.kind == REQUEST
                && let Some(fs) = volume.as_mut()
            {
                server.grow_end(fs, job.owner, i, &job.reply[..job.reply_len]);
            }
            // The roots of the sessions this job made or ended, for the request thread's count.
            #[cfg(feature = "read-cost")]
            let cost_roots = readcost::now();
            // A read, a seek and a stat change no root, no lease, no walk and no window: the work
            // after the job (`Server::work_owed`) runs only when something needs it.
            let quiet = job.kind == REQUEST && !dropped && datafs::server::quiet_request(request);
            server.note_job(quiet);
            if !quiet {
                ROOTS.after_job(server, job.kind == GONE, job.owner, job.aux);
            }
            #[cfg(feature = "read-cost")]
            readcost::add(readcost::RP_ROOTS, cost_roots);
            #[cfg(feature = "steps")]
            if job.kind == REQUEST {
                let reads = volume
                    .as_mut()
                    .map_or(0, |fs| fs.device().device.reads)
                    .saturating_sub(reads_before);
                job_step(request, i, began, reads, true);
            }
            // The facts of a lapse that jobs waited for, said after the job of the first waiter: the
            // probe of the lease (`cargo xtask data-posix atomic`) judges them.
            #[cfg(feature = "probe-lapse")]
            if let Some(l) = server.lapse_told(job.queued_at.load(Acquire)) {
                let now = now_ns();
                let (reads, writes) = match (disk_before, volume.as_mut()) {
                    (Some((r, w)), Some(fs)) => {
                        let d = &fs.device().device;
                        (d.reads - r, d.writes - w)
                    }
                    _ => (0, 0),
                };
                let us = |ns: i128| ns / 1_000;
                rt::println!(
                    "datafs: lease lapse {}: last answer {} us after the waiter was queued, lapse {} us after the expiry, waiter chosen {} us after the lapse, waiter job {} us, {reads} disk reads, {writes} disk writes, {} tail steps",
                    l.count,
                    us(i128::from(l.answered) - i128::from(l.queued)),
                    us(i128::from(l.at) - i128::from(l.expiry)),
                    us(i128::from(l.ran) - i128::from(l.at)),
                    us(i128::from(now) - i128::from(l.ran)),
                    l.steps,
                );
            }
            // What a long call spent between its parts, and any call whose lease lapsed: the probes of
            // the atomicity explain a short call by it (issue 1049).
            #[cfg(any(feature = "steps", feature = "probe-lapse"))]
            if let Some(c) = server.call_told()
                && (c.lapsed || c.parts >= CALL_TOLD_PARTS)
            {
                rt::println!(
                    "datafs: call {} {}: {} full parts, gaps {} us of {} us allowed, longest {} us, loop stalled {} us of them",
                    if c.write { "write" } else { "read" },
                    if c.lapsed { "LAPSED" } else { "whole" },
                    c.parts,
                    c.gaps / 1_000,
                    c.allowed / 1_000,
                    c.max_gap / 1_000,
                    c.stalled / 1_000,
                );
            }
            // The gap of a lease a part ran under counts from the answer to it, and the request
            // thread learns which leases are live.
            #[cfg(feature = "read-cost")]
            let cost_stamp = readcost::now();
            if server.leases_owed() {
                server.set_stalled(loop_stalled());
                server.leases_stamp(now_ns());
                let mut live = [0u32; proto_data::LEASES];
                server.lease_numbers(&mut live);
                for (slot, number) in live.iter().enumerate() {
                    LIVE_OWNERS[slot].store(server.lease_owner(slot), Release);
                    LIVE_LEASES[slot].store(*number, Release);
                }
            }
            #[cfg(feature = "read-cost")]
            readcost::add(readcost::RP_STAMP, cost_stamp);
            // A creation that found the estimate at the cap counted the pairs: the line tells it.
            #[cfg(feature = "read-cost")]
            let cost_pairs = readcost::now();
            tell_pairs();
            #[cfg(feature = "read-cost")]
            readcost::add(readcost::RP_PAIRS, cost_pairs);
            #[cfg(feature = "steps")]
            stretch::end();
            stats::job_end();
            server.prewalk_end(i);
            // The flag of the walk is up before the reply that says WALKING can go out.
            if let Some(fs) = volume.as_ref() {
                publish_walk(server, fs, wake);
            }
            #[cfg(feature = "read-cost")]
            if cost_reply != 0 {
                readcost::add(readcost::REPLY, cost_reply);
            }
            #[cfg(feature = "read-cost")]
            let cost_notify = readcost::now();
            let ended = rt::time::ticks_to_ns(rt::time::now());
            PROGRESS.job(ended);
            state(i).store(DONE, Release);
            idle.last_job = ended;
            // The notification below ends a raise too.
            BOOST.end_of_unit(ticket, ready_ticket);
            LIVE_FAILED.store(false, Release);
            if STOPPING.load(Acquire) {
                STOP_JOBS.fetch_add(1, Release);
            }
            let _ = sys::notify(wake, 1);
            #[cfg(feature = "read-cost")]
            readcost::add(readcost::NOTIFY, cost_notify);
            if let Some(fs) = volume.as_mut() {
                count_space(fs, idle.truncated, &mut space_seen, ended);
            }
            #[cfg(feature = "read-cost")]
            let cost_after = readcost::now();
            // One step of a copy of a tail after each job: the jobs of other files wait for at
            // most one step, and a job that waits for the file itself is not left behind.
            if let Some(fs) = volume.as_mut()
                && !STOPPING.load(Acquire)
            {
                if vwalk.active {
                    walk_slice(server, fs, &mut vwalk, &mut idle);
                    end_raise(wake, |raise| raise.end_of_unit(ticket, ready_ticket));
                } else if server.work_owed(fs) {
                    #[cfg(feature = "read-cost")]
                    let cost_t = readcost::now();
                    let tail = tail_slice(server, fs);
                    if tail {
                        end_raise(wake, |raise| raise.end_of_unit(ticket, ready_ticket));
                    }
                    #[cfg(feature = "read-cost")]
                    readcost::add(readcost::AF_TAIL, cost_t);
                    if !tail {
                        #[cfg(feature = "read-cost")]
                        let cost_l = readcost::now();
                        let live = live_slice(server, fs, true);
                        if live {
                            end_raise(wake, |raise| raise.end_of_unit(ticket, ready_ticket));
                        }
                        #[cfg(feature = "read-cost")]
                        readcost::add(readcost::AF_LIVE, cost_l);
                        // Nothing ran and the pace of the walk does not hold it back: the next
                        // look is after a job that may change the volume.
                        if !live
                            && rt::time::ticks_to_ns(rt::time::now()) >= LIVE_NEXT.load(Acquire)
                        {
                            server.work_settled();
                        }
                    }
                }
            }
            #[cfg(feature = "read-cost")]
            {
                readcost::add(readcost::AFTER, cost_after);
                if cost_reply != 0 {
                    let times = own_thread.as_ref().and_then(|t| sys::thread_times(t).ok());
                    readcost::job_done(times);
                }
            }
        }
        // Jobs that wait for a lease run when it lapses: the worker wakes at the first expiry.
        // (Without the timer the heartbeat of the request thread wakes the worker for a job that
        // waits: a lapse is seen within a beat.)
        if let (Some(timer), Some(at)) = (&lease_timer, server.next_lease_expiry()) {
            let _ = sys::timer_set(timer, at.max(now_ns() + 1));
        }
        // A refused commit was the last one: nothing more runs here, and the main thread ends the process
        // once it has sent the replies.
        if mount_again(&volume) {
            REFUSED.store(true, Release);
            let _ = sys::notify(wake, 1);
            loop {
                let _ = sys::receive(&kicks);
            }
        }
        if STOPPING.load(Acquire) {
            put_away(server, &mut volume);
            UNMOUNTED.store(true, Release);
            let _ = sys::notify(wake, 1);
            // The main thread ends the process once it has sent the replies.
            loop {
                let _ = sys::receive(&kicks);
            }
        }
        // The volume is walked first, a step at a time: nothing that changes the tree goes before the
        // end of the walk (the jobs that do wait, and so do the copies of tails, the orphans and the
        // conversion).
        if vwalk.active
            && let Some(fs) = volume.as_mut()
        {
            walk_slice(server, fs, &mut vwalk, &mut idle);
            end_raise(wake, |raise| raise.end_of_idle_step(raised));
            continue;
        }
        // The queue is empty (or holds only jobs that wait for a copy): the copy of a tail goes on.
        if let Some(fs) = volume.as_mut()
            && tail_slice(server, fs)
        {
            end_raise(wake, |raise| raise.end_of_idle_step(raised));
            continue;
        }
        // A walk beside the changes goes on a step at a time while the queue is empty, after the
        // work that has to be done (the tails, the conversion and the orphans take their turns).
        if let Some(fs) = volume.as_mut()
            && !STOPPING.load(Acquire)
            && !server.conversion_pending()
            && live_slice(server, fs, false)
        {
            end_raise(wake, |raise| raise.end_of_idle_step(raised));
            continue;
        }
        // The queue is empty. The first job after READY makes the hidden directory of the orphans: the
        // commit takes a block, and the first allocation of a volume scans the allocator's window (a
        // traversal of every file's blocks), which READY must not wait for.
        if idle.orphans_pending
            && !STOPPING.load(Acquire)
            && let Some(fs) = volume.as_mut()
        {
            idle.orphans_pending = false;
            if server.make_orphans(fs).is_err() {
                rt::println!("datafs: the directory of the orphans could not be made");
            }
            tell_pairs();
            continue;
        }
        // The queue is empty. The conversion job of the mount work goes first, one entry a step: the
        // loop above serves every job that has come before the next step, so a request waits for at
        // most one entry (a lookup, a record, a move-out). The job is the worker's own work under its
        // budget; the walks wait until it has ended.
        if let Some(fs) = volume.as_mut()
            && server.conversion_pending()
            && !STOPPING.load(Acquire)
        {
            let mut begun = CONVERSION_BEGAN.load(Acquire);
            if begun == 0 {
                begun = rt::time::ticks_to_ns(rt::time::now()).max(1);
                CONVERSION_BEGAN.store(begun, Release);
                let d = &fs.device().device;
                CONVERSION_BASE[0].store(d.reads, Release);
                CONVERSION_BASE[1].store(d.writes, Release);
                CONVERSION_BASE[2].store(d.flushes, Release);
            }
            match server.convert_step(fs) {
                Ok(datafs::server::Step::More) => {}
                Ok(datafs::server::Step::Done { converted, moved }) => {
                    let ms =
                        rt::time::ticks_to_ns(rt::time::now()).saturating_sub(begun) / 1_000_000;
                    let d = &fs.device().device;
                    let (reads, writes, flushes) = (
                        d.reads - CONVERSION_BASE[0].load(Acquire),
                        d.writes - CONVERSION_BASE[1].load(Acquire),
                        d.flushes - CONVERSION_BASE[2].load(Acquire),
                    );
                    rt::println!(
                        "datafs: conversion ended after {ms} ms, {converted} entries got attributes, {moved} inline files moved out; the job read {reads} blocks, made {writes} writes and {flushes} flushes"
                    );
                }
                Ok(datafs::server::Step::Left {
                    converted,
                    moved,
                    left,
                    whole,
                }) => {
                    let why = match (whole, left) {
                        (true, 0) => "names were removed or renamed during it",
                        (true, _) => "entries failed",
                        (false, _) => "the volume is full, more entries may be left",
                    };
                    rt::println!(
                        "datafs: conversion ended with no mark, {why}: {left} entries failed, {converted} got attributes, {moved} inline files moved out; the next mount goes over the volume again"
                    );
                }
                Err(_) => {
                    rt::println!(
                        "datafs: the conversion of the volume failed: the next mount looks at the mark and goes on from there"
                    );
                    server.abandon_conversion(fs);
                }
            }
            // A lost disk fails every entry: the job ends now.
            if DISK_LOST.load(Acquire) {
                server.abandon_conversion(fs);
            }
            tell_pairs();
            continue;
        }
        // The queue is empty: the last change of the space is counted, now or at a timer.
        // The timer is one for all: what may need it sooner sets it below, and each pass sets it again.
        if let Some(fs) = volume.as_mut() {
            let now = rt::time::ticks_to_ns(rt::time::now());
            if let Some(at) = count_space(fs, idle.truncated, &mut space_seen, now)
                && let Some(timer) = &timer
            {
                let _ = sys::timer_set(timer, at);
            }
        }
        // The counters of the disk (the probe of the reads of a block): said once the queue has been
        // quiet for `REPORT_QUIET_NS` after a change.
        #[cfg(feature = "count")]
        if let Some(fs) = volume.as_mut() {
            let cache = fs.cache_stats();
            let device = &fs.device().device;
            let seen = (
                device.reads,
                device.writes,
                device.flushes,
                u64::from(cache.meta_hits) + u64::from(cache.data_hits),
                jobs,
            );
            if seen != said {
                let now = rt::time::ticks_to_ns(rt::time::now());
                if now.saturating_sub(idle.last_job) >= REPORT_QUIET_NS {
                    said = seen;
                    let cpu = own_thread
                        .as_ref()
                        .and_then(|t| sys::thread_times(t).ok())
                        .map_or(0, |(ran, _)| rt::time::ticks_to_ns(ran));
                    rt::println!(
                        "datafs: disk reads {} writes {} flushes {} cache meta {}/{} data {}/{} calls {} jobs {} cpu-ns {} preads {}",
                        seen.0,
                        seen.1,
                        seen.2,
                        cache.meta_hits,
                        cache.meta_loads,
                        cache.data_hits,
                        cache.data_loads,
                        cache.calls,
                        jobs,
                        cpu,
                        preads
                    );
                } else if let Some(timer) = &timer {
                    let _ = sys::timer_set(timer, idle.last_job + REPORT_QUIET_NS);
                }
            }
            #[cfg(feature = "steps")]
            if now_quiet(idle.last_job) {
                parts::report();
                window::report();
            }
        }
        // The queue is empty. A walk (the first after the mount, or the refresh) starts after the
        // queue has been quiet for `QUIET_NS` from the end of the last job: the requests of a boot
        // come in bursts, and a walk beside them would only slow them. A job that comes during a
        // try stops it at the next read and is served; the next try waits for a quiet time again,
        // and after `datafs::idle::MAX_YIELDS` stopped tries a try runs to its end. A job that
        // needs the window itself walks inside its request.
        if let Some(fs) = volume.as_mut() {
            let first = idle.first_pending;
            if first || refresh_wanted(fs, &idle) {
                let now = rt::time::ticks_to_ns(rt::time::now());
                // No quiet time for the line of a window that is already full (a directory made
                // at mount filled it): there is no walk to wait for.
                let wait =
                    if first && (timer.is_none() || fs.window_state().2 as u64 == fs.blocks()) {
                        0
                    } else {
                        datafs::idle::quiet_wait(now, idle.last_job)
                    };
                if wait == 0 {
                    idle_walk(fs, &mut idle, first);
                    continue;
                }
                if let Some(timer) = &timer {
                    let _ = sys::timer_set(timer, now + wait);
                }
            }
        }
        stats::sleeping();
        let _ = sys::receive(&kicks);
        stats::woke();
    }
}

/// How long the queue is quiet before the counters of the disk are said (`count`).
#[cfg(feature = "count")]
const REPORT_QUIET_NS: u64 = 100_000_000;

/// Whether the queue has been quiet for `REPORT_QUIET_NS` since the end of the last job.
#[cfg(feature = "steps")]
fn now_quiet(last_job: u64) -> bool {
    rt::time::ticks_to_ns(rt::time::now()).saturating_sub(last_job) >= REPORT_QUIET_NS
}

/// The kind of stretch a step of the copy of a tail has in the steps build (no method of the
/// protocol has this number).
#[cfg(feature = "steps")]
const TAIL_STEP_KIND: u16 = u16::MAX;

/// One step of the copy of a tail (`Server::tail_step`): whether one ran. The steps build measures
/// it as a stretch of its own and says the longest so far, `datafs: tail step longest N us`.
static LIVE_NEXT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static LIVE_STEPS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static LIVE_FAILED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The flag the request thread reads for the clients that wait for the end of a walk: up while a
/// walk is on or owed, and cleared first, then the request thread woken, when it is over.
fn publish_walk(server: &Server, fs: &Volume, wake: &Handle<Channel>) {
    if server.walk_pending(fs) {
        datafs::walkwait::walk_owed(&WALK_PENDING);
    } else if datafs::walkwait::walk_over(&WALK_PENDING) {
        let _ = sys::notify(wake, 1);
    }
}

/// A unit of work is made: the raise of the worker (`BOOST`) that `end` answers for ends here.
fn end_raise(wake: &Handle<Channel>, end: impl FnOnce(&datafs::watch::Raise) -> bool) {
    if !cfg!(feature = "break-datafs-raise-kept") && end(&BOOST) {
        let _ = sys::notify(wake, 1);
    }
}

/// One step of the walk of the volume beside the changes (#632), at most `VOLUME_WALK_STEP_READS`
/// reads, between the jobs. The walk begins early: when the window falls below a quarter of the
/// volume and a walk could give back a good part of the rest. Whether a step ran.
fn live_slice(server: &mut Server, fs: &mut Volume, paced: bool) -> bool {
    // A walk a client waits for begins when no tail copy is in the way.
    server.owed_walk(fs);
    live_slice_step(server, fs, paced)
}

fn live_slice_step(server: &mut Server, fs: &mut Volume, paced: bool) -> bool {
    use datafs::fs::WalkStep;
    if server.walking() || server.conversion_pending() {
        return false;
    }
    // Between jobs that follow each other a step runs after at most a fifth of the time: the next
    // waits four times as long as the last lasted, so the jobs wait for one step at a time and the
    // walk takes a fifth of the worker. A step in a quiet moment has no such wait.
    let now = rt::time::ticks_to_ns(rt::time::now());
    if paced && now < LIVE_NEXT.load(Acquire) {
        return false;
    }
    if !fs.walk_is_live() {
        // A walk that failed is tried again after the next job.
        if LIVE_FAILED.load(Acquire) {
            return false;
        }
        server.maybe_begin_live_walk(fs);
        if !fs.walk_is_live() {
            return false;
        }
    }
    if LIVE_STEPS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) == 0 {
        let (why, gain, free, short) = server.begin_note;
        rt::println!(
            "datafs: a walk beside the changes began ({why}): gain {gain}, {free} free in the window, shortfall {short}"
        );
    }
    let began = now;
    let step = server.live_step(fs, datafs::reads::VOLUME_WALK_STEP_READS);
    let ended = rt::time::ticks_to_ns(rt::time::now());
    LIVE_NEXT.store(ended + 4 * ended.saturating_sub(began), Release);
    match step {
        WalkStep::More => {}
        WalkStep::Done => {
            let used = fs.blocks().saturating_sub(fs.window_free());
            rt::println!(
                "datafs: a walk beside the changes ended after {} steps, {used} blocks used, restarts (renames, directories, passes) {:?}, gain {} freed {} window {:?}",
                LIVE_STEPS.swap(0, core::sync::atomic::Ordering::Relaxed),
                fs.walk_restarts(),
                fs.walk_gain(),
                fs.freed_estimate(),
                fs.window_state()
            );
        }
        WalkStep::Failed(_) => {
            LIVE_FAILED.store(true, Release);
            rt::println!("datafs: a walk beside the changes failed: the window stays as it was");
        }
    }
    true
}

fn tail_slice(server: &mut Server, fs: &mut Volume) -> bool {
    // The copy of a tail takes blocks: it waits for the end of the walk of the volume.
    if server.walking() {
        return false;
    }
    #[cfg(feature = "steps")]
    let began = rt::time::now();
    #[cfg(feature = "steps")]
    let reads_before = fs.device().device.reads;
    #[cfg(feature = "steps")]
    stretch::begin(TAIL_STEP_KIND);
    let ran = server.tail_step(fs);
    #[cfg(feature = "steps")]
    {
        stretch::end();
        static LONGEST: [core::sync::atomic::AtomicU64; 2] =
            [const { core::sync::atomic::AtomicU64::new(0) }; 2];
        let us = rt::time::ticks_to_ns(rt::time::now().saturating_sub(began)) / 1000;
        let reads = fs.device().device.reads.saturating_sub(reads_before);
        if ran && (us > LONGEST[0].load(Relaxed) || reads > LONGEST[1].load(Relaxed)) {
            LONGEST[0].fetch_max(us, Relaxed);
            LONGEST[1].fetch_max(reads, Relaxed);
            rt::println!("datafs: tail step longest {us} us ({reads} disk reads)");
        }
    }
    ran
}

/// A step of a job in the steps build, in microseconds and device reads (the probe of the steps of
/// the loop reads the lines): the longest of each method so far, said when a step takes longer than
/// the last of its method or reads more (the gate of the reads of a step, `datafs::reads`). A step
/// that walks a path is told apart, `datafs: walk step <method> longest <us> us (<reads> disk
/// reads)`, from the step that carries the job out (`last`), `datafs: job <method> longest <us> us
/// (<reads> disk reads)`. The most reads a whole job of the method made over its steps is `datafs:
/// job <method> most <reads> disk reads in <steps> steps`, said when it grows (told only, no gate).
/// The time is the worker's whole step, disk waits included, from the pick-up to the reply or to the
/// end of the walk's step.
#[cfg(feature = "steps")]
fn job_step(request: &[u8], job: usize, began: u64, reads: u64, last: bool) {
    static LONGEST: [[[core::sync::atomic::AtomicU64; 2]; 64]; 2] =
        [const { [const { [const { core::sync::atomic::AtomicU64::new(0) }; 2] }; 64] }; 2];
    static MOST: [core::sync::atomic::AtomicU64; 64] =
        [const { core::sync::atomic::AtomicU64::new(0) }; 64];
    static TOTAL: [[core::sync::atomic::AtomicU64; 2]; JOBS] =
        [const { [const { core::sync::atomic::AtomicU64::new(0) }; 2] }; JOBS];
    let Some(number) = request.get(..2).map(|b| u16::from_le_bytes([b[0], b[1]])) else {
        return;
    };
    let Some(method) = proto_data::Method::from_number(number) else {
        return;
    };
    let total = &TOTAL[job % JOBS];
    total[0].fetch_add(reads, Relaxed);
    total[1].fetch_add(1, Relaxed);
    let us = rt::time::ticks_to_ns(rt::time::now().saturating_sub(began)) / 1000;
    let slot = usize::from(number) % 64;
    let longest = &LONGEST[usize::from(last)][slot];
    let (time, most) = (&longest[0], &longest[1]);
    if us > time.load(Relaxed) || reads > most.load(Relaxed) {
        time.fetch_max(us, Relaxed);
        most.fetch_max(reads, Relaxed);
        if last {
            rt::println!("datafs: job {method:?} longest {us} us ({reads} disk reads)");
        } else {
            rt::println!("datafs: walk step {method:?} longest {us} us ({reads} disk reads)");
        }
    }
    if last {
        let (all, steps) = (total[0].swap(0, Relaxed), total[1].swap(0, Relaxed));
        if all > MOST[slot].load(Relaxed) {
            MOST[slot].store(all, Relaxed);
            rt::println!("datafs: job {method:?} most {all} disk reads in {steps} steps");
        }
    }
}

/// The line of the count of pairs and directories, when the server made one since the last line:
/// `datafs: pairs N of 2048, directories M of 1024`.
fn tell_pairs() {
    // SAFETY: the server is the worker's alone.
    let server: &mut Server = unsafe { &mut *SERVER.get() };
    if let Some((tracked, counted)) = server.take_dirs_mismatch() {
        rt::println!(
            "datafs: the recount found {counted} directories where the service had followed {tracked}"
        );
    }
    if let Some((pairs, dirs)) = server.take_pairs_report() {
        rt::println!(
            "datafs: pairs {pairs} of {}, directories {dirs} of {}",
            datafs::server::PAIRS_MAX,
            datafs::server::DIRS_MAX
        );
    }
}

/// What the worker keeps for its idle walks.
struct Idle {
    /// The first walk after the mount has not been made yet.
    first_pending: bool,
    /// The hidden directory of the orphans is still to be made (the first job after READY).
    orphans_pending: bool,
    /// The instant the last job ended, in nanoseconds.
    last_job: u64,
    /// A refresh walk failed: no more of them in this instance (the disk is not answering well).
    refresh_failed: bool,
    /// The walks a queued job has stopped since the last walk that ended.
    tries: u32,
    /// The window was full when the mount work ended (a directory made at mount filled it).
    filled_at_mount: bool,
    /// The window is the record of a clean stop that kept the longest runs only: a walk in the quiet
    /// makes it whole.
    truncated: bool,
}

/// Whether a walk in the idle would help: the blocks that removals, truncations and replacing
/// renames gave back since the last walk are over a sixteenth of the volume (the free count of STATFS
/// is low by that much), or the window holds less than the volume (the allocator wrapped in the
/// middle of a request) and the free count is low.
fn refresh_wanted(fs: &Volume, idle: &Idle) -> bool {
    if idle.refresh_failed || STOPPING.load(Acquire) {
        return false;
    }
    idle.truncated
        || datafs::idle::refresh_wanted(fs.blocks(), fs.freed_estimate(), fs.window_short())
}

/// The walk of the volume in steps (`Fs::walk_begin`, `Fs::walk_step`) that starts when the service
/// does: the totals for its line.
struct VolumeWalk {
    active: bool,
    reads: u64,
    steps: u32,
    began: u64,
    /// The budget's counters and the wait for the disk when the walk began (the steps build).
    #[cfg(feature = "steps")]
    ran: (u64, u64),
    #[cfg(feature = "steps")]
    waited: u64,
}

impl VolumeWalk {
    const fn new() -> Self {
        VolumeWalk {
            active: false,
            reads: 0,
            steps: 0,
            began: 0,
            #[cfg(feature = "steps")]
            ran: (0, 0),
            #[cfg(feature = "steps")]
            waited: 0,
        }
    }

    fn begin(&mut self) {
        self.active = true;
        self.began = rt::time::ticks_to_ns(rt::time::now());
        #[cfg(feature = "steps")]
        {
            self.ran = work_ran();
            self.waited = WAITED.load(Relaxed);
        }
    }
}

/// `probe-slow-change`: a MKDIR or a RENAME (the layer service makes a directory aside and renames
/// it) of a name with `lend-slow` in it takes 300 ms of the worker's own time first, so that a change of an ordinary program stays at this service while the probe of the
/// lends makes a higher program wait behind it. A gap of a millisecond or more between two looks at
/// the clock is time the thread did not run and is not counted.
#[cfg(feature = "probe-slow-change")]
fn slow_change(request: &[u8]) {
    let change = request.get(..2).is_some_and(|b| {
        let number = u16::from_le_bytes([b[0], b[1]]);
        number == proto_data::Method::Mkdir.number()
            || number == proto_data::Method::MkdirNumbered.number()
            || number == proto_data::Method::Rename.number()
    });
    if !change || !request.windows(9).any(|w| w == b"lend-slow") {
        return;
    }
    let now = || rt::time::ticks_to_ns(rt::time::now());
    let (mut spent, mut last) = (0, now());
    while spent < 300_000_000 {
        let at = now();
        if at - last < 1_000_000 {
            spent += at - last;
        }
        last = at;
    }
}

/// 15 ms of waiting on a timer of its own (`probe-slow-walk`).
#[cfg(feature = "probe-slow-walk")]
fn slow_walk_pause() {
    let until = rt::time::ticks_to_ns(rt::time::now()) + 15_000_000;
    // At the ceiling as the disk's timer is (`connect_disk`); the wait channel lends nothing, so
    // the walk runs at the level the worker is lent.
    let at = levels::DATAFS_WORKER.ceiling;
    let Ok(channel) = sys::channel_create_wait(at) else {
        return;
    };
    let Ok(timer) = sys::timer_create(&channel, at) else {
        return;
    };
    if sys::timer_set(&timer, until).is_err() {
        return;
    }
    while rt::time::ticks_to_ns(rt::time::now()) < until {
        if sys::receive(&channel).is_err() {
            break;
        }
    }
}

/// One step of the walk of the volume, reading at most `datafs::reads::VOLUME_WALK_STEP_READS`
/// blocks; the line of the first walk when it ends. A walk that fails leaves the window empty and the
/// walk of the idle time (`idle_walk`) makes the first walk as it did before.
fn walk_slice(server: &mut Server, fs: &mut Volume, w: &mut VolumeWalk, idle: &mut Idle) {
    use datafs::fs::WalkStep;
    #[cfg(feature = "steps")]
    let began = rt::time::now();
    let reads_before = fs.device().device.reads;
    let step = fs.walk_step(datafs::reads::VOLUME_WALK_STEP_READS);
    #[cfg(feature = "probe-slow-walk")]
    slow_walk_pause();
    let reads = fs.device().device.reads.saturating_sub(reads_before);
    w.reads += reads;
    w.steps += 1;
    #[cfg(feature = "steps")]
    {
        static LONGEST: [core::sync::atomic::AtomicU64; 2] =
            [const { core::sync::atomic::AtomicU64::new(0) }; 2];
        let us = rt::time::ticks_to_ns(rt::time::now().saturating_sub(began)) / 1000;
        if us > LONGEST[0].load(Relaxed) || reads > LONGEST[1].load(Relaxed) {
            LONGEST[0].fetch_max(us, Relaxed);
            LONGEST[1].fetch_max(reads, Relaxed);
            rt::println!("datafs: job Walk longest {us} us ({reads} disk reads)");
        }
    }
    let ms = rt::time::ticks_to_ns(rt::time::now()).saturating_sub(w.began) / 1_000_000;
    match step {
        WalkStep::More => {}
        WalkStep::Done => {
            w.active = false;
            server.set_walking(false);
            let used = fs.blocks().saturating_sub(fs.window_free());
            rt::println!("datafs: the first walk was made in {} steps", w.steps);
            #[cfg(feature = "steps")]
            {
                // What the walk did besides wait for the disk, and the CPU the worker took in it
                // against the time it lasted (the lines of the probe of the volume, as for a walk
                // at once).
                let wall = ms * 1000;
                let wait =
                    rt::time::ticks_to_ns(WAITED.load(Relaxed).saturating_sub(w.waited)) / 1000;
                rt::println!(
                    "datafs: walk own work {} us of {wall} us, {wait} us in disk reads",
                    wall.saturating_sub(wait)
                );
                if WORK_BUDGET.load(Acquire) != 0 {
                    let (after, overruns_after) = work_ran();
                    let cpu = rt::time::ticks_to_ns(after.saturating_sub(w.ran.0)) / 1000;
                    rt::println!(
                        "datafs: walk cpu {cpu} us of {wall} us, {} overruns",
                        overruns_after.saturating_sub(w.ran.1)
                    );
                }
            }
            rt::println!(
                "datafs: first walk {used} blocks used, {} reads, {ms} ms",
                w.reads
            );
        }
        WalkStep::Failed(_) => {
            w.active = false;
            server.set_walking(false);
            idle.first_pending = true;
            rt::println!(
                "datafs: the walk of the volume in steps failed after {} reads, {ms} ms",
                w.reads
            );
        }
    }
}

/// How a walk ended.
enum Walked {
    Done {
        reads: u64,
        ms: u64,
    },
    /// A queued job (or the stop) ended it at a read: the window is as it was (empty only when the
    /// walk had written), and the walk is tried again later.
    Yielded {
        reads: u64,
    },
    Failed {
        reads: u64,
        ms: u64,
    },
}

/// The walk of a volume while no request waits: fills the allocator's window from the tree, so that
/// every request after it finds the free count and the free blocks with no walk of its own. It only
/// reads. The worker marks it (`WALKING`), the disk calls it makes stamp the progress the request
/// thread looks at, and a stop notice ends it at its next read, as a queued job does when `may_yield`.
fn walk(fs: &mut Volume, may_yield: bool) -> Walked {
    let reads_before = fs.device().device.reads;
    let started = rt::time::ticks_to_ns(rt::time::now());
    YIELDED.store(false, Release);
    YIELD_OK.store(may_yield, Release);
    WALKING.store(true, Release);
    #[cfg(feature = "steps")]
    let ran = work_ran();
    #[cfg(feature = "steps")]
    let waited = WAITED.load(Relaxed);
    let ok = fs.walk().is_ok();
    #[cfg(feature = "steps")]
    {
        // What the walk did besides wait for the disk: the share of its own work, on any number of
        // CPUs (the budget tells the CPU only where there is one). It is the time of the walk less the
        // time in the reads, so it counts what other threads took from the worker as its own.
        let wall = rt::time::ticks_to_ns(rt::time::now()).saturating_sub(started) / 1000;
        let wait = rt::time::ticks_to_ns(WAITED.load(Relaxed).saturating_sub(waited)) / 1000;
        rt::println!(
            "datafs: walk own work {} us of {wall} us, {wait} us in disk reads",
            wall.saturating_sub(wait)
        );
    }
    #[cfg(feature = "steps")]
    if WORK_BUDGET.load(Acquire) != 0 {
        // The CPU the worker took in the walk against the time it lasted: the share a walk takes
        // from the programs below 30 under the budget (at most 30 % at level 30). The budget counts
        // only the time at its own level: the time a thread spends lowered after an overrun is not in
        // `ran`, so the overruns of the walk are told beside it, and a share is true only when there
        // are few of them (the probe allows four for each period of the budget).
        let (after, overruns_after) = work_ran();
        let cpu = rt::time::ticks_to_ns(after.saturating_sub(ran.0)) / 1000;
        let wall = rt::time::ticks_to_ns(rt::time::now()).saturating_sub(started) / 1000;
        rt::println!(
            "datafs: walk cpu {cpu} us of {wall} us, {} overruns",
            overruns_after.saturating_sub(ran.1)
        );
    }
    WALKING.store(false, Release);
    YIELD_OK.store(false, Release);
    let ms = rt::time::ticks_to_ns(rt::time::now()).saturating_sub(started) / 1_000_000;
    let reads = fs.device().device.reads - reads_before;
    if ok {
        Walked::Done { reads, ms }
    } else if YIELDED.swap(false, Release) || STOPPING.load(Acquire) {
        Walked::Yielded { reads }
    } else {
        Walked::Failed { reads, ms }
    }
}

/// One idle walk, the first after the mount (`first`) or a refresh, with its line.
fn idle_walk(fs: &mut Volume, idle: &mut Idle, first: bool) {
    let blocks = fs.blocks();
    let used = |fs: &Volume| blocks.saturating_sub(fs.window_free());
    if first && u64::from(fs.window_state().2) == blocks {
        // The mount work or a request filled the window whole before this point.
        idle.first_pending = false;
        let who = if idle.filled_at_mount {
            "made at mount"
        } else {
            "made by a request"
        };
        rt::println!("datafs: first walk {who}, {} blocks used", used(fs));
        return;
    }
    let freed = fs.freed_estimate();
    match walk(fs, datafs::idle::walk_may_yield(first, idle.tries)) {
        Walked::Done { reads, ms } => {
            let tries = idle.tries;
            idle.tries = 0;
            if !first {
                idle.truncated = false;
            }
            let by = AbortedTries(tries);
            if first {
                idle.first_pending = false;
                rt::println!(
                    "datafs: first walk {} blocks used, {reads} reads, {ms} ms{by}",
                    used(fs)
                );
            } else {
                rt::println!(
                    "datafs: refresh walk {} blocks used, about {freed} given back, {reads} reads, {ms} ms{by}",
                    used(fs)
                );
                // The pairs and the directories are counted with the refresh: the estimate the
                // creations keep between counts starts again from the exact count.
                // SAFETY: the server is the worker's alone.
                let server: &mut Server = unsafe { &mut *SERVER.get() };
                let _ = server.recount(fs);
                tell_pairs();
            }
        }
        Walked::Yielded { reads } => {
            idle.tries += 1;
            rt::println!(
                "datafs: walk stopped for a request after {reads} reads, try {}",
                idle.tries
            );
        }
        Walked::Failed { reads, ms } => {
            if first {
                idle.first_pending = false;
                rt::println!("datafs: first walk failed after {reads} reads, {ms} ms");
            } else {
                idle.refresh_failed = true;
                rt::println!("datafs: refresh walk failed after {reads} reads, {ms} ms");
            }
        }
    }
}

/// The tail of a walk line that says how many tries a request stopped (nothing for none).
struct AbortedTries(u32);

impl core::fmt::Display for AbortedTries {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            0 => Ok(()),
            n => write!(f, ", after {n} tries a request stopped"),
        }
    }
}

/// Whether the service has to end after a refused commit, so that a new instance mounts the volume again.
fn mount_again(volume: &Option<Volume>) -> bool {
    volume.as_ref().is_some_and(|fs| fs.commit_failed())
        && !STOPPING.load(Acquire)
        && !DISK_LOST.load(Acquire)
}

/// The drain step for the jobs queued now, after the time since the stop notice.
fn stop_decision() -> Drain {
    let queued = (0..JOBS).filter(|&i| waiting_job(i)).count();
    // 0 is a stop time not stored yet: no time has passed.
    let at = STOP_AT.load(Acquire);
    let since = if at == 0 {
        0
    } else {
        rt::time::now().saturating_sub(at)
    };
    datafs::stop::drain(queued, rt::time::ticks_to_ns(since))
}

/// The next flush of the disk fails (`probe-restart`).
#[cfg(feature = "probe-restart")]
static REFUSE_FLUSH: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The parts of large writes the service still takes before it ends (`probe-restart`), 0 for no
/// end.
#[cfg(feature = "probe-restart")]
static PARTS_TO_LIVE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The next CLOSE is answered NO_SPACE (`probe-restart`).
#[cfg(feature = "probe-restart")]
static FULL_AT_CLOSE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The flush of the next CLOSE fails (`probe-restart`).
#[cfg(feature = "probe-restart")]
static REFUSE_AT_CLOSE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The first change of the mount has told its reads (`probe-restart`).
#[cfg(feature = "probe-restart")]
static FIRST_CHANGE_TOLD: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// The stop: closes what is still open, unmounts the volume and makes its writes durable.
fn put_away(server: &mut Server, volume: &mut Option<Volume>) {
    let Some(fs) = volume.as_mut() else { return };
    #[cfg(feature = "probe-disk-crash-stop")]
    {
        fs.device().device.stop_crash = true;
    }
    put_volume(server, fs);
}

/// `put_away` of a volume.
fn put_volume(server: &mut Server, fs: &mut Volume) {
    // Past the time of the drain a file whose copy is not done stays as it was synced, so that the volume is
    // unmounted clean before init's last word.
    let failed = server.close_all(fs, || {
        let since = rt::time::now().saturating_sub(STOP_AT.load(Acquire));
        !STOPPING.load(Acquire) || rt::time::ticks_to_ns(since) < datafs::stop::DRAIN_NS
    });
    if failed > 0 {
        rt::println!("datafs: {failed} files did not close or were not written out in time");
    }
    // A walk beside the changes ends with no window made: the window in use is the allocator's own
    // and goes in the record of the root, marked clean: the next mount does not walk.
    fs.walk_cancel();
    match fs.save_window() {
        Ok(true) => rt::println!("datafs: the window is saved"),
        Ok(false) => rt::println!("datafs: no window to save"),
        Err(_) => rt::println!("datafs: the window could not be saved"),
    }
    if fs.unmount().is_err() {
        rt::println!("datafs: unmount failed");
    }
    if fs.device().flush().is_err() {
        rt::println!("datafs: flush failed");
    }
}

/// The crash build tells how many sectors a request wrote, on a STATFS: the host asks the probe's
/// last call for it to choose its crash points.
#[cfg(feature = "crash")]
fn report(request: &[u8]) {
    use proto_data::Method;
    if request.get(..2) == Some(&Method::Statfs.number().to_le_bytes()[..]) {
        rt::println!("datafs: written {}", WRITTEN.load(Acquire));
    }
}

/// The monotonic clock in nanoseconds, for the leases.
fn now_ns() -> u64 {
    rt::time::ticks_to_ns(rt::time::now())
}

/// The full parts of a call from which on its line is told though its lease held.
#[cfg(any(feature = "steps", feature = "probe-lapse"))]
const CALL_TOLD_PARTS: u32 = 500;

/// Whether the job is a request of a program that has ended, which the worker does not run.
fn dropped_request(i: usize, kind: u8) -> bool {
    kind == REQUEST && ended_flag(i).load(Acquire) && !cfg!(feature = "break-datafs-ended-runs")
}

/// Whether the request is one a read of a file waits with: the question for the file's generation
/// or the read itself.
#[cfg(feature = "probe-lapse")]
fn is_read(request: &[u8]) -> bool {
    use proto_data::Method;
    let number = request.get(..2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    [Method::Generation, Method::Pread, Method::PreadInto]
        .iter()
        .any(|m| number == Some(m.number()))
}

/// The job to run next. With a volume the server chooses (`Server::pick`): the leases that lapsed end
/// first, and the oldest job that no lease holds back goes, with the parts of a lease holder at the
/// place of the oldest job that waits for its file, in turns with the other jobs; a stop ends every lease so that every job runs.
/// With no volume the oldest job goes (every one answers NOT_READY).
fn next_job(server: &mut Server, volume: &mut Option<Volume>) -> Option<usize> {
    let Some(fs) = volume.as_mut() else {
        return oldest();
    };
    #[cfg(feature = "read-cost")]
    let cost_g = readcost::now();
    server.set_mono(now_ns());
    if server.lease_count() > 0 {
        server.set_stalled(loop_stalled());
    }
    if STOPPING.load(Acquire) {
        server.leases_end_all(fs);
    } else if server.selection_trivial() {
        // No lease, tail or walk of chains can hold a job back, so none is parked and the choice
        // is the oldest by its ticket: the tables of the queue are not built.
        let lone = oldest_unparking();
        let Some(i) = lone else {
            #[cfg(feature = "read-cost")]
            readcost::add(readcost::NJ_GATHER, cost_g);
            return None;
        };
        #[cfg(feature = "probe-lapse")]
        {
            // SAFETY: the job is QUEUED: the main thread does not touch it until it is DONE.
            let queued = unsafe { (*job(i)).queued_at.load(Acquire) };
            server.lapse_waiter_ran(queued, now_ns());
        }
        #[cfg(feature = "read-cost")]
        readcost::add(readcost::NJ_GATHER, cost_g);
        return Some(i);
    }
    let mut seen = [datafs::server::Candidate {
        id: 0,
        ticket: 0,
        owner: 0,
        queued_at: 0,
        request: &[],
    }; datafs::server::CANDIDATES_MAX];
    let mut n = 0;
    for i in 0..JOBS {
        if waiting_job(i) && n < seen.len() {
            // SAFETY: a QUEUED job's request and ticket are set before the state is released, and
            // the main thread does not touch it until it is DONE.
            let job = unsafe { &*job(i) };
            seen[n] = datafs::server::Candidate {
                id: i,
                ticket: job.ticket.load(Acquire),
                owner: job.owner,
                queued_at: job.queued_at.load(Acquire),
                request: if job.kind == GONE {
                    datafs::server::GONE_REQUEST
                } else if dropped_request(i, job.kind) {
                    // No lease and no walk holds it back: it runs nothing.
                    &[]
                } else {
                    &job.request[..job.request_len]
                },
            };
            n += 1;
        }
    }
    #[cfg(feature = "read-cost")]
    readcost::add(readcost::NJ_GATHER, cost_g);
    // The leases whose time is over end first, except those whose next part is queued.
    if !STOPPING.load(Acquire) {
        #[cfg(feature = "read-cost")]
        let cost_s = readcost::now();
        server.leases_sweep(fs, &seen[..n]);
        #[cfg(feature = "read-cost")]
        readcost::add(readcost::NJ_SWEEP, cost_s);
        // The jobs that would flush a file with the tail of a rewrite wait for its copy, which the
        // loop runs in steps (`Server::tail_step`).
        #[cfg(feature = "read-cost")]
        let cost_t = readcost::now();
        server.tails_start(fs, &seen[..n]);
        #[cfg(feature = "read-cost")]
        readcost::add(readcost::NJ_TAILS, cost_t);
    } else {
        server.grows_abort(fs);
    }
    #[cfg(feature = "read-cost")]
    let cost_p = readcost::now();
    let choice = if STOPPING.load(Acquire) {
        server.stop_pick(fs, &seen[..n], || stop_decision() == Drain::Run)
    } else {
        server.pick(&seen[..n])
    };
    #[cfg(feature = "read-cost")]
    readcost::add(readcost::NJ_PICK, cost_p);
    #[cfg(feature = "read-cost")]
    let cost_m = readcost::now();
    // The jobs that wait for a lease are marked, so that the request thread and the heartbeat see them.
    for (k, c) in seen[..n].iter().enumerate() {
        let wanted = if choice.parked & (1 << k) != 0 {
            PARKED
        } else {
            QUEUED
        };
        let at = state(c.id);
        let now = at.load(Acquire);
        if (now == QUEUED || now == PARKED) && now != wanted {
            at.store(wanted, Release);
        }
    }
    // The instant a job that waited for a lapse is chosen, for the probe of the lease.
    #[cfg(feature = "probe-lapse")]
    if let Some(i) = choice.run {
        // SAFETY: the job is QUEUED: the main thread does not touch it until it is DONE.
        let queued = unsafe { (*job(i)).queued_at.load(Acquire) };
        server.lapse_waiter_ran(queued, now_ns());
    }
    #[cfg(feature = "read-cost")]
    readcost::add(readcost::NJ_MARK, cost_m);
    choice.run
}

/// The waiting job with the least ticket, None for an empty queue; a parked job is queued again
/// (nothing holds it back any more).
fn oldest_unparking() -> Option<usize> {
    let mut best: Option<(u64, usize)> = None;
    for i in 0..JOBS {
        if waiting_job(i) {
            let at = state(i);
            if at.load(Acquire) == PARKED {
                at.store(QUEUED, Release);
            }
            // SAFETY: a QUEUED job's ticket is set before the state is released.
            let ticket = unsafe { (*job(i)).ticket.load(Acquire) };
            if best.is_none_or(|(t, _)| ticket < t) {
                best = Some((ticket, i));
            }
        }
    }
    best.map(|(_, i)| i)
}

/// The oldest QUEUED job.
fn oldest() -> Option<usize> {
    let mut best: Option<(u64, usize)> = None;
    for i in 0..JOBS {
        if waiting_job(i) {
            // SAFETY: a QUEUED job's ticket is set before the state is released.
            let ticket = unsafe { (*job(i)).ticket.load(Acquire) };
            if best.is_none_or(|(t, _)| ticket < t) {
                best = Some((ticket, i));
            }
        }
    }
    best.map(|(_, i)| i)
}

/// WINDOW: `offered` is the memory object the session sent. It is the session's window when it is a
/// memory object of exactly `WINDOW_BYTES` that maps read-write; the window it replaces closes.
/// A label that has no session gets one, except a label with OWN (`Server::set_window`).
fn window_job(
    server: &mut Server,
    windows: &mut Windows,
    process: &Handle<Process>,
    owner: u64,
    request: &[u8],
    offered: Option<Handle<Memory>>,
) -> [u8; proto_wire::HEADER_LEN] {
    use proto_data as p;
    let status = |code: u32| proto_wire::reply(Status::Unknown(code));
    let mut reader = proto_wire::Reader::new(request);
    let header = match proto_wire::Header::read(&mut reader) {
        Ok(header) => header,
        Err(e) => return proto_wire::reply(e),
    };
    if header.version != p::VERSION {
        return proto_wire::reply(Status::BadVersion);
    }
    if reader.left() != 0 {
        return proto_wire::reply(Status::BadSize);
    }
    let Some(memory) = offered else {
        return proto_wire::reply(Status::BadSize);
    };
    if !window::acceptable(process, &memory) {
        return status(p::INVALID);
    }
    // The session is made if the service has not seen it, and has a window from here on.
    match server.set_window(owner, true) {
        Ok(()) if windows.put(owner, memory) => proto_wire::reply(Status::Ok),
        Ok(()) => {
            let _ = server.set_window(owner, false);
            status(p::TABLE_FULL)
        }
        Err(Status::Unknown(code)) => status(code),
        Err(_) => status(p::INVALID),
    }
}

/// A part that names a cell of the session's window: the cell is mapped for this job alone, read
/// only for a part that writes the file and read-write for one that reads it, the server does the
/// part on its bytes, and the cell is unmapped. `(method, cell, count)` are the fields of the part.
fn cell_job(
    (server, fs): (&mut Server, &mut Volume),
    windows: &Windows,
    process: &Handle<Process>,
    owner: u64,
    request: &[u8],
    (method, cell, count): (proto_data::Method, u32, usize),
) -> proto_wire::Writer {
    use datafs::server::Cell;
    use proto_data::Method;
    let writing = matches!(method, Method::WriteFrom | Method::PwriteFrom);
    let failed = |code: u32| {
        let mut w = proto_wire::Writer::new();
        let _ = w.u32(code);
        w
    };
    if count == 0 {
        // Nothing to map: a part of no bytes.
        let none = if writing {
            Cell::Source(&[])
        } else {
            Cell::Sink(&mut [])
        };
        return server.handle_with(fs, owner, 0, request, none);
    }
    #[cfg(feature = "read-cost")]
    let cost_get = readcost::now();
    let Some(window) = windows.get(owner) else {
        return failed(proto_data::IO);
    };
    #[cfg(feature = "read-cost")]
    readcost::add(readcost::GET, cost_get);
    #[cfg(feature = "read-cost")]
    let cost_map = readcost::now();
    let Ok(mapped) = window::map(process, window, cell, count, !writing) else {
        return failed(proto_data::IO);
    };
    #[cfg(feature = "read-cost")]
    readcost::add(readcost::MAP, cost_map);
    #[cfg(feature = "read-cost")]
    let cost_serve = readcost::now();
    // SAFETY: the cell is mapped for `count` bytes at WINDOW_AT until `unmap`. The client may change
    // the bytes while the job runs; the service reads no field of the protocol from them.
    let reply = unsafe {
        let at = window::WINDOW_AT;
        let memory = if writing {
            Cell::Source(core::slice::from_raw_parts(at as *const u8, count))
        } else {
            Cell::Sink(core::slice::from_raw_parts_mut(at as *mut u8, count))
        };
        server.handle_with(fs, owner, 0, request, memory)
    };
    #[cfg(feature = "read-cost")]
    readcost::add(readcost::HANDLE, cost_serve);
    #[cfg(feature = "read-cost")]
    let cost_unmap = readcost::now();
    window::unmap(process, mapped);
    #[cfg(feature = "read-cost")]
    readcost::add(readcost::UNMAP, cost_unmap);
    reply
}

/// Whether the request is BIND.
fn identity_method(request: &[u8]) -> bool {
    request.get(..2) == Some(&proto_data::Method::Bind.number().to_le_bytes()[..])
}

/// BIND, SESSION and VERIFY_SESSION: the vouching of the process service, which only the worker may
/// do. `call` is the request, its owner, the label the request thread made for the call and the
/// handle it brought. The reply bytes.
fn identity_job(
    server: &mut Server,
    identities: &mut Identities,
    ready: bool,
    notary: &Notary,
    call: (&[u8], u64, u64, u64),
) -> [u8; proto_wire::HEADER_LEN] {
    use proto_data::{self as p, Method};
    let (request, owner, aux, carried) = call;
    let status = |code: u32| proto_wire::reply(Status::Unknown(code));
    // The header is read whole, as the server reads it: a version other than this one is BAD_VERSION
    // and a body on a request that has none is BAD_SIZE.
    let mut reader = proto_wire::Reader::new(request);
    let header = match proto_wire::Header::read(&mut reader) {
        Ok(header) => header,
        Err(e) => return proto_wire::reply(e),
    };
    if header.version != p::VERSION {
        return proto_wire::reply(Status::BadVersion);
    }
    let method = Method::from_number(header.method);
    if matches!(method, Some(Method::Session | Method::Bind)) && reader.left() != 0 {
        return proto_wire::reply(Status::BadSize);
    }
    let root = p::is_root(owner);
    match method {
        // The root channel takes SESSION and VERIFY_SESSION and nothing else; a session takes
        // neither. VERIFY_SESSION is answered by the request thread.
        Some(Method::Session) if root => {
            vouch_and_bind(server, identities, ready, notary, true, aux, carried)
        }
        Some(Method::Bind) if !root => {
            vouch_and_bind(server, identities, ready, notary, false, owner, carried)
        }
        _ => status(p::IS_ROOT),
    }
}

/// Vouches for the identity session brought and binds `label` to the answer (`new`: a session made
/// by SESSION, bound at birth; otherwise BIND of an existing session). The worker keeps a copy of the
/// identity session of its own for as long as the session is bound.
fn vouch_and_bind(
    server: &mut Server,
    identities: &mut Identities,
    ready: bool,
    notary: &Notary,
    new: bool,
    label: u64,
    carried: u64,
) -> [u8; proto_wire::HEADER_LEN] {
    use proto_data as p;
    let status = |code: u32| proto_wire::reply(Status::Unknown(code));
    if carried == 0 {
        return proto_wire::reply(Status::BadSize);
    }
    if !ready {
        return status(p::ACCESS);
    }
    let brought = Handle::<Channel>::borrowed(abi::Handle(carried));
    // The copy the worker keeps has DUPLICATE too: `Notary::vouch` copies it for every Vouch, the
    // first and each one after a change of generation.
    let Ok(kept) = sys::handle_duplicate(
        &brought,
        Rights::NOTIFY | Rights::TRANSFER | Rights::DUPLICATE,
    ) else {
        return status(p::TABLE_FULL);
    };
    let Some(who) = notary.vouch(&kept) else {
        return status(p::ACCESS);
    };
    // An answer about a loader binds nothing (`bind_from`).
    match datafs::vouching::bind_from(server, new, label, &who) {
        Ok(()) if identities.put(label, kept) => proto_wire::reply(Status::Ok),
        Ok(()) => {
            server.set_binding(label, datafs::binding::Binding::Unbound);
            status(p::TABLE_FULL)
        }
        Err(Status::Unknown(code)) => status(code),
        Err(_) => status(p::INVALID),
    }
}

/// The probe of `cargo xtask layer-posix write`: the binding of the session that holds the place of
/// the first OPEN_INTO of a file named `w-lapse` goes, as when the process service gives no answer
/// after a `setuid`.
#[cfg(feature = "probe-place-lapse")]
fn lapse_once(server: &mut Server, request: &[u8]) {
    static DONE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let mut r = proto_wire::Reader::new(request);
    let into = proto_wire::Header::read(&mut r).ok().filter(|header| {
        proto_data::Method::from_number(header.method) == Some(proto_data::Method::OpenInto)
    });
    let Some(into) = into.and_then(|_| proto_data::read_open_into(r).ok()) else {
        return;
    };
    if into.path.ends_with(b"/w-lapse")
        && let Some(owner) = server.place_owner(into.handle)
        && !DONE.swap(true, core::sync::atomic::Ordering::Relaxed)
    {
        server.unbind(owner);
    }
}
