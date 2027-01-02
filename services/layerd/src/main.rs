// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The layer service: the names of the layered root over the live layer on the data volume (the
//! layered file system, step C3 part A). One thread serves the loop of a service (rt::service); the
//! library decides (`layerd::names::Core`), this program makes the calls and the wire.
//!
//! The start. The service reads COMPOSITION from the data file service (the first start makes
//! `/.layers` and the file), empties `work/`, registers its channel with init and its root with
//! the process service (a thread of its own makes that: the connection to the process service
//! waits in init until it has started), and builds the index of the names of the live layer in
//! steps, one in each notification the service sends itself, so that the heartbeat and the
//! requests go on; until the index is built the names answer STARTING. READY goes to init when it
//! is done.
//!
//! The root channel (label `proto_layer::ROOT`) takes SESSION (18 of proto_layer, 70 of the names)
//! and VERIFY_SESSION (71). A session is bound at birth to the process the copy of the identity
//! session names (Vouch), and serves LIST and STATUS of proto_layer and the names OPEN, STAT,
//! FSTAT, READ_DIR, REWIND, SEEK_DIR, CLOSE, BIND, ACCESS, READLINK and CHANGE. The
//! other methods of proto_layer that carry a selector answer NOT_FOUND. CLONE makes a session for
//! a child of a fork or a spawn that shares the descriptions it names (one position for the
//! holders, as POSIX shares an open file description), and CLONE_MORE adds descriptions to it
//! until the child sends its first request; the clone is unbound until the child's BIND.
//!
//! The copy up (step C4 part A). A request that writes a file of the lower set is a change job that
//! makes the directories of the path in the layer, takes a place in the table of copies
//! (`layerd::copy`) and answers COPYING with the ticket; the bytes are copied by the worker thread
//! (`worker`) with sessions of its own, so no step of the loop holds a copy. The loop's calls to the data
//! file service wait for at most one job of the copy ahead of them (that service has one worker thread of
//! synchronous calls: a part of 64 KiB, an FSYNC or one attribute call) and one tail step, besides the
//! jobs of other clients ahead of them and their own job. WAIT is answered at once
//! (COPYING while the copy goes on) and keeps the notification the request brings; when the worker
//! has ended a copy the loop walks the name again under the lock and either makes the copy visible
//! (the rename into the layer and the index entry in one step) or hands it to the reaper, and
//! notifies the waiters, who ask WAIT again for the outcome (0 or the failure).

#![no_std]
#![no_main]

mod changethread;
mod data;
mod datathread;
mod hasher;
mod lower;
mod moves;
mod notary;
mod worker;

use abi::Rights;
use core::cell::UnsafeCell;
use core::sync::atomic::Ordering::{Acquire, Release};
use layerd::changejob::{ChangeJob, ChangeStep, CommitStart};
use layerd::copy::{self, Waiters};
use layerd::gaveup;
use layerd::identity::{Binding, Vouched, vouched_from};
use layerd::index::Index;
use layerd::names::{Asks, Begun, Client, Core, Done, OpenCont, Prewalk, StatCont, State};
use layerd::scan::Scan;
use layerd::sessions::{SESSIONS, admit, user_room};
use layerd::volume::Volume as _;
use proto_fs::names::{self as n, NameMethod};
use proto_init::ServiceArgs;
use proto_layer as l;
use proto_wire::Status;
use proto_wire::clones::UNNAMED;
use rt::handle::{Channel, Process, Resource};
use rt::service::{Answer, Config, Heartbeat, Notice, Request, Service, Session};
use rt::{Handle, sys};

rt::entry!(main);

/// The codes of a start that failed.
const NO_START_DATA: u64 = 1;
const NOT_CONNECTED: u64 = 2;
const NOT_REGISTERED: u64 = 3;
/// The budget the table gave the loop was refused by the kernel: the loop would run without a
/// limit, so the service does not start.
const BUDGET: u64 = 4;
const STOPPED: u64 = 5;
/// The data file service went (its session answered PEER_CLOSED): the live layer, the index and
/// every pass are of an instance that is gone, so the service ends and init starts a new one, which
/// connects to the new instance of the data file service and builds its index again.
pub const DATA_GONE: u64 = 6;

/// The loop's table: the sessions of `layerd::sessions` and a place of the root's own, which only
/// the root takes (`Service::RESERVED`), so that a table full of sessions of processes still lets
/// the loader's SESSION and VERIFY_SESSION through the root be heard.
const TABLE: usize = SESSIONS + 1;

/// The label of the notification the service sends itself for the next step of the build.
const LABEL_STEP: u64 = 0x6c61_7967_0001;
/// The label of the notification for the next step of a long walk (`Job`).
const LABEL_WALK: u64 = 0x6c61_7967_0002;
/// The label of the notification the worker thread gives when it has ended a copy.
const LABEL_COPY: u64 = 0x6c61_7967_0003;
/// The label of the notification for the start of an order that waits (`order_step`).
const LABEL_ORDER: u64 = 0x6c61_7967_0004;
/// The notification of the data thread: an answer to an order is there.
const LABEL_DATA: u64 = 0x6c61_7967_0005;
/// The notification the data file service gives when its walk ends (the change thread asked with
/// WAIT, #910): the loop's channel labelled so, as the copies of READY.
pub const LABEL_WALKEND: u64 = 0x6c61_7967_0006;

/// The volume of the loop: the data file service by its own calls, and by the orders of the data
/// thread for the reads of the build and of the jobs that open and stat.
type Vol = layerd::posted::Posted<'static, data::Data>;
type CoreOf = Core<'static, Vol, lower::Ram>;
/// The requests whose walk or calls go on in steps at once. A request that finds the table full, or
/// its session at its share, is answered busy (`layerd::jobs`).
const JOBS: usize = layerd::jobs::JOBS;
/// Bit 63 marks the labels the service gives itself: a count of sessions that is never used twice.
const OWN: u64 = 1 << 63;

/// The handle of the loop's own budget (for the line of the build of the index and the steps
/// build), and the time (ns) the loop began.
static SERVE_BUDGET: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static SERVE_START: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The longest wall time of a step of the loop so far (ticks, less its waits for other services),
/// kept for the measurements (the feature `steps`).
#[cfg(feature = "steps")]
static LONGEST_WALL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The steps of the loop while the data file service walks its volume (the window of the cold
/// walk, #910): the end of the last step, the steps, the longest wall time of one, and the longest
/// gap between the ends of two, the steps of change jobs among them (the loop asks a job that is
/// held for the walk again at every notice under `break-layerd-walk-spin`); the period of the
/// heartbeat of init, ns.
#[cfg(feature = "steps")]
static WALK_WINDOW: [core::sync::atomic::AtomicU64; 6] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 6];
/// The wall time (us) and the steps of the loop of the last rename over a directory, until
/// `measured_step` tells them (#922).
#[cfg(feature = "steps")]
static RENAME_OVER_DIR: [core::sync::atomic::AtomicU64; 2] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 2];
#[cfg(feature = "steps")]
static HEARTBEAT_NS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Under the feature `steps`, a line when the CPU the loop's budget has charged has grown by 1 ms
/// since the last line: `layerd: serve ran <us> us in <ms> ms since the start`. The share the loop
/// takes of CPU 0 is the first number over the second; its budget is 50 us in each 10 ms (0.5 %).
#[cfg(feature = "steps")]
fn serve_line() {
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
    static LAST: AtomicU64 = AtomicU64::new(0);
    let raw = SERVE_BUDGET.load(Acquire);
    if raw == 0 {
        return;
    }
    let budget = Handle::<rt::handle::Budget>::borrowed(abi::Handle(raw));
    let Ok(info) = sys::budget_info(&budget) else {
        return;
    };
    let now = rt::time::ticks_to_ns(rt::time::now());
    let ran = rt::time::ticks_to_ns(info.ran);
    if ran < LAST.load(Relaxed) + 1_000_000 {
        return;
    }
    LAST.store(ran, Relaxed);
    rt::println!(
        "layerd: serve ran {} us in {} ms since the start, {} overruns",
        ran / 1000,
        now.saturating_sub(SERVE_START.load(Relaxed)) / 1_000_000,
        info.overruns
    );
}

/// How many lines of commits the loop keeps for the feature `hold-lines` until a step prints them.
const HOLD_RING: usize = 32;

/// The uptime in milliseconds.
/// The ticks between the bounce of a write of COMPOSITION (WALKING) and the new try.
fn walk_retry_ticks() -> u64 {
    rt::time::ns_to_ticks(50_000_000)
}

fn uptime_ms() -> u64 {
    rt::time::ticks_to_ns(rt::time::now()) / 1_000_000
}

/// The milliseconds since the loop began and the overruns of its budget so far: the cost of the build
/// of the index, which the measurement on the machines reads (0 overruns without a budget).
fn build_time() -> (u64, u64) {
    let now = rt::time::ticks_to_ns(rt::time::now());
    let ms = now.saturating_sub(SERVE_START.load(Acquire)) / 1_000_000;
    let raw = SERVE_BUDGET.load(Acquire);
    if raw == 0 {
        return (ms, 0);
    }
    let budget = Handle::<rt::handle::Budget>::borrowed(abi::Handle(raw));
    (
        ms,
        sys::budget_info(&budget).map_or(0, |info| info.overruns),
    )
}

/// The programs told that a place of the table of copies was free, in all.
static PLACE_TOLD: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// How many of them sent their request again, and the longest time (ms) between the telling and the
/// request.
static PLACE_RESENT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static PLACE_GAP_MS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// A line built in a buffer of the stack, so that it goes out in one piece; what does not fit is cut.
struct LineBuf {
    bytes: [u8; 400],
    len: usize,
}

impl LineBuf {
    const fn new() -> Self {
        LineBuf {
            bytes: [0; 400],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }
}

impl core::fmt::Write for LineBuf {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let take = text.len().min(self.bytes.len() - self.len);
        self.bytes[self.len..self.len + take].copy_from_slice(&text.as_bytes()[..take]);
        self.len += take;
        Ok(())
    }
}

/// The total of the answers STARTING when the last line was printed, and the time of it (ns).
static STARTING_SEEN: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static STARTING_AT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The line of the answers STARTING by cause, `layerd: STARTING answered build 3, jobs 0, ...`, when
/// the counts have grown since the last line and half a second has passed (`force`: at once). The
/// service has no timer, so the lines come with the requests; the measurement asks once more after
/// a pause.
fn starting_line(force: bool) {
    use core::sync::atomic::Ordering::Relaxed;
    let counts = layerd::starting::counts();
    let total: u32 = counts.iter().sum();
    let told = PLACE_TOLD.load(Relaxed);
    let resent = PLACE_RESENT.load(Relaxed);
    // The line is due when an answer was counted or a waiter was told or sent its request again.
    let seen = total + told + resent;
    let now = rt::time::ticks_to_ns(rt::time::now());
    if seen == STARTING_SEEN.load(Relaxed) && !force {
        return;
    }
    if !force && now < STARTING_AT.load(Relaxed) + 500_000_000 {
        return;
    }
    STARTING_SEEN.store(seen, Relaxed);
    STARTING_AT.store(now, Relaxed);
    use core::fmt::Write;
    let e = layerd::starting::episodes();
    let mut line = LineBuf::new();
    let _ = write!(line, "layerd: STARTING answered {total}:");
    for (i, name) in layerd::starting::NAMES.iter().enumerate() {
        if counts[i] != 0 {
            let _ = write!(
                line,
                " {name} {} ({} episodes, longest {} ms)",
                counts[i], e[i].1, e[i].0
            );
        }
    }
    if told != 0 {
        let _ = write!(
            line,
            " copy place told {told}, resent {resent}, worst gap {} ms",
            PLACE_GAP_MS.load(Relaxed)
        );
    }
    rt::println!("{}", line.as_str());
}

/// The numbers of the line of the build of the index.
struct BuildReport {
    added: u32,
    deleted: u32,
    ms: u64,
    steps: u32,
    overruns: u64,
    up: u64,
}

struct Cell<T>(UnsafeCell<T>);

// SAFETY: every cell is used from the one thread of the loop (the registrar thread only reads
// the atomics below).
unsafe impl<T> Sync for Cell<T> {}

static INDEX: Cell<Index> = Cell(UnsafeCell::new(Index::new()));
static SCAN: Cell<Scan> = Cell(UnsafeCell::new(Scan::new()));
/// The one `Core` of the service. `main` used to hold it by value, and a second copy came with the
/// move into `Layerd`; each is 40 KB of the frame of `main`, which the stack of the service had to
/// hold (#905).
static CORE: Cell<core::mem::MaybeUninit<CoreOf>> =
    Cell(UnsafeCell::new(core::mem::MaybeUninit::uninit()));
static WORKERS: Cell<layerd::reaper::Workers> =
    Cell(UnsafeCell::new(layerd::reaper::Workers::new()));
/// The change jobs, one for each place of the table of jobs and one more: the commit job that
/// makes a finished copy visible (the place `JOBS`).
type Change = ChangeJob<Vol, lower::Ram>;
/// Whom a place of the table of sessions counts for.
#[derive(Clone, Copy)]
struct Owner {
    /// The process (Vouch's pid) or the unbound session that made this clone (`payer_of_session`):
    /// the share of sessions it may hold.
    payer: u32,
    /// The real user ID (`layerd::sessions`), 0 for user 0 or for nobody.
    user: u32,
}
/// The owners by place, beside the records so that the frame of `main` does not hold them. A place
/// with no record has nothing to read here.
static OWNERS: Cell<[Owner; SESSIONS]> =
    Cell(UnsafeCell::new([Owner { payer: 0, user: 0 }; SESSIONS]));

static CHANGES: Cell<[Change; JOBS + 1]> =
    Cell(UnsafeCell::new([const { Change::new() }; JOBS + 1]));

/// The registrar thread: the root goes to the process service, tried until it is there.
static PARENT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static CHANNEL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static LEVEL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
static REGISTRAR: rt::GuardedStack<{ 16 * 1024 }> = rt::GuardedStack::new();
const REGISTRAR_BUFFER: usize = abi::INIT_MSGBUF as usize + 4096;

extern "C" fn register_root(_: u64) -> ! {
    let parent = Handle::<Channel>::borrowed(abi::Handle(PARENT.load(Acquire)));
    let channel = Handle::<Channel>::borrowed(abi::Handle(CHANNEL.load(Acquire)));
    let level = LEVEL.load(Acquire) as u8;
    rt::roots::keep(&parent, &channel, l::ROOT, level, "layerd")
}

/// Writes a zero into each page of the `len` bytes at `base`, so that every page is mapped: the
/// first touch of a page of a static is a fault the kernel serves, and it must not land in a step of
/// the loop. It runs before the loop, when nothing else uses the memory and its bytes are zeros.
fn touch(base: *mut u8, len: usize) {
    let mut at = 0;
    while at < len {
        // SAFETY: `at` is within the static, which holds zeros and is used by nobody yet.
        unsafe { base.add(at).write(0) };
        at += 4096;
    }
    core::hint::black_box(base);
}

/// The epoch of an instance: 16 bits, never 0, made from the instance count init gives
/// (`proto_init::instance_epoch`), so that two consecutive instances never share one. A handle of an
/// earlier instance carries another epoch unless 0xFFFF instances passed, and then its place and
/// generation must match too (`proto_fs::names::handle`); the POSIX client also counts the rebirths
/// of its session and answers EIO for a description of an earlier one, so the epoch is a second
/// line.
const fn epoch_of(instance: u32) -> u16 {
    if cfg!(feature = "break-layerd-epoch") {
        1
    } else {
        proto_init::instance_epoch(instance)
    }
}

/// Maps the stack pages below the frame of `main`: the first touch of a page of the stack is a fault
/// the kernel serves, and a request that went deeper into the stack than any before it (a long path,
/// the open of a file) paid for it in its step. The array is the frame of this call alone.
#[inline(never)]
fn touch_stack() {
    let mut pad = [0u8; 64 * 1024];
    touch(pad.as_mut_ptr(), pad.len());
    core::hint::black_box(&mut pad);
}

/// The bytes of the stack of `main` that were ever written (the stack starts zero), printed when
/// the number grows: the lowest word that is not zero, found from the bottom. Called every 256th
/// step, the scan being 32 K words.
#[cfg(feature = "steps")]
fn report_stack_depth() {
    use core::sync::atomic::Ordering::Relaxed;
    static STEPS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    static SEEN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
    if !STEPS.fetch_add(1, Relaxed).is_multiple_of(256) {
        return;
    }
    let top = rt::abi::INIT_STACK_TOP as usize;
    let bottom = top - LAYERD_STACK_BYTES;
    let mut at = bottom;
    // SAFETY: the stack of the thread is mapped from `bottom` to `top`.
    while at < top
        && unsafe { core::sync::atomic::AtomicU64::from_ptr(at as *mut u64) }.load(Relaxed) == 0
    {
        at += 8;
    }
    let used = top - at;
    if used > SEEN.fetch_max(used, Relaxed) {
        rt::println!("layerd: stack used {used} of {LAYERD_STACK_BYTES}");
    }
}
#[cfg(feature = "steps")]
const LAYERD_STACK_BYTES: usize = 256 * 1024;

/// An earlier instance of this boot served the layered root (`layerd::gaveup`).
static ROOTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// An earlier instance gave the volume up, and this one makes no call for it.
static SKIPPED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// The search for the volume outlasted its cap in this boot (`layerd::gaveup`).
static LATE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The longest wait for the end of the search of `datafs` for its volume (stafeto#1839): the
/// search ends by init at the first failure after 120 s, and one bring-up of the disk may take
/// 60 s. Past it the boot has no volume.
const SEARCH_CAP_NS: u64 = if cfg!(feature = "probe-short-search-cap") {
    20_000_000_000
} else {
    200_000_000_000
};

/// Creates the empty file `path`, a mark of `layerd::gaveup`: an OPEN that creates goes in steps.
fn leave_mark(files: &rt::fs::Files, path: &str) {
    // The last place of the table of open jobs: the loop's reads of links use the first.
    let key = proto_fs::OpenKey {
        slot: proto_fs::JOB_KEY_PLACES as u32 - 1,
        generation: 1,
    };
    let open = || -> Result<(), Status> {
        let flags = proto_fs::WRITE_ONLY | proto_fs::CREATE;
        let job = files.open_start(key, path.as_bytes(), flags, 0o644, 0)?;
        while !files.open_advance(job, false)? {}
        while !files.open_advance(job, true)? {}
        let held = files.open_commit(job)?;
        files.open_finish(key)?;
        files.close_exact(held).map(|_| ())
    };
    if let Err(why) = open() {
        rt::println!("layerd: the mark {path} was not left: {why:?}");
    }
}

/// Waits until the search of `datafs` for its volume is over, beating: a call for the volume
/// would be held until then, and the loop would send no heartbeat. False when the search did not
/// end in `SEARCH_CAP_NS`, and then `datafs` gets no further call. A `datafs` that ends during the
/// wait is connected again, and the wait goes on under the same cap. With `capped` false the wait
/// has no cap (`layerd::gaveup`).
fn volume_searched(
    parent: &Handle<Channel>,
    level: u8,
    session: &mut Handle<Channel>,
    capped: bool,
) -> bool {
    if cfg!(feature = "break-layerd-call-first") {
        return true;
    }
    let mut w = proto_wire::Writer::new();
    if proto_data::stats(&mut w).is_err() {
        return true;
    }
    let cap = if capped { SEARCH_CAP_NS } else { u64::MAX };
    rt::service::beat_while(parent, level, 1_000_000_000, cap, || {
        let reply = match sys::send(session, w.as_bytes()) {
            Ok(reply) => reply,
            Err(abi::Error::PeerClosed) if !cfg!(feature = "break-layerd-no-reconnect") => {
                // The next look asks the new instance; a service that broke ends the wait.
                return rt::service::connect(parent, "datafs")
                    .map(|new| *session = new)
                    .is_ok();
            }
            Err(_) => return false,
        };
        let mut bytes = [0; abi::MESSAGE_MAX];
        proto_data::Stats::read(reply.bytes(&mut bytes)).is_ok_and(|stats| stats.starting)
    })
}

fn main(_: u64) -> u64 {
    // The clock of the build of the index starts here: the connections, the first read of the
    // volume and the table all count (the measurement reads READY of the data file service to
    // READY of this one).
    SERVE_START.store(rt::time::ticks_to_ns(rt::time::now()), Release);
    layerd::starting::set_clock(|| rt::time::ticks_to_ns(rt::time::now()));
    layerd::stamps::set_clock(rt::time::now);
    layerd::stamps::set_cpu(|| {
        static OWN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        let mut raw = OWN.load(core::sync::atomic::Ordering::Relaxed);
        if raw == 0 {
            match sys::self_thread() {
                Ok(h) => {
                    raw = h.into_raw().0;
                    OWN.store(raw, core::sync::atomic::Ordering::Relaxed);
                }
                Err(_) => return 0,
            }
        }
        let own = rt::handle::Handle::<rt::handle::Thread>::borrowed(abi::Handle(raw));
        sys::thread_ran(&own).unwrap_or(0)
    });
    let Ok(mut s) = rt::startup() else {
        return NO_START_DATA;
    };
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let serve = rt::budget::take(&mut s, rt::budget::SERVE);
    let work = rt::budget::take(&mut s, WORK_BUDGET);
    let copy = rt::budget::take(&mut s, worker::BUDGET);
    let data_budget = rt::budget::take(&mut s, datathread::BUDGET);
    let changes_budget = rt::budget::take(&mut s, changethread::BUDGET);
    let args = ServiceArgs::read(s.args()).ok();
    let level = sys::thread_info(&s.thread).map_or(1, |info| info.base);
    let Ok(files) = rt::fs::Files::connect(&s.parent) else {
        rt::println!("layerd: no file service");
        return NOT_CONNECTED;
    };
    let Ok(mut session) = rt::service::connect(&s.parent, "datafs") else {
        rt::println!("layerd: no data file service");
        return NOT_CONNECTED;
    };
    let Ok(channel) = sys::channel_create(1) else {
        return NOT_REGISTERED;
    };
    if rt::service::register(&s.parent, &channel).is_err() {
        return NOT_REGISTERED;
    }
    let found = |path| {
        files
            .open(path, proto_fs::READ_ONLY)
            .map(|fd| {
                let _ = files.close(fd);
            })
            .is_ok()
    };
    let marks = gaveup::Marks {
        no_layers: found(gaveup::NO_LAYERS_MARK),
        late: found(gaveup::LATE_MARK),
        root: found(gaveup::ROOT_MARK),
    };
    ROOTED.store(marks.root, Release);
    let plan = gaveup::plan(marks);
    let searched = gaveup::use_volume(
        plan,
        |capped| volume_searched(&s.parent, level, &mut session, capped),
        || leave_mark(&files, gaveup::LATE_MARK),
    );
    if plan == gaveup::Plan::Skip {
        SKIPPED.store(true, Release);
        LATE.store(marks.late, Release);
        rt::println!("layerd: the volume was given up earlier in this boot, no call for it");
    } else if !searched {
        LATE.store(true, Release);
        rt::println!("layerd: the data volume was not ready in time, no call for it in this boot");
    }
    let Ok(step) = sys::handle_label(
        &channel,
        Rights::NOTIFY | Rights::TRANSFER,
        LABEL_STEP,
        level,
    ) else {
        return NOT_REGISTERED;
    };
    let Ok(walk_step) = sys::handle_label(
        &channel,
        Rights::NOTIFY | Rights::TRANSFER,
        LABEL_WALK,
        level,
    ) else {
        return NOT_REGISTERED;
    };
    let Ok(order_step) = sys::handle_label(
        &channel,
        Rights::NOTIFY | Rights::TRANSFER,
        LABEL_ORDER,
        level,
    ) else {
        return NOT_REGISTERED;
    };
    let Ok(ended_step) = sys::handle_label(
        &channel,
        Rights::NOTIFY | Rights::TRANSFER,
        LABEL_COPY,
        level,
    ) else {
        return NOT_REGISTERED;
    };
    // The worker thread of the copies up: sessions of its own with the two file services, and the
    // notification it gives the loop when a copy has ended.
    let Ok(worker_files) = rt::fs::Files::connect(&s.parent) else {
        rt::println!("layerd: no second session with the file service for the copies");
        return NOT_CONNECTED;
    };
    let Ok(worker_data) = rt::service::connect(&s.parent, "datafs") else {
        rt::println!("layerd: no second session with the data file service for the copies");
        return NOT_CONNECTED;
    };
    let Ok(copied) = sys::handle_label(
        &channel,
        Rights::NOTIFY | Rights::TRANSFER,
        LABEL_COPY,
        level,
    ) else {
        return NOT_REGISTERED;
    };
    let started = match searched {
        true => worker::start(worker::Start {
            process: &s.process,
            files: worker_files,
            data: worker_data,
            done: copied,
            budget: copy,
        }),
        false => Ok(None),
    };
    let kick = match started {
        Ok(kick) => kick,
        Err(why) => {
            rt::println!("layerd: no thread for the copies: {why}");
            return NOT_CONNECTED;
        }
    };
    // The hasher thread: a session of its own with the data file service and its own notification
    // of the loop; it starts when the copy thread did (the data file service has a volume).
    if kick.is_some() {
        let Ok(hasher_data) = rt::service::connect(&s.parent, "datafs") else {
            rt::println!("layerd: no third session with the data file service for the hashing");
            return NOT_CONNECTED;
        };
        let Ok(hashed) = sys::handle_label(
            &channel,
            Rights::NOTIFY | Rights::TRANSFER,
            LABEL_COPY,
            level,
        ) else {
            return NOT_REGISTERED;
        };
        if let Err(why) = hasher::start(hasher::Start {
            process: &s.process,
            data: hasher_data,
            done: hashed,
            budget: work,
        }) {
            rt::println!("layerd: no thread for the hashing: {why}");
            return NOT_CONNECTED;
        }
        // The data thread: a fourth session with the data file service and its own notification of
        // the loop; it starts before the first build.
        let Ok(thread_data) = rt::service::connect(&s.parent, "datafs") else {
            rt::println!("layerd: no fourth session with the data file service for the orders");
            return NOT_CONNECTED;
        };
        let Ok(answered) = sys::handle_label(
            &channel,
            Rights::NOTIFY | Rights::TRANSFER,
            LABEL_DATA,
            level,
        ) else {
            return NOT_REGISTERED;
        };
        if !cfg!(feature = "break-layerd-data-in-loop")
            && let Err(why) = datathread::start(datathread::Start {
                process: &s.process,
                data: thread_data,
                done: answered,
                budget: data_budget,
            })
        {
            rt::println!("layerd: no thread for the orders: {why}");
            return NOT_CONNECTED;
        }
        // The change thread: a fifth session, so that a read of the data thread runs between the
        // steps of a long change; its answers tell the loop with the same notification.
        let Ok(changes_data) = rt::service::connect(&s.parent, "datafs") else {
            rt::println!("layerd: no fifth session with the data file service for the changes");
            return NOT_CONNECTED;
        };
        let Ok(changes_answered) = sys::handle_label(
            &channel,
            Rights::NOTIFY | Rights::TRANSFER,
            LABEL_DATA,
            level,
        ) else {
            return NOT_REGISTERED;
        };
        if let Err(why) = changethread::start(changethread::Start {
            process: &s.process,
            data: changes_data,
            done: changes_answered,
            budget: changes_budget,
        }) {
            rt::println!("layerd: no thread for the changes: {why}");
            return NOT_CONNECTED;
        }
    }
    PARENT.store(s.parent.raw().0, Release);
    CHANNEL.store(channel.raw().0, Release);
    LEVEL.store(u64::from(level), Release);
    // SAFETY: REGISTRAR is the registrar's alone and the page after the main thread's message
    // buffer is free.
    let registrar = unsafe {
        sys::thread_create(
            &s.process,
            register_root,
            REGISTRAR
                .guard(&s.process)
                .expect("the guard of the registrar's stack"),
            0,
            level,
            abi::Policy::Fifo,
            REGISTRAR_BUFFER,
        )
    };
    match registrar {
        Ok(thread) if sys::thread_start(&thread).is_ok() => core::mem::forget(thread),
        _ => rt::println!(
            "layerd: no thread to register the root; programs get no session until it is registered"
        ),
    }
    #[cfg(feature = "steps")]
    {
        rt::service::report_steps(18);
        rt::service::table_steps_from(16);
        rt::service::step_after(data::tell_calls);
    }
    // SAFETY: the statics are used by this thread alone from here on.
    let (index, scan, workers, changes) = unsafe {
        (
            &mut *INDEX.0.get(),
            &mut *SCAN.0.get(),
            &mut *WORKERS.0.get(),
            &mut *CHANGES.0.get(),
        )
    };
    touch_stack();
    touch(INDEX.0.get().cast(), core::mem::size_of::<Index>());
    touch(SCAN.0.get().cast(), core::mem::size_of::<Scan>());
    index.reseed(
        (u64::from(rt::time::now() as u32) << 32)
            ^ rt::time::now().rotate_left(17)
            ^ 0x5bd1_e995_9e37_79b9,
    );
    let epoch = epoch_of(args.map_or(0, |a| a.instance));
    touch(CORE.0.get().cast(), core::mem::size_of::<CoreOf>());
    // SAFETY: CORE is used by this thread alone, from here on through `service.core`.
    let core: &'static mut CoreOf = unsafe {
        (*CORE.0.get()).write(Core::new(
            index,
            scan,
            workers,
            layerd::posted::Posted::new(
                data::Data::of_loop(session),
                &datathread::ORDERS,
                datathread::kick,
            )
            .with_changes(&changethread::ORDERS, changethread::kick),
            lower::Ram::new(files),
            epoch,
        ))
    };
    // The reads of the build and of the open and stat jobs are orders when the thread runs. The
    // break `break-layerd-data-in-loop` keeps them in the loop.
    core.posting = datathread::running() && !cfg!(feature = "break-layerd-data-in-loop");
    data::kind(layerd::calls::PREPARE);
    if searched {
        core.prepare();
    } else {
        core.state = State::NoStore;
    }
    // The probe of the instances that end in a row: this instance ends at its first request that
    // names `.die-first` when the counter on the volume says so.
    #[cfg(feature = "probe-die-first-request")]
    let die_first = layerd::probedie::arm(&mut core.volume);
    // From here on a call of the loop to the data service that is answered WALKING comes back (the
    // start waited for it): a change job, the reaper and the moves take the same step again at the
    // next notice, so the loop stays free for the heartbeat.
    layerd::volume::Volume::walk_waits(&mut core.volume, false);
    #[cfg(feature = "steps")]
    data::tell_calls();
    match core.state {
        State::Starting => rt::println!(
            "layerd: live layer {:02}, building the index",
            core.live_number()
        ),
        other => rt::println!("layerd: not serving: {other:?}"),
    }
    if core.squash.phase != layerd::ops::SqPhase::Idle {
        rt::println!(
            "layerd: a squash of layers {:02} to {:02} into layer {:02} goes on from its list",
            core.squash.from,
            core.squash.to,
            core.squash.n
        );
    } else if let Some(t) = core.composition.squash_target() {
        rt::println!(
            "layerd: layer {:02} is in the state squash and no squash can go on from it",
            t.number
        );
    }
    let mut service = Layerd {
        core,
        parent: Handle::borrowed(s.parent.raw()),
        process: Handle::borrowed(s.process.raw()),
        channel: Handle::borrowed(channel.raw()),
        level,
        step,
        walk_step,
        ended_step,
        pumped: false,
        order_step,
        order_kicked: false,
        holding: false,
        patience: layerd::queue::Patience::new(),
        jobs: [const { None }; JOBS],
        waiting: layerd::jobs::Waiting::new(),
        #[cfg(feature = "steps")]
        job_clock: [(0, 0, false); JOBS],
        next_job: 0,
        changes,
        commit: false,
        commit_waits: false,
        walk_waiters: 0,
        kick,
        ops: rt::service::LongOps::new(),
        freeze_op: None,
        finished: Results::new(),
        freeze_frozen: None,
        seal_waits: layerd::sealwait::SealWaits::new(),
        check_op: None,
        layer_op: None,
        freeze_level: 0,
        check_level: 0,
        worker_lend: rt::lend::Lend::new(worker::base(), levels::LAYERD.ceiling),
        worker_held: layerd::lent::Held::new(),
        hasher_lend: rt::lend::Lend::new(hasher::base(), levels::LAYERD.ceiling),
        hasher_held: layerd::lent::Held::new(),
        data_lend: rt::lend::Lend::new(datathread::base(), levels::LAYERD.ceiling),
        data_held: layerd::lent::Held::new(),
        changes_lend: rt::lend::Lend::new(changethread::base(), levels::LAYERD.ceiling),
        data_told: layerd::lent::Told::default(),
        data_sticky: 0,
        changes_sticky: 0,
        build_lent: 0,
        changes_held: layerd::lent::Held::new(),
        lent_now: ([0; layerd::lent::REASONS], 0, 0, 0),
        #[cfg(feature = "steps")]
        data_late: 0,
        #[cfg(feature = "steps")]
        data_answers: 0,
        queue: layerd::queue::Queue::new(),
        last_check_ns: 0,
        prev_check_ns: 0,
        ready_ns: 0,
        last_request_ns: 0,
        freeze_cancel: None,
        copy_seen: (0, 0, 0, 0),
        #[cfg(feature = "probe-restart")]
        die_after: [false; JOBS],
        #[cfg(feature = "probe-die-first-request")]
        die_first,
        waiters: Waiters::new(),
        told: [None; copy::WAITERS],
        reap_turn: false,
        notary: notary::Notary::new(),
        next_label: 1,
        next_birth: 1,
        sessions: [const { None }; SESSIONS],
        // SAFETY: main's loop is the one user of the owners, and takes them here once.
        owners: unsafe { &mut *OWNERS.0.get() },
        used: 0,
        ready: false,
        rebuilding: false,
        commit_at: 0,
        squash_longest: 0,
        squash_turn: true,
        hold_max: 0,
        hold_line: None,
        kind_line: None,
        kind_max: [0; 9],
        hold_ring: [(0, 0, 0, 0); HOLD_RING],
        hold_first: 0,
        hold_count: 0,
        hold_lost: 0,
        rebuild_at: 0,
        wait_max: 0,
        report: None,
        longest_step: 0,
        longest_method: 0,
        tail: TAIL_NONE,
        ready_told: false,
        watch: layerd::buildwatch::BuildWatch::new(),
        build_progress: false,
        guard_tries: 0,
    };
    // The counts of `rt::lend` assume each thread stands at its base: read it back.
    assert!(
        worker::verify(&service.worker_lend)
            && hasher::verify(&service.hasher_lend)
            && datathread::verify(&service.data_lend)
            && changethread::verify(&service.changes_lend),
        "layerd: a thread of the service does not stand at the base its lend assumes"
    );
    // The loop is this thread: it works under its budget from here on, and a budget the kernel
    // refuses is a start error, since the thread would run without a limit.
    match rt::budget::bind("layerd", rt::budget::SERVE, serve, &s.thread) {
        Err(_) => return BUDGET,
        Ok(Some(kept)) => {
            SERVE_BUDGET.store(kept.raw().0, Release);
            core::mem::forget(kept);
        }
        Ok(_) => {}
    }
    #[cfg(feature = "probe-lend")]
    {
        lend_cost("the loop", &s.thread, level);
        if let Some(thread) = worker::thread() {
            lend_cost("the worker", &thread, worker::base());
        }
        if let Some(thread) = hasher::thread() {
            lend_cost("the hasher", &thread, hasher::base());
        }
        if let Some(thread) = datathread::thread() {
            lend_cost("the data thread", &thread, datathread::base());
        }
        if let Some(thread) = changethread::thread() {
            lend_cost("the change thread", &thread, changethread::base());
        }
    }
    // READY goes to init before the build: the calls of the start are done (the volume is read, the
    // threads run, the root is being registered), the loop answers while the index is built (the
    // names say BUILDING and the programs wait for the event READY), and the heartbeat of init
    // watches that the service lives. The start deadline of init then covers the calls of the
    // start and no build, so the size of the index has no limit from it. A service with nothing to
    // build says READY at the end, as before.
    if service.core.state == State::Starting && !cfg!(feature = "break-layerd-register-late") {
        match rt::service::ready(&service.parent) {
            Ok(()) => {
                service.ready_told = true;
                rt::println!(
                    "layerd: READY to init {} ms after the start",
                    (rt::time::ticks_to_ns(rt::time::now())
                        .saturating_sub(SERVE_START.load(Acquire)))
                        / 1_000_000
                );
            }
            Err(why) => rt::println!("layerd: READY refused: {why:?}"),
        }
    }
    // The first step of the build, or READY at once for a service that has nothing to build.
    let _ = sys::notify(&service.step, 1);
    #[cfg(feature = "steps")]
    HEARTBEAT_NS.store(
        args.map_or(0, |a| a.period_ns),
        core::sync::atomic::Ordering::Relaxed,
    );
    let config = Config {
        issued: 0,
        heartbeat: Some(Heartbeat {
            to: &s.parent,
            period_ns: args.map_or(0, |a| a.period_ns),
            priority: level,
        }),
    };
    let _ = rt::service::run::<Layerd, TABLE, 0>(&channel, &mut service, config);
    STOPPED
}

/// `probe-slow-build`: each step of the build of the index takes 8 ms more, so the build of the 8,192
/// names runs for tens of seconds, for the probe that shows the build holds no window of the clients
/// and no limit of the start deadline of init (`cargo xtask layer-restart probe-slow-build`).
#[cfg(feature = "probe-slow-build")]
fn slow_build() {
    let until = rt::time::now() + rt::time::ns_to_ticks(8_000_000);
    while rt::time::now() < until {
        core::hint::spin_loop();
    }
}

/// The cost of one change of the level of `thread` (the call `rt::lend` makes): 1,000 calls that
/// alternate between `base` + 1 and `base`, timed with the counter, told as the median, the 99th
/// percentile and the longest call.
#[cfg(feature = "probe-lend")]
fn lend_cost(what: &str, thread: &Handle<rt::handle::Thread>, base: u8) {
    const BUCKET_NS: u64 = 100;
    const BUCKETS: usize = 1024;
    let mut histogram = [0u16; BUCKETS];
    let mut longest = 0u64;
    for round in 0..1000u32 {
        let level = if round % 2 == 0 { base + 1 } else { base };
        let begin = rt::time::now();
        let done = sys::thread_set_priority(thread, level, abi::Policy::RoundRobin);
        let took = rt::time::ticks_to_ns(rt::time::now().saturating_sub(begin));
        if done.is_err() {
            rt::println!("layerd: lend cost of {what}: the call was refused");
            return;
        }
        longest = longest.max(took);
        histogram[((took / BUCKET_NS) as usize).min(BUCKETS - 1)] += 1;
    }
    let at = |rank: u32| {
        let mut total = 0u32;
        for (bucket, count) in histogram.iter().enumerate() {
            total += u32::from(*count);
            if total >= rank {
                return bucket as u64 * BUCKET_NS;
            }
        }
        0
    };
    rt::println!(
        "layerd: lend cost of {what}: 1000 calls of thread_set_priority, p50 {} ns, p99 {} ns, longest {} ns",
        at(500),
        at(990),
        longest
    );
}

/// What the service keeps for the session of one client: whom it is bound to and the copy of the
/// identity session it brought, which Vouch is asked about again when the process's record
/// changes.
struct Record {
    label: u64,
    /// The label of the session this one was cloned from (0 for none) and the birth number
    /// CLONE gave it: CLONE_MORE names the clone by them while the child has sent nothing.
    parent: u64,
    birth: u32,
    started: bool,
    binding: Binding,
    identity: Option<Handle<Channel>>,
    /// The long operations of the session that wait (FREEZE).
    long: rt::service::LongSession,
}

/// What a request that waits for its walk is: the reply it owes, who asked, and what it asked for.
struct Job {
    pending: rt::service::Pending,
    label: u64,
    /// The level of the request (`Request::level`), which the job lends the worker while it
    /// waits for it.
    level: u8,
    /// The step stays in its stage until the data thread has answered the order it posted
    /// (`Core::take_waiting`); the answer clears it (`LABEL_DATA`).
    waits: bool,
    who: Vouched,
    kind: JobKind,
    stage: Stage,
}

/// Where a job stands: its path is being walked, or the calls to the data file service that open
/// the file it found are going on, one in each step. The jobs live in a fixed table of the
/// service with no heap, so the variants are kept inline at the size of the larger one.
#[allow(clippy::large_enum_variant)]
enum Stage {
    Walking(Prewalk),
    Opening(OpenCont),
    /// The call of a STAT or an ACCESS of a name of the layer: the walk is done and the path on the
    /// volume is made, and the step that asks the data file service (an order of the data thread)
    /// is the next one, asked again while the answer is not there.
    Statting(StatCont),
    /// The FSTAT of a description of a directory: its one call to the data file service.
    Fstat(u32),
    /// A change of names: its state is `Layerd::changes[place]` (a change job runs in steps, one
    /// call to a service in each, and never in the step of its request).
    Changing,
}

enum JobKind {
    Open { asks: Asks, flags: u32 },
    Stat { flags: u32 },
    Access { bits: u32, flags: u32 },
    Readlink,
    Fstat,
    Change,
}

/// What a ROLLBACK or a REMOVE has to do: the write of COMPOSITION at the copy thread, then for a
/// ROLLBACK the build of the index again in place.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OpKind {
    Rollback,
    Remove,
    Squash,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OpPhase {
    /// The write is ordered or at the copy thread.
    Commit,
    /// The write is made and the index is built again.
    Rebuild,
    /// A SQUASH runs in the core (`Core::squash`); the loop tells the client when it ends.
    Running,
}

/// The long operation of a ROLLBACK or a REMOVE: the session and key that wait, where it stands,
/// and how it ended (the number of the new live layer, or the layers removed; or the code of the
/// refusal). A session that goes leaves the operation to run to its end (`label` is then 0).
#[derive(Clone, Copy)]
struct LayerOp {
    label: u64,
    key: u64,
    /// The level of the request of the order (`Request::level`).
    level: u8,
    kind: OpKind,
    phase: OpPhase,
    /// The layers a REMOVE takes, for its reply.
    count: u32,
}

use layerd::queue::{BODY_MAX as FINISHED_BODY, Finished, Results};

/// The bytes of a record written for a reply, as a result that waits.
fn body_of(w: &proto_wire::Writer) -> Result<([u8; FINISHED_BODY], usize), u32> {
    layerd::queue::body_of(w.as_bytes())
}

/// How an order stands when the loop tries to start it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Go {
    /// The order runs.
    Started,
    /// Another order, a job or a write holds the service: it ends by itself, and the order waits.
    Busy,
    /// The order is refused with this code.
    Refused(u32),
}

impl Go {
    /// The refusal of the core: BUSY waits, any other code ends the order.
    fn of(code: u32) -> Go {
        if code == l::BUSY {
            Go::Busy
        } else {
            Go::Refused(code)
        }
    }
}

struct Layerd {
    core: &'static mut CoreOf,
    parent: core::mem::ManuallyDrop<Handle<Channel>>,
    process: core::mem::ManuallyDrop<Handle<Process>>,
    /// The service's own channel, for the labelled copies it gives away.
    channel: core::mem::ManuallyDrop<Handle<Channel>>,
    level: u8,
    /// A notification of the service to itself: the next step of the build.
    step: Handle<Channel>,
    /// A notification of the service to itself: the next step of a long walk.
    walk_step: Handle<Channel>,
    /// A notification of the service to itself: what follows the end of a write of COMPOSITION
    /// (`copies_ended`), in a step of its own.
    ended_step: Handle<Channel>,
    /// This step has looked for the next work of the hasher (`hash_pump`), or left that to
    /// `ended_step`: the `maintenance` after it does not look a second time.
    pumped: bool,
    /// A notification of the service to itself: the start of the order that waits first. At most
    /// one is on its way (`order_kicked`), and a step starts or refuses one order.
    order_step: Handle<Channel>,
    order_kicked: bool,
    /// The queue held new jobs at its last step (`quiescing`): the end of the last job asks for the
    /// next step, which starts the order.
    holding: bool,
    /// How long the FREEZE at the head of the queue has waited for jobs or copies up.
    patience: layerd::queue::Patience,
    jobs: [Option<Job>; JOBS],
    /// The sessions a full table of jobs refused (`layerd::jobs::admit`).
    waiting: layerd::jobs::Waiting,
    /// When each job of the table began and how many steps it took (the feature `steps`, for the
    /// measurement of a STAT in the walk of the data file service, #910).
    #[cfg(feature = "steps")]
    job_clock: [(u64, u32, bool); JOBS],
    next_job: usize,
    changes: &'static mut [Change; JOBS + 1],
    /// The commit job (the last of `changes`) has a copy to make visible.
    commit: bool,
    /// The commit job has an order at the change thread and waits for its answer.
    commit_waits: bool,
    /// The programs held for the end of the walk (an upper bound: a session that goes drops its own
    /// without this count), so a step with none looks at nothing.
    walk_waiters: u32,
    /// The kick of the worker thread (None with no data volume: the thread does not start).
    kick: Option<Handle<Channel>>,
    /// The long operations (FREEZE), the one that is under way (its session and key) and how it
    /// ended: the numbers of the layer frozen and of the new live layer, or the code of the failure.
    ops: rt::service::LongOps<{ l::JOBS_MAX as usize }>,
    freeze_op: Option<(u64, u64)>,
    /// The commit of the FREEZE is made (the layers frozen and live) and the reply waits for the
    /// seal of the layer.
    freeze_frozen: Option<(u8, u8)>,
    /// The keys of SEALED that wait for the seal of a layer (`layerd::sealwait`).
    seal_waits: layerd::sealwait::SealWaits,
    /// The session that has a CHECK under way and its key.
    check_op: Option<(u64, u64)>,
    /// The ROLLBACK or REMOVE under way (one at a time).
    layer_op: Option<LayerOp>,
    /// The levels of the requests behind the FREEZE and the CHECK under way (`Request::level`).
    freeze_level: u8,
    check_level: u8,
    /// What the worker thread and the hasher thread are lent: the counts of the levels of the work
    /// queued for each (`rt::lend`, owned by the loop), and the level each reason holds in them
    /// (`layerd::lent`).
    worker_lend: rt::lend::Lend,
    worker_held: layerd::lent::Held<{ layerd::lent::REASONS }>,
    hasher_lend: rt::lend::Lend,
    hasher_held: layerd::lent::Held<1>,
    data_lend: rt::lend::Lend,
    data_held: layerd::lent::Held<1>,
    changes_lend: rt::lend::Lend,
    /// What the data file service was told of who waits behind the change thread (`lent::Told`).
    data_told: layerd::lent::Told,
    /// The highest level the data thread and the change thread were lent since the last beat.
    data_sticky: u8,
    changes_sticky: u8,
    /// The level of the build the last look lent (`build_wants`).
    build_lent: u8,
    changes_held: layerd::lent::Held<1>,
    /// The levels the reasons lent at the last look (`lend_sync`).
    lent_now: ([u8; layerd::lent::REASONS], u8, u8, u8),
    #[cfg(feature = "steps")]
    data_late: u64,
    #[cfg(feature = "steps")]
    data_answers: u64,
    /// The results of the long operations that ended and wait for their TAKE.
    finished: Results,
    /// The orders that wait for their turn (`layerd::queue`).
    queue: layerd::queue::Queue,
    /// The time of the last check of all the layers the service queued itself, in nanoseconds of
    /// uptime.
    last_check_ns: u64,
    /// The value `last_check_ns` had before the check that runs now began: a check that gives way to
    /// an order puts it back, so the next one is due at once and starts at the next quiet moment.
    prev_check_ns: u64,
    /// When the service was first found ready by `maintenance`, in nanoseconds of uptime.
    ready_ns: u64,
    /// When the last request came, in nanoseconds of uptime (the checks the service queues itself
    /// wait for a quiet moment).
    last_request_ns: u64,
    /// A CANCEL that came while the worker had the job: its reply waits for the end of the job.
    freeze_cancel: Option<(u64, rt::service::Pending)>,
    /// The counters of the copies at the last line the service printed.
    copy_seen: (u32, u32, u32, u32),
    /// The change job in a place is for a name that ends in `/.die-after`: the service ends when
    /// the change is carried out, before it answers (`probe-restart`).
    #[cfg(feature = "probe-restart")]
    die_after: [bool; JOBS],
    /// This instance ends at its first request that names `.die-first` (`probe-die-first-request`).
    #[cfg(feature = "probe-die-first-request")]
    die_first: bool,
    /// The notifications of the programs that wait for a copy (WAIT with a handle).
    waiters: Waiters<Handle<Channel>, { copy::WAITERS }>,
    /// The waiters told that a place is free, with the session and the time (ns) they were told.
    told: [Option<(u64, u64)>; copy::WAITERS],
    /// The next step of the loop goes to the reaper when it has work (the jobs and the reaper
    /// take turns).
    reap_turn: bool,
    notary: notary::Notary,
    next_label: u64,
    next_birth: u32,
    sessions: [Option<Record>; SESSIONS],
    owners: &'static mut [Owner; SESSIONS],
    /// How many places of `sessions` are in use (kept at each change of the table, so that the
    /// count of free places costs no walk).
    used: usize,
    ready: bool,
    /// The index is being built again after a ROLLBACK.
    rebuilding: bool,
    /// When the write of COMPOSITION at the copy thread was ordered, and the longest time the lock
    /// of the changes was held for one (ticks).
    commit_at: u64,
    squash_longest: u64,
    /// The moves of a SQUASH and the jobs take turns, a step each.
    squash_turn: bool,
    hold_max: u64,
    /// The line of the longest hold, told in a step of its own.
    hold_line: Option<(u64, u64)>,
    /// The longest hold of the lock for each kind of write, and the line that tells a new one.
    kind_max: [u64; 9],
    kind_line: Option<(usize, u64)>,
    /// The commits whose lines wait for a step (the feature `hold-lines`): kind, hold and wait in
    /// ticks, the uptime in ms; the lines go out one per step, and `hold_lost` counts those that
    /// found the ring full.
    hold_ring: [(u8, u64, u64, u64); HOLD_RING],
    hold_first: usize,
    hold_count: usize,
    hold_lost: u32,
    /// When the build after the last ROLLBACK began (ticks).
    rebuild_at: u64,
    wait_max: u64,
    /// What the line of the build says, kept from the step that ended it to the next one.
    report: Option<BuildReport>,
    /// The longest step of the build by the clock (ticks), and the method of the longest call it
    /// made to the data file service (0 for a step that made none).
    longest_step: u64,
    longest_method: u16,
    /// Which of the steps after READY is next (`TAIL_*`).
    tail: u8,
    /// The refusals of GUARD so far.
    /// READY went to init (before the build, or at its end).
    ready_told: bool,
    /// The watch of the build, and whether a step of it made progress since the last look.
    watch: layerd::buildwatch::BuildWatch,
    build_progress: bool,
    guard_tries: u8,
}

/// The refusals of GUARD after which the instance ends, and its exit code.
const GUARD_TRIES: u8 = 20;
/// The time without a request that makes a moment quiet, and how late a check may be before it
/// goes whatever the requests are.
const QUIET_NS: u64 = 2_000_000_000;
const LATE_NS: u64 = 3600 * 1_000_000_000;
/// A day of uptime, in nanoseconds: the check of all the layers goes again after it.
const DAY_NS: u64 = 24 * 3600 * 1_000_000_000;
/// The name of the worker's budget in the start data (init's table, `LAYERD_BUDGETS`).
const WORK_BUDGET: &str = "work";
const GUARD_REFUSED: u64 = 7;
/// The exit code of an instance whose build made no progress for `layerd::buildwatch::STALL_NS`.
const BUILD_STALLED: u64 = layerd::buildwatch::STALL_EXIT_CODE;

const TAIL_NONE: u8 = 0;
const TAIL_GUARD: u8 = 1;
/// Before `TAIL_GUARD`: the mark of the root is left.
const TAIL_MARK: u8 = 5;
const TAIL_REPORT: u8 = 2;
const TAIL_CALLS: u8 = 3;
const TAIL_STARTING: u8 = 4;

/// The numbers of the methods the service takes: LIST, STATUS and the methods of proto_layer that
/// name a layer (NOT_FOUND), SESSION, and the names but WAIT.
const METHODS: &[u16] = &[
    l::Method::List as u16,
    l::Method::Status as u16,
    l::Method::Diff as u16,
    l::Method::Rollback as u16,
    l::Method::Squash as u16,
    l::Method::Check as u16,
    l::Method::Sealed as u16,
    l::Method::Export as u16,
    l::Method::Remove as u16,
    l::Method::Freeze as u16,
    l::Method::Take as u16,
    l::Method::Cancel as u16,
    l::Method::Session as u16,
    NameMethod::Session as u16,
    NameMethod::VerifySession as u16,
    NameMethod::Bind as u16,
    NameMethod::Open as u16,
    NameMethod::Stat as u16,
    NameMethod::Fstat as u16,
    NameMethod::ReadDir as u16,
    NameMethod::Rewind as u16,
    NameMethod::SeekDir as u16,
    NameMethod::Close as u16,
    NameMethod::Clone as u16,
    NameMethod::CloneMore as u16,
    NameMethod::Access as u16,
    NameMethod::Readlink as u16,
    NameMethod::Change as u16,
    NameMethod::Wait as u16,
    NameMethod::OpenPlace as u16,
];

/// The payer that stands for the session `label` in `Owner::payer`: the counter of its label
/// with the top bit, which no pid has.
fn payer_of_session(label: u64) -> u32 {
    1 << 31 | label as u32
}

fn st(code: u32) -> Answer {
    Answer::Status(Status::Unknown(code))
}

impl Layerd {
    fn slot_of(&self, label: u64) -> Option<usize> {
        self.sessions
            .iter()
            .position(|r| r.as_ref().is_some_and(|r| r.label == label))
    }

    /// A place for a session that counts for `payer` and `user`: the first free one, None when a
    /// share or the table refuses it. `root` is SESSION through the root.
    fn place_of_new(&self, payer: u32, user: u32, root: bool) -> Option<usize> {
        let (mut held, mut of_user) = (0, 0);
        for (rec, owner) in self.sessions.iter().zip(self.owners.iter()) {
            if rec.is_some() {
                held += usize::from(owner.payer == payer);
                of_user += usize::from(owner.user == user);
            }
        }
        let free = SESSIONS - self.used;
        admit(held, free, root).ok()?;
        let shared = !cfg!(feature = "break-layerd-clone-share");
        if shared && !user_room(user, of_user, free) {
            return None;
        }
        self.sessions.iter().position(Option::is_none)
    }

    /// SESSION through the root: a new session of the service, bound to the process the copy of
    /// the identity session names.
    fn session(&mut self, r: &mut Request<'_>) -> Answer {
        if r.handles.len() != 1 {
            return Answer::Status(Status::BadSize);
        }
        let Ok(brought) = r.handles.take::<Channel>(0) else {
            return Answer::Status(Status::Kernel(abi::Error::WrongType));
        };
        // No data volume: the root is the RAM file service's alone, and a program is told so.
        if self.core.passes_all() {
            return st(l::NO_STORE);
        }
        if !self.notary.ready(&self.parent, &self.process) {
            return st(layerd::starting::code(layerd::starting::Cause::Notary));
        }
        let Some(who) = self.notary.vouch(&brought).as_ref().and_then(vouched_from) else {
            return st(proto_fs::ACCESS_DENIED);
        };
        // A process takes `PER_PROCESS` of the table and no more, so that none fills it; the last
        // places are the root's (`layerd::sessions`).
        let payer = who.pid;
        let Some(place) = self.place_of_new(payer, who.ids.uid, true) else {
            return st(proto_fs::TOO_MANY_FILES_IN_SYSTEM);
        };
        let label = OWN | self.next_label;
        let Ok(copy) = sys::handle_label(
            &self.channel,
            Rights::SEND | Rights::TRANSFER,
            label,
            self.level,
        ) else {
            return st(proto_fs::TOO_MANY_FILES_IN_SYSTEM);
        };
        self.next_label += 1;
        self.used += 1;
        self.owners[place] = Owner {
            payer,
            user: who.ids.uid,
        };
        self.sessions[place] = Some(Record {
            label,
            parent: 0,
            birth: 0,
            started: false,
            binding: Binding::Bound(who),
            identity: Some(brought),
            long: rt::service::LongSession::default(),
        });
        if r.reply().u32(0).is_err() {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply([copy.erase()].into())
    }

    /// VERIFY_SESSION (the root alone): the offered session itself comes back when it is a live
    /// session of this service, BAD_FD with no handle otherwise. The binding ends: the identity it
    /// was bound to is that of the holder before, and the program that gets the session binds it
    /// again (BIND).
    fn verify_session(&mut self, r: &mut Request<'_>) -> Answer {
        if r.handles.len() != 1 {
            return Answer::Status(Status::BadSize);
        }
        let Ok(offered) = r.handles.take::<Channel>(0) else {
            return st(proto_fs::BAD_FD);
        };
        let Ok(label) = sys::copy_label(&self.channel, &offered) else {
            return st(proto_fs::BAD_FD);
        };
        let Some(place) = self.slot_of(label).filter(|_| label != l::ROOT) else {
            return st(proto_fs::BAD_FD);
        };
        if let Some(rec) = self.sessions[place].as_mut() {
            rec.binding = Binding::Unbound;
            rec.identity = None;
        }
        if r.reply().u32(0).is_err() {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply([offered.erase()].into())
    }

    /// BIND: the session takes the identity of the process the copy names, when it is unbound.
    fn bind(&mut self, place: usize, r: &mut Request<'_>) -> Answer {
        if r.handles.len() != 1 {
            return Answer::Status(Status::BadSize);
        }
        let Ok(brought) = r.handles.take::<Channel>(0) else {
            return Answer::Status(Status::Kernel(abi::Error::WrongType));
        };
        if self.sessions[place]
            .as_ref()
            .is_none_or(|rec| rec.binding != Binding::Unbound)
        {
            return st(proto_fs::INVALID_ARGUMENT);
        }
        if !self.notary.ready(&self.parent, &self.process) {
            return st(layerd::starting::code(layerd::starting::Cause::Notary));
        }
        let Some(who) = self.notary.vouch(&brought).as_ref().and_then(vouched_from) else {
            return st(proto_fs::ACCESS_DENIED);
        };
        if let Some(rec) = self.sessions[place].as_mut() {
            // A clone is counted for the process and the user that made it until the child binds
            // it: from then on it is the child's, whatever share that fills.
            self.owners[place] = Owner {
                payer: who.pid,
                user: who.ids.uid,
            };
            rec.binding = Binding::Bound(who);
            rec.identity = Some(brought);
        }
        Answer::Status(Status::Ok)
    }

    /// CLONE: a session for a child of the caller, unbound, that holds a share of each description
    /// the request names. The caller pays for the place until the child binds it: a bound caller
    /// with its process and its real user ID, an unbound one with its own session's label and the
    /// user its place counts for.
    fn clone_session(&mut self, place: usize, r: &mut Request<'_>) -> Answer {
        let mut handles = [0u32; n::CLONE_MAX];
        let Ok(count) = n::read_clone(r.body(), &mut handles) else {
            return Answer::Status(Status::BadSize);
        };
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        // The caller's credentials as they are now: a `setuid` since its last request counts.
        self.look(place);
        let Some(parent) = self.sessions[place].as_ref() else {
            return st(proto_fs::AUTHENTICATING);
        };
        let parent_label = parent.label;
        let (payer, user) = match parent.binding.bound() {
            Some(v) => (v.pid, v.ids.uid),
            None if self.owners[place].user == 0 => (payer_of_session(parent_label), UNNAMED),
            None => (payer_of_session(parent_label), self.owners[place].user),
        };
        let Some(free) = self.place_of_new(payer, user, false) else {
            return st(proto_fs::TOO_MANY_FILES_IN_SYSTEM);
        };
        let label = OWN | self.next_label;
        let Ok(copy) = sys::handle_label(
            &self.channel,
            Rights::SEND | Rights::TRANSFER,
            label,
            self.level,
        ) else {
            return st(proto_fs::TOO_MANY_FILES_IN_SYSTEM);
        };
        if let Err(status) = self.core.share(parent_label, &handles[..count], label) {
            return Answer::Status(status);
        }
        self.next_label += 1;
        let birth = self.next_birth;
        self.next_birth = self.next_birth.wrapping_add(1).max(1);
        self.used += 1;
        self.owners[free] = Owner { payer, user };
        self.sessions[free] = Some(Record {
            label,
            parent: parent_label,
            birth,
            started: false,
            binding: Binding::Unbound,
            identity: None,
            long: rt::service::LongSession::default(),
        });
        if n::write_clone_reply(birth, r.reply()).is_err() {
            self.core.gone(label);
            self.sessions[free] = None;
            self.used -= 1;
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply([copy.erase()].into())
    }

    /// CLONE_MORE: more descriptions for the clone `birth` the caller made, while the child has
    /// sent nothing (INVALID_ARGUMENT after that, BAD_FD for a birth the caller did not make).
    fn clone_more(&mut self, place: usize, r: &mut Request<'_>) -> Answer {
        let mut handles = [0u32; n::CLONE_MAX];
        let Ok((birth, count)) = n::read_clone_more(r.body(), &mut handles) else {
            return Answer::Status(Status::BadSize);
        };
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let Some(parent) = self.sessions[place].as_ref().map(|rec| rec.label) else {
            return st(proto_fs::AUTHENTICATING);
        };
        let Some(clone) = self
            .sessions
            .iter()
            .flatten()
            .find(|rec| rec.parent == parent && rec.birth == birth)
        else {
            return st(proto_fs::BAD_FD);
        };
        if clone.started {
            return st(proto_fs::INVALID_ARGUMENT);
        }
        let to = clone.label;
        status_of(self.core.share(parent, &handles[..count], to))
    }

    /// The place of the table of jobs for a job of the session `label`, or the answer the request
    /// gets: busy (`STARTING`) when the table is full, the session holds its share, or an order holds
    /// new jobs (`quiescing`).
    fn place_for(&mut self, label: u64, level: u8) -> Result<usize, Answer> {
        if !self.core.walkable() {
            return Err(st(layerd::starting::building()));
        }
        let held: [Option<u64>; JOBS] =
            core::array::from_fn(|i| self.jobs[i].as_ref().map(|j| j.label));
        self.admit(&held, label, level)
            .map_err(|cause| st(layerd::starting::code(cause)))
    }

    /// `layerd::jobs::admit` with the state of the loop.
    fn admit(
        &mut self,
        held: &[Option<u64>; JOBS],
        label: u64,
        level: u8,
    ) -> Result<usize, layerd::starting::Cause> {
        let quiescing = self.quiescing();
        let now = rt::time::ticks_to_ns(rt::time::now()) / 1_000_000;
        layerd::jobs::admit(held, label, level, quiescing, &mut self.waiting, now)
    }

    /// The request waits as the job in `place`.
    fn defer_at(
        &mut self,
        r: &mut Request<'_>,
        place: usize,
        who: Vouched,
        label: u64,
        kind: JobKind,
        stage: Stage,
    ) -> Answer {
        let t_r = layerd::stamps::begin();
        let Some(pending) = r.defer() else {
            return Answer::Status(Status::BadSize);
        };
        layerd::stamps::end(layerd::stamps::RDEFER, t_r);
        // The place is the job's from here: an order an earlier job left at the thread is not its own.
        let t_o = layerd::stamps::begin();
        self.core.volume.new_owner(place);
        layerd::stamps::end(layerd::stamps::OWNER, t_o);
        let t_j = layerd::stamps::begin();
        self.jobs[place] = Some(Job {
            pending,
            label,
            level: r.level(),
            waits: false,
            who,
            kind,
            stage,
        });
        #[cfg(feature = "steps")]
        {
            self.job_clock[place] = (rt::time::now(), 0, false);
        }
        layerd::stamps::end(layerd::stamps::JOB, t_j);
        let t_n = layerd::stamps::begin();
        let _ = sys::notify(&self.walk_step, 1);
        layerd::stamps::end(layerd::stamps::NOTIFY, t_n);
        Answer::Deferred
    }

    /// The request waits for its walk: a long path is walked `lookup::STEP` components in each step
    /// of the loop, and the step that finishes the walk finishes the request (`walk_job`). The
    /// answer is `Deferred`, or busy (`STARTING`, which the clients ask again) when the table of
    /// jobs has no place for the session (`jobs::place`): a long path is never walked inside the
    /// step of its request. None when the service does not answer yet (the request then gives its
    /// own refusal).
    fn defer_walk(
        &mut self,
        r: &mut Request<'_>,
        who: Vouched,
        label: u64,
        kind: JobKind,
        stage: Stage,
    ) -> Option<Answer> {
        if !self.core.walkable() {
            return None;
        }
        let held: [Option<u64>; JOBS] =
            core::array::from_fn(|i| self.jobs[i].as_ref().map(|j| j.label));
        let place = match self.admit(&held, label, r.level()) {
            Ok(place) => place,
            Err(cause) => {
                if let Stage::Opening(cont) = stage {
                    self.core.open_abandon(cont);
                }
                return Some(st(layerd::starting::code(cause)));
            }
        };
        let Some(pending) = r.defer() else {
            return Some(Answer::Status(Status::BadSize));
        };
        // The place is the job's from here: an order an earlier job left at the thread is not its own.
        self.core.volume.new_owner(place);
        self.jobs[place] = Some(Job {
            pending,
            label,
            level: r.level(),
            waits: false,
            who,
            kind,
            stage,
        });
        #[cfg(feature = "steps")]
        {
            self.job_clock[place] = (rt::time::now(), 0, false);
        }
        let _ = sys::notify(&self.walk_step, 1);
        Some(Answer::Deferred)
    }

    /// One step of one job, the jobs in turn: the walk of its path, a part of it, or a call of
    /// the open of its file; a job that is done is answered. A job of a session that went is
    /// dropped (its reply goes to nobody, the description it holds closes).
    fn walk_job(&mut self) {
        if let Some((kind, held)) = self.kind_line.take() {
            rt::println!(
                "layerd: write of {} held the lock {held} ticks",
                worker::KIND_NAMES[kind]
            );
            let _ = sys::notify(&self.walk_step, 1);
            return;
        }
        if cfg!(feature = "hold-lines") {
            if self.hold_count != 0 {
                let (kind, held, waited, up) = self.hold_ring[self.hold_first];
                self.hold_first = (self.hold_first + 1) % HOLD_RING;
                self.hold_count -= 1;
                rt::println!(
                    "layerd: commit {} held the lock {} us, waited {} us for the thread, at {up} ms of uptime",
                    worker::KIND_NAMES[usize::from(kind)],
                    rt::time::ticks_to_ns(held) / 1000,
                    rt::time::ticks_to_ns(waited) / 1000
                );
                #[cfg(feature = "hold-lines")]
                {
                    let paused = moves::PAUSED_MS.swap(0, core::sync::atomic::Ordering::Relaxed);
                    if paused != 0 {
                        rt::println!(
                            "layerd: {paused} ms of that hold were pauses before WRITERS was asked again"
                        );
                    }
                }
                let _ = sys::notify(&self.walk_step, 1);
                return;
            }
            if self.hold_lost != 0 {
                rt::println!(
                    "layerd: {} commit lines were lost for a full ring",
                    core::mem::take(&mut self.hold_lost)
                );
                let _ = sys::notify(&self.walk_step, 1);
                return;
            }
        }
        if let Some((held, waited)) = self.hold_line.take() {
            rt::println!("layerd: commit hold {held} ticks, waited {waited} ticks for the thread");
            let _ = sys::notify(&self.walk_step, 1);
            return;
        }
        // A line that waits takes a step of its own; the jobs go on in the next.
        if self.ready && self.tail == TAIL_NONE && self.core.hash.has_event() {
            self.hash_pump();
            let _ = sys::notify(&self.walk_step, 1);
            return;
        }
        #[cfg(feature = "break-layerd-hash-in-loop")]
        if self.ready {
            let more = hasher::inline_turn();
            while let Some(e) = hasher::collect_job() {
                self.core.job_ended(&e);
            }
            if more {
                let _ = sys::notify(&self.walk_step, 1);
            }
        }
        // The write of the counter of numbers a change waits for is ordered in a step of its own.
        if self.core.hash.ino_wanted.is_some()
            && self.core.state == State::Ready
            && !self.core.hash.committing
            && !self.has_jobs()
            && !self.core.change_locked()
            && worker::commit_free()
        {
            self.hash_pump();
            self.lend_sync();
            // The write is ordered: the jobs go on in the next step.
            let _ = sys::notify(&self.walk_step, 1);
            return;
        }
        // The moves of a SQUASH take a step of their own.
        let others = self.has_jobs() || self.core.reap_runnable();
        if self.core.squash.phase == layerd::ops::SqPhase::Moving
            && !self.core.walk_hold
            && (self.squash_turn || !others)
        {
            self.squash_turn = false;
            let began = rt::time::now();
            data::kind(layerd::calls::MOVES);
            data::detail(layerd::calls::D_SQUASH);
            let stepped = self.core.squash_step();
            if cfg!(feature = "steps") {
                let took = rt::time::now().saturating_sub(began);
                if took > self.squash_longest {
                    self.squash_longest = took;
                    rt::println!(
                        "layerd: a step of the moves took {took} ticks, got to {}",
                        self.core.squash.phase_seen
                    );
                }
            }
            match stepped {
                layerd::ops::SquashStep::More => {
                    let _ = sys::notify(&self.walk_step, 1);
                    // The step is the move: the jobs take the next one.
                    return;
                }
                layerd::ops::SquashStep::Wait => {
                    // A change job or a copy is in the way: its end asks again (`kick_squash`).
                    if self.has_jobs() && !self.core.walk_hold {
                        let _ = sys::notify(&self.walk_step, 1);
                    }
                }
                layerd::ops::SquashStep::Moved => {
                    self.hash_pump();
                    let _ = sys::notify(&self.walk_step, 1);
                    return;
                }
                layerd::ops::SquashStep::Failed(code) => {
                    rt::println!(
                        "layerd: the moves of the squash failed with the code {code}: {:?}",
                        self.core.squash.failure
                    );
                    self.squash_tell();
                    let _ = sys::notify(&self.walk_step, 1);
                    return;
                }
                layerd::ops::SquashStep::Idle => {}
            }
        }
        self.squash_turn = true;
        // A write of COMPOSITION is at the copy thread: the calls it makes to the data file service
        // are served at a level above the loop, and a step of a job that meets them is longer by
        // what they take. The jobs go on when the write ends (`freeze_ended` asks).
        // (A write that came back WALKING holds back the changes only: the reads go on.)
        if self.core.jobs_held() {
            return;
        }
        // The jobs and the reaper take turns: a step is one or the other.
        if self.core.reap_runnable() && (self.reap_turn || !self.has_jobs()) {
            self.reap_turn = false;
            data::kind(layerd::calls::REAP);
            data::detail(layerd::calls::D_REAP);
            self.core.posting_changes =
                changethread::running() && !cfg!(feature = "break-layerd-reap-in-loop");
            self.core.volume.level = levels::LAYERD.level;
            let more = self.core.reap_step();
            self.core.posting_changes = false;
            #[cfg(feature = "steps")]
            rt::service::step_detail(1300 + u64::from(self.core.index.last_work));
            #[cfg(feature = "steps")]
            if let Some((dead, steps)) = self.core.index.take_compaction() {
                rt::println!("layerd: arena compacted: {dead} dead bytes in {steps} steps");
            }
            if (more && !self.core.walk_hold) || self.has_jobs() || self.core.reap_runnable() {
                let _ = sys::notify(&self.walk_step, 1);
            }
            return;
        }
        self.reap_turn = true;
        // A change job that does not hold the lock waits while another one does. The commit job
        // of a finished copy is the place after the last of the table.
        let Some(place) = (0..=JOBS)
            .map(|k| (self.next_job + k) % (JOBS + 1))
            .find(|&i| self.runnable(i))
        else {
            return;
        };
        self.next_job = (place + 1) % (JOBS + 1);
        if place == JOBS {
            data::kind(layerd::calls::COMMIT);
            data::detail(layerd::calls::D_COMMIT);
            self.commit_job();
            if self.has_unwaiting_jobs() || self.core.reap_runnable() {
                let _ = sys::notify(&self.walk_step, 1);
            }
            return;
        }
        let gone = self.jobs[place]
            .as_ref()
            .is_some_and(|job| self.slot_of(job.label).is_none());
        if matches!(
            self.jobs[place].as_ref().map(|j| &j.stage),
            Some(Stage::Changing)
        ) {
            // A change job whose session went before its first call is dropped; after it the
            // job runs to its end (its answer goes to nobody) and lets the lock go.
            if gone && !self.changes[place].committed() {
                self.core.change_abandon(&mut self.changes[place]);
                self.jobs[place] = None;
            } else {
                data::kind(layerd::calls::CHANGE);
                data::detail(layerd::calls::D_CHANGE);
                // A rename over a directory is the one that has the detail 3001 (the source over
                // the name after the target went into `work/`): its wall time and its steps are
                // told for the measurement of #922.
                #[cfg(feature = "steps")]
                if place < JOBS && self.changes[place].detail() == 3001 {
                    self.job_clock[place].2 = true;
                }
                self.change_job(place);
                #[cfg(feature = "steps")]
                if place < JOBS {
                    let (born, steps, over_dir) = &mut self.job_clock[place];
                    *steps += 1;
                    if self.jobs[place].is_none() && *born != 0 {
                        if *over_dir {
                            // Told after the step (`measured_step`): the line of the console is
                            // no part of the step it measures.
                            RENAME_OVER_DIR[0].store(
                                rt::time::ticks_to_ns(rt::time::now().saturating_sub(*born)) / 1000,
                                core::sync::atomic::Ordering::Relaxed,
                            );
                            RENAME_OVER_DIR[1]
                                .store(u64::from(*steps), core::sync::atomic::Ordering::Relaxed);
                        }
                        *born = 0;
                    }
                }
            }
        } else if let Some(job) = self.jobs[place].take() {
            if gone {
                if let Stage::Opening(cont) = job.stage {
                    self.core.post_place = place;
                    self.core.open_abandon(cont);
                }
            } else {
                data::kind(layerd::calls::ADVANCE);
                data::detail(layerd::calls::D_ADVANCE);
                self.core.in_job = true;
                self.jobs[place] = self.advance(place, job);
                self.core.in_job = false;
                #[cfg(feature = "steps")]
                if place < JOBS {
                    let (born, steps, _) = &mut self.job_clock[place];
                    *steps += 1;
                    if self.jobs[place].is_none() && *born != 0 {
                        let ms = rt::time::ticks_to_ns(rt::time::now().saturating_sub(*born))
                            / 1_000_000;
                        if ms >= 200 {
                            rt::println!(
                                "layerd: a job of the loop at place {place} took {ms} ms in {steps} steps"
                            );
                        }
                        *born = 0;
                    }
                }
            }
        }
        if self.has_unwaiting_jobs() || self.core.reap_runnable() {
            let _ = sys::notify(&self.walk_step, 1);
        }
    }

    /// A job of the table or the commit job has work.
    fn has_jobs(&self) -> bool {
        self.commit || self.jobs.iter().any(Option::is_some)
    }

    fn runnable(&self, place: usize) -> bool {
        if place == JOBS {
            return self.commit
                && !self.commit_waits
                && !self.core.walk_hold
                && (self.changes[JOBS].holds_lock() || !self.core.change_locked());
        }
        match self.jobs[place].as_ref() {
            None => false,
            // A job that waits for the data thread has nothing to do until it answers.
            Some(job) if job.waits => false,
            Some(job) if matches!(job.stage, Stage::Changing) => {
                !self.core.walk_hold
                    && (self.changes[place].holds_lock() || !self.core.change_locked())
            }
            Some(_) => true,
        }
    }

    /// A job or the commit job has work that is not the wait for the data thread: the loop asks
    /// itself for the next step while one has, and the answer of the thread asks for it otherwise.
    fn has_unwaiting_jobs(&self) -> bool {
        let held = self.core.walk_hold;
        (self.commit && !held && !self.commit_waits)
            || self
                .jobs
                .iter()
                .flatten()
                .any(|j| !j.waits && !(held && matches!(j.stage, Stage::Changing)))
    }

    /// One step of the change job in `place`; the job is answered when its last call is made.
    fn change_job(&mut self, place: usize) {
        // Current before the step that may reserve a copy up (`Core::copies_held`).
        let held = self.holds_copies();
        let Some(job) = self.jobs[place].as_ref() else {
            return;
        };
        #[cfg(feature = "steps")]
        rt::service::step_detail(self.changes[place].detail());
        let c = Client {
            owner: job.label,
            who: &job.who,
        };
        let mut w = proto_wire::Writer::new();
        self.core.copies_held = held;
        // The orders of the step are for the level of the request of the job.
        self.core.volume.level = job.level;
        // The calls of the step are orders of the change thread when it runs (the break
        // `break-layerd-change-in-loop` keeps them in the loop).
        self.core.posting_changes =
            changethread::running() && !cfg!(feature = "break-layerd-change-in-loop");
        let stepped = self.core.change_step(&c, &mut self.changes[place], &mut w);
        self.core.posting_changes = false;
        let none = rt::handle::Outgoing::new;
        match stepped {
            ChangeStep::Wait => self.lend_sync(),
            ChangeStep::More | ChangeStep::Walking => {}
            // The order is at the change thread: the job waits for its answer (the notification of
            // the thread clears the mark, `LABEL_DATA`).
            ChangeStep::Posted => {
                if let Some(job) = self.jobs[place].as_mut() {
                    job.waits = true;
                }
            }
            ChangeStep::Done(result) => {
                let Some(job) = self.jobs[place].take() else {
                    return;
                };
                // The probe of a change the service carried out and did not answer: the volume
                // has the change, the program has no reply.
                #[cfg(feature = "probe-restart")]
                if result.is_ok() && self.die_after[place] {
                    rt::println!(
                        "layerd: probe-restart: the service ends after the change, before the answer"
                    );
                    sys::process_exit(1);
                }
                self.lend_sync();
                // A change that reserved a copy has a copy for the worker, and the line that says so
                // goes before the answer, so a program that has the answer has the line too.
                self.pump();
                // A change that needs a new block of file numbers has asked for the write of
                // COMPOSITION: it goes to the worker now that the lock is free.
                // The write of the counter of numbers a change asked for goes to the copy thread in
                // a step of its own (the copy of the composition into the order is a few thousand
                // ticks).
                if self.core.hash.ino_wanted.is_some() {
                    let _ = sys::notify(&self.walk_step, 1);
                }
                self.kick_squash();
                #[cfg(feature = "probe-waits")]
                self.probe_done(
                    job.label,
                    match &result {
                        Ok(_) => (reply_code(w.as_bytes()), false),
                        Err(status) => (reply_code(&proto_wire::reply(*status)), false),
                    },
                );
                let _ = match result {
                    Ok(Done::Written) => job.pending.answer(w.as_bytes(), none()),
                    Ok(Done::Continue(_)) => unreachable!(),
                    Err(status) => job.pending.answer(&proto_wire::reply(status), none()),
                };
            }
        }
    }

    /// The copies the table has queued go to the worker thread, as many as it takes.
    fn pump(&mut self) {
        let mut sent = false;
        while let Some(order) = self.core.copies.next_order() {
            worker::publish(&order);
            sent = true;
        }
        self.note_copies("queued");
        if sent {
            self.tell_place();
        }
        if sent && let Some(kick) = &self.kick {
            let _ = sys::notify(kick, 1);
            // The deliberate break `break-layerd-copy-in-loop`: the copy is made here, in this step.
            #[cfg(feature = "break-layerd-copy-in-loop")]
            {
                worker::inline();
                self.copies_ended();
            }
        }
    }

    /// The counters of the copies, a line when one of them moved: the probes read it (a read open
    /// makes no copy, two writers of one file make one).
    fn note_copies(&mut self, what: &str) {
        if !cfg!(feature = "probe-copies") {
            return;
        }
        let t = &self.core.copies;
        let seen = (t.reserved, t.committed, t.dropped, t.failed);
        if seen == self.copy_seen {
            return;
        }
        self.copy_seen = seen;
        rt::println!(
            "layerd: copies {what}: {} reserved, {} made visible, {} dropped, {} failed",
            seen.0,
            seen.1,
            seen.2,
            seen.3
        );
    }

    /// The levels lent to the worker thread and the hasher thread (`rt::lend`), from the state of
    /// the loop: the highest level of the requests behind the work queued for each. The loop calls
    /// this after every request and every notification: the cheap questions come first and the
    /// dearer ones (a walk of the table of the change jobs) only when they are still open. Each
    /// reason (`layerd::lent::Reason`) holds one level in the counts: `add` when it has one that
    /// it did not, `remove` when it goes, and the thread is given a new level only when the
    /// highest changes.
    fn lend_sync(&mut self) {
        let t_lend = layerd::stamps::begin();
        self.lend_sync_inner();
        layerd::stamps::end(layerd::stamps::LEND, t_lend);
    }

    fn lend_sync_inner(&mut self) {
        let mut wants = layerd::lent::Wants {
            copy: self.waiters.highest_copy_level(),
            commit_busy: worker::commit_busy(),
            ..layerd::lent::Wants::default()
        };
        self.build_lent = self.build_wants();
        wants.ops = self.ops_level().max(self.build_lent);
        wants.change_waits = self.core.copies.full()
            || self.core.hash.ino_wanted.is_some()
            || self.change_waits_for_a_write();
        if wants.change_waits {
            wants.jobs = self.jobs_level();
        }
        if self.order_waits_for_the_worker() {
            wants.order = self.order_level();
        }
        // The level of a thread that served orders stays at the highest of them until the beat of
        // the service (`maintenance`), and from the beat on at the highest of the orders still
        // open: the change of a level is a call of the kernel (some thousand ticks), and the
        // orders of one request after another ask the same level again and again. An idle thread
        // at a high level takes no time.
        let posted = self.core.volume.take_posted_levels();
        self.data_sticky = self.data_sticky.max(posted[0]);
        self.changes_sticky = self.changes_sticky.max(posted[1]);
        // Who waits behind the orders of the change thread lends it its level, and the data file
        // service is told, where an order sent already keeps the level it came with
        // (`lent::Told` says when the call is made).
        let waiting = self.waiting_level();
        if let Some(level) =
            self.data_told
                .due(waiting, changethread::answered(), self.walk_goes_on())
        {
            changethread::lend_data(level);
        }
        if self.core.hash.walk_on {
            wants.walk_write = waiting;
        }
        // An order the build posted before a program came to wait for it goes on at that program's
        // level too.
        wants.data = layerd::lent::data(self.data_sticky, self.build_lent);
        wants.changes = self.changes_sticky.max(waiting);
        // Nothing moved since the last look and no change of level waits for the kernel: this is
        // the case in the step of nearly every request.
        let now = (wants.worker(), wants.hasher(), wants.data, wants.changes);
        if now == self.lent_now
            && self.worker_lend.pending().is_none()
            && self.hasher_lend.pending().is_none()
            && self.data_lend.pending().is_none()
            && self.changes_lend.pending().is_none()
        {
            return;
        }
        self.lent_now = now;
        let worker = &mut self.worker_lend;
        self.worker_held.sync(wants.worker(), |step| match step {
            layerd::lent::Step::Add(level) => drop(worker.add(level)),
            layerd::lent::Step::Remove(level) => drop(worker.remove(level)),
        });
        let hasher = &mut self.hasher_lend;
        self.hasher_held.sync([wants.hasher()], |step| match step {
            layerd::lent::Step::Add(level) => drop(hasher.add(level)),
            layerd::lent::Step::Remove(level) => drop(hasher.remove(level)),
        });
        let data = &mut self.data_lend;
        self.data_held.sync([wants.data()], |step| match step {
            layerd::lent::Step::Add(level) => drop(data.add(level)),
            layerd::lent::Step::Remove(level) => drop(data.remove(level)),
        });
        let changes_lend = &mut self.changes_lend;
        self.changes_held.sync([wants.changes], |step| match step {
            layerd::lent::Step::Add(level) => drop(changes_lend.add(level)),
            layerd::lent::Step::Remove(level) => drop(changes_lend.remove(level)),
        });
        let before = self.worker_lend.changes()
            + self.hasher_lend.changes()
            + self.data_lend.changes()
            + self.changes_lend.changes();
        worker::lend(&mut self.worker_lend);
        hasher::lend(&mut self.hasher_lend);
        datathread::lend(&mut self.data_lend);
        changethread::lend(&mut self.changes_lend);
        let changes = self.worker_lend.changes()
            + self.hasher_lend.changes()
            + self.data_lend.changes()
            + self.changes_lend.changes();
        if changes != before && cfg!(feature = "hold-lines") {
            rt::println!(
                "layerd: lend changed the level {changes} times so far, the worker at {}, the hasher at {}, at {} ms of uptime",
                self.worker_lend.level(),
                self.hasher_lend.level(),
                uptime_ms()
            );
        }
    }

    /// The level of who waits behind the orders of the change thread (`lent::waiting`).
    fn waiting_level(&self) -> u8 {
        let walking = self.walk_goes_on();
        let walk = if walking {
            self.waiters.highest_level_of(copy::Event::Walk)
        } else {
            0
        };
        layerd::lent::waiting(
            walking,
            walk,
            self.core.change_locked(),
            changethread::level_behind(),
            self.jobs
                .iter()
                .enumerate()
                .filter_map(|(place, job)| match job {
                    Some(job) if matches!(job.stage, Stage::Changing) => {
                        Some((job.level, self.changes[place].holds_lock()))
                    }
                    _ => None,
                }),
        )
    }

    /// The level of the build of the index now (`lent::build`).
    fn build_wants(&self) -> u8 {
        layerd::lent::build(
            self.core.state == State::Starting,
            datathread::build_level(self.waiters.highest_level_of(copy::Event::Ready)),
        )
    }

    /// The highest level of the long operations of clients that run: a FREEZE up to the seal of its
    /// layer, a CHECK, a ROLLBACK, a REMOVE or a SQUASH, and of the clients that wait for a seal
    /// with SEALED (a FREEZE answers at its commit). 0 with none.
    fn ops_level(&self) -> u8 {
        let freeze = if self.freeze_op.is_some() {
            self.freeze_level
        } else {
            0
        };
        let check = if self.check_op.is_some() {
            self.check_level
        } else {
            0
        };
        let layer = self.layer_op.as_ref().map_or(0, |o| o.level);
        freeze.max(check).max(layer).max(self.seal_waits.level())
    }

    /// The highest level of the change jobs the loop holds. 0 with none.
    fn jobs_level(&self) -> u8 {
        self.jobs
            .iter()
            .flatten()
            .map(|j| j.level)
            .max()
            .unwrap_or(0)
    }

    /// The level of the FREEZE, ROLLBACK or REMOVE whose write is ordered or at the worker.
    fn order_level(&self) -> u8 {
        let freeze = if self.freeze_op.is_some() && self.freeze_frozen.is_none() {
            self.freeze_level
        } else {
            0
        };
        let layer = self.layer_op.as_ref().map_or(0, |o| {
            if o.phase == OpPhase::Commit && matches!(o.kind, OpKind::Rollback | OpKind::Remove) {
                o.level
            } else {
                0
            }
        });
        freeze.max(layer)
    }

    /// A FREEZE, a ROLLBACK or a REMOVE has its write of COMPOSITION ordered or at the worker, and
    /// the client waits for it (a SQUASH runs in the core and does not use the worker).
    fn order_waits_for_the_worker(&self) -> bool {
        let freeze = self.freeze_op.is_some() && self.freeze_frozen.is_none();
        let layer = self.layer_op.as_ref().is_some_and(|o| {
            o.phase == OpPhase::Commit && matches!(o.kind, OpKind::Rollback | OpKind::Remove)
        });
        freeze || layer
    }

    /// A change job waits for the lock while a write of COMPOSITION holds it (a FREEZE, a ROLLBACK or
    /// REMOVE, or a commit of the hasher's).
    fn change_waits_for_a_write(&self) -> bool {
        let held = self.core.holder();
        self.jobs.iter().any(Option::is_some)
            && (held == layerd::names::FREEZE_LOCK + 1 || held == layerd::hashing::COMMIT_LOCK + 1)
    }

    /// The worker has ended copies: the table is told, and the commit job starts for the first.
    fn copies_ended(&mut self) {
        while let Some(ended) = worker::collect() {
            if ended.code != 0 {
                rt::println!(
                    "layerd: the copy of a file up failed with the code {}",
                    ended.code
                );
            }
            if !self.core.copies.ended(ended) {
                rt::println!("layerd: a copy that is not in work ended");
            }
        }
        // The end of a write (its line and its result), and the levels of the threads with the look
        // for the next work, are each a step of its own: together they came near the gate (#1817).
        self.pumped = true;
        if self.freeze_ended() {
            // The lock of the changes is free: a change that waited for it goes on, and so do the
            // moves of a SQUASH.
            if self.has_jobs() {
                let _ = sys::notify(&self.walk_step, 1);
            }
            let _ = sys::notify(&self.ended_step, 1);
            return;
        }
        #[cfg(feature = "steps")]
        rt::service::step_detail(1110);
        self.lend_sync();
        if self.core.state == State::Starting && self.core.build_waits() && !self.core.raising() {
            let _ = sys::notify(&self.step, 1);
        }
        self.hash_pump();
        self.next_commit();
        self.kick_squash();
    }

    /// The worker has ended a write of COMPOSITION. A FREEZE switches the live layer, lets the lock
    /// go and starts the wait for the seal of the layer it froze; any other write (a seal, a flag,
    /// the raise of the root) is the loop's own (`hashing`). True when a write has ended: the caller
    /// looks for the next work (`hash_pump`, `kick_squash`).
    fn freeze_ended(&mut self) -> bool {
        let Some(ended) = worker::collect_freeze() else {
            return false;
        };
        // The data service walks its volume and did nothing: the write stays ordered for the changes
        // that depend on it (they answer WALKING), the thread is free, and the write is sent again 50 ms
        // later or at the next notice after it.
        let walk_known = self.core.hash.walk_on;
        if self
            .core
            .commit_returned(ended.code, rt::time::now(), walk_retry_ticks())
        {
            if !walk_known {
                rt::println!("layerd: a write of COMPOSITION came back WALKING");
            }
            drop(ended);
            self.answer_waiting_changes_walking();
            if self.has_jobs() {
                let _ = sys::notify(&self.walk_step, 1);
            }
            return false;
        }
        self.note_hold();
        // The hasher waits while a write is ordered or under way: it goes on now.
        hasher::kick();
        if ended.sync_failed {
            rt::println!("layerd: the sync of COMPOSITION after the rename failed");
        }
        if ended.read_only_failed {
            rt::println!("layerd: READ_ONLY for the frozen layer was refused");
        }
        if self.core.hash.committing {
            if let Err(code) = self.core.write_done(&ended) {
                rt::println!("layerd: the write of COMPOSITION failed with the code {code}");
            }
            // The place of the write goes back to the thread: the next order may be made.
            drop(ended);
            // The root raised during the build: the lines, and the build goes on.
            while let Some(e) = self.core.hash.pop_event() {
                if let layerd::hashing::Event::Raised(n, live) = e {
                    rt::println!(
                        "layerd: layer {n:02} does not match its manifest, the root is raised to {live:02}"
                    );
                } else {
                    self.core.hash.push_event(e);
                    break;
                }
            }
            if self.core.state == State::Starting {
                let _ = sys::notify(&self.step, 1);
            }
            return true;
        }
        if self
            .layer_op
            .as_ref()
            .is_some_and(|o| o.phase == OpPhase::Commit)
        {
            self.layer_op_committed(ended);
            return true;
        }
        let result = self.core.freeze_done(&ended);
        drop(ended);
        match result {
            Ok((frozen, live)) => {
                rt::println!("layerd: froze layer {frozen:02}, live layer {live:02}")
            }
            Err(code) => rt::println!("layerd: the freeze failed with the code {code}"),
        }
        if let Some((label, key)) = self.freeze_op {
            if let Some((who, pending)) = self.freeze_cancel.take()
                && who == label
                && let Some(place) = self.slot_of(label)
            {
                // The client cancelled while the worker had the job: READY with what is done (the
                // layer unsealed, the seal goes on), or CANCELLED when the job failed before its
                // commit.
                let mut w = proto_wire::Writer::new();
                let _ = match layerd::freeze::cancel_later(result) {
                    layerd::freeze::Cancel::Ready(done) => {
                        let mut body = proto_wire::Writer::new();
                        let _ = self.freeze_record(done).write(&mut body);
                        proto_wire::long::Reply::Ready(body.as_bytes()).write(&mut w)
                    }
                    _ => proto_wire::long::Reply::Cancelled.write(&mut w),
                };
                if let Some(rec) = self.sessions[place].as_mut() {
                    self.ops.finish(&mut rec.long, label, key);
                }
                self.freeze_op = None;
                self.freeze_frozen = None;
                let _ = pending.answer(w.as_bytes(), rt::handle::Outgoing::new());
            } else if self.slot_of(label).is_some() {
                match result {
                    // FREEZE answers at the commit, the layer unsealed: the operator waits for the
                    // seal with SEALED. Before #839 the reply waited for it (`hash_pump`).
                    Ok(done) if cfg!(feature = "break-layerd-freeze-waits-seal") => {
                        self.freeze_frozen = Some(done)
                    }
                    Ok(done) => self.freeze_finish(Ok(done)),
                    Err(code) => self.freeze_finish(Err(code)),
                }
            } else {
                // The client went while the worker had the job: nobody takes the result.
                self.freeze_op = None;
            }
        }
        true
    }

    /// The `Frozen` record of a freeze that ended with the layers `frozen` and `live`.
    fn freeze_record(&self, done: (u8, u8)) -> l::Frozen {
        self.core.freeze_record(done)
    }

    /// Orders a write of COMPOSITION at the copy thread; the time the lock of the changes is held
    /// for it starts here.
    fn send_commit(&mut self, kind: layerd::commit::Kind) -> bool {
        let sent = worker::publish_commit(&self.core.composition, kind);
        if sent {
            self.commit_at = rt::time::now();
            // While the write is ordered the worker works at the level of the request it serves.
            self.lend_sync();
        }
        sent
    }

    /// The write ended: how long the lock was held for it (from the order to the end), and how
    /// long of that the order waited for the thread; told when either is the longest so far (the
    /// gate of `cargo xtask layer-steps` reads the lines).
    fn note_hold(&mut self) {
        let now = rt::time::now();
        let held = now.saturating_sub(self.commit_at);
        let waited = worker::commit_taken()
            .saturating_sub(self.commit_at)
            .min(held);
        // The longest hold of each kind of write, told apart: a SQUASH and the drops of a removal
        // hold the lock longer than the writes of a freeze, and the lines say how long.
        let kind = worker::commit_kind();
        if held > self.kind_max[kind] && cfg!(feature = "steps") {
            self.kind_line = Some((kind, held));
            let _ = sys::notify(&self.walk_step, 1);
        }
        if cfg!(feature = "hold-lines") {
            if self.hold_count < HOLD_RING {
                let at = (self.hold_first + self.hold_count) % HOLD_RING;
                self.hold_ring[at] = (kind as u8, held, waited, uptime_ms());
                self.hold_count += 1;
                let _ = sys::notify(&self.walk_step, 1);
            } else {
                self.hold_lost += 1;
            }
        }
        self.kind_max[kind] = self.kind_max[kind].max(held);
        if (held > self.hold_max || waited > self.wait_max) && cfg!(feature = "steps") {
            // The line goes out in a step of its own (a line of the console is a few thousand
            // ticks).
            self.hold_line = Some((held, waited));
            let _ = sys::notify(&self.walk_step, 1);
        }
        self.hold_max = self.hold_max.max(held);
        self.wait_max = self.wait_max.max(waited);
    }

    /// The write of a ROLLBACK or a REMOVE is made at the copy thread.
    fn layer_op_committed(&mut self, ended: worker::EndedRef) {
        let Some(op) = self.layer_op else {
            return;
        };
        let read_only_failed = ended.read_only_failed;
        match op.kind {
            OpKind::Rollback => match self.core.rollback_done(&ended) {
                Ok(live) => {
                    rt::println!(
                        "layerd: rolled back, live layer {live:02}, building the index again"
                    );
                    if let Some(o) = self.layer_op.as_mut() {
                        o.phase = OpPhase::Rebuild;
                    }
                    self.rebuilding = true;
                    self.rebuild_at = rt::time::now();
                    let _ = sys::notify(&self.step, 1);
                }
                Err(code) => {
                    rt::println!("layerd: the rollback failed with the code {code}");
                    self.layer_op_result(Err(code));
                }
            },
            OpKind::Squash => {}
            OpKind::Remove => match self.core.remove_done(&ended) {
                Ok(()) => {
                    rt::println!("layerd: {} layers are being removed", op.count);
                    self.layer_op_result(Ok(op.count));
                }
                Err(code) => {
                    rt::println!("layerd: the removal failed with the code {code}");
                    self.layer_op_result(Err(code));
                }
            },
        }
        drop(ended);
        if read_only_failed {
            rt::println!("layerd: READ_ONLY for a layer was refused");
        }
    }

    /// The operation ended: it holds nothing from now on, and its result waits for the TAKE of the
    /// session (`finished`), or nobody takes it.
    fn layer_op_result(&mut self, result: Result<u32, u32>) {
        let Some(op) = self.layer_op.take() else {
            return;
        };
        if op.label == 0 {
            return;
        }
        let body = result.and_then(|value| self.layer_body(op.kind, value));
        self.finish_now(op.label, op.key, body);
    }

    /// The record of a finished ROLLBACK, REMOVE or SQUASH.
    fn layer_body(&self, kind: OpKind, value: u32) -> Result<([u8; FINISHED_BODY], usize), u32> {
        let mut body = proto_wire::Writer::new();
        let written = match kind {
            OpKind::Rollback => l::write_live(value, &mut body),
            OpKind::Remove => l::write_removed(value, &mut body),
            OpKind::Squash => {
                let layer = self.core.composition.layer(value as u8);
                let (root, chain) = layer
                    .and_then(|x| x.root.zip(x.chain))
                    .unwrap_or(([0; l::DIGEST_LEN], [0; l::DIGEST_LEN]));
                l::Sealed {
                    number: value,
                    root,
                    chain,
                }
                .write(&mut body)
            }
        };
        written.map_err(|_| l::INVALID)?;
        body_of(&body)
    }

    /// The freeze ended (sealed, or failed): the operation holds nothing, and its result waits for
    /// the TAKE of the session.
    fn freeze_finish(&mut self, result: Result<(u8, u8), u32>) {
        let Some((label, key)) = self.freeze_op.take() else {
            return;
        };
        self.freeze_frozen = None;
        if self.slot_of(label).is_none() {
            return;
        }
        let record = result.map(|done| self.freeze_record(done));
        let kept = self.finished.put_with(label, key, |buf| {
            let record = record?;
            let mut w = proto_wire::Writer::new();
            record.write(&mut w).map_err(|_| l::INVALID)?;
            let bytes = w.as_bytes();
            buf[..bytes.len()].copy_from_slice(bytes);
            Ok(bytes.len())
        });
        self.told_or_lost(kept, label, key);
    }

    /// The key of a new long operation of the session in `place`; BUSY when the session holds its
    /// most (`queue::HELD_MAX`) or the service has no place left.
    fn new_key(&mut self, place: usize, label: u64) -> Result<u64, u32> {
        let rec = self.sessions[place].as_mut().ok_or(l::NOT_ALLOWED)?;
        let held = rec.long.count();
        layerd::queue::new_key(held, || self.ops.start(&mut rec.long, label).ok())
    }

    /// Tells the session of a result that was kept. The table of results has a place for each long
    /// operation, so a result it did not take is a fault of the service: its client's TAKE would
    /// stay ARMED for ever, and the line says which operation it was.
    fn told_or_lost(&mut self, kept: bool, label: u64, key: u64) {
        if kept {
            self.ops.tell(label, key);
        } else {
            rt::println!("layerd: the result of a long operation {key:#x} was lost");
            debug_assert!(kept, "a result of a long operation was lost");
        }
    }

    /// Keeps a result for the TAKE of its session and tells the session.
    fn finish_now(
        &mut self,
        label: u64,
        key: u64,
        result: Result<([u8; FINISHED_BODY], usize), u32>,
    ) {
        if self.slot_of(label).is_none() {
            return;
        }
        let kept = self.finished.put(label, key, result);
        self.told_or_lost(kept, label, key);
    }

    /// The result of the operation `key` of the session `label`, if it has ended.
    fn take_finished(&mut self, label: u64, key: u64) -> Option<Finished> {
        self.finished.take(label, key)
    }

    /// The reply of an operation that ended: READY with its record, or the refusal.
    fn finished_reply(&mut self, place: usize, f: Finished, r: &mut Request<'_>) -> Answer {
        if let Some(rec) = self.sessions[place].as_mut() {
            self.ops.finish(&mut rec.long, f.label, f.key);
        }
        match f.result {
            Ok((bytes, n)) => long_answer(r, proto_wire::long::Reply::Ready(&bytes[..n])),
            Err(code) => st(code),
        }
    }

    /// ROLLBACK and REMOVE: the selector, then the order (`order`).
    fn layer_change(&mut self, kind: OpKind, label: u64, r: &mut Request<'_>) -> Answer {
        let selector = match l::read_select(r.body(), l::ALLOW_STACK) {
            Ok(s) => s,
            Err(e) => return Answer::Status(e),
        };
        let order = match kind {
            OpKind::Rollback => layerd::queue::Order::Rollback(selector),
            OpKind::Remove => layerd::queue::Order::Remove(selector),
            OpKind::Squash => return st(l::INVALID),
        };
        self.order(label, order, r)
    }

    /// FREEZE, ROLLBACK, REMOVE and SQUASH: a key for the long operation, then the order starts at
    /// once, is refused with the code of its cause, or waits for its turn in the queue. BUSY when the
    /// session holds its most keys (`queue::HELD_MAX`), has an order in the queue already, or the
    /// queue or the table of long operations is full. The client gets the key
    /// in all the cases but the refusal, and TAKE tells it how the order ended.
    fn order(&mut self, label: u64, order: layerd::queue::Order, r: &mut Request<'_>) -> Answer {
        let Some(place) = self.slot_of(label) else {
            return st(l::NOT_ALLOWED);
        };
        if self.kick.is_none() {
            return st(l::NO_STORE);
        }
        let key = match self.new_key(place, label) {
            Ok(key) => key,
            Err(code) => return st(code),
        };
        let go = if self.queue.is_empty() {
            self.order_go(label, key, r.level(), &order)
        } else {
            Go::Busy
        };
        match go {
            Go::Started => {}
            Go::Refused(code) => {
                self.order_forget(place, label, key);
                return st(code);
            }
            Go::Busy => {
                if self.queue.push(label, key, r.level(), order).is_err() {
                    self.order_forget(place, label, key);
                    return st(l::BUSY);
                }
                let what = match order {
                    layerd::queue::Order::Freeze { .. } => "freeze",
                    layerd::queue::Order::Rollback(_) => "rollback",
                    layerd::queue::Order::Remove(_) => "removal",
                    layerd::queue::Order::Squash(..) => "squash",
                };
                rt::println!(
                    "layerd: a {what} waits for its turn, {} in the queue",
                    self.queue.len()
                );
                // The order that waits lends nothing: it has no write at the worker yet.
                self.lend_sync();
            }
        }
        long_answer(r, proto_wire::long::Reply::Wait(key))
    }

    /// The key of an order that did not start or wait goes back.
    fn order_forget(&mut self, place: usize, label: u64, key: u64) {
        if let Some(rec) = self.sessions[place].as_mut() {
            self.ops.finish(&mut rec.long, label, key);
        }
    }

    /// Starts an order if the service is free for it.
    fn order_go(&mut self, label: u64, key: u64, level: u8, order: &layerd::queue::Order) -> Go {
        use layerd::queue::Order;
        match order {
            Order::Freeze { note, len } => {
                self.freeze_go(label, key, level, &note[..usize::from(*len)])
            }
            Order::Rollback(s) => self.layer_go(OpKind::Rollback, label, key, level, s),
            Order::Remove(s) => self.layer_go(OpKind::Remove, label, key, level, s),
            Order::Squash(from, to) => self.squash_go(label, key, level, from, to),
        }
    }

    /// Asks for a step of its own that starts the order that waits first. The requests, the
    /// notifications and the end of a session only send this: the start itself (the decision under
    /// the lock, the write that goes to the worker) never runs inside their steps.
    fn kick_orders(&mut self) {
        if !self.queue.is_empty() && !self.order_kicked {
            self.order_kicked = true;
            let _ = sys::notify(&self.order_step, 1);
        }
    }

    /// The step of the orders that wait: the first of them starts, or is refused with the code of
    /// its cause (the refusal is its result at TAKE), or waits on. One order at most; when a
    /// refusal leaves others waiting, the next step is asked for.
    fn order_step(&mut self) {
        self.order_kicked = false;
        let was_holding = core::mem::take(&mut self.holding);
        let Some(w) = self.queue.front() else {
            return;
        };
        match self.order_go(w.label, w.key, w.level, &w.order) {
            Go::Busy => {
                if self.patience.spent(&w, &self.held(), uptime_ms()) {
                    self.queue.pop();
                    self.queued_refused(&w, l::BUSY);
                    self.kick_orders();
                    return;
                }
                // The service's own check of all the layers gives way to an order of an operator that
                // nothing else holds back: its job at the hasher is told to stop (the same path a
                // CHECK of a session takes to replace it), the layer it had not finished is kept and
                // the next check goes on from it at a quiet moment.
                self.check_gives_way(&w.order);
                // Jobs alone are in the way: no new job is taken until they have ended, and the end
                // of the last one asks for this step again (`notification`).
                self.holding = self.quiescing();
                if self.holding && !was_holding && self.has_jobs() {
                    let what = match w.order {
                        layerd::queue::Order::Remove(_) => "remove",
                        layerd::queue::Order::Freeze { .. } => "freeze",
                        _ => "rollback",
                    };
                    rt::println!(
                        "layerd: a {what} holds new jobs, {} in flight",
                        self.jobs_in_flight()
                    );
                }
            }
            // The index is built again (a ROLLBACK before it) or not built yet: the order
            // waits for the build, which ends by itself.
            Go::Refused(l::STARTING) => {}
            // The order holds the lock now: the next one waits for its end.
            Go::Started => {
                self.queue.pop();
            }
            Go::Refused(code) => {
                self.queue.pop();
                self.queued_refused(&w, code);
                self.kick_orders();
            }
        }
    }

    /// The check of the service gives way to the order at the head of the queue when nothing but it
    /// (and the jobs, which end by themselves) holds the order back. A check of a session, a seal, the
    /// reaper and the build of the index do not give way: the order waits for them and keeps no job out.
    fn check_gives_way(&mut self, order: &layerd::queue::Order) {
        let h = self.held();
        if h.layer_op
            || h.freeze_op
            || self.check_op.is_some()
            || h.composition
            || h.sealing
            || h.reaping
            || h.building
        {
            return;
        }
        let Some(layer) = self.core.check_yield_to_order(order) else {
            return;
        };
        let what = match order {
            layerd::queue::Order::Freeze { .. } => "freeze",
            layerd::queue::Order::Rollback(_) => "rollback",
            layerd::queue::Order::Remove(_) => "remove",
            layerd::queue::Order::Squash(..) => "squash",
        };
        self.check_gave_way(what, layer);
    }

    /// The service's own check of all the layers gives way to a seal queued behind its job: the seal
    /// is what a client waits for after its FREEZE.
    fn check_gives_way_to_seal(&mut self) {
        self.sync_jobs();
        if let Some(place) = self.core.check_ordered_behind_seal() {
            if hasher::withdraw_job(place) {
                self.core.check_unqueued(place);
                return;
            }
            // The hasher took it meanwhile.
            self.sync_jobs();
        }
        if let Some(layer) = self.core.check_yield_to_seal() {
            self.check_gave_way("seal", layer);
        }
    }

    /// The end of a check of the service that gave way: its job at the hasher is told to stop, and
    /// the check is due again as before it began.
    fn check_gave_way(&mut self, what: &'static str, layer: u8) {
        for place in 0..layerd::turns::PLACES {
            if self.core.hash.jobs.get(place).is_some_and(|m| m.cancelled) {
                hasher::cancel_job(place);
            }
        }
        self.last_check_ns = self.prev_check_ns;
        // The line takes a step of its own, as the other lines of the hash jobs do (#1250).
        self.core
            .hash
            .push_event(layerd::hashing::Event::CheckGaveWay(what, layer));
        let _ = sys::notify(&self.walk_step, 1);
    }

    /// What holds the order that waits first, as flags.
    fn held(&self) -> layerd::queue::Held {
        layerd::queue::Held {
            layer_op: self.layer_op.is_some(),
            freeze_op: self.freeze_op.is_some(),
            check_op: layerd::queue::check_held(
                self.queue.front().as_ref().map(|w| &w.order),
                self.check_op.is_some(),
                self.core.check_in_work(),
            ),
            composition: self.core.hash.committing || !worker::commit_free(),
            sealing: self.core.sealing(),
            reaping: self.core.reaping(),
            jobs: self.has_jobs(),
            copying: self.core.copies.in_work() > 0,
            building: !self.core.walkable(),
        }
    }

    /// The answer of a job for the probe of the waits; an open that succeeded ends the time
    /// between two opens, which is printed when it was long.
    #[cfg(feature = "probe-waits")]
    fn probe_done(&mut self, label: u64, (code, opened): (u32, bool)) {
        let now = uptime_ms();
        answered(label, now, code);
        if opened
            && code == 0
            && let Some(r) = probe().opened(label, now)
        {
            rt::println!(
                "layerd: probe-waits: session {} took {} ms between two opens at {now} ms: {:?} of {:?}, longest unbroken {:?}",
                label as u16,
                r.total,
                r.parts,
                layerd::probewaits::NAMES,
                r.longest
            );
        }
    }

    /// The queue holds new jobs: its first order is a FREEZE, a ROLLBACK or a REMOVE that waits for
    /// the jobs in flight alone (`queue::quiescing`). Both places that take a job ask this and answer
    /// STARTING (the cause `Order`), which the programs ask again.
    fn quiescing(&self) -> bool {
        // The deliberate break: no job is ever held for an order.
        if cfg!(feature = "break-layerd-no-quiesce") {
            return false;
        }
        layerd::queue::quiescing(self.queue.front().as_ref().map(|w| &w.order), &self.held())
    }

    /// A ROLLBACK or REMOVE waits behind the copies up in work: no new copy up starts.
    fn holds_copies(&self) -> bool {
        if cfg!(feature = "break-layerd-no-quiesce") {
            return false;
        }
        layerd::queue::holds_copies(self.queue.front().as_ref().map(|w| &w.order), &self.held())
    }

    /// The jobs in flight: the places of the table that are taken and the commit job.
    fn jobs_in_flight(&self) -> usize {
        self.jobs.iter().flatten().count() + usize::from(self.commit)
    }

    /// The pair of STATUS that says what the first order waits for: the orders in the queue and
    /// the cause (`queue::waits`).
    fn order_wait(&self) -> (u8, u8) {
        let head = self.queue.front();
        (
            self.queue.len() as u8,
            layerd::queue::waits(head.as_ref().map(|w| &w.order), &self.held()),
        )
    }

    /// An order that waited was refused when its turn came: the result is the refusal, and the
    /// client that waits is told.
    fn queued_refused(&mut self, w: &layerd::queue::Waiting, code: u32) {
        self.finish_now(w.label, w.key, Err(code));
    }

    /// ROLLBACK and REMOVE: the decision under the lock of the changes, the order to the copy
    /// thread, and the long operation under the key.
    fn layer_go(
        &mut self,
        kind: OpKind,
        label: u64,
        key: u64,
        level: u8,
        selector: &l::Selector,
    ) -> Go {
        if self.layer_op.is_some()
            || self.freeze_op.is_some()
            || self.check_op.is_some()
            || self.core.hash.committing
            || !worker::commit_free()
            || self.has_jobs()
            || self.core.reaping()
        {
            return Go::Busy;
        }
        // The layer the order names is in its seal: the order waits in the queue for it (it is refused
        // only when no seal will come).
        if self.core.seal_pending_for(selector) {
            return Go::Busy;
        }
        let (write, count) = match kind {
            OpKind::Rollback => match self.core.rollback_start(selector) {
                Ok(w) => (w, 0),
                Err(code) => return Go::of(code),
            },
            OpKind::Remove => match self.core.remove_start(selector) {
                Ok(x) => x,
                Err(code) => {
                    self.cancel_seals();
                    return Go::of(code);
                }
            },
            OpKind::Squash => return Go::Refused(l::INVALID),
        };
        let release = |core: &mut CoreOf| {
            if kind == OpKind::Rollback {
                core.rebuilt();
            }
        };
        if self.slot_of(label).is_none() {
            release(self.core);
            return Go::Refused(l::NOT_ALLOWED);
        }
        let sent = worker::publish_commit(&self.core.composition, write);
        self.commit_at = rt::time::now();
        if !sent {
            release(self.core);
            return Go::Busy;
        }
        self.layer_op = Some(LayerOp {
            label,
            key,
            level,
            kind,
            phase: OpPhase::Commit,
            count,
        });
        self.lend_sync();
        if let Some(kick) = &self.kick {
            let _ = sys::notify(kick, 1);
        }
        Go::Started
    }

    /// SQUASH: the range, then the order (`order`).
    fn squash(&mut self, label: u64, r: &mut Request<'_>) -> Answer {
        let (from, to) = match l::read_squash(r.body()) {
            Ok(x) => x,
            Err(e) => return Answer::Status(e),
        };
        self.order(label, layerd::queue::Order::Squash(from, to), r)
    }

    /// SQUASH: the decision, the merge as a job of the hasher, and the long operation under the
    /// key. The rest goes by itself: the write that names the new layer, the moves in the steps of
    /// the loop, the files of the new layer, the write that puts it in the place of the range.
    fn squash_go(
        &mut self,
        label: u64,
        key: u64,
        level: u8,
        from: &l::Selector,
        to: &l::Selector,
    ) -> Go {
        if self.layer_op.is_some()
            || self.freeze_op.is_some()
            || self.check_op.is_some()
            || self.core.hash.committing
            || !worker::commit_free()
        {
            return Go::Busy;
        }
        // A flag `damaged` that is not written yet is not in the range the SQUASH reads.
        if self.core.seal_pending_in(from, to) || self.core.flags_pending() {
            return Go::Busy;
        }
        if let Err(code) = self.core.squash_start(from, to, Some(label)) {
            return Go::of(code);
        }
        if self.slot_of(label).is_none() {
            self.core.squash_over(Err(l::NOT_ALLOWED), false);
            return Go::Refused(l::NOT_ALLOWED);
        }
        self.layer_op = Some(LayerOp {
            label,
            key,
            level,
            kind: OpKind::Squash,
            phase: OpPhase::Running,
            count: 0,
        });
        self.hash_pump();
        Go::Started
    }

    /// The moves of a SQUASH go on in the steps of the loop: this asks for the next one.
    fn kick_squash(&self) {
        if self.core.squash.phase == layerd::ops::SqPhase::Moving {
            let _ = sys::notify(&self.walk_step, 1);
        }
    }

    /// The SQUASH of a client ended: its client is told.
    fn squash_tell(&mut self) {
        let Some(op) = self.layer_op else {
            return;
        };
        if op.kind != OpKind::Squash {
            return;
        }
        match self.core.squash.result.take() {
            Some(Ok(())) => {
                let n = u32::from(self.core.squash.n);
                self.layer_op_result(Ok(n));
            }
            Some(Err(code)) => self.layer_op_result(Err(code)),
            None => {}
        }
    }

    /// Moves the hash work between the table of the loop and the thread: the jobs that ended are
    /// taken, the seals and the check that are wanted are ordered, a write of COMPOSITION that is
    /// wanted goes to the commit place, the lines are printed, and the clients that wait for a seal
    /// or a check are told.
    fn hash_pump(&mut self) {
        if !self.ready || self.tail != TAIL_NONE {
            return;
        }
        while let Some(e) = hasher::collect_job() {
            self.core.job_ended(&e);
        }
        // The first block of file numbers is asked for at the start, and written when no change runs.
        self.core.ino_first();
        self.core.hash.ino_hold = self.has_jobs();
        let mut kicked = false;
        let mut commit = false;
        while let Some(order) = self.core.seal_wanted() {
            if hasher::publish_job(&order) {
                kicked = true;
            } else {
                self.core.hash.jobs.free(order.place);
                break;
            }
        }
        self.check_gives_way_to_seal();
        while let Some(order) = self.core.squash_wanted() {
            if hasher::publish_job(&order) {
                kicked = true;
            } else {
                self.core.hash.jobs.free(order.place);
                self.core.squash.job = None;
                break;
            }
        }
        while let Some(order) = self.core.remove_wanted() {
            if hasher::publish_job(&order) {
                kicked = true;
            } else {
                self.core.hash.jobs.free(order.place);
                break;
            }
        }
        if let Some(order) = self.core.check_wanted() {
            if hasher::publish_job(&order) {
                kicked = true;
            } else {
                self.core.hash.jobs.free(order.place);
            }
        }
        if worker::commit_free()
            && let Some(kind) = self.core.write_kind()
        {
            if self.send_commit(kind) {
                commit = true;
            } else {
                self.core.write_abandoned();
            }
        }
        // The hash jobs go to the hasher thread and the writes of COMPOSITION to the copy thread.
        if kicked {
            hasher::kick();
        }
        if commit && let Some(kick) = &self.kick {
            let _ = sys::notify(kick, 1);
        }
        // The deliberate break `break-layerd-hash-in-loop`: a unit of the job is run in each step of the loop (`walk_job`).
        #[cfg(feature = "break-layerd-hash-in-loop")]
        if kicked {
            let _ = sys::notify(&self.walk_step, 1);
        }
        #[cfg(feature = "probe-line-pile")]
        {
            static PILED: core::sync::atomic::AtomicBool =
                core::sync::atomic::AtomicBool::new(false);
            if self.core.hash.has_event()
                && !PILED.swap(true, core::sync::atomic::Ordering::Relaxed)
            {
                self.core.hash.pile_events();
            }
        }
        // One line a step (stafeto#1250): a line of the console is some
        // thousand ticks, and a pile of them takes a step past its bound. The
        // clients are told after the last line. Deliberate breakage
        // `break-layerd-lines-in-one-step`: every line in one step.
        while let Some(e) = self.core.hash.pop_event() {
            use layerd::hashing::Event;
            match e {
                Event::Sealed(n) if cfg!(feature = "hold-lines") => {
                    rt::println!(
                        "layerd: layer {n:02} sealed at {} ms of uptime",
                        uptime_ms()
                    )
                }
                Event::Sealed(n) => rt::println!("layerd: layer {n:02} sealed"),
                Event::SealFailed(n, code) => {
                    rt::println!("layerd: the seal of layer {n:02} failed with the code {code}")
                }
                Event::Damaged(n) => rt::println!("layerd: the check found layer {n:02} damaged"),
                Event::Clean(n, files) if cfg!(feature = "hold-lines") => {
                    rt::println!(
                        "layerd: layer {n:02} checked, {files} files match at {} ms of uptime",
                        uptime_ms()
                    )
                }
                Event::Clean(n, files) => {
                    rt::println!("layerd: layer {n:02} checked, {files} files match")
                }
                Event::CheckFailed(n, code) => {
                    rt::println!("layerd: the check of layer {n:02} failed with the code {code}")
                }
                Event::CheckGaveWay(what, n) => {
                    rt::println!(
                        "layerd: the check of the layers gave way to a {what} at layer {n:02}"
                    )
                }
                Event::Raised(n, live) => rt::println!(
                    "layerd: layer {n:02} does not match its manifest, the root is raised to {live:02}"
                ),
                Event::Removed(n) => rt::println!("layerd: layer {n:02} removed"),
                Event::Squashed(Ok(n)) => rt::println!("layerd: layers squashed into layer {n:02}"),
                Event::Squashed(Err(code)) => {
                    rt::println!("layerd: the squash ended with the code {code}")
                }
                Event::RemoveFailed(n, code) => {
                    rt::println!("layerd: the removal of layer {n:02} failed with the code {code}")
                }
                #[cfg(feature = "probe-line-pile")]
                Event::Piled(n) => {
                    rt::println!("layerd: a piled line {n:02} of the probe of the steps")
                }
            }
            if !cfg!(feature = "break-layerd-lines-in-one-step") && self.core.hash.has_event() {
                let _ = sys::notify(&self.walk_step, 1);
                return;
            }
        }
        self.hash_tell();
        self.squash_tell();
    }

    /// The raise of the root during the build: the write of COMPOSITION goes to the worker.
    fn pump_raise(&mut self) {
        if worker::commit_free()
            && let Some(kind) = self.core.write_kind()
        {
            if self.send_commit(kind) {
                if let Some(kick) = &self.kick {
                    let _ = sys::notify(kick, 1);
                }
            } else {
                self.core.write_abandoned();
            }
        }
    }

    /// The keys of SEALED whose layer is sealed, failed or gone are told (a function of its own: the
    /// frame of the arrays stays out of the steps that call `hash_tell`).
    #[inline(never)]
    fn tell_sealed(&mut self) {
        #[cfg(feature = "steps")]
        rt::service::step_detail(1150);
        loop {
            let core = &self.core;
            let Some((label, key, result)) =
                self.seal_waits.next_over(|layer| core.seal_state(layer))
            else {
                break;
            };
            if self.slot_of(label).is_none() {
                continue;
            }
            let kept = self.finished.put_with(label, key, |buf| {
                let record = result?;
                let mut w = proto_wire::Writer::new();
                record.write(&mut w).map_err(|_| l::INVALID)?;
                let bytes = w.as_bytes();
                buf[..bytes.len()].copy_from_slice(bytes);
                Ok(bytes.len())
            });
            self.told_or_lost(kept, label, key);
        }
    }

    /// The clients that wait for a seal (FREEZE) or a check are told when it is there.
    fn hash_tell(&mut self) {
        if let Some(done) = self.freeze_frozen
            && self.freeze_op.is_some()
        {
            let layer = done.0;
            let sealed = self.core.composition.layer(layer).is_some_and(|x| x.sealed);
            if sealed || self.core.seal_hopeless(layer) {
                self.freeze_finish(Ok(done));
            }
        }
        if !self.seal_waits.is_empty() {
            self.tell_sealed();
        }
        if let Some((label, key)) = self.check_op
            && self
                .core
                .hash
                .check
                .as_ref()
                .is_some_and(|r| r.owner == Some(label) && r.finished)
            && !self.core.flags_pending()
            && let Some(done) = self.core.check_take(label)
        {
            let body = self.check_body(&done);
            self.check_op = None;
            self.finish_now(label, key, body);
        }
        self.core.check_reap();
    }

    /// FREEZE: the order (`order`).
    fn freeze(&mut self, label: u64, note: &[u8], r: &mut Request<'_>) -> Answer {
        self.order(label, layerd::queue::Order::freeze(note), r)
    }

    /// FREEZE: the decision under the lock of the changes, the order to the worker thread, and the
    /// long operation under the key.
    fn freeze_go(&mut self, label: u64, key: u64, level: u8, note: &[u8]) -> Go {
        if self.freeze_op.is_some() || self.core.hash.committing || !worker::commit_free() {
            return Go::Busy;
        }
        let kind = match self.core.freeze_start(note) {
            Ok(kind) => kind,
            Err(code) => return Go::of(code),
        };
        if self.slot_of(label).is_none() {
            self.core.freeze_abort();
            return Go::Refused(l::NOT_ALLOWED);
        }
        let sent = worker::publish_commit(&self.core.composition, kind);
        self.commit_at = rt::time::now();
        if !sent {
            self.core.freeze_abort();
            return Go::Busy;
        }
        self.freeze_op = Some((label, key));
        self.freeze_level = level;
        self.freeze_frozen = None;
        self.lend_sync();
        if let Some(kick) = &self.kick {
            let _ = sys::notify(kick, 1);
        }
        Go::Started
    }

    /// The reply of a CANCEL after the commit of a FREEZE: READY with the `Frozen` record of the
    /// layer, unsealed, and the seal goes on as a job of its own.
    fn freeze_reply(
        &mut self,
        place: usize,
        label: u64,
        key: u64,
        done: (u8, u8),
        r: &mut Request<'_>,
    ) -> Answer {
        if let Some(rec) = self.sessions[place].as_mut() {
            self.ops.finish(&mut rec.long, label, key);
        }
        self.freeze_op = None;
        self.freeze_frozen = None;
        let record = self.freeze_record(done);
        let mut body = proto_wire::Writer::new();
        if record.write(&mut body).is_err() {
            return st(l::INVALID);
        }
        long_answer(r, proto_wire::long::Reply::Ready(body.as_bytes()))
    }

    /// TAKE: the result of the long operation once it is there, or ARMED, keeping the notification
    /// the first TAKE brings.
    fn take(&mut self, label: u64, r: &mut Request<'_>) -> Answer {
        let (Ok(key), Some(place)) = (l::read_key(r.body()), self.slot_of(label)) else {
            return Answer::Status(Status::BadSize);
        };
        if !self.ops.waits(label, key) {
            return st(l::NO_JOB);
        }
        if let Some(f) = self.take_finished(label, key) {
            return self.finished_reply(place, f, r);
        }
        if !r.handles.is_empty() {
            match r.handles.take::<Channel>(0) {
                Ok(notify) => {
                    let _ = self.ops.arm(label, key, notify);
                }
                Err(error) => return Answer::Status(Status::Kernel(error)),
            }
        }
        long_answer(r, proto_wire::long::Reply::Armed)
    }

    /// CANCEL: CANCELLED while the worker has not taken the order (nothing is done), READY with
    /// what is done once it has ended. While the worker has the job the reply waits for its end
    /// (`freeze_ended`): READY with the record, or CANCELLED when the job failed before the commit.
    /// After the commit of a FREEZE the reply is READY with the layer unsealed, and the seal goes
    /// on as a job of its own.
    fn cancel(&mut self, label: u64, r: &mut Request<'_>) -> Answer {
        let (Ok(key), Some(place)) = (l::read_key(r.body()), self.slot_of(label)) else {
            return Answer::Status(Status::BadSize);
        };
        if !self.ops.waits(label, key) {
            return st(l::NO_JOB);
        }
        // An operation that ended answers with its result.
        if let Some(f) = self.take_finished(label, key) {
            return self.finished_reply(place, f, r);
        }
        // An order that waits for its turn is taken out: nothing was done.
        if self.queue.cancel(label, key) {
            self.order_forget(place, label, key);
            self.lend_sync();
            return long_answer(r, proto_wire::long::Reply::Cancelled);
        }
        // The key of SEALED stops waiting: the seal goes on.
        if self.seal_waits.cancel(label, key) {
            self.order_forget(place, label, key);
            return long_answer(r, proto_wire::long::Reply::Cancelled);
        }
        if self.check_op == Some((label, key)) {
            return self.cancel_check(place, label, key, r);
        }
        if let Some(op) = self.layer_op
            && (op.label, op.key) == (label, key)
        {
            // Before the write is taken nothing is done; after it the operation runs to its end.
            // A SQUASH is cancelled while its merge has not been taken by the hasher.
            if op.kind == OpKind::Squash
                && self.core.squash.phase == layerd::ops::SqPhase::Merge
                && let Some(job) = self.core.squash.job
                && hasher::withdraw_job(job)
            {
                self.core.hash.jobs.free(job);
                self.core.squash_over(Err(l::IO), false);
                self.core.squash.result = None;
                if let Some(rec) = self.sessions[place].as_mut() {
                    self.ops.finish(&mut rec.long, label, key);
                }
                self.layer_op = None;
                return long_answer(r, proto_wire::long::Reply::Cancelled);
            }
            if op.phase == OpPhase::Commit && worker::withdraw_freeze() {
                if op.kind == OpKind::Rollback {
                    self.core.rebuilt();
                }
                if let Some(rec) = self.sessions[place].as_mut() {
                    self.ops.finish(&mut rec.long, label, key);
                }
                self.layer_op = None;
                return long_answer(r, proto_wire::long::Reply::Cancelled);
            }
            return st(l::BUSY);
        }
        if self.freeze_op != Some((label, key)) {
            return st(l::NO_JOB);
        }
        if let Some(done) = self.freeze_frozen {
            return self.freeze_reply(place, label, key, done, r);
        }
        if self.freeze_cancel.is_some() {
            return st(l::BUSY);
        }
        if layerd::freeze::cancel_now(worker::withdraw_freeze(), None)
            == layerd::freeze::Cancel::Later
        {
            // The worker has the job: the reply comes when it ends (`freeze_ended`).
            let Some(pending) = r.defer() else {
                return Answer::Status(Status::BadSize);
            };
            self.freeze_cancel = Some((label, pending));
            return Answer::Deferred;
        }
        self.core.freeze_abort();
        if let Some(rec) = self.sessions[place].as_mut() {
            self.ops.finish(&mut rec.long, label, key);
        }
        self.freeze_op = None;
        long_answer(r, proto_wire::long::Reply::Cancelled)
    }

    /// SEALED: the wait for the seal of a frozen layer. A sealed layer answers READY with its record
    /// at once; a layer in its seal gets a key (WAIT) that is told when the seal ends (`hash_tell`);
    /// a failed seal answers its code, a removed layer NOT_FOUND and the live layer NOT_FROZEN.
    #[inline(never)]
    fn sealed(&mut self, label: u64, r: &mut Request<'_>) -> Answer {
        let Some(place) = self.slot_of(label) else {
            return st(l::NOT_ALLOWED);
        };
        let selector = match l::read_select(r.body(), l::ALLOW_STACK) {
            Ok(s) => s,
            Err(e) => return Answer::Status(e),
        };
        if let Err(Status::Unknown(code)) = self.core.gate_for_hash() {
            return st(code);
        }
        let layer = match self.core.seal_state_of(&selector) {
            layerd::hashing::SealState::Ready(record) => {
                let mut body = proto_wire::Writer::new();
                if record.write(&mut body).is_err() {
                    return st(l::INVALID);
                }
                return long_answer(r, proto_wire::long::Reply::Ready(body.as_bytes()));
            }
            layerd::hashing::SealState::Failed(code) => return st(code),
            layerd::hashing::SealState::NotFound => return st(l::NOT_FOUND),
            layerd::hashing::SealState::NotFrozen => return st(l::NOT_FROZEN),
            layerd::hashing::SealState::Wait => match self.core.layer_named(&selector) {
                Some(n) => n,
                None => return st(l::NOT_FOUND),
            },
        };
        let key = match self.new_key(place, label) {
            Ok(key) => key,
            Err(code) => return st(code),
        };
        if !self.seal_waits.add(label, key, layer, r.level()) {
            if let Some(rec) = self.sessions[place].as_mut() {
                self.ops.finish(&mut rec.long, label, key);
            }
            return st(l::BUSY);
        }
        long_answer(r, proto_wire::long::Reply::Wait(key))
    }

    /// CHECK: the layers to go through, the run in the loop's table, and the key of the long
    /// operation.
    fn check(&mut self, label: u64, r: &mut Request<'_>) -> Answer {
        let Some(place) = self.slot_of(label) else {
            return st(l::NOT_ALLOWED);
        };
        let selector = match l::read_select(r.body(), l::ALLOW_STACK | l::ALLOW_ALL) {
            Ok(s) => s,
            Err(e) => return Answer::Status(e),
        };
        if self.kick.is_none() {
            return st(l::NO_STORE);
        }
        if let Err(Status::Unknown(code)) = self.core.gate_for_hash() {
            return st(code);
        }
        // A session that holds a check holds one.
        if self.check_op.is_some() {
            return st(l::BUSY);
        }
        self.sync_jobs();
        let Some(rec) = self.sessions[place].as_mut() else {
            return st(l::NOT_ALLOWED);
        };
        let (ops, held) = (&mut self.ops, rec.long.count());
        let started = self.core.check_for_session(&selector, label, || {
            layerd::queue::new_key(held, || ops.start(&mut rec.long, label).ok())
        });
        let key = match started {
            Ok(key) => key,
            Err((code, key)) => {
                if let Some(key) = key {
                    self.ops.finish(&mut rec.long, label, key);
                }
                return st(code);
            }
        };
        // The check the service queued itself gives way: its job at the worker is told to stop.
        for place in 0..layerd::turns::PLACES {
            if self.core.hash.jobs.get(place).is_some_and(|m| m.cancelled) {
                hasher::cancel_job(place);
            }
        }
        self.check_op = Some((label, key));
        self.check_level = r.level();
        self.lend_sync();
        self.hash_pump();
        long_answer(r, proto_wire::long::Reply::Wait(key))
    }

    /// The record of a finished check, or the code of its failure.
    fn check_body(
        &self,
        done: &layerd::hashing::CheckDone,
    ) -> Result<([u8; FINISHED_BODY], usize), u32> {
        if let Some(code) = done.failed {
            return Err(code);
        }
        let bad = done
            .bad
            .as_ref()
            .map(|(n, len, path)| (u32::from(*n), &path[..*len]));
        let record = l::Checked {
            layers: done.checked,
            files: done.files,
            first_bad: bad,
        };
        let mut body = proto_wire::Writer::new();
        record.write(&mut body).map_err(|_| l::INVALID)?;
        body_of(&body)
    }

    /// CANCEL of a check: its job stops, nothing is reported.
    fn cancel_check(&mut self, place: usize, label: u64, key: u64, r: &mut Request<'_>) -> Answer {
        // A check that is done answers with its result.
        if let Some(done) = self.core.check_take(label) {
            self.check_op = None;
            let body = self.check_body(&done);
            return self.finished_reply(
                place,
                Finished {
                    label,
                    key,
                    result: body,
                },
                r,
            );
        }
        self.depart_checks(label);
        if let Some(rec) = self.sessions[place].as_mut() {
            self.ops.finish(&mut rec.long, label, key);
        }
        self.check_op = None;
        long_answer(r, proto_wire::long::Reply::Cancelled)
    }

    /// The seals a REMOVE asked to stop: one the hasher has not taken is taken back, one it runs is
    /// told to stop (its layer stays unsealed and is not sealed again).
    fn cancel_seals(&mut self) {
        let mask = core::mem::take(&mut self.core.hash.seal_cancel);
        if mask == 0 {
            return;
        }
        self.sync_jobs();
        for place in 0..layerd::turns::PLACES {
            let Some(m) = self.core.hash.jobs.get(place) else {
                continue;
            };
            if m.kind != layerd::turns::Kind::Seal || mask >> m.layer & 1 == 0 {
                continue;
            }
            let (layer, started) = (m.layer, m.started);
            if started {
                hasher::cancel_job(place);
            } else if hasher::withdraw_job(place) {
                self.core.hash.jobs.free(place);
                self.core.no_retry_layer_of(layer);
            }
        }
    }

    /// Tells the loop's table which jobs the worker has taken.
    fn sync_jobs(&mut self) {
        for place in 0..layerd::turns::PLACES {
            if hasher::job_taken(place) {
                self.core.job_started(place);
            }
        }
    }

    /// The checks of the session `label` stop: the ones the worker has not taken are taken back,
    /// and the one it runs is told to stop.
    fn depart_checks(&mut self, label: u64) {
        self.sync_jobs();
        self.core.check_depart(label, |place, freed| {
            if !(freed && hasher::withdraw_job(place)) {
                hasher::cancel_job(place);
            }
        });
    }

    /// The commit job takes the next copy the worker ended, when it has none.
    fn next_commit(&mut self) {
        if self.commit {
            return;
        }
        match self.core.commit_start(&mut self.changes[JOBS], JOBS as u8) {
            CommitStart::None => {}
            CommitStart::Job => {
                self.commit = true;
                let _ = sys::notify(&self.walk_step, 1);
            }
            // The copy is over at once, failed: its waiters are told as for any copy that ends.
            CommitStart::Failed(ticket) => {
                self.note_copies("over");
                self.tell_waiters(ticket);
                self.tell_place();
                self.next_commit();
            }
        }
    }

    /// WAIT for an event of the service. The wait is answered at once, as the wait for a copy is:
    /// 0 when the event has happened (the build is over: the request goes again), BUILDING while it
    /// has not, and the notification the request brings is kept in the table of waiters (the
    /// places the copies use: no copy runs during a build) and told when the event happens. A table
    /// with no place for the waiter answers STARTING, and the program asks again after a pause.
    fn wait_event(&mut self, event: copy::Event, r: &mut Request<'_>, label: u64) -> Answer {
        match event {
            copy::Event::Ready => {
                let waiter = if r.handles.len() == 1 {
                    let Ok(handle) = r.handles.take::<Channel>(0) else {
                        return Answer::Status(Status::Kernel(abi::Error::WrongType));
                    };
                    Some(handle)
                } else {
                    None
                };
                let building = self.core.building();
                match copy::wait_ready(&mut self.waiters, building, label, r.level(), waiter) {
                    copy::ReadyWait::Over(_) => Answer::Status(Status::Ok),
                    copy::ReadyWait::Held => st(l::BUILDING),
                    copy::ReadyWait::Full(_) => {
                        st(layerd::starting::code(layerd::starting::Cause::Copies))
                    }
                }
            }
            copy::Event::Walk => {
                let waiter = if r.handles.len() == 1 {
                    let Ok(handle) = r.handles.take::<Channel>(0) else {
                        return Answer::Status(Status::Kernel(abi::Error::WrongType));
                    };
                    Some(handle)
                } else {
                    None
                };
                let walking = self.walk_goes_on();
                match copy::wait_walk(&mut self.waiters, walking, label, r.level(), waiter) {
                    copy::ReadyWait::Over(_) => Answer::Status(Status::Ok),
                    copy::ReadyWait::Held => {
                        self.walk_waiters += 1;
                        // The program waits for the end of the walk: its level is lent to it.
                        self.lend_sync();
                        st(l::WALKING)
                    }
                    copy::ReadyWait::Full(_) => {
                        st(layerd::starting::code(layerd::starting::Cause::Copies))
                    }
                }
            }
            copy::Event::CopyPlace => {
                let waiter = if r.handles.len() == 1 {
                    let Ok(handle) = r.handles.take::<Channel>(0) else {
                        return Answer::Status(Status::Kernel(abi::Error::WrongType));
                    };
                    Some(handle)
                } else {
                    None
                };
                let room = self.core.copies.room();
                let wait = copy::wait_place(&mut self.waiters, room, label, r.level(), waiter);
                // A waiter that was told and finds the place taken has answered: it is told again.
                if matches!(wait, copy::PlaceWait::Held) {
                    self.note_resend(label);
                }
                match wait {
                    copy::PlaceWait::Over(_) => Answer::Status(Status::Ok),
                    copy::PlaceWait::Held => match n::write_copying(event.ticket(), r.reply()) {
                        Ok(()) => Answer::Reply(rt::handle::Outgoing::new()),
                        Err(status) => Answer::Status(status),
                    },
                    copy::PlaceWait::Full(_) => {
                        st(layerd::starting::code(layerd::starting::Cause::Copies))
                    }
                }
            }
        }
    }

    fn maintenance_body(&mut self, _sessions: &mut [Option<Session<(), 0>>], notice: Notice) {
        let mut pumped = core::mem::take(&mut self.pumped);
        // Each beat of a walk says the level of who waits for its end once more (`lent::Told`).
        if notice.source == abi::Source::Timer && self.walk_goes_on() {
            self.data_told.beat();
        }
        // The beat: a thread that served orders goes back to the level of the orders it still
        // owes, and to its base with none.
        if notice.source == abi::Source::Timer
            && (self.data_sticky != 0 || self.changes_sticky != 0)
        {
            [self.data_sticky, self.changes_sticky] = self.core.volume.beat_levels();
            self.lend_sync();
        }
        // The build is watched: READY went to init before it, so nobody else notices a build that
        // never ends, and its waiters have no window.
        let t_w1 = layerd::stamps::begin();
        let now = rt::time::ticks_to_ns(rt::time::now()).max(1);
        let progressed = core::mem::take(&mut self.build_progress);
        let witness = if self.core.building() {
            changethread::witness()
        } else {
            None
        };
        let looked = self
            .watch
            .look(self.core.building(), progressed, now, witness);
        layerd::stamps::end(15, t_w1);
        if looked {
            rt::println!(
                "layerd: the build of the index made no progress for {} s, ending for a new instance",
                layerd::buildwatch::STALL_NS / 1_000_000_000
            );
            sys::process_exit(BUILD_STALLED);
        }
        let t_tell = layerd::stamps::begin();
        self.tell_walk();
        layerd::stamps::end(layerd::stamps::TELL, t_tell);
        // The reasons of a lend that appeared with no look of their own (`lent::Look`). With one
        // CPU the threads stand level with the ordinary programs, and beside a busy program of a
        // higher level they wait for the lend. A change of level the kernel refused is made again
        // in every step while it is pending (`rt::lend`).
        let look = layerd::lent::Look {
            posted: self.core.volume.posted_waits(),
            pending: self.worker_lend.pending().is_some()
                || self.hasher_lend.pending().is_some()
                || self.data_lend.pending().is_some()
                || self.changes_lend.pending().is_some(),
            commit_busy: worker::commit_busy(),
            build_moved: self.build_wants() != self.build_lent,
            waiting_moved: self.data_told.moved(
                self.waiting_level(),
                changethread::answered(),
                self.walk_goes_on(),
            ),
        };
        if look.due() {
            self.lend_sync();
        }
        // The changes of the loop's own calls that met the walk of the data service are tried again
        // at this notice.
        if self.core.walk_hold && (!self.core.walk_wait || cfg!(feature = "break-layerd-walk-spin"))
        {
            self.core.walk_hold = false;
            let _ = sys::notify(&self.walk_step, 1);
        }
        // The break: a job that waits for the answer of the change thread (a WAIT for the end of
        // the walk) is asked again at every notice, so each step asks for the next and the loop
        // spins through the walk.
        #[cfg(feature = "break-layerd-walk-spin")]
        if self.walk_goes_on() && self.jobs.iter().flatten().any(|job| job.waits) {
            for job in self.jobs.iter_mut().flatten() {
                job.waits = false;
            }
            let _ = sys::notify(&self.walk_step, 1);
        }
        // The write of COMPOSITION that came back WALKING is sent again.
        let t_w2 = layerd::stamps::begin();
        if let Some(kind) = self.core.bounce_due(rt::time::now(), walk_retry_ticks())
            && self.send_commit(kind)
        {
            self.core.bounce_sent();
            if let Some(kick) = &self.kick {
                let _ = sys::notify(kick, 1);
            }
        }
        // A step that emptied `work/` and met the walk of the data service is tried again.
        if self.core.work_paused() {
            let _ = sys::notify(&self.step, 1);
        }
        layerd::stamps::end(16, t_w2);
        if !self.ready || self.tail != TAIL_NONE {
            return;
        }
        // The step of the orders is no reason for another.
        let t_w3 = layerd::stamps::begin();
        if notice.label != LABEL_ORDER {
            self.kick_orders();
        }
        layerd::stamps::end(17, t_w3);
        if self.ready_ns == 0 {
            self.ready_ns = now;
        }
        // The check is due at READY the first time and a day after the last one then; it waits for
        // a quiet moment (no request for `QUIET_NS`) and goes at once when it is `LATE_NS` past due.
        let base = if self.last_check_ns == 0 {
            self.ready_ns
        } else {
            self.last_check_ns.saturating_add(DAY_NS)
        };
        let t_w4 = layerd::stamps::begin();
        if layerd::hashing::check_may_go(now, base, self.last_request_ns, QUIET_NS, LATE_NS)
            && self.core.check_begin(&l::Selector::All, None).is_ok()
        {
            self.prev_check_ns = self.last_check_ns;
            self.last_check_ns = now;
            pumped = false;
        }
        layerd::stamps::end(18, t_w4);
        let t_w5 = layerd::stamps::begin();
        if !pumped {
            self.hash_pump();
        }
        layerd::stamps::end(19, t_w5);
    }

    fn request_body(&mut self, _: &mut Session<(), 0>, r: &mut Request<'_>) -> Answer {
        let t_head = layerd::stamps::begin();
        self.last_request_ns = rt::time::ticks_to_ns(rt::time::now());
        // The levels the threads are lent change where the state they come from changes (an
        // order, a job, a waiter, a check: each calls `lend_sync` itself) and in the steps of the
        // notifications; the look at the reasons is not made in the step of every request, which
        // costs 1,300 ticks of the 17,500 of its step.
        let method = r.method();
        data::kind(layerd::calls::slot_of_method(method));
        data::detail(u32::from(method));
        // The method is the detail of the longest step of its kind (the line of the steps).
        #[cfg(feature = "steps")]
        rt::service::step_detail(u64::from(method));
        if r.label() == l::ROOT {
            return if method == l::Method::Session as u16 || method == NameMethod::Session as u16 {
                self.session(r)
            } else if method == NameMethod::VerifySession as u16 {
                self.verify_session(r)
            } else {
                st(l::INVALID)
            };
        }
        if let Some(m) = l::Method::from_number(method) {
            return if m == l::Method::Session {
                st(proto_fs::INVALID_ARGUMENT)
            } else {
                self.layer(m, r.label(), r)
            };
        }
        match NameMethod::from_number(method) {
            Some(NameMethod::Session | NameMethod::VerifySession) => st(proto_fs::INVALID_ARGUMENT),
            Some(m) => {
                if m != NameMethod::Wait {
                    self.note_resend(r.label());
                }
                layerd::stamps::end(layerd::stamps::HEAD, t_head);
                self.names(m, r.label(), r)
            }
            None => Answer::Status(Status::UnknownMethod),
        }
    }

    /// The sections of the step that ended, when it was long (the measurement of #910).
    fn tell_stamps(&mut self) {
        #[cfg(feature = "stamps")]
        {
            use layerd::stamps as st;
            static CALIBRATED: core::sync::atomic::AtomicBool =
                core::sync::atomic::AtomicBool::new(false);
            if !CALIBRATED.swap(true, core::sync::atomic::Ordering::Relaxed) {
                // The cost of a stamp: a pair with nothing between.
                let _ = st::take();
                for _ in 0..64 {
                    let t = st::begin();
                    st::end(st::EMPTY, t);
                }
                let (w, r) = st::take();
                rt::println!(
                    "layerd: STAMPS an empty pair costs {} ticks of the clock and {} of the CPU on the mean",
                    w[0] / 64,
                    r[0] / 64
                );
            }
            let (w, r) = st::take();
            // Each section as clock/CPU ticks; a step with a section of 5,000 ticks or more is told.
            if w[st::ORDER] > 0 {
                rt::println!(
                    "layerd: STAMPS(order clock/cpu) order_step {}/{} maintenance {}/{} lend {}/{} tell {}/{} watch {}/{} bounce {}/{} kick {}/{} check {}/{} pump {}/{}",
                    w[st::ORDER],
                    r[st::ORDER],
                    w[st::MAINT],
                    r[st::MAINT],
                    w[st::LEND],
                    r[st::LEND],
                    w[st::TELL],
                    r[st::TELL],
                    w[15],
                    r[15],
                    w[16],
                    r[16],
                    w[17],
                    r[17],
                    w[18],
                    r[18],
                    w[19],
                    r[19]
                );
            }
            if w.iter().take(20).any(|&x| x >= 5000) && w[st::REQ] > 0 {
                rt::println!(
                    "layerd: STAMPS(clock/cpu) place_for {}/{} start_request {}/{} defer_at {}/{} (r.defer {}/{} owner {}/{} job {}/{} notify {}/{}) pre {}/{} head {}/{} slot {}/{} look {}/{} request {}/{}",
                    w[st::PLACE],
                    r[st::PLACE],
                    w[st::START],
                    r[st::START],
                    w[st::DEFER],
                    r[st::DEFER],
                    w[st::RDEFER],
                    r[st::RDEFER],
                    w[st::OWNER],
                    r[st::OWNER],
                    w[st::JOB],
                    r[st::JOB],
                    w[st::NOTIFY],
                    r[st::NOTIFY],
                    w[st::PRE],
                    r[st::PRE],
                    w[st::HEAD],
                    r[st::HEAD],
                    w[st::SLOT],
                    r[st::SLOT],
                    w[st::LOOK],
                    r[st::LOOK],
                    w[st::REQ],
                    r[st::REQ]
                );
            }
        }
    }

    /// Whether the changes answer WALKING: a write of COMPOSITION came back WALKING and waits for its
    /// new try, or a call of the loop met the walk and waits for the next notice.
    fn walk_goes_on(&self) -> bool {
        self.core.hash.walk_on || self.core.changes_answer_walking() || self.core.walk_hold
    }

    /// The walk is over (the changes are answered again): the programs that were answered WALKING and
    /// wait for the end are told, and send their request again. The break
    /// `break-layerd-walk-unnotified` tells nobody.
    fn tell_walk(&mut self) {
        if cfg!(feature = "break-layerd-walk-unnotified") || self.walk_waiters == 0 {
            return;
        }
        let walking = self.walk_goes_on();
        let mut told = 0;
        while let Some(notify) = copy::take_walk(&mut self.waiters, walking) {
            let _ = sys::notify(&notify, 1);
            told += 1;
        }
        if told != 0 {
            rt::println!("layerd: the end of the walk told to {told} waiting programs");
        }
        if !walking {
            self.walk_waiters = 0;
        }
    }

    /// The build is over (the names are served, or the service does not serve): the programs that
    /// wait for READY are told in one step, and ask WAIT once more.
    fn tell_ready(&mut self) {
        let building = self.core.building() || cfg!(feature = "break-layerd-ready-unnotified");
        #[cfg(feature = "steps")]
        if !building && self.waiters.waiting_for(copy::Event::Ready) != 0 {
            rt::service::step_detail(2100);
        }
        let mut told = 0;
        while let Some(notify) = copy::take_ready(&mut self.waiters, building) {
            let _ = sys::notify(&notify, 1);
            told += 1;
        }
        if told != 0 {
            rt::println!("layerd: READY told to {told} waiting programs");
        }
    }

    /// The programs that wait for a place of the table of copies are told while it has room, and
    /// send their request again; one of them takes the place and the others wait once more.
    fn tell_place(&mut self) {
        // The break `break-layerd-copy-place-unwoken` tells nobody: the waiters find the place by the
        // recheck of their timer.
        if cfg!(feature = "break-layerd-copy-place-unwoken") {
            return;
        }
        let now = rt::time::ticks_to_ns(rt::time::now());
        loop {
            let room = self.core.copies.room();
            let Some((owner, notify)) = copy::take_place_waiter(&mut self.waiters, room) else {
                break;
            };
            let _ = sys::notify(&notify, 1);
            PLACE_TOLD.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            // The probe of the copies judges a wait that ended by its timer against this line.
            #[cfg(feature = "probe-copies")]
            rt::println!(
                "layerd: told 1 waiters of ticket {} at {} ms of uptime",
                proto_fs::names::COPY_PLACE_TICKET,
                uptime_ms()
            );
            if let Some(at) = self.told.iter_mut().find(|t| t.is_none()) {
                *at = Some((owner, now));
            }
        }
    }

    /// A request of the session `owner` that is no WAIT, or a WAIT that is held again: the answer of a waiter that was told that a
    /// place is free. The time since it was told is the gap the probe reads (the worst of them is in
    /// the STARTING line).
    fn note_resend(&mut self, owner: u64) {
        let Some(at) = self
            .told
            .iter_mut()
            .find(|t| t.is_some_and(|(o, _)| o == owner))
        else {
            return;
        };
        let Some((_, told_at)) = at.take() else {
            return;
        };
        let gap_ms = rt::time::ticks_to_ns(rt::time::now()).saturating_sub(told_at) / 1_000_000;
        PLACE_RESENT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        PLACE_GAP_MS.fetch_max(gap_ms, core::sync::atomic::Ordering::Relaxed);
    }

    /// The programs that wait for the copy are told, and ask WAIT once more for how it ended.
    fn tell_waiters(&mut self, ticket: u64) {
        let mut told = 0u32;
        while let Some(notify) = self.waiters.take(ticket) {
            let _ = sys::notify(&notify, 1);
            told += 1;
        }
        // The probe of the copies judges a wait that ended by its timer against this line.
        #[cfg(feature = "probe-copies")]
        if told != 0 {
            rt::println!(
                "layerd: told {told} waiters of ticket {ticket} at {} ms of uptime",
                uptime_ms()
            );
        }
        let _ = told;
    }

    /// The write of COMPOSITION came back WALKING: the change jobs that wait for the lock and have made
    /// no call answer WALKING (`ChangeJob::answers_walking_on_bounce`).
    fn answer_waiting_changes_walking(&mut self) {
        for place in 0..JOBS {
            let waiting = matches!(
                self.jobs[place].as_ref().map(|j| &j.stage),
                Some(Stage::Changing)
            ) && self.changes[place].answers_walking_on_bounce();
            if !waiting {
                continue;
            }
            self.core.change_abandon(&mut self.changes[place]);
            if let Some(job) = self.jobs[place].take() {
                let _ = job.pending.answer(
                    &proto_wire::reply(Status::Unknown(l::WALKING)),
                    rt::handle::Outgoing::new(),
                );
            }
        }
        self.lend_sync();
    }

    /// One step of the commit job.
    fn commit_job(&mut self) {
        let root = Vouched::root();
        let c = Client {
            owner: 0,
            who: &root,
        };
        #[cfg(feature = "steps")]
        rt::service::step_detail(self.changes[JOBS].detail());
        let mut w = proto_wire::Writer::new();
        // The commit lends the level of the service's loop: no client waits for it.
        self.core.volume.level = levels::LAYERD.level;
        self.core.posting_changes =
            changethread::running() && !cfg!(feature = "break-layerd-change-in-loop");
        let stepped = self.core.change_step(&c, &mut self.changes[JOBS], &mut w);
        self.core.posting_changes = false;
        match stepped {
            ChangeStep::Wait | ChangeStep::More | ChangeStep::Walking => {}
            // The commit job waits for the answer of the change thread.
            ChangeStep::Posted => self.commit_waits = true,
            ChangeStep::Done(result) => {
                let of = self.changes[JOBS].commit_of();
                // A failure the waiters must hear (the volume is full, an I/O error); a name that
                // changed meanwhile is no failure of the copy: the program asks again.
                if let Err(Status::Unknown(code)) = &result {
                    rt::println!("layerd: the commit of a copy ended with the code {code}");
                }
                let failed = match result {
                    Ok(_) => None,
                    Err(Status::Unknown(
                        proto_fs::NO_ENTRY
                        | proto_fs::NOT_DIRECTORY
                        | proto_fs::ALREADY_EXISTS
                        | proto_fs::ACCESS_DENIED,
                    )) => None,
                    Err(Status::Unknown(code)) => Some(code),
                    Err(_) => Some(proto_layer::IO),
                };
                self.core.commit_done(&mut self.changes[JOBS], failed);
                self.commit = false;
                // The line goes before the answers, so a program that has its answer has it too.
                self.note_copies("over");
                if let Some((place, generation)) = of {
                    self.tell_waiters(copy::ticket_of(place, generation));
                }
                self.next_commit();
                self.pump();
            }
        }
    }

    /// One step of a job: the job again when it goes on, None when it has been answered.
    fn advance(&mut self, place: usize, job: Job) -> Option<Job> {
        let Job {
            pending,
            label,
            level,
            waits: _,
            who,
            kind,
            stage,
        } = job;
        let c = Client {
            owner: label,
            who: &who,
        };
        let mut w = proto_wire::Writer::new();
        // The reads of the step are orders of the data thread for the place of the job, for the
        // level of its request.
        self.core.post_place = place;
        self.core.volume.level = level;
        // The stage the job goes back to when the answer of an order is not there: a walk is
        // taken again from the state before its last step, as the note of the slice says.
        let mut retry: Option<Stage> = None;
        let done = match stage {
            Stage::Walking(mut walk) => {
                let Some(walked) = self.core.prewalk_step(&who, &mut walk) else {
                    return Some(Job {
                        pending,
                        label,
                        level,
                        waits: false,
                        who,
                        kind,
                        stage: Stage::Walking(walk),
                    });
                };
                match kind {
                    JobKind::Open { asks, flags } => {
                        // An OPEN that creates a name the layer does not hold is a change job, and so
                        // is one that writes a name of the lower set (it is copied up first).
                        if (flags & proto_fs::CREATE != 0 && walked.is_missing())
                            || (n::open_writes(flags) && self.core.needs_copy(&walked))
                        {
                            return match self.changes[place].start_create(
                                place as u8,
                                asks,
                                flags,
                                walked.path(),
                                walked.trailing(),
                            ) {
                                Ok(()) => Some(Job {
                                    pending,
                                    label,
                                    level,
                                    waits: false,
                                    who,
                                    kind,
                                    stage: Stage::Changing,
                                }),
                                Err(status) => {
                                    let _ = pending.answer(
                                        &proto_wire::reply(status),
                                        rt::handle::Outgoing::new(),
                                    );
                                    None
                                }
                            };
                        }
                        self.core
                            .open_walked(&c, asks, flags, Some(walked), true, b"", &mut w)
                    }
                    JobKind::Stat { flags } => {
                        match self.core.stat_begin(&c, flags, Some(walked), b"", &mut w) {
                            Ok(Begun::Ask(cont)) => {
                                return Some(Job {
                                    pending,
                                    label,
                                    level,
                                    waits: false,
                                    who,
                                    kind,
                                    stage: Stage::Statting(cont),
                                });
                            }
                            Ok(Begun::Answered) => Ok(Done::Written),
                            Err(e) => Err(e),
                        }
                    }
                    JobKind::Access { bits, flags } => {
                        match self
                            .core
                            .access_begin(&c, (bits, flags), Some(walked), b"", &mut w)
                        {
                            Ok(Begun::Ask(cont)) => {
                                return Some(Job {
                                    pending,
                                    label,
                                    level,
                                    waits: false,
                                    who,
                                    kind,
                                    stage: Stage::Statting(cont),
                                });
                            }
                            Ok(Begun::Answered) => Ok(Done::Written),
                            Err(e) => Err(e),
                        }
                    }
                    JobKind::Readlink => self
                        .core
                        .readlink_walked(&c, Some(walked), b"", &mut w)
                        .map(|()| Done::Written),
                    JobKind::Fstat | JobKind::Change => Err(Status::BadSize),
                }
            }
            Stage::Changing => Err(Status::BadSize),
            Stage::Statting(cont) => {
                let stepped = self
                    .core
                    .stat_finish(&c, &cont, &mut w)
                    .map(|()| Done::Written);
                if stepped.as_ref().is_err_and(layerd::volume::is_wait) {
                    retry = Some(Stage::Statting(cont));
                }
                stepped
            }
            Stage::Fstat(handle) => {
                retry = Some(Stage::Fstat(handle));
                self.core
                    .fstat_step(label, handle, &mut w)
                    .map(|()| Done::Written)
            }
            Stage::Opening(cont) => self.core.open_continue(&c, cont, &mut w),
        };
        // The answer of a posted read is not there: the job stays in its stage and its step asks
        // again when the data thread has answered.
        if let (Err(e), Some(stage)) = (&done, retry)
            && layerd::volume::is_wait(e)
        {
            let _ = self.core.take_waiting();
            return Some(Job {
                pending,
                label,
                level,
                waits: true,
                who,
                kind,
                stage,
            });
        }
        #[cfg(feature = "probe-waits")]
        match &done {
            Ok(Done::Continue(_)) => {}
            Ok(Done::Written) => self.probe_done(label, (reply_code(w.as_bytes()), false)),
            Err(status) => self.probe_done(label, (reply_code(&proto_wire::reply(*status)), false)),
        }
        let none = rt::handle::Outgoing::new;
        let _ = match done {
            Ok(Done::Continue(cont)) => {
                let waits = self.core.take_waiting();
                return Some(Job {
                    pending,
                    label,
                    level,
                    waits,
                    who,
                    kind,
                    stage: Stage::Opening(cont),
                });
            }
            Ok(Done::Written) => pending.answer(w.as_bytes(), none()),
            Err(status) => pending.answer(&proto_wire::reply(status), none()),
        };
        None
    }

    /// Whether a STAT or an ACCESS of a short path ends in a call to the data file service, so that
    /// it waits as a job and the call is made in the step of the job: the step of the request
    /// makes no call to the data file service. False when the service does not walk yet (the
    /// request then gives its own refusal) and with the break `break-layerd-stat-in-request`,
    /// which keeps the call in the step of the request.
    fn short_asks_data(
        &self,
        who: &Vouched,
        label: u64,
        path: &[u8],
        real: bool,
        follow: bool,
    ) -> bool {
        if cfg!(feature = "break-layerd-stat-in-request") || !self.core.walkable() {
            return false;
        }
        let c = Client { owner: label, who };
        self.core.asks_data(&c, path, real, follow)
    }

    /// The look at the binding of a session before a request: the generation of the process's
    /// record again, and Vouch with the stored copy when it moved.
    fn look(&mut self, place: usize) {
        let Some(rec) = self.sessions[place].as_mut() else {
            return;
        };
        let (notary, identity) = (&self.notary, rec.identity.as_ref());
        let looked = rec.binding.look(
            |index| notary.generation(index),
            || identity.and_then(|i| notary.vouch(i)),
        );
        if looked == layerd::identity::Looked::Lapsed {
            rec.identity = None;
        }
        if looked == layerd::identity::Looked::Renewed
            && let Some(v) = rec.binding.bound()
        {
            self.owners[place].user = v.ids.uid;
        }
    }

    /// The names. `who` is None for an unbound session, which may use only what a description it
    /// holds allows.
    fn names(&mut self, method: NameMethod, label: u64, r: &mut Request<'_>) -> Answer {
        let t_slot = layerd::stamps::begin();
        let Some(place) = self.slot_of(label) else {
            return st(proto_fs::AUTHENTICATING);
        };
        layerd::stamps::end(layerd::stamps::SLOT, t_slot);
        let t_look = layerd::stamps::begin();
        self.look(place);
        layerd::stamps::end(layerd::stamps::LOOK, t_look);
        if let Some(rec) = self.sessions[place].as_mut() {
            rec.started = true;
        }
        let who: Option<Vouched> = self.sessions[place]
            .as_ref()
            .and_then(|rec| rec.binding.bound().copied());
        let needs = |who: &Option<Vouched>| who.ok_or_else(|| Answer::Status(unbound()));
        let body = r.body();
        #[cfg(feature = "probe-die-first-request")]
        let triggered = {
            let mut all = r.body();
            let left = all.left();
            layerd::probedie::names_trigger(all.bytes(left).unwrap_or(&[]))
        };
        #[cfg(feature = "probe-die-first-request")]
        if self.die_first && triggered {
            rt::println!(
                "layerd: probe-die-first-request: the service ends at its first request, at {} ms of uptime",
                uptime_ms()
            );
            sys::process_exit(1);
        }
        #[cfg(feature = "probe-poison")]
        let poisoned = {
            let mut all = r.body();
            let left = all.left();
            layerd::probedie::names_poison(all.bytes(left).unwrap_or(&[]))
        };
        #[cfg(feature = "probe-poison")]
        if poisoned {
            rt::println!(
                "layerd: probe-poison: the service ends while it serves a request that names .poison, at {} ms of uptime",
                uptime_ms()
            );
            sys::process_exit(1);
        }
        let bad = Answer::Status(Status::BadSize);
        match method {
            NameMethod::Bind => self.bind(place, r),
            NameMethod::Clone => self.clone_session(place, r),
            NameMethod::CloneMore => self.clone_more(place, r),
            NameMethod::Open | NameMethod::OpenPlace => {
                let who = match needs(&who) {
                    Ok(w) => w,
                    Err(a) => return a,
                };
                let read = if method == NameMethod::Open {
                    n::read_open(body).map(|(flags, path)| (Asks::Open, flags, path))
                } else {
                    n::read_open_place(body)
                        .map(|(place, flags, path)| (Asks::Place(place), flags, path))
                };
                let Ok((asks, flags, path)) = read else {
                    return bad;
                };
                #[cfg(feature = "probe-restart")]
                if path.ends_with(b"/.die") {
                    rt::println!(
                        "layerd: probe-restart: the service ends with the exit code 1 at {} ms of uptime",
                        uptime_ms()
                    );
                    // The service stands for a while before it ends, so that a request that reaches it
                    // meanwhile is lost with it: the window of the probe `restartloop` made wide
                    // (`probe-die-slow`, #916).
                    #[cfg(feature = "probe-die-slow")]
                    {
                        let until = rt::time::now() + rt::time::ns_to_ticks(40_000_000);
                        while rt::time::now() < until {
                            core::hint::spin_loop();
                        }
                    }
                    sys::process_exit(1);
                }
                // An OPEN that creates or writes is a job whatever the path: its walk is in steps and
                // the change of the volume is the step that finishes it.
                let creates = flags & proto_fs::CREATE != 0;
                // The write of COMPOSITION waits for the walk of the data service: a request that
                // would change the volume is told to ask again, the reads go on.
                if self.core.changes_answer_walking() && (creates || n::open_writes(flags)) {
                    return st(l::WALKING);
                }
                if self.core.partial && (creates || n::open_writes(flags)) {
                    return st(proto_fs::READ_ONLY_FILESYSTEM);
                }
                let follow = flags & proto_fs::NO_FOLLOW == 0
                    && !(creates && flags & proto_fs::EXCLUSIVE != 0);
                if (Prewalk::long(path) || creates || n::open_writes(flags))
                    && let Some(deferred) = self.defer_walk(
                        r,
                        who,
                        label,
                        JobKind::Open { asks, flags },
                        Stage::Walking(Prewalk::new(path, false, follow)),
                    )
                {
                    return deferred;
                }
                let c = Client {
                    owner: label,
                    who: &who,
                };
                // The calls of the open of a file of the layer are steps of a job, whatever the
                // path: the largest step is one exchange with the data file service.
                let opened = self
                    .core
                    .open_walked(&c, asks, flags, None, true, path, r.reply());
                #[cfg(feature = "steps")]
                rt::service::step_detail(match &opened {
                    Ok(Done::Continue(_)) => 7301,
                    Err(_) => 7302,
                    _ => 7300,
                });
                match opened {
                    Ok(Done::Written) => Answer::Reply(rt::handle::Outgoing::new()),
                    Ok(Done::Continue(cont)) => self
                        .defer_walk(
                            r,
                            who,
                            label,
                            JobKind::Open { asks, flags },
                            Stage::Opening(cont),
                        )
                        .unwrap_or(Answer::Status(Status::BadSize)),
                    Err(status) => Answer::Status(status),
                }
            }
            NameMethod::Stat => {
                let who = match needs(&who) {
                    Ok(w) => w,
                    Err(a) => return a,
                };
                let Ok((flags, path)) = n::read_stat(body) else {
                    return bad;
                };
                let follow = flags & n::STAT_NO_FOLLOW == 0;
                if (Prewalk::long(path) || self.short_asks_data(&who, label, path, false, follow))
                    && let Some(deferred) = self.defer_walk(
                        r,
                        who,
                        label,
                        JobKind::Stat { flags },
                        Stage::Walking(Prewalk::new(path, false, follow)),
                    )
                {
                    return deferred;
                }
                let c = Client {
                    owner: label,
                    who: &who,
                };
                reply_of(self.core.stat(&c, flags, path, r.reply()))
            }
            NameMethod::Access => {
                let who = match needs(&who) {
                    Ok(w) => w,
                    Err(a) => return a,
                };
                let Ok((bits, flags, path)) = n::read_access(body) else {
                    return bad;
                };
                let real = flags & proto_data::ACCESS_REAL != 0;
                if (Prewalk::long(path) || self.short_asks_data(&who, label, path, real, true))
                    && let Some(deferred) = self.defer_walk(
                        r,
                        who,
                        label,
                        JobKind::Access { bits, flags },
                        Stage::Walking(Prewalk::new(path, real, true)),
                    )
                {
                    return deferred;
                }
                let c = Client {
                    owner: label,
                    who: &who,
                };
                reply_of(self.core.access(&c, bits, flags, path, r.reply()))
            }
            NameMethod::Readlink => {
                let who = match needs(&who) {
                    Ok(w) => w,
                    Err(a) => return a,
                };
                let Ok(path) = n::read_readlink(body) else {
                    return bad;
                };
                if Prewalk::long(path)
                    && let Some(deferred) = self.defer_walk(
                        r,
                        who,
                        label,
                        JobKind::Readlink,
                        Stage::Walking(Prewalk::new(path, false, false)),
                    )
                {
                    return deferred;
                }
                let c = Client {
                    owner: label,
                    who: &who,
                };
                reply_of(self.core.readlink(&c, path, r.reply()))
            }
            NameMethod::Change => {
                let who = match needs(&who) {
                    Ok(w) => w,
                    Err(a) => return a,
                };
                let mut body = body;
                let all = match body.bytes(body.left()) {
                    Ok(all) => all,
                    Err(_) => return bad,
                };
                if self.core.partial {
                    return st(proto_fs::READ_ONLY_FILESYSTEM);
                }
                let t_pre = layerd::stamps::begin();
                let Ok(_asked) = n::Change::read(proto_wire::Reader::new(all)) else {
                    return bad;
                };
                if self.core.changes_answer_walking() {
                    return st(l::WALKING);
                }
                layerd::stamps::end(layerd::stamps::PRE, t_pre);
                // A change is a job: the table of jobs answers busy (STARTING) when it is full or
                // the session holds its share, and the walk and the calls are not in the step of
                // the request.
                let t_place = layerd::stamps::begin();
                let place = match self.place_for(label, r.level()) {
                    Ok(place) => place,
                    Err(answer) => return answer,
                };
                layerd::stamps::end(layerd::stamps::PLACE, t_place);
                let t_start = layerd::stamps::begin();
                if let Err(status) = self.changes[place].start_request(place as u8, all) {
                    return Answer::Status(status);
                }
                layerd::stamps::end(layerd::stamps::START, t_start);
                #[cfg(feature = "probe-restart")]
                {
                    self.die_after[place] = _asked.first.ends_with(b"/.die-after");
                }
                let t_defer = layerd::stamps::begin();
                let answer = self.defer_at(r, place, who, label, JobKind::Change, Stage::Changing);
                layerd::stamps::end(layerd::stamps::DEFER, t_defer);
                answer
            }
            NameMethod::Wait => {
                if let Err(a) = needs(&who) {
                    return a;
                }
                let Ok(ticket) = n::read_wait(body) else {
                    return bad;
                };
                if r.handles.len() > 1 {
                    return bad;
                }
                // A ticket the table never gave (a bit above its place and generation) is refused:
                // the table would read it as another ticket, and the notification kept for it would
                // never be told.
                if let Some(event) = copy::Event::of(ticket) {
                    return self.wait_event(event, r, label);
                }
                if !copy::ticket_valid(ticket) {
                    return st(proto_fs::INVALID_ARGUMENT);
                }
                // WAIT is answered at once: 0 or the failure when the copy is over, COPYING while it
                // goes on. The kernel gives no end to the wait of a thread for the reply of a request
                // that a service has taken, so a wait that a signal may end is the program's `receive`
                // on its own channel: the copy of that channel the request brings (NOTIFY, labelled
                // with the ticket) is kept here and notified when the copy ends.
                match self.core.copy_wait(ticket) {
                    copy::Wait::Over(0) => Answer::Status(Status::Ok),
                    copy::Wait::Over(code) => st(code),
                    copy::Wait::Pending => {
                        if r.handles.len() == 1 {
                            let Ok(handle) = r.handles.take::<Channel>(0) else {
                                return Answer::Status(Status::Kernel(abi::Error::WrongType));
                            };
                            // Up to `PER_OWNER` notifications of a session are kept, for one ticket or
                            // several (another thread of the program, or the same one after a
                            // signal); none is told before its copy ends. A session over its share
                            // is told STARTING, and its program backs off.
                            if let copy::Added::Full(_) =
                                self.waiters.add(label, r.level(), ticket, handle)
                            {
                                return st(layerd::starting::code(layerd::starting::Cause::Copies));
                            }
                            // The program waits for the copy: the worker is lent its level.
                            self.lend_sync();
                        }
                        match n::write_copying(ticket, r.reply()) {
                            Ok(()) => Answer::Reply(rt::handle::Outgoing::new()),
                            Err(status) => Answer::Status(status),
                        }
                    }
                }
            }
            NameMethod::Fstat => {
                let Ok(handle) = n::read_handle(body) else {
                    return bad;
                };
                // The call to the data file service is made in the step of a job (the step of the
                // request makes none); a session with no binding, a description that is gone and a
                // bad handle are answered here.
                if let Some(who) = who
                    && !cfg!(feature = "break-layerd-stat-in-request")
                    && self.core.walkable()
                    && self.core.fstat_asks_data(label, handle)
                    && let Some(deferred) =
                        self.defer_walk(r, who, label, JobKind::Fstat, Stage::Fstat(handle))
                {
                    return deferred;
                }
                reply_of(self.core.fstat(label, handle, r.reply()))
            }
            NameMethod::ReadDir => {
                let Ok(handle) = n::read_handle(body) else {
                    return bad;
                };
                match self.core.read_dir_into(label, handle, r.reply()) {
                    Ok(len) => {
                        #[cfg(feature = "steps")]
                        rt::service::step_detail(7600 + (len as u64 / 64));
                        #[cfg(not(feature = "steps"))]
                        let _ = len;
                        Answer::Reply(rt::handle::Outgoing::new())
                    }
                    Err(status) => Answer::Status(status),
                }
            }
            NameMethod::Rewind => {
                let Ok(handle) = n::read_handle(body) else {
                    return bad;
                };
                status_of(self.core.rewind(label, handle))
            }
            NameMethod::SeekDir => {
                let Ok((handle, cursor)) = n::read_seek_dir(body) else {
                    return bad;
                };
                status_of(self.core.seek_dir(label, handle, cursor))
            }
            NameMethod::Close => {
                let Ok(handle) = n::read_handle(body) else {
                    return bad;
                };
                status_of(self.core.close(label, handle))
            }
            // Not served in this part (the list of methods keeps them from here).
            _ => Answer::Status(Status::UnknownMethod),
        }
    }

    /// LIST, STATUS and the methods of proto_layer that name a layer.
    fn layer(&mut self, method: l::Method, label: u64, r: &mut Request<'_>) -> Answer {
        // The methods that name a layer are the superuser's (NOT_ALLOWED for any other, as for the
        // ones this part serves later), whatever layer they name.
        if !matches!(method, l::Method::List | l::Method::Status) {
            if let Some(place) = self.slot_of(label) {
                self.look(place);
            }
            let root = self
                .slot_of(label)
                .and_then(|p| self.sessions[p].as_ref())
                .and_then(|rec| rec.binding.bound())
                .is_some_and(|v| v.ids.euid == 0);
            if !root {
                return st(l::NOT_ALLOWED);
            }
        }
        match method {
            l::Method::List => {
                let Ok(first) = l::read_word(r.body()) else {
                    return Answer::Status(Status::BadSize);
                };
                reply_of(self.core.list(first, r.reply()))
            }
            l::Method::Status => {
                if r.body().finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                reply_of(
                    self.core
                        .status(r.reply(), hasher::running().1, self.order_wait()),
                )
            }
            l::Method::Freeze => {
                let Ok(note) = l::read_freeze(r.body()) else {
                    return Answer::Status(Status::BadSize);
                };
                let mut text = [0u8; l::NOTE_MAX];
                text[..note.len()].copy_from_slice(note);
                let len = note.len();
                self.freeze(label, &text[..len], r)
            }
            l::Method::Take => {
                let answer = self.take(label, r);
                self.kick_orders();
                answer
            }
            l::Method::Cancel => {
                let answer = self.cancel(label, r);
                self.kick_orders();
                answer
            }
            // A layer is named by a selector; the live layer is the only one, and the others are
            // no layer of this volume in this part.
            l::Method::Diff => match l::read_diff(r.body()) {
                Ok(_) => st(l::NOT_FOUND),
                Err(e) => Answer::Status(e),
            },
            l::Method::Check => self.check(label, r),
            l::Method::Sealed => self.sealed(label, r),
            l::Method::Rollback => self.layer_change(OpKind::Rollback, label, r),
            l::Method::Remove => self.layer_change(OpKind::Remove, label, r),
            l::Method::Squash => self.squash(label, r),
            l::Method::Export => match l::read_export(r.body()) {
                Ok(_) => st(l::NOT_FOUND),
                Err(e) => Answer::Status(e),
            },
            _ => Answer::Status(Status::UnknownMethod),
        }
    }
}

/// The reply of a long operation, through the request's reply buffer.
fn long_answer(r: &mut Request<'_>, reply: proto_wire::long::Reply<'_>) -> Answer {
    match reply.write(r.reply()) {
        Ok(()) => Answer::Reply(rt::handle::Outgoing::new()),
        Err(status) => Answer::Status(status),
    }
}

/// The status of a session whose binding lapsed or never was: AUTHENTICATING until BIND.
fn unbound() -> Status {
    Status::Unknown(proto_fs::AUTHENTICATING)
}

/// The reply a handler wrote, or its status.
fn reply_of(result: Result<(), Status>) -> Answer {
    match result {
        Ok(()) => Answer::Reply(rt::handle::Outgoing::new()),
        Err(status) => Answer::Status(status),
    }
}

fn status_of(result: Result<(), Status>) -> Answer {
    Answer::Status(result.err().unwrap_or(Status::Ok))
}

impl Service<0> for Layerd {
    /// The version of the names; the methods of proto_layer have their own (`version_of`).
    const VERSION: u16 = proto_fs::VERSION;
    const METHODS: &'static [u16] = METHODS;
    // The line of the answers STARTING goes to the console after the reply: a print of 6,000 to
    // 16,000 ticks is no part of the step of the request that happened to be the first after half a
    // second (#910), and the client does not wait for it.
    const OWES_REPLY: bool = false;

    #[cfg(feature = "steps")]
    fn measured_step(&mut self, sample: rt::service::StepSample, _: &[Option<Session<(), 0>>]) {
        report_stack_depth();
        LONGEST_WALL.fetch_max(sample.wall, core::sync::atomic::Ordering::Relaxed);
        // The window of the walk of the data file service.
        {
            use core::sync::atomic::Ordering::Relaxed;
            let end = rt::time::now();
            if self.walk_goes_on() {
                let last = WALK_WINDOW[0].swap(end, Relaxed);
                if last == 0 {
                    WALK_WINDOW[4].store(end, Relaxed);
                } else {
                    WALK_WINDOW[3].fetch_max(end.saturating_sub(last), Relaxed);
                }
                WALK_WINDOW[1].fetch_add(1, Relaxed);
                if (1000..5000).contains(&sample.detail) {
                    WALK_WINDOW[5].fetch_add(1, Relaxed);
                }
                WALK_WINDOW[2].fetch_max(sample.wall, Relaxed);
            } else if let last = WALK_WINDOW[0].swap(0, Relaxed)
                && last != 0
            {
                let us = |t: u64| rt::time::ticks_to_ns(t) / 1000;
                rt::println!(
                    "layerd: walk window: {} steps, the longest {} us of wall time, the longest gap between two steps {} us, heartbeat period {} us, over {} us, {} steps of change jobs",
                    WALK_WINDOW[1].swap(0, Relaxed),
                    us(WALK_WINDOW[2].swap(0, Relaxed)),
                    us(WALK_WINDOW[3].swap(0, Relaxed)),
                    HEARTBEAT_NS.load(Relaxed) / 1000,
                    us(last.saturating_sub(WALK_WINDOW[4].load(Relaxed))),
                    WALK_WINDOW[5].swap(0, Relaxed)
                );
            }
        }
        {
            use core::sync::atomic::Ordering::Relaxed;
            let steps = RENAME_OVER_DIR[1].swap(0, Relaxed);
            if steps != 0 {
                rt::println!(
                    "layerd: a rename over a directory took {} us of wall time in {} steps of the loop",
                    RENAME_OVER_DIR[0].load(Relaxed),
                    steps
                );
            }
        }
        // The longest step of kind 64 of each detail over 15,000 ticks, told when it grows (the
        // step line of the kind tells only the longest of the kind, #919).
        if sample.kind == 64 && sample.took > 15_000 {
            use core::sync::atomic::Ordering::Relaxed;
            static DETAILS: [[core::sync::atomic::AtomicU64; 2]; 32] =
                [const { [const { core::sync::atomic::AtomicU64::new(0) }; 2] }; 32];
            let slot = DETAILS
                .iter()
                .find(|d| d[0].load(Relaxed) == sample.detail + 1)
                .or_else(|| {
                    DETAILS.iter().find(|d| {
                        d[0].compare_exchange(0, sample.detail + 1, Relaxed, Relaxed)
                            .is_ok()
                    })
                });
            if let Some(slot) = slot
                && sample.took > slot[1].fetch_max(sample.took, Relaxed)
            {
                rt::println!(
                    "layerd: detail {} of kind 64 took {} ticks",
                    sample.detail,
                    sample.took
                );
            }
        }
        // The steps of the rename stage of a change job (the detail 3000 and the number of the
        // step of the stage): the longest of each is told when it grows, for the measurement of
        // the rename over a directory (#910).
        if (3000..3010).contains(&sample.detail) {
            static LONGEST: [core::sync::atomic::AtomicU64; 10] =
                [const { core::sync::atomic::AtomicU64::new(0) }; 10];
            let at = (sample.detail - 3000) as usize;
            if sample.took
                > LONGEST[at].fetch_max(sample.took, core::sync::atomic::Ordering::Relaxed)
            {
                rt::println!(
                    "layerd: rename stage step {} took {} ticks",
                    sample.detail - 3000,
                    sample.took
                );
            }
        }
    }

    fn between_requests(&mut self) {
        starting_line(false);
    }
    type Data = ();
    const RESERVED: usize = 1;

    fn rooted(&self, label: u64) -> bool {
        label == l::ROOT
    }

    fn version_of(method: u16) -> u16 {
        if method < 64 {
            l::VERSION
        } else {
            proto_fs::VERSION
        }
    }

    fn request(&mut self, session: &mut Session<(), 0>, r: &mut Request<'_>) -> Answer {
        self.tell_stamps();
        let t_req = layerd::stamps::begin();
        #[cfg(feature = "probe-waits")]
        let asked = r.label();
        // The requests of the names: the operations of `layer` poll with their own answers.
        #[cfg(feature = "probe-waits")]
        let named = asked != l::ROOT && l::Method::from_number(r.method()).is_none();
        #[cfg(feature = "probe-waits")]
        if named {
            probe().asked(asked, uptime_ms());
        }
        let answer = self.request_body(session, r);
        #[cfg(feature = "probe-waits")]
        match &answer {
            _ if !named => {}
            Answer::Deferred => {}
            Answer::Status(status) => answered(asked, uptime_ms(), status.code()),
            _ => {
                let code = reply_code(r.reply().as_bytes());
                answered(asked, uptime_ms(), code)
            }
        }
        layerd::stamps::end(layerd::stamps::REQ, t_req);
        answer
    }

    /// After the notifications and the heartbeat: the first check of all the layers once the
    /// service is up (it is queued last, behind the seals), and again after each day of uptime.
    fn maintenance(&mut self, sessions: &mut [Option<Session<(), 0>>], notice: Notice) {
        let t_maint = layerd::stamps::begin();
        self.maintenance_body(sessions, notice);
        layerd::stamps::end(layerd::stamps::MAINT, t_maint);
    }

    /// The client of a label went (a session that never sent a request included): its
    /// descriptions close and its identity copy goes.
    fn closed(&mut self, label: u64) {
        #[cfg(feature = "steps")]
        serve_line();
        data::kind(layerd::calls::GONE);
        self.core.gone(label);
        self.queue.drop_label(label);
        self.waiters.drop_owner(label);
        self.seal_waits.drop_label(label);
        self.waiting.forget(label);
        self.lend_sync();
        if self
            .freeze_cancel
            .as_ref()
            .is_some_and(|(l0, _)| *l0 == label)
        {
            self.freeze_cancel = None;
        }
        if self.check_op.is_some_and(|(l0, _)| l0 == label) {
            self.depart_checks(label);
            self.check_op = None;
        }
        // A rollback or a removal under way runs to its end with nobody to tell.
        if let Some(op) = self.layer_op.as_mut()
            && op.label == label
        {
            op.label = 0;
            self.core.squash.owner = None;
        }
        // The results of the session that nobody takes any more.
        self.finished.drop_label(label);
        if let Some(place) = self.slot_of(label) {
            // A freeze the worker has not taken is taken back; one it has ends, and nobody takes
            // its result.
            if let Some((l0, _)) = self.freeze_op
                && l0 == label
                && self.freeze_frozen.is_none()
                && worker::withdraw_freeze()
            {
                self.core.freeze_abort();
                self.freeze_op = None;
            } else if let Some((l0, _)) = self.freeze_op
                && l0 == label
                && self.freeze_frozen.is_some()
            {
                self.freeze_op = None;
                self.freeze_frozen = None;
            }
            if let Some(rec) = self.sessions[place].as_mut() {
                self.ops.gone(&mut rec.long);
            }
            self.sessions[place] = None;
            self.used -= 1;
        }
        self.kick_orders();
    }

    fn notification(&mut self, notice: Notice) {
        #[cfg(feature = "break-layerd-walk-chatter")]
        if self.walk_goes_on() {
            let _ = sys::notify(&self.walk_step, 1);
        }
        #[cfg(feature = "break-layerd-walk-blocks")]
        if self.walk_goes_on() {
            static BLOCKED: core::sync::atomic::AtomicBool =
                core::sync::atomic::AtomicBool::new(false);
            if !BLOCKED.swap(true, core::sync::atomic::Ordering::Relaxed) {
                let from = rt::time::now();
                while rt::time::ticks_to_ns(rt::time::now().saturating_sub(from)) < 80_000_000 {}
            }
        }
        self.tell_stamps();
        // The data file service ended its walk: the changes that were held go on.
        if notice.label == LABEL_WALKEND {
            self.core.walk_ended();
            self.tell_walk();
            let _ = sys::notify(&self.walk_step, 1);
            return;
        }
        if notice.label == LABEL_DATA {
            // An answer of the data thread is there: the jobs that waited for it and the build go on.
            #[cfg(feature = "steps")]
            rt::service::step_detail(1900);
            data::kind(layerd::calls::WALK);
            data::detail(1900);
            #[cfg(feature = "steps")]
            {
                let late = rt::time::now().saturating_sub(datathread::FINISHED_AT.load(Acquire));
                self.data_late += late;
                self.data_answers += 1;
                if self.data_answers.is_multiple_of(256) {
                    rt::println!(
                        "layerd: the loop came to {} answers of the data thread, {} ns after each on the mean",
                        self.data_answers,
                        rt::time::ticks_to_ns(self.data_late) / self.data_answers
                    );
                }
            }
            self.commit_waits = false;
            self.core.reap_waits = false;
            for job in self.jobs.iter_mut().flatten() {
                job.waits = false;
            }
            // What nobody will take is dropped (a description a successful OPEN opened is closed).
            let owned: [bool; layerd::orders::PLACES] = core::array::from_fn(|i| {
                if i < JOBS {
                    self.jobs[i].is_some()
                } else {
                    i == layerd::orders::BUILD && self.core.state == State::Starting
                }
            });
            let commit = self.commit;
            let reaping = self.core.reaping();
            self.core
                .volume
                .sweep_both(&|place| owned[place], &|place| {
                    if place < JOBS {
                        self.jobs[place].is_some()
                    } else if place == JOBS {
                        commit
                    } else {
                        // The reaper's place (the others of the table are not used).
                        place == layerd::orders::REAPER && reaping
                    }
                });
            // The jobs, the commit job and the reaper that waited for an answer go on.
            if self.has_jobs() || self.core.reap_runnable() {
                let _ = sys::notify(&self.walk_step, 1);
            }
            if self.core.state == State::Starting {
                let _ = sys::notify(&self.step, 1);
            }
            self.lend_sync();
            return;
        }
        if notice.label == LABEL_WALK {
            #[cfg(feature = "steps")]
            rt::service::step_detail(1000);
            data::kind(layerd::calls::WALK);
            self.walk_job();
            // The last job that ended lets the order that held new jobs start.
            if self.holding && !self.has_jobs() {
                self.kick_orders();
            }
            return;
        }
        if notice.label == LABEL_ORDER {
            // The start of a queued order is a kind of step of its own (kind 65), so that the gate
            // judges it apart from the other notifications.
            rt::service::step_own();
            #[cfg(feature = "steps")]
            rt::service::step_detail(1200);
            data::kind(layerd::calls::ORDER);
            let t_order = layerd::stamps::begin();
            self.order_step();
            layerd::stamps::end(layerd::stamps::ORDER, t_order);
            return;
        }
        if notice.label == LABEL_COPY {
            #[cfg(feature = "steps")]
            rt::service::step_detail(1100);
            data::kind(layerd::calls::COPY);
            self.copies_ended();
            return;
        }
        #[cfg(feature = "steps")]
        rt::service::step_detail(2000);
        data::kind(layerd::calls::LOOP);
        if notice.label != LABEL_STEP {
            return;
        }
        // The end of the build takes steps of its own, one thing in each: the call to the RAM file
        // service that switches its write guard on, then each line (a line of the console is a few
        // thousand ticks, and a step stays under the gate of 0.9 B).
        match self.tail {
            TAIL_MARK => {
                if !ROOTED.load(Acquire) {
                    leave_mark(&self.core.lower.files, gaveup::ROOT_MARK);
                }
                self.tail = TAIL_GUARD;
                let _ = sys::notify(&self.step, 1);
                return;
            }
            TAIL_GUARD => {
                #[cfg(feature = "steps")]
                rt::service::step_detail(5010);
                // The root is decided by the names now: the write guard of the RAM file service
                // goes on before READY, so the launcher starts nothing while a write can pass the
                // layers. A refusal is tried again in the next step, and the instance ends after
                // `GUARD_TRIES` of them (init starts the next one).
                match self.core.guard_lower() {
                    Ok(_) => {
                        rt::println!("layerd: write guard of the root on");
                        if !self.ready_told
                            && let Err(why) = rt::service::ready(&self.parent)
                        {
                            rt::println!("layerd: READY refused: {why:?}");
                        }
                        self.ready_told = true;
                        self.tail = TAIL_REPORT;
                        self.tell_ready();
                    }
                    Err(why) => {
                        self.guard_tries += 1;
                        rt::println!("layerd: GUARD refused: {why:?}");
                        if self.guard_tries >= GUARD_TRIES {
                            sys::process_exit(GUARD_REFUSED);
                        }
                    }
                }
                let _ = sys::notify(&self.step, 1);
                return;
            }
            TAIL_REPORT => {
                #[cfg(feature = "steps")]
                rt::service::step_detail(5011);
                if core::mem::take(&mut self.core.squash.resume_refused) {
                    rt::println!(
                        "layerd: the squash line of COMPOSITION names a range that does not hold, the moves are not resumed"
                    );
                }
                if let Some(r) = self.report.take() {
                    rt::println!(
                        "layerd: index of {} names and {} deletions built in {} ms, {} steps, {} overruns, READY at {} ms of uptime",
                        r.added,
                        r.deleted,
                        r.ms,
                        r.steps,
                        r.overruns,
                        r.up
                    );
                }
                #[cfg(feature = "steps")]
                rt::println!(
                    "layerd: the longest step of the loop until READY took {} us of wall time",
                    rt::time::ticks_to_ns(LONGEST_WALL.load(Acquire)) / 1000
                );
                self.tail = TAIL_CALLS;
                let _ = sys::notify(&self.step, 1);
                return;
            }
            TAIL_CALLS => {
                #[cfg(feature = "steps")]
                rt::service::step_detail(5012);
                rt::println!(
                    "layerd: {} sealed layers built from their manifests",
                    self.core.manifest_layers
                );
                let (calls, waited) = self.core.volume.inner.stats.totals();
                rt::println!(
                    "layerd: build made {calls} calls to the data file service and waited {} ms for them, the longest step took {} us ({}), the longest gap between two steps that made progress {} ms",
                    rt::time::ticks_to_ns(waited) / 1_000_000,
                    rt::time::ticks_to_ns(self.longest_step) / 1000,
                    data::method_name(self.longest_method),
                    self.watch.longest_gap_ns() / 1_000_000
                );
                self.tail = TAIL_STARTING;
                let _ = sys::notify(&self.step, 1);
                return;
            }
            TAIL_STARTING => {
                #[cfg(feature = "steps")]
                rt::service::step_detail(5013);
                starting_line(true);
                self.tail = TAIL_NONE;
                // A SQUASH that a cut left goes on from the list of its moves.
                self.kick_squash();
                return;
            }
            _ => {}
        }
        // `probe-stall-build`: the build stops after 100 steps and asks for no more, as a lost step
        // would leave it (the watch of the build ends the instance, `layerd::buildwatch`).
        #[cfg(feature = "probe-stall-build")]
        if !self.ready && self.core.build_steps() >= 100 {
            return;
        }
        let started = rt::time::now();
        self.core.volume.inner.stats.begin_step();
        self.core.volume.level =
            datathread::build_level(self.waiters.highest_level_of(copy::Event::Ready));
        // The steps that empty `work/` call the data service as the start did (at most two calls a
        // step): they count under the kind of the start.
        if self.core.work_pending {
            data::kind(layerd::calls::PREPARE);
        }
        let finished = self.core.build_step();
        #[cfg(feature = "steps")]
        rt::service::step_detail(5100 + u64::from(self.core.build_part()));
        #[cfg(feature = "probe-slow-build")]
        slow_build();
        if let Some(names) = self.core.take_work_done() {
            if names != 0 {
                rt::println!(
                    "layerd: work/ held {names} names an earlier instance left, removed at {} ms of uptime",
                    uptime_ms()
                );
            } else {
                rt::println!("layerd: work/ is empty at the start");
            }
        }
        // The emptying of `work/` met the walk of the data service: the next try comes with the
        // next notice (the heartbeat's), and the loop is free in between.
        let work_paused = self.core.work_paused();
        let build_waits = self.core.take_waiting();
        // A step that waits for the answer of an order made no progress: its answer asks for the next.
        if !build_waits {
            self.build_progress = true;
        }
        if !self.ready {
            let took = rt::time::now().saturating_sub(started);
            if took > self.longest_step {
                self.longest_step = took;
                self.longest_method = self.core.volume.inner.stats.step_method();
            }
        }
        if finished && self.ready && self.rebuilding {
            // The build after a ROLLBACK is over: the lock of the changes goes and the client is
            // told.
            self.rebuilding = false;
            self.core.rebuilt();
            let live = u32::from(self.core.live_number());
            match self.core.state {
                State::Ready => {
                    rt::println!(
                        "layerd: index of {} names built again in {} steps, live layer {live:02}, in {} ms, READY at {} ms of uptime",
                        self.core.index.names(),
                        self.core.build_steps(),
                        rt::time::ticks_to_ns(rt::time::now().saturating_sub(self.rebuild_at))
                            / 1_000_000,
                        uptime_ms()
                    );
                    self.layer_op_result(Ok(live));
                    self.tell_ready();
                    self.hash_pump();
                }
                other => {
                    rt::println!("layerd: not serving after the rollback: {other:?}");
                    self.layer_op_result(Err(l::IO));
                    self.tell_ready();
                }
            }
            return;
        }
        if finished {
            if !self.ready {
                self.ready = true;
                let (added, deleted) = self.core.index.counts();
                match self.core.state {
                    State::Ready => {
                        // The lines wait for a step of their own: a line of the console is a
                        // few thousand ticks, and the step that ends the build is long enough.
                        let (ms, overruns) = build_time();
                        let up = rt::time::ticks_to_ns(rt::time::now()) / 1_000_000;
                        self.report = Some(BuildReport {
                            added,
                            deleted,
                            ms,
                            steps: self.core.build_steps(),
                            overruns,
                            up,
                        });
                    }
                    other => {
                        rt::println!("layerd: not serving: {other:?}");
                        // Before READY: what programs write to memory from now on stays on top.
                        if gaveup::leaves_mark(ROOTED.load(Acquire), other)
                            && !SKIPPED.load(Acquire)
                            && !LATE.load(Acquire)
                        {
                            leave_mark(&self.core.lower.files, gaveup::NO_LAYERS_MARK);
                        }
                        if other == State::NoStore {
                            let why = match LATE.load(Acquire) {
                                false => "no data volume",
                                true => "the data volume was not ready in time",
                            };
                            rt::println!(
                                "layerd: {why}: the root is memory-only, writes to it go to the RAM file service and will not persist"
                            );
                        }
                    }
                }
                if self.core.index.prune_lost != 0 {
                    rt::println!(
                        "layerd: the pruning had no room for {} directories: their names stay in the index",
                        self.core.index.prune_lost
                    );
                }
                let (names, marks) = self.core.left_out();
                if names + marks != 0 {
                    rt::println!(
                        "layerd: {names} names and {marks} marks left out for the buckets of the index (directories among the names take their subtrees with them): the root is served read-only"
                    );
                }
                if self.core.skipped() != 0 {
                    rt::println!(
                        "layerd: {} directories left out: their path passes the volume's limit",
                        self.core.skipped()
                    );
                }
                if self.report.is_some() {
                    // READY comes with the guard (`TAIL_GUARD`), which comes after the mark of
                    // the root (`TAIL_MARK`).
                    self.tail = TAIL_MARK;
                    let _ = sys::notify(&self.step, 1);
                } else {
                    if !self.ready_told
                        && let Err(why) = rt::service::ready(&self.parent)
                    {
                        rt::println!("layerd: READY refused: {why:?}");
                    }
                    self.ready_told = true;
                    self.tell_ready();
                    #[cfg(feature = "probe-end-once-gave-up")]
                    if !SKIPPED.load(Acquire) {
                        rt::println!("layerd: probe: this instance ends after it gave up");
                        sys::process_exit(1);
                    }
                    #[cfg(feature = "break-layerd-stray-call")]
                    if SKIPPED.load(Acquire) {
                        stray_call(&self.parent);
                    }
                }
            }
        } else {
            if self.core.raising() {
                self.pump_raise();
            }
            // A load with no chunk yet and the raise of the root wait for the worker, which tells
            // the loop (`copies_ended`).
            // A step that waits for the answer of an order is asked for again by that answer.
            if !self.core.build_waits() && !build_waits && !work_paused {
                let _ = sys::notify(&self.step, 1);
            }
        }
    }
}

/// The planted fault of `layer-slow-disk breaks`: a request that the search holds, from the loop.
#[cfg(feature = "break-layerd-stray-call")]
fn stray_call(parent: &Handle<Channel>) {
    let mut w = proto_wire::Writer::new();
    if let Ok(session) = rt::service::connect(parent, "datafs")
        && proto_data::path_call(proto_data::Method::Stat, b"/", &mut w).is_ok()
    {
        let _ = sys::send(&session, w.as_bytes());
    }
}

/// An answer for the probe of the waits, with the line of the run of refusals it ends.
#[cfg(feature = "probe-waits")]
fn answered(label: u64, now: u64, code: u32) {
    if let Some(run) = probe().answered(label, now, said(code)) {
        rt::println!(
            "layerd: probe-waits: a run of refusals of {} ms (late {} ms, {} ms in all), window {} ms, accepted {} ms, session {}: {} for an order, {} for the lock, {} others, at {now} ms",
            run.ms,
            run.late,
            run.ms + run.late,
            run.window,
            run.accepted,
            label as u16,
            run.order,
            run.lock,
            run.other
        );
    }
}

/// What the code of an answer says to a program. BUILDING has no window, so it is no refusal here.
#[cfg(feature = "probe-waits")]
fn said(code: u32) -> layerd::probewaits::Said {
    use layerd::probewaits::Said;
    match code {
        l::STARTING => Said::Refused(layerd::starting::last_cause()),
        // The busy answer of the kernel spends the same window of the program.
        c if c == Status::Kernel(abi::Error::WouldBlock).code() => {
            Said::Refused(layerd::starting::Cause::Jobs)
        }
        proto_fs::COPYING => Said::Copying,
        _ => Said::Other,
    }
}

#[cfg(feature = "probe-waits")]
fn reply_code(bytes: &[u8]) -> u32 {
    bytes
        .first_chunk::<4>()
        .map_or(0, |b| u32::from_le_bytes(*b))
}

/// The table of the probe of the waits, in the data of the program: the frame of `main` has no room
/// for it. The loop of the service alone reaches it.
#[cfg(feature = "probe-waits")]
fn probe() -> &'static mut layerd::probewaits::Waits {
    static mut WAITS: layerd::probewaits::Waits = layerd::probewaits::Waits::new();
    // SAFETY: only the thread of the loop calls this, and no caller keeps the reference.
    unsafe { &mut *core::ptr::addr_of_mut!(WAITS) }
}
