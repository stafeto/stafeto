// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The POSIX process service (spec 2, section 3.1): it creates every POSIX
//! process itself and keeps its record, PID and credentials. The service
//! gives every session it serves through `handle_label` on its own
//! channel, the label naming the record (proto_process::Label), so the
//! label of a request finds its record in O(1) and no kernel call names a
//! process. Create, Loaded and Abandon come only through the channel
//! with no label, from the service's own receiving thread (adopt.rs),
//! which takes the records init's table starts with ADOPT and loads their
//! programs from the boot image (make.rs), and Replace from the thread
//! that tells init of an exec (replace.rs). Create makes the record, the place of its end, a copy of
//! the channel with NOTIFY and the record's exit label at the process's
//! ceiling, and the process with it, so that the kernel tells the service
//! of the end: the record ends with that notification alone, whoever
//! holds a copy of its session, and waits as a zombie for its parent's
//! wait (WaitStart, WaitTake, WaitCancel: a long operation in two steps,
//! rt::service::LongOps), or goes at once without a parent. Each record
//! has a page in its process (pages.rs) with its identity.
#![no_std]
#![no_main]
use core::cell::UnsafeCell;
#[cfg(feature = "image-probe")]
mod image_probe_main;
use core::sync::atomic::Ordering;
#[cfg(feature = "image-probe")]
use posix_process_service::image_probe::{self, Terminal};
use posix_process_service::images::{self, Images};
use posix_process_service::listing;
use posix_process_service::loaders::{self, LOADERS, Loaders, Stage};
use posix_process_service::orders;
use posix_process_service::placing::{self, Crowd};
use posix_process_service::queue::Queue;
use posix_process_service::queued::{Queued, Waiting};
use posix_process_service::records::{self, Exit, GroupError, Join, Record, Records, State};
use posix_process_service::rejoin::{self, Outcome, Refusal, Rejoin};
use posix_process_service::roots::{Registration, Roots, TAKEN_RIGHTS, registration};
use posix_process_service::shares::{self, Got, Shares};
use posix_process_service::signals::{self, Info, PageStart, Posted};
use posix_process_service::stopping::{Act, Stop};
use posix_process_service::terminals::Terminals;
use posix_process_service::timers::{self, Timers};
use posix_process_service::waits::{WAITS_OF_RECORD, Wait, Waits};
use posix_process_service::walk::{self, Step, Target, Walk};
use proto_process::{
    CLD_DUMPED, CLD_EXITED, CLD_KILLED, Change, Create, Credentials, End, ForkStart, INIT_PID,
    Label, LoaderOf, LoaderRoot, Method, PAGE_CHLD_IGNORED, PAGE_NOCLDWAIT, Page, Place, RECORDS,
    SI_KERNEL, SI_QUEUE, SI_TIMER, SI_USER, SIGCHLD, SIGCONT, SIGKILL, SIGNAL_MAX, SIGSTOP,
    SIGTERM, SPAWN_FLAGS, Selector, SetId, SpawnStart, WCONTINUED, WEXITED, WNOHANG, WNOWAIT,
    WSTOPPED, WaitResult, WaitStart, by_queue,
};
use proto_wire::{Status, Writer, long};
use rt::{
    abi::{self, Access, ObjectKind, Rights, Source},
    handle::{Channel, Handle, Memory, Outgoing, Process, Resource, Thread, Timer},
    service::{
        Answer, Config, Heartbeat, LongOps, LongSession, Notice, Pending, Request, Service, Session,
    },
    sys,
};
mod adopt;
#[cfg(feature = "debug")]
mod attach;
mod budgets;
mod calendar;
mod ends;
mod generations;
mod jobs;
mod lifetime_page;
mod loader;
mod make;
mod pages;
mod reaper;
mod rejoiner;
mod replace;
use core::mem::{ManuallyDrop, MaybeUninit};
rt::entry!(main);
/// The sessions of the loop: those of the service's own threads through
/// the channel with no label at place 0, a record's at its index plus 1,
/// a loader's after them (`Service::place`), and a few for labels no
/// record has: the notary sessions init gives the vouchers, and a session
/// of a record that went, whose place a new record took, which asks there
/// and gets UNREGISTERED, or LIMIT_REACHED while the spare places are
/// taken.
const SESSIONS: usize = PLACED + 8;
/// The places `Service::place` gives.
const PLACED: usize = RECORDS + 1 + LOADERS;
/// Where the service maps the boot image, read-only, for as long as it
/// lives: the programs it loads are read from there.
const IMAGE: usize = 0x50_0000_0000;
/// The waits of the service at most (spec 2, 3.4): 16 of a record, 1024
/// in all; past them a wait is EAGAIN.
const WAITS: usize = 1024;
/// The ExecCommit of a record of init's table that waits until init took
/// the new process (replace.rs): the old image's request, the loader's
/// channel through which the new image hears the record is ready, the
/// copy of the new process for init, the old process, and init's ticket
/// of the record.
struct Replacing {
    pending: Pending,
    ready: Option<Handle<Channel>>,
    process: Option<Handle<Process>>,
    /// The old process, which the service kills once init took the new.
    old: Option<Handle<Process>>,
    ticket: u64,
}
/// A walk of kill(0), kill(-pgid) or kill(-1) that waits (walk.rs): the
/// sender's request, what it sends, and what the steps found so far.
struct Walking {
    walk: Walk,
    pending: Pending,
    signal: u8,
    delivered: bool,
    refused: bool,
    denied: bool,
}
/// What one step of the walk of a TtySignal may spend (`tty_walk_step`): 8
/// units, a delivery costing one and the delivery of SIGCONT to a stopped
/// process (a process control, a report to the parent, an answer to its
/// wait and a SIGCHLD) two; or looks at all the places of the table. With
/// 16 units a crowd of 64 made a step of 19,735 ticks, past 0.9 B of 18,369.
const TTY_UNITS: usize = 8;
const TTY_CONTINUE: usize = 2;
const TTY_LOOKS: usize = RECORDS;
/// The walks of the terminal that wait for the one before them: the
/// terminal service is answered when its request is taken, and its next
/// request (SIGCONT after SIGHUP of a session's end) queues behind.
const TTY_QUEUE: usize = 4;
/// The places in use: the image of the terminal probe queues one walk, so
/// that the refusal with AGAIN and the terminal service's second try run.
const TTY_PLACES: usize = if cfg!(feature = "tty-probe") {
    1
} else {
    TTY_QUEUE
};
/// The walk of a TtySignal. Its request was answered when it was taken;
/// only the probe of a newborn (`probe_newborn`) waits for the end.
struct TtyWalking {
    walk: Walk,
    pgid: u32,
    pending: Option<Pending>,
    signal: u8,
    delivered: bool,
    refused: bool,
    denied: bool,
}
/// The walks of the service that wait for an earlier walk of their sender
/// at most; past them kill is EAGAIN.
const LATER: usize = 64;
/// The methods of the build with `trace`: those of the protocol and SERIALS.
#[cfg(feature = "trace")]
const TRACE_METHODS: [u16; proto_process::METHODS.len() + 1] = {
    let mut methods = [proto_process::SERIALS; proto_process::METHODS.len() + 1];
    let mut i = 0;
    while i < proto_process::METHODS.len() {
        methods[i] = proto_process::METHODS[i];
        i += 1;
    }
    methods
};
#[cfg(any(
    feature = "tty-probe",
    feature = "image-probe",
    feature = "lifetime-probe",
    feature = "return-probe"
))]
const PROBE_METHODS: [u16; proto_process::METHODS.len()
    + if cfg!(feature = "tty-probe") { 2 } else { 0 }
    + if cfg!(feature = "image-probe") { 3 } else { 0 }
    + if cfg!(feature = "lifetime-probe") {
        1
    } else {
        0
    }
    + if cfg!(feature = "return-probe") { 1 } else { 0 }] = {
    let mut methods = [0; proto_process::METHODS.len()
        + if cfg!(feature = "tty-probe") { 2 } else { 0 }
        + if cfg!(feature = "image-probe") { 3 } else { 0 }
        + if cfg!(feature = "lifetime-probe") {
            1
        } else {
            0
        }
        + if cfg!(feature = "return-probe") { 1 } else { 0 }];
    let mut i = 0;
    while i < proto_process::METHODS.len() {
        methods[i] = proto_process::METHODS[i];
        i += 1;
    }
    #[cfg(feature = "tty-probe")]
    {
        methods[i] = proto_process::PROBE_NEWBORN;
        methods[i + 1] = proto_process::PROBE_GROUPS;
    }
    #[cfg(feature = "image-probe")]
    {
        let offset = i + if cfg!(feature = "tty-probe") { 2 } else { 0 };
        methods[offset] = image_probe::ARM;
        methods[offset + 1] = image_probe::TRACE;
        methods[offset + 2] = image_probe::CHILD_HANDOFF;
    }
    #[cfg(feature = "lifetime-probe")]
    {
        let offset = i
            + if cfg!(feature = "tty-probe") { 2 } else { 0 }
            + if cfg!(feature = "image-probe") { 3 } else { 0 };
        methods[offset] = 0xfff0;
    }
    #[cfg(feature = "return-probe")]
    {
        methods[methods.len() - 1] = proto_process::PROBE_CHILD_SESSION;
    }
    methods
};
/// The CPUs a placement tells apart (`Page::cpus` has 64 bits; the kernel
/// runs at most this many).
const MAX_CPUS: usize = placing::MAX_CPUS;
/// The window over which a placement judges whether a process keeps its CPU
/// busy (`Processes::place`).
const LOAD_WINDOW_NS: u64 = 10_000_000;
/// The first real-time signal (relibc's SIGRTMIN).
const REALTIME_MIN: u8 = 35;
/// SIGURG and SIGWINCH, the signals ignored by default besides SIGCHLD and SIGCONT.
const SIGURG: u8 = 23;
const SIGWINCH: u8 = 28;
/// The label of the service's own place for the notification that makes
/// the next step of a walk: a service label no record has (its index
/// is past RECORDS).
const STEP: u64 = 1 << 63 | 0xFFFF;
/// The label of the notice that makes the next step of a walk of the
/// terminal (`tty_step`).
const TTY_STEP: u64 = 1 << 63 | 0xFFFC;
/// How far below the service's level a step of the walks of the terminal
/// runs: the service is at 52 and the terminal service at 50, so the step is
/// at 49, and the terminal service, once its request is answered, runs ahead
/// of the walk and does not wait for all of it.
const TTY_STEP_BELOW: u8 = proto_process::TTY_STEP_BELOW;
/// The label of the service's timer of the processes' timers (`timers`),
/// a service label no record has. The heartbeat's timer has label 0.
const TIMERS: u64 = 1 << 63 | 0xFFFE;
/// The label of the notice with which the thread of EntropyRejoin tells the
/// loop that it made a session for a request or failed (`rejoin_answers`),
/// a service label no record has.
const REJOINED: u64 = 1 << 63 | 0xFFFB;
/// The label of the notice with which the thread of the reaper tells the
/// loop that it closed an object of an image (`reaped`), a service label no
/// record has.
const REAPED: u64 = 1 << 63 | 0xFFFA;
/// The label of the exit place of the reaper's thread: its end (`reaper_gone`).
const REAPER_EXIT: u64 = 1 << 63 | 0xFFF9;
/// The label of the notice with which the clock service tells that it published the calendar.
const CALENDAR: u64 = 1 << 63 | 0xFFF8;

/// The label of the timer at which the loop hangs (`probe-hang`, xtask user-flood): 20 s of the
/// machine's time, whatever the clients do; past it the loop answers nothing, its heartbeat
/// included.
const HANG: u64 = 1 << 63 | 0xFFF7;
const HANG_AT_NS: u64 = 20_000_000_000;

/// Arms the hang on a copy of the loop's channel. The timer and the copy live as long as the
/// service.
fn arm_hang(channel: &Handle<Channel>, level: u8) -> Result<(), abi::Error> {
    let notice = sys::handle_label(channel, Rights::RECEIVE, HANG, level)?;
    let timer = sys::timer_create(&notice, level)?;
    sys::timer_set(&timer, HANG_AT_NS)?;
    core::mem::forget((notice, timer));
    Ok(())
}

/// The last steps of the expired timers: when each began and ended, how many
/// timers it took and when the timer of root among them was due (0 for none).
#[cfg(feature = "cpu-report")]
static STEPS: [[core::sync::atomic::AtomicU64; 4]; 2048] =
    [const { [const { core::sync::atomic::AtomicU64::new(0) }; 4] }; 2048];
#[cfg(feature = "cpu-report")]
static KEPT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// The case the steps probe asked a filled table for (`Timers::fill_table`), 0 when
/// none; the longest step of the expired timers since that; and what the
/// longest step so far did, for the line to print.
#[cfg(feature = "steps")]
static FILLED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg(feature = "steps")]
static LONGEST: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "steps")]
static STEP_CASE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg(feature = "steps")]
static STEP_TICKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "steps")]
static STEP_SIGNALS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "steps")]
static STEP_ARMED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "steps")]
fn print_filled_step() {
    let case = STEP_CASE.swap(0, Ordering::Relaxed);
    if case == 0 {
        return;
    }
    rt::println!(
        "posix: filled step: case {case:x}, {} signals, {} armed, {} ticks",
        STEP_SIGNALS.load(Ordering::Relaxed),
        STEP_ARMED.load(Ordering::Relaxed),
        STEP_TICKS.load(Ordering::Relaxed),
    );
}

/// The real user of the record `owner`, whose timers the pace of `Timers` judges; a record that
/// is gone counts as a user other than root.
fn real_uid<P>(records: &Records<P>, owner: u8) -> u32 {
    records
        .get(usize::from(owner))
        .map_or(u32::MAX, |r| r.credentials.uid)
}

fn hang() -> ! {
    loop {
        core::hint::spin_loop();
    }
}
/// The label of the notice that makes the next portion of a Create (the
/// service's own place, as STEP is).
const CREATING: u64 = 1 << 63 | 0xFFFD;
/// The bits of the label of the notice that makes the next portion of a
/// load: they are followed by the ticket of its place (loaders.rs), whose
/// generation tells a notice of a place that went from one of the place's
/// next load. No record has such a label.
const PORTION: u64 = 1 << 63 | 1 << 62;
const PORTION_MASK: u64 = 3 << 62;
/// What the service holds for a loader (loaders.rs): its thread, the
/// router of the program's signals once the record lives; the copy of its
/// start channel C with NOTIFY, label 2, through which it hears that the
/// record is ready; the parent's SpawnStart, which waits for Boot.
struct Held {
    thread: Option<Handle<Thread>>,
    ready: Option<Handle<Channel>>,
    start: Option<Pending>,
    /// The new process of an exec, which ExecCommit gives the record.
    incoming: Option<Handle<Process>>,
    /// The load is a copy of ForkStart: only ForkCommit and ForkAbort
    /// take it.
    fork: bool,
    /// What the next portion of the load does (the place is Making), or
    /// none once the thread started.
    making: Option<Making>,
    /// The place of the loop's channel that tells it of the next portion, at
    /// the level of the one who asked (PORTION); made with the first notice
    /// and closed with the place.
    portion: Option<Handle<Channel>>,
}
/// A piece of putting the loader into a new process, one for each portion
/// of the loop (spec 2, 3.1; term B bounds a portion): the page of the
/// record, the loader's code, its read-only data, its data and stack, its
/// thread and start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Work {
    Page,
    /// A piece of the code, by its number.
    Code(u64),
    Rodata,
    Data,
    Thread,
}
impl Work {
    /// The number of the piece in the detail of its step line.
    fn detail(self) -> u64 {
        match self {
            Work::Page => 1,
            Work::Code(chunk) => 0x10 + chunk,
            Work::Rodata => 3,
            Work::Data => 4,
            Work::Thread => 6,
        }
    }
}
/// The detail of the step line of a notice of the loop (kind 64), by its
/// source: the end of a process (an Exit notice), the step of the walks
/// (STEP), of the terminal walk (TTY_STEP), the creation of a record
/// (CREATING), the answers after a rejoin (REJOINED), the timers (TIMERS),
/// the end of a process whose image objects the reaper closed (REAPED: the
/// second part of the end, 0x8000; the Exit notice is the first, 0x1000).
/// A portion of a load has `DETAIL_PORTION + Work::detail()`: 0x2001 the
/// page, 0x2010 and up the pieces of the code (8 pages each), 0x2003 the
/// read-only data, 0x2004 the data and stack, 0x2006 the thread and its
/// start. A handler that counts what it did (the answers of a step, the
/// waiting Gets) sets that number over these.
const DETAIL_EXIT: u64 = 0x1000;
const DETAIL_PORTION: u64 = 0x2000;
const DETAIL_CREATING: u64 = 0x3000;
const DETAIL_WALK: u64 = 0x4000;
const DETAIL_TTY: u64 = 0x5000;
const DETAIL_REJOINED: u64 = 0x6000;
const DETAIL_TIMERS: u64 = 0x7000;
const DETAIL_REAPED: u64 = 0x8000;
struct Making {
    work: Work,
    /// The page a child of SpawnStart or ForkStart starts with; none for
    /// an exec, which maps the record's page as it is.
    birth: Option<Birth>,
    /// The level of the loader's thread and of the place of the notices:
    /// the level of the one who asked.
    level: u8,
}
/// The Create that waits for its second portion: the process service's own
/// receiving thread asked for it, one at a time.
struct Creating {
    pending: Pending,
    index: usize,
    /// The label of the record, so that a portion finds out that the record
    /// went (its process ended) between the portions.
    label: u64,
    copy: Result<Handle<Process>, abi::Error>,
}
/// What a child of SpawnStart or ForkStart starts with: its spawn-flags
/// and group, the level of its loader, its credentials and its page.
struct Birth {
    name: [u8; proto_process::NAME_LEN],
    flags: u32,
    pgroup: u32,
    level: u8,
    /// A SpawnStart with a scheduling below the caller's top: the child's
    /// ceiling is its level plus one (`proto_process::START_LOWERED`).
    lowered: bool,
    credentials: Credentials,
    page: PageStart,
}
/// What one delivery of a signal to one process came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Delivery {
    Done,
    Denied,
    Refused,
    /// sigqueue found SIGQUEUE_MAX occurrences waiting: no place for another.
    Again,
}
struct Processes {
    /// The service's channel, which the sessions are copies of.
    channel: ManuallyDrop<Handle<Channel>>,
    /// The channel the identity sessions are copies of (`vouch`).
    identities: ManuallyDrop<Handle<Channel>>,
    /// The priority of the slot of a session: the loop's level.
    level: u8,
    records: Records<Handle<Process>>,
    /// The counter ticks the processes that ended ran (List's pool).
    retired_ticks: u64,
    /// The stop of the service (`stopping`).
    stop: Stop,
    /// The CPU the last placement chose (`place`).
    placed_last: u8,
    /// The placement window (`place`): when it began (0: none yet), the
    /// ticks since start and asleep of each CPU then, the load of each CPU
    /// over the last window that ended in thousandths, and the images put
    /// on each CPU in this window and in the one before.
    window_at: u64,
    /// When the window before began: the stamp of the marks in `window_issued[1]`.
    window_prev_at: u64,
    window_marks: [(u64, u64); MAX_CPUS],
    window_load: [u32; MAX_CPUS],
    /// The full windows in a row of each CPU (placing::full_windows).
    window_full: [u8; MAX_CPUS],
    window_issued: [[u32; MAX_CPUS]; 2],
    /// The ticket init gave each record of its table, 0 for the others.
    tickets: [u64; RECORDS],
    /// The grants of quota init's table gives the service (K5), and the
    /// part of the table each works in: the root of the expenditure of the
    /// init record the grant is `under`, once init has created it.
    grants: proto_init::Grants,
    grant_scope: [proto_process::ExpenditureRoot; proto_init::GRANTS_MAX],
    grant_scoped: [bool; proto_init::GRANTS_MAX],
    /// The ExecCommit of each record that waits for init, by the record's
    /// index, the records whose new process waits for the thread that
    /// tells init, and that thread's Replace that waits for one.
    replacing: [Option<Replacing>; RECORDS],
    replace_queue: Queue,
    replacer: Option<Pending>,
    /// The pages of the records.
    pages: pages::Pages,
    /// The occurrences of signals queued behind the one on a page.
    queued: Queued,
    /// The serial number of the last occurrence of sigqueue (the `status` of
    /// its information on a page, where `Queued::outstanding` finds it).
    sigqueue_serial: u32,
    /// The page of the credentials generations.
    generations: generations::Generations,
    /// Complete PID life stays independent of credentials and image changes.
    lifetimes: lifetime_page::Lifetimes,
    /// The thread of each record's process whose entry the service asks
    /// for once it set a signal on the page (Router).
    routers: [Option<Handle<Thread>>; RECORDS],
    /// The objects of shared memory the processes map as the same pages.
    shares: Shares<Handle<Memory>, Pending>,
    /// The objects of the code and the read-only data of programs, which
    /// the processes of one file map as the same pages (spec 2, 3.12.2).
    images: Images<Handle<Memory>, Pending>,
    /// The witness of each record's process, which init gave with ADOPT:
    /// it closes once the process ended, and init hears of the end.
    witnesses: [Option<Handle<Channel>>; RECORDS],
    /// The waits that wait: LongOps, and what each takes.
    ops: LongOps<WAITS>,
    waits: Waits<WAITS>,
    /// The walks that wait, by their sender's index, and the order of
    /// their next steps.
    walks: [Option<Walking>; RECORDS],
    walking: Queue,
    /// The walks that wait for an earlier walk of their sender, with the
    /// sender's index.
    later: [Option<(usize, Walking)>; LATER],
    /// The walks of TtySignal in the order they came, the first on: the
    /// terminal service is answered at the request, so that its wait does
    /// not grow with the size of the group (5f). Full places lie first.
    tty_walks: [Option<TtyWalking>; TTY_QUEUE],
    orphan_walk: Option<(u32, Walk, bool)>,
    #[cfg(feature = "tty-probe")]
    tty_probe: Option<(usize, u32)>,
    terminal_notice: Option<Handle<Channel>>,
    /// The roots the services of the slots a loader verifies sent with
    /// Register, by root (`proto_process::ROOT_TERMINAL` and the others): a
    /// service that restarts registers again and its root replaces the old.
    loader_roots: Roots<Handle<Channel>>,
    /// The controlling terminals of the sessions (5f).
    terminals: Terminals,
    /// The place of the service's channel that tells it of the next step
    /// (STEP), and whether a step was told and not taken.
    step: Option<Handle<Channel>>,
    step_told: bool,
    /// The same for the steps of the walks of the terminal (TTY_STEP), at
    /// the lower level.
    tty_step: Option<Handle<Channel>>,
    tty_step_told: bool,
    /// The loop's own thread, which lowers its level for a step of the
    /// walks of the terminal (`tty_step`).
    loop_thread: Option<Handle<Thread>>,
    /// Whether the loop's thread is at the lower level (`tty_level`).
    tty_low: bool,
    /// Gets that wait for an object may be answered: the loop's own step
    /// does it, a batch at a time (`share_step`).
    share_wake: bool,
    /// The most asks that waited at once, for the steps run to print.
    #[cfg(feature = "steps")]
    waiters_peak: usize,
    /// The Create in its portions, and the place that tells the loop of the
    /// next one (CREATING).
    creating: Option<Creating>,
    creating_notice: Option<Handle<Channel>>,
    /// The standing of the records in EntropyRejoin and its queue of requests
    /// (rejoin.rs), and the copy of the channel that tells the thread that
    /// serves them (rejoiner.rs); none when the thread did not start.
    rejoin: Rejoin<Pending>,
    rejoin_wake: Option<Handle<Channel>>,
    /// The copy of the channel that tells the thread of the reaper
    /// (reaper.rs) of an object to close, and the place that tells the loop
    /// again of a place that is done (REAPED); none when the thread did not
    /// start (the loop closes the objects itself then). For each record,
    /// the objects of its exit the thread has not closed yet and the number
    /// of its image.
    reaper_wake: Option<Handle<Channel>>,
    reaped_notice: Option<Handle<Channel>>,
    reaping: [u8; RECORDS],
    reaping_image: [u32; RECORDS],
    /// The loaders that run (5c), the loader's program, the session of the
    /// loaders with the RAM file service (proto_fs LOADERS) and a console
    /// for the programs they start.
    loaders: Loaders<Held>,
    loader: Option<loader::Image>,
    files: Option<Handle<Channel>>,
    /// Trusted Clock root, obtained from init before the request loop.
    clock: Option<Handle<Channel>>,
    console: Option<Handle<Resource>>,
    /// The timers of the processes and the kernel's timer that serves them
    /// all, with the deadline it is armed at (u64::MAX: not armed).
    timers: Timers,
    timer: Option<Handle<Timer>>,
    timer_armed: u64,
    /// CLOCK_REALTIME, for the timers armed in it.
    calendar: calendar::Calendar,
    /// The page of the time budgets of the services, when init mapped one.
    budgets: Option<&'static proto_init::status::budgets::Page>,
    /// How many starts of a child were refused, by reason (`REFUSED_*`),
    /// for the Pool probe.
    refused: [u64; proto_process::REFUSALS],
    /// The debug sessions callers hold (attach.rs).
    #[cfg(feature = "debug")]
    debug: posix_process_service::debug::Sessions,
}
impl Processes {
    /// What `new` makes, in place in zeroed memory: the records of the
    /// service are too big for a stack, and a static of `new` would be
    /// `.data`, which the boot image carries with its zeros.
    ///
    /// # Safety
    /// `at` is valid for writes, exclusive and zeroed.
    unsafe fn initialize_at(at: *mut Self) {
        use core::ptr::addr_of_mut;
        // SAFETY: each field is in bounds and written once; the others are
        // zero in `new`.
        unsafe {
            addr_of_mut!((*at).level).write(1);
            Records::initialize_at(addr_of_mut!((*at).records));
            rt::bss::fill_none(addr_of_mut!((*at).replacing));
            addr_of_mut!((*at).replacer).write(None);
            Queued::initialize_at(addr_of_mut!((*at).queued));
            LongOps::initialize_at(addr_of_mut!((*at).ops));
            Waits::initialize_at(addr_of_mut!((*at).waits));
            rt::bss::fill_none(addr_of_mut!((*at).walks));
            rt::bss::fill_none(addr_of_mut!((*at).later));
            rt::bss::fill_none(addr_of_mut!((*at).tty_walks));
            addr_of_mut!((*at).orphan_walk).write(None);
            // All zeros read as `Some` here (the niche of `Option` lies in
            // the layout): the assignment of `main` would drop that value and
            // close the handle 0.
            addr_of_mut!((*at).loader).write(None);
            #[cfg(feature = "debug")]
            addr_of_mut!((*at).debug).write(posix_process_service::debug::Sessions::new());
            addr_of_mut!((*at).creating).write(None);
            addr_of_mut!((*at).rejoin).write(Rejoin::new());
            Shares::initialize_at(addr_of_mut!((*at).shares));
            Images::initialize_at(addr_of_mut!((*at).images));
            Loaders::initialize_at(addr_of_mut!((*at).loaders));
            Terminals::initialize_at(addr_of_mut!((*at).terminals));
            addr_of_mut!((*at).timer_armed).write(u64::MAX);
            addr_of_mut!((*at).calendar).write(calendar::Calendar::default());
            addr_of_mut!((*at).budgets).write(None);
        }
    }
}
/// The loop's state, in .bss: the records are
/// too big for the main thread's stack, and `main` writes the places that
/// are not zero (`Processes::initialize_at`).
struct Owner(UnsafeCell<MaybeUninit<Processes>>);
// SAFETY: only the main thread reaches it (`main`), once.
unsafe impl Sync for Owner {}
static OWNER: Owner = Owner(UnsafeCell::new(MaybeUninit::zeroed()));
fn main(_: u64) -> u64 {
    let Ok(mut start) = rt::startup() else {
        return 1;
    };
    // SAFETY: the main thread is the one that reaches OWNER, here once; it
    // is zeroed until `initialize_at`.
    let owner = unsafe {
        let at = OWNER.0.get().cast::<Processes>();
        Processes::initialize_at(at);
        &mut *at
    };
    if let Ok(console) = start.take::<Resource>("console") {
        // A copy for the programs the loaders start, when init gave the
        // service a console it may copy.
        owner.console = sys::handle_duplicate(
            &console,
            Rights::DEBUG | Rights::TRANSFER | Rights::DUPLICATE,
        )
        .ok();
        rt::console::set(console);
    }
    // The kernel time budget of the request thread (init's table).
    let serve = if cfg!(feature = "break-budget-unbound") {
        None
    } else {
        rt::budget::take(&mut start, rt::budget::SERVE)
    };
    if cfg!(feature = "exit-early") {
        return 9;
    }
    let Ok(image) = start.take::<Memory>("bootimage") else {
        return 2;
    };
    let size = sys::memory_info(&image).map_or(0, |info| info.size);
    if sys::mem_map(&start.process, &image, 0, size, IMAGE, Access::Read).is_err() {
        return 2;
    }
    make::set_image(IMAGE, size as usize);
    // SAFETY: the boot image stays mapped read-only at IMAGE for the
    // service's life.
    let boot: &'static [u8] =
        unsafe { core::slice::from_raw_parts(IMAGE as *const u8, size as usize) };
    owner.loader = bootimg::BootImage::parse(boot)
        .ok()
        .and_then(|boot| loader::Image::new(boot, &start.process));
    let Ok(channel) = sys::channel_create(1) else {
        return 3;
    };
    // The channel of the identity sessions: object_info LABEL of a copy
    // shows which record's it is (`vouch`), and the thread of ends.rs takes
    // what comes into it.
    let Ok(identities) = sys::channel_create(1) else {
        return 3;
    };
    // The loop is this thread: it works under its budget before the service takes a request,
    // and a budget the kernel refuses is a start error.
    let Ok(serve) = rt::budget::bind("posix", "serve", serve, &start.thread) else {
        return 10;
    };
    rt::service::step_budget(serve);
    if rt::service::register(&start.parent, &channel).is_err() {
        return 4;
    }
    let level = sys::thread_info(&start.thread).map_or(1, |i| i.base);
    make::set_handles(&channel, &start.process, &start.parent, level);
    // The session of the loaders with the RAM file service, when init's
    // table gives one (proto_fs LOADERS): every loader gets a copy.
    if owner.loader.is_some() {
        owner.files = rt::service::connect(&start.parent, "ramfs").ok();
        owner.clock = rt::service::connect(&start.parent, "clock").ok();
    }
    if let Err(e) = reserve_handles(&channel) {
        rt::println!("posix-process: the handle table does not fill at the start: {e:?}");
        return 8;
    }
    if adopt::start(&start.process, level).is_err()
        || replace::start(&start.process, level).is_err()
        || ends::start(&start.process, &identities, level).is_err()
    {
        return 6;
    }
    let args = proto_init::ServiceArgs::read(start.args()).ok();
    // The grants of quota: a line at fault refuses all of them, and the
    // quota of a child of fork stays that of the rule K4.
    if let Some(args) = args.filter(|a| !a.own.is_empty()) {
        match proto_init::Grants::parse(args.own) {
            Ok(grants) if loaders::grants_fit(free_quota(), &grants) => owner.grants = grants,
            Ok(_) => rt::println!("process: grants refused: the pool does not hold their places"),
            Err(proto_init::GrantsError(line)) => {
                rt::println!("process: grants refused at line {line}");
            }
        }
    }
    // The roots the table of init registers: TakeRoot for another answers ABSENT.
    if let Some(mask) = args.and_then(|a| proto_init::roots_mask(a.own)) {
        owner.loader_roots.list(mask);
    }
    let config = Config {
        issued: 0,
        heartbeat: Some(Heartbeat {
            to: &start.parent,
            period_ns: args.map_or(0, |a| a.period_ns),
            priority: level,
        }),
    };
    owner.channel = Handle::borrowed(channel.raw());
    owner.identities = Handle::borrowed(identities.raw());
    owner.level = level;
    if owner.pages.make(&start.process).is_err() {
        return 7;
    }
    if owner.generations.make(&start.process).is_err() {
        return 7;
    }
    if owner.lifetimes.make(&start.process).is_err() {
        return 7;
    }
    owner.budgets = budgets::page(&start.process);
    // The notification of a step goes to the loop's own channel below the
    // requests of services (`own_places`).
    let Ok(step) = sys::handle_label(&channel, Rights::NOTIFY, STEP, timers::own_places(level))
    else {
        return 7;
    };
    owner.step = Some(step);
    // The place of a step of the walks of the terminal, below the requests of
    // services too.
    let Ok(tty_step) = sys::handle_label(
        &channel,
        Rights::NOTIFY,
        TTY_STEP,
        timers::own_places(level),
    ) else {
        return 7;
    };
    owner.tty_step = Some(tty_step);
    // The loop's thread must be able to take the lower level for the walks
    // of the terminal: without it the terminal would wait for the whole of
    // each walk, so the service does not start.
    let Ok(me) = sys::self_thread_shared() else {
        return 7;
    };
    let low = level.saturating_sub(TTY_STEP_BELOW);
    if sys::thread_set_priority(&me, low, abi::Policy::Fifo).is_err()
        || sys::thread_set_priority(&me, level, abi::Policy::Fifo).is_err()
    {
        return 7;
    }
    owner.loop_thread = Some(me);
    // The notice of the second portion of a Create, at the loop's level
    // (the receiving thread that asks works there).
    let Ok(creating) = sys::handle_label(&channel, Rights::NOTIFY, CREATING, level) else {
        return 7;
    };
    owner.creating_notice = Some(creating);
    // The thread that takes the sessions of EntropyRejoin from the entropy
    // service's root, and the notice through which it tells the loop. A
    // service without it refuses the request (UNREGISTERED) and runs on.
    let started = sys::handle_label(&channel, Rights::NOTIFY, REJOINED, level)
        .and_then(|tells| rejoiner::start(&start.process, tells));
    match started {
        Ok(wake) => owner.rejoin_wake = Some(wake),
        Err(e) => rt::println!("posix-process: no thread for EntropyRejoin ({e:?})"),
    }
    // The thread that closes the objects of images at the level of the
    // services (`levels::POSIX_REAPER`), and the notices through which it
    // tells the loop.
    let reaping = sys::handle_label(&channel, Rights::NOTIFY, REAPED, level).and_then(|tells| {
        let exit = sys::handle_label(&channel, Rights::NOTIFY, REAPER_EXIT, level)?;
        reaper::start(&start.process, tells, exit, level)
    });
    match reaping {
        Ok(wake) => {
            owner.reaper_wake = Some(wake);
            owner.reaped_notice = sys::handle_label(&channel, Rights::NOTIFY, REAPED, level).ok();
        }
        Err(e) => rt::println!("posix-process: no thread for the reaper ({e:?})"),
    }
    // The timers of the processes: one timer of the kernel on a labelled
    // copy of the channel, so that its notice comes apart from the
    // heartbeat's (label 0).
    let Ok(timers) =
        sys::handle_label(&channel, Rights::RECEIVE, TIMERS, timers::own_places(level))
    else {
        return 7;
    };
    let Ok(timer) = sys::timer_create(&timers, timers::own_places(level)) else {
        return 7;
    };
    owner.timer = Some(timer);
    if cfg!(feature = "probe-hang") && arm_hang(&channel, level).is_err() {
        return 7;
    }
    let Ok(calendar) = sys::handle_label(
        &channel,
        Rights::NOTIFY | Rights::TRANSFER | Rights::DUPLICATE,
        CALENDAR,
        level,
    ) else {
        return 7;
    };
    owner
        .calendar
        .open(&start.process, &start.parent, &calendar);
    #[cfg(feature = "steps")]
    {
        rt::service::report_steps(1);
        rt::service::table_steps();
    }
    rt::println!("posix-process: ready (records with their processes, root by init's table)");
    rt::println!(
        "posix-process: loader {}",
        if owner.loader.is_some() && owner.files.is_some() && owner.clock.is_some() {
            "ready"
        } else {
            "absent"
        }
    );
    #[cfg(feature = "rate-stats")]
    rt::service::rate_name("posix");
    let _ = rt::service::run::<Processes, SESSIONS, 0>(&channel, owner, config);
    5
}
fn snapshot(r: &mut Request<'_>, record: &Record<Handle<Process>>) {
    let w = r.reply();
    w.u32(0)
        .and_then(|()| w.u32(record.label.pid()))
        .and_then(|()| w.u32(record.parent))
        .expect("process snapshot identity");
    for id in record.credentials.words() {
        w.u32(id).expect("process credentials");
    }
}
/// The counter ticks a record's process and its waited-for children ran:
/// what its parent's children's time grows by when it is waited for.
fn cpu_ticks(record: &Record<Handle<Process>>) -> (u64, u64) {
    let (ran, kernel) = sys::process_times(&record.process).unwrap_or((0, 0));
    (
        record
            .carried_ticks
            .saturating_add(ran)
            .saturating_sub(record.base_ticks)
            .saturating_add(record.children_ticks),
        record
            .carried_kernel
            .saturating_add(kernel)
            .saturating_sub(record.base_kernel)
            .saturating_add(record.children_kernel),
    )
}
/// What the rendezvous answers to a Get of the shared memory of a file.
enum Taken {
    /// The kind of the reply (`proto_process::SHARED_*`) and the object.
    Reply(u32, Option<(u32, Handle<Memory>)>),
    /// The copy of the object's handle failed.
    Failed(abi::Error),
    /// The object is made now.
    Busy,
}

fn refuse(code: u32) -> Answer {
    Answer::Status(Status::from_code(code))
}

/// The status of a failed call of groups and sessions.
const fn group_error(e: GroupError) -> u32 {
    match e {
        GroupError::NoProcess => proto_process::NO_PROCESS,
        GroupError::Permission => proto_process::PERMISSION,
        GroupError::Access => proto_process::ACCESS,
    }
}
/// A reply of status 0 and the number `n`.
fn number(r: &mut Request<'_>, n: u32) -> Answer {
    let w = r.reply();
    if w.u32(0).and_then(|()| w.u32(n)).is_err() {
        return Answer::Status(Status::BadSize);
    }
    Answer::Reply(Outgoing::new())
}
impl Processes {
    /// Whether the record in `record` is in the part of init's table the
    /// grant `grant` (1 and up, 0 for none) works in: it descends from the
    /// init record the grant is `under`.
    fn in_scope(&self, record: usize, grant: u8) -> bool {
        let Some(g) = usize::from(grant).checked_sub(1) else {
            return false;
        };
        g < self.grants.len
            && self.grant_scoped[g]
            && self
                .records
                .get(record)
                .is_some_and(|r| r.root == self.grant_scope[g])
    }

    /// EntropyRejoin of the record in `index` (rejoin.rs): the checks of
    /// `Rejoin::admit`, a copy of the entropy service's root for the thread
    /// of rejoiner.rs and a place in the queue, then the reply waits for the
    /// thread (`rejoin_answers`). O(1): a read of the root's state, a copy of
    /// it and one notification; the loop never sends to the entropy service.
    fn entropy_rejoin(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        if r.body().finish().is_err() || !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let Some(wake) = self.rejoin_wake.as_ref() else {
            return refuse(proto_process::UNREGISTERED);
        };
        let root = self.loader_roots.get(proto_process::ROOT_ENTROPY);
        let admitted = self.rejoin.admit(index, || {
            root.is_some_and(|root| sys::channel_info(root).is_ok_and(|info| !info.closed))
        });
        let place = match admitted {
            Ok(place) => place,
            Err(Refusal::Permission) => return refuse(proto_process::PERMISSION),
            Err(Refusal::Again) => return refuse(proto_process::AGAIN),
            Err(Refusal::LimitReached) => {
                return Answer::Status(Status::Kernel(abi::Error::LimitReached));
            }
        };
        // The root is there: `admit` looked at it.
        let Some(root) = root else {
            return refuse(proto_process::AGAIN);
        };
        let Ok(copy) = sys::handle_duplicate(root, Rights::SEND | Rights::TRANSFER) else {
            return refuse(proto_process::AGAIN);
        };
        let Some(pending) = r.defer() else {
            return Answer::Status(Status::BadSize);
        };
        self.rejoin.queue(place, index, pending);
        if !rejoiner::give(wake, place, copy) {
            // The thread is gone: the client may ask again.
            if let Some((pending, true)) = self.rejoin.finish(place, Outcome::Failed) {
                let _ = pending.answer(
                    &proto_wire::reply(Status::from_code(proto_process::AGAIN)),
                    Outgoing::new(),
                );
            }
        }
        Answer::Deferred
    }

    /// The thread of rejoiner.rs made sessions or failed (REJOINED): the
    /// requests it is done with are answered, at most `rejoin::QUEUE` of
    /// them, one handle each. A request whose process ended has no taker:
    /// its session closes, and the entropy service hears CLIENT_GONE of the
    /// clone.
    fn rejoin_answers(&mut self) {
        rt::service::step_own();
        // The detail of the step's line is the number of requests it answered.
        let mut answered = 0u64;
        for place in 0..rejoin::QUEUE {
            if !self.rejoin.queued(place) {
                continue;
            }
            let Some((outcome, session)) = rejoiner::take(place) else {
                continue;
            };
            let Some((pending, alive)) = self.rejoin.finish(place, outcome) else {
                continue;
            };
            answered += 1;
            if !alive {
                continue;
            }
            let _ = match (outcome, session) {
                (_, Some(session)) => {
                    let mut w = Writer::new();
                    let _ = w.u32(0);
                    pending.answer(w.as_bytes(), [session.erase()])
                }
                // The root has no clones left: the client is told so, and
                // asks no more.
                (Outcome::Refused, None) => pending.answer(
                    &proto_wire::reply(Status::Kernel(abi::Error::LimitReached)),
                    Outgoing::new(),
                ),
                (_, None) => pending.answer(
                    &proto_wire::reply(Status::from_code(proto_process::AGAIN)),
                    Outgoing::new(),
                ),
            };
        }
        rt::service::step_detail(answered);
    }

    /// Create (label 0): a record of init's table, LOADING, of a new
    /// process with the parameters of the body and the start channel the
    /// request brought, the process's end told through the record's exit
    /// place (O(1)). The reply: the PID and the label, a copy of the
    /// process for the load and the record's session. FULL with every
    /// record taken; the errors of the calls as the status, and nothing
    /// stays.
    fn create(&mut self, r: &mut Request<'_>) -> Answer {
        // One Create at a time: only the receiving thread asks, and it waits
        // for the answer.
        if self.creating.is_some() || self.creating_notice.is_none() {
            return refuse(proto_process::AGAIN);
        }
        let Ok(create) = Create::read(r.body()) else {
            return Answer::Status(Status::BadSize);
        };
        if r.handles.len() != 2 {
            return Answer::Status(Status::BadSize);
        }
        let (Ok(start), Ok(witness)) = (r.handles.take::<Channel>(0), r.handles.take::<Channel>(1))
        else {
            return Answer::Status(Status::BadSize);
        };
        // A mask of 0 is the service's own: every CPU it may use.
        let cpus = if create.cpus == 0 {
            sys::cpu_info(0).map_or(1, |info| info.allowed)
        } else {
            create.cpus
        };
        let Some(label) = self.records.next_label() else {
            return refuse(proto_process::FULL);
        };
        if !self.generations.room(usize::from(label.index), 1) {
            self.records.retire_next(label);
            return refuse(proto_process::FULL);
        }
        let place = records::exit_place(label, &create, self.level);
        let made = sys::handle_label(&self.channel, Rights::NOTIFY, place.label, place.slot)
            .and_then(|exit| {
                sys::process_create_with(
                    create.quota,
                    create.handle_limit,
                    create.ceiling,
                    Some((&exit, place.notice)),
                    Some(start),
                    sys::Shares::CREATOR,
                    cpus,
                    create.free,
                )
                .map_err(|(e, _)| e)
            });
        let process = match made {
            Ok(process) => process,
            Err(e) => return Answer::Status(Status::Kernel(e)),
        };
        // From here on the record is in the table, and only the end of its
        // process takes it out, so that the exit label is never given twice.
        let rights = Rights::MANAGE | Rights::DUPLICATE | Rights::TRANSFER;
        let copy = sys::handle_duplicate(&process, rights);
        let credentials = if create.root {
            Credentials::ROOT
        } else {
            Credentials::NOBODY
        };
        let index = self.records.insert(
            label,
            process,
            None,
            credentials,
            create.ceiling,
            Join::Inherit,
        );
        // A new record starts with nothing queued, whatever its index had.
        if !cfg!(feature = "break-record-keeps-queue") {
            self.queued.clear(index);
        }
        if let Some(record) = self.records.get_mut(index) {
            #[cfg(feature = "trace")]
            {
                record.serial = sys::process_serial(&record.process).unwrap_or(0);
            }
            record.quota = create.quota;
            record.free = create.free;
            if !create.root {
                record.grant = create.ceiling;
            }
            record.level = create.priority.clamp(1, create.ceiling.max(1));
            record.process_quota = create.quota;
            record.limits = proto_process::ResourceLimits::initial(create.quota);
            if create.root {
                record.groups.count = 1;
                record.groups.ids[0] = 0;
            }
            record.handle_limit = create.handle_limit;
            record.cpus = cpus;
            // A process of init's table shows the program init named.
            record.name = create.name;
            // A grant is `under` the init record of that name: its processes
            // descend from this one, the newest of the name (a restart gives
            // a new root).
            let root = record.root;
            for (n, line) in self.grants.lines().iter().enumerate() {
                if proto_process::name_of(line.under()) == create.name {
                    self.grant_scope[n] = root;
                    self.grant_scoped[n] = true;
                }
            }
        }
        self.witnesses[index] = Some(witness);
        self.tickets[index] = create.ticket;
        self.rejoin.born(index);
        // A record made in a used index never starts its generation over.
        self.generations.raise(index);
        self.publish_groups(index);
        // The second portion makes the page and the sessions and answers.
        let Some(pending) = r.defer() else {
            let record = self.records.get(index).expect("a new record");
            jobs::end_process(&record.process, 0);
            return Answer::Status(Status::BadSize);
        };
        self.creating = Some(Creating {
            pending,
            index,
            label: label.raw(),
            copy,
        });
        if self
            .creating_notice
            .as_ref()
            .is_none_or(|n| sys::notify(n, 1).is_err())
        {
            self.created();
        }
        Answer::Deferred
    }

    /// The second portion of Create: the record's page, its session and its
    /// identity session, and the answer (the PID and the label, a copy of
    /// the process, the two sessions). A record that went between the
    /// portions (its process ended) gets BAD_STATE.
    fn created(&mut self) {
        let Some(creating) = self.creating.take() else {
            return;
        };
        let Creating {
            pending,
            index,
            label,
            copy,
        } = creating;
        let answer = |pending: Pending, status: Status| {
            let _ = pending.answer(&proto_wire::reply(status), Outgoing::new());
        };
        let alive = self.records.find(label) == Some(index)
            && self
                .records
                .get(index)
                .is_some_and(|r| r.state == State::Loading);
        if !alive {
            return answer(pending, Status::Kernel(abi::Error::BadState));
        }
        let record = self.records.get(index).expect("a new record");
        let label = record.label;
        let identity = [label.pid(), record.parent, record.pgid, record.sid];
        let paged = self
            .pages
            .give(&make::own(), index, &record.process, identity);
        let session = paged.and_then(|()| {
            sys::handle_label(
                &self.channel,
                Rights::SEND | Rights::TRANSFER,
                label.raw(),
                self.level,
            )
        });
        // The identity session: the process gives copies of it (DUPLICATE)
        // to the services it asks something of, which have it vouched for.
        let who = sys::handle_label(
            &self.identities,
            Rights::NOTIFY | Rights::TRANSFER | Rights::DUPLICATE,
            label.identity(),
            self.level,
        );
        let (copy, session, who) = match (copy, session, who) {
            (Ok(copy), Ok(session), Ok(who)) => (copy, session, who),
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                jobs::end_process(&record.process, 0);
                return answer(pending, Status::Kernel(e));
            }
        };
        let mut w = Writer::new();
        let written = w
            .u32(0)
            .and_then(|()| w.u32(label.pid()))
            .and_then(|()| w.u64(label.raw()));
        match written {
            Ok(()) => {
                let sent =
                    pending.answer(w.as_bytes(), [copy.erase(), session.erase(), who.erase()]);
                if sent.is_err() {
                    jobs::end_process(&record.process, 0);
                }
            }
            Err(status) => {
                jobs::end_process(&copy, 0);
                answer(pending, status);
            }
        }
    }

    /// Loaded (label 0) of the LOADING record the body names, with its
    /// first thread, the router of its signals: it is ALIVE. UNREGISTERED
    /// for a label of no such record.
    fn loaded(&mut self, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let (Ok(label), Ok(thread)) = (body.u64(), r.handles.take::<Thread>(0)) else {
            return Answer::Status(Status::BadSize);
        };
        if body.finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        let Some(index) = self.records.find(label) else {
            return refuse(proto_process::UNREGISTERED);
        };
        let Some(record) = self
            .records
            .get_mut(index)
            .filter(|r| r.state == State::Loading)
        else {
            return refuse(proto_process::UNREGISTERED);
        };
        record.state = State::Alive;
        self.lifetimes.publish(record.label.pid());
        // The first thread routes the process's signals (spec 2, 3.3).
        self.routers[index] = Some(thread);
        Answer::Status(Status::Ok)
    }

    /// Abandon (label 0): the LOADING record of the body's label, if any,
    /// is killed, and goes with the end of its process. UNREGISTERED for a
    /// label of no LOADING record.
    fn abandon(&mut self, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let Ok(label) = body.u64() else {
            return Answer::Status(Status::BadSize);
        };
        if body.finish().is_err() || !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        if label == 0 {
            return Answer::Status(Status::Ok);
        }
        let Some(record) = self
            .records
            .find(label)
            .and_then(|i| self.records.get(i))
            .filter(|r| r.state == State::Loading)
        else {
            return refuse(proto_process::UNREGISTERED);
        };
        jobs::end_process(&record.process, 0);
        Answer::Status(Status::Ok)
    }
}
/// A READY reply of a wait with `result`.
fn ready(r: &mut Request<'_>, result: WaitResult) -> Answer {
    let mut bytes = Writer::new();
    if result.write(&mut bytes).is_err()
        || long::Reply::Ready(bytes.as_bytes())
            .write(r.reply())
            .is_err()
    {
        return Answer::Status(Status::BadSize);
    }
    Answer::Reply(Outgoing::new())
}
/// A reply of a wait that is not READY.
fn long_reply(r: &mut Request<'_>, reply: long::Reply<'_>) -> Answer {
    match reply.write(r.reply()) {
        Ok(()) => Answer::Reply(Outgoing::new()),
        Err(status) => Answer::Status(status),
    }
}
impl Processes {
    /// The wait of `key` while it waits.
    fn wait(&self, key: u64) -> Option<Wait> {
        self.waits.get(key, |w| self.ops.waits(w.label, w.key))
    }

    /// The child in `child` of the record in `parent` ended: the waits of
    /// the parent that take it are told, WAITS_OF_RECORD at most; the
    /// others, and the waits of other records, are not.
    fn tell(&mut self, parent: usize, child: usize) {
        let (records, ops) = (&self.records, &self.ops);
        let told = self.waits.told(
            parent,
            |selector| records.takes(child, selector),
            |w| ops.waits(w.label, w.key),
        );
        let told: [Option<Wait>; WAITS_OF_RECORD] = {
            let mut list = [None; WAITS_OF_RECORD];
            for (place, w) in list.iter_mut().zip(told) {
                *place = Some(w);
            }
            list
        };
        for w in told.into_iter().flatten() {
            self.ops.tell(w.label, w.key);
        }
    }

    /// A child of the record in `parent` moved between groups (the waits of its parent when it
    /// moved itself): the waits of `parent` for a
    /// group are told, for the child that left the group is none of
    /// theirs now (ECHILD when it was the last). WAITS_OF_RECORD tells at
    /// most, as the end of a child.
    fn tell_groups(&mut self, parent: usize) {
        let ops = &self.ops;
        let mut list = [None; WAITS_OF_RECORD];
        let found = self.waits.told(
            parent,
            |selector| matches!(selector, Selector::Group(_)),
            |w| ops.waits(w.label, w.key),
        );
        for (place, w) in list.iter_mut().zip(found) {
            *place = Some(w);
        }
        for w in list.into_iter().flatten() {
            self.ops.tell(w.label, w.key);
        }
    }

    /// The record in `index` moved between groups itself: its parent's
    /// waits for a group are told.
    fn tell_parent_groups(&mut self, index: usize) {
        if let Some(parent) = self.records.get(index).and_then(|r| r.parent_index) {
            self.tell_groups(usize::from(parent));
        }
    }

    /// What a wait of the record in `parent` with `selector` and `options`
    /// finds now: the first zombie child it takes, which goes unless
    /// WNOWAIT (the parent's other waits that take it are told); ECHILD
    /// with no child it takes; None while it waits. CHILDREN_MAX steps.
    fn found(&mut self, parent: usize, selector: Selector, options: u32) -> Option<WaitResult> {
        let Some((child, result)) = self.records.reported(parent, selector, options) else {
            let any = self
                .records
                .children(parent)
                .any(|c| self.records.takes(c, selector));
            return (!any).then_some(WaitResult::NoChild);
        };
        if options & WNOWAIT == 0 {
            self.tell(parent, child);
            if matches!(result, WaitResult::Ended { .. }) {
                // The parent's children's time grows by the child's own and
                // its waited-for children's (getrusage RUSAGE_CHILDREN).
                let (ticks, kernel) = self.records.get(child).map_or((0, 0), cpu_ticks);
                if let Some(p) = self.records.get_mut(parent) {
                    p.children_ticks = p.children_ticks.saturating_add(ticks);
                    p.children_kernel = p.children_kernel.saturating_add(kernel);
                }
                self.records.reap(child);
                self.generations.set_groups(child, None);
            } else {
                self.records.consume_report(child, result);
            }
        }
        Some(result)
    }

    /// WaitStart of the record in `index`: READY with what the wait finds
    /// now (`found`), with nothing for WNOHANG, else WAIT k, its key
    /// kept for the record (LONG_SESSION_MAX of them; EAGAIN past them or
    /// past WAITS). INVALID without WEXITED, WSTOPPED or WCONTINUED.
    fn wait_start(
        &mut self,
        index: usize,
        s: &mut Session<LongSession, 0>,
        r: &mut Request<'_>,
    ) -> Answer {
        let Ok(start) = WaitStart::read(r.body()) else {
            return Answer::Status(Status::BadSize);
        };
        if start.options & (WEXITED | WSTOPPED | WCONTINUED) == 0 {
            return refuse(proto_process::INVALID);
        }
        if let Some(result) = self.found(index, start.selector, start.options) {
            return ready(r, result);
        }
        if start.options & WNOHANG != 0 {
            return ready(r, WaitResult::Nothing);
        }
        let key = match self.ops.start(&mut s.data, r.label()) {
            Ok(key) => key,
            Err(e) => return Answer::Status(Status::Kernel(e)),
        };
        let wait = Wait {
            label: r.label(),
            key,
            parent: index,
            selector: start.selector,
            options: start.options,
        };
        let ops = &self.ops;
        if !self.waits.add(wait, |w| ops.waits(w.label, w.key)) {
            self.ops.finish(&mut s.data, r.label(), key);
            return Answer::Status(Status::Kernel(abi::Error::LimitReached));
        }
        long_reply(r, long::Reply::Wait(key))
    }

    /// WaitTake of key k with the caller's labelled copy of its channel
    /// (NOTIFY), or without one after a tell: READY with what the wait
    /// finds now, the wait over; or ARMED, the copy kept to tell, again
    /// after a tell that found nothing. BAD_STATE for a key of no wait.
    fn wait_take(
        &mut self,
        index: usize,
        s: &mut Session<LongSession, 0>,
        r: &mut Request<'_>,
    ) -> Answer {
        let mut body = r.body();
        let Ok(key) = body.u64() else {
            return Answer::Status(Status::BadSize);
        };
        if body.finish().is_err() || r.handles.len() > 1 {
            return Answer::Status(Status::BadSize);
        }
        let Some(w) = self
            .wait(key)
            .filter(|w| w.label == r.label() && w.parent == index)
        else {
            return Answer::Status(Status::Kernel(abi::Error::BadState));
        };
        if let Some(result) = self.found(index, w.selector, w.options) {
            self.ops.finish(&mut s.data, r.label(), key);
            return ready(r, result);
        }
        if r.handles.len() == 1 {
            let notifies = matches!(r.handles.info(0), Some((ObjectKind::Channel, rights)) if rights.contains(Rights::NOTIFY));
            let Some(copy) = notifies
                .then(|| r.handles.take::<Channel>(0).ok())
                .flatten()
            else {
                return Answer::Status(Status::BadSize);
            };
            if let Err(e) = self.ops.arm(r.label(), key, copy) {
                return Answer::Status(Status::Kernel(e));
            }
        } else {
            // A take after a tell found nothing (another wait took the
            // zombie, or SA_NOCLDWAIT reaped it): the next end tells again.
            self.ops.untell(r.label(), key);
        }
        long_reply(r, long::Reply::Armed)
    }

    /// WaitAbandon of key k: the wait is over; nothing of a child is taken.
    fn wait_abandon(&mut self, s: &mut Session<LongSession, 0>, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let Ok(key) = body.u64() else {
            return Answer::Status(Status::BadSize);
        };
        if body.finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        self.ops.finish(&mut s.data, r.label(), key);
        long_reply(r, long::Reply::Cancelled)
    }

    /// WaitCancel of key k: READY with what the wait finds now, else
    /// CANCELLED; the wait is over either way.
    fn wait_cancel(&mut self, s: &mut Session<LongSession, 0>, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let Ok(key) = body.u64() else {
            return Answer::Status(Status::BadSize);
        };
        if body.finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        let found = self
            .wait(key)
            .filter(|w| w.label == r.label())
            .and_then(|w| self.found(w.parent, w.selector, w.options));
        self.ops.finish(&mut s.data, r.label(), key);
        match found {
            Some(result) => ready(r, result),
            None => long_reply(r, long::Reply::Cancelled),
        }
    }
}
impl Processes {
    /// A request through a notary session, which init gives the services
    /// of its VOUCHERS: Register, a copy of the page of the generations to
    /// read; Vouch, who brought the handle the request brings (`vouch`).
    /// Nothing else (PERMISSION).
    fn notary(&mut self, r: &mut Request<'_>) -> Answer {
        let method = r.method();
        #[cfg(feature = "tty-probe")]
        if method == proto_process::PROBE_GROUPS {
            if !proto_process::is_terminal(r.label()) {
                return refuse(proto_process::PERMISSION);
            }
            let mut body = r.body();
            let (Ok(group), Ok(sid), Ok(())) = (body.u32(), body.u32(), body.finish()) else {
                return Answer::Status(Status::BadSize);
            };
            if self.records.get(RECORDS - 1).is_some() || self.terminals.session(0) != Some(sid) {
                return refuse(proto_process::PERMISSION);
            }
            self.generations
                .set_groups(RECORDS - 1, (group != 0).then_some((group, sid)));
            return Answer::Status(Status::Ok);
        }
        #[cfg(feature = "tty-probe")]
        if method == proto_process::PROBE_NEWBORN {
            return if proto_process::is_terminal(r.label()) {
                self.probe_newborn(r)
            } else {
                refuse(proto_process::PERMISSION)
            };
        }
        if method == Method::SetId as u16 {
            return self.set_id(r);
        }
        if method == Method::ShareGrant as u16 {
            return self.share_grant(r);
        }
        let terminal = [
            Method::TtySignal,
            Method::SetCtty,
            Method::DropCtty,
            Method::DetachCtty,
            Method::TtyEvents,
            Method::AckCtty,
            Method::DisconnectCtty,
        ];
        if terminal.map(|m| m as u16).contains(&method) {
            if !proto_process::is_terminal(r.label()) {
                return refuse(proto_process::PERMISSION);
            }
            return self.terminal_request(method, r);
        }
        if method == Method::RetainedLoader as u16 {
            return self.retained_loader(r);
        }
        if method == Method::ShareHeld as u16 {
            return self.share_held(r);
        }
        if r.body().finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        if method == Method::RegisterLifetimes as u16 {
            if !r.handles.is_empty() {
                return Answer::Status(Status::BadSize);
            }
            let Ok(copy) = self.lifetimes.copy() else {
                return Answer::Status(Status::Kernel(abi::Error::NoMemory));
            };
            if r.reply().u32(0).is_err() {
                return Answer::Status(Status::BadSize);
            }
            return Answer::Reply([copy.erase()].into());
        }
        // A service whose label has the mark of a root registers it: the
        // terminal service with its notice, the others with the root alone.
        let registration = registration(r.label(), r.handles.len());
        if method == Method::Register as u16 && registration != Registration::Refused {
            if let Registration::Root { root: _, at } = registration {
                // The terminal service sends its notice first, then the root.
                let notice = at == 0
                    || matches!(r.handles.info(0), Some((ObjectKind::Channel, rights)) if rights.contains(Rights::NOTIFY));
                let loader = matches!(r.handles.info(at), Some((ObjectKind::Channel, rights)) if rights.contains(Rights::SEND | Rights::DUPLICATE));
                if !notice || !loader {
                    return Answer::Status(Status::BadSize);
                }
            }
            let Ok(copy) = self.generations.copy() else {
                return Answer::Status(Status::Kernel(abi::Error::NoMemory));
            };
            if r.reply().u32(0).is_err() {
                return Answer::Status(Status::BadSize);
            }
            if let Registration::Root { root, at } = registration {
                if at == 1 {
                    self.terminal_notice = r.handles.take::<Channel>(0).ok();
                }
                // Whether the root this one replaces is open: a Register of
                // the instance that is alive starts no generation.
                let previous_open = self
                    .loader_roots
                    .get(root)
                    .is_some_and(|old| sys::channel_info(old).is_ok_and(|info| !info.closed));
                if let Ok(kept) = r.handles.take::<Channel>(at) {
                    self.loader_roots.register(root, kept);
                    // A new instance of the entropy service: the processes
                    // that hold a session of the one before may rejoin.
                    if root == proto_process::ROOT_ENTROPY {
                        self.rejoin.registered(previous_open);
                    }
                }
            }
            return Answer::Reply([copy.erase()].into());
        }
        if method != Method::Vouch as u16 {
            return refuse(proto_process::PERMISSION);
        }
        let Some((index, loader)) = self.vouch(r) else {
            return refuse(proto_process::PERMISSION);
        };
        let record = self.records.get(index).expect("a vouched record");
        let who = proto_process::Vouch {
            pid: record.label.pid(),
            credentials: record.credentials,
            generation: self.generations.get(index),
            loader,
            index: index as u32,
            ceiling: record.ceiling,
            ctty: record.ctty,
            image: loader.map_or(record.image, |l| l.image),
            groups: &record.groups,
            limits: &record.limits,
            root: record.root,
        };
        if who.write(r.reply()).is_err() {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply(Outgoing::new())
    }

    /// The record whose identity session the one handle of `r` is a copy
    /// of: the kernel gives the copy's label to the service, which receives
    /// on the identity channel (object_info LABEL, O(1)); a channel of
    /// anyone else, or one without a label, proves nothing. Nothing goes
    /// through the copy and nothing is taken off the channel, so the step
    /// is the same with any number of processes, and on any number of
    /// processors.
    ///
    /// A copy of a loader's identity names its record only while the
    /// loader loads (loaders.rs `vouches`), with the image and the ticket
    /// of its place.
    fn vouch(&mut self, r: &mut Request<'_>) -> Option<(usize, Option<LoaderOf>)> {
        if r.handles.len() != 1 {
            return None;
        }
        let handle = r.handles.take::<Channel>(0).ok()?;
        let label = sys::copy_label(&self.identities, &handle).ok()?;
        match Label::parse(label) {
            Some((_, Place::Loader)) => {
                let index = self.records.find_loader(label)?;
                let ticket = self.loaders.vouches(index)?;
                let place = self.loaders.get(self.loaders.of(index)?)?;
                let image = place.image;
                // A loader of another attempt of the record names nothing.
                let (_, _, named) = Label::parse_image(label)?;
                (named == image).then_some((index, Some(LoaderOf { image, ticket })))
            }
            _ => {
                let index = self.records.find_identity(label)?;
                (!matches!(self.records.get(index)?.state, State::Zombie(_)))
                    .then_some((index, None))
            }
        }
    }

    fn retained_loader(&mut self, r: &mut Request<'_>) -> Answer {
        let Ok(expected) = proto_process::RetainedLoader::read(r.body()) else {
            return Answer::Status(Status::BadSize);
        };
        if r.handles.len() != 1 {
            return Answer::Status(Status::BadSize);
        }
        let Ok(identity) = r.handles.take::<Channel>(0) else {
            return refuse(proto_process::PERMISSION);
        };
        let Ok(label) = sys::copy_label(&self.identities, &identity) else {
            return refuse(proto_process::PERMISSION);
        };
        let Some((named, Place::Loader, image)) = Label::parse_image(label) else {
            return refuse(proto_process::PERMISSION);
        };
        let index = usize::from(named.index);
        let Some(record) = self.records.get(index) else {
            return refuse(proto_process::PERMISSION);
        };
        if record.label != named
            || expected.pid != named.pid()
            || expected.index as usize != index
            || expected.image != image
            || expected.root != record.root
            || matches!(record.state, State::Zombie(_))
            || self.generations.get(index) & proto_process::GENERATION_DEAD != 0
        {
            return refuse(proto_process::PERMISSION);
        }
        let Some(state) = self.loaders.retained(
            index,
            image,
            expected.ticket,
            record.image,
            record.committed_loader_ticket,
            record.state == State::Alive,
        ) else {
            return refuse(proto_process::PERMISSION);
        };
        let who = proto_process::Vouch {
            pid: record.label.pid(),
            credentials: record.credentials,
            generation: self.generations.get(index),
            loader: Some(LoaderOf {
                image,
                ticket: expected.ticket,
            }),
            index: index as u32,
            ceiling: record.ceiling,
            ctty: record.ctty,
            image,
            groups: &record.groups,
            limits: &record.limits,
            root: record.root,
        };
        if r.reply()
            .u32(0)
            .and_then(|()| r.reply().u32(state as u32))
            .and_then(|()| who.write(r.reply()))
            .is_err()
        {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply(Outgoing::new())
    }

    /// ShareHeld through a notary session: what right the record `index`
    /// has to the shared object of `key`, as the generation of its Vouch
    /// says. STALE when the record is another one by now (its process
    /// ended, or it lost a right and the generation moved), so that the
    /// asker vouches again. The table is searched through, O(SHARES).
    fn share_held(&mut self, r: &mut Request<'_>) -> Answer {
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let ask = match proto_process::ShareHeld::read(r.body()) {
            Ok(ask) => ask,
            Err(status) => return Answer::Status(status),
        };
        let index = ask.index as usize;
        if self.records.get(index).is_none() || self.generations.get(index) != ask.generation {
            return refuse(proto_process::STALE);
        }
        let kind = if ask.kind == proto_process::HELD_KIND_ANON {
            shares::Kind::Anon
        } else {
            shares::Kind::File
        };
        let held = match self.shares.held(index, kind, ask.key) {
            shares::Held::None => proto_process::HELD_NONE,
            shares::Held::Read => proto_process::HELD_READ,
            shares::Held::Write => proto_process::HELD_WRITE,
        };
        if r.reply().u32(0).is_err() || r.reply().u32(held).is_err() {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply(Outgoing::new())
    }

    /// Asks for the entry of the router of the record in `index`, the
    /// thread that routes the signals on its page.
    fn request_router(&self, index: usize) {
        if let Some(router) = self.routers.get(index).and_then(Option::as_ref) {
            let _ = sys::thread_upcall_request(router);
        }
    }

    /// Router of the record in `index`: one thread handle with MANAGE, the
    /// thread whose entry routes the process's signals (spec 2, 3.3); a
    /// signal that waits on the page already asks for its entry at once.
    fn router(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        if r.body().finish().is_err() || r.handles.len() != 1 {
            return Answer::Status(Status::BadSize);
        }
        let manages = matches!(r.handles.info(0), Some((ObjectKind::Thread, rights)) if rights.contains(Rights::MANAGE));
        let Some(thread) = manages.then(|| r.handles.take::<Thread>(0).ok()).flatten() else {
            return refuse(proto_process::PERMISSION);
        };
        let waiting = self.pages.page(index).is_some_and(|p| {
            p.pending.load(core::sync::atomic::Ordering::Acquire)
                | proto_process::job::bits(
                    p.stop_word.load(core::sync::atomic::Ordering::Acquire),
                    p.cont_word.load(core::sync::atomic::Ordering::Acquire),
                )
                != 0
        });
        self.routers[index] = Some(thread);
        if waiting {
            self.request_router(index);
        }
        Answer::Status(Status::Ok)
    }

    /// The answer to a Get of `key` by the process in `index`, which may write
    /// the file when `write`: the object (a copy of its handle), the right to
    /// make it, no place for it, or Busy (it is made now). The grant of the
    /// caller is used up by every answer but Busy.
    fn share_take(&mut self, index: usize, key: u64, write: bool) -> Taken {
        let (kind, found) = match self.shares.get(key, index, write) {
            Got::Found(pages, memory) => {
                let mut rights = Rights::MAP_READ | Rights::DUPLICATE | Rights::TRANSFER;
                if write {
                    rights = rights | Rights::MAP_WRITE;
                }
                match sys::handle_duplicate(memory, rights) {
                    Ok(copy) => (proto_process::SHARED_FOUND, Some((pages, copy))),
                    Err(e) => return Taken::Failed(e),
                }
            }
            Got::Reserved => (proto_process::SHARED_RESERVED, None),
            Got::Full => (proto_process::SHARED_FULL, None),
            Got::Busy => return Taken::Busy,
        };
        self.shares.revoke(index, key);
        Taken::Reply(kind, found)
    }

    /// Answers the waiting Get `pending` with `kind` and the object.
    fn share_reply(
        pending: Pending,
        kind: u32,
        found: Option<(u32, Handle<Memory>)>,
    ) -> Result<(), Status> {
        let mut w = Writer::new();
        w.u32(0)?;
        w.u32(kind)?;
        w.u32(found.as_ref().map_or(0, |(pages, _)| *pages))?;
        let handles = match found {
            Some((_, copy)) => Outgoing::from([copy.erase()]),
            None => Outgoing::new(),
        };
        let _ = pending.answer(w.as_bytes(), handles);
        Ok(())
    }

    /// Tells the loop that Gets which waited for an object whose maker made
    /// it or went may be answered. The answers are the loop's own steps of
    /// `shares::BATCH` each (`share_step`), so that a Put with all the
    /// places of the table waiting is no step of 64 answers; the table, a
    /// process that ended and the Put and Detach call it.
    fn wake_sharers(&mut self) {
        self.share_wake = true;
        self.kick();
    }

    /// Tells the loop of the Gets of the table of images that wait, if
    /// any do: a load that finds none waiting costs the loop no step.
    fn wake_loaders(&mut self) {
        if self.images.waiters() > 0 {
            self.wake_sharers();
        }
    }

    /// One step of the answers to the waiting Gets: the oldest `BATCH` that
    /// nobody makes the object for any more, each asking the table again
    /// (the first of those whose maker went becomes the maker). More ready
    /// leaves the wake on for the next step.
    fn share_step(&mut self) {
        rt::service::step_detail((self.shares.waiters() + self.images.waiters()) as u64);
        let mut batch = [const { None }; shares::BATCH];
        let (taken, more) = self.shares.ready_batch(&mut batch);
        // The answers of the two tables share one batch, so that a step
        // answers `BATCH` Gets at most.
        let mut images = [const { None }; images::BATCH];
        let mut more_images = false;
        for (place, _) in images.iter_mut().zip(taken..images::BATCH) {
            let mut one = [const { None }; 1];
            let (_, more_left) = self.images.ready_batch(&mut one);
            more_images = more_left;
            // The table is asked again at once: of the requests of a key
            // whose maker went, the next `ready_batch` must see this one
            // as the new maker.
            if let Some((record, key, pending)) = one[0].take() {
                *place = Some((pending, self.image_take(record, &key)));
            }
        }
        if taken >= images::BATCH {
            more_images = self.images.waiters() > 0;
        }
        self.share_wake = more || more_images;
        for (pending, taken) in images.into_iter().flatten() {
            match taken {
                Taken::Reply(kind, found) => {
                    let _ = Self::share_reply(pending, kind, found);
                }
                Taken::Failed(e) => {
                    let _ = pending.answer(&proto_wire::reply(Status::Kernel(e)), Outgoing::new());
                }
                // `ready_batch` leaves nothing that is made now.
                Taken::Busy => {
                    let _ = Self::share_reply(pending, proto_process::IMAGE_FULL, None);
                }
            }
        }
        for ready in batch.into_iter().flatten() {
            let (record, key, pending) = ready;
            // The grant stands until the answer and a pair with a waiting
            // request keeps it; a caller with none is refused as at its
            // first ask.
            let Some(write) = self.shares.granted(record, key) else {
                let _ = pending.answer(
                    &proto_wire::reply(Status::from_code(proto_process::PERMISSION)),
                    Outgoing::new(),
                );
                continue;
            };
            match self.share_take(record, key, write) {
                Taken::Reply(kind, found) => {
                    let _ = Self::share_reply(pending, kind, found);
                }
                Taken::Failed(e) => {
                    let _ = pending.answer(&proto_wire::reply(Status::Kernel(e)), Outgoing::new());
                }
                // `ready_batch` leaves nothing that is made now.
                Taken::Busy => {
                    let _ = Self::share_reply(pending, proto_process::SHARED_BUSY, None);
                }
            }
        }
    }

    /// The answer to a Get of `key` by the loader of the record in `record`:
    /// the object (a copy of its handle, without the right to write), the
    /// right to make it, no place for it, or Busy (it is made now).
    fn image_take(&mut self, record: usize, key: &proto_process::ImageKey) -> Taken {
        let (kind, found) = match self.images.get(key, record) {
            images::Got::Found(pages, memory) => {
                let mut rights = Rights::MAP_READ | Rights::DUPLICATE | Rights::TRANSFER;
                if key.part == proto_process::IMAGE_CODE {
                    rights = rights | Rights::MAP_EXEC;
                }
                match sys::handle_duplicate(memory, rights) {
                    Ok(copy) => (proto_process::IMAGE_FOUND, Some((pages, copy))),
                    Err(e) => return Taken::Failed(e),
                }
            }
            images::Got::Reserved => (proto_process::IMAGE_RESERVED, None),
            images::Got::Full => (proto_process::IMAGE_FULL, None),
            images::Got::Busy => return Taken::Busy,
        };
        Taken::Reply(kind, found)
    }

    /// Image: the table of images (`Method::Image`), through the session of
    /// the loader of the record in `child` while it loads. Get answers with
    /// the object, the right to make it or Full; Put takes the object, which
    /// must not carry the right to write; Detach gives up an entry the loader
    /// reserved. O(IMAGES).
    fn image(&mut self, child: usize, slot: usize, r: &mut Request<'_>) -> Answer {
        if self.loaders.get(slot).map(|p| p.stage) != Some(Stage::Loading) {
            return refuse(proto_process::PERMISSION);
        }
        let mut body = r.body();
        let (Ok(operation), Ok(key), Ok(pages), Ok(path_len)) = (
            body.u32(),
            proto_process::ImageKey::read(&mut body),
            body.u32(),
            body.u32(),
        ) else {
            return Answer::Status(Status::BadSize);
        };
        let path = match usize::try_from(path_len)
            .ok()
            .filter(|&n| n <= proto_process::IMAGE_PATH_MAX)
            .map(|n| body.bytes(n))
        {
            Some(Ok(path)) if body.finish().is_ok() => path,
            _ => return Answer::Status(Status::BadSize),
        };
        // The path the loader opened for the code of a program, when the
        // file is the system's own, names the grant of quota the process
        // of this load may carry (K5, the mark at its commit).
        // (A library's Get has no path and leaves the program's grant.)
        if operation == proto_process::IMAGE_GET
            && key.part == proto_process::IMAGE_CODE
            && let Some(g) = self.grants.find(path)
            && let Some(place) = self.loaders.get_mut(slot)
        {
            place.grant = u8::try_from(g + 1).unwrap_or(0);
        }
        match operation {
            proto_process::IMAGE_GET if r.handles.is_empty() => {
                let (kind, found) = match self.image_take(child, &key) {
                    Taken::Reply(kind, found) => (kind, found),
                    Taken::Failed(e) => return kernel(e),
                    // Another loader makes the object: the reply waits for
                    // it, or for the maker's end (`wake_sharers`).
                    Taken::Busy => {
                        let Some(pending) = r.defer() else {
                            return Answer::Status(Status::BadSize);
                        };
                        return match self.images.wait(key, child, pending) {
                            Ok(()) => Answer::Deferred,
                            // No place for one more: the loader makes an
                            // object of its own.
                            Err(pending) => {
                                let _ = Self::share_reply(pending, proto_process::IMAGE_FULL, None);
                                Answer::Deferred
                            }
                        };
                    }
                };
                let pages = found.as_ref().map_or(0, |(pages, _)| *pages);
                if r.reply().u32(0).is_err()
                    || r.reply().u32(kind).is_err()
                    || r.reply().u32(pages).is_err()
                {
                    return Answer::Status(Status::BadSize);
                }
                match found {
                    Some((_, copy)) => Answer::Reply([copy.erase()].into()),
                    None => Answer::Reply(Outgoing::new()),
                }
            }
            proto_process::IMAGE_PUT if r.handles.len() == 1 => {
                // Nobody may write the object a table shares: a handle that
                // can is refused, and the code must carry the right to run.
                let fit = matches!(r.handles.info(0), Some((ObjectKind::Memory, rights))
                    if images::fits(key.part, rights));
                if !fit {
                    return refuse(proto_process::PERMISSION);
                }
                let Ok(memory) = r.handles.take::<Memory>(0) else {
                    return refuse(proto_process::PERMISSION);
                };
                if self.images.put(&key, child, pages, memory).is_err() {
                    return refuse(proto_process::PERMISSION);
                }
                self.wake_loaders();
                Answer::Status(Status::Ok)
            }
            proto_process::IMAGE_DETACH if r.handles.is_empty() => {
                self.images.detach(&key, child);
                self.reap_images(child, self.releaser(child), false);
                self.wake_loaders();
                Answer::Status(Status::Ok)
            }
            _ => refuse(proto_process::INVALID),
        }
    }

    /// Share: the rendezvous of shared memory (`Method::Share`). Put and
    /// Attach take the object, Get answers with a copy of it; the table
    /// is searched through, 48 entries.
    fn share(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let (Ok(operation), Ok(key), Ok(pages), Ok(())) =
            (body.u32(), body.u64(), body.u32(), body.finish())
        else {
            return Answer::Status(Status::BadSize);
        };
        // The file service vouched that the caller has the file open (a
        // ShareGrant); without it nothing of the file's memory is the
        // caller's. A caller that may not write gets no right to write.
        // A Put needs none: the caller reserved the entry as a writer. The
        // other two use up the grant.
        let granted = self.shares.granted(index, key);
        let needs_grant = matches!(
            operation,
            proto_process::SHARE_GET | proto_process::SHARE_ATTACH
        );
        let Some(write) = granted.or((!needs_grant).then_some(true)) else {
            return refuse(proto_process::PERMISSION);
        };
        match operation {
            proto_process::SHARE_GET if r.handles.is_empty() => {
                let (kind, found) = match self.share_take(index, key, write) {
                    Taken::Reply(kind, found) => (kind, found),
                    Taken::Failed(e) => return kernel(e),
                    // Another thread or process makes the object: the reply
                    // waits for it, or for the maker's end (`wake_sharers`).
                    Taken::Busy => {
                        let Some(pending) = r.defer() else {
                            return Answer::Status(Status::BadSize);
                        };
                        return match self.shares.wait(key, index, pending) {
                            Ok(()) => {
                                #[cfg(feature = "steps")]
                                {
                                    let waiting = self.shares.waiters();
                                    if waiting > self.waiters_peak {
                                        self.waiters_peak = waiting;
                                        if waiting.is_multiple_of(16) || waiting >= 60 {
                                            rt::println!("posix-process: share waiters {waiting}");
                                        }
                                    }
                                }
                                Answer::Deferred
                            }
                            // No place for one more: Busy at once.
                            Err(pending) => {
                                let _ =
                                    Self::share_reply(pending, proto_process::SHARED_BUSY, None);
                                Answer::Deferred
                            }
                        };
                    }
                };
                let pages = found.as_ref().map_or(0, |(pages, _)| *pages);
                if r.reply().u32(0).is_err()
                    || r.reply().u32(kind).is_err()
                    || r.reply().u32(pages).is_err()
                {
                    return Answer::Status(Status::BadSize);
                }
                match found {
                    Some((_, copy)) => Answer::Reply([copy.erase()].into()),
                    None => Answer::Reply(Outgoing::new()),
                }
            }
            proto_process::SHARE_PUT | proto_process::SHARE_ATTACH if r.handles.len() == 1 => {
                let kind = r.handles.info(0);
                let wanted = Rights::MAP_READ | Rights::DUPLICATE | Rights::TRANSFER;
                if !matches!(kind, Some((ObjectKind::Memory, rights)) if rights.contains(wanted)) {
                    return refuse(proto_process::PERMISSION);
                }
                let Ok(memory) = r.handles.take::<Memory>(0) else {
                    return refuse(proto_process::PERMISSION);
                };
                if operation == proto_process::SHARE_PUT {
                    if self.shares.put(key, index, pages, memory).is_err() {
                        return refuse(proto_process::PERMISSION);
                    }
                } else {
                    self.shares.attach(key, index, pages, memory, write);
                    self.shares.revoke(index, key);
                }
                self.wake_sharers();
                Answer::Status(Status::Ok)
            }
            // An anonymous object: the service makes its key and enters the
            // caller as the writer. No place: FULL, and the object has no key.
            proto_process::SHARE_ANON if r.handles.is_empty() && key == 0 && pages == 0 => {
                let Some(key) = self.shares.anon(index) else {
                    return refuse(proto_process::FULL);
                };
                if r.reply().u32(0).is_err() || r.reply().u64(key).is_err() {
                    return Answer::Status(Status::BadSize);
                }
                Answer::Reply(Outgoing::new())
            }
            proto_process::SHARE_DETACH if r.handles.is_empty() => {
                // A right that is lost moves the generation of the record, so
                // that the services that remember a Vouch ask again.
                if self.shares.detach(key, index) {
                    self.generations.raise(index);
                }
                self.wake_sharers();
                Answer::Status(Status::Ok)
            }
            _ => refuse(proto_process::INVALID),
        }
    }

    /// Posts `signal` with `info` to the process of the record in `target`
    /// and asks for its router's entry when it waits now (O(1)). What
    /// became of it: Ignored for one that went without a page or a job
    /// generation.
    fn signal(&mut self, target: usize, signal: u8, info: Info) -> Posted {
        if (proto_process::job::class(signal).is_some() || signal == SIGSTOP)
            && (self.generate_job(target, signal).is_none() || signal == SIGSTOP)
        {
            return Posted::Ignored;
        }
        let Some(page) = self.pages.page(target) else {
            return Posted::Ignored;
        };
        let bit = signals::bit(signal);
        // Occurrences of sigqueue, and of a real-time signal however it was
        // sent, wait in the queue behind the one on the page. A timer has at
        // most one signal waiting (XSH timer_settime): its other expiries are
        // overrun, and only its own waiting occurrence takes them, never
        // that of another source of the same number.
        if info.code == SI_TIMER
            && signal >= REALTIME_MIN
            && self.timer_waiting(page, signal, info.status as u32)
        {
            return Posted::Merged;
        }
        let by_sigqueue = (by_queue(info.code) || signal >= REALTIME_MIN)
            && proto_process::job::class(signal).is_none();
        // Older occurrences of the signal wait in the queue and none on the
        // page: the new one goes behind them, the oldest to the page.
        if by_sigqueue
            && page.more.load(Ordering::SeqCst) & bit != 0
            && page.pending.load(Ordering::SeqCst) & bit == 0
            && page.ignored.load(Ordering::Acquire) & bit == 0
        {
            if !self.queued.push(target, signal, info) {
                return Posted::Full;
            }
            self.promote(target, signal);
            return Posted::Queued;
        }
        let posted = signals::post(page, signal, info);
        match posted {
            Posted::Pending => self.request_router(target),
            Posted::Merged if by_sigqueue => {
                if !self.queued.push(target, signal, info) {
                    return Posted::Full;
                }
                page.more.fetch_or(bit, Ordering::SeqCst);
                // The page may have been emptied while the occurrence was
                // queued: nobody would ask for it.
                if page.pending.load(Ordering::SeqCst) & bit == 0 {
                    self.promote(target, signal);
                }
                return Posted::Queued;
            }
            Posted::Ignored if page.more.load(Ordering::SeqCst) & bit != 0 => {
                self.queued.drop_signal(target, signal);
                page.more
                    .store(self.queued.signals(target), Ordering::SeqCst);
            }
            _ => {}
        }
        posted
    }

    /// The occurrence `info` of `signal`, no job signal, that a thread of the process of the
    /// record in `target` gives back. It goes to the page; where the page has one of the signal
    /// already, one of sigqueue or of a real-time signal waits at the head of the queue and may
    /// come after that one. False when no place of the pool is left: the caller asks again.
    fn take_back(&mut self, target: usize, signal: u8, mut info: Info) -> bool {
        let Some(page) = self.pages.page(target) else {
            return true;
        };
        // The receiver names what it gives back: a mark of another's timer is none, and no
        // sender is charged for a sigqueue.
        if info.code == SI_TIMER {
            let owner = target as u8;
            let mark = self.timers.own_mark(owner, info.status as u32);
            info.status = mark as i32;
            // A later signal of the timer waits: one is enough (XSH timer_settime).
            if self.timer_waiting(page, signal, mark) {
                self.timers.merge_returned(owner, mark);
                return true;
            }
        } else if by_queue(info.code) {
            info.status = 0;
        }
        let by_sigqueue = by_queue(info.code) || signal >= REALTIME_MIN;
        match signals::return_signal(page, signal, 0, info) {
            Some(Posted::Pending) => self.request_router(target),
            Some(Posted::Merged) if by_sigqueue => {
                if !self.queued.push_front(target, signal, info) {
                    return false;
                }
                page.more.fetch_or(signals::bit(signal), Ordering::SeqCst);
                // The page may have been emptied meanwhile: nobody would ask for it.
                if page.pending.load(Ordering::SeqCst) & signals::bit(signal) == 0 {
                    self.promote(target, signal);
                }
            }
            _ => {}
        }
        true
    }

    /// Whether the occurrence `held` of the process `sender` is still on the
    /// page of its receiver: the bit is set and the information is that
    /// occurrence's (a sigqueue of that sender with that serial number).
    fn still_waiting(pages: &pages::Pages, sender: u32, held: Waiting) -> bool {
        let Some(page) = pages.page(usize::from(held.receiver)) else {
            return false;
        };
        if !(1..=SIGNAL_MAX).contains(&held.signal) {
            return false;
        }
        let slot = &page.info[usize::from(held.signal - 1)];
        page.pending.load(Ordering::Acquire) & signals::bit(held.signal) != 0
            && by_queue(slot.code.load(Ordering::Acquire))
            && slot.pid.load(Ordering::Acquire) == sender
            && slot.status.load(Ordering::Acquire) as u32 == held.serial
    }

    /// Whether the occurrence of the timer with `mark` waits for the process
    /// of `page`: on the page (the bit is set and the information is that of
    /// the timer) or queued behind.
    fn timer_waiting(&self, page: &Page, signal: u8, mark: u32) -> bool {
        let slot = &page.info[usize::from(signal - 1)];
        // Mark 0 is no timer's.
        let on_page = page.pending.load(Ordering::Acquire) & signals::bit(signal) != 0
            && slot.code.load(Ordering::Acquire) == SI_TIMER
            && slot.status.load(Ordering::Acquire) as u32 == mark;
        mark != 0 && (on_page || self.queued.timer_queued(mark))
    }

    /// The occurrence `info` of sigqueue is on the page of the record
    /// `target`: its sender counts it until a thread takes it.
    fn hold_on_page(&mut self, target: usize, signal: u8, info: Info) {
        let held = Waiting {
            receiver: target as u8,
            signal,
            serial: info.status as u32,
        };
        let sender = info.pid;
        let pages = &self.pages;
        self.queued
            .hold(sender, held, |h| Self::still_waiting(pages, sender, h));
    }

    /// Puts the oldest queued occurrence of `signal` on the page of the
    /// record in `target`, if the page has none of it; a process that
    /// ignores the signal loses the queue.
    fn promote(&mut self, target: usize, signal: u8) {
        let Some(page) = self.pages.page(target) else {
            return;
        };
        let bit = signals::bit(signal);
        if page.ignored.load(Ordering::Acquire) & bit != 0 {
            self.queued.drop_signal(target, signal);
        } else if page.pending.load(Ordering::SeqCst) & bit == 0
            && let Some(info) = self.queued.take(target, signal)
            && signals::post(page, signal, info) == Posted::Pending
        {
            if by_queue(info.code) && info.status != 0 {
                // It moved from the queue to the page: still waiting for its
                // sender.
                self.hold_on_page(target, signal, info);
            }
            self.request_router(target);
        }
        page.more
            .store(self.queued.signals(target), Ordering::SeqCst);
    }

    /// Delivers `signal` from the record in `sender` to the process of the
    /// record in `target`: Denied past kill's rule (`signals::may_signal`),
    /// Refused for a signal outside the supported range; signal 0 and a
    /// zombie take nothing; SIGKILL
    /// ends the process from the service (`jobs::end_process`). The kernel's
    /// teardown level R is the higher of the level named and the priority of
    /// the exit notification, which `exit_place` puts at the ceiling, so
    /// every stage runs at the ceiling (`orders::level`); the reaper closes
    /// the image objects at its own level, whatever the target's. Any other
    /// signal is posted on the target's page
    /// (`signal`). O(1).
    fn deliver(&mut self, sender: usize, target: usize, signal: u8) -> Delivery {
        self.deliver_with(sender, target, signal, SI_USER, 0)
    }

    /// `deliver` with the code and the value of the information. A code of
    /// SI_QUEUE says sigqueue: a signal that waits already (one place a
    /// signal, the value of the first stays) is Again, never lost silently.
    fn deliver_with(
        &mut self,
        sender: usize,
        target: usize,
        signal: u8,
        code: i32,
        value: u64,
    ) -> Delivery {
        let from = self.records.get(sender).expect("the sender");
        let (from_pid, creds, from_session) = (from.label.pid(), from.credentials, from.sid);
        let record = self.records.get(target).expect("a target");
        if !signals::may_signal(
            creds,
            record.credentials,
            signal,
            from_session == record.sid,
        ) {
            return Delivery::Denied;
        }
        let zombie = matches!(record.state, State::Zombie(_));
        if signal == 0 || zombie {
            return Delivery::Done;
        }
        if signal == SIGKILL {
            jobs::end_process(&record.process, record.level);
            self.abort_exec_in_flight(target);
            return Delivery::Done;
        }
        let Some(page) = self.pages.page(target) else {
            return Delivery::Refused;
        };
        if signals::refused(signal, page) || !self.can_generate_job(target, signal) {
            return Delivery::Refused;
        }
        let mut info = Info {
            code,
            pid: from_pid,
            uid: creds.uid,
            status: 0,
            value,
        };
        // SIGQUEUE_MAX is the sender's: the occurrences it sent that wait
        // still, on pages and queued. Only sigqueue answers EAGAIN for a full
        // queue (or the pool of the system); kill drops the occurrence of a
        // real-time signal that finds none.
        if by_queue(code) {
            let pages = &self.pages;
            let waiting = self
                .queued
                .outstanding(from_pid, |held| Self::still_waiting(pages, from_pid, held));
            if waiting >= proto_process::SIGQUEUE_MAX {
                return Delivery::Again;
            }
            // Serial 0 is that of no sigqueue: a returned one has it.
            self.sigqueue_serial = self.sigqueue_serial.wrapping_add(1).max(1);
            info.status = self.sigqueue_serial as i32;
        }
        match self.signal(target, signal, info) {
            Posted::Full if by_queue(code) => return Delivery::Again,
            Posted::Pending if by_queue(code) => self.hold_on_page(target, signal, info),
            _ => {}
        }
        Delivery::Done
    }

    /// Kill of the record in `index`: pid (an i32 as a u32) and signal
    /// u32. A pid above 0 names one process: NO_PROCESS for no live or
    /// zombie process of that PID (a LOADING one is none yet), PERMISSION
    /// and INVALID as `deliver` says, and the reply comes once the signal
    /// is there: the caller's layer looks at its own page before its
    /// return. 0 is the sender's group, -1 every process but the sender's,
    /// below -1 the group -pid: a walk over the records, one step at a
    /// time, whose reply comes at its end (`walk_start`).
    fn kill(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let (Ok(pid), Ok(signal)) = (body.u32(), body.u32()) else {
            return Answer::Status(Status::BadSize);
        };
        if body.finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        let Ok(signal) = u8::try_from(signal) else {
            return refuse(proto_process::INVALID);
        };
        let pid = pid as i32;
        if pid <= 0 {
            return self.walk_start(index, pid, signal, r);
        }
        let Some(target) = self.records.find_pid(pid as u32).filter(|&t| {
            self.records.get(t).is_some_and(|r| {
                r.state != State::Loading
                    || signal == SIGKILL
                    || signal == SIGSTOP
                    || proto_process::job::class(signal).is_some()
            })
        }) else {
            return self
                .init_pid(index, pid, signal)
                .unwrap_or_else(|| refuse(proto_process::NO_PROCESS));
        };
        match self.deliver(index, target, signal) {
            Delivery::Done | Delivery::Again => Answer::Status(Status::Ok),
            Delivery::Denied => refuse(proto_process::PERMISSION),
            Delivery::Refused => refuse(proto_process::INVALID),
        }
    }

    /// Account of the record in `index` (`account_op`): its children's time,
    /// and the nice value of the processes `which` and `who` select
    /// (PRIO_PROCESS with 0 for the caller, PRIO_PGRP with 0 for its group,
    /// PRIO_USER with 0 for its effective user). A setpriority is for the
    /// processes of the caller's user (PERMISSION otherwise), and a nice
    /// value lower than the process had needs the effective user 0
    /// (ACCESS). O(RECORDS), a record at a time: no wait on anything.
    fn account(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let Ok(operation) = body.u32() else {
            return Answer::Status(Status::BadSize);
        };
        let caller = self.records.get(index).expect("the caller");
        match operation {
            proto_process::account_op::CHILD_TIMES => {
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                let (ticks, kernel) = (caller.children_ticks, caller.children_kernel);
                let w = r.reply();
                if w.u32(0)
                    .and_then(|()| w.u64(ticks))
                    .and_then(|()| w.u64(kernel))
                    .is_err()
                {
                    return Answer::Status(Status::BadSize);
                }
                Answer::Reply(Outgoing::new())
            }
            proto_process::account_op::FORK_BASE => {
                let (Ok(ticks), Ok(kernel), Ok(())) = (body.u64(), body.u64(), body.finish())
                else {
                    return Answer::Status(Status::BadSize);
                };
                let ran = sys::process_times(&caller.process).unwrap_or((0, 0));
                let record = self.records.get_mut(index).expect("the caller");
                if record.base_ticks == 0 && record.base_kernel == 0 {
                    record.base_ticks = ticks.min(ran.0);
                    record.base_kernel = kernel.min(ran.1).min(record.base_ticks);
                }
                Answer::Status(Status::Ok)
            }
            proto_process::account_op::PROCESS_TIME => {
                let (Ok(pid), Ok(())) = (body.u32(), body.finish()) else {
                    return Answer::Status(Status::BadSize);
                };
                let Some(target) = self.records.find_pid(pid) else {
                    // Init has no record: it is root's and has run nothing.
                    return if pid == INIT_PID {
                        if caller.credentials.euid == 0 {
                            let w = r.reply();
                            if w.u32(0).and_then(|()| w.u64(0)).is_err() {
                                return Answer::Status(Status::BadSize);
                            }
                            Answer::Reply(Outgoing::new())
                        } else {
                            refuse(proto_process::PERMISSION)
                        }
                    } else {
                        refuse(proto_process::NO_PROCESS)
                    };
                };
                let record = self.records.get(target).expect("the target");
                if !signals::may_signal(caller.credentials, record.credentials, 0, false) {
                    return refuse(proto_process::PERMISSION);
                }
                let ticks = record
                    .carried_ticks
                    .saturating_add(sys::process_time(&record.process).unwrap_or(0))
                    .saturating_sub(record.base_ticks);
                let w = r.reply();
                if w.u32(0).and_then(|()| w.u64(ticks)).is_err() {
                    return Answer::Status(Status::BadSize);
                }
                Answer::Reply(Outgoing::new())
            }
            proto_process::account_op::SIGNAL_NEXT => {
                let (Ok(signal), Ok(())) = (body.u32(), body.finish()) else {
                    return Answer::Status(Status::BadSize);
                };
                let Some(signal) = u8::try_from(signal)
                    .ok()
                    .filter(|s| (1..=SIGNAL_MAX).contains(s))
                else {
                    return refuse(proto_process::INVALID);
                };
                self.promote(index, signal);
                Answer::Status(Status::Ok)
            }
            proto_process::account_op::NICE_GET | proto_process::account_op::NICE_SET => {
                let set = operation == proto_process::account_op::NICE_SET;
                let (Ok(which), Ok(who)) = (body.u32(), body.u32()) else {
                    return Answer::Status(Status::BadSize);
                };
                let value = if set {
                    match body.u32() {
                        Ok(value) => value as i32,
                        Err(_) => return Answer::Status(Status::BadSize),
                    }
                } else {
                    0
                };
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                let (euid, uid, pgid) =
                    (caller.credentials.euid, caller.credentials.uid, caller.pgid);
                let who = match (which, who) {
                    (proto_process::PRIO_PROCESS, 0) => caller.label.pid(),
                    (proto_process::PRIO_PGRP, 0) => pgid,
                    (proto_process::PRIO_USER, 0) => euid,
                    (_, who) => who,
                };
                let selected = |record: &Record<Handle<Process>>| match which {
                    proto_process::PRIO_PROCESS => record.label.pid() == who,
                    proto_process::PRIO_PGRP => record.pgid == who,
                    _ => record.credentials.euid == who,
                };
                if !matches!(
                    which,
                    proto_process::PRIO_PROCESS
                        | proto_process::PRIO_PGRP
                        | proto_process::PRIO_USER
                ) {
                    return refuse(proto_process::INVALID);
                }
                let (mut found, mut changed, mut denied, mut lowered) = (false, 0u32, false, false);
                let mut least = 20i32;
                for i in 0..RECORDS {
                    let Some(record) = self.records.get(i) else {
                        continue;
                    };
                    if record.state == State::Loading || !selected(record) {
                        continue;
                    }
                    found = true;
                    if !set {
                        least = least.min(i32::from(record.nice));
                        continue;
                    }
                    // POSIX: the real or the effective user ID of the caller
                    // must equal the effective user ID of the target.
                    if !records::may_renice(uid, euid, record.credentials.euid) {
                        denied = true;
                        continue;
                    }
                    let new = value.clamp(-20, 19);
                    if new < i32::from(record.nice) && euid != 0 {
                        lowered = true;
                        continue;
                    }
                    if let Some(record) = self.records.get_mut(i) {
                        record.nice = new as i8;
                        changed += 1;
                    }
                }
                if !found {
                    return refuse(proto_process::NO_PROCESS);
                }
                if set && changed == 0 {
                    return refuse(if lowered {
                        proto_process::ACCESS
                    } else if denied {
                        proto_process::PERMISSION
                    } else {
                        proto_process::NO_PROCESS
                    });
                }
                let w = r.reply();
                let done = if set {
                    w.u32(0).and_then(|()| w.u32(changed))
                } else {
                    w.u32(0).and_then(|()| w.u32(least as u32))
                };
                if done.is_err() {
                    return Answer::Status(Status::BadSize);
                }
                Answer::Reply(Outgoing::new())
            }
            _ => refuse(proto_process::INVALID),
        }
    }

    /// PID 1 is init, which has no record of its own: it belongs to root, so a
    /// signal to it is allowed to root alone (PERMISSION for anyone else). The
    /// three signals that the applets `halt`, `poweroff` and `reboot` of BusyBox
    /// send ask init to stop the system (`proto_process::stop_of_signal`); any
    /// other goes nowhere. None for another PID.
    fn init_pid(&self, sender: usize, pid: i32, signal: u8) -> Option<Answer> {
        if pid != INIT_PID as i32 || signal > SIGNAL_MAX {
            return None;
        }
        let creds = self.records.get(sender)?.credentials;
        Some(
            if creds.euid == 0 || cfg!(feature = "break-stop-any-user") {
                match proto_process::stop_of_signal(signal) {
                    Some(kind) if !make::shutdown(kind) => refuse(proto_process::AGAIN),
                    _ => Answer::Status(Status::Ok),
                }
            } else {
                refuse(proto_process::PERMISSION)
            },
        )
    }

    /// sigqueue of the record in `index`: pid u32, signal u32 and the value
    /// u64. One process only (NO_PROCESS for a PID of 0 or below), the
    /// rules of kill; AGAIN when the signal waits already and no other
    /// place is there.
    fn queue(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let (Ok(pid), Ok(signal), Ok(value), Ok(())) =
            (body.u32(), body.u32(), body.u64(), body.finish())
        else {
            return Answer::Status(Status::BadSize);
        };
        let code = if signal & proto_process::QUEUE_ASYNCIO == 0 {
            SI_QUEUE
        } else if self
            .records
            .get(index)
            .is_some_and(|r| r.label.pid() == pid)
        {
            proto_process::SI_ASYNCIO
        } else {
            return refuse(proto_process::INVALID);
        };
        let Ok(signal) = u8::try_from(signal & !proto_process::QUEUE_ASYNCIO) else {
            return refuse(proto_process::INVALID);
        };
        let pid = pid as i32;
        let Some(target) = self.records.find_pid(pid as u32).filter(|&t| {
            pid > 0
                && self.records.get(t).is_some_and(|r| {
                    r.state != State::Loading
                        || signal == SIGKILL
                        || signal == SIGSTOP
                        || proto_process::job::class(signal).is_some()
                })
        }) else {
            return self
                .init_pid(index, pid, signal)
                .unwrap_or_else(|| refuse(proto_process::NO_PROCESS));
        };
        match self.deliver_with(index, target, signal, code, value) {
            Delivery::Done => Answer::Status(Status::Ok),
            Delivery::Denied => refuse(proto_process::PERMISSION),
            Delivery::Refused => refuse(proto_process::INVALID),
            Delivery::Again => refuse(proto_process::AGAIN),
        }
    }

    /// The processes that are not ended.
    fn live_count(&self) -> u32 {
        (0..RECORDS)
            .filter(|&i| {
                self.records
                    .get(i)
                    .is_some_and(|r| !matches!(r.state, State::Zombie(_)))
            })
            .count() as u32
    }

    /// Sends `signal` from init (pid 1) to every process that is not ended, by the paths of kill:
    /// a post on the page, or the kill of the process for SIGKILL. Returns the number of the
    /// processes the signal was posted to (an ignored signal is not counted), and the number of
    /// the processes that were alive by the records, and of those the kernel,
    /// asked just before the signal of each, says have ended: their notices are
    /// not handled yet, or their pages are not back.
    fn sweep(&mut self, signal: u8) -> (u32, u32, u32) {
        let (mut posted, mut alive, mut ended) = (0, 0, 0);
        for i in 0..RECORDS {
            if !self
                .records
                .get(i)
                .is_some_and(|r| !matches!(r.state, State::Zombie(_)))
            {
                continue;
            }
            let info = Info {
                code: SI_USER,
                pid: INIT_PID,
                uid: 0,
                status: 0,
                value: 0,
            };
            alive += 1;
            ended += u32::from(self.has_ended(i));
            if self.timer_signal(i, signal, info) != Posted::Ignored {
                posted += 1;
            }
        }
        (posted, alive, ended)
    }

    /// Whether the kernel says the process of the record in `index` has ended.
    fn has_ended(&self, index: usize) -> bool {
        // Deliberate breakage `break-stop-count-records`: the records alone are
        // asked.
        !cfg!(feature = "break-stop-count-records")
            && self.records.get(index).is_some_and(|r| {
                sys::process_state(&r.process).is_ok_and(|state| state != abi::ProcessState::Alive)
            })
    }

    /// The next step of the stop, if one is on: on after the ends and the timer.
    fn stop_step(&mut self) {
        if !self.stop.running() {
            return;
        }
        let live = self.live_count();
        match self.stop.check(Self::timer_now(), live) {
            Act::Wait(until) => {
                if self.timer.is_some() {
                    self.timer_arm(Some(until));
                } else {
                    // No timer to wait on: the kill goes at once.
                    self.stop_kill();
                }
            }
            Act::Kill => self.stop_kill(),
            Act::Exit | Act::Term => self.stop_exit(),
        }
    }

    fn stop_kill(&mut self) {
        let (_, alive, ended) = self.sweep(SIGKILL);
        self.stop.killed(alive.saturating_sub(ended));
        self.stop_exit();
    }

    fn stop_exit(&mut self) -> ! {
        let report = self.stop.report();
        rt::println!(
            "posix: stopped, {} signalled, {} ended after SIGTERM, {} killed",
            report.termed,
            report.ended,
            report.killed
        );
        sys::process_exit(0)
    }

    /// The time now on the scale of the kernel's timers.
    fn timer_now() -> u64 {
        rt::time::ticks_to_ns(rt::time::now())
    }

    /// The time now on that scale and on the calendar, taken together.
    fn timer_times(&self) -> timers::Now {
        match self.calendar.read() {
            Some((anchor, mono)) => timers::Now {
                mono,
                calendar: anchor
                    .realtime_ns(mono)
                    .map_or(0, |ns| ns.clamp(0, i128::from(u64::MAX)) as u64),
            },
            None => timers::Now {
                mono: Self::timer_now(),
                calendar: 0,
            },
        }
    }

    /// The instant of the kernel's scale at which the calendar reaches `calendar`.
    fn timer_instant(&self, calendar: u64) -> Option<u64> {
        let (anchor, _) = self.calendar.read()?;
        anchor.when(i128::from(calendar)).map(|at| at.max(1))
    }

    /// The nearest instant of the kernel's scale at which a timer of the table is due.
    fn timer_next(&self) -> Option<u64> {
        let looks = self.timers.earliest(self.timer_times());
        self.timer_instant_of(looks)
    }

    /// The nearer of two looks, on the kernel's scale and on the calendar, on
    /// the kernel's scale.
    fn timer_instant_of(&self, (mono, calendar): (Option<u64>, Option<u64>)) -> Option<u64> {
        let calendar = calendar.and_then(|calendar| self.timer_instant(calendar));
        match (mono, calendar) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// The clock service published the calendar: the instant the nearest calendar timer is
    /// due at may have moved, earlier or later.
    fn calendar_changed(&mut self) {
        self.timer_armed = u64::MAX;
        let nearest = self.timer_next();
        self.timer_arm(nearest);
    }

    /// Arms the kernel's timer at the nearest deadline of the table when
    /// that is nearer than the one it is armed at. A deadline that moved
    /// away leaves its wake-up, which finds nothing due and arms again.
    fn timer_arm(&mut self, deadline: Option<u64>) {
        let (Some(timer), Some(deadline)) = (self.timer.as_ref(), deadline) else {
            return;
        };
        if deadline < self.timer_armed && sys::timer_set(timer, deadline).is_ok() {
            self.timer_armed = deadline;
        }
    }

    /// Sends the signal of an expiration to the process of the record in
    /// `owner`, as the process service sends one. SIGKILL ends it.
    fn timer_signal(&mut self, owner: usize, signal: u8, info: Info) -> Posted {
        if signal == SIGKILL {
            if let Some(record) = self.records.get(owner) {
                jobs::end_process(&record.process, record.level);
                self.abort_exec_in_flight(owner);
            }
            return Posted::Pending;
        }
        if self
            .pages
            .page(owner)
            .is_none_or(|p| signals::refused(signal, p))
            || !self.can_generate_job(owner, signal)
        {
            return Posted::Ignored;
        }
        self.signal(owner, signal, info)
    }

    /// Sends the signal of an expiration `due` (a timer the service keeps,
    /// or a timer on processor time that the library told of), and records
    /// what became of it for the overrun count.
    fn timer_post(&mut self, due: timers::Expired) {
        if due.signal == 0 {
            return;
        }
        let info = Info {
            code: if due.alarm { SI_KERNEL } else { SI_TIMER },
            pid: 0,
            uid: 0,
            status: if due.alarm {
                0
            } else {
                self.timers.mark(due.slot) as i32
            },
            value: due.value,
        };
        let posted = self.timer_signal(usize::from(due.owner), due.signal, info);
        // A signal that is ignored by default and has no handler never
        // gets taken as a signal: its expirations join the overrun.
        let unseen = matches!(due.signal, SIGCHLD | SIGCONT | SIGURG | SIGWINCH)
            && self
                .pages
                .page(usize::from(due.owner))
                .is_some_and(|p| p.caught.load(Ordering::Acquire) & signals::bit(due.signal) == 0);
        self.timers
            .account(due.slot, due.count, posted == Posted::Merged, unseen);
    }

    /// The notice of the kernel's timer: a budget (EXPIRY_BUDGET) of due
    /// timers send their signals, and the timer is armed again for the
    /// nearest of the rest. A step takes constant time however many are due.
    fn timer_step(&mut self) {
        // Counted apart from the other notices in the steps mode.
        rt::service::step_own();
        self.timer_armed = u64::MAX;
        self.stop_step();
        let now = self.timer_times();
        let mut budget = timers::EXPIRY_BUDGET;
        let mut taken = 0;
        // The steps probe: the ticks of a step beside a filled table, from
        // before its walk.
        #[cfg(feature = "steps")]
        let armed = self.timers.armed_count();
        #[cfg(feature = "steps")]
        let began = self.loop_ticks();
        let mut pass = self.timers.pass(now);
        #[cfg(feature = "cpu-report")]
        let root_due = pass.list[..pass.count]
            .iter()
            .find_map(|&slot| self.timers.root_due(slot))
            .unwrap_or(0);
        #[cfg(feature = "steps")]
        let signals = pass.list[..pass.count]
            .iter()
            .filter(|&&slot| self.timers.signal_of(slot) != 0)
            .count();
        for &slot in &pass.list[..pass.count] {
            let signal = self.timers.signal_of(slot);
            let cost = if signal == SIGKILL
                || signal == SIGSTOP
                || proto_process::job::class(signal).is_some()
            {
                timers::DEAR_COST
            } else {
                1
            };
            if cost > budget {
                break;
            }
            budget -= cost;
            taken += 1;
            let due = self.timers.expire(slot, now);
            self.timer_post(due);
        }
        let looks = self.timers.nearest_after(&mut pass, taken, now);
        let nearest = self.timer_instant_of(looks);
        self.timer_arm(nearest);
        #[cfg(feature = "steps")]
        {
            // The processor time of the loop: what preempts it does not count.
            let case = FILLED.load(Ordering::Relaxed);
            let took = self.loop_ticks() - began;
            if case != 0 && LONGEST.fetch_max(took, Ordering::Relaxed) < took {
                STEP_SIGNALS.store(signals.min(taken), Ordering::Relaxed);
                STEP_ARMED.store(armed, Ordering::Relaxed);
                STEP_TICKS.store(took, Ordering::Relaxed);
                STEP_CASE.store(case, Ordering::Relaxed);
                // Printed once the step has been sampled.
                rt::service::step_after(print_filled_step);
            }
        }
        #[cfg(feature = "cpu-report")]
        {
            self.keep_step(now.mono, taken, root_due);
            self.report_cpu(now.mono);
        }
    }

    /// Keeps the step that began at `began` for `report_steps`: how many
    /// timers it took and the instant the timer of root among them was due.
    #[cfg(feature = "cpu-report")]
    fn keep_step(&self, began: u64, taken: usize, root_due: u64) {
        let n = KEPT.fetch_add(1, Ordering::Relaxed);
        let kept = &STEPS[n % STEPS.len()];
        for (slot, value) in
            kept.iter()
                .zip([began, self.timer_times().mono, taken as u64, root_due])
        {
            slot.store(value, Ordering::Relaxed);
        }
    }

    /// Prints the kept steps from 1 ms before `due`, when a tick of the row was
    /// due, to the step that took it.
    #[cfg(feature = "cpu-report")]
    fn report_steps(&self, due: u64) {
        let count = KEPT.load(Ordering::Relaxed);
        for n in count.saturating_sub(STEPS.len())..count {
            let [began, ended, taken, root_due] = STEPS[n % STEPS.len()]
                .each_ref()
                .map(|v| v.load(Ordering::Relaxed));
            if ended + 1_000_000 < due {
                continue;
            }
            rt::println!(
                "posix: tick due {due}: step {began} to {ended}, {taken} timers, root's due {root_due}"
            );
            if root_due == due || began > due + 3_000_000 {
                break;
            }
        }
    }

    /// The processor time of the loop, in ticks.
    #[cfg(feature = "steps")]
    fn loop_ticks(&self) -> u64 {
        match self.loop_thread.as_ref().map(sys::thread_times) {
            Some(Ok((ran, _))) => ran,
            _ => 0,
        }
    }

    /// Prints the processor time of the loop, at the first step after each
    /// 50 ms of the kernel's scale.
    #[cfg(feature = "cpu-report")]
    fn report_cpu(&self, now: u64) {
        use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        if now < NEXT.load(Relaxed) {
            return;
        }
        NEXT.store(now - now % 50_000_000 + 50_000_000, Relaxed);
        if let Some(Ok((ran, _))) = self.loop_thread.as_ref().map(sys::thread_times) {
            rt::println!(
                "posix: loop ran {} us by {} us",
                rt::time::ticks_to_ns(ran) / 1000,
                now / 1000
            );
        }
    }

    /// Timer (label of a record): the operation u32 of `timer_op` and its
    /// arguments. A time is on the scale of the kernel's timers, or, with
    /// ARMED_REALTIME, nanoseconds of the calendar.
    fn timer(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        use proto_process::timer_op as op;
        use timers::Fail;
        let owner = index as u8;
        let mut body = r.body();
        let Ok(operation) = body.u32() else {
            return Answer::Status(Status::BadSize);
        };
        let now = self.timer_times();
        let failed = |fail: Fail| match fail {
            Fail::Again => refuse(proto_process::AGAIN),
            Fail::Invalid => refuse(proto_process::INVALID),
        };
        // The setting before, as the reply: status, time left, interval.
        let setting = |r: &mut Request<'_>, s: timers::Setting| {
            let w = r.reply();
            if w.u32(0)
                .and_then(|()| w.u64(s.remaining))
                .and_then(|()| w.u64(s.interval))
                .is_err()
            {
                return Answer::Status(Status::BadSize);
            }
            Answer::Reply(Outgoing::new())
        };
        match operation {
            op::CREATE => {
                let (Ok(signal), Ok(value), Ok(())) = (body.u32(), body.u64(), body.finish())
                else {
                    return Answer::Status(Status::BadSize);
                };
                // Bit 8 of the signal says the value is the timer's own id,
                // bit 9 that the timer is on processor time: the library
                // keeps its deadline and tells the service of each expiry.
                let own_id = signal & 0x100 != 0;
                let external = signal & op::CREATE_EXTERNAL != 0;
                let Some(signal) = u8::try_from(signal & 0xFF)
                    .ok()
                    .filter(|&s| s <= SIGNAL_MAX)
                else {
                    return refuse(proto_process::INVALID);
                };
                let uid = real_uid(&self.records, owner);
                self.timers.classify(owner, uid);
                if uid != 0 && !self.timers.ordinary_room() {
                    return refuse(proto_process::AGAIN);
                }
                let made = if external {
                    self.timers.create_external(owner, signal, value)
                } else {
                    self.timers.create(owner, signal, value, own_id)
                };
                match made {
                    Ok(id) => number(r, id),
                    Err(fail) => failed(fail),
                }
            }
            op::SET | op::ALARM_SET => {
                let id = if operation == op::SET {
                    match body.u32() {
                        Ok(id) => id,
                        Err(_) => return Answer::Status(Status::BadSize),
                    }
                } else {
                    0
                };
                let (Ok(armed), Ok(deadline), Ok(interval), Ok(())) =
                    (body.u32(), body.u64(), body.u64(), body.finish())
                else {
                    return Answer::Status(Status::BadSize);
                };
                let real = operation == op::SET && armed & op::ARMED_REALTIME != 0;
                let deadline = (armed & 1 != 0).then_some(deadline);
                if real && self.calendar.read().is_none() {
                    return refuse(proto_process::UNREGISTERED);
                }
                self.timers.classify(owner, real_uid(&self.records, owner));
                let before = if operation == op::SET {
                    self.timers.set(owner, id, deadline, interval, now, real)
                } else {
                    self.timers.alarm(owner, deadline, interval, now)
                };
                #[cfg(feature = "cpu-report")]
                if before.is_ok() && operation == op::SET && self.timers.asks_for_steps(owner, id) {
                    self.report_steps(interval);
                }
                #[cfg(feature = "steps")]
                if before.is_ok()
                    && operation == op::SET
                    && let Some(case) = self.timers.fill_table(owner, id)
                {
                    FILLED.store(case, Ordering::Relaxed);
                    LONGEST.store(0, Ordering::Relaxed);
                }
                match before {
                    Ok(before) => {
                        // A nearer deadline arms the kernel's timer at it; a
                        // disarmed or later one leaves a wake-up that finds
                        // nothing due.
                        self.timer_arm(deadline.and_then(|d| {
                            if real {
                                self.timer_instant(d)
                            } else {
                                Some(d.min(now.mono.saturating_add(timers::HORIZON)))
                            }
                        }));
                        setting(r, before)
                    }
                    Err(fail) => failed(fail),
                }
            }
            op::FIRE => {
                let (Ok(id), Ok(count), Ok(())) = (body.u32(), body.u64(), body.finish()) else {
                    return Answer::Status(Status::BadSize);
                };
                match self.timers.fire(owner, id, count) {
                    Ok(due) => {
                        self.timer_post(due);
                        Answer::Status(Status::Ok)
                    }
                    Err(fail) => failed(fail),
                }
            }
            op::GET => {
                let (Ok(id), Ok(())) = (body.u32(), body.finish()) else {
                    return Answer::Status(Status::BadSize);
                };
                match self.timers.get(owner, id, now) {
                    Ok(s) => setting(r, s),
                    Err(fail) => failed(fail),
                }
            }
            op::ALARM_GET => {
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                let s = self.timers.alarm_setting(owner, now);
                setting(r, s)
            }
            op::DELETE => {
                let (Ok(id), Ok(())) = (body.u32(), body.finish()) else {
                    return Answer::Status(Status::BadSize);
                };
                match self.timers.delete(owner, id) {
                    Ok(()) => Answer::Status(Status::Ok),
                    Err(fail) => failed(fail),
                }
            }
            op::OVERRUN => {
                let (Ok(id), Ok(())) = (body.u32(), body.finish()) else {
                    return Answer::Status(Status::BadSize);
                };
                // The signal of the timer waits on the page: its own count
                // is not complete, and the one delivered before shows.
                let waiting = match self.timers.signal_of_id(owner, id) {
                    Ok(signal) if (1..=SIGNAL_MAX).contains(&signal) => {
                        self.pages.page(index).is_some_and(|p| {
                            p.pending.load(Ordering::Acquire) & signals::bit(signal) != 0
                        })
                    }
                    _ => false,
                };
                match self.timers.overrun(owner, id, waiting) {
                    Ok(n) => number(r, n),
                    Err(fail) => failed(fail),
                }
            }
            _ => refuse(proto_process::INVALID),
        }
    }

    /// The start of a walk of `index` for `pid` of 0 or below: INVALID for
    /// a signal past SIGNAL_MAX; NO_PROCESS at once for a
    /// group nobody is in; AGAIN while the sender's other walk is on; else
    /// the request waits for the steps (`walk_step`).
    fn walk_start(&mut self, index: usize, pid: i32, signal: u8, r: &mut Request<'_>) -> Answer {
        if signal > SIGNAL_MAX {
            return refuse(proto_process::INVALID);
        }
        let own = self.records.get(index).expect("the sender").pgid;
        let target = match pid {
            0 => Target::Group(own),
            -1 => Target::All,
            p => Target::Group(p.unsigned_abs()),
        };
        if matches!(target, Target::Group(g) if self.records.members(g) == 0) {
            return refuse(proto_process::NO_PROCESS);
        }
        let busy = self.walks[index].is_some();
        let free = self.later.iter().position(Option::is_none);
        if busy && free.is_none() {
            return refuse(proto_process::AGAIN);
        }
        let Some(pending) = r.defer() else {
            return Answer::Status(Status::BadSize);
        };
        let walking = Walking {
            walk: Walk::new(target, index),
            pending,
            signal,
            delivered: false,
            refused: false,
            denied: false,
        };
        if busy {
            // A second walk of the sender waits for the first (no EAGAIN
            // in kill): LATER of them in the service.
            self.later[free.expect("a free place")] = Some((index, walking));
            return Answer::Deferred;
        }
        self.walks[index] = Some(walking);
        self.walking.push(index);
        self.kick();
        Answer::Deferred
    }

    /// Tells the loop of a step of the walks that wait, unless one is
    /// told already: a notification to the loop's own channel, which comes
    /// in its turn between the requests. When the call fails the walks
    /// that wait are answered AGAIN, none is left waiting for a step that
    /// never comes.
    fn kick(&mut self) {
        if !self.tty_step_told && self.tty_walks[0].is_some() {
            if self
                .tty_step
                .as_ref()
                .is_some_and(|s| sys::notify(s, 1).is_ok())
            {
                self.tty_step_told = true;
            } else {
                // No step can be told: the walks of the terminal are over,
                // those that were answered already, the probe's with AGAIN.
                self.tty_level(false);
                for next in self.tty_walks.iter_mut() {
                    if let Some(Some(pending)) = next.take().map(|w| w.pending) {
                        let status = Status::from_code(proto_process::AGAIN);
                        let _ = pending.answer(&proto_wire::reply(status), Outgoing::new());
                    }
                }
            }
        }
        if !self.step_told
            && (self.orphan_walk.is_some() || self.records.has_orphans() || self.share_wake)
        {
            if self
                .step
                .as_ref()
                .is_some_and(|s| sys::notify(s, 1).is_ok())
            {
                self.step_told = true;
            } else if self.share_wake {
                // No step can be told: the answers go now, a batch at a time.
                while self.share_wake {
                    self.share_step();
                }
            }
        }
        while !self.step_told && !self.walking.is_empty() {
            if self
                .step
                .as_ref()
                .is_some_and(|s| sys::notify(s, 1).is_ok())
            {
                self.step_told = true;
                return;
            }
            let Some(index) = self.walking.pop() else {
                return;
            };
            if let Some(w) = self.walks[index].take() {
                let status = Status::from_code(proto_process::AGAIN);
                let _ = w
                    .pending
                    .answer(&proto_wire::reply(status), Outgoing::new());
            }
        }
    }

    /// One step of the walk at the head of the queue (walk.rs): one
    /// delivery, or a look at up to LOOKS places; the walk goes to the
    /// tail unless it is done, and its sender's request is answered with
    /// what the steps found: Ok when a process took the signal, else
    /// INVALID for one it refuses, PERMISSION when processes were there
    /// and none could be signalled, NO_PROCESS for none.
    fn walk_step(&mut self) {
        self.step_told = false;
        if self.orphan_walk.is_some() || self.records.has_orphans() {
            rt::service::step_own();
            self.orphan_step();
            self.kick();
            return;
        }
        if self.share_wake {
            rt::service::step_own();
            self.share_step();
            self.kick();
            return;
        }
        let Some(index) = self.walking.pop() else {
            return;
        };
        let Some(mut w) = self.walks[index].take() else {
            self.kick();
            return;
        };
        match w.walk.step(&self.records) {
            Step::Found(target) => match self.deliver(index, target, w.signal) {
                Delivery::Done | Delivery::Again => w.delivered = true,
                Delivery::Denied => w.denied = true,
                Delivery::Refused => w.refused = true,
            },
            Step::Looked => {}
            Step::Done => {
                let code = walk::outcome(w.delivered, w.refused, w.denied);
                let status = Status::from_code(code);
                let _ = w
                    .pending
                    .answer(&proto_wire::reply(status), Outgoing::new());
                // The sender's next walk, which waited, starts.
                let next = self
                    .later
                    .iter()
                    .position(|l| l.as_ref().is_some_and(|(s, _)| *s == index));
                if let Some((_, next)) = next.and_then(|n| self.later[n].take()) {
                    self.walks[index] = Some(next);
                    self.walking.push(index);
                }
                self.kick();
                return;
            }
        }
        self.walks[index] = Some(w);
        self.walking.push(index);
        self.kick();
    }

    /// The loop's thread works at the service's level, above the terminal
    /// service, which would wait for every step of a long walk. While walks
    /// of the terminal are queued it works at the lower level (`low`): the
    /// next request of the terminal service goes before the next step, and
    /// the service runs ahead of the walk. It takes its own level back when
    /// the last walk ends. Without its handle it stays where it is.
    fn tty_level(&mut self, low: bool) {
        if self.tty_low == low {
            return;
        }
        let level = if low {
            self.level.saturating_sub(TTY_STEP_BELOW)
        } else {
            self.level
        };
        if self
            .loop_thread
            .as_ref()
            .is_some_and(|t| sys::thread_set_priority(t, level, abi::Policy::Fifo).is_ok())
        {
            self.tty_low = low;
        }
    }

    /// One step of the first walk of the terminal (`tty_walk_step`), at the
    /// lower level when the loop's thread could take it.
    fn tty_step(&mut self) {
        self.tty_step_told = false;
        if self.tty_walks[0].is_some() {
            rt::service::step_own();
            self.tty_walk_step();
            if self.tty_walks[0].is_none() {
                self.tty_level(false);
            }
        }
        self.kick();
    }

    /// A child just made in `index` whose group a walk passed already gets
    /// that walk's signal at its birth (walk.rs `takes_newborn`): a member
    /// that spawns while kill(-pgid) or kill(-1) is on leaves no child
    /// behind the cursor. Only while walks are on: RECORDS looks then.
    fn signal_newborn(&mut self, index: usize) {
        let pgid = self.records.get(index).map_or(0, |r| r.pgid);
        if let Some(w) = self.tty_walks[0].as_ref()
            && w.walk.takes_newborn(index, pgid)
        {
            let signal = w.signal;
            let delivery = self.deliver_terminal(index, signal);
            if let Some(w) = self.tty_walks[0].as_mut() {
                match delivery {
                    Delivery::Done | Delivery::Again => w.delivered = true,
                    Delivery::Denied => w.denied = true,
                    Delivery::Refused => w.refused = true,
                }
            }
        }
        if self.walking.is_empty() {
            return;
        }
        let pgid = self.records.get(index).map_or(0, |r| r.pgid);
        for sender in 0..RECORDS {
            let Some(w) = self.walks[sender].as_ref() else {
                continue;
            };
            if !w.walk.takes_newborn(index, pgid) {
                continue;
            }
            let signal = w.signal;
            let delivery = self.deliver(sender, index, signal);
            if let Some(w) = self.walks[sender].as_mut() {
                match delivery {
                    Delivery::Done | Delivery::Again => w.delivered = true,
                    Delivery::Denied => w.denied = true,
                    Delivery::Refused => w.refused = true,
                }
            }
        }
    }

    /// The group and session of the record in `index` in the second half
    /// of the page of the generations, where the terminal service reads
    /// them (5f).
    fn publish_groups(&self, index: usize) {
        let groups = self.records.get(index).map(|r| (r.pgid, r.sid));
        self.generations.set_groups(index, groups);
    }

    /// TtySignal, SetCtty or DropCtty of the terminal service (5f).
    fn terminal_request(&mut self, method: u16, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let Ok(terminal) = body.u32() else {
            return Answer::Status(Status::BadSize);
        };
        let terminal = terminal as usize;
        if terminal >= proto_process::TERMINALS {
            return refuse(proto_process::PERMISSION);
        }
        if method == Method::TtyEvents as u16 {
            if body.finish().is_err() {
                return Answer::Status(Status::BadSize);
            }
            let w = r.reply();
            let e = self.terminals.event(terminal);
            if w.u32(0)
                .and_then(|()| w.u32(e.map_or(0, |e| e.sid)))
                .and_then(|()| w.u64(e.map_or(0, |e| e.generation)))
                .and_then(|()| w.u32(u32::from(e.is_some_and(|e| e.disconnect))))
                .is_err()
            {
                return Answer::Status(Status::BadSize);
            }
            return Answer::Reply(Outgoing::new());
        }
        if method == Method::DisconnectCtty as u16 {
            let (Ok(sid), Ok(generation), Ok(hup), Ok(())) =
                (body.u32(), body.u64(), body.u32(), body.finish())
            else {
                return Answer::Status(Status::BadSize);
            };
            if hup > 1 {
                return refuse(proto_process::INVALID);
            }
            #[cfg(feature = "tty-probe")]
            let link = self.terminals.link(terminal);
            let disconnected = self.terminals.disconnect(terminal, sid, generation);
            #[cfg(feature = "tty-probe")]
            rt::println!(
                "process: PTY disconnect terminal={terminal} sid={sid} generation={generation} hup={hup} link={link:?} accepted={disconnected}"
            );
            if disconnected {
                if hup != 0
                    && let Some(index) = self.records.find_pid(sid)
                {
                    let delivered = self.deliver_terminal(index, proto_process::SIGHUP);
                    #[cfg(feature = "tty-probe")]
                    rt::println!("process: PTY HUP pid={sid} result={delivered:?}");
                    #[cfg(not(feature = "tty-probe"))]
                    let _ = delivered;
                }
                if let Some(notice) = self.terminal_notice.as_ref() {
                    let _ = sys::notify(notice, 1);
                }
            }
            return Answer::Status(Status::Ok);
        }
        if method == Method::AckCtty as u16 {
            let (Ok(generation), Ok(())) = (body.u64(), body.finish()) else {
                return Answer::Status(Status::BadSize);
            };
            self.terminals.ack(terminal, generation);
            return Answer::Status(Status::Ok);
        }
        if method == Method::DetachCtty as u16 {
            let (Ok(pid), Ok(generation), Ok(())) = (body.u32(), body.u64(), body.finish()) else {
                return Answer::Status(Status::BadSize);
            };
            let Some(index) = self.records.find_pid(pid) else {
                return refuse(proto_process::NO_PROCESS);
            };
            let record = self.records.get(index).expect("detaching caller");
            if record.ctty != Some((terminal as u32, generation))
                || !self
                    .terminals
                    .link(terminal)
                    .is_some_and(|link| link.sid == record.sid && link.generation == generation)
            {
                return refuse(proto_process::PERMISSION);
            }
            let leader = pid == record.sid;
            if !self.generations.live_room(index, 1) {
                return refuse(proto_process::AGAIN);
            }
            self.records.get_mut(index).expect("caller").ctty = None;
            self.generations.raise(index);
            if leader {
                self.terminals.drop_terminal(terminal);
                if let Some(notice) = self.terminal_notice.as_ref() {
                    let _ = sys::notify(notice, 1);
                }
            }
            return Answer::Status(Status::Ok);
        }
        if method == Method::DropCtty as u16 {
            if body.finish().is_err() {
                return Answer::Status(Status::BadSize);
            }
            self.terminals.drop_terminal(terminal);
            if let Some(notice) = self.terminal_notice.as_ref() {
                let _ = sys::notify(notice, 1);
            }
            return Answer::Status(Status::Ok);
        }
        if method == Method::SetCtty as u16 {
            let (Ok(sid), Ok(())) = (body.u32(), body.finish()) else {
                return Answer::Status(Status::BadSize);
            };
            let records = &self.records;
            if let Some(index) = records.find_pid(sid)
                && !self.generations.live_room(index, 1)
            {
                return refuse(proto_process::AGAIN);
            }
            let lives = |sid: u32| {
                records.find_pid(sid).is_some_and(|i| {
                    records.get(i).is_some_and(|r| {
                        r.sid == sid && matches!(r.state, State::Alive | State::Loading)
                    })
                })
            };
            return match self.terminals.set(terminal, sid, lives) {
                Ok(generation) => {
                    let index = self.records.find_pid(sid).expect("live session leader");
                    self.records.get_mut(index).expect("leader").ctty =
                        Some((terminal as u32, generation));
                    self.generations.raise(index);
                    if r.reply()
                        .u32(0)
                        .and_then(|()| r.reply().u64(generation))
                        .is_err()
                    {
                        return Answer::Status(Status::BadSize);
                    }
                    Answer::Reply(Outgoing::new())
                }
                Err(code) => refuse(code),
            };
        }
        let (Ok(pgid), Ok(signal), Ok(generation), Ok(())) =
            (body.u32(), body.u32(), body.u64(), body.finish())
        else {
            return Answer::Status(Status::BadSize);
        };
        self.tty_signal(terminal, pgid, signal, generation)
    }

    /// TtySignal: the walk of group `pgid` with `signal`, from the terminal
    /// whose session the group lies in, with no check of permission. The
    /// request is answered at once, once the checks pass and the walk has a
    /// place in the queue of `TTY_QUEUE`; the steps of the service walk the
    /// group in their turn, one walk at a time in the order of the requests.
    fn tty_signal(&mut self, terminal: usize, pgid: u32, signal: u32, generation: u64) -> Answer {
        let Ok(signal) = u8::try_from(signal) else {
            return refuse(proto_process::INVALID);
        };
        if signal == 0 || signal > SIGNAL_MAX || signal == SIGSTOP {
            return refuse(proto_process::INVALID);
        }
        let Some(session) = self.records.session_of(pgid) else {
            return refuse(proto_process::NO_PROCESS);
        };
        if !self
            .terminals
            .permits_exact(terminal, session, generation, signal)
        {
            return refuse(proto_process::PERMISSION);
        }
        if matches!(signal, proto_process::SIGTTIN | proto_process::SIGTTOU)
            && self.records.orphaned(pgid) == Some(true)
        {
            return refuse(proto_process::ORPHAN);
        }
        // A walk that waits for its turn and has the group and the signal
        // of this one delivers it already: they merge (a signal that waits
        // does not pile up, as for a process).
        if self.tty_walks[1..]
            .iter()
            .flatten()
            .any(|w| w.pgid == pgid && w.signal == signal)
        {
            return Answer::Status(Status::Ok);
        }
        let Some(place) = self.tty_walks[..TTY_PLACES]
            .iter()
            .position(Option::is_none)
        else {
            return refuse(proto_process::AGAIN);
        };
        self.tty_walks[place] = Some(TtyWalking {
            walk: Walk::new(Target::Group(pgid), RECORDS),
            pgid,
            pending: None,
            signal,
            delivered: false,
            refused: false,
            denied: false,
        });
        self.tty_level(true);
        self.kick();
        // The call that tells the loop of the step failed: kick dropped it.
        if self.tty_walks[place].is_none() {
            return refuse(proto_process::AGAIN);
        }
        Answer::Status(Status::Ok)
    }

    /// A signal of the terminal to the record in `target` (XBD 11.1.9):
    /// as `deliver`, with no check of permission and the code SI_KERNEL.
    fn deliver_terminal(&mut self, target: usize, signal: u8) -> Delivery {
        #[cfg(feature = "tty-probe")]
        if let Some((index, count)) = self.tty_probe.as_mut()
            && *index == target
        {
            *count += 1;
        }
        let record = self.records.get(target).expect("a target");
        if matches!(record.state, State::Zombie(_)) {
            return Delivery::Done;
        }
        if signal == SIGKILL {
            jobs::end_process(&record.process, record.level);
            self.abort_exec_in_flight(target);
            return Delivery::Done;
        }
        let Some(page) = self.pages.page(target) else {
            return Delivery::Refused;
        };
        if signals::refused(signal, page) || !self.can_generate_job(target, signal) {
            return Delivery::Refused;
        }
        let info = Info {
            code: SI_KERNEL,
            pid: 0,
            uid: 0,
            status: 0,
            value: 0,
        };
        self.signal(target, signal, info);
        Delivery::Done
    }

    /// One step of the first walk of the terminal. The levels above the
    /// service keep the processor until the step is done, so a step does
    /// more than one of the walk's moves: up to `TTY_UNITS` units of
    /// deliveries (`TTY_CONTINUE` for the one that continues a stopped
    /// process) or `TTY_LOOKS` looks, however many that is of the moves of
    /// `Walk::step`. The terminal waits for none of it: its request was
    /// answered when it came. The next walk begins when this one is over.
    fn tty_walk_step(&mut self) {
        let Some(mut w) = self.tty_walks[0].take() else {
            return;
        };
        let (mut spent, mut looked) = (0, 0);
        while spent < TTY_UNITS && looked < TTY_LOOKS {
            match w.walk.step(&self.records) {
                Step::Found(target) => {
                    let stopped = self
                        .records
                        .get(target)
                        .is_some_and(|r| r.stopped.is_some());
                    spent += if w.signal == proto_process::SIGCONT && stopped {
                        TTY_CONTINUE
                    } else {
                        1
                    };
                    match self.deliver_terminal(target, w.signal) {
                        Delivery::Done | Delivery::Again => w.delivered = true,
                        Delivery::Denied => w.denied = true,
                        Delivery::Refused => w.refused = true,
                    }
                }
                Step::Looked => looked += walk::LOOKS,
                Step::Done => {
                    // The walk is over: the next one comes to the front.
                    self.tty_walks.rotate_left(1);
                    #[cfg(feature = "tty-probe")]
                    if let Some(pending) = w.pending.take()
                        && let Some((_, count)) = self.tty_probe.take()
                    {
                        let code = walk::outcome(w.delivered, w.refused, w.denied);
                        let mut reply = Writer::new();
                        let _ = reply.u32(code);
                        let _ = reply.u32(count);
                        let _ = pending.answer(reply.as_bytes(), Outgoing::new());
                    }
                    return;
                }
            }
        }
        self.tty_walks[0] = Some(w);
    }

    #[cfg(feature = "tty-probe")]
    fn probe_newborn(&mut self, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let (Ok(pid), Ok(())) = (body.u32(), body.finish()) else {
            return Answer::Status(Status::BadSize);
        };
        let Some(index) = self.records.find_pid(pid) else {
            return refuse(proto_process::NO_PROCESS);
        };
        let record = self.records.get(index).expect("the probe's target");
        let pgid = record.pgid;
        if self.terminals.session(0) != Some(record.sid) {
            return refuse(proto_process::PERMISSION);
        }
        // The probe's walk is the first and only one: the newborn is met by
        // the walk on, whose cursor the probe sets.
        if self.tty_walks[0].is_some() {
            return refuse(proto_process::AGAIN);
        }
        let Some(pending) = r.defer() else {
            return Answer::Status(Status::BadSize);
        };
        self.tty_level(true);
        self.tty_walks[0] = Some(TtyWalking {
            walk: Walk::passed(Target::Group(pgid), index),
            pgid,
            pending: Some(pending),
            signal: 28,
            delivered: false,
            refused: false,
            denied: false,
        });
        self.tty_probe = Some((index, 0));
        self.signal_newborn(index);
        self.kick();
        Answer::Deferred
    }

    /// Publishes the group and session of the record in `index` on its
    /// page, where `getpgrp`, `getsid(0)` and waitpid(0) read them.
    fn publish_group(&self, index: usize) {
        let (Some(record), Some(page)) = (self.records.get(index), self.pages.page(index)) else {
            return;
        };
        page.pgid
            .store(record.pgid, core::sync::atomic::Ordering::Release);
        page.sid
            .store(record.sid, core::sync::atomic::Ordering::Release);
    }

    /// SetPgid of the record in `index`: pid u32 and pgid u32 (records.rs
    /// `set_pgid`); the status alone: NO_PROCESS, PERMISSION, ACCESS.
    fn set_pgid(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let (Ok(pid), Ok(pgid)) = (body.u32(), body.u32()) else {
            return Answer::Status(Status::BadSize);
        };
        if body.finish().is_err() || pid > i32::MAX as u32 || pgid > i32::MAX as u32 {
            return Answer::Status(Status::BadSize);
        }
        match self.records.set_pgid(index, pid, pgid) {
            Ok(()) => {
                let target = if pid == 0 {
                    Some(index)
                } else {
                    self.records.find_pid(pid)
                };
                if let Some(target) = target {
                    self.publish_group(target);
                    self.publish_groups(target);
                }
                // A child moved: the caller's waits; the caller itself: its
                // parent's.
                if pid != 0 && Some(pid) != self.records.get(index).map(|r| r.label.pid()) {
                    self.tell_groups(index);
                } else {
                    self.tell_parent_groups(index);
                }
                self.kick();
                Answer::Status(Status::Ok)
            }
            Err(e) => refuse(group_error(e)),
        }
    }

    /// SetSid of the record in `index`: the status and the new number.
    fn set_sid(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        if r.body().finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        if !self.generations.live_room(index, 1) {
            return refuse(proto_process::AGAIN);
        }
        match self.records.set_sid(index) {
            Ok(sid) => {
                self.generations.raise(index);
                self.publish_group(index);
                self.publish_groups(index);
                self.tell_parent_groups(index);
                self.kick();
                number(r, sid)
            }
            Err(e) => refuse(group_error(e)),
        }
    }

    /// GetPgid or GetSid of `pid` (0 for the record in `index`): the
    /// status and the number, NO_PROCESS for no such record.
    fn get_group(&self, index: usize, session: bool, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let Ok(pid) = body.u32() else {
            return Answer::Status(Status::BadSize);
        };
        if body.finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        let found = if session {
            self.records.sid_of(index, pid)
        } else {
            self.records.pgid_of(index, pid)
        };
        match found {
            Some(n) => number(r, n),
            None => refuse(proto_process::NO_PROCESS),
        }
    }

    /// The child in `child` of the record in `parent` ended with `end`: a
    /// parent whose page says SA_NOCLDWAIT or SIGCHLD ignored takes no
    /// zombie, which goes at once; SIGCHLD goes to the parent (CLD_EXITED
    /// or CLD_KILLED with the child's PID, real UID and status); the
    /// parent's waits that take the child are told.
    fn child_ended(&mut self, parent: usize, child: usize, end: End) {
        let record = self.records.get(child).expect("a zombie");
        let (pid, uid) = (record.label.pid(), record.credentials.uid);
        let (code, status) = match end {
            End::Exited(code) => (CLD_EXITED, i32::from(code)),
            End::Signaled(n) => (CLD_KILLED, i32::from(n)),
            End::Dumped(n) => (CLD_DUMPED, i32::from(n)),
        };
        let flags = self
            .pages
            .page(parent)
            .map_or(0, |p| p.flags.load(core::sync::atomic::Ordering::Acquire));
        self.tell(parent, child);
        if flags & (PAGE_NOCLDWAIT | PAGE_CHLD_IGNORED) != 0 {
            self.records.reap(child);
            self.generations.set_groups(child, None);
        }
        let info = Info {
            code,
            pid,
            uid,
            status,
            value: 0,
        };
        self.signal(parent, SIGCHLD, info);
    }
}

/// The `free` of a process the service makes out of a record that has `free`,
/// for one of the ceiling `ceiling`.
fn inherited_free(free: u8, ceiling: u8) -> u8 {
    // Deliberate breakage (`cargo xtask posix-procs free`): the children of a
    // record and its new images run up to the ceiling.
    if cfg!(feature = "break-child-free") {
        0
    } else {
        free.min(ceiling)
    }
}

/// The status of a failed call of the kernel.
fn kernel(e: abi::Error) -> Answer {
    Answer::Status(Status::Kernel(e))
}

/// The pool a List reply ends with: the service's quota, and what of it is
/// left to give to children (as `free_quota`).
fn pool(retired: u64) -> proto_process::Pool {
    let memory = sys::process_memory(&make::own()).ok();
    proto_process::Pool {
        total: memory.map_or(0, |m| m.quota),
        free: memory.map_or(0, |m| m.quota.saturating_sub(m.used)),
        retired,
    }
}

/// Grows the handle table to its limit: the table grows by chunks the service's quota pays
/// for and never shrinks, so the whole of it is paid at the start. No later load takes a page
/// for it, and the pool is the same before and after each child. The table is full when the
/// kernel answers LimitReached; any other refusal is the start's failure. Called while the
/// service has one thread: the table is full for a moment.
#[inline(never)]
fn reserve_handles(channel: &Handle<Channel>) -> Result<(), abi::Error> {
    let mut held: [Option<Handle<Channel>>; HANDLES] = [const { None }; HANDLES];
    for place in &mut held {
        match sys::handle_duplicate(channel, Rights::NOTIFY) {
            Ok(copy) => *place = Some(copy),
            Err(abi::Error::LimitReached) => break,
            Err(e) => return Err(e),
        }
    }
    drop(held);
    Ok(())
}

/// The places of the service's handle table in init's tables.
const HANDLES: usize = 1024;

/// The service's quota left, of which the children's quotas come past
/// its reserve (loaders::pool_allows).
fn free_quota() -> u64 {
    sys::process_memory(&make::own()).map_or(0, |m| m.quota.saturating_sub(m.used))
}

impl Processes {
    /// SpawnStart of the record in `index` (5c, spec 2, 3.2): a child from
    /// a file (`start_child`), with the credentials of an exec and the
    /// mask and signals SpawnStart names.
    fn spawn_start(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        let Ok(start) = SpawnStart::read(r.body()) else {
            return Answer::Status(Status::BadSize);
        };
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        if start.flags & !SPAWN_FLAGS != 0 {
            return refuse(proto_process::INVALID);
        }
        let parent = self.records.get(index).expect("the caller");
        let birth = Birth {
            name: start.name,
            flags: start.flags,
            pgroup: start.pgroup,
            level: start.level,
            lowered: start.sched & proto_process::START_LOWERED != 0,
            credentials: loaders::child_credentials(parent.credentials, start.flags),
            page: PageStart::Spawn {
                mask: start.mask,
                default: start.default,
                sched: start.sched,
            },
        };
        self.start_child(index, birth, r)
    }

    /// ForkStart of the record in `index` (5d, spec 2, 3.2): a child whose
    /// loader copies the caller's memory (`start_child`), in the caller's
    /// group and session with the caller's credentials, its page with the
    /// classes of the caller's actions before any walk may find it.
    fn fork_start(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        let Ok(start) = ForkStart::read(r.body()) else {
            return Answer::Status(Status::BadSize);
        };
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let parent = self.records.get(index).expect("the caller");
        let birth = Birth {
            name: [0; proto_process::NAME_LEN],
            flags: 0,
            pgroup: 0,
            level: start.level,
            lowered: false,
            credentials: parent.credentials,
            page: PageStart::Fork {
                ignored: start.ignored,
                caught: start.caught,
                flags: start.flags,
            },
        };
        self.start_child(index, birth, r)
    }

    /// Whether a load for real user ID `uid` may take a place of the loaders (#719).
    fn user_loader_room(&self, uid: u32) -> bool {
        let records = &self.records;
        self.loaders
            .user_room(uid, |record| records.get(record).map(|r| r.credentials.uid))
    }

    /// Whether the pool has room for a process of `quota` bytes: past the places of the grants
    /// that are free (not for a child that holds one) and `user` bytes that a user other than 0
    /// leaves to user 0 (#719). A refusal is counted, by whether the room of user 0 alone made
    /// it.
    fn pool_room(&mut self, holder: bool, user: u64, quota: u64) -> bool {
        let free = free_quota();
        let records = &self.records;
        let admits = |user| {
            loaders::pool_admits(
                free,
                &self.grants,
                |g| records.places_held(g),
                holder,
                user,
                quota,
            )
        };
        if admits(user) {
            return true;
        }
        let reason = if admits(0) {
            proto_process::REFUSED_USER_POOL
        } else {
            proto_process::REFUSED_POOL
        };
        self.refused[reason] += 1;
        false
    }

    /// The child of SpawnStart or ForkStart of the record in `index`: its
    /// record (LOADING, as Create makes it), its process with the parent's
    /// quota, room for handles and ceiling, the loader's session in its
    /// entry 0, its page as `birth` says before the record is a target of
    /// a walk, the loader mapped and its thread started at the caller's
    /// level; the reply waits for Boot. AGAIN while a load of the record
    /// waits, past CHILDREN_MAX children or the 16 places of loaders, and
    /// past the share of a user other than 0 (#719: USER_PROCESSES records,
    /// LOADERS_OF_USER places of loaders, none of the last LOADER_RESERVE); PERMISSION for a group
    /// setpgid would refuse; NOT_FOUND without a loader or a session of the
    /// loaders; NO_MEMORY past the pool, which such a user finds smaller by
    /// USER_RESERVE_QUOTAS quotas. One walk of the records and the copy of
    /// the loader's data, a page.
    fn start_child(&mut self, index: usize, birth: Birth, r: &mut Request<'_>) -> Answer {
        // A RAM file service that started again closed the session of
        // the loaders: the service asks init for the new one (init answers
        // once the service registered).
        if self.loader.is_some()
            && self
                .files
                .as_ref()
                .is_none_or(|f| sys::channel_info(f).is_ok_and(|i| i.closed))
        {
            self.files = rt::service::connect(&make::init(), "ramfs").ok();
        }
        if self.loader.is_none() || self.files.is_none() {
            return refuse(proto_process::NOT_FOUND);
        }
        if !self.records.may_spawn(index) {
            self.refused[proto_process::REFUSED_CHILDREN] += 1;
            return refuse(proto_process::AGAIN);
        }
        // The share of one user (#719), by the real user ID: a set-user-ID program counts
        // for its caller.
        if !self.records.user_room(index) {
            self.refused[proto_process::REFUSED_USER] += 1;
            return refuse(proto_process::AGAIN);
        }
        if !self.loaders.room_for(index) {
            self.refused[proto_process::REFUSED_LOADERS] += 1;
            return refuse(proto_process::AGAIN_PLACE);
        }
        let uid = self.records.get(index).expect("the caller").credentials.uid;
        if !self.user_loader_room(uid) {
            self.refused[proto_process::REFUSED_USER_LOADERS] += 1;
            return refuse(proto_process::AGAIN_PLACE);
        }
        let Some(label) = self.records.next_label() else {
            self.refused[proto_process::REFUSED_LABEL] += 1;
            return refuse(proto_process::AGAIN);
        };
        if !self.generations.room(usize::from(label.index), 4) {
            self.refused[proto_process::REFUSED_GENERATIONS] += 1;
            self.records.retire_next(label);
            return refuse(proto_process::AGAIN);
        }
        let Some(join) = self
            .records
            .joining(index, birth.flags, birth.pgroup, label.pid())
        else {
            return refuse(proto_process::PERMISSION);
        };
        let parent = self.records.get(index).expect("the caller");
        let inherited_ctty = if matches!(join, records::Join::NewSession) {
            None
        } else {
            parent.ctty.filter(|&(terminal, generation)| {
                self.terminals
                    .link(terminal as usize)
                    .is_some_and(|link| link.sid == parent.sid && link.generation == generation)
            })
        };
        // A child of a spawn with a scheduling below its parent's top has its
        // level and one above it as its limit: all of its work, the load
        // and the teardown among it, stays below the parent's own. A fork
        // and a spawn with no such scheduling keep the parent's limit. The
        // ceiling follows from the limit and the child's user.
        let limit = if birth.lowered {
            parent.limit.min(birth.level.saturating_add(1))
        } else {
            parent.limit
        };
        let ceiling = records::ceiling_for(birth.credentials, limit, 0);
        // What the line of descent may have; the child's own is cut at its ceiling.
        let free = inherited_free(parent.free, limit);
        let create = Create {
            quota: parent.quota,
            handle_limit: parent.handle_limit,
            ceiling,
            priority: birth.level.clamp(1, ceiling),
            root: false,
            cpus: parent.cpus,
            ticket: 0,
            name: [0; proto_process::NAME_LEN],
            // The level of the parent for its threads with no budget; a
            // child with a lower ceiling has that at most (the kernel refuses
            // more).
            free: inherited_free(free, ceiling),
        };
        // A child of fork shares the code and the read-only data of its
        // parent and pays for none of them: its process needs the quota of
        // the record less those pages (the record keeps the whole quota for
        // the children and the execs it makes; spec 2, 3.12.2).
        let fork = matches!(birth.page, PageStart::Fork { .. });
        // The child of fork of a process a grant of quota marks (K5) is one
        // generation deeper and holds a place when the grant allows it.
        let mark = if fork {
            loaders::fork_mark(parent.mark, &self.grants, |g| self.records.places_held(g))
        } else {
            None
        };
        let holder = mark.filter(|m| m.holds);
        let process_quota = if let Some(m) = holder {
            u64::from(self.grants.lines()[usize::from(m.grant)].pages) * 4096
        } else if fork {
            // A record no Create or exec set the quota of its process for
            // has the whole; a process that holds a place of a grant has
            // the quota of its record for a child that finds no place.
            let own = if parent.mark.is_some_and(|m| m.holds) || parent.process_quota == 0 {
                parent.quota
            } else {
                parent.process_quota
            };
            loaders::fork_quota(own, parent.image_pages)
        } else {
            create.quota
        };
        // The child's quota comes from the service's: the pool, past which
        // the service keeps a reserve for its own records and loaders.
        // The pages of the free places of the grants are set apart: a child
        // that holds a place takes them, another child does not.
        let user = loaders::user_reserve(uid, create.quota);
        if !self.pool_room(holder.is_some(), user, process_quota) {
            return kernel(abi::Error::NoMemory);
        }
        let place = records::exit_place(label, &create, self.level);
        // TRANSFER: the session moves into the process's entry 0.
        let rights = Rights::SEND | Rights::TRANSFER;
        let made = sys::handle_label(&self.channel, rights, label.loader(), self.level).and_then(
            |session| {
                let exit =
                    sys::handle_label(&self.channel, Rights::NOTIFY, place.label, place.slot)?;
                sys::process_create_with(
                    process_quota,
                    create.handle_limit,
                    create.ceiling,
                    Some((&exit, place.notice)),
                    Some(session),
                    sys::Shares::CREATOR,
                    create.cpus,
                    create.free,
                )
                .map_err(|(e, _)| e)
            },
        );
        let process = match made {
            Ok(process) => process,
            Err(e) => {
                self.refused[proto_process::REFUSED_CREATE] += 1;
                return kernel(e);
            }
        };
        // Deliberate breakage (`cargo xtask posix-procs kept-break`): one handle of each
        // child's process is never closed, so its shell stays after the child ends and the
        // next crowd of children takes new pages.
        #[cfg(feature = "break-child-kept")]
        if let Ok(kept) = sys::handle_duplicate(&process, Rights::DUPLICATE) {
            core::mem::forget(kept);
        }
        // From here on the record is in the table, and only the end of its
        // process takes it out.
        let child = self.records.insert(
            label,
            process,
            Some(index),
            birth.credentials,
            create.ceiling,
            join,
        );
        if !cfg!(feature = "break-record-keeps-queue") {
            self.queued.clear(child);
        }
        self.rejoin.born(child);
        if let Some(record) = self.records.get_mut(child) {
            #[cfg(feature = "trace")]
            {
                record.serial = sys::process_serial(&record.process).unwrap_or(0);
            }
            record.free = free;
            record.limit = limit;
            record.quota = create.quota;
            record.level = create.priority;
            record.process_quota = process_quota;
            if let Some(m) = holder {
                // The limits of data and of the address space that still
                // show the quota of the record show the place.
                let pages = self.grants.lines()[usize::from(m.grant)].pages;
                record
                    .limits
                    .raise_memory(create.quota, u64::from(pages) * 4096);
            }
            record.handle_limit = create.handle_limit;
            record.ctty = inherited_ctty;
            // A child of a file shows its program's name; a child of fork
            // keeps its parent's.
            if birth.name[0] != 0 {
                record.name = birth.name;
            }
        }
        // The child of fork carries the mark, and its place is counted.
        self.records.set_mark(child, mark);
        self.generations.raise(child);
        self.publish_groups(child);
        // The reply waits for Boot; the page, the loader's code, its data
        // and its thread follow in portions of the loop, one each, at the
        // level of the one who asked (`next_portion`).
        let Some(pending) = r.defer() else {
            let record = self.records.get(child).expect("a new record");
            jobs::end_process(&record.process, 0);
            return Answer::Status(Status::BadSize);
        };
        let held = Held {
            thread: None,
            ready: None,
            start: Some(pending),
            incoming: None,
            fork: matches!(birth.page, PageStart::Fork { .. }),
            making: Some(Making {
                work: Work::Page,
                birth: Some(birth),
                level: create.priority,
            }),
            portion: None,
        };
        let Some(slot) = self.loaders.take(child, index, proto_process::IMAGE, held) else {
            let record = self.records.get(child).expect("a new record");
            jobs::end_process(&record.process, 0);
            return Answer::Deferred;
        };
        self.loaders.get_mut(slot).expect("a new place").stage = Stage::Making;
        self.next_portion(slot);
        Answer::Deferred
    }

    /// Tells the loop to make the next portion of the load in place `slot`
    /// (a notice of its own place at the level of the one who asked, which
    /// stands among the requests by level), or ends the load when the
    /// notice cannot be made.
    fn next_portion(&mut self, slot: usize) {
        let ticket = self.loaders.ticket(slot);
        let Some(place) = self.loaders.get_mut(slot) else {
            return;
        };
        let child = place.record;
        let level = place.held.making.as_ref().map_or(1, |m| m.level);
        if place.held.portion.is_none() {
            place.held.portion = sys::handle_label(
                &self.channel,
                Rights::NOTIFY,
                PORTION | ticket,
                loaders::portion_level(level, self.level),
            )
            .ok();
        }
        let told = place
            .held
            .portion
            .as_ref()
            .is_some_and(|h| sys::notify(h, 1).is_ok());
        if !told {
            self.abort_load(child, Status::Kernel(abi::Error::NoMemory));
        }
    }

    /// The portion the notice of `ticket` asks for: one piece of putting
    /// the loader into the process of the place (`Work`), then the notice of
    /// the next, or at the last the start of the loader's thread, after
    /// which the loader says Boot. A notice of a place that went, or of an
    /// earlier load in it, finds another ticket and does nothing; a piece
    /// that fails ends the load, with the status of the call for the parent
    /// that waits.
    fn portion(&mut self, ticket: u64) {
        let Some(slot) = self.loaders.portion_slot(ticket) else {
            return;
        };
        let Some(place) = self.loaders.get_mut(slot) else {
            return;
        };
        let Some(making) = place.held.making.take() else {
            return;
        };
        let (child, parent) = (place.record, place.parent);
        rt::service::step_detail(DETAIL_PORTION + making.work.detail());
        let outcome = self.make_piece(slot, child, parent, &making);
        match outcome {
            Err(e) => {
                self.refused[proto_process::REFUSED_PIECE] += 1;
                self.abort_load(child, Status::Kernel(e))
            }
            Ok(None) => {}
            Ok(Some(work)) => {
                if let Some(place) = self.loaders.get_mut(slot) {
                    place.held.making = Some(Making { work, ..making });
                }
                self.next_portion(slot);
            }
        }
    }

    /// The CPU for the main thread of the image of the record `child`, made
    /// for the record `parent`
    /// (spawn, fork and exec): the least busy of the CPUs its page allows
    /// (`Page::cpus`, all when 0) among those of its record (`Record::cpus`,
    /// the CPUs the kernel lets its threads run on; when the page names
    /// none of them, the record's), the next after the last placement among
    /// equals. One CPU, or a machine whose CPUs the kernel does not tell, is
    /// CPU 0. The step costs the same however many processes live: it reads
    /// the image's record and its parent's. A CPU is busy when it was awake a quarter of the last
    /// window of LOAD_WINDOW_NS (the time it slept, from object_info CPU,
    /// which one call per CPU reads at the close of a window), and each image
    /// put on it in this window and the one before counts as one more, since
    /// it may not have run enough to show in that time yet. A CPU that was
    /// full in the last three windows weighs two more (`placing`). Before that
    /// comes the count of the image's siblings on the CPU (`Records::kin`).
    fn place(&mut self, child: usize, parent: usize) -> u8 {
        let Ok(info) = sys::cpu_info(0) else {
            return 0;
        };
        let cpus = (info.cpus as usize).clamp(1, MAX_CPUS);
        // The images of the probe of the steps place on one CPU as well,
        // so that it measures the placement with the crowd it makes.
        if cpus == 1 && !cfg!(feature = "steps") {
            return 0;
        }
        let page = self.pages.page(child).map_or(0, |page| {
            page.cpus.load(core::sync::atomic::Ordering::Acquire)
        });
        let record = self.records.get(child).map_or(0, |record| record.cpus);
        let allowed = placing::allowed_cpus(page, record);
        let now = Self::timer_now();
        if self.window_at == 0 || now.saturating_sub(self.window_at) >= LOAD_WINDOW_NS {
            self.close_window(cpus, now);
        }
        // In a mask without CPU 0 the mark of the parent's own placement does
        // not count against the image made for it (placing::discounted_parent).
        let parent = placing::discounted_parent(&self.records, allowed, parent);
        let crowd = Crowd {
            load: &self.window_load,
            full: &self.window_full,
            issued: [&self.window_issued[0], &self.window_issued[1]],
            parent,
            // The siblings of the image, by the parent of its record: for
            // an exec the argument `parent` is the process itself.
            kin: self.records.kin(child),
        };
        // Among equals, the first after the CPU of the last
        // placement: images made one after the other, before any of them
        // has run to show in the time, still go to different CPUs.
        let cpu = placing::choose(cpus, allowed, usize::from(self.placed_last), &crowd) as u8;
        self.placed_last = cpu;
        let issued = &mut self.window_issued[0][usize::from(cpu)];
        *issued = issued.saturating_add(1);
        let at = self.window_at;
        if let Some(record) = self.records.get_mut(child) {
            record.placed_in = at;
        }
        cpu
    }

    /// Ends the placement window at `now` (ns) and begins the next: the
    /// load of each CPU over the window that ends, from the kernel's count
    /// of its time (the first window has none).
    fn close_window(&mut self, cpus: usize, now: u64) {
        let first = self.window_at == 0;
        for c in 0..cpus {
            let Ok(info) = sys::cpu_info(c as u64) else {
                continue;
            };
            let (since, idle) = self.window_marks[c];
            let span = info.since.wrapping_sub(since);
            let slept = info.idle.wrapping_sub(idle).min(span);
            self.window_load[c] = if first || span == 0 {
                0
            } else {
                (1000 - u128::from(slept) * 1000 / u128::from(span)) as u32
            };
            self.window_full[c] = placing::full_windows(self.window_full[c], self.window_load[c]);
            self.window_marks[c] = (info.since, info.idle);
        }
        self.window_issued[1] = self.window_issued[0];
        self.window_issued[0] = [0; MAX_CPUS];
        self.window_prev_at = self.window_at;
        self.window_at = now;
    }

    /// The piece `making` names for the place in `slot`, which loads the
    /// record in `child` for the record in `parent`: the next piece, or
    /// None after the last.
    fn make_piece(
        &mut self,
        slot: usize,
        child: usize,
        parent: usize,
        making: &Making,
    ) -> Result<Option<Work>, abi::Error> {
        let cpu = if matches!(making.work, Work::Thread) {
            self.place(child, parent)
        } else {
            0
        };
        let incoming = self
            .loaders
            .get(slot)
            .and_then(|p| p.held.incoming.as_ref());
        let record = self.records.get(child).ok_or(abi::Error::BadState)?;
        let process = incoming.unwrap_or(&record.process);
        let image = self.loader.as_ref().ok_or(abi::Error::BadState)?;
        match making.work {
            Work::Page => {
                if incoming.is_some() {
                    // An exec: the page as it is.
                    self.pages.map_again(child, process)?;
                } else {
                    let identity = [record.label.pid(), record.parent, record.pgid, record.sid];
                    self.pages.give(&make::own(), child, process, identity)?;
                    if let (Some(page), Some(from), Some(birth)) = (
                        self.pages.page(child),
                        self.pages.page(parent),
                        making.birth.as_ref(),
                    ) {
                        birth.page.write(page, from);
                    }
                    self.signal_newborn(child);
                }
                Ok(Some(Work::Code(0)))
            }
            Work::Code(chunk) => image.map_code(process, chunk).map(|()| {
                Some(if chunk + 1 < image.code_chunks() {
                    Work::Code(chunk + 1)
                } else {
                    Work::Rodata
                })
            }),
            Work::Rodata => image.map_rodata(process).map(|()| Some(Work::Data)),
            Work::Data => image
                .map_data(&make::own(), process)
                .map(|()| Some(Work::Thread)),
            Work::Thread => {
                let thread = image.thread(process, making.level, cpu)?;
                let started = sys::thread_start(&thread);
                self.records.set_cpu(child, cpu);
                let place = self.loaders.get_mut(slot).ok_or(abi::Error::BadState)?;
                place.held.thread = Some(thread);
                place.stage = Stage::Booting;
                started.map(|()| None)
            }
        }
    }

    /// Whether the main thread of the record in `index` waits: in `receive`
    /// or `send`, for a reply, or parked (kernel `ThreadState`).
    fn main_thread_waits(&self, index: usize) -> bool {
        let Some(thread) = self.routers.get(index).and_then(Option::as_ref) else {
            return false;
        };
        matches!(
            sys::thread_info(thread).map(|info| info.state),
            Ok(abi::ThreadState::Receiving
                | abi::ThreadState::Sending
                | abi::ThreadState::AwaitingReply
                | abi::ThreadState::Parked
                | abi::ThreadState::Ended)
        )
    }

    /// List (`ps`): the first live record of the window of `LIST_WINDOW`
    /// records from the cursor, and the cursor after it (or after the
    /// window, with `0` for no record). The times are as the caller, the
    /// record `index`, reads them (`listing`). O(LIST_WINDOW).
    fn list(
        &mut self,
        index: usize,
        r: &mut Request<'_>,
        mut body: proto_wire::Reader<'_>,
    ) -> Answer {
        let (Ok(cursor), Ok(())) = (body.u32(), body.finish()) else {
            return Answer::Status(Status::BadSize);
        };
        let cursor = cursor as usize;
        let caller = self.records.get(index).expect("the caller").credentials;
        let scale = rt::time::scale();
        let ended = listing::ended_ticks(caller, self.retired_ticks, scale);
        if cursor >= RECORDS {
            let w = r.reply();
            return if w
                .u32(0)
                .and_then(|()| w.u32(proto_process::LIST_END))
                .and_then(|()| w.u32(0))
                .and_then(|()| pool(ended).write(w))
                .is_ok()
            {
                Answer::Reply(Outgoing::new())
            } else {
                Answer::Status(Status::BadSize)
            };
        }
        let window_end = (cursor + proto_process::LIST_WINDOW as usize).min(RECORDS);
        let mut found = None;
        for i in cursor..window_end {
            if let Some(record) = self.records.get(i)
                && !matches!(record.state, State::Loading)
            {
                found = Some(i);
                break;
            }
        }
        // The state of a process is that of its first thread (the router
        // of its signals, which is the main thread until it ends): waiting
        // for a message, for a reply or parked is asleep (state 3), ready
        // or on a CPU is running.
        let sleeping = found.is_some_and(|i| self.main_thread_waits(i));
        let next = found.map_or(window_end, |i| i + 1);
        let next = if next >= RECORDS {
            proto_process::LIST_END
        } else {
            next as u32
        };
        let w = r.reply();
        let ok = w
            .u32(0)
            .and_then(|()| w.u32(next))
            .and_then(|()| match found {
                None => w.u32(0),
                Some(i) => {
                    let record = self.records.get(i).expect("a listed record");
                    w.u32(1).and_then(|()| {
                        proto_process::Listing {
                            pid: record.label.pid(),
                            parent: record.parent,
                            pgid: record.pgid,
                            sid: record.sid,
                            uid: record.credentials.words()[0],
                            euid: record.credentials.words()[1],
                            gid: record.credentials.words()[3],
                            egid: record.credentials.words()[4],
                            state: match record.state {
                                State::Zombie(_) => 2,
                                _ if record.stopped.is_some() => 1,
                                _ if sleeping => 3,
                                _ => 0,
                            },
                            tty: record.ctty.map_or(0, |(terminal, _)| terminal + 1),
                            cpu: u32::from(record.cpu),
                            cpus: placing::allowed_cpus(
                                self.pages.page(i).map_or(0, |page| {
                                    page.cpus.load(core::sync::atomic::Ordering::Acquire)
                                }),
                                record.cpus,
                            ),
                            nice: i32::from(record.nice),
                            ticks: listing::process_ticks(
                                caller,
                                record.credentials,
                                record
                                    .carried_ticks
                                    .saturating_add(sys::process_time(&record.process).unwrap_or(0))
                                    .saturating_sub(record.base_ticks),
                                scale,
                            ),
                            memory: sys::process_memory(&record.process).map_or(0, |m| m.used),
                            threads: self.pages.page(i).map_or(0, |page| {
                                page.threads.load(core::sync::atomic::Ordering::Acquire)
                            }),
                            name: record.name,
                        }
                        .write(w)
                    })
                }
            })
            .and_then(|()| pool(ended).write(w));
        if ok.is_err() {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply(Outgoing::new())
    }

    /// SERIALS (feature `trace`, #952): the serials the kernel gave to the processes of the
    /// records, with their PIDs and names, from the record index of the body, in pages of
    /// `serials::PAGE` entries; `serials::END` ends the table. Only the superuser and the record of `traced` may ask (PERMISSION).
    #[cfg(feature = "trace")]
    fn serials(&self, index: usize, r: &mut Request<'_>) -> Answer {
        use proto_wire::serials::{self, Entry};
        // The deliberate break: the method is off, as in a service that never had it.
        if cfg!(feature = "break-serials-off") {
            return Answer::Status(Status::UnknownMethod);
        }
        let allowed = self.records.get(index).is_some_and(|caller| {
            records::may_ask_serials(
                &caller.credentials,
                caller.label.pid(),
                caller.root.pid,
                &caller.name,
            )
        });
        if !allowed {
            return refuse(proto_process::PERMISSION);
        }
        let Ok(first) = serials::read_request(r.body()) else {
            return Answer::Status(Status::BadSize);
        };
        let mut entries = [Entry::new(0, 0, b""); serials::PAGE];
        let (mut at, mut count) = (first as usize, 0);
        while at < RECORDS && count < serials::PAGE {
            if let Some(record) = self.records.get(at)
                && record.serial != 0
            {
                let name = record.name;
                let len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
                entries[count] = Entry::new(record.serial, record.label.pid(), &name[..len]);
                count += 1;
            }
            at += 1;
        }
        let next = if at >= RECORDS {
            serials::END
        } else {
            at as u32
        };
        match serials::write_reply(r.reply(), next, &entries[..count], true) {
            Ok(()) => Answer::Reply(Outgoing::new()),
            Err(status) => Answer::Status(status),
        }
    }

    /// ExecStart of the record in `index` (5c, spec 2, 3.2 step 2): a new
    /// process for the record, image one past its own, with the record's
    /// quota, room for handles and ceiling, its page as it is, the loader
    /// mapped and started at the caller's level; the reply waits for Boot.
    /// AGAIN while an exec or two loads of the record are on, or past
    /// IMAGE_MAX; INVALID for flags or a group.
    fn exec_start(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        let Ok(start) = SpawnStart::read(r.body()) else {
            return Answer::Status(Status::BadSize);
        };
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        if start.flags != 0 || start.pgroup != 0 {
            return refuse(proto_process::INVALID);
        }
        if self.loader.is_none() || self.files.is_none() {
            return refuse(proto_process::NOT_FOUND);
        }
        let record = self.records.get(index).expect("the caller");
        if self.loaders.of(index).is_some()
            || record.tried >= proto_process::IMAGE_MAX
            || !self.generations.live_room(index, 3)
        {
            return refuse(proto_process::AGAIN);
        }
        if !self.loaders.room_for(index) {
            return refuse(proto_process::AGAIN_PLACE);
        }
        let (uid, quota) = (record.credentials.uid, record.quota);
        if !self.user_loader_room(uid) {
            self.refused[proto_process::REFUSED_USER_LOADERS] += 1;
            return refuse(proto_process::AGAIN_PLACE);
        }
        // The pages of the free places of the grants are set apart for
        // exec as they are for fork and posix_spawn, and so is the room
        // for user 0 (#719).
        if !self.pool_room(false, loaders::user_reserve(uid, quota), quota) {
            return kernel(abi::Error::NoMemory);
        }
        let record = self.records.get(index).expect("the caller");
        let (label, image) = (record.label, record.tried + 1);
        // The user of the new image before the file is read: a set-user-ID file
        // runs at the caller's ceiling until its own next exec.
        let ceiling = records::ceiling_for(
            loaders::child_credentials(record.credentials, 0),
            record.limit,
            record.grant,
        );
        let free = inherited_free(record.free, ceiling);
        let (quota, handle_limit, cpus) = (record.quota, record.handle_limit, record.cpus);
        // The number goes to this attempt whatever comes of it.
        {
            let record = self.records.get_mut(index).expect("the caller");
            record.tried = image;
            record.next_name = start.name;
            record.next_ceiling = ceiling;
        }
        let priority = start.level.clamp(1, ceiling);
        let rights = Rights::SEND | Rights::TRANSFER;
        let made = sys::handle_label(&self.channel, rights, label.loader_at(image), self.level)
            .and_then(|session| {
                let exit = sys::handle_label(
                    &self.channel,
                    Rights::NOTIFY,
                    label.exit_at(image),
                    ceiling,
                )?;
                sys::process_create_with(
                    quota,
                    handle_limit,
                    ceiling,
                    Some((&exit, ceiling)),
                    Some(session),
                    sys::Shares::CREATOR,
                    cpus,
                    free,
                )
                .map_err(|(e, _)| e)
            });
        let process = match made {
            Ok(process) => process,
            Err(e) => return kernel(e),
        };
        // The new image's main thread starts with the caller's mask.
        if let Some(page) = self.pages.page(index) {
            page.start_mask
                .store(start.mask, core::sync::atomic::Ordering::Release);
            page.start_sched
                .store(start.sched, core::sync::atomic::Ordering::Release);
        }
        let Some(pending) = r.defer() else {
            jobs::end_process(&process, 0);
            return Answer::Status(Status::BadSize);
        };
        let held = Held {
            thread: None,
            ready: None,
            start: Some(pending),
            incoming: Some(process),
            fork: false,
            making: Some(Making {
                work: Work::Page,
                birth: None,
                level: priority,
            }),
            portion: None,
        };
        let Some(slot) = self.loaders.take(index, index, image, held) else {
            return Answer::Deferred;
        };
        self.loaders.get_mut(slot).expect("a new place").stage = Stage::Making;
        self.next_portion(slot);
        Answer::Deferred
    }

    /// ExecCommit of the record in `index` (step 5): the record moves to
    /// the new process in one step of the loop: its image number is the
    /// new one (its old session, exit place and identity name nothing
    /// from here on), the set-ID its loader's place kept applies (the
    /// saved IDs follow the effective ones), the generation of its
    /// credentials grows before the reply, its caught signals are the
    /// default on the page, the new main thread routes its
    /// signals, the loads of children the old image started and did not
    /// commit stop (their parent's copy of C goes with it), the service
    /// kills the old process (process_kill_at, O(1) for the caller)
    /// and the loader hears that the record is ready. For a record of
    /// init's table the loader's notification and the kill wait until init
    /// took the new process for the record's end line (`replace`).
    /// BAD_STATE without an exec whose image is ready.
    fn exec_commit(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        if r.body().finish().is_err() || !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        if !self.generations.live_room(index, 2) {
            return refuse(proto_process::AGAIN);
        }
        let exec = self
            .loaders
            .of(index)
            .and_then(|slot| self.loaders.get(slot))
            .is_some_and(|p| p.parent == index && p.held.incoming.is_some());
        if !exec {
            return Answer::Status(Status::Kernel(abi::Error::BadState));
        }
        // Another thread may have given up root during the load: the new
        // process has its ceiling already, which no call lowers.
        let record = self.records.get(index).expect("the caller");
        let now = loaders::child_credentials(record.credentials, 0);
        if records::ceiling_for(now, record.limit, record.grant) < record.next_ceiling {
            return refuse(proto_process::AGAIN);
        }
        let Ok(set_id) = self.loaders.commit(index) else {
            return Answer::Status(Status::Kernel(abi::Error::BadState));
        };
        let slot = self.loaders.of(index).expect("an exec's place");
        let place_grant = self.loaders.get(slot).map_or(0, |p| p.grant);
        let record_scope_ok = self.in_scope(index, place_grant);
        let committed_ticket = self.loaders.ticket(slot);
        let place = self.loaders.get_mut(slot).expect("a place");
        let image = place.image;
        let image_pages = place.image_pages;
        let incoming = place.held.incoming.take().expect("the new process");
        self.routers[index] = place.held.thread.take();
        let ready = place.held.ready.take();
        let ticket = self.tickets[index];
        let copy = (ticket != 0)
            .then(|| sys::handle_duplicate(&incoming, Rights::DUPLICATE | Rights::TRANSFER).ok())
            .flatten();
        // The new image has the quota of the record: it holds no place of a
        // grant, and carries the mark of the file it was loaded from.
        self.records.set_mark(
            index,
            loaders::load_mark((place_grant != 0).then(|| place_grant - 1), record_scope_ok),
        );
        let record = self.records.get_mut(index).expect("the caller");
        let old = core::mem::replace(&mut record.process, incoming);
        #[cfg(feature = "trace")]
        {
            record.serial = sys::process_serial(&record.process).unwrap_or(0);
        }
        // The time of the images before this one goes on counting.
        let (ran, kernel) = sys::process_times(&old).unwrap_or((0, 0));
        record.carried_ticks = record
            .carried_ticks
            .saturating_add(ran)
            .saturating_sub(record.base_ticks);
        record.carried_kernel = record
            .carried_kernel
            .saturating_add(kernel)
            .saturating_sub(record.base_kernel);
        record.base_ticks = 0;
        record.base_kernel = 0;
        record.ceiling = record.next_ceiling;
        record.level = record.level.min(record.ceiling);
        let level = record.level;
        let replaced = record.label.raw_at(record.image);
        record.image = image;
        record.image_pages = image_pages;
        record.process_quota = record.quota;
        record.committed_loader_ticket = committed_ticket;
        record.execed = true;
        if record.next_name[0] != 0 {
            record.name = record.next_name;
        }
        let mut credentials = loaders::child_credentials(record.credentials, 0);
        if let Some(ids) = set_id {
            credentials = loaders::set_ids(credentials, ids);
        }
        record.credentials = credentials;
        // The scheduling in the page is the word of the caller, which chose it
        // without the rights of the file's user.
        if set_id.is_some_and(|(uid, _)| uid != proto_process::NO_ID)
            && let Some(page) = self.pages.page(index)
        {
            page.start_sched.store(
                proto_process::start_word_set_id(record.limit),
                core::sync::atomic::Ordering::Release,
            );
        }
        self.timers.classify(index as u8, credentials.uid);
        self.generations.raise(index);
        // The timers of timer_create go with the old image; the alarm goes on.
        // So do its mappings: it uses no shared memory any more.
        self.shares.drop_user(index);
        // The entries of the image it replaced it uses no more; those of
        // the new image it joined are its own now.
        self.images.commit(index);
        self.reap_images(index, replaced, false);
        self.wake_sharers();
        self.timers.clear(index as u8, false);
        if let Some(page) = self.pages.page(index) {
            page.caught.store(0, core::sync::atomic::Ordering::Release);
        }
        // A stop that came before the commit takes effect at Take.
        // The loads the old image started: nobody gives their loaders a
        // block once it is gone.
        let mut children = [0u16; loaders::LOADERS];
        let mut count = 0;
        for child in self.loaders.uncommitted_of(index) {
            children[count] = child as u16;
            count += 1;
        }
        for &child in &children[..count] {
            self.abort_load(usize::from(child), Status::Kernel(abi::Error::PeerClosed));
        }
        if let Some(process) = copy
            && let Some(pending) = r.defer()
        {
            self.replacing[index] = Some(Replacing {
                pending,
                ready,
                process: Some(process),
                old: Some(old),
                ticket,
            });
            self.replace_queue.push(index);
            self.dispatch_replace();
            return Answer::Deferred;
        }
        jobs::end_process(&old, level);
        if let Some(ready) = ready.as_ref() {
            let _ = sys::notify(ready, 1);
        }
        Answer::Status(Status::Ok)
    }

    /// Replace (label 0): the thread that tells init of an exec names the
    /// record whose exec init heard of (`finish_replace`), then waits for
    /// the next ExecCommit of a record of init's table; AGAIN for a second
    /// Replace that waits.
    fn replace(&mut self, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let Ok(done) = body.u64() else {
            return Answer::Status(Status::BadSize);
        };
        if body.finish().is_err() || !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        if let Some(index) = self.records.find(done) {
            self.finish_replace(index);
        }
        if self.replacer.is_some() {
            return refuse(proto_process::AGAIN);
        }
        self.replacer = r.defer();
        self.dispatch_replace();
        Answer::Deferred
    }

    /// Gives the waiting Replace the new process of the exec at the head
    /// of the queue, if both wait: the record's label at its new image,
    /// init's ticket and the process. A thread that went leaves the exec to go on at once.
    fn dispatch_replace(&mut self) {
        while self.replacer.is_some() {
            let Some(index) = self.replace_queue.pop() else {
                return;
            };
            let (Some(replacing), Some(record)) =
                (self.replacing[index].as_mut(), self.records.get(index))
            else {
                continue;
            };
            let Some(process) = replacing.process.take() else {
                continue;
            };
            let mut w = Writer::new();
            let written = w
                .u32(0)
                .and_then(|()| w.u32(0))
                .and_then(|()| w.u64(record.label.raw_at(record.image)))
                .and_then(|()| w.u64(replacing.ticket));
            let pending = self.replacer.take().expect("a waiting Replace");
            if written.is_err() || pending.answer(w.as_bytes(), [process.erase()]).is_err() {
                self.finish_replace(index);
            }
        }
    }

    /// The exec of the record in `index` that waited for init goes on: the
    /// service kills the old process and the loader tells the new image
    /// the record is ready.
    fn finish_replace(&mut self, index: usize) {
        let Some(replacing) = self.replacing[index].take() else {
            return;
        };
        if let Some(old) = replacing.old.as_ref() {
            let level = self.records.get(index).map_or(0, |r| r.level);
            jobs::end_process(old, level);
        }
        if let Some(ready) = replacing.ready.as_ref() {
            let _ = sys::notify(ready, 1);
        }
        let _ = replacing
            .pending
            .answer(&proto_wire::reply(Status::Ok), Outgoing::new());
    }

    /// ExecAbort of the record in `index`: the new process of its exec is
    /// killed, the place and its SetId go, and the old image goes on.
    fn exec_abort(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        if r.body().finish().is_err() || !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let exec = self
            .loaders
            .of(index)
            .and_then(|slot| self.loaders.get(slot))
            .is_some_and(|p| p.parent == index && p.held.incoming.is_some());
        if exec {
            self.abort_load(index, Status::from_code(proto_process::AGAIN));
        }
        if let Some(record) = self.records.get_mut(index) {
            record.stop_at_image = false;
        }
        Answer::Status(Status::Ok)
    }

    #[cfg(feature = "image-probe")]
    fn free_observed_loader(
        &mut self,
        child: usize,
        terminal: Terminal,
    ) -> Option<loaders::Place<Held>> {
        let observation = &mut self.records.get_mut(child)?.image_probe;
        image_probe::free(&mut self.loaders, observation, child, terminal)
    }

    /// The load of the record in `child` stops: its process is killed, its
    /// loader's place and SetId go, and a SpawnStart that waits gets
    /// `status`. The record goes with the end of its process.
    fn abort_load(&mut self, child: usize, status: Status) {
        // What the load joined in the table of images, and the object it
        // made, go with it.
        // Their pages are charged to the new process of an exec, and to the
        // record's process of any other load.
        self.images.abort(child);
        self.reap_images(child, self.releaser(child), false);
        self.wake_loaders();
        #[cfg(feature = "image-probe")]
        let place = self.free_observed_loader(child, Terminal::Aborted);
        #[cfg(not(feature = "image-probe"))]
        let place = self.loaders.free(child);
        if let Some(place) = place {
            self.generations.invalidate(child);
            if let Some(start) = place.held.start {
                let _ = start.answer(&proto_wire::reply(status), Outgoing::new());
            }
            // An exec's new process goes, at the service's level of cleanup: its quota comes
            // from the same pool as a child's, and the record keeps its old one.
            if let Some(incoming) = place.held.incoming {
                // Deliberate breakages (`cargo xtask user-flood abort-breaks`,
                // stafeto#1855): the new process is left as it is, or its teardown
                // runs at the level of the process and starves under a flood.
                if cfg!(feature = "break-abort-kill-at-level") {
                    let level = self.records.get(child).map_or(1, |r| r.level);
                    let _ = sys::process_kill_at(&incoming, level);
                } else if !cfg!(feature = "break-abort-no-kill") {
                    jobs::end_process(&incoming, 0);
                }
                return;
            }
        }
        if let Some(record) = self.records.get(child)
            && record.state == State::Loading
        {
            jobs::end_process(&record.process, 0);
        }
    }

    /// TakeRoot, through the session of any record: a copy of the root of the data file service
    /// or of the layer service with `roots::TAKEN_RIGHTS` (`roots::Roots::taken`): the process sends the root SESSION and
    /// VERIFY_SESSION and cannot copy it (TRANSFER is the right every handle of a reply needs). One
    /// duplicate of a handle the service holds, so no call to the data service and no wait.
    fn take_root(&self, r: &mut Request<'_>) -> Answer {
        let Ok(LoaderRoot { root }) = LoaderRoot::read(r.body()) else {
            return Answer::Status(Status::BadSize);
        };
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let root = match self.loader_roots.taken(root) {
            Ok(root) => root,
            Err(code) => return refuse(code),
        };
        let copy = match sys::handle_duplicate(root, TAKEN_RIGHTS) {
            Ok(copy) => copy,
            Err(e) => return kernel(e),
        };
        if r.reply().u32(0).is_err() {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply([copy.erase()].into())
    }

    /// The reply of a loader's request for a root: a copy of `root` that
    /// sends and transfers, UNREGISTERED when its service sent none.
    fn loader_root_reply(&self, root: Option<&Handle<Channel>>, r: &mut Request<'_>) -> Answer {
        let Some(root) = root else {
            return refuse(proto_process::UNREGISTERED);
        };
        let copy = match sys::handle_duplicate(root, Rights::SEND | Rights::TRANSFER) {
            Ok(copy) => copy,
            Err(e) => return kernel(e),
        };
        if r.reply().u32(0).is_err() {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply([copy.erase()].into())
    }

    /// A request through the session of the loader of the record in
    /// `child`: startup, readiness, final transfer and the trusted loader roots.
    fn loader_request(&mut self, child: usize, r: &mut Request<'_>) -> Answer {
        let Some(slot) = self.loaders.of(child) else {
            return Answer::Status(Status::Kernel(abi::Error::BadState));
        };
        if r.method() == Method::Image as u16 {
            return self.image(child, slot, r);
        }
        if r.method() == Method::Ready as u16 {
            return self.ready(child, r);
        }
        if r.method() == Method::LoaderRoot as u16 {
            let Ok(LoaderRoot { root }) = LoaderRoot::read(r.body()) else {
                return Answer::Status(Status::BadSize);
            };
            if self.loaders.get(slot).map(|p| p.stage) != Some(Stage::Loading)
                || !r.handles.is_empty()
            {
                return refuse(proto_process::PERMISSION);
            }
            return self.loader_root_reply(self.loader_roots.get(root), r);
        }
        if r.body().finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        match r.method() {
            m if m == Method::LoaderClock as u16 => {
                if self.loaders.get(slot).map(|p| p.stage) != Some(Stage::Loading)
                    || !r.handles.is_empty()
                {
                    return refuse(proto_process::PERMISSION);
                }
                self.loader_root_reply(self.clock.as_ref(), r)
            }
            m if m == Method::Boot as u16 => self.boot(child, slot, r),
            m if m == Method::Take as u16 => self.take(child, slot, r),
            _ => refuse(proto_process::PERMISSION),
        }
    }

    /// Boot of the loader in place `slot`, which loads the record in
    /// `child`: two handles, the copies of its start channel C for the
    /// parent (SEND) and for the service (NOTIFY). The reply: the process
    /// and the loader's thread, the session of the loaders and the
    /// loader's identity; the parent's SpawnStart gets the PID and its
    /// copy of C.
    fn boot(&mut self, child: usize, slot: usize, r: &mut Request<'_>) -> Answer {
        if self.loaders.get(slot).map(|p| p.stage) != Some(Stage::Booting) {
            return Answer::Status(Status::Kernel(abi::Error::BadState));
        }
        let sends = matches!(r.handles.info(0), Some((ObjectKind::Channel, rights)) if rights.contains(Rights::SEND));
        let notifies = matches!(r.handles.info(1), Some((ObjectKind::Channel, rights)) if rights.contains(Rights::NOTIFY));
        if r.handles.len() != 2 || !sends || !notifies {
            return Answer::Status(Status::BadSize);
        }
        let (Ok(parents), Ok(ready)) = (r.handles.take::<Channel>(0), r.handles.take::<Channel>(1))
        else {
            return Answer::Status(Status::BadSize);
        };
        let record = self.records.get(child).expect("a loading record");
        let (label, pid) = (record.label, record.label.pid());
        let place = self.loaders.get(slot).expect("a place");
        let image = place.image;
        // The process the loader loads: an exec's new one, or the child's.
        let target = place.held.incoming.as_ref().unwrap_or(&record.process);
        let owner = Rights::MANAGE | Rights::DUPLICATE | Rights::TRANSFER;
        let made = (|| {
            let process = sys::handle_duplicate(target, owner)?;
            let thread = place.held.thread.as_ref().ok_or(abi::Error::BadState)?;
            let thread = sys::handle_duplicate(thread, owner)?;
            let files = self.files.as_ref().ok_or(abi::Error::BadState)?;
            let files = sys::handle_duplicate(files, Rights::SEND | Rights::TRANSFER)?;
            let identity = sys::handle_label(
                &self.identities,
                Rights::NOTIFY | Rights::DUPLICATE | Rights::TRANSFER,
                label.loader_at(image),
                self.level,
            )?;
            Ok::<_, abi::Error>([
                process.erase(),
                thread.erase(),
                files.erase(),
                identity.erase(),
            ])
        })();
        let handles = match made {
            Ok(handles) => handles,
            Err(e) => {
                self.abort_load(child, Status::Kernel(e));
                return kernel(e);
            }
        };
        let place = self.loaders.get_mut(slot).expect("a place");
        place.stage = Stage::Loading;
        place.held.ready = Some(ready);
        let start = place
            .held
            .start
            .take()
            .expect("the SpawnStart of a booting loader");
        let mut w = Writer::new();
        let answered = w.u32(0).and_then(|()| w.u32(pid)).is_ok()
            && start.answer(w.as_bytes(), [parents.erase()]).is_ok();
        if !answered {
            // The parent went, or its thread: nobody gives the loader its
            // block, and the child goes.
            self.abort_load(child, Status::Kernel(abi::Error::PeerClosed));
            return Answer::Status(Status::Kernel(abi::Error::PeerClosed));
        }
        let (data_at, data_len) = self.loader.as_ref().map_or((0, 0), loader::Image::data);
        let w = r.reply();
        if w.u32(0)
            .and_then(|()| w.u64(data_at))
            .and_then(|()| w.u64(data_len))
            .is_err()
        {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply(handles.into())
    }

    /// Ready of the loader of the record in `child`, with the pages of the
    /// code and the read-only data it mapped (u32): its image is loaded, and
    /// the parent may commit the place from now on.
    fn ready(&mut self, child: usize, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let (Ok(pages), Ok(())) = (body.u32(), body.finish()) else {
            return Answer::Status(Status::BadSize);
        };
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        if !self.generations.live_room(child, 3) {
            return refuse(proto_process::AGAIN);
        }
        match self.loaders.loaded(child) {
            Ok(()) => {
                if let Some(place) = self.loaders.of(child).and_then(|s| self.loaders.get_mut(s)) {
                    place.image_pages = pages;
                }
                self.generations.invalidate(child);
                Answer::Status(Status::Ok)
            }
            Err(loaders::Refused) => Answer::Status(Status::Kernel(abi::Error::BadState)),
        }
    }

    /// Take of the loader in place `slot`, once the record in `child` is
    /// ready: its credentials, the program's session and identity session,
    /// and a console; the place goes.
    fn take(&mut self, child: usize, slot: usize, r: &mut Request<'_>) -> Answer {
        if self.loaders.get(slot).map(|p| p.stage) != Some(Stage::Ready) {
            return Answer::Status(Status::Kernel(abi::Error::BadState));
        }
        if !self.generations.live_room(child, 1) {
            return refuse(proto_process::AGAIN);
        }
        let record = self.records.get(child).expect("a ready record");
        let (label, credentials, image) = (record.label, record.credentials, record.image);
        // Whether the start maps the room of a core dump.
        let cores = u32::from(record.limits.values[proto_process::CORE].soft > 0);
        let work = record.label.raw_at(record.image);
        let made = (|| {
            let session = sys::handle_label(
                &self.channel,
                Rights::SEND | Rights::TRANSFER,
                work,
                self.level,
            )?;
            let identity = sys::handle_label(
                &self.identities,
                Rights::NOTIFY | Rights::TRANSFER | Rights::DUPLICATE,
                label.identity_at(image),
                self.level,
            )?;
            let mut handles = Outgoing::new();
            let _ = handles.push(session.erase());
            let _ = handles.push(identity.erase());
            if let Some(console) = self.console.as_ref() {
                let copy = sys::handle_duplicate(console, Rights::DEBUG | Rights::TRANSFER)?;
                let _ = handles.push(copy.erase());
            }
            Ok::<_, abi::Error>(handles)
        })();
        let handles = match made {
            Ok(handles) => handles,
            Err(e) => return kernel(e),
        };
        let w = r.reply();
        if w.u32(0).is_err()
            || credentials.words().iter().any(|&id| w.u32(id).is_err())
            || w.u32(cores).is_err()
        {
            return Answer::Status(Status::BadSize);
        }
        #[cfg(feature = "image-probe")]
        self.free_observed_loader(child, Terminal::Taken);
        #[cfg(not(feature = "image-probe"))]
        self.loaders.free(child);
        self.generations.invalidate(child);
        #[cfg(feature = "debug")]
        let reported = self.records.get(child).is_some_and(|r| r.deferred_stop);
        self.apply_deferred_stop(child);
        #[cfg(feature = "debug")]
        match posix_process_service::debug::at_image(&mut self.records, child, reported) {
            posix_process_service::debug::AtImage::Stop => {
                self.stop_process(child, proto_process::SIGSTOP)
            }
            posix_process_service::debug::AtImage::Report(signal) => {
                self.child_report(child, Some(signal))
            }
            posix_process_service::debug::AtImage::Nothing => {}
        }
        Answer::Reply(handles)
    }

    /// The LOADING child of the record in `parent` whose PID the body
    /// names, a child of ForkStart for `fork` and of SpawnStart otherwise.
    fn loading_child(&self, parent: usize, r: &Request<'_>, fork: bool) -> Option<usize> {
        let mut body = r.body();
        let pid = body.u32().ok()?;
        body.finish().ok()?;
        self.records.find_pid(pid).filter(|&c| {
            self.records
                .get(c)
                .is_some_and(|c| c.state == State::Loading && c.parent_index == Some(parent as u16))
                && self
                    .loaders
                    .of(c)
                    .and_then(|slot| self.loaders.get(slot))
                    .is_some_and(|p| p.held.fork == fork)
        })
    }

    /// SpawnCommit of the record in `index`: its LOADING child lives, with
    /// the IDs SetId kept for its loader's place, and the loader hears that
    /// the record is ready. BAD_STATE until the loader said its image is
    /// ready (Ready): a parent that commits before, or after a failed
    /// load, gets no child that waits for a block.
    /// ForkCommit (`fork`) takes a child of ForkStart alone, SpawnCommit
    /// one of SpawnStart.
    fn spawn_commit(&mut self, index: usize, r: &mut Request<'_>, fork: bool) -> Answer {
        let Some(child) = self.loading_child(index, r, fork) else {
            return refuse(proto_process::NO_PROCESS);
        };
        if !self.generations.live_room(child, 2) {
            return refuse(proto_process::AGAIN);
        }
        let Ok(set_id) = self.loaders.commit(child) else {
            return Answer::Status(Status::Kernel(abi::Error::BadState));
        };
        let committed_slot = self.loaders.of(child).expect("a committed place");
        let committed_ticket = self.loaders.ticket(committed_slot);
        let place_grant = self.loaders.get(committed_slot).map_or(0, |p| p.grant);
        let scope_ok = self.in_scope(child, place_grant);
        let image_pages = self
            .loaders
            .get(committed_slot)
            .map_or(0, |place| place.image_pages);
        if !fork {
            self.images.commit(child);
            self.reap_images(child, self.releaser(child), false);
            self.wake_loaders();
        }
        if !fork {
            // The file the loader opened may be a grant's: the mark of its
            // process (a child of fork got its mark at ForkStart).
            self.records.set_mark(
                child,
                loaders::load_mark((place_grant != 0).then(|| place_grant - 1), scope_ok),
            );
        }
        let record = self.records.get_mut(child).expect("a loading record");
        if !fork {
            record.image_pages = image_pages;
        }
        record.state = State::Alive;
        self.lifetimes.publish(record.label.pid());
        record.committed_loader_ticket = committed_ticket;
        // A child of posix_spawn runs its own program from the start; one
        // of fork runs its parent's copy until it execs.
        record.execed = !fork;
        if let Some(ids) = set_id {
            record.credentials = loaders::set_ids(record.credentials, ids);
            self.timers.classify(index as u8, record.credentials.uid);
        }
        // As for exec: the caller's scheduling word goes with its rights.
        if set_id.is_some_and(|(uid, _)| uid != proto_process::NO_ID)
            && let Some(page) = self.pages.page(child)
        {
            page.start_sched.store(
                proto_process::start_word_set_id(record.limit),
                core::sync::atomic::Ordering::Release,
            );
        }
        // The services that remember credentials see the new ones before
        // the child runs a request.
        self.generations.raise(child);
        // A child of fork maps what its parent maps: it is a user of the
        // anonymous shared objects its parent is one of. The service does it
        // here; what the child says of itself would count for nothing.
        if fork {
            self.shares.fork_anon(index, child);
        }
        let slot = self.loaders.of(child).expect("a committed place");
        let place = self.loaders.get_mut(slot).expect("a place");
        self.routers[child] = place.held.thread.take();
        if let Some(ready) = place.held.ready.as_ref() {
            // A loader that went hears nothing; its end follows.
            let _ = sys::notify(ready, 1);
        }
        Answer::Status(Status::Ok)
    }

    /// SpawnAbort of the record in `index`: its LOADING child is killed,
    /// and the SetId of its loader's place goes with the place at once.
    /// ForkAbort (`fork`) takes a child of ForkStart alone, SpawnAbort one
    /// of SpawnStart.
    fn spawn_abort(&mut self, index: usize, r: &mut Request<'_>, fork: bool) -> Answer {
        let Some(child) = self.loading_child(index, r, fork) else {
            return refuse(proto_process::NO_PROCESS);
        };
        self.abort_load(child, Status::from_code(proto_process::AGAIN));
        Answer::Status(Status::Ok)
    }

    /// ShareGrant through a notary session with SET_ID (a file service): the
    /// process `pid` has the file of `key` open, for writing or not.
    fn share_grant(&mut self, r: &mut Request<'_>) -> Answer {
        if !proto_process::may_set_id(r.label()) || !r.handles.is_empty() {
            return refuse(proto_process::PERMISSION);
        }
        let mut body = r.body();
        let (Ok(pid), Ok(key), Ok(write), Ok(image), Ok(())) = (
            body.u32(),
            body.u64(),
            body.u32(),
            body.u32(),
            body.finish(),
        ) else {
            return Answer::Status(Status::BadSize);
        };
        let Some(record) = self.records.find_pid(pid) else {
            return refuse(proto_process::NO_PROCESS);
        };
        // The grant of an image that exec replaced while the request was on
        // its way is not the new image's.
        if self.records.get(record).map(|r| r.image) != Some(image) {
            return refuse(proto_process::PERMISSION);
        }
        if self.shares.grant(record, key, write != 0) {
            Answer::Status(Status::Ok)
        } else {
            refuse(proto_process::AGAIN)
        }
    }

    /// SetId through a notary session with SET_ID: kept for the loader's
    /// place the ticket names, while it loads the record and image the
    /// body names (loaders.rs); PERMISSION otherwise.
    fn set_id(&mut self, r: &mut Request<'_>) -> Answer {
        if !proto_process::may_set_id(r.label()) || !r.handles.is_empty() {
            return refuse(proto_process::PERMISSION);
        }
        let Ok(set) = SetId::read(r.body()) else {
            return Answer::Status(Status::BadSize);
        };
        let Some(child) = self.records.find_pid(set.pid) else {
            return refuse(proto_process::PERMISSION);
        };
        #[cfg(feature = "image-probe")]
        {
            let observation = &mut self
                .records
                .get_mut(child)
                .expect("a live record")
                .image_probe;
            match image_probe::set_id(
                &mut self.loaders,
                observation,
                set.ticket,
                child,
                set.image,
                (set.uid, set.gid),
            ) {
                Ok(true) => {
                    let w = r.reply();
                    if w.u32(0).and_then(|()| w.u32(1)).is_err() {
                        return Answer::Status(Status::BadSize);
                    }
                    Answer::Reply(Outgoing::new())
                }
                Ok(false) => Answer::Status(Status::Ok),
                Err(loaders::Refused) => refuse(proto_process::PERMISSION),
            }
        }
        #[cfg(not(feature = "image-probe"))]
        match self
            .loaders
            .set_id(set.ticket, child, set.image, (set.uid, set.gid))
        {
            Ok(()) => Answer::Status(Status::Ok),
            Err(loaders::Refused) => refuse(proto_process::PERMISSION),
        }
    }
}
impl Processes {
    /// A copy of the session of a child of `index`, for a row that keeps it past the child's end
    /// (sched-recipe signal, held-zombie).
    #[cfg(feature = "return-probe")]
    fn child_session(&mut self, index: usize, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let (Ok(pid), Ok(())) = (body.u32(), body.finish()) else {
            return Answer::Status(Status::BadSize);
        };
        let child = self.records.find_pid(pid).filter(|&child| {
            self.records
                .get(child)
                .is_some_and(|record| record.parent_index == Some(index as u16))
        });
        let Some(label) = child.and_then(|child| self.records.session_label(child)) else {
            return refuse(proto_process::PERMISSION);
        };
        let rights = Rights::SEND | Rights::TRANSFER;
        let Ok(copy) = sys::handle_label(&self.channel, rights, label, self.level) else {
            return Answer::Status(Status::Kernel(abi::Error::NoMemory));
        };
        let _ = r.reply().u32(0);
        let mut out = Outgoing::new();
        let _ = out.push(copy.erase());
        Answer::Reply(out)
    }

    /// Method::Budget: in 0.5.0 every operation is refused, so that no
    /// program binds, unbinds or reports on a budget of its own
    /// (`posix_process_service::budget`).
    fn budget(&mut self, r: &mut Request<'_>) -> Answer {
        use posix_process_service::budget::{Reply, answer};
        let mut body = r.body();
        let Ok(op) = body.u32() else {
            return Answer::Status(Status::BadSize);
        };
        // A copy of the handles that came is never kept: they close with the request.
        match answer(r.label() != 0, op, body, r.handles.len()) {
            Reply::Status(status) => Answer::Status(status),
            Reply::Shares(shares) => {
                let reply = r.reply();
                if reply
                    .u32(0)
                    .and_then(|()| reply.u32(0))
                    .and_then(|()| shares.write(reply))
                    .is_err()
                {
                    return Answer::Status(Status::BadSize);
                }
                Answer::Reply(Outgoing::new())
            }
        }
    }
}
impl Service<0> for Processes {
    const VERSION: u16 = proto_process::VERSION;
    const METHODS: &'static [u16] = {
        #[cfg(any(
            feature = "tty-probe",
            feature = "image-probe",
            feature = "lifetime-probe",
            feature = "return-probe"
        ))]
        {
            &PROBE_METHODS
        }
        #[cfg(all(
            feature = "trace",
            not(any(
                feature = "tty-probe",
                feature = "image-probe",
                feature = "lifetime-probe",
                feature = "return-probe"
            ))
        ))]
        {
            &TRACE_METHODS
        }
        #[cfg(not(any(
            feature = "tty-probe",
            feature = "image-probe",
            feature = "lifetime-probe",
            feature = "return-probe",
            feature = "trace"
        )))]
        {
            proto_process::METHODS
        }
    };
    const PLACED: usize = PLACED;
    type Data = LongSession;
    fn place(&self, label: u64) -> Option<usize> {
        if label == 0 {
            return Some(0);
        }
        if let Some(record) = self.records.find_loader(label) {
            return self.loaders.of(record).map(|slot| RECORDS + 1 + slot);
        }
        self.records.find(label).map(|i| i + 1)
    }
    fn request(&mut self, s: &mut Session<LongSession, 0>, r: &mut Request<'_>) -> Answer {
        let method = r.method();
        // A notary session has no budgets (the probe methods are above
        // `proto_process::PROBE_BASE` and do not collide with Budget).
        if method == Method::Budget as u16 && !proto_process::is_notary(r.label()) {
            return self.budget(r);
        }
        let own = [
            Method::Create,
            Method::Loaded,
            Method::Abandon,
            Method::Replace,
        ];
        if own.map(|m| m as u16).contains(&method) {
            // Only the service's own threads and init hold the channel with
            // no label.
            if r.label() != 0 {
                return refuse(proto_process::PERMISSION);
            }
            return match method {
                n if n == Method::Create as u16 => self.create(r),
                n if n == Method::Loaded as u16 => self.loaded(r),
                n if n == Method::Replace as u16 => self.replace(r),
                _ => self.abandon(r),
            };
        }
        if proto_process::is_notary(r.label()) {
            return self.notary(r);
        }
        // The signals and controlling terminals of the terminal service
        // come through its notary session alone (5f).
        let terminal = [
            Method::TtySignal,
            Method::SetCtty,
            Method::DropCtty,
            Method::DetachCtty,
            Method::TtyEvents,
            Method::AckCtty,
            Method::DisconnectCtty,
        ];
        if terminal.map(|m| m as u16).contains(&method) {
            return refuse(proto_process::PERMISSION);
        }
        if let Some(child) = self.records.find_loader(r.label()) {
            return self.loader_request(child, r);
        }
        let loaders_own = [
            Method::Boot,
            Method::Ready,
            Method::Take,
            Method::SetId,
            Method::LoaderRoot,
            Method::LoaderClock,
        ];
        if loaders_own.map(|m| m as u16).contains(&method) {
            return refuse(proto_process::PERMISSION);
        }
        // A zombie's session asks for nothing: its parent waits for it, and /proc reads it,
        // through sessions of their own.
        let Some(index) = self.records.find_running(r.label()) else {
            return refuse(proto_process::UNREGISTERED);
        };
        #[cfg(feature = "lifetime-probe")]
        if method == 0xfff0 {
            if !r.handles.is_empty() {
                return Answer::Status(Status::BadSize);
            }
            let mut body = r.body();
            let Ok(pid) = body.u32() else {
                return Answer::Status(Status::BadSize);
            };
            if body.finish().is_err() {
                return Answer::Status(Status::BadSize);
            }
            let Ok(copy) = self.lifetimes.copy() else {
                return Answer::Status(Status::Kernel(abi::Error::NoMemory));
            };
            let _ = r.reply().u32(0);
            let _ = r.reply().u32(u32::from(self.lifetimes.live(pid)));
            let mut out = Outgoing::new();
            let _ = out.push(copy.erase());
            return Answer::Reply(out);
        }
        #[cfg(feature = "image-probe")]
        if [
            image_probe::ARM,
            image_probe::TRACE,
            image_probe::CHILD_HANDOFF,
        ]
        .contains(&method)
        {
            return self.image_probe_request(index, r);
        }
        #[cfg(feature = "trace")]
        if method == proto_process::SERIALS {
            return self.serials(index, r);
        }
        #[cfg(feature = "return-probe")]
        if method == proto_process::PROBE_CHILD_SESSION {
            return self.child_session(index, r);
        }
        if method == Method::WaitTake as u16 {
            return self.wait_take(index, s, r);
        }
        if method == Method::EntropyRejoin as u16 {
            return self.entropy_rejoin(index, r);
        }
        if method == Method::Router as u16 {
            return self.router(index, r);
        }
        if method == Method::Share as u16 {
            return self.share(index, r);
        }
        if method == Method::TakeRoot as u16 {
            return self.take_root(r);
        }
        if method == Method::StopAtImage as u16 {
            #[cfg(feature = "debug")]
            {
                if r.body().finish().is_err() || !r.handles.is_empty() {
                    return Answer::Status(Status::BadSize);
                }
                let record = self.records.get_mut(index).expect("the requester");
                record.stop_at_image = true;
                return Answer::Status(Status::Ok);
            }
            #[cfg(not(feature = "debug"))]
            return refuse(proto_process::INVALID);
        }
        if method == Method::Debug as u16 {
            #[cfg(feature = "debug")]
            return self.debug(index, r);
            #[cfg(not(feature = "debug"))]
            return refuse(proto_process::INVALID);
        }
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let mut body = r.body();
        match method {
            n if n == Method::Query as u16 => {
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                snapshot(r, self.records.get(index).expect("query process"));
                Answer::Reply(Outgoing::new())
            }
            n if n == Method::List as u16 => self.list(index, r, body),
            n if n == Method::SystemBudgets as u16 => budgets::answer(self.budgets, r, body),
            n if n == Method::GetLimit as u16 => {
                let (Ok(resource), Ok(())) = (body.u32(), body.finish()) else {
                    return Answer::Status(Status::BadSize);
                };
                let caller = self.records.get(index).expect("limit caller");
                let value = if resource as usize == proto_process::MEMLOCK {
                    Some(caller.memlock)
                } else {
                    caller.limits.values.get(resource as usize).copied()
                };
                let Some(value) = value else {
                    return refuse(proto_process::INVALID);
                };
                if r.reply()
                    .u32(0)
                    .and_then(|()| r.reply().u64(value.soft))
                    .and_then(|()| r.reply().u64(value.hard))
                    .is_err()
                {
                    return Answer::Status(Status::BadSize);
                }
                Answer::Reply(Outgoing::new())
            }
            n if n == Method::GetGroups as u16 => {
                let (Ok(first), Ok(())) = (body.u32(), body.finish()) else {
                    return Answer::Status(Status::BadSize);
                };
                if first as usize >= proto_process::SUPPLEMENTARY_MAX || first % 8 != 0 {
                    return refuse(proto_process::INVALID);
                }
                let groups = self.records.get(index).expect("groups caller").groups;
                if r.reply()
                    .u32(0)
                    .and_then(|()| r.reply().u32(groups.count))
                    .is_err()
                {
                    return Answer::Status(Status::BadSize);
                }
                for id in &groups.ids[first as usize..first as usize + 8] {
                    if r.reply().u32(*id).is_err() {
                        return Answer::Status(Status::BadSize);
                    }
                }
                Answer::Reply(Outgoing::new())
            }
            n if n == Method::SetLimit as u16 => {
                let (Ok(resource), Ok(soft), Ok(hard), Ok(())) =
                    (body.u32(), body.u64(), body.u64(), body.finish())
                else {
                    return Answer::Status(Status::BadSize);
                };
                match self.records.set_limit(
                    index,
                    resource as usize,
                    proto_process::Limit { soft, hard },
                    self.generations.get(index),
                ) {
                    Ok(changed) => {
                        if changed {
                            self.generations.raise(index);
                        }
                        Answer::Status(Status::Ok)
                    }
                    Err(code) => refuse(code),
                }
            }
            n if n == Method::SetGroups as u16 => {
                let (Ok(groups), Ok(())) = (proto_process::Groups::read(&mut body), body.finish())
                else {
                    return Answer::Status(Status::BadSize);
                };
                match self
                    .records
                    .set_groups(index, groups, self.generations.get(index))
                {
                    Ok(changed) => {
                        // As for Change: the services that remember the
                        // credentials see the generation move before the
                        // caller's reply.
                        if changed {
                            self.generations.raise(index);
                        }
                        Answer::Status(Status::Ok)
                    }
                    Err(code) => refuse(code),
                }
            }
            n if n == Method::Change as u16 => {
                let (Ok(operation), Ok(id)) = (body.u32(), body.u32()) else {
                    return Answer::Status(Status::BadSize);
                };
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                let Some(operation) = Change::from_number(operation) else {
                    return refuse(proto_process::INVALID);
                };
                let result = self.records.change_credentials(
                    index,
                    operation,
                    id,
                    self.generations.get(index),
                );
                // The services that remember the credentials see the
                // generation move before the caller's reply, so that
                // whatever the caller sends after it returns is checked by
                // the new ones.
                if result.is_ok() {
                    self.generations.raise(index);
                    self.timers
                        .classify(index as u8, real_uid(&self.records, index as u8));
                }
                Answer::Status(Status::from_code(result.err().unwrap_or(0)))
            }
            // While the service stops no process is made: the caller may try again, which it
            // does not live to see.
            n if (n == Method::SpawnStart as u16 || n == Method::ForkStart as u16)
                && self.stop.running() =>
            {
                refuse(proto_process::AGAIN)
            }
            n if n == Method::SpawnStart as u16 => self.spawn_start(index, r),
            n if n == Method::SpawnCommit as u16 => self.spawn_commit(index, r, false),
            n if n == Method::SpawnAbort as u16 => self.spawn_abort(index, r, false),
            n if n == Method::ForkStart as u16 => self.fork_start(index, r),
            n if n == Method::ForkCommit as u16 => self.spawn_commit(index, r, true),
            n if n == Method::ForkAbort as u16 => self.spawn_abort(index, r, true),
            n if n == Method::ExecStart as u16 => self.exec_start(index, r),
            n if n == Method::ExecCommit as u16 => self.exec_commit(index, r),
            n if n == Method::ExecAbort as u16 => self.exec_abort(index, r),
            n if n == Method::WaitStart as u16 => self.wait_start(index, s, r),
            n if n == Method::WaitCancel as u16 => self.wait_cancel(s, r),
            n if n == Method::WaitAbandon as u16 => self.wait_abandon(s, r),
            n if n == Method::Account as u16 => self.account(index, r),
            n if n == Method::Kill as u16 => self.kill(index, r),
            n if n == Method::Queue as u16 => self.queue(index, r),
            n if n == Method::Timer as u16 => self.timer(index, r),
            n if n == Method::SignalGeneration as u16 => self.signal_generation(index, r),
            n if n == Method::StopSelf as u16 => self.stop_self(index, r),
            n if n == Method::ReturnSignal as u16 => self.return_signal(index, r),
            n if n == Method::SetPgid as u16 => self.set_pgid(index, r),
            n if n == Method::SetSid as u16 => self.set_sid(index, r),
            n if n == Method::GetPgid as u16 => self.get_group(index, false, r),
            n if n == Method::GetSid as u16 => self.get_group(index, true, r),
            n if n == Method::Pool as u16 => {
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                let pool = free_quota().saturating_sub(loaders::RESERVE);
                let w = r.reply();
                let written = w
                    .u32(0)
                    .and_then(|()| w.u64(pool))
                    .and_then(|()| self.refused.iter().try_for_each(|&n| w.u64(n)));
                if written.is_err() {
                    return Answer::Status(Status::BadSize);
                }
                Answer::Reply(Outgoing::new())
            }
            _ => Answer::Status(Status::UnknownMethod),
        }
    }
    /// The client of `s` went: its waits go.
    fn gone(&mut self, s: &mut Session<LongSession, 0>) {
        self.ops.gone(&mut s.data);
    }

    /// The stop notice of init: SIGTERM to every process, up to 3 s for their ends, SIGKILL to the
    /// rest, one line and exit 0. At init's deadline the kernel ends what is left with the service.
    fn stop(&mut self) {
        if self.stop.running() {
            return;
        }
        match self.stop.begin(self.live_count()) {
            Act::Term => {
                let (posted, alive, _) = self.sweep(SIGTERM);
                // A process stopped by SIGSTOP takes the SIGTERM once it continues.
                self.sweep(SIGCONT);
                self.stop.termed(Self::timer_now(), posted, alive);
                self.stop_step();
            }
            _ => self.stop_exit(),
        }
    }
    /// The telling of a step of the walks (STEP): one step of the walk at
    /// the head of the queue (`walk_step`).
    ///
    /// The end of a process, through its record's exit place: the record
    /// ends with its reason (proto_process::End), its live children get
    /// PID 1 in their records and pages, and it waits as a zombie for its
    /// parent's wait, whose waits that take it are told, or goes at once
    /// without a parent. An end of an older generation takes nothing.
    fn notification(&mut self, n: Notice) {
        if n.source == Source::Session && n.label == STEP {
            rt::service::step_detail(DETAIL_WALK);
            self.walk_step();
            return;
        }
        if n.source == Source::Session && n.label == TTY_STEP {
            rt::service::step_detail(DETAIL_TTY);
            self.tty_step();
            return;
        }
        if n.source == Source::Session && n.label == CREATING {
            rt::service::step_detail(DETAIL_CREATING);
            self.created();
            return;
        }
        if n.source == Source::Exit && n.label == REAPER_EXIT {
            rt::service::step_detail(DETAIL_REAPED);
            self.reaper_gone();
            return;
        }
        if n.source == Source::Session && n.label == REAPED {
            rt::service::step_detail(DETAIL_REAPED);
            self.reaped();
            return;
        }
        if n.source == Source::Session && n.label == CALENDAR {
            rt::service::step_detail(DETAIL_TIMERS);
            self.calendar_changed();
            return;
        }
        if n.source == Source::Session && n.label == REJOINED {
            rt::service::step_detail(DETAIL_REJOINED);
            self.rejoin_answers();
            return;
        }
        if n.source == Source::Session && n.label & PORTION_MASK == PORTION {
            self.portion(n.label & !PORTION_MASK);
            return;
        }
        if n.source == Source::Timer && n.label == HANG {
            hang();
        }
        if n.source == Source::Timer && n.label == TIMERS {
            rt::service::step_detail(DETAIL_TIMERS);
            self.timer_step();
            return;
        }
        if n.source != Source::Exit {
            return;
        }
        rt::service::step_detail(DETAIL_EXIT);
        let Some((index, image)) = self.records.find_exit_any(n.label) else {
            return;
        };
        let record = self.records.get(index).expect("an ended record");
        if image != record.image {
            // The new process of an exec ended before ExecCommit: the place
            // goes, and the old image goes on. The end of an old image
            // after ExecCommit names nothing.
            let incoming = self
                .loaders
                .of(index)
                .and_then(|slot| self.loaders.get(slot))
                .is_some_and(|p| p.image == image && p.held.incoming.is_some());
            if incoming {
                #[cfg(feature = "image-probe")]
                self.abort_ended_load(index, Status::from_code(proto_process::AGAIN));
                #[cfg(not(feature = "image-probe"))]
                self.abort_load(index, Status::from_code(proto_process::AGAIN));
            }
            return;
        }
        // The probe `probe-stop-unheard` (xtask user-flood stop): during a
        // stop the end of a process stays unheard, as one whose notice is
        // still queued when the wait is over.
        if cfg!(feature = "probe-stop-unheard") && self.stop.running() {
            return;
        }
        // A loader that ended: its place and SetId go, and a SpawnStart
        // that waited for its Boot gets AGAIN. An old image that ended
        // before its ExecCommit, by itself or by SIGKILL, takes the new
        // process with it, whose quota comes back to the pool. This is done
        // before the objects go to the reaper: while the end waits for them,
        // no ExecCommit or ExecAbort of the load finds its place, so a kill
        // of the old image cannot lose to the commit of the new one.
        #[cfg(feature = "image-probe")]
        self.abort_ended_load(index, Status::from_code(proto_process::AGAIN));
        #[cfg(not(feature = "image-probe"))]
        self.abort_load(index, Status::from_code(proto_process::AGAIN));
        // The first part: the image objects the process used go to the
        // reaper, and its end waits for them (`reaped`); with none to close
        // the end goes on at once.
        self.images.drop_user(index);
        let handed = self.reap_images(index, self.releaser(index), true);
        if handed > 0 {
            self.reaping_image[index] = image;
            return;
        }
        self.exit_end(index, image);
    }
}

impl Processes {
    /// An exec of the record in `index` is in flight (its new process made, its
    /// ExecCommit not come): the load ends, and the new process with it. SIGKILL
    /// of the old image takes the exec with it, so the new image cannot commit
    /// after the kill and run on.
    fn abort_exec_in_flight(&mut self, index: usize) {
        let exec = self
            .loaders
            .of(index)
            .and_then(|slot| self.loaders.get(slot))
            .is_some_and(|p| p.parent == index && p.held.incoming.is_some());
        if exec {
            self.abort_load(index, Status::from_code(proto_process::AGAIN));
        }
    }

    /// The number, never used again, of the process that lets go of the objects
    /// of the load or the image of the record in `index`: the new process of an
    /// exec in flight, or else the record's own.
    fn releaser(&self, index: usize) -> u64 {
        let Some(record) = self.records.get(index) else {
            return 0;
        };
        let image = self
            .loaders
            .of(index)
            .and_then(|slot| self.loaders.get(slot))
            .filter(|place| place.held.incoming.is_some())
            .map_or(record.image, |place| place.image);
        record.label.raw_at(image)
    }

    /// The objects of the images that went out of the table (`Images::
    /// take_freed`) go to the reaper, named by the number `releaser` of the
    /// process that lets go of them; the loop closes one itself when the thread
    /// has no place or did not start. With `exit` the end of the record waits
    /// for every object of that process, also one given before. Gives the count
    /// of the objects the end waits for.
    fn reap_images(&mut self, index: usize, releaser: u64, exit: bool) -> usize {
        let (level, child) = self.records.get(index).map_or((1, 0), |r| {
            (r.level, if exit { r.process.raw().0 } else { 0 })
        });
        while let Some(memory) = self.images.take_freed() {
            let Some(wake) = self.reaper_wake.as_ref() else {
                continue;
            };
            // A refused object is closed here, by its drop.
            let _ = reaper::give(wake, memory, releaser, child, level, index, exit);
        }
        if exit {
            reaper::end(releaser, child, index);
        }
        // An object of the same process given before counts for the end.
        if exit || self.reaping[index] > 0 {
            self.reaping[index] = reaper::exits(index) as u8;
        }
        usize::from(self.reaping[index])
    }

    /// The thread of the reaper ended: no more objects go to it, the loop closes
    /// the ones it had, and the ends of the processes that waited for them go on.
    fn reaper_gone(&mut self) {
        self.reaper_wake = None;
        reaper::close_open();
        while reaper::waiting() {
            self.reaped();
        }
    }

    /// The thread of the reaper closed objects (REAPED): the end of a
    /// process whose last object is back goes on (`exit_end`), one process
    /// a step, and the next waits for a notice of its own.
    fn reaped(&mut self) {
        while let Some((record, exit)) = reaper::take() {
            if !exit || self.reaping[record] == 0 {
                continue;
            }
            self.reaping[record] -= 1;
            if self.reaping[record] > 0 {
                continue;
            }
            self.exit_end(record, self.reaping_image[record]);
            if reaper::waiting()
                && let Some(notice) = self.reaped_notice.as_ref()
            {
                let _ = sys::notify(notice, 1);
            }
            return;
        }
    }

    /// The second part of the end of the process of the record in `index`,
    /// whose image is number `image`: its record ends with its reason
    /// (proto_process::End), and the rest of the end.
    fn exit_end(&mut self, index: usize, image: u32) {
        let Some(record) = self.records.get(index) else {
            return;
        };
        if image != record.image {
            return;
        }
        self.lifetimes.retire(record.label.pid());
        self.generations.retire(index);
        let end = End::of(sys::process_state(&record.process).unwrap_or(abi::ProcessState::Killed))
            .unwrap_or(End::Signaled(SIGKILL));
        // A walk of the ended sender stops, and those it queued: their
        // replies have no taker.
        self.walking.remove(index);
        self.walks[index] = None;
        for slot in &mut self.later {
            if slot.as_ref().is_some_and(|(s, _)| *s == index) {
                *slot = None;
            }
        }
        // The end of a session's leader takes its terminal from the
        // session (XBD 11.1.3).
        if let Some(r) = self.records.get(index)
            && r.label.pid() == r.sid
        {
            self.terminals.leader_ended(r.sid);
            if let Some(notice) = self.terminal_notice.as_ref() {
                let _ = sys::notify(notice, 1);
            }
        }
        // The time of the process stays in the account of the pool once it
        // is gone, so that the sum of all the time never falls.
        if let Some(r) = self.records.get(index) {
            self.retired_ticks = self
                .retired_ticks
                .saturating_add(r.carried_ticks)
                .saturating_add(sys::process_time(&r.process).unwrap_or(0));
        }
        // The mark of its placement leaves the crowd once, as the process
        // ends (placing::forget).
        if let Some(r) = self.records.get(index)
            && r.placed
            && !matches!(r.state, State::Zombie(_))
        {
            placing::forget(
                &mut self.window_issued,
                [self.window_at, self.window_prev_at],
                r.placed_in,
                usize::from(r.cpu),
            );
        }
        let (exit, orphans) = self.records.exited(index, end);
        // An exec that waited for init goes on: its new image is dead.
        self.replace_queue.remove(index);
        self.finish_replace(index);
        self.tickets[index] = 0;
        self.rejoin.ended(index);
        // Init reads the end once the witness closed.
        self.witnesses[index] = None;
        for &orphan in orphans.as_slice() {
            let orphan = usize::from(orphan);
            if let Some(page) = self.pages.page(orphan) {
                page.ppid
                    .store(INIT_PID, core::sync::atomic::Ordering::Release);
            }
            // A child whose parent ended before its SpawnCommit goes.
            if self
                .records
                .get(orphan)
                .is_some_and(|r| r.state == State::Loading)
                && self.loaders.of(orphan).is_some()
            {
                self.abort_load(orphan, Status::Kernel(abi::Error::PeerClosed));
            }
        }
        self.routers[index] = None;
        self.queued.clear(index);
        self.shares.drop_user(index);
        self.wake_sharers();
        self.timers.clear(index as u8, true);
        if let Exit::Zombie { parent } = exit {
            self.child_ended(parent, index, end);
        }
        self.kick();
        self.stop_step();
    }
}
