// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Init's main thread (spec 13.4): the loop of rt::service on init's
//! channel at 63, with `Init` as its service. The label of a request names
//! the instance of a record that sent it, the label of the instance's start
//! channel (rt::loader::spawn); any other label gets ACCESS_DENIED. START
//! gives an instance its start data (rt::startup::Giver); REGISTER takes
//! the channel of a service and gives it its windows and bindings; CONNECT
//! gives a copy of a registered channel with SEND, TRANSFER and a label of
//! its own, or holds the request until the service registers, but for the
//! process service (table::PROCESS_SERVICE); ADOPT from the process service
//! takes the next POSIX record to start, whose process the service creates
//! and loads, and ADOPTED brings its session, process and thread (spec 2,
//! section 3.1): init holds the request and never sends one to a service
//! (spec 6.7); HEARTBEAT
//! answers a registered service and moves its watchdog deadline; SHUTDOWN
//! from the record named `power` (table::POWER_SERVICE) or from the process
//! service (table::PROCESS_SERVICE) stops the system:
//! init restarts and loads nothing from then on, gives each service of a wave
//! (init::shutdown) a stop notice through a copy of its registered channel
//! with the label proto_init::STOP_NOTICE, kills what has not ended at its
//! deadline, and exits with abi::INIT_END_OFF or INIT_END_RESET once every
//! record stopped and its device with it; LIST gives
//! a page of the records, init first; STATS what the kernel, the worker and
//! init's quota show; PING anyone. The notification of the worker thread
//! brings the outcome of its job: the main thread starts the thread of the
//! instance it loaded, and gives the worker the next job of the queue at
//! the level init::work::Jobs sets. The notification of the end of an
//! instance, or for a POSIX process the CLIENT_GONE of its start channel,
//! is a failure of its record: init prints its reason and what
//! it decided (init::restart), the worker tears the instance down, and the
//! record's timer, whose slot is at the record's ceiling and whose expiries
//! carry a label of its own, ends the pause before its restart; a service
//! whose watchdog finds it silent twice in a row (the second expiry on
//! time, up to a cap on late ones) is killed by the worker from above its
//! ceiling, which is a failure too (init::watch); each start
//! waits while init's quota falls short of what the instance needs
//! (init::quota). Each handler is bounded by the records of the table; the
//! main thread loads, maps and kills nothing itself, and lets go of no last
//! handle of an instance (worker.rs).

use crate::worker::{self, Kept, Loaded, PinHolders, Worker};
use abi::{Error, ObjectKind, ProcessState, Rights, Source, ThreadState};
use bootimg::Program;
use core::fmt;
use core::mem;
use core::mem::ManuallyDrop;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use init::PAGE;
use init::allowance::Allowances;
use init::budgets::Cells;
use init::feed;
use init::labels::Labels;
use init::overrun::{Overruns, Rule, SPELL_WINDOWS, What};
use init::quota::{self, Start};
use init::resolve;
use init::restart::{BREAK_AFTER, Failures, Verdict, WINDOW_NS};
use init::shutdown::{self, Decision, Expiry, Mask, Stop};
use init::silent::{
    Beat, BudgetLook, ChannelLook, CpuSleep, DIAG_CPUS, Diag, Look, Moment, Nudged, OVERDUE_US,
    PlaceLook, PlaceReading, STUCK_GAP_US, ThreadLook, TimersLook, TimersReading,
};
use init::stamps::{self, Kind as Stamp, Stamps};
use init::table::{self, At, MAX_RECORDS, Record, Restart};
use init::waits::{self, Gate, Release, Standing, Step};
use init::watch::{self, Action, Response, Watched};
use init::work::{Job, Jobs, WORKER_IDLE, worker_level};
use proto_init::{
    Adoption, BUDGET_ASK, BUDGET_RELEASE, BUDGET_SHARES, BudgetAsk, BudgetRelease, BudgetSharesAsk,
    BudgetSharesHead, Connect, FULL_SHARE, LIST_PAGE, ListReply, ListRequest, Method, PROBE_BIT,
    Record as Listed, RegisterReply, SHUTDOWN_RESET, START_NAMES, STOP_NOTICE, ShutdownAsk, State,
    Stats, VERSION, Work,
};
use proto_wire::{Name, Status};
use rt::handle::{Any, Channel, Memory, MsiDevice, Outgoing, Process, Resource, Thread, Timer};
use rt::loader::Spawned;
use rt::service::{Answer, Notice, Pending, Request, Service, Session};
use rt::startup::Giver;
use rt::sys::Token;
use rt::{Handle, println, sys, time};

/// The CONNECT requests that wait for one service at most.
pub const WAITING_MAX: usize = 4;
/// A CONNECT that waits in init for its target to register: the request, the base priority of its
/// client, the session it will get, and the place of the client's record (whose watchdog stands
/// while the request waits).
type Waiting = (Pending, u8, Grant, u8, u16);

/// The places of a table fit the bits of a word.
const _: () = assert!(MAX_RECORDS <= 32);
/// The line init prints once the first start of each record is done.
const STARTED: &str = "init: services started";
/// The priority and the ceiling of init's main thread (spec 8, 13.3).
const MAIN: u8 = levels::INIT.level;
const MS: u64 = 1_000_000;
const S: u64 = 1_000 * MS;

/// An instance of a record: its process, the first thread init starts,
/// the label of its start channel and what is left of its start data,
/// which the worker loaded or, for a POSIX process, ADOPTED brought; the
/// channel a service registered, and when its thread started, in
/// nanoseconds on the one scale of the system. Its handles close in the
/// worker thread: the main thread lets go of no Instance (spec 7.7).
pub struct Instance {
    /// The process: with the owner's rights, or with none for a POSIX
    /// process, whose end init only reads.
    process: Handle<Process>,
    /// The thread the lines of a silence read: the first thread init starts, or the one a
    /// heartbeat named (`named`). None for a POSIX process, which the process service starts,
    /// while no heartbeat has named one.
    thread: Option<Handle<Thread>>,
    /// `thread` is the one a heartbeat named: a thread of netd's besides its first.
    named: bool,
    /// The CPU of `thread` (`object_info` THREAD_PLACE), read at its first judgement: a thread
    /// never moves once it started. None until then, and again when a heartbeat names a thread.
    cpu: Option<u8>,
    label: u64,
    giver: Giver,
    /// Init's own handles to its DMA objects, which go with it, after its
    /// device stopped (worker.rs).
    dma: Kept,
    /// Init's own handle to the MSI device of a record with a write-combined window
    /// (`worker::write_combined`): the device holds the pins of the memory its service gave the
    /// device, and init holds it until the device stopped.
    msi: Option<Handle<MsiDevice>>,
    /// Init's own handles to the pin holders of the instance, which hold the
    /// pins of the memory of its clients as `msi` does.
    holders: PinHolders,
    channel: Option<Handle<Channel>>,
    started: u64,
    /// Set by the worker right before it lets go of the instance (`release`).
    released: bool,
}

impl Instance {
    /// The instance the worker loaded, with init's handles to its DMA
    /// objects.
    fn loaded(
        spawned: Spawned,
        dma: Kept,
        msi: Option<Handle<MsiDevice>>,
        holders: PinHolders,
    ) -> Instance {
        Instance {
            process: spawned.process,
            thread: Some(spawned.thread),
            cpu: None,
            named: false,
            label: spawned.label,
            giver: spawned.giver,
            dma,
            msi,
            holders,
            channel: None,
            started: 0,
            released: false,
        }
    }

    /// Lets go of the instance: its handles close. Only init's worker
    /// thread calls it (worker.rs).
    pub fn release(mut self) {
        self.released = true;
    }

    /// The instance's process, which the worker kills before it tears the
    /// instance down (worker.rs).
    pub fn process(&self) -> &Handle<Process> {
        &self.process
    }

    /// Init's handle to the instance's first DMA object, if any, which the worker reads once
    /// the device stopped: the word of a disk's cache debt, and the probe of a stop (feature
    /// `dma-watch`).
    pub fn dma(&self) -> Option<&Handle<Memory>> {
        self.dma.first().and_then(Option::as_ref)
    }

    /// Gives back every pin of the instance's MSI device and of its pin
    /// holders, once its device stopped (worker.rs).
    pub fn unpin_all(&mut self) {
        if let Some(device) = &self.msi {
            let _ = sys::dma_unpin(device, abi::DMA_UNPIN_ALL);
        }
        self.holders.each(|holder| {
            let _ = sys::dma_unpin(holder, abi::DMA_UNPIN_ALL);
        });
    }

    /// Init keeps the instance's DMA objects for good: their handles are
    /// forgotten, so their frames never go back while a device that did
    /// not stop may write them (worker.rs).
    pub fn keep_dma(&mut self) {
        // The device that did not stop may read the memory pinned to it: init keeps its device
        // for good as well, with the pins (kernel decision llq, 2026-12-18).
        if let Some(device) = self.msi.take() {
            core::mem::forget(device);
        }
        self.holders.take_each(core::mem::forget);
        for d in &mut self.dma {
            if let Some(handle) = d.take() {
                core::mem::forget(handle);
            }
        }
    }
}

/// The strict build (debug assertions) panics when an instance goes
/// another way than `release`, such as a drop on the main thread.
impl Drop for Instance {
    fn drop(&mut self) {
        if cfg!(debug_assertions) && !self.released {
            panic!("an instance dropped outside init's worker");
        }
    }
}

/// What each record's process had run at the last nudge, ns. The main thread alone uses it.
static NUDGED_RAN: [AtomicU64; MAX_RECORDS] = [const { AtomicU64::new(0) }; MAX_RECORDS];

/// ` name T ms` for each record whose process ran a millisecond or more since the nudge of the
/// record at the given place, ` unknown` where no snapshot was taken for it.
struct RanSince<'a>(&'a Init, usize);

impl fmt::Display for RanSince<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let init = self.0;
        if init.nudged.is_none_or(|(p, _)| p != self.1) {
            return f.write_str(" unknown");
        }
        for (place, record) in table::table().iter().enumerate() {
            let now = init.ran_ns(place).unwrap_or(0);
            let ran = now.saturating_sub(NUDGED_RAN[place].load(Ordering::Relaxed)) / MS;
            if ran > 0 {
                write!(f, " {} {ran} ms", record.name)?;
            }
        }
        Ok(())
    }
}

/// What a record holds: no instance, the one that runs, or the one that
/// ended and waits for the worker to take it for its teardown or kill.
/// Only one instance's storage, never two at once (the load of a record
/// comes after the teardown of its instance).
enum Held {
    Empty,
    Running(Instance),
    Gone(Instance),
}

impl Held {
    /// The instance that runs, if any.
    fn running(&self) -> Option<&Instance> {
        match self {
            Held::Running(instance) => Some(instance),
            _ => None,
        }
    }

    fn running_mut(&mut self) -> Option<&mut Instance> {
        match self {
            Held::Running(instance) => Some(instance),
            _ => None,
        }
    }

    /// Takes the instance that runs out, leaving the record with none.
    fn take_running(&mut self) -> Option<Instance> {
        match mem::replace(self, Held::Empty) {
            Held::Running(instance) => Some(instance),
            other => {
                *self = other;
                None
            }
        }
    }

    /// Takes the instance that waits for its teardown or kill out.
    fn take_gone(&mut self) -> Option<Instance> {
        match mem::replace(self, Held::Empty) {
            Held::Gone(instance) => Some(instance),
            other => {
                *self = other;
                None
            }
        }
    }
}

/// An instance whose kill was asked.
struct Ending {
    /// Its label, which its exit notification carries.
    label: u64,
    /// The exit notification came.
    ended: bool,
    /// The worker asked for the end and gave the instance back: its teardown may be given.
    returned: bool,
    asked_at: u64,
    /// When the record may start again, for one that does.
    restart_at: Option<u64>,
    /// The stop of the whole system ended without waiting for this instance.
    abandoned: bool,
    /// Init said that it has not ended.
    told: bool,
}

/// How long a killed instance has to end before init says that it has not.
const END_LINE_NS: u64 = S;

/// What the main thread keeps for a record of the table: its state, its
/// instance, what is left of the instance that ended until the worker
/// takes it for its teardown, the CONNECT requests that wait for it to
/// register, each with the base priority of its client, and its restarts
/// (init::restart).
struct Entry {
    state: State,
    held: Held,
    /// Set from the kill of an instance until its device stopped: the end is awaited
    /// (stafeto#1939).
    ending: Option<Ending>,
    /// The watchdog of the current instance of a service: its deadline and
    /// its mark of suspicion (init::watch). None for a client, and between
    /// instances.
    watch: Option<Watched>,
    /// Each with the client's base priority and whether its session is a
    /// notary session of the process service (`connect`).
    waiting: [Option<Waiting>; WAITING_MAX],
    /// The record's timer on init's channel, its slot at the record's
    /// ceiling, and its deadline: the watchdog deadline (STARTING,
    /// RUNNING), the end of the pause before a restart (STOPPING, PAUSED)
    /// or the end of a wait for quota (QUOTA). The timer is made through
    /// `timer_view`, a copy of init's channel with RECEIVE and
    /// `timer_label`, a label of init's count, which its expiries carry.
    timer: Option<Handle<Timer>>,
    timer_view: Option<Handle<Channel>>,
    timer_label: u64,
    deadline: Option<u64>,
    failures: Failures,
    restarts: u32,
    /// The pause the record waited last, before a restart or for quota
    /// (quota::start); 0 before its first start.
    waited: u64,
    /// Its start waits for quota since its last start: the line of the
    /// wait comes once.
    short: bool,
    /// Its first start is done, or waits for quota.
    begun: bool,
    /// A POSIX record that waits for the process service to make its
    /// process (ADOPTED); `offered` once ADOPT took it with `ticket`, the
    /// label of the start channel it gave.
    adopting: bool,
    offered: bool,
    ticket: u64,
    /// The label of the witness of its POSIX process: the process service
    /// closes it once the process ended (`adoption`, `closed`).
    witness: u64,
    /// The gate of a record with waits that stands at it, with its deadline
    /// on the record's timer (init::waits); `passed` once the record went
    /// through it, until its instance fails.
    gate: Option<Gate>,
    passed: bool,
    /// The running instance of a service said READY.
    ready: bool,
    /// The instance ended because its controller has another name: the record takes its next
    /// function once the device is stopped.
    move_on: bool,
    /// The time of the first such end, for the line that says what the moves took.
    first_miss: u64,
    /// The first start of a record that looks for its function (`resolve::SEARCH_NS`).
    search_since: Option<resolve::SearchStart>,
    /// Some instance of the service said READY (kept when it ends, for a record that comes to
    /// its gate later and need not say the service ended before READY).
    was_ready: bool,
}

impl Entry {
    const NEW: Entry = Entry {
        state: State::Loading,
        held: Held::Empty,
        ending: None,
        watch: None,
        waiting: [const { None }; WAITING_MAX],
        timer: None,
        timer_view: None,
        timer_label: 0,
        deadline: None,
        failures: Failures::new(),
        restarts: 0,
        waited: 0,
        short: false,
        begun: false,
        adopting: false,
        offered: false,
        ticket: 0,
        witness: 0,
        gate: None,
        passed: false,
        ready: false,
        was_ready: false,
        move_on: false,
        first_miss: 0,
        search_since: None,
    };
}

/// How an instance ended (PROCESS_STATE), as the line of its failure says
/// it (spec 16.2); for a POSIX process (`posix`) a death by a signal as the
/// signal (proto_process::End).
struct End(Result<ProcessState, Error>, bool);

impl fmt::Display for End {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Ok(ProcessState::Exited { code }) if self.1 => match proto_process::End::exited(code) {
                proto_process::End::Signaled(n) => {
                    write!(f, "signal {n} ({})", proto_process::signal_name(n))
                }
                proto_process::End::Exited(code) => write!(f, "exit code {code}"),
                proto_process::End::Dumped(n) => write!(
                    f,
                    "signal {n} ({}), core dumped",
                    proto_process::signal_name(n)
                ),
            },
            Ok(ProcessState::Exited { code }) => write!(f, "exit code {code}"),
            Ok(ProcessState::Killed) => write!(f, "killed"),
            Ok(ProcessState::Fault { esr, far, elr }) => {
                write!(f, "fault ESR={esr:#x} FAR={far:#x} ELR={elr:#x}")
            }
            Ok(other) => write!(f, "{other:?}"),
            Err(e) => write!(f, "no state ({e:?})"),
        }
    }
}

/// A part of a line that stands only when there is a value for it.
struct Part(
    Option<u64>,
    fn(&mut core::fmt::Formatter<'_>, u64) -> core::fmt::Result,
);

impl core::fmt::Display for Part {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.map_or(Ok(()), |value| (self.1)(f, value))
    }
}

/// Now, in nanoseconds on the one scale of the system (spec 10).
fn now() -> u64 {
    time::ticks_to_ns(time::now())
}

/// What each CPU of the machine counts (up to `DIAG_CPUS`, in the order of its number), how many
/// there are, and the CPU init runs on.
fn read_cpus() -> ([CpuSleep; DIAG_CPUS], usize, Option<u64>) {
    let us = |ticks| time::ticks_to_ns(ticks) / 1000;
    let mut cpus = [CpuSleep::default(); DIAG_CPUS];
    let mut up = 0;
    let mut init_cpu = None;
    while up < DIAG_CPUS {
        let Ok(info) = sys::cpu_info(up as u64) else {
            break;
        };
        init_cpu = Some(info.current);
        cpus[up] = CpuSleep {
            since_us: us(info.since),
            idle_us: us(info.idle),
        };
        up += 1;
    }
    (cpus, up, init_cpu)
}

/// The timers of CPU `cpu` (`object_info` CPU_TIMERS) with init's counter, None when the call
/// failed.
fn read_timers(resource: &Handle<Resource>, cpu: u64) -> Option<TimersReading> {
    let at = time::now();
    let timers = sys::cpu_timers(resource, cpu).ok()?;
    Some(TimersReading { cpu, at, timers })
}

/// Keeps init on its CPU for `ns`, as slow calls would.
fn spin_for(ns: u64) {
    let until = now().saturating_add(ns);
    while now() < until {
        core::hint::spin_loop();
    }
}

/// Room in a static for what lives as long as init and would crowd `Init`, which lives on the
/// stack of the main thread (main.rs, the bound of its size). The main thread alone takes it,
/// once.
struct Room<T> {
    value: core::cell::UnsafeCell<T>,
    taken: core::sync::atomic::AtomicBool,
}

// SAFETY: `take` hands the value out once, to init's main thread.
unsafe impl<T: Send> Sync for Room<T> {}

impl<T> Room<T> {
    const fn new(value: T) -> Room<T> {
        Room {
            value: core::cell::UnsafeCell::new(value),
            taken: core::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The value, for the one `Init`.
    #[expect(clippy::mut_from_ref, reason = "the flag gives the reference out once")]
    fn take(&'static self) -> &'static mut T {
        assert!(
            !self.taken.swap(true, core::sync::atomic::Ordering::AcqRel),
            "one init"
        );
        // SAFETY: the flag above lets this reference out once, and `Init`, which keeps it,
        // runs on the main thread alone.
        unsafe { &mut *self.value.get() }
    }
}

/// The counts of the overruns: the table of the budgets is 4 KiB.
static COUNTS: Room<Overruns> = Room::new(Overruns::new());
/// The stamps of the boot timeline: four of each record, about 1.2 KiB.
static STAMPS: Room<Stamps> = Room::new(Stamps::new());
/// The program of each record, about 2 KiB.
static PROGRAMS: Room<[Option<Program<'static>>; MAX_RECORDS]> = Room::new([None; MAX_RECORDS]);
/// What the last first miss noted (`Init::nudged`), about 600 bytes.
static NUDGED: Room<Option<(usize, Nudged)>> = Room::new(None);

/// Init as the service of its channel.
pub struct Init {
    own: Handle<Process>,
    /// Init's first thread, the one that judges the watchdogs (`watch::Reading::init`).
    thread: Handle<Thread>,
    /// Init's channel, which the main thread keeps for good: the start
    /// channel of a POSIX process is a copy of it (`offer_one`).
    channel: ManuallyDrop<Handle<Channel>>,
    resource: Handle<Resource>,
    worker: Worker,
    labels: Labels,
    programs: &'static [Option<Program<'static>>; MAX_RECORDS],
    entries: [Entry; MAX_RECORDS],
    /// What the last first miss noted (`Nudged`) and the record it was of: one place for all, since a
    /// snapshot costs time and one suspect at a time is the usual case, so a silence finds the
    /// note of its own record unless another record's first miss came between.
    nudged: &'static mut Option<(usize, Nudged)>,
    /// The job the worker does and those that wait.
    jobs: Jobs,
    /// The process service's ADOPT that waits for a POSIX process.
    adoption: Option<Pending>,
    /// The records whose first start is done or waits for quota.
    started: usize,
    /// The overruns of the budgets of the table, counted for the journal.
    overruns: &'static mut Overruns,
    /// The status page init writes for `cwrelay`; None if init could not make it.
    status: Option<&'static proto_init::status::Page>,
    /// The page of the time budgets (`init::budgets`) and its cells.
    shown: Option<&'static proto_init::status::budgets::Page>,
    cells: Cells,
    /// The stop of the system, once SHUTDOWN came (`shutdown`).
    stopping: Option<Stop>,
    /// The timer of the whole stop (`arm_overall`), which moves with `Stop::ends`.
    stop_timer: Option<Handle<Timer>>,
    /// The timer of the killed instances (`arm_ending`), with its label; made at the first kill.
    ending_timer: Option<(u64, Handle<Timer>)>,
    /// When init blocks for good, once the planted hang of a stop is told (`holds_stop`).
    #[cfg(feature = "pi5-hang-stop")]
    hang_at: Option<u64>,
    /// The ends of the tunnel service the stop probe of the VPN image has seen
    /// (feature `vpn-stop-probe`).
    #[cfg(feature = "vpn-stop-probe")]
    tunnel_ends: u32,
    /// The pool of the process service, sized once before the first start
    /// (`size_pool`); none for the tables that keep the quota of their record.
    pool: Option<quota::Pool>,
    /// The timer of the report of the CPU time of the records (feature `cost`).
    #[cfg(feature = "cost")]
    cost: Option<Cost>,
    /// The stamps of the boot timeline, in the images of EC2 (`stamp`).
    stamps: &'static mut Stamps,
    /// The boot data exchange of the VPN image: the schedule of its poll jobs and its timer.
    #[cfg(feature = "vpn-boot-data")]
    boot: Option<Boot>,
    /// The timer of the feed of the kernel's watchdog, in an image that arms
    /// it (`start_feed`).
    feed: Option<Feed>,
    /// The allowance of requests and the replies that wait for it.
    limit: Limiter,
}

/// The feed of the kernel's watchdog (init::feed): the label of its timer, the
/// timer with the view of init's channel it is made through.
struct Feed {
    label: u64,
    timer: Handle<Timer>,
    _view: Handle<Channel>,
    /// The feeds since every service started, which the probe of a hang counts; the probe of
    /// a feed that stops sets it at its last feed.
    ticks_up: u32,
    /// The watch over the worker's job (init::feed).
    worker: feed::WorkerWatch,
}

/// The schedule of the boot data exchange (`init::bootdata`), the label of its timer, the timer
/// and the view of init's channel it is made through, and the life of the network service
/// (its count of starts) the session of the worker belongs to.
#[cfg(feature = "vpn-boot-data")]
struct Boot {
    schedule: init::bootdata::Schedule,
    label: u64,
    timer: Handle<Timer>,
    _view: Handle<Channel>,
    life: Option<u32>,
    /// The probe's kill of another service, 1 s into the window, once.
    #[cfg(feature = "vpn-boot-probe")]
    killed: bool,
}

/// The report of the CPU time of the records, every `COST_NS` (feature `cost`, the images of the
/// measurement of where the time of a request goes): the label of its timer, which carries the
/// expiries, and the timer with the view of init's channel it is made through.
#[cfg(feature = "cost")]
struct Cost {
    label: u64,
    timer: Handle<Timer>,
    _view: Handle<Channel>,
}

/// The status page with a cell for each record of the table, or None with a line on the console.
fn status_page(own: &Handle<Process>) -> Option<&'static proto_init::status::Page> {
    let page = match crate::worker::status_page(own) {
        Ok(page) => page,
        Err(e) => {
            println!("init: no status page: {e:?}");
            return None;
        }
    };
    let table = table::table();
    for (place, record) in table.iter().enumerate() {
        let restarts = record.restart == table::Restart::Always;
        let overruns = !record.budgets.is_empty() && init::overrun::reports(record.name);
        page.describe(place, record.name, restarts, overruns);
    }
    page.publish(table.len());
    Some(page)
}

/// The page of the time budgets with the cells of the budgets init will make, or none with a line
/// on the console.
fn budgets_page(
    own: &Handle<Process>,
) -> (Option<&'static proto_init::status::budgets::Page>, Cells) {
    let page = match crate::worker::budgets_page(own) {
        Ok(page) => page,
        Err(e) => {
            println!("init: no page of the budgets: {e:?}");
            return (None, Cells::NONE);
        }
    };
    let up = sys::cpu_info(0).map_or(1, |info| abi::first_cpus(info.cpus.max(1) as usize));
    (Some(page), Cells::describe(page, table::table(), up))
}

impl Init {
    /// Init with its own process, its channel, the system resource, its
    /// worker, the count of labels the worker's own came from, and the
    /// program of each record of the table.
    pub fn new(
        own: Handle<Process>,
        thread: Handle<Thread>,
        channel: &Handle<Channel>,
        resource: Handle<Resource>,
        worker: Worker,
        labels: Labels,
        programs: [Option<Program<'static>>; MAX_RECORDS],
    ) -> Init {
        let status = status_page(&own);
        let kept = PROGRAMS.take();
        *kept = programs;
        let (shown, cells) = budgets_page(&own);
        Init {
            status,
            shown,
            cells,
            own,
            thread,
            channel: Handle::borrowed(channel.raw()),
            resource,
            worker,
            labels,
            programs: kept,
            entries: [Entry::NEW; MAX_RECORDS],
            nudged: NUDGED.take(),
            jobs: Jobs::new(),
            adoption: None,
            started: 0,
            overruns: {
                let overruns = COUNTS.take();
                for (place, record) in table::table().iter().enumerate() {
                    overruns.set_periods(place, record.budgets.iter().map(|b| b.t_ns));
                }
                #[cfg(feature = "probe-overrun-lines")]
                if let Some((place, record)) =
                    table::table().iter().enumerate().find(|(_, r)| r.log)
                {
                    let mut periods = [0; table::START_DATA_MAX];
                    for (t, b) in periods.iter_mut().zip(record.budgets) {
                        *t = b.t_ns;
                    }
                    overruns.set_console(place, &periods);
                }
                overruns
            },
            stopping: None,
            stop_timer: None,
            ending_timer: None,
            #[cfg(feature = "pi5-hang-stop")]
            hang_at: None,
            #[cfg(feature = "vpn-stop-probe")]
            tunnel_ends: 0,
            pool: None,
            #[cfg(feature = "cost")]
            cost: None,
            stamps: STAMPS.take(),
            #[cfg(feature = "vpn-boot-data")]
            boot: None,
            feed: None,
            limit: Limiter {
                held: HELD.take(),
                timer: None,
                armed: false,
                next: 0,
                told: 0,
            },
        }
    }

    /// Arms the kernel's watchdog and the timer that feeds it, in an image
    /// built for it (init::feed::ARMS). The timer is at the level of init's
    /// main thread, so the feed comes exactly while that loop takes what comes
    /// to its channel.
    pub fn start_feed(&mut self) {
        if !feed::ARMS {
            return;
        }
        let Some(label) = self.labels.next() else {
            println!("init: no label to feed the watchdog, which stays unarmed");
            return;
        };
        let slot = if cfg!(feature = "break-wdog-low-slot") {
            32
        } else {
            MAIN
        };
        let made = sys::handle_label(&self.channel, Rights::RECEIVE, label, slot)
            .and_then(|view| sys::timer_create(&view, slot).map(|timer| (view, timer)));
        let (view, timer) = match made {
            Ok(made) => made,
            Err(e) => {
                println!("init: no timer to feed the watchdog, which stays unarmed: {e:?}");
                return;
            }
        };
        self.feed = Some(Feed {
            label,
            timer,
            _view: view,
            ticks_up: 0,
            worker: feed::WorkerWatch::new(),
        });
        if self.arm_watchdog() == Some(false) {
            println!("init: the kernel armed no watchdog");
        }
    }

    /// Starts the thread of a probe of the feed (crate::feed_probe).
    #[cfg(any(
        feature = "wdog-load",
        feature = "break-wdog-feed-thread",
        feature = "wdog-starve-worker"
    ))]
    pub fn start_feed_probe(&self) {
        crate::feed_probe::start(&self.own, &self.resource);
    }

    /// Arms or feeds the watchdog and sets the timer of the next feed. Returns
    /// whether the kernel says it is armed, when the call succeeded.
    fn arm_watchdog(&mut self) -> Option<bool> {
        self.feed.as_ref()?;
        let armed = feed::until_stored(|| sys::watchdog(&self.resource, feed::PERIOD_NS));
        if let Err(e) = armed {
            println!("init: the watchdog is not fed: {e:?}");
        }
        let at = now();
        let mut next = at + feed::INTERVAL_NS;
        if cfg!(feature = "wdog-no-feed") && at < feed::LAST_FEED_AT_NS {
            next = next.min(feed::LAST_FEED_AT_NS);
        }
        self.next_feed(next);
        armed.ok()
    }

    /// Sets the timer of the next feed.
    fn next_feed(&self, at: u64) {
        let Some(own) = self.feed.as_ref() else {
            return;
        };
        if let Err(e) = sys::timer_set(&own.timer, at) {
            println!("init: no next feed of the watchdog, which resets the machine: {e:?}");
        }
    }

    /// Whether the worker has waited in its job without running for so many feeds that this one
    /// is withheld (init::feed::WorkerWatch); the first time it is, a line says so.
    fn worker_stuck(&mut self) -> bool {
        let look = self.worker.look();
        let Some(own) = self.feed.as_mut() else {
            return false;
        };
        let feeds = own.worker.look(look.map(|(look, _)| look));
        if feeds < feed::STUCK_FEEDS || cfg!(feature = "break-wdog-hung-worker") {
            return false;
        }
        if feeds == feed::STUCK_FEEDS
            && self.stopping.is_none()
            && let (Some(job), Some((_, state))) = (self.jobs.current(), look)
        {
            println!(
                "init: the worker has not run in its job ({:?} of {}) for {feeds} feeds, {state:?}: the watchdog is not fed",
                job.work,
                table::table()[job.record].name
            );
        }
        true
    }

    /// The timer of the feed expired.
    fn feed_tick(&mut self) {
        if cfg!(feature = "break-wdog-stop-unfed") && self.stopping.is_some() {
            return;
        }
        // The planted hang: init blocks in a call nobody answers, as a real
        // hang does, five feeds after every service started.
        let up = self.started == table::table().len();
        if cfg!(feature = "wdog-hang-loop")
            && self.feed.as_mut().is_some_and(|f| {
                f.ticks_up += u32::from(up);
                f.ticks_up == 5
            })
        {
            println!("init: the probe blocks the main loop");
            let hole = sys::channel_create(1).expect("a channel of the probe");
            let _ = sys::receive(&hole);
        }
        // The planted stop of the feed: init goes on serving, so whatever else watches it
        // (power's hardware watchdog on a Raspberry Pi 5) stays fed.
        if cfg!(feature = "wdog-no-feed")
            && let Some(f) = self.feed.as_mut()
        {
            if f.ticks_up > 0 {
                return;
            }
            if up && now() >= feed::LAST_FEED_AT_NS {
                f.ticks_up = 1;
                let ms = now() / 1_000_000;
                println!("init: the probe feeds the watchdog for the last time at {ms} ms");
            }
        }
        // The probes of the worker's watch give it their job once every service started.
        if cfg!(feature = "wdog-worker-job")
            && self.feed.as_mut().is_some_and(|f| {
                f.ticks_up += u32::from(up);
                f.ticks_up == 3
            })
        {
            println!("init: the probe gives the worker its job");
            self.push(Job {
                work: Work::ShowLog,
                record: 0,
                ceiling: 0,
            });
        }
        if self.worker_stuck() {
            // A stop of the system ends the way it was asked: the main loop goes on, so it
            // feeds, and once the time of the whole stop is over it ends the stop itself.
            let stop = self
                .stopping
                .filter(|_| !cfg!(feature = "break-wdog-stop-withhold"));
            match stop {
                None => {
                    self.next_feed(now() + feed::INTERVAL_NS);
                    return;
                }
                Some(stopping) if stopping.over(now()) => {
                    self.stop_without_worker(stopping);
                }
                Some(_) => {}
            }
        }
        self.arm_watchdog();
    }

    /// Takes a stamp of the boot timeline (init::stamps) of the record at `place`, at `ticks` of
    /// the counter. The images of EC2 and their stand on QEMU carry them.
    pub fn stamp(&mut self, kind: Stamp, place: usize, ticks: u64) {
        if !cfg!(any(feature = "table-aws", feature = "table-aws-qemu")) {
            return;
        }
        if let Some(stamp) = self.stamps.note(kind, place, ticks) {
            println!(
                "{}",
                stamps::Line {
                    stamp,
                    table: table::table()
                }
            );
        }
    }

    /// Every record has had its first start: the stamps held for that are printed.
    fn flush_stamps(&mut self) {
        self.stamp(Stamp::Started, 0, time::now());
        for stamp in self.stamps.flush() {
            println!(
                "{}",
                stamps::Line {
                    stamp,
                    table: table::table()
                }
            );
        }
    }

    /// Starts the records of the table in `order` (table::check): the
    /// timer of each on `channel`, init's channel, through a copy of it
    /// with a label of its own, with its slot at the record's ceiling; a
    /// job to load each, which the queue gives the worker by the ceiling of
    /// its record, and in the order of the table within a level. With an
    /// empty table the services started at once.
    pub fn start(&mut self, channel: &Handle<Channel>, order: &table::Order) {
        for (place, entry) in self
            .entries
            .iter_mut()
            .enumerate()
            .take(table::table().len())
        {
            let ceiling = table::table()[place].ceiling;
            let label = self.labels.next().expect("init gave every label");
            let view = sys::handle_label(channel, Rights::RECEIVE, label, ceiling)
                .expect("init labels a channel view for each timer");
            let timer =
                sys::timer_create(&view, ceiling).expect("init makes the timer of each record");
            entry.timer = Some(timer);
            entry.timer_view = Some(view);
            entry.timer_label = label;
        }
        #[cfg(feature = "table-base")]
        self.size_pool();
        #[cfg(feature = "cost")]
        self.start_cost();
        #[cfg(feature = "vpn-boot-data")]
        self.start_boot();
        for &place in order.as_slice() {
            self.launch(place);
        }
        if table::table().is_empty() {
            println!("{STARTED}");
        }
    }

    /// Sizes the pool of the process service once, before the first start
    /// (base and full image): what is left of init's free quota after the
    /// other records, the program of the process service and the POSIX
    /// records it loads for, less INIT_RESERVE_PAGES and INIT_SLACK_PAGES, and
    /// at least POOL_MIN_PAGES. The other records and the program of the
    /// process service cost what a start of each takes (`quota::need_with_dma`).
    #[cfg(feature = "table-base")]
    fn size_pool(&mut self) {
        use table::base::{INIT_RESERVE_PAGES, INIT_SLACK_PAGES, POOL_MIN_PAGES};
        let Ok(memory) = sys::process_memory(&self.own) else {
            return;
        };
        let free = memory.quota.saturating_sub(memory.used) / PAGE;
        let (mut others, mut own) = (0, 0);
        for (place, record) in table::table().iter().enumerate() {
            let Some(program) = self.programs[place] else {
                continue;
            };
            if record.name == table::PROCESS_SERVICE {
                own = quota::need_with_dma(0, &program, record.dma);
            } else if record.is_posix() {
                others += quota::need_pages(record.quota, &program);
            } else {
                others += quota::need_with_dma(record.quota, &program, record.dma)
                    + crate::worker::vpn_pages(record);
            }
        }
        let pool = quota::pool_pages(
            free,
            others,
            own,
            INIT_RESERVE_PAGES,
            INIT_SLACK_PAGES,
            POOL_MIN_PAGES,
        );
        println!(
            "init: pool of posix {} pages, minimum {POOL_MIN_PAGES}, reserve {INIT_RESERVE_PAGES}",
            pool.pages
        );
        if pool.short > 0 {
            println!(
                "init: the pool of posix is short by {} pages of POOL_MIN_PAGES",
                pool.short
            );
        }
        self.pool = Some(pool);
    }

    /// Puts the load of the record at `place` in the queue: LOADING. A
    /// POSIX record waits for the process service instead, which makes
    /// and loads its process and pays for it (`offer`).
    fn launch(&mut self, place: usize) {
        // A stopping system starts nothing.
        if self.stopping.is_some() {
            self.entries[place].state = State::Ended;
            return;
        }
        self.entries[place].state = State::Loading;
        if resolve::looking(place) && self.entries[place].search_since.is_none() {
            self.entries[place].search_since = Some(resolve::SearchStart::at(time::now()));
        }
        if !table::table()[place].waits.is_empty() && !self.entries[place].passed {
            self.stamp(Stamp::Held, place, time::now());
            self.hold(place);
            return;
        }
        self.stamp(Stamp::Queued, place, time::now());
        if table::table()[place].is_posix() {
            let entry = &mut self.entries[place];
            entry.adopting = true;
            entry.offered = false;
            self.begin(place);
            if self.process_service_over() {
                self.adoption_failed(place, "the process service ended");
            } else {
                self.offer();
            }
            return;
        }
        self.push(Job::new(Work::Load, place, &table::table()[place]));
    }

    /// What init knows of the service `name` for a record at its gate.
    fn standing(&self, name: &str) -> Standing {
        let Some(service) = table::find(table::table(), name.as_bytes()) else {
            return Standing::Over;
        };
        let entry = &self.entries[service];
        match entry.state {
            State::Ended | State::Broken if entry.was_ready => Standing::Gone,
            State::Ended | State::Broken => Standing::Over,
            _ if entry.ready => Standing::Ready,
            _ => Standing::NotReady,
        }
    }

    /// The record at `place` has waits: it goes to its gate (init::waits)
    /// with the record's timer at the deadline, or starts at once when the
    /// services are ready already or over.
    fn hold(&mut self, place: usize) {
        match Gate::open(&table::table()[place], now(), |name| self.standing(name)) {
            Err(why) => self.release(place, why),
            Ok(gate) => {
                let at = gate.deadline();
                self.entries[place].gate = Some(gate);
                self.set_deadline(place, at);
            }
        }
    }

    /// The record at `place` leaves its gate, for `why`, and starts; a
    /// reason that is no READY gets its line.
    fn release(&mut self, place: usize, why: Release) {
        let entry = &mut self.entries[place];
        entry.gate = None;
        entry.passed = true;
        entry.deadline = None;
        if why != Release::Ready {
            println!("init: {why}");
        }
        self.launch(place);
    }

    /// What the gates make of an event of the service at `place`: its READY
    /// or the end of its instance; the records whose waits it settles start.
    fn gates(&mut self, place: usize, ready: bool) {
        let name = table::table()[place].name;
        for waiter in 0..table::table().len() {
            let step = match self.entries[waiter].gate.as_mut() {
                Some(gate) if ready => gate.ready(name),
                Some(gate) => gate.ended(name),
                None => continue,
            };
            match step {
                Step::Start(why) => self.release(waiter, why),
                // A wait that was met may have brought the deadline of the gate nearer.
                Step::Hold => {
                    if let Some(gate) = self.entries[waiter].gate {
                        self.set_deadline(waiter, gate.deadline());
                    }
                }
            }
        }
    }

    /// Gives each client that waits for the service at `place` its session.
    fn answer_waiting(&mut self, place: usize) {
        let Init {
            entries, labels, ..
        } = self;
        let entry = &mut entries[place];
        let Some(channel) = entry.held.running().and_then(|i| i.channel.as_ref()) else {
            return;
        };
        let mut clients = [None; WAITING_MAX];
        for (n, (p, priority, grant, client, epoch)) in entry
            .waiting
            .iter_mut()
            .filter_map(Option::take)
            .enumerate()
        {
            let _ = match session(labels, channel, priority, grant) {
                Ok(copy) => p.answer(&proto_wire::reply(Status::Ok), [copy.erase()]),
                Err(e) => p.answer(&proto_wire::reply(Status::Kernel(e)), Outgoing::new()),
            };
            clients[n] = Some((client, epoch));
        }
        // The answers above end the wait of the services that asked: their watchdogs start
        // over from now.
        for (client, epoch) in clients.into_iter().flatten() {
            self.resumed(client, epoch);
        }
    }

    /// READY from the service at `place`: its instance finished its start
    /// (proto_init `Ready`). BAD_SIZE for bytes after the header, BAD_STATE
    /// for a record that is no service or has not registered; a second READY
    /// changes nothing.
    fn ready(&mut self, place: usize, r: &mut Request<'_>) -> Answer {
        if r.body().finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        let record = &table::table()[place];
        if !waits::ready_taken(!record.is_client(), self.entries[place].state) {
            return refuse(Error::BadState);
        }
        if !self.entries[place].ready {
            self.stamp(Stamp::Ready, place, time::now());
            self.entries[place].ready = true;
            self.entries[place].was_ready = true;
            // Its controller answered to the name, or no function is left: it stays there.
            if resolve::looking(place) {
                resolve::settle();
                let entry = &self.entries[place];
                if entry.first_miss != 0 {
                    println!(
                        "init: {} stays at function #{}, {} ms after the first other name, {} restarts counted",
                        record.name,
                        resolve::current_index(),
                        now().saturating_sub(entry.first_miss) / MS,
                        entry.restarts
                    );
                }
                self.answer_waiting(place);
            }
            self.gates(place, true);
        }
        Answer::Status(Status::Ok)
    }

    /// BUDGET from the process service (proto_init): in 0.5.0 init has no
    /// share of any CPU to give POSIX threads and holds no budget, so ASK is
    /// refused (LIMIT_REACHED), RELEASE names a number init does not hold
    /// (INVALID_ARGS) and SHARES says none (all zeros). BAD_STATE for any
    /// other caller than the process service; a body off the rules is
    /// INVALID_ARGS or BAD_SIZE.
    fn budget(&mut self, place: usize, r: &mut Request<'_>) -> Answer {
        if table::table()[place].name != table::PROCESS_SERVICE {
            return refuse(Error::BadState);
        }
        let mut body = r.body();
        let Ok(op) = body.u32() else {
            return Answer::Status(Status::BadSize);
        };
        match op {
            BUDGET_ASK => {
                if let Err(status) = BudgetAsk::read(&mut body) {
                    return Answer::Status(status);
                }
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                refuse(FULL_SHARE)
            }
            BUDGET_RELEASE => {
                if let Err(status) = BudgetRelease::read(&mut body) {
                    return Answer::Status(status);
                }
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                refuse(Error::InvalidArgs)
            }
            BUDGET_SHARES => {
                if let Err(status) = BudgetSharesAsk::read(&mut body) {
                    return Answer::Status(status);
                }
                if body.finish().is_err() {
                    return Answer::Status(Status::BadSize);
                }
                // No CPU has a share in 0.5.0: no entry follows the head.
                let reply = r.reply();
                let head = BudgetSharesHead {
                    flags: 0,
                    reserved: 0,
                    cpus: 0,
                    count: 0,
                };
                if reply
                    .u32(0)
                    .and_then(|()| reply.u32(0))
                    .and_then(|()| head.write(reply))
                    .is_err()
                {
                    return Answer::Status(Status::BadSize);
                }
                Answer::Reply(Outgoing::new())
            }
            _ => Answer::Status(Status::UnknownMethod),
        }
    }

    /// SHUTDOWN from the record named `power` or from the process service
    /// (proto_init): the system stops.
    /// BAD_STATE for any other caller, BAD_SIZE for a body out of its layout,
    /// INVALID_ARGS for a `kind` or `flags` off the rules. Init answers at
    /// once and stops its records in waves (`begin_stop`, `advance`); a
    /// second SHUTDOWN while it stops gets 0 and changes nothing.
    fn shutdown(&mut self, place: usize, r: &mut Request<'_>) -> Answer {
        let decision = shutdown::decide(&table::table()[place], self.stopping.is_some());
        if decision == Decision::Refuse {
            return refuse(Error::BadState);
        }
        let mut body = r.body();
        let ask = match ShutdownAsk::read(&mut body) {
            Ok(ask) => ask,
            Err(status) => return Answer::Status(status),
        };
        if body.finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        if decision == Decision::Begin {
            self.begin_stop(ask.kind);
        }
        Answer::Status(Status::Ok)
    }

    /// The system stops: no record restarts or loads from now on, the CONNECT
    /// requests that wait get BAD_STATE, and the first wave gets its notice
    /// (`advance`). The watchdog of a record stays until the record gets its
    /// notice, so that a service that spins in a wave to come is still found;
    /// the whole stop has a timer of its own at init's highest level
    /// (`arm_overall`), which kills what is left whatever the lower timers do.
    fn begin_stop(&mut self, kind: u32) {
        let what = if kind == SHUTDOWN_RESET {
            "reset"
        } else {
            "off"
        };
        println!("init: stopping the system ({what})");
        let began = now();
        let label = self.arm_overall(began);
        let stop = Stop::new(kind, began, label);
        crate::worker::stop_ends(stop.ends);
        self.stopping = Some(stop);
        for place in 0..table::table().len() {
            let busy =
                self.jobs.holds(place) || self.jobs.current().is_some_and(|j| j.record == place);
            let entry = &mut self.entries[place];
            entry.gate = None;
            entry.adopting = false;
            entry.offered = false;
            let mut clients = [None; WAITING_MAX];
            for (n, (pending, _, _, client, epoch)) in entry
                .waiting
                .iter_mut()
                .filter_map(Option::take)
                .enumerate()
            {
                let status = proto_wire::reply(Status::Kernel(Error::BadState));
                let _ = pending.answer(&status, Outgoing::new());
                clients[n] = Some((client, epoch));
            }
            // A record with no instance and no job is done: it waits for a
            // pause, for quota or for a gate, and starts no more.
            if matches!(entry.held, Held::Empty) && !busy {
                entry.state = State::Ended;
            }
            // Only a watchdog's deadline stays: that of a pause, a quota wait
            // or a gate goes with them.
            if entry.watch.is_none() || !matches!(entry.held, Held::Running(_)) {
                entry.watch = None;
                entry.deadline = None;
            }
            for (client, epoch) in clients.into_iter().flatten() {
                self.resumed(client, epoch);
            }
        }
        self.advance();
    }

    /// Makes the timer of the report of the CPU time (feature `cost`) and arms it.
    #[cfg(feature = "cost")]
    fn start_cost(&mut self) {
        let Some(label) = self.labels.next() else {
            return;
        };
        let made = sys::handle_label(&self.channel, Rights::RECEIVE, label, MAIN)
            .and_then(|view| sys::timer_create(&view, MAIN).map(|timer| (view, timer)));
        if let Ok((view, timer)) = made {
            let _ = sys::timer_set(&timer, now() + init::cost::PERIOD_NS);
            self.cost = Some(Cost {
                label,
                timer,
                _view: view,
            });
        }
    }

    /// The report of the CPU time of the records, init and the CPUs, in counter ticks since
    /// the start (`init::cost`), and the timer armed for the next one.
    #[cfg(feature = "cost")]
    fn say_cost(&mut self) {
        println!("{}", init::cost::head(now(), time::frequency()));
        println!(
            "{}",
            init::cost::row("init", sys::process_times(&self.own).ok())
        );
        for (place, entry) in self.entries.iter().enumerate().take(table::table().len()) {
            if let Some(instance) = entry.held.running() {
                println!(
                    "{}",
                    init::cost::row(
                        table::table()[place].name,
                        sys::process_times(&instance.process).ok()
                    )
                );
                #[cfg(feature = "pc-capture")]
                if let Ok(serial) = sys::pc_process(&self.resource, instance.process.raw().0) {
                    println!(
                        "{}",
                        init::cost::pc_serial(table::table()[place].program, serial)
                    );
                }
            }
        }
        for cpu in 0..u64::from(u64::BITS) {
            let Ok(info) = sys::cpu_info(cpu) else {
                break;
            };
            println!(
                "{}",
                init::cost::cpu(cpu, info.since, info.idle, info.system)
            );
            if cpu + 1 >= info.cpus {
                break;
            }
        }
        if let Some(cost) = self.cost.as_ref() {
            let _ = sys::timer_set(&cost.timer, now() + init::cost::PERIOD_NS);
        }
    }

    /// Arms the timer of the whole stop (shutdown::OVERALL_NS from `began`; a heartbeat of the file
    /// service that writes out moves it) on
    /// init's channel at its own level, above every record's ceiling, and
    /// returns its label, 0 when it could not be made (the deadlines of the
    /// records then end the stop). The handles live as long as init.
    fn arm_overall(&mut self, began: u64) -> u64 {
        let Some(label) = self.labels.next() else {
            return 0;
        };
        let made = sys::handle_label(&self.channel, Rights::RECEIVE, label, MAIN)
            .and_then(|view| sys::timer_create(&view, MAIN).map(|timer| (view, timer)));
        match made {
            Ok((view, timer)) => {
                let _ = sys::timer_set(&timer, Stop::new(0, began, label).ends);
                mem::forget(view);
                self.stop_timer = Some(timer);
                label
            }
            Err(e) => {
                println!("init: no timer for the whole stop: {e:?}");
                0
            }
        }
    }

    /// Arms the timer of the killed instances for the first that has neither ended nor been
    /// told of. It is on init's channel at init's own level, above the worker's: a kill of a
    /// process whose thread holds a CPU may keep the worker for ever.
    fn arm_ending(&mut self) {
        let due = |e: &Entry| {
            e.ending
                .as_ref()
                .filter(|i| !i.ended && !i.told)
                .map(|i| i.asked_at.saturating_add(END_LINE_NS))
        };
        let Some(at) = self.entries.iter().filter_map(due).min() else {
            return;
        };
        if self.ending_timer.is_none() {
            let Some(label) = self.labels.next() else {
                return;
            };
            let made = sys::handle_label(&self.channel, Rights::RECEIVE, label, MAIN)
                .and_then(|view| sys::timer_create(&view, MAIN).map(|timer| (view, timer)));
            match made {
                Ok((view, timer)) => {
                    mem::forget(view);
                    self.ending_timer = Some((label, timer));
                }
                Err(e) => {
                    println!("init: no timer for the ends of killed services: {e:?}");
                    return;
                }
            }
        }
        if let Some((_, timer)) = self.ending_timer.as_ref() {
            // Init's own timer: timer_set has no error to give.
            let _ = sys::timer_set(timer, at);
        }
    }

    /// Says of each killed instance whose time is over that it has not ended.
    fn say_not_ended(&mut self) {
        for (place, entry) in self.entries.iter_mut().enumerate() {
            if let Some(ending) = entry.ending.as_mut()
                && !ending.ended
                && !ending.told
                && time::reached(ending.asked_at.saturating_add(END_LINE_NS))
            {
                ending.told = true;
                println!(
                    "init: {} has not ended, not restarted until it does",
                    table::table()[place].name
                );
            }
        }
        self.arm_ending();
    }

    /// The records that still have to stop: those with an instance or a job
    /// of the worker, as a mask by place.
    fn unfinished(&self) -> Mask {
        (0..table::table().len()).fold(0, |mask, place| {
            let entry = &self.entries[place];
            let done = matches!(entry.state, State::Ended | State::Broken)
                && matches!(entry.held, Held::Empty)
                && !self.jobs.holds(place)
                || entry.ending.as_ref().is_some_and(|e| e.abandoned);
            if done { mask } else { mask | 1 << place }
        })
    }

    /// Moves the stop on, once something happened: past the whole stop what
    /// is left dies; when the wave is over the next one gets its notice; with
    /// no wave left init exits. Nothing while the system does not stop.
    fn advance(&mut self) {
        loop {
            let Some(stopping) = self.stopping else {
                return;
            };
            if stopping.over(now()) {
                // A held CPU keeps the worker in a kill that never comes back: nothing more
                // can be stopped. The deliberate break `break-stop-awaits-held`: the stop
                // waits for it.
                if !cfg!(feature = "break-stop-awaits-held")
                    && let Some(job) = self.jobs.current()
                    && job.work == Work::Kill
                    && self.entries[job.record].ending.as_ref().is_some_and(|e| {
                        !e.ended
                            && !e.returned
                            && time::reached(e.asked_at.saturating_add(END_LINE_NS))
                    })
                {
                    self.stop_without_worker(stopping);
                }
                for place in 0..table::table().len() {
                    let what = format_args!("did not stop within the whole stop, killed");
                    self.kill_stopping(place, what);
                }
                // An instance that has not ended keeps its device and its memory: the stop
                // goes on without it.
                for entry in &mut self.entries {
                    if let Some(ending) = entry.ending.as_mut()
                        && !ending.ended
                        && ending.returned
                    {
                        ending.abandoned = true;
                    }
                }
            }
            if stopping.wave & self.unfinished() != 0 {
                return;
            }
            let next = shutdown::wave(table::table(), self.unfinished());
            if next == 0 {
                // The planted long stop: the feed's timer brings init here
                // again.
                if cfg!(feature = "wdog-hold-stop") && now() < stopping.began + 15 * S {
                    return;
                }
                self.finish(stopping);
            }
            #[cfg(feature = "pi5-hold-stop")]
            if self.holds_stop(next, stopping) {
                return;
            }
            self.start_wave(next, stopping);
        }
    }

    /// The planted long stop of the probe of the feed (`pi5-hold-stop`, `cargo xtask pi5-feed`):
    /// the wave of the RAM file service waits until 20 s of the stop, as it would behind a data
    /// file service that writes out. With `pi5-hang-stop` init tells the hang 5 s into it and blocks
    /// for good `TOLD_BEFORE_HANG` later. The console driver sends its heartbeat to init and waits
    /// for the answer, so a driver that beats a hung init puts out no more: init serves on while
    /// the line goes out, and the line gives the moment of the block.
    #[cfg(feature = "pi5-hold-stop")]
    fn holds_stop(&mut self, wave: Mask, stopping: Stop) -> bool {
        let held = (0..table::table().len())
            .any(|p| wave & (1 << p) != 0 && table::table()[p].name == "ramfs");
        if !held {
            return false;
        }
        let at = now();
        let over = stopping.began + 20 * S;
        let hang = stopping.began + 5 * S;
        #[cfg(feature = "pi5-hang-stop")]
        if at >= hang {
            const TOLD_BEFORE_HANG: u64 = S / 2;
            let told = self.hang_at.is_some();
            let blocks = *self.hang_at.get_or_insert(at + TOLD_BEFORE_HANG);
            if !told {
                println!("init: the planted hang in the stop at {} ms", blocks / MS);
            }
            if at >= blocks {
                let hole = sys::channel_create(1);
                loop {
                    if let Ok(hole) = &hole {
                        let _ = sys::receive(hole);
                    }
                }
            }
            if let Some(timer) = self.stop_timer.as_ref() {
                let _ = sys::timer_set(timer, blocks);
            }
            return true;
        }
        let wake = if at >= over {
            println!("init: the planted stop is over at {} ms", at / MS);
            stopping.ends
        } else if cfg!(feature = "pi5-hang-stop") {
            hang
        } else {
            over
        };
        if let Some(timer) = self.stop_timer.as_ref() {
            let _ = sys::timer_set(timer, wake);
        }
        at < over
    }

    /// The records of `wave` get their notice (`notify_stop`) and a deadline;
    /// a client, a service that has no channel and a record after the whole
    /// stop are killed at once. The process of a POSIX record ends with the
    /// process service, which bounds how long they live: it gets that deadline.
    fn start_wave(&mut self, wave: Mask, stopping: Stop) {
        if let Some(own) = self.stopping.as_mut() {
            own.notice(wave);
        }
        // Before any record of the wave is settled and its teardown given.
        self.publish_drives();
        let now = now();
        let over = stopping.over(now);
        for place in 0..table::table().len() {
            if wave & (1 << place) == 0 {
                continue;
            }
            let record = &table::table()[place];
            let Some(instance) = self.entries[place].held.running() else {
                // No instance: it is in the worker's hands or has none.
                let busy = self.jobs.holds(place);
                let entry = &mut self.entries[place];
                if matches!(entry.held, Held::Empty) && !busy {
                    entry.state = State::Ended;
                }
                continue;
            };
            if record.is_posix() {
                let process = table::find(table::table(), table::PROCESS_SERVICE.as_bytes());
                let to = process.map_or(record, |p| &table::table()[p]);
                let at = shutdown::deadline(now, stopping.ends, to);
                self.entries[place].watch = None;
                self.set_deadline(place, at);
                continue;
            }
            let noticed = !over && !record.is_client() && instance.channel.is_some();
            if noticed && self.notify_stop(place) {
                println!("init: stopping {}", record.name);
                let at = shutdown::deadline(now, stopping.ends, record);
                // From the notice on the deadline of the stop replaces the
                // watchdog, whose heartbeats would move it.
                self.entries[place].watch = None;
                self.set_deadline(place, at);
            } else {
                let what = format_args!("is killed: no notice to give");
                self.kill_stopping(place, what);
            }
        }
    }

    /// Tells the worker how the drives of the wave that stops stand (`worker::drives`).
    fn publish_drives(&self) {
        let (mut to_end, mut ended) = (0, 0);
        if let Some(stopping) = self.stopping {
            for (place, record) in table::table().iter().enumerate() {
                if stopping.wave & (1 << place) == 0 || !init::device::names_shutdown(record) {
                    continue;
                }
                match &self.entries[place].held {
                    Held::Running(_) => to_end |= 1 << place,
                    // A process that is still to be killed has its device yet.
                    Held::Gone(instance)
                        if matches!(
                            sys::process_state(instance.process()),
                            Ok(ProcessState::Exited { .. } | ProcessState::Fault { .. })
                        ) =>
                    {
                        ended |= 1 << place
                    }
                    _ => {}
                }
            }
        }
        worker::drives(to_end, ended);
    }

    /// The stop notice (proto_init::STOP_NOTICE) to the service at `place`:
    /// a copy of its registered channel with NOTIFY and the reserved label,
    /// and one notify, which blocks nobody. False when the copy could not be
    /// made.
    fn notify_stop(&self, place: usize) -> bool {
        self.notify_label(place, 1)
    }

    /// The nudge of a suspect service (proto_init::PROBE_BIT), through the same copy of its
    /// channel as the stop notice. The service answers with a line of its heartbeat; it
    /// ends nothing. False when the copy could not be made.
    fn nudge(&self, place: usize) -> bool {
        self.notify_label(place, PROBE_BIT)
    }

    /// The first miss of the service at `place`: the nudge, and a note of its instant and of the
    /// sleep of each CPU, for the line of the silence that may follow.
    fn nudge_and_note(&mut self, place: usize) {
        let (cpus, up, _) = read_cpus();
        for (p, ran) in NUDGED_RAN.iter().enumerate().take(table::table().len()) {
            let ns = self.entries[p]
                .held
                .running()
                .and_then(|instance| sys::process_time(&instance.process).ok())
                .map_or(0, time::ticks_to_ns);
            ran.store(ns, Ordering::Relaxed);
        }
        self.nudge(place);
        let at_us = now() / 1000;
        let place_then = self.read_place(place);
        let timers = place_then.and_then(|r| read_timers(&self.resource, r.place.cpu));
        *self.nudged = Some((
            place,
            Nudged {
                at_us,
                up,
                cpus,
                place: place_then,
                timers,
            },
        ));
    }

    /// Where the thread of the instance of `place` stands (`object_info` THREAD_PLACE through the
    /// resource with KSTATS), with init's counter around the call. None when init holds no thread
    /// for it or the call failed.
    fn read_place(&self, place: usize) -> Option<PlaceReading> {
        let thread = self.entries[place]
            .held
            .running()
            .and_then(|instance| instance.thread.as_ref())?;
        let before = time::now();
        let reading = sys::thread_place(thread, &self.resource).ok()?;
        Some(PlaceReading {
            place: reading,
            before,
            after: time::now(),
        })
    }

    fn notify_label(&self, place: usize, bits: u64) -> bool {
        let record = &table::table()[place];
        let Some(channel) = self.entries[place]
            .held
            .running()
            .and_then(|i| i.channel.as_ref())
        else {
            return false;
        };
        match sys::handle_label(channel, Rights::NOTIFY, STOP_NOTICE, record.priority) {
            Ok(copy) => {
                let _ = sys::notify(&copy, bits);
                true
            }
            Err(_) => false,
        }
    }

    /// The deadline of the record at `place` came while the system stops: an
    /// instance that still runs is killed, and its device stops all the same.
    fn stop_expired(&mut self, place: usize) {
        let ms = shutdown::stop_ns(&table::table()[place]) / MS;
        let all = self
            .stopping
            .map_or(0, |s| now().saturating_sub(s.began) / MS);
        self.kill_stopping(
            place,
            format_args!("did not stop in {ms} ms, killed {all} ms into the stop"),
        );
        self.advance();
    }

    /// Kills the running instance of the record at `place` and tears it
    /// down (the worker's Kill: the process, then the stop of its device).
    fn kill_stopping(&mut self, place: usize, what: fmt::Arguments) {
        let Some(instance) = self.entries[place].held.take_running() else {
            return;
        };
        println!("init: {} {what}", table::table()[place].name);
        self.settle(place, Some(instance), None, Work::Kill);
    }

    /// The time of the whole stop is over and the worker is stuck in its job: the stop ends
    /// without it. What it had still to kill runs until the machine goes, as it would at a
    /// reset.
    fn stop_without_worker(&self, stopping: Stop) -> ! {
        if let Some(job) = self.jobs.current() {
            println!(
                "init: the worker has not run in its job ({:?} of {}): the stop ends without it",
                job.work,
                table::table()[job.record].name
            );
        }
        self.finish(stopping)
    }

    /// Every record stopped and the worker is done: init says how long it
    /// took and exits with the code the kernel takes for the end of the
    /// system (abi::INIT_END_OFF, abi::INIT_END_RESET).
    fn finish(&self, stopping: Stop) -> ! {
        let ms = now().saturating_sub(stopping.began) / MS;
        println!("init: stopped in {ms} ms");
        let code = if stopping.kind == SHUTDOWN_RESET {
            abi::INIT_END_RESET
        } else {
            abi::INIT_END_OFF
        };
        sys::process_exit(code)
    }

    /// The quota of an instance of the record at `place` in bytes: the
    /// record's; for the process service the pool sized at boot (`size_pool`)
    /// when there is one, and also what each POSIX record of
    /// the table takes from it (quota::need_pages), since the service
    /// creates and loads their processes.
    fn quota_of(&self, place: usize) -> u64 {
        let record = &table::table()[place];
        if record.name != table::PROCESS_SERVICE {
            return record.quota;
        }
        let posix = (0..table::table().len()).filter(|&p| table::table()[p].is_posix());
        let children: u64 = posix
            .filter_map(|p| {
                self.programs[p].map(|program| quota::need_pages(table::table()[p].quota, &program))
            })
            .sum();
        let own = self.pool.map_or(record.quota, |pool| pool.pages * PAGE);
        own + children * PAGE
    }

    /// The timer of the boot data exchange, made once at the start: it is armed by the
    /// registration of the network service.
    #[cfg(feature = "vpn-boot-data")]
    fn start_boot(&mut self) {
        let Some(label) = self.labels.next() else {
            return;
        };
        let made = sys::handle_label(&self.channel, Rights::RECEIVE, label, MAIN)
            .and_then(|view| sys::timer_create(&view, MAIN).map(|timer| (view, timer)));
        if let Ok((view, timer)) = made {
            self.boot = Some(Boot {
                schedule: init::bootdata::Schedule::new(),
                label,
                timer,
                _view: view,
                life: None,
                #[cfg(feature = "vpn-boot-probe")]
                killed: false,
            });
        }
    }

    /// The place of the network service in the table.
    #[cfg(feature = "vpn-boot-data")]
    fn net_place() -> Option<usize> {
        table::table()
            .iter()
            .position(|r| r.name == table::NET_SERVICE)
    }

    /// The network service registered: the exchange starts, or starts over with the same
    /// deadline, and the timer is armed.
    #[cfg(feature = "vpn-boot-data")]
    fn boot_registered(&mut self) {
        let Some(boot) = self.boot.as_mut() else {
            return;
        };
        if boot.schedule.registered(now()) {
            let _ = sys::timer_set(&boot.timer, now());
        }
    }

    /// The timer of the exchange expired: a poll job, the last job, or nothing.
    #[cfg(feature = "vpn-boot-data")]
    fn boot_tick(&mut self) {
        use init::bootdata::{Outcome, POLL_NS, Tick};
        let (Some(place), Some(boot)) = (Self::net_place(), self.boot.as_mut()) else {
            return;
        };
        let at = now();
        // The probe of a restart of another service while the metadata service is silent:
        // the entropy service is killed once, 1 s into the window, and init restarts it by
        // the ordinary path (an exit, a teardown and a load in the worker).
        #[cfg(feature = "vpn-boot-probe")]
        if !boot.killed
            && boot
                .schedule
                .deadline()
                .is_some_and(|d| at + init::bootdata::WINDOW_NS >= d + 1_000_000_000)
            && boot.schedule.keeps_time()
        {
            boot.killed = true;
            if let Some(p) = table::table()
                .iter()
                .position(|r| r.name == table::ENTROPY_SERVICE)
                && let Some(instance) = self.entries[p].held.running()
            {
                let _ = sys::process_kill(instance.process());
                println!("init: boot probe: killed entropy");
            }
        }
        let tick = boot.schedule.tick(at);
        if boot.schedule.keeps_time() {
            let _ = sys::timer_set(&boot.timer, at + POLL_NS);
        }
        if tick == Tick::Quiet {
            return;
        }
        // The job has no weight of its own: the level of the idle worker, so that every load
        // and restart of another record comes first.
        let job = Job {
            work: Work::BootData,
            record: place,
            ceiling: 0,
        };
        let queued = match self.jobs.push(job) {
            Ok(Some(level)) => {
                let _ = self.worker.set_level(level);
                true
            }
            Ok(None) => {
                self.next();
                true
            }
            // A job of the record waits (its own teardown or load): this poll is skipped.
            Err(_) => false,
        };
        if !queued && let Some(boot) = self.boot.as_mut() {
            boot.schedule.done(Outcome::Pending);
        }
    }

    /// Whether the job of a poll can go: the network service runs and has registered. Otherwise
    /// the poll is lost, and the next registration starts the exchange over.
    #[cfg(feature = "vpn-boot-data")]
    fn boot_ready(&mut self, place: usize) -> bool {
        // The last job, at the deadline, needs no service: the worker marks the snapshot failed,
        // wipes the object and closes the session whatever the network service does.
        let expired = self
            .boot
            .as_ref()
            .and_then(|b| b.schedule.deadline())
            .is_some_and(|d| now() >= d);
        if expired || open(&self.entries[place]).is_some() {
            return true;
        }
        if let Some(boot) = self.boot.as_mut() {
            boot.schedule.done(init::bootdata::Outcome::Lost);
        }
        false
    }

    /// Gives the worker the poll: with a new session when this is a new life of the network
    /// service. The session carries init's boot data mark; no record of the table has it.
    #[cfg(feature = "vpn-boot-data")]
    fn give_boot_data(&mut self, place: usize) -> Result<(), Error> {
        let life = self.entries[place].restarts;
        let fresh = self.boot.as_ref().is_some_and(|b| b.life != Some(life));
        let deadline = self
            .boot
            .as_ref()
            .and_then(|b| b.schedule.deadline())
            .unwrap_or(0);
        let expired = deadline != 0 && now() >= deadline;
        let session = if fresh && !expired {
            let Some(channel) = open(&self.entries[place]) else {
                return Err(Error::BadState);
            };
            let grant = Grant {
                mark: proto_init::BOOT_DATA_MARK,
                duplicate: false,
            };
            Some(session(&mut self.labels, channel, WORKER_IDLE, grant)?)
        } else {
            None
        };
        if let (true, Some(boot)) = (fresh, self.boot.as_mut()) {
            boot.life = Some(life);
        }
        self.worker.boot_data(session, deadline)
    }

    /// The worker finished a poll: its outcome goes to the schedule, and a final one stops the
    /// timer.
    #[cfg(feature = "vpn-boot-data")]
    fn boot_done(&mut self) {
        let outcome = crate::worker::take_boot_outcome();
        if let Some(boot) = self.boot.as_mut() {
            boot.schedule.done(outcome);
            if boot.schedule.is_over() {
                let _ = sys::timer_set(&boot.timer, u64::MAX);
            }
        }
    }

    /// Puts `job` in the queue. With the worker at a job, its level goes
    /// up to that of the jobs that wait at once (init::work::Jobs::push);
    /// an idle worker gets the next job.
    fn push(&mut self, job: Job) {
        // The worker may be in a call to the service whose instance ends (a poll of the boot
        // data exchange): a kill or a teardown that waits behind it would wait for ever, so the
        // process is killed here, which ends the call with PEER_CLOSED. Only the kernel call is
        // made on the main thread, and no wait.
        #[cfg(feature = "vpn-boot-data")]
        if matches!(job.work, Work::Kill | Work::Teardown)
            && !cfg!(feature = "break-boot-kill-behind-worker")
            && self
                .jobs
                .current()
                .is_some_and(|c| c.work == Work::BootData && c.record == job.record)
            && let Held::Gone(instance) = &self.entries[job.record].held
        {
            // At level 1: this thread returns at once, and the kill of the job raises the
            // rest of the teardown to the level of the worker's kill, as before. At 63 here
            // nothing else would run on this CPU until the freeing ended.
            let _ = sys::process_kill_at(instance.process(), 1);
        }
        // The queue has a place for each record, and a record has one job
        // at a time: its load comes after the teardown of its instance.
        match self.jobs.push(job) {
            Ok(Some(level)) => {
                let _ = self.worker.set_level(level);
            }
            _ => self.next(),
        }
    }

    /// Gives the worker the next job of the queue, when it has none, at
    /// the level of that job and of those that wait; with no job left the
    /// worker waits at WORKER_IDLE. A load for which init's quota falls
    /// short waits (`quota_fits`), and the next job goes.
    fn next(&mut self) {
        if self.jobs.current().is_some() {
            return;
        }
        while let Some(job) = self.jobs.pop() {
            let place = job.record;
            let gone = match job.work {
                Work::Load if self.stopping.is_some() => {
                    self.entries[place].state = State::Ended;
                    continue;
                }
                Work::Load if !self.quota_fits(place) => continue,
                Work::Load | Work::ShowLog => None,
                #[cfg(feature = "vpn-boot-data")]
                Work::BootData => {
                    if !self.boot_ready(place) {
                        continue;
                    }
                    None
                }
                _ => match self.entries[place].held.take_gone() {
                    Some(gone) => Some(gone),
                    None => continue,
                },
            };
            // A drive whose teardown is given is asked for nothing more.
            self.publish_drives();
            let level = self.jobs.start(job);
            let _ = self.worker.set_level(level);
            // The worker's channel lives as long as init.
            let given = match job.work {
                Work::Load => {
                    let label = self.labels.next().expect("init gave every label");
                    let program =
                        self.programs[place].expect("init found each program at its start");
                    let quota = self.quota_of(place);
                    let instance = self.entries[place].restarts;
                    self.worker.load(place, label, program, quota, instance)
                }
                Work::Teardown => self
                    .worker
                    .teardown(place, gone.expect("a teardown carries its instance")),
                Work::Kill => self
                    .worker
                    .kill(place, gone.expect("a kill carries its instance")),
                Work::ShowLog => self.worker.show_log(),
                #[cfg(feature = "vpn-boot-data")]
                Work::BootData => self.give_boot_data(place),
                #[cfg(not(feature = "vpn-boot-data"))]
                Work::BootData => Ok(()),
            };
            // A poll that could not be given is not the worker's job: it ends here, so that it
            // does not stay the current job for ever, and the exchange sees the service lost.
            #[cfg(feature = "vpn-boot-data")]
            if given.is_err() && job.work == Work::BootData {
                self.jobs.done();
                if let Some(boot) = self.boot.as_mut() {
                    boot.schedule.done(init::bootdata::Outcome::Lost);
                }
                continue;
            }
            let _ = given;
            return;
        }
        let _ = self.worker.set_level(WORKER_IDLE);
    }

    /// Whether init's quota covers an instance of the record at `place`
    /// (init::quota), which it then loads. Otherwise the start waits:
    /// QUOTA, the record's timer at twice the pause it waited last, from
    /// 100 ms up to 5 s, no failure; the first wait in a row prints a line.
    fn quota_fits(&mut self, place: usize) -> bool {
        let record = &table::table()[place];
        let quota = self.quota_of(place);
        let need = self.programs[place].map_or(u64::MAX, |p| {
            quota::need_with_dma(quota, &p, record.dma) + crate::worker::vpn_pages(record)
        });
        let memory = sys::process_memory(&self.own);
        let free = memory.map_or(0, |m| m.quota.saturating_sub(m.used) / PAGE);
        // The shares of the record come off init's own (spec 7.5): free
        // is what init has of them, less what its children hold.
        let shares = sys::process_shares(&self.own).map_or((0, 0), |s| {
            let left = |k: abi::Share| k.limit.saturating_sub(k.returned + k.used);
            (left(s.threads), left(s.timers))
        });
        let shares_ok = quota::shares_fit(shares, record.shares);
        let entry = &mut self.entries[place];
        match quota::start(free, need, shares_ok, entry.waited) {
            Start::Now => {
                entry.short = false;
                true
            }
            Start::Wait { pause_ns } => {
                if !entry.short {
                    println!(
                        "init: {} waits for quota: needs {need} pages, {free} free; shares: needs {} and {}, {} and {} free",
                        record.name,
                        record.shares.threads,
                        record.shares.timers,
                        shares.0,
                        shares.1
                    );
                }
                entry.short = true;
                entry.waited = pause_ns;
                entry.state = State::Quota;
                self.set_deadline(place, now().saturating_add(pause_ns));
                self.begin(place);
                false
            }
        }
    }

    /// Arms the timer of the record at `place` for `at`.
    fn set_deadline(&mut self, place: usize, at: u64) {
        let entry = &mut self.entries[place];
        entry.deadline = Some(at);
        if let Some(timer) = entry.timer.as_ref() {
            // Init's own timer: timer_set has no error to give.
            let _ = sys::timer_set(timer, at);
        }
    }

    /// The first start of the record at `place` is done or waits for
    /// quota; once that holds for each record, init says the services
    /// started.
    fn begin(&mut self, place: usize) {
        let entry = &mut self.entries[place];
        if entry.begun {
            return;
        }
        entry.begun = true;
        self.started += 1;
        if self.started == table::table().len() {
            println!("{STARTED}");
            self.flush_stamps();
            // What is left of init's own quota once every record has its
            // own: the base and the full image watch it (cargo xtask
            // pkg-identity keeps it from INIT_RESERVE_PAGES). The other images
            // print nothing more: a line at this point moves the time of
            // the boot, and posix-lock-pages measures a sleep against it.
            #[cfg(any(feature = "table-base", feature = "table-aws-qemu"))]
            if let Ok(memory) = sys::process_memory(&self.own) {
                println!(
                    "init: free pages {} of {}",
                    memory.quota.saturating_sub(memory.used) / PAGE,
                    memory.quota / PAGE
                );
            }
        }
    }

    /// The outcome of the worker's job: an instance it loaded starts, one
    /// it tore down may start again, and the worker gets the next job.
    fn accept(&mut self) {
        let Some((loaded, killed)) = self.worker.take() else {
            return;
        };
        let Some(job) = self.jobs.done() else {
            return;
        };
        match loaded {
            Some(result) => self.loaded(job.record, result),
            // The log it showed is the last job of its record.
            None if job.work == Work::ShowLog => {}
            #[cfg(feature = "vpn-boot-data")]
            None if job.work == Work::BootData => self.boot_done(),
            None => match killed {
                Some(instance) => self.kill_asked(job.record, instance),
                None => self.torn_down(job.record),
            },
        }
        self.next();
        self.advance();
    }

    /// The worker asked for the end of the instance of `place`: it waits in the record for
    /// its exit notification, which may have come meanwhile.
    fn kill_asked(&mut self, place: usize, instance: Instance) {
        self.entries[place].held = Held::Gone(instance);
        let ended = self.entries[place].ending.as_mut().is_some_and(|e| {
            e.returned = true;
            e.ended
        });
        if ended {
            self.push(Job::new(Work::Teardown, place, &table::table()[place]));
        }
    }

    /// An instance of the record at `place` loaded, or why not, which is a
    /// failure: its thread starts here, once its start data wait in the
    /// entry (`run`).
    fn loaded(&mut self, place: usize, result: Loaded) {
        match result {
            Ok((spawned, dma, msi, holders)) => {
                let instance = Instance::loaded(spawned, dma, msi, holders);
                self.entries[place].held = Held::Running(instance);
                if self.stopping.is_some() {
                    // It loaded while the system stops: it never runs.
                    self.kill_stopping(place, format_args!("loaded as the system stops, killed"));
                } else {
                    self.run(place);
                }
            }
            Err(e) => {
                let what = format_args!("did not load: {e:?}");
                self.failed(place, None, 0, what, Work::Teardown)
            }
        }
        self.begin(place);
    }

    /// The thread of the instance of the record at `place` starts: a
    /// client runs from then on, a service is STARTING until it registers.
    fn run(&mut self, place: usize) {
        let record = &table::table()[place];
        let Some(instance) = self.entries[place].held.running_mut() else {
            return;
        };
        if let Some(Err(e)) = instance.thread.as_ref().map(sys::thread_start) {
            println!("init: {} did not start: {e:?}", record.name);
        }
        let ran = time::now();
        let started = now();
        instance.started = started;
        // The watchdog of a service counts from its start until its
        // REGISTER (spec 13.4); a client has none.
        let watch = record
            .watch()
            .filter(|_| !cfg!(feature = "break-no-start-watch"))
            .map(|w| w.arm(started).in_epoch(self.entries[place].restarts as u16));
        let deadline = watch.map(|w| w.deadline());
        self.stamp(Stamp::Run, place, ran);
        let entry = &mut self.entries[place];
        entry.watch = watch;
        entry.state = if record.is_client() {
            State::Running
        } else {
            State::Starting
        };
        if let Some(at) = deadline {
            self.set_deadline(place, at);
        }
    }

    /// Answers the process service's ADOPT, when one waits, with the first
    /// POSIX record that waits for its process and was not offered yet: the
    /// record's parameters and its start channel (`offer_one`). A start
    /// channel that cannot be made fails the record.
    fn offer(&mut self) {
        // A record whose start channel cannot be made fails, and the next
        // one that waits is offered.
        loop {
            if self.adoption.is_none() || self.stopping.is_some() {
                return;
            }
            let waiting = (0..table::table().len()).find(|&p| {
                let e = &self.entries[p];
                e.adopting && !e.offered
            });
            let Some(place) = waiting else {
                return;
            };
            if self.offer_one(place) {
                return;
            }
        }
    }

    /// Whether the process service ended or broke for good: its record
    /// does not restart, and no ADOPT comes any more.
    fn process_service_over(&self) -> bool {
        table::find(table::table(), table::PROCESS_SERVICE.as_bytes())
            .is_none_or(|p| matches!(self.entries[p].state, State::Ended | State::Broken))
    }

    /// Offers the record at `place` to the waiting ADOPT (`adoption`).
    /// False when its start channel could not be made and the record
    /// failed.
    fn offer_one(&mut self, place: usize) -> bool {
        let mut w = proto_wire::Writer::new();
        let Ok([start, witness]) = self.adoption(place, &mut w) else {
            self.adoption_failed(place, "no start channel");
            return false;
        };
        let pending = self.adoption.take().expect("a waiting ADOPT");
        if pending
            .answer(w.as_bytes(), [start.erase(), witness.erase()])
            .is_ok()
        {
            self.entries[place].offered = true;
        }
        // Else the service went: the next ADOPT offers the record again.
        true
    }

    /// The reply of ADOPT for the POSIX record at `place` in `w`
    /// (proto_init Adoption) with a new ticket, the label of the start
    /// channel B it returns: a copy of init's channel with SEND and
    /// TRANSFER whose slot has the record's priority, as rt::loader::spawn
    /// makes it, so that the process's requests carry the ticket; and the
    /// witness W, a copy with TRANSFER alone and a label of its own, which
    /// the service keeps with the record and closes once the process ended:
    /// its CLIENT_GONE is the end (`closed`). The record waits for ADOPTED
    /// with that ticket. The error of handle_label.
    fn adoption(
        &mut self,
        place: usize,
        w: &mut proto_wire::Writer,
    ) -> Result<[Handle<Channel>; 2], Error> {
        let record = &table::table()[place];
        let ticket = self.labels.next().expect("init gave every label");
        let rights = Rights::SEND | Rights::TRANSFER;
        let start = sys::handle_label(&self.channel, rights, ticket, record.priority)?;
        let witness = self.labels.next().expect("init gave every label");
        let seen = sys::handle_label(&self.channel, Rights::TRANSFER, witness, record.priority)?;
        let adoption = Adoption {
            ticket,
            quota: record.quota,
            handle_limit: record.handle_limit,
            ceiling: record.ceiling,
            priority: record.priority,
            root: record.root,
            cpus: crate::worker::cpus_of(record),
            program: Name::new(record.program.as_bytes()).expect("a checked table has names"),
            free: table::free_of(record),
        };
        // The reply has room for the 64 bytes of an adoption.
        let _ = adoption.write(w);
        self.entries[place].ticket = ticket;
        self.entries[place].witness = witness;
        Ok([start, seen])
    }

    /// REPLACED from the process service: the record of the running
    /// instance with the ticket made an exec, and the body's process, the
    /// handle, is its new one. Init keeps a copy of it with no rights in
    /// place of the old process's, so that the end of the instance is read
    /// from the new one (`ended`). BAD_STATE for another caller, BAD_SIZE
    /// out of the layout, INVALID_ARGS for a ticket no running instance has.
    fn replaced(&mut self, place: usize, r: &mut Request<'_>) -> Answer {
        if table::table()[place].name != table::PROCESS_SERVICE {
            return refuse(Error::BadState);
        }
        let mut body = r.body();
        let Ok(ticket) = body.u64() else {
            return Answer::Status(Status::BadSize);
        };
        if body.finish().is_err() || r.handles.len() != 1 {
            return Answer::Status(Status::BadSize);
        }
        let Ok(process) = r.handles.take::<Process>(0) else {
            return Answer::Status(Status::BadSize);
        };
        let Some(instance) = (0..table::table().len())
            .find(|&p| {
                table::table()[p].is_posix() && self.entries[p].ticket == ticket && ticket != 0
            })
            .and_then(|p| self.entries[p].held.running_mut())
        else {
            return refuse(Error::InvalidArgs);
        };
        match sys::handle_duplicate(&process, Rights::NONE) {
            Ok(watched) => {
                instance.process = watched;
                Answer::Status(Status::Ok)
            }
            Err(e) => refuse(e),
        }
    }

    /// The POSIX record at `place` gets no process: a failure of its
    /// record, with no instance; a process the service made goes with the
    /// service's Abandon.
    fn adoption_failed(&mut self, place: usize, why: &str) {
        let entry = &mut self.entries[place];
        entry.adopting = false;
        entry.offered = false;
        let what = format_args!("did not load: {why}");
        self.failed(place, None, 0, what, Work::Kill);
    }

    /// ADOPT from the instance at `place`: only the process service's, at
    /// most one at a time (BAD_STATE for any other caller, LIMIT_REACHED
    /// for a second); BAD_SIZE for bytes after the header. Init holds it
    /// until a POSIX record waits for its process (`offer`).
    fn adopt(&mut self, place: usize, r: &mut Request<'_>) -> Answer {
        if table::table()[place].name != table::PROCESS_SERVICE {
            return refuse(Error::BadState);
        }
        if r.body().finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        if self.adoption.is_some() || first_adopt_refused() {
            return refuse(Error::LimitReached);
        }
        self.adoption = r.defer();
        self.offer();
        Answer::Deferred
    }

    /// ADOPTED from the process service: the ticket of a record it took
    /// and its status. With status 0, the session, the process and its
    /// thread, init keeps a copy of the process with no rights, gives the
    /// three in the start data under `posix`, `process` and `thread` (and
    /// the identity session, a fourth handle, under `posix-id`) with
    /// the record's resources and arguments (worker::resources,
    /// worker::set_args), and the record runs; the service then starts the
    /// thread. Any other status fails the record. BAD_STATE for another
    /// caller, BAD_SIZE out of the layout, INVALID_ARGS for a ticket no
    /// waiting record has; with status 0, BAD_SIZE without the three
    /// handles and the error of a copy, which fail the record, and the
    /// service kills the process.
    fn adopted(&mut self, place: usize, r: &mut Request<'_>) -> Answer {
        if table::table()[place].name != table::PROCESS_SERVICE {
            return refuse(Error::BadState);
        }
        let mut body = r.body();
        let (Ok(ticket), Ok(status)) = (body.u64(), body.u32()) else {
            return Answer::Status(Status::BadSize);
        };
        if body.finish().is_err() || r.handles.len() > 4 {
            return Answer::Status(Status::BadSize);
        }
        let waiting = (0..table::table().len()).find(|&p| {
            let e = &self.entries[p];
            e.adopting && e.offered && e.ticket == ticket
        });
        let Some(place) = waiting else {
            return refuse(Error::InvalidArgs);
        };
        if status != 0 {
            println!(
                "init: the process service made no process for {}: status {status}",
                table::table()[place].name
            );
            self.adoption_failed(place, "no process of the process service");
            return Answer::Status(Status::Ok);
        }
        let handles = (
            r.handles.take::<Channel>(0),
            r.handles.take::<Process>(1),
            r.handles.take_any(2),
        );
        let (Ok(session), Ok(process), Ok(thread)) = handles else {
            self.adoption_failed(place, "no process of the process service");
            return Answer::Status(Status::BadSize);
        };
        // The fourth, the record's identity session, comes with every
        // record the service makes.
        let identity = r.handles.take::<Channel>(3).ok();
        let instance = match self.posix_instance(place, ticket, session, identity, process, thread)
        {
            Ok(instance) => instance,
            Err(e) => {
                self.adoption_failed(place, "no room for its start data");
                return refuse(e);
            }
        };
        let entry = &mut self.entries[place];
        entry.adopting = false;
        entry.offered = false;
        entry.held = Held::Running(instance);
        self.run(place);
        Answer::Status(Status::Ok)
    }

    /// The instance of the POSIX record at `place` that ADOPTED brought:
    /// a copy of `process` with no rights, and the start data.
    fn posix_instance(
        &self,
        place: usize,
        ticket: u64,
        session: Handle<Channel>,
        identity: Option<Handle<Channel>>,
        process: Handle<Process>,
        thread: Handle<Any>,
    ) -> Result<Instance, Error> {
        let record = &table::table()[place];
        let watched = sys::handle_duplicate(&process, Rights::NONE)?;
        #[cfg(feature = "uart-mirror")]
        if (record.name, record.program) == ("cwrelay", "cwrelay") {
            crate::worker::mirror_reader(&process)?;
        }
        if (record.name, record.program) == ("cwrelay", "cwrelay") {
            crate::worker::status_reader(&process)?;
        }
        #[cfg(feature = "live-ring")]
        if (record.name, record.program) == ("traced", "traced") {
            crate::worker::live_reader(&process)?;
        }
        let mut giver = Giver::new();
        // An empty giver has room for the three and the resources
        // (rt::startup::NAMES_MAX); the checks of the table keep the names
        // apart.
        crate::relay::give(record, &process, &mut giver)?;
        let _ = giver.give("process", process.erase());
        let _ = giver.give("thread", thread);
        let _ = giver.give(table::PROCESS_SERVICE, session.erase());
        if let Some(identity) = identity {
            let _ = giver.give(table::IDENTITY_SESSION, identity.erase());
        }
        crate::worker::resources(record, &mut giver, &self.resource)?;
        // A POSIX record with a budget gets it in its start data (`traced` of the build with
        // `trace` and `cwrelay` run under one): a record with none keeps the start data it had.
        if !record.budgets.is_empty() {
            crate::worker::posix_budgets(record, &mut giver, &self.resource)?;
        }
        crate::worker::set_args(record, self.entries[place].restarts, &mut giver, &[])?;
        Ok(Instance {
            process: watched,
            thread: None,
            cpu: None,
            named: false,
            label: ticket,
            giver,
            dma: [const { None }; table::MAX_DMA],
            msi: None,
            holders: PinHolders::new(),
            channel: None,
            started: 0,
            released: false,
        })
    }

    /// The end of the instance whose label is `label` (its exit
    /// notification): a failure of its record, with the reason of
    /// PROCESS_STATE.
    fn ended(&mut self, label: u64) {
        let killed = |e: &Entry| {
            e.ending
                .as_ref()
                .is_some_and(|i| i.label == label && !i.ended)
        };
        if let Some(place) = self.entries[..table::table().len()].iter().position(killed) {
            self.killed_ended(place, label);
            return;
        }
        let Some(place) = self.caller(label) else {
            return;
        };
        let Some(instance) = self.entries[place].held.take_running() else {
            return;
        };
        // Its threads are gone: what waits of them leaves before the record starts again.
        self.forget_held(label);
        let lived = now().saturating_sub(instance.started);
        let state = sys::process_state(instance.process());
        let code = match state {
            Ok(ProcessState::Exited { code }) => Some(code),
            _ => None,
        };
        let end = End(state, table::table()[place].is_posix());
        if self.stopping.is_some() {
            // The end of an instance while the system stops is what init asked
            // for: no failure and no restart.
            println!("init: {} stopped: {end}", table::table()[place].name);
            self.settle(place, Some(instance), None, Work::Teardown);
            return;
        }
        let what = format_args!("ended: {end}");
        self.failed_with_code(place, Some(instance), lived, code, what, Work::Teardown);
        // The probe of the stop of the VPN image: the second end of the tunnel service is the
        // signal to stop the system, as the power button's service asks for it on EC2.
        #[cfg(feature = "vpn-stop-probe")]
        if table::table()[place].name == table::net::WGD.name {
            self.tunnel_ends += 1;
            if self.tunnel_ends == 2 && self.stopping.is_none() {
                println!("init: probe: the tunnel service ended twice, stopping the system");
                self.begin_stop(proto_init::SHUTDOWN_OFF);
            }
        }
    }

    /// The exit notification of the instance of `place` whose kill was asked: no thread of it
    /// runs, so its device may stop. The teardown follows, or waits for the worker to give
    /// the instance back.
    fn killed_ended(&mut self, place: usize, label: u64) {
        self.forget_held(label);
        let entry = &mut self.entries[place];
        let Some(ending) = entry.ending.as_mut() else {
            return;
        };
        ending.ended = true;
        let returned = ending.returned;
        println!(
            "init: {} ended {} ms after its kill",
            table::table()[place].name,
            now().saturating_sub(ending.asked_at) / MS
        );
        if returned {
            self.push(Job::new(Work::Teardown, place, &table::table()[place]));
        }
    }

    /// The watchdog of the service at `place` found it silent (init::watch):
    /// a failure (`failed`) whose line names the level the worker kills its
    /// instance from, above its ceiling and below its clients (init::work).
    /// Its later exit notification is skipped (`ended`).
    fn silent(&mut self, place: usize, at: u64, reading: Option<watch::Reading>) {
        let record = &table::table()[place];
        let never = record.restart == Restart::Never;
        let essential = record.essential || cfg!(feature = "break-essential-ignored");
        let response = self.entries[place]
            .watch
            .as_mut()
            .map_or(Response::Kill, |w| {
                w.silence(table::IMAGE, never, essential, at)
            });
        // The start of the handling that the next window follows: the lines of a first silence
        // are long and take the port's time, so they are left out of it.
        let mut start = at;
        match response {
            Response::Kill => {}
            Response::Hold { first, .. } => {
                if first {
                    self.describe_silence(place, at);
                    println!(
                        "init: {} is silent and not restarted: kept, its heartbeat is awaited",
                        record.name
                    );
                    start = now();
                }
                self.confirm(place, start, reading);
                return;
            }
            Response::Reset { silent_ns } => {
                if self.stopping.is_none() {
                    println!(
                        "init: {} silent for {} ms and never restarted: resetting the system",
                        record.name,
                        silent_ns / MS
                    );
                    self.begin_stop(SHUTDOWN_RESET);
                }
                let period = record.watch().map_or(0, |w| w.period_ns);
                self.set_deadline(place, at.saturating_add(period));
                return;
            }
        }
        self.describe_silence(place, at);
        let job = Job::new(Work::Kill, place, &table::table()[place]);
        let level = worker_level(Some(job), self.jobs.queue());
        let Some(instance) = self.entries[place].held.take_running() else {
            return;
        };
        let lived = now().saturating_sub(instance.started);
        let what = format_args!("went silent, kill asked from level {level}");
        self.failed(place, Some(instance), lived, what, Work::Kill);
        if cfg!(feature = "probe-stop-at-kill") && record.name == "rp1" && self.stopping.is_none() {
            self.begin_stop(proto_init::SHUTDOWN_OFF);
        }
    }

    /// Before the kill of a silent service: a line of init's clock, the late expiry and what the
    /// kernel says of the service's thread and its budgets, and one of the console driver's
    /// (init::silent). They print only here.
    fn describe_silence(&self, place: usize, at: u64) {
        let late = self.entries[place]
            .watch
            .as_ref()
            .map_or((0, 0), |w| (at.saturating_sub(w.deadline()), w.late()));
        let moment = Moment {
            now_us: at / 1000,
            late_us: late.0 / 1000,
            late_count: late.1,
        };
        self.print_look(place, "silent service", Some(moment), true);
        let named = self.entries[place]
            .held
            .running()
            .is_some_and(|instance| instance.named);
        println!(
            "init: the thread above {}; run since the nudge:{}",
            if named {
                "sends the heartbeats"
            } else {
                "is the service's first"
            },
            RanSince(self, place)
        );
        let driver = table::table().iter().position(|r| r.log);
        if let Some(driver) = driver.filter(|&d| d != place) {
            self.print_look(driver, "console driver", None, false);
        }
    }

    /// The line of what the kernel says of the thread of the instance of `place` that runs, and of
    /// the record's budgets.
    fn print_look(&self, place: usize, role: &str, moment: Option<Moment>, diag: bool) {
        let record = &table::table()[place];
        let thread = self.entries[place]
            .held
            .running()
            .and_then(|instance| instance.thread.as_ref())
            .and_then(|thread| {
                let info = sys::thread_info(thread).ok()?;
                let (ran, preempts) = sys::thread_ran_preempts(thread).ok()?;
                Some(ThreadLook {
                    state: info.state,
                    base: info.base,
                    level: info.priority,
                    ran_us: time::ticks_to_ns(ran) / 1000,
                    preempts,
                })
            });
        let mut looks = [BudgetLook::EMPTY; table::START_DATA_MAX];
        let mut count = 0;
        for (index, b) in record
            .budgets
            .iter()
            .take(table::START_DATA_MAX)
            .enumerate()
        {
            if let Some(info) = crate::worker::kernel_budget(place, index) {
                let us = |ticks| time::ticks_to_ns(ticks) / 1000;
                looks[count] = BudgetLook {
                    name: b.name,
                    budget_us: us(info.budget),
                    period_us: us(info.period),
                    left_us: us(info.left),
                    low: info.low,
                    state: info.state,
                    overruns: info.overruns,
                    pending: info.pending,
                };
                count += 1;
            }
        }
        let (cpus, up, init_cpu) = if diag {
            read_cpus()
        } else {
            ([CpuSleep::default(); DIAG_CPUS], 0, None)
        };
        let nudged = self.nudged.filter(|(p, _)| *p == place).map(|(_, n)| n);
        let second = diag.then(|| self.read_place(place)).flatten();
        let diag = diag.then(|| {
            let (refused, last) = self.entries[place]
                .watch
                .as_ref()
                .map_or((0, None), |w| w.beats_refused());
            let channel = self.entries[place]
                .held
                .running()
                .and_then(|instance| instance.channel.as_ref())
                .and_then(|channel| sys::channel_info(channel).ok())
                .map(|c| ChannelLook {
                    queued: c.queued,
                    receivers: c.receivers,
                });
            let (registered, answered) = self.entries[place]
                .watch
                .as_ref()
                .map_or((None, None), |w| w.marks());
            // The readings at the silence stand on their own: the note of the nudge is one
            // place for all records, and another service's first miss may have taken it.
            let timers = second.and_then(|r| {
                let first = read_timers(&self.resource, r.place.cpu)?;
                let again = read_timers(&self.resource, r.place.cpu)?;
                let period = record.watch().map(|w| w.period_ns);
                let due = last
                    .or_else(|| self.entries[place].watch.as_ref().and_then(|w| w.marks().0))
                    .zip(period)
                    .map(|(at, period)| time::ns_to_ticks(at.saturating_add(period)));
                Some(TimersLook {
                    first,
                    second: again,
                    beat: Beat {
                        level: thread.map_or(0, |t| t.base),
                        due,
                        waits: thread
                            .zip(channel)
                            .map(|(t, c)| t.state == ThreadState::Receiving && c.queued == 0),
                        refused,
                        min_age: time::ns_to_ticks(OVERDUE_US * 1000),
                    },
                    to_us: |ticks| time::ticks_to_ns(ticks) / 1000,
                })
            });
            Diag {
                registered_us: registered.map(|ns| ns / 1000),
                connect_answered_us: answered.map(|ns| ns / 1000),
                held_us: self.entries[place]
                    .watch
                    .as_ref()
                    .and_then(|w| w.held_for(now()))
                    .map(|ns| ns / 1000),
                refused,
                last_beat_us: last.map(|ns| ns / 1000),
                channel,
                init_cpu,
                cpus: &cpus[..up],
                nudged,
                place: Some(PlaceLook {
                    first: nudged.and_then(|n| n.place),
                    second,
                    min_gap_ticks: time::ns_to_ticks(STUCK_GAP_US * 1000),
                    to_us: |ticks| time::ticks_to_ns(ticks) / 1000,
                }),
                timers,
            }
        });
        let look = Look {
            name: record.name,
            role,
            cpus: record.cpus,
            moment,
            thread,
            budgets: &looks[..count],
            diag,
        };
        println!("{look}");
    }

    /// A failure of the record at `place` (spec 13.4, 16.2): `gone`, what
    /// is left of its instance that lived `lived` ns, if any, goes to the
    /// worker for `work`, its teardown or kill; `what` says what happened.
    /// Init prints one line with it and its decision: a record whose
    /// policy is never ends, one that failed BREAK_AFTER times within
    /// WINDOW_NS is broken, and the CONNECT requests that wait for either
    /// get PEER_CLOSED; any other starts again after the pause of
    /// init::restart, on its timer, and once its teardown or kill is done.
    fn failed(
        &mut self,
        place: usize,
        gone: Option<Instance>,
        lived: u64,
        what: fmt::Arguments,
        work: Work,
    ) {
        self.failed_with_code(place, gone, lived, None, what, work);
    }

    /// `failed` for an instance that exited with `code` (None when it did not exit): a record with
    /// a `broken_after` rule is marked broken when that code repeats.
    fn failed_with_code(
        &mut self,
        place: usize,
        gone: Option<Instance>,
        lived: u64,
        code: Option<u64>,
        what: fmt::Arguments,
        work: Work,
    ) {
        let name = table::table()[place].name;
        let now = now();
        // A search past its bound ends: the record is broken, the clients it kept waiting are
        // refused and go on without it, and the teardown stops the controller.
        if self.stopping.is_none()
            && resolve::looking(place)
            && resolve::search_ends(
                self.entries[place].search_since,
                code,
                resolve::has_next(place),
                time::now(),
                time::ticks_to_ns,
            )
            && !cfg!(feature = "break-search-unbounded")
        {
            println!(
                "init: {name} {what}; broken: not found within {} s, its clients go on without it",
                resolve::SEARCH_NS / S
            );
            resolve::settle();
            self.settle(place, gone, Some(Verdict::Broken), work);
            return;
        }
        // A controller with another name is no failure: no pause, and no count towards broken.
        if code == Some(resolve::NOT_THIS_VOLUME)
            && self.stopping.is_none()
            && resolve::has_next(place)
        {
            println!("init: {name} {what}; not the data volume, the next function");
            let entry = &mut self.entries[place];
            entry.move_on = true;
            if entry.first_miss == 0 {
                entry.first_miss = now;
            }
            let at_once = Verdict::Restart { pause_ns: 0 };
            self.settle(place, gone, Some(at_once), work);
            return;
        }
        // While the system stops no record restarts.
        let verdict = if self.stopping.is_some() {
            None
        } else {
            self.accrue(place, now, lived, code)
        };
        match verdict {
            None => println!("init: {name} {what}, not restarted"),
            Some(Verdict::Broken) if self.exit_streak(place).is_some() => {
                let (code, times) = self.exit_streak(place).unwrap_or_default();
                println!(
                    "init: {name} {what}; exit code {code} {times} times in a row, marked broken"
                )
            }
            Some(Verdict::Broken) => println!(
                "init: {name} {what}; broken: {BREAK_AFTER} failures in {} s",
                WINDOW_NS / S
            ),
            Some(Verdict::Restart { pause_ns }) => {
                println!("init: {name} {what}; restarts in {} ms", pause_ns / MS)
            }
        }
        self.settle(place, gone, verdict, work);
    }

    /// The exit code and the count of the streak that marked the record at `place` broken: it has
    /// a `broken_after` rule and its last failures were that exit code as many times as the rule
    /// says.
    fn exit_streak(&self, place: usize) -> Option<(u64, u32)> {
        let (code, times, _) = table::table()[place].broken_after?;
        let seen = self.entries[place].failures.same_code();
        (seen >= times).then_some((code, seen))
    }

    /// Records a failure of the record at `place` at `now`, of an instance
    /// that lived `lived` ns: a verdict for a record that restarts, None
    /// for one whose policy is never (init::restart).
    fn accrue(&mut self, place: usize, now: u64, lived: u64, code: Option<u64>) -> Option<Verdict> {
        let record = &table::table()[place];
        match record.restart {
            Restart::Always => Some(self.entries[place].failures.failed_following(
                now,
                lived,
                code,
                record.broken_after,
                record.follows_exit,
            )),
            Restart::Never => None,
        }
    }

    /// Settles a failure of the record at `place`: `gone`, its instance if
    /// any, waits for the worker's `work` (teardown or kill); the record
    /// ends or is marked broken, its waiting CONNECT requests getting
    /// PEER_CLOSED, or it starts again after `verdict`'s pause on its timer,
    /// once the work is done (`torn_down`).
    fn settle(
        &mut self,
        place: usize,
        gone: Option<Instance>,
        verdict: Option<Verdict>,
        work: Work,
    ) {
        let now = now();
        let record = &table::table()[place];
        // `cwrelay` is never restarted: whatever ended it, nothing holds the receiving end of the
        // channel of spans any more, and `traced` must see the channel close.
        if record.name == "cwrelay" && verdict.is_none() {
            crate::relay::release_receiver();
        }
        let entry = &mut self.entries[place];
        // Its READY goes with the instance, and its own record stands at its
        // gate again for the next start; the records that wait for it and
        // had no READY start now (init::waits).
        let had_ready = mem::replace(&mut entry.ready, false);
        entry.passed = false;
        let teardown = gone.is_some();
        if let Some(instance) = gone.as_ref()
            && work == Work::Kill
            // The deliberate break `break-end-not-awaited`: nothing waits for the end.
            && !cfg!(feature = "break-end-not-awaited")
        {
            entry.ending = Some(Ending {
                label: instance.label,
                ended: false,
                returned: false,
                asked_at: now,
                restart_at: None,
                abandoned: false,
                told: false,
            });
        }
        if let Some(instance) = gone {
            entry.held = Held::Gone(instance);
        }
        entry.watch = None;
        self.publish_drives();
        let entry = &mut self.entries[place];
        entry.adopting = false;
        entry.offered = false;
        let mut dropped = [const { None }; WAITING_MAX];
        let deadline = match verdict {
            None => {
                entry.state = State::Ended;
                dropped = mem::replace(&mut entry.waiting, [const { None }; WAITING_MAX]);
                None
            }
            Some(Verdict::Broken) => {
                entry.state = State::Broken;
                dropped = mem::replace(&mut entry.waiting, [const { None }; WAITING_MAX]);
                None
            }
            Some(Verdict::Restart { pause_ns }) => {
                // A move to the next function is no restart of the service.
                if !entry.move_on {
                    entry.restarts = entry.restarts.saturating_add(1);
                }
                if let Some(page) = self.status
                    && !cfg!(feature = "break-restart-silent")
                {
                    page.set_restarts(place, u64::from(entry.restarts));
                }
                entry.waited = pause_ns;
                entry.state = if teardown {
                    State::Stopping
                } else {
                    State::Paused
                };
                Some(now.saturating_add(pause_ns))
            }
        };
        self.release_waiting(dropped);
        if let Some(ending) = self.entries[place].ending.as_mut()
            && teardown
        {
            // The pause waits for the end, and the record's timer has nothing to say until
            // then: its level is below the worker's, which may stay in the kill.
            ending.restart_at = deadline;
            self.entries[place].deadline = None;
            self.arm_ending();
        } else if let Some(at) = deadline {
            self.set_deadline(place, at);
        }
        if teardown {
            self.push(Job::new(work, place, record));
        }
        if !had_ready {
            self.gates(place, false);
        }
        // With the process service ended or broken for good, the POSIX
        // records that wait for their processes get none; a service that
        // restarts asks for them again.
        let over = matches!(self.entries[place].state, State::Ended | State::Broken);
        if record.name == table::PROCESS_SERVICE {
            self.adoption = None;
            for p in 0..table::table().len() {
                if over && self.entries[p].adopting {
                    self.adoption_failed(p, "the process service ended");
                } else {
                    self.entries[p].offered = false;
                }
            }
        }
    }

    /// The teardown of the instance of the record at `place` is done: a
    /// record that restarts loads once its pause is over, and waits for it
    /// otherwise; the console's driver, the record with `log`, that is
    /// broken or ended gets what is left of the kernel log shown by the
    /// worker at WORKER_IDLE (spec 13.4, 16.3).
    fn torn_down(&mut self, place: usize) {
        // While the system stops nothing starts again: a record that was killed before the
        // stop began is done once torn down.
        // The deliberate break `break-stop-keeps-pause`: its pause goes on.
        let stops = self.stopping.is_some() && !cfg!(feature = "break-stop-keeps-pause");
        if let Some(ending) = self.entries[place].ending.take() {
            match ending.restart_at {
                Some(at) if !stops => self.set_deadline(place, at),
                _ => self.entries[place].deadline = None,
            }
        }
        if crate::worker::take_stuck(place) {
            let entry = &mut self.entries[place];
            entry.state = State::Broken;
            let dropped = mem::replace(&mut entry.waiting, [const { None }; WAITING_MAX]);
            entry.deadline = None;
            self.release_waiting(dropped);
            println!(
                "init: {} did not stop; broken, its DMA memory stays with init",
                table::table()[place].name
            );
        }
        let entry = &mut self.entries[place];
        if matches!(entry.state, State::Broken | State::Ended) && table::table()[place].log {
            // Ceiling 0: the worker goes to WORKER_IDLE for it (init::work).
            let job = Job {
                work: Work::ShowLog,
                record: place,
                ceiling: 0,
            };
            self.push(job);
            return;
        }
        if entry.state != State::Stopping {
            return;
        }
        if stops {
            entry.state = State::Ended;
            entry.deadline = None;
            return;
        }
        // The device of the function before is stopped and confirmed here (a stuck one left the
        // record broken above): only now does the record name the next.
        if mem::take(&mut entry.move_on) {
            resolve::advance();
            let record = &table::table()[place];
            println!(
                "init: {} takes function #{}",
                record.name,
                resolve::current_index()
            );
        }
        let entry = &mut self.entries[place];
        if entry.deadline.is_some_and(|at| !time::reached(at)) {
            entry.state = State::Paused;
        } else {
            entry.deadline = None;
            self.launch(place);
        }
    }

    /// An expiry of the timer of the record at `place` (its label names it,
    /// `timed`): a record that waits for its pause or its quota starts; a
    /// service whose watchdog deadline came is marked suspect, then silent
    /// at the next expiry one period later, if that one is on time, up to a
    /// cap on late ones (init::watch). An expiry before the deadline is
    /// stale (spec 10). Init acts on this record alone: a record whose
    /// timer is masked by a higher service does not come here until that
    /// service lets the processor down to its slot.
    fn expired(&mut self, place: usize) {
        let now = now();
        let entry = &mut self.entries[place];
        if !entry.deadline.is_some_and(time::reached) {
            return;
        }
        // A record that got the notice has the deadline of the stop; one that
        // did not keeps its watchdog (shutdown::Stop::expiry).
        if let Some(stop) = self.stopping
            && stop.expiry(place) == Expiry::Deadline
        {
            entry.deadline = None;
            self.stop_expired(place);
            return;
        }
        // A record at its gate: the deadline of its waits.
        if let Some(gate) = entry.gate {
            if let Step::Start(why) = gate.expired(now) {
                self.release(place, why);
            }
            return;
        }
        match entry.state {
            State::Paused | State::Quota => {
                entry.deadline = None;
                self.launch(place);
            }
            State::Starting | State::Running => {
                // The planted slowness of the probe `watch-slow`: a machine where the calls of
                // one expiry take 80 ms.
                if cfg!(feature = "table-watch-slow") {
                    spin_for(80 * MS);
                }
                // A CONNECT init holds back pauses the watchdog while the thread that beats
                // waits for the answer.
                let paused = entry.watch.as_ref().is_some_and(Watched::paused);
                let blocked = !paused || self.loop_awaits_reply(place);
                // A suspect service is judged by what its beating thread had since the window
                // began (watch::Reading); a first miss judges nothing and reads after the nudge.
                let suspect = self.entries[place]
                    .watch
                    .as_ref()
                    .is_some_and(Watched::suspect);
                let reading = if suspect { self.reading(place) } else { None };
                let watch = self.entries[place].watch.as_mut();
                let busy_before = watch.as_ref().map_or(0, |w| w.busy());
                let held_before = watch.as_ref().map_or(0, |w| w.held_by_init_ns());
                let expired = watch.map(|w| {
                    let action = w.expired_first_read(now, blocked, reading);
                    if held_before == 0 && w.held_by_init_ns() > 0 {
                        println!(
                            "init: {} is not judged: init itself held its CPU",
                            table::table()[place].name
                        );
                    }
                    (action, w.busy())
                });
                if let Some((_, busy)) = expired
                    && busy > busy_before
                {
                    println!(
                        "init: {} missed its heartbeat while others held its CPUs: one period more ({busy} in a row)",
                        table::table()[place].name
                    );
                }
                match expired.map(|(e, _)| e) {
                    Some((Action::Suspect { .. }, first)) => {
                        // The first miss: a nudge, so that the line of a silence that follows
                        // has the answer of the service's heartbeat before it. The snapshot of
                        // the machine costs calls for each record, so it is taken for one
                        // suspect at a time.
                        let reading = if first {
                            if self.other_suspect(place) {
                                // A note of an earlier miss of this record would tell of this one.
                                if self.nudged.is_some_and(|(p, _)| p == place) {
                                    *self.nudged = None;
                                }
                                self.nudge(place);
                            } else {
                                self.nudge_and_note(place);
                            }
                            self.reading(place)
                        } else {
                            reading
                        };
                        self.confirm(place, now, reading);
                    }
                    Some((Action::Paused { .. }, _)) => self.confirm(place, now, reading),
                    Some((Action::Silent, _)) => self.silent(place, now, reading),
                    _ => {}
                }
            }
            _ => {}
        }
    }

    /// The time all threads of the instance at `place` have run, in ns (the kernel's sum for the
    /// process, the threads that ended included); None when it cannot be read. The line of a
    /// silence tells what each service ran since the nudge with it.
    fn ran_ns(&self, place: usize) -> Option<u64> {
        let process = &self.entries[place].held.running()?.process;
        let ran = sys::process_time(process).ok()?;
        Some(time::ticks_to_ns(ran))
    }

    /// Whether a service besides the one at `place` is suspect and not yet told of: one kept in
    /// its silence stays suspect for good.
    fn other_suspect(&self, place: usize) -> bool {
        let others = self.entries.iter().enumerate().filter(|&(p, _)| p != place);
        others
            .filter_map(|(_, e)| e.watch.as_ref())
            .any(|w| w.suspect() && !w.kept_silent())
    }

    /// What judges the service of `place` (watch::Reading): the CPU of its beating thread, read
    /// once for the instance, the sleep of that CPU, the run time of the thread, and init's own
    /// where it stands on the same CPU. None when init holds no thread of it or a call failed.
    fn reading(&mut self, place: usize) -> Option<watch::Reading> {
        let instance = self.entries[place].held.running_mut()?;
        let thread = instance.thread.as_ref()?;
        let cpu = match instance.cpu {
            Some(cpu) => u64::from(cpu),
            None => {
                let cpu = sys::thread_place(thread, &self.resource).ok()?.cpu;
                instance.cpu = u8::try_from(cpu).ok();
                cpu
            }
        };
        // Every thread of a record in the band stands on the one CPU of its budget: what another of
        // them took of it, the service had, so one that hangs there is no reason to wait longer.
        let whole =
            table::in_band(&table::table()[place]) && !cfg!(feature = "break-watch-band-thread");
        let ran = if whole {
            sys::process_time(&instance.process)
        } else {
            sys::thread_ran(thread)
        }
        .ok()
        .map(time::ticks_to_ns);
        let here = sys::cpu_info(cpu).ok()?;
        let init = if here.current == cpu {
            time::ticks_to_ns(sys::thread_ran(&self.thread).ok()?)
        } else {
            0
        };
        // The mask and the count of the CPUs serve the planted `break-watch-mask-spare` alone.
        let up = usize::try_from(here.cpus).unwrap_or(1).max(1);
        let (mask, _) = table::on_cpus(table::table()[place].cpus, abi::first_cpus(up));
        let slept = |n: usize| {
            let info = sys::cpu_info(n as u64).ok()?;
            Some(time::ticks_to_ns(info.idle))
        };
        watch::Reading::of(cpu as usize, mask, slept, ran, init)
    }

    /// Arms the window that follows the handling of the expiry of `place` which began at
    /// `start`, from the end of that handling (watch::Watched::confirm_from).
    fn confirm(&mut self, place: usize, start: u64, reading: Option<watch::Reading>) {
        let watched = self.entries.iter().filter(|e| e.watch.is_some()).count();
        let end = now();
        let Some(watch) = self.entries[place].watch.as_mut() else {
            return;
        };
        let deadline = watch.confirm_from(end, end.saturating_sub(start), watched, reading);
        self.set_deadline(place, deadline);
    }

    /// Whether the first thread of the instance at `place` waits for a reply: the state
    /// AWAITING_REPLY. A thread that cannot be read does not. The first thread beats in every
    /// service but the network one, whose first thread parks for life and so waits for none.
    /// The thread of netd that beats and names itself makes no CONNECT after its REGISTER, and
    /// a CONNECT of another of its threads leaves the beat going, so no pause of netd's
    /// watchdog is needed.
    fn loop_awaits_reply(&self, place: usize) -> bool {
        self.entries[place]
            .held
            .running()
            .filter(|instance| !instance.named)
            .and_then(|instance| instance.thread.as_ref())
            .and_then(|thread| sys::thread_info(thread).ok())
            .is_some_and(|info| info.state == ThreadState::AwaitingReply)
    }

    /// A CONNECT of the service at `client` that init held back is answered or dropped: its
    /// watchdog, paused for it, starts over from now once no other is held.
    fn resumed(&mut self, client: u8, epoch: u16) {
        let (client, now) = (usize::from(client), now());
        let at = self.entries[client]
            .watch
            .as_mut()
            .and_then(|w| w.resume(now, epoch));
        if let Some(at) = at {
            self.set_deadline(client, at);
        }
    }

    /// The held CONNECT requests of a record that ended or broke: dropped (their clients get
    /// PEER_CLOSED), and the watchdogs of the clients start over.
    fn release_waiting(&mut self, dropped: [Option<Waiting>; WAITING_MAX]) {
        for (pending, _, _, client, epoch) in dropped.into_iter().flatten() {
            drop(pending);
            self.resumed(client, epoch);
        }
    }

    /// The notification of an overrun of a budget of the table (init::overrun):
    /// counts it, and writes the lines of the journal that are due.
    /// The work is a lookup and a few additions, whatever the count is.
    fn overran(&mut self, n: Notice) {
        for line in self
            .overruns
            .note(n.label, n.count, now())
            .into_iter()
            .flatten()
        {
            Self::write_line(line);
        }
        if let Some((place, index)) = init::overrun::decode(n.label) {
            self.show(place, index);
        }
        if let (Some(page), Some((place, _))) = (self.status, init::overrun::decode(n.label))
            && let Some(record) = table::table().get(place)
        {
            let total = (0..record.budgets.len()).fold(0u64, |sum, i| {
                sum.saturating_add(self.overruns.total(place, i))
            });
            page.set_overruns(place, total);
        }
    }

    /// The lines that are due with no notification (`Overruns::flush`), at
    /// the heartbeat of the record at `place`: under the rule of the probes
    /// the tail of that record's budgets; under the rule of long spells, once
    /// in each window, what the closed windows bring for any budget.
    fn flush_overruns(&mut self, place: usize) {
        let now = now();
        if init::overrun::RULE == Rule::Windows {
            self.flush_record(place, now);
        } else if self.overruns.turned(now) {
            for place in 0..table::table().len() {
                self.flush_record(place, now);
            }
        }
    }

    fn flush_record(&mut self, place: usize, now: u64) {
        for index in 0..table::table()[place].budgets.len() {
            for line in self.overruns.flush(place, index, now).into_iter().flatten() {
                Self::write_line(line);
            }
            self.show(place, index);
        }
    }

    /// The figures of budget `index` of the record at `place` on the page of the time budgets.
    fn show(&self, place: usize, index: usize) {
        let (Some(page), Some(cell)) = (self.shown, self.cells.of(place, index)) else {
            return;
        };
        if !cfg!(feature = "break-budgets-silent") {
            let total = self.overruns.total(place, index);
            page.set(cell, total, self.overruns.spell_on(place, index));
        }
    }

    /// The line of the journal for `line`. The notifications give a lower
    /// bound of the overruns ("at least"); under the rule of the probes the
    /// kernel's own count of the latest budget of the record follows when
    /// init can read it. The forms are read by xtask (`init_lines`).
    fn write_line(line: init::overrun::Line) {
        let record = table::table().get(line.place);
        let budget = record.and_then(|r| r.budgets.get(line.index));
        let (Some(record), Some(budget)) = (record, budget) else {
            return;
        };
        let (name, budget, total) = (record.name, budget.name, line.total);
        match line.what {
            What::Window { since } => {
                // The kernel's own count, when init can read it.
                let kernel = crate::worker::kernel_overruns(line.place, line.index);
                println!(
                    "init: {name} budget {budget}: at least {since} overruns, at least {total} in all{}",
                    Part(kernel, |f, k| write!(f, ", kernel counts {k}")),
                );
            }
            What::Began { overruns, untold } => println!(
                "init: {name} budget {budget}: overrunning for {} s, at least {overruns} overruns in that time, {total} in all{}",
                SPELL_WINDOWS * (init::overrun::WINDOW_NS / 1_000_000_000),
                Part((untold > 0).then_some(untold), |f, k| write!(
                    f,
                    ", {k} earlier spells not reported"
                )),
            ),
            What::Ended { seconds } => println!(
                "init: {name} budget {budget}: overrun ended after {seconds} s, at least {total} in all"
            ),
        }
    }

    /// The place of the record whose timer carries `label` (spec 13.4).
    fn timed(&self, label: u64) -> Option<usize> {
        let timed = |e: &Entry| e.timer_label == label;
        self.entries[..table::table().len()].iter().position(timed)
    }

    /// The place of the record whose instance has `label`.
    fn caller(&self, label: u64) -> Option<usize> {
        let named = |e: &Entry| e.held.running().is_some_and(|i| i.label == label);
        self.entries[..table::table().len()].iter().position(named)
    }

    /// START: the next piece of the start data of the instance at `place`.
    /// A reply that failed changes nothing here: the end of the instance
    /// comes as its exit notification.
    fn start_data(&mut self, place: usize, r: &mut Request<'_>) -> Answer {
        let instance = self.entries[place].held.running_mut();
        if let (Some(instance), Some(token)) = (instance, r.token()) {
            // A request of this method: Giver never gives it back.
            let _ = instance.giver.answer(r.bytes(), token);
        }
        Answer::Deferred
    }

    /// REGISTER from the instance at `place`: BAD_STATE unless it is a
    /// service that has not registered; BAD_SIZE for bytes after the
    /// header; ACCESS_DENIED unless it brought one handle, a channel with
    /// SEND, NOTIFY, DUPLICATE and TRANSFER and without RECEIVE, whose copy
    /// would keep the service's channel open after it ended (spec 13.4), or
    /// two such channels when the record declares a thread for its first line
    /// (`table::line_thread`): the second is where that line is bound.
    /// The reply names the windows and bindings of the record (`objects`);
    /// the service runs from then on, and the CONNECT requests that wait
    /// for it get their sessions.
    fn register(&mut self, place: usize, r: &mut Request<'_>) -> Answer {
        let record = &table::table()[place];
        if record.is_client() || self.entries[place].state != State::Starting {
            return refuse(Error::BadState);
        }
        if r.body().finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        let rights = Rights::SEND | Rights::NOTIFY | Rights::DUPLICATE | Rights::TRANSFER;
        // One channel, or two: the second is where the first binding of the
        // record is made (`objects`).
        let fits = (1..=2).contains(&r.handles.len())
            && (0..r.handles.len()).all(|i| {
                matches!(r.handles.info(i), Some((ObjectKind::Channel, got))
                    if got.contains(rights) && !got.contains(Rights::RECEIVE))
            });
        let Some(channel) = fits.then(|| r.handles.take::<Channel>(0).ok()).flatten() else {
            return refuse(Error::AccessDenied);
        };
        // The second channel only for a record that declares it.
        if r.handles.len() == 2 && !table::line_thread(record) {
            return refuse(Error::AccessDenied);
        }
        let bound = if r.handles.len() == 2 {
            match r.handles.take::<Channel>(1) {
                Ok(bound) => Some(bound),
                Err(_) => return refuse(Error::AccessDenied),
            }
        } else {
            None
        };
        let mut reply = RegisterReply {
            names: [None; START_NAMES],
        };
        let mut handles = Outgoing::new();
        let held = self.entries[place]
            .held
            .running()
            .and_then(|i| i.msi.as_ref());
        if let Err(e) = self.objects(
            record,
            &channel,
            bound.as_ref(),
            held,
            &mut reply,
            &mut handles,
        ) {
            return refuse(e);
        }
        if let Err(status) = reply.write(r.reply()) {
            return Answer::Status(status);
        }
        let entry = &mut self.entries[place];
        if let Some(instance) = entry.held.running_mut() {
            instance.channel = Some(channel);
        }
        entry.state = State::Running;
        #[cfg(feature = "vpn-boot-data")]
        let netd_registered = record.name == table::NET_SERVICE;
        // From REGISTER on, the watchdog counts the heartbeats (spec 13.4); a CONNECT of the
        // service that init still holds back stays held.
        let at = now();
        let deadline = record.watch().map(|w| {
            let mut armed = entry
                .watch
                .unwrap_or_else(|| w.arm(at).in_epoch(entry.restarts as u16));
            let deadline = armed.register(at);
            entry.watch = Some(armed);
            deadline
        });
        // The clients of a record that still looks for its function wait for its READY.
        if !resolve::looking(place) {
            self.answer_waiting(place);
        }
        if let Some(at) = deadline {
            self.set_deadline(place, at);
        }
        #[cfg(feature = "vpn-boot-data")]
        if netd_registered {
            self.boot_registered();
        }
        Answer::Reply(handles)
    }

    /// The windows and the bindings of `record`, the windows first, for the
    /// service whose registered channel is `channel`: their names in
    /// `reply` and their handles in `handles`, in one order (spec 13.4). A
    /// binding goes through `channel` (or a session of it with the label of
    /// the binding, for a record with more than one) with a slot at the
    /// service's base priority. A window carries MAP_READ, MAP_WRITE and
    /// TRANSFER (and DUPLICATE when `Window::duplicate`), a binding MANAGE
    /// and TRANSFER: init keeps no copy, and each lives as long as its one
    /// handle. On a machine without MSI (`worker::msi_device`) the bindings
    /// of events are left out, name and handle, with one line, and the driver
    /// polls; netd on virtio-net with MSI-X (`NETD_ITS`, a record of the probes) needs its vector and
    /// ends. The errors are those of the calls.
    fn objects(
        &self,
        record: &Record,
        channel: &Handle<Channel>,
        bound: Option<&Handle<Channel>>,
        held: Option<&Handle<MsiDevice>>,
        reply: &mut RegisterReply,
        handles: &mut Outgoing,
    ) -> Result<(), Error> {
        // The windows of the start data (`table::is_start_window`) are not in the reply. The
        // line says so: a service that asks the reply for one of them ends with no other word.
        for w in record.windows.iter().filter(|w| table::is_start_window(w)) {
            let why = if w.at == At::Framebuffer {
                "it is the frame buffer"
            } else if w.write_combine {
                "it is write-combined"
            } else {
                "it lies over MSI-X"
            };
            rt::println!(
                "init: {} {}: not in the reply to REGISTER, {why}: it goes in the start data",
                record.name,
                w.name
            );
        }
        let own = || record.windows.iter().filter(|w| table::is_in_reply(w));
        // The checks of the table keep the names within one reply.
        let mut names = reply.names.iter_mut();
        let mut named = |name: &str| {
            if let Some(slot) = names.next() {
                *slot = Name::new(name.as_bytes()).ok();
            }
        };
        for w in own() {
            named(w.name);
            let window = sys::device_window_create(&self.resource, w.base, w.len, 0)?;
            let mut rights = Rights::MAP_READ | Rights::MAP_WRITE | Rights::TRANSFER;
            if w.duplicate {
                rights = rights | Rights::DUPLICATE;
            }
            let only = sys::handle_duplicate(&window, rights)?;
            drop(window);
            let _ = handles.push(only.erase());
        }
        // The bindings of a record with more than one are made through a
        // session of the channel with the label of each
        // (table::binding_label): the kernel gives the interrupts of a
        // line the label of the handle it was bound through, and the service
        // tells its lines apart. The session goes right after; the binding
        // keeps its label. The exception is the first line of a record that
        // declares a thread for it (`table::binding_route`).
        // The MSI device of the record's function, made at its first event;
        // each binding of an event keeps it, so init's handle goes after the
        // loop.
        // The MSI device an instance with a write-combined window has since its start (`held`),
        // which init keeps, serves its events as well.
        let mut msi = None;
        let mut without_msi = false;
        for (i, b) in record.bindings.iter().enumerate() {
            let (through, priority, session) =
                match (table::binding_route(record, i, bound.is_some()), bound) {
                    // The first line of a record that declares a thread for it
                    // goes through the second channel, at the record's ceiling:
                    // the interrupts reach a thread of that level on their own.
                    (table::Through::Bound, Some(bound)) => (bound, record.ceiling, None),
                    (table::Through::BoundLabelled(label), Some(bound)) => {
                        let session =
                            sys::handle_label(bound, Rights::NOTIFY, label, record.ceiling)?;
                        (bound, record.ceiling, Some(session))
                    }
                    (table::Through::Labelled(label), _) => {
                        let session =
                            sys::handle_label(channel, Rights::NOTIFY, label, record.priority)?;
                        (channel, record.priority, Some(session))
                    }
                    _ => (channel, record.priority, None),
                };
            let through = session.as_ref().unwrap_or(through);
            let bound = match b.event() {
                // The event's LPI goes to the first CPU of the record.
                Some((rid, event)) => {
                    let device = match held.or(msi.as_ref()) {
                        Some(device) => device,
                        None if without_msi => continue,
                        None => match worker::msi_device(record, &self.resource, rid)? {
                            Some(device) => msi.insert(device),
                            None => {
                                without_msi = true;
                                rt::println!(
                                    "init: {}: the machine has no MSI, its events are left out",
                                    record.name
                                );
                                continue;
                            }
                        },
                    };
                    let cpu = record.cpus.trailing_zeros();
                    sys::irq_bind_event(device, event, through, priority, cpu)?.binding
                }
                None => match sys::irq_bind(&self.resource, b.line, through, priority, b.edge) {
                    Ok(bound) => bound,
                    Err(e) => {
                        table::aws::refused_line(record, e)?;
                        rt::println!("init: {} {}: no interrupt: {e:?}", record.name, b.name);
                        continue;
                    }
                },
            };
            drop(session);
            let only = sys::handle_duplicate(&bound, Rights::MANAGE | Rights::TRANSFER)?;
            drop(bound);
            named(b.name);
            let _ = handles.push(only.erase());
        }
        Ok(())
    }

    /// CONNECT from the instance at `place` (spec 13.4): BAD_SIZE for a
    /// request that is no name; ACCESS_DENIED for a name its record may not
    /// connect to; PEER_CLOSED for a service that is broken or ended; a
    /// session with the service when its registered channel is open
    /// (`session`); otherwise the request waits for the service to
    /// register, at most WAITING_MAX for one service, and LIMIT_REACHED
    /// past them.
    fn connect(&mut self, place: usize, r: &mut Request<'_>) -> Answer {
        let Ok(Connect { name }) = Connect::read(r.body()) else {
            return Answer::Status(Status::BadSize);
        };
        // A stopping system gives no new session.
        if !shutdown::connect_allowed(self.stopping.is_some()) {
            return refuse(Error::BadState);
        }
        let client = &table::table()[place];
        // The layer session of the RAM service is the RAM service under another name and
        // another mark, for the one client the table names (table::LAYER_CLIENTS).
        let layers = table::layer_grant(client, name.as_bytes());
        let name = if layers {
            Name::new(table::RAM_SERVICE.as_bytes()).expect("a checked table has names")
        } else {
            name
        };
        // The sessions of the process service come in start data; a
        // service of VOUCHERS gets one of its own, a notary session, whose
        // label says so (proto_process::NOTARY).
        let notary = name.as_bytes() == table::PROCESS_SERVICE.as_bytes()
            && !client.is_client()
            && !client.is_posix()
            && table::VOUCHERS.contains(&client.name);
        // A file service of SET_ID_VOUCHERS may say a file is set-ID
        // (proto_process::SET_ID); the process service's session with
        // the RAM file service is that of the loaders, which it copies
        // for each (proto_fs::LOADERS).
        let grant = if layers {
            Grant {
                mark: proto_fs::LAYERS,
                duplicate: false,
            }
        } else if notary {
            let mark = table::notary_mark(client.name);
            Grant {
                mark,
                duplicate: false,
            }
        } else if table::fifo_broker_grant(client, name.as_bytes()) {
            Grant {
                mark: proto_pipe::RAM_BROKER,
                duplicate: false,
            }
        } else if table::loader_grant(client.name, name.as_bytes()) {
            Grant {
                mark: if name.as_bytes() == table::RAM_SERVICE.as_bytes() {
                    proto_fs::LOADERS
                } else {
                    0
                },
                duplicate: true,
            }
        } else if name.as_bytes() == table::RAM_SERVICE.as_bytes()
            && table::BOOT_PROFILE_CLIENTS.contains(&client.name)
            && !client.is_posix()
        {
            Grant {
                // The layer service's session may also send GUARD.
                mark: proto_fs::BOOT_PROFILE
                    | if client.name == table::LAYER_SERVICE {
                        proto_fs::GUARDER
                    } else {
                        0
                    },
                duplicate: false,
            }
        } else if let Some(mark) =
            table::vpn_mark(client, name.as_bytes(), self.entries[place].restarts)
        {
            Grant {
                mark,
                duplicate: false,
            }
        } else if let Some(mark) = table::radio_mark(client, name.as_bytes()) {
            Grant {
                mark,
                duplicate: false,
            }
        } else if let Some(mark) = table::data_mark(client, name.as_bytes()) {
            Grant {
                mark,
                duplicate: false,
            }
        } else if let Some(mark) = table::screen_mark(client, name.as_bytes()) {
            Grant {
                mark,
                duplicate: false,
            }
        } else if let Some(mark) = table::comp_mark(client, name.as_bytes()) {
            Grant {
                mark,
                duplicate: false,
            }
        } else {
            Grant::PLAIN
        };
        let allowed = notary
            || (name.as_bytes() != table::PROCESS_SERVICE.as_bytes()
                && client
                    .connects
                    .iter()
                    .any(|to| to.as_bytes() == name.as_bytes()));
        let Some(to) = allowed
            .then(|| table::find(table::table(), name.as_bytes()))
            .flatten()
        else {
            return refuse(Error::AccessDenied);
        };
        let Init {
            entries, labels, ..
        } = self;
        let epoch = entries[place].restarts as u16;
        let service = &mut entries[to];
        if matches!(service.state, State::Broken | State::Ended) {
            return refuse(Error::PeerClosed);
        }
        if let Some(channel) = open(service).filter(|_| !resolve::looking(to)) {
            return match session(labels, channel, client.priority, grant) {
                Ok(copy) => {
                    let _ = r.reply().bytes(&proto_wire::reply(Status::Ok));
                    Answer::Reply([copy.erase()].into())
                }
                Err(e) => refuse(e),
            };
        }
        let Some(free) = service.waiting.iter_mut().find(|w| w.is_none()) else {
            return refuse(Error::LimitReached);
        };
        if let Some(pending) = r.defer() {
            *free = Some((pending, client.priority, grant, place as u8, epoch));
            // The service cannot beat while init keeps it waiting for this answer.
            if let Some(w) = entries[place].watch.as_mut() {
                w.pause(now(), epoch);
            }
        }
        Answer::Deferred
    }

    /// HEARTBEAT from the instance at `place`: 0 and the counter of the clock
    /// for a service that registered, its watchdog deadline moving to now
    /// plus its record's deadline; BAD_STATE for any other (spec 13.4). The
    /// service tells the wait for init from the preemption after the answer
    /// by the counter.
    fn heartbeat(&mut self, place: usize, r: &mut Request<'_>) -> Answer {
        if r.body().finish().is_err() || r.handles.len() > 1 {
            return Answer::Status(Status::BadSize);
        }
        let beats = match r.handles.len() {
            0 => None,
            _ => r.handles.take::<Thread>(0).ok(),
        };
        let entry = &mut self.entries[place];
        let registered = !table::table()[place].is_client() && entry.state == State::Running;
        if !registered {
            if let Some(w) = entry.watch.as_mut() {
                w.refuse();
            }
            return refuse(Error::BadState);
        }
        if let (Some(beats), Some(instance)) = (beats, entry.held.running_mut()) {
            instance.thread = Some(beats);
            instance.named = true;
            instance.cpu = None;
        }
        let at = now();
        #[cfg(feature = "break-beat-spin")]
        {
            let until = now() + 500_000;
            while now() < until {
                core::hint::spin_loop();
            }
        }
        #[cfg(feature = "break-heartbeat-refuse")]
        if at > 40 * 1_000_000_000 {
            // The planted fault: init answers every heartbeat with a refusal from now on.
            return refuse(Error::BadState);
        }
        #[cfg(feature = "break-heartbeat-hang")]
        if at > 40 * 1_000_000_000 {
            // The planted fault: init blocks here in a call nobody answers, as a real hang does,
            // and never answers a heartbeat again. A thread that waits in a call frees its CPU,
            // so the reset that follows shows that the feed depends on init's answers and not on
            // a thread that starves the rest.
            let hole = sys::channel_create(1);
            loop {
                if let Ok(hole) = &hole {
                    let _ = sys::receive(hole);
                }
            }
        }
        if let Some(silent_ns) = entry.watch.as_mut().and_then(|w| w.recovered(at)) {
            println!(
                "init: {} recovered after {} ms",
                table::table()[place].name,
                silent_ns / MS
            );
        }
        if let Some(stopping) = self.stopping
            && stopping.expiry(place) == Expiry::Deadline
        {
            let record = &table::table()[place];
            if let Some(at) = shutdown::working(at, stopping.began, record) {
                self.set_deadline(place, at);
                if let Some(stop) = self.stopping.as_mut() {
                    stop.works(at);
                    crate::worker::stop_ends(stop.ends);
                    if let Some(timer) = self.stop_timer.as_ref() {
                        let _ = sys::timer_set(timer, stop.ends);
                    }
                }
            }
        } else if let Some(at) = self.entries[place].watch.as_mut().map(|w| w.beat(at)) {
            self.set_deadline(place, at);
        }
        self.flush_overruns(place);
        let reply = proto_init::heartbeat_reply(time::now());
        if r.reply().bytes(&reply[..]).is_err() {
            return Answer::Status(Status::BadSize);
        }
        Answer::Reply(Outgoing::new())
    }

    /// LIST (spec 13.4): BAD_SIZE for a request out of its layout; the
    /// records from `first` on, at most LIST_PAGE, of the records in all:
    /// init itself, then the records of the table in its order. A first
    /// record past them gives an empty page.
    fn list(&self, r: &mut Request<'_>) -> Answer {
        let Ok(ListRequest { first }) = ListRequest::read(r.body()) else {
            return Answer::Status(Status::BadSize);
        };
        let total = table::table().len() + 1;
        let mut page = ListReply::new(total as u16);
        let first = usize::from(first);
        for n in first..total.min(first.saturating_add(LIST_PAGE)) {
            // The page has room for LIST_PAGE records.
            let _ = page.push(self.listed(n));
        }
        match page.write(r.reply()) {
            Ok(()) => Answer::Reply(Outgoing::new()),
            Err(status) => Answer::Status(status),
        }
    }

    /// Record `n` of LIST: 0 is init, n the record at place n - 1 of the
    /// table, with its failures within WINDOW_NS and its restarts. The
    /// handles and the memory are those of the process of its instance, and
    /// 0 without one.
    fn listed(&self, n: usize) -> Listed {
        let (mut failures, mut restarts) = (0, 0);
        let (name, state, priority, ceiling, client, process) = match n.checked_sub(1) {
            None => ("init", State::Running, MAIN, MAIN, false, Some(&self.own)),
            Some(place) => {
                let (record, entry) = (&table::table()[place], &self.entries[place]);
                (failures, restarts) = (entry.failures.recent(now()), entry.restarts);
                let process = entry.held.running().map(Instance::process);
                let (p, c) = (record.priority, record.ceiling);
                (record.name, entry.state, p, c, record.is_client(), process)
            }
        };
        let handles = process.and_then(|p| sys::process_handles(p).ok());
        let memory = process.and_then(|p| sys::process_memory(p).ok());
        let pages = |bytes: u64| u32::try_from(bytes / PAGE).unwrap_or(u32::MAX);
        let count = |n: u64| u32::try_from(n).unwrap_or(u32::MAX);
        Listed {
            name: Name::new(name.as_bytes()).expect("a checked table has names"),
            state,
            priority,
            ceiling,
            client,
            failures,
            restarts,
            live: handles.map_or(0, |h| count(h.live)),
            retired: handles.map_or(0, |h| count(h.retired)),
            limit: handles.map_or(0, |h| count(h.limit)),
            quota_pages: memory.map_or(0, |m| pages(m.quota)),
            used_pages: memory.map_or(0, |m| pages(m.used)),
        }
    }

    /// SERIALS (feature `trace`, #952): the serials the kernel gave to the processes of init and
    /// of the running instances of its records, with the names of the records, from the place
    /// the body names (0 is init, n the record at place n - 1, as LIST has it), in pages of
    /// `serials::PAGE`. A record whose process init holds without MANAGE (a POSIX process, which
    /// the process service makes) has none here: the process service tells its own. Only a
    /// record with the resource `trace` or the designated timeline reader may ask.
    #[cfg(any(feature = "trace", feature = "timeline"))]
    fn serials(&self, place: usize, r: &mut Request<'_>) -> Answer {
        use proto_wire::serials::{self, Entry};
        let caller = &table::table()[place];
        let allowed = caller.trace;
        #[cfg(feature = "timeline")]
        let allowed = allowed || caller.timeline == Some(table::TimelineRole::Reader);
        if !allowed {
            return refuse(Error::AccessDenied);
        }
        let Ok(first) = serials::read_request(r.body()) else {
            return Answer::Status(Status::BadSize);
        };
        let total = table::table().len() + 1;
        let mut entries = [Entry::new(0, 0, b""); serials::PAGE];
        let (mut at, mut count) = (first as usize, 0);
        while at < total && count < serials::PAGE {
            let (name, process) = match at.checked_sub(1) {
                None => ("init", Some(&self.own)),
                Some(p) => (
                    table::table()[p].name,
                    self.entries[p].held.running().map(Instance::process),
                ),
            };
            #[cfg(feature = "trace")]
            let real = name;
            // The deliberate break: each serial goes with the name of the next record.
            #[cfg(feature = "break-serials-shift")]
            let name = table::table().get(at).map_or(name, |next| next.name);
            if let Some(serial) = process.and_then(|p| sys::process_serial(p).ok()) {
                // The probe's ground truth: the record's own name for its serial, told on the
                // console once for each record whatever the table says to the program.
                #[cfg(feature = "trace")]
                if at < 64
                    && TOLD.fetch_or(1 << at, core::sync::atomic::Ordering::Relaxed) & (1 << at)
                        == 0
                {
                    println!("init: serial {serial} {real}");
                }
                entries[count] = Entry::new(serial, 0, name.as_bytes());
                count += 1;
            }
            at += 1;
        }
        let next = if at >= total { serials::END } else { at as u32 };
        match serials::write_reply(r.reply(), next, &entries[..count], false) {
            Ok(()) => Answer::Reply(Outgoing::new()),
            Err(status) => Answer::Status(status),
        }
    }

    /// STATS (spec 13.4): the counts of the kernel (KERNEL_STATS), the job
    /// of the worker with the place of its record and whether the worker
    /// took it, the worker's priorities and state (THREAD_STATE), the jobs
    /// that wait, the free pages of init's quota and the labels init gave.
    /// The errors are those of the calls.
    fn stats(&self, r: &mut Request<'_>) -> Answer {
        if r.body().finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        let facts = sys::kernel_stats(&self.resource).and_then(|kernel| {
            let worker = sys::thread_info(self.worker.thread())?;
            let memory = sys::process_memory(&self.own)?;
            Ok(Stats {
                kernel,
                job: self.jobs.current().map(|j| (j.work, j.record as u8)),
                worker_priority: worker.base,
                worker_effective: worker.priority,
                worker_state: worker.state.code() as u8,
                pending: self.jobs.queue().len() as u8,
                begun: self.worker.begun(),
                free_pages: memory.quota.saturating_sub(memory.used) / PAGE,
                labels: self.labels.given(),
            })
        });
        match facts.map(|stats| stats.write(r.reply())) {
            Ok(Ok(())) => Answer::Reply(Outgoing::new()),
            Ok(Err(status)) => Answer::Status(status),
            Err(e) => refuse(e),
        }
    }
}

/// The registered channel of the service of `entry`, when it is open:
/// a CONNECT gets a session with it at once. A channel that closed before
/// init heard of the end of its service counts as none, and the request
/// waits for the next instance.
fn open(entry: &Entry) -> Option<&Handle<Channel>> {
    let channel = entry.held.running()?.channel.as_ref()?;
    matches!(sys::channel_info(channel), Ok(info) if !info.closed).then_some(channel)
}

/// What a session CONNECT gives carries besides the next label: a mark
/// in its label only init gives (proto_process::NOTARY and SET_ID for a
/// voucher's notary session, proto_fs::LOADERS for the process service's
/// session of the loaders), and DUPLICATE for a session its holder copies
/// (the loaders').
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Grant {
    mark: u64,
    duplicate: bool,
}

impl Grant {
    const PLAIN: Grant = Grant {
        mark: 0,
        duplicate: false,
    };
}

/// A session of a client with a service (spec 13.4): a copy of the
/// service's registered `channel` with SEND and TRANSFER, and DUPLICATE
/// only as `grant` says, the next of `labels` with the mark of `grant`,
/// and a slot at `priority`, the client's base priority. The errors are
/// those of handle_label.
fn session(
    labels: &mut Labels,
    channel: &Handle<Channel>,
    priority: u8,
    grant: Grant,
) -> Result<Handle<Channel>, Error> {
    let serial = labels.next().expect("init gave every label");
    if proto_init::vpn_generation(serial).is_some()
        || (proto_init::vpn_generation(grant.mark).is_some() && serial > proto_init::VPN_SERIAL_MAX)
    {
        return Err(Error::LimitReached);
    }
    let label = serial | grant.mark;
    let rights = if grant.duplicate {
        Rights::SEND | Rights::TRANSFER | Rights::DUPLICATE
    } else {
        Rights::SEND | Rights::TRANSFER
    };
    sys::handle_label(channel, rights, label, priority)
}

/// A refusal with the error `e` as its status.
fn refuse(e: Error) -> Answer {
    Answer::Status(Status::Kernel(e))
}

/// The records whose serial init told on the console (SERIALS, feature `trace`), a bit each.
#[cfg(feature = "trace")]
static TOLD: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The fault of `adoption-limited`: the first ADOPT is answered LIMIT_REACHED, as one past the
/// allowance of the record of the process service is.
fn first_adopt_refused() -> bool {
    static REFUSED: AtomicBool = AtomicBool::new(false);
    cfg!(feature = "adoption-limited") && !REFUSED.swap(true, Ordering::Relaxed)
}

/// The waiting replies of the requests past the allowance of their record (init::allowance):
/// a queue for each record and one for the labels no record holds, and a place for every thread
/// of the system, since a thread has one request on the way at most.
type Requests = Allowances<Owed, { MAX_RECORDS + 1 }, { abi::SYSTEM_THREADS as usize }>;

/// A reply that waits, 16 bytes.
struct Owed {
    token: Token,
    /// The serial of the client's label, its low 32 bits, which no two labels share (init gives
    /// each serial once).
    serial: u32,
    /// The code of the status of the reply.
    status: u16,
}

static HELD: Room<Requests> = Room::new(Requests::new());

/// The allowance of requests and the timer of its periods.
struct Limiter {
    held: &'static mut Requests,
    /// The timer of the periods, with its label and the view of init's channel it is made
    /// through; made at the first request that waits, and armed while one does.
    timer: Option<(u64, Handle<Timer>, Handle<Channel>)>,
    armed: bool,
    /// The time the timer is or was last armed for.
    next: u64,
    /// The records whose first request past the allowance init told of, a bit each.
    told: u64,
}

/// The status of the reply to a request past the allowance: what the header alone says, the
/// reply of a PING, and LIMIT_REACHED for every other request, which init does not run.
fn past_allowance(bytes: &[u8]) -> Status {
    match proto_wire::Header::read(&mut proto_wire::Reader::new(bytes)) {
        Err(status) => status,
        Ok(header) if header.version != VERSION => Status::BadVersion,
        Ok(header) if !Init::METHODS.contains(&header.method) => Status::UnknownMethod,
        Ok(header) if header.method != Method::Ping.number() => Status::Kernel(Error::LimitReached),
        Ok(_) if bytes.len() == proto_wire::HEADER_LEN => Status::Ok,
        Ok(_) => Status::BadSize,
    }
}

impl Init {
    /// Answers a request that waited with `status`.
    fn answer_held(token: Token, status: Status) {
        // A client that went takes no reply.
        let _ = token.reply(&proto_wire::reply(status));
    }

    /// Takes a request of `label` from the allowance of its record: None when it has to wait,
    /// which `reply` then does.
    fn allow(&mut self, label: u64, bytes: &[u8], reply: Pending) -> Option<Pending> {
        if cfg!(feature = "break-init-allow-all") {
            return Some(reply);
        }
        let place = self.caller(label);
        let record = place.unwrap_or(MAX_RECORDS);
        let now = now();
        if self.limit.held.admit(record, now) {
            return Some(reply);
        }
        if !self.arm_periods(now) {
            // With no timer no request can wait: every one is answered.
            return Some(reply);
        }
        if self.limit.told & (1 << record) == 0 {
            self.limit.told |= 1 << record;
            let name = place.map_or("a label of no record", |p| table::table()[p].name);
            println!("init: {name}: requests past its allowance wait");
        }
        let status = past_allowance(bytes);
        let token = reply.into_token()?;
        let owed = Owed {
            token,
            serial: label as u32,
            status: status.code() as u16,
        };
        if let Some(refused) = self.limit.held.hold(record, owed)
            && !cfg!(feature = "break-init-held-lost")
        {
            Self::answer_held(refused.token, Status::Kernel(Error::LimitReached));
        }
        None
    }

    /// Makes the timer of the periods at the first request that waits and arms it for the
    /// next period; false when init could not.
    fn arm_periods(&mut self, now: u64) -> bool {
        if self.limit.timer.is_none() {
            let Some(label) = self.labels.next() else {
                return false;
            };
            let made = sys::handle_label(&self.channel, Rights::RECEIVE, label, MAIN)
                .and_then(|view| sys::timer_create(&view, MAIN).map(|timer| (view, timer)));
            match made {
                Ok((view, timer)) => self.limit.timer = Some((label, timer, view)),
                Err(e) => {
                    println!("init: no timer for the allowance of requests: {e:?}");
                    return false;
                }
            }
        }
        if !self.limit.armed {
            let Some((_, timer, _)) = &self.limit.timer else {
                return false;
            };
            // The periods keep their times: an expiry taken late does not move those after it.
            let mut next = self.limit.next + init::allowance::PERIOD_NS;
            if next <= now || next > now + init::allowance::PERIOD_NS {
                next = now + init::allowance::PERIOD_NS;
            }
            if sys::timer_set(timer, next).is_err() {
                return false;
            }
            self.limit.next = next;
            self.limit.armed = true;
        }
        true
    }

    /// A period came: the replies that waited go, as far as the allowances reach.
    fn period(&mut self) {
        self.limit.armed = false;
        self.limit.held.release(now(), Self::send_held);
        // A failed arm would leave the clients waiting: they get their replies now.
        if self.limit.held.waiting() && !self.arm_periods(now()) {
            self.limit.held.remove(|_| true, Self::send_held);
        }
    }

    /// Sends a reply that waited.
    fn send_held(owed: Owed) {
        if !cfg!(feature = "break-init-held-lost") {
            Self::answer_held(owed.token, Status::from_code(u32::from(owed.status)));
        }
    }

    /// Drops the waiting replies of `label`: its client went, or its instance ended.
    fn forget_held(&mut self, label: u64) {
        self.limit.held.remove(
            |owed| owed.serial == label as u32,
            |owed| Self::answer_held(owed.token, Status::Kernel(Error::PeerClosed)),
        );
    }
}

impl Service<1> for Init {
    const VERSION: u16 = VERSION;
    const METHODS: &'static [u16] = &[
        Method::Start.number(),
        Method::Register.number(),
        Method::Connect.number(),
        Method::Heartbeat.number(),
        Method::List.number(),
        Method::Stats.number(),
        Method::Ping.number(),
        Method::Adopt.number(),
        Method::Adopted.number(),
        Method::Replaced.number(),
        Method::Ready.number(),
        Method::Budget.number(),
        Method::Shutdown.number(),
        #[cfg(any(feature = "trace", feature = "timeline"))]
        proto_init::SERIALS,
    ];
    type Data = ();

    /// Every request counts against the allowance of its record before anything of it is read
    /// (init::allowance, stafeto#1633): HEARTBEAT too, and those init refuses.
    fn admit(&mut self, label: u64, bytes: &[u8], reply: Pending) -> Option<Pending> {
        if cfg!(feature = "break-init-allow-refused")
            && past_allowance(bytes) != Status::Kernel(Error::LimitReached)
            && past_allowance(bytes) != Status::Ok
        {
            return Some(reply);
        }
        self.allow(label, bytes, reply)
    }

    fn request(&mut self, _: &mut Session<(), 1>, r: &mut Request<'_>) -> Answer {
        let Some(place) = self.caller(r.label()) else {
            return refuse(Error::AccessDenied);
        };
        #[cfg(any(feature = "trace", feature = "timeline"))]
        if r.method() == proto_init::SERIALS {
            return self.serials(place, r);
        }
        match Method::from_number(r.method()) {
            Some(Method::Start) => self.start_data(place, r),
            Some(Method::Register) => self.register(place, r),
            Some(Method::Connect) => self.connect(place, r),
            Some(Method::Heartbeat) => {
                let answer = self.heartbeat(place, r);
                if cfg!(feature = "table-watch-slow") {
                    self.stall_once();
                }
                answer
            }
            Some(Method::List) => self.list(r),
            Some(Method::Stats) => self.stats(r),
            Some(Method::Adopt) => self.adopt(place, r),
            Some(Method::Adopted) => self.adopted(place, r),
            Some(Method::Replaced) => self.replaced(place, r),
            Some(Method::Ready) => self.ready(place, r),
            Some(Method::Budget) => self.budget(place, r),
            Some(Method::Shutdown) => self.shutdown(place, r),
            Some(Method::Ping) if r.body().finish().is_ok() => Answer::Status(Status::Ok),
            Some(Method::Ping) => Answer::Status(Status::BadSize),
            _ => Answer::Status(Status::UnknownMethod),
        }
    }

    /// The client of `s` went (CLIENT_GONE): its waiting CONNECT requests
    /// leave the records they wait in (spec 13.4). Its instance, if it was
    /// a service, ends through its exit notification (`ended`).
    fn gone(&mut self, s: &mut Session<(), 1>) {
        let label = s.label();
        if self.adoption.as_ref().is_some_and(|p| p.label() == label) {
            self.adoption = None;
        }
        for to in 0..self.entries.len() {
            for k in 0..WAITING_MAX {
                let ours = self.entries[to].waiting[k]
                    .as_ref()
                    .is_some_and(|(p, _, _, _, _)| p.label() == label);
                if ours && let Some((_, _, _, client, epoch)) = self.entries[to].waiting[k].take() {
                    self.resumed(client, epoch);
                }
            }
        }
    }

    /// The witness of a POSIX record closed (CLIENT_GONE of its label):
    /// the process service closes it once the process ended, so that
    /// PROCESS_STATE shows the end: the end of the instance (`ended`); for
    /// a record whose process the service did not make, a failure of the
    /// record. The start channel's own CLIENT_GONE tells nothing of a POSIX
    /// process, which may close it or give it away before it ends.
    fn closed(&mut self, label: u64) {
        self.forget_held(label);
        let Some(place) = (0..table::table().len()).find(|&p| {
            table::table()[p].is_posix() && self.entries[p].witness == label && label != 0
        }) else {
            return;
        };
        self.entries[place].witness = 0;
        let entry = &self.entries[place];
        if let Some(ticket) = entry.held.running().map(|i| i.label) {
            self.ended(ticket);
        } else if entry.adopting && entry.offered {
            self.adoption_failed(place, "the process service let it go");
        }
        self.advance();
    }

    /// The worker's notification: the outcome of its job; the end of an
    /// instance (`ended`); an overrun of a budget (`overran`); an expiry of the timer of a record, which its
    /// label names (`expired`).
    fn notification(&mut self, n: Notice) {
        match n.source {
            Source::Session if n.label == self.worker.label => self.accept(),
            Source::Exit => self.ended(n.label),
            Source::Budget => self.overran(n),
            // The timer of the whole stop: `advance` below kills what is left.
            Source::Timer if self.stopping.is_some_and(|s| s.is_overall(n.label)) => {}
            #[cfg(feature = "cost")]
            Source::Timer if self.cost.as_ref().is_some_and(|c| c.label == n.label) => {
                self.say_cost();
            }
            #[cfg(feature = "vpn-boot-data")]
            Source::Timer if self.boot.as_ref().is_some_and(|b| b.label == n.label) => {
                self.boot_tick();
            }
            Source::Timer if self.feed.as_ref().is_some_and(|f| f.label == n.label) => {
                self.feed_tick();
            }
            Source::Timer if self.limit.timer.as_ref().is_some_and(|t| t.0 == n.label) => {
                self.period();
            }
            Source::Timer if self.ending_timer.as_ref().is_some_and(|t| t.0 == n.label) => {
                self.say_not_ended();
                // A kill that the limit of the stop found young is old enough now.
                self.advance();
            }
            Source::Timer => {
                if let Some(place) = self.timed(n.label) {
                    self.expired(place);
                }
            }
            _ => {}
        }
        self.advance();
    }
}

impl Init {
    /// The one stall of the probe `watch-slow`: once every watched service has registered, init
    /// keeps its CPU for 1.3 s, past the deadline of each, as a slow host can.
    fn stall_once(&mut self) {
        static STALLED: AtomicBool = AtomicBool::new(false);
        let registered = self
            .entries
            .iter()
            .take(table::table().len())
            .all(|e| e.watch.as_ref().is_none_or(|w| w.marks().0.is_some()));
        if self.started == table::table().len()
            && registered
            && !STALLED.swap(true, Ordering::Relaxed)
        {
            println!("init: the probe holds the loop for 1300 ms");
            spin_for(1300 * MS);
        }
    }
}
