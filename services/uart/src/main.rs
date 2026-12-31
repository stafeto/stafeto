// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The driver of the PL011, the console's port (spec 13.5): a service at
//! 60 in one thread (rt::service), which init gives `console` and `log`
//! in its start data and the window `regs` over the port and the binding
//! `irq` of its level-triggered line in the reply to its REGISTER. It sets
//! the PL011 up, serves its interrupts and WRITE and READ of proto_uart
//! (CRASH too with the feature `crash`), and shows the kernel log: at its
//! start, on the kernel's notification that a record landed (the binding of
//! the log's line, abi::LOG_LINE, at most once in uart::log::DRAIN_NS) and on a
//! timer of its own (every DRAIN_NS while it holds text or the kernel says
//! records are left, every SAFETY_NS otherwise, which also finds a record the
//! notification missed and says so after GRACE_NS). A kernel that refuses the
//! binding, and a 16550 that polls, leave the timer alone: every
//! uart::log::IDLE_NS. What it decides comes from the library (uart::irq, output, writes, input, log); here are the calls and
//! the registers, which it reaches through rt::mmio alone [G34]. The
//! program ends with a code of its own when its start fails; init
//! restarts it. The loop runs under the budget init gives (150 us of each
//! 10 ms at level 56, then level 32): while levels 33 to 55 are saturated the driver
//! gets only that, so the receive FIFO of the PL011 can overflow and the
//! kernel's log ring can overwrite records, which the next batch counts.

#![no_std]
#![no_main]

use abi::time::next_release;
use abi::{Access, Error, LOG_BATCH, LOG_RECORD, LogBatch, Source};
use core::cell::UnsafeCell;
use core::fmt::{self, Write};
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, Ordering};
use proto_init::ServiceArgs;
use proto_uart::{
    DrainKey, DrainReply, InputFlush, Method, ReadKey, ReadReply, ReadRequest, RoomReply, VERSION,
    WriteReply, WriteRequest,
};
use proto_wire::clones::Clones;
use proto_wire::{Status, Writer, long};
use rt::handle::{Channel, Interrupt, Memory, Outgoing, Resource, Timer};
use rt::service::{Answer, Config, Heartbeat, Notice, Pending, Request, Service, Session};
use rt::{Handle, mmio, sys, time};
use uart::input::{self, Input, RX_RING};
use uart::irq::{self, Irq, RX_PASS};
use uart::output::Output;
use uart::regs::{
    ALL, CR, CR_ON, DR, FR, FR_BUSY, FR_RXFE, FR_TXFF, ICR, IFLS, IFLS_HALF, IMSC, INPUT, LCR_H,
    LCR_H_FEN, LCR_H_WLEN_8, MIS,
};
use uart::view16550::{Bus, POLL_NS, View, layout, polls};
use uart::writes::{self, Armed, Rooms, Writes};

rt::entry!(main);

/// Where the driver maps its window over the PL011.
const REGS_AT: usize = 0x10_0000_0000;
const PAGE: u64 = 4096;

/// The label of the copy of the driver's channel its timer posts through.
const TIMER_LABEL: u64 = 1;
/// A separate one-shot timer resumes paced transmit portions.
const TX_TIMER_LABEL: u64 = 2;
/// The label of the copy of the driver's channel the binding of the log's
/// line posts through.
const LOG_LABEL: u64 = 3;
/// How long the driver waits for the transmitter to go idle before it
/// sets the PL011 up: the kernel wrote to the port until the window came.
const IDLE_NS: u64 = 10_000_000;
/// The priority of the slot of label 0 of the driver's channel: no handle
/// without a label notifies it.
const CHANNEL_PRIORITY: u8 = 1;
/// The sessions of the driver's channel, and what each holds at most.
const SESSIONS: usize = 8;
/// The clones the service keeps alive at most, for all its clients: room
/// for the 32 children of rtbench's S12 and the probes beside them, as the
/// RAM file service's 128.
const CLONES: usize = 128;
const HELD: usize = 2;

/// The codes of a start that failed: the start data, `log` among them;
/// REGISTER, the window or the binding; the map of the window; the loop.
const NO_START_DATA: u64 = 1;
const NO_LOG: u64 = 2;
const NOT_REGISTERED: u64 = 3;
const NOT_MAPPED: u64 = 4;
const STOPPED: u64 = 5;
/// The time the driver gives the kernel log and its own output to reach the
/// port once init asked it to stop (`Uart::stop`), less than the 2 s init gives
/// the console (shutdown::CONSOLE_STOP_NS): 3.4 KB leave in 300 ms at 115 200
/// baud, and a stop wave of the other services leaves some tens of lines.
const STOP_DRAIN_NS: u64 = 1_500_000_000;

/// What the driver keeps in its data segment (spec 13.5): the rings of
/// output and input, the writes that wait, the clients of ROOM, a batch of
/// the kernel log and the bytes of a reply to READ.
struct State {
    output: Output,
    writes: Writes<Pending>,
    rooms: Rooms<Handle<Channel>>,
    input: Input<Pending, Handle<Channel>>,
    records: [[u8; LOG_RECORD]; LOG_BATCH],
    /// The rings of the CPUs, merged into `records` (uart::log::Sources).
    sources: uart::log::Sources,
    /// The reading of the kernel's boot log, for the mirror (uart::boot).
    #[cfg(feature = "mirror")]
    boot: Option<&'static mut uart::boot::Boot>,
    /// The lines of the kernel log that go in pieces, until they are whole.
    lines: console_line::Lines,
    read: [u8; RX_RING],
    /// The latency of the lines the quiet probe writes (feature `quiet-probe`).
    #[cfg(feature = "quiet-probe")]
    latency: uart::probe::Latency,
}

struct Cell(UnsafeCell<MaybeUninit<State>>);

// SAFETY: `state` gives the state out once, to the driver's one thread.
unsafe impl Sync for Cell {}

/// The state (spec 13.5), uninitialised until `state` fills it: in .bss,
/// with none of its bytes in the program's file.
static STATE: Cell = Cell(UnsafeCell::new(MaybeUninit::uninit()));
static TAKEN: AtomicBool = AtomicBool::new(false);

/// The table of the clones, outside the loop's stack: about 2.9 K bytes of
/// places and roots, with no guard page below the stack.
struct CloneTable(UnsafeCell<Clones<CLONES>>);

// SAFETY: only the main thread reaches it, once.
unsafe impl Sync for CloneTable {}

static CLONE_TABLE: CloneTable = CloneTable(UnsafeCell::new(Clones::new()));

/// The state, empty, at the first call only.
fn state() -> Option<&'static mut State> {
    if TAKEN.swap(true, Ordering::Relaxed) {
        return None;
    }
    // SAFETY: TAKEN lets one call through, and nothing else reaches STATE.
    let place = unsafe { &mut *STATE.0.get() };
    Some(place.write(State {
        output: Output::new(),
        writes: Writes::new(),
        rooms: Rooms::new(),
        input: Input::new(),
        records: [[0; LOG_RECORD]; LOG_BATCH],
        sources: uart::log::Sources::new(),
        #[cfg(feature = "mirror")]
        boot: None,
        lines: console_line::Lines::new(),
        read: [0; RX_RING],
        #[cfg(feature = "quiet-probe")]
        latency: uart::probe::Latency::new(),
    }))
}

/// The registers of the console through the window mapped at its base: a
/// PL011 as it is, or a 16550 shown as a PL011 (uart::view16550).
struct Regs {
    base: usize,
    view: Option<View<Mmio16550>>,
}

/// The access of the 16550's registers through the window: `reg` shifted by
/// the node's `reg-shift`, a byte or a word by its `reg-io-width`.
struct Mmio16550 {
    base: usize,
    shift: u8,
    width: u8,
}

impl Bus for Mmio16550 {
    fn read(&self, reg: usize) -> u32 {
        let at = self.base + (reg << self.shift);
        // SAFETY: the window maps the 16550's page at self.base, as device
        // memory; `at` is a register of it, aligned to its width.
        unsafe {
            if self.width == 4 {
                mmio::read32(at)
            } else {
                u32::from(mmio::read8(at))
            }
        }
    }

    fn write(&self, reg: usize, value: u32) {
        let at = self.base + (reg << self.shift);
        // SAFETY: as for `read`.
        unsafe {
            if self.width == 4 {
                mmio::write32(at, value)
            } else {
                mmio::write8(at, value as u8)
            }
        }
    }
}

impl Regs {
    fn new(base: usize, layout: Option<(u8, u8)>) -> Regs {
        Regs {
            base,
            view: layout.map(|(shift, width)| View::new(Mmio16550 { base, shift, width })),
        }
    }

    /// Whether the last status read of a 16550 found no port there.
    fn dead(&self) -> bool {
        self.view.as_ref().is_some_and(View::dead)
    }

    /// Whether the transmit FIFO is full: a 16550 reads its status once for a FIFO of bytes.
    fn tx_full(&self) -> bool {
        match &self.view {
            Some(view) => view.tx_full(),
            None => self.read(FR) & FR_TXFF != 0,
        }
    }

    fn read(&self, reg: usize) -> u32 {
        match &self.view {
            Some(view) => view.read(reg),
            // SAFETY: the window maps the PL011's page at self.base, readable
            // and writable, as device memory; `reg` is the offset of a 32-bit
            // register of uart::regs.
            None => unsafe { mmio::read32(self.base + reg) },
        }
    }

    fn write(&self, reg: usize, value: u32) {
        match &self.view {
            Some(view) => view.write(reg, value),
            // SAFETY: as for `read`.
            None => unsafe { mmio::write32(self.base + reg, value) },
        }
    }
}

fn main(_: u64) -> u64 {
    let Ok(mut s) = rt::startup() else {
        return NO_START_DATA;
    };
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let Ok(log) = s.take::<Resource>("log") else {
        return NO_LOG;
    };
    // The budget of the loop (`serve`), taken before the arguments borrow the start data and
    // bound below, once the driver is set up and before its loop begins.
    let budget = rt::budget::take(&mut s, rt::budget::SERVE);
    let Some(state) = state() else {
        return NO_START_DATA;
    };
    let args = ServiceArgs::read(s.args()).ok();
    #[cfg(feature = "restart-probe")]
    RESTARTED.store(
        args.as_ref().is_some_and(|a| a.instance != 0),
        Ordering::Relaxed,
    );
    #[cfg(feature = "mirror")]
    {
        use uart::mirror::Capture;
        static mut CAPTURE: Capture = Capture::EMPTY;
        // SAFETY: state() admitted only this driver thread. Init mapped the
        // mirror before start, with this instance as the only writer.
        let ptr = &raw mut CAPTURE;
        let capture = unsafe { &mut *ptr };
        capture.attach(
            unsafe { trace::mirror::Page::mapped() },
            args.as_ref().map_or(0, |a| a.instance),
        );
        state.output.mirror = Some(capture);
        static mut BOOT: uart::boot::Boot = uart::boot::Boot::new();
        let boot = &raw mut BOOT;
        // SAFETY: as for CAPTURE.
        state.boot = Some(unsafe { &mut *boot });
    }
    let level = sys::thread_info(&s.thread).map_or(1, |info| info.base);
    let Ok(channel) = sys::channel_create(CHANNEL_PRIORITY) else {
        return NOT_REGISTERED;
    };
    let Ok(mut got) = rt::service::register(&s.parent, &channel) else {
        return NOT_REGISTERED;
    };
    // The kind of the console is the ninth byte of the arguments: 1 is a
    // 16550, polled every POLL_NS beside the interrupt the record may bind; the
    // shift and the width of its registers follow (uart::view16550::layout).
    let own = args.map_or(&[][..], |a| a.own);
    let kind = own.get(8).copied().unwrap_or(0);
    let layout = layout(own).filter(|_| polls(kind));
    let poll = layout.is_some();
    let Ok(window) = got.take::<Memory>("regs") else {
        return NOT_REGISTERED;
    };
    let irq = got.take::<Interrupt>("irq").ok();
    if irq.is_none() && !poll {
        return NOT_REGISTERED;
    }
    if sys::mem_map(&s.process, &window, 0, PAGE, REGS_AT, Access::ReadWrite).is_err() {
        return NOT_MAPPED;
    }
    let Ok(view) = sys::handle_label(&channel, abi::Rights::RECEIVE, TIMER_LABEL, level) else {
        return NOT_REGISTERED;
    };
    let Ok(timer) = sys::timer_create(&view, level) else {
        return NOT_REGISTERED;
    };
    let Ok(tx_view) = sys::handle_label(&channel, abi::Rights::RECEIVE, TX_TIMER_LABEL, level)
    else {
        return NOT_REGISTERED;
    };
    let Ok(tx_timer) = sys::timer_create(&tx_view, level) else {
        return NOT_REGISTERED;
    };
    // The kernel's notification of a record, for a driver that does not poll
    // its port: any refusal leaves the log to the timer, every IDLE_NS, and
    // the driver tells why (`log_wake`).
    let (log_irq, log_view, log_refused) = if poll {
        (None, None, None)
    } else {
        match bind_log(&channel, &log, level) {
            Ok((irq, view)) => (Some(irq), Some(view), None),
            Err(e) => (None, None, Some(e)),
        }
    };
    let mut uart = Uart {
        channel: Handle::borrowed(channel.raw()),
        level,
        // SAFETY: only the main thread reaches CLONE_TABLE, here once.
        clones: unsafe { &mut *CLONE_TABLE.0.get() },
        regs: Regs::new(REGS_AT, layout),
        poll,
        irq,
        log,
        timer,
        _view: view,
        tx_timer,
        _tx_view: tx_view,
        t0: time::ticks_to_ns(time::now()),
        deadline: 0,
        left: 0,
        peak: uart::log::Peak::new(),
        log_irq,
        _log_view: log_view,
        pace: uart::log::Pace::new(),
        missed: uart::log::Missed::new(),
        safety: false,
        #[cfg(feature = "quiet-probe")]
        probe: Probe {
            budget: None,
            wakeups: 0,
            ticks: 0,
            first: (0, 0, 0),
            said_latency: false,
            reason: 4,
            previous: 4,
            last: 0,
            reasons: [0; REASONS],
            first_reasons: [0; REASONS],
        },
        irqs: Irq::new(),
        port_line: irq::PortLine::new(),
        stop_by: None,
        state,
    };
    uart.set_up();
    #[cfg(feature = "mirror")]
    uart.read_boot(args.as_ref().map_or(0, |a| a.instance));
    uart.take_log();
    uart.pace_took();
    uart.settle();
    if let Some(e) = log_refused {
        uart.say(format_args!(
            "uart: the kernel log wake is not available ({e:?}), reading the log every {} ms\n",
            uart::log::IDLE_NS / 1_000_000
        ));
    }
    let base = args
        .and_then(|a| a.own.get(..8))
        .and_then(|b| b.try_into().ok())
        .map_or(0, u64::from_le_bytes);
    let line = uart
        .irq
        .as_ref()
        .and_then(|i| sys::irq_info(i).ok())
        .map(|info| info.line);
    match (poll, line) {
        (true, Some(line)) => uart.say(format_args!(
            "uart: 16550 at {base:#x}, line {line}, polling too\n"
        )),
        (true, None) => uart.say(format_args!("uart: 16550 at {base:#x}, polling\n")),
        (false, line) => uart.say(format_args!(
            "uart: pl011 at {base:#x}, line {}\n",
            line.unwrap_or(0)
        )),
    }
    let heartbeat = Heartbeat {
        to: &s.parent,
        period_ns: args.map_or(0, |a| a.period_ns),
        priority: level,
    };
    let config = Config {
        issued: 0,
        heartbeat: Some(heartbeat),
    };
    // The loop is this thread: it works under its budget from here on. A budget the kernel
    // refuses is told in a line (`rt::budget::bind`) and the driver serves with none: a system
    // with no console is worse than a console driver with no budget. The line "uart: serve
    // runs under its budget" is not printed then. xtask fails the run for the refusal line in
    // any probe (`Run::end`, `refused_budget`), and the probes that require the boot line fail
    // for its absence.
    let _bound = rt::budget::bind("uart", "serve", budget, &s.thread);
    #[cfg(feature = "quiet-probe")]
    {
        uart.probe.budget = _bound.ok().flatten();
    }
    // The tag of the driver's lines of steps (`service table: 18 kind K ...`): kind 65 is the tick
    // of the log that found no record (the idle tick), kind 64 is the other notices, and the
    // detail of kind 64 tells which: 1 the interrupt of the line, 2 the transmit wake-up, 3 a
    // tick that took no batch (a client's DRAIN is pending or the buffer is full), 100 + N a tick
    // that took N records of the log. The methods of proto_uart keep their numbers (1 WRITE, 2
    // READ, 7 READ_START, 8 READ_TAKE, 9 READ_CANCEL, 10 CLONE, 11 WRITE_SOME, 12 ROOM, 13
    // DRAIN_START, 14 DRAIN_TAKE, 15 DRAIN_RELEASE, 19 DRAIN_STATE, 20 INPUT_FLUSH, 21
    // OUTPUT_FLUSH).
    #[cfg(feature = "mirror-measure")]
    rt::service::quiet_steps();
    #[cfg(all(feature = "steps", not(feature = "mirror-measure")))]
    {
        rt::service::report_steps(18);
        rt::service::table_steps();
    }
    let _ = rt::service::run::<Uart, SESSIONS, HELD>(&channel, &mut uart, config);
    uart.say_peak(true);
    STOPPED
}

/// What the quiet probe counts (feature `quiet-probe`).
#[cfg(feature = "quiet-probe")]
struct Probe {
    budget: Option<Handle<rt::handle::Budget>>,
    wakeups: u64,
    ticks: u32,
    /// The wake-ups, the overruns and the time (ms) at the first safety tick.
    first: (u64, u64, u64),
    said_latency: bool,
    /// The reason of the wake-up in progress (`REASON_*`), the overruns read at the end of the
    /// last one, the overruns of each reason so far and at the first safety tick.
    reason: usize,
    previous: usize,
    last: u64,
    reasons: [u64; REASONS],
    first_reasons: [u64; REASONS],
}

/// The reasons a wake-up of the driver is told by: the heartbeat to init (not the log's work),
/// the kernel's notification of a record, the safety tick, a tick of the drain, the rest.
#[cfg(feature = "quiet-probe")]
const REASONS: usize = 5;
#[cfg(feature = "quiet-probe")]
const REASON_BEAT: usize = 0;

/// The binding of the log's line (spec 9, 11): a copy of the driver's channel
/// with NOTIFY and LOG_LABEL, and the binding through it at the driver's
/// level, born masked and unarmed (`Uart::settle` acknowledges it).
fn bind_log(
    channel: &Handle<Channel>,
    log: &Handle<Resource>,
    level: u8,
) -> Result<(Handle<Interrupt>, Handle<Channel>), Error> {
    let view = sys::handle_label(channel, abi::Rights::NOTIFY, LOG_LABEL, level)?;
    let irq = sys::irq_bind_log(log, &view, level)?;
    Ok((irq, view))
}

/// The driver: the registers, the binding of the line, `log`, the timer
/// of the reads of the log, the copy of IMSC and the state.
struct Uart {
    /// The driver's channel, which the sessions of CLONE are copies of,
    /// the level of its loop, and how many it gave.
    channel: core::mem::ManuallyDrop<Handle<Channel>>,
    level: u8,
    /// The sessions CLONE gave that live, bounded for each client.
    clones: &'static mut Clones<CLONES>,
    regs: Regs,
    irq: Option<Handle<Interrupt>>,
    /// A 16550: the timer of 10 ms does the work of an interrupt too.
    poll: bool,
    log: Handle<Resource>,
    timer: Handle<Timer>,
    /// The copy of the channel with RECEIVE the timer posts through, with
    /// TIMER_LABEL: it lives as long as the timer.
    _view: Handle<Channel>,
    /// The fixed timer and labelled receiver for paced output.
    tx_timer: Handle<Timer>,
    _tx_view: Handle<Channel>,
    /// The timer fires at t0 + k * its period; `deadline` is the next.
    t0: u64,
    deadline: u64,
    /// The records of the kernel log left after the last batch.
    left: u64,
    /// The largest backlog of the rings the driver saw (uart::log::Peak).
    peak: uart::log::Peak,
    /// The binding of the log's line, with the copy of the channel it posts
    /// through; None when the kernel refused it or the port polls.
    log_irq: Option<Handle<Interrupt>>,
    _log_view: Option<Handle<Channel>>,
    /// When the log was taken last, which spaces the takes (uart::log::Pace).
    pace: uart::log::Pace,
    /// The check of the kernel's notification (uart::log::Missed).
    missed: uart::log::Missed,
    /// The timer's deadline is a safety tick: the driver acknowledged the
    /// binding and waits for the kernel.
    safety: bool,
    /// The quiet probe (feature `quiet-probe`): the notices the driver
    /// served, the safety ticks, the budget it reads the overruns of, and the
    /// latency of the lines it writes.
    #[cfg(feature = "quiet-probe")]
    probe: Probe,
    irqs: Irq,
    /// What the interrupts of a polled port's line found.
    port_line: irq::PortLine,
    /// Init asked the driver to stop: the time by which it exits whether
    /// or not the log reached the port (`stop`).
    stop_by: Option<u64>,
    state: &'static mut State,
}

impl Uart {
    /// Sets the PL011 up (spec 13.5): waits up to IDLE_NS for the
    /// transmitter, turns the UART off, the FIFOs on with words of 8 bits,
    /// both levels at half, clears every interrupt, reads what the receive
    /// FIFO holds into the ring (its interrupt comes again only once the
    /// FIFO was empty), lets input out, turns the UART on and reads IMSC
    /// back, then opens the line (irq_ack). The divisors of the rate stay
    /// as the firmware left them.
    fn set_up(&mut self) {
        let regs = &self.regs;
        let until = time::now().saturating_add(time::ns_to_ticks(IDLE_NS));
        while regs.read(FR) & FR_BUSY != 0 && time::now() < until {}
        regs.write(CR, 0);
        regs.write(LCR_H, LCR_H_FEN | LCR_H_WLEN_8);
        regs.write(IFLS, IFLS_HALF);
        regs.write(ICR, ALL);
        let input = &mut self.state.input;
        let limit = RX_PASS.min(input.room());
        irq::receive(
            limit,
            || regs.read(FR) & FR_RXFE != 0,
            || regs.read(DR),
            input,
        );
        regs.write(IMSC, self.irqs.imsc());
        regs.write(CR, CR_ON);
        regs.read(IMSC);
        // The binding lives as long as the driver.
        self.ack();
        self.defer_output(false);
    }

    /// Opens the line again; a polled console has none.
    fn ack(&self) {
        if let Some(irq) = &self.irq {
            let _ = sys::irq_ack(irq);
        }
    }

    /// Formats a line of the driver into its output, the way the clients'
    /// bytes go, and starts it.
    fn say(&mut self, args: fmt::Arguments<'_>) {
        let mut line = Line {
            bytes: [0; LINE_MAX],
            len: 0,
        };
        // A line cut at LINE_MAX still goes.
        let _ = line.write_fmt(args);
        let _ = self.state.output.put(&line.bytes[..line.len]);
        self.kick();
    }

    /// Formats a notice of the driver into the ring of the log, so that it
    /// goes out as a whole line at a line start (Output): after a client's
    /// open line, a prompt, the line is cut with a CR LF and goes again
    /// once the notice is out. `say` puts bytes into the clients' ring and
    /// would glue them to such a line.
    fn say_log(&mut self, args: fmt::Arguments<'_>) {
        let mut line = Line {
            bytes: [0; LINE_MAX],
            len: 0,
        };
        let _ = line.write_fmt(args);
        #[cfg(feature = "mirror")]
        let _ = self
            .state
            .output
            .put_log_at(&line.bytes[..line.len], time::now_relaxed());
        #[cfg(not(feature = "mirror"))]
        let _ = self.state.output.put_log(&line.bytes[..line.len]);
        self.kick();
    }

    /// Starts output after bytes came into it outside a pass (spec 13.5):
    /// the writes that wait go into the ring as room allows, and while the
    /// transmit interrupt is masked the driver writes the first bytes to
    /// the FIFO itself. Remaining bytes resume through a separate absolute
    /// timer, preserving the held deadline across new writes and RX IRQs.
    fn kick(&mut self) {
        self.flush();
        self.refresh_drain();
        let regs = &self.regs;
        let output = &mut self.state.output;
        let tx_full = || regs.tx_full();
        let started = self
            .irqs
            .start(output, tx_full, |b| regs.write(DR, u32::from(b)))
            .is_some();
        self.refresh_drain();
        self.defer_output(started);
    }

    /// Latch physical completion before lifting a captured prefix's fence.
    fn refresh_drain(&mut self) {
        let State { output, rooms, .. } = &mut *self.state;
        output.fence(rooms.drain_target(output.submitted()));
        if output.at_fence() && uart::regs::drained(self.regs.read(FR)) {
            rooms.drain_complete(output.submitted(), |notify| {
                let _ = sys::notify(notify, 2);
            });
            output.fence(rooms.drain_target(output.submitted()));
        }
    }

    /// The same paid timer paces data and polls an unfinished hardware tail.
    fn defer_output(&mut self, started: bool) {
        let waiting = !self.state.output.is_idle()
            || self
                .state
                .rooms
                .drain_target(self.state.output.submitted())
                .is_some();
        if started || (waiting && !self.irqs.deferred()) {
            let deadline = self.irqs.defer_transmit(time::ticks_to_ns(time::now()));
            self.regs.write(IMSC, self.irqs.imsc());
            self.regs.read(IMSC);
            let _ = sys::timer_set(&self.tx_timer, deadline);
        }
    }

    /// The writes that wait go into the ring in their order while they
    /// fit; each that went gets its reply; the clients of ROOM hear of room
    /// once there is.
    fn flush(&mut self) {
        let State {
            output,
            writes,
            rooms,
            ..
        } = &mut *self.state;
        writes.flush(output, answer_write);
        rooms.to_tell(writes.roomy(output), |notify| {
            // A client that went closed it: nothing to tell then.
            let _ = sys::notify(notify, 1);
        });
    }

    /// An interrupt of the line (spec 9, 13.5): the kernel masked it at
    /// delivery. Reads MIS; reads the receive FIFO into the ring, which
    /// clears input, and answers a read that waits; writes up to TX_PASS
    /// bytes; answers the writes that fit; then ICR and IMSC as Irq::end decides (never
    /// input in ICR), IMSC read back so that the writes reached the device
    /// [G34], and irq_ack.
    fn interrupt(&mut self) {
        let regs = &self.regs;
        let mis = regs.read(MIS);
        let State { output, input, .. } = &mut *self.state;
        let limit = self.irqs.receive_limit(mis, input.room());
        irq::receive(
            limit,
            || regs.read(FR) & FR_RXFE != 0,
            || regs.read(DR),
            input,
        );
        let limit = self.irqs.transmit_limit(mis);
        irq::transmit(
            limit,
            || regs.tx_full(),
            |b| regs.write(DR, u32::from(b)),
            output,
        );
        self.answer_read();
        self.tell();
        self.flush();
        self.refresh_drain();
        let State { output, input, .. } = &mut *self.state;
        let end = self.irqs.end(mis, input.is_full(), output.is_idle());
        irq::finish(
            end,
            |reg, value| self.regs.write(reg, value),
            |reg| self.regs.read(reg),
            // The binding lives as long as the driver.
            || self.ack(),
        );
        self.defer_output(false);
    }

    /// Watches the line of a polled port (uart::irq::PortLine): says the first input it brought,
    /// and lets it go once it brings none or the port is dead, so that the binding closes and the
    /// poll alone takes input.
    fn watch_line(&mut self) {
        let input = self.regs.read(MIS) & INPUT != 0;
        match self.port_line.interrupt(input, self.regs.dead()) {
            irq::Seen::Nothing => {}
            irq::Seen::FirstInput => {
                self.say_log(format_args!("uart: input came on the port's interrupt\n"));
            }
            irq::Seen::GiveUp => {
                if self.irq.take().is_some() {
                    self.say_log(format_args!(
                        "uart: the port's line brings no input, polling alone\n"
                    ));
                }
            }
        }
    }

    /// The read that waits gets what came.
    fn answer_read(&mut self) {
        let State { input, read, .. } = &mut *self.state;
        if let Some((pending, n)) = input.answer(read)
            && !answer_read(pending, &read[..n])
        {
            input.restore(&read[..n]);
        }
    }

    /// The kernel's boot log, once, at the first start of the driver and before it
    /// says a line of its own (uart::boot): what the kernel wrote on its port before
    /// the driver began goes to the mirror only. A restarted driver (`instance` above
    /// 0) reads nothing: the first one gave it out. One step is one call of the kernel
    /// and up to LOG_BATCH records.
    #[cfg(feature = "mirror")]
    fn read_boot(&mut self, instance: u32) {
        let State {
            output,
            records,
            boot,
            ..
        } = &mut *self.state;
        let Some(boot) = boot.as_deref_mut() else {
            return;
        };
        if instance != 0 {
            boot.skip();
        }
        let log = &self.log;
        let mut peek =
            |next: u64, into: &mut uart::log::Records| sys::log_peek_boot(log, next, into).ok();
        #[cfg(feature = "steps")]
        let mut longest = 0;
        if let Some(capture) = output.mirror.as_deref_mut() {
            #[cfg(feature = "steps")]
            let mut at = time::now();
            while boot.step(&mut peek, records, |text, ticks| {
                capture.boot_text(text, ticks)
            }) {
                #[cfg(feature = "steps")]
                {
                    let now = time::now();
                    longest = longest.max(now - at);
                    at = now;
                }
            }
            #[cfg(feature = "steps")]
            {
                longest = longest.max(time::now() - at);
            }
            capture.boot_end();
        } else {
            boot.skip();
        }
        if instance == 0 {
            let (read, lost) = (boot.records, boot.lost);
            #[cfg(feature = "steps")]
            self.say_log(format_args!(
                "uart: boot log longest step {longest} ticks\n"
            ));
            self.say_log(format_args!(
                "uart: boot log {read} records to the mirror, {lost} lost\n"
            ));
        }
    }

    /// Takes batches of the kernel log into the ring of the output's log
    /// (spec 13.5, 16.3), as many as the rule of uart::log::take_more lets
    /// a period take: up to STEP_BATCHES while records are left in the rings
    /// and a batch of text fits, whether or not the text taken before went
    /// out. The port is paced on its own timer. Only the timer's tick (and
    /// the start, once) calls it, so STEP_BATCHES is the bound of the driver's
    /// log work in a period, for all its entry points together. Gives the batches and the records taken.
    fn take_log(&mut self) -> (usize, usize) {
        let mut taken = 0;
        let mut records_taken = 0;
        loop {
            let State {
                output,
                records,
                sources,
                lines,
                #[cfg(feature = "quiet-probe")]
                latency,
                ..
            } = &mut *self.state;
            if !output.accepts_log() || !uart::log::take_more(taken, output.log_room()) {
                break;
            }
            let log = &self.log;
            // Ring 0 is this CPU's, taken; the others are peeked at, and
            // the records of all come out in the order of their times.
            let mut take = |into: &mut uart::log::Records| {
                sys::log_take(log, into).unwrap_or(LogBatch {
                    count: 0,
                    lost: 0,
                    left: 0,
                })
            };
            let mut peek = |k: u64, cursor: u64, into: &mut uart::log::Records| {
                sys::log_peek_console(log, k, cursor, into).ok()
            };
            let batch = sources.next(&mut take, &mut peek, records);
            self.left = batch.left;
            self.peak.batch(batch);
            records_taken += (batch.count as usize).min(LOG_BATCH);
            #[cfg(feature = "mirror")]
            uart::mirror::timed_text(records, batch, lines, |bytes, ticks| {
                let _ = output.put_log_at(
                    bytes,
                    if ticks == 0 {
                        time::now_relaxed()
                    } else {
                        ticks
                    },
                );
            });
            #[cfg(not(feature = "mirror"))]
            uart::log::text(records, batch, lines, |bytes| {
                // A batch fits: take_more asked for the room of its worst.
                let _ = output.put_log(bytes);
            });
            taken += 1;
            #[cfg(feature = "quiet-probe")]
            {
                let now = time::ticks_to_ns(time::now());
                for bytes in records.iter().take((batch.count as usize).min(LOG_BATCH)) {
                    if let Ok(r) = uart::log::record(bytes)
                        && uart::probe::is_line(r.text)
                    {
                        let written = time::ticks_to_ns(r.time);
                        latency.taken(now.saturating_sub(written) / 1_000);
                    }
                }
            }
            if self.left == 0 {
                break;
            }
        }
        if taken > 0 {
            self.kick();
        }
        (taken, records_taken)
    }

    /// Arms the timer (spec 10) at the first deadline t0 + k * period after
    /// now, the period uart::log::DRAIN_NS while the driver holds text it
    /// has not put out or the rings hold records it has not taken, and
    /// IDLE_NS when none; those that passed are not made up. Never at once:
    /// a step that took nothing must not ask for another.
    fn arm(&mut self) {
        let now = time::ticks_to_ns(time::now());
        let room = self.state.output.log_room();
        let ns = if self.log_irq.is_some() {
            let drained = self.drained();
            self.safety = drained;
            uart::log::period_bound_ns(drained)
        } else {
            // No binding: no tick is a safety tick.
            self.safety = false;
            uart::log::period_ns(self.left, room)
        };
        let ns = if self.poll { ns.min(POLL_NS) } else { ns };
        self.deadline = next_release(self.t0, ns, now);
        // The driver's own timer: timer_set has no error to give.
        let _ = sys::timer_set(&self.timer, self.deadline);
    }

    /// Whether everything the kernel gave is out and no record waits
    /// (uart::log::drained).
    fn drained(&self) -> bool {
        let State {
            output,
            sources,
            lines,
            ..
        } = &*self.state;
        uart::log::drained(
            self.left > 0 || sources.more(),
            output.log_done(),
            lines.any_open(),
            self.stop_by.is_some(),
        )
    }

    /// The log was taken now: the notification waits at least DRAIN_NS
    /// from here (uart::log::Pace).
    fn pace_took(&mut self) {
        self.pace.took(time::ticks_to_ns(time::now()));
    }

    /// The end of a step that took the log: with the binding of the log's
    /// line and nothing held, the driver acknowledges it, which arms the
    /// kernel's notification of the next record (the kernel looks at the
    /// rings once more, so a record that came meanwhile posts at once), and
    /// the timer is the safety tick; otherwise the timer is the drain's.
    /// A binding that cannot be acknowledged is dropped, and the driver
    /// reads the log on its timer from then on.
    fn settle(&mut self) {
        if self.drained()
            && let Some(irq) = &self.log_irq
            && sys::irq_ack(irq).is_err()
        {
            self.log_irq = None;
            self.say_log(format_args!(
                "uart: the kernel log wake went away, reading the log every {} ms\n",
                uart::log::IDLE_NS / 1_000_000
            ));
        }
        self.arm();
    }

    /// Says the largest backlog of the kernel's rings the driver saw, once
    /// it is out (`idle`: the driver holds no log text and the rings no
    /// records) or the driver ends (spec 13.5, 16.3).
    fn say_peak(&mut self, ends: bool) {
        let idle = ends || (self.left == 0 && self.state.output.log_done());
        if let Some(peak) = self.peak.say(idle) {
            self.say_log(format_args!("uart: log backlog peak {peak} records\n"));
        }
    }

    /// A short, replay-safe flush of received console input only.
    fn flush_input(&mut self, r: &mut Request<'_>) -> Answer {
        let request = match InputFlush::read(r.body()) {
            Ok(request) if r.handles.is_empty() => request,
            Ok(_) => return Answer::Status(Status::BadSize),
            Err(status) => return Answer::Status(status),
        };
        let regs = &self.regs;
        match irq::flush_input(
            &mut self.state.input,
            &mut self.irqs,
            r.label(),
            request.nonce,
            || regs.read(FR) & FR_RXFE != 0,
            || regs.read(DR),
        ) {
            Ok(mask) => {
                if let Some(mask) = mask {
                    self.regs.write(IMSC, mask);
                    self.regs.read(IMSC);
                }
                Answer::Status(Status::Ok)
            }
            Err(error) => Answer::Status(Status::Kernel(error)),
        }
    }

    /// Acknowledge only the captured software output of the owning console.
    fn flush_output(&mut self, r: &mut Request<'_>) -> Answer {
        let request = match proto_uart::OutputFlush::read(r.body()) {
            Ok(request) if r.handles.is_empty() => request,
            Ok(_) => return Answer::Status(Status::BadSize),
            Err(status) => return Answer::Status(status),
        };
        let State {
            input,
            output,
            writes,
            rooms,
            ..
        } = &mut *self.state;
        if !input.claim_console(r.label()) {
            return Answer::Status(Status::Kernel(Error::BadState));
        }
        match output.flush_clients(r.label(), request.nonce) {
            Ok(Some(removed)) => {
                rooms.drain_discard(
                    output.submitted(),
                    output.submitted(),
                    removed + writes.queued_bytes(),
                );
                writes.discard(answer_write);
                rooms.to_tell(true, |notify| {
                    let _ = sys::notify(notify, 1);
                });
                // The bytes already in the transmit FIFO go too; the receive FIFO moves into the
                // ring first.
                let regs = &self.regs;
                irq::flush_transmit_fifo(
                    input,
                    || regs.read(FR) & FR_RXFE != 0,
                    || regs.read(DR),
                    |v| regs.write(CR, v),
                    |v| regs.write(LCR_H, v),
                );
                regs.read(CR);
                self.answer_read();
                self.tell();
                self.refresh_drain();
                self.defer_output(false);
                Answer::Status(Status::Ok)
            }
            Ok(None) => Answer::Status(Status::Ok),
            Err(status) => Answer::Status(status),
        }
    }

    /// Observe only an existing paid ROOM and a full terminal operation key.
    fn drain(&mut self, r: &mut Request<'_>) -> Answer {
        if Method::from_number(r.method()) == Some(Method::DrainState) {
            if r.body().finish().is_err() || !r.handles.is_empty() {
                return Answer::Status(Status::BadSize);
            }
            let ready = self.state.output.clients_empty()
                && self.state.writes.is_empty()
                && uart::regs::drained(self.regs.read(FR));
            return match (DrainReply { ready }).write(r.reply()) {
                Ok(()) => Answer::Reply(Outgoing::new()),
                Err(status) => Answer::Status(status),
            };
        }
        let key = match DrainKey::read(r.body()) {
            Ok(request) if r.handles.is_empty() => request.key,
            Ok(_) => return Answer::Status(Status::BadSize),
            Err(status) => return Answer::Status(status),
        };
        let label = r.label();
        let method = Method::from_number(r.method());
        let State {
            output,
            writes,
            rooms,
            ..
        } = &mut *self.state;
        let ready = match method {
            Some(Method::DrainStart) => rooms.drain_begin(
                label,
                key,
                output.target().wrapping_add(writes.queued_bytes() as u64),
            ),
            Some(Method::DrainTake) => rooms.drain(label, key),
            Some(Method::DrainRelease) => rooms.drain_release(label, key).then_some(false),
            _ => None,
        };
        let Some(mut ready) = ready else {
            return Answer::Status(Status::Kernel(Error::BadState));
        };
        self.kick();
        if method != Some(Method::DrainRelease) {
            ready = self.state.rooms.drain(label, key).unwrap_or(ready);
        }
        match (DrainReply { ready }).write(r.reply()) {
            Ok(()) => Answer::Reply(Outgoing::new()),
            Err(status) => Answer::Status(status),
        }
    }

    /// WRITE (spec 13.5, 13.8): the bytes go into the ring whole and the
    /// reply goes at once, or they wait whole for room (Writes::write); a
    /// fifth write that would wait gets LIMIT_REACHED.
    fn write(&mut self, r: &mut Request<'_>) -> Answer {
        let bytes = match WriteRequest::read(r.body()) {
            Ok(request) => request.bytes,
            Err(status) => return Answer::Status(status),
        };
        #[cfg(feature = "mirror-measure")]
        if bytes == b"mirror maximum\n" {
            let maximum = |k| rt::service::step_maximum(k).map_or(0, |v| v.0);
            // Include notices, the driver's own steps and departed sessions.
            let worst = (0..=66).map(maximum).max().unwrap_or(0);
            let overruns = self.probe_overruns().unwrap_or(u64::MAX);
            self.say(format_args!(
                "uart maximum {worst} write {} log {} overruns {overruns}\n",
                maximum(1),
                maximum(64)
            ));
        }
        let label = r.label();
        let Some(pending) = r.defer() else {
            return Answer::Deferred;
        };
        let State { output, writes, .. } = &mut *self.state;
        #[cfg(feature = "restart-probe")]
        crash_on_marker(bytes);
        match writes.write(output, label, bytes, pending) {
            writes::Taken::Now(n, pending) => answer_write(pending, n),
            writes::Taken::Waits => {}
            writes::Taken::Full(pending) => refuse(pending, Error::LimitReached),
        }
        self.kick();
        Answer::Deferred
    }

    /// WRITE_SOME (5f): the part of the bytes that fits goes into the ring,
    /// and the reply goes at once with its count.
    fn write_some(&mut self, r: &mut Request<'_>, stream: bool) -> Answer {
        let bytes = match WriteRequest::read(r.body()) {
            Ok(request) => request.bytes,
            Err(status) => return Answer::Status(status),
        };
        let State { output, writes, .. } = &mut *self.state;
        #[cfg(feature = "restart-probe")]
        crash_on_marker(bytes);
        let n = writes.write_some(output, bytes, stream);
        let reply = WriteReply { written: n as u32 }.write(r.reply());
        self.kick();
        match reply {
            Ok(()) => Answer::Reply(Outgoing::new()),
            Err(status) => Answer::Status(status),
        }
    }

    /// ROOM (5f): the room of the ring, and the notification armed below
    /// ROOM_MARK, through the handle the client's first ROOM brought.
    fn room(&mut self, r: &mut Request<'_>) -> Answer {
        if r.body().finish().is_err() || r.handles.len() > 1 {
            return Answer::Status(Status::BadSize);
        }
        let notify = if r.handles.is_empty() {
            None
        } else {
            match r.handles.take::<Channel>(0) {
                Ok(handle) => Some(handle),
                Err(error) => return Answer::Status(Status::Kernel(error)),
            }
        };
        let label = r.label();
        let State {
            output,
            writes,
            rooms,
            ..
        } = &mut *self.state;
        let roomy = writes.roomy(output);
        let armed = match rooms.room(label, notify, roomy) {
            Armed::Now => false,
            Armed::Armed => true,
            Armed::Refused => return Answer::Status(Status::Kernel(Error::LimitReached)),
        };
        let room = output.room() as u32;
        match (RoomReply { room, armed }).write(r.reply()) {
            Ok(()) => Answer::Reply(Outgoing::new()),
            Err(status) => Answer::Status(status),
        }
    }

    /// READ (spec 13.5, 13.8): the first client that reads owns the
    /// console; the bytes that came go at once, or the reply waits for
    /// input (Input::read); another client, or a second read that would
    /// wait, gets BAD_STATE. Input masked for a full ring is let out again
    /// once bytes went.
    fn read(&mut self, r: &mut Request<'_>) -> Answer {
        let max = match ReadRequest::read(r.body()) {
            Ok(request) => request.max as usize,
            Err(status) => return Answer::Status(status),
        };
        let label = r.label();
        let Some(pending) = r.defer() else {
            return Answer::Deferred;
        };
        let State { input, read, .. } = &mut *self.state;
        match input.read(label, max, pending, read) {
            input::Taken::Now(n, pending) => {
                if !answer_read(pending, &read[..n]) {
                    input.restore(&read[..n]);
                }
            }
            input::Taken::Waits => {}
            input::Taken::Refused(pending) => refuse(pending, Error::BadState),
        }
        if let Some(imsc) = self.irqs.drained(self.state.input.is_full()) {
            self.regs.write(IMSC, imsc);
            self.regs.read(IMSC);
        }
        Answer::Deferred
    }

    /// READ_START (proto_uart, proto_wire::long): the bytes there are, or
    /// WAIT with the key of the read, which waits holding no reply.
    fn read_start(&mut self, r: &mut Request<'_>) -> Answer {
        let max = match ReadRequest::read(r.body()) {
            Ok(request) => request.max as usize,
            Err(status) => return Answer::Status(status),
        };
        let State { input, read, .. } = &mut *self.state;
        let reply = match input.start(r.label(), max, read) {
            input::Start::Now(n) => long::Reply::Ready(&read[..n]),
            input::Start::Wait(key) => long::Reply::Wait(key),
            input::Start::Refused => return Answer::Status(Status::Kernel(Error::BadState)),
        };
        let answer = long_answer(r, reply);
        if let Some(imsc) = self.irqs.drained(self.state.input.is_full()) {
            self.regs.write(IMSC, imsc);
            self.regs.read(IMSC);
        }
        answer
    }

    /// READ_TAKE and READ_CANCEL: the bytes that came, or ARMED (keeping
    /// the handle with NOTIFY the first READ_TAKE brings), or CANCELLED.
    fn read_take(&mut self, r: &mut Request<'_>, cancel: bool) -> Answer {
        let key = match ReadKey::read(r.body()) {
            Ok(key) => key.key,
            Err(status) => return Answer::Status(status),
        };
        let notify = if cancel || r.handles.is_empty() {
            None
        } else {
            match r.handles.take::<Channel>(0) {
                Ok(handle) => Some(handle),
                Err(error) => return Answer::Status(Status::Kernel(error)),
            }
        };
        let label = r.label();
        let State { input, read, .. } = &mut *self.state;
        let taken = if cancel {
            input.cancel(label, key, read)
        } else {
            input.take(label, key, notify, read)
        };
        let reply = match taken {
            input::Taken2::Ready(n) => long::Reply::Ready(&read[..n]),
            input::Taken2::Armed => long::Reply::Armed,
            input::Taken2::Cancelled => long::Reply::Cancelled,
            input::Taken2::Unknown => return Answer::Status(Status::Kernel(Error::BadState)),
        };
        let answer = long_answer(r, reply);
        if let Some(imsc) = self.irqs.drained(self.state.input.is_full()) {
            self.regs.write(IMSC, imsc);
            self.regs.read(IMSC);
        }
        answer
    }

    /// Tells the waiting read in two steps that input came: bit 0 in its
    /// slot, once.
    fn tell(&mut self) {
        if let Some(notify) = self.state.input.to_tell() {
            // A client that went closed it: nothing to tell then.
            let _ = sys::notify(notify, 1);
        }
    }
}

/// The methods of the driver: CRASH only with the feature `crash`, and
/// the loop answers UNKNOWN_METHOD to it without (spec 13.5).
#[cfg(feature = "crash")]
const METHODS: &[u16] = &[
    Method::Write.number(),
    Method::Read.number(),
    Method::ReadStart.number(),
    Method::ReadTake.number(),
    Method::ReadCancel.number(),
    Method::Clone.number(),
    Method::WriteSome.number(),
    Method::WriteStream.number(),
    Method::Room.number(),
    Method::DrainStart.number(),
    Method::DrainTake.number(),
    Method::DrainRelease.number(),
    Method::DrainState.number(),
    Method::InputFlush.number(),
    Method::OutputFlush.number(),
    Method::Crash.number(),
];
#[cfg(not(feature = "crash"))]
const METHODS: &[u16] = &[
    Method::Write.number(),
    Method::Read.number(),
    Method::ReadStart.number(),
    Method::ReadTake.number(),
    Method::ReadCancel.number(),
    Method::Clone.number(),
    Method::WriteSome.number(),
    Method::WriteStream.number(),
    Method::Room.number(),
    Method::DrainStart.number(),
    Method::DrainTake.number(),
    Method::DrainRelease.number(),
    Method::DrainState.number(),
    Method::InputFlush.number(),
    Method::OutputFlush.number(),
];

impl Service<HELD> for Uart {
    const VERSION: u16 = VERSION;
    const METHODS: &'static [u16] = METHODS;
    type Data = ();

    fn request(&mut self, _: &mut Session<(), HELD>, r: &mut Request<'_>) -> Answer {
        match Method::from_number(r.method()) {
            Some(Method::Write) => self.write(r),
            Some(Method::Read) => self.read(r),
            Some(Method::ReadStart) => self.read_start(r),
            Some(Method::ReadTake) => self.read_take(r, false),
            Some(Method::ReadCancel) => self.read_take(r, true),
            Some(Method::Clone) => self.clone_session(r),
            Some(m @ (Method::WriteSome | Method::WriteStream)) => {
                self.write_some(r, m == Method::WriteStream)
            }
            Some(Method::Room) => self.room(r),
            Some(Method::InputFlush) => self.flush_input(r),
            Some(Method::OutputFlush) => self.flush_output(r),
            Some(
                Method::DrainStart | Method::DrainTake | Method::DrainRelease | Method::DrainState,
            ) => self.drain(r),
            #[cfg(feature = "crash")]
            Some(Method::Crash) => crash(r),
            _ => Answer::Status(Status::UnknownMethod),
        }
    }

    /// The client went: its writes that wait leave, its handle of ROOM
    /// goes, and when it owned the console, the console is free and its
    /// read that waits goes.
    fn gone(&mut self, s: &mut Session<(), HELD>) {
        let label = s.label();
        let State {
            output,
            writes,
            input,
            rooms,
            ..
        } = &mut *self.state;
        writes.gone_before(label, output.target(), drop, |start, len| {
            rooms.drain_discard(output.submitted(), start, len);
        });
        output.forget_flush(label);
        rooms.gone(label);
        drop(input.gone(label));
        self.kick();
    }

    /// The last copy of a session CLONE gave went.
    fn closed(&mut self, label: u64) {
        self.clones.gone(label);
    }

    /// The interrupt of the line, the kernel's notification of a record, and
    /// the timer of the reads of the log: a stale expiry, before its
    /// deadline, changes nothing.
    fn notification(&mut self, n: Notice) {
        #[cfg(feature = "quiet-probe")]
        {
            self.probe.wakeups += 1;
            self.probe.reason = match (n.source, n.label) {
                (Source::Interrupt, LOG_LABEL) => 1,
                (Source::Timer, TIMER_LABEL) if self.safety => 2,
                (Source::Timer, TIMER_LABEL) => 3,
                _ => 4,
            };
        }
        match (n.source, n.label) {
            (Source::Interrupt, LOG_LABEL) => self.log_notified(),
            (Source::Interrupt, _) => {
                #[cfg(feature = "steps")]
                rt::service::step_detail(1);
                if self.poll {
                    self.watch_line();
                }
                self.interrupt()
            }
            (Source::Timer, TX_TIMER_LABEL)
                if self.irqs.resume_transmit(time::ticks_to_ns(time::now())) =>
            {
                #[cfg(feature = "steps")]
                rt::service::step_detail(2);
                self.kick();
            }
            (Source::Timer, TIMER_LABEL) if time::reached(self.deadline) => {
                if self.poll {
                    self.interrupt();
                }
                let safety = self.safety;
                self.log_step(safety);
            }
            _ => {}
        }
    }

    /// The quiet probe's lines for the latency: one at each heartbeat once the
    /// quiet window is over, which no other wake-up of the driver is near.
    #[cfg(feature = "quiet-probe")]
    fn maintenance(&mut self, _: &mut [Option<Session<(), HELD>>], notice: Notice) {
        // The overruns of the budget since the last wake-up are this one's, by its reason: the
        // heartbeat is no notification of the driver's, the rest set the reason in `notification`.
        let reason = if notice.source == Source::Timer && notice.label == 0 {
            REASON_BEAT
        } else {
            self.probe.reason
        };
        // The kernel counts an overrun when the budget's event fires, up to a period (10 ms)
        // after the step that ran it out, so the ones seen now belong to the wake-up before this.
        if let Some(now) = self.probe_overruns() {
            self.probe.reasons[self.probe.previous] += now.wrapping_sub(self.probe.last);
            self.probe.last = now;
        }
        self.probe.previous = reason;
        self.probe.reason = 4;
        if notice.source == Source::Timer
            && notice.label == 0
            && self.state.latency.writes(self.probe.ticks)
        {
            let n = self.state.latency.written();
            let _ = rt::console::write_fmt(format_args!("uart: latency probe line {n}\n"));
        }
    }

    /// Init's stop notice: the driver is the last of the system to stop, so
    /// the log holds the last lines of the others. It goes on taking the
    /// log on its tick, at the rate of any other period, and exits once the kernel has nothing more for it and
    /// the port took all it was given, or at STOP_DRAIN_NS.
    fn stop(&mut self) {
        let by = time::ticks_to_ns(time::now()).saturating_add(STOP_DRAIN_NS);
        self.stop_by = Some(by);
        // The log is taken on the tick alone, at most STEP_BATCHES a period
        // (uart::log): the next tick, within IDLE_NS, does it and checks for the
        // exit, so the stop adds no step of its own.
        self.arm();
    }
}

#[cfg(feature = "quiet-probe")]
impl Uart {
    /// The overruns of the driver's budget the kernel counts, if they can be read.
    fn probe_overruns(&self) -> Option<u64> {
        let budget = self.probe.budget.as_ref()?;
        sys::budget_info(budget).ok().map(|info| info.overruns)
    }
}

impl Uart {
    /// The kernel says a record landed, and the binding stays masked until
    /// `settle` acknowledges it: the log is taken now when the last take is
    /// DRAIN_NS behind, and at the time that makes it so otherwise, so that
    /// the work of the driver in a period stays STEP_BATCHES whatever the
    /// rate of the records (uart::log::Pace).
    fn log_notified(&mut self) {
        self.missed.notified();
        let now = time::ticks_to_ns(time::now());
        match self.pace.notified(now) {
            uart::log::Due::Now => self.log_step(false),
            uart::log::Due::At(at) => {
                #[cfg(feature = "steps")]
                rt::service::step_detail(4);
                self.safety = false;
                self.deadline = at;
                // The driver's own timer: timer_set has no error to give.
                let _ = sys::timer_set(&self.timer, at);
            }
        }
    }

    /// Whether the binding of the log's line is masked; None without the
    /// binding or when it cannot be read.
    fn log_masked(&self) -> Option<bool> {
        let irq = self.log_irq.as_ref()?;
        sys::irq_info(irq).ok().map(|info| info.masked)
    }

    /// The check of the kernel's notification at a step that took `records`
    /// records (uart::log::Missed): the suspicion that is due is judged, and
    /// a safety tick that found records raises one.
    fn check_wake(&mut self, safety: bool, records: usize) {
        let now = time::ticks_to_ns(time::now());
        if self.missed.due(now)
            && let Some(n) = self.missed.judge(self.log_masked(), now)
        {
            self.say_log(format_args!("uart: log wake missed {n} records\n"));
        }
        if safety && records > 0 {
            let masked = self.log_masked();
            self.missed.found(records, masked, now);
        }
    }

    /// A step of the log: the batches the period allows, then the rule for
    /// what follows. `safety` says the tick was the safety timer's: records
    /// it finds while the binding is open may have had no post. A step
    /// uart::log::GRACE_NS later judges that (uart::log::Missed): without
    /// a notification the driver says so once, and xtask fails the run for
    /// the line.
    fn log_step(&mut self, safety: bool) {
        let (batches, records) = self.take_log();
        self.pace_took();
        #[cfg(feature = "steps")]
        if records > 0 {
            rt::service::step_detail(100 + records as u64);
        } else if batches == 0 {
            rt::service::step_detail(3);
        } else {
            rt::service::step_own();
        }
        #[cfg(not(feature = "steps"))]
        let _ = batches;
        // The probe says nothing before the window is over, so that no line of its own
        // (the console's transmit interrupts and the drain that follow) is counted in it.
        #[cfg(feature = "quiet-probe")]
        if safety {
            self.probe.ticks += 1;
            let overruns = self
                .probe
                .budget
                .as_ref()
                .and_then(|b| sys::budget_info(b).ok())
                .map_or(u64::MAX, |info| info.overruns);
            let at = time::ticks_to_ns(time::now()) / 1_000_000;
            let now = (self.probe.wakeups, overruns, at);
            if self.probe.ticks == 1 {
                self.probe.first = now;
                self.probe.first_reasons = self.probe.reasons;
            } else if self.probe.ticks == 11 {
                let d: [u64; REASONS] =
                    core::array::from_fn(|i| self.probe.reasons[i] - self.probe.first_reasons[i]);
                self.say_log(format_args!(
                    "uart: quiet reasons beat {} log {} safe {} drain {} other {}\n",
                    d[0], d[1], d[2], d[3], d[4]
                ));
                let (w, o, t) = self.probe.first;
                self.say_log(format_args!(
                    "uart: quiet window wakeups {} overruns {} ms {}\n",
                    now.0 - w,
                    now.1.wrapping_sub(o),
                    now.2 - t
                ));
            }
            if self.state.latency.lines() >= uart::probe::LINES && !self.probe.said_latency {
                self.probe.said_latency = true;
                let (longest, p99) = self.state.latency.longest_and_p99();
                self.say_log(format_args!(
                    "uart: quiet latency max {longest} us p99 {p99} us lines {}\n",
                    uart::probe::LINES
                ));
            }
        }
        self.check_wake(safety, records);
        self.say_peak(false);
        self.settle();
        self.exit_if_drained();
    }
    /// After a tick, once init asked for the stop: the process ends when
    /// the last take of the log found nothing and every byte went out, or
    /// when the time is up.
    fn exit_if_drained(&mut self) {
        let Some(by) = self.stop_by else { return };
        let out = &self.state.output;
        let drained = self.left == 0
            && out.log_done()
            && out.clients_empty()
            && uart::regs::drained(self.regs.read(FR));
        if drained {
            sys::process_exit(0)
        }
        if time::ticks_to_ns(time::now()) >= by {
            // What the driver took and did not send is gone: the ring's
            // `seen` cursor passed it, so the end of the system will not
            // print it. One line tells how much, through debug_write, which
            // the end path prints.
            let lost = self.state.output.unsent();
            if lost > 0 {
                let _ = rt::console::write_fmt(format_args!(
                    "uart: stopped with {lost} bytes of the log not sent\n"
                ));
            }
            sys::process_exit(0)
        }
    }
}

impl Uart {
    /// CLONE: a session of the driver's own label (bit 63, which no label
    /// of init has) for a child of the client.
    fn clone_session(&mut self, r: &mut Request<'_>) -> Answer {
        if r.body().finish().is_err() || !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let Ok(label) = self.clones.give(1 << 63, r.label()) else {
            return Answer::Status(Status::Kernel(Error::LimitReached));
        };
        let rights = abi::Rights::SEND.union(abi::Rights::TRANSFER);
        match sys::handle_label(&self.channel, rights, label, self.level) {
            Ok(session) => {
                if r.reply().u32(0).is_err() {
                    self.clones.gone(label);
                    return Answer::Status(Status::BadSize);
                }
                Answer::Reply([session.erase()].into())
            }
            Err(e) => {
                self.clones.gone(label);
                Answer::Status(Status::Kernel(e))
            }
        }
    }
}

/// CRASH (spec 13.5): BAD_SIZE for a request with a body; otherwise a
/// load from page 0, which nothing maps, ends the driver with a fault
/// while it holds the request: the kernel ends the process alone (spec
/// 7.9), answers the client PEER_CLOSED (spec 6.8) and writes its line of
/// the fault into its log, and init starts the driver again.
#[cfg(feature = "crash")]
fn crash(r: &Request<'_>) -> Answer {
    if r.body().finish().is_err() {
        return Answer::Status(Status::BadSize);
    }
    // SAFETY: the load is the fault the method exists for; the thread
    // never runs after it.
    unsafe {
        core::arch::asm!(
            "ldr {t}, [{a}]",
            t = out(reg) _,
            a = in(reg) 0_usize,
            options(nostack, readonly),
        )
    };
    // Never reached: the kernel ended the thread at the load.
    Answer::Status(Status::Kernel(Error::BadState))
}

/// The instance of the driver is not the first (feature `restart-probe`).
#[cfg(feature = "restart-probe")]
static RESTARTED: AtomicBool = AtomicBool::new(false);

/// The probe of the restart (feature `restart-probe`): the driver ends with the fault of CRASH
/// when the bytes of a client hold the marker, once the bytes are in its ring.
#[cfg(feature = "restart-probe")]
fn crash_on_marker(bytes: &[u8]) {
    // The first instance only: the writer sends the bytes again to the next one.
    if RESTARTED.load(Ordering::Relaxed) {
        return;
    }
    if bytes.windows(12).any(|w| w == b"crash-uart-2") {
        // SAFETY: the load is the fault the probe exists for, as in `crash`.
        unsafe {
            core::arch::asm!(
                "ldr {t}, [{a}]",
                t = out(reg) _,
                a = in(reg) 0_usize,
                options(nostack, readonly),
            )
        };
    }
}

/// The reply to a WRITE of `n` bytes that all went into the ring.
fn answer_write(pending: Pending, n: u32) {
    let mut w = Writer::new();
    // Eight bytes fit a reply.
    let _ = WriteReply { written: n }.write(&mut w);
    // A reply the client could not take is no error of the driver.
    let _ = pending.answer(w.as_bytes(), Outgoing::new());
}

/// The reply to a READ with `bytes`, 1 to RX_RING of them.
fn answer_read(pending: Pending, bytes: &[u8]) -> bool {
    let mut w = Writer::new();
    // At most RX_RING bytes after eight fit a reply.
    let _ = ReadReply { bytes }.write(&mut w);
    pending.answer(w.as_bytes(), Outgoing::new()).is_ok()
}

/// The reply of a long operation, through the request's reply buffer.
fn long_answer(r: &mut Request<'_>, reply: long::Reply<'_>) -> Answer {
    match reply.write(r.reply()) {
        Ok(()) => Answer::Reply(Outgoing::new()),
        Err(status) => Answer::Status(status),
    }
}

/// A reply that is the status of `error` alone.
fn refuse(pending: Pending, error: Error) {
    let _ = pending.answer(&proto_wire::reply(Status::Kernel(error)), Outgoing::new());
}

/// The longest line the driver says of itself.
const LINE_MAX: usize = 64;

/// Bytes formatted into a line of LINE_MAX bytes at most.
struct Line {
    bytes: [u8; LINE_MAX],
    len: usize,
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        let room = self.bytes.get_mut(self.len..end).ok_or(fmt::Error)?;
        room.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// The loop's structure stays small, as the stack is its home and has no
/// guard page: it takes 96 bytes with the clones in `CLONE_TABLE`, and
/// would take several K more with the table in it.
const _: () = assert!(core::mem::size_of::<Uart>() <= 512);
