// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls, the registers and the memory of the service (`main.rs`).

use abi::{Access, Rights, Source};
use core::arch::asm;
use core::mem::ManuallyDrop;
use input_focus::focus::{self, Focus, Refusal};
use proto_init::ServiceArgs;
use proto_input::{
    Event, INVALID, MAX_READ, Method, NOT_ALLOWED, REVOKED, VERSION, code, read_max, write_events,
};
use proto_wire::Status;
use rt::handle::{Channel, Interrupt, Memory, Outgoing, Resource, Timer};
use rt::service::{Answer, Config, Heartbeat, Notice, Request, Service, Session};
use rt::{Handle, mmio, sys, time};
use usb_input::{CONTROLLERS, Inputs, Kind, Limit, Plan};
use xhci::layout::OBJECT;
use xhci::{Barrier, Boot, Fatal, Host, Hw, Note, Sink};

rt::entry!(main);

/// Where the service maps its DMA object and the registers.
const DMA_AT: usize = 0x10_0000_0000;
const MMIO_AT: usize = 0x10_1000_0000;
/// The window of the registers: the two controllers of the table.
const WINDOW: u64 = 0x8000;
const PAGE: u64 = 4096;
/// As the Virtio driver's (`virtio-input`).
const SESSIONS: usize = 16;
/// The bit the holder of the focus is told that events wait for it.
const WAKE: u64 = 1;
/// The bit of the service's notification to itself for controller `c`.
const MORE: u64 = 1;
/// The bit of the notification that a line waits to be said.
const SAY: u64 = 1 << CONTROLLERS;
/// The lines that may wait.
const LINES: usize = 32;
/// The label of the service's timer on its channel.
const TIMER_LABEL: u64 = 1;
const MS: u64 = 1_000_000;

/// The codes of a start that failed, and of a service that gives up.
const NO_START_DATA: u64 = 1;
const BUDGET: u64 = 2;
const NOT_REGISTERED: u64 = 3;
const NOT_MAPPED: u64 = 4;
const STOPPED: u64 = 5;
/// No controller is there, or one is not what the table stops (`CAPLENGTH`):
/// init marks the service broken after two such ends.
const NO_CONTROLLER: u64 = 8;
/// A controller needed a fourth reset within a minute: init starts the service
/// again, and stops the controllers first.
const TOO_MANY_RESETS: u64 = 9;
/// The key F12 of a keyboard ended the service (feature `crash`).
#[cfg(feature = "crash")]
const CRASHED: u64 = 10;

/// The registers of one controller and its part of the DMA object.
struct Bus {
    registers: usize,
    memory: usize,
    address: u64,
}

impl Hw for Bus {
    fn read(&mut self, offset: u32) -> u32 {
        // A controller that names a register beyond its part of the window
        // reads as absent there.
        if u64::from(offset) >= PART {
            return u32::MAX;
        }
        // SAFETY: the window maps the registers as device memory, `PART` of
        // them for this controller.
        unsafe { mmio::read32(self.registers + offset as usize) }
    }

    fn write(&mut self, offset: u32, value: u32) {
        if u64::from(offset) >= PART {
            return;
        }
        // SAFETY: as in `read`.
        unsafe { mmio::write32(self.registers + offset as usize, value) }
    }

    // The `nop` belongs to the access: the compiler does not see the `ldr` or
    // `str` of an `asm!`, and may put a multiply-accumulate right after it
    // (Cortex-A53 erratum 835769).
    fn mem_read(&self, at: u32) -> u32 {
        let value: u32;
        // SAFETY: `at` is a word of the controller's part of the object, which
        // stays mapped; the controller writes it, so each access is one `ldr`.
        unsafe {
            asm!("ldr {v:w}, [{a}]", "nop", a = in(reg) self.memory + at as usize,
                v = out(reg) value, options(nostack, preserves_flags))
        };
        value
    }

    fn mem_write(&mut self, at: u32, value: u32) {
        // SAFETY: as in `mem_read`.
        unsafe {
            asm!("str {v:w}, [{a}]", "nop", a = in(reg) self.memory + at as usize,
                v = in(reg) value, options(nostack, preserves_flags))
        };
    }

    /// Sixteen bytes a store: a ring or a context is a page or half of one,
    /// and word by word it would fill a step by itself.
    fn clear(&mut self, at: u32, len: u32) {
        let mut address = self.memory + at as usize;
        let end = address + len as usize;
        while address + 16 <= end {
            // SAFETY: the bytes lie in the controller's part of the object,
            // which is normal memory and stays mapped; `address` is a
            // multiple of 16, as `at` of every table of `xhci::layout` is.
            unsafe {
                asm!("stp xzr, xzr, [{a}]", "nop", a = in(reg) address, options(nostack, preserves_flags))
            };
            address += 16;
        }
        while address < end {
            // SAFETY: as above, for a word.
            unsafe {
                asm!("str wzr, [{a}]", "nop", a = in(reg) address, options(nostack, preserves_flags))
            };
            address += 4;
        }
    }

    fn barrier(&mut self, barrier: Barrier) {
        match barrier {
            Barrier::Publish => mmio::wmb(),
            // SAFETY: a barrier has no other effect.
            Barrier::Consume => unsafe { asm!("dmb oshld", options(nostack, preserves_flags)) },
            // SAFETY: as above.
            Barrier::Doorbell => unsafe { asm!("dsb st", options(nostack, preserves_flags)) },
        }
    }

    fn address(&self, at: u32) -> u64 {
        self.address + u64::from(at)
    }
}

/// The registers each controller's doorbells and runtime registers may reach:
/// its part of the window.
const PART: u64 = WINDOW / CONTROLLERS as u64;

fn now_ms() -> u64 {
    time::ticks_to_ns(time::now()) / MS
}

/// A line about a device or a port. A line costs more than a step may take
/// together with the work of a controller, so each is said in a step of its
/// own.
#[derive(Clone, Copy)]
enum What {
    Up,
    Attached {
        device: u8,
        interface: u8,
        boot: Boot,
    },
    Gone {
        device: u8,
    },
    /// Reports too short for their protocol, so far.
    Short(u32),
    Note(Note),
    /// A line a port may bring about again and again (`Limit`).
    Port {
        port: u8,
        kind: Kind,
        held: u32,
    },
}

/// The lines that wait, oldest first.
struct Lines {
    ring: [(u8, What); LINES],
    first: usize,
    count: usize,
    dropped: u32,
}

impl Lines {
    const fn new() -> Lines {
        Lines {
            ring: [(0, What::Up); LINES],
            first: 0,
            count: 0,
            dropped: 0,
        }
    }

    fn push(&mut self, controller: usize, what: What) {
        if self.count == LINES {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.ring[(self.first + self.count) % LINES] = (controller as u8, what);
        self.count += 1;
    }

    /// Says the oldest line; whether more wait.
    fn say(&mut self) -> bool {
        if self.count == 0 {
            return false;
        }
        let (c, what) = self.ring[self.first];
        self.first = (self.first + 1) % LINES;
        self.count -= 1;
        match what {
            What::Up => rt::println!("usb-input: controller {c} up"),
            What::Attached {
                device,
                interface,
                boot,
            } => {
                let kind = match boot {
                    Boot::Keyboard => "keyboard",
                    Boot::Mouse => "mouse",
                };
                rt::println!("usb-input: c{c} d{device} i{interface} {kind}");
            }
            What::Gone { device } => rt::println!("usb-input: c{c} d{device} gone"),
            What::Short(count) => {
                rt::println!("usb-input: c{c} {count} short reports dropped")
            }
            What::Port { port, kind, held } => {
                let what = match kind {
                    Kind::Muted => "connects too often",
                    Kind::OverCurrent => "is over current",
                };
                rt::println!("usb-input: c{c} port {port} {what} ({held} more held back)");
            }
            What::Note(note) => say_note(c, note),
        }
        if self.count == 0 && self.dropped != 0 {
            rt::println!("usb-input: {} lines not said", self.dropped);
            self.dropped = 0;
        }
        self.count > 0
    }
}

fn say_note(c: u8, note: Note) {
    match note {
        Note::Unserved {
            vendor,
            product,
            class,
        } => rt::println!(
            "usb-input: c{c} no keyboard or mouse in {vendor:04x}:{product:04x}, class {class}"
        ),
        Note::Refused(error) => rt::println!("usb-input: c{c} refused a device: {error:?}"),
        Note::Failed { port, code } => {
            rt::println!("usb-input: c{c} port {port} failed, code {code}")
        }
        Note::Closed { port } => rt::println!("usb-input: c{c} port {port} closed"),
        Note::Full { port } => rt::println!("usb-input: c{c} port {port}: no room"),
        Note::SlotKept => rt::println!("usb-input: c{c} a slot could not be disabled"),
        Note::Polling => rt::println!("usb-input: c{c} no interrupt, polling"),
        Note::Reset => rt::println!("usb-input: c{c} reset of the controller"),
        Note::Dead(fatal) => rt::println!("usb-input: c{c} given up: {fatal:?}"),
        // Both go through the limit (`What::Port`).
        Note::Muted { .. } | Note::OverCurrent { .. } => {}
    }
}

/// What the devices of one controller say, on its way to the focus and the
/// console.
struct Heard<'a> {
    controller: usize,
    now: u64,
    inputs: &'a mut Inputs,
    focus: &'a mut Focus,
    limit: &'a mut Limit,
    lines: &'a mut Lines,
    pushed: bool,
    /// The first reason the controller gave up.
    dead: Option<Fatal>,
}

impl Sink for Heard<'_> {
    fn attached(&mut self, device: u8, interface: u8, boot: Boot) {
        self.lines.push(
            self.controller,
            What::Attached {
                device,
                interface,
                boot,
            },
        );
        self.inputs
            .attached(self.controller, device, interface, boot);
    }

    fn report(&mut self, device: u8, interface: u8, bytes: &[u8]) {
        #[cfg(feature = "crash")]
        if bytes.get(2..8).is_some_and(|keys| keys.contains(&0x45)) {
            rt::println!("usb-input: crashing on F12");
            sys::process_exit(CRASHED);
        }
        let short = self.inputs.short();
        self.pushed |= self
            .inputs
            .report(self.focus, self.controller, device, interface, bytes);
        // A line at 1, 2, 4 and so on: a device cannot fill the console.
        let now = self.inputs.short();
        if now != short && now.is_power_of_two() {
            self.lines.push(self.controller, What::Short(now));
        }
    }

    fn detached(&mut self, device: u8) {
        self.lines.push(self.controller, What::Gone { device });
        self.pushed |= self.inputs.detached(self.focus, self.controller, device);
    }

    fn note(&mut self, note: Note) {
        match note {
            Note::Muted { port } => self.limited(port, Kind::Muted),
            Note::OverCurrent { port } => self.limited(port, Kind::OverCurrent),
            Note::Dead(fatal) => {
                self.dead = Some(fatal);
                self.lines.push(self.controller, What::Note(note));
            }
            _ => self.lines.push(self.controller, What::Note(note)),
        }
    }
}

impl Heard<'_> {
    fn limited(&mut self, port: u8, kind: Kind) {
        if let Some(held) = self.limit.pass(self.controller as u8, port, kind, self.now) {
            self.lines
                .push(self.controller, What::Port { port, kind, held });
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
    let Ok(dma) = s.take::<Memory>("dma") else {
        return NO_START_DATA;
    };
    let serve = rt::budget::take(&mut s, rt::budget::SERVE);
    let args = ServiceArgs::read(s.args()).ok();
    let Some(plan) = args.and_then(|a| Plan::read(a.own)) else {
        return NO_START_DATA;
    };
    let level = sys::thread_info(&s.thread).map_or(1, |info| info.base);
    let Ok(channel) = sys::channel_create(1) else {
        return NOT_REGISTERED;
    };
    let Ok(mut got) = rt::service::register(&s.parent, &channel) else {
        return NOT_REGISTERED;
    };
    let Ok(window) = got.take::<Memory>("usb") else {
        return NOT_REGISTERED;
    };
    let mut irqs: [Option<Handle<Interrupt>>; CONTROLLERS] = [None, None];
    for (slot, name) in irqs.iter_mut().zip(["irq0", "irq1"]).take(plan.count) {
        let Ok(irq) = got.take::<Interrupt>(name) else {
            return NOT_REGISTERED;
        };
        *slot = Some(irq);
    }
    let rw = Access::ReadWrite;
    let bytes = plan.count as u64 * u64::from(OBJECT);
    if sys::mem_map(&s.process, &dma, 0, bytes, DMA_AT, rw).is_err()
        || sys::mem_map(&s.process, &window, 0, WINDOW, MMIO_AT, rw).is_err()
    {
        return NOT_MAPPED;
    }
    let bus = |c: usize| {
        let at = u64::from(plan.registers[c]);
        (at + PART <= WINDOW && at.is_multiple_of(PAGE)).then(|| Bus {
            registers: MMIO_AT + at as usize,
            memory: DMA_AT + c * OBJECT as usize,
            address: plan.dma + c as u64 * u64::from(OBJECT),
        })
    };
    let (Some(first), Some(second)) = (bus(0), bus(if plan.count > 1 { 1 } else { 0 })) else {
        return NO_START_DATA;
    };
    let mut buses = [first, second];
    // Init's stop of a controller writes USBCMD at CAPLENGTH: a controller
    // with another value is not touched.
    for (c, bus) in buses.iter_mut().enumerate().take(plan.count) {
        let found = bus.read(0) & 0xff;
        if found != plan.caplength {
            rt::println!(
                "usb-input: c{c} no controller this image stops: CAPLENGTH {found:#x}, {:#x} expected",
                plan.caplength
            );
            return NO_CONTROLLER;
        }
    }
    let Ok(notify) = sys::handle_duplicate(&channel, Rights::NOTIFY) else {
        return NOT_REGISTERED;
    };
    let Ok(view) = sys::handle_label(&channel, Rights::RECEIVE, TIMER_LABEL, level) else {
        return NOT_REGISTERED;
    };
    let Ok(timer) = sys::timer_create(&view, level) else {
        return NOT_REGISTERED;
    };
    let focus = Focus::new();
    let mut driver = Driver {
        hosts: [Host::new(), Host::new()],
        inputs: Inputs::new(&focus),
        focus,
        limit: Limit::new(),
        lines: Lines::new(),
        count: plan.count,
        up: [false; CONTROLLERS],
        buses,
        irqs,
        channel: Handle::borrowed(channel.raw()),
        level,
        notify,
        timer,
        served: 0,
        turn: 0,
        armed: None,
        saying: false,
        waker: None,
        _maps: (dma, window),
    };
    for c in 0..plan.count {
        driver.step(c, |host, bus, now, heard| host.start(bus, now, heard));
    }
    for irq in driver.irqs.iter().flatten() {
        let _ = sys::irq_ack(irq);
    }
    #[cfg(feature = "steps")]
    {
        rt::service::report_steps(9);
        rt::service::table_steps_from(16);
    }
    let config = Config {
        issued: 0,
        heartbeat: Some(Heartbeat {
            to: &s.parent,
            period_ns: args.map_or(0, |a| a.period_ns),
            priority: level,
        }),
    };
    // The loop is this thread: it works under its budget from here on.
    if rt::budget::bind("usb-input", rt::budget::SERVE, serve, &s.thread).is_err() {
        return BUDGET;
    }
    let _ = rt::service::run::<Driver, SESSIONS, 1>(&channel, &mut driver, config);
    STOPPED
}

/// The service: its controllers and the focus.
struct Driver {
    hosts: [Host; CONTROLLERS],
    buses: [Bus; CONTROLLERS],
    irqs: [Option<Handle<Interrupt>>; CONTROLLERS],
    count: usize,
    /// Whether the line that a controller is up was said.
    up: [bool; CONTROLLERS],
    inputs: Inputs,
    focus: Focus,
    limit: Limit,
    lines: Lines,
    /// Whether the notification for the next line is on its way.
    saying: bool,
    /// The loop's channel, to make sessions of focus from.
    channel: ManuallyDrop<Handle<Channel>>,
    notify: Handle<Channel>,
    level: u8,
    timer: Handle<Timer>,
    /// The notification bit served last.
    served: u64,
    /// The controller the last timer's step was for.
    turn: usize,
    /// The deadline the timer is armed for, in milliseconds.
    armed: Option<u64>,
    /// The holder's channel with NOTIFY, when it gave one at GRANT.
    waker: Option<Handle<Channel>>,
    /// The object and the window, mapped for the service's life.
    _maps: (Handle<Memory>, Handle<Memory>),
}

impl Driver {
    /// One step of controller `c`, and what follows it: the holder is told,
    /// the timer is armed, a controller given up ends the service.
    fn step<R>(
        &mut self,
        c: usize,
        f: impl FnOnce(&mut Host, &mut Bus, u64, &mut Heard<'_>) -> R,
    ) -> R {
        let now = now_ms();
        let mut heard = Heard {
            controller: c,
            now,
            inputs: &mut self.inputs,
            focus: &mut self.focus,
            limit: &mut self.limit,
            lines: &mut self.lines,
            pushed: false,
            dead: None,
        };
        let result = f(&mut self.hosts[c], &mut self.buses[c], now, &mut heard);
        let (pushed, dead) = (heard.pushed, heard.dead);
        if self.hosts[c].idle() && !self.up[c] {
            self.up[c] = true;
            self.lines.push(c, What::Up);
        }
        self.tell(pushed);
        let code = match dead {
            Some(Fatal::TooManyResets) => Some(TOO_MANY_RESETS),
            Some(_) if self.hosts.iter().take(self.count).all(Host::dead) => Some(NO_CONTROLLER),
            _ => None,
        };
        if let Some(code) = code {
            while self.lines.say() {}
            sys::process_exit(code);
        }
        self.say_later();
        self.arm();
        result
    }

    /// A line that waits is said in a step of its own.
    fn say_later(&mut self) {
        if !self.saying && self.lines.count > 0 && sys::notify(&self.notify, SAY).is_ok() {
            self.saying = true;
        }
    }

    fn tell(&self, pushed: bool) {
        if pushed && let Some(waker) = &self.waker {
            let _ = sys::notify(waker, WAKE);
        }
    }

    /// The one timer for the next time any controller asks for.
    fn arm(&mut self) {
        if cfg!(feature = "break-usb-no-timer") {
            return;
        }
        let next = self
            .hosts
            .iter()
            .take(self.count)
            .filter_map(Host::deadline)
            .min();
        if next != self.armed
            && let Some(at) = next
            && sys::timer_set(&self.timer, at.saturating_mul(MS)).is_ok()
        {
            self.armed = next;
        }
    }

    fn timer(&mut self) {
        let now = now_ms();
        // An expiry of an earlier deadline is stale.
        if self.armed.is_none_or(|at| now < at) {
            return;
        }
        self.armed = None;
        // One controller a step: another that is due brings the timer again
        // at once, since its deadline has passed.
        let due = (1..=self.count)
            .map(|i| (self.turn + i) % self.count)
            .find(|&c| self.hosts[c].deadline().is_some_and(|at| at <= now));
        match due {
            Some(c) => {
                self.turn = c;
                self.step(c, |host, bus, now, heard| host.timer(bus, now, heard));
            }
            None => self.arm(),
        }
    }

    /// The events of controller `c`: with more in its ring the service
    /// notifies itself and the line stays closed; else the line opens.
    fn events(&mut self, c: usize) {
        rt::service::step_own();
        let more = self.step(c, |host, bus, now, heard| host.interrupt(bus, now, heard));
        // The line of a controller that was given up stays closed.
        if self.hosts[c].dead() {
            return;
        }
        if more && sys::notify(&self.notify, MORE << c).is_ok() {
            return;
        }
        if cfg!(feature = "break-usb-irq-not-acked") {
            return;
        }
        if let Some(irq) = &self.irqs[c] {
            let _ = sys::irq_ack(irq);
        }
    }

    /// GRANT: a new session of focus, which revokes the one before. A channel
    /// in the request is where the holder is told of events.
    fn grant(&mut self, r: &mut Request<'_>) -> Answer {
        if r.body().finish().is_err() || r.handles.len() > 1 {
            return Answer::Status(Status::BadSize);
        }
        let waker = if r.handles.is_empty() {
            None
        } else {
            match r.handles.take::<Channel>(0) {
                Ok(channel) => Some(channel),
                Err(_) => return Answer::Status(code(INVALID)),
            }
        };
        let label = self.focus.grant();
        let rights = Rights::SEND | Rights::TRANSFER;
        match sys::handle_label(&self.channel, rights, label, self.level) {
            Ok(session) => {
                if r.reply().u32(Status::Ok.code()).is_err() {
                    self.focus.revoke();
                    return Answer::Status(Status::BadSize);
                }
                self.waker = waker;
                let pushed = self.inputs.feed(&mut self.focus);
                self.tell(pushed);
                Answer::Reply([session.erase()].into())
            }
            Err(error) => {
                self.focus.revoke();
                Answer::Status(Status::Kernel(error))
            }
        }
    }

    fn revoke(&mut self, r: &mut Request<'_>) -> Answer {
        if r.body().finish().is_err() || !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        self.focus.revoke();
        self.waker = None;
        Answer::Status(Status::Ok)
    }

    fn read(&mut self, r: &mut Request<'_>) -> Answer {
        let max = match read_max(r.body()) {
            Ok(max) => max as usize,
            Err(status) => return Answer::Status(status),
        };
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let mut out = [Event::default(); MAX_READ as usize];
        match self.focus.read(r.label(), &mut out[..max]) {
            Ok((count, lost)) => {
                if write_events(&out[..count], lost, r.reply()).is_err() {
                    return Answer::Status(Status::BadSize);
                }
                // What the full ring kept back goes in now.
                let pushed = self.inputs.feed(&mut self.focus);
                self.tell(pushed);
                Answer::Reply(Outgoing::new())
            }
            Err(Refusal::Revoked) => Answer::Status(code(REVOKED)),
        }
    }
}

impl Service<1> for Driver {
    const VERSION: u16 = VERSION;
    /// Place 0 of the table is every session of focus's, as in `virtio-input`.
    const PLACED: usize = 1;
    const METHODS: &'static [u16] = &[
        Method::Grant.number(),
        Method::Revoke.number(),
        Method::Read.number(),
    ];
    type Data = ();

    fn place(&self, label: u64) -> Option<usize> {
        focus::is_focus_label(label).then_some(0)
    }

    fn request(&mut self, _: &mut Session<(), 1>, r: &mut Request<'_>) -> Answer {
        let Some(method) = Method::from_number(r.method()) else {
            return Answer::Status(Status::UnknownMethod);
        };
        if !focus::allowed(r.label(), method) {
            return Answer::Status(code(NOT_ALLOWED));
        }
        match method {
            Method::Grant => self.grant(r),
            Method::Revoke => self.revoke(r),
            Method::Read => self.read(r),
        }
    }

    fn closed(&mut self, label: u64) {
        self.focus.closed(label);
        if self.focus.holder().is_none() {
            self.waker = None;
        }
    }

    fn notification(&mut self, n: Notice) {
        match n.source {
            Source::Interrupt => {
                let c = usize::from(self.count > 1 && n.label == proto_init::binding_label(1));
                self.events(c);
            }
            Source::Timer if n.label == TIMER_LABEL => {
                rt::service::step_own();
                self.timer();
            }
            // One thing a step: what else the bits name comes with the next
            // notification, or in this step when that one cannot be sent.
            // The bits take turns.
            Source::Unlabeled => {
                let mut bits = n.bits;
                while bits != 0 {
                    let above = bits & !(self.served | self.served.wrapping_sub(1));
                    let from = if above != 0 { above } else { bits };
                    let bit = from.isolate_lowest_one();
                    bits &= !bit;
                    self.served = bit;
                    let handed = bits != 0 && sys::notify(&self.notify, bits).is_ok();
                    if bit == SAY {
                        rt::service::step_own();
                        self.saying = false;
                        self.lines.say();
                        self.say_later();
                    } else if let Some(c) = (0..self.count).find(|&c| bit == MORE << c) {
                        self.events(c);
                    }
                    if handed {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
}
