// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The controller as a whole: its start, its events, the ports and the
//! limits of time. What is done for one device at a time is in `jobs`.

use usb::Speed;
use usb::descriptor::{Boot, PACKET_MAX};
use usb::hub::Route;

use crate::jobs::{Job, Outcome, Wait};
use crate::layout::*;
use crate::regs::*;
use crate::ring::{Events, Ring};
use crate::{Barrier, DEVICES, Fatal, Hw, Note, Sink, assume};

/// The most root ports served.
pub(crate) const ROOT_PORTS: usize = 8;
/// The most ports of a hub.
pub(crate) const HUB_PORTS: usize = usb::hub::PORTS as usize;
/// The hub of a port of the root.
pub(crate) const ROOT: u8 = 0xff;
/// The most events one call takes: a controller may end a transfer at its
/// doorbell, so each event may bring the work of the next step of a job with
/// it, and the report of a keyboard costs the service up to a third of a step.
const EVENTS_A_STEP: usize = 4;
/// The heartbeat: the status register and a missed interrupt.
const BEAT_MS: u64 = 250;
/// The period of polling when the interrupt is missing.
const POLL_MS: u64 = 8;

const HALT_MS: u64 = 100;
const RESET_MS: u64 = 1000;
/// The quiet after a connect, the most the quiet may take with changes, and
/// the mute of a port that will not rest.
pub(crate) const SETTLE_MS: u64 = 100;
const SETTLE_LIMIT_MS: u64 = 2000;
const FLAP_WINDOW_MS: u64 = 10_000;
const FLAPS: u8 = 5;
const MUTE_MS: u64 = 30_000;
/// The failed attempts after which a port waits for a disconnect.
pub(crate) const ATTEMPTS: u8 = 3;
/// A device that stayed this long has its earlier failures forgiven.
const FORGIVE_MS: u64 = 60_000;
/// After a reset of the controller, what a closed port says for this long is
/// the reset's doing.
const REOPEN_HOLD_MS: u64 = 5_000;
const RESETS_A_MINUTE: usize = 4;
/// The resets of the controller within a minute after which the root port
/// whose device caused them is muted, and for how long. A disconnect does not
/// end the mute: a device that comes back at once would have it reset without
/// end.
const RESETS_A_PORT: u8 = 2;
const RESET_MUTE_MS: u64 = 120_000;

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Caps {
    op: u32,
    pub(crate) runtime: u32,
    pub(crate) doorbells: u32,
    pub(crate) context: u32,
    power_control: bool,
    scratchpads: u32,
    slots: u32,
}

/// Where a port is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum PortState {
    #[default]
    Empty,
    /// Connected, waiting for quiet.
    Settling,
    /// Quiet, waiting for the worker.
    Waiting,
    /// The worker makes out its device.
    Busy,
    Attached(u8),
    /// Left alone until the device leaves.
    Closed,
    Muted,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Port {
    pub(crate) state: PortState,
    /// The end of the quiet or of the mute.
    until: u64,
    /// The start of the quiet, its limit; of an attached device, the time it
    /// was attached.
    pub(crate) since: u64,
    pub(crate) failures: u8,
    flaps: u8,
    flaps_since: u64,
    /// The resets of the controller this root port caused, and since when.
    resets: u8,
    resets_since: u64,
}

impl Port {
    fn forgive(&mut self, now: u64) {
        if matches!(self.state, PortState::Attached(_))
            && now.saturating_sub(self.since) >= FORGIVE_MS
            && !cfg!(feature = "break-failures-for-ever")
        {
            self.failures = 0;
        }
    }
}

/// A port: of the root (`hub` = [`ROOT`]) or of the hub in place `hub`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PortRef {
    pub(crate) hub: u8,
    pub(crate) port: u8,
}

/// An interrupt IN endpoint.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Endpoint {
    pub(crate) address: u8,
    pub(crate) packet: u16,
    pub(crate) interval: u8,
    pub(crate) interface: u8,
    /// `None`: the status change endpoint of a hub.
    pub(crate) boot: Option<Boot>,
    pub(crate) ring: Ring,
    /// The TRB of the transfer in flight.
    pub(crate) pending: Option<u64>,
    /// The failures of the last ten seconds.
    pub(crate) errors: u8,
    errors_since: u64,
    /// The completion code of a failure that waits for the worker.
    pub(crate) broken: Option<u8>,
}

impl Endpoint {
    pub(crate) fn new(
        address: u8,
        packet: u16,
        interval: u8,
        interface: u8,
        boot: Option<Boot>,
    ) -> Endpoint {
        Endpoint {
            address,
            packet: packet.clamp(1, PACKET_MAX),
            interval,
            interface,
            boot,
            ring: Ring::default(),
            pending: None,
            errors: 0,
            errors_since: 0,
            broken: None,
        }
    }

    /// The device context index of the endpoint: its bit in a context mask.
    pub(crate) fn dci(&self) -> u8 {
        (self.address & 0x0f) * 2 + 1
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct HubInfo {
    pub(crate) ports: u8,
    pub(crate) think_time: u8,
    pub(crate) power_good_ms: u16,
    /// Ports to look at; bit 0 the hub itself.
    pub(crate) changed: u16,
    /// The bit the search goes on from.
    pub(crate) next: u8,
    /// Requests for the state of its ports that failed, one after another.
    pub(crate) failures: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum SlotState {
    #[default]
    Free,
    Used,
    /// The controller may still own the memory.
    Kept,
}

/// A device: its place in the object is its index.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Slot {
    pub(crate) state: SlotState,
    /// The slot the controller gave.
    pub(crate) id: u8,
    pub(crate) port: PortRef,
    pub(crate) root: u8,
    pub(crate) route: Route,
    pub(crate) speed: Option<Speed>,
    /// The hub and port that translate for a low or full speed device.
    pub(crate) translator: Option<(u8, u8)>,
    pub(crate) control: Ring,
    pub(crate) endpoints: [Option<Endpoint>; 2],
    pub(crate) hub: Option<HubInfo>,
    /// To be removed by the worker.
    pub(crate) doomed: bool,
    pub(crate) told: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Off,
    Halting,
    Resetting,
    Starting,
    Running,
    Dead,
}

pub struct Host {
    pub(crate) caps: Caps,
    phase: Phase,
    /// The limit of the phase of the start and the next look at a register.
    phase_until: u64,
    phase_look: u64,
    pub(crate) commands: Ring,
    events: Events,
    pub(crate) slots: [Slot; DEVICES],
    root: [Port; ROOT_PORTS],
    hubs: [[Port; HUB_PORTS]; DEVICES],
    /// The first root port that is served and the count: those of USB 2.0.
    served: (u8, u8),
    pub(crate) job: Option<Job>,
    /// The port the search for work goes on from.
    pub(crate) turn: usize,
    /// The root port whose tree goes first, from 0.
    pub(crate) root_turn: usize,
    /// The hub the search for work goes on from, and whether the last job
    /// was at a hub: a port that waits goes next.
    pub(crate) hub_turn: usize,
    pub(crate) hub_served: bool,
    /// A command was aborted since the last reset of the controller, and its
    /// answer may still come.
    pub(crate) aborted: bool,
    beat: u64,
    poll: u64,
    interrupted: bool,
    missed: u8,
    resets: [u64; RESETS_A_MINUTE],
    resets_count: usize,
}

impl Default for Host {
    fn default() -> Host {
        Host::new()
    }
}

impl Host {
    pub fn new() -> Host {
        Host {
            caps: Caps::default(),
            phase: Phase::Off,
            phase_until: 0,
            phase_look: 0,
            commands: Ring::default(),
            events: Events::default(),
            slots: [Slot::default(); DEVICES],
            root: [Port::default(); ROOT_PORTS],
            hubs: [[Port::default(); HUB_PORTS]; DEVICES],
            served: (1, 0),
            job: None,
            turn: 0,
            root_turn: 0,
            hub_turn: 0,
            hub_served: false,
            aborted: false,
            beat: 0,
            poll: 0,
            interrupted: false,
            missed: 0,
            resets: [0; RESETS_A_MINUTE],
            resets_count: 0,
        }
    }

    pub(crate) fn caps_op(&self) -> u32 {
        self.caps.op
    }

    pub(crate) fn context_size(&self) -> u32 {
        self.caps.context
    }

    pub(crate) fn powered_by_controller(&self) -> bool {
        self.caps.power_control
    }

    /// The No Op came back: without an interrupt the events are polled.
    pub(crate) fn proved(&mut self, sink: &mut impl Sink, now: u64) {
        if !self.interrupted && self.poll == 0 {
            self.poll = now + POLL_MS;
            sink.note(Note::Polling);
        }
    }

    pub fn dead(&self) -> bool {
        self.phase == Phase::Dead
    }

    /// The controller runs and nothing waits for the worker.
    pub fn idle(&self) -> bool {
        self.phase == Phase::Running && self.job.is_none()
    }

    // ------------------------------------------------------------- the start

    /// Reads the capabilities and begins to stop the controller. Nothing is
    /// written when a capability is missing.
    pub fn start<H: Hw>(&mut self, hw: &mut H, now: u64, sink: &mut impl Sink) {
        if !self.capabilities(hw) {
            return self.give_up(hw, Fatal::Capability, sink);
        }
        self.halt(hw, now);
    }

    fn capabilities<H: Hw>(&mut self, hw: &mut H) -> bool {
        const WINDOW: u32 = 1 << 20;
        let op = hw.read(CAPLENGTH) & 0xff;
        let hcs1 = hw.read(HCSPARAMS1);
        let hcs2 = hw.read(HCSPARAMS2);
        let hcc = hw.read(HCCPARAMS1);
        let doorbells = hw.read(DBOFF) & !3;
        let runtime = hw.read(RTSOFF) & !0x1f;
        let scratchpads = ((hcs2 >> 16) & 0x3e0) | ((hcs2 >> 27) & 0x1f);
        let ports = (hcs1 >> 24) as u8;
        // 64-bit addresses, slots, ports, offsets within the window.
        let slots = hcs1 & 0xff;
        // The furthest registers used beyond each offset: the doorbell of the
        // last slot and the event ring dequeue pointer of the first
        // interrupter.
        let fits = if cfg!(feature = "break-window-unbounded") {
            doorbells < WINDOW && runtime < WINDOW
        } else {
            doorbells <= WINDOW - 4 * (DEVICES as u32 + 1) && runtime <= WINDOW - 0x40
        };
        let sound = op >= 0x20
            && op & 3 == 0
            && hcc & 1 != 0
            && slots != 0
            && ports != 0
            && fits
            && scratchpads <= SCRATCHPADS
            && hw.read(op + PAGESIZE) & 1 != 0;
        self.caps = Caps {
            op,
            runtime,
            doorbells,
            context: if hcc & 4 != 0 { 64 } else { 32 },
            power_control: hcc & 8 != 0,
            scratchpads,
            slots,
        };
        if sound {
            self.served = self.usb2_ports(hw, hcc >> 16, ports);
        }
        sound
    }

    /// The root ports of USB 2.0, from the Supported Protocol capabilities;
    /// every port when there is none.
    fn usb2_ports<H: Hw>(&self, hw: &mut H, first: u32, ports: u8) -> (u8, u8) {
        let mut at = first * 4;
        // A list of the hardware's: it goes forward and is short.
        for _ in 0..32 {
            // The range is in the third word of the capability.
            if at == 0 || at > (1 << 20) - 12 {
                break;
            }
            let head = hw.read(at);
            if head & 0xff == CAPABILITY_PROTOCOL && head >> 24 == 2 {
                // assume::PROTOCOL_PORT_RANGE
                let range = hw.read(at + assume::PROTOCOL_PORT_RANGE);
                let (from, count) = (range as u8, (range >> 8) as u8);
                if from != 0 && from <= ports {
                    return (from, count.min(ports - from + 1));
                }
            }
            let next = (head >> 8) & 0xff;
            if next == 0 {
                break;
            }
            at += next * 4;
        }
        (1, ports)
    }

    fn halt<H: Hw>(&mut self, hw: &mut H, now: u64) {
        hw.write(self.caps.op + USBCMD, 0);
        self.phase = Phase::Halting;
        self.phase_until = now + HALT_MS;
        self.phase_look = now;
    }

    pub(crate) fn give_up<H: Hw>(&mut self, hw: &mut H, why: Fatal, sink: &mut impl Sink) {
        // A controller nobody serves neither runs nor raises its line. With
        // a capability missing the offsets are not trusted and nothing is
        // written.
        if !matches!(why, Fatal::Capability) && !cfg!(feature = "break-dead-left-running") {
            hw.write(self.caps.op + USBCMD, 0);
        }
        self.phase = Phase::Dead;
        self.job = None;
        sink.note(Note::Dead(why));
    }

    /// One look of the start at the registers.
    fn advance_start<H: Hw>(&mut self, hw: &mut H, now: u64, sink: &mut impl Sink) {
        let op = self.caps.op;
        self.phase_look = now + 1;
        let late = now >= self.phase_until;
        match self.phase {
            Phase::Halting => {
                // After a limit of the halt the reset is tried all the same.
                if hw.read(op + USBSTS) & STS_HALTED != 0 || late {
                    hw.write(op + USBCMD, CMD_RESET);
                    self.phase = Phase::Resetting;
                    self.phase_until = now + RESET_MS;
                }
            }
            Phase::Resetting => {
                if hw.read(op + USBCMD) & CMD_RESET == 0
                    && hw.read(op + USBSTS) & STS_NOT_READY == 0
                {
                    self.set_up(hw);
                    self.phase = Phase::Starting;
                    self.phase_until = now + HALT_MS;
                } else if late {
                    self.give_up(hw, Fatal::NoAnswer, sink);
                }
            }
            Phase::Starting => {
                if hw.read(op + USBSTS) & STS_HALTED == 0 {
                    self.running(hw, now, sink);
                } else if late {
                    self.give_up(hw, Fatal::NoAnswer, sink);
                }
            }
            _ => {}
        }
    }

    /// The structures in memory and the registers that name them; then run.
    fn set_up<H: Hw>(&mut self, hw: &mut H) {
        let Caps {
            op,
            runtime,
            scratchpads,
            ..
        } = self.caps;
        let interrupter = runtime;
        hw.clear(0, PAGE);
        self.commands = Ring::new(hw, COMMANDS, COMMAND_TRBS);
        self.aborted = false;
        self.events = Events::new(hw, EVENTS, EVENT_TRBS);
        if scratchpads > 0 {
            for n in 0..scratchpads {
                hw.clear(scratchpad(n), PAGE);
                let page = hw.address(scratchpad(n));
                write64(hw, SCRATCH_ARRAY + n * 8, page);
            }
            let array = hw.address(SCRATCH_ARRAY);
            write64(hw, DCBAA, array);
        }
        let segment = hw.address(EVENTS);
        write64(hw, SEGMENTS, segment);
        hw.mem_write(SEGMENTS + 8, EVENT_TRBS);
        hw.barrier(Barrier::Doorbell);
        hw.write(op + CONFIG, self.caps.slots.min(DEVICES as u32));
        hw.write(op + DNCTRL, 0);
        let contexts = hw.address(DCBAA);
        register64(hw, op + DCBAAP, contexts);
        hw.write(interrupter + ERSTSZ, 1);
        let dequeue = hw.address(EVENTS);
        register64(hw, interrupter + ERDP, dequeue);
        let table = hw.address(SEGMENTS);
        register64(hw, interrupter + ERSTBA, table);
        // One interrupt a millisecond at most, in units of 250 ns.
        hw.write(interrupter + IMOD, 4000);
        hw.write(interrupter + IMAN, IMAN_PENDING | IMAN_ENABLE);
        self.command_ring_base(hw);
        hw.write(op + USBCMD, CMD_RUN | CMD_INTERRUPTS | CMD_SYSTEM_ERROR);
    }

    pub(crate) fn command_ring_base<H: Hw>(&mut self, hw: &mut H) {
        let (at, _) = self.commands.start();
        let base = hw.address(at) | u64::from(CRCR_CYCLE);
        register64(hw, self.caps.op + CRCR, base);
    }

    fn running<H: Hw>(&mut self, hw: &mut H, now: u64, sink: &mut impl Sink) {
        self.phase = Phase::Running;
        self.beat = now + BEAT_MS;
        self.missed = 0;
        self.poll = 0;
        self.interrupted = false;
        let (first, count) = self.served;
        for n in first..first.saturating_add(count) {
            if self.caps.power_control {
                let value = hw.read(self.caps.op + portsc(n));
                hw.write(
                    self.caps.op + portsc(n),
                    (value & !PORT_COMMANDS) | PORT_POWER,
                );
            }
        }
        // An interrupt may have come before this: it is acknowledged and its
        // events taken, or no other one follows.
        hw.write(self.caps.runtime + IMAN, IMAN_PENDING | IMAN_ENABLE);
        self.take_events(hw, now, sink);
        // A No Op proves the ring and the interrupt; then the ports are read.
        self.job = Some(Job::probe(now));
    }

    /// Stage 3 of the recovery: every device goes, the controller is reset.
    pub(crate) fn reset_controller<H: Hw>(&mut self, hw: &mut H, now: u64, sink: &mut impl Sink) {
        sink.note(Note::Reset);
        // A reset while a device is made out, removed or repaired counts
        // against its root port.
        let culprit = self
            .job
            .as_ref()
            .and_then(Job::at_port)
            .map(|at| self.root_of(at));
        for place in 0..DEVICES {
            if self.slots[place].told {
                sink.detached(place as u8);
            }
        }
        self.slots = [Slot::default(); DEVICES];
        self.keep_root_ports(now, sink, culprit);
        self.hubs = [[Port::default(); HUB_PORTS]; DEVICES];
        self.job = None;
        // The mute of a port bounds the resets its devices cause: they do not
        // take the input of the other ports away.
        if culprit.is_some() && !cfg!(feature = "break-reset-count-shared") {
            return self.halt(hw, now);
        }
        let minute_ago = now.saturating_sub(60_000);
        let mut recent = [0; RESETS_A_MINUTE];
        let mut n = 0;
        for &at in &self.resets[..self.resets_count] {
            if at >= minute_ago && n < RESETS_A_MINUTE - 1 {
                recent[n] = at;
                n += 1;
            }
        }
        recent[n] = now;
        self.resets = recent;
        self.resets_count = n + 1;
        if self.resets_count >= RESETS_A_MINUTE {
            return self.give_up(hw, Fatal::TooManyResets, sink);
        }
        self.halt(hw, now);
    }

    /// What a root port has done outlasts a reset of the controller: its
    /// failures, its changes and its mute.
    fn keep_root_ports(&mut self, now: u64, sink: &mut impl Sink, culprit: Option<u8>) {
        for (number, port) in (1..).zip(self.root.iter_mut()) {
            let mut kept = *port;
            kept.forgive(now);
            if culprit == Some(number) {
                kept.failures = kept.failures.saturating_add(1);
                if kept.resets == 0 || now.saturating_sub(kept.resets_since) > 60_000 {
                    kept.resets = 0;
                    kept.resets_since = now;
                }
                kept.resets += 1;
                if kept.resets >= RESETS_A_PORT && !cfg!(feature = "break-reset-count-shared") {
                    kept.resets = 0;
                    kept.state = PortState::Muted;
                    kept.until = now + RESET_MUTE_MS;
                    sink.note(Note::Muted { port: number });
                }
            }
            kept.state = if kept.state == PortState::Muted {
                PortState::Muted
            } else if kept.failures >= ATTEMPTS {
                if culprit == Some(number) {
                    sink.note(Note::Closed { port: number });
                }
                kept.until = now + REOPEN_HOLD_MS;
                PortState::Closed
            } else {
                PortState::Empty
            };
            *port = if cfg!(feature = "break-reset-forgets-ports") {
                Port::default()
            } else {
                kept
            };
        }
    }

    // ------------------------------------------------------------- the calls

    /// An interrupt: at most `EVENTS_A_STEP` events. A register is read for a port
    /// event, its status, and for what the worker begins. True: more events
    /// wait; the caller acknowledges the interrupt and calls again.
    pub fn interrupt<H: Hw>(&mut self, hw: &mut H, now: u64, sink: &mut impl Sink) -> bool {
        // The controller runs with interrupts on before the start saw it: the
        // pending bit is cleared, or a level line fires again at once.
        if self.phase == Phase::Starting && !cfg!(feature = "break-start-interrupt-kept") {
            hw.write(self.caps.runtime + IMAN, IMAN_PENDING | IMAN_ENABLE);
        }
        if self.phase != Phase::Running {
            return false;
        }
        self.interrupted = true;
        self.missed = 0;
        self.poll = 0;
        let interrupter = self.caps.runtime;
        hw.write(interrupter + IMAN, IMAN_PENDING | IMAN_ENABLE);
        hw.write(self.caps.op + USBSTS, STS_EVENT);
        self.take_events(hw, now, sink);
        self.run(hw, now, sink);
        self.phase == Phase::Running && self.events.waiting(hw)
    }

    /// Takes every event that waits: a command may have finished without
    /// its interrupt having been served.
    pub(crate) fn drain<H: Hw>(&mut self, hw: &mut H, now: u64, sink: &mut impl Sink) {
        for _ in 0..=EVENT_TRBS / EVENTS_A_STEP as u32 {
            if self.phase != Phase::Running || !self.events.waiting(hw) {
                break;
            }
            self.take_events(hw, now, sink);
        }
    }

    fn take_events<H: Hw>(&mut self, hw: &mut H, now: u64, sink: &mut impl Sink) {
        let mut taken = 0;
        while taken < EVENTS_A_STEP && self.phase == Phase::Running {
            let Some(event) = self.events.take(hw) else {
                break;
            };
            taken += 1;
            self.event(hw, now, sink, event);
        }
        // Also with no event taken: the busy bit that the interrupt set is
        // cleared, or the next event brings none.
        if self.phase == Phase::Running {
            let mut dequeue = hw.address(self.events.dequeue());
            if !cfg!(feature = "break-ehb-kept") {
                // assume::EVENT_BUSY_HOLDS_THE_INTERRUPT
                dequeue |= u64::from(ERDP_BUSY);
            }
            register64(hw, self.caps.runtime + ERDP, dequeue);
        }
    }

    fn event<H: Hw>(&mut self, hw: &mut H, now: u64, sink: &mut impl Sink, e: [u32; 4]) {
        let pointer = u64::from(e[0]) | u64::from(e[1]) << 32;
        let code = (e[2] >> 24) as u8;
        match trb_type(e[3]) {
            TYPE_COMMAND_EVENT => {
                let outcome = Outcome {
                    code,
                    slot: (e[3] >> 24) as u8,
                    length: 0,
                };
                match self.job.as_mut().map(|job| &mut job.wait) {
                    // The stop of a ring names the place of its next command,
                    // which a later use of the ring takes.
                    Some(&mut Wait::Command { trb, .. })
                        if trb == pointer && code != CODE_RING_STOPPED =>
                    {
                        self.resume(hw, now, sink, outcome);
                    }
                    Some(Wait::Abort { trb, answered, .. })
                        if *trb == pointer && code == CODE_ABORTED =>
                    {
                        *answered = true;
                    }
                    // The command finished while it was being aborted.
                    Some(Wait::Abort {
                        trb,
                        done,
                        answered,
                        ..
                    }) if *trb == pointer
                        && code != CODE_RING_STOPPED
                        && !cfg!(feature = "break-abort-answer-dropped") =>
                    {
                        *done = Some(outcome);
                        *answered = true;
                    }
                    _ => {}
                }
            }
            TYPE_TRANSFER_EVENT => {
                let id = (e[3] >> 24) as u8;
                let dci = ((e[3] >> 16) & 0x1f) as u8;
                let Some(place) = self
                    .slots
                    .iter()
                    .position(|s| s.state == SlotState::Used && s.id == id)
                else {
                    return;
                };
                let residual = e[2] & 0x00ff_ffff;
                if dci == 1 {
                    self.control_event(hw, now, sink, place, pointer, code, residual);
                } else {
                    self.report_event(hw, now, sink, place, dci, pointer, code, residual);
                }
            }
            TYPE_PORT_EVENT => self.root_port(hw, now, sink, (e[0] >> 24) as u8),
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn report_event<H: Hw>(
        &mut self,
        hw: &mut H,
        now: u64,
        sink: &mut impl Sink,
        place: usize,
        dci: u8,
        pointer: u64,
        code: u8,
        residual: u32,
    ) {
        let slot = &mut self.slots[place];
        let Some(n) = slot
            .endpoints
            .iter()
            .position(|e| e.is_some_and(|e| e.dci() == dci && e.pending == Some(pointer)))
        else {
            return;
        };
        let doomed = slot.doomed;
        let Some(endpoint) = slot.endpoints[n].as_mut() else {
            return;
        };
        endpoint.pending = None;
        if doomed {
            return;
        }
        if code != CODE_SUCCESS && code != CODE_SHORT {
            if now.saturating_sub(endpoint.errors_since) > 10_000 {
                endpoint.errors = 0;
                endpoint.errors_since = now;
            }
            endpoint.errors = endpoint.errors.saturating_add(1);
            endpoint.broken = Some(code);
            return;
        }
        let length = u32::from(endpoint.packet).saturating_sub(residual);
        let boot = endpoint.boot;
        let mut bytes = [0; REPORT_LEN as usize];
        read_bytes(hw, device(place) + report(n), &mut bytes[..length as usize]);
        let bytes = &bytes[..length as usize];
        match boot {
            Some(_) => sink.report(place as u8, n as u8, bytes),
            None => {
                if let Some(hub) = slot.hub.as_mut() {
                    hub.changed |= usb::hub::changed_ports(bytes, hub.ports);
                    hub.changed |= u16::from(usb::hub::hub_changed(bytes));
                }
            }
        }
        // The next report does not wait for the worker: a neighbour that
        // hangs holds no one up.
        if !(cfg!(feature = "break-neighbour-waits") && self.job.is_some()) {
            self.arm(hw, place, n);
        }
    }

    /// Puts one transfer on an interrupt endpoint and rings its doorbell.
    pub(crate) fn arm<H: Hw>(&mut self, hw: &mut H, place: usize, n: usize) {
        let id = self.slots[place].id;
        let Some(endpoint) = self.slots[place].endpoints[n].as_mut() else {
            return;
        };
        if endpoint.pending.is_some() {
            return;
        }
        let buffer = hw.address(device(place) + report(n));
        let at = endpoint.ring.push(
            hw,
            [
                buffer as u32,
                (buffer >> 32) as u32,
                u32::from(endpoint.packet),
                (TYPE_NORMAL << 10) | TRB_COMPLETION_INTERRUPT | TRB_SHORT_INTERRUPT,
            ],
        );
        endpoint.pending = Some(hw.address(at));
        let dci = endpoint.dci();
        self.doorbell(hw, id, dci);
    }

    pub(crate) fn doorbell<H: Hw>(&self, hw: &mut H, slot: u8, target: u8) {
        hw.barrier(Barrier::Doorbell);
        hw.write(self.caps.doorbells + 4 * u32::from(slot), u32::from(target));
    }

    /// The next time [`Host::timer`] wants to be called, none for a dead or
    /// unstarted controller.
    pub fn deadline(&self) -> Option<u64> {
        match self.phase {
            Phase::Off | Phase::Dead => None,
            Phase::Halting | Phase::Resetting | Phase::Starting => Some(self.phase_look),
            Phase::Running => {
                let mut at = self.beat;
                if self.poll != 0 {
                    at = at.min(self.poll);
                }
                if let Some(job) = &self.job
                    && let Some(until) = job.wake()
                {
                    at = at.min(until);
                }
                let ports = self.root.iter().chain(self.hubs.iter().flatten());
                for port in ports {
                    if matches!(port.state, PortState::Settling | PortState::Muted) {
                        at = at.min(port.until);
                    }
                }
                Some(at)
            }
        }
    }

    /// The time [`Host::deadline`] named has come.
    pub fn timer<H: Hw>(&mut self, hw: &mut H, now: u64, sink: &mut impl Sink) {
        match self.phase {
            Phase::Off | Phase::Dead => return,
            Phase::Halting | Phase::Resetting | Phase::Starting => {
                if now >= self.phase_look {
                    self.advance_start(hw, now, sink);
                }
                if self.phase != Phase::Running {
                    return;
                }
            }
            Phase::Running => {}
        }
        if now >= self.beat {
            self.heartbeat(hw, now, sink);
        } else if self.poll != 0 && now >= self.poll {
            self.take_events(hw, now, sink);
            // What is left in the ring comes in the next step at once.
            let left = self.events.waiting(hw) && !cfg!(feature = "break-poll-leaves-events");
            self.poll = if left { now } else { now + POLL_MS };
        }
        if self.phase != Phase::Running {
            return;
        }
        self.expire(hw, now, sink);
        self.port_timers(hw, now, sink);
        self.run(hw, now, sink);
    }

    fn heartbeat<H: Hw>(&mut self, hw: &mut H, now: u64, sink: &mut impl Sink) {
        self.beat = now + BEAT_MS;
        // assume::ERRORS_WAIT_FOR_THE_HEARTBEAT
        let status = hw.read(self.caps.op + USBSTS);
        let mut broken = STS_SYSTEM_ERROR | STS_CONTROLLER_ERROR;
        if !cfg!(feature = "break-halt-unnoticed") {
            broken |= STS_HALTED;
        }
        if status & broken != 0 {
            return self.reset_controller(hw, now, sink);
        }
        // A change bit that stays set may keep a port from making another
        // event: the ports are looked over.
        if !cfg!(feature = "break-reset-change-kept") {
            let (first, count) = self.served;
            for n in first..first.saturating_add(count) {
                if self.served_root(n) && self.read_portsc(hw, n) & PORT_CHANGES != 0 {
                    self.root_port(hw, now, sink, n);
                }
            }
        }
        if cfg!(feature = "break-lost-edge") {
            return;
        }
        if self.events.waiting(hw) && !self.interrupted {
            self.missed = self.missed.saturating_add(1);
            // The pending bit of a lost interrupt is cleared so that the
            // next one comes.
            hw.write(self.caps.runtime + IMAN, IMAN_PENDING | IMAN_ENABLE);
            self.take_events(hw, now, sink);
            if self.missed >= 3 && self.poll == 0 {
                self.poll = now + POLL_MS;
                sink.note(Note::Polling);
            }
        }
        self.interrupted = false;
    }

    // ------------------------------------------------------------- the ports

    pub(crate) fn port(&mut self, at: PortRef) -> &mut Port {
        let n = usize::from(at.port.saturating_sub(1));
        if at.hub == ROOT {
            &mut self.root[n.min(ROOT_PORTS - 1)]
        } else {
            &mut self.hubs[usize::from(at.hub) % DEVICES][n.min(HUB_PORTS - 1)]
        }
    }

    pub(crate) fn served_root(&self, port: u8) -> bool {
        let (first, count) = self.served;
        port >= first && port - first < count && usize::from(port) <= ROOT_PORTS
    }

    pub(crate) fn read_portsc<H: Hw>(&self, hw: &mut H, port: u8) -> u32 {
        hw.read(self.caps.op + portsc(port))
    }

    /// Writes PORTSC keeping what it holds, with `bits` set.
    pub(crate) fn write_portsc<H: Hw>(&self, hw: &mut H, port: u8, bits: u32) {
        let value = hw.read(self.caps.op + portsc(port));
        hw.write(self.caps.op + portsc(port), (value & !PORT_COMMANDS) | bits);
    }

    /// A root port changed: read it, clear the changes, act on its state.
    pub(crate) fn root_port<H: Hw>(
        &mut self,
        hw: &mut H,
        now: u64,
        sink: &mut impl Sink,
        port: u8,
    ) {
        if !self.served_root(port) {
            return;
        }
        let value = self.read_portsc(hw, port);
        let at = PortRef { hub: ROOT, port };
        let mut changes = value & PORT_CHANGES;
        // The worker reads the end of its own reset, while its device is there.
        let same = value & PORT_CONNECTED != 0 && value & PORT_CONNECT_CHANGE == 0;
        if self.port(at).state == PortState::Busy
            && (same || cfg!(feature = "break-reset-change-kept"))
        {
            changes &= !PORT_RESET_CHANGE;
        }
        self.write_portsc(hw, port, changes);
        if value & PORT_OVER_CURRENT != 0 {
            sink.note(Note::OverCurrent { port });
            self.gone(sink, at);
            let port = self.port(at);
            if port.state != PortState::Muted {
                port.state = PortState::Closed;
            }
            return;
        }
        let connected = value & PORT_CONNECTED != 0;
        self.connect_state(now, sink, at, connected, value & PORT_CONNECT_CHANGE != 0);
    }

    /// What a port says about a device on it, of the root or of a hub.
    pub(crate) fn connect_state(
        &mut self,
        now: u64,
        sink: &mut impl Sink,
        at: PortRef,
        connected: bool,
        changed: bool,
    ) {
        let port = *self.port(at);
        let state = port.state;
        // Closed for its failures, and the controller just reset.
        if state == PortState::Closed && port.failures >= ATTEMPTS && now < port.until {
            return;
        }
        if !connected {
            if state != PortState::Empty {
                self.gone(sink, at);
            }
            return;
        }
        match state {
            PortState::Empty => self.arrived(now, sink, at),
            PortState::Settling if changed => {
                let port = self.port(at);
                port.until = now + SETTLE_MS;
            }
            PortState::Busy | PortState::Attached(_) | PortState::Closed | PortState::Waiting
                if changed =>
            {
                self.gone(sink, at);
                self.arrived(now, sink, at);
            }
            _ => {}
        }
    }

    fn arrived(&mut self, now: u64, sink: &mut impl Sink, at: PortRef) {
        let number = at.port;
        let port = self.port(at);
        if now.saturating_sub(port.flaps_since) > FLAP_WINDOW_MS || port.flaps == 0 {
            port.flaps = 0;
            port.flaps_since = now;
        }
        port.flaps = port.flaps.saturating_add(1);
        if port.flaps >= FLAPS {
            port.flaps = 0;
            port.state = PortState::Muted;
            port.until = now + MUTE_MS;
            sink.note(Note::Muted { port: number });
            return;
        }
        port.state = PortState::Settling;
        port.since = now;
        port.until = now + SETTLE_MS;
    }

    /// The device of a port left: it and all under it go.
    pub(crate) fn gone(&mut self, sink: &mut impl Sink, at: PortRef) {
        let state = self.port(at).state;
        if let PortState::Attached(place) = state {
            self.doom(sink, usize::from(place));
        }
        if let Some(job) = self.job.as_mut() {
            job.cancel(at);
        }
        let port = self.port(at);
        // A mute outlasts the device that caused it.
        if port.state != PortState::Muted {
            port.state = PortState::Empty;
        }
        port.failures = 0;
    }

    /// Marks a device and everything behind it for removal, and lets go of
    /// its keys at once.
    pub(crate) fn doom(&mut self, sink: &mut impl Sink, place: usize) {
        let mut below = 1u32 << place;
        // A chain of hubs has at most five links.
        for _ in 0..=usb::hub::HUBS {
            for (n, slot) in self.slots.iter().enumerate() {
                if slot.state == SlotState::Used
                    && slot.port.hub != ROOT
                    && below & (1 << slot.port.hub) != 0
                {
                    below |= 1 << n;
                }
            }
        }
        for n in 0..DEVICES {
            if below & (1 << n) == 0 {
                continue;
            }
            self.hubs[n] = [Port::default(); HUB_PORTS];
            let slot = &mut self.slots[n];
            if slot.state != SlotState::Used {
                continue;
            }
            slot.doomed = true;
            if core::mem::take(&mut slot.told) {
                sink.detached(n as u8);
            }
        }
        if let Some(job) = self.job.as_mut() {
            job.cancel_below(below);
        }
    }

    fn port_timers<H: Hw>(&mut self, hw: &mut H, now: u64, sink: &mut impl Sink) {
        for hub in core::iter::once(ROOT).chain(0..DEVICES as u8) {
            let count = if hub == ROOT { ROOT_PORTS } else { HUB_PORTS };
            for n in 1..=count as u8 {
                let at = PortRef { hub, port: n };
                let port = *self.port(at);
                match port.state {
                    PortState::Settling if now >= port.until => {
                        self.port(at).state = PortState::Waiting;
                    }
                    PortState::Settling if now >= port.since + SETTLE_LIMIT_MS => {
                        self.failed(now, sink, at, 0);
                    }
                    PortState::Muted if now >= port.until => {
                        self.port(at).state = PortState::Empty;
                        if hub == ROOT {
                            self.root_port(hw, now, sink, n);
                        } else if let Some(info) = self.slots[usize::from(hub)].hub.as_mut() {
                            info.changed |= 1 << n;
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// One attempt at the device of a port failed.
    pub(crate) fn failed(&mut self, now: u64, sink: &mut impl Sink, at: PortRef, code: u8) {
        let number = at.port;
        sink.note(Note::Failed { port: number, code });
        let port = self.port(at);
        port.forgive(now);
        port.failures = port.failures.saturating_add(1);
        if port.failures >= ATTEMPTS {
            port.state = PortState::Closed;
            port.until = now;
            sink.note(Note::Closed { port: number });
        } else {
            port.state = PortState::Settling;
            // The retry waits a quiet of its own.
            port.since = now;
            port.until = now + SETTLE_MS;
        }
    }
}

pub(crate) fn write64<H: Hw>(hw: &mut H, at: u32, value: u64) {
    hw.mem_write(at, value as u32);
    hw.mem_write(at + 4, (value >> 32) as u32);
}

/// A 64-bit register: the low word, then the high one.
pub(crate) fn register64<H: Hw>(hw: &mut H, offset: u32, value: u64) {
    hw.write(offset, value as u32);
    hw.write(offset + 4, (value >> 32) as u32);
}

pub(crate) fn read_bytes<H: Hw>(hw: &H, at: u32, out: &mut [u8]) {
    for (i, chunk) in out.chunks_mut(4).enumerate() {
        let word = hw.mem_read(at + 4 * i as u32).to_le_bytes();
        chunk.copy_from_slice(&word[..chunk.len()]);
    }
}
