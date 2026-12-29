// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What is done one at a time: making out a device, removing one, bringing an
//! endpoint back, looking at a port of a hub. A job is a chain of steps; each
//! step starts one command, one control transfer or one pause and is called
//! again with what came of it. Reports of the other devices go on meanwhile.

use usb::Speed;
use usb::descriptor::{self, CONFIGURATION_LEN, DEVICE_LEN, Function};
use usb::hub::{HUBS, HubStatus, PortStatus, Route};

use crate::host::{
    ATTEMPTS, Endpoint, HUB_PORTS, Host, HubInfo, PortRef, PortState, ROOT, ROOT_PORTS, SlotState,
    read_bytes, write64,
};
use crate::layout::*;
use crate::regs::*;
use crate::ring::Ring;
use crate::{Barrier, DEVICES, Hw, Note, Sink, assume};

const COMMAND_MS: u64 = 500;
const ADDRESS_MS: u64 = 1000;
const REQUEST_MS: u64 = 500;
const DATA_MS: u64 = 2000;
const PORT_RESET_MS: u64 = 500;
/// The most an attempt at one device takes.
pub(crate) const ATTEMPT_MS: u64 = 10_000;
const PORTS: usize = ROOT_PORTS + DEVICES * HUB_PORTS;
/// The most device places under one root port.
const SHARE: usize = 6;

// Requests (USB 2.0, tables 9-3 to 9-6 and 11-15 to 11-17; HID 1.11, 7.2).
const GET_STATUS: u8 = 0;
const CLEAR_FEATURE: u8 = 1;
const SET_FEATURE: u8 = 3;
const GET_DESCRIPTOR: u8 = 6;
const SET_CONFIGURATION: u8 = 9;
const SET_IDLE: u8 = 0x0a;
const SET_PROTOCOL: u8 = 0x0b;
const PORT_RESET_FEATURE: u16 = 4;
const PORT_POWER_FEATURE: u16 = 8;
const C_PORT_FIRST: u16 = 16;
const C_PORT_RESET: u16 = 20;

/// What came of an operation. `code` is the completion code, 0 for a limit of
/// time.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Outcome {
    pub(crate) code: u8,
    pub(crate) slot: u8,
    pub(crate) length: u32,
}

impl Outcome {
    const DONE: Outcome = Outcome {
        code: CODE_SUCCESS,
        slot: 0,
        length: 0,
    };

    fn ok(self) -> bool {
        self.code == CODE_SUCCESS
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Wait {
    Ready,
    Command {
        trb: u64,
        until: u64,
    },
    Abort {
        trb: u64,
        until: u64,
        look: u64,
        /// What the command answered after all.
        done: Option<Outcome>,
        /// The command has its event: no answer comes later.
        answered: bool,
    },
    Control {
        setup: u64,
        data: u64,
        status: u64,
        asked: u32,
        residual: u32,
        until: u64,
    },
    Delay {
        until: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// The first command: proves the ring and the interrupt.
    Probe,
    Enumerate,
    Remove,
    Recover,
    HubPort,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Probe,
    Probed,
    Reset,
    ResetSeen,
    HubResetAsked,
    HubResetLook,
    HubResetRead,
    HubResetCleared,
    Rested,
    SlotEnabled,
    Addressed,
    AddressRested,
    Head,
    Evaluated,
    Whole,
    ConfigurationHead,
    ConfigurationWhole,
    Configured,
    ConfigurationSet,
    ProtocolSet,
    IdleSet,
    HubDescribed,
    HubConfigured,
    PortPowered,
    PowerGood,
    Stop,
    Stopped,
    Disabled,
    Recover,
    EndpointReset,
    DequeueSet,
    HaltCleared,
    AskStatus,
    StatusRead,
    ChangeCleared,
}

/// The repair of a control endpoint after a failed transfer, before the step
/// that asked for it hears of the failure.
#[derive(Clone, Copy, Debug)]
enum Repair {
    No,
    /// The endpoint still runs, as far as is known: it was asked to stop.
    Stop(Outcome),
    /// The endpoint is halted: it was asked to reset.
    Reset(Outcome),
    /// It was asked to read on past the transfer.
    Dequeue(Outcome),
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Job {
    kind: Kind,
    step: Step,
    pub(crate) wait: Wait,
    repair: Repair,
    /// The limit of the whole attempt.
    until: u64,
    reset_until: u64,
    cancelled: bool,
    pub(crate) place: Option<usize>,
    at: PortRef,
    /// The endpoint, interface or port the steps go through.
    n: u8,
    speed: Speed,
    device: (u16, u16, u8),
    configuration: u8,
    hub: bool,
    status: PortStatus,
    hub_change: u16,
}

impl Job {
    fn new(kind: Kind, step: Step, now: u64) -> Job {
        Job {
            kind,
            step,
            wait: Wait::Ready,
            repair: Repair::No,
            until: now + ATTEMPT_MS,
            reset_until: 0,
            cancelled: false,
            place: None,
            at: PortRef { hub: ROOT, port: 0 },
            n: 0,
            speed: Speed::Full,
            device: (0, 0, 0),
            configuration: 0,
            hub: false,
            status: PortStatus {
                status: 0,
                change: 0,
            },
            hub_change: 0,
        }
    }

    /// The place the job made for the device it makes out; the requests to
    /// its hub borrow the hub's place, which is not the job's to remove.
    fn made(&self) -> Option<usize> {
        self.place.filter(|&p| p as u8 != self.at.hub)
    }

    /// The port of the device the job is about.
    pub(crate) fn at_port(&self) -> Option<PortRef> {
        (self.kind != Kind::Probe).then_some(self.at)
    }

    pub(crate) fn probe(now: u64) -> Job {
        Job::new(Kind::Probe, Step::Probe, now)
    }

    pub(crate) fn wake(&self) -> Option<u64> {
        match self.wait {
            Wait::Ready => Some(0),
            Wait::Command { until, .. } | Wait::Control { until, .. } => {
                (!cfg!(feature = "break-wait-forever")).then_some(until)
            }
            Wait::Abort { look, .. } => Some(look),
            Wait::Delay { until } => Some(until),
        }
    }

    pub(crate) fn cancel(&mut self, at: PortRef) {
        if self.kind == Kind::Enumerate && self.at == at {
            self.cancelled = true;
        }
    }

    /// The devices of the mask are going: a job on one of them or on a port
    /// behind one ends.
    pub(crate) fn cancel_below(&mut self, mask: u32) {
        let on = self.place.is_some_and(|p| mask & (1 << p) != 0);
        let behind = self.at.hub != ROOT && mask & (1 << self.at.hub) != 0;
        if self.kind != Kind::Remove && (on || behind) {
            self.cancelled = true;
        }
    }
}

/// The period field of an interrupt endpoint: not below 8 ms (2 to the 6th
/// of 125 microseconds), whatever the device asks.
pub(crate) fn interval(speed: Speed, b_interval: u8) -> u32 {
    let asked = match speed {
        Speed::High => u32::from(b_interval.saturating_sub(1)),
        // assume::INTERVAL_EXPONENT_OF_MICROFRAMES
        Speed::Low | Speed::Full => {
            u32::from(assume::INTERVAL_EXPONENT_OF_MICROFRAMES)
                + u32::from(b_interval.max(1)).ilog2()
        }
    };
    asked.clamp(6, 15)
}

impl Host {
    /// Runs the worker until it waits or has nothing to do.
    pub(crate) fn run<H: Hw>(&mut self, hw: &mut H, now: u64, sink: &mut impl Sink) {
        // Each turn starts an operation or ends a job.
        for _ in 0..16 {
            if self.dead() {
                return;
            }
            match self.job {
                None => match self.pick(now) {
                    Some(job) => self.job = Some(job),
                    None => return,
                },
                Some(job) if matches!(job.wait, Wait::Ready) => {
                    self.advance(hw, now, sink, Outcome::DONE);
                }
                Some(_) => return,
            }
        }
    }

    /// The next job: removals first, leaves before their hubs, then broken
    /// endpoints, ports of hubs, and ports that wait, in turn.
    fn pick(&mut self, now: u64) -> Option<Job> {
        if !self.idle() {
            return None;
        }
        for place in 0..DEVICES {
            let slot = &self.slots[place];
            let leaf = !self
                .slots
                .iter()
                .any(|s| s.state == SlotState::Used && s.port.hub == place as u8);
            if slot.state == SlotState::Used && slot.doomed && leaf {
                let mut job = Job::new(Kind::Remove, Step::Stop, now);
                job.place = Some(place);
                // A reset meanwhile counts against the port of the device.
                if !cfg!(feature = "break-remove-names-no-port") {
                    job.at = self.slots[place].port;
                }
                return Some(job);
            }
        }
        for place in 0..DEVICES {
            let slot = &self.slots[place];
            if slot.state != SlotState::Used || slot.doomed {
                continue;
            }
            if let Some(n) = slot
                .endpoints
                .iter()
                .position(|e| e.is_some_and(|e| e.broken.is_some()))
            {
                let mut job = Job::new(Kind::Recover, Step::Recover, now);
                job.place = Some(place);
                job.at = slot.port;
                job.n = n as u8;
                return Some(job);
            }
        }
        // Hubs and ports that wait take turns: a hub that reports without
        // end does not hold them.
        let waiting = self.waiting_port();
        if waiting.is_none() || !self.hub_served || cfg!(feature = "break-hubs-first") {
            for k in 0..DEVICES {
                let place = (self.hub_turn + k) % DEVICES;
                let slot = &mut self.slots[place];
                if slot.doomed || slot.state != SlotState::Used {
                    continue;
                }
                if let Some(hub) = slot.hub.as_mut()
                    && hub.changed != 0
                {
                    let changed = u32::from(hub.changed);
                    let mut after = changed & (u32::MAX << hub.next);
                    if after == 0 || cfg!(feature = "break-lowest-port-first") {
                        after = changed;
                    }
                    let port = after.trailing_zeros() as u8;
                    hub.changed &= !(1 << port);
                    hub.next = (port + 1) % 16;
                    self.hub_turn = (place + 1) % DEVICES;
                    self.hub_served = true;
                    let mut job = Job::new(Kind::HubPort, Step::AskStatus, now);
                    job.place = Some(place);
                    job.at = PortRef {
                        hub: place as u8,
                        port,
                    };
                    return Some(job);
                }
            }
        }
        let (index, at) = waiting?;
        self.turn = (index + 1) % PORTS;
        self.root_turn = usize::from(self.root_of(at)) % ROOT_PORTS;
        self.hub_served = false;
        self.port(at).state = PortState::Busy;
        let mut job = Job::new(Kind::Enumerate, Step::Reset, now);
        job.at = at;
        Some(job)
    }

    /// The next port that waits for the worker: the trees of the root ports
    /// take turns, so a hub full of slow devices holds up its own tree, and
    /// the ports of one tree do.
    fn waiting_port(&mut self) -> Option<(usize, PortRef)> {
        let mut best: Option<(usize, usize, PortRef)> = None;
        for k in 0..PORTS {
            let index = (self.turn + k) % PORTS;
            let at = if index < ROOT_PORTS {
                PortRef {
                    hub: ROOT,
                    port: index as u8 + 1,
                }
            } else {
                let rest = index - ROOT_PORTS;
                PortRef {
                    hub: (rest / HUB_PORTS) as u8,
                    port: (rest % HUB_PORTS) as u8 + 1,
                }
            };
            let parent = &self.slots[usize::from(at.hub) % DEVICES];
            let there = at.hub == ROOT
                || (parent.state == SlotState::Used && !parent.doomed)
                || cfg!(feature = "break-doomed-hub-fails");
            if there && self.port(at).state == PortState::Waiting {
                if cfg!(feature = "break-ports-in-a-row") {
                    return Some((index, at));
                }
                let root = usize::from(self.root_of(at)).wrapping_sub(1) % ROOT_PORTS;
                let far = (root + ROOT_PORTS - self.root_turn) % ROOT_PORTS;
                if best.is_none_or(|(least, ..)| far < least) {
                    best = Some((far, index, at));
                }
            }
        }
        best.map(|(_, index, at)| (index, at))
    }

    /// The limits of time of the running job.
    pub(crate) fn expire<H: Hw>(&mut self, hw: &mut H, now: u64, sink: &mut impl Sink) {
        let Some(job) = self.job.as_mut() else {
            return;
        };
        if job.wake().is_none_or(|at| now < at) {
            return;
        }
        match job.wait {
            Wait::Ready => {}
            Wait::Command { trb, .. } => {
                self.drain(hw, now, sink);
                let Some(job) = self.job.as_mut() else {
                    return;
                };
                if !matches!(job.wait, Wait::Command { trb: t, .. } if t == trb) {
                    return;
                }
                // One abort between two resets: a third ring would be needed
                // for another.
                if self.aborted && !cfg!(feature = "break-abort-same-ring") {
                    return self.reset_controller(hw, now, sink);
                }
                self.aborted = true;
                // assume::ABORT_STOPS_THE_RING
                job.wait = Wait::Abort {
                    trb,
                    until: now + assume::ABORT_MS,
                    look: now + 1,
                    done: None,
                    answered: false,
                };
                let at = self.command_ring_control();
                hw.write(at, CRCR_ABORT);
                hw.write(at + 4, 0);
            }
            Wait::Abort { until, .. } => {
                let at = self.command_ring_control();
                if hw.read(at) & CRCR_RUNNING == 0 {
                    self.aborted_ring(hw, now, sink);
                } else if now >= until {
                    self.reset_controller(hw, now, sink);
                } else if let Some(job) = self.job.as_mut()
                    && let Wait::Abort { ref mut look, .. } = job.wait
                {
                    *look = now + 1;
                }
            }
            Wait::Control { .. } => self.control_failed(hw, now, sink, Outcome::default()),
            Wait::Delay { .. } => self.resume(hw, now, sink, Outcome::DONE),
        }
    }

    /// The command ring stopped after an abort: the other ring takes over
    /// and the job hears what came of its command.
    fn aborted_ring<H: Hw>(&mut self, hw: &mut H, now: u64, sink: &mut impl Sink) {
        self.drain(hw, now, sink);
        let Some(job) = self.job else {
            return;
        };
        let Wait::Abort { done, answered, .. } = job.wait else {
            return;
        };
        // With its answer here the ring may be used again after the other one.
        if answered && !cfg!(feature = "break-abort-once") {
            self.aborted = false;
        }
        // The number of a slot that may have been enabled is not known.
        let lost_slot = job.step == Step::SlotEnabled
            && matches!(job.repair, Repair::No)
            && done.is_none()
            && !cfg!(feature = "break-aborted-slot-kept");
        if lost_slot {
            return self.reset_controller(hw, now, sink);
        }
        let other = self.commands.start().0 == COMMANDS;
        let base = if other && !cfg!(feature = "break-abort-same-ring") {
            COMMANDS_SPARE
        } else {
            COMMANDS
        };
        self.commands = Ring::new(hw, base, COMMAND_TRBS);
        hw.barrier(Barrier::Doorbell);
        self.command_ring_base(hw);
        self.resume(hw, now, sink, done.unwrap_or_default());
    }

    /// A transfer event of a control endpoint.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn control_event<H: Hw>(
        &mut self,
        hw: &mut H,
        now: u64,
        sink: &mut impl Sink,
        place: usize,
        pointer: u64,
        code: u8,
        left: u32,
    ) {
        let Some(job) = self.job.as_mut() else {
            return;
        };
        if job.place != Some(place) {
            return;
        }
        let Wait::Control {
            setup,
            data,
            status,
            asked,
            ref mut residual,
            ..
        } = job.wait
        else {
            return;
        };
        let good = code == CODE_SUCCESS || code == CODE_SHORT;
        if pointer == data && good {
            *residual = left.min(asked);
        } else if pointer == status && good {
            let outcome = Outcome {
                code: CODE_SUCCESS,
                slot: 0,
                length: asked - *residual,
            };
            self.resume(hw, now, sink, outcome);
        } else if !good && code != CODE_STOPPED && [setup, data, status].contains(&pointer) {
            let outcome = Outcome {
                code,
                slot: 0,
                length: 0,
            };
            self.control_failed(hw, now, sink, outcome);
        }
    }

    /// The control endpoint is repaired before the step hears of it.
    fn control_failed<H: Hw>(
        &mut self,
        hw: &mut H,
        now: u64,
        sink: &mut impl Sink,
        outcome: Outcome,
    ) {
        let Some(mut job) = self.job.take() else {
            return;
        };
        let Some(place) = job.place else {
            return;
        };
        let kind = if outcome.code == 0 {
            job.repair = Repair::Stop(outcome);
            TYPE_STOP_ENDPOINT
        } else {
            job.repair = Repair::Reset(outcome);
            TYPE_RESET_ENDPOINT
        };
        let id = self.slots[place].id;
        self.command(
            hw,
            &mut job,
            now,
            [0, 0, 0, endpoint_command(kind, id, 1)],
            COMMAND_MS,
        );
        self.job = Some(job);
        let _ = sink;
    }

    /// An operation of the job ended.
    pub(crate) fn resume<H: Hw>(
        &mut self,
        hw: &mut H,
        now: u64,
        sink: &mut impl Sink,
        outcome: Outcome,
    ) {
        if let Some(job) = self.job.as_mut() {
            job.wait = Wait::Ready;
        }
        self.advance(hw, now, sink, outcome);
    }

    fn advance<H: Hw>(&mut self, hw: &mut H, now: u64, sink: &mut impl Sink, outcome: Outcome) {
        let Some(mut job) = self.job.take() else {
            return;
        };
        // The controller holds a slot from this event on: it gets its place
        // before anything may end the job, so that its removal disables it.
        if job.step == Step::SlotEnabled && matches!(job.repair, Repair::No) && outcome.ok() {
            job.place = self.take_place(hw, &job, outcome.slot);
        }
        // A repair is finished even for a job that is cancelled: the endpoint
        // may be that of a hub that stays.
        if job.cancelled && matches!(job.repair, Repair::No) {
            return self.drop_cancelled(sink, &job);
        }
        let mut outcome = outcome;
        match job.repair {
            Repair::No => {}
            Repair::Stop(first) => {
                let Some(place) = job.place else {
                    return;
                };
                if outcome.ok() || cfg!(feature = "break-halt-ignored") {
                    job.repair = Repair::Dequeue(first);
                    self.set_dequeue(hw, &mut job, now, place, 1);
                } else {
                    // It halted before the stop: assume::STOP_OF_A_HALTED_ENDPOINT_IS_REFUSED
                    job.repair = Repair::Reset(first);
                    let id = self.slots[place].id;
                    let words = [0, 0, 0, endpoint_command(TYPE_RESET_ENDPOINT, id, 1)];
                    self.command(hw, &mut job, now, words, COMMAND_MS);
                }
                self.job = Some(job);
                return;
            }
            // Whatever the reset said, the next command shows whether the
            // endpoint is stopped.
            Repair::Reset(first) => {
                if let Some(place) = job.place {
                    job.repair = Repair::Dequeue(first);
                    self.set_dequeue(hw, &mut job, now, place, 1);
                    self.job = Some(job);
                }
                return;
            }
            Repair::Dequeue(first) => {
                job.repair = Repair::No;
                let lost = !outcome.ok()
                    && !cfg!(feature = "break-halt-ignored")
                    && !cfg!(feature = "break-dead-endpoint-kept");
                if lost && let Some(place) = job.place {
                    return self.drop_device(now, sink, place, first.code);
                }
                outcome = first;
                if job.cancelled {
                    return self.drop_cancelled(sink, &job);
                }
            }
        }
        if job.kind == Kind::Enumerate && now >= job.until {
            return self.give_up_on(now, sink, &job, 0);
        }
        if self.step(hw, now, sink, &mut job, outcome) && !self.dead() {
            // A step that reset the controller ends the job with it.
            if self.idle() {
                self.job = Some(job);
            }
        }
    }

    fn drop_cancelled(&mut self, sink: &mut impl Sink, job: &Job) {
        if let Some(place) = job.made()
            && job.kind == Kind::Enumerate
        {
            self.doom(sink, place);
        }
    }

    /// A device that can no longer be asked anything goes, and its port
    /// tries again.
    fn drop_device(&mut self, now: u64, sink: &mut impl Sink, place: usize, code: u8) {
        let slot = &self.slots[place];
        let (at, doomed) = (slot.port, slot.doomed);
        // A device that is going already has no port left to try again: its
        // parent may be gone.
        if !doomed || cfg!(feature = "break-doomed-hub-fails") {
            self.failed(now, sink, at, code);
        }
        self.doom(sink, place);
    }

    /// A request about the ports of a hub failed: the third one in a row
    /// takes the hub away.
    fn hub_failed(&mut self, now: u64, sink: &mut impl Sink, place: usize, code: u8) {
        let Some(hub) = self.slots[place].hub.as_mut() else {
            return;
        };
        hub.failures = hub.failures.saturating_add(1);
        if hub.failures >= ATTEMPTS && !cfg!(feature = "break-silent-hub-kept") {
            self.drop_device(now, sink, place, code);
        }
    }

    /// The attempt at a device failed: it goes and its port tries again.
    fn give_up_on(&mut self, now: u64, sink: &mut impl Sink, job: &Job, code: u8) {
        self.failed(now, sink, job.at, code);
        let own = match job.kind {
            Kind::Enumerate => job.made(),
            _ => job.place,
        };
        if let Some(place) = own {
            self.doom(sink, place);
        }
    }

    fn command_ring_control(&self) -> u32 {
        self.caps_op() + CRCR
    }

    fn command<H: Hw>(&mut self, hw: &mut H, job: &mut Job, now: u64, words: [u32; 4], ms: u64) {
        let at = self.commands.push(hw, words);
        job.wait = Wait::Command {
            trb: hw.address(at),
            until: now + ms,
        };
        self.doorbell(hw, 0, 0);
    }

    fn set_dequeue<H: Hw>(&mut self, hw: &mut H, job: &mut Job, now: u64, place: usize, dci: u8) {
        let slot = &self.slots[place];
        let ring = if dci == 1 {
            Some(slot.control)
        } else {
            slot.endpoints
                .iter()
                .flatten()
                .find(|e| e.dci() == dci)
                .map(|e| e.ring)
        };
        let (at, cycle) = ring.unwrap_or_default().position();
        let pointer = hw.address(at) | u64::from(cycle);
        let id = slot.id;
        let words = [
            pointer as u32,
            (pointer >> 32) as u32,
            0,
            endpoint_command(TYPE_SET_DEQUEUE, id, dci),
        ];
        self.command(hw, job, now, words, COMMAND_MS);
    }

    /// A control transfer on the job's device: the data lands in its buffer.
    #[allow(clippy::too_many_arguments)]
    fn control<H: Hw>(
        &mut self,
        hw: &mut H,
        job: &mut Job,
        now: u64,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        length: u16,
    ) {
        let Some(place) = job.place else {
            return;
        };
        let length = length.min(BUFFER_LEN as u16);
        let input = request_type & 0x80 != 0;
        let buffer = hw.address(device(place) + BUFFER);
        let slot = &mut self.slots[place];
        let transfer = if length == 0 {
            0
        } else if input {
            TRB_TRANSFER_IN
        } else {
            TRB_TRANSFER_OUT
        };
        let setup = slot.control.push(
            hw,
            [
                u32::from(request_type) | u32::from(request) << 8 | u32::from(value) << 16,
                u32::from(index) | u32::from(length) << 16,
                8,
                (TYPE_SETUP << 10) | TRB_IMMEDIATE | TRB_COMPLETION_INTERRUPT | transfer,
            ],
        );
        let mut data = 0;
        if length != 0 {
            let direction = if input {
                TRB_IN | TRB_SHORT_INTERRUPT
            } else {
                0
            };
            let at = slot.control.push(
                hw,
                [
                    buffer as u32,
                    (buffer >> 32) as u32,
                    u32::from(length),
                    (TYPE_DATA << 10) | TRB_COMPLETION_INTERRUPT | direction,
                ],
            );
            data = hw.address(at);
        }
        // The status goes the other way: in when there is no data.
        let direction = if length != 0 && input { 0 } else { TRB_IN };
        let status = slot.control.push(
            hw,
            [
                0,
                0,
                0,
                (TYPE_STATUS << 10) | TRB_COMPLETION_INTERRUPT | direction,
            ],
        );
        job.wait = Wait::Control {
            setup: hw.address(setup),
            data,
            status: hw.address(status),
            asked: u32::from(length),
            // Nothing arrived until the data event says so.
            residual: if cfg!(feature = "break-residual-zero") {
                0
            } else {
                u32::from(length)
            },
            until: now + if length == 0 { REQUEST_MS } else { DATA_MS },
        };
        let id = slot.id;
        // assume::STATUS_FOLLOWS_A_SHORT_DATA_STAGE
        self.doorbell(hw, id, 1);
    }

    fn bytes<'a, H: Hw>(
        &self,
        hw: &H,
        job: &Job,
        outcome: Outcome,
        room: &'a mut [u8; BUFFER_LEN as usize],
    ) -> &'a [u8] {
        let length = (outcome.length as usize).min(room.len());
        if let Some(place) = job.place {
            read_bytes(hw, device(place) + BUFFER, &mut room[..length]);
        }
        &room[..length]
    }

    fn pause(job: &mut Job, now: u64, ms: u64, then: Step) {
        job.step = then;
        job.wait = Wait::Delay { until: now + ms };
    }

    /// One step. True: the job goes on.
    fn step<H: Hw>(
        &mut self,
        hw: &mut H,
        now: u64,
        sink: &mut impl Sink,
        job: &mut Job,
        outcome: Outcome,
    ) -> bool {
        let mut room = [0; BUFFER_LEN as usize];
        let place = job.place.unwrap_or(0);
        let port = u16::from(job.at.port);
        macro_rules! fail {
            ($code:expr) => {{
                self.give_up_on(now, sink, job, $code);
                return false;
            }};
        }
        macro_rules! must {
            () => {
                if !outcome.ok() {
                    fail!(outcome.code);
                }
            };
        }
        match job.step {
            Step::Probe => {
                job.step = Step::Probed;
                self.command(hw, job, now, [0, 0, 0, TYPE_NO_OP << 10], COMMAND_MS);
            }
            Step::Probed => {
                if !outcome.ok() {
                    self.reset_controller(hw, now, sink);
                    return false;
                }
                self.proved(sink, now);
                for n in 1..=ROOT_PORTS as u8 {
                    self.root_port(hw, now, sink, n);
                }
                return false;
            }
            Step::Reset if job.at.hub == ROOT => {
                if self.read_portsc(hw, job.at.port) & PORT_CONNECTED == 0 {
                    self.gone(sink, job.at);
                    return false;
                }
                self.write_portsc(hw, job.at.port, PORT_RESET);
                job.reset_until = now + PORT_RESET_MS;
                Self::pause(job, now, 10, Step::ResetSeen);
            }
            Step::ResetSeen => {
                let value = self.read_portsc(hw, job.at.port);
                if value & PORT_RESET_CHANGE != 0 {
                    self.write_portsc(hw, job.at.port, PORT_RESET_CHANGE);
                    job.speed = match port_speed(value) {
                        SPEED_FULL => Speed::Full,
                        SPEED_LOW => Speed::Low,
                        SPEED_HIGH => Speed::High,
                        _ => fail!(0),
                    };
                    if value & PORT_ENABLED == 0 {
                        fail!(0);
                    }
                    Self::pause(job, now, 10, Step::Rested);
                } else if now >= job.reset_until {
                    fail!(0);
                } else {
                    Self::pause(job, now, 10, Step::ResetSeen);
                }
            }
            // A port of a hub: the requests go to the hub.
            Step::Reset => {
                job.place = Some(usize::from(job.at.hub));
                job.reset_until = now + PORT_RESET_MS;
                job.step = Step::HubResetAsked;
                self.control(hw, job, now, 0x23, SET_FEATURE, PORT_RESET_FEATURE, port, 0);
            }
            Step::HubResetAsked => {
                if !outcome.ok() {
                    fail!(outcome.code);
                }
                Self::pause(job, now, 10, Step::HubResetLook);
            }
            Step::HubResetLook => {
                job.step = Step::HubResetRead;
                self.control(hw, job, now, 0xa3, GET_STATUS, 0, port, 4);
            }
            Step::HubResetRead => {
                let read = PortStatus::read(self.bytes(hw, job, outcome, &mut room));
                let hub_speed = self.slots[place].speed.unwrap_or(Speed::Full);
                let Ok(status) = read else {
                    fail!(outcome.code);
                };
                if status.change & (1 << (C_PORT_RESET - C_PORT_FIRST)) != 0 {
                    match status.speed(hub_speed) {
                        Ok(speed) if status.enabled() => job.speed = speed,
                        _ => fail!(0),
                    }
                    job.step = Step::HubResetCleared;
                    self.control(hw, job, now, 0x23, CLEAR_FEATURE, C_PORT_RESET, port, 0);
                } else if now >= job.reset_until || !status.connected() {
                    fail!(0);
                } else {
                    Self::pause(job, now, 10, Step::HubResetLook);
                }
            }
            Step::HubResetCleared => {
                job.place = None;
                must!();
                Self::pause(job, now, 10, Step::Rested);
            }
            Step::Rested => {
                if !self.room_for(job.at) {
                    let number = job.at.port;
                    sink.note(Note::Full { port: number });
                    self.port(job.at).state = PortState::Closed;
                    return false;
                }
                job.step = Step::SlotEnabled;
                self.command(hw, job, now, [0, 0, 0, TYPE_ENABLE_SLOT << 10], COMMAND_MS);
            }
            Step::SlotEnabled => {
                must!();
                if job.place.is_none() {
                    fail!(CODE_NO_SLOTS);
                }
                job.step = Step::Addressed;
                let words = self.input_command(hw, TYPE_ADDRESS, outcome.slot);
                self.command(hw, job, now, words, ADDRESS_MS);
            }
            Step::Addressed => {
                must!();
                Self::pause(job, now, 2, Step::AddressRested);
            }
            Step::AddressRested => {
                job.step = Step::Head;
                self.control(hw, job, now, 0x80, GET_DESCRIPTOR, 0x0100, 0, 8);
            }
            Step::Head => {
                must!();
                let bytes = self.bytes(hw, job, outcome, &mut room);
                let size = match descriptor::max_packet0(bytes, job.speed) {
                    Ok(size) => size,
                    Err(e) => {
                        sink.note(Note::Refused(e));
                        fail!(0);
                    }
                };
                job.step = Step::Evaluated;
                if u16::from(size) != default_packet(job.speed) {
                    self.input_context(hw, place, 1 << 1, u16::from(size));
                    let id = self.slots[place].id;
                    let words = self.input_command(hw, TYPE_EVALUATE, id);
                    self.command(hw, job, now, words, COMMAND_MS);
                }
            }
            Step::Evaluated => {
                must!();
                job.step = Step::Whole;
                self.control(
                    hw,
                    job,
                    now,
                    0x80,
                    GET_DESCRIPTOR,
                    0x0100,
                    0,
                    DEVICE_LEN as u16,
                );
            }
            Step::Whole => {
                must!();
                let bytes = self.bytes(hw, job, outcome, &mut room);
                match descriptor::device(bytes, job.speed) {
                    Ok(d) => job.device = (d.vendor, d.product, d.class),
                    Err(e) => {
                        sink.note(Note::Refused(e));
                        fail!(0);
                    }
                }
                job.step = Step::ConfigurationHead;
                let length = CONFIGURATION_LEN as u16;
                self.control(hw, job, now, 0x80, GET_DESCRIPTOR, 0x0200, 0, length);
            }
            Step::ConfigurationHead => {
                must!();
                let bytes = self.bytes(hw, job, outcome, &mut room);
                match descriptor::request_length(bytes) {
                    Ok(length) => {
                        job.step = Step::ConfigurationWhole;
                        self.control(hw, job, now, 0x80, GET_DESCRIPTOR, 0x0200, 0, length);
                    }
                    Err(e) => {
                        sink.note(Note::Refused(e));
                        fail!(0);
                    }
                }
            }
            Step::ConfigurationWhole => {
                must!();
                let bytes = self.bytes(hw, job, outcome, &mut room);
                let (vendor, product, class) = job.device;
                let choice = match descriptor::choose(bytes, class, job.speed) {
                    Ok(choice) => choice,
                    Err(e) => {
                        sink.note(Note::Refused(e));
                        fail!(0);
                    }
                };
                let slot = &mut self.slots[place];
                let mut endpoints = [None; 2];
                let choice = choice.filter(|c| match c.function {
                    // A sixth hub cannot be named by a route.
                    Function::Hub(_) => slot.route.hubs < HUBS,
                    Function::Hid(_) => true,
                });
                let Some(choice) = choice else {
                    sink.note(Note::Unserved {
                        vendor,
                        product,
                        class,
                    });
                    self.port(job.at).state = PortState::Closed;
                    self.doom(sink, place);
                    return false;
                };
                job.configuration = choice.configuration;
                match choice.function {
                    Function::Hub(e) => {
                        job.hub = true;
                        endpoints[0] =
                            Some(Endpoint::new(e.address, e.packet, e.interval, 0, None));
                    }
                    Function::Hid(interfaces) => {
                        for (n, i) in interfaces.iter().flatten().enumerate() {
                            let e = i.endpoint;
                            endpoints[n] = Some(Endpoint::new(
                                e.address,
                                e.packet,
                                e.interval,
                                i.number,
                                Some(i.boot),
                            ));
                        }
                    }
                }
                for (n, e) in endpoints.iter_mut().enumerate() {
                    if let Some(e) = e {
                        e.ring = Ring::new(hw, device(place) + report_ring(n), REPORT_TRBS);
                    }
                }
                slot.endpoints = endpoints;
                if job.hub {
                    // A hub tells its ports before the controller hears of them.
                    job.step = Step::ConfigurationSet;
                    let value = u16::from(job.configuration);
                    self.control(hw, job, now, 0, SET_CONFIGURATION, value, 0, 0);
                } else {
                    job.step = Step::Configured;
                    self.configure(hw, job, now, place);
                }
            }
            Step::Configured => {
                must!();
                job.step = Step::ConfigurationSet;
                let value = u16::from(job.configuration);
                self.control(hw, job, now, 0, SET_CONFIGURATION, value, 0, 0);
            }
            Step::ConfigurationSet => {
                must!();
                if job.hub {
                    job.step = Step::HubDescribed;
                    let value = u16::from(usb::hub::HUB) << 8;
                    self.control(hw, job, now, 0xa0, GET_DESCRIPTOR, value, 0, 15);
                } else {
                    job.n = 0;
                    return self.interface(hw, now, sink, job);
                }
            }
            Step::ProtocolSet => {
                let slot = &mut self.slots[place];
                let n = usize::from(job.n) % 2;
                if outcome.code == CODE_STALL {
                    slot.endpoints[n] = None;
                } else {
                    must!();
                    if let Some(e) = slot.endpoints[n]
                        && e.boot == Some(crate::Boot::Keyboard)
                    {
                        job.step = Step::IdleSet;
                        let interface = u16::from(e.interface);
                        self.control(hw, job, now, 0x21, SET_IDLE, 0, interface, 0);
                        return true;
                    }
                }
                job.n += 1;
                return self.interface(hw, now, sink, job);
            }
            Step::IdleSet => {
                // A device may refuse it (HID 1.11, 7.2.4).
                if outcome.code != CODE_STALL {
                    must!();
                }
                job.n += 1;
                return self.interface(hw, now, sink, job);
            }
            Step::HubDescribed => {
                must!();
                let hub = usb::hub::hub(self.bytes(hw, job, outcome, &mut room));
                let slot = &mut self.slots[place];
                let hub = match hub {
                    Ok(hub)
                        if slot.endpoints[0].is_some_and(|e| e.packet >= hub.status_bytes()) =>
                    {
                        hub
                    }
                    Ok(_) => fail!(0),
                    Err(e) => {
                        sink.note(Note::Refused(e));
                        fail!(0);
                    }
                };
                slot.hub = Some(HubInfo {
                    ports: hub.ports,
                    think_time: hub.think_time,
                    power_good_ms: hub.power_good_ms,
                    changed: 0,
                    next: 0,
                    failures: 0,
                });
                job.step = Step::HubConfigured;
                // assume::HUB_FIELDS_BY_CONFIGURE
                self.configure(hw, job, now, place);
            }
            Step::HubConfigured => {
                must!();
                job.n = 0;
                return self.power(hw, now, job);
            }
            Step::PortPowered => {
                must!();
                return self.power(hw, now, job);
            }
            Step::PowerGood => {
                if let Some(hub) = self.slots[place].hub.as_mut() {
                    // Every port is looked at once.
                    hub.changed = (((2u32 << hub.ports) - 2) & 0xffff) as u16;
                }
                let port = self.port(job.at);
                port.state = PortState::Attached(place as u8);
                port.since = now;
                self.arm(hw, place, 0);
                return false;
            }
            Step::Stop => {
                // The control endpoint and then the others.
                let slot = &self.slots[place];
                let dci = match job.n {
                    0 => Some(1),
                    n => slot.endpoints[usize::from(n - 1) % 2].map(|e| e.dci()),
                };
                let id = slot.id;
                match dci {
                    Some(dci) => {
                        job.step = Step::Stopped;
                        let words = [0, 0, 0, endpoint_command(TYPE_STOP_ENDPOINT, id, dci)];
                        self.command(hw, job, now, words, COMMAND_MS);
                    }
                    None if job.n < 2 => job.n += 1,
                    None => {
                        job.step = Step::Disabled;
                        let words = [0, 0, 0, (TYPE_DISABLE_SLOT << 10) | u32::from(id) << 24];
                        self.command(hw, job, now, words, COMMAND_MS);
                    }
                }
            }
            Step::Stopped => {
                if job.n < 2 {
                    job.n += 1;
                    job.step = Step::Stop;
                } else {
                    let id = self.slots[place].id;
                    job.step = Step::Disabled;
                    let words = [0, 0, 0, (TYPE_DISABLE_SLOT << 10) | u32::from(id) << 24];
                    self.command(hw, job, now, words, COMMAND_MS);
                }
            }
            Step::Disabled => {
                // assume::DISABLE_SLOT_FREES_THE_MEMORY
                if outcome.ok() || cfg!(feature = "break-slot-reused-early") {
                    let id = self.slots[place].id;
                    write64(hw, DCBAA + 8 * u32::from(id), 0);
                    self.slots[place] = Default::default();
                } else {
                    self.slots[place].state = SlotState::Kept;
                    sink.note(Note::SlotKept);
                }
                return false;
            }
            Step::Recover => {
                let n = usize::from(job.n) % 2;
                let slot = &mut self.slots[place];
                let id = slot.id;
                let Some(e) = slot.endpoints[n].as_mut() else {
                    return false;
                };
                e.broken = None;
                if e.errors >= ATTEMPTS {
                    fail!(CODE_TRANSACTION);
                }
                job.step = Step::EndpointReset;
                let words = [0, 0, 0, endpoint_command(TYPE_RESET_ENDPOINT, id, e.dci())];
                self.command(hw, job, now, words, COMMAND_MS);
            }
            Step::EndpointReset => {
                must!();
                let n = usize::from(job.n) % 2;
                let Some(e) = self.slots[place].endpoints[n] else {
                    return false;
                };
                job.step = Step::DequeueSet;
                self.set_dequeue(hw, job, now, place, e.dci());
            }
            Step::DequeueSet => {
                must!();
                let n = usize::from(job.n) % 2;
                let Some(e) = self.slots[place].endpoints[n] else {
                    return false;
                };
                job.step = Step::HaltCleared;
                let address = u16::from(e.address);
                self.control(hw, job, now, 0x02, CLEAR_FEATURE, 0, address, 0);
            }
            Step::HaltCleared => {
                must!();
                self.arm(hw, place, usize::from(job.n) % 2);
                return false;
            }
            Step::AskStatus => {
                job.step = Step::StatusRead;
                let request_type = if job.at.port == 0 { 0xa0 } else { 0xa3 };
                self.control(hw, job, now, request_type, GET_STATUS, 0, port, 4);
            }
            Step::StatusRead => {
                if !outcome.ok() {
                    self.hub_failed(now, sink, place, outcome.code);
                    return false;
                }
                let bytes = self.bytes(hw, job, outcome, &mut room);
                if job.at.port == 0 {
                    let Ok(status) = HubStatus::read(bytes) else {
                        self.hub_failed(now, sink, place, outcome.code);
                        return false;
                    };
                    if status.over_current() {
                        sink.note(Note::OverCurrent { port: 0 });
                    }
                    job.hub_change = status.change;
                } else {
                    let Ok(status) = PortStatus::read(bytes) else {
                        self.hub_failed(now, sink, place, outcome.code);
                        return false;
                    };
                    job.status = status;
                    job.hub_change = status.change;
                }
                return self.clear_changes(hw, now, sink, job);
            }
            Step::ChangeCleared => {
                if !outcome.ok() {
                    self.hub_failed(now, sink, place, outcome.code);
                    return false;
                }
                return self.clear_changes(hw, now, sink, job);
            }
        }
        true
    }

    /// Clears the changes a status told, one request each; then acts on the
    /// state of the port.
    fn clear_changes<H: Hw>(
        &mut self,
        hw: &mut H,
        now: u64,
        sink: &mut impl Sink,
        job: &mut Job,
    ) -> bool {
        let port = u16::from(job.at.port);
        if job.hub_change != 0 {
            let bit = job.hub_change.trailing_zeros() as u16;
            job.hub_change &= job.hub_change - 1;
            job.step = Step::ChangeCleared;
            let (request_type, feature) = if job.at.port == 0 {
                (0x20, bit)
            } else {
                (0x23, C_PORT_FIRST + bit)
            };
            self.control(hw, job, now, request_type, CLEAR_FEATURE, feature, port, 0);
            return true;
        }
        // The hub answered everything it was asked.
        if let Some(hub) = job.place.and_then(|p| self.slots[p].hub.as_mut()) {
            hub.failures = 0;
        }
        if job.at.port == 0 {
            return false;
        }
        let status = job.status;
        if status.over_current() {
            sink.note(Note::OverCurrent { port: job.at.port });
            self.gone(sink, job.at);
            let closed = self.port(job.at);
            if closed.state != PortState::Muted {
                closed.state = PortState::Closed;
            }
            job.step = Step::ChangeCleared;
            job.status.status = 0;
            job.at.port = 0;
            self.control(
                hw,
                job,
                now,
                0x23,
                CLEAR_FEATURE,
                PORT_POWER_FEATURE,
                port,
                0,
            );
            return true;
        }
        let at = job.at;
        self.connect_state(now, sink, at, status.connected(), status.change & 1 != 0);
        false
    }

    /// Powers the next port of a hub, or waits until the power is good.
    fn power<H: Hw>(&mut self, hw: &mut H, now: u64, job: &mut Job) -> bool {
        let place = job.place.unwrap_or(0);
        let Some(hub) = self.slots[place].hub else {
            return false;
        };
        // Every port of a hub, whatever its switches: a gang gets its power
        // when one of its ports is asked for it (USB 2.0, 11.11).
        let switched = !cfg!(feature = "break-ganged-unpowered") || self.powered_by_controller();
        if job.n < hub.ports && switched {
            job.n += 1;
            job.step = Step::PortPowered;
            let port = u16::from(job.n);
            self.control(hw, job, now, 0x23, SET_FEATURE, PORT_POWER_FEATURE, port, 0);
        } else {
            Self::pause(job, now, u64::from(hub.power_good_ms), Step::PowerGood);
        }
        true
    }

    /// The boot protocol of the next interface; after the last one the device
    /// is there and its reports are asked for.
    fn interface<H: Hw>(
        &mut self,
        hw: &mut H,
        now: u64,
        sink: &mut impl Sink,
        job: &mut Job,
    ) -> bool {
        let Some(place) = job.place else {
            return false;
        };
        while job.n < 2 {
            if let Some(e) = self.slots[place].endpoints[usize::from(job.n)] {
                job.step = Step::ProtocolSet;
                let interface = u16::from(e.interface);
                self.control(hw, job, now, 0x21, SET_PROTOCOL, 0, interface, 0);
                return true;
            }
            job.n += 1;
        }
        if self.slots[place].endpoints.iter().all(Option::is_none) {
            let (vendor, product, class) = job.device;
            sink.note(Note::Unserved {
                vendor,
                product,
                class,
            });
            self.port(job.at).state = PortState::Closed;
            self.doom(sink, place);
            return false;
        }
        let port = self.port(job.at);
        port.state = PortState::Attached(place as u8);
        port.since = now;
        self.slots[place].told = true;
        for n in 0..2 {
            if let Some(e) = self.slots[place].endpoints[n]
                && let Some(boot) = e.boot
            {
                sink.attached(place as u8, n as u8, boot);
                self.arm(hw, place, n);
            }
        }
        false
    }

    /// Whether a place is free and the root port of `at` has not had its share.
    fn room_for(&self, at: PortRef) -> bool {
        let root = self.root_of(at);
        let free = self.slots.iter().any(|s| s.state == SlotState::Free);
        let taken = self
            .slots
            .iter()
            .filter(|s| s.state != SlotState::Free && s.root == root)
            .count();
        free && taken < SHARE
    }

    pub(crate) fn root_of(&self, at: PortRef) -> u8 {
        if at.hub == ROOT {
            at.port
        } else {
            self.slots[usize::from(at.hub) % DEVICES].root
        }
    }

    /// The place of the device the controller gave slot `id`: its memory, its
    /// entry of the context array and its input context.
    fn take_place<H: Hw>(&mut self, hw: &mut H, job: &Job, id: u8) -> Option<usize> {
        let at = job.at;
        if id == 0 || usize::from(id) > DEVICES {
            return None;
        }
        if self
            .slots
            .iter()
            .any(|s| s.state != SlotState::Free && s.id == id)
        {
            return None;
        }
        let place = self.slots.iter().position(|s| s.state == SlotState::Free)?;
        let (route, translator) = if at.hub == ROOT {
            (Route::default(), None)
        } else {
            let hub = &self.slots[usize::from(at.hub) % DEVICES];
            // The nearest hub of high speed above translates.
            let translator = match (job.speed, hub.speed) {
                (Speed::High, _) => None,
                (_, Some(Speed::High)) => Some((hub.id, at.port)),
                _ => hub.translator,
            };
            (hub.route.child(at.port)?, translator)
        };
        hw.clear(device(place), CONTEXT_LEN);
        let slot = &mut self.slots[place];
        *slot = Default::default();
        slot.state = SlotState::Used;
        slot.id = id;
        slot.port = at;
        slot.route = route;
        slot.speed = Some(job.speed);
        slot.translator = translator;
        slot.control = Ring::new(hw, device(place) + CONTROL_RING, CONTROL_TRBS);
        let root = self.root_of(at);
        self.slots[place].root = root;
        let context = hw.address(device(place));
        write64(hw, DCBAA + 8 * u32::from(id), context);
        self.input_context(hw, place, 3, default_packet(job.speed));
        Some(place)
    }

    /// The input context of a device: the slot context and, by `add`, the
    /// control endpoint (bit 1) and the interrupt endpoints.
    fn input_context<H: Hw>(&mut self, hw: &mut H, place: usize, add: u32, packet0: u16) {
        let size = self.context_size();
        hw.clear(INPUT, INPUT_LEN);
        let slot = &self.slots[place];
        let mut set = |context: u32, word: u32, value: u32| {
            hw.mem_write(INPUT + context * size + word * 4, value);
        };
        set(0, 1, add);
        let mut entries = 1;
        for e in slot.endpoints.iter().flatten() {
            let dci = u32::from(e.dci());
            if add & (1 << dci) != 0 {
                entries = entries.max(dci);
            }
        }
        let speed = match slot.speed {
            Some(Speed::Low) => SPEED_LOW,
            Some(Speed::High) => SPEED_HIGH,
            _ => SPEED_FULL,
        };
        let hub = slot.hub.map_or(0, |_| 1);
        let ports = slot.hub.map_or(0, |h| u32::from(h.ports));
        // assume::ROUTE_LOWEST_NEAREST_ROOT
        set(
            1,
            0,
            slot.route.string | speed << 20 | hub << 26 | entries << 27,
        );
        set(1, 1, u32::from(slot.root) << 16 | ports << 24);
        let think = match (slot.hub, slot.speed) {
            (Some(h), Some(Speed::High)) => u32::from(h.think_time),
            _ => 0,
        };
        let (tt_slot, tt_port) = slot.translator.unwrap_or((0, 0));
        let translator = if cfg!(feature = "break-tt-missing") {
            0
        } else {
            u32::from(tt_slot) | u32::from(tt_port) << 8
        };
        set(1, 2, translator | think << 16);
        if add & (1 << 1) != 0 {
            set(2, 1, 3 << 1 | EP_CONTROL << 3 | u32::from(packet0) << 16);
            set(2, 4, 8);
        }
        for e in slot.endpoints.iter().flatten() {
            let dci = u32::from(e.dci());
            if add & (1 << dci) == 0 {
                continue;
            }
            let packet = u32::from(e.packet);
            let period = interval(slot.speed.unwrap_or(Speed::Full), e.interval);
            set(dci + 1, 0, period << 16);
            set(dci + 1, 1, 3 << 1 | EP_INTERRUPT_IN << 3 | packet << 16);
            set(dci + 1, 4, packet | packet << 16);
        }
        // The dequeue pointers: the addresses of the rings.
        let mut pointers = [(0u32, 0u32, false); 3];
        if add & (1 << 1) != 0 {
            let (at, cycle) = slot.control.position();
            pointers[0] = (2, at, cycle);
        }
        for (n, e) in slot.endpoints.iter().enumerate() {
            if let Some(e) = e
                && add & (1 << e.dci()) != 0
            {
                let (at, cycle) = e.ring.position();
                pointers[n + 1] = (u32::from(e.dci()) + 1, at, cycle);
            }
        }
        for (context, at, cycle) in pointers {
            if context != 0 {
                let pointer = hw.address(at) | u64::from(cycle);
                write64(hw, INPUT + context * size + 8, pointer);
            }
        }
    }

    /// Configure Endpoint for the interrupt endpoints of a device.
    fn configure<H: Hw>(&mut self, hw: &mut H, job: &mut Job, now: u64, place: usize) {
        let mut add = 1;
        for e in self.slots[place].endpoints.iter().flatten() {
            add |= 1 << e.dci();
        }
        self.input_context(hw, place, add, default_packet(job.speed));
        let id = self.slots[place].id;
        let words = self.input_command(hw, TYPE_CONFIGURE, id);
        self.command(hw, job, now, words, COMMAND_MS);
    }

    fn input_command<H: Hw>(&self, hw: &H, kind: u32, id: u8) -> [u32; 4] {
        let at = hw.address(INPUT);
        [
            at as u32,
            (at >> 32) as u32,
            0,
            (kind << 10) | u32::from(id) << 24,
        ]
    }
}

fn endpoint_command(kind: u32, slot: u8, dci: u8) -> u32 {
    (kind << 10) | u32::from(dci) << 16 | u32::from(slot) << 24
}

/// The packet of the control endpoint before the device told it.
fn default_packet(speed: Speed) -> u16 {
    match speed {
        Speed::High => 64,
        Speed::Low | Speed::Full => 8,
    }
}
