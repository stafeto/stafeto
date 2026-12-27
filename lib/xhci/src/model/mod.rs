// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A controller for the host: its registers, four root ports (1 and 2 of
//! USB 2.0, 3 and 4 of USB 3), its rings and the devices and hubs behind
//! them. It refuses what a real controller would refuse: a context with a
//! wrong route, speed or translator, a command in a wrong state. It notes in
//! [`Model::violations`] what a real one would answer with silence: a TRB
//! handed over before it was written or without the barrier, a context page
//! given to two slots, an endpoint polled faster than 8 ms, the context of an
//! enabled slot taken back.
//!
//! The model is written by the hand that wrote the driver, from the same
//! sources, so it can share the driver's mistakes. Where each behaviour comes
//! from:
//!
//! - OpenBSD's header (`xhcireg.h`): the places and bits of the registers,
//!   the TRB types and the completion codes.
//! - FreeBSD's driver (`xhci.c`): a command completion names its TRB by
//!   address; Command Abort lets the running bit fall, after which the ring
//!   takes a new base; an endpoint is reset when halted, stopped when running,
//!   and then given a new dequeue pointer.
//! - USB 2.0, chapters 9 and 11: what devices and hubs answer.
//! - Seen on QEMU: nothing yet.
//! - Assumptions, of the faults above all: a hung command ends with Command
//!   Aborted and Command Ring Stopped events; its answer may come after the
//!   ring restarted; an aborted Enable Slot may have enabled a slot; Stop,
//!   Reset and Set Dequeue in the wrong state end with Context State Error;
//!   an endpoint may halt between a timeout and the Stop Endpoint.

mod controller;
mod device;

pub use device::{Behaviour, Device};

use std::collections::BTreeMap;
use std::vec::Vec;

use crate::layout::{DCBAA, OBJECT};
use crate::regs::*;
use crate::ring::TRB;
use crate::{Barrier, Hw};

/// Where the controller sees the object.
pub const DMA_BASE: u64 = 0x20_0000_0000;
const OP: u32 = 0x20;
const DOORBELLS: u32 = 0x1000;
const RUNTIME: u32 = 0x2000;
const PROTOCOLS: u32 = 0x100;
const PORTS: usize = 4;
const SLOTS: usize = 32;

/// What goes wrong with the controller.
#[derive(Clone, Copy, Debug, Default)]
pub struct Faults {
    /// Commands of this TRB type are never completed, this many times.
    pub ignore_command: Option<(u32, u32)>,
    /// Command Abort does not stop the ring.
    pub no_abort: bool,
    /// Run/Stop does not halt.
    pub no_halt: bool,
    /// Run/Stop does not start.
    pub no_start: bool,
    /// The reset never ends.
    pub no_reset: bool,
    /// Disable Slot fails, this many times.
    pub fail_disable: u32,
    /// The next interrupts are lost.
    pub lose_interrupts: u32,
    /// The controller has no interrupt at all.
    pub no_interrupts: bool,
    /// A command completes this many milliseconds after its doorbell.
    pub command_delay: u64,
    /// Commands of this TRB type are done, and complete, this many
    /// milliseconds late.
    pub delay_command: Option<(u32, u64)>,
    /// An aborted command is done after all and says so this many
    /// milliseconds later.
    pub late_after_abort: Option<u64>,
    /// An aborted Enable Slot has enabled a slot.
    pub enables_when_hung: bool,
    /// The endpoint halts just before a Stop Endpoint, this many times.
    pub halt_before_stop: u32,
    /// Set TR Dequeue Pointer fails, this many times.
    pub fail_dequeue: u32,
    /// Address Device never ends for a device behind this root port.
    pub address_hangs_at: Option<u8>,
    /// A port makes an event only when none of its change bits was set.
    pub event_on_first_change: bool,
    /// A port reset takes this many milliseconds; 0: ten.
    pub port_reset_ms: u64,
    /// The data event of a control transfer is lost: that of the transfer
    /// after this many with data.
    pub lose_data_event: Option<u32>,
}

#[derive(Clone, Copy, Debug, Default)]
struct PortRegister {
    value: u32,
    reset_done: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    #[default]
    Disabled,
    Running,
    Halted,
    Stopped,
}

#[derive(Clone, Copy, Debug, Default)]
struct Endpoint {
    state: State,
    dequeue: u32,
    cycle: bool,
}

#[derive(Clone, Debug, Default)]
struct Slot {
    enabled: bool,
    /// The way to its device: root port, then hub ports.
    path: Vec<u8>,
    context_page: u64,
    hub_flag: bool,
    endpoints: [Endpoint; 32],
}

/// A completion that waits.
#[derive(Clone, Copy, Debug)]
struct Late {
    due: u64,
    trb: u32,
    words: [u32; 4],
    /// The code and the slot of a command that is done already; `None`: it
    /// is done when the time comes.
    done: Option<(u8, u8)>,
}

/// The words of a TRB at the moment its cycle bit changed.
#[derive(Clone, Copy)]
struct Handover {
    words: [u32; 3],
    ordered: bool,
}

pub struct Model {
    memory: Vec<u8>,
    written: Vec<u64>,
    handover: BTreeMap<u32, Handover>,
    sequence: u64,
    published: u64,
    belled: u64,
    now: u64,
    command: u32,
    status: u32,
    config: u32,
    registers: BTreeMap<u32, u32>,
    ports: [PortRegister; PORTS],
    pub(crate) roots: [Option<Device>; PORTS],
    slots: Vec<Slot>,
    command_ring: Endpoint,
    command_running: bool,
    hung: Option<u32>,
    hung_words: [u32; 4],
    /// Control transfers of slow devices: the time and the slot.
    slow: Vec<(u64, u8)>,
    /// Completions that wait, by time.
    late: Vec<Late>,
    abort_done: Option<u64>,
    reset_done: Option<u64>,
    run_done: Option<u64>,
    events_at: u32,
    events_cycle: bool,
    busy: bool,
    pending: bool,
    pulse: bool,
    pub faults: Faults,
    pub violations: Vec<&'static str>,
    /// The most events that waited in the ring.
    pub most_events: u32,
    /// The path and context facts of every Address Device, for tests.
    pub addressed: Vec<(Vec<u8>, u32, u32)>,
    pub resets: u32,
    pub commands: Vec<u32>,
}

impl Default for Model {
    fn default() -> Model {
        Model::new(false)
    }
}

impl Model {
    /// `wide`: contexts of 64 bytes.
    pub fn new(wide: bool) -> Model {
        let mut registers = BTreeMap::new();
        registers.insert(CAPLENGTH, 0x0110_0000 | OP);
        registers.insert(HCSPARAMS1, (PORTS as u32) << 24 | 1 << 8 | SLOTS as u32);
        // Two scratchpad pages.
        registers.insert(HCSPARAMS2, 2 << 27);
        let size = u32::from(wide) << 2;
        registers.insert(HCCPARAMS1, 1 | size | 8 | (PROTOCOLS / 4) << 16);
        registers.insert(DBOFF, DOORBELLS);
        registers.insert(RTSOFF, RUNTIME);
        registers.insert(OP + PAGESIZE, 1);
        // Supported Protocol: USB 2.0 on ports 1 and 2, then USB 3 on 3 and 4.
        registers.insert(PROTOCOLS, 2 << 24 | 4 << 8 | CAPABILITY_PROTOCOL);
        registers.insert(PROTOCOLS + 8, 2 << 8 | 1);
        registers.insert(PROTOCOLS + 16, 3 << 24 | CAPABILITY_PROTOCOL);
        registers.insert(PROTOCOLS + 24, 2 << 8 | 3);
        Model {
            memory: std::vec![0xa5; OBJECT as usize],
            written: std::vec![0; OBJECT as usize / 4],
            handover: BTreeMap::new(),
            sequence: 0,
            published: 0,
            belled: 0,
            now: 0,
            command: 0,
            status: STS_HALTED,
            config: 0,
            registers,
            ports: [PortRegister::default(); PORTS],
            roots: Default::default(),
            slots: std::vec![Slot::default(); SLOTS + 1],
            command_ring: Endpoint::default(),
            command_running: false,
            hung: None,
            hung_words: [0; 4],
            slow: Vec::new(),
            late: Vec::new(),
            abort_done: None,
            reset_done: None,
            run_done: None,
            events_at: 0,
            events_cycle: true,
            busy: false,
            pending: false,
            pulse: false,
            faults: Faults::default(),
            violations: Vec::new(),
            most_events: 0,
            addressed: Vec::new(),
            resets: 0,
            commands: Vec::new(),
        }
    }

    /// The slots the controller holds enabled.
    pub fn slots_enabled(&self) -> usize {
        self.slots.iter().filter(|s| s.enabled).count()
    }

    pub fn running(&self) -> bool {
        self.command & CMD_RUN != 0
    }

    /// The interrupter has an event pending, as after one came.
    pub fn raise(&mut self) {
        self.pending = true;
    }

    /// Whether the pending bit of the interrupter is set.
    pub fn raised(&self) -> bool {
        self.pending
    }

    /// The interrupt line pulsed since the last call.
    pub fn take_interrupt(&mut self) -> bool {
        core::mem::take(&mut self.pulse)
    }

    /// The controller halts and sets no error bit.
    pub fn halt(&mut self) {
        self.status |= STS_HALTED;
        self.command &= !CMD_RUN;
    }

    /// A controller whose ports are always powered.
    pub fn without_port_power(&mut self) {
        let value = self.register(HCCPARAMS1) & !8;
        self.registers.insert(HCCPARAMS1, value);
    }

    /// Replaces a capability register.
    pub fn set_register(&mut self, offset: u32, value: u32) {
        self.registers.insert(offset, value);
    }

    /// What the driver wrote to CONFIG.
    pub fn config(&self) -> u32 {
        self.config
    }

    /// Sets the host system error bit: the controller stops working.
    pub fn system_error(&mut self) {
        self.status |= STS_SYSTEM_ERROR | STS_HALTED;
        self.command &= !CMD_RUN;
    }

    fn violation(&mut self, what: &'static str) {
        if !self.violations.contains(&what) {
            self.violations.push(what);
        }
    }

    fn word(&self, at: u32) -> u32 {
        let at = at as usize;
        match self.memory.get(at..at + 4) {
            Some(b) => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            None => 0,
        }
    }

    fn set_word(&mut self, at: u32, value: u32) {
        if let Some(b) = self.memory.get_mut(at as usize..at as usize + 4) {
            b.copy_from_slice(&value.to_le_bytes());
        }
    }

    /// The byte of the object a bus address names.
    fn offset(&mut self, address: u64) -> u32 {
        match address.checked_sub(DMA_BASE) {
            Some(at) if at < u64::from(OBJECT) => at as u32,
            _ => {
                self.violation("an address outside the object");
                0
            }
        }
    }

    fn word64(&self, at: u32) -> u64 {
        u64::from(self.word(at)) | u64::from(self.word(at + 4)) << 32
    }

    fn register(&self, offset: u32) -> u32 {
        self.registers.get(&offset).copied().unwrap_or(0)
    }

    fn register_address(&self, offset: u32) -> u64 {
        u64::from(self.register(offset)) | u64::from(self.register(offset + 4)) << 32
    }

    /// Time passes: resets and port resets end, devices are served.
    pub fn tick(&mut self, now: u64) {
        self.now = now;
        if self.reset_done.is_some_and(|at| now >= at) && !self.faults.no_reset {
            self.reset_done = None;
            self.command &= !CMD_RESET;
            self.status &= !STS_NOT_READY;
        }
        if self.run_done.is_some_and(|at| now >= at) {
            self.run_done = None;
            self.status &= !STS_HALTED;
            for n in 0..PORTS {
                if self.ports[n].value & PORT_CONNECTED != 0 {
                    self.port_changed(n, PORT_CONNECT_CHANGE);
                }
            }
        }
        if self.abort_done.is_some_and(|at| now >= at) {
            self.abort_done = None;
            self.command_running = false;
            if let Some(at) = self.hung.take() {
                self.abort_hung(at);
            }
            self.command_event(0, CODE_RING_STOPPED, 0);
        }
        for n in 0..PORTS {
            if self.ports[n].reset_done.is_some_and(|at| now >= at) {
                self.ports[n].reset_done = None;
                self.ports[n].value &= !PORT_RESET;
                if let Some(speed) = self.roots[n].as_ref().map(|d| d.speed) {
                    self.ports[n].value &= !(0xf << 10);
                    self.ports[n].value |= PORT_ENABLED | device::speed_id(speed) << 10;
                    if let Some(d) = self.roots[n].as_mut() {
                        d.enabled();
                    }
                }
                self.port_changed(n, PORT_RESET_CHANGE);
            }
        }
        while self.late.first().is_some_and(|c| now >= c.due) {
            let c = self.late.remove(0);
            let (code, slot) = match c.done {
                Some(done) => done,
                None => self.command(trb_type(c.words[3]), c.words),
            };
            self.command_event(c.trb, code, slot);
        }
        while let Some(n) = self.slow.iter().position(|s| now >= s.0) {
            let (_, slot) = self.slow.remove(n);
            self.control_transfer(slot);
        }
        for d in self.roots.iter_mut().flatten() {
            d.tick(now);
        }
        for s in 1..self.slots.len() {
            let given_back = self.slots[s].enabled
                && self.slots[s].context_page != 0
                && self.word64(DCBAA + 8 * s as u32) == 0;
            if given_back && self.running() {
                self.violation("the context of an enabled slot was taken back");
            }
        }
        self.serve_interrupt_endpoints();
    }

    fn port_changed(&mut self, n: usize, change: u32) {
        let had = self.ports[n].value & PORT_CHANGES;
        self.ports[n].value |= change;
        if self.faults.event_on_first_change && had != 0 {
            return;
        }
        self.status |= STS_PORT;
        if self.running() {
            self.event([((n + 1) as u32) << 24, 0, 1 << 24, TYPE_PORT_EVENT << 10]);
        }
    }

    // ------------------------------------------------------------ the events

    fn event(&mut self, words: [u32; 4]) {
        if !self.running() {
            return;
        }
        let table = self.register_address(RUNTIME + ERSTBA);
        let table = self.offset(table);
        let segment = self.word64(table);
        let segment = self.offset(segment);
        let size = self.word(table + 8).max(1);
        let dequeue = self.register_address(RUNTIME + ERDP) & !0xf;
        let dequeue = (self.offset(dequeue) - segment) / TRB;
        let next = (self.events_at + 1) % size;
        if next == dequeue {
            self.violation("the event ring is full");
            return;
        }
        let at = segment + self.events_at * TRB;
        self.set_word(at, words[0]);
        self.set_word(at + 4, words[1]);
        self.set_word(at + 8, words[2]);
        self.set_word(at + 12, words[3] | u32::from(self.events_cycle));
        self.events_at = next;
        if next == 0 {
            self.events_cycle = !self.events_cycle;
        }
        self.most_events = self.most_events.max((next + size - dequeue) % size);
        self.interrupt();
    }

    fn interrupt(&mut self) {
        let enabled = self.register(RUNTIME + IMAN) & IMAN_ENABLE != 0
            && self.command & CMD_INTERRUPTS != 0
            && !self.faults.no_interrupts;
        if self.busy || self.pending || !enabled {
            return;
        }
        self.busy = true;
        self.pending = true;
        if self.faults.lose_interrupts > 0 {
            self.faults.lose_interrupts -= 1;
        } else {
            self.pulse = true;
        }
    }

    fn command_event(&mut self, trb: u32, code: u8, slot: u8) {
        let pointer = if trb == 0 {
            0
        } else {
            DMA_BASE + u64::from(trb)
        };
        self.event([
            pointer as u32,
            (pointer >> 32) as u32,
            u32::from(code) << 24,
            (TYPE_COMMAND_EVENT << 10) | u32::from(slot) << 24,
        ]);
    }

    fn transfer_event(&mut self, trb: u32, code: u8, residual: u32, slot: u8, dci: u8) {
        let pointer = DMA_BASE + u64::from(trb);
        self.event([
            pointer as u32,
            (pointer >> 32) as u32,
            u32::from(code) << 24 | residual,
            (TYPE_TRANSFER_EVENT << 10) | u32::from(dci) << 16 | u32::from(slot) << 24,
        ]);
    }

    // ------------------------------------------------------------ the rings

    /// The TRB at the dequeue of `ring`, when the host handed it over; the
    /// ring moves over links.
    fn fetch(&mut self, ring: &mut Endpoint) -> Option<(u32, [u32; 4])> {
        for _ in 0..4 {
            let at = ring.dequeue;
            let words = [
                self.word(at),
                self.word(at + 4),
                self.word(at + 8),
                self.word(at + 12),
            ];
            if (words[3] & TRB_CYCLE != 0) != ring.cycle {
                return None;
            }
            match self.handover.get(&at) {
                Some(h) if h.words != words[..3] => {
                    self.violation("a TRB was handed over before it was written");
                }
                Some(h) if !h.ordered => {
                    self.violation("a TRB was handed over without the barrier");
                }
                _ => {}
            }
            if trb_type(words[3]) == TYPE_LINK {
                let target = u64::from(words[0]) | u64::from(words[1]) << 32;
                ring.dequeue = self.offset(target);
                if words[3] & TRB_TOGGLE != 0 {
                    ring.cycle = !ring.cycle;
                }
                continue;
            }
            return Some((at, words));
        }
        None
    }

    fn reset(&mut self) {
        self.resets += 1;
        self.command = CMD_RESET;
        self.status = STS_HALTED | STS_NOT_READY;
        self.reset_done = Some(self.now + 1);
        self.run_done = None;
        self.abort_done = None;
        self.hung = None;
        self.late.clear();
        self.slow.clear();
        self.command_running = false;
        self.command_ring = Endpoint::default();
        self.slots = std::vec![Slot::default(); SLOTS + 1];
        self.config = 0;
        self.events_at = 0;
        self.events_cycle = true;
        self.busy = false;
        self.pending = false;
        self.pulse = false;
        for offset in [
            OP + DCBAAP,
            RUNTIME + ERSTBA,
            RUNTIME + ERDP,
            RUNTIME + IMAN,
        ] {
            self.registers.insert(offset, 0);
            self.registers.insert(offset + 4, 0);
        }
        for port in &mut self.ports {
            port.value &= PORT_CONNECTED;
            port.reset_done = None;
        }
    }
}

impl Hw for Model {
    fn read(&mut self, offset: u32) -> u32 {
        match offset {
            _ if offset == OP + USBCMD => self.command,
            _ if offset == OP + USBSTS => self.status,
            _ if offset == OP + CRCR => u32::from(self.command_running) * CRCR_RUNNING,
            _ if (OP + portsc(1)..OP + portsc(1) + 0x10 * PORTS as u32).contains(&offset) => {
                let n = ((offset - OP - portsc(1)) / 0x10) as usize;
                self.ports[n].value
            }
            _ if offset == RUNTIME + IMAN => {
                self.register(offset) | (u32::from(self.pending) * IMAN_PENDING)
            }
            _ => self.register(offset),
        }
    }

    fn write(&mut self, offset: u32, value: u32) {
        match offset {
            _ if offset == OP + USBCMD => {
                if value & CMD_RESET != 0 {
                    return self.reset();
                }
                let ran = self.running();
                self.command = value;
                if value & CMD_RUN != 0 && !ran && !self.faults.no_start {
                    self.run_done = Some(self.now + 1);
                } else if value & CMD_RUN == 0 && !self.faults.no_halt {
                    self.status |= STS_HALTED;
                    self.run_done = None;
                }
            }
            _ if offset == OP + USBSTS => self.status &= !(value & (STS_EVENT | STS_PORT)),
            _ if offset == OP + CONFIG => self.config = value,
            _ if offset == OP + CRCR => {
                if value & CRCR_ABORT != 0 {
                    if !self.faults.no_abort {
                        self.abort_done = Some(self.now + 1);
                    }
                } else if !self.command_running {
                    self.registers.insert(offset, value);
                }
            }
            _ if offset == OP + CRCR + 4 => {
                let low = self.register(OP + CRCR);
                if !self.command_running && self.abort_done.is_none() && low != 0 {
                    let address = u64::from(low & !0x3f) | u64::from(value) << 32;
                    self.command_ring.dequeue = self.offset(address);
                    self.command_ring.cycle = low & CRCR_CYCLE != 0;
                    self.registers.insert(OP + CRCR, 0);
                }
            }
            _ if (OP + portsc(1)..OP + portsc(1) + 0x10 * PORTS as u32).contains(&offset) => {
                let n = ((offset - OP - portsc(1)) / 0x10) as usize;
                self.write_port(n, value);
            }
            _ if offset == RUNTIME + IMAN => {
                self.registers.insert(offset, value & IMAN_ENABLE);
                if value & IMAN_PENDING != 0 {
                    self.pending = false;
                }
            }
            _ if offset == RUNTIME + ERDP => {
                self.registers.insert(offset, value & !ERDP_BUSY);
                if value & ERDP_BUSY != 0 {
                    self.busy = false;
                }
            }
            _ if offset == RUNTIME + ERDP + 4 => {
                self.registers.insert(offset, value);
            }
            _ if offset >= DOORBELLS && offset < DOORBELLS + 4 * (SLOTS as u32 + 1) => {
                if self.belled < self.sequence {
                    self.violation("a doorbell without the barrier");
                }
                let slot = ((offset - DOORBELLS) / 4) as u8;
                if !self.running() {
                    return;
                }
                if slot == 0 {
                    self.run_commands();
                } else {
                    self.ring_endpoint(slot, value as u8);
                }
            }
            _ => {
                self.registers.insert(offset, value);
            }
        }
    }

    fn mem_read(&self, at: u32) -> u32 {
        self.word(at)
    }

    fn mem_write(&mut self, at: u32, value: u32) {
        self.sequence += 1;
        if at % TRB == 12 {
            let old = self.word(at);
            if (old ^ value) & TRB_CYCLE != 0 {
                let base = at - 12;
                let ordered = [0, 4, 8]
                    .iter()
                    .all(|&o| self.written[((base + o) / 4) as usize] <= self.published);
                let words = [self.word(base), self.word(base + 4), self.word(base + 8)];
                self.handover.insert(base, Handover { words, ordered });
            }
        }
        if let Some(w) = self.written.get_mut((at / 4) as usize) {
            *w = self.sequence;
        }
        self.set_word(at, value);
    }

    fn barrier(&mut self, barrier: Barrier) {
        match barrier {
            Barrier::Publish => self.published = self.sequence,
            Barrier::Doorbell => {
                self.published = self.sequence;
                self.belled = self.sequence;
            }
            Barrier::Consume => {}
        }
    }

    fn address(&self, at: u32) -> u64 {
        DMA_BASE + u64::from(at)
    }
}
