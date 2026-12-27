// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The controller's side of the commands, the ports and the transfers.

use std::vec::Vec;

use super::{Endpoint, Late, Model, PortRegister, State};
use crate::layout::{DCBAA, PAGE};
use crate::model::device::{Answer, Setup, speed_id};
use crate::regs::*;

impl Model {
    pub(super) fn write_port(&mut self, n: usize, value: u32) {
        let PortRegister { value: old, .. } = self.ports[n];
        let mut new = old & !(value & PORT_CHANGES);
        new = (new & !PORT_POWER) | (value & PORT_POWER);
        if value & PORT_ENABLED != 0 {
            new &= !PORT_ENABLED;
        }
        if value & PORT_RESET != 0 && old & PORT_CONNECTED != 0 {
            new |= PORT_RESET;
            new &= !PORT_ENABLED;
            let ms = match self.faults.port_reset_ms {
                0 => 10,
                ms => ms,
            };
            self.ports[n].reset_done = Some(self.now + ms);
            if let Some(d) = self.roots[n].as_mut() {
                d.reset();
            }
        }
        self.ports[n].value = new;
    }

    pub(super) fn run_commands(&mut self) {
        let mut ring = self.command_ring;
        for _ in 0..64 {
            if self.hung.is_some() {
                break;
            }
            let Some((at, words)) = self.fetch(&mut ring) else {
                break;
            };
            self.command_running = true;
            ring.dequeue += 16;
            let kind = trb_type(words[3]);
            self.commands.push(kind);
            if kind == TYPE_ADDRESS && self.addresses_root(words) == self.faults.address_hangs_at {
                self.hung = Some(at);
                self.hung_words = words;
                break;
            }
            if let Some((ignored, times)) = self.faults.ignore_command
                && ignored == kind
                && times > 0
            {
                self.faults.ignore_command = Some((ignored, times - 1));
                self.hung = Some(at);
                self.hung_words = words;
                break;
            }
            if let Some((late, ms)) = self.faults.delay_command
                && late == kind
            {
                self.wait_for(ms, at, words, None);
                continue;
            }
            let done = self.command(kind, words);
            if self.faults.command_delay > 0 {
                self.wait_for(self.faults.command_delay, at, words, Some(done));
            } else {
                self.command_event(at, done.0, done.1);
            }
        }
        self.command_ring = ring;
        self.command_running = self.hung.is_some();
    }

    /// The root port the input context of an Address Device names.
    fn addresses_root(&mut self, words: [u32; 4]) -> Option<u8> {
        let input = self.offset(u64::from(words[0]) | u64::from(words[1]) << 32);
        let second = self.word(input + self.context_size() + 4);
        Some((second >> 16) as u8)
    }

    fn wait_for(&mut self, ms: u64, trb: u32, words: [u32; 4], done: Option<(u8, u8)>) {
        let due = self.now + ms;
        self.late.push(Late {
            due,
            trb,
            words,
            done,
        });
        self.late.sort_by_key(|c| c.due);
    }

    /// The abort reached the command the controller hung on.
    pub(super) fn abort_hung(&mut self, at: u32) {
        let words = self.hung_words;
        let kind = trb_type(words[3]);
        if kind == TYPE_ENABLE_SLOT && self.faults.enables_when_hung {
            self.command(kind, words);
        }
        match self.faults.late_after_abort {
            Some(ms) => {
                let done = self.command(kind, words);
                self.wait_for(ms, at, words, Some(done));
            }
            None => self.command_event(at, CODE_ABORTED, 0),
        }
    }

    pub(super) fn command(&mut self, kind: u32, words: [u32; 4]) -> (u8, u8) {
        let slot = (words[3] >> 24) as u8;
        let dci = ((words[3] >> 16) & 0x1f) as usize;
        let pointer = u64::from(words[0]) | u64::from(words[1]) << 32;
        if kind == TYPE_NO_OP {
            return (CODE_SUCCESS, 0);
        }
        if kind == TYPE_ENABLE_SLOT {
            let most = self.config as usize;
            return match (1..=most.min(super::SLOTS)).find(|&s| !self.slots[s].enabled) {
                Some(s) => {
                    self.slots[s] = Default::default();
                    self.slots[s].enabled = true;
                    (CODE_SUCCESS, s as u8)
                }
                None => (CODE_NO_SLOTS, 0),
            };
        }
        let s = usize::from(slot);
        if !self.slots.get(s).is_some_and(|x| x.enabled) {
            return (11, slot);
        }
        let code = match kind {
            TYPE_DISABLE_SLOT => {
                if self.faults.fail_disable > 0 {
                    self.faults.fail_disable -= 1;
                    CODE_TRANSACTION
                } else {
                    self.slots[s] = Default::default();
                    CODE_SUCCESS
                }
            }
            TYPE_ADDRESS => self.address_device(s, pointer),
            TYPE_CONFIGURE | TYPE_EVALUATE => self.configure(s, pointer),
            TYPE_STOP_ENDPOINT => {
                if self.faults.halt_before_stop > 0 {
                    self.faults.halt_before_stop -= 1;
                    self.slots[s].endpoints[dci].state = State::Halted;
                }
                if self.slots[s].endpoints[dci].state == State::Running {
                    self.slots[s].endpoints[dci].state = State::Stopped;
                    CODE_SUCCESS
                } else {
                    CODE_CONTEXT_STATE
                }
            }
            TYPE_RESET_ENDPOINT => {
                if self.slots[s].endpoints[dci].state == State::Halted {
                    self.slots[s].endpoints[dci].state = State::Stopped;
                    CODE_SUCCESS
                } else {
                    CODE_CONTEXT_STATE
                }
            }
            TYPE_SET_DEQUEUE => {
                if self.faults.fail_dequeue > 0 {
                    self.faults.fail_dequeue -= 1;
                    CODE_TRANSACTION
                } else if self.slots[s].endpoints[dci].state == State::Stopped {
                    let at = self.offset(pointer & !0xf);
                    self.slots[s].endpoints[dci].dequeue = at;
                    self.slots[s].endpoints[dci].cycle = pointer & 1 != 0;
                    CODE_SUCCESS
                } else {
                    CODE_CONTEXT_STATE
                }
            }
            _ => CODE_PARAMETER,
        };
        (code, slot)
    }

    fn context_size(&self) -> u32 {
        if self.register(HCCPARAMS1) & 4 != 0 {
            64
        } else {
            32
        }
    }

    fn address_device(&mut self, s: usize, pointer: u64) -> u8 {
        let input = self.offset(pointer);
        let size = self.context_size();
        if self.word(input + 4) != 3 {
            return CODE_PARAMETER;
        }
        let slot = input + size;
        let control = input + 2 * size;
        let (route_word, second, third) =
            (self.word(slot), self.word(slot + 4), self.word(slot + 8));
        let root = (second >> 16) as u8;
        let mut path = std::vec![root];
        let mut route = route_word & 0xfffff;
        while route != 0 {
            path.push((route & 0xf) as u8);
            route >>= 4;
        }
        // What the topology wants of the context: the device's speed and,
        // below high speed, the nearest hub of high speed above.
        let Some(speed) = self
            .device(&path)
            .filter(|d| d.answers_at_zero())
            .map(|d| d.speed)
        else {
            return CODE_TRANSACTION;
        };
        if (route_word >> 20) & 0xf != speed_id(speed) {
            return CODE_TRANSACTION;
        }
        let mut translator = 0;
        if speed != usb::Speed::High {
            for n in (1..path.len()).rev() {
                let above = &path[..n];
                if self
                    .device(above)
                    .is_some_and(|d| d.speed == usb::Speed::High)
                {
                    let hub = self
                        .slots
                        .iter()
                        .position(|x| x.path == above && x.hub_flag);
                    match hub {
                        Some(hub) => translator = hub as u32 | u32::from(path[n]) << 8,
                        None => return CODE_TRANSACTION,
                    }
                    break;
                }
            }
        }
        if third & 0xffff != translator {
            return CODE_TRANSACTION;
        }
        let packet = self.word(control + 4) >> 16;
        let needed = if speed == usb::Speed::High { 64 } else { 8 };
        if packet != needed {
            return CODE_PARAMETER;
        }
        let entry = self.word64(DCBAA + 8 * s as u32);
        let page = self.offset(entry) / PAGE;
        let shared =
            self.slots.iter().enumerate().any(|(n, x)| {
                n != s && x.enabled && x.context_page == u64::from(page) && page != 0
            });
        if shared {
            self.violation("two slots share a context page");
        }
        let dequeue = self.word64(control + 8);
        let at = self.offset(dequeue & !0xf);
        self.slots[s].context_page = u64::from(page);
        self.slots[s].path = path.clone();
        self.slots[s].endpoints[1] = Endpoint {
            state: State::Running,
            dequeue: at,
            cycle: dequeue & 1 != 0,
        };
        self.addressed.push((path.clone(), route_word, third));
        if let Some(d) = self.device(&path) {
            d.addressed();
        }
        CODE_SUCCESS
    }

    fn configure(&mut self, s: usize, pointer: u64) -> u8 {
        let input = self.offset(pointer);
        let size = self.context_size();
        let add = self.word(input + 4);
        if add & 1 != 0 {
            let first = self.word(input + size);
            self.slots[s].hub_flag = first & (1 << 26) != 0;
        }
        for dci in 2..32 {
            if add & (1 << dci) == 0 {
                continue;
            }
            let context = input + (dci + 1) * size;
            let period = (self.word(context) >> 16) & 0xff;
            let kind = (self.word(context + 4) >> 3) & 7;
            if kind != EP_INTERRUPT_IN {
                return CODE_PARAMETER;
            }
            if period < 6 {
                self.violation("an endpoint is polled faster than 8 ms");
            }
            let dequeue = self.word64(context + 8);
            let at = self.offset(dequeue & !0xf);
            self.slots[s].endpoints[dci as usize] = Endpoint {
                state: State::Running,
                dequeue: at,
                cycle: dequeue & 1 != 0,
            };
        }
        CODE_SUCCESS
    }

    /// The device at the end of a path: the root port and hub ports.
    pub(super) fn device(&mut self, path: &[u8]) -> Option<&mut super::Device> {
        let (&root, rest) = path.split_first()?;
        let mut d = self
            .roots
            .get_mut(usize::from(root).checked_sub(1)?)?
            .as_mut()?;
        for &port in rest {
            d = d.child(port)?;
        }
        Some(d)
    }

    pub(super) fn ring_endpoint(&mut self, slot: u8, dci: u8) {
        let s = usize::from(slot);
        let d = usize::from(dci);
        let Some(x) = self.slots.get(s) else {
            return;
        };
        if !x.enabled || d >= 32 {
            return;
        }
        match x.endpoints[d].state {
            State::Disabled | State::Halted => return,
            State::Stopped => self.slots[s].endpoints[d].state = State::Running,
            State::Running => {}
        }
        if dci == 1 {
            let path = self.slots[s].path.clone();
            match self.device(&path).map(|d| d.behaviour.answer_ms) {
                Some(ms) if ms > 0 => self.slow.push((self.now + ms, slot)),
                _ => self.control_transfer(slot),
            }
        }
    }

    pub(super) fn control_transfer(&mut self, slot: u8) {
        let s = usize::from(slot);
        let path: Vec<u8> = self.slots[s].path.clone();
        let mut ring = self.slots[s].endpoints[1];
        let Some((setup_at, setup)) = self.fetch(&mut ring) else {
            return;
        };
        if trb_type(setup[3]) != TYPE_SETUP {
            return;
        }
        ring.dequeue += 16;
        let request = Setup {
            request_type: setup[0] as u8,
            request: (setup[0] >> 8) as u8,
            value: (setup[0] >> 16) as u16,
            index: setup[1] as u16,
            length: (setup[1] >> 16) as u16,
        };
        let data = if request.length != 0 {
            let Some((at, words)) = self.fetch(&mut ring) else {
                return;
            };
            ring.dequeue += 16;
            Some((at, words))
        } else {
            None
        };
        let Some((status_at, _)) = self.fetch(&mut ring) else {
            return;
        };
        ring.dequeue += 16;
        let now = self.now;
        let answer = match self.device(&path) {
            Some(d) => d.control(&request, now),
            None => Answer::Silent,
        };
        match answer {
            Answer::Silent => {}
            Answer::Error(code) => {
                self.slots[s].endpoints[1].state = State::Halted;
                let at = data.map_or(status_at, |(at, _)| at);
                self.transfer_event(at, code, u32::from(request.length), slot, 1);
            }
            Answer::Data(bytes) => {
                self.slots[s].endpoints[1] = Endpoint {
                    state: State::Running,
                    ..ring
                };
                self.transfer_event(setup_at, CODE_SUCCESS, 0, slot, 1);
                if let Some((at, words)) = data {
                    let asked = words[2] & 0x1ffff;
                    let given = (bytes.len() as u32).min(asked);
                    let address = u64::from(words[0]) | u64::from(words[1]) << 32;
                    let buffer = self.offset(address);
                    let to = buffer as usize..(buffer + given) as usize;
                    if let Some(to) = self.memory.get_mut(to) {
                        to.copy_from_slice(&bytes[..given as usize]);
                    }
                    let code = if given < asked {
                        CODE_SHORT
                    } else {
                        CODE_SUCCESS
                    };
                    match self.faults.lose_data_event {
                        Some(0) => self.faults.lose_data_event = None,
                        left => {
                            self.faults.lose_data_event = left.map(|n| n - 1);
                            self.transfer_event(at, code, asked - given, slot, 1);
                        }
                    }
                }
                self.transfer_event(status_at, CODE_SUCCESS, 0, slot, 1);
            }
        }
    }

    pub(super) fn serve_interrupt_endpoints(&mut self) {
        if !self.running() {
            return;
        }
        for s in 1..self.slots.len() {
            if !self.slots[s].enabled {
                continue;
            }
            for dci in 2..32 {
                if self.slots[s].endpoints[dci].state != State::Running {
                    continue;
                }
                let mut ring = self.slots[s].endpoints[dci];
                let Some((at, words)) = self.fetch(&mut ring) else {
                    continue;
                };
                let path = self.slots[s].path.clone();
                let address = 0x80 | (dci / 2) as u8;
                let Some(report) = self.device(&path).and_then(|d| d.poll(address)) else {
                    continue;
                };
                ring.dequeue += 16;
                match report {
                    Ok(bytes) => {
                        let asked = words[2] & 0x1ffff;
                        let given = (bytes.len() as u32).min(asked);
                        let to = u64::from(words[0]) | u64::from(words[1]) << 32;
                        let buffer = self.offset(to);
                        let to = buffer as usize..(buffer + given) as usize;
                        if let Some(to) = self.memory.get_mut(to) {
                            to.copy_from_slice(&bytes[..given as usize]);
                        }
                        self.slots[s].endpoints[dci] = ring;
                        let code = if given < asked {
                            CODE_SHORT
                        } else {
                            CODE_SUCCESS
                        };
                        self.transfer_event(at, code, asked - given, s as u8, dci as u8);
                    }
                    Err(code) => {
                        self.slots[s].endpoints[dci].state = State::Halted;
                        let asked = words[2] & 0x1ffff;
                        self.transfer_event(at, code, asked, s as u8, dci as u8);
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------ the cables

    /// Plugs `device` in at the end of `path`.
    pub fn plug(&mut self, path: &[u8], device: super::Device) {
        match path {
            [root] => {
                let n = usize::from(*root) - 1;
                self.roots[n] = Some(device);
                self.ports[n].value |= PORT_CONNECTED;
                self.port_changed(n, PORT_CONNECT_CHANGE);
            }
            [above @ .., port] => {
                if let Some(hub) = self.device(above) {
                    hub.plug(*port, device);
                }
            }
            [] => {}
        }
    }

    pub fn unplug(&mut self, path: &[u8]) {
        match path {
            [root] => {
                let n = usize::from(*root) - 1;
                self.roots[n] = None;
                self.ports[n].value &= !(PORT_CONNECTED | PORT_ENABLED | PORT_RESET);
                self.ports[n].reset_done = None;
                self.port_changed(n, PORT_CONNECT_CHANGE);
            }
            [above @ .., port] => {
                if let Some(hub) = self.device(above) {
                    hub.unplug(*port);
                }
            }
            [] => {}
        }
    }

    /// The device of a path, for a test to act on.
    pub fn at(&mut self, path: &[u8]) -> Option<&mut super::Device> {
        self.device(path)
    }
}
