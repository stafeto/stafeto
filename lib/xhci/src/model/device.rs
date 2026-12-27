// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The devices of the model: keyboards, mice and hubs that answer the
//! requests of USB 2.0, chapters 9 and 11, and of HID 1.11.

use std::collections::VecDeque;
use std::vec::Vec;

use usb::Speed;

use crate::regs::{CODE_STALL, SPEED_FULL, SPEED_HIGH, SPEED_LOW};

pub(super) fn speed_id(speed: Speed) -> u32 {
    match speed {
        Speed::Low => SPEED_LOW,
        Speed::Full => SPEED_FULL,
        Speed::High => SPEED_HIGH,
    }
}

/// How a device departs from a good one.
#[derive(Clone, Debug, Default)]
pub struct Behaviour {
    /// Answers this many control requests and then nothing.
    pub silent_after: Option<u32>,
    pub stall_idle: bool,
    pub stall_protocol: bool,
    /// Replaces the configuration it gives.
    pub configuration: Option<Vec<u8>>,
    /// Bytes each answer is xored with, one after the other: a device that
    /// says anything.
    pub mask: VecDeque<u8>,
    /// A hub leaves this many requests for a status unanswered.
    pub lost_statuses: u32,
    /// A hub answers nothing about its ports.
    pub mute_ports: bool,
    /// Its control transfers are done this many milliseconds after their
    /// doorbell.
    pub answer_ms: u64,
    /// A hub switches the power of all its ports together.
    pub ganged: bool,
    /// A hub reports changes at its first four ports without end.
    pub chatter: bool,
}

pub(super) struct Setup {
    pub(super) request_type: u8,
    pub(super) request: u8,
    pub(super) value: u16,
    pub(super) index: u16,
    pub(super) length: u16,
}

pub(super) enum Answer {
    Data(Vec<u8>),
    Error(u8),
    Silent,
}

#[derive(Default)]
struct Port {
    device: Option<std::boxed::Box<Device>>,
    powered: bool,
    status: u16,
    change: u16,
    reset_done: Option<u64>,
}

impl Port {
    fn power(&mut self) {
        if self.powered {
            return;
        }
        self.powered = true;
        self.status |= 0x100;
        if let Some(speed) = self.device.as_ref().map(|d| d.speed) {
            self.status |= connected(Some(speed));
            self.change |= 1;
        }
    }
}

enum Kind {
    /// Boot interfaces: the protocols, 1 keyboard and 2 mouse.
    Hid(Vec<u8>),
    Hub(Vec<Port>),
}

/// A report, or the completion code a transfer fails with.
pub(super) type Transfer = Result<Vec<u8>, u8>;

pub struct Device {
    pub speed: Speed,
    kind: Kind,
    pub behaviour: Behaviour,
    /// Reports and failures waiting, by endpoint address.
    queue: Vec<(u8, VecDeque<Transfer>)>,
    /// Since the last reset of its port it answers at address 0.
    at_zero: bool,
    pub requests: u32,
    pub configured: bool,
    pub boot_protocols: u32,
    pub halts_cleared: u32,
    pub resets: u32,
}

impl Device {
    fn new(speed: Speed, kind: Kind) -> Device {
        Device {
            speed,
            kind,
            behaviour: Behaviour::default(),
            queue: Vec::new(),
            at_zero: false,
            requests: 0,
            configured: false,
            boot_protocols: 0,
            halts_cleared: 0,
            resets: 0,
        }
    }

    pub fn keyboard(speed: Speed) -> Device {
        Device::new(speed, Kind::Hid(std::vec![1]))
    }

    pub fn mouse(speed: Speed) -> Device {
        Device::new(speed, Kind::Hid(std::vec![2]))
    }

    pub fn combined(speed: Speed) -> Device {
        Device::new(speed, Kind::Hid(std::vec![1, 2]))
    }

    pub fn hub(speed: Speed, ports: u8) -> Device {
        let ports = (0..ports).map(|_| Port::default()).collect();
        Device::new(speed, Kind::Hub(ports))
    }

    /// Queues a report for the interrupt endpoint of interface `n`.
    pub fn report(&mut self, n: u8, bytes: &[u8]) {
        self.push(0x81 + n, Ok(bytes.to_vec()));
    }

    /// The next transfer of interface `n` fails with completion code `code`.
    pub fn fail(&mut self, n: u8, code: u8) {
        self.push(0x81 + n, Err(code));
    }

    fn push(&mut self, address: u8, item: Result<Vec<u8>, u8>) {
        match self.queue.iter_mut().find(|(a, _)| *a == address) {
            Some((_, q)) => q.push_back(item),
            None => self.queue.push((address, VecDeque::from([item]))),
        }
    }

    pub(super) fn poll(&mut self, address: u8) -> Option<Result<Vec<u8>, u8>> {
        if let Kind::Hub(ports) = &self.kind {
            if !self.configured {
                return None;
            }
            let mut bits = u16::from(self.behaviour.chatter) * 0x1e;
            for (n, port) in ports.iter().enumerate() {
                if port.change != 0 {
                    bits |= 2 << n;
                }
            }
            let bytes = bits.to_le_bytes()[..ports.len() / 8 + 1].to_vec();
            return (bits != 0).then_some(Ok(bytes));
        }
        let queue = self.queue.iter_mut().find(|(a, _)| *a == address)?;
        queue.1.pop_front()
    }

    pub(super) fn answers_at_zero(&self) -> bool {
        self.at_zero
    }

    pub(super) fn addressed(&mut self) {
        self.at_zero = false;
    }

    /// The port of the device was reset.
    pub(super) fn reset(&mut self) {
        self.resets += 1;
        self.configured = false;
        self.at_zero = false;
        self.queue.clear();
        if let Kind::Hub(ports) = &mut self.kind {
            for port in ports {
                *port = Port {
                    device: port.device.take(),
                    ..Port::default()
                };
            }
        }
    }

    pub(super) fn enabled(&mut self) {
        self.at_zero = true;
    }

    pub(super) fn child(&mut self, port: u8) -> Option<&mut Device> {
        match &mut self.kind {
            Kind::Hub(ports) => ports
                .get_mut(usize::from(port).checked_sub(1)?)?
                .device
                .as_deref_mut(),
            Kind::Hid(_) => None,
        }
    }

    pub(super) fn plug(&mut self, port: u8, device: Device) {
        if let Kind::Hub(ports) = &mut self.kind
            && let Some(p) = ports.get_mut(usize::from(port) - 1)
        {
            p.device = Some(std::boxed::Box::new(device));
            if p.powered {
                p.status |= connected(p.device.as_ref().map(|d| d.speed));
                p.change |= 1;
            }
        }
    }

    pub(super) fn unplug(&mut self, port: u8) {
        if let Kind::Hub(ports) = &mut self.kind
            && let Some(p) = ports.get_mut(usize::from(port) - 1)
        {
            p.device = None;
            p.reset_done = None;
            p.status &= 0x100;
            if p.powered {
                p.change |= 1;
            }
        }
    }

    pub(super) fn tick(&mut self, now: u64) {
        if let Kind::Hub(ports) = &mut self.kind {
            for p in ports {
                if p.reset_done.is_some_and(|at| now >= at) {
                    p.reset_done = None;
                    p.status &= !0x10;
                    if let Some(d) = p.device.as_mut() {
                        p.status |= 2;
                        p.change |= 0x10;
                        d.enabled();
                    }
                }
                if let Some(d) = p.device.as_mut() {
                    d.tick(now);
                }
            }
        }
    }

    pub(super) fn control(&mut self, s: &Setup, now: u64) -> Answer {
        if self
            .behaviour
            .silent_after
            .is_some_and(|n| self.requests >= n)
        {
            return Answer::Silent;
        }
        self.requests += 1;
        let about_ports = matches!(s.request_type, 0x20 | 0x23 | 0xa0 | 0xa3)
            && matches!(self.kind, Kind::Hub(_))
            && self.configured
            && s.request != 6;
        if about_ports && self.behaviour.mute_ports {
            return Answer::Silent;
        }
        if about_ports && s.request == 0 && self.behaviour.lost_statuses > 0 {
            self.behaviour.lost_statuses -= 1;
            return Answer::Silent;
        }
        let mut answer = self.answer(s, now);
        if let Answer::Data(bytes) = &mut answer {
            for b in bytes.iter_mut() {
                *b ^= self.behaviour.mask.pop_front().unwrap_or(0);
            }
        }
        answer
    }

    fn answer(&mut self, s: &Setup, now: u64) -> Answer {
        match (s.request_type, s.request) {
            (0x80, 6) => {
                let mut bytes = match (s.value >> 8, &self.behaviour.configuration) {
                    (1, _) => self.device_descriptor(),
                    (2, Some(given)) => given.clone(),
                    (2, None) => self.configuration(),
                    _ => return Answer::Error(CODE_STALL),
                };
                bytes.truncate(usize::from(s.length));
                Answer::Data(bytes)
            }
            (0, 9) => {
                self.configured = true;
                Answer::Data(Vec::new())
            }
            (0x21, 0x0b) if !self.behaviour.stall_protocol => {
                self.boot_protocols += 1;
                Answer::Data(Vec::new())
            }
            (0x21, 0x0a) if !self.behaviour.stall_idle => Answer::Data(Vec::new()),
            (0x02, 1) => {
                self.halts_cleared += 1;
                Answer::Data(Vec::new())
            }
            (0xa0, 6) => match &self.kind {
                Kind::Hub(ports) => {
                    // Power port by port or all together, 100 ms until it is
                    // good.
                    let n = ports.len() as u8;
                    let switching = u8::from(!self.behaviour.ganged);
                    Answer::Data(std::vec![9, 0x29, n, switching, 0x00, 50, 0, 0, 0xff])
                }
                Kind::Hid(_) => Answer::Error(CODE_STALL),
            },
            (0xa0, 0) => Answer::Data(std::vec![0; 4]),
            (0x20, 1) => Answer::Data(Vec::new()),
            (0xa3, 0) | (0x23, 1) | (0x23, 3) => self.port_request(s, now),
            _ => Answer::Error(CODE_STALL),
        }
    }

    fn port_request(&mut self, s: &Setup, now: u64) -> Answer {
        let ganged = self.behaviour.ganged;
        let Kind::Hub(ports) = &mut self.kind else {
            return Answer::Error(CODE_STALL);
        };
        if ganged && (s.request, s.value) == (3, 8) {
            for p in ports.iter_mut() {
                p.power();
            }
            return Answer::Data(Vec::new());
        }
        let Some(p) = usize::from(s.index)
            .checked_sub(1)
            .and_then(|n| ports.get_mut(n))
        else {
            return Answer::Error(CODE_STALL);
        };
        match (s.request, s.value) {
            (0, _) => {
                let mut bytes = p.status.to_le_bytes().to_vec();
                bytes.extend_from_slice(&p.change.to_le_bytes());
                return Answer::Data(bytes);
            }
            (3, 8) => p.power(),
            (3, 4) => {
                if let Some(d) = p.device.as_mut() {
                    d.reset();
                    p.status |= 0x10;
                    p.status &= !2;
                    p.reset_done = Some(now + 10);
                }
            }
            (1, 8) => {
                p.powered = false;
                p.status = 0;
                p.change = 0;
            }
            (1, feature @ 16..=20) => p.change &= !(1 << (feature - 16)),
            _ => return Answer::Error(CODE_STALL),
        }
        Answer::Data(Vec::new())
    }

    fn device_descriptor(&self) -> Vec<u8> {
        let class = match self.kind {
            Kind::Hub(_) => 9,
            Kind::Hid(_) => 0,
        };
        let size = match self.speed {
            Speed::Low => 8,
            Speed::Full => 16,
            Speed::High => 64,
        };
        std::vec![
            18, 1, 0x00, 0x02, class, 0, 0, size, 0x34, 0x12, 0x78, 0x56, 0, 1, 0, 0, 0, 1
        ]
    }

    fn configuration(&self) -> Vec<u8> {
        let mut body = Vec::new();
        let interfaces = match &self.kind {
            Kind::Hub(_) => {
                body.extend_from_slice(&[9, 4, 0, 0, 1, 9, 0, 0, 0]);
                body.extend_from_slice(&[7, 5, 0x81, 3, 1, 0, 12]);
                1
            }
            Kind::Hid(protocols) => {
                for (n, &protocol) in protocols.iter().enumerate() {
                    let n = n as u8;
                    body.extend_from_slice(&[9, 4, n, 0, 1, 3, 1, protocol, 0]);
                    body.extend_from_slice(&[9, 0x21, 0x11, 0x01, 0, 1, 0x22, 63, 0]);
                    body.extend_from_slice(&[7, 5, 0x81 + n, 3, 8, 0, 1]);
                }
                protocols.len() as u8
            }
        };
        let total = (9 + body.len()) as u16;
        let mut all = std::vec![9, 2];
        all.extend_from_slice(&total.to_le_bytes());
        all.extend_from_slice(&[interfaces, 1, 0, 0xa0, 50]);
        all.extend_from_slice(&body);
        all
    }
}

/// The status bits of a connected device (USB 2.0, table 11-21).
fn connected(speed: Option<Speed>) -> u16 {
    1 | match speed {
        Some(Speed::Low) => 0x200,
        Some(Speed::High) => 0x400,
        _ => 0,
    }
}
