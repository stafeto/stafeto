// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! A model of the chip behind the port of `uart16550::model`, for the start of it
//! (`bringup`): it drives CTS once it sees RTS up, and answers a reset and a question for
//! its version as the kind of the model says.

use alloc::vec::Vec;
use uart16550::Bus;
use uart16550::model::Model;

/// How the chip behaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Answers,
    /// It never answers.
    Silent,
    /// It answers bytes that are no packet.
    Rubbish,
    /// It never drives CTS.
    NoCts,
    /// Its CTS is up before anything: a wrong pin or a chip with power.
    Powered,
    /// It answers with an error status.
    Refuses,
    /// It sends bytes before it is asked anything, and an event of its own before each answer.
    Chatty,
}

pub struct Chip {
    pub port: Model,
    kind: Kind,
    taken: usize,
    ready: bool,
}

const EVENT: u8 = 0x04;
const COMPLETE: u8 = 0x0e;

impl Chip {
    pub fn new(kind: Kind) -> Chip {
        let mut port = Model::new(crate::bringup::BAUD);
        port.peer_ready = kind == Kind::Powered;
        Chip {
            port,
            kind,
            taken: 0,
            ready: false,
        }
    }

    pub fn advance(&mut self, ns: u64) {
        self.port.advance(ns);
        self.react();
    }

    fn react(&mut self) {
        if !self.ready && self.port.rts() && self.kind != Kind::NoCts {
            self.ready = true;
            self.port.peer_ready = true;
            if self.kind == Kind::Chatty {
                self.port.peer_sends(&[0, 0, 0]);
            }
        }
        while let Some(&[1, low, high, len, ..]) = self.port.sent.get(self.taken..) {
            let end = self.taken + 4 + usize::from(len);
            if self.port.sent.len() < end {
                break;
            }
            self.taken = end;
            self.answer(u16::from_le_bytes([low, high]));
        }
    }

    fn answer(&mut self, opcode: u16) {
        let [low, high] = opcode.to_le_bytes();
        let status = if self.kind == Kind::Refuses { 0x0c } else { 0 };
        let mut params: Vec<u8> = [status].into();
        if opcode == crate::filter::READ_LOCAL_VERSION {
            // What the chip of the board answers before any firmware: HCI and LMP version 7,
            // revision 0, maker 15 (Broadcom), subversion 0x6119 (BCM4345C0).
            params.extend([7, 0, 0, 7, 0x0f, 0x00, 0x19, 0x61]);
        }
        let mut event: Vec<u8> = [EVENT, COMPLETE, 3 + params.len() as u8, 1, low, high].into();
        event.extend(params);
        match self.kind {
            Kind::Silent => {}
            Kind::Rubbish => self.port.peer_sends(&[0xff, 0x55, 0x00, 0xaa]),
            Kind::Chatty => {
                self.port.peer_sends(&[EVENT, 0xff, 1, 0]);
                self.port.peer_sends(&event);
            }
            _ => self.port.peer_sends(&event),
        }
    }
}

impl Bus for Chip {
    fn read(&mut self, reg: usize) -> u32 {
        self.react();
        self.port.read(reg)
    }

    fn write(&mut self, reg: usize, value: u32) {
        self.port.write(reg, value);
        self.react();
    }
}
