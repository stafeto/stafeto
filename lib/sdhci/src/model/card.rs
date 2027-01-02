// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The card of the model: its states, the commands it answers and what it keeps.

use super::*;

pub(super) const IDLE: u32 = 0;
pub(super) const READY: u32 = 1;
pub(super) const IDENT: u32 = 2;
pub(super) const STBY: u32 = 3;
pub(super) const TRAN: u32 = 4;
pub(super) const DATA: u32 = 5;
pub(super) const RCV: u32 = 6;
pub(super) const PRG: u32 = 7;

#[derive(Clone, Debug)]
pub(super) struct Card {
    pub(super) cid: [u32; 4],
    pub(super) sectors: u64,
    pub(super) blocks: BTreeMap<u32, [u8; SECTOR]>,
    pub(super) state: u32,
    pub(super) rca: u32,
    /// The lines of the card carry 1.8 V: CMD0 does not change it.
    pub(super) signal_18: bool,
    pub(super) wide: bool,
    pub(super) fast: bool,
    pub(super) app: bool,
    pub(super) errors: u32,
    pub(super) ready_at: Option<u64>,
    pub(super) busy_until: u64,
    /// What a card that holds writes has for good, and the writes since, in their order.
    pub(super) durable: BTreeMap<u32, [u8; SECTOR]>,
    pub(super) journal: Vec<(u32, [u8; SECTOR])>,
    /// The status was asked since the last write.
    pub(super) asked: bool,
    /// A command arrived garbled and was not carried out: the next status says so.
    pub(super) command_crc: bool,
}

impl Card {
    pub(super) fn new(sectors: u64, serial: u32, signal_18: bool) -> Card {
        Card {
            cid: [serial, 0x4D4F_444C, 0x0053_4D30, 0x0074_1234],
            sectors,
            blocks: BTreeMap::new(),
            state: IDLE,
            rca: 0,
            signal_18,
            wide: false,
            fast: false,
            app: false,
            errors: 0,
            ready_at: None,
            busy_until: 0,
            durable: BTreeMap::new(),
            journal: Vec::new(),
            asked: false,
            command_crc: false,
        }
    }

    pub(super) fn put(&mut self, block: u32, data: [u8; SECTOR], held: bool) {
        self.blocks.insert(block, data);
        if held {
            self.journal.push((block, data));
            self.asked = false;
        } else {
            self.durable.insert(block, data);
        }
    }

    /// The status of the card was asked while it is in no transfer and programs nothing.
    pub(super) fn asked(&mut self) {
        if self.asked {
            for (block, data) in self.journal.drain(..) {
                self.durable.insert(block, data);
            }
        }
        self.asked = true;
    }

    pub(super) fn reset(&mut self) {
        self.state = IDLE;
        self.rca = 0;
        self.wide = false;
        self.fast = false;
        self.app = false;
        self.errors = 0;
        self.ready_at = None;
        self.busy_until = 0;
    }

    pub(super) fn settle(&mut self, now: u64) {
        if self.state == PRG && now >= self.busy_until {
            self.state = TRAN;
        }
    }

    pub(super) fn status(&mut self) -> u32 {
        let ready = u32::from(self.state != PRG) << 8;
        let status = self.errors | (u32::from(self.command_crc) << 23) | (self.state << 9) | ready;
        self.errors = 0;
        self.command_crc = false;
        status
    }
}

impl State {
    /// The card takes a command: None when it does not answer.
    pub(super) fn execute(&mut self, index: u8, arg: u32) -> Option<Answer> {
        let now = self.now;
        let setup = self.setup;
        let app = core::mem::take(&mut self.card.app);
        let addressed = arg >> 16 == self.card.rca;
        let state = self.card.state;
        let mut payload = None;
        let mut busy = 1_000;
        let response: [u32; 4] = match (index, app) {
            (0, _) => {
                self.card.reset();
                self.transfer = None;
                [0; 4]
            }
            (8, false) if state == IDLE && setup.if_condition => [arg & 0xFFF, 0, 0, 0],
            (55, false) if addressed => {
                self.card.app = true;
                let status = self.card.status() | (1 << 5);
                [status, 0, 0, 0]
            }
            (41, true) if state == IDLE => {
                assert!(arg & (1 << 24) == 0, "ACMD41 asked for a switch of voltage");
                let ready_at = *self.card.ready_at.get_or_insert(now + 20_000_000);
                let mut ocr = 0x00FF_8000;
                if now >= ready_at && !self.faults.never_ready {
                    ocr |= 1 << 31;
                    ocr |= u32::from(setup.high_capacity && arg & (1 << 30) != 0) << 30;
                    self.card.state = READY;
                }
                [ocr, 0, 0, 0]
            }
            (2, false) if state == READY => {
                self.card.state = IDENT;
                self.card.cid
            }
            (3, false) if state == IDENT || state == STBY => {
                self.card.state = STBY;
                self.card.rca = 0x5D5D;
                [self.card.rca << 16, 0, 0, 0]
            }
            (9, false) if state == STBY && addressed => {
                let size = (self.card.sectors / 1024 - 1) as u32;
                let structure = u32::from(setup.high_capacity);
                [0, size << 8, 9 << 8, structure << 22]
            }
            (7, false) if addressed && (state == STBY || state == TRAN) => {
                let mut status = self.card.status();
                if setup.locked {
                    status |= 1 << 25;
                }
                self.card.state = TRAN;
                busy = 10_000;
                [status, 0, 0, 0]
            }
            (13, false) if addressed && state >= STBY => {
                let error = core::mem::take(&mut self.faults.late_error);
                if state == TRAN {
                    self.card.asked();
                }
                [self.card.status() | error, 0, 0, 0]
            }
            (12, false) if state == DATA => {
                self.card.state = TRAN;
                [self.card.status(), 0, 0, 0]
            }
            (12, false) if state == RCV => {
                let status = self.card.status();
                self.card.state = PRG;
                busy = 100_000;
                self.card.busy_until = now + busy;
                [status, 0, 0, 0]
            }
            (6, true) if state == TRAN => {
                self.card.wide = arg & 3 == 2;
                [self.card.status(), 0, 0, 0]
            }
            (51, true) if state == TRAN => {
                let mut scr = std::vec![0u8; 8];
                scr[0] = u8::from(setup.switch) * 2;
                scr[1] = if setup.wide { 0x05 } else { 0x01 };
                scr[3] = u8::from(setup.extension) << 2;
                payload = Some(Payload::Register(scr));
                [self.card.status(), 0, 0, 0]
            }
            (6, false) if state == TRAN => {
                let mut s = std::vec![0u8; 64];
                let can = setup.high_speed;
                s[13] = 0x01 | (u8::from(can) << 1);
                s[16] = if arg & 0xF == 1 && !can {
                    0x0F
                } else {
                    (arg & 0xF) as u8
                };
                s[17] = 1;
                if arg >> 31 != 0 && arg & 0xF == 1 && can {
                    self.card.fast = true;
                }
                payload = Some(Payload::Register(s));
                [self.card.status(), 0, 0, 0]
            }
            (48, false) if state == TRAN && setup.extension => {
                payload = Some(Payload::Register(self.extension(arg)));
                [self.card.status(), 0, 0, 0]
            }
            (17 | 18, false) if state == TRAN => {
                self.card.state = DATA;
                payload = Some(Payload::Read(arg));
                [TRAN << 9 | 1 << 8, 0, 0, 0]
            }
            (24 | 25, false) if state == TRAN => {
                self.card.state = RCV;
                payload = Some(Payload::Write(arg));
                [TRAN << 9 | 1 << 8, 0, 0, 0]
            }
            _ => {
                self.card.errors |= 1 << 22;
                return None;
            }
        };
        Some(Answer {
            response,
            payload,
            busy,
        })
    }

    /// The extension registers: the general information with one function, and the set of the
    /// performance function at page 0 of function 2.
    pub(super) fn extension(&self, arg: u32) -> Vec<u8> {
        let function = (arg >> 27) & 0xF;
        let address = (arg >> 9) & 0x1_FFFF;
        let mut out = std::vec![0u8; SECTOR];
        if function == 0 && address == 0 {
            out[2] = 0x40;
            out[4] = 1;
            out[16] = 2;
            out[16 + 0x2A] = 1;
            let set: u32 = 2 << 18;
            out[16 + 0x2C..16 + 0x30].copy_from_slice(&set.to_le_bytes());
        } else if function == 2 && address == 260 {
            out[0] = u8::from(self.setup.cache_on);
        } else {
            panic!("a read of an extension register nobody names: {function} {address}");
        }
        out
    }
}
