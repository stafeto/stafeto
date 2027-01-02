// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A model of the port and of the wire to the other end, in time of its own: FIFOs of 32
//! bytes, a speed from the divisor, RTS and CTS, the receive timeout, and a count of the
//! bytes that found the FIFO full. Where the real port drops RTS is not known, so the level
//! and the bytes the other end still sends after that are settings of the model.

use crate::regs::*;
use crate::{Bus, CLOCK_HZ, FIFO};
use alloc::collections::VecDeque;
use alloc::vec::Vec;

const TRIGGER: usize = 16;

pub struct Model {
    now: u64,
    ier: u32,
    lcr: u32,
    mcr: u32,
    divisor: u16,
    rx: VecDeque<u8>,
    tx: VecDeque<u8>,
    /// The bytes the other end has yet to send.
    wire: VecDeque<u8>,
    rx_due: u64,
    tx_due: u64,
    rx_moved: u64,
    status: u32,
    /// What reached the other end.
    pub sent: Vec<u8>,
    /// The bytes that found the receive FIFO full.
    pub lost: u32,
    /// The speed of the other end.
    pub peer_speed: u32,
    /// The level of the receive FIFO at which automatic flow control drops RTS.
    pub rts_off_level: usize,
    /// The bytes the other end still sends after it sees RTS down.
    pub peer_lag: usize,
    lag_left: usize,
    /// CTS: whether the other end takes bytes.
    pub peer_ready: bool,
    empty_timeout: bool,
    /// A divisor was written while RTS was up.
    pub divided_with_rts: bool,
    /// The interrupt identity reads this and nothing ends it: a cause that never clears, or
    /// one the port does not have.
    pub stuck_cause: Option<u32>,
    /// Bits of MCR that read back clear.
    pub stuck_mcr: u32,
}

impl Model {
    pub fn new(peer_speed: u32) -> Model {
        Model {
            now: 0,
            ier: 0,
            lcr: 0,
            mcr: 0,
            divisor: 1,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            wire: VecDeque::new(),
            rx_due: 0,
            tx_due: 0,
            rx_moved: 0,
            status: 0,
            sent: Vec::new(),
            lost: 0,
            peer_speed,
            rts_off_level: TRIGGER,
            peer_lag: 1,
            lag_left: 1,
            peer_ready: true,
            empty_timeout: false,
            divided_with_rts: false,
            stuck_cause: None,
            stuck_mcr: 0,
        }
    }

    pub fn now(&self) -> u64 {
        self.now
    }

    pub fn speed(&self) -> u32 {
        CLOCK_HZ / (16 * u32::from(self.divisor.max(1)))
    }

    /// The RTS line as the other end sees it.
    pub fn rts(&self) -> bool {
        self.mcr & MCR_RTS != 0 && (self.mcr & MCR_AFE == 0 || self.rx.len() < self.rts_off_level)
    }

    /// The other end sends `bytes` as soon as RTS lets it.
    pub fn peer_sends(&mut self, bytes: &[u8]) {
        if self.wire.is_empty() {
            self.rx_due = self.now + self.peer_char();
        }
        self.wire.extend(bytes);
    }

    /// Whether the other end has sent all it was given.
    pub fn peer_done(&self) -> bool {
        self.wire.is_empty()
    }

    /// The receive timeout with nothing received.
    pub fn raise_empty_timeout(&mut self) {
        self.empty_timeout = true;
    }

    /// Whether the interrupt line is up.
    pub fn irq(&self) -> bool {
        self.stuck_cause.is_some() || self.cause() != IIR_NONE
    }

    fn char_ns(&self) -> u64 {
        10_000_000_000 / u64::from(self.speed())
    }

    fn peer_char(&self) -> u64 {
        10_000_000_000 / u64::from(self.peer_speed)
    }

    fn matched(&self) -> bool {
        u64::from(self.speed().abs_diff(self.peer_speed)) * 100 <= u64::from(self.peer_speed) * 3
    }

    fn cause(&self) -> u32 {
        let receive = self.ier & IER_RECEIVE != 0;
        if self.ier & IER_LINE != 0 && self.status != 0 {
            IIR_LINE
        } else if receive && self.rx.len() >= TRIGGER {
            IIR_RECEIVE
        } else if receive
            && (self.empty_timeout
                || (!self.rx.is_empty() && self.now - self.rx_moved >= 4 * self.char_ns()))
        {
            IIR_TIMEOUT
        } else if self.ier & IER_TRANSMIT != 0 && self.tx.is_empty() {
            IIR_TRANSMIT
        } else {
            IIR_NONE
        }
    }

    fn may_transmit(&self) -> bool {
        !self.tx.is_empty() && (self.mcr & MCR_AFE == 0 || self.peer_ready)
    }

    pub fn advance(&mut self, ns: u64) {
        let end = self.now + ns;
        loop {
            if self.rts() {
                self.lag_left = self.peer_lag;
            }
            let receives = !self.wire.is_empty() && (self.rts() || self.lag_left > 0);
            if !receives {
                // A stopped sender starts a fresh character when it is let go again.
                self.rx_due = self.rx_due.max(self.now + self.peer_char());
            }
            if !self.may_transmit() {
                self.tx_due = self.tx_due.max(self.now + self.char_ns());
            }
            let rx = if receives { self.rx_due } else { u64::MAX };
            let tx = if self.may_transmit() {
                self.tx_due
            } else {
                u64::MAX
            };
            let next = rx.min(tx);
            if next > end {
                break;
            }
            self.now = self.now.max(next);
            if rx <= tx {
                self.arrive();
            } else if let Some(byte) = self.tx.pop_front() {
                self.sent
                    .push(if self.matched() { byte } else { byte ^ 0xa5 });
                self.tx_due = self.now + self.char_ns();
            }
        }
        self.now = end;
    }

    fn arrive(&mut self) {
        if !self.rts() {
            self.lag_left -= 1;
        }
        let Some(mut byte) = self.wire.pop_front() else {
            return;
        };
        self.rx_due = self.now + self.peer_char();
        if !self.matched() {
            byte ^= 0xa5;
            self.status |= LSR_FRAMING;
        }
        if self.rx.len() == FIFO {
            self.lost += 1;
            self.status |= LSR_OVERRUN;
        } else {
            self.rx.push_back(byte);
            self.rx_moved = self.now;
        }
    }
}

impl Bus for Model {
    fn read(&mut self, reg: usize) -> u32 {
        let latch = self.lcr & LCR_DLAB != 0;
        match reg {
            DATA if latch => u32::from(self.divisor & 0xff),
            IER if latch => u32::from(self.divisor >> 8),
            IER => self.ier,
            LCR => self.lcr,
            DATA => {
                self.empty_timeout = false;
                self.rx_moved = self.now;
                self.rx.pop_front().map_or(0, u32::from)
            }
            IIR_FCR => 0xc0 | self.stuck_cause.unwrap_or_else(|| self.cause()),
            MCR => self.mcr & !self.stuck_mcr,
            LSR => {
                let mut lsr = core::mem::take(&mut self.status);
                if !self.rx.is_empty() {
                    lsr |= LSR_DATA;
                }
                if self.tx.is_empty() {
                    lsr |= LSR_ROOM;
                    if self.now >= self.tx_due {
                        lsr |= LSR_IDLE;
                    }
                }
                lsr
            }
            MSR if self.peer_ready => MSR_CTS,
            _ => 0,
        }
    }

    fn write(&mut self, reg: usize, value: u32) {
        let latch = self.lcr & LCR_DLAB != 0;
        match reg {
            DATA if latch => {
                self.divided_with_rts |= self.rts();
                self.divisor = self.divisor & 0xff00 | value as u16 & 0xff;
            }
            DATA => {
                if self.tx.is_empty() {
                    self.tx_due = self.now + self.char_ns();
                }
                if self.tx.len() < FIFO {
                    self.tx.push_back(value as u8);
                }
            }
            IER if latch => self.divisor = self.divisor & 0xff | (value as u16) << 8,
            IER => self.ier = value,
            IIR_FCR => {
                if value & 2 != 0 {
                    self.rx.clear();
                }
                if value & 4 != 0 {
                    self.tx.clear();
                }
            }
            LCR => self.lcr = value,
            MCR => self.mcr = value,
            _ => {}
        }
    }
}
