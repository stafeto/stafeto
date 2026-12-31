// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Pins lent to a second thread of their service, the one in the band of the real-time programs
//! (stafeto#1774, stafeto#1778).
//!
//! The two threads share no lock: the levels and the enables change through aliases that flip or
//! clear bits, and each thread names pins of its own alone. [`Place`] carries the pins from one to
//! the other: the owner of the [`crate::Bank`] fills it and calls [`Place::lend`], the thread of the
//! band takes them ([`Place::take`]), turns them off when their user is gone ([`Lent::end`]) and says
//! so ([`Place::done`]), and the owner has them back ([`Place::back`]).

use crate::{Block, Bus, CLEAR, FLIP, OE, OUT, SYNC_IN};
use core::sync::atomic::{
    AtomicU32,
    Ordering::{Acquire, Relaxed, Release},
};

const FREE: u32 = 0;
const LIVE: u32 = 1;
const DONE: u32 = 2;

/// The pins the thread of the band has: all of the session, those that drive, and their levels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lent {
    pub pins: u32,
    pub driven: u32,
    pub out: u32,
}

pub struct Place {
    state: AtomicU32,
    pins: AtomicU32,
    driven: AtomicU32,
    out: AtomicU32,
}

impl Default for Place {
    fn default() -> Place {
        Place::new()
    }
}

impl Place {
    pub const fn new() -> Place {
        Place {
            state: AtomicU32::new(FREE),
            pins: AtomicU32::new(0),
            driven: AtomicU32::new(0),
            out: AtomicU32::new(0),
        }
    }

    /// The owner of the bank lends `lent`, before the handle to them exists. False while others are
    /// lent.
    pub fn lend(&self, lent: Lent) -> bool {
        if self.state.load(Acquire) != FREE {
            return false;
        }
        self.pins.store(lent.pins, Relaxed);
        self.driven.store(lent.driven, Relaxed);
        self.out.store(lent.out, Relaxed);
        self.state.store(LIVE, Release);
        true
    }

    /// The owner takes a loan back whose handle was never made.
    pub fn undo(&self) {
        self.state.store(FREE, Release);
    }

    /// The thread of the band: the pins lent to it.
    pub fn take(&self) -> Option<Lent> {
        (self.state.load(Acquire) == LIVE).then(|| Lent {
            pins: self.pins.load(Relaxed),
            driven: self.driven.load(Relaxed),
            out: self.out.load(Relaxed),
        })
    }

    /// The thread of the band is through with them: their outputs are off.
    pub fn done(&self) {
        self.state.store(DONE, Release);
    }

    /// The owner: whether the pins are back, once for each loan.
    pub fn back(&self) -> bool {
        let back = self.state.load(Acquire) == DONE;
        if back {
            self.state.store(FREE, Release);
        }
        back
    }
}

impl Lent {
    /// The outputs of `pins` take `levels` in one write. False for a pin that is not lent, or that
    /// does not drive: nothing is written.
    pub fn write(&mut self, bus: &mut impl Bus, pins: u32, levels: u32) -> bool {
        if pins & !self.driven != 0 && !cfg!(feature = "break-gpio-band-foreign") {
            return false;
        }
        let flips = (self.out ^ levels) & pins;
        if flips != 0 {
            bus.write(Block::Rio, FLIP + OUT, flips);
            self.out ^= flips;
        }
        true
    }

    pub fn read(&self, bus: &mut impl Bus) -> u32 {
        bus.read(Block::Rio, SYNC_IN) & self.pins
    }

    /// The levels a moment after the last write (`Bank::read_after_write`).
    pub fn read_after_write(&self, bus: &mut impl Bus) -> u32 {
        self.read(bus);
        self.read(bus)
    }

    /// The user of the pins is gone: the outputs go off. False when one does not.
    pub fn end(self, bus: &mut impl Bus) -> bool {
        bus.write(Block::Rio, CLEAR + OE, self.driven);
        bus.read(Block::Rio, OE) & self.driven == 0
    }
}
