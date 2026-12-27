// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The rings in the DMA object: the ones the host fills (commands and
//! transfers) and the one the controller fills (events).

use crate::regs::{TRB_CYCLE, TRB_TOGGLE, TYPE_LINK};
use crate::{Barrier, Hw};

/// The bytes of a TRB.
pub const TRB: u32 = 16;

/// A ring of `len` TRBs at byte `base` of the object, the last one the link
/// back to the first.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ring {
    base: u32,
    len: u32,
    next: u32,
    cycle: bool,
}

impl Ring {
    /// An empty ring: zeros, the producer's cycle 1.
    pub fn new<H: Hw>(hw: &mut H, base: u32, len: u32) -> Ring {
        for word in 0..len * 4 {
            hw.mem_write(base + word * 4, 0);
        }
        Ring {
            base,
            len,
            next: 0,
            cycle: true,
        }
    }

    /// The first TRB and the cycle the controller starts to read with.
    pub fn start(&self) -> (u32, bool) {
        (self.base, true)
    }

    /// Where the next TRB goes, and the cycle it will have.
    pub fn position(&self) -> (u32, bool) {
        (self.base + self.next * TRB, self.cycle)
    }

    /// Hands one TRB to the controller: its first three words, a barrier, the
    /// word with the cycle bit. Returns the byte of the TRB in the object.
    pub fn push<H: Hw>(&mut self, hw: &mut H, words: [u32; 4]) -> u32 {
        let at = self.base + self.next * TRB;
        publish(hw, at, words, self.cycle);
        self.next += 1;
        if self.next == self.len - 1 {
            let link = [
                hw.address(self.base) as u32,
                (hw.address(self.base) >> 32) as u32,
                0,
                (TYPE_LINK << 10) | TRB_TOGGLE,
            ];
            publish(hw, self.base + self.next * TRB, link, self.cycle);
            self.next = 0;
            self.cycle = !self.cycle;
        }
        at
    }
}

fn publish<H: Hw>(hw: &mut H, at: u32, words: [u32; 4], cycle: bool) {
    let last = (words[3] & !TRB_CYCLE) | u32::from(cycle);
    if cfg!(feature = "break-cycle-first") {
        hw.mem_write(at + 12, last);
    }
    hw.mem_write(at, words[0]);
    hw.mem_write(at + 4, words[1]);
    hw.mem_write(at + 8, words[2]);
    if !cfg!(feature = "break-trbs-unpublished") {
        hw.barrier(Barrier::Publish);
    }
    hw.mem_write(at + 12, last);
}

/// The consumer of the event ring of one segment.
#[derive(Clone, Copy, Debug, Default)]
pub struct Events {
    base: u32,
    len: u32,
    next: u32,
    cycle: bool,
}

impl Events {
    pub fn new<H: Hw>(hw: &mut H, base: u32, len: u32) -> Events {
        for word in 0..len * 4 {
            hw.mem_write(base + word * 4, 0);
        }
        Events {
            base,
            len,
            next: 0,
            cycle: true,
        }
    }

    /// Whether the controller has handed over the next event.
    pub fn waiting<H: Hw>(&self, hw: &H) -> bool {
        (hw.mem_read(self.base + self.next * TRB + 12) & TRB_CYCLE != 0) == self.cycle
    }

    /// The next event: the word with the cycle bit, a barrier, the others.
    pub fn take<H: Hw>(&mut self, hw: &mut H) -> Option<[u32; 4]> {
        let at = self.base + self.next * TRB;
        let last = hw.mem_read(at + 12);
        if (last & TRB_CYCLE != 0) != self.cycle {
            return None;
        }
        hw.barrier(Barrier::Consume);
        let words = [
            hw.mem_read(at),
            hw.mem_read(at + 4),
            hw.mem_read(at + 8),
            last,
        ];
        self.next += 1;
        if self.next == self.len {
            self.next = 0;
            self.cycle = !self.cycle;
        }
        Some(words)
    }

    /// The byte of the next event: the dequeue pointer.
    pub fn dequeue(&self) -> u32 {
        self.base + self.next * TRB
    }
}
