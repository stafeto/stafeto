// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A model of bank 0 with the values of a reset, for the tests and for the service on QEMU. A
//! write arrives at the next read of its block, as over PCIe at the latest; a message goes out when the line
//! rises; one reset clears both latches of a pin; the level of every pin is worked out after every
//! write.

use super::*;
use core::sync::atomic::{AtomicU32, Ordering::SeqCst};

/// The levels of the bank as the thread of the band reaches them while the model belongs to the main
/// thread of the service: words of their own, for a lock between the two levels would hang the CPU.
/// The band's writes take effect at once, and their edges are latched when the model next looks.
pub struct Shared {
    out: AtomicU32,
    oe: AtomicU32,
    seen: AtomicU32,
    /// The wire: what the first pin drives the second sees.
    wire: (usize, usize),
}

impl Shared {
    pub const fn new(wire: (usize, usize)) -> Shared {
        Shared {
            out: AtomicU32::new(0),
            oe: AtomicU32::new(0),
            seen: AtomicU32::new(0),
            wire,
        }
    }

    fn change(word: &AtomicU32, alias: u32, value: u32) {
        match alias {
            FLIP => word.fetch_xor(value, SeqCst),
            SET => word.fetch_or(value, SeqCst),
            CLEAR => word.fetch_and(!value, SeqCst),
            _ => word.swap(value, SeqCst),
        };
    }
}

impl Bus for &Shared {
    fn read(&mut self, block: Block, offset: u32) -> u32 {
        let (out, oe) = (self.out.load(SeqCst), self.oe.load(SeqCst));
        match (block, offset) {
            (Block::Rio, OUT) => out,
            (Block::Rio, OE) => oe,
            (Block::Rio, SYNC_IN) => {
                let (from, to) = self.wire;
                let through = oe >> from & 1;
                let seen = self.seen.load(SeqCst) & !oe & !(through << to);
                seen | out & oe | (through & out >> from & 1) << to
            }
            _ => 0,
        }
    }

    fn write(&mut self, block: Block, offset: u32, value: u32) {
        let (alias, at) = (offset & 0x3000, offset & 0xfff);
        match (block, at) {
            (Block::Rio, OUT) => Shared::change(&self.out, alias, value),
            (Block::Rio, OE) => Shared::change(&self.oe, alias, value),
            _ => {}
        }
    }
}

/// A list of at most `N`; more are left out.
#[derive(Clone, Copy, Debug)]
pub struct Few<T, const N: usize> {
    items: [Option<T>; N],
    len: usize,
}

impl<T: Copy, const N: usize> Few<T, N> {
    const fn new() -> Few<T, N> {
        Few {
            items: [None; N],
            len: 0,
        }
    }

    pub fn push(&mut self, item: T) {
        if let Some(place) = self.items.get_mut(self.len) {
            *place = Some(item);
            self.len += 1;
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = T> + '_ {
        self.items[..self.len].iter().flatten().copied()
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// A change of the world just before the access number `at`.
#[derive(Clone, Copy, Debug)]
pub struct Change {
    pub at: usize,
    pub pin: usize,
    pub level: Option<bool>,
}

pub struct Model {
    ctrl: [u32; PINS],
    pads: [u32; PINS],
    pub voltage: u32,
    out: u32,
    oe: u32,
    inte: u32,
    intf: u32,
    rise: u32,
    fall: u32,
    /// The levels of the pins, and those the inputs see (0 for a pad with its input off).
    levels: u32,
    seen: u32,
    /// What drives a pin from outside.
    outside: [Option<bool>; PINS],
    /// Pairs of pins with a wire between them.
    pub wires: Few<(usize, usize), 4>,
    /// The words the thread of the band reaches.
    pub shared: Option<&'static Shared>,
    line: bool,
    pub messages: u32,
    /// The next message is lost.
    pub lose_message: bool,
    /// The reset of the latches is done only after the next read of the pin's status.
    pub slow_reset: bool,
    resetting: u32,
    waiting: Few<(Block, u32, u32), 64>,
    pub accesses: usize,
    pub changes: Few<Change, 4>,
    /// Every level a pin drove, in order: (pin, level).
    pub drives: Few<(usize, bool), 64>,
    /// Writes to a register [`allowed`] does not name.
    pub forbidden: Few<(Block, u32), 8>,
}

impl Default for Model {
    fn default() -> Model {
        Model::new()
    }
}

impl Model {
    pub const fn new() -> Model {
        Model {
            ctrl: [0x1f | 4 << 5; PINS],
            pads: [PAD_OUTPUT_OFF | PAD_4_MA | PAD_SCHMITT | PAD_DOWN; PINS],
            voltage: 0,
            out: 0,
            oe: 0,
            inte: 0,
            intf: 0,
            rise: 0,
            fall: 0,
            levels: 0,
            seen: 0,
            outside: [None; PINS],
            wires: Few::new(),
            shared: None,
            line: false,
            messages: 0,
            lose_message: false,
            slow_reset: false,
            resetting: 0,
            waiting: Few::new(),
            accesses: 0,
            changes: Few::new(),
            drives: Few::new(),
            forbidden: Few::new(),
        }
    }

    /// What an earlier owner left: the pin drives `level` once its function is chosen.
    pub fn left_driving(&mut self, pin: usize, level: bool) {
        self.oe |= 1 << pin;
        self.out = self.out & !(1 << pin) | u32::from(level) << pin;
        self.pads[pin] &= !PAD_OUTPUT_OFF;
    }

    /// Something outside drives the pin, or lets it go.
    pub fn outside(&mut self, pin: usize, level: Option<bool>) {
        self.outside[pin] = level;
        self.settle();
    }

    /// The pins something outside holds high.
    pub fn outside_mask(&self) -> u32 {
        (0..PINS).fold(0, |all, n| {
            all | u32::from(self.outside[n] == Some(true)) << n
        })
    }

    pub fn level(&mut self, pin: usize) -> bool {
        self.arrive();
        self.levels >> pin & 1 != 0
    }

    /// The level the bank drives on the pin.
    fn driven(&self, pin: usize) -> Option<bool> {
        let on = self.oe >> pin & 1 != 0
            && self.pads[pin] & PAD_OUTPUT_OFF == 0
            && self.ctrl[pin] & 0x1f == FUNCTION_RIO;
        on.then_some(self.out >> pin & 1 != 0)
    }

    pub fn drives_now(&mut self, pin: usize) -> Option<bool> {
        self.arrive();
        self.driven(pin)
    }

    fn settle(&mut self) {
        if let Some(shared) = self.shared {
            self.out = shared.out.load(SeqCst);
            self.oe = shared.oe.load(SeqCst);
        }
        for pin in 0..PINS {
            let across = self.wires.iter().find_map(|(a, b)| {
                let other = if a == pin {
                    b
                } else if b == pin {
                    a
                } else {
                    return None;
                };
                self.driven(other).or(self.outside[other])
            });
            let own = self.driven(pin);
            if let Some(level) = own
                && self.drives.iter().last() != Some((pin, level))
            {
                self.drives.push((pin, level));
            }
            let level = own
                .or(self.outside[pin])
                .or(across)
                .unwrap_or(self.pads[pin] & PAD_UP != 0);
            let bit = 1 << pin;
            self.levels = self.levels & !bit | u32::from(level) << pin;
            let seen = level && self.pads[pin] & PAD_INPUT != 0;
            if seen != (self.seen & bit != 0) {
                if seen {
                    self.rise |= bit;
                } else {
                    self.fall |= bit;
                }
                self.seen ^= bit;
            }
        }
        if let Some(shared) = self.shared {
            shared.seen.store(self.seen, SeqCst);
        }
        let line = self.raw() & self.inte | self.intf != 0;
        if line && !self.line {
            if self.lose_message {
                self.lose_message = false;
            } else {
                self.messages += 1;
            }
        }
        self.line = line;
    }

    /// `INTR`: the latches behind the masks of each pin.
    fn raw(&self) -> u32 {
        let masked =
            |mask: u32| (0..PINS).fold(0, |all, n| all | u32::from(self.ctrl[n] & mask != 0) << n);
        self.rise & masked(MASK_RISE) | self.fall & masked(MASK_FALL)
    }

    /// Everything written has arrived, as it does by itself after a moment.
    pub fn arrive(&mut self) {
        for block in [Block::Io, Block::Rio, Block::Pads] {
            self.arrive_in(block);
        }
        if self.shared.is_some() {
            self.settle();
        }
    }

    fn arrive_in(&mut self, only: Block) {
        let waiting = self.waiting;
        self.waiting.clear();
        for (block, offset, value) in waiting.iter() {
            if block != only {
                self.waiting.push((block, offset, value));
                continue;
            }
            let (alias, at) = (offset & 0x3000, offset & 0xfff);
            let apply = |old: u32| match alias {
                0 => value,
                FLIP => old ^ value,
                SET => old | value,
                _ => old & !value,
            };
            match (block, at) {
                (Block::Io, PCIE_INTE) => self.inte = apply(self.inte),
                (Block::Io, PCIE_INTF) => self.intf = apply(self.intf),
                (Block::Io, _) if at < 8 * PINS as u32 => {
                    let pin = (at / 8) as usize;
                    let word = apply(self.ctrl[pin]);
                    self.ctrl[pin] = word & !IRQ_RESET;
                    if word & IRQ_RESET != 0 && self.slow_reset {
                        self.resetting |= 1 << pin;
                    } else if word & IRQ_RESET != 0 {
                        self.rise &= !(1 << pin);
                        self.fall &= !(1 << pin);
                    }
                }
                (Block::Rio, OUT) => match self.shared {
                    Some(shared) => Shared::change(&shared.out, alias, value),
                    None => self.out = apply(self.out),
                },
                (Block::Rio, OE) => match self.shared {
                    Some(shared) => Shared::change(&shared.oe, alias, value),
                    None => self.oe = apply(self.oe),
                },
                (Block::Pads, VOLTAGE_SELECT) => self.voltage = apply(self.voltage),
                (Block::Pads, _) if at <= pad(PINS - 1) => {
                    let pin = at as usize / 4 - 1;
                    self.pads[pin] = apply(self.pads[pin]) & 0xff;
                }
                _ => {}
            }
            self.settle();
        }
    }

    fn access(&mut self) {
        let now = self.accesses;
        self.accesses += 1;
        let changes = self.changes;
        for change in changes.iter().filter(|c| c.at == now) {
            // What was written before it has arrived.
            self.arrive();
            self.outside(change.pin, change.level);
        }
    }
}

impl Bus for Model {
    fn read(&mut self, block: Block, offset: u32) -> u32 {
        self.access();
        self.arrive_in(block);
        if self.shared.is_some() {
            self.settle();
        }
        match (block, offset) {
            (Block::Io, INTR) => self.raw(),
            (Block::Io, PCIE_INTE) => self.inte,
            (Block::Io, PCIE_INTF) => self.intf,
            (Block::Io, at) if at < 8 * PINS as u32 => {
                let pin = (at / 8) as usize;
                if at % 8 != 0 {
                    return self.ctrl[pin];
                }
                let bit = |mask: u32, to: u32| if mask >> pin & 1 != 0 { to } else { 0 };
                let (rise, fall) = (self.rise, self.fall);
                let reset = self.resetting & 1 << pin;
                self.resetting &= !reset;
                self.rise &= !reset;
                self.fall &= !reset;
                self.settle();
                bit(self.seen, STATUS_LEVEL) | bit(rise, STATUS_RISE) | bit(fall, STATUS_FALL)
            }
            (Block::Rio, OUT) => self.out,
            (Block::Rio, OE) => self.oe,
            (Block::Rio, SYNC_IN) => self.seen,
            (Block::Pads, VOLTAGE_SELECT) => self.voltage,
            (Block::Pads, at) if at <= pad(PINS - 1) => self.pads[at as usize / 4 - 1],
            _ => 0,
        }
    }

    fn write(&mut self, block: Block, offset: u32, value: u32) {
        self.access();
        if !allowed(block, offset) {
            self.forbidden.push((block, offset));
        }
        assert!(self.waiting.len() < 64, "writes with no read");
        self.waiting.push((block, offset, value));
    }
}
