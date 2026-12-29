// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Bank 0 of the pins of the RP1, the 28 pins of the header of a Raspberry Pi 5 (stafeto#1774).
//! Source: "RP1 Peripherals", Raspberry Pi Ltd, sections 2.4, 3.1, 3.3 and 6.2.
//!
//! [`Bank`] knows which pins it was given and touches no other. A pin at rest has its output off
//! and the pull of its configuration: that is the state before the first client, after the last
//! one, and after a stop of the service.
//!
//! The line of the bank stays up while one edge is latched, and the RP1 sends a message when the
//! line rises. [`Bank::take`] lets the line fall by `PCIE_INTE`, reads and clears the latches, and
//! [`Bank::arm`] raises the enables again [`PAUSE_NS`] later: an edge that came between them is
//! still latched and lifts the line then. The reset of the latches of a pin takes an edge that
//! came after they were read with it; the level read after the reset brings such an edge back. The
//! last level is always told, a change of the level always reported, and a pulse shorter than one
//! pass may go unseen.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod band;
#[cfg(any(test, feature = "model"))]
pub mod model;
#[cfg(test)]
mod tests;

/// The pins of the bank.
pub const PINS: usize = 28;
/// All of them, one bit a pin.
pub const ALL: u32 = (1 << PINS) - 1;

/// A block of the bank: 16 KiB of BAR1 with the aliases that set, clear and flip bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Block {
    /// The functions and the interrupts (`IO_BANK0`).
    Io,
    /// The levels (`SYS_RIO0`).
    Rio,
    /// The pads (`PADS_BANK0`).
    Pads,
}

impl Block {
    /// The place of the block in BAR1 of the RP1.
    pub const fn offset(self) -> u32 {
        match self {
            Block::Io => 0xd_0000,
            Block::Rio => 0xe_0000,
            Block::Pads => 0xf_0000,
        }
    }
}

/// The length of a block with its aliases.
pub const BLOCK_LEN: u32 = 0x4000;

const FLIP: u32 = 0x1000;
const SET: u32 = 0x2000;
const CLEAR: u32 = 0x3000;

const INTR: u32 = 0x100;
const PCIE_INTE: u32 = 0x11c;
const PCIE_INTF: u32 = 0x120;
const OUT: u32 = 0;
const OE: u32 = 4;
const SYNC_IN: u32 = 0xc;
/// The voltage of the bank: a wrong value may damage the chip, so nothing here writes it.
const VOLTAGE_SELECT: u32 = 0;

const FUNCTION_RIO: u32 = 5;
/// The filter's time constant as a reset leaves it: the edges used here are the unfiltered ones.
const FILTER: u32 = 4 << 5;
const MASK_FALL: u32 = 1 << 20;
const MASK_RISE: u32 = 1 << 21;
const IRQ_RESET: u32 = 1 << 28;
const STATUS_LEVEL: u32 = 1 << 17;
const STATUS_FALL: u32 = 1 << 20;
const STATUS_RISE: u32 = 1 << 21;

const PAD_SCHMITT: u32 = 1 << 1;
const PAD_DOWN: u32 = 1 << 2;
const PAD_UP: u32 = 1 << 3;
const PAD_4_MA: u32 = 1 << 4;
const PAD_INPUT: u32 = 1 << 6;
const PAD_OUTPUT_OFF: u32 = 1 << 7;

const fn status(pin: usize) -> u32 {
    8 * pin as u32
}

const fn ctrl(pin: usize) -> u32 {
    8 * pin as u32 + 4
}

const fn pad(pin: usize) -> u32 {
    4 * pin as u32 + 4
}

/// The least time between two takes of the edges of the bank.
pub const PAUSE_NS: u64 = 1_000_000;
/// A pin with edges in this many takes in a row is enabled again after `NOISY_NS`.
pub const NOISY_TAKES: u8 = 8;
pub const NOISY_NS: u64 = 10_000_000;

/// The registers of the bank. A read orders the writes before it to the same block.
pub trait Bus {
    fn read(&mut self, block: Block, offset: u32) -> u32;
    fn write(&mut self, block: Block, offset: u32, value: u32);
}

/// The registers a [`Bank`] may write.
pub fn allowed(block: Block, offset: u32) -> bool {
    let (alias, register) = (offset & !0xfff, offset & 0xfff);
    match block {
        Block::Io => {
            alias == 0
                && (register == PCIE_INTE
                    || register == PCIE_INTF
                    || (register < 8 * PINS as u32 && register % 8 == 4))
        }
        Block::Rio => [FLIP, SET, CLEAR].contains(&alias) && [OUT, OE].contains(&register),
        Block::Pads => {
            alias == 0
                && register != VOLTAGE_SELECT
                && register.is_multiple_of(4)
                && register <= pad(PINS - 1)
        }
    }
}

/// The resistor inside the pad.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Pull {
    #[default]
    None,
    Down,
    Up,
}

impl Pull {
    const fn bits(self) -> u32 {
        match self {
            Pull::None => 0,
            Pull::Down => PAD_DOWN,
            Pull::Up => PAD_UP,
        }
    }
}

/// What the configuration gives of the bank.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// The pins a client may read, and those it may drive.
    pub inputs: u32,
    pub outputs: u32,
    /// The pull of a pin at rest.
    pub pulls: [Pull; PINS],
}

impl Config {
    pub const fn pins(&self) -> u32 {
        self.inputs | self.outputs
    }
}

/// Why the bank is not used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The bank is set to 1.8 V: the header of the board has 3.3 V.
    Voltage(u32),
    /// The aliases of the levels do not work as described.
    Aliases,
    /// The pad of a pin does not read back.
    Pad(u8, u32),
}

/// The edges of one take.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Edges {
    pub rises: u32,
    pub falls: u32,
    /// The levels of the watched pins.
    pub levels: u32,
}

/// The bank as its one owner sees it.
#[derive(Clone, Debug)]
pub struct Bank {
    config: Config,
    /// The levels the outputs were given, and the pins that drive.
    out: u32,
    driven: u32,
    /// The pins whose edges are wanted, and the levels last told of them.
    rises: u32,
    falls: u32,
    told: u32,
    /// What stands in `PCIE_INTE`.
    enabled: u32,
    /// The time from which the enables may be raised, and that of the noisy pins.
    pause_until: u64,
    noisy_until: u64,
    noisy: u32,
    takes: [u8; PINS],
}

fn pins(mask: u32) -> impl Iterator<Item = usize> {
    (0..PINS).filter(move |&n| mask >> n & 1 != 0)
}

/// What stands in the bank before a [`Bank`] starts: the voltage, the enables and the levels.
pub fn found(bus: &mut impl Bus) -> [u32; 3] {
    [
        bus.read(Block::Pads, VOLTAGE_SELECT),
        bus.read(Block::Rio, OE),
        bus.read(Block::Rio, OUT),
    ]
}

/// The pad and the function of `pin` then.
pub fn found_pin(bus: &mut impl Bus, pin: usize) -> [u32; 2] {
    [
        bus.read(Block::Pads, pad(pin)),
        bus.read(Block::Io, ctrl(pin)),
    ]
}

/// A write that changes nothing (no bit of the alias that sets), and a read of the same block: what
/// the measuring build times.
pub fn idle_write(bus: &mut impl Bus) {
    bus.write(Block::Rio, SET + OUT, 0);
}

pub fn idle_read(bus: &mut impl Bus) -> u32 {
    bus.read(Block::Rio, SYNC_IN)
}

impl Bank {
    /// Brings the configured pins to rest. Nothing drives while a pin changes its function.
    pub fn start(bus: &mut impl Bus, config: Config) -> Result<Bank, Refused> {
        let voltage = bus.read(Block::Pads, VOLTAGE_SELECT);
        if voltage != 0 {
            return Err(Refused::Voltage(voltage));
        }
        let bank = Bank {
            config,
            out: 0,
            driven: 0,
            rises: 0,
            falls: 0,
            told: 0,
            enabled: 0,
            pause_until: 0,
            noisy_until: 0,
            noisy: 0,
            takes: [0; PINS],
        };
        let all = config.pins();
        bus.write(Block::Io, PCIE_INTE, 0);
        bus.write(Block::Io, PCIE_INTF, 0);
        if cfg!(feature = "break-gpio-function-first") {
            for pin in pins(all) {
                bus.write(Block::Io, ctrl(pin), FUNCTION_RIO);
            }
            bus.read(Block::Io, PCIE_INTE);
        }
        // The pads shut the outputs whatever the alias of OE does, which is tried here first.
        for pin in pins(all) {
            bank.rest_pad(bus, pin)?;
        }
        bus.write(Block::Rio, CLEAR + OE, all);
        if bus.read(Block::Rio, OE) & all != 0 {
            return Err(Refused::Aliases);
        }
        for pin in pins(all) {
            bus.write(Block::Io, ctrl(pin), FUNCTION_RIO | FILTER | IRQ_RESET);
        }
        // The functions are chosen before anything drives: the enables are in another block.
        bus.read(Block::Io, PCIE_INTE);
        // The outputs are off twice, by OE and by the pads: the levels behind them may move.
        for (alias, want) in [(CLEAR, 0), (SET, all), (FLIP, 0)] {
            bus.write(Block::Rio, alias + OUT, all);
            if bus.read(Block::Rio, OUT) & all != want {
                return Err(Refused::Aliases);
            }
        }
        Ok(bank)
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The pad of a pin at rest: the input on, the output off, the pull of the configuration.
    fn rest_pad(&self, bus: &mut impl Bus, pin: usize) -> Result<(), Refused> {
        self.pad(bus, pin, self.config.pulls[pin], false)
    }

    fn pad(&self, bus: &mut impl Bus, pin: usize, pull: Pull, drives: bool) -> Result<(), Refused> {
        let mut value = PAD_INPUT | PAD_4_MA | PAD_SCHMITT | pull.bits();
        if !drives {
            value |= PAD_OUTPUT_OFF;
        }
        if cfg!(feature = "break-gpio-pad-kept") {
            return Ok(());
        }
        bus.write(Block::Pads, pad(pin), value);
        let read = bus.read(Block::Pads, pad(pin));
        if read & 0xff == value {
            Ok(())
        } else {
            Err(Refused::Pad(pin as u8, read))
        }
    }

    /// Makes the pins of `mask` outputs at `levels`: the level first, the enable last. With no
    /// `pull` each has that of the configuration.
    pub fn drive(
        &mut self,
        bus: &mut impl Bus,
        mask: u32,
        levels: u32,
        pull: Option<Pull>,
    ) -> Result<(), Refused> {
        let mask = mask & self.config.outputs;
        if cfg!(feature = "break-gpio-enable-first") {
            for pin in pins(mask) {
                self.pad(bus, pin, pull.unwrap_or(self.config.pulls[pin]), true)?;
            }
            bus.write(Block::Rio, SET + OE, mask);
            bus.read(Block::Rio, OE);
        }
        self.write(bus, mask, levels);
        for pin in pins(mask) {
            self.pad(bus, pin, pull.unwrap_or(self.config.pulls[pin]), true)?;
        }
        bus.write(Block::Rio, SET + OE, mask);
        self.driven |= mask;
        Ok(())
    }

    /// Makes the pins of `mask` inputs: the drive goes first.
    pub fn listen(
        &mut self,
        bus: &mut impl Bus,
        mask: u32,
        pull: Option<Pull>,
    ) -> Result<(), Refused> {
        let mask = mask & self.config.inputs;
        self.stop_driving(bus, mask);
        for pin in pins(mask) {
            self.pad(bus, pin, pull.unwrap_or(self.config.pulls[pin]), false)?;
        }
        Ok(())
    }

    fn stop_driving(&mut self, bus: &mut impl Bus, mask: u32) {
        bus.write(Block::Rio, CLEAR + OE, mask);
        bus.read(Block::Rio, OE);
        self.driven &= !mask;
    }

    /// The outputs of `mask` take `levels`, all in one write.
    pub fn write(&mut self, bus: &mut impl Bus, mask: u32, levels: u32) {
        let flips = (self.out ^ levels) & mask & self.config.outputs;
        if flips != 0 {
            bus.write(Block::Rio, FLIP + OUT, flips);
            self.out ^= flips;
        }
    }

    /// The levels of the configured pins, after every write before.
    pub fn read(&self, bus: &mut impl Bus) -> u32 {
        bus.read(Block::Rio, SYNC_IN) & self.config.pins()
    }

    /// The levels a moment after the last write: the first read lets it pass the synchroniser of the
    /// inputs.
    pub fn read_after_write(&self, bus: &mut impl Bus) -> u32 {
        self.read(bus);
        self.read(bus)
    }

    /// What the thread of the band gets of the pins of `mask`. Until they are back
    /// ([`Bank::returned`]) nothing here writes their levels or their enables.
    pub fn lent(&self, mask: u32) -> band::Lent {
        let pins = mask & self.config.pins();
        band::Lent {
            pins,
            driven: self.driven & pins,
            out: self.out & pins,
        }
    }

    /// The pins of `mask` are back from the thread of the band, their outputs off. The levels it left
    /// behind them go: the next output starts from the level it is given. Edges stay wanted.
    pub fn returned(&mut self, bus: &mut impl Bus, mask: u32) -> Result<(), Refused> {
        let mask = mask & self.config.pins();
        self.stop_driving(bus, mask);
        if !cfg!(feature = "break-gpio-band-stale-out") {
            bus.write(Block::Rio, CLEAR + OUT, mask);
            self.out &= !mask;
        }
        pins(mask).try_for_each(|pin| self.rest_pad(bus, pin))
    }

    /// The pins that drive now.
    pub fn driven(&self) -> u32 {
        self.driven
    }

    /// Wants the edges of the pins of `mask`: those in `rises` and in `falls`, and no other. Old
    /// latches go first. Gives the levels the edges count from. The enables wait for [`Bank::arm`].
    pub fn watch(&mut self, bus: &mut impl Bus, mask: u32, rises: u32, falls: u32) -> u32 {
        let mask = mask & self.config.pins();
        self.rises = self.rises & !mask | rises & mask;
        self.falls = self.falls & !mask | falls & mask;
        for pin in pins(mask) {
            self.takes[pin] = 0;
            let level = self.reset(bus, pin);
            self.told = self.told & !(1 << pin) | level << pin;
        }
        self.noisy &= !mask;
        self.told & mask
    }

    fn wanted(&self) -> u32 {
        self.rises | self.falls
    }

    /// Clears the latches of `pin` and gives its level at that moment. An edge after it is latched
    /// again: one of them says that the pin stood at the other level before. With both the level read
    /// is told, and the latches bring the next look.
    fn reset(&self, bus: &mut impl Bus, pin: usize) -> u32 {
        // Both edges are latched for a pin that wants one: the level told has to stay right.
        let masks = if self.wanted() >> pin & 1 != 0 {
            MASK_RISE | MASK_FALL
        } else {
            0
        };
        bus.write(
            Block::Io,
            ctrl(pin),
            FUNCTION_RIO | FILTER | masks | IRQ_RESET,
        );
        let one = |status: u32| (status & STATUS_RISE != 0) != (status & STATUS_FALL != 0);
        let mut after = bus.read(Block::Io, status(pin));
        if one(after) {
            // The time of the reset is not documented: the latch may still be the old one.
            after = bus.read(Block::Io, status(pin));
        }
        u32::from((after & STATUS_LEVEL != 0) != one(after))
    }

    /// Takes the latched edges at `now`, the time read before anything else.
    pub fn take(&mut self, bus: &mut impl Bus, now: u64) -> Edges {
        if !cfg!(feature = "break-gpio-line-kept") {
            bus.write(Block::Io, PCIE_INTE, 0);
            self.enabled = 0;
        }
        // This read carries the write before it to the bank: the line falls ahead of the next rise.
        let latched = bus.read(Block::Io, INTR) & self.wanted() & !self.noisy;
        let mut edges = Edges::default();
        for pin in pins(latched) {
            let bit = 1 << pin;
            let seen = bus.read(Block::Io, status(pin));
            let mut rise = seen & STATUS_RISE != 0;
            let mut fall = seen & STATUS_FALL != 0;
            let mut level = self.reset(bus, pin) != 0;
            if cfg!(feature = "break-gpio-edge-wiped") {
                level = seen & STATUS_LEVEL != 0;
            }
            // An edge between the two reads went with the reset, and the level tells of it.
            let before = self.told & bit != 0;
            if level != before {
                rise |= level;
                fall |= !level;
            } else if rise != fall {
                // One latch and the level as told: the pin came back within the reset. A latch in the
                // direction of that level came after the level was read, and is told already.
                let back = rise != before;
                (rise, fall) = (back, back);
            }
            self.told = self.told & !bit | u32::from(level) << pin;
            edges.rises |= u32::from(rise) << pin;
            edges.falls |= u32::from(fall) << pin;
        }
        if now > self.pause_until + PAUSE_NS {
            // The bank was quiet for a while: edges this far apart are a signal and no noise.
            self.takes = [0; PINS];
        }
        for (pin, takes) in self.takes.iter_mut().enumerate() {
            *takes = if latched >> pin & 1 != 0 {
                takes.saturating_add(1)
            } else {
                0
            };
            if *takes >= NOISY_TAKES && !cfg!(feature = "break-gpio-storm") {
                *takes = 0;
                self.noisy |= 1 << pin;
                self.noisy_until = now + NOISY_NS;
            }
        }
        self.pause_until = now + PAUSE_NS;
        edges.rises &= self.rises;
        edges.falls &= self.falls;
        edges.levels = self.told & self.wanted();
        edges
    }

    /// Whether anyone wants an edge.
    pub fn watched(&self) -> bool {
        self.wanted() != 0
    }

    /// The time at which [`Bank::arm`] has something to do.
    pub fn due(&self) -> Option<u64> {
        let quiet = self.wanted() & !self.noisy;
        let pause = (quiet != self.enabled).then_some(self.pause_until);
        let noisy = (self.noisy != 0).then_some(self.noisy_until);
        pause.into_iter().chain(noisy).min()
    }

    /// Raises the enables once their time has come. After the interrupt of the last take was
    /// acknowledged: a message that comes before is dropped with it.
    pub fn arm(&mut self, bus: &mut impl Bus, now: u64) {
        if now >= self.noisy_until {
            self.noisy = 0;
        }
        let wanted = self.wanted() & !self.noisy;
        if now < self.pause_until && !cfg!(feature = "break-gpio-storm") || wanted == self.enabled {
            return;
        }
        bus.write(Block::Io, PCIE_INTE, wanted);
        self.enabled = wanted;
    }

    /// Whether an edge is latched whose message did not come: the caller then takes it.
    pub fn overdue(&self, bus: &mut impl Bus) -> bool {
        !cfg!(feature = "break-gpio-no-look") && bus.read(Block::Io, INTR) & self.enabled != 0
    }

    /// Raises the line by force, or lets it fall: a test of the way of the message that moves no
    /// pin.
    pub fn force(&self, bus: &mut impl Bus, on: bool) {
        bus.write(Block::Io, PCIE_INTF, u32::from(on));
        bus.read(Block::Io, PCIE_INTF);
    }

    /// Brings the pins of `mask` to rest: the drive goes first, for all of them at once.
    pub fn release(&mut self, bus: &mut impl Bus, mask: u32) -> Result<(), Refused> {
        let mask = mask & self.config.pins();
        self.rises &= !mask;
        self.falls &= !mask;
        self.noisy &= !mask;
        if !cfg!(feature = "break-gpio-output-kept") {
            self.stop_driving(bus, mask);
        }
        if self.enabled & mask != 0 {
            self.enabled &= !mask;
            bus.write(Block::Io, PCIE_INTE, self.enabled);
        }
        let mut result = Ok(());
        for pin in pins(mask) {
            if !cfg!(feature = "break-gpio-output-kept") {
                result = result.and(self.rest_pad(bus, pin));
            }
            self.reset(bus, pin);
            self.takes[pin] = 0;
        }
        result
    }
}
