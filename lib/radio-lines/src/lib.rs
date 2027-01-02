// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The two power lines of the radio chip of the Raspberry Pi 5, `WL_ON` (GPIO28) and `BT_ON`
//! (GPIO29), and the pins of its two ports: UART for Bluetooth (GPIO24 to 27) and SDIO for
//! Wi-Fi (GPIO30 to 35). The die is the D0 of the BCM2712; the layout of another die differs and
//! [`Lines::start`] refuses what it does not know.
//!
//! Both lines stand in one word of the block `gio`, with pins of the boot flash, and there is no
//! register that sets or clears a bit: every change reads the word and writes it whole. The words
//! of the pin multiplexer are shared the same way. So one owner changes them all, and it changes
//! only the bits of [`Word::ours`], writes only when a word differs from what it should hold, and
//! reads every write back.
//!
//! A line is up while the one session that raised it lives. It stays low [`LOW_NS`] at least
//! from the moment this owner saw it low, and it is ready [`READY_NS`] after this owner raised
//! it; both are times of the caller's timer, taken after the writes, and no call here waits.
//!
//! The pins of the UART are set at the start, those of SDIO at the first raise of `WL_ON`, so an
//! odd state of the SDIO pins stops Wi-Fi alone.
//!
//! That the firmware writes none of these words while the system runs is assumed and not
//! proved. A write that reads back wrong, a direction that changed or a level of another output
//! that changed is a [`Fault`]: the owner stops, and it never writes another pin to repair it.

#![no_std]

#[cfg(any(test, feature = "model"))]
pub mod model;

#[cfg(test)]
mod tests;

/// The time a line stays low before it goes up, in ns.
pub const LOW_NS: u64 = 10_000_000;
/// The time from the rise of a line until its half of the chip answers, in ns.
pub const READY_NS: u64 = 150_000_000;

/// The words the service reaches, and no other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Word {
    /// The functions of GPIO24 to 31, four bits a pin.
    Mux08,
    /// The functions of GPIO32 to 35 in the low half.
    Mux0c,
    /// The pulls of GPIO24 to 32, two bits a pin from bit 12.
    Pull14,
    /// The pulls of GPIO33 to 35, two bits a pin from bit 0.
    Pull18,
    /// The levels of the bank of `gio`.
    Data,
    /// The directions of that bank: a set bit is an input.
    IoDir,
}

/// The bits of `WL_ON` and `BT_ON` in `Data` and `IoDir`.
pub const WL_ON: u32 = 1 << 28;
pub const BT_ON: u32 = 1 << 29;

impl Word {
    pub const ALL: [Word; 6] = [
        Word::Mux08,
        Word::Mux0c,
        Word::Pull14,
        Word::Pull18,
        Word::Data,
        Word::IoDir,
    ];

    /// The page the word is in, and its offset there: the pins in the page 0x10_7d50_4000
    /// (block 0x10_7d50_4100), `gio` in the page 0x10_7d50_8000 (block 0x10_7d50_8500).
    pub const fn place(self) -> (Page, usize) {
        match self {
            Word::Mux08 => (Page::Pins, 0x108),
            Word::Mux0c => (Page::Pins, 0x10c),
            Word::Pull14 => (Page::Pins, 0x114),
            Word::Pull18 => (Page::Pins, 0x118),
            Word::Data => (Page::Gio, 0x504),
            Word::IoDir => (Page::Gio, 0x508),
        }
    }

    /// The bits of the word the service may change: the pins of both ports and the two lines.
    /// The functions and pulls of GPIO28 and 29 are left as the firmware gives them.
    pub const fn ours(self) -> u32 {
        match self {
            Word::Data | Word::IoDir => WL_ON | BT_ON,
            _ => Port::Uart.mask(self) | Port::Sdio.mask(self),
        }
    }

    /// What the pins of [`Word::ours`] hold under Linux: function 4 for the UART, 1 for SDIO;
    /// the pull up on the lines the chip drives or leaves open.
    const fn wanted(self) -> u32 {
        match self {
            Word::Mux08 => 0x1100_4444,
            Word::Mux0c => 0x0000_1111,
            Word::Pull14 => 0x2808_8000,
            Word::Pull18 => 0x0000_002a,
            Word::Data | Word::IoDir => 0,
        }
    }
}

/// The pins of one port of the chip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Port {
    /// GPIO24 to 27.
    Uart,
    /// GPIO30 to 35.
    Sdio,
}

impl Port {
    const fn words(self) -> &'static [Word] {
        match self {
            Port::Uart => &[Word::Mux08, Word::Pull14],
            Port::Sdio => &[Word::Mux08, Word::Mux0c, Word::Pull14, Word::Pull18],
        }
    }

    const fn mask(self, word: Word) -> u32 {
        match (self, word) {
            (Port::Uart, Word::Mux08) => 0x0000_ffff,
            (Port::Uart, Word::Pull14) => 0x000f_f000,
            (Port::Sdio, Word::Mux08) => 0xff00_0000,
            (Port::Sdio, Word::Mux0c) => 0x0000_ffff,
            (Port::Sdio, Word::Pull14) => 0x3f00_0000,
            (Port::Sdio, Word::Pull18) => 0x0000_003f,
            _ => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Pins,
    Gio,
}

/// How long the pad of an output is given to follow its latch, in ns.
pub const SETTLE_NS: u64 = 10_000;

/// The words of the device, and a clock for the pads.
pub trait Bus {
    fn read(&mut self, word: Word) -> u32;
    fn write(&mut self, word: Word, value: u32);
    /// A monotonic time in ns.
    fn now_ns(&mut self) -> u64;
}

/// Reads `Data` until the bits `mask` hold `value`, for [`SETTLE_NS`] at least: a slow pad is
/// no fault.
fn settle(bus: &mut impl Bus, mask: u32, value: u32) -> u32 {
    let until = bus.now_ns().saturating_add(SETTLE_NS);
    loop {
        let late = bus.now_ns() >= until;
        let levels = bus.read(Word::Data);
        if levels & mask == value & mask || late {
            return levels;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line {
    Wlan,
    Bluetooth,
}

impl Line {
    const fn bit(self) -> u32 {
        match self {
            Line::Wlan => WL_ON,
            Line::Bluetooth => BT_ON,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// A word holds what this die and these boards do not show: nothing was written.
    Unknown(Word, u32),
    /// A write did not read back, or a direction or the level of another output changed with
    /// it: the word that differs and what it holds.
    ReadBack(Word, u32),
}

/// What [`Lines::tick`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The line went up.
    Rose(Line),
    /// The half of the chip behind the line answers now: its holder may be told.
    Ready(Line, u64),
}

/// Why a line is not raised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Another session holds the line.
    Busy,
    /// A pin of SDIO holds what is not known: Wi-Fi stays off, and nothing was written.
    Pins(Word, u32),
    /// A write went wrong: the owner stops.
    Fault(Fault),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Down {
        since: u64,
    },
    /// Down, and to go up at `at`.
    Waiting {
        holder: u64,
        at: u64,
    },
    Rising {
        holder: u64,
        ready: u64,
    },
    Up {
        holder: u64,
    },
}

impl State {
    fn holder(self) -> Option<u64> {
        match self {
            State::Down { .. } => None,
            State::Waiting { holder, .. } | State::Rising { holder, .. } | State::Up { holder } => {
                Some(holder)
            }
        }
    }
}

pub struct Lines<B> {
    bus: B,
    states: [State; 2],
    /// The pins of SDIO are set.
    sdio: bool,
}

/// Changes the bits `mask` of `word` to `value`, if they differ, and looks at what the write
/// did: the word, every direction, and the levels of the other outputs (an input may change by
/// itself).
fn change(bus: &mut impl Bus, word: Word, mask: u32, value: u32) -> Result<(), Fault> {
    assert!(mask & !word.ours() == 0 && value & !mask == 0, "our bits");
    let directions = bus.read(Word::IoDir);
    let levels = bus.read(Word::Data);
    let old = bus.read(word);
    let mut new = old & !mask | value;
    if cfg!(feature = "break-power-neighbour") {
        new &= !((mask << 4 | mask >> 1) & !mask);
    }
    // A read of `Data` gives the pad of an input, and says nothing of what its latch holds.
    let latch_unknown = word == Word::Data && directions & mask != 0;
    if new == old && !latch_unknown && !cfg!(feature = "break-pin-rewrite") {
        return Ok(());
    }
    bus.write(word, new);
    // An input reads its pad whatever was written: its latch shows once it is an output.
    let (back, checked) = if word == Word::Data {
        let checked = mask & !directions;
        (settle(bus, checked, new), checked)
    } else {
        (bus.read(word), u32::MAX)
    };
    if back & checked != new & checked {
        return Err(Fault::ReadBack(word, back));
    }
    let expected = if word == Word::IoDir { new } else { directions };
    let now = bus.read(Word::IoDir);
    if now != expected {
        return Err(Fault::ReadBack(Word::IoDir, now));
    }
    let others = !directions & !(if word == Word::Data { mask } else { 0 });
    let now = bus.read(Word::Data);
    if (now ^ levels) & others != 0 {
        return Err(Fault::ReadBack(Word::Data, now));
    }
    Ok(())
}

/// The time of a change of a line, asked once the change is done; `before` is the time from
/// before its writes, which the deliberate break gives in its place.
fn done(bus: &mut impl Bus, before: u64) -> u64 {
    if cfg!(feature = "break-power-early-time") {
        before
    } else {
        bus.now_ns().max(before)
    }
}

/// Judges the pins of `port` pin by pin: each holds what Linux leaves or what a reset does, so
/// that a word left half written by an instance that died is known too.
fn check(bus: &mut impl Bus, port: Port) -> Result<(), (Word, u32)> {
    for &word in port.words() {
        let value = bus.read(word);
        let mask = port.mask(word);
        let unknown = Err((word, value));
        // A block that is not there reads all ones.
        if value == u32::MAX {
            return unknown;
        }
        if matches!(word, Word::Mux08 | Word::Mux0c) {
            for shift in (0..32).step_by(4) {
                let field = value >> shift & 0xf;
                if mask >> shift & 0xf != 0 && field != 0 && field != word.wanted() >> shift & 0xf {
                    return unknown;
                }
            }
        } else if value & value >> 1 & 0x5555_5555 & mask != 0 {
            // 3 is no pull of this block.
            return unknown;
        }
    }
    Ok(())
}

/// Sets the pins of `port`.
fn set(bus: &mut impl Bus, port: Port) -> Result<(), Fault> {
    for &word in port.words() {
        change(bus, word, port.mask(word), word.wanted() & port.mask(word))?;
    }
    Ok(())
}

impl<B: Bus> Lines<B> {
    /// Takes the words over, at the start of the service: both lines low and then driven, and the
    /// pins of the UART as under Linux. Nothing is written when a pin holds something unknown.
    pub fn start(mut bus: B) -> Result<Lines<B>, Fault> {
        let now = bus.now_ns();
        let mux = bus.read(Word::Mux08);
        // A block that is not there may read all zeros; GPIO28 and 29 are plain pins.
        if mux & 0x00ff_0000 != 0 || mux == 0 && bus.read(Word::Pull14) == 0 {
            return Err(Fault::Unknown(Word::Mux08, mux));
        }
        check(&mut bus, Port::Uart).map_err(|(word, value)| Fault::Unknown(word, value))?;
        // The levels before the drivers, and both drivers in one write.
        change(&mut bus, Word::Data, WL_ON | BT_ON, 0)?;
        change(&mut bus, Word::IoDir, WL_ON | BT_ON, 0)?;
        let levels = settle(&mut bus, WL_ON | BT_ON, 0);
        if levels & (WL_ON | BT_ON) != 0 {
            return Err(Fault::ReadBack(Word::Data, levels));
        }
        let low = done(&mut bus, now);
        set(&mut bus, Port::Uart)?;
        Ok(Lines {
            bus,
            states: [State::Down { since: low }; 2],
            sdio: false,
        })
    }

    pub fn bus(&mut self) -> &mut B {
        &mut self.bus
    }

    /// The session `holder` asks for `line`. [`Lines::tick`] raises it and tells when it is
    /// ready; a holder that asks again stays as it is, and `Ok(true)` says the line is ready.
    pub fn raise(&mut self, line: Line, holder: u64, now: u64) -> Result<bool, Refusal> {
        match self.states[line as usize] {
            State::Down { since } => {
                if line == Line::Wlan && !self.sdio {
                    check(&mut self.bus, Port::Sdio)
                        .map_err(|(word, value)| Refusal::Pins(word, value))?;
                    set(&mut self.bus, Port::Sdio).map_err(Refusal::Fault)?;
                    self.sdio = true;
                }
                let at = now.max(since.saturating_add(LOW_NS));
                self.states[line as usize] = State::Waiting { holder, at };
                Ok(false)
            }
            held if held.holder() != Some(holder) => Err(Refusal::Busy),
            held => Ok(matches!(held, State::Up { .. })),
        }
    }

    /// When `line` was last seen to fall, or to rise while its half is not ready yet.
    pub fn changed(&self, line: Line) -> Option<u64> {
        match self.states[line as usize] {
            State::Down { since } => Some(since),
            State::Rising { ready, .. } => Some(ready - READY_NS),
            _ => None,
        }
    }

    /// Whether the session `holder` holds `line`.
    pub fn holds(&self, line: Line, holder: u64) -> bool {
        self.states[line as usize].holder() == Some(holder)
    }

    /// The session `holder` ended: the lines it holds go down.
    pub fn release(&mut self, holder: u64) -> Result<(), Fault> {
        for line in [Line::Wlan, Line::Bluetooth] {
            if self.states[line as usize].holder() != Some(holder) {
                continue;
            }
            if cfg!(feature = "break-power-kept") {
                continue;
            }
            let mut bits = line.bit();
            if cfg!(feature = "break-power-both") {
                bits = WL_ON | BT_ON;
            }
            let now = self.bus.now_ns();
            change(&mut self.bus, Word::Data, bits, 0)?;
            let since = done(&mut self.bus, now);
            self.states[line as usize] = State::Down { since };
        }
        Ok(())
    }

    /// The owner stops in order: both lines go down, held or not.
    pub fn stop(&mut self) -> Result<(), Fault> {
        let now = self.bus.now_ns();
        change(&mut self.bus, Word::Data, WL_ON | BT_ON, 0)?;
        let since = done(&mut self.bus, now);
        self.states = [State::Down { since }; 2];
        Ok(())
    }

    /// Does one thing that is due and says which; None when nothing is.
    pub fn tick(&mut self, now: u64) -> Result<Option<Event>, Fault> {
        for line in [Line::Wlan, Line::Bluetooth] {
            let i = line as usize;
            match self.states[i] {
                State::Waiting { holder, at } if now >= at => {
                    change(&mut self.bus, Word::Data, line.bit(), line.bit())?;
                    self.states[i] = State::Rising {
                        holder,
                        ready: done(&mut self.bus, now).saturating_add(READY_NS),
                    };
                    return Ok(Some(Event::Rose(line)));
                }
                State::Rising { holder, ready } if now >= ready => {
                    self.states[i] = State::Up { holder };
                    return Ok(Some(Event::Ready(line, holder)));
                }
                _ => {}
            }
        }
        Ok(None)
    }

    /// The next moment [`Lines::tick`] has something to do.
    pub fn next(&self) -> Option<u64> {
        self.states
            .iter()
            .filter_map(|state| match *state {
                State::Waiting { at, .. } => Some(at),
                State::Rising { ready, .. } => Some(ready),
                _ => None,
            })
            .min()
    }
}
