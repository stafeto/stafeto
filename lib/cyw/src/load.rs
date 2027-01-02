// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The load of the firmware into the memory of the chip, up to a firmware that runs and a
//! second function that is ready: the clock of the chip, the list of its cores, the halt of its
//! processor, the write of the firmware and of the board's settings with each piece read back,
//! the start, and the protocol version the firmware waits for. The registers and the order are
//! facts of the sources named in `NOTICE`.
//!
//! The firmware and the settings are never told: a fault names a step, an offset or a number of
//! a line. No command goes to the firmware, and no country and no start of the radio are asked
//! for.

use crate::erom::{self, CORE_80211, CORE_ARM_CR4, CORE_SDIO, Core};
use core::fmt;

/// The word of the chip of the board: chip 4345, revision 6, on an AXI bus, as the board's own
/// Linux reports it.
pub const CHIP_WORD: u32 = 0x1526_4345;

/// The bytes of one piece of the upload; a heartbeat goes between two.
pub const PIECE: usize = 2048;
/// The part of the upload that is timed for a forecast, and the longest the whole of it may
/// take, by that forecast and by the clock at each piece.
const TIMED: usize = 4096;
pub const UPLOAD_MAX_NS: u64 = 20_000_000_000;

/// The clock register of function 1 and its bits.
const CLOCK_CSR: u32 = 0x1000E;
const PULL_UP: u32 = 0x1000F;
/// The sleep register of function 1, there from revision 12 of the bus's core on, and the bit
/// that keeps the chip awake.
const SLEEP_CSR: u32 = 0x1001F;
const KEEP_AWAKE: u8 = 0x01;
const SLEEP_CSR_REVISION: u8 = 12;
const FORCE_ALP: u8 = 0x01;
const ALP_REQUEST: u8 = 0x08;
const HT_REQUEST: u8 = 0x10;
const NO_HW_CLKREQ: u8 = 0x20;
const ALP_THERE: u8 = 0x40;
const HT_THERE: u8 = 0x80;
const FORCE_HT: u8 = 0x02;
const CCCR_ENABLE: u32 = 0x02;
const CCCR_READY: u32 = 0x03;
const FUNCTION_1: u8 = 1 << 1;
const FUNCTION_2: u8 = 1 << 2;

/// The registers of a wrapper and their bits.
const IOCTL: u32 = 0x408;
const RESET_CTL: u32 = 0x800;
const CLK: u32 = 0x1;
const FGC: u32 = 0x2;
const RESET: u32 = 0x1;
const CPU_HALT: u32 = 0x20;
const PHY_CLOCK: u32 = 0x4;
const PHY_RESET: u32 = 0x8;
/// The registers of the core of the SDIO bus.
const INT_STATUS: u32 = 0x20;
const TO_CHIP_MAILBOX_DATA: u32 = 0x48;
/// The version of the host's protocol, as the mailbox carries it.
const PROTOCOL: u32 = 4 << 16;

const ALP_NS: u64 = 100_000_000;
const RESET_NS: u64 = 10_000_000;
const HT_NS: u64 = 1_000_000_000;
const FUNCTION_NS: u64 = 3_000_000_000;
const POLL_NS: u64 = 1_000_000;

/// The registers of 4 bytes the load writes.
pub const REGISTERS: usize = 16;

/// What the card may be told to write from a step on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gate {
    /// The memory of the chip: where it begins and its size.
    pub memory: (u32, u32),
    /// Registers of 4 bytes. Zero is an empty place.
    pub registers: [u32; REGISTERS],
    /// The four bytes at address 0, where the reset vector goes.
    pub vector: bool,
    /// The enable of the second function.
    pub function2: bool,
    /// The one value the sleep register may be given.
    pub keep_awake: Option<u8>,
    /// The one value with the force HT bit the clock register may be given.
    pub force_ht: Option<u8>,
    /// The address whose window carries the frames of the second function, the base of the
    /// common core.
    pub frames: Option<u32>,
}

/// The card and the machine the load runs on.
pub trait Target {
    type Error: fmt::Debug;
    /// Bytes of the chip's bus, a multiple of 4 at an address that is one.
    fn read(&mut self, address: u32, out: &mut [u8]) -> Result<(), Self::Error>;
    fn write(&mut self, address: u32, data: &[u8]) -> Result<(), Self::Error>;
    /// One register of a function by CMD52: a read, or a write of `value`.
    fn register(
        &mut self,
        function: u32,
        address: u32,
        value: Option<u8>,
    ) -> Result<u8, Self::Error>;
    fn open(&mut self, gate: &Gate);
    fn now_ns(&mut self) -> u64;
    fn pause(&mut self, ns: u64);
    /// The program is alive.
    fn beat(&mut self);
    fn say(&mut self, line: fmt::Arguments<'_>);
}

/// What was waited for in vain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    Alp,
    Reset,
    Ht,
    Function2,
}

/// Why the load stopped. No byte of the firmware, of the settings or of the chip is here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure<E> {
    Card(E),
    /// The chip word is another than [`CHIP_WORD`].
    Chip,
    /// The clock register does not hold what was written.
    Clock,
    /// The list of the cores or the size of the memory: `erom` says what.
    Cores(erom::Error),
    /// The firmware and the settings do not fit the memory together.
    Room,
    /// The upload takes this long, past [`UPLOAD_MAX_NS`]: the forecast of the first pieces,
    /// or the time that has passed.
    Slow {
        ms: u64,
    },
    /// The memory reads back other bytes from this offset of the file on.
    Firmware {
        offset: u32,
    },
    Settings {
        offset: u32,
    },
    Timeout(Wait),
}

impl<E> From<E> for Failure<E> {
    fn from(error: E) -> Failure<E> {
        Failure::Card(error)
    }
}

/// How far a load came.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The time the first 4 KiB took, written and read back.
    pub first_ns: u64,
    /// When the processor of the chip was let go: from then on the firmware runs.
    pub released: Option<u64>,
    /// The base of the core of the bus, where the frames of the firmware are.
    pub bus: Option<u32>,
}

struct Load<'a, T: Target> {
    t: &'a mut T,
    gate: Gate,
    /// When the upload began.
    from: u64,
}

impl<T: Target> Load<'_, T> {
    fn word(&mut self, address: u32) -> Result<u32, Failure<T::Error>> {
        let mut bytes = [0; 4];
        self.t.read(address, &mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn set(&mut self, address: u32, value: u32) -> Result<(), Failure<T::Error>> {
        Ok(self.t.write(address, &value.to_le_bytes())?)
    }

    fn open(&mut self, register: u32) {
        if let Some(place) = self.gate.registers.iter_mut().find(|r| **r == 0) {
            *place = register;
        }
        self.t.open(&self.gate);
    }

    /// Looks until `done` says so, for `limit` at the most, with a heartbeat at each look.
    fn until(
        &mut self,
        what: Wait,
        limit: u64,
        mut done: impl FnMut(&mut Self) -> Result<bool, Failure<T::Error>>,
    ) -> Result<(), Failure<T::Error>> {
        let end = self.t.now_ns().saturating_add(limit);
        loop {
            self.t.beat();
            if done(self)? {
                return Ok(());
            }
            if self.t.now_ns() >= end {
                return Err(Failure::Timeout(what));
            }
            self.t.pause(POLL_NS);
        }
    }

    /// The slow clock of the chip, which its registers and memory need.
    fn clock(&mut self) -> Result<(), Failure<T::Error>> {
        let wanted = ALP_REQUEST | NO_HW_CLKREQ;
        self.t.register(1, CLOCK_CSR, Some(wanted))?;
        if self.t.register(1, CLOCK_CSR, None)? & !(ALP_THERE | HT_THERE) != wanted {
            return Err(Failure::Clock);
        }
        self.until(Wait::Alp, ALP_NS, |l| {
            Ok(l.t.register(1, CLOCK_CSR, None)? & (ALP_THERE | HT_THERE) != 0)
        })?;
        self.t
            .register(1, CLOCK_CSR, Some(NO_HW_CLKREQ | FORCE_ALP))?;
        self.t.pause(65_000);
        self.t.register(1, PULL_UP, Some(0))?;
        Ok(())
    }

    /// The core is held in reset, with `before` in its control before and `held` under it.
    fn disable(&mut self, core: &Core, before: u32, held: u32) -> Result<(), Failure<T::Error>> {
        let (control, reset) = (core.wrapper + IOCTL, core.wrapper + RESET_CTL);
        if self.word(reset)? & RESET == 0 {
            self.set(control, before | FGC | CLK)?;
            self.word(control)?;
            self.set(reset, RESET)?;
            self.t.pause(20_000);
            self.until(Wait::Reset, RESET_NS, |l| Ok(l.word(reset)? & RESET != 0))?;
        }
        self.set(control, held | FGC | CLK)?;
        self.word(control)?;
        Ok(())
    }

    fn reset(
        &mut self,
        core: &Core,
        before: u32,
        held: u32,
        after: u32,
    ) -> Result<(), Failure<T::Error>> {
        self.disable(core, before, held)?;
        let (control, reset) = (core.wrapper + IOCTL, core.wrapper + RESET_CTL);
        self.until(Wait::Reset, RESET_NS, |l| {
            if l.word(reset)? & RESET == 0 {
                return Ok(true);
            }
            l.set(reset, 0)?;
            Ok(false)
        })?;
        self.set(control, after | CLK)?;
        self.word(control)?;
        Ok(())
    }

    /// `data` to the memory at `at` in pieces, each read back. The offset of the first byte
    /// that differs, if one does.
    fn copy(
        &mut self,
        at: u32,
        data: &[u8],
        mut timed: impl FnMut(&mut Self, usize) -> Result<(), Failure<T::Error>>,
    ) -> Result<Option<u32>, Failure<T::Error>> {
        let mut out = [0; PIECE];
        let mut back = [0; PIECE];
        for (number, piece) in data.chunks(PIECE).enumerate() {
            let len = piece.len().next_multiple_of(4);
            out[..piece.len()].copy_from_slice(piece);
            out[piece.len()..len].fill(0);
            let offset = number * PIECE;
            let address = at + offset as u32;
            self.t.beat();
            self.t.write(address, &out[..len])?;
            self.t.read(address, &mut back[..len])?;
            if !cfg!(feature = "break-cyw-no-verify")
                && let Some(differs) = out[..len]
                    .iter()
                    .zip(&back[..len])
                    .position(|(a, b)| a != b)
            {
                if cfg!(feature = "break-cyw-fault-shows-data") {
                    self.t
                        .say(format_args!("wlan: read {:02x?}", &back[..len.min(8)]));
                }
                return Ok(Some((offset + differs) as u32));
            }
            timed(self, offset + piece.len())?;
            let passed = self.t.now_ns() - self.from;
            if passed > UPLOAD_MAX_NS && !cfg!(feature = "break-cyw-forecast-only") {
                return Err(Failure::Slow {
                    ms: passed / 1_000_000,
                });
            }
        }
        Ok(None)
    }

    /// Reads and tells the sleep register, and sets its one bit when it is clear.
    fn keep_awake(&mut self) -> Result<(), Failure<T::Error>> {
        let found = self.t.register(1, SLEEP_CSR, None)?;
        self.t
            .say(format_args!("wlan: the sleep register reads {found:#04x}"));
        if found & KEEP_AWAKE == 0 {
            self.gate.keep_awake = Some(found | KEEP_AWAKE);
            self.t.open(&self.gate);
            self.t.register(1, SLEEP_CSR, Some(found | KEEP_AWAKE))?;
            self.gate.keep_awake = None;
            self.t.open(&self.gate);
        }
        Ok(())
    }

    /// The fast clock stays on: the clock could drop while function 2 starts.
    fn force_ht(&mut self) -> Result<(), Failure<T::Error>> {
        let forced = self.t.register(1, CLOCK_CSR, None)? | FORCE_HT;
        self.gate.force_ht = Some(forced);
        self.t.open(&self.gate);
        self.t.register(1, CLOCK_CSR, Some(forced))?;
        self.gate.force_ht = None;
        self.t.open(&self.gate);
        Ok(())
    }

    fn run(
        &mut self,
        firmware: &[u8],
        settings: &[u8],
        report: &mut Report,
    ) -> Result<(), Failure<T::Error>> {
        self.t.open(&self.gate);
        self.clock()?;
        if self.word(erom::CHIPCOMMON_BASE)? != CHIP_WORD {
            return Err(Failure::Chip);
        }
        let list = self.word(erom::CHIPCOMMON_BASE + erom::EROM_POINTER)?;
        if !erom::BUS.contains(&list) || !list.is_multiple_of(4) {
            return Err(Failure::Cores(erom::Error::Address));
        }
        let mut card = None;
        let cores = erom::scan(|n| {
            let mut bytes = [0; 4];
            match self.t.read(list + 4 * n as u32, &mut bytes) {
                Ok(()) => Some(u32::from_le_bytes(bytes)),
                Err(error) => {
                    card = Some(error);
                    None
                }
            }
        });
        if let Some(error) = card {
            return Err(Failure::Card(error));
        }
        let cores = cores.map_err(Failure::Cores)?;
        let missing = |id| Failure::Cores(erom::Error::Missing(id));
        let arm = *cores.find(CORE_ARM_CR4).ok_or(missing(CORE_ARM_CR4))?;
        let bus = *cores.find(CORE_SDIO).ok_or(missing(CORE_SDIO))?;
        report.bus = Some(bus.base);
        let radios = || {
            cores
                .list()
                .iter()
                .filter(|c| c.id == CORE_80211 && c.wrapper != 0)
        };
        for core in core::iter::once(&arm).chain(radios()) {
            self.open(core.wrapper + IOCTL);
            self.open(core.wrapper + RESET_CTL);
        }
        self.open(arm.base + erom::CR4_BANK_INDEX);
        self.open(bus.base + INT_STATUS);
        self.open(bus.base + TO_CHIP_MAILBOX_DATA);
        if bus.revision >= SLEEP_CSR_REVISION {
            self.keep_awake()?;
        }
        // The processor stops and stays in reset's reach, and the radio is held.
        let halted = self.word(arm.wrapper + IOCTL)? & CPU_HALT;
        self.reset(&arm, halted, CPU_HALT, CPU_HALT)?;
        for core in radios() {
            self.disable(core, PHY_RESET | PHY_CLOCK, PHY_CLOCK)?;
        }
        let capability = self.word(arm.base + erom::CR4_CAP)?;
        let mut card = None;
        let size = erom::memory_size(capability, |bank| {
            let info = self
                .set(arm.base + erom::CR4_BANK_INDEX, bank)
                .and_then(|()| self.word(arm.base + erom::CR4_BANK_INFO));
            match info {
                Ok(word) => Some(word),
                Err(error) => {
                    card = Some(error);
                    None
                }
            }
        });
        if let Some(error) = card {
            return Err(error);
        }
        let size = size.map_err(Failure::Cores)?;
        // The settings end at the top of the memory, and the firmware ends below them.
        let end = firmware.len().next_multiple_of(4) + settings.len();
        if firmware.len() < 4
            || settings.is_empty()
            || !settings.len().is_multiple_of(4)
            || (end > size as usize && !cfg!(feature = "break-cyw-settings-overlap"))
        {
            return Err(Failure::Room);
        }
        self.gate.memory = (erom::MEMORY_BASE, size);
        self.t.open(&self.gate);
        let total = firmware.len() + settings.len();
        self.from = self.t.now_ns();
        let start = self.from;
        let differs = self.copy(erom::MEMORY_BASE, firmware, |l, done| {
            if report.first_ns == 0 && done >= TIMED {
                report.first_ns = (l.t.now_ns() - start).max(1);
                l.t.say(format_args!(
                    "wlan: the first {done} bytes took {} us",
                    report.first_ns / 1000
                ));
                let whole = report.first_ns.saturating_mul(total as u64) / done as u64;
                if whole > UPLOAD_MAX_NS {
                    return Err(Failure::Slow {
                        ms: whole / 1_000_000,
                    });
                }
            }
            Ok(())
        })?;
        if let Some(offset) = differs {
            return Err(Failure::Firmware { offset });
        }
        let top = erom::MEMORY_BASE + size - settings.len() as u32;
        if let Some(offset) = self.copy(top, settings, |_, _| Ok(()))? {
            return Err(Failure::Settings { offset });
        }
        // The start: old interrupts go, the reset vector goes to address 0, the processor
        // leaves its halt.
        self.set(bus.base + INT_STATUS, u32::MAX)?;
        self.gate.vector = true;
        self.t.open(&self.gate);
        self.t.write(0, &firmware[..4])?;
        report.released = Some(self.t.now_ns());
        self.reset(&arm, CPU_HALT, 0, 0)?;
        self.t.register(1, CLOCK_CSR, Some(HT_REQUEST))?;
        self.until(Wait::Ht, HT_NS, |l| {
            Ok(l.t.register(1, CLOCK_CSR, None)? & HT_THERE != 0)
        })?;
        if !cfg!(feature = "break-cyw-force-ht-late") {
            self.force_ht()?;
        }
        // The firmware reads the version when the second function is enabled.
        if !cfg!(feature = "break-cyw-function2-early") {
            self.set(bus.base + TO_CHIP_MAILBOX_DATA, PROTOCOL)?;
        }
        self.gate.function2 = true;
        self.t.open(&self.gate);
        self.t
            .register(0, CCCR_ENABLE, Some(FUNCTION_1 | FUNCTION_2))?;
        if cfg!(feature = "break-cyw-function2-early") {
            self.set(bus.base + TO_CHIP_MAILBOX_DATA, PROTOCOL)?;
        }
        if cfg!(feature = "break-cyw-force-ht-late") {
            self.force_ht()?;
        }
        self.until(Wait::Function2, FUNCTION_NS, |l| {
            Ok(l.t.register(0, CCCR_READY, None)? & FUNCTION_2 != 0)
        })
    }
}

/// Loads `firmware` and `settings` (the form of [`crate::nvram::convert`]) and starts the
/// firmware. `report` says how far it came, whatever the end.
pub fn load<T: Target>(
    target: &mut T,
    firmware: &[u8],
    settings: &[u8],
    report: &mut Report,
) -> Result<(), Failure<T::Error>> {
    Load {
        t: target,
        gate: Gate::default(),
        from: 0,
    }
    .run(firmware, settings, report)
}

#[cfg(test)]
#[path = "load_tests.rs"]
mod tests;
