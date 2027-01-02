// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! An SDIO card behind the controller (SDIO Simplified Specification 3.00): the start of the
//! host and the card and the recognition of the radio chip of a Raspberry Pi 5, with CMD52
//! alone, at 400 kHz and with no DMA. What is built here sends through the engine of the crate
//! and has no way to the commands of a memory card: the gate before the command register lets
//! CMD3, CMD5, CMD7 and CMD52 through.
//!
//! `Sdio::identify` runs once, from a Reset All to the end, and leaves the clock of the card
//! stopped. Every wait ends by the clock of the platform. Each step tells its name before it
//! touches anything, and a failure tells the registers of the host.
//!
//! The chip is not trusted: the walk of its information structure is bounded, and a value is
//! compared with what the board has, never used as an address.
//!
//! The registers of the chip (the window of the backplane at 0x1000A to 0x1000C of function 1
//! and the word of the chip at 0x18000000) are those of the ISC-licensed driver of OpenBSD
//! (`if_bwfm_sdio.c`, `bwfmreg.h`); `NOTICE` of this crate keeps the notice.

use crate::engine::{Cmd, Engine, Fault, MS, Platform, Protocol, Region, Response, SEC, Unfit};
use crate::regs::*;

/// What the owner of an SDIO slot gives on top of `Platform`: the block of the board beside the
/// controller, which chooses the SD mode of the pins.
pub trait Bus: Platform {
    fn cfg_read32(&self, offset: u32) -> u32;
    fn cfg_write32(&self, offset: u32, value: u32);
}

/// The two words of the block that are read and written, and the bits that are changed.
pub const CFG_PRESENT: u32 = 0x00;
pub const CFG_PRESENT_SET: u32 = 1 << 31;
pub const CFG_PRESENT_CLEAR: u32 = 1 << 30;
pub const CFG_MODE: u32 = 0x44;
pub const CFG_MODE_SD: u32 = 1 << 1;

/// The chip of the board: the maker and the device of its information structure, and the word
/// at 0x1800_0000 (chip 0x4345, revision 6).
pub const MAKER: u16 = 0x02D0;
pub const DEVICE: u16 = 0xA9BF;
pub const CHIP_WORD: u32 = 0x1526_4345;

const SLOW_HZ: u64 = 400_000;
/// From the clock to the first command. Without it a start of a memory card on this board
/// failed in one of twenty (stafeto#1747).
const SETTLE_NS: u64 = MS;
/// The time the card may take to say that it is ready.
const READY_NS: u64 = SEC;
const READY_PAUSE_NS: u64 = 10 * MS;
/// The voltages this host offers: 3.2 to 3.4 V. Bit 24, the ask for 1.8 V, stays 0.
const WINDOW_33: u32 = 0x0030_0000;
const OCR_READY: u32 = 1 << 31;

/// The registers of the card's common control area (CCCR, SDIO 6.9).
const CCCR_ENABLE: u32 = 0x02;
const CCCR_READY: u32 = 0x03;
const CCCR_CIS: u32 = 0x09;
const FUNCTION_1: u8 = 1 << 1;
/// Where an information structure may lie, and the most tuples and bytes that are read of it.
const CIS_AREA: core::ops::Range<u32> = 0x1000..0x18000;
const CIS_TUPLES: usize = 32;
const TUPLE_MANFID: u8 = 0x20;
const TUPLE_END: u8 = 0xFF;

/// The window of the backplane in function 1, three bytes of its address.
const WINDOW_LOW: u32 = 0x1000A;
const CHIP_BASE: u32 = 0x1800_0000;
/// Set in an address of function 1 for an access of 4 bytes of the backplane.
const ACCESS_4: u32 = 0x8000;

/// The error flags of R5 (SDIO 5.2): bad CRC, illegal command, general error, function number,
/// out of range.
const R5_ERRORS: u32 = 0xCB00;
/// The error bits of the R6 of CMD3.
const R6_ERRORS: u32 = 0xE000;
/// The error bits of the R1 of CMD7.
const R1_ERRORS: u32 = (1 << 23) | (1 << 22) | (1 << 19);

/// The commands of an SDIO card that this module sends.
const SDIO_COMMANDS: [u8; 4] = [3, 5, 7, 52];

/// The choices of the owner.
#[derive(Clone, Copy, Debug, Default)]
pub struct Config {
    /// The status bits of commands and errors raise the interrupt line.
    pub irq: bool,
    /// The board has the block of `Bus`. A machine without it has no such words.
    pub cfg: bool,
}

/// Why the card was not recognised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The controller has no ADMA2 or gives no base clock.
    Controller,
    /// A software reset did not end. Nothing is retried.
    ResetStuck,
    ClockStuck,
    /// The words of the block of the board did not keep what was written: these they read.
    Cfg {
        present: u32,
        mode: u32,
    },
    /// A line of the bus is low with the power on: the present state word.
    Lines(u32),
    /// CMD5 has no answer.
    NoAnswer,
    /// The card takes no voltage of this host: its OCR.
    Voltage(u32),
    /// The card did not become ready in its time.
    NotReady,
    /// A command failed.
    Command(u8),
    /// The flags of an R5 of CMD52.
    Flags(u32),
    /// Function 1 did not become ready in its time.
    Function,
    /// The information structure names no maker and device inside its bounds.
    Structure,
    /// Another chip: the maker and the device.
    Other {
        maker: u16,
        device: u16,
    },
}

/// The chip word read with four CMD52, which no driver that was looked at does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Word {
    /// The word of the chip of the board.
    Expected,
    /// Other bytes, in the order they were read: an open question.
    Other([u8; 4]),
    /// A command of the reading failed.
    Failed,
}

/// What `identify` found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Found {
    pub maker: u16,
    pub device: u16,
    /// The I/O functions of the card (bits 30:28 of the OCR).
    pub functions: u8,
    pub word: Word,
}

/// What an SDIO card says about the engine's commands. No command is an application command and
/// none moves data here.
struct Rules;

impl<P: Platform> Protocol<P> for Rules {
    fn prefix(&self) -> Cmd {
        Cmd::new(55, 0, Response::R1)
    }

    fn prefix_refused(&self, _response: u32) -> Option<Fault> {
        None
    }

    fn status(&mut self, status: u32, ignore: u32) -> Option<Fault> {
        let errors = status & R1_ERRORS & !ignore;
        (errors != 0).then_some(Fault::Card(errors))
    }

    fn stopped(&mut self, _word: u32, _read: bool) -> Option<Fault> {
        None
    }

    fn allows(&self, cmd: &Cmd) -> bool {
        SDIO_COMMANDS.contains(&cmd.index) && cmd.data.is_none()
    }

    fn issued(&mut self, _p: &P, _cmd: &Cmd) {}

    #[cfg(feature = "diagnose")]
    fn fault(&mut self, _p: &P, _after_ns: u64, _index: u8, _fault: Fault) {}
}

pub struct Sdio<P: Bus> {
    engine: Engine<P>,
    config: Config,
}

impl<P: Bus> Sdio<P> {
    /// A driver over the slot; nothing is touched before `identify`.
    pub fn new(p: P, config: Config) -> Sdio<P> {
        // No command of this module moves data: the engine has no table to write.
        let table = Region {
            va: 0,
            pa: 0,
            len: 0,
        };
        Sdio {
            engine: Engine::new(p, config.irq, table),
            config,
        }
    }

    /// Starts the host and the card and reads what the chip is. The owner has raised the power
    /// of the chip and waited for it. The clock of the card is stopped at the end, whatever
    /// the end is.
    pub fn identify(&mut self) -> Result<Found, Failure> {
        let result = self.start();
        if let Err(failure) = result {
            self.tell(failure);
        }
        self.engine.mute();
        self.engine.stop_card_clock();
        result
    }

    fn step(&self, name: &str) {
        self.engine.p.log(format_args!("sdio: step {name}"));
    }

    fn tell(&self, failure: Failure) {
        let p = &self.engine.p;
        let (present, host, clock, host2) = (
            p.read32(PRESENT),
            p.read32(HOST),
            p.read32(CLOCK),
            p.read32(HOST2),
        );
        p.log(format_args!(
            "sdio: failed: {failure:?}: PRESENT {present:#010x} HOST {host:#010x} CLOCK {clock:#010x} HOST2 {host2:#010x}"
        ));
    }

    /// Runs the operation in work to its end.
    fn wait(&mut self) -> Result<[u32; 4], Fault> {
        loop {
            if let Some(result) = self.engine.advance(&mut Rules) {
                return result;
            }
            let now = self.engine.p.now_ns();
            self.engine.p.idle(self.engine.wake(now));
        }
    }

    fn command(&mut self, cmd: Cmd) -> Result<[u32; 4], Fault> {
        self.engine.send(cmd);
        self.wait()
    }

    fn pause(&mut self, ns: u64) {
        self.engine.pause(ns);
        // A pause ends and has no fault.
        let _ = self.wait();
    }

    fn start(&mut self) -> Result<Found, Failure> {
        self.step("controller");
        self.engine.probe(0).map_err(|unfit| match unfit {
            Unfit::NoAdma | Unfit::NoBaseClock | Unfit::AddressReach => Failure::Controller,
        })?;
        self.step("reset all");
        self.engine.reset_all();
        self.wait().map_err(|_| Failure::ResetStuck)?;
        self.step("status enables and host defaults");
        self.engine.enable_status();
        self.engine.host_defaults();
        if self.config.cfg {
            self.step("cfg");
            self.cfg()?;
        }
        self.step("power 3.3 V");
        if !cfg!(feature = "break-reset-no-restore") {
            self.engine.power_33();
        }
        self.step("400 kHz");
        self.engine.set_clock(SLOW_HZ);
        self.wait().map_err(|_| Failure::ClockStuck)?;
        self.pause(SETTLE_NS);
        self.step("lines");
        let present = self.engine.p.read32(PRESENT);
        let high = PS_CMD_LEVEL | PS_DAT;
        if present & high != high {
            return Err(Failure::Lines(present));
        }
        let ocr = self.select()?;
        self.recognise(ocr)
    }

    /// The words of the block of the board: read, changed in the named bits alone, read back.
    fn cfg(&mut self) -> Result<(), Failure> {
        let p = &self.engine.p;
        let present = (p.cfg_read32(CFG_PRESENT) | CFG_PRESENT_SET) & !CFG_PRESENT_CLEAR;
        let mode = p.cfg_read32(CFG_MODE) | CFG_MODE_SD;
        p.cfg_write32(CFG_PRESENT, present);
        p.cfg_write32(CFG_MODE, mode);
        let read = (p.cfg_read32(CFG_PRESENT), p.cfg_read32(CFG_MODE));
        if read != (present, mode) {
            return Err(Failure::Cfg {
                present: read.0,
                mode: read.1,
            });
        }
        Ok(())
    }

    fn send_op_cond(&mut self, arg: u32) -> Result<u32, Fault> {
        self.command(Cmd::new(5, arg, Response::R4))
            .map(|response| response[0])
    }

    /// CMD5, CMD3 and CMD7: the card is selected. Its conditions come back.
    fn select(&mut self) -> Result<u32, Failure> {
        self.step("CMD5");
        // A card may miss the first command; the engine has reset the lines by then.
        let first = match self.send_op_cond(0) {
            Ok(ocr) => ocr,
            Err(Fault::ResetStuck) => return Err(Failure::ResetStuck),
            Err(_) => self.send_op_cond(0).map_err(|fault| match fault {
                Fault::ResetStuck => Failure::ResetStuck,
                _ => Failure::NoAnswer,
            })?,
        };
        let window = first & WINDOW_33;
        if window == 0 {
            return Err(Failure::Voltage(first));
        }
        self.step("CMD5 until ready");
        let deadline = self.engine.p.now_ns() + READY_NS;
        let ocr = loop {
            let ocr = self.send_op_cond(window).map_err(|_| Failure::Command(5))?;
            if ocr & OCR_READY != 0 {
                break ocr;
            }
            if !cfg!(feature = "break-sdio-no-limit") && self.engine.expired(deadline) {
                return Err(Failure::NotReady);
            }
            self.pause(READY_PAUSE_NS);
        };
        self.step("CMD3");
        let response = self
            .command(Cmd::new(3, 0, Response::R6))
            .map_err(|_| Failure::Command(3))?;
        if response[0] & R6_ERRORS != 0 || response[0] >> 16 == 0 {
            return Err(Failure::Command(3));
        }
        let rca = response[0] >> 16;
        self.step("CMD7");
        self.command(Cmd::new(7, rca << 16, Response::R1b))
            .map_err(|_| Failure::Command(7))?;
        Ok(ocr)
    }

    /// One register of a function by CMD52: a read, or a write of `value`.
    fn register(&mut self, function: u32, address: u32, value: Option<u8>) -> Result<u8, Failure> {
        let write = u32::from(value.is_some()) << 31;
        let arg =
            write | (function << 28) | ((address & 0x1_FFFF) << 9) | u32::from(value.unwrap_or(0));
        let response = self
            .command(Cmd::new(52, arg, Response::R5))
            .map_err(|_| Failure::Command(52))?;
        let flags = response[0] & R5_ERRORS;
        if flags != 0 {
            return Err(Failure::Flags(flags));
        }
        Ok(response[0] as u8)
    }

    /// The maker and the device of the common information structure (SDIO 16).
    fn maker_and_device(&mut self) -> Result<(u16, u16), Failure> {
        let mut at = 0;
        for i in 0..3 {
            at |= u32::from(self.register(0, CCCR_CIS + i, None)?) << (8 * i);
        }
        for _ in 0..CIS_TUPLES {
            if !CIS_AREA.contains(&at) {
                break;
            }
            let code = self.register(0, at, None)?;
            if code == TUPLE_END {
                break;
            }
            // The null tuple is one byte and has no link.
            if code == 0 {
                at += 1;
                continue;
            }
            let link = self.register(0, at + 1, None)?;
            if code == TUPLE_MANFID && link >= 4 {
                let mut b = [0; 4];
                for (i, byte) in (0..).zip(&mut b) {
                    *byte = self.register(0, at + 2 + i, None)?;
                }
                return Ok((
                    u16::from_le_bytes([b[0], b[1]]),
                    u16::from_le_bytes([b[2], b[3]]),
                ));
            }
            if link == TUPLE_END {
                break;
            }
            at += 2 + u32::from(link);
        }
        Err(Failure::Structure)
    }

    fn enable_function_1(&mut self) -> Result<(), Failure> {
        let enabled = self.register(0, CCCR_ENABLE, None)?;
        self.register(0, CCCR_ENABLE, Some(enabled | FUNCTION_1))?;
        let deadline = self.engine.p.now_ns() + READY_NS;
        while self.register(0, CCCR_READY, None)? & FUNCTION_1 == 0 {
            if self.engine.expired(deadline) {
                return Err(Failure::Function);
            }
            self.pause(READY_PAUSE_NS);
        }
        Ok(())
    }

    /// The four bytes of the chip word through the window of function 1.
    fn chip_word(&mut self) -> Result<[u8; 4], Failure> {
        let window = [
            ((CHIP_BASE >> 8) & 0x80) as u8,
            (CHIP_BASE >> 16) as u8,
            (CHIP_BASE >> 24) as u8,
        ];
        for (i, byte) in (0..).zip(window) {
            self.register(1, WINDOW_LOW + i, Some(byte))?;
        }
        let mut word = [0; 4];
        for (i, byte) in (0..).zip(&mut word) {
            *byte = self.register(1, ACCESS_4 + i, None)?;
        }
        Ok(word)
    }

    fn recognise(&mut self, ocr: u32) -> Result<Found, Failure> {
        self.step("information structure");
        let (maker, device) = self.maker_and_device()?;
        self.engine.p.log(format_args!(
            "sdio: maker {maker:#06x} device {device:#06x}"
        ));
        if (maker, device) != (MAKER, DEVICE) {
            return Err(Failure::Other { maker, device });
        }
        self.step("function 1");
        self.enable_function_1()?;
        self.step("chip word");
        let word = match self.chip_word() {
            Ok(bytes) if u32::from_le_bytes(bytes) == CHIP_WORD => Word::Expected,
            Ok(bytes) => Word::Other(bytes),
            Err(_) => Word::Failed,
        };
        self.engine
            .p
            .log(format_args!("sdio: chip word: {word:02x?}"));
        Ok(Found {
            maker,
            device,
            functions: ((ocr >> 28) & 7) as u8,
            word,
        })
    }
}

#[cfg(test)]
#[path = "sdio_tests.rs"]
mod tests;
