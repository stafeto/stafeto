// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! An SDIO card behind the controller (SDIO Simplified Specification 3.00): the start of the
//! host and the card, the recognition of the radio chip of a Raspberry Pi 5 with CMD52, and
//! transfers on the chip's bus with CMD53, all with no DMA. What is built here sends through the
//! engine of the crate and has no way to the commands of a memory card: the gate before the
//! command register lets CMD3, CMD5, CMD7, CMD52 and CMD53 through, and of CMD53 only a block
//! of at most 64 bytes inside one window of the bus, whose writes fall into what the owner
//! opened (`Open`).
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

use crate::engine::{
    Cmd, Engine, Fault, MS, PIO_BYTES, Pio, Platform, Protocol, Region, Response, SEC, Unfit,
};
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
pub const DEVICE: u16 = 0x4345;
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
const FUNCTION_2: u8 = 1 << 2;
/// Where an information structure may lie, and the most tuples and bytes that are read of it.
const CIS_AREA: core::ops::Range<u32> = 0x1000..0x18000;
const CIS_TUPLES: usize = 32;
const TUPLE_MANFID: u8 = 0x20;
const TUPLE_END: u8 = 0xFF;

/// The window of the backplane in function 1, three bytes of its address.
const WINDOW_LOW: u32 = 0x1000A;
/// The sleep register of function 1.
const SLEEP_CSR: u32 = 0x1001F;
/// The clock register of function 1 and its bit that keeps the fast clock on.
const CLOCK_CSR: u32 = 0x1000E;
const FORCE_HT: u8 = 0x02;
const CHIP_BASE: u32 = 0x1800_0000;
/// Set in an address of function 1 for an access of 4 bytes of the backplane.
const ACCESS_4: u32 = 0x8000;

/// The bytes one CMD53 carries at most.
pub const PIECE: usize = PIO_BYTES;
/// The clock of the transfers: the most a card of the default speed takes.
const FAST_HZ: u64 = 25_000_000;
/// A window of the chip's bus covers this many bytes.
const WINDOW_BYTES: u32 = 0x8000;
/// The two bytes of the block size of function 2 (SDIO 6.10) with their values for 512.
const BLOCK_SIZE_2: [(u32, u8); 2] = [(0x210, 0x00), (0x211, 0x02)];
/// The most bytes a frame that is written has.
pub const FRAME_SPAN: u32 = 2048;
/// The registers `Open` holds.
pub const REGISTERS: usize = 16;

/// The error flags of R5 (SDIO 5.2): bad CRC, illegal command, general error, function number,
/// out of range.
const R5_ERRORS: u32 = 0xCB00;
/// The error bits of the R6 of CMD3.
const R6_ERRORS: u32 = 0xE000;
/// The error bits of the R1 of CMD7.
const R1_ERRORS: u32 = (1 << 23) | (1 << 22) | (1 << 19);

/// The commands of an SDIO card that this module sends.
const SDIO_COMMANDS: [u8; 5] = [3, 5, 7, 52, 53];

/// The registers a board is known to show when the controller is ready for its first command.
/// A start that reads others stops there, before CMD5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expect {
    /// The two words of the capabilities.
    pub caps: [u32; 2],
    /// The words of the block of the board, as they are found and as they read back.
    pub cfg_before: [u32; 2],
    pub cfg_after: [u32; 2],
    /// Host Control 1 with the power (at 3.3 V, with the DMA choice of the crate) and the
    /// block gap byte 0x2A above them.
    pub host: u32,
    /// The clock register at 400 kHz, and after the card's clock is stopped.
    pub clock: u32,
    pub clock_stopped: u32,
}

/// The Raspberry Pi 5 of the design. The capabilities and the words of the block as the
/// read-only probe read them, the rest as the runs of this driver on the board printed them.
pub const PI5: Expect = Expect {
    caps: [0x55EE_C832, 0x8000_A527],
    cfg_before: [0x4000_3C03, 0],
    cfg_after: [0x8000_3C03, 0x2],
    // Bit 7 of the byte 0x2A is set on the board, before and after a Reset All, and stays as
    // found. It is most likely the enable of the boot acknowledge of eMMC (its reset value
    // 0x80 is an inference from AMD's UG1087; no text of Broadcom says it). The card's
    // controller of the board shows the same bit. The other bits of the byte matter for CMD53.
    host: 0x0080_0F10,
    clock: 0x0003_FA07,
    clock_stopped: 0x0003_FA03,
};

/// The choices of the owner.
#[derive(Clone, Copy, Debug, Default)]
pub struct Config {
    /// The status bits of commands and errors raise the interrupt line.
    pub irq: bool,
    /// The board has the block of `Bus`. A machine without it has no such words.
    pub cfg: bool,
    /// What the registers must read on the way.
    pub expect: Option<Expect>,
}

/// What ended a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// No answer, by the controller's clock or by the platform's.
    Timeout,
    /// An answer with a wrong CRC.
    Crc,
    /// Both at once, a conflict on the command line: the error bits as read.
    Conflict(u32),
    /// The controller saw the card leave.
    Removed,
    /// Other error bits of the interrupt status.
    Host(u32),
    /// Error bits of the card status.
    Card(u32),
    /// A reset of the lines did not end.
    ResetStuck,
    ClockStuck,
}

impl From<Fault> for Cause {
    fn from(fault: Fault) -> Cause {
        match fault {
            Fault::Timeout => Cause::Timeout,
            Fault::Host(bits)
                if bits & (ERR_CMD_TIMEOUT | ERR_CMD_CRC) == ERR_CMD_TIMEOUT | ERR_CMD_CRC =>
            {
                Cause::Conflict(bits)
            }
            Fault::Host(bits) if bits & ERR_CMD_TIMEOUT != 0 => Cause::Timeout,
            Fault::Host(bits) if bits & ERR_CMD_CRC != 0 => Cause::Crc,
            Fault::Host(bits) => Cause::Host(bits),
            Fault::Removed => Cause::Removed,
            Fault::Card(bits) => Cause::Card(bits),
            Fault::ResetStuck => Cause::ResetStuck,
            Fault::ClockStuck => Cause::ClockStuck,
        }
    }
}

/// Why the card was not recognised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The controller has no ADMA2 or gives no base clock.
    Controller,
    /// A software reset did not end. Nothing is retried.
    ResetStuck,
    ClockStuck,
    /// The lines still carry 1.8 V after a reset of the whole controller: Host Control 2.
    Signal18(u32),
    /// The bus does not show power at 3.3 V: Host Control 1 and the power.
    Power(u32),
    /// The words of the block of the board did not keep what was written: these they read.
    Cfg {
        present: u32,
        mode: u32,
    },
    /// A line of the bus is low with the power on: the present state word.
    Lines(u32),
    /// A register reads another value than the board is known to show (`Expect`).
    Unexpected {
        what: &'static str,
        found: u32,
    },
    /// CMD5 has no answer, twice: what ended the second.
    NoAnswer(Cause),
    /// The card takes no voltage of this host: its OCR.
    Voltage(u32),
    /// The card did not become ready in its time.
    NotReady,
    /// A command failed.
    Command(u8, Cause),
    /// The answer of a command says no: the command and the word.
    Answer(u8, u32),
    /// The flags of an R5 of CMD52.
    Flags(u32),
    /// Function 1 did not become ready in its time.
    Function,
    /// The information structure names no maker and device inside its bounds.
    Structure,
    /// The gate refused a transfer at this address of the chip's bus.
    Refused {
        address: u32,
    },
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
    Failed(Failure),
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

/// What CMD53 may write on the chip's bus. Nothing is open at the start, and reads are free.
#[derive(Clone, Copy, Debug, Default)]
pub struct Open {
    /// The memory of the chip: where it begins and its size.
    pub memory: (u32, u32),
    /// Registers of 4 bytes, each written alone. Zero is an empty place.
    pub registers: [u32; REGISTERS],
    /// Address 0, where the reset vector of the firmware goes, with 4 bytes alone.
    pub vector: bool,
    /// The enable of function 2 beside function 1.
    pub function2: bool,
    /// The one value the sleep register of function 1 may be given.
    pub keep_awake: Option<u8>,
    /// The one value with the force HT bit the clock register of function 1 may be given.
    pub force_ht: Option<u8>,
    /// The address of the chip's bus whose window carries the frames of function 2, the base
    /// of the common core. The enable of function 2 opens them with it.
    pub frames: Option<u32>,
    /// The block size of function 2, 512 bytes, may be written.
    pub block_size: bool,
}

impl Open {
    /// Whether `len` bytes at `address` of the bus may be written.
    fn allows(&self, address: u32, len: u32) -> bool {
        let (base, size) = self.memory;
        let in_memory = address >= base
            && u64::from(address) + u64::from(len) <= u64::from(base) + u64::from(size);
        let register = len == 4 && address != 0 && self.registers.contains(&address);
        let vector =
            self.vector && address == 0 && (len == 4 || cfg!(feature = "break-sdio-vector-long"));
        in_memory || register || vector || cfg!(feature = "break-sdio-memory-open")
    }
}

/// Whether the argument of CMD53 is a block of the bus that the window `base` may carry: a byte
/// transfer of function 1 with a rising address, and a write into what is `open`.
fn may_extend(arg: u32, base: u32, open: &Open) -> bool {
    let write = arg >> 31 != 0;
    let (function, block, rising) = ((arg >> 28) & 7, (arg >> 27) & 1, (arg >> 26) & 1);
    let (address, count) = ((arg >> 9) & 0x1_FFFF, arg & 0x1FF);
    let inside = address >= ACCESS_4
        && (address + count <= ACCESS_4 + WINDOW_BYTES || cfg!(feature = "break-sdio-window-open"));
    let shaped = block == 0
        && count != 0
        && count as usize <= PIECE
        && count.is_multiple_of(4)
        && address.is_multiple_of(4)
        && inside;
    let at = base.wrapping_add(address.wrapping_sub(ACCESS_4));
    shaped
        && match function {
            1 => rising == 1 && (!write || open.allows(at, count)),
            // A frame is read at one address and written from it on.
            2 => {
                cfg!(feature = "break-sdio-frames-open")
                    || open.function2
                        && open.frames.is_some_and(|frames| {
                            let end = u64::from(frames) + u64::from(FRAME_SPAN);
                            if write {
                                rising == 1
                                    && at >= frames
                                    && u64::from(at) + u64::from(count) <= end
                            } else {
                                rising == 0 && at == frames
                            }
                        })
            }
            _ => false,
        }
}

/// Whether the argument of CMD52 reads, or writes one of the registers the driver writes: the
/// enable of function 1 with its bit alone, or with function 2 once that is `open`, and the
/// registers of function 1 from the window of the backplane on.
fn may_write(arg: u32, open: &Open) -> bool {
    if arg >> 31 == 0 {
        return true;
    }
    let (function, address) = ((arg >> 28) & 7, (arg >> 9) & 0x1_FFFF);
    match function {
        0 => {
            let second = open.function2 || cfg!(feature = "break-sdio-function2-open");
            let blocks = open.block_size
                && (BLOCK_SIZE_2.contains(&(address, arg as u8))
                    || cfg!(feature = "break-sdio-block-open")
                        && BLOCK_SIZE_2.iter().any(|&(at, _)| at == address));
            blocks
                || address == CCCR_ENABLE
                    && (arg as u8 == FUNCTION_1 || second && arg as u8 == FUNCTION_1 | FUNCTION_2)
        }
        1 => {
            let forces = address == CLOCK_CSR && arg as u8 & FORCE_HT != 0;
            (WINDOW_LOW..WINDOW_LOW + 6).contains(&address)
                && (!forces
                    || open.force_ht == Some(arg as u8)
                    || cfg!(feature = "break-sdio-force-ht-open"))
                || address == SLEEP_CSR
                    && (open.keep_awake == Some(arg as u8)
                        || cfg!(feature = "break-sdio-awake-open"))
        }
        _ => false,
    }
}

/// What an SDIO card says about the engine's commands. No command is an application command and
/// none moves data here.
#[derive(Default)]
struct Rules {
    /// The three bytes of the window of the bus as they were last sent.
    window: [u8; 3],
    open: Open,
}

impl Rules {
    /// The address of the chip's bus the window begins at.
    fn base(&self) -> u32 {
        let [low, middle, high] = self.window;
        (u32::from(low & 0x80) << 8) | (u32::from(middle) << 16) | (u32::from(high) << 24)
    }

    /// Whether the command may reach the card.
    fn permits(&self, cmd: &Cmd) -> bool {
        let shape = match cmd.index {
            52 => {
                cmd.pio.is_none()
                    && (cfg!(feature = "break-sdio-write-open") || may_write(cmd.arg, &self.open))
            }
            53 => cmd.pio.is_some_and(|pio| {
                let read = cmd.arg >> 31 == 0;
                pio.read == read
                    && u32::from(pio.len) == cmd.arg & 0x1FF
                    && may_extend(cmd.arg, self.base(), &self.open)
            }),
            _ => cmd.pio.is_none(),
        };
        SDIO_COMMANDS.contains(&cmd.index) && cmd.data.is_none() && shape
    }
}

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
        self.permits(cmd)
    }

    fn issued(&mut self, _p: &P, cmd: &Cmd) {
        let (write, function) = (cmd.arg >> 31, (cmd.arg >> 28) & 7);
        let address = (cmd.arg >> 9) & 0x1_FFFF;
        if cmd.index == 52
            && write == 1
            && function == 1
            && let Some(byte) = address
                .checked_sub(WINDOW_LOW)
                .and_then(|i| self.window.get_mut(i as usize))
        {
            *byte = cmd.arg as u8;
        }
    }

    #[cfg(feature = "diagnose")]
    fn fault(&mut self, _p: &P, _after_ns: u64, _index: u8, _fault: Fault) {}
}

fn failed(index: u8, fault: Fault) -> Failure {
    match fault {
        Fault::ResetStuck => Failure::ResetStuck,
        fault => Failure::Command(index, fault.into()),
    }
}

pub struct Sdio<P: Bus> {
    engine: Engine<P>,
    config: Config,
    rules: Rules,
    /// The clock was raised: the register after its stop is another than the board's start.
    fast: bool,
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
            rules: Rules::default(),
            fast: false,
        }
    }

    /// Starts the host and the card and reads what the chip is. The owner has raised the power
    /// of the chip and waited for it. The clock of the card is stopped at the end, whatever
    /// the end is.
    pub fn identify(&mut self) -> Result<Found, Failure> {
        self.session(|_, _| Ok(())).map(|(found, ())| found)
    }

    /// As `identify`, with `work` on the card while it is up: function 1 is on, and the
    /// window of the bus and CMD53 are ready for it (`read_bus`, `write_bus`).
    pub fn session<T>(
        &mut self,
        work: impl FnOnce(&mut Self, &Found) -> Result<T, Failure>,
    ) -> Result<(Found, T), Failure> {
        let mut result = self.start().and_then(|found| {
            self.engine.enable_buffer_status();
            work(self, &found).map(|done| (found, done))
        });
        if let Err(failure) = result {
            self.tell(failure);
        }
        self.engine.mute();
        self.engine.stop_card_clock();
        let clock = self.engine.p.read32(CLOCK);
        self.engine
            .p
            .log(format_args!("sdio: CLOCK after the stop {clock:#010x}"));
        if let Some(expect) = self.config.expect
            && result.is_ok()
            && !self.fast
            && clock != expect.clock_stopped
        {
            let failure = Failure::Unexpected {
                what: "CLOCK after the stop",
                found: clock,
            };
            self.tell(failure);
            result = Err(failure);
        }
        result
    }

    /// Raises the clock of the card for the transfers of `work`. The recognition runs at
    /// 400 kHz; one data line stays.
    pub fn fast_clock(&mut self) -> Result<(), Failure> {
        self.step("25 MHz");
        self.fast = true;
        self.engine.set_clock(FAST_HZ);
        self.wait().map_err(|_| Failure::ClockStuck)?;
        Ok(())
    }

    /// What CMD53 may write from now on.
    pub fn open(&mut self, open: Open) {
        self.rules.open = open;
    }

    /// One register of a function by CMD52, within what the gate lets through.
    pub fn register_byte(
        &mut self,
        function: u32,
        address: u32,
        value: Option<u8>,
    ) -> Result<u8, Failure> {
        let write = u32::from(value.is_some()) << 31;
        let arg = write | (function << 28) | ((address & 0x1_FFFF) << 9);
        let arg = arg | u32::from(value.unwrap_or(0));
        if !self.rules.permits(&Cmd::new(52, arg, Response::R5)) {
            return Err(Failure::Refused { address });
        }
        self.register(function, address, value)
    }

    /// Reads `out` from the chip's bus at `address`. Both are multiples of 4.
    pub fn read_bus(&mut self, address: u32, out: &mut [u8]) -> Result<(), Failure> {
        let mut at = address;
        let mut done = 0;
        while done < out.len() {
            let len = self.piece(at, out.len() - done);
            self.extended(1, at, len, true)?;
            out[done..done + len].copy_from_slice(&self.engine.pio[..len]);
            done += len;
            at = at.wrapping_add(len as u32);
        }
        Ok(())
    }

    /// Writes `data` to the chip's bus at `address`, within what is open. Both are multiples
    /// of 4.
    pub fn write_bus(&mut self, address: u32, data: &[u8]) -> Result<(), Failure> {
        let mut at = address;
        let mut done = 0;
        while done < data.len() {
            let len = self.piece(at, data.len() - done);
            self.engine.pio[..len].copy_from_slice(&data[done..done + len]);
            self.extended(1, at, len, false)?;
            done += len;
            at = at.wrapping_add(len as u32);
        }
        Ok(())
    }

    /// Reads the next bytes of the frames of function 2 into `out`, a multiple of 4. Each
    /// piece is read at the one address, and the chip goes on in its frame.
    pub fn read_frame(&mut self, out: &mut [u8]) -> Result<(), Failure> {
        let frames = self.frames()?;
        for piece in out.chunks_mut(PIECE) {
            self.extended(2, frames, piece.len(), true)?;
            piece.copy_from_slice(&self.engine.pio[..piece.len()]);
        }
        Ok(())
    }

    /// Writes one frame of function 2, a multiple of 4 of at most `FRAME_SPAN` bytes.
    pub fn write_frame(&mut self, data: &[u8]) -> Result<(), Failure> {
        let frames = self.frames()?;
        for (at, piece) in (frames..).step_by(PIECE).zip(data.chunks(PIECE)) {
            self.engine.pio[..piece.len()].copy_from_slice(piece);
            self.extended(2, at, piece.len(), false)?;
        }
        Ok(())
    }

    fn frames(&self) -> Result<u32, Failure> {
        self.rules
            .open
            .frames
            .ok_or(Failure::Refused { address: 0 })
    }

    /// The bytes of the next piece: at most `PIECE`, and none past the window of `at`.
    fn piece(&self, at: u32, left: usize) -> usize {
        let room = (WINDOW_BYTES - at % WINDOW_BYTES) as usize;
        left.min(PIECE).min(room)
    }

    /// One CMD53 of `len` bytes of `function` at `address`, with the window moved to it first.
    fn extended(
        &mut self,
        function: u32,
        address: u32,
        len: usize,
        read: bool,
    ) -> Result<(), Failure> {
        let wanted = [
            ((address >> 8) & 0x80) as u8,
            (address >> 16) as u8,
            (address >> 24) as u8,
        ];
        for (i, (byte, now)) in (0..).zip(wanted.into_iter().zip(self.rules.window)) {
            if byte != now {
                self.register(1, WINDOW_LOW + i, Some(byte))?;
            }
        }
        let offset = ACCESS_4 | (address % WINDOW_BYTES);
        // The frames of function 2 are read at one address.
        let rising = u32::from(function == 1 || !read);
        let arg = (u32::from(!read) << 31)
            | (function << 28)
            | (rising << 26)
            | (offset << 9)
            | (len as u32 & 0x1FF);
        let mut cmd = Cmd::new(53, arg, Response::R5);
        cmd.pio = Some(Pio {
            len: len as u16,
            read,
        });
        if !self.rules.permits(&cmd) {
            return Err(Failure::Refused { address });
        }
        let response = self.command(cmd).map_err(|fault| failed(53, fault))?;
        let flags = response[0] & R5_ERRORS;
        if flags != 0 {
            return Err(Failure::Flags(flags));
        }
        Ok(())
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
            if let Some(result) = self.engine.advance(&mut self.rules) {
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
        let (caps, version) = (
            [self.engine.p.read32(CAPS), self.engine.p.read32(CAPS_1)],
            self.engine.p.read32(VERSION),
        );
        self.engine.p.log(format_args!(
            "sdio: capabilities {:#010x} {:#010x} version {version:#010x}",
            caps[0], caps[1]
        ));
        self.step("reset all");
        self.engine.reset_all();
        self.wait().map_err(|_| Failure::ResetStuck)?;
        // A removal latched before the reset may be read while its end is polled for.
        self.engine.forget_removal();
        let host2 = self.engine.p.read32(HOST2);
        if host2 & H2_SIGNAL_18 != 0 {
            return Err(Failure::Signal18(host2));
        }
        self.step("status enables and host defaults");
        self.engine.enable_status(false);
        self.engine.host_defaults();
        let mut cfg = None;
        if self.config.cfg {
            self.step("cfg");
            cfg = Some(self.cfg()?);
        }
        self.step("power 3.3 V");
        if !cfg!(feature = "break-reset-no-restore") {
            self.engine.power_33();
        }
        let host = self.engine.p.read32(HOST);
        if host & (HC_POWER | HC_VOLTS_33) != HC_POWER | HC_VOLTS_33 {
            return Err(Failure::Power(host));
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
        let (host, clock) = (self.engine.p.read32(HOST), self.engine.p.read32(CLOCK));
        self.engine.p.log(format_args!(
            "sdio: before CMD5: HOST {host:#010x} CLOCK {clock:#010x} PRESENT {present:#010x}"
        ));
        self.compare(caps, cfg, host, clock)?;
        let ocr = self.select()?;
        self.recognise(ocr)
    }

    /// Holds what was read against what the board is known to show.
    fn compare(
        &self,
        caps: [u32; 2],
        cfg: Option<[[u32; 2]; 2]>,
        host: u32,
        clock: u32,
    ) -> Result<(), Failure> {
        let Some(expect) = self.config.expect else {
            return Ok(());
        };
        if cfg!(feature = "break-sdio-no-expect") {
            return Ok(());
        }
        let [before, after] = cfg.map_or([[None; 2]; 2], |words| words.map(|w| w.map(Some)));
        let rows = [
            ("capabilities", Some(caps[0]), expect.caps[0]),
            ("capabilities 1", Some(caps[1]), expect.caps[1]),
            ("cfg 0x00", before[0], expect.cfg_before[0]),
            ("cfg 0x44", before[1], expect.cfg_before[1]),
            ("cfg 0x00 written", after[0], expect.cfg_after[0]),
            ("cfg 0x44 written", after[1], expect.cfg_after[1]),
            ("HOST", Some(host), expect.host),
            ("CLOCK", Some(clock), expect.clock),
        ];
        for (what, found, wanted) in rows {
            if let Some(found) = found
                && found != wanted
            {
                return Err(Failure::Unexpected { what, found });
            }
        }
        Ok(())
    }

    /// The words of the block of the board: read, changed in the named bits alone, read back.
    /// The words as found and as read back come back.
    fn cfg(&mut self) -> Result<[[u32; 2]; 2], Failure> {
        let p = &self.engine.p;
        let before = (p.cfg_read32(CFG_PRESENT), p.cfg_read32(CFG_MODE));
        let present = (before.0 | CFG_PRESENT_SET) & !CFG_PRESENT_CLEAR;
        let mode = before.1 | CFG_MODE_SD;
        p.cfg_write32(CFG_PRESENT, present);
        p.cfg_write32(CFG_MODE, mode);
        let read = (p.cfg_read32(CFG_PRESENT), p.cfg_read32(CFG_MODE));
        p.log(format_args!(
            "sdio: cfg {:#010x} {:#010x}, written and read back {:#010x} {:#010x}",
            before.0, before.1, read.0, read.1
        ));
        // The other bits of the words are the board's own and may move.
        if read.0 & (CFG_PRESENT_SET | CFG_PRESENT_CLEAR) != CFG_PRESENT_SET
            || read.1 & CFG_MODE_SD == 0
        {
            return Err(Failure::Cfg {
                present: read.0,
                mode: read.1,
            });
        }
        Ok([[before.0, before.1], [read.0, read.1]])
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
                fault => Failure::NoAnswer(fault.into()),
            })?,
        };
        self.engine.p.log(format_args!("sdio: OCR {first:#010x}"));
        let mut last = first;
        let window = first & WINDOW_33;
        if window == 0 {
            return Err(Failure::Voltage(first));
        }
        self.step("CMD5 until ready");
        let deadline = self.engine.p.now_ns() + READY_NS;
        let ocr = loop {
            let ocr = self
                .send_op_cond(window)
                .map_err(|fault| failed(5, fault))?;
            if ocr != last {
                self.engine.p.log(format_args!("sdio: OCR {ocr:#010x}"));
                last = ocr;
            }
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
            .map_err(|fault| failed(3, fault))?;
        self.engine
            .p
            .log(format_args!("sdio: CMD3 answer {:#010x}", response[0]));
        if response[0] & R6_ERRORS != 0 || response[0] >> 16 == 0 {
            return Err(Failure::Answer(3, response[0]));
        }
        let rca = response[0] >> 16;
        self.step("CMD7");
        self.command(Cmd::new(7, rca << 16, Response::R1b))
            .map_err(|fault| failed(7, fault))?;
        Ok(ocr)
    }

    /// One register of a function by CMD52: a read, or a write of `value`.
    fn register(&mut self, function: u32, address: u32, value: Option<u8>) -> Result<u8, Failure> {
        let write = u32::from(value.is_some()) << 31;
        let arg =
            write | (function << 28) | ((address & 0x1_FFFF) << 9) | u32::from(value.unwrap_or(0));
        let response = self
            .command(Cmd::new(52, arg, Response::R5))
            .map_err(|fault| failed(52, fault))?;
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
        // Function 1's bit alone: the card was just reset and has no other function on.
        self.register(0, CCCR_ENABLE, Some(FUNCTION_1))?;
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
            Err(failure) => Word::Failed(failure),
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
