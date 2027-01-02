// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The engine of the host controller: the clocks and dividers, the resets, the command with
//! its response and data, the ADMA2 table and the bound on every wait (SD Host Controller
//! Simplified Specification 4.20). It is private to the crate.

use crate::regs::*;
use core::fmt;

/// What the controller and the owner give the driver.
pub trait Platform {
    /// A 32-bit read of the register window.
    fn read32(&self, offset: u32) -> u32;
    fn write32(&self, offset: u32, value: u32);
    fn now_ns(&self) -> u64;
    /// `dmb oshst`: the stores to the descriptor come before the command that follows.
    fn wmb(&self);
    /// `dmb oshld`: the loads of a data block come after the status that said it was complete.
    fn rmb(&self);
    /// Writes back the lines of the cache over a part of the cells.
    fn clean(&self, va: usize, len: usize);
    /// Writes back and drops the lines of the cache over a part of the cells.
    fn clean_invalidate(&self, va: usize, len: usize);
    /// Waits for the interrupt or the time of `wake`. Only the reading of the partition table
    /// (`CardRead`) calls it; every other wait is the owner's.
    fn idle(&self, wake: Wake);
    fn log(&self, line: fmt::Arguments<'_>);
}

/// When the driver is to be polled again: at `at` of the clock, or before it when `irq` is set
/// and the controller interrupts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wake {
    pub at: u64,
    pub irq: bool,
}

/// A piece of memory the controller reads and writes: `len` bytes at `va` in the driver's space
/// that the controller addresses as `pa`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub va: usize,
    pub pa: u64,
    pub len: usize,
}

/// The first region, one page mapped uncached: the descriptor table at its start and the block
/// for what the card says about itself at `SCRATCH_AT`.
pub const TABLE_BYTES: usize = 4096;
pub const SCRATCH_AT: usize = 512;

pub(crate) const SEC: u64 = 1_000_000_000;
pub(crate) const MS: u64 = 1_000_000;
pub(crate) const US: u64 = 1_000;
pub(crate) const RESET_NS: u64 = 100 * MS;
pub(crate) const CLOCK_NS: u64 = 150 * MS;
pub(crate) const INHIBIT_NS: u64 = 100 * MS;
pub(crate) const COMMAND_NS: u64 = 100 * MS;
/// A response with busy.
pub(crate) const BUSY_NS: u64 = SEC;
/// The pause between the register reads of a wait that no interrupt ends.
pub(crate) const SPIN_NS: u64 = 10 * US;
pub(crate) const BUSY_PAUSE_NS: u64 = 100 * US;
/// From the enabling of the card's clock to the first command. A command sent right after it
/// reaches the card garbled (seen on a Raspberry Pi 5, stafeto#1616). CLK_STABLE says nothing about it.
pub(crate) const CARD_CLOCK_NS: u64 = MS;

/// Why an operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The clock of the platform ran out.
    Timeout,
    /// The card left the slot.
    Removed,
    /// Error bits of the interrupt status.
    Host(u32),
    /// Error bits of a card status.
    Card(u32),
    ResetStuck,
    ClockStuck,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Response {
    None,
    R1,
    R1b,
    R2,
    R3,
    /// The conditions of an SDIO card (CMD5): no CRC and no index.
    R4,
    /// The byte and the flags of an SDIO register (CMD52).
    R5,
    R6,
    R7,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Data {
    pub(crate) pa: u64,
    pub(crate) size: u16,
    pub(crate) blocks: u16,
    pub(crate) read: bool,
    /// The controller sends the stop itself after the last block (Auto CMD12, 2.2.5). A memory
    /// card takes it; an SDIO card does not. Set by the owner, for several blocks only.
    pub(crate) auto_stop: bool,
}

/// The bytes one transfer through the buffer port may carry.
pub(crate) const PIO_BYTES: usize = 64;

/// A transfer of one block of `len` bytes, a multiple of 4, that the processor moves through the
/// buffer port of the controller: no DMA.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Pio {
    pub(crate) len: u16,
    pub(crate) read: bool,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Cmd {
    pub(crate) index: u8,
    pub(crate) arg: u32,
    pub(crate) response: Response,
    /// An application command: the prefix of the protocol goes first.
    pub(crate) app: bool,
    pub(crate) data: Option<Data>,
    pub(crate) pio: Option<Pio>,
    /// The stop of a transfer (CMD12 of the recovery).
    pub(crate) abort: bool,
    /// Card status bits that are not an error here.
    pub(crate) ignore: u32,
    pub(crate) timeout: u64,
}

impl Cmd {
    pub(crate) fn new(index: u8, arg: u32, response: Response) -> Cmd {
        let timeout = match response {
            Response::R1b => BUSY_NS,
            _ => COMMAND_NS,
        };
        Cmd {
            index,
            arg,
            response,
            app: false,
            data: None,
            pio: None,
            abort: false,
            ignore: 0,
            timeout,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Run {
    pub(crate) cmd: Cmd,
    /// The prefix of an application command is in work.
    pub(crate) prefix: bool,
    pub(crate) phase: Phase,
    pub(crate) deadline: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Phase {
    /// Waits for the inhibit bits to clear.
    Inhibit,
    /// Waits for the status bits `need`.
    Wait {
        need: u32,
        seen: u32,
        checked: bool,
        /// The block of a transfer through the buffer port was moved.
        moved: bool,
    },
    /// Resets the lines after a fault.
    Clean(Fault),
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Op {
    None,
    Cmd(Run),
    Reset { deadline: u64 },
    Clock { deadline: u64 },
    Dat0 { deadline: u64 },
    Sleep { until: u64 },
}

/// What the owner of the engine decides about its commands: the card and the SDIO function
/// each say it for themselves, so the engine knows no command number of either.
pub(crate) trait Protocol<P: Platform> {
    /// The command that goes before an application command (`Cmd::app`).
    fn prefix(&self) -> Cmd;
    /// The fault when the answer to that command refuses the application command.
    fn prefix_refused(&self, response: u32) -> Option<Fault>;
    /// The fault of a response of type R1; `ignore` are the bits of `Cmd::ignore`.
    fn status(&mut self, status: u32, ignore: u32) -> Option<Fault>;
    /// The fault of the answer to the stop the controller sent after several blocks.
    fn stopped(&mut self, word: u32, read: bool) -> Option<Fault>;
    /// Whether the command may reach the command register.
    fn allows(&self, cmd: &Cmd) -> bool;
    /// Called once the command register was written.
    fn issued(&mut self, p: &P, cmd: &Cmd);
    /// A command failed, before the lines are reset.
    #[cfg(feature = "diagnose")]
    fn fault(&mut self, p: &P, after_ns: u64, index: u8, fault: Fault);
}

/// Why a controller cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unfit {
    NoAdma,
    NoBaseClock,
    AddressReach,
}

/// When the clock and the last command were set, for the lines of the feature `diagnose`.
#[cfg(feature = "diagnose")]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Timing {
    /// The reads of CLOCK until CLK_STABLE, of the last change of the clock.
    pub(crate) stable_reads: u32,
    /// When CLK_SD was last set, and when the last command was written.
    clock_on_at: u64,
    command_at: u64,
    /// From CLK_SD to the first command after it, of the last change of the clock.
    pub(crate) gap_ns: u64,
}

/// The controller with one operation in work.
pub(crate) struct Engine<P: Platform> {
    pub(crate) p: P,
    /// The status bits of commands and errors raise the interrupt line.
    irq: bool,
    /// The page of the descriptor table and the short data blocks.
    table: Region,
    op: Op,
    /// The word of the clock register: divisor, enables and the data timeout.
    clock: u32,
    base_hz: u64,
    clock_hz: u64,
    version: u32,
    address_64: bool,
    removed: bool,
    /// The block of the transfer through the buffer port in work: what goes out, or what came.
    pub(crate) pio: [u8; PIO_BYTES],
    #[cfg(feature = "diagnose")]
    timing: Timing,
}

impl<P: Platform> Engine<P> {
    pub(crate) fn new(p: P, irq: bool, table: Region) -> Engine<P> {
        Engine {
            p,
            irq,
            table,
            op: Op::None,
            clock: 0,
            base_hz: 0,
            clock_hz: 0,
            version: 0,
            address_64: false,
            removed: false,
            pio: [0; PIO_BYTES],
            #[cfg(feature = "diagnose")]
            timing: Timing::default(),
        }
    }

    pub(crate) fn clock_hz(&self) -> u64 {
        self.clock_hz
    }

    pub(crate) fn version(&self) -> u32 {
        self.version
    }

    pub(crate) fn address_64(&self) -> bool {
        self.address_64
    }

    /// A removal the controller saw.
    pub(crate) fn removed(&self) -> bool {
        self.removed
    }

    pub(crate) fn forget_removal(&mut self) {
        self.removed = false;
    }

    #[cfg(feature = "diagnose")]
    pub(crate) fn timing(&self) -> Timing {
        self.timing
    }

    /// The address of the block for short data, as the controller sees it.
    pub(crate) fn scratch_pa(&self) -> u64 {
        self.table.pa + SCRATCH_AT as u64
    }

    /// Reads what the controller is and prepares the clock register. `end` is the address past
    /// the last byte of DMA memory. The capabilities come back.
    pub(crate) fn probe(&mut self, end: u64) -> Result<u32, Unfit> {
        let caps = self.p.read32(CAPS);
        self.version = (self.p.read32(VERSION) >> 16) & 0xFF;
        if caps & CAP_ADMA2 == 0 {
            return Err(Unfit::NoAdma);
        }
        let mask = if self.version >= VERSION_3 {
            0xFF
        } else {
            0x3F
        };
        self.base_hz = u64::from((caps >> CAP_BASE_SHIFT) & mask) * 1_000_000;
        if self.base_hz == 0 {
            return Err(Unfit::NoBaseClock);
        }
        if end > 1 << 32 {
            if self.version < VERSION_3 || caps & CAP_64BIT_V3 == 0 {
                return Err(Unfit::AddressReach);
            }
            self.address_64 = true;
        }
        // The data timeout of the controller: at least 1 s when the capabilities name its
        // clock (2.2.26: a frequency of zero means unknown), else the longest one. The clock of
        // the platform bounds every wait either way.
        let unit = if caps & CAP_TIMEOUT_MHZ != 0 {
            1_000_000
        } else {
            1_000
        };
        let hz = u64::from(caps & CAP_TIMEOUT_FREQ) * unit;
        let counter = (0..TIMEOUT_MAX)
            .find(|n| hz != 0 && (1u64 << (13 + n)) >= hz)
            .unwrap_or(TIMEOUT_MAX);
        self.clock = (self.p.read32(CLOCK) & 0xFFFF) | (counter << TIMEOUT_SHIFT);
        Ok(caps)
    }

    /// No interrupt line; the status bits latch. `removal` is off for a chip soldered to the
    /// board: the controller may latch one when the detection of the card is changed.
    pub(crate) fn enable_status(&self, removal: bool) {
        self.p.write32(SIGNAL_ENABLE, 0);
        let removal = if removal { INT_REMOVAL } else { 0 };
        self.p
            .write32(STATUS_ENABLE, INT_COMMAND | INT_TRANSFER | removal | ERRORS);
    }

    /// Lets the buffer port tell of its blocks as well: for an owner that moves data by PIO.
    pub(crate) fn enable_buffer_status(&self) {
        let enabled = self.p.read32(STATUS_ENABLE);
        self.p
            .write32(STATUS_ENABLE, enabled | INT_BUFFER_READ | INT_BUFFER_WRITE);
    }

    /// No interrupt while the lines are reset; the status bits latch.
    pub(crate) fn reset_lines(&mut self) {
        self.enable_status(true);
        self.reset(RESET_CMD | RESET_DAT);
    }

    /// No interrupt from here on.
    pub(crate) fn mute(&self) {
        self.p.write32(SIGNAL_ENABLE, 0);
    }

    /// One bit of bus, the low speed, ADMA2 and no preset; the power as the firmware left it.
    pub(crate) fn host_defaults(&mut self) {
        let host = self.p.read32(HOST) & !0xFF;
        let dma = if self.address_64 {
            HC_DMA_ADMA64
        } else {
            HC_DMA_ADMA32
        };
        self.p.write32(HOST, host | dma);
        let clear = H2_PRESET | H2_VERSION4 | H2_ADDRESS_64 | H2_ADMA2_26 | H2_TUNING | H2_UHS;
        self.p.write32(HOST2, self.p.read32(HOST2) & !clear);
        if self.irq {
            self.p.write32(
                SIGNAL_ENABLE,
                INT_COMMAND | INT_TRANSFER | INT_REMOVAL | ERRORS,
            );
        }
    }

    /// Resets the whole controller (3.2.2), with both clocks off: power, lines and the choices
    /// of the host are gone after it.
    pub(crate) fn reset_all(&mut self) {
        self.clock &= 0xF << TIMEOUT_SHIFT;
        // The clocks stop in a write of their own, before the reset starts (stafeto#1747).
        self.p.write32(CLOCK, self.clock);
        self.reset(RESET_ALL);
    }

    /// Turns the bus power on at 3.3 V.
    pub(crate) fn power_33(&self) {
        let host = self.p.read32(HOST) & !0xF00;
        self.p.write32(HOST, host | HC_VOLTS_33 | HC_POWER);
    }

    /// Stops the clock of the card.
    pub(crate) fn stop_card_clock(&mut self) {
        self.clock &= !CLK_SD;
        self.p.write32(CLOCK, self.clock);
    }

    /// Writes the clock register again: a slot without power stops the clock.
    pub(crate) fn restore_clock(&self) {
        self.p.write32(CLOCK, self.clock);
    }

    /// No operation is in work.
    pub(crate) fn is_idle(&self) -> bool {
        matches!(self.op, Op::None)
    }

    /// Forgets the operation in work.
    pub(crate) fn drop_op(&mut self) {
        self.op = Op::None;
    }

    /// Waits until DAT0 is free.
    pub(crate) fn wait_dat0(&mut self, deadline: u64) {
        self.op = Op::Dat0 { deadline };
    }

    /// When the operation in work is to be looked at again.
    pub(crate) fn wake(&self, now: u64) -> Wake {
        let at = |at, irq| Wake { at, irq };
        match self.op {
            Op::None => at(u64::MAX, false),
            Op::Sleep { until } => at(until, false),
            Op::Cmd(Run {
                phase: Phase::Wait { .. },
                deadline,
                ..
            }) if self.irq => at(deadline, true),
            // The busy of a card is long.
            Op::Dat0 { .. } => at(now + BUSY_PAUSE_NS, false),
            _ => at(now + SPIN_NS, false),
        }
    }

    pub(crate) fn signal_18(&self) -> bool {
        self.p.read32(HOST2) & H2_SIGNAL_18 != 0
    }

    pub(crate) fn scratch<const N: usize>(&self) -> [u8; N] {
        self.p.rmb();
        let mut out = [0; N];
        for (i, byte) in out.iter_mut().enumerate() {
            // SAFETY: the table region is a page of the owner's memory (`Region`, checked in
            // `first`) and `N` is at most a block, which fits after `SCRATCH_AT`.
            *byte = unsafe { ((self.table.va + SCRATCH_AT + i) as *const u8).read_volatile() };
        }
        out
    }

    /// A command that reads `size` bytes into the scratch block.
    pub(crate) fn read_scratch(&mut self, mut cmd: Cmd, size: u16, timeout: u64) {
        cmd.data = Some(Data {
            pa: self.scratch_pa(),
            size,
            blocks: 1,
            read: true,
            auto_stop: false,
        });
        cmd.timeout = timeout;
        self.send(cmd);
    }

    pub(crate) fn send(&mut self, cmd: Cmd) {
        let now = self.p.now_ns();
        self.op = Op::Cmd(Run {
            cmd,
            prefix: cmd.app,
            phase: Phase::Inhibit,
            deadline: now + INHIBIT_NS,
        });
    }

    pub(crate) fn reset(&mut self, bits: u32) {
        self.p.write32(CLOCK, self.clock | bits);
        self.op = Op::Reset {
            deadline: self.p.now_ns() + RESET_NS,
        };
    }

    pub(crate) fn pause(&mut self, ns: u64) {
        self.op = Op::Sleep {
            until: self.p.now_ns() + ns,
        };
    }

    /// Stops the card's clock, sets the divisor for at most `hz` and starts the internal clock
    /// (3.2.3). The card's clock starts once the internal one is stable.
    pub(crate) fn set_clock(&mut self, hz: u64) {
        let (field, actual) = if self.version >= VERSION_3 {
            // The 10-bit divided clock: the base clock over 2N, or the base clock itself.
            let n = if self.base_hz <= hz {
                0
            } else {
                self.base_hz.div_ceil(2 * hz).min(0x3FF)
            };
            let field = (((n & 0xFF) << 8) | ((n >> 8) << 6)) as u32;
            (field, self.base_hz / (2 * n).max(1))
        } else {
            // The 8-bit divided clock: a power of two up to 256.
            let d = (0..=8)
                .map(|i| 1u64 << i)
                .find(|d| self.base_hz / d <= hz)
                .unwrap_or(256);
            (((d / 2) << 8) as u32, self.base_hz / d)
        };
        self.clock_hz = actual;
        #[cfg(feature = "diagnose")]
        {
            self.timing.stable_reads = 0;
        }
        self.p.write32(CLOCK, self.clock & !CLK_SD);
        let timeout = self.clock & (0xF << TIMEOUT_SHIFT);
        self.clock = timeout | field | CLK_INTERNAL;
        self.p.write32(CLOCK, self.clock);
        self.op = Op::Clock {
            deadline: self.p.now_ns() + CLOCK_NS,
        };
    }

    /// Reads the status, keeps the mark of a removal and clears what was read.
    pub(crate) fn take_status(&mut self) -> u32 {
        let status = self.p.read32(STATUS);
        if status != 0 {
            self.p.write32(STATUS, status);
        }
        self.removed |= status & INT_REMOVAL != 0 && !cfg!(feature = "break-removal-ignored");
        status
    }

    pub(crate) fn expired(&self, deadline: u64) -> bool {
        !cfg!(feature = "break-wait-forever") && self.p.now_ns() >= deadline
    }

    /// The registers of a command, the command last.
    pub(crate) fn issue(&mut self, protocol: &impl Protocol<P>, cmd: &Cmd) {
        if !protocol.allows(cmd) {
            return;
        }
        // Status left over from before is not this command's.
        self.take_status();
        let mut mode = 0;
        let mut command = u32::from(cmd.index) << CMD_NUMBER_SHIFT;
        command |= match cmd.response {
            Response::None => 0,
            Response::R2 => CMD_RESP_136 | CMD_CRC,
            Response::R3 | Response::R4 => CMD_RESP_48,
            Response::R1 | Response::R5 | Response::R6 | Response::R7 => {
                CMD_RESP_48 | CMD_CRC | CMD_INDEX
            }
            Response::R1b => CMD_RESP_48_BUSY | CMD_CRC | CMD_INDEX,
        };
        if cmd.abort {
            command |= CMD_ABORT;
        }
        if let Some(data) = cmd.data {
            self.describe(data);
            self.p.write32(ADMA, self.descriptor_pa() as u32);
            self.p
                .write32(ADMA_HIGH, (self.descriptor_pa() >> 32) as u32);
            self.p
                .write32(BLOCK, u32::from(data.size) | (u32::from(data.blocks) << 16));
            command |= CMD_DATA;
            mode = MODE_DMA;
            if data.read {
                mode |= MODE_READ;
            }
            if data.blocks > 1 {
                mode |= MODE_MULTI | MODE_COUNT;
            }
            if data.auto_stop {
                mode |= MODE_AUTO_CMD12;
            }
        }
        if let Some(pio) = cmd.pio {
            self.p.write32(BLOCK, u32::from(pio.len) | (1 << 16));
            command |= CMD_DATA;
            if pio.read {
                mode = MODE_READ;
            }
        }
        self.p.write32(ARGUMENT, cmd.arg);
        self.p.write32(COMMAND, mode | (command << CMD_SHIFT));
    }

    fn descriptor_pa(&self) -> u64 {
        self.table.pa
    }

    /// The one line of the ADMA2 table: 8 bytes with 32-bit addresses, 12 with 64-bit ones.
    fn describe(&mut self, data: Data) {
        let len = u32::from(data.size) * u32::from(data.blocks);
        let words = [
            ADMA_TRAN_END | (len << 16),
            data.pa as u32,
            (data.pa >> 32) as u32,
        ];
        let used = if self.address_64 { 3 } else { 2 };
        for (i, word) in words.iter().take(used).enumerate() {
            // SAFETY: the table region is a page of the owner's memory, checked by the owner,
            // and the device does not read it: no transfer runs while a command is prepared.
            unsafe { ((self.table.va + 4 * i) as *mut u32).write_volatile(*word) };
        }
        if !cfg!(feature = "break-no-barrier") && !cfg!(feature = "break-late-barrier") {
            self.p.wmb();
        }
    }

    fn response(&self) -> [u32; 4] {
        core::array::from_fn(|i| self.p.read32(RESPONSE + 4 * i as u32))
    }

    /// The operation in progress: None while it waits.
    pub(crate) fn advance(
        &mut self,
        protocol: &mut impl Protocol<P>,
    ) -> Option<Result<[u32; 4], Fault>> {
        // A command takes the status itself; a wait of another kind only clears it.
        if !matches!(self.op, Op::Cmd(_)) {
            self.take_status();
        }
        let result = match self.op {
            Op::None => return None,
            Op::Sleep { until } => {
                if self.p.now_ns() < until {
                    return None;
                }
                Ok([0; 4])
            }
            Op::Reset { deadline } => {
                if self.p.read32(CLOCK) & RESETS == 0 {
                    Ok([0; 4])
                } else if self.expired(deadline) {
                    Err(Fault::ResetStuck)
                } else {
                    return None;
                }
            }
            Op::Clock { deadline } => {
                #[cfg(feature = "diagnose")]
                {
                    self.timing.stable_reads += 1;
                }
                if self.p.read32(CLOCK) & CLK_STABLE != 0 {
                    self.clock |= CLK_SD;
                    self.p.write32(CLOCK, self.clock);
                    #[cfg(feature = "diagnose")]
                    {
                        self.timing.clock_on_at = self.p.now_ns();
                    }
                    if cfg!(feature = "break-clock-at-once") {
                        Ok([0; 4])
                    } else {
                        self.pause(CARD_CLOCK_NS);
                        return None;
                    }
                } else if self.expired(deadline) {
                    Err(Fault::ClockStuck)
                } else {
                    return None;
                }
            }
            Op::Dat0 { deadline } => {
                let present = self.p.read32(PRESENT);
                if present & PS_DAT0 != 0 && present & (PS_DAT_INHIBIT | PS_DAT_ACTIVE) == 0 {
                    Ok([0; 4])
                } else if self.expired(deadline) {
                    Err(Fault::Timeout)
                } else {
                    return None;
                }
            }
            Op::Cmd(run) => return self.command(protocol, run),
        };
        self.op = Op::None;
        Some(result)
    }

    fn command(
        &mut self,
        protocol: &mut impl Protocol<P>,
        mut run: Run,
    ) -> Option<Result<[u32; 4], Fault>> {
        // The command on the wire: the prefix before an application command.
        let cmd = if run.prefix {
            protocol.prefix()
        } else {
            run.cmd
        };
        let fault = match run.phase {
            Phase::Inhibit => {
                let mut inhibit = PS_CMD_INHIBIT;
                let data = cmd.data.is_some() || cmd.pio.is_some();
                if (data || cmd.response == Response::R1b) && !cmd.abort {
                    inhibit |= PS_DAT_INHIBIT;
                }
                if self.p.read32(PRESENT) & inhibit == 0 {
                    self.issue(protocol, &cmd);
                    #[cfg(feature = "diagnose")]
                    self.issued_now();
                    if cfg!(feature = "break-late-barrier") {
                        self.p.wmb();
                    }
                    protocol.issued(&self.p, &cmd);
                    let mut need = INT_COMMAND;
                    if data || cmd.response == Response::R1b {
                        need |= INT_TRANSFER;
                    }
                    run.phase = Phase::Wait {
                        need,
                        seen: 0,
                        checked: false,
                        moved: false,
                    };
                    run.deadline = self.p.now_ns().saturating_add(cmd.timeout);
                    self.op = Op::Cmd(run);
                    return None;
                }
                self.expired(run.deadline).then_some(Fault::Timeout)
            }
            Phase::Wait {
                need,
                mut seen,
                mut checked,
                mut moved,
            } => {
                seen |= self.take_status();
                let mut fault = None;
                if seen & INT_COMMAND != 0
                    && !checked
                    && matches!(cmd.response, Response::R1 | Response::R1b)
                {
                    checked = true;
                    let status = self.p.read32(RESPONSE);
                    fault = protocol.status(status, cmd.ignore);
                }
                if self.removed {
                    fault = Some(Fault::Removed);
                } else if seen & ERRORS != 0 {
                    fault = Some(Fault::Host(seen & ERRORS));
                }
                if fault.is_none()
                    && !moved
                    && let Some(pio) = cmd.pio
                    && seen & INT_COMMAND != 0
                    && seen
                        & if pio.read {
                            INT_BUFFER_READ
                        } else {
                            INT_BUFFER_WRITE
                        }
                        != 0
                {
                    self.move_block(pio);
                    moved = true;
                }
                if fault.is_none() && seen & need == need && (cmd.pio.is_none() || moved) {
                    let response = self.response();
                    // The answer to Auto CMD12 lies in the last word (2.2.7), and no later
                    // status repeats its error bits: a controller of version 3.00 leaves
                    // them to the driver.
                    if let Some(data) = cmd.data
                        && data.auto_stop
                    {
                        fault = protocol.stopped(response[3], data.read);
                    }
                    if fault.is_some() {
                    } else if run.prefix {
                        fault = protocol.prefix_refused(response[0]);
                        if fault.is_none() {
                            run.prefix = false;
                            run.phase = Phase::Inhibit;
                            run.deadline = self.p.now_ns() + INHIBIT_NS;
                            self.op = Op::Cmd(run);
                            return None;
                        }
                    } else {
                        self.op = Op::None;
                        return Some(Ok(response));
                    }
                }
                if fault.is_none() && self.expired(run.deadline) {
                    fault = Some(Fault::Timeout);
                }
                if fault.is_none() {
                    run.phase = Phase::Wait {
                        need,
                        seen,
                        checked,
                        moved,
                    };
                    self.op = Op::Cmd(run);
                    return None;
                }
                fault
            }
            Phase::Clean(fault) => {
                if self.p.read32(CLOCK) & RESETS == 0 {
                    self.take_status();
                    self.op = Op::None;
                    return Some(Err(fault));
                }
                if self.expired(run.deadline) {
                    self.op = Op::None;
                    return Some(Err(Fault::ResetStuck));
                }
                return None;
            }
        };
        if let Some(fault) = fault {
            #[cfg(feature = "diagnose")]
            {
                let after = self.p.now_ns() - self.timing.command_at;
                protocol.fault(&self.p, after, cmd.index, fault);
            }
            let bits = if cfg!(feature = "break-reset-all") {
                RESET_ALL
            } else if cfg!(feature = "break-no-dat-reset") {
                RESET_CMD
            } else {
                RESET_CMD | RESET_DAT
            };
            self.p.write32(CLOCK, self.clock | bits);
            run.phase = Phase::Clean(fault);
            run.deadline = self.p.now_ns() + RESET_NS;
            self.op = Op::Cmd(run);
        }
        None
    }

    /// The block of a PIO transfer between the buffer port and `pio`.
    fn move_block(&mut self, pio: Pio) {
        for word in self.pio[..usize::from(pio.len)].as_chunks_mut::<4>().0 {
            if pio.read {
                *word = self.p.read32(BUFFER).to_le_bytes();
            } else {
                self.p.write32(BUFFER, u32::from_le_bytes(*word));
            }
        }
    }

    #[cfg(feature = "diagnose")]
    fn issued_now(&mut self) {
        let now = self.p.now_ns();
        self.timing.command_at = now;
        let clock_on_at = core::mem::take(&mut self.timing.clock_on_at);
        if clock_on_at != 0 {
            self.timing.gap_ns = now - clock_on_at;
        }
    }
}
