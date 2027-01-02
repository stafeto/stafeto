// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The engine of the host controller: the clocks and dividers, the resets, the command with
//! its response and data, the ADMA2 table and the bound on every wait (SD Host Controller
//! Simplified Specification 4.20). It is private to the crate.

#[cfg(feature = "diagnose")]
use crate::card::Mode;
use crate::card::{self, READING_COMMANDS, Sd};
use crate::regs::*;
use core::fmt;
use gpt::SECTOR;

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
    R6,
    R7,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Data {
    pub(crate) pa: u64,
    pub(crate) size: u16,
    pub(crate) blocks: u16,
    pub(crate) read: bool,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Cmd {
    pub(crate) index: u8,
    pub(crate) arg: u32,
    pub(crate) response: Response,
    /// CMD55 goes first.
    pub(crate) app: bool,
    pub(crate) data: Option<Data>,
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
            abort: false,
            ignore: 0,
            timeout,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Run {
    pub(crate) cmd: Cmd,
    /// CMD55 of an application command is in work.
    pub(crate) prefix: bool,
    pub(crate) phase: Phase,
    pub(crate) deadline: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Phase {
    /// Waits for the inhibit bits to clear.
    Inhibit,
    /// Waits for the status bits `need`.
    Wait { need: u32, seen: u32, checked: bool },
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

impl<P: Platform> Sd<P> {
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
            pa: self.table.pa + SCRATCH_AT as u64,
            size,
            blocks: 1,
            read: true,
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
            self.diag.stable_reads = 0;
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
    pub(crate) fn issue(&mut self, cmd: &Cmd) {
        // A build that only reads sends nothing outside the commands of the start and of a
        // read, and no data towards the card: the last gate before the command register.
        if cfg!(feature = "read-only")
            && !cfg!(feature = "break-read-only-open")
            && !(READING_COMMANDS.contains(&cmd.index) && cmd.data.is_none_or(|d| d.read))
        {
            return;
        }
        // Status left over from before is not this command's.
        self.take_status();
        let mut mode = 0;
        let mut command = u32::from(cmd.index) << CMD_NUMBER_SHIFT;
        command |= match cmd.response {
            Response::None => 0,
            Response::R2 => CMD_RESP_136 | CMD_CRC,
            Response::R3 => CMD_RESP_48,
            Response::R1 | Response::R6 | Response::R7 => CMD_RESP_48 | CMD_CRC | CMD_INDEX,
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
                mode |= MODE_MULTI | MODE_COUNT | MODE_AUTO_CMD12;
            }
        }
        self.p.write32(ARGUMENT, cmd.arg);
        self.p.write32(COMMAND, mode | (command << CMD_SHIFT));
    }

    pub(crate) fn descriptor_pa(&self) -> u64 {
        self.table.pa
    }

    /// The one line of the ADMA2 table: 8 bytes with 32-bit addresses, 12 with 64-bit ones.
    pub(crate) fn describe(&mut self, data: Data) {
        let len = u32::from(data.size) * u32::from(data.blocks);
        let words = [
            ADMA_TRAN_END | (len << 16),
            data.pa as u32,
            (data.pa >> 32) as u32,
        ];
        let used = if self.address_64 { 3 } else { 2 };
        for (i, word) in words.iter().take(used).enumerate() {
            // SAFETY: the table region is a page of the owner's memory, checked in `first`,
            // and the device does not read it: no transfer runs while a command is prepared.
            unsafe { ((self.table.va + 4 * i) as *mut u32).write_volatile(*word) };
        }
        if !cfg!(feature = "break-no-barrier") && !cfg!(feature = "break-late-barrier") {
            self.p.wmb();
        }
    }

    pub(crate) fn response(&self) -> [u32; 4] {
        core::array::from_fn(|i| self.p.read32(RESPONSE + 4 * i as u32))
    }

    /// The operation in progress: None while it waits.
    pub(crate) fn advance(&mut self) -> Option<Result<[u32; 4], Fault>> {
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
                    self.diag.stable_reads += 1;
                }
                if self.p.read32(CLOCK) & CLK_STABLE != 0 {
                    self.clock |= CLK_SD;
                    self.p.write32(CLOCK, self.clock);
                    #[cfg(feature = "diagnose")]
                    {
                        self.diag.clock_on_at = self.p.now_ns();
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
            Op::Cmd(run) => return self.command(run),
        };
        self.op = Op::None;
        Some(result)
    }

    pub(crate) fn command(&mut self, mut run: Run) -> Option<Result<[u32; 4], Fault>> {
        // The command on the wire: CMD55 before an application command.
        let cmd = if run.prefix {
            let mut prefix = Cmd::new(55, self.rca_arg(), Response::R1);
            prefix.ignore = card::R1_PREVIOUS;
            prefix
        } else {
            run.cmd
        };
        let fault = match run.phase {
            Phase::Inhibit => {
                let mut inhibit = PS_CMD_INHIBIT;
                if (cmd.data.is_some() || cmd.response == Response::R1b) && !cmd.abort {
                    inhibit |= PS_DAT_INHIBIT;
                }
                if self.p.read32(PRESENT) & inhibit == 0 {
                    self.issue(&cmd);
                    #[cfg(feature = "diagnose")]
                    self.issued_now();
                    if cfg!(feature = "break-late-barrier") {
                        self.p.wmb();
                    }
                    if cfg!(feature = "break-late-clean")
                        && let Some(data) = cmd.data
                        && !data.read
                    {
                        let at = (data.pa - self.cells.pa) as usize;
                        let len = usize::from(data.blocks) * SECTOR;
                        self.p.clean(self.cells.va + at, len);
                    }
                    let mut need = INT_COMMAND;
                    if cmd.data.is_some() || cmd.response == Response::R1b {
                        need |= INT_TRANSFER;
                    }
                    run.phase = Phase::Wait {
                        need,
                        seen: 0,
                        checked: false,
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
            } => {
                seen |= self.take_status();
                let mut fault = None;
                if seen & INT_COMMAND != 0
                    && !checked
                    && matches!(cmd.response, Response::R1 | Response::R1b)
                {
                    checked = true;
                    let status = self.p.read32(RESPONSE);
                    self.observe(status);
                    let errors = status & card::R1_ERRORS & !cmd.ignore;
                    if errors != 0 {
                        fault = Some(Fault::Card(errors));
                    }
                }
                if self.removed {
                    fault = Some(Fault::Removed);
                } else if seen & ERRORS != 0 {
                    fault = Some(Fault::Host(seen & ERRORS));
                }
                if fault.is_none() && seen & need == need {
                    let response = self.response();
                    // The answer to Auto CMD12 lies in the last word (2.2.7), and no later
                    // status repeats its error bits: a controller of version 3.00 leaves
                    // them to the driver.
                    if let Some(data) = cmd.data
                        && data.blocks > 1
                    {
                        let stop = response[3];
                        self.stop_word = Some(stop);
                        self.observe(stop);
                        let mut errors = card::R1_ERRORS;
                        if data.read {
                            errors &= !card::R1_OUT_OF_RANGE;
                        }
                        if stop & errors != 0 && !cfg!(feature = "break-stop-unchecked") {
                            fault = Some(Fault::Card(stop & errors));
                        }
                    }
                    if fault.is_some() {
                    } else if run.prefix {
                        if response[0] & card::R1_APP == 0 {
                            fault = Some(Fault::Card(response[0]));
                        } else {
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
            if self.mode == Mode::Starting {
                self.tell_fault(cmd.index, fault);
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
}
