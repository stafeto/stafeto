// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The driver as one state machine that `Sd::poll` advances. A step makes a bounded number of
//! register accesses and returns; every wait is a deadline against `Platform::now_ns` checked by
//! a later step, so the owner answers its own callers while a card works.
//!
//! Two layers. The operation in progress (`Op`) is one command with its response and data, a
//! reset of the lines, a change of the clock, a wait for DAT0 or a pause. The step (`Step`) says
//! what the operation was for and what comes next: the start of the card (Physical Layer 4.2
//! and 4.3), a request, or the recovery after an error (Host Controller 3.10.1).
//!
//! An operation that fails resets the command and data lines before it reports, so no transfer
//! of the controller runs on after an error. A request is tried three times at most and lives 10
//! s at most. After an error the card is asked for its state; a card outside the transfer state
//! is started again from CMD0 and compared with the first one. A third such start within a
//! minute, or a reset that does not end, puts the driver down for good.

use crate::card::{self, Scr, Switch};
use crate::regs::*;
use core::fmt;
use gpt::{DeviceError, SECTOR};
#[cfg(not(feature = "read-only"))]
use sd_window::WriteBlocks;
use sd_window::{CardRead, ReadBlocks};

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

/// The cells of data: four of 16 KiB in one cached region.
pub const CELL: usize = 16 * 1024;
pub const CELLS: usize = 4;
pub const CELLS_BYTES: usize = CELL * CELLS;
/// The first region, one page mapped uncached: the descriptor table at its start and the block
/// for what the card says about itself at `SCRATCH_AT`.
pub const TABLE_BYTES: usize = 4096;
pub const SCRATCH_AT: usize = 512;

/// The commands of a build that only reads (the feature `read-only`): the start of the card,
/// its registers and state, the reads and the stop. ACMD6, ACMD41 and ACMD51 share their
/// numbers with CMD6, CMD41 and CMD51.
const READING_COMMANDS: [u8; 15] = [0, 2, 3, 6, 7, 8, 9, 12, 13, 17, 18, 41, 48, 51, 55];

/// The tries of one request.
pub const TRIES: u8 = 3;
/// The time of one try and of one request. A request ends within its time and its last recovery,
/// under the 10 s after which a client of the disk (`datafs`) gives the disk up for good.
pub const TRY_NS: u64 = 5 * SEC;
pub const REQUEST_NS: u64 = 8 * SEC;
/// The time of the start of the host and the card.
pub const START_NS: u64 = 15 * SEC;

const SEC: u64 = 1_000_000_000;
const MS: u64 = 1_000_000;
const US: u64 = 1_000;
const RESET_NS: u64 = 100 * MS;
const CLOCK_NS: u64 = 150 * MS;
const INHIBIT_NS: u64 = 100 * MS;
const COMMAND_NS: u64 = 100 * MS;
/// A response with busy.
const BUSY_NS: u64 = SEC;
const SWITCH_NS: u64 = 500 * MS;
const OP_COND_NS: u64 = 1_500 * MS;
const OP_COND_PAUSE_NS: u64 = 10 * MS;
/// The write busy of a card, and the reading of an extension register (1 s, 5.7.2.1).
const PROGRAM_NS: u64 = SEC;
const STATUS_PAUSE_NS: u64 = 100 * US;
/// The pause between the register reads of a wait that no interrupt ends.
const SPIN_NS: u64 = 10 * US;
const BUSY_PAUSE_NS: u64 = 100 * US;
/// Supply ramp and the 74 clocks before CMD0.
const POWER_NS: u64 = 2 * MS;
/// From the enabling of the card's clock to the first command. A command sent right after it
/// reaches the card garbled: measured on a Raspberry Pi 5 (stafeto#1616), starts failed with 240 to
/// 389 ns, none with 1 ms. CLK_STABLE says nothing about it.
const CARD_CLOCK_NS: u64 = MS;
/// Two starts of the card inside this time, and no third.
const WINDOW_NS: u64 = 60 * SEC;

const SLOW_HZ: u64 = 400_000;
const DEFAULT_HZ: u64 = 25_000_000;
const HIGH_HZ: u64 = 50_000_000;

/// The error lines the console takes; the counter goes on.
const LOGGED: u32 = 4;

/// The choices of the owner.
#[derive(Clone, Copy, Debug, Default)]
pub struct Config {
    /// The status bits of commands and errors raise the interrupt line.
    pub irq: bool,
    /// Turns the bus power on at 3.3 V when it is off. For a machine whose firmware does not
    /// power the slot; a board whose firmware does never sets it, so that a slot the
    /// controller switched off (a card pulled out, Host Controller 2.2.9) stays off.
    pub power_when_off: bool,
}

/// What the start of the card found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    /// The blocks of 512 bytes of the card.
    pub sectors: u64,
    pub cid: [u32; 4],
    pub clock_hz: u64,
    pub high_speed: bool,
    /// The lines carry 1.8 V, as the firmware left them.
    pub signal_18: bool,
    pub address_64: bool,
    /// The version field of the controller.
    pub version: u32,
}

/// Why the driver is down for good.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// A region is too small or not aligned.
    Region,
    /// The controller has no ADMA2.
    NoAdma,
    /// The capabilities give no base clock.
    NoBaseClock,
    /// A region lies past 4 GiB and the controller takes 32-bit addresses only.
    AddressReach,
    /// The bus power is off and the owner did not allow to turn it on.
    NoPower,
    /// No card answers.
    NoCard,
    /// The card was pulled out.
    CardGone,
    /// A card of up to 2 GB (byte addresses) or of an unknown register layout.
    NotHighCapacity,
    /// The card is locked by a password.
    Locked,
    /// The card has no bus of 4 lines, or answered CMD8 or CMD3 wrongly.
    Unusable,
    /// The card's cache is on: a flush of this driver would not reach the flash.
    CacheOn,
    /// The start of the card failed.
    Start,
    /// A reset of the lines did not end. The DMA may still run: the owner reuses no cell and
    /// frees neither region until the reset of both lines is confirmed (init's stop writes).
    ResetStuck,
    /// The internal clock did not become stable.
    ClockStuck,
    /// Another card answers than the one of the start.
    CardChanged,
    /// A third start of the card within a minute.
    TooManyStarts,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Read(u8),
    /// Absent from a build with the feature `read-only`, as are the call that makes it and the
    /// commands that carry it.
    #[cfg(not(feature = "read-only"))]
    Write(u8),
    Flush,
    /// One block of the partition table (`CardRead`).
    Table,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Io,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    pub kind: Kind,
    pub outcome: Outcome,
}

/// What a step did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Nothing to do before `wake`.
    Idle,
    /// A step of work was done; call again.
    Working,
    /// The card is started for the first time; requests are taken.
    Up,
    Done(Completion),
    Failed(Failure),
}

/// Why a request was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    NotReady,
    Busy,
    Down,
    /// No such cell.
    Cell,
    /// More blocks than a cell holds.
    Size,
}

/// Why an operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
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
enum Response {
    None,
    R1,
    R1b,
    R2,
    R3,
    R6,
    R7,
}

#[derive(Clone, Copy, Debug)]
struct Data {
    pa: u64,
    size: u16,
    blocks: u16,
    read: bool,
}

#[derive(Clone, Copy, Debug)]
struct Cmd {
    index: u8,
    arg: u32,
    response: Response,
    /// CMD55 goes first.
    app: bool,
    data: Option<Data>,
    /// The stop of a transfer (CMD12 of the recovery).
    abort: bool,
    /// Card status bits that are not an error here.
    ignore: u32,
    timeout: u64,
}

impl Cmd {
    fn new(index: u8, arg: u32, response: Response) -> Cmd {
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
struct Run {
    cmd: Cmd,
    /// CMD55 of an application command is in work.
    prefix: bool,
    phase: Phase,
    deadline: u64,
}

#[derive(Clone, Copy, Debug)]
enum Phase {
    /// Waits for the inhibit bits to clear.
    Inhibit,
    /// Waits for the status bits `need`.
    Wait { need: u32, seen: u32, checked: bool },
    /// Resets the lines after a fault.
    Clean(Fault),
}

#[derive(Clone, Copy, Debug)]
enum Op {
    None,
    Cmd(Run),
    Reset { deadline: u64 },
    Clock { deadline: u64 },
    Dat0 { deadline: u64 },
    Sleep { until: u64 },
}

/// What the operation in progress is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    // The start of the card.
    Lines,
    SlowClock,
    Power,
    Settle,
    GoIdle,
    IfCondition,
    OpCondition,
    OpPause,
    AllCid,
    Rca,
    Csd,
    Select,
    Scr,
    Width,
    Check,
    Switch,
    Switched,
    FastClock,
    Status,
    #[cfg(feature = "diagnose")]
    DiagPause,
    #[cfg(feature = "diagnose")]
    DiagStatus,
    #[cfg(feature = "diagnose")]
    DiagSlowClock,
    #[cfg(feature = "diagnose")]
    DiagSlowPause,
    #[cfg(feature = "diagnose")]
    DiagSlowStatus,
    General,
    Register,
    Sector0,
    // A request.
    Retune,
    Transfer,
    Programmed,
    ProgramPause,
    FlushIdle,
    // The recovery.
    Abort,
    AbortPause,
    AbortDat0,
    CardState,
}

#[derive(Clone, Copy, Debug)]
struct Request {
    kind: Kind,
    block: u32,
    count: u16,
    tries: u8,
    deadline: u64,
    try_deadline: u64,
    /// The wait for the end of programming.
    program_deadline: u64,
    /// A data CRC error at the high clock.
    crc: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    New,
    Starting,
    Running,
    Down,
}

/// What a start leaves to read when the CMD13 after the fast clock fails (feature `diagnose`,
/// stafeto#1616).
#[cfg(feature = "diagnose")]
#[derive(Clone, Copy, Debug, Default)]
struct Diag {
    entry_clock: u32,
    entry_present: u32,
    /// The reads of CLOCK until CLK_STABLE, of the last change of the clock.
    stable_reads: u32,
    /// When CLK_SD was last set, and when the last command was written.
    clock_on_at: u64,
    command_at: u64,
    /// From CLK_SD to the first command after it, of the last change of the clock.
    gap_ns: u64,
    settled: bool,
    /// The control of an experiment leaves out the pause after the card's clock is enabled
    /// (`set_experiment`), and a quiet start tells nothing when it succeeds.
    no_pause: bool,
    quiet: bool,
}

/// The facts of one start of the card.
#[derive(Clone, Copy, Debug, Default)]
struct Found {
    if_condition: bool,
    op_deadline: u64,
    cid: [u32; 4],
    rca: u32,
    sectors: u64,
    scr_wide: bool,
    scr_switch: bool,
    scr_extension: bool,
    high_speed: bool,
    function: u32,
    address: u32,
}

pub struct Sd<P: Platform> {
    p: P,
    config: Config,
    table: Region,
    cells: Region,
    mode: Mode,
    op: Op,
    step: Step,
    found: Found,
    info: Option<Info>,
    request: Option<Request>,
    /// An answer that waits for the next `poll`, and the end that follows it.
    answer: Option<Completion>,
    ending: Option<Failure>,
    failure: Option<Failure>,
    /// The word of the clock register: divisor, enables and the data timeout.
    clock: u32,
    base_hz: u64,
    clock_hz: u64,
    limit_hz: u64,
    version: u32,
    address_64: bool,
    host_high_speed: bool,
    removed: bool,
    start_deadline: u64,
    /// The times of the last two starts of a recovery.
    starts: [Option<u64>; 2],
    /// The next flush answers `Io`: the card was started again, or told of an error that no
    /// write made good.
    flush_owed: bool,
    /// A card status of the request in work had one of `card::R1_LOST`.
    lost: bool,
    crc_streak: u8,
    errors: u32,
    /// The last word of the response registers after the last transfer of several blocks.
    stop_word: Option<u32>,
    #[cfg(feature = "diagnose")]
    diag: Diag,
}

impl<P: Platform> Sd<P> {
    /// A driver over the slot; nothing is touched before the first `poll`.
    pub fn new(p: P, config: Config, table: Region, cells: Region) -> Sd<P> {
        Sd {
            p,
            config,
            table,
            cells,
            mode: Mode::New,
            op: Op::None,
            step: Step::Lines,
            found: Found::default(),
            info: None,
            request: None,
            answer: None,
            ending: None,
            failure: None,
            clock: 0,
            base_hz: 0,
            clock_hz: 0,
            limit_hz: HIGH_HZ,
            version: 0,
            address_64: false,
            host_high_speed: false,
            removed: false,
            start_deadline: 0,
            starts: [None; 2],
            flush_owed: false,
            lost: false,
            crc_streak: 0,
            errors: 0,
            stop_word: None,
            #[cfg(feature = "diagnose")]
            diag: Diag::default(),
        }
    }

    pub fn info(&self) -> Option<Info> {
        self.info
    }

    /// The last word of the response registers after the last transfer of several blocks: the
    /// card's answer to the CMD12 the controller sent by itself, where the controller keeps it
    /// (SD Host Controller 4.20, 2.2.7). A controller that does not keep it shows 0.
    pub fn stop_response(&self) -> Option<u32> {
        self.stop_word
    }

    pub fn failure(&self) -> Option<Failure> {
        self.failure
    }

    /// The errors the driver has recovered from or given up on.
    pub fn errors(&self) -> u32 {
        self.errors
    }

    /// No request is in work and none waits to be told.
    pub fn is_free(&self) -> bool {
        self.mode == Mode::Running && self.request.is_none() && self.answer.is_none()
    }

    /// Reads the blocks into cell `cell`.
    pub fn read(&mut self, cell: u8, blocks: ReadBlocks) -> Result<(), Reject> {
        self.check(cell, blocks.count())?;
        self.begin(Kind::Read(cell), blocks.block(), blocks.count())
    }

    /// Writes cell `cell` to the blocks, which only `sd-window` makes.
    #[cfg(not(feature = "read-only"))]
    pub fn write(&mut self, cell: u8, blocks: WriteBlocks) -> Result<(), Reject> {
        self.check(cell, blocks.count())?;
        self.begin(Kind::Write(cell), blocks.block(), blocks.count())
    }

    /// Answers once the card has programmed every write that was answered.
    pub fn flush(&mut self) -> Result<(), Reject> {
        self.begin(Kind::Flush, 0, 0)
    }

    fn check(&self, cell: u8, count: u16) -> Result<(), Reject> {
        if usize::from(cell) >= CELLS {
            return Err(Reject::Cell);
        }
        if usize::from(count) * SECTOR > CELL {
            return Err(Reject::Size);
        }
        Ok(())
    }

    fn begin(&mut self, kind: Kind, block: u32, count: u16) -> Result<(), Reject> {
        match self.mode {
            Mode::Down => return Err(Reject::Down),
            Mode::New | Mode::Starting => return Err(Reject::NotReady),
            Mode::Running => {}
        }
        if self.request.is_some() || self.answer.is_some() || self.ending.is_some() {
            return Err(Reject::Busy);
        }
        let now = self.p.now_ns();
        self.request = Some(Request {
            kind,
            block,
            count,
            tries: 0,
            deadline: now + REQUEST_NS,
            try_deadline: 0,
            program_deadline: 0,
            crc: false,
        });
        // A card pulled out between two requests leaves its mark in the status.
        self.take_status();
        if self.removed || self.p.read32(PRESENT) & PS_INSERTED == 0 {
            self.fail(Failure::CardGone);
        } else if kind == Kind::Flush && self.flush_owed {
            self.flush_owed = false;
            self.finish(Outcome::Io);
        } else if kind == Kind::Flush && cfg!(feature = "break-flush-early") {
            self.finish(Outcome::Ok);
        } else if self.clock_hz > self.limit_hz {
            self.step = Step::Retune;
            self.set_clock(self.limit_hz);
        } else {
            self.attempt();
        }
        Ok(())
    }

    /// When the next `poll` is due.
    pub fn wake(&self) -> Wake {
        let now = self.p.now_ns();
        let at = |at, irq| Wake { at, irq };
        if self.answer.is_some() || self.ending.is_some() || self.mode == Mode::New {
            return at(now, false);
        }
        match self.op {
            Op::None => at(u64::MAX, false),
            Op::Sleep { until } => at(until, false),
            Op::Cmd(Run {
                phase: Phase::Wait { .. },
                deadline,
                ..
            }) if self.config.irq => at(deadline, true),
            // The busy of a card is long.
            Op::Dat0 { .. } => at(now + BUSY_PAUSE_NS, false),
            _ => at(now + SPIN_NS, false),
        }
    }

    /// Advances the driver by one step.
    pub fn poll(&mut self) -> Event {
        if let Some(answer) = self.answer.take() {
            return Event::Done(answer);
        }
        if let Some(failure) = self.ending.take() {
            return Event::Failed(failure);
        }
        match self.mode {
            Mode::New => {
                self.first();
                Event::Working
            }
            Mode::Down => Event::Idle,
            // Between requests the status is read so that no interrupt stays up, and a card
            // that was pulled out is told at once.
            Mode::Running if matches!(self.op, Op::None) => {
                self.take_status();
                if !self.removed {
                    return Event::Idle;
                }
                self.fail(Failure::CardGone);
                self.ending.take().map_or(Event::Idle, Event::Failed)
            }
            Mode::Starting | Mode::Running => match self.advance() {
                None => Event::Idle,
                Some(result) => {
                    let first = self.info.is_none();
                    self.resume(result);
                    if let Some(answer) = self.answer.take() {
                        Event::Done(answer)
                    } else if let Some(failure) = self.ending.take() {
                        Event::Failed(failure)
                    } else if first && self.mode == Mode::Running {
                        Event::Up
                    } else {
                        Event::Working
                    }
                }
            },
        }
    }

    // ----- the start -----

    /// The checks that need no card, and the first operation.
    fn first(&mut self) {
        let fits = |r: &Region, len: usize| {
            r.len >= len && r.va.is_multiple_of(4096) && r.pa.is_multiple_of(4096)
        };
        if !fits(&self.table, TABLE_BYTES) || !fits(&self.cells, CELLS_BYTES) {
            return self.fail(Failure::Region);
        }
        #[cfg(feature = "diagnose")]
        {
            self.diag.entry_clock = self.p.read32(CLOCK);
            self.diag.entry_present = self.p.read32(PRESENT);
        }
        let caps = self.p.read32(CAPS);
        self.version = (self.p.read32(VERSION) >> 16) & 0xFF;
        if caps & CAP_ADMA2 == 0 {
            return self.fail(Failure::NoAdma);
        }
        let mask = if self.version >= VERSION_3 {
            0xFF
        } else {
            0x3F
        };
        self.base_hz = u64::from((caps >> CAP_BASE_SHIFT) & mask) * 1_000_000;
        if self.base_hz == 0 {
            return self.fail(Failure::NoBaseClock);
        }
        let end = |r: &Region| r.pa.saturating_add(r.len as u64);
        if end(&self.table).max(end(&self.cells)) > 1 << 32 {
            if self.version < VERSION_3 || caps & CAP_64BIT_V3 == 0 {
                return self.fail(Failure::AddressReach);
            }
            self.address_64 = true;
        }
        self.host_high_speed = caps & CAP_HIGH_SPEED != 0;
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
        self.mode = Mode::Starting;
        self.start();
    }

    /// The start of the card from the lines: at boot and again in a recovery.
    fn start(&mut self) {
        self.start_deadline = self.p.now_ns() + START_NS;
        self.found = Found::default();
        // No interrupt while the lines are reset; the status bits latch.
        self.p.write32(SIGNAL_ENABLE, 0);
        self.p.write32(
            STATUS_ENABLE,
            INT_COMMAND | INT_TRANSFER | INT_REMOVAL | ERRORS,
        );
        self.step = Step::Lines;
        self.reset(RESET_CMD | RESET_DAT);
    }

    /// One bit of bus, the low speed, ADMA2 and no preset; the power as the firmware left it.
    fn host_defaults(&mut self) {
        let host = self.p.read32(HOST) & !0xFF;
        let dma = if self.address_64 {
            HC_DMA_ADMA64
        } else {
            HC_DMA_ADMA32
        };
        self.p.write32(HOST, host | dma);
        let clear = H2_PRESET | H2_VERSION4 | H2_ADDRESS_64 | H2_ADMA2_26 | H2_TUNING | H2_UHS;
        self.p.write32(HOST2, self.p.read32(HOST2) & !clear);
        if self.config.irq {
            self.p.write32(
                SIGNAL_ENABLE,
                INT_COMMAND | INT_TRANSFER | INT_REMOVAL | ERRORS,
            );
        }
    }

    fn signal_18(&self) -> bool {
        self.p.read32(HOST2) & H2_SIGNAL_18 != 0
    }

    fn scratch<const N: usize>(&self) -> [u8; N] {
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
    fn read_scratch(&mut self, mut cmd: Cmd, size: u16, timeout: u64) {
        cmd.data = Some(Data {
            pa: self.table.pa + SCRATCH_AT as u64,
            size,
            blocks: 1,
            read: true,
        });
        cmd.timeout = timeout;
        self.send(cmd);
    }

    /// A wait for the end of the card's busy, inside the time of the request in work.
    fn busy_wait(&self) -> Op {
        let deadline = self.p.now_ns() + PROGRAM_NS;
        Op::Dat0 {
            deadline: self.request.map_or(deadline, |r| deadline.min(r.deadline)),
        }
    }

    fn rca_arg(&self) -> u32 {
        self.found.rca << 16
    }

    fn op_condition(&mut self) {
        // HCS and the whole 2.7 to 3.6 V window; no switch of voltage is ever asked for.
        let mut cmd = Cmd::new(41, 0x40FF_8000, Response::R3);
        cmd.app = true;
        self.step = Step::OpCondition;
        self.send(cmd);
    }

    fn card_status(&mut self, step: Step) {
        let mut cmd = Cmd::new(13, self.rca_arg(), Response::R1);
        // After a failure the state alone counts: the error bits speak of what failed.
        if step == Step::CardState {
            cmd.ignore = u32::MAX;
        }
        self.step = step;
        self.send(cmd);
    }

    fn switch_function(&mut self, step: Step, set: bool) {
        let arg = 0x00FF_FFF1 | (u32::from(set) << 31);
        self.step = step;
        self.read_scratch(Cmd::new(6, arg, Response::R1), 64, SWITCH_NS);
    }

    /// A card needs 8 clocks after the data of CMD6 before the clock may stop (Physical Layer
    /// 4.3.10 and 4.4): 20 us at 400 kHz.
    fn switched(&mut self) {
        self.step = Step::Switched;
        if cfg!(feature = "break-switch-at-once") {
            return self.fast_clock();
        }
        self.pause(50 * US);
    }

    fn fast_clock(&mut self) {
        let signal_18 = self.signal_18();
        if self.found.high_speed {
            self.p.write32(HOST, self.p.read32(HOST) | HC_HIGH_SPEED);
            if signal_18 {
                let h2 = self.p.read32(HOST2) & !H2_UHS;
                self.p.write32(HOST2, h2 | H2_UHS_SDR25);
            }
        }
        let hz = if self.found.high_speed {
            HIGH_HZ
        } else {
            DEFAULT_HZ
        };
        self.step = Step::FastClock;
        self.set_clock(hz.min(self.limit_hz));
    }

    /// Makes the start that follows one of an experiment: with `no_pause` it sends the first
    /// command as soon as the card's clock is enabled, as the driver did before the pause. A start
    /// that succeeds then says nothing.
    #[cfg(feature = "diagnose")]
    pub fn set_experiment(&mut self, no_pause: bool) {
        self.diag.no_pause = no_pause;
        self.diag.quiet = true;
    }

    /// The time from CLK_SD to the CMD13 and the reads until CLK_STABLE of the last change of the
    /// clock of this start.
    #[cfg(feature = "diagnose")]
    pub fn start_timing(&self) -> (u64, u32) {
        (self.diag.gap_ns, self.diag.stable_reads)
    }

    /// Leaves the card as a driver that is ended under a read leaves it: a CMD18 of several blocks
    /// is sent, and `delay_ns` after it the lines are reset as init's stop of the record does it,
    /// one bit at a time. The card may still be looking for the data, be sending them or have sent
    /// them all. Nothing is waited for. The driver is to be dropped after this.
    #[cfg(feature = "diagnose")]
    pub fn abandon_read(
        &mut self,
        blocks: ReadBlocks,
        delay_ns: u64,
        keep_clock: bool,
    ) -> Option<bool> {
        if self.read(0, blocks).is_err() {
            return None;
        }
        for _ in 0..1000 {
            self.poll();
            if matches!(self.op, Op::Cmd(run) if matches!(run.phase, Phase::Wait { .. })) {
                break;
            }
        }
        let until = self.p.now_ns() + delay_ns;
        while self.p.now_ns() < until {}
        let clock = if keep_clock { self.clock } else { 0 };
        for bit in [RESET_CMD, RESET_DAT] {
            self.p.write32(CLOCK, clock | bit);
            let deadline = self.p.now_ns() + RESET_NS;
            while self.p.read32(CLOCK) & bit != 0 {
                if self.p.now_ns() > deadline {
                    return Some(false);
                }
            }
        }
        if keep_clock {
            self.p.write32(CLOCK, self.clock & !CLK_SD);
        }
        Some(true)
    }

    /// One step of what may free a controller whose line reset does not end, for the experiment
    /// (stafeto#1747): 0 waits up to 1 s; 1 resets the lines with the clock off, as a stop does; 2
    /// resets them with the clock running; 3 resets the whole controller and puts the power, the
    /// signalling and the clock back. Tells what the registers hold after it and whether the reset
    /// bits are clear.
    #[cfg(feature = "diagnose")]
    pub fn unstick(&mut self, step: u8) -> bool {
        let began = self.p.now_ns();
        let lines = RESET_CMD | RESET_DAT;
        match step {
            0 => self.spin_reset_clear(SEC),
            1 => {
                self.p.write32(CLOCK, lines);
                self.spin_reset_clear(RESET_NS);
            }
            2 => {
                self.restart_clock(self.clock);
                self.p.write32(CLOCK, self.clock | lines);
                self.spin_reset_clear(RESET_NS);
            }
            _ => {
                let host = self.p.read32(HOST);
                let host2 = self.p.read32(HOST2);
                self.p.write32(CLOCK, RESET_ALL);
                self.spin_reset_clear(SEC);
                self.p
                    .write32(HOST, (host & !0xF00) | HC_VOLTS_33 | HC_POWER);
                self.spin_for(POWER_NS);
                self.p.write32(HOST2, host2);
                self.restart_clock(self.clock);
            }
        }
        let clock = self.p.read32(CLOCK);
        let clear = clock & RESETS == 0;
        self.p.log(format_args!(
            "sd-diag: step {step}: CLOCK {clock:#010x} PRESENT {:#010x} HOST {:#010x} after {} ms, reset bits {}",
            self.p.read32(PRESENT),
            self.p.read32(HOST),
            (self.p.now_ns() - began) / MS,
            if clear { "clear" } else { "set" },
        ));
        clear
    }

    #[cfg(feature = "diagnose")]
    fn spin_for(&self, ns: u64) {
        let until = self.p.now_ns() + ns;
        while self.p.now_ns() < until {
            self.p.idle(Wake {
                at: until,
                irq: false,
            });
        }
    }

    #[cfg(feature = "diagnose")]
    fn spin_reset_clear(&self, ns: u64) {
        let until = self.p.now_ns() + ns;
        while self.p.read32(CLOCK) & RESETS != 0 && self.p.now_ns() < until {
            self.p.idle(Wake {
                at: self.p.now_ns() + MS,
                irq: false,
            });
        }
    }

    /// The divisor of `clock` with the internal clock and then the card's clock on.
    #[cfg(feature = "diagnose")]
    fn restart_clock(&mut self, clock: u32) {
        let clock = (clock & !(CLK_SD | RESETS)) | CLK_INTERNAL;
        self.p.write32(CLOCK, clock);
        let until = self.p.now_ns() + CLOCK_NS;
        while self.p.read32(CLOCK) & CLK_STABLE == 0 && self.p.now_ns() < until {}
        self.p.write32(CLOCK, clock | CLK_SD);
        self.spin_for(CARD_CLOCK_NS);
    }

    #[cfg(feature = "diagnose")]
    fn issued_now(&mut self) {
        let now = self.p.now_ns();
        self.diag.command_at = now;
        let clock_on_at = core::mem::take(&mut self.diag.clock_on_at);
        if clock_on_at != 0 {
            self.diag.gap_ns = now - clock_on_at;
        }
    }

    /// The registers as a command of a start left them, before the lines are reset.
    #[cfg(feature = "diagnose")]
    fn tell_fault(&self, index: u8, fault: Fault) {
        self.p.log(format_args!(
            "sd-diag: {:?} CMD{index} {fault:?} after {} ns: STATUS {:#010x} PRESENT {:#010x} HOST {:#010x} CLOCK {:#010x} HOST2 {:#010x} COMMAND {:#010x} RESPONSE {:#010x}",
            self.step,
            self.p.now_ns() - self.diag.command_at,
            self.p.read32(STATUS),
            self.p.read32(PRESENT),
            self.p.read32(HOST),
            self.p.read32(CLOCK),
            self.p.read32(HOST2),
            self.p.read32(COMMAND),
            self.p.read32(RESPONSE),
        ));
        if matches!(fault, Fault::Timeout) {
            self.p.log(format_args!(
                "sd-diag: data: BLOCK {:#010x} ADMA_ERROR {:#010x} ADMA {:#010x}",
                self.p.read32(BLOCK),
                self.p.read32(ADMA_ERROR),
                self.p.read32(ADMA),
            ));
        }
    }

    #[cfg(feature = "diagnose")]
    fn tell_start(&self) {
        let d = self.diag;
        self.p.log(format_args!(
            "sd-diag: start: high speed {}, {} Hz, CLK_STABLE after {} reads, {} ns from CLK_SD to CMD13, DAT0 settled {}, on entry CLOCK {:#010x} PRESENT {:#010x}",
            self.found.high_speed,
            self.clock_hz,
            d.stable_reads,
            d.gap_ns,
            d.settled,
            d.entry_clock,
            d.entry_present,
        ));
    }

    /// The steps after a CMD13 that failed at the fast clock: true when this result was one of
    /// them.
    #[cfg(feature = "diagnose")]
    fn diagnosing(&mut self, result: Result<[u32; 4], Fault>) -> bool {
        let status_cmd = |arg| {
            let mut cmd = Cmd::new(13, arg, Response::R1);
            cmd.ignore = u32::MAX;
            cmd
        };
        let arg = self.rca_arg();
        match (self.step, result) {
            (Step::Settle, r) => {
                self.diag.settled = r.is_ok();
                false
            }
            (Step::Status, Err(fault))
                if !matches!(fault, Fault::ResetStuck | Fault::ClockStuck) =>
            {
                self.p
                    .log(format_args!("sd: start failed at Status: {fault:?}"));
                self.tell_start();
                self.step = Step::DiagPause;
                self.pause(1_000 * US);
                true
            }
            (Step::DiagPause, _) => {
                self.step = Step::DiagStatus;
                self.send(status_cmd(arg));
                true
            }
            (Step::DiagStatus, Ok(response)) => {
                self.p.log(format_args!(
                    "sd-diag: CMD13 again at {} Hz: R1 {:#010x}",
                    self.clock_hz, response[0]
                ));
                self.fail(Failure::Start);
                true
            }
            (Step::DiagStatus, Err(fault)) => {
                self.p.log(format_args!(
                    "sd-diag: CMD13 again at {} Hz: {fault:?}",
                    self.clock_hz
                ));
                let host = self.p.read32(HOST) & !HC_HIGH_SPEED;
                self.p.write32(HOST, host);
                let host2 = self.p.read32(HOST2) & !H2_UHS;
                self.p.write32(HOST2, host2);
                self.step = Step::DiagSlowClock;
                self.set_clock(SLOW_HZ);
                true
            }
            // The pause whose lack is what is looked for, so that a silence speaks of the card.
            (Step::DiagSlowClock, _) => {
                self.step = Step::DiagSlowPause;
                self.pause(1_000 * US);
                true
            }
            (Step::DiagSlowPause, _) => {
                self.step = Step::DiagSlowStatus;
                self.send(status_cmd(arg));
                true
            }
            (Step::DiagSlowStatus, result) => {
                match result {
                    Ok(response) => self.p.log(format_args!(
                        "sd-diag: CMD13 at {} Hz: R1 {:#010x}",
                        self.clock_hz, response[0]
                    )),
                    Err(fault) => self.p.log(format_args!(
                        "sd-diag: CMD13 at {} Hz: {fault:?}",
                        self.clock_hz
                    )),
                }
                self.fail(Failure::Start);
                true
            }
            _ => false,
        }
    }

    /// The next step of a start after `result`; an error ends the driver.
    fn starting(&mut self, result: Result<[u32; 4], Fault>) {
        if self.expired(self.start_deadline) {
            return self.fail(Failure::Start);
        }
        if self.request.is_some_and(|r| self.expired(r.deadline)) {
            self.finish(Outcome::Io);
        }
        if result.is_err() && self.p.read32(PRESENT) & PS_INSERTED == 0 {
            let failure = if self.info.is_some() {
                Failure::CardGone
            } else {
                Failure::NoCard
            };
            return self.fail(failure);
        }
        #[cfg(feature = "diagnose")]
        if self.diagnosing(result) {
            return;
        }
        let response = match (self.step, result) {
            // A card that is busy programming is stopped by CMD0 below.
            (Step::Settle, _) => [0; 4],
            (Step::IfCondition, Err(Fault::Host(bits))) if bits & ERR_CMD_TIMEOUT != 0 => {
                self.found.op_deadline = self.p.now_ns() + OP_COND_NS;
                return self.op_condition();
            }
            (_, Ok(response)) => response,
            (_, Err(Fault::ResetStuck)) => return self.fail(Failure::ResetStuck),
            (_, Err(Fault::ClockStuck)) => return self.fail(Failure::ClockStuck),
            (Step::OpCondition, Err(fault)) => {
                self.log_fault("start", 0, fault);
                let failure = if self.found.if_condition {
                    Failure::Start
                } else {
                    Failure::NoCard
                };
                return self.fail(failure);
            }
            (step, Err(fault)) => {
                self.p
                    .log(format_args!("sd: start failed at {step:?}: {fault:?}"));
                return self.fail(Failure::Start);
            }
        };
        match self.step {
            Step::Lines => {
                // A removal latched before this driver ran is not news.
                self.take_status();
                if self.info.is_none() {
                    self.removed = false;
                }
                self.host_defaults();
                self.step = Step::SlowClock;
                self.set_clock(SLOW_HZ);
            }
            Step::SlowClock => {
                let host = self.p.read32(HOST);
                if host & HC_POWER == 0 {
                    let allowed = self.config.power_when_off
                        && !self.signal_18()
                        && self.p.read32(CAPS) & CAP_33V != 0;
                    if !allowed {
                        return self.fail(Failure::NoPower);
                    }
                    self.p
                        .write32(HOST, (host & !0xF00) | HC_VOLTS_33 | HC_POWER);
                    // The clock is enabled again: a slot without power stops it.
                    self.p.write32(CLOCK, self.clock);
                }
                if self.p.read32(PRESENT) & PS_INSERTED == 0 {
                    return self.fail(Failure::NoCard);
                }
                self.step = Step::Power;
                self.pause(POWER_NS);
            }
            Step::Power => {
                self.step = Step::Settle;
                self.op = self.busy_wait();
            }
            Step::Settle => {
                self.step = Step::GoIdle;
                self.send(Cmd::new(0, 0, Response::None));
            }
            Step::GoIdle => {
                // 2.7 to 3.6 V and the check pattern (4.3.13).
                self.step = Step::IfCondition;
                self.send(Cmd::new(8, 0x1AA, Response::R7));
            }
            Step::IfCondition => {
                if response[0] & 0xFFF != 0x1AA {
                    return self.fail(Failure::Unusable);
                }
                self.found.if_condition = true;
                self.found.op_deadline = self.p.now_ns() + OP_COND_NS;
                self.op_condition();
            }
            Step::OpCondition => {
                let ocr = response[0];
                if ocr & (1 << 31) == 0 {
                    if self.p.now_ns() >= self.found.op_deadline
                        && !cfg!(feature = "break-wait-forever")
                    {
                        return self.fail(Failure::Start);
                    }
                    self.step = Step::OpPause;
                    return self.pause(OP_COND_PAUSE_NS);
                }
                if !self.found.if_condition || ocr & (1 << 30) == 0 {
                    return self.fail(Failure::NotHighCapacity);
                }
                self.step = Step::AllCid;
                self.send(Cmd::new(2, 0, Response::R2));
            }
            Step::OpPause => self.op_condition(),
            Step::AllCid => {
                // A response of 136 bits fills bits 119:0 and the controller keeps what was
                // above them (2.2.7).
                let above = if cfg!(feature = "break-cid-unmasked") {
                    u32::MAX
                } else {
                    0x00FF_FFFF
                };
                self.found.cid = [response[0], response[1], response[2], response[3] & above];
                self.step = Step::Rca;
                self.send(Cmd::new(3, 0, Response::R6));
            }
            Step::Rca => {
                self.found.rca = response[0] >> 16;
                if self.found.rca == 0 {
                    return self.fail(Failure::Unusable);
                }
                self.step = Step::Csd;
                self.send(Cmd::new(9, self.rca_arg(), Response::R2));
            }
            Step::Csd => {
                let Some(sectors) = card::csd_sectors(response) else {
                    return self.fail(Failure::NotHighCapacity);
                };
                self.found.sectors = sectors;
                self.step = Step::Select;
                self.send(Cmd::new(7, self.rca_arg(), Response::R1b));
            }
            Step::Select => {
                if response[0] & card::R1_LOCKED != 0 {
                    return self.fail(Failure::Locked);
                }
                let mut cmd = Cmd::new(51, 0, Response::R1);
                cmd.app = true;
                self.step = Step::Scr;
                self.read_scratch(cmd, 8, COMMAND_NS * 2);
            }
            Step::Scr => {
                let Some(scr) = Scr::parse(&self.scratch()) else {
                    return self.fail(Failure::Unusable);
                };
                if !scr.wide {
                    return self.fail(Failure::Unusable);
                }
                self.found.scr_wide = scr.wide;
                self.found.scr_switch = scr.switch;
                self.found.scr_extension = scr.extension;
                let mut cmd = Cmd::new(6, 2, Response::R1);
                cmd.app = true;
                self.step = Step::Width;
                self.send(cmd);
            }
            Step::Width => {
                self.p.write32(HOST, self.p.read32(HOST) | HC_WIDTH4);
                if self.found.scr_switch && self.host_high_speed {
                    self.switch_function(Step::Check, false);
                } else {
                    self.switched();
                }
            }
            Step::Check => {
                let s = Switch::parse(&self.scratch());
                if s.supported && s.selected && !s.busy {
                    self.switch_function(Step::Switch, true);
                } else {
                    self.switched();
                }
            }
            Step::Switch => {
                self.found.high_speed = Switch::parse(&self.scratch()).selected;
                self.switched();
            }
            Step::Switched => self.fast_clock(),
            Step::FastClock => self.card_status(Step::Status),
            Step::Status => {
                if card::state(response[0]) != card::STATE_TRAN {
                    #[cfg(feature = "diagnose")]
                    self.p.log(format_args!(
                        "sd-diag: CMD13 says another state: R1 {:#010x}",
                        response[0]
                    ));
                    return self.fail(Failure::Start);
                }
                if self.found.scr_extension && !cfg!(feature = "break-cache-on") {
                    let arg = card::read_extension(0, 0, SECTOR as u32);
                    self.step = Step::General;
                    self.read_scratch(Cmd::new(48, arg, Response::R1), SECTOR as u16, PROGRAM_NS);
                } else {
                    self.sector0();
                }
            }
            Step::General => match card::find_function(&self.scratch(), card::SFC_PERFORMANCE) {
                Some((function, address)) => {
                    self.found.function = function;
                    self.found.address = address;
                    let arg = card::read_extension(function, address + card::CACHE_ENABLE, 1);
                    self.step = Step::Register;
                    self.read_scratch(Cmd::new(48, arg, Response::R1), SECTOR as u16, PROGRAM_NS);
                }
                None => self.sector0(),
            },
            Step::Register => {
                if self.scratch::<1>()[0] & 1 != 0 {
                    return self.fail(Failure::CacheOn);
                }
                self.sector0();
            }
            Step::Sector0 => {
                #[cfg(feature = "diagnose")]
                if !self.diag.quiet {
                    self.tell_start();
                }
                self.started()
            }
            _ => self.fail(Failure::Start),
        }
    }

    /// The last step of a start: one block through ADMA2.
    fn sector0(&mut self) {
        self.step = Step::Sector0;
        self.read_scratch(Cmd::new(17, 0, Response::R1), SECTOR as u16, PROGRAM_NS);
    }

    fn started(&mut self) {
        let found = self.found;
        let info = Info {
            sectors: found.sectors,
            cid: found.cid,
            clock_hz: self.clock_hz,
            high_speed: found.high_speed,
            signal_18: self.signal_18(),
            address_64: self.address_64,
            version: self.version,
        };
        let first = self.info;
        if first.is_none() {
            self.lost = false;
        }
        self.mode = Mode::Running;
        self.op = Op::None;
        if let Some(first) = first {
            let same = first.cid == info.cid && first.sectors == info.sectors;
            if !same && !cfg!(feature = "break-other-card") {
                self.p
                    .log(format_args!("sd: another card answers, no more requests"));
                return self.fail(Failure::CardChanged);
            }
        }
        self.info = Some(info);
        match self.request {
            Some(r) if r.kind == Kind::Flush && self.flush_owed => {
                self.flush_owed = false;
                self.finish(Outcome::Io);
            }
            Some(_) => self.attempt(),
            None => {}
        }
    }

    // ----- requests -----

    fn attempt(&mut self) {
        let Some(mut r) = self.request else {
            return;
        };
        let now = self.p.now_ns();
        r.tries = r.tries.saturating_add(1);
        r.try_deadline = (now + TRY_NS).min(r.deadline);
        r.program_deadline = 0;
        self.request = Some(r);
        let len = usize::from(r.count) * SECTOR;
        let (cell, read) = match r.kind {
            Kind::Read(cell) => (Some(cell), true),
            #[cfg(not(feature = "read-only"))]
            Kind::Write(cell) => (Some(cell), false),
            Kind::Table => (None, true),
            Kind::Flush => {
                self.step = Step::FlushIdle;
                self.op = Op::Dat0 {
                    deadline: (now + PROGRAM_NS).min(r.try_deadline),
                };
                return;
            }
        };
        let pa = match cell {
            Some(cell) => {
                let va = self.cells.va + usize::from(cell) * CELL;
                if read {
                    // No dirty line may go back over what the card writes.
                    self.p.clean_invalidate(va, len);
                } else if !cfg!(feature = "break-no-clean") && !cfg!(feature = "break-late-clean") {
                    self.p.clean(va, len);
                }
                self.cells.pa + (usize::from(cell) * CELL) as u64
            }
            None => self.table.pa + SCRATCH_AT as u64,
        };
        #[cfg(not(feature = "read-only"))]
        let index = match (read, r.count > 1) {
            (true, false) => 17,
            (true, true) => 18,
            (false, false) => 24,
            (false, true) => 25,
        };
        #[cfg(feature = "read-only")]
        let index = if r.count > 1 { 18 } else { 17 };
        let mut cmd = Cmd::new(index, r.block, Response::R1);
        cmd.data = Some(Data {
            pa,
            size: SECTOR as u16,
            blocks: r.count,
            read,
        });
        cmd.timeout = r.try_deadline.saturating_sub(now);
        self.step = Step::Transfer;
        self.send(cmd);
    }

    /// The end of the request in work.
    fn finish(&mut self, outcome: Outcome) {
        let Some(r) = self.request.take() else {
            return;
        };
        if let Kind::Read(cell) = r.kind
            && !cfg!(feature = "break-no-invalidate")
        {
            let va = self.cells.va + usize::from(cell) * CELL;
            // The status that ended the transfer comes before the loads of the cell.
            if !cfg!(feature = "break-no-read-barrier") {
                self.p.rmb();
            }
            self.p.clean_invalidate(va, usize::from(r.count) * SECTOR);
        }
        // An error the card told once and no write of this request makes good is owed to a
        // flush; a flush that saw it fails itself.
        let mut outcome = outcome;
        if core::mem::take(&mut self.lost) {
            match r.kind {
                Kind::Flush => outcome = Outcome::Io,
                #[cfg(not(feature = "read-only"))]
                Kind::Write(_) if outcome == Outcome::Ok => {}
                _ => self.flush_owed = true,
            }
        }
        if r.kind != Kind::Flush {
            self.crc_streak = if r.crc { self.crc_streak + 1 } else { 0 };
            if self.crc_streak >= 3
                && self.clock_hz > DEFAULT_HZ
                && !cfg!(feature = "break-crc-kept-fast")
            {
                self.p.log(format_args!(
                    "sd: data CRC errors in three requests, the clock goes down to 25 MHz"
                ));
                self.limit_hz = DEFAULT_HZ;
                self.crc_streak = 0;
            }
        }
        self.answer = Some(Completion {
            kind: r.kind,
            outcome,
        });
    }

    fn fail(&mut self, failure: Failure) {
        self.p.log(format_args!("sd: down: {failure:?}"));
        self.p.write32(SIGNAL_ENABLE, 0);
        self.finish(Outcome::Io);
        self.mode = Mode::Down;
        self.op = Op::None;
        self.failure = Some(failure);
        self.ending = Some(failure);
    }

    /// Every card status that is read passes here.
    fn observe(&mut self, status: u32) {
        self.lost |= status & card::R1_LOST != 0 && !cfg!(feature = "break-error-forgotten");
    }

    fn log_fault(&mut self, what: &str, block: u32, fault: Fault) {
        self.errors = self.errors.saturating_add(1);
        if self.errors <= LOGGED {
            self.p.log(format_args!(
                "sd: {what} failed at block {block}: {fault:?}"
            ));
        }
    }

    /// The recovery of a request that failed. The lines are already reset.
    fn recover(&mut self, fault: Fault) {
        let Some(mut r) = self.request else {
            return;
        };
        self.log_fault("request", r.block, fault);
        if matches!(fault, Fault::Host(bits) if bits & ERR_DATA_CRC != 0)
            && self.clock_hz > DEFAULT_HZ
        {
            r.crc = true;
            self.request = Some(r);
        }
        if fault == Fault::ResetStuck {
            return self.fail(Failure::ResetStuck);
        }
        self.take_status();
        if self.removed || self.p.read32(PRESENT) & PS_INSERTED == 0 {
            return self.fail(Failure::CardGone);
        }
        if cfg!(feature = "break-no-stop") {
            return self.card_status(Step::CardState);
        }
        let mut stop = Cmd::new(12, 0, Response::R1b);
        stop.abort = true;
        stop.ignore = u32::MAX;
        self.step = Step::Abort;
        self.send(stop);
    }

    /// Whether the request in work may be tried once more.
    fn may_retry(&self) -> bool {
        self.request.is_some_and(|r| {
            (r.tries < TRIES || cfg!(feature = "break-retry-forever"))
                && (self.p.now_ns() < r.deadline || cfg!(feature = "break-wait-forever"))
        })
    }

    /// The second stage: the card from CMD0.
    fn restart(&mut self) {
        let now = self.p.now_ns();
        let recent = |t: Option<u64>| t.is_some_and(|t| now - t < WINDOW_NS);
        if recent(self.starts[0])
            && recent(self.starts[1])
            && !cfg!(feature = "break-start-forever")
        {
            return self.fail(Failure::TooManyStarts);
        }
        self.starts = [self.starts[1], Some(now)];
        // The next flush, or the one in work, answers `Io`.
        self.flush_owed = !cfg!(feature = "break-flush-forgets");
        self.mode = Mode::Starting;
        self.start();
    }

    fn running(&mut self, result: Result<[u32; 4], Fault>) {
        let Some(mut r) = self.request else {
            self.op = Op::None;
            return;
        };
        let now = self.p.now_ns();
        match (self.step, result) {
            (Step::Retune, Ok(_)) => self.attempt(),
            (Step::Transfer, Ok(_)) => match r.kind {
                #[cfg(not(feature = "read-only"))]
                Kind::Write(_) if !cfg!(feature = "break-write-unchecked") => {
                    r.program_deadline = now + PROGRAM_NS;
                    self.request = Some(r);
                    self.card_status(Step::Programmed);
                }
                _ => self.finish(Outcome::Ok),
            },
            (Step::FlushIdle, Ok(_)) => {
                r.program_deadline = now + PROGRAM_NS;
                self.request = Some(r);
                self.card_status(Step::Programmed);
            }
            (Step::Programmed, Ok(response)) => {
                let status = response[0];
                let programmed =
                    card::state(status) == card::STATE_TRAN && status & card::R1_READY != 0;
                if programmed || cfg!(feature = "break-program-unwaited") {
                    self.finish(Outcome::Ok);
                } else if now < r.program_deadline || cfg!(feature = "break-wait-forever") {
                    self.step = Step::ProgramPause;
                    self.pause(STATUS_PAUSE_NS);
                } else {
                    self.recover(Fault::Timeout);
                }
            }
            (Step::ProgramPause, _) => self.card_status(Step::Programmed),
            (Step::Abort, Err(Fault::ResetStuck)) => self.fail(Failure::ResetStuck),
            // The answer to the stop depends on the state of the card: CMD13 tells it.
            (Step::Abort, _) => {
                self.step = Step::AbortPause;
                self.pause(50 * US);
            }
            (Step::AbortPause, _) => {
                self.step = Step::AbortDat0;
                self.op = self.busy_wait();
            }
            (Step::AbortDat0, _) => self.card_status(Step::CardState),
            (Step::CardState, Err(Fault::ResetStuck)) => self.fail(Failure::ResetStuck),
            (Step::CardState, result) => {
                let tran = result.is_ok_and(|s| card::state(s[0]) == card::STATE_TRAN);
                if !self.may_retry() {
                    self.finish(Outcome::Io);
                } else if tran {
                    self.attempt();
                } else {
                    self.restart();
                }
            }
            (_, Err(Fault::ClockStuck)) => self.fail(Failure::ClockStuck),
            (_, Err(fault)) => self.recover(fault),
            _ => self.finish(Outcome::Io),
        }
    }

    fn resume(&mut self, result: Result<[u32; 4], Fault>) {
        match self.mode {
            Mode::Starting => self.starting(result),
            Mode::Running => self.running(result),
            Mode::New | Mode::Down => {}
        }
    }

    // ----- operations -----

    fn send(&mut self, cmd: Cmd) {
        let now = self.p.now_ns();
        self.op = Op::Cmd(Run {
            cmd,
            prefix: cmd.app,
            phase: Phase::Inhibit,
            deadline: now + INHIBIT_NS,
        });
    }

    fn reset(&mut self, bits: u32) {
        self.p.write32(CLOCK, self.clock | bits);
        self.op = Op::Reset {
            deadline: self.p.now_ns() + RESET_NS,
        };
    }

    fn pause(&mut self, ns: u64) {
        self.op = Op::Sleep {
            until: self.p.now_ns() + ns,
        };
    }

    /// Stops the card's clock, sets the divisor for at most `hz` and starts the internal clock
    /// (3.2.3). The card's clock starts once the internal one is stable.
    fn set_clock(&mut self, hz: u64) {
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
    fn take_status(&mut self) -> u32 {
        let status = self.p.read32(STATUS);
        if status != 0 {
            self.p.write32(STATUS, status);
        }
        self.removed |= status & INT_REMOVAL != 0 && !cfg!(feature = "break-removal-ignored");
        status
    }

    fn expired(&self, deadline: u64) -> bool {
        !cfg!(feature = "break-wait-forever") && self.p.now_ns() >= deadline
    }

    /// The registers of a command, the command last.
    fn issue(&mut self, cmd: &Cmd) {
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
            // SAFETY: the table region is a page of the owner's memory, checked in `first`,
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
    fn advance(&mut self) -> Option<Result<[u32; 4], Fault>> {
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
                    #[cfg(feature = "diagnose")]
                    let at_once = self.diag.no_pause;
                    #[cfg(not(feature = "diagnose"))]
                    let at_once = false;
                    if at_once || cfg!(feature = "break-clock-at-once") {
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

    fn command(&mut self, mut run: Run) -> Option<Result<[u32; 4], Fault>> {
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

/// The partition table is read one block at a time, with CMD17 only, through the same path as
/// every request. The driver polls itself here and waits with `Platform::idle`; the limits of a
/// request bound the wait.
impl<P: Platform> CardRead for Sd<P> {
    fn read(&mut self, block: u64, out: &mut [u8; SECTOR]) -> Result<(), DeviceError> {
        let sectors = self.info.ok_or(DeviceError)?.sectors;
        let block = u32::try_from(block).map_err(|_| DeviceError)?;
        if u64::from(block) >= sectors {
            return Err(DeviceError);
        }
        self.begin(Kind::Table, block, 1).map_err(|_| DeviceError)?;
        loop {
            match self.poll() {
                Event::Done(c) => {
                    if c.outcome != Outcome::Ok {
                        return Err(DeviceError);
                    }
                    *out = self.scratch();
                    return Ok(());
                }
                Event::Failed(failure) => {
                    self.ending = Some(failure);
                    return Err(DeviceError);
                }
                Event::Idle => self.p.idle(self.wake()),
                Event::Working | Event::Up => {}
            }
        }
    }
}

#[cfg(all(test, feature = "read-only"))]
#[path = "read_only_tests.rs"]
mod read_only_tests;
