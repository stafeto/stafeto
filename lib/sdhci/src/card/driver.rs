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

use super::{self as card, Scr, Switch};
use crate::engine::{
    COMMAND_NS, Cmd, Data, Engine, Fault, MS, Platform, Protocol, Region, Response, SEC,
    TABLE_BYTES, US, Unfit, Wake,
};
use crate::regs::*;
use gpt::{DeviceError, SECTOR};
#[cfg(not(feature = "read-only"))]
use sd_window::WriteBlocks;
use sd_window::{CardRead, ReadBlocks};

/// The cells of data: four of 16 KiB in one cached region.
pub const CELL: usize = 16 * 1024;
pub const CELLS: usize = 4;
pub const CELLS_BYTES: usize = CELL * CELLS;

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

const SWITCH_NS: u64 = 500 * MS;
const OP_COND_NS: u64 = 1_500 * MS;
const OP_COND_PAUSE_NS: u64 = 10 * MS;
/// The write busy of a card, and the reading of an extension register (1 s, 5.7.2.1).
const PROGRAM_NS: u64 = SEC;
const STATUS_PAUSE_NS: u64 = 100 * US;
/// Supply ramp and the 74 clocks before CMD0.
const POWER_NS: u64 = 2 * MS;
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
    settled: bool,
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
    engine: Engine<P>,
    config: Config,
    cells: Region,
    mode: Mode,
    step: Step,
    found: Found,
    info: Option<Info>,
    request: Option<Request>,
    /// An answer that waits for the next `poll`, and the end that follows it.
    answer: Option<Completion>,
    ending: Option<Failure>,
    failure: Option<Failure>,
    limit_hz: u64,
    host_high_speed: bool,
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
    table: Region,
    #[cfg(feature = "diagnose")]
    diag: Diag,
}

impl<P: Platform> Sd<P> {
    /// A driver over the slot; nothing is touched before the first `poll`.
    pub fn new(p: P, config: Config, table: Region, cells: Region) -> Sd<P> {
        Sd {
            engine: Engine::new(p, config.irq, table),
            config,
            cells,
            mode: Mode::New,
            step: Step::Lines,
            found: Found::default(),
            info: None,
            request: None,
            answer: None,
            ending: None,
            failure: None,
            limit_hz: HIGH_HZ,
            host_high_speed: false,
            start_deadline: 0,
            starts: [None; 2],
            flush_owed: false,
            lost: false,
            crc_streak: 0,
            errors: 0,
            stop_word: None,
            table,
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
        let now = self.engine.p.now_ns();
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
        self.engine.take_status();
        if self.engine.removed() || self.engine.p.read32(PRESENT) & PS_INSERTED == 0 {
            self.fail(Failure::CardGone);
        } else if kind == Kind::Flush && self.flush_owed {
            self.flush_owed = false;
            self.finish(Outcome::Io);
        } else if kind == Kind::Flush && cfg!(feature = "break-flush-early") {
            self.finish(Outcome::Ok);
        } else if self.engine.clock_hz() > self.limit_hz {
            self.step = Step::Retune;
            self.engine.set_clock(self.limit_hz);
        } else {
            self.attempt();
        }
        Ok(())
    }

    /// When the next `poll` is due.
    pub fn wake(&self) -> Wake {
        let now = self.engine.p.now_ns();
        if self.answer.is_some() || self.ending.is_some() || self.mode == Mode::New {
            return Wake {
                at: now,
                irq: false,
            };
        }
        self.engine.wake(now)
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
            Mode::Running if self.engine.is_idle() => {
                self.engine.take_status();
                if !self.engine.removed() {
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
            self.diag.entry_clock = self.engine.p.read32(CLOCK);
            self.diag.entry_present = self.engine.p.read32(PRESENT);
        }
        let end = |r: &Region| r.pa.saturating_add(r.len as u64);
        let caps = match self.engine.probe(end(&self.table).max(end(&self.cells))) {
            Ok(caps) => caps,
            Err(Unfit::NoAdma) => return self.fail(Failure::NoAdma),
            Err(Unfit::NoBaseClock) => return self.fail(Failure::NoBaseClock),
            Err(Unfit::AddressReach) => return self.fail(Failure::AddressReach),
        };
        self.host_high_speed = caps & CAP_HIGH_SPEED != 0;
        self.mode = Mode::Starting;
        self.start();
    }

    /// The start of the card from the lines: at boot and again in a recovery.
    fn start(&mut self) {
        self.start_deadline = self.engine.p.now_ns() + START_NS;
        self.found = Found::default();
        self.step = Step::Lines;
        self.engine.reset_lines();
    }

    /// A wait for the end of the card's busy, inside the time of the request in work.
    fn busy_wait(&mut self) {
        let deadline = self.engine.p.now_ns() + PROGRAM_NS;
        self.engine
            .wait_dat0(self.request.map_or(deadline, |r| deadline.min(r.deadline)));
    }

    fn rca_arg(&self) -> u32 {
        self.found.rca << 16
    }

    fn op_condition(&mut self) {
        // HCS and the whole 2.7 to 3.6 V window; no switch of voltage is ever asked for.
        let mut cmd = Cmd::new(41, 0x40FF_8000, Response::R3);
        cmd.app = true;
        self.step = Step::OpCondition;
        self.engine.send(cmd);
    }

    fn card_status(&mut self, step: Step) {
        let mut cmd = Cmd::new(13, self.rca_arg(), Response::R1);
        // After a failure the state alone counts: the error bits speak of what failed.
        if step == Step::CardState {
            cmd.ignore = u32::MAX;
        }
        self.step = step;
        self.engine.send(cmd);
    }

    fn switch_function(&mut self, step: Step, set: bool) {
        let arg = 0x00FF_FFF1 | (u32::from(set) << 31);
        self.step = step;
        self.engine
            .read_scratch(Cmd::new(6, arg, Response::R1), 64, SWITCH_NS);
    }

    /// A card needs 8 clocks after the data of CMD6 before the clock may stop (Physical Layer
    /// 4.3.10 and 4.4): 20 us at 400 kHz.
    fn switched(&mut self) {
        self.step = Step::Switched;
        if cfg!(feature = "break-switch-at-once") {
            return self.fast_clock();
        }
        self.engine.pause(50 * US);
    }

    fn fast_clock(&mut self) {
        let signal_18 = self.engine.signal_18();
        if self.found.high_speed {
            self.engine
                .p
                .write32(HOST, self.engine.p.read32(HOST) | HC_HIGH_SPEED);
            if signal_18 {
                let h2 = self.engine.p.read32(HOST2) & !H2_UHS;
                self.engine.p.write32(HOST2, h2 | H2_UHS_SDR25);
            }
        }
        let hz = if self.found.high_speed {
            HIGH_HZ
        } else {
            DEFAULT_HZ
        };
        self.step = Step::FastClock;
        self.engine.set_clock(hz.min(self.limit_hz));
    }

    #[cfg(feature = "diagnose")]
    fn tell_start(&self) {
        let d = self.diag;
        let timing = self.engine.timing();
        self.engine.p.log(format_args!(
            "sd-diag: start: high speed {}, {} Hz, CLK_STABLE after {} reads, {} ns from CLK_SD to CMD13, DAT0 settled {}, on entry CLOCK {:#010x} PRESENT {:#010x}",
            self.found.high_speed,
            self.engine.clock_hz(),
            timing.stable_reads,
            timing.gap_ns,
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
                self.engine
                    .p
                    .log(format_args!("sd: start failed at Status: {fault:?}"));
                self.tell_start();
                self.step = Step::DiagPause;
                self.engine.pause(1_000 * US);
                true
            }
            (Step::DiagPause, _) => {
                self.step = Step::DiagStatus;
                self.engine.send(status_cmd(arg));
                true
            }
            (Step::DiagStatus, Ok(response)) => {
                self.engine.p.log(format_args!(
                    "sd-diag: CMD13 again at {} Hz: R1 {:#010x}",
                    self.engine.clock_hz(),
                    response[0]
                ));
                self.fail(Failure::Start);
                true
            }
            (Step::DiagStatus, Err(fault)) => {
                self.engine.p.log(format_args!(
                    "sd-diag: CMD13 again at {} Hz: {fault:?}",
                    self.engine.clock_hz()
                ));
                let host = self.engine.p.read32(HOST) & !HC_HIGH_SPEED;
                self.engine.p.write32(HOST, host);
                let host2 = self.engine.p.read32(HOST2) & !H2_UHS;
                self.engine.p.write32(HOST2, host2);
                self.step = Step::DiagSlowClock;
                self.engine.set_clock(SLOW_HZ);
                true
            }
            (Step::DiagSlowClock, _) => {
                self.step = Step::DiagSlowStatus;
                self.engine.send(status_cmd(arg));
                true
            }
            (Step::DiagSlowStatus, result) => {
                match result {
                    Ok(response) => self.engine.p.log(format_args!(
                        "sd-diag: CMD13 at {} Hz: R1 {:#010x}",
                        self.engine.clock_hz(),
                        response[0]
                    )),
                    Err(fault) => self.engine.p.log(format_args!(
                        "sd-diag: CMD13 at {} Hz: {fault:?}",
                        self.engine.clock_hz()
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
        if self.engine.expired(self.start_deadline) {
            return self.fail(Failure::Start);
        }
        if self
            .request
            .is_some_and(|r| self.engine.expired(r.deadline))
        {
            self.finish(Outcome::Io);
        }
        if result.is_err() && self.engine.p.read32(PRESENT) & PS_INSERTED == 0 {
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
                self.found.op_deadline = self.engine.p.now_ns() + OP_COND_NS;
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
                self.engine
                    .p
                    .log(format_args!("sd: start failed at {step:?}: {fault:?}"));
                return self.fail(Failure::Start);
            }
        };
        match self.step {
            Step::Lines => {
                // A removal latched before this driver ran is not news.
                self.engine.take_status();
                if self.info.is_none() {
                    self.engine.forget_removal();
                }
                self.engine.host_defaults();
                self.step = Step::SlowClock;
                self.engine.set_clock(SLOW_HZ);
            }
            Step::SlowClock => {
                let host = self.engine.p.read32(HOST);
                if host & HC_POWER == 0 {
                    let allowed = self.config.power_when_off
                        && !self.engine.signal_18()
                        && self.engine.p.read32(CAPS) & CAP_33V != 0;
                    if !allowed {
                        return self.fail(Failure::NoPower);
                    }
                    self.engine
                        .p
                        .write32(HOST, (host & !0xF00) | HC_VOLTS_33 | HC_POWER);
                    // The clock is enabled again: a slot without power stops it.
                    self.engine.restore_clock();
                }
                if self.engine.p.read32(PRESENT) & PS_INSERTED == 0 {
                    return self.fail(Failure::NoCard);
                }
                self.step = Step::Power;
                self.engine.pause(POWER_NS);
            }
            Step::Power => {
                self.step = Step::Settle;
                self.busy_wait();
            }
            Step::Settle => {
                self.step = Step::GoIdle;
                self.engine.send(Cmd::new(0, 0, Response::None));
            }
            Step::GoIdle => {
                // 2.7 to 3.6 V and the check pattern (4.3.13).
                self.step = Step::IfCondition;
                self.engine.send(Cmd::new(8, 0x1AA, Response::R7));
            }
            Step::IfCondition => {
                if response[0] & 0xFFF != 0x1AA {
                    return self.fail(Failure::Unusable);
                }
                self.found.if_condition = true;
                self.found.op_deadline = self.engine.p.now_ns() + OP_COND_NS;
                self.op_condition();
            }
            Step::OpCondition => {
                let ocr = response[0];
                if ocr & (1 << 31) == 0 {
                    if self.engine.p.now_ns() >= self.found.op_deadline
                        && !cfg!(feature = "break-wait-forever")
                    {
                        return self.fail(Failure::Start);
                    }
                    self.step = Step::OpPause;
                    return self.engine.pause(OP_COND_PAUSE_NS);
                }
                if !self.found.if_condition || ocr & (1 << 30) == 0 {
                    return self.fail(Failure::NotHighCapacity);
                }
                self.step = Step::AllCid;
                self.engine.send(Cmd::new(2, 0, Response::R2));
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
                self.engine.send(Cmd::new(3, 0, Response::R6));
            }
            Step::Rca => {
                self.found.rca = response[0] >> 16;
                if self.found.rca == 0 {
                    return self.fail(Failure::Unusable);
                }
                self.step = Step::Csd;
                self.engine.send(Cmd::new(9, self.rca_arg(), Response::R2));
            }
            Step::Csd => {
                let Some(sectors) = card::csd_sectors(response) else {
                    return self.fail(Failure::NotHighCapacity);
                };
                self.found.sectors = sectors;
                self.step = Step::Select;
                self.engine.send(Cmd::new(7, self.rca_arg(), Response::R1b));
            }
            Step::Select => {
                if response[0] & card::R1_LOCKED != 0 {
                    return self.fail(Failure::Locked);
                }
                let mut cmd = Cmd::new(51, 0, Response::R1);
                cmd.app = true;
                self.step = Step::Scr;
                self.engine.read_scratch(cmd, 8, COMMAND_NS * 2);
            }
            Step::Scr => {
                let Some(scr) = Scr::parse(&self.engine.scratch()) else {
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
                self.engine.send(cmd);
            }
            Step::Width => {
                self.engine
                    .p
                    .write32(HOST, self.engine.p.read32(HOST) | HC_WIDTH4);
                if self.found.scr_switch && self.host_high_speed {
                    self.switch_function(Step::Check, false);
                } else {
                    self.switched();
                }
            }
            Step::Check => {
                let s = Switch::parse(&self.engine.scratch());
                if s.supported && s.selected && !s.busy {
                    self.switch_function(Step::Switch, true);
                } else {
                    self.switched();
                }
            }
            Step::Switch => {
                self.found.high_speed = Switch::parse(&self.engine.scratch()).selected;
                self.switched();
            }
            Step::Switched => self.fast_clock(),
            Step::FastClock => self.card_status(Step::Status),
            Step::Status => {
                if card::state(response[0]) != card::STATE_TRAN {
                    return self.fail(Failure::Start);
                }
                if self.found.scr_extension && !cfg!(feature = "break-cache-on") {
                    let arg = card::read_extension(0, 0, SECTOR as u32);
                    self.step = Step::General;
                    self.engine.read_scratch(
                        Cmd::new(48, arg, Response::R1),
                        SECTOR as u16,
                        PROGRAM_NS,
                    );
                } else {
                    self.sector0();
                }
            }
            Step::General => {
                match card::find_function(&self.engine.scratch(), card::SFC_PERFORMANCE) {
                    Some((function, address)) => {
                        self.found.function = function;
                        self.found.address = address;
                        let arg = card::read_extension(function, address + card::CACHE_ENABLE, 1);
                        self.step = Step::Register;
                        self.engine.read_scratch(
                            Cmd::new(48, arg, Response::R1),
                            SECTOR as u16,
                            PROGRAM_NS,
                        );
                    }
                    None => self.sector0(),
                }
            }
            Step::Register => {
                if self.engine.scratch::<1>()[0] & 1 != 0 {
                    return self.fail(Failure::CacheOn);
                }
                self.sector0();
            }
            Step::Sector0 => {
                #[cfg(feature = "diagnose")]
                self.tell_start();
                self.started()
            }
            _ => self.fail(Failure::Start),
        }
    }

    /// The last step of a start: one block through ADMA2.
    fn sector0(&mut self) {
        self.step = Step::Sector0;
        self.engine
            .read_scratch(Cmd::new(17, 0, Response::R1), SECTOR as u16, PROGRAM_NS);
    }

    fn started(&mut self) {
        let found = self.found;
        let info = Info {
            sectors: found.sectors,
            cid: found.cid,
            clock_hz: self.engine.clock_hz(),
            high_speed: found.high_speed,
            signal_18: self.engine.signal_18(),
            address_64: self.engine.address_64(),
            version: self.engine.version(),
        };
        let first = self.info;
        if first.is_none() {
            self.lost = false;
        }
        self.mode = Mode::Running;
        self.engine.drop_op();
        if let Some(first) = first {
            let same = first.cid == info.cid && first.sectors == info.sectors;
            if !same && !cfg!(feature = "break-other-card") {
                self.engine
                    .p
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
        let now = self.engine.p.now_ns();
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
                self.engine
                    .wait_dat0((now + PROGRAM_NS).min(r.try_deadline));
                return;
            }
        };
        let pa = match cell {
            Some(cell) => {
                let va = self.cells.va + usize::from(cell) * CELL;
                if read {
                    // No dirty line may go back over what the card writes.
                    self.engine.p.clean_invalidate(va, len);
                } else if !cfg!(feature = "break-no-clean") && !cfg!(feature = "break-late-clean") {
                    self.engine.p.clean(va, len);
                }
                self.cells.pa + (usize::from(cell) * CELL) as u64
            }
            None => self.engine.scratch_pa(),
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
            auto_stop: r.count > 1,
        });
        cmd.timeout = r.try_deadline.saturating_sub(now);
        self.step = Step::Transfer;
        self.engine.send(cmd);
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
                self.engine.p.rmb();
            }
            self.engine
                .p
                .clean_invalidate(va, usize::from(r.count) * SECTOR);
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
                && self.engine.clock_hz() > DEFAULT_HZ
                && !cfg!(feature = "break-crc-kept-fast")
            {
                self.engine.p.log(format_args!(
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
        self.engine.p.log(format_args!("sd: down: {failure:?}"));
        self.engine.mute();
        self.finish(Outcome::Io);
        self.mode = Mode::Down;
        self.engine.drop_op();
        self.failure = Some(failure);
        self.ending = Some(failure);
    }

    fn advance(&mut self) -> Option<Result<[u32; 4], Fault>> {
        let mut rules = Rules {
            rca: self.found.rca,
            cells: self.cells,
            lost: &mut self.lost,
            stop_word: &mut self.stop_word,
            #[cfg(feature = "diagnose")]
            starting: (self.mode == Mode::Starting).then_some(self.step),
        };
        self.engine.advance(&mut rules)
    }

    /// A command straight to the last gate.
    #[cfg(all(test, feature = "read-only"))]
    fn issue(&mut self, cmd: &Cmd) {
        let rules = Rules {
            rca: self.found.rca,
            cells: self.cells,
            lost: &mut self.lost,
            stop_word: &mut self.stop_word,
            #[cfg(feature = "diagnose")]
            starting: None,
        };
        self.engine.issue(&rules, cmd);
    }

    fn log_fault(&mut self, what: &str, block: u32, fault: Fault) {
        self.errors = self.errors.saturating_add(1);
        if self.errors <= LOGGED {
            self.engine.p.log(format_args!(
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
            && self.engine.clock_hz() > DEFAULT_HZ
        {
            r.crc = true;
            self.request = Some(r);
        }
        if fault == Fault::ResetStuck {
            return self.fail(Failure::ResetStuck);
        }
        self.engine.take_status();
        if self.engine.removed() || self.engine.p.read32(PRESENT) & PS_INSERTED == 0 {
            return self.fail(Failure::CardGone);
        }
        if cfg!(feature = "break-no-stop") {
            return self.card_status(Step::CardState);
        }
        let mut stop = Cmd::new(12, 0, Response::R1b);
        stop.abort = true;
        stop.ignore = u32::MAX;
        self.step = Step::Abort;
        self.engine.send(stop);
    }

    /// Whether the request in work may be tried once more.
    fn may_retry(&self) -> bool {
        self.request.is_some_and(|r| {
            (r.tries < TRIES || cfg!(feature = "break-retry-forever"))
                && (self.engine.p.now_ns() < r.deadline || cfg!(feature = "break-wait-forever"))
        })
    }

    /// The second stage: the card from CMD0.
    fn restart(&mut self) {
        let now = self.engine.p.now_ns();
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
            self.engine.drop_op();
            return;
        };
        let now = self.engine.p.now_ns();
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
                    self.engine.pause(STATUS_PAUSE_NS);
                } else {
                    self.recover(Fault::Timeout);
                }
            }
            (Step::ProgramPause, _) => self.card_status(Step::Programmed),
            (Step::Abort, Err(Fault::ResetStuck)) => self.fail(Failure::ResetStuck),
            // The answer to the stop depends on the state of the card: CMD13 tells it.
            (Step::Abort, _) => {
                self.step = Step::AbortPause;
                self.engine.pause(50 * US);
            }
            (Step::AbortPause, _) => {
                self.step = Step::AbortDat0;
                self.busy_wait();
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
}

/// What the card says about the engine's commands.
struct Rules<'a> {
    rca: u32,
    cells: Region,
    /// A card status had one of `card::R1_LOST`.
    lost: &'a mut bool,
    stop_word: &'a mut Option<u32>,
    /// The step of a start in work, for the lines of a fault.
    #[cfg(feature = "diagnose")]
    starting: Option<Step>,
}

impl Rules<'_> {
    /// Every card status that is read passes here.
    fn observe(&mut self, status: u32) {
        *self.lost |= status & card::R1_LOST != 0 && !cfg!(feature = "break-error-forgotten");
    }
}

impl<P: Platform> Protocol<P> for Rules<'_> {
    /// CMD55 goes before an application command.
    fn prefix(&self) -> Cmd {
        let mut prefix = Cmd::new(55, self.rca << 16, Response::R1);
        prefix.ignore = card::R1_PREVIOUS;
        prefix
    }

    fn prefix_refused(&self, response: u32) -> Option<Fault> {
        (response & card::R1_APP == 0).then_some(Fault::Card(response))
    }

    fn status(&mut self, status: u32, ignore: u32) -> Option<Fault> {
        self.observe(status);
        let errors = status & card::R1_ERRORS & !ignore;
        (errors != 0).then_some(Fault::Card(errors))
    }

    /// The answer to Auto CMD12 lies in the last word (2.2.7), and no later status repeats its
    /// error bits: a controller of version 3.00 leaves them to the driver.
    fn stopped(&mut self, word: u32, read: bool) -> Option<Fault> {
        *self.stop_word = Some(word);
        self.observe(word);
        let mut errors = card::R1_ERRORS;
        if read {
            errors &= !card::R1_OUT_OF_RANGE;
        }
        (word & errors != 0 && !cfg!(feature = "break-stop-unchecked"))
            .then_some(Fault::Card(word & errors))
    }

    /// A build that only reads sends nothing outside the commands of the start and of a read,
    /// and no data towards the card: the last gate before the command register.
    fn allows(&self, cmd: &Cmd) -> bool {
        !cfg!(feature = "read-only")
            || cfg!(feature = "break-read-only-open")
            || (READING_COMMANDS.contains(&cmd.index) && cmd.data.is_none_or(|d| d.read))
    }

    fn issued(&mut self, p: &P, cmd: &Cmd) {
        if cfg!(feature = "break-late-clean")
            && let Some(data) = cmd.data
            && !data.read
        {
            let at = (data.pa - self.cells.pa) as usize;
            let len = usize::from(data.blocks) * SECTOR;
            p.clean(self.cells.va + at, len);
        }
    }

    /// The registers as a command of a start left them.
    #[cfg(feature = "diagnose")]
    fn fault(&mut self, p: &P, after_ns: u64, index: u8, fault: Fault) {
        let Some(step) = self.starting else {
            return;
        };
        p.log(format_args!(
            "sd-diag: {step:?} CMD{index} {fault:?} after {after_ns} ns: STATUS {:#010x} PRESENT {:#010x} HOST {:#010x} CLOCK {:#010x} HOST2 {:#010x} COMMAND {:#010x} RESPONSE {:#010x}",
            p.read32(STATUS),
            p.read32(PRESENT),
            p.read32(HOST),
            p.read32(CLOCK),
            p.read32(HOST2),
            p.read32(COMMAND),
            p.read32(RESPONSE),
        ));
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
                    *out = self.engine.scratch();
                    return Ok(());
                }
                Event::Failed(failure) => {
                    self.ending = Some(failure);
                    return Err(DeviceError);
                }
                Event::Idle => self.engine.p.idle(self.wake()),
                Event::Working | Event::Up => {}
            }
        }
    }
}

#[cfg(all(test, feature = "read-only"))]
#[path = "../read_only_tests.rs"]
mod read_only_tests;
