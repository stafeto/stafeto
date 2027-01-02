// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The V3D 7.1 of the Raspberry Pi 5 (stafeto#1901): what the driver service does with the GPU,
//! without system calls, so that the host tests run it against a model of the registers.
//!
//! Every program has its own page table ([`table`]). [`switch`] runs the jobs and changes the
//! table between programs, [`queue`] holds the sessions, their jobs and the time limits,
//! [`reset`] brings a hung GPU back. [`Driver`] ties them; [`service`] says what is left to the
//! service.
//!
//! The design is in the note of stafeto#1900; the registers and their sources are in [`regs`].

#![no_std]

#[cfg(test)]
mod model_tests;
pub mod queue;
pub mod regs;
pub mod reset;
pub mod service;
pub mod switch;
pub mod table;

use queue::{LIMITS, Limits, Queue, State, SubmitError, Watch};
use regs::Block;
use service::{Client, Init};
use switch::{Config, Engine, Fault, Job, Poll, Program, Refused, SetupError};

/// Resets the driver asks of init within a minute.
pub const RESETS_PER_MINUTE: usize = 6;
const MINUTE_US: u64 = 60_000_000;
/// Jobs in a row that may fail to start before the GPU counts as dead.
const FAILED_STARTS: u32 = 2;

/// The registers of the GPU, 32 bits wide, and the clock.
pub trait Bus {
    /// Reads with acquire semantics.
    fn read(&mut self, block: Block, offset: u32) -> u32;
    fn write(&mut self, block: Block, offset: u32, value: u32);
    /// The writes to memory before this call reach memory before the register writes after it
    /// (`dsb`).
    fn barrier(&mut self);
    /// A short step of a poll of a register.
    fn pause_us(&mut self, us: u32);
    fn now_us(&mut self) -> u64;
}

/// What the last [`Driver::step`] saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// No job waits; the empty table stands.
    Idle,
    /// A job runs, of a program or of the service; the caller waits for the interrupt or its
    /// tick.
    Running,
    /// Nothing runs and nothing may start before this time: the hold of the empty table, or
    /// the resets of this minute are used up.
    Sleep { until_us: u64 },
    /// A job ended.
    Done { session: usize },
    /// The GPU was reset because of the job of `session`.
    Reset { session: usize, fault: Fault },
    /// The GPU was reset outside a job: a job that did not start (it stays in its queue), or a
    /// failed park.
    Recovered { fault: Fault },
    /// The GPU is out of use: the service ends and init quiesces the device.
    Dead,
}

#[derive(Clone, Copy)]
enum Phase {
    Rest,
    /// A job of a program runs.
    Job {
        session: usize,
        watch: Watch,
    },
    /// The cleaning job runs. `check` marks the one after the setup and after a reset.
    Clean {
        since: u64,
        check: bool,
    },
    /// The empty table is held between two programs.
    Hold {
        until: u64,
    },
}

pub struct Driver<B: Bus + Init> {
    engine: Engine<B>,
    queue: Queue,
    phase: Phase,
    limits: Limits,
    config: Config,
    /// The times of the last resets, the oldest first.
    resets: [Option<u64>; RESETS_PER_MINUTE],
    failed_starts: u32,
    /// A reset inside [`Driver::released`] that the next step reports.
    unreported: Option<Fault>,
    dead: bool,
}

impl<B: Bus + Init> Driver<B> {
    /// Sets the GPU up and starts the cleaning job as the first check; the next steps end it,
    /// and say [`Step::Dead`] when it fails.
    pub fn new(bus: B, config: Config) -> Result<Driver<B>, SetupError> {
        let mut engine = Engine::new(bus, config);
        engine.setup()?;
        engine.begin_clean().map_err(SetupError::Fault)?;
        let since = engine.bus_mut().now_us();
        Ok(Driver {
            engine,
            queue: Queue::default(),
            phase: Phase::Clean { since, check: true },
            limits: LIMITS,
            config,
            resets: [None; RESETS_PER_MINUTE],
            failed_starts: 0,
            unreported: None,
            dead: false,
        })
    }

    /// The limits of a job (the record of the service can raise them for a test suite).
    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    pub fn bus(&self) -> &B {
        self.engine.bus()
    }

    pub fn bus_mut(&mut self) -> &mut B {
        self.engine.bus_mut()
    }

    fn now(&mut self) -> u64 {
        self.engine.bus_mut().now_us()
    }

    /// A new session; `None` when all places are taken.
    pub fn open(&mut self, client: Client) -> Option<usize> {
        if self.dead {
            return None;
        }
        let now = self.now();
        self.queue.open(client, now)
    }

    pub fn submit(&mut self, session: usize, job: Job) -> Result<u64, SubmitError> {
        if self.dead {
            return Err(SubmitError::Dead);
        }
        let now = self.now();
        self.queue.submit(session, job, now)
    }

    /// The entries of the session's table changed (a pool was added).
    pub fn table_changed(&mut self, session: usize) {
        if let Some(Some(s)) = self.queue.sessions.get(session) {
            self.engine.table_changed(s.program.id);
        }
    }

    pub fn state(&self, session: usize) -> Option<State> {
        Some(self.queue.sessions.get(session)?.as_ref()?.state)
    }

    /// The refused trailing requests of the L2T seen while a job ran, and the last one.
    pub fn strays(&self) -> (u32, Option<Refused>) {
        self.engine.strays()
    }

    /// The program of `session` is gone: its waiting jobs are dropped and a running one keeps
    /// its limits. [`Driver::released`] tells when its table and pages are free.
    pub fn close(&mut self, session: usize) {
        if let Some(Some(s)) = self.queue.sessions.get_mut(session) {
            s.closing = true;
            s.drop_jobs();
        }
    }

    /// `true` once the GPU cannot reach the memory of the closed `session`: the empty table or
    /// another program's stands and nothing of this table is cached. The place is free again
    /// after it, and the caller erases the table, runs a barrier and unpins. On a dead GPU the
    /// answer stays `false`: the pins are init's to remove. A reset on the way is told by the
    /// next [`Driver::step`].
    pub fn released(&mut self, session: usize) -> bool {
        let closing = matches!(self.queue.sessions.get(session), Some(Some(s)) if s.closing);
        if !closing || self.dead {
            return false;
        }
        match self.phase {
            Phase::Job { session: s, .. } if s == session => return false,
            Phase::Rest => {
                if let Err(fault) = self.engine.park() {
                    if self.recover() {
                        self.unreported = Some(fault);
                    }
                    return false;
                }
            }
            // Another table stands, and the change to it flushed the translations.
            _ => {}
        }
        self.queue.sessions[session] = None;
        true
    }

    /// Looks at what runs and starts the next thing.
    pub fn step(&mut self) -> Step {
        if self.dead {
            return Step::Dead;
        }
        if let Some(fault) = self.unreported.take() {
            return Step::Recovered { fault };
        }
        match self.phase {
            Phase::Job { session, watch } => self.watch(session, watch),
            Phase::Clean { since, check } => self.cleaning(since, check),
            Phase::Hold { until } => {
                if self.now() < until {
                    Step::Sleep { until_us: until }
                } else {
                    self.phase = Phase::Rest;
                    self.begin()
                }
            }
            Phase::Rest => self.begin(),
        }
    }

    /// The time the next reset would be the seventh of its minute until.
    fn held_until(&mut self) -> Option<u64> {
        let now = self.now();
        self.resets[0]
            .map(|oldest| oldest + MINUTE_US)
            .filter(|&until| now < until)
    }

    /// Parks the idle GPU and gives `then`.
    fn rest(&mut self, then: Step) -> Step {
        match self.engine.park() {
            Ok(()) => then,
            Err(fault) => {
                if self.recover() {
                    Step::Recovered { fault }
                } else {
                    Step::Dead
                }
            }
        }
    }

    fn begin(&mut self) -> Step {
        let Some((session, job)) = self.queue.peek() else {
            return self.rest(Step::Idle);
        };
        if let Some(until_us) = self.held_until() {
            return self.rest(Step::Sleep { until_us });
        }
        let Some(s) = self.queue.sessions[session].as_ref() else {
            return Step::Idle;
        };
        let program = s.program;
        let leaving = self.engine.dirty().filter(|p| p.id != program.id);
        if self.engine.needs_clean(program.id) {
            return match self.engine.begin_clean() {
                Ok(()) => {
                    let since = self.now();
                    self.phase = Phase::Clean {
                        since,
                        check: false,
                    };
                    Step::Running
                }
                Err(fault) => self.failed_start(leaving, fault),
            };
        }
        let started = self.engine.start(program, job);
        self.count_late();
        match started {
            Ok(()) => {
                self.queue.take(session);
                self.failed_starts = 0;
                let at = self.engine.progress();
                let now = self.now();
                self.phase = Phase::Job {
                    session,
                    watch: Watch::new(now, at),
                };
                Step::Running
            }
            Err(fault) => self.failed_start(leaving, fault),
        }
    }

    fn cleaning(&mut self, since: u64, check: bool) -> Step {
        let polled = self.engine.poll_clean().and_then(|poll| {
            let late = self.now().saturating_sub(since) >= u64::from(self.config.cleaning_us);
            match poll {
                Poll::Running if late => Err(Fault::Timeout(switch::Wait::Cleaning)),
                Poll::Running => Ok(false),
                Poll::Done => self.engine.end_clean().map(|()| true),
            }
        });
        self.count_late();
        match polled {
            Ok(false) => Step::Running,
            Ok(true) => {
                if !check && self.config.empty_hold_us != 0 {
                    let until = self.now() + u64::from(self.config.empty_hold_us);
                    self.phase = Phase::Hold { until };
                    Step::Sleep { until_us: until }
                } else {
                    self.phase = Phase::Rest;
                    self.begin()
                }
            }
            Err(_) if check => {
                self.dead = true;
                Step::Dead
            }
            Err(fault) => {
                let leaving = self.engine.dirty();
                self.failed_start(leaving, fault)
            }
        }
    }

    /// The change of program or the launch failed: the job stays at the head of its queue and
    /// its session is not blamed. The program that was leaving gets a strike.
    fn failed_start(&mut self, leaving: Option<Program>, fault: Fault) -> Step {
        self.phase = Phase::Rest;
        if let Some(program) = leaving {
            let now = self.now();
            self.queue.strike(program.user, now);
            for s in self.queue.sessions.iter_mut().flatten() {
                if s.program.id == program.id {
                    s.state.strikes = s.state.strikes.saturating_add(1);
                }
            }
        }
        self.failed_starts += 1;
        if self.failed_starts >= FAILED_STARTS {
            self.dead = true;
            Step::Dead
        } else if self.recover() {
            Step::Recovered { fault }
        } else {
            Step::Dead
        }
    }

    fn watch(&mut self, session: usize, mut watch: Watch) -> Step {
        let limits = self.limits;
        let compositor_waits = self.queue.compositor_waits(session);
        let polled = self.engine.poll();
        self.count_late();
        let polled = polled.and_then(|poll| {
            let at = self.engine.progress();
            let now = self.now();
            if poll == Poll::Running && watch.expired(now, at, limits, compositor_waits) {
                Err(Fault::Hung)
            } else {
                Ok(poll)
            }
        });
        let now = self.now();
        match polled {
            Ok(Poll::Running) => {
                self.phase = Phase::Job { session, watch };
                Step::Running
            }
            Ok(Poll::Done) => {
                self.phase = Phase::Rest;
                self.queue.charge(session, watch.used(now));
                if let Some(s) = &mut self.queue.sessions[session] {
                    s.finish_one();
                }
                Step::Done { session }
            }
            Err(fault) => {
                self.queue.charge(session, watch.used(now));
                let mut user = None;
                if let Some(s) = &mut self.queue.sessions[session] {
                    s.state.resets = s.state.resets.saturating_add(1);
                    if fault == Fault::OutOfMemory {
                        s.finish_one();
                    } else {
                        user = Some(s.program.user);
                        s.drop_jobs();
                    }
                }
                if let Some(user) = user {
                    self.queue.strike(user, now);
                }
                if self.recover() {
                    Step::Reset { session, fault }
                } else {
                    Step::Dead
                }
            }
        }
    }

    fn count_late(&mut self) {
        let Some((id, count)) = self.engine.take_late() else {
            return;
        };
        for s in self.queue.sessions.iter_mut().flatten() {
            if s.program.id == id {
                s.state.late = s.state.late.saturating_add(count);
            }
        }
    }

    /// Resets the GPU and starts the cleaning job as the check. `false` leaves it dead. A
    /// seventh reset within a minute is not asked of init.
    fn recover(&mut self) -> bool {
        self.phase = Phase::Rest;
        if self.held_until().is_some() {
            self.dead = true;
            return false;
        }
        let now = self.now();
        self.resets.rotate_left(1);
        self.resets[RESETS_PER_MINUTE - 1] = Some(now);
        let done = reset::reset(&mut self.engine, self.config.wait_us, self.config.step_us).is_ok()
            && self.engine.begin_clean().is_ok();
        if done {
            let since = self.now();
            self.phase = Phase::Clean { since, check: true };
        }
        self.dead = !done;
        done
    }
}
