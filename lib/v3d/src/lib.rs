// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The V3D 7.1 of the Raspberry Pi 5 (stafeto#1901): what the driver service does with the GPU,
//! without system calls, so that the host tests run it against a model of the registers.
//!
//! Every program has its own page table ([`table`]). [`switch`] runs the jobs and changes the
//! table between programs, [`queue`] holds the sessions, their jobs and the time limits,
//! [`reset`] brings a hung GPU back. [`Driver`] ties them: the service calls [`Driver::step`]
//! on each interrupt, timer and message.
//!
//! The design is in the note of stafeto#1900; the registers and their sources are in [`regs`].

#![no_std]

#[cfg(test)]
mod model_tests;
pub mod queue;
pub mod regs;
pub mod reset;
pub mod switch;
pub mod table;

use queue::{LIMITS, Limits, Queue, State, SubmitError, Watch};
use regs::Block;
use reset::ResetError;
use switch::{Config, Engine, Fault, Job, Poll, SetupError};

/// The registers of the GPU, 32 bits wide, the clock, and the one thing init does for the
/// service.
pub trait Bus {
    /// Reads with acquire semantics.
    fn read(&mut self, block: Block, offset: u32) -> u32;
    fn write(&mut self, block: Block, offset: u32, value: u32);
    /// The writes to memory before this call reach memory before the register writes after it
    /// (`dsb`).
    fn barrier(&mut self);
    fn pause_us(&mut self, us: u32);
    fn now_us(&mut self) -> u64;
    /// The reset of the whole block through the power manager (`DEVICE_RESET` to init). Called
    /// only after the GPU's requests to the memory bus have ended.
    #[allow(clippy::result_unit_err)]
    fn device_reset(&mut self) -> Result<(), ()>;
}

/// What the last [`Driver::step`] saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// No job waits; the empty table stands.
    Idle,
    /// A job runs; the caller waits for the interrupt or the timer.
    Running,
    /// A job ended.
    Done { session: usize },
    /// The GPU was reset because of the job of `session`.
    Reset { session: usize, fault: Fault },
    /// The GPU is out of use: the service ends and init quiesces the device.
    Dead,
}

pub struct Driver<B: Bus> {
    engine: Engine<B>,
    queue: Queue,
    current: Option<(usize, Watch)>,
    limits: Limits,
    wait_us: u32,
    step_us: u32,
    dead: bool,
}

impl<B: Bus> Driver<B> {
    /// Sets the GPU up and runs the cleaning job as the first check.
    pub fn new(bus: B, config: Config) -> Result<Driver<B>, SetupError> {
        let mut engine = Engine::new(bus, config);
        engine.setup()?;
        engine.clean().map_err(SetupError::Fault)?;
        Ok(Driver {
            engine,
            queue: Queue::default(),
            current: None,
            limits: LIMITS,
            wait_us: config.wait_us,
            step_us: config.step_us,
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

    /// A new session with the table at `table_pfn`; `None` when all places are taken.
    pub fn open(&mut self, table_pfn: u32, compositor: bool) -> Option<usize> {
        if self.dead {
            return None;
        }
        self.queue.open(table_pfn, compositor)
    }

    pub fn submit(&mut self, session: usize, job: Job) -> Result<u64, SubmitError> {
        if self.dead {
            return Err(SubmitError::Dead);
        }
        let now = self.engine.bus_mut().now_us();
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

    /// The program of `session` is gone: its waiting jobs are dropped and a running one keeps
    /// its limits. [`Driver::released`] tells when its table and pages are free.
    pub fn close(&mut self, session: usize) {
        if let Some(Some(s)) = self.queue.sessions.get_mut(session) {
            s.closing = true;
            s.drop_jobs();
        }
    }

    /// `true` once the GPU cannot reach the memory of the closed `session`: the empty table
    /// stands and nothing of the program's table is cached. The place is free again after it,
    /// and the caller erases the table, runs a barrier and unpins. On a dead GPU the answer
    /// stays `false`: the pins are init's to remove.
    pub fn released(&mut self, session: usize) -> bool {
        let closing = matches!(self.queue.sessions.get(session), Some(Some(s)) if s.closing);
        if !closing || self.dead || self.current.is_some_and(|(s, _)| s == session) {
            return false;
        }
        if self.current.is_none() && self.engine.park().is_err() {
            self.recover();
            return false;
        }
        self.queue.sessions[session] = None;
        true
    }

    /// Looks at the running job and starts the next one.
    pub fn step(&mut self) -> Step {
        if self.dead {
            return Step::Dead;
        }
        match self.current {
            Some((session, watch)) => self.watch(session, watch),
            None => self.begin(),
        }
    }

    fn begin(&mut self) -> Step {
        let Some((session, job)) = self.queue.next() else {
            return if self.engine.park().is_ok() || self.recover() {
                Step::Idle
            } else {
                Step::Dead
            };
        };
        let Some(s) = self.queue.sessions[session].as_ref() else {
            return Step::Idle;
        };
        let program = s.program;
        let started = self.engine.start(program, job);
        self.count_late();
        match started {
            Ok(()) => {
                let at = self.engine.progress();
                let now = self.engine.bus_mut().now_us();
                self.current = Some((session, Watch::new(now, at)));
                Step::Running
            }
            Err(fault) => {
                // A fault of the change belongs to the service's own steps or to the program
                // that ran before: the job of `session` is dropped without blame.
                if let Some(s) = &mut self.queue.sessions[session] {
                    s.finish_one();
                }
                if self.recover() {
                    Step::Reset { session, fault }
                } else {
                    Step::Dead
                }
            }
        }
    }

    fn watch(&mut self, session: usize, mut watch: Watch) -> Step {
        let (limits, compositor_waits) = (self.limits, self.queue.compositor_waits());
        let polled = self.engine.poll();
        self.count_late();
        let polled = polled.and_then(|poll| {
            let at = self.engine.progress();
            let now = self.engine.bus_mut().now_us();
            if poll == Poll::Running && watch.expired(now, at, limits, compositor_waits) {
                Err(Fault::Hung)
            } else {
                Ok(poll)
            }
        });
        let now = self.engine.bus_mut().now_us();
        match polled {
            Ok(Poll::Running) => {
                self.current = Some((session, watch));
                Step::Running
            }
            Ok(Poll::Done) => {
                self.current = None;
                self.queue.charge(session, watch.used(now));
                if let Some(s) = &mut self.queue.sessions[session] {
                    s.finish_one();
                }
                Step::Done { session }
            }
            Err(fault) => {
                self.current = None;
                self.queue.charge(session, watch.used(now));
                if let Some(s) = &mut self.queue.sessions[session] {
                    s.blame(now);
                    s.drop_jobs();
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

    fn recover(&mut self) -> bool {
        self.current = None;
        let done: Result<(), ResetError> =
            reset::reset(&mut self.engine, self.wait_us, self.step_us);
        self.dead = done.is_err();
        !self.dead
    }
}
