// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The sessions, their waiting jobs and the time limits of a running job.
//!
//! The next job is that of the session that has used the GPU for the shortest time; a session
//! that comes back after a rest starts level with the least served one that waits, so a rest
//! earns nothing. The session of the compositor goes first, and never twice in a row while
//! another one waits.

use crate::switch::{Job, Program};

pub const SESSIONS: usize = 4;
/// Jobs one session can have waiting.
pub const JOBS: usize = 8;
/// Resets by one program within [`FAULT_WINDOW_US`] after which its jobs are dropped for
/// [`BAN_US`].
pub const FAULT_COUNT: usize = 3;
pub const FAULT_WINDOW_US: u64 = 10_000_000;
pub const BAN_US: u64 = 60_000_000;

/// The limits of a running job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The longest time with both list threads standing still.
    pub stall_us: u64,
    /// The same while a job of the compositor waits.
    pub stall_compositor_us: u64,
    /// The longest run in all.
    pub total_us: u64,
}

/// 500 ms without progress, 100 ms of it while the compositor waits, and 2 s in all.
pub const LIMITS: Limits = Limits {
    stall_us: 500_000,
    stall_compositor_us: 100_000,
    total_us: 2_000_000,
};

/// The clock of one running job.
#[derive(Clone, Copy, Debug)]
pub struct Watch {
    start: u64,
    moved: u64,
    at: [u32; 4],
}

impl Watch {
    pub fn new(now: u64, at: [u32; 4]) -> Watch {
        Watch {
            start: now,
            moved: now,
            at,
        }
    }

    pub fn used(&self, now: u64) -> u64 {
        now.saturating_sub(self.start)
    }

    /// Takes where the threads stand now and says whether a limit ran out.
    pub fn expired(
        &mut self,
        now: u64,
        at: [u32; 4],
        limits: Limits,
        compositor_waits: bool,
    ) -> bool {
        if at != self.at {
            self.at = at;
            self.moved = now;
        }
        let stall = if compositor_waits {
            limits.stall_compositor_us
        } else {
            limits.stall_us
        };
        self.used(now) >= limits.total_us || now.saturating_sub(self.moved) >= stall
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitError {
    NoSession,
    /// The session has [`JOBS`] jobs waiting; the caller waits for one to end.
    Full,
    Invalid,
    /// The GPU is out of use.
    Dead,
}

/// What a program is told about its session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// The number of the last job taken, from 1.
    pub submitted: u64,
    /// Every job up to this number is over: done, or dropped by a reset.
    pub completed: u64,
    /// Resets this program caused, and jobs dropped for them.
    pub resets: u32,
    /// Accesses of the program that the MMU refused after the end of a job.
    pub late: u32,
}

#[derive(Clone, Copy)]
pub(crate) struct Session {
    pub program: Program,
    pub compositor: bool,
    pub closing: bool,
    pub state: State,
    used_us: u64,
    jobs: [Job; JOBS],
    head: usize,
    len: usize,
    faults: [Option<u64>; FAULT_COUNT],
    banned_until: u64,
}

impl Session {
    pub fn waiting(&self) -> bool {
        self.len != 0
    }

    fn pop(&mut self) -> Job {
        let job = self.jobs[self.head];
        self.head = (self.head + 1) % JOBS;
        self.len -= 1;
        job
    }

    /// The running job is over. A close has already ended the waits of every job.
    pub fn finish_one(&mut self) {
        self.state.completed = (self.state.completed + 1).min(self.state.submitted);
    }

    /// Drops the waiting jobs; their waits end with success.
    pub fn drop_jobs(&mut self) {
        self.len = 0;
        self.state.completed = self.state.submitted;
    }

    /// A reset by a fault of this program at `now`.
    pub fn blame(&mut self, now: u64) {
        self.state.resets = self.state.resets.saturating_add(1);
        self.faults.rotate_left(1);
        self.faults[FAULT_COUNT - 1] = Some(now);
        if self.faults[0].is_some_and(|first| now - first < FAULT_WINDOW_US) {
            self.banned_until = now + BAN_US;
        }
    }
}

#[derive(Default)]
pub(crate) struct Queue {
    pub sessions: [Option<Session>; SESSIONS],
    next_id: u64,
    last: Option<usize>,
}

impl Queue {
    pub fn open(&mut self, table_pfn: u32, compositor: bool) -> Option<usize> {
        let slot = self.sessions.iter().position(Option::is_none)?;
        self.next_id += 1;
        self.sessions[slot] = Some(Session {
            program: Program {
                id: self.next_id,
                table_pfn,
            },
            compositor,
            closing: false,
            state: State::default(),
            used_us: self.least_used().unwrap_or(0),
            jobs: [Job::default(); JOBS],
            head: 0,
            len: 0,
            faults: [None; FAULT_COUNT],
            banned_until: 0,
        });
        Some(slot)
    }

    fn least_used(&self) -> Option<u64> {
        self.sessions
            .iter()
            .flatten()
            .filter(|s| s.waiting())
            .map(|s| s.used_us)
            .min()
    }

    /// Takes a job. The job of a banned session is over at once and counts as dropped.
    pub fn submit(&mut self, slot: usize, job: Job, now: u64) -> Result<u64, SubmitError> {
        let floor = self.least_used();
        let session = self
            .sessions
            .get_mut(slot)
            .and_then(Option::as_mut)
            .filter(|s| !s.closing)
            .ok_or(SubmitError::NoSession)?;
        if !job.is_valid() {
            return Err(SubmitError::Invalid);
        }
        if now < session.banned_until {
            session.state.submitted += 1;
            session.state.completed = session.state.submitted;
            session.state.resets = session.state.resets.saturating_add(1);
            return Ok(session.state.submitted);
        }
        if session.len == JOBS {
            return Err(SubmitError::Full);
        }
        if !session.waiting() {
            session.used_us = session.used_us.max(floor.unwrap_or(0));
        }
        session.jobs[(session.head + session.len) % JOBS] = job;
        session.len += 1;
        session.state.submitted += 1;
        Ok(session.state.submitted)
    }

    pub fn compositor_waits(&self) -> bool {
        self.sessions
            .iter()
            .flatten()
            .any(|s| s.compositor && s.waiting())
    }

    /// The next session to run and its job.
    pub fn next(&mut self) -> Option<(usize, Job)> {
        let last = self.last;
        let first = last.map_or(0, |l| l + 1);
        let (slot, _) = self
            .sessions
            .iter()
            .enumerate()
            .filter_map(|(i, s)| Some((i, s.as_ref().filter(|s| s.waiting())?)))
            .min_by_key(|&(i, s)| {
                let turn = (i + SESSIONS - first) % SESSIONS;
                // 0: the compositor after another one; 1: the others; 2: the compositor again.
                let class = match s.compositor {
                    true if Some(i) != last => 0,
                    false => 1,
                    true => 2,
                };
                (class, s.used_us, turn)
            })?;
        self.last = Some(slot);
        Some((slot, self.sessions[slot].as_mut()?.pop()))
    }

    pub fn charge(&mut self, slot: usize, used_us: u64) {
        if let Some(session) = &mut self.sessions[slot] {
            session.used_us = session.used_us.saturating_add(used_us);
        }
    }
}
