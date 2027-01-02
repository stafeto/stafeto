// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The sessions, their waiting jobs and the time limits of a running job.
//!
//! The next job is that of the session that has used the GPU for the shortest time; a session
//! that comes back after a rest starts level with the least served one that waits, so a rest
//! earns nothing. The session of the compositor goes first, and never twice in a row while
//! another one waits.
//!
//! Faults are counted for the user of a program, so a new session clears nothing.

use crate::service::Client;
use crate::switch::{Job, Program};

pub const SESSIONS: usize = 4;
/// Jobs one session can have waiting.
pub const JOBS: usize = 8;
/// Strikes of one user within [`FAULT_WINDOW_US`] after which the new jobs of all its
/// sessions are dropped for [`BAN_US`].
pub const FAULT_COUNT: usize = 3;
pub const FAULT_WINDOW_US: u64 = 10_000_000;
pub const BAN_US: u64 = 60_000_000;
/// Users whose strikes are kept. A strike comes with a reset and there are at most six a
/// minute, so the records of the sessions and of the recent strikes fit.
pub const USERS: usize = 16;

/// The limits of a running job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The longest time with both list threads standing still.
    pub stall_us: u64,
    /// The same while a job of the compositor waits.
    pub stall_compositor_us: u64,
    /// The longest run in all.
    pub total_us: u64,
    /// The same while a job of the compositor waits.
    pub total_compositor_us: u64,
}

/// 500 ms without progress and 2 s in all; 100 ms and 500 ms while the compositor waits.
pub const LIMITS: Limits = Limits {
    stall_us: 500_000,
    stall_compositor_us: 100_000,
    total_us: 2_000_000,
    total_compositor_us: 500_000,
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
        let (stall, total) = if compositor_waits {
            (limits.stall_compositor_us, limits.total_compositor_us)
        } else {
            (limits.stall_us, limits.total_us)
        };
        self.used(now) >= total || now.saturating_sub(self.moved) >= stall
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
    /// Resets during jobs of this program, and jobs dropped for a ban.
    pub resets: u32,
    /// Strikes for a job of another program that did not start while this one was leaving.
    pub strikes: u32,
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
}

impl Session {
    pub fn waiting(&self) -> bool {
        self.len != 0
    }

    fn pop(&mut self) {
        self.head = (self.head + 1) % JOBS;
        self.len -= 1;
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
}

/// The strikes of one user.
#[derive(Clone, Copy)]
struct User {
    key: u32,
    strikes: [Option<u64>; FAULT_COUNT],
    banned_until: u64,
}

impl User {
    /// Nothing of the record counts any more at `now`.
    fn is_spent(&self, now: u64) -> bool {
        self.banned_until <= now
            && self.strikes[FAULT_COUNT - 1].is_none_or(|last| now - last >= FAULT_WINDOW_US)
    }
}

#[derive(Default)]
pub(crate) struct Queue {
    pub sessions: [Option<Session>; SESSIONS],
    users: [Option<User>; USERS],
    next_id: u64,
    last: Option<usize>,
}

impl Queue {
    /// `None` when all places for sessions or for users are taken.
    pub fn open(&mut self, client: Client, now: u64) -> Option<usize> {
        let slot = self.sessions.iter().position(Option::is_none)?;
        self.user(client.user, now)?;
        self.next_id += 1;
        self.sessions[slot] = Some(Session {
            program: Program {
                id: self.next_id,
                user: client.user,
                table_pfn: client.table_pfn,
            },
            compositor: client.compositor,
            closing: false,
            state: State::default(),
            used_us: self.least_used().unwrap_or(0),
            jobs: [Job::default(); JOBS],
            head: 0,
            len: 0,
        });
        Some(slot)
    }

    /// The record of user `key`, made when there is none.
    fn user(&mut self, key: u32, now: u64) -> Option<&mut User> {
        let place = self
            .users
            .iter()
            .position(|u| u.is_some_and(|u| u.key == key))
            .or_else(|| self.users.iter().position(Option::is_none))
            .or_else(|| {
                self.users.iter().position(|u| {
                    u.is_some_and(|u| {
                        u.is_spent(now)
                            && !self
                                .sessions
                                .iter()
                                .flatten()
                                .any(|s| s.program.user == u.key)
                    })
                })
            })?;
        if self.users[place].is_none_or(|u| u.key != key) {
            self.users[place] = Some(User {
                key,
                strikes: [None; FAULT_COUNT],
                banned_until: 0,
            });
        }
        self.users[place].as_mut()
    }

    /// A strike for user `key` at `now`.
    pub fn strike(&mut self, key: u32, now: u64) {
        let Some(user) = self.user(key, now) else {
            debug_assert!(false, "no place for the strikes of a user");
            return;
        };
        user.strikes.rotate_left(1);
        user.strikes[FAULT_COUNT - 1] = Some(now);
        if user.strikes[0].is_some_and(|first| now - first < FAULT_WINDOW_US) {
            user.banned_until = now + BAN_US;
        }
    }

    fn is_banned(&self, key: u32, now: u64) -> bool {
        self.users
            .iter()
            .flatten()
            .any(|u| u.key == key && now < u.banned_until)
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
        let banned = self
            .sessions
            .get(slot)
            .and_then(Option::as_ref)
            .is_some_and(|s| self.is_banned(s.program.user, now));
        let session = self
            .sessions
            .get_mut(slot)
            .and_then(Option::as_mut)
            .filter(|s| !s.closing)
            .ok_or(SubmitError::NoSession)?;
        if !job.is_valid() {
            return Err(SubmitError::Invalid);
        }
        if banned {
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

    /// Whether the job of session `running` keeps the compositor waiting: the compositor's own
    /// job does not.
    pub fn compositor_waits(&self, running: usize) -> bool {
        let own = self.sessions[running].is_some_and(|s| s.compositor);
        !own && self
            .sessions
            .iter()
            .flatten()
            .any(|s| s.compositor && s.waiting())
    }

    /// The next session to run and its job. The job stays at the head of its queue until
    /// [`Queue::take`], so a job that does not start is tried again.
    pub fn peek(&self) -> Option<(usize, Job)> {
        let last = self.last;
        let first = last.map_or(0, |l| l + 1);
        let (slot, session) = self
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
        Some((slot, session.jobs[session.head]))
    }

    /// The job of session `slot` that [`Queue::peek`] named has started.
    pub fn take(&mut self, slot: usize) {
        if let Some(session) = self.sessions[slot].as_mut().filter(|s| s.waiting()) {
            session.pop();
            self.last = Some(slot);
        }
    }

    pub fn charge(&mut self, slot: usize, used_us: u64) {
        if let Some(session) = &mut self.sessions[slot] {
            session.used_us = session.used_us.saturating_add(used_us);
        }
    }
}
