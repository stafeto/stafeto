// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The sessions, their waiting jobs and the time limits of a running job.
//!
//! The next job is that of the session that has used the GPU for the shortest time. The queue
//! keeps a clock that only grows, the most used time a program had when a job of it was taken;
//! a session that opens, comes back after a rest or leaves a hold is raised to it, so that the
//! time it did not run earns nothing. The user of a program keeps the used time of the sessions
//! that ended, so closing one session and opening another gains no turn. The session of the
//! compositor goes first, and never twice in a row while another one waits; it moves no clock
//! and counts for no user.
//!
//! What follows for the times: a released user may lead by one job of the leader, measured in
//! time. One job is bounded by 500 ms only while the compositor waits, otherwise by 2 s, so
//! with three such sessions a busy program may wait about 6 s. The time of a change of program
//! (the cleaning job, the SMS reset and the hold of the empty table) is charged to the session
//! that starts.
//!
//! Faults are counted for the user of a program, so a new session clears nothing.

use crate::service::Client;
use crate::switch::{Job, Program};

pub const SESSIONS: usize = 4;
/// Sessions one user may hold at once. One place of [`SESSIONS`] is kept for the compositor.
pub const USER_SESSIONS: usize = 2;
/// Jobs one session can have waiting.
pub const JOBS: usize = 8;
/// Resets charged to one user within [`FAULT_WINDOW_US`] after which the jobs of all its
/// sessions are held until the first of them is older than that.
pub const FAULT_COUNT: usize = 2;
pub const FAULT_WINDOW_US: u64 = 60_000_000;
/// Users whose records are kept: their strikes and their used time. A strike comes with a reset
/// and there are at most six a minute, so the records of the sessions and of the recent strikes
/// fit. A record goes to another user when its owner has no session, no strike counts and the
/// clock has reached its used time, so that it says nothing a new session would not; when every
/// place holds more than that, the one with the least used time and no strikes goes, and its
/// owner gains at most the one job by which it led.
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
    /// Resets charged to the session: during its jobs, and for a change of program or a park
    /// that failed after them.
    pub resets: u32,
    /// How many of them were for want of overflow memory.
    pub lost: u32,
    /// The most bytes of overflow memory one job of the session was given.
    pub overflow_peak: u64,
    /// Accesses of the program that the MMU refused after the end of a job.
    pub late: u32,
}

#[derive(Clone, Copy)]
pub(crate) struct Session {
    pub program: Program,
    pub compositor: bool,
    pub closing: bool,
    pub state: State,
    pub used_us: u64,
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

/// The resets charged to one user.
#[derive(Clone, Copy)]
struct User {
    key: u32,
    strikes: [Option<u64>; FAULT_COUNT],
    /// The most used time a session of the user had when it ended.
    used_us: u64,
}

impl User {
    /// Until when the jobs of the user are held at `now`.
    fn held_until(&self, now: u64) -> Option<u64> {
        self.strikes[0]
            .map(|first| first + FAULT_WINDOW_US)
            .filter(|&until| now < until)
    }

    /// Nothing of the record counts any more at `now`.
    fn is_spent(&self, now: u64) -> bool {
        self.strikes[FAULT_COUNT - 1].is_none_or(|last| now - last >= FAULT_WINDOW_US)
    }
}

#[derive(Default)]
pub(crate) struct Queue {
    pub sessions: [Option<Session>; SESSIONS],
    users: [Option<User>; USERS],
    next_id: u64,
    last: Option<usize>,
    /// The sessions whose jobs the last [`Queue::release`] saw held.
    held: [bool; SESSIONS],
    /// The most used time a program had when a job of it was taken; it only grows. The
    /// compositor stays out: its turns come from its class. A session that starts, returns
    /// after a rest or comes out of a hold starts at this time, so that it takes turns with the
    /// others and gets no lead for the time it did not run.
    clock: u64,
}

impl Queue {
    /// Whether the program of `client` may have one more session.
    fn has_place(&self, client: Client) -> bool {
        let programs = || self.sessions.iter().flatten().filter(|s| !s.compositor);
        let own = programs().filter(|s| s.program.user == client.user).count();
        if client.compositor {
            return true;
        }
        (own < USER_SESSIONS || cfg!(feature = "break-no-user-places"))
            && (programs().count() < SESSIONS - 1 || cfg!(feature = "break-no-compositor-place"))
    }

    /// `None` when all places for sessions or for users are taken, when the user has
    /// [`USER_SESSIONS`] already, or when only the place of the compositor is free.
    pub fn open(&mut self, client: Client, now: u64) -> Option<usize> {
        let slot = self.sessions.iter().position(Option::is_none)?;
        if !self.has_place(client) {
            return None;
        }
        let user_us = self.user(client.user, now)?.used_us;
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
            used_us: if cfg!(feature = "break-rest-unraised") {
                0
            } else if client.compositor {
                self.clock
            } else {
                self.clock.max(user_us)
            },
            jobs: [Job::default(); JOBS],
            head: 0,
            len: 0,
        });
        Some(slot)
    }

    /// The session of `slot` ends: its user keeps its used time.
    pub fn end(&mut self, slot: usize) {
        let Some(session) = self.sessions[slot].take() else {
            return;
        };
        if session.compositor || cfg!(feature = "break-user-time-dropped") {
            return;
        }
        let key = session.program.user;
        if let Some(user) = self.users.iter_mut().flatten().find(|u| u.key == key) {
            user.used_us = user.used_us.max(session.used_us);
        }
    }

    /// The record of user `key`, made when there is none.
    fn user(&mut self, key: u32, now: u64) -> Option<&mut User> {
        // A record with no session and no strike that counts.
        let idle = |u: &Option<User>| {
            u.is_some_and(|u| {
                u.is_spent(now)
                    && !self
                        .sessions
                        .iter()
                        .flatten()
                        .any(|s| s.program.user == u.key)
            })
        };
        let place = self
            .users
            .iter()
            .position(|u| u.is_some_and(|u| u.key == key))
            .or_else(|| self.users.iter().position(Option::is_none))
            .or_else(|| {
                self.users
                    .iter()
                    .position(|u| idle(u) && u.is_some_and(|u| u.used_us <= self.clock))
            })
            .or_else(|| {
                (0..USERS)
                    .filter(|&i| idle(&self.users[i]))
                    .min_by_key(|&i| self.users[i].map_or(0, |u| u.used_us))
            })?;
        if self.users[place].is_none_or(|u| u.key != key) {
            self.users[place] = Some(User {
                key,
                strikes: [None; FAULT_COUNT],
                used_us: 0,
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
    }

    /// Until when the jobs of user `key` are held at `now`.
    pub fn held_until(&self, key: u32, now: u64) -> Option<u64> {
        self.users
            .iter()
            .flatten()
            .find(|u| u.key == key)
            .and_then(|u| u.held_until(now))
    }

    fn is_held(&self, session: &Session, now: u64) -> bool {
        !cfg!(feature = "break-no-user-hold")
            && self.held_until(session.program.user, now).is_some()
    }

    /// The first time a held job may start, when any job is held.
    pub fn held_wake(&self, now: u64) -> Option<u64> {
        self.sessions
            .iter()
            .flatten()
            .filter(|s| s.waiting() && self.is_held(s, now))
            .filter_map(|s| self.held_until(s.program.user, now))
            .min()
    }

    /// Notes the sessions that are held, and raises the used time of one whose hold has ended
    /// to the clock: its time stood still while that of the others grew, and without this it
    /// would win every turn until it had caught up.
    pub fn release(&mut self, now: u64) {
        let mut released = [false; SESSIONS];
        for (i, s) in self.sessions.iter().enumerate() {
            let held = s.as_ref().is_some_and(|s| self.is_held(s, now));
            released[i] = self.held[i] && !held && s.is_some();
            self.held[i] = held;
        }
        if cfg!(feature = "break-release-unraised") {
            return;
        }
        for (s, released) in self.sessions.iter_mut().zip(released) {
            if let Some(s) = s.as_mut().filter(|_| released) {
                s.used_us = s.used_us.max(self.clock);
            }
        }
    }

    /// Takes a job. The job of a held user waits like any other.
    pub fn submit(&mut self, slot: usize, job: Job, now: u64) -> Result<u64, SubmitError> {
        let clock = self.clock;
        let held = self
            .sessions
            .get(slot)
            .and_then(Option::as_ref)
            .is_some_and(|s| self.is_held(s, now));
        let session = self
            .sessions
            .get_mut(slot)
            .and_then(Option::as_mut)
            .filter(|s| !s.closing)
            .ok_or(SubmitError::NoSession)?;
        if !job.is_valid() {
            return Err(SubmitError::Invalid);
        }
        if session.len == JOBS {
            return Err(SubmitError::Full);
        }
        if !session.waiting() && !cfg!(feature = "break-rest-unraised") {
            session.used_us = session.used_us.max(clock);
        }
        session.jobs[(session.head + session.len) % JOBS] = job;
        session.len += 1;
        session.state.submitted += 1;
        // The planted fault: the job of a held user is reported as over, as if done.
        if cfg!(feature = "break-held-reports-done") && held {
            session.len -= 1;
            session.state.completed = session.state.submitted;
        }
        Ok(session.state.submitted)
    }

    /// Whether the job of session `running` keeps the compositor waiting: the compositor's own
    /// job does not.
    pub fn compositor_waits(&self, running: usize, now: u64) -> bool {
        let own = self.sessions[running].is_some_and(|s| s.compositor);
        !own && self
            .sessions
            .iter()
            .flatten()
            .any(|s| s.compositor && s.waiting() && !self.is_held(s, now))
    }

    /// The next session to run and its job. The job stays at the head of its queue until
    /// [`Queue::take`], so a job that does not start is tried again.
    pub fn peek(&self, now: u64) -> Option<(usize, Job)> {
        let last = self.last;
        let first = last.map_or(0, |l| l + 1);
        let (slot, session) = self
            .sessions
            .iter()
            .enumerate()
            .filter_map(|(i, s)| {
                let s = s
                    .as_ref()
                    .filter(|s| s.waiting() && !self.is_held(s, now))?;
                Some((i, s))
            })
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
            if !session.compositor || cfg!(feature = "break-compositor-in-clock") {
                self.clock = self.clock.max(session.used_us);
            }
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
