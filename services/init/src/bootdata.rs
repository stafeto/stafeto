// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The schedule of the boot data exchange of the VPN image (`BOOT_DATA` of the network service):
//! when init's main thread gives the worker a poll job. A poll is one call that never waits, so
//! the worker stays free for the loads and restarts of every other record while the metadata
//! service is silent. The main thread arms a timer every `POLL_NS` and asks this schedule what to
//! do; the schedule keeps at most one job in the queue, ends with the first final answer or at
//! the deadline, and gives no job after the end.

/// The pause between two polls.
pub const POLL_NS: u64 = 100_000_000;
/// The whole window: the deadline is this long after the first registration of the network
/// service and stays the same through restarts of that service.
pub const WINDOW_NS: u64 = 60_000_000_000;
/// The most jobs the schedule gives in the window: one for each tick of the timer, which comes
/// every `POLL_NS` however many lives the network service has, and the last one at the deadline.
pub const JOBS_BOUND: u64 = WINDOW_NS / POLL_NS + 1;

/// How a poll job ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The exchange goes on (IN_PROGRESS), or the call was the one that started it.
    Pending,
    /// The final answer came and was acted on: the data, or the reason there is none.
    Final,
    /// The network service is gone (the call failed): the exchange starts over with the next
    /// life of the service, which has the same deadline.
    Lost,
}

/// What the timer's expiry asks of init.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tick {
    /// Nothing: a job runs, the service is down, or the exchange ended.
    Quiet,
    /// Give the worker a poll job.
    Poll,
    /// Give the worker the last job: the deadline came, and the worker closes the session, wipes
    /// the object and marks the snapshot failed.
    Expire,
}

#[derive(Debug, Default)]
pub struct Schedule {
    deadline: Option<u64>,
    up: bool,
    queued: bool,
    /// The job in the queue or at the worker is the last one (the deadline came).
    expiring: bool,
    over: bool,
    jobs: u64,
}

impl Schedule {
    pub const fn new() -> Schedule {
        Schedule {
            deadline: None,
            up: false,
            queued: false,
            expiring: false,
            over: false,
            jobs: 0,
        }
    }

    /// The network service registered (a new life of it): the exchange starts or starts over.
    /// The deadline is set by the first registration and never moves. True when the timer is to
    /// be armed.
    pub fn registered(&mut self, now: u64) -> bool {
        if self.over {
            return false;
        }
        self.deadline.get_or_insert(now.saturating_add(WINDOW_NS));
        self.up = true;
        true
    }

    /// The deadline, once the first registration set it.
    pub fn deadline(&self) -> Option<u64> {
        self.deadline
    }

    pub fn is_over(&self) -> bool {
        self.over
    }

    pub fn jobs(&self) -> u64 {
        self.jobs
    }

    /// The timer expired at `now`.
    pub fn tick(&mut self, now: u64) -> Tick {
        let Some(deadline) = self.deadline else {
            return Tick::Quiet;
        };
        if self.over || self.queued {
            return Tick::Quiet;
        }
        if now >= deadline {
            self.queued = true;
            self.expiring = true;
            self.jobs += 1;
            return Tick::Expire;
        }
        if !self.up {
            return Tick::Quiet;
        }
        self.queued = true;
        self.jobs += 1;
        Tick::Poll
    }

    /// The job of the last `tick` ended. The last job ends the exchange whatever its outcome:
    /// it needs no service, and a job that was lost or could not be given is no reason for
    /// another.
    pub fn done(&mut self, outcome: Outcome) {
        self.queued = false;
        if self.expiring {
            self.over = true;
            return;
        }
        match outcome {
            Outcome::Pending => {}
            Outcome::Final => self.over = true,
            Outcome::Lost => self.up = false,
        }
    }

    /// Whether the timer is to be armed again after an expiry or a job: while the exchange has
    /// not ended.
    pub fn keeps_time(&self) -> bool {
        self.deadline.is_some() && !self.over
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the schedule for the whole window with a service that answers IN_PROGRESS and
    /// loses its life every `every` polls (0 for never), and returns the most jobs queued at
    /// once and the jobs in all.
    fn run(every: u64, final_at: Option<u64>) -> (u64, u64, Schedule) {
        let mut s = Schedule::new();
        assert!(s.registered(0));
        let mut now = 0;
        let (mut most, mut polls) = (0, 0);
        while s.keeps_time() && now < 2 * WINDOW_NS {
            match s.tick(now) {
                Tick::Quiet => {}
                Tick::Poll => {
                    most = most.max(1);
                    // The queue holds the one job: a tick while it runs is quiet.
                    assert_eq!(s.tick(now), Tick::Quiet);
                    polls += 1;
                    let outcome = if final_at == Some(polls) {
                        Outcome::Final
                    } else if every != 0 && polls.is_multiple_of(every) {
                        Outcome::Lost
                    } else {
                        Outcome::Pending
                    };
                    s.done(outcome);
                    if outcome == Outcome::Lost {
                        // The restart of the service registers again, some polls later.
                        assert_eq!(s.tick(now + POLL_NS), Tick::Quiet);
                        now += 3 * POLL_NS;
                        assert!(s.registered(now));
                    }
                }
                Tick::Expire => {
                    most = most.max(1);
                    s.done(Outcome::Final);
                }
            }
            now += POLL_NS;
        }
        (most, s.jobs(), s)
    }

    #[test]
    fn a_silent_service_gets_one_job_at_a_time_and_a_last_one_at_the_deadline() {
        let (most, jobs, s) = run(0, None);
        assert_eq!(most, 1);
        assert!(s.is_over());
        assert_eq!(jobs, JOBS_BOUND);
    }

    #[test]
    fn restarts_of_the_service_keep_the_deadline_and_the_bound() {
        for every in [1, 2, 5, 50] {
            let (most, jobs, s) = run(every, None);
            assert_eq!(most, 1);
            assert!(s.is_over());
            assert!(jobs <= JOBS_BOUND, "every {every}: {jobs} jobs");
            assert_eq!(s.deadline(), Some(WINDOW_NS));
        }
    }

    #[test]
    fn the_last_job_ends_the_exchange_whatever_its_outcome() {
        // The deadline comes while the service is down, and the job comes back lost or could
        // not be given: no second last job, no job for ever.
        for outcome in [Outcome::Lost, Outcome::Pending, Outcome::Final] {
            let mut s = Schedule::new();
            s.registered(0);
            s.done(Outcome::Lost);
            assert_eq!(s.tick(WINDOW_NS), Tick::Expire);
            assert_eq!(s.tick(WINDOW_NS + POLL_NS), Tick::Quiet);
            s.done(outcome);
            assert!(s.is_over() && !s.keeps_time());
            for t in 1..1000 {
                assert_eq!(s.tick(WINDOW_NS + t * POLL_NS), Tick::Quiet);
            }
            assert_eq!(s.jobs(), 1);
        }
        // A service that never registers again: the polls stop at its loss, the deadline ends.
        let (_, jobs, s) = run(1, None);
        assert!(s.is_over() && jobs <= JOBS_BOUND);
    }

    #[test]
    fn no_job_after_a_final_answer_or_after_the_end() {
        let (_, jobs, mut s) = run(0, Some(7));
        assert_eq!(jobs, 7);
        for t in 0..1000 {
            assert_eq!(s.tick(t * POLL_NS), Tick::Quiet);
        }
        assert!(
            !s.registered(5),
            "a service that registers after the end starts nothing"
        );
        assert!(!s.keeps_time());
        assert_eq!(s.jobs(), 7);
    }

    #[test]
    fn a_service_that_is_down_gets_no_job_and_the_deadline_still_comes() {
        let mut s = Schedule::new();
        assert_eq!(
            s.tick(0),
            Tick::Quiet,
            "nothing before the first registration"
        );
        s.registered(10);
        s.done(Outcome::Pending);
        assert_eq!(s.tick(10), Tick::Poll);
        s.done(Outcome::Lost);
        assert_eq!(s.tick(10 + POLL_NS), Tick::Quiet);
        assert_eq!(s.tick(10 + WINDOW_NS), Tick::Expire);
        s.done(Outcome::Final);
        assert_eq!(s.tick(10 + WINDOW_NS + POLL_NS), Tick::Quiet);
    }
}
