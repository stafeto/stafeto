// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! How init arms and feeds the watchdog of the kernel (stafeto#998): the
//! period, the time from one feed to the next and the calls that are made
//! again. The calls are in serve.rs; everything here builds for the host too.

use abi::Error;

const S: u64 = 1_000_000_000;

/// The period of the watchdog. It stays the same for the life of the machine:
/// the other CPUs would see a shorter one only at the old deadline. The probes
/// arm a shorter one (feature `wdog-short`).
pub const PERIOD_NS: u64 = if cfg!(feature = "wdog-short") {
    10 * S
} else {
    30 * S
};

/// The time from one feed to the next: four feeds may be missed.
pub const INTERVAL_NS: u64 = PERIOD_NS / 5;

/// The instant of the last feed of the probe of a feed that stops (feature `wdog-no-feed`), on
/// the clock of the machine's uptime: a board with no console to read shows the reset a period
/// and a quarter after it.
pub const LAST_FEED_AT_NS: u64 = 4 * PERIOD_NS;

/// How often a call that answered WOULD_BLOCK is made before init gives it
/// up until the next feed.
const TRIES: usize = 4;

/// Makes `call`, and again while it answers WOULD_BLOCK: the kernel stored
/// nothing then.
pub fn until_stored<T>(mut call: impl FnMut() -> Result<T, Error>) -> Result<T, Error> {
    let tries = if cfg!(feature = "break-wdog-no-retry") {
        1
    } else {
        TRIES
    };
    let mut answer = call();
    for _ in 1..tries {
        if !matches!(answer, Err(Error::WouldBlock)) {
            break;
        }
        answer = call();
    }
    answer
}

/// The feeds in a row that have to find the worker waiting in the same job with the same run time
/// before init withholds the feed (stafeto#1537): four intervals of waiting with no progress.
pub const STUCK_FEEDS: u32 = 5;

/// What the main loop sees of a job of the worker that is not done, at one feed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Look {
    /// The number of the job among those given: two jobs are never one.
    pub job: u64,
    /// The counter ticks the worker has run.
    pub ran: u64,
    /// The worker is in `Sending`, `AwaitingReply` or `Receiving`.
    pub waits: bool,
}

/// The watch of the main loop over the worker, which the kernel's watchdog does not see by
/// itself: the main loop feeds it whether the worker works or not. A worker that waits in one job
/// without running is stuck. A long job runs, and a starved worker is ready to run, so neither is
/// taken for it; a worker that spins is not seen. No bound on the age of a job: a long teardown
/// and a starved worker are lawful.
#[derive(Debug, Default)]
pub struct WorkerWatch {
    last: Option<(u64, u64)>,
    feeds: u32,
}

impl WorkerWatch {
    pub const fn new() -> WorkerWatch {
        WorkerWatch {
            last: None,
            feeds: 0,
        }
    }

    /// Takes the look of one feed (None with no job) and returns the feeds in a row that
    /// found the worker stuck so: from `STUCK_FEEDS` on the feed is withheld.
    pub fn look(&mut self, look: Option<Look>) -> u32 {
        let Some(look) = look.filter(|l| l.waits || cfg!(feature = "break-wdog-worker-state"))
        else {
            *self = WorkerWatch::new();
            return 0;
        };
        let job = if cfg!(feature = "break-wdog-worker-count") {
            0
        } else {
            look.job
        };
        let ran = if cfg!(feature = "break-wdog-worker-ran") {
            0
        } else {
            look.ran
        };
        if self.last == Some((job, ran)) {
            self.feeds = self.feeds.saturating_add(1);
        } else {
            self.last = Some((job, ran));
            self.feeds = 1;
        }
        self.feeds
    }
}

/// Whether this build arms the watchdog. The images that ship are built with
/// the feature (xtask, armed.rs).
pub const ARMS: bool = cfg!(feature = "watchdog");

#[cfg(test)]
mod tests {
    use super::*;

    const fn waiting(job: u64, ran: u64) -> Option<Look> {
        Some(Look {
            job,
            ran,
            waits: true,
        })
    }

    #[test]
    fn a_worker_that_waits_in_one_job_without_running_is_stuck_at_the_fifth_feed() {
        let mut watch = WorkerWatch::new();
        for feeds in 1..=STUCK_FEEDS + 2 {
            assert_eq!(watch.look(waiting(3, 100)), feeds);
        }
        // It moved after all: the count starts over, and the feed comes again.
        assert_eq!(watch.look(waiting(3, 101)), 1);
        assert_eq!(watch.look(None), 0);
        assert_eq!(watch.look(waiting(3, 101)), 1);
    }

    #[test]
    fn a_worker_that_runs_is_not_stuck() {
        let mut watch = WorkerWatch::new();
        for ran in 0..20 {
            assert_eq!(watch.look(waiting(1, ran)), 1);
        }
    }

    #[test]
    fn a_starved_worker_is_not_stuck() {
        let mut watch = WorkerWatch::new();
        for _ in 0..20 {
            let ready = Look {
                job: 1,
                ran: 7,
                waits: false,
            };
            assert_eq!(watch.look(Some(ready)), 0);
        }
    }

    #[test]
    fn two_jobs_are_not_taken_for_one() {
        let mut watch = WorkerWatch::new();
        for job in 0..20 {
            assert_eq!(watch.look(waiting(job, 7)), 1);
        }
    }

    #[test]
    fn a_call_that_stored_nothing_is_made_again() {
        let mut calls = 0;
        let answer = until_stored(|| {
            calls += 1;
            if calls < 3 {
                Err(Error::WouldBlock)
            } else {
                Ok(())
            }
        });
        assert_eq!((answer, calls), (Ok(()), 3));
        calls = 0;
        let answer = until_stored(|| {
            calls += 1;
            Err::<(), _>(Error::WouldBlock)
        });
        assert_eq!((answer, calls), (Err(Error::WouldBlock), TRIES));
        calls = 0;
        let answer = until_stored(|| {
            calls += 1;
            Err::<(), _>(Error::AccessDenied)
        });
        assert_eq!((answer, calls), (Err(Error::AccessDenied), 1));
    }

    #[test]
    fn four_feeds_may_be_missed() {
        assert_eq!(INTERVAL_NS * 5, PERIOD_NS);
        assert!((abi::WATCHDOG_MIN_NS..=abi::WATCHDOG_MAX_NS).contains(&PERIOD_NS));
    }
}
