// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The limit on the start of the service (stafeto#1890). While the worker looks for the disk and
//! mounts the volume, the requests of clients are held in jobs. A start that passes `LIMIT_NS`
//! sheds them: the request thread answers each with NOT_READY, and each new one at once, until the
//! start is over. The switch is one word, and it says whose the jobs are: the worker's once the
//! gate is open, the request thread's from `expire` until `shed` has answered the last of them.

use core::sync::atomic::{AtomicU8, Ordering};

/// The longest a start holds requests, from the start of the instance: past init's 120 s of search
/// for the disk and one bring-up of it, and the cap of the services that wait for the search.
pub const LIMIT_NS: u64 = if cfg!(feature = "probe-short-start-limit") {
    60_000_000_000
} else {
    200_000_000_000
};

/// The jobs held are the worker's to take once it opens the gate.
const HELD: u8 = 0;
/// The request thread answers the held jobs; the worker waits.
const SHEDDING: u8 = 1;
/// None is held, and new requests are refused at once.
const LATE: u8 = 2;
/// The start is over.
const OPEN: u8 = 3;

pub struct Gate(AtomicU8);

impl Gate {
    pub const fn new() -> Gate {
        Gate(AtomicU8::new(HELD))
    }

    /// Request thread: the start has lasted `ran_ns`. True at the one call that passes the limit
    /// with the jobs still held; `shed` follows.
    pub fn expire(&self, ran_ns: u64) -> bool {
        !cfg!(feature = "break-datafs-no-start-limit")
            && ran_ns >= LIMIT_NS
            && self.switch(HELD, SHEDDING)
    }

    /// Request thread, while `shedding`: `answer` answers one held request and says whether it
    /// found one. At most `most` are answered, so that a step stays short. True when more may wait.
    pub fn shed(&self, most: usize, mut answer: impl FnMut() -> bool) -> bool {
        if !self.shedding() {
            return false;
        }
        for _ in 0..most {
            if !answer() {
                self.switch(SHEDDING, LATE);
                return false;
            }
        }
        true
    }

    pub fn shedding(&self) -> bool {
        self.0.load(Ordering::Acquire) == SHEDDING
    }

    /// Request thread: whether a new request is answered NOT_READY at once.
    pub fn refuses(&self) -> bool {
        matches!(self.0.load(Ordering::Acquire), SHEDDING | LATE)
    }

    /// Worker, when its start is over. True once the gate is open and the jobs in the table are the
    /// worker's; false while the request thread sheds, and then the worker asks again.
    pub fn open(&self) -> bool {
        self.switch(HELD, OPEN) || self.switch(LATE, OPEN) || self.0.load(Ordering::Acquire) == OPEN
    }

    fn switch(&self, from: u8, to: u8) -> bool {
        self.0
            .compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

impl Default for Gate {
    fn default() -> Gate {
        Gate::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JOBS: usize = 10;
    const STEP: usize = 4;

    /// The worker opens the gate after `at` steps of the shed (None: before the limit). Gives the
    /// jobs the request thread answered and those left for the worker.
    fn walk(at: Option<usize>) -> (usize, usize) {
        let gate = Gate::new();
        let mut held = JOBS;
        let mut answered = 0;
        let mut opened = at.is_none() && gate.open();
        let expired = gate.expire(LIMIT_NS);
        assert_eq!(expired, !opened);
        let mut steps = 0;
        while gate.shedding() {
            if at == Some(steps) {
                assert!(!gate.open(), "the worker waits while jobs are shed");
            }
            assert!(gate.refuses());
            gate.shed(STEP, || {
                let found = held > 0;
                if found {
                    held -= 1;
                    answered += 1;
                }
                found
            });
            steps += 1;
        }
        opened |= gate.open();
        assert!(opened && !gate.refuses() && !gate.expire(LIMIT_NS));
        (answered, held)
    }

    #[test]
    fn every_job_goes_to_one_side_wherever_the_start_ends() {
        assert_eq!(walk(None), (0, JOBS));
        for at in 0..=JOBS / STEP {
            assert_eq!(walk(Some(at)), (JOBS, 0), "at step {at}");
        }
    }

    /// The two threads of the service against one gate: each job is answered once, by one side.
    #[test]
    fn two_threads_never_both_take_a_job() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        const ROUNDS: usize = 4000;
        for round in 0..ROUNDS {
            let gate = Gate::new();
            let queued: [AtomicBool; JOBS] = core::array::from_fn(|_| AtomicBool::new(true));
            let answers: [AtomicUsize; JOBS] = core::array::from_fn(|_| AtomicUsize::new(0));
            let both = Barrier::new(2);
            // A job is looked at and then freed, in two steps, as the service does.
            let take = || {
                let i = (0..JOBS).find(|&i| queued[i].load(Ordering::Acquire));
                if let Some(i) = i {
                    answers[i].fetch_add(1, Ordering::AcqRel);
                    queued[i].store(false, Ordering::Release);
                }
                i.is_some()
            };
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    both.wait();
                    for _ in 0..round % 64 {
                        core::hint::spin_loop();
                    }
                    while !gate.open() {
                        std::thread::yield_now();
                    }
                    while take() {}
                });
                both.wait();
                for _ in 0..round / 64 % 64 {
                    core::hint::spin_loop();
                }
                if gate.expire(LIMIT_NS) {
                    while gate.shed(STEP, take) {}
                }
            });
            for (i, n) in answers.iter().enumerate() {
                assert_eq!(n.load(Ordering::Acquire), 1, "job {i} of round {round}");
            }
        }
    }

    #[test]
    fn a_start_inside_the_limit_holds_its_requests() {
        let gate = Gate::new();
        assert!(!gate.expire(LIMIT_NS - 1));
        assert!(!gate.refuses());
        assert!(!gate.shed(STEP, || unreachable!()));
    }

    #[test]
    fn a_start_past_the_limit_refuses_until_it_is_over() {
        let gate = Gate::new();
        assert!(gate.expire(LIMIT_NS));
        assert!(!gate.shed(STEP, || false));
        assert!(gate.refuses() && !gate.shedding());
        assert!(!gate.expire(LIMIT_NS * 2));
        assert!(gate.open());
        assert!(!gate.refuses());
    }
}
