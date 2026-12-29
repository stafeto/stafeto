// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The TCP connections of the service by state, for STATS (#1274). Each stack instance walks
//! its own places a portion at a step and publishes its counts when a walk is complete; STATS
//! adds up what the instances published and asks each of them for a new walk. A walk starts
//! only when STATS was asked since the last start, once in `EVERY_NS` at most, so a service
//! that nobody asks walks nothing. STATS wakes the instances for it once in `WAKE_EVERY_NS`: a
//! STATS that comes sooner leaves its walk to an instance that is awake, and to the first STATS
//! after that time. So the counts of a reply are those of the last walk, which a program that asks
//! every 1.1 s or less often finds to be the one of its last STATS. A reply says that nothing is counted until every instance has
//! walked once. Counts and states only: no address and no port.

use crate::switchlogic::tables::MAX_INSTANCES;
use core::sync::atomic::{
    AtomicU32, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};

/// The places one step looks at.
pub const PORTION: usize = 64;
/// The shortest time from the start of a walk to the start of the next one.
pub const EVERY_NS: u64 = 1_000_000_000;
/// The least time between two wakes of the instances for a walk: `EVERY_NS`, and the time an instance
/// may take from its wake to the start of its walk, so that the next wake finds the walk due.
const WAKE_EVERY_NS: u64 = EVERY_NS + EVERY_NS / 10;

/// The states that are counted, in the order of the counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Listen,
    Established,
    SynReceived,
    CloseWait,
    TimeWait,
}

pub const STATES: usize = 5;

/// The walk of one instance.
#[derive(Default)]
pub struct Census {
    next: usize,
    counts: [u32; STATES],
    started: u64,
    walking: bool,
    /// The number of the last ask that a walk was started for.
    answered: u32,
}

impl Census {
    pub const fn new() -> Census {
        Census {
            next: 0,
            counts: [0; STATES],
            started: 0,
            walking: false,
            answered: 0,
        }
    }

    /// Whether a walk is to start now: the caller then asks for its steps. `asked` is
    /// `Published::asked`.
    pub fn due(&mut self, now: u64, asked: u32) -> bool {
        if self.walking || (self.started != 0 && now.saturating_sub(self.started) < EVERY_NS) {
            return false;
        }
        if asked == self.answered && !cfg!(feature = "break-census-unasked") {
            return false;
        }
        self.answered = asked;
        self.walking = true;
        self.started = now.max(1);
        self.next = 0;
        self.counts = [0; STATES];
        true
    }

    /// No step could be asked for: the walk is dropped and a later one starts anew.
    pub fn cancel(&mut self) {
        self.walking = false;
        self.answered = self.answered.wrapping_sub(1);
    }

    /// One step of the walk over `places` places: `of` says what place i counts as. The counts
    /// when the walk is complete, and then no further step is wanted.
    pub fn step(
        &mut self,
        places: usize,
        mut of: impl FnMut(usize) -> Option<State>,
    ) -> Option<[u32; STATES]> {
        if !self.walking {
            return None;
        }
        let end = if cfg!(feature = "break-conn-scan-whole") {
            places
        } else {
            places.min(self.next + PORTION)
        };
        for i in self.next..end {
            if let Some(state) = of(i) {
                self.counts[state as usize] += 1;
            }
        }
        self.next = end;
        if end < places {
            return None;
        }
        self.walking = false;
        Some(self.counts)
    }

    pub fn walking(&self) -> bool {
        self.walking
    }
}

/// What each instance counted last (the instance is its only writer), and how often STATS was
/// asked.
pub struct Published {
    counts: [[AtomicU32; STATES]; MAX_INSTANCES],
    asked: AtomicU32,
    /// When the instances were last woken for a walk, in nanoseconds; 0 before the first time.
    woken: AtomicU64,
    /// A bit for each instance that has published.
    walked: AtomicU32,
}

pub static CONNECTIONS: Published = Published::new();

impl Published {
    pub const fn new() -> Published {
        Published {
            counts: [const { [const { AtomicU32::new(0) }; STATES] }; MAX_INSTANCES],
            asked: AtomicU32::new(0),
            woken: AtomicU64::new(0),
            walked: AtomicU32::new(0),
        }
    }

    /// STATS was asked at `now`: every instance has a walk to make. Whether the instances are to be
    /// woken for it: in the time after the last wake no walk may start, and a wake would only cost
    /// the CPUs a step each. An instance that is awake anyway walks when its time comes.
    pub fn ask(&self, now: u64) -> bool {
        self.asked.fetch_add(1, Relaxed);
        let last = self.woken.load(Relaxed);
        if last != 0
            && now.saturating_sub(last) < WAKE_EVERY_NS
            && !cfg!(feature = "break-census-wakes-each")
        {
            return false;
        }
        self.woken.store(now.max(1), Relaxed);
        true
    }

    pub fn asked(&self) -> u32 {
        self.asked.load(Relaxed)
    }

    pub fn publish(&self, instance: usize, counts: [u32; STATES]) {
        for (word, n) in self.counts[instance].iter().zip(counts) {
            word.store(n, Relaxed);
        }
        self.walked.fetch_or(1 << instance, Release);
    }

    /// Whether each of `instances` instances has published, so that `total` is a count of all.
    pub fn counted(&self, instances: usize) -> bool {
        cfg!(feature = "break-census-counted-early")
            || self.walked.load(Acquire).count_ones() as usize >= instances
    }

    /// The sum over the instances.
    pub fn total(&self) -> [u32; STATES] {
        let mut sum = [0u32; STATES];
        for instance in &self.counts {
            for (out, word) in sum.iter_mut().zip(instance) {
                *out = out.wrapping_add(word.load(Relaxed));
            }
        }
        sum
    }
}

impl Default for Published {
    fn default() -> Published {
        Published::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLACES: usize = 1280;

    fn state_of(i: usize) -> Option<State> {
        match i % 7 {
            0 => Some(State::Listen),
            1 | 2 => Some(State::Established),
            3 => Some(State::TimeWait),
            _ => None,
        }
    }

    #[test]
    fn a_step_looks_at_one_portion() {
        let mut census = Census::new();
        assert!(census.due(5, 1));
        let mut walked = 0;
        let mut steps = 0;
        let counts = loop {
            let mut looked = 0;
            let done = census.step(PLACES, |i| {
                looked += 1;
                state_of(i)
            });
            assert!(looked <= PORTION, "a step looked at {looked} places");
            walked += looked;
            steps += 1;
            if let Some(counts) = done {
                break counts;
            }
        };
        assert_eq!((walked, steps), (PLACES, PLACES / PORTION));
        assert_eq!(counts, [183, 366, 0, 0, 183]);
        assert!(!census.walking());
        assert_eq!(census.step(PLACES, state_of), None);
    }

    #[test]
    fn a_walk_starts_once_a_second_at_most() {
        let mut census = Census::new();
        assert!(census.due(10, 1));
        assert!(!census.due(10 + 2 * EVERY_NS, 2), "one walk at a time");
        while census.step(PLACES, state_of).is_none() {}
        assert!(!census.due(9 + EVERY_NS, 2));
        assert!(census.due(10 + EVERY_NS, 2));
        census.cancel();
        assert!(
            census.due(10 + 2 * EVERY_NS, 2),
            "a dropped walk is still owed"
        );
    }

    #[test]
    fn a_walk_starts_only_when_asked() {
        let published = Published::new();
        let mut census = Census::new();
        assert!(
            !census.due(5, published.asked()),
            "a walk with no STATS asked"
        );
        assert!(published.ask(5));
        assert!(census.due(5, published.asked()));
        while census.step(PLACES, state_of).is_none() {}
        assert!(
            !census.due(5 + 2 * EVERY_NS, published.asked()),
            "a second walk for one STATS"
        );
        assert!(published.ask(5 + 2 * EVERY_NS));
        assert!(census.due(5 + 2 * EVERY_NS, published.asked()));
    }

    /// A program that asks in a loop wakes the instances once for each walk they may make.
    #[test]
    fn the_instances_are_woken_only_when_a_walk_may_start() {
        let published = Published::new();
        let mut census = Census::new();
        let (mut wakes, mut walks) = (0, 0);
        for ms in 1..=5_500u64 {
            let now = ms * 1_000_000;
            if published.ask(now) {
                wakes += 1;
                // The instance runs a while after its wake.
                if census.due(now + EVERY_NS / 20, published.asked()) {
                    walks += 1;
                    while census.step(PLACES, state_of).is_none() {}
                }
            }
        }
        assert_eq!((wakes, walks), (5, 5), "wakes that start no walk");
    }

    #[test]
    fn the_counts_say_nothing_until_every_instance_has_walked() {
        let p = Published::new();
        assert!(!p.counted(2), "counted before any walk");
        p.publish(1, [0; STATES]);
        p.publish(1, [0; STATES]);
        assert!(!p.counted(2));
        p.publish(0, [0; STATES]);
        assert!(p.counted(2));
    }

    #[test]
    fn the_total_is_the_sum_of_the_instances() {
        let p = Published::new();
        p.publish(0, [1, 2, 3, 4, 5]);
        p.publish(1, [10, 0, 0, 0, 1]);
        p.publish(0, [2, 2, 3, 4, 5]);
        assert_eq!(p.total(), [12, 2, 3, 4, 6]);
    }
}
