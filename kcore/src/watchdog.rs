// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The watchdog of the kernel over init (stafeto#998): a deadline that the
//! holder of the right to reset the machine keeps moving, and that every
//! CPU compares with its counter. The deadline and the stage share one
//! word, so a feed and an expiry never tear them apart: the low two bits
//! are the stage, the rest the deadline in ticks of the counter, and 0 is
//! the watchdog that nobody armed.
//!
//! An expiry goes in three steps of a quarter of the period. The first
//! gives the holder another quarter, which covers a counter that jumped
//! (a paused machine). The second tells its winner to report and reset.
//! The third resets with no report, in case the report itself stuck.

use core::sync::atomic::{AtomicU64, Ordering};

/// The stage that waits for the feed.
const FED: u64 = 0;
/// The period passed once; a quarter of it is left.
const SUSPECT: u64 = 1;
/// The report runs, or a panic: what follows resets with no report.
const LAST: u64 = 2;
const STAGE: u64 = 3;

const fn word(deadline: u64, stage: u64) -> u64 {
    deadline << 2 | stage
}

/// What one look at the deadline tells its CPU to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    /// Nothing: unarmed, before the deadline, or another CPU took the step.
    Quiet,
    /// The first expiry: this CPU moved the deadline on by a quarter.
    Suspect,
    /// The second expiry: this CPU prints the report and resets.
    Report,
    /// The report had its quarter: reset now, with no output.
    Reset,
}

pub struct Watchdog {
    state: AtomicU64,
    period: AtomicU64,
    fed: AtomicU64,
}

impl Watchdog {
    pub const fn new() -> Watchdog {
        Watchdog {
            state: AtomicU64::new(0),
            period: AtomicU64::new(0),
            fed: AtomicU64::new(0),
        }
    }

    /// Arms at `now`, or feeds: the deadline is `now + period` and the stage
    /// starts again. `period` is above 0. Once the report has begun, or a
    /// panic, a feed changes nothing: the programs of the other CPUs go on
    /// running under a report that may stick.
    pub fn feed(&self, now: u64, period: u64) {
        if cfg!(feature = "break-watchdog-feed-ignored") && self.deadline().is_some() {
            return;
        }
        self.period.store(period, Ordering::Relaxed);
        self.fed.store(now, Ordering::Relaxed);
        let fresh = word(now.saturating_add(period), FED);
        let _ = self
            .state
            .try_update(Ordering::Release, Ordering::Relaxed, |w| {
                (w & STAGE != LAST || cfg!(feature = "break-watchdog-feed-revives"))
                    .then_some(fresh)
            });
    }

    /// Takes the arming back. The kernel's tests alone do.
    pub fn disarm(&self) {
        self.state.store(0, Ordering::Release);
    }

    /// The deadline a CPU's timer has to come by, or None when unarmed. One
    /// relaxed load.
    pub fn deadline(&self) -> Option<u64> {
        match self.state.load(Ordering::Relaxed) {
            0 => None,
            w => Some(w >> 2),
        }
    }

    /// The ticks from the last feed to `now`.
    pub fn since_fed(&self, now: u64) -> u64 {
        now.saturating_sub(self.fed.load(Ordering::Relaxed))
    }

    /// The word as it stands, for `step`.
    pub fn seen(&self) -> u64 {
        self.state.load(Ordering::Acquire)
    }

    /// The look of a CPU at `now`.
    pub fn check(&self, now: u64) -> Check {
        self.step(self.seen(), now)
    }

    /// `check` of a word read before: the step is taken only while the word
    /// still stands, so a feed in between wins.
    pub fn step(&self, seen: u64, now: u64) -> Check {
        if seen == 0 || now < seen >> 2 {
            return Check::Quiet;
        }
        let mut stage = seen & STAGE;
        if cfg!(feature = "break-watchdog-no-suspect") && stage == FED {
            stage = SUSPECT;
        }
        if stage == LAST {
            return if cfg!(feature = "break-watchdog-no-last") {
                Check::Quiet
            } else {
                Check::Reset
            };
        }
        let quarter = self.period.load(Ordering::Relaxed) / 4;
        let next = word(now.saturating_add(quarter), stage + 1);
        match self
            .state
            .compare_exchange(seen, next, Ordering::AcqRel, Ordering::Relaxed)
        {
            Ok(_) if stage == FED => Check::Suspect,
            Ok(_) => Check::Report,
            Err(_) => Check::Quiet,
        }
    }

    /// A panic of an armed kernel: its report gets a whole period, and a
    /// report that sticks ends in a reset by another CPU.
    pub fn panicked(&self, now: u64) {
        if self.deadline().is_some() {
            let period = self.period.load(Ordering::Relaxed);
            self.state
                .store(word(now.saturating_add(period), LAST), Ordering::Release);
        }
    }
}

impl Default for Watchdog {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_000;

    #[test]
    fn unarmed_is_quiet_for_good() {
        let dog = Watchdog::new();
        assert_eq!(dog.deadline(), None);
        assert_eq!(dog.check(u64::MAX >> 2), Check::Quiet);
        // A panic before the arming arms nothing.
        dog.panicked(10);
        assert_eq!(dog.deadline(), None);
    }

    #[test]
    fn the_stages_follow_each_other_a_quarter_apart() {
        let dog = Watchdog::new();
        dog.feed(100, T);
        assert_eq!(dog.deadline(), Some(1_100));
        assert_eq!(dog.check(1_099), Check::Quiet);
        assert_eq!(dog.check(1_100), Check::Suspect);
        assert_eq!(dog.deadline(), Some(1_350));
        assert_eq!(dog.check(1_349), Check::Quiet);
        assert_eq!(dog.check(1_350), Check::Report);
        assert_eq!(dog.deadline(), Some(1_600));
        assert_eq!(dog.check(1_599), Check::Quiet);
        assert_eq!(dog.check(1_600), Check::Reset);
        // Every CPU that looks after that resets too.
        assert_eq!(dog.check(1_601), Check::Reset);
        assert_eq!(dog.since_fed(1_600), 1_500);
    }

    #[test]
    fn a_feed_starts_the_stages_again() {
        let dog = Watchdog::new();
        dog.feed(0, T);
        dog.feed(900, T);
        assert_eq!(dog.check(1_000), Check::Quiet);
        assert_eq!(dog.check(1_900), Check::Suspect);
        dog.feed(1_950, T);
        assert_eq!(dog.deadline(), Some(2_950));
        assert_eq!(dog.check(2_949), Check::Quiet);
        assert_eq!(dog.check(2_950), Check::Suspect);
    }

    #[test]
    fn a_feed_wins_the_race_with_an_expiry() {
        let dog = Watchdog::new();
        dog.feed(0, T);
        let seen = dog.seen();
        dog.feed(999, T);
        assert_eq!(dog.step(seen, 1_000), Check::Quiet);
        assert_eq!(dog.deadline(), Some(1_999));
    }

    #[test]
    fn a_feed_after_the_report_or_a_panic_changes_nothing() {
        let dog = Watchdog::new();
        dog.feed(0, T);
        assert_eq!(dog.check(1_000), Check::Suspect);
        assert_eq!(dog.check(1_250), Check::Report);
        dog.feed(1_260, T);
        assert_eq!(dog.deadline(), Some(1_500));
        assert_eq!(dog.check(1_500), Check::Reset);
        dog.disarm();
        dog.feed(0, T);
        dog.panicked(500);
        dog.feed(600, T);
        assert_eq!(dog.deadline(), Some(1_500));
        assert_eq!(dog.check(1_500), Check::Reset);
    }

    #[test]
    fn a_jump_of_the_counter_grants_one_quarter() {
        let dog = Watchdog::new();
        dog.feed(0, T);
        // A pause of an hour: the first look suspects and waits.
        assert_eq!(dog.check(3_600_000), Check::Suspect);
        assert_eq!(dog.check(3_600_001), Check::Quiet);
        dog.feed(3_600_100, T);
        assert_eq!(dog.check(3_600_200), Check::Quiet);
    }

    #[test]
    fn a_panic_gets_a_period_and_then_a_silent_reset() {
        let dog = Watchdog::new();
        dog.feed(0, T);
        dog.panicked(500);
        assert_eq!(dog.deadline(), Some(1_500));
        assert_eq!(dog.check(1_499), Check::Quiet);
        assert_eq!(dog.check(1_500), Check::Reset);
    }
}
