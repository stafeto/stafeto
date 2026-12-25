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

/// The word of a deadline and a stage: the complement of the deadline
/// with the stage in its two low bits; 0 means unarmed. The complement is
/// how `timer::Levels` keeps its nearest deadline, so the nearer of the
/// two is the greater word. The deadline read back, `!word`, is up to 3
/// ticks of the counter off the one asked for.
const fn word(deadline: u64, stage: u64) -> u64 {
    // The last 4 ticks of the counter would read as no deadline.
    let deadline = if deadline > u64::MAX - 4 {
        u64::MAX - 4
    } else {
        deadline
    };
    !deadline & !STAGE | stage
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

/// A cache line of its own: every CPU reads `state` at each decision of the
/// scheduler.
#[repr(C, align(64))]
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
    /// running under a report that may stick. False when both tries of the
    /// store failed and the word stands as it was: the caller asks again.
    pub fn feed(&self, now: u64, period: u64) -> bool {
        self.feed_by(now, period, |w, fresh| {
            self.state
                .compare_exchange_weak(w, fresh, Ordering::Release, Ordering::Relaxed)
                .is_ok()
        })
    }

    /// `feed` with the store of the word left to `swap`, so that a test can
    /// make it fail.
    fn feed_by(&self, now: u64, period: u64, mut swap: impl FnMut(u64, u64) -> bool) -> bool {
        if cfg!(feature = "break-watchdog-feed-ignored") && self.deadline().is_some() {
            return true;
        }
        let revives = cfg!(feature = "break-watchdog-feed-revives");
        if self.state.load(Ordering::Relaxed) & STAGE == LAST && !revives {
            return true;
        }
        self.period.store(period, Ordering::Relaxed);
        self.fed.store(now, Ordering::Relaxed);
        let fresh = word(now.saturating_add(period), FED);
        // Two tries and no loop. A step of a CPU that looks may come between
        // the read and the write; the next one is a quarter of a period
        // away, and the kernel's lock keeps two feeds apart.
        let stored =
            self.replace(fresh, revives, &mut swap) || self.replace(fresh, revives, &mut swap);
        stored || cfg!(feature = "break-watchdog-lost-feed")
    }

    /// Swaps the word as it stands for `fresh`, unless the report has
    /// begun; false when the store did not take, which the weak swap allows
    /// with no retry loop of its own.
    fn replace(&self, fresh: u64, revives: bool, swap: &mut impl FnMut(u64, u64) -> bool) -> bool {
        let w = self.state.load(Ordering::Relaxed);
        w & STAGE == LAST && !revives || swap(w, fresh)
    }

    /// Takes the arming back. The kernel's tests alone do.
    pub fn disarm(&self) {
        self.state.store(0, Ordering::Release);
    }

    /// The deadline a CPU's timer has to come by, or None when unarmed. One
    /// relaxed load.
    pub fn deadline(&self) -> Option<u64> {
        crate::timer::deadline_of(self.word())
    }

    /// The word of the deadline as `timer::Levels` keeps one. One relaxed
    /// load.
    pub fn word(&self) -> u64 {
        self.state.load(Ordering::Relaxed)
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
        // Unarmed, `!seen` is above every time.
        if now < !seen {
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
        if cfg!(feature = "break-watchdog-two-reports") {
            self.state.store(next, Ordering::Release);
            return match stage {
                FED => Check::Suspect,
                _ => Check::Report,
            };
        }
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
    /// report that sticks ends in a reset by another CPU. A report that has
    /// begun keeps its deadline, so that a fault inside it, which comes here
    /// again, adds nothing.
    pub fn panicked(&self, now: u64) {
        let extends = cfg!(feature = "break-watchdog-panic-extends");
        let last = word(
            now.saturating_add(self.period.load(Ordering::Relaxed)),
            LAST,
        );
        let _ = self
            .state
            .try_update(Ordering::Release, Ordering::Relaxed, |w| {
                (w != 0 && (w & STAGE != LAST || extends)).then_some(last)
            });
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

    /// The deadline, within the 3 ticks its word rounds by.
    #[track_caller]
    fn due(dog: &Watchdog, at: u64) {
        let got = dog.deadline().expect("armed");
        assert!(got.abs_diff(at) <= 3, "deadline {got}, wanted {at}");
    }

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
        // Every time below stands 4 ticks or more from a deadline.
        dog.feed(100, T);
        due(&dog, 1_100);
        assert_eq!(dog.check(1_096), Check::Quiet);
        assert_eq!(dog.check(1_104), Check::Suspect);
        due(&dog, 1_354);
        assert_eq!(dog.check(1_350), Check::Quiet);
        assert_eq!(dog.check(1_358), Check::Report);
        due(&dog, 1_608);
        assert_eq!(dog.check(1_604), Check::Quiet);
        assert_eq!(dog.check(1_612), Check::Reset);
        // Every CPU that looks after that resets too.
        assert_eq!(dog.check(1_613), Check::Reset);
        assert_eq!(dog.since_fed(1_600), 1_500);
    }

    #[test]
    fn two_cpus_that_read_one_word_make_one_report() {
        let dog = Watchdog::new();
        dog.feed(0, T);
        assert_eq!(dog.check(1_004), Check::Suspect);
        let seen = dog.seen();
        assert_eq!(dog.step(seen, 1_300), Check::Report);
        assert_eq!(dog.step(seen, 1_300), Check::Quiet);
    }

    #[test]
    fn a_report_that_has_begun_keeps_its_deadline() {
        let dog = Watchdog::new();
        dog.feed(0, T);
        dog.panicked(500);
        due(&dog, 1_500);
        dog.panicked(900);
        due(&dog, 1_500);
        dog.disarm();
        dog.feed(0, T);
        assert_eq!(dog.check(1_004), Check::Suspect);
        assert_eq!(dog.check(1_260), Check::Report);
        dog.panicked(1_300);
        due(&dog, 1_510);
    }

    #[test]
    fn a_feed_starts_the_stages_again() {
        let dog = Watchdog::new();
        dog.feed(0, T);
        dog.feed(900, T);
        assert_eq!(dog.check(1_000), Check::Quiet);
        assert_eq!(dog.check(1_904), Check::Suspect);
        dog.feed(1_950, T);
        due(&dog, 2_950);
        assert_eq!(dog.check(2_946), Check::Quiet);
        assert_eq!(dog.check(2_954), Check::Suspect);
    }

    #[test]
    fn a_feed_that_could_not_store_says_so() {
        let dog = Watchdog::new();
        // The first arming: nothing is armed, and the caller hears of it.
        assert!(!dog.feed_by(0, T, |_, _| false));
        assert_eq!(dog.deadline(), None);
        // The second try stores.
        let mut tries = 0;
        assert!(dog.feed_by(0, T, |_, fresh| {
            tries += 1;
            if tries == 2 {
                dog.state.store(fresh, Ordering::Release);
            }
            tries == 2
        }));
        due(&dog, T);
        assert!(!dog.feed_by(500, T, |_, _| false));
        due(&dog, T);
    }

    #[test]
    fn a_feed_wins_the_race_with_an_expiry() {
        let dog = Watchdog::new();
        dog.feed(0, T);
        let seen = dog.seen();
        dog.feed(999, T);
        assert_eq!(dog.step(seen, 1_004), Check::Quiet);
        due(&dog, 1_999);
    }

    #[test]
    fn a_feed_after_the_report_or_a_panic_changes_nothing() {
        let dog = Watchdog::new();
        dog.feed(0, T);
        assert_eq!(dog.check(1_004), Check::Suspect);
        assert_eq!(dog.check(1_260), Check::Report);
        dog.feed(1_270, T);
        due(&dog, 1_510);
        // Nor does it move the time the report counts from.
        assert_eq!(dog.since_fed(1_270), 1_270);
        assert_eq!(dog.check(1_520), Check::Reset);
        dog.disarm();
        dog.feed(0, T);
        dog.panicked(500);
        dog.feed(600, T);
        due(&dog, 1_500);
        assert_eq!(dog.check(1_520), Check::Reset);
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
        due(&dog, 1_500);
        assert_eq!(dog.check(1_496), Check::Quiet);
        assert_eq!(dog.check(1_520), Check::Reset);
    }
}
