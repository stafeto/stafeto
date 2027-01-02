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

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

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

    /// A report that ends in a reset begins with no expiry: what follows resets with no
    /// report a quarter of the period later.
    pub fn reporting(&self, now: u64) {
        let quarter = self.period.load(Ordering::Relaxed) / 4;
        let next = word(now.saturating_add(quarter), LAST);
        let _ = self
            .state
            .try_update(Ordering::Release, Ordering::Relaxed, |w| {
                (w != 0).then_some(next)
            });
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

/// The sign of life of each CPU (stafeto#1905). A CPU stamps its word in its timer interrupt
/// and in the turn of an SGI, both of which it takes only with interrupts unmasked. At a feed
/// the CPUs with no stamp since the last one are asked, each with one SGI, and the next feed
/// judges those asked: a first miss keeps the deadline where it stands, a CPU still silent at
/// the feed after that is held for good. The feeds are kept apart by the caller (`OBJ`); the
/// stamps come from any CPU.
pub struct Alive<const N: usize> {
    /// The number of the last ask, from 1; 0 before the first. Every stamp reads it.
    epoch: Line,
    /// The number of the ask a CPU last saw when it stamped: a line for each CPU, since a
    /// stamp writes it at every timer interrupt.
    seen: [Line; N],
    /// The CPUs of the ask, which alone are judged.
    asked: AtomicU32,
    /// The CPUs that had no stamp at the last judgement.
    missed: AtomicU32,
    /// The counter at the last ask.
    at: AtomicU64,
}

/// A word alone in a cache line of 64 bytes.
#[repr(align(64))]
struct Line(AtomicU64);

/// What a feed does, from [`Alive::plan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Feed {
    /// The last ask is too young to be judged: nothing is asked; the deadline moves unless a
    /// CPU was missing at the last judgement (`hold`).
    Young { hold: bool },
    /// Everyone asked has answered: move the deadline and ask these CPUs.
    Take { ask: u32 },
    /// The CPUs `missing` did not answer: the deadline stays, and every other CPU is asked
    /// anew, so that the next judgement names all that are silent by then.
    Refuse { ask: u32, missing: u32 },
    /// A CPU was silent twice: report it, with every other that is silent, and reset.
    Silent(u32),
}

impl<const N: usize> Alive<N> {
    pub const fn new() -> Alive<N> {
        Alive {
            epoch: Line(AtomicU64::new(0)),
            seen: [const { Line(AtomicU64::new(0)) }; N],
            asked: AtomicU32::new(0),
            missed: AtomicU32::new(0),
            at: AtomicU64::new(0),
        }
    }

    /// CPU `cpu` takes an interrupt: it is alive.
    #[inline]
    pub fn stamp(&self, cpu: usize) {
        self.seen[cpu]
            .0
            .store(self.epoch.0.load(Ordering::Acquire), Ordering::Release);
    }

    /// The CPUs of `cpus` with no stamp since the last ask; all of them before the first.
    fn unstamped(&self, cpus: u32) -> u32 {
        let epoch = self.epoch.0.load(Ordering::Relaxed);
        (0..N.min(32))
            .filter(|&c| cpus & 1 << c != 0)
            .filter(|&c| epoch == 0 || self.seen[c].0.load(Ordering::Acquire) < epoch)
            .fold(0, |mask, c| mask | 1 << c)
    }

    /// What the feed at `now` does. `others` are the CPUs that are up besides the feeder, and
    /// an ask younger than `young` ticks is not judged (a caller may repeat a feed at once).
    /// Changes nothing: [`Alive::apply`] takes the answer over.
    pub fn plan(&self, now: u64, young: u64, others: u32) -> Feed {
        let missed = self.missed.load(Ordering::Relaxed);
        let first = self.epoch.0.load(Ordering::Relaxed) == 0;
        if !first && now.saturating_sub(self.at.load(Ordering::Relaxed)) < young {
            return Feed::Young { hold: missed != 0 };
        }
        let missing = if first {
            0
        } else {
            self.unstamped(self.asked.load(Ordering::Relaxed) & others)
        };
        if missing & missed != 0 {
            Feed::Silent(missing)
        } else if missing != 0 {
            Feed::Refuse {
                ask: others,
                missing,
            }
        } else {
            Feed::Take {
                ask: self.unstamped(others),
            }
        }
    }

    /// Takes a plan over: the caller sends the SGIs of its `ask` after this.
    pub fn apply(&self, now: u64, plan: Feed) {
        match plan {
            Feed::Take { ask } => {
                self.asked.store(ask, Ordering::Relaxed);
                self.missed.store(0, Ordering::Relaxed);
                self.at.store(now, Ordering::Relaxed);
                let next = self.epoch.0.load(Ordering::Relaxed) + 1;
                self.epoch.0.store(next, Ordering::Release);
            }
            Feed::Refuse { ask, missing } => {
                self.asked.store(ask, Ordering::Relaxed);
                self.missed.store(missing, Ordering::Relaxed);
                self.at.store(now, Ordering::Relaxed);
                let next = self.epoch.0.load(Ordering::Relaxed) + 1;
                self.epoch.0.store(next, Ordering::Release);
            }
            Feed::Young { .. } | Feed::Silent(_) => {}
        }
    }

    /// Forgets the asks. The kernel's tests alone do.
    pub fn forget(&self) {
        self.epoch.0.store(0, Ordering::Release);
        self.asked.store(0, Ordering::Relaxed);
        self.missed.store(0, Ordering::Relaxed);
    }
}

impl<const N: usize> Default for Alive<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_000;

    fn refused(missing: u32) -> Feed {
        Feed::Refuse {
            ask: 0b1110,
            missing,
        }
    }

    /// A feed at `now` of a machine with the CPUs 1 to 3 besides the feeder; an ask is young
    /// for 100 ticks.
    fn fed(alive: &Alive<4>, now: u64) -> Feed {
        let plan = alive.plan(now, 100, 0b1110);
        alive.apply(now, plan);
        plan
    }

    /// The CPUs of `mask` answer.
    fn answer(alive: &Alive<4>, mask: u32) {
        (0..4)
            .filter(|c| mask & 1 << c != 0)
            .for_each(|c| alive.stamp(c));
    }

    #[test]
    fn a_report_without_an_expiry_resets_a_quarter_later() {
        let dog = Watchdog::new();
        dog.reporting(0);
        assert_eq!(dog.deadline(), None, "an unarmed machine stays so");
        dog.feed(0, T);
        dog.reporting(100);
        due(&dog, 350);
        assert_eq!(dog.check(354), Check::Reset);
    }

    #[test]
    fn the_first_feed_asks_everyone_and_answers_are_taken() {
        let alive = Alive::new();
        assert_eq!(fed(&alive, 0), Feed::Take { ask: 0b1110 });
        answer(&alive, 0b1110);
        // All stamped since the last feed: nobody gets an interrupt for nothing.
        answer(&alive, 0b0010);
        assert_eq!(fed(&alive, 1_000), Feed::Take { ask: 0 });
        // No stamp since then: they are asked.
        assert_eq!(fed(&alive, 2_000), Feed::Take { ask: 0b1110 });
    }

    #[test]
    fn a_cpu_with_its_own_timer_is_not_asked() {
        let alive = Alive::new();
        fed(&alive, 0);
        answer(&alive, 0b1110);
        fed(&alive, 1_000);
        alive.stamp(2);
        assert_eq!(fed(&alive, 2_000), Feed::Take { ask: 0b1010 });
    }

    #[test]
    fn one_silent_cpu_costs_a_feed_and_then_the_machine() {
        let alive = Alive::new();
        fed(&alive, 0);
        answer(&alive, 0b1010);
        assert_eq!(fed(&alive, 1_000), refused(0b0100));
        answer(&alive, 0b1010);
        assert_eq!(fed(&alive, 2_000), Feed::Silent(0b0100));
    }

    /// A CPU that stamped right before it was held is named with the one found missing first.
    #[test]
    fn a_cpu_held_after_its_stamp_is_named_too() {
        let alive = Alive::new();
        fed(&alive, 0);
        answer(&alive, 0b1010);
        assert_eq!(fed(&alive, 1_000), refused(0b0100));
        // CPU 1 had stamped and is held since: it answers no more, CPU 3 does.
        answer(&alive, 0b1000);
        assert_eq!(fed(&alive, 2_000), Feed::Silent(0b0110));
    }

    /// The longest way from a hang to the reset, feeds 6 s apart: the CPU stamps right after
    /// the feed at 0 and is held since. The feed at 6 s sees the stamp, the one at 12 s asks
    /// and still moves the deadline, the miss at 18 s is the first and the one at 24 s resets.
    #[test]
    fn a_cpu_held_right_after_its_stamp_is_found_in_24_seconds() {
        let s = 1_000;
        let alive = Alive::new();
        fed(&alive, 0);
        answer(&alive, 0b1110);
        answer(&alive, 0b1010);
        assert_eq!(fed(&alive, 6 * s), Feed::Take { ask: 0 });
        answer(&alive, 0b1010);
        assert_eq!(fed(&alive, 12 * s), Feed::Take { ask: 0b0100 });
        answer(&alive, 0b1010);
        assert_eq!(fed(&alive, 18 * s), refused(0b0100));
        answer(&alive, 0b1010);
        assert_eq!(fed(&alive, 24 * s), Feed::Silent(0b0100));
    }

    #[test]
    fn all_silent_cpus_are_named() {
        let alive = Alive::new();
        fed(&alive, 0);
        answer(&alive, 0b0010);
        assert_eq!(fed(&alive, 1_000), refused(0b1100));
        answer(&alive, 0b0010);
        assert_eq!(fed(&alive, 2_000), Feed::Silent(0b1100));
    }

    #[test]
    fn a_cpu_that_answers_late_is_taken_back() {
        let alive = Alive::new();
        fed(&alive, 0);
        answer(&alive, 0b1010);
        assert_eq!(fed(&alive, 1_000), refused(0b0100));
        answer(&alive, 0b1110);
        assert!(matches!(fed(&alive, 2_000), Feed::Take { .. }));
        // The miss is forgotten: the next one is a first miss again.
        assert_eq!(fed(&alive, 3_000), Feed::Take { ask: 0b1110 });
        assert_eq!(fed(&alive, 4_000), refused(0b1110));
    }

    #[test]
    fn a_feed_repeated_at_once_judges_nothing() {
        let alive = Alive::new();
        fed(&alive, 0);
        assert_eq!(fed(&alive, 10), Feed::Young { hold: false });
        assert_eq!(fed(&alive, 1_000), refused(0b1110));
        assert_eq!(fed(&alive, 1_010), Feed::Young { hold: true });
    }

    #[test]
    fn a_cpu_that_came_up_after_the_ask_is_not_judged() {
        let alive: Alive<4> = Alive::new();
        let plan = alive.plan(0, 100, 0b0010);
        alive.apply(0, plan);
        alive.stamp(1);
        assert_eq!(alive.plan(1_000, 100, 0b1110), Feed::Take { ask: 0b1100 });
    }

    /// The whole machine stops and the counter jumps between an ask and its judgement.
    #[test]
    fn a_pause_of_the_whole_machine_resets_nothing() {
        let alive = Alive::new();
        fed(&alive, 0);
        let later = 100_000;
        // The feeder comes back first; the others have not taken their interrupt yet.
        assert_eq!(fed(&alive, later), refused(0b1110));
        answer(&alive, 0b1110);
        assert!(matches!(fed(&alive, later + 1_000), Feed::Take { .. }));
    }

    /// With feeds 6 s apart: one virtual CPU away for 7 s misses one feed at most, one away
    /// for more than two of them is judged held.
    #[test]
    fn a_cpu_away_for_one_feed_is_kept_and_for_two_is_not() {
        let s = 1_000;
        let away = |for_ticks: u64| {
            let alive = Alive::new();
            fed(&alive, 0);
            answer(&alive, 0b1110);
            assert_eq!(fed(&alive, 6 * s), Feed::Take { ask: 0 });
            // CPU 2 goes away right after the feed at 12 s asked it: it had no stamp.
            answer(&alive, 0b1010);
            assert_eq!(fed(&alive, 12 * s), Feed::Take { ask: 0b0100 });
            let back = 12 * s + for_ticks;
            let mut verdicts = std::vec::Vec::new();
            for n in 3..7 {
                let now = n * 6 * s;
                answer(&alive, 0b1010);
                if now >= back {
                    alive.stamp(2);
                }
                verdicts.push(fed(&alive, now));
            }
            verdicts
        };
        assert!(!away(7 * s).iter().any(|v| matches!(v, Feed::Silent(_))));
        assert!(away(13 * s).contains(&Feed::Silent(0b0100)));
    }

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
