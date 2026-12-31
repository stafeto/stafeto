// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The restart of a service that failed (spec 13.4): the pause before it,
//! which doubles with each failure in a row, and the mark of a service
//! that fails too often. A failure is the end of the current instance, by
//! an exit, a fault or a kill, or the watchdog's word that it went silent.

/// The pause before a restart after the first failure in a row.
pub const PAUSE_FIRST_NS: u64 = 100_000_000;
/// The longest pause.
pub const PAUSE_MAX_NS: u64 = 5_000_000_000;
/// The failures that fall within WINDOW_NS mark a service broken when
/// there are BREAK_AFTER of them; an instance that lived WINDOW_NS or
/// longer starts the count in a row again.
pub const WINDOW_NS: u64 = 60_000_000_000;
pub const BREAK_AFTER: usize = 5;

/// What init does after a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Start a new instance after this pause.
    Restart { pause_ns: u64 },
    /// BREAK_AFTER failures within WINDOW_NS: never start it again.
    Broken,
}

/// The pause before a restart after `k` failures in a row, k from 1:
/// PAUSE_FIRST_NS · 2^(k-1), at most PAUSE_MAX_NS.
pub const fn pause(k: u32) -> u64 {
    let doubled = match 1u64.checked_shl(k.saturating_sub(1)) {
        Some(factor) => PAUSE_FIRST_NS.saturating_mul(factor),
        None => u64::MAX,
    };
    if doubled < PAUSE_MAX_NS {
        doubled
    } else {
        PAUSE_MAX_NS
    }
}

/// The failures of one record: the times of the last BREAK_AFTER, and how
/// many came in a row.
#[derive(Debug)]
pub struct Failures {
    times: [Option<u64>; BREAK_AFTER],
    next: usize,
    in_a_row: u32,
    /// The failures in a row that were exits with the code the record names in `broken_after`.
    same_code: u32,
}

impl Failures {
    pub const fn new() -> Failures {
        Failures {
            times: [None; BREAK_AFTER],
            next: 0,
            in_a_row: 0,
            same_code: 0,
        }
    }

    /// A failure at `now` of an instance that lived `lived` ns, both on
    /// the one scale of the system: Broken when it is the BREAK_AFTER-th
    /// within WINDOW_NS, otherwise a restart after `pause(k)`, where k
    /// counts the failures in a row and an instance that lived WINDOW_NS
    /// or longer starts k at 1 again.
    pub fn failed(&mut self, now: u64, lived: u64) -> Verdict {
        self.failed_with(now, lived, None, None)
    }

    /// `failed`, for a record that names an exit code in `broken_after` (`code`, `times`, `healthy_ns`): the
    /// failure ended with exit code `ended_with` (None for a fault, a kill, the watchdog's word or
    /// a start that did not load). `times` failures in a row that all ended with `code` make the
    /// record broken at once; a failure that ended in another way starts the count again, so a stuck
    /// exit followed by an ordinary one is no streak, and so does a failure of an instance that lived
    /// `healthy_ns` of the rule or longer (the healthy span is part of each rule: a stuck exit that can
    /// come twice within ten minutes must not be counted as a streak of a stall that comes every
    /// minute). The record's failures also count toward
    /// BREAK_AFTER in WINDOW_NS as for any record.
    pub fn failed_with(
        &mut self,
        now: u64,
        lived: u64,
        ended_with: Option<u64>,
        broken_after: Option<(u64, u32, u64)>,
    ) -> Verdict {
        self.failed_following(now, lived, ended_with, broken_after, None)
    }

    /// `failed_with` for a record that follows another service (`follows`, the exit code that
    /// tells it): a failure that ended with that code restarts after the pause of the failures in a
    /// row but is not one of the BREAK_AFTER failures within WINDOW_NS, so the ends of the other
    /// service never mark this one broken.
    pub fn failed_following(
        &mut self,
        now: u64,
        lived: u64,
        ended_with: Option<u64>,
        broken_after: Option<(u64, u32, u64)>,
        follows: Option<u64>,
    ) -> Verdict {
        if follows.is_some()
            && ended_with == follows
            && !cfg!(feature = "break-init-follow-counted")
        {
            if lived >= WINDOW_NS {
                self.in_a_row = 0;
            }
            self.in_a_row = self.in_a_row.saturating_add(1);
            self.same_code = 0;
            return Verdict::Restart {
                pause_ns: pause(self.in_a_row),
            };
        }
        // An instance that lived the healthy span of the rule or longer ran healthy: a stall after it
        // is the first of a new streak, so two stalls weeks apart never mark the record broken. (The
        // pause starts again and the old failures leave the count of BREAK_AFTER after WINDOW_NS.)
        if let Some((_, _, healthy_ns)) = broken_after
            && lived >= healthy_ns
        {
            self.same_code = 0;
        }
        let streak = match (broken_after, ended_with) {
            (Some((code, _, _)), Some(got)) if got == code => self.same_code.saturating_add(1),
            _ => 0,
        };
        self.same_code = streak;
        if let Some((_, times, _)) = broken_after
            && streak >= times
        {
            self.in_a_row = self.in_a_row.saturating_add(1);
            self.times[self.next] = Some(now);
            self.next = (self.next + 1) % BREAK_AFTER;
            return Verdict::Broken;
        }
        if lived >= WINDOW_NS {
            self.in_a_row = 0;
        }
        self.in_a_row = self.in_a_row.saturating_add(1);
        self.times[self.next] = Some(now);
        self.next = (self.next + 1) % BREAK_AFTER;
        if usize::from(self.recent(now)) >= BREAK_AFTER {
            Verdict::Broken
        } else {
            Verdict::Restart {
                pause_ns: pause(self.in_a_row),
            }
        }
    }

    /// The failures in a row that ended with the exit code of the record's `broken_after` rule.
    pub fn same_code(&self) -> u32 {
        self.same_code
    }

    /// The failures within WINDOW_NS up to `now` (LIST).
    pub fn recent(&self, now: u64) -> u8 {
        let within = |t: &&u64| now.saturating_sub(**t) < WINDOW_NS;
        self.times.iter().flatten().filter(within).count() as u8
    }
}

impl Default for Failures {
    fn default() -> Failures {
        Failures::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;
    const S: u64 = 1_000 * MS;

    /// The pauses of `failures`, each at its time with its life.
    fn pauses(failures: &mut Failures, times: &[(u64, u64)]) -> Vec<Verdict> {
        times
            .iter()
            .map(|&(now, lived)| failures.failed(now, lived))
            .collect()
    }

    /// The layer service ends with the code 6 each time the data file service goes (one end of the
    /// data service, one end of the layer service). Many of them in a minute, with failures of the
    /// layer service's own among them, never mark it broken: the data service has its own count.
    #[test]
    fn the_ends_of_the_data_service_never_mark_the_layer_service_broken() {
        let mut f = Failures::new();
        for k in 0..12 {
            let v = f.failed_following(k * 2 * S, S, Some(6), Some((8, 3, 2 * WINDOW_NS)), Some(6));
            assert!(matches!(v, Verdict::Restart { .. }), "end {k}: {v:?}");
        }
        // Its own failures count as for any record: four more within the minute are not enough,
        // the fifth is.
        let own = |f: &mut Failures, at: u64| f.failed_following(at, S, Some(1), None, Some(6));
        for k in 0..4 {
            assert!(matches!(
                own(&mut f, 30 * S + k * S),
                Verdict::Restart { .. }
            ));
        }
        assert_eq!(own(&mut f, 40 * S), Verdict::Broken);
        // The pause after the ends of the data service doubles up to the longest.
        let mut g = Failures::new();
        let pauses: Vec<u64> = (0..8)
            .map(
                |k| match g.failed_following(k * S, S, Some(6), None, Some(6)) {
                    Verdict::Restart { pause_ns } => pause_ns,
                    Verdict::Broken => panic!("broken"),
                },
            )
            .collect();
        assert_eq!(pauses[0], PAUSE_FIRST_NS);
        assert_eq!(pauses[1], 2 * PAUSE_FIRST_NS);
        assert_eq!(*pauses.last().unwrap(), PAUSE_MAX_NS);
        // Without the rule the same ends mark it broken at the fifth.
        let mut h = Failures::new();
        let last = (0..5)
            .map(|k| h.failed_with(k * S, S, Some(6), None))
            .last()
            .unwrap();
        assert_eq!(last, Verdict::Broken);
    }

    /// The record of the layer service follows the exit code the service gives when the data
    /// service goes (`layerd::DATA_GONE`, 6), and that of the data service follows the disk that refused a
    /// commit (7): a dozen of these in a row restart it, and two stuck exits still mark it broken.
    #[test]
    fn the_layer_service_follows_the_data_service_and_that_one_the_disk() {
        assert_eq!(crate::table::pkg::LAYERD.follows_exit, Some(6));
        let record = &crate::table::pkg::DATAFS_CLOCKED;
        assert_eq!(record.follows_exit, Some(7));
        let mut f = Failures::new();
        let mut now = 0;
        let mut ends = |f: &mut Failures, code| {
            now += S;
            f.failed_following(
                now,
                MS,
                Some(code),
                record.broken_after,
                record.follows_exit,
            )
        };
        for _ in 0..12 {
            assert!(matches!(ends(&mut f, 7), Verdict::Restart { .. }));
        }
        assert!(matches!(ends(&mut f, 6), Verdict::Restart { .. }));
        assert!(!matches!(ends(&mut f, 6), Verdict::Restart { .. }));
    }

    #[test]
    fn pause_doubles_from_100_ms_to_5_s() {
        let expected = [100, 200, 400, 800, 1600, 3200, 5000, 5000].map(|ms| ms * MS);
        assert_eq!((1..=8).map(pause).collect::<Vec<_>>(), expected);
        assert_eq!(pause(64), PAUSE_MAX_NS);
        assert_eq!(pause(u32::MAX), PAUSE_MAX_NS);
        // A failure every 20 s after a life of 19 s: never five within
        // 60 s, so the pause goes all the way up.
        let mut f = Failures::new();
        let times: Vec<(u64, u64)> = (0..8).map(|i| (i * 20 * S, 19 * S)).collect();
        let restarts = expected.map(|pause_ns| Verdict::Restart { pause_ns });
        assert_eq!(pauses(&mut f, &times), restarts);
    }

    #[test]
    fn five_failures_in_60_s_break_the_service() {
        let mut f = Failures::new();
        let times: Vec<(u64, u64)> = (0..5).map(|i| (i * S, MS)).collect();
        let verdicts = pauses(&mut f, &times);
        let restarts = [100, 200, 400, 800].map(|ms| Verdict::Restart { pause_ns: ms * MS });
        assert_eq!(verdicts[..4], restarts);
        assert_eq!(verdicts[4], Verdict::Broken);
        assert_eq!(f.recent(4 * S), 5);
        // Within 60 s of the first, to the last nanosecond.
        let mut f = Failures::new();
        let mut times: Vec<(u64, u64)> = (0..4).map(|i| (i * S, MS)).collect();
        times.push((WINDOW_NS - 1, 50 * S));
        assert_eq!(pauses(&mut f, &times)[4], Verdict::Broken);
    }

    #[test]
    fn failures_older_than_60_s_do_not_count() {
        let mut f = Failures::new();
        let mut times: Vec<(u64, u64)> = (0..4).map(|i| (i * S, MS)).collect();
        // The fifth after a life of 57 s, 60.5 s after the first.
        let fifth = WINDOW_NS + 500 * MS;
        times.push((fifth, 57 * S));
        let verdicts = pauses(&mut f, &times);
        assert_eq!(verdicts[4], Verdict::Restart { pause_ns: pause(5) });
        assert_eq!(f.recent(fifth), 4);
        assert_eq!(f.recent(200 * S), 0);
        // A failure exactly 60 s old is out of the window.
        let mut f = Failures::new();
        pauses(&mut f, &times[..4]);
        assert_eq!(f.recent(WINDOW_NS - 1), 4);
        assert_eq!(f.recent(WINDOW_NS), 3);
    }

    const STUCK: u64 = 6;

    #[test]
    fn two_stuck_exits_in_a_row_break_a_record_that_names_them() {
        let rule = Some((STUCK, 2, WINDOW_NS));
        let mut f = Failures::new();
        assert_eq!(
            f.failed_with(0, 25 * S, Some(STUCK), rule),
            Verdict::Restart { pause_ns: 100 * MS }
        );
        assert_eq!(
            f.failed_with(30 * S, 25 * S, Some(STUCK), rule),
            Verdict::Broken
        );
    }

    #[test]
    fn a_stuck_exit_then_an_ordinary_one_is_no_streak() {
        let rule = Some((STUCK, 2, WINDOW_NS));
        let mut f = Failures::new();
        let verdicts = [
            f.failed_with(0, 25 * S, Some(STUCK), rule),
            f.failed_with(30 * S, 25 * S, Some(1), rule),
            f.failed_with(60 * S, 25 * S, Some(STUCK), rule),
            // A fault, a kill and the watchdog's word end the streak as well.
            f.failed_with(90 * S, 25 * S, None, rule),
            f.failed_with(120 * S, 25 * S, Some(STUCK), rule),
        ];
        assert!(
            verdicts
                .iter()
                .all(|v| matches!(v, Verdict::Restart { .. })),
            "{verdicts:?}"
        );
        // The next stuck exit after a stuck one breaks it.
        assert_eq!(
            f.failed_with(150 * S, 25 * S, Some(STUCK), rule),
            Verdict::Broken
        );
    }

    #[test]
    fn a_long_healthy_life_between_two_stuck_exits_starts_the_count_again() {
        let rule = Some((STUCK, 2, WINDOW_NS));
        let mut f = Failures::new();
        let day = 86_400 * S;
        // A stall, then a long healthy life, then a stall weeks later: restarted, counted as the first.
        assert!(matches!(
            f.failed_with(day, 25 * S, Some(STUCK), rule),
            Verdict::Restart { .. }
        ));
        assert_eq!(f.same_code(), 1);
        let later = f.failed_with(20 * day, 19 * day, Some(STUCK), rule);
        assert_eq!(later, Verdict::Restart { pause_ns: 100 * MS });
        assert_eq!(f.same_code(), 1);
        // The next stall right after it is the second of the streak.
        assert_eq!(
            f.failed_with(20 * day + 30 * S, 25 * S, Some(STUCK), rule),
            Verdict::Broken
        );
        // A life of one nanosecond under the window does not reset.
        let mut g = Failures::new();
        g.failed_with(0, 25 * S, Some(STUCK), rule);
        assert_eq!(
            g.failed_with(2 * WINDOW_NS, WINDOW_NS - 1, Some(STUCK), rule),
            Verdict::Broken
        );
    }

    #[test]
    fn three_build_stalls_that_each_lived_a_little_over_a_minute_break_the_record() {
        // The layer service ends with the code 8 after 60 s of a build with no progress: each
        // instance of a persistent cause lives more than WINDOW_NS, so the general rule (five in
        // 60 s) never fires, and the count of the code must not start again for such a life.
        let rule = Some((8, 3, 2 * WINDOW_NS));
        let mut f = Failures::new();
        assert!(matches!(
            f.failed_with(66 * S, 66 * S, Some(8), rule),
            Verdict::Restart { .. }
        ));
        assert!(matches!(
            f.failed_with(133 * S, 66 * S, Some(8), rule),
            Verdict::Restart { .. }
        ));
        assert_eq!(f.same_code(), 2);
        assert_eq!(
            f.failed_with(200 * S, 66 * S, Some(8), rule),
            Verdict::Broken
        );
        // A life of two minutes or more is healthy for this rule: the stall after it is the first of a new streak.
        let mut g = Failures::new();
        g.failed_with(66 * S, 66 * S, Some(8), rule);
        g.failed_with(133 * S, 66 * S, Some(8), rule);
        assert!(matches!(
            g.failed_with(900 * S, 2 * WINDOW_NS, Some(8), rule),
            Verdict::Restart { .. }
        ));
        assert_eq!(g.same_code(), 1);
    }

    #[test]
    fn a_record_without_the_rule_restarts_on_any_exit_code() {
        let mut f = Failures::new();
        for i in 0..4 {
            let v = f.failed_with(i * 30 * S, 25 * S, Some(STUCK), None);
            assert!(matches!(v, Verdict::Restart { .. }), "{v:?}");
        }
    }

    #[test]
    fn a_long_life_resets_the_pause() {
        let mut f = Failures::new();
        let times = [(0, MS), (S, MS), (2 * S, MS), (70 * S, WINDOW_NS)];
        let verdicts = pauses(&mut f, &times);
        assert_eq!(verdicts[2], Verdict::Restart { pause_ns: 400 * MS });
        assert_eq!(verdicts[3], Verdict::Restart { pause_ns: 100 * MS });
        // One nanosecond less is no long life.
        let mut f = Failures::new();
        let times = [(0, MS), (S, MS), (2 * S, MS), (70 * S, WINDOW_NS - 1)];
        assert_eq!(
            pauses(&mut f, &times)[3],
            Verdict::Restart { pause_ns: 800 * MS }
        );
    }

    #[test]
    fn the_healthy_span_is_part_of_each_rule() {
        // The data file service's stuck exit twice with a life of 90 s between them is no streak: its
        // healthy span is the old 60 s, and a storage service marked broken comes back only with a
        // reboot, so it must not become more eager.
        let data = Some((STUCK, 2, WINDOW_NS));
        let mut f = Failures::new();
        assert!(matches!(
            f.failed_with(25 * S, 25 * S, Some(STUCK), data),
            Verdict::Restart { .. }
        ));
        assert!(matches!(
            f.failed_with(200 * S, 90 * S, Some(STUCK), data),
            Verdict::Restart { .. }
        ));
        assert_eq!(f.same_code(), 1);
        // The layer service's stall of 66 s three times is a streak: its healthy span is 120 s.
        let layer = Some((8, 3, 2 * WINDOW_NS));
        let mut g = Failures::new();
        g.failed_with(66 * S, 66 * S, Some(8), layer);
        g.failed_with(133 * S, 66 * S, Some(8), layer);
        assert_eq!(
            g.failed_with(200 * S, 66 * S, Some(8), layer),
            Verdict::Broken
        );
        // And a stall that comes after a life of 90 s when the rule asks 60 s would not be one.
        let wrong = Some((8, 3, WINDOW_NS));
        let mut h = Failures::new();
        h.failed_with(66 * S, 66 * S, Some(8), wrong);
        h.failed_with(133 * S, 66 * S, Some(8), wrong);
        assert!(matches!(
            h.failed_with(200 * S, 66 * S, Some(8), wrong),
            Verdict::Restart { .. }
        ));
    }
}
