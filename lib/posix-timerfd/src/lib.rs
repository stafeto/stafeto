// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The state of a timerfd and the arithmetic of its expirations (timerfd_create(2)). Every time is
//! nanoseconds of the monotonic counter. The state keeps one deadline and one period; the count of
//! expirations is never stored, it is the number of deadlines the counter has passed, so a set
//! (which replaces the deadline) clears it and a read (which moves the deadline past `now`)
//! consumes it. No kernel, no clock and no lock live here: the callers pass `now`.
#![no_std]

/// A timerfd: a deadline and a period, or disarmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    armed: bool,
    deadline: u64,
    period: u64,
}

/// What `gettime` reports: the time left to the next expiration and the period, both nanoseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setting {
    pub value: u64,
    pub period: u64,
}

impl State {
    /// A timer that was never set.
    pub const DISARMED: State = State {
        armed: false,
        deadline: 0,
        period: 0,
    };

    /// A timer armed to `deadline` with `period` (0 for one expiration), as an exec carries it.
    pub const fn armed(deadline: u64, period: u64) -> State {
        State {
            armed: true,
            deadline,
            period,
        }
    }

    pub const fn is_armed(&self) -> bool {
        self.armed
    }

    /// The deadline of the next expiration (meaningful while armed).
    pub const fn deadline(&self) -> u64 {
        self.deadline
    }

    pub const fn period(&self) -> u64 {
        self.period
    }

    /// Whether a read would find an expiration.
    pub const fn ready(&self, now: u64) -> bool {
        self.armed && now >= self.deadline
    }

    /// How many deadlines the counter has passed: 0 before the first, 1 for a one-shot timer past
    /// its deadline, and with a period 1 and one more for each whole period since. It saturates at
    /// `u64::MAX`.
    pub const fn expirations(&self, now: u64) -> u64 {
        if !self.ready(now) {
            return 0;
        }
        match (now - self.deadline).checked_div(self.period) {
            None => 1,
            Some(periods) => 1u64.saturating_add(periods),
        }
    }

    /// The read: the count of expirations, and the timer moves on. A one-shot timer disarms, a
    /// periodic one has its deadline after `now`. None when nothing expired.
    pub fn take(&mut self, now: u64) -> Option<u64> {
        let count = self.expirations(now);
        if count == 0 {
            return None;
        }
        if self.period == 0 {
            self.armed = false;
        } else {
            // The deadline of the first period past `now`; saturating, so that a count that
            // saturated leaves a deadline no counter reaches.
            self.deadline = self
                .deadline
                .saturating_add(count.saturating_mul(self.period));
        }
        Some(count)
    }

    /// The set: replaces the deadline and the period (the count of the old setting is gone with
    /// the deadline), or disarms with `None`. The setting before.
    pub fn set(&mut self, now: u64, new: Option<(u64, u64)>) -> Setting {
        let before = self.setting(now);
        match new {
            Some((deadline, period)) => *self = State::armed(deadline, period),
            None => *self = State::DISARMED,
        }
        before
    }

    /// `gettime`: the time left to the next expiration, always relative, and the period. A
    /// disarmed timer and a one-shot timer that expired report zeros.
    pub const fn setting(&self, now: u64) -> Setting {
        if !self.armed {
            return Setting {
                value: 0,
                period: 0,
            };
        }
        if now < self.deadline {
            return Setting {
                value: self.deadline - now,
                period: self.period,
            };
        }
        if self.period == 0 {
            return Setting {
                value: 0,
                period: 0,
            };
        }
        Setting {
            value: self.period - (now - self.deadline) % self.period,
            period: self.period,
        }
    }
}

/// The deadline of a relative setting: `value` from `now`.
pub const fn relative(now: u64, value: u64) -> u64 {
    now.saturating_add(value)
}

/// The monotonic instant of an absolute time of the calendar (nanoseconds of CLOCK_REALTIME),
/// from the anchor of the clock service: the calendar time and the counter at the same moment.
/// A time before the epoch of the counter is its instant 0 (already passed).
pub fn monotonic_of_realtime(absolute: i128, calendar: i128, mono: u64) -> u64 {
    (absolute - calendar + i128::from(mono)).clamp(0, i128::from(u64::MAX)) as u64
}

/// A `timespec` as nanoseconds: None for a field out of range (nanoseconds not in `[0, 10^9)` or
/// negative seconds), which `timerfd_settime` answers EINVAL.
pub fn nanoseconds(seconds: i64, nanos: i64) -> Option<u64> {
    if seconds < 0 || !(0..1_000_000_000).contains(&nanos) {
        return None;
    }
    Some(
        (seconds as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(nanos as u64),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_one_shot_timer_expires_once_and_disarms() {
        let mut t = State::DISARMED;
        t.set(100, Some((relative(100, 50), 0)));
        assert!(!t.ready(149));
        assert_eq!(t.take(149), None);
        assert!(t.ready(150));
        assert_eq!(t.expirations(10_000), 1);
        assert_eq!(t.take(10_000), Some(1));
        assert!(!t.is_armed());
        assert_eq!(t.take(20_000), None);
    }

    #[test]
    fn a_period_counts_the_deadlines_passed() {
        let mut t = State::armed(1_000, 100);
        assert_eq!(t.expirations(999), 0);
        assert_eq!(t.expirations(1_000), 1);
        assert_eq!(t.expirations(1_099), 1);
        assert_eq!(t.expirations(1_100), 2);
        // A read at 1_250 sees 1_000, 1_100 and 1_200 and leaves the deadline at 1_300.
        assert_eq!(t.take(1_250), Some(3));
        assert_eq!(t.deadline(), 1_300);
        assert_eq!(t.take(1_299), None);
        assert_eq!(t.take(1_300), Some(1));
        assert_eq!(t.deadline(), 1_400);
    }

    #[test]
    fn missed_deadlines_are_counted_not_lost() {
        let mut t = State::armed(0, 5_000_000);
        // 100 periods go by with no read.
        assert_eq!(t.take(99 * 5_000_000 + 3), Some(100));
        assert_eq!(t.deadline(), 100 * 5_000_000);
        assert_eq!(t.take(100 * 5_000_000 + 1), Some(1));
    }

    #[test]
    fn an_absolute_deadline_in_the_past_expires_at_once() {
        // The counter is at 10_000 and the deadline was 4_000: ready now, and with a period of
        // 1_000 the six periods since count as well (4_000 to 10_000 inclusive is 7 deadlines).
        let mut t = State::DISARMED;
        t.set(10_000, Some((4_000, 1_000)));
        assert!(t.ready(10_000));
        assert_eq!(t.take(10_000), Some(7));
        assert_eq!(t.deadline(), 11_000);
    }

    #[test]
    fn the_count_saturates() {
        let t = State::armed(0, 1);
        assert_eq!(t.expirations(u64::MAX), u64::MAX);
        let mut t = State::armed(0, 1);
        assert_eq!(t.take(u64::MAX), Some(u64::MAX));
        // The deadline is out of reach of the counter: it stays armed and never expires again.
        assert_eq!(t.deadline(), u64::MAX);
        assert_eq!(t.take(u64::MAX - 1), None);
    }

    #[test]
    fn a_set_clears_the_count() {
        let mut t = State::armed(1_000, 100);
        assert_eq!(t.expirations(1_450), 5);
        // A new set with no read: the readiness and the count are gone.
        let before = t.set(1_450, Some((relative(1_450, 1_000), 100)));
        assert_eq!(t.expirations(1_450), 0);
        assert!(!t.ready(1_450));
        assert_eq!(t.take(1_450), None);
        // The old setting comes back as `gettime` would have said: 50 to the next period.
        assert_eq!(
            before,
            Setting {
                value: 50,
                period: 100
            }
        );
        // A set that disarms clears it too.
        let mut t = State::armed(0, 10);
        assert_eq!(t.expirations(95), 10);
        t.set(95, None);
        assert_eq!(t.expirations(95), 0);
        assert!(!t.is_armed());
    }

    #[test]
    fn gettime_is_relative_and_zero_after_a_one_shot_expiry() {
        let t = State::armed(1_000, 0);
        assert_eq!(
            t.setting(400),
            Setting {
                value: 600,
                period: 0
            }
        );
        // Expired one-shot, read or not: zeros.
        assert_eq!(
            t.setting(1_000),
            Setting {
                value: 0,
                period: 0
            }
        );
        assert_eq!(
            State::DISARMED.setting(5),
            Setting {
                value: 0,
                period: 0
            }
        );
        // A periodic timer reports the time to the next deadline after `now`.
        let p = State::armed(1_000, 100);
        assert_eq!(
            p.setting(1_000),
            Setting {
                value: 100,
                period: 100
            }
        );
        assert_eq!(
            p.setting(1_250),
            Setting {
                value: 50,
                period: 100
            }
        );
        assert_eq!(
            p.setting(900),
            Setting {
                value: 100,
                period: 100
            }
        );
    }

    #[test]
    fn the_absolute_realtime_deadline_moves_to_the_counter_scale() {
        // The calendar read 5_000_000 when the counter read 1_000; a deadline 700 later on the
        // calendar is the counter's 1_700.
        assert_eq!(monotonic_of_realtime(5_000_700, 5_000_000, 1_000), 1_700);
        // Before the counter's epoch: instant 0.
        assert_eq!(monotonic_of_realtime(10, 5_000_000, 1_000), 0);
        assert_eq!(monotonic_of_realtime(i128::MAX, 0, 0), u64::MAX);
    }

    #[test]
    fn the_fields_of_a_timespec_are_checked() {
        assert_eq!(nanoseconds(1, 5), Some(1_000_000_005));
        assert_eq!(nanoseconds(0, 999_999_999), Some(999_999_999));
        assert_eq!(nanoseconds(0, 1_000_000_000), None);
        assert_eq!(nanoseconds(0, -1), None);
        assert_eq!(nanoseconds(-1, 0), None);
        assert_eq!(nanoseconds(i64::MAX, 0), Some(u64::MAX));
    }
}
