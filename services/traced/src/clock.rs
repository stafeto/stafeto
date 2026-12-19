// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The map from counter ticks to Unix nanoseconds. The caller reads the realtime clock between
//! two counter reads and gives all three. The midpoint of the two reads is the anchor. A reading
//! before 2020 means the clock was never set: nothing maps. A reading that disagrees with the
//! old map by more than `STEP_NS` is a step of the wall clock: a fresh map starts and the ticks
//! before it map to nothing, so a span that crosses the step is withheld.

/// 2020-01-01 in Unix nanoseconds.
pub const MIN_SYNCED_NS: u64 = 1_577_836_800_000_000_000;
pub const STEP_NS: u64 = 100_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anchored {
    Mapped,
    /// A step of the wall clock: the map is new, earlier ticks map to nothing.
    Stepped,
    /// The wall clock is not set: nothing maps.
    Unsynced,
}

pub struct Clock {
    hz: u64,
    ticks: u64,
    unix_ns: u64,
    valid_from: u64,
    mapped: bool,
    pub steps: u64,
}

impl Clock {
    pub fn new(hz: u64) -> Clock {
        Clock {
            hz: hz.max(1),
            ticks: 0,
            unix_ns: 0,
            valid_from: 0,
            mapped: false,
            steps: 0,
        }
    }

    pub fn hz(&self) -> u64 {
        self.hz
    }

    fn ns(&self, ticks: u64) -> u64 {
        (u128::from(ticks) * 1_000_000_000 / u128::from(self.hz)) as u64
    }

    /// `before` and `after` are counter reads around the realtime read `unix_ns`.
    pub fn anchor(&mut self, before: u64, unix_ns: u64, after: u64) -> Anchored {
        if unix_ns < MIN_SYNCED_NS || after < before {
            self.mapped = false;
            return Anchored::Unsynced;
        }
        let mid = before + (after - before) / 2;
        let result = if self.mapped {
            let predicted = self
                .unix_ns
                .saturating_add(self.ns(mid.saturating_sub(self.ticks)));
            if predicted.abs_diff(unix_ns) > STEP_NS {
                self.steps += 1;
                self.valid_from = mid;
                Anchored::Stepped
            } else {
                Anchored::Mapped
            }
        } else {
            self.valid_from = 0;
            Anchored::Mapped
        };
        self.ticks = mid;
        self.unix_ns = unix_ns;
        self.mapped = true;
        result
    }

    /// The Unix time of `ticks`, none before the map began or while the clock is not set.
    pub fn unix(&self, ticks: u64) -> Option<u64> {
        if !self.mapped || ticks < self.valid_from {
            return None;
        }
        Some(if ticks >= self.ticks {
            self.unix_ns.saturating_add(self.ns(ticks - self.ticks))
        } else {
            self.unix_ns.saturating_sub(self.ns(self.ticks - ticks))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000_000_000_000;

    #[test]
    fn midpoint_and_both_directions() {
        let mut c = Clock::new(24_000_000);
        assert_eq!(c.anchor(1000, T0, 1200), Anchored::Mapped);
        assert_eq!(c.unix(1100), Some(T0));
        assert_eq!(c.unix(1100 + 24_000), Some(T0 + 1_000_000));
        assert_eq!(c.unix(1100 - 24), Some(T0 - 1_000));
    }

    #[test]
    fn an_unset_clock_maps_nothing() {
        let mut c = Clock::new(24_000_000);
        assert_eq!(c.anchor(0, 5_000_000, 10), Anchored::Unsynced);
        assert_eq!(c.unix(5), None);
        assert_eq!(c.anchor(10, T0, 10), Anchored::Mapped);
        assert!(c.unix(10).is_some());
    }

    #[test]
    fn a_step_withholds_what_crosses_it() {
        let mut c = Clock::new(1_000_000_000);
        c.anchor(100, T0, 100);
        // One second later by the counter, the wall clock moved two seconds.
        assert_eq!(
            c.anchor(1_000_000_100, T0 + 2_000_000_000, 1_000_000_100),
            Anchored::Stepped
        );
        assert_eq!(c.steps, 1);
        assert_eq!(c.unix(500_000_000), None);
        assert_eq!(c.unix(1_000_000_100), Some(T0 + 2_000_000_000));
        // Drift below the threshold only moves the anchor.
        assert_eq!(
            c.anchor(2_000_000_100, T0 + 3_010_000_000, 2_000_000_100),
            Anchored::Mapped
        );
        assert_eq!(c.steps, 1);
    }
}
