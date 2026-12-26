// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The calendar of the clock service, wide calendar arithmetic and the discipline of its rates.
//! CLOCK_REALTIME as a function of the monotonic time is `proto_clock::page::Anchor`, which every
//! reader of the page shares.
#![no_std]
pub mod discipline;
pub mod timex;
use discipline::Discipline;
use proto_clock::adjust::{Request, State, mask};
use proto_clock::page::{Anchor, Place, SYNCHRONIZED};
pub const SECOND: i128 = 1_000_000_000;
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Invalid,
    Overflow,
    Full,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Time {
    pub seconds: i64,
    pub nanos: i64,
}
impl Time {
    pub const ZERO: Self = Self {
        seconds: 0,
        nanos: 0,
    };
    pub fn value(self) -> Result<i128, Error> {
        if self.seconds < 0 || !(0..1_000_000_000).contains(&self.nanos) {
            return Err(Error::Invalid);
        }
        Ok(i128::from(self.seconds) * SECOND + i128::from(self.nanos))
    }
    pub fn from_value(value: i128) -> Result<Self, Error> {
        if value < 0 {
            return Err(Error::Invalid);
        }
        // A division of 64 bits for every time up to the year 2554.
        if let Ok(value) = u64::try_from(value) {
            return Ok(Self::from_mono(value));
        }
        Ok(Self {
            seconds: (value / SECOND).try_into().map_err(|_| Error::Overflow)?,
            nanos: (value % SECOND) as i64,
        })
    }
    pub fn from_mono(value: u64) -> Self {
        Self {
            seconds: (value / 1_000_000_000) as i64,
            nanos: (value % 1_000_000_000) as i64,
        }
    }
}
pub fn resolution(hz: u64) -> Result<u64, Error> {
    if hz == 0 {
        return Err(Error::Invalid);
    }
    Ok(1_000_000_000u64.div_ceil(hz))
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Snapshot {
    pub time: Time,
    pub resolution: u64,
    pub generation: u64,
}
/// An absolute deadline keeps signed seconds; negative values are in the past.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Deadline {
    pub clock: u32,
    seconds: i64,
    nanos: i64,
}
impl Deadline {
    pub fn new(clock: u32, seconds: i64, nanos: i64) -> Result<Self, Error> {
        if !matches!(clock, proto_clock::REALTIME | proto_clock::MONOTONIC)
            || !(0..1_000_000_000).contains(&nanos)
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            clock,
            seconds,
            nanos,
        })
    }
    pub fn value(self) -> i128 {
        i128::from(self.seconds) * SECOND + i128::from(self.nanos)
    }
}
/// A sleep keeps relative intervals independent of calendar settings.
#[derive(Clone, Copy, Debug)]
pub enum Sleep {
    Relative(i128),
    Absolute(Deadline),
}
impl Sleep {
    pub fn new(
        clock: u32,
        absolute: bool,
        seconds: i64,
        nanos: i64,
        start: u64,
    ) -> Result<Self, Error> {
        let deadline = Deadline::new(clock, seconds, nanos)?;
        if seconds < 0 {
            return Err(Error::Invalid);
        }
        Ok(if absolute {
            Self::Absolute(deadline)
        } else {
            Self::Relative(i128::from(start) + deadline.value())
        })
    }
    pub fn calendar(self) -> bool {
        matches!(self, Self::Absolute(d) if d.clock == proto_clock::REALTIME)
    }
    /// Only relative calls return a remainder; absolute calls leave it untouched.
    pub fn remaining(self, now: u64) -> Result<Option<Time>, Error> {
        match self {
            Self::Relative(end) => Time::from_value((end - i128::from(now)).max(0)).map(Some),
            Self::Absolute(_) => Ok(None),
        }
    }
}

/// The calendar the clock service owns: the anchor it publishes and the discipline of its rates.
/// A change is made on a copy and taken (`published`) once the page has it.
#[derive(Clone, Copy, Debug)]
pub struct Clock {
    anchor: Anchor,
    resolution: u64,
    discipline: Discipline,
}
impl Clock {
    pub fn new(mono: u64, hz: u64) -> Result<Self, Error> {
        Ok(Self {
            anchor: Anchor {
                monotonic_ns: mono,
                ..Anchor::default()
            },
            resolution: resolution(hz)?,
            discipline: Discipline::new(),
        })
    }
    /// A clock whose calendar reads `seconds` after the Unix epoch at `mono`,
    /// still unset (generation 0): the start of a system without a battery clock.
    pub fn starting_at(mono: u64, hz: u64, seconds: i64) -> Result<Self, Error> {
        let mut clock = Self::new(mono, hz)?;
        clock.anchor.value_ns = Time { seconds, nanos: 0 }.value()?;
        Ok(clock)
    }
    pub fn current(&self, now: u64) -> Result<i128, Error> {
        if now < self.anchor.monotonic_ns {
            return Err(Error::Invalid);
        }
        self.anchor.realtime_ns(now).ok_or(Error::Overflow)
    }
    pub fn anchor(&self) -> Anchor {
        self.anchor
    }
    /// What the page holds of this clock.
    pub fn place(&self) -> Place {
        let (max_error, status) = self.discipline.error(self.anchor.monotonic_ns);
        let unsynchronized = status & proto_clock::adjust::status::UNSYNC != 0;
        Place {
            anchor: self.anchor,
            flags: if unsynchronized { 0 } else { SYNCHRONIZED },
            max_error,
            tai: i64::from(self.discipline.tai),
        }
    }
    /// The anchor the page took: `place`'s, with the value the publication gave it.
    pub fn published(&mut self, anchor: Anchor) {
        self.anchor = anchor;
    }
    pub fn get(&self, id: u32, now: u64) -> Result<Snapshot, Error> {
        let time = match id {
            proto_clock::MONOTONIC => Time::from_mono(now),
            proto_clock::REALTIME => Time::from_value(self.current(now)?)?,
            _ => return Err(Error::Invalid),
        };
        Ok(Snapshot {
            time,
            resolution: self.resolution,
            generation: self.anchor.generation,
        })
    }
    /// The calendar stands at `value` from `now` on: a step, which ends the slew of the phase.
    fn step(&mut self, value: i128, now: u64) -> Result<(), Error> {
        if value < 0 {
            return Err(Error::Invalid);
        }
        self.anchor.generation = self
            .anchor
            .generation
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        self.anchor.value_ns = value;
        self.anchor.monotonic_ns = now;
        self.discipline.stepped(&mut self.anchor, now);
        Ok(())
    }
    pub fn set(&mut self, time: Time, now: u64) -> Result<(), Error> {
        let value = time.value()?;
        self.step(
            value / i128::from(self.resolution) * i128::from(self.resolution),
            now,
        )
    }
    /// ADJUST at `now`: the step of STEP first, then the rest of the discipline. The answer is
    /// what was left of a one-time correction before; on an error the clock is as before.
    pub fn adjust(&mut self, request: Request, now: u64) -> Result<i64, Error> {
        if request.mask & !mask::ALL != 0 {
            return Err(Error::Invalid);
        }
        // The bits of a status above 15 are not defined; 8 to 15 are read only and ignored.
        if request.mask & mask::STATUS != 0 && request.status & 0xffff_0000 != 0 {
            return Err(Error::Invalid);
        }
        let offsets = [mask::OFFSET, mask::SINGLESHOT, mask::STEP];
        if offsets
            .iter()
            .filter(|&&bit| request.mask & bit != 0)
            .count()
            > 1
        {
            return Err(Error::Invalid);
        }
        let mut next = *self;
        let value = next.current(now)?;
        if request.mask & mask::STEP != 0 {
            next.step(value + i128::from(request.offset), now)?;
        }
        // The discipline reads the anchor before the value moves to `now`.
        let old = next.discipline.apply(&mut next.anchor, request, now);
        if request.mask & mask::STEP == 0 {
            next.anchor.value_ns = value;
        }
        *self = next;
        Ok(old)
    }
    /// What the discipline says at `now`.
    pub fn state(&self, now: u64) -> State {
        self.discipline.state(self.anchor, now)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use proto_clock::{MONOTONIC, REALTIME};
    fn time(seconds: i64, nanos: i64) -> Time {
        Time { seconds, nanos }
    }
    #[test]
    fn a_value_splits_alike_on_both_sides_of_64_bits() {
        for value in [0, i128::from(u64::MAX), i128::from(u64::MAX) + 1] {
            let time = Time::from_value(value).unwrap();
            assert_eq!(
                i128::from(time.seconds) * SECOND + i128::from(time.nanos),
                value
            );
            assert!((0..1_000_000_000).contains(&time.nanos));
        }
        assert_eq!(Time::from_value(-1), Err(Error::Invalid));
    }

    #[test]
    fn a_clock_may_start_after_the_epoch_unset() {
        let c = Clock::starting_at(1_000, 62_500_000, 1_000_000).unwrap();
        assert_eq!(c.get(REALTIME, 1_123).unwrap().time, time(1_000_000, 123));
        assert_eq!(c.get(REALTIME, 1_123).unwrap().generation, 0);
    }
    #[test]
    fn calendar_moves_forward_and_backward_without_changing_monotonic() {
        let mut c = Clock::new(1_000, 62_500_000).unwrap();
        assert_eq!(c.get(REALTIME, 1_123).unwrap().time, time(0, 123));
        c.set(time(1_700_000_000, 17), 2_000).unwrap();
        assert_eq!(
            c.get(REALTIME, 2_032).unwrap().time,
            time(1_700_000_000, 48)
        );
        assert_eq!(c.get(MONOTONIC, 2_032).unwrap().time, time(0, 2_032));
        c.set(time(2, 1), 3_000).unwrap();
        assert_eq!(c.get(REALTIME, 3_000).unwrap().time, time(2, 0));
        assert_eq!(c.get(MONOTONIC, 3_000).unwrap().time, time(0, 3_000));
        assert_eq!(c.get(REALTIME, 3_000).unwrap().generation, 2);
    }
    #[test]
    fn rounding_applies_to_the_whole_calendar_value() {
        let mut c = Clock::new(0, 24_000_000).unwrap();
        assert_eq!(resolution(24_000_000), Ok(42));
        let input = time(1, 43);
        c.set(input, 100).unwrap();
        assert_eq!(
            c.get(REALTIME, 100).unwrap().time.value().unwrap(),
            input.value().unwrap() / 42 * 42
        );
        assert_eq!(resolution(62_500_000), Ok(16));
        assert_eq!(resolution(2_000_000_000), Ok(1));
        assert_eq!(resolution(0), Err(Error::Invalid));
    }
    #[test]
    fn calendar_uses_more_than_u64_nanoseconds_and_detects_time_t_overflow() {
        let mut c = Clock::new(0, 1_000_000_000).unwrap();
        c.set(time(20_000_000_000, 999_999_999), 4).unwrap();
        assert_eq!(c.get(REALTIME, 5).unwrap().time, time(20_000_000_001, 0));
        c.set(time(i64::MAX, 999_999_999), 10).unwrap();
        assert_eq!(c.get(REALTIME, 11), Err(Error::Overflow));
        assert_eq!(c.get(MONOTONIC, 11).unwrap().time, time(0, 11));
    }
    #[test]
    fn invalid_settings_and_generation_overflow_leave_the_anchor_unchanged() {
        let mut c = Clock::new(100, 1_000_000_000).unwrap();
        for invalid in [time(-1, 0), time(0, -1), time(0, 1_000_000_000)] {
            assert_eq!(c.set(invalid, 200), Err(Error::Invalid));
            assert_eq!(c.get(REALTIME, 201).unwrap().time, time(0, 101));
            assert_eq!(c.anchor.generation, 0);
        }
        assert_eq!(c.get(2, 201), Err(Error::Invalid));
        assert_eq!(c.get(REALTIME, 99), Err(Error::Invalid));
        c.anchor.generation = u64::MAX;
        assert_eq!(c.set(time(10, 0), 200), Err(Error::Overflow));
        assert_eq!(c.get(REALTIME, 201).unwrap().time, time(0, 101));
    }
    #[test]
    fn sleep_preserves_largest_duration_without_saturating_deadline() {
        let sleep = Sleep::new(REALTIME, false, i64::MAX, 999_999_999, u64::MAX).unwrap();
        assert!(matches!(sleep, Sleep::Relative(end) if end > i128::from(u64::MAX)));
        assert_eq!(
            sleep.remaining(u64::MAX),
            Ok(Some(time(i64::MAX, 999_999_999)))
        );
        assert!(matches!(
            Sleep::new(MONOTONIC, false, 0, 0, 123),
            Ok(Sleep::Relative(123))
        ));
    }
    #[test]
    fn sleep_rejects_negative_and_malformed_values_in_both_modes() {
        for absolute in [false, true] {
            for (clock, sec, ns) in [
                (2, 0, 0),
                (REALTIME, -1, 0),
                (MONOTONIC, 0, -1),
                (REALTIME, 0, 1_000_000_000),
            ] {
                assert!(matches!(
                    Sleep::new(clock, absolute, sec, ns, 100),
                    Err(Error::Invalid)
                ));
            }
        }
    }
    #[test]
    fn adjust_refuses_undefined_status_bits_and_changes_nothing() {
        let mut c = Clock::starting_at(0, 1_000_000_000, 100).unwrap();
        let ask = |mask, status| Request {
            mask,
            status,
            rate: 1_000,
            ..Request::default()
        };
        let state = |c: &Clock| (c.anchor.value_ns, c.anchor.monotonic_ns, c.anchor.rate);
        let before = c;
        for bit in [1 << 16, 1 << 31] {
            assert_eq!(
                c.adjust(ask(mask::STATUS | mask::RATE, bit), 5_000),
                Err(Error::Invalid)
            );
            assert_eq!(state(&c), state(&before));
            assert!(c.adjust(ask(mask::RATE, bit), 5_000).is_ok());
            c = before;
        }
    }
    #[test]
    fn adjust_keeps_the_reading_a_step_moves_it_and_a_set_keeps_the_rate() {
        let mut c = Clock::starting_at(0, 1_000_000_000, 100).unwrap();
        let ask = |mask, offset| Request {
            mask,
            status: proto_clock::adjust::status::PLL,
            offset,
            rate: 1_000,
            ..Request::default()
        };
        let before = c.current(5_000).unwrap();
        c.adjust(
            ask(mask::STATUS | mask::OFFSET | mask::RATE, 1_000_000),
            5_000,
        )
        .unwrap();
        assert_eq!(c.current(5_000), Ok(before));
        assert_eq!(c.anchor().generation, 0);
        assert_eq!(c.place().flags, SYNCHRONIZED);
        assert!(c.state(5_000).offset > 0);
        c.adjust(ask(mask::STEP, -2_000_000_000), 6_000).unwrap();
        assert_eq!(c.current(6_000), Ok(before + 1_000 - 2_000_000_000));
        assert_eq!((c.anchor().generation, c.state(6_000).offset), (1, 0));
        assert_eq!(c.place().flags, 0);
        c.set(time(200, 0), 7_000).unwrap();
        assert_eq!((c.anchor().generation, c.anchor().rate), (2, 1_000));
        let kept = c.anchor();
        for bad in [
            ask(mask::STEP | mask::OFFSET, 0),
            ask(mask::OFFSET | mask::SINGLESHOT, 0),
            ask(1 << 30, 0),
            ask(mask::STEP, i64::MIN),
        ] {
            assert_eq!(c.adjust(bad, 8_000), Err(Error::Invalid), "{bad:?}");
            assert_eq!(c.anchor(), kept);
        }
    }
}
