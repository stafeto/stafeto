// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use super::*;

extern crate std;
use std::vec::Vec;

const PPM: i64 = RATE_LIMIT / 500;
const MS: i64 = 1_000_000;

fn request(mask: u32, offset: i64, constant: u32) -> Request {
    Request {
        mask,
        status: status::PLL,
        offset,
        constant,
        ..Request::default()
    }
}

/// What BusyBox ntpd sends.
fn ntpd(offset: i64, constant: u32) -> Request {
    request(
        mask::OFFSET | mask::STATUS | mask::CONSTANT,
        offset,
        constant,
    )
}

/// The calendar rebased at `now`, as a publication does it.
fn adjust(d: &mut Discipline, anchor: &mut Anchor, r: Request, now: u64) -> i64 {
    anchor.value_ns = anchor.realtime_ns(now).unwrap();
    d.apply(anchor, r, now)
}

#[test]
fn a_one_time_correction_runs_at_500_ppm_and_returns_the_rest_before_it() {
    let (mut d, mut a) = (Discipline::new(), Anchor::default());
    assert_eq!(
        adjust(&mut d, &mut a, request(mask::SINGLESHOT, 3 * MS, 0), 0),
        0
    );
    assert_eq!((a.slew_rate, a.slew_span), (RATE_LIMIT, 6_000 * MS as u64));
    let half = adjust(
        &mut d,
        &mut a,
        request(mask::SINGLESHOT, -MS, 0),
        3_000 * MS as u64,
    );
    assert!((1_499_998..=1_500_002).contains(&half), "{half}");
    assert_eq!(a.slew_rate, -RATE_LIMIT);
    let end = d.state(a, 10 * SECOND);
    assert!(end.singleshot.abs() <= 2 && end.offset == 0, "{end:?}");
}

#[test]
fn a_phase_offset_is_bounded_and_ends() {
    let (mut d, mut a) = (Discipline::new(), Anchor::default());
    // 2 s is cut to 500 ms, and with the constant 0 (tc 4) spread over 64 s: 7 812.5 ppm,
    // past the 500 ppm of the frequency.
    adjust(&mut d, &mut a, ntpd(2_000 * MS, 0), SECOND);
    assert_eq!(a.slew_rate, (1 << RATE_SHIFT) / 128);
    let span = a.slew_span;
    assert!(
        (63_999 * MS as u64..=64_001 * MS as u64).contains(&span),
        "{span}"
    );
    let done = a.realtime_ns(SECOND + span).unwrap() - i128::from(SECOND + span);
    let after = a.realtime_ns(SECOND + 2 * span).unwrap() - i128::from(SECOND + 2 * span);
    // The frequency of one sample of a second is small beside the slew.
    assert!(
        (i128::from(499 * MS)..=i128::from(501 * MS)).contains(&done),
        "{done}"
    );
    assert!(after - done < i128::from(MS), "{after} {done}");
    // The shortest time of the loop, 4 s (a client in nanoseconds with the constant 0): the
    // largest offset goes at the largest rate of a phase.
    let mut shortest = ntpd(-500 * MS, 0);
    shortest.mask |= mask::NANO;
    adjust(&mut d, &mut a, shortest, 2 * SECOND);
    assert_eq!(a.slew_rate, -SLEW_LIMIT);
}

#[test]
fn a_slew_without_the_loop_switched_on_is_ignored_and_a_step_ends_one() {
    let (mut d, mut a) = (Discipline::new(), Anchor::default());
    adjust(&mut d, &mut a, request(mask::OFFSET, MS, 0), 0);
    assert_eq!((a.slew_rate, d.state(a, 0).offset), (0, 0));
    adjust(&mut d, &mut a, ntpd(MS, 2), 0);
    assert_ne!(a.slew_rate, 0);
    a.rate = PPM;
    d.stepped(&mut a, 1);
    assert_eq!((a.slew_rate, a.slew_span, a.rate), (0, 0, PPM));
    assert_eq!(d.state(a, 1).state, TIME_ERROR);
}

#[test]
fn the_bound_of_the_error_grows_and_takes_the_synchronization_away() {
    let (mut d, mut a) = (Discipline::new(), Anchor::default());
    let r = Request {
        mask: mask::STATUS | mask::MAX_ERROR,
        status: status::PLL,
        max_error: SECOND,
        ..Request::default()
    };
    adjust(&mut d, &mut a, r, 0);
    assert_eq!(d.state(a, 0).state, TIME_OK);
    let hour = 3600 * SECOND;
    assert_eq!(d.state(a, hour).max_error, SECOND + 1_800_000_000);
    assert_eq!(d.state(a, hour).state, TIME_OK);
    assert_eq!(d.state(a, 40_000 * SECOND).state, TIME_ERROR);
    assert_ne!(d.state(a, 40_000 * SECOND).status & status::UNSYNC, 0);
}

struct Loop {
    /// The offsets as each poll measured them.
    measured: Vec<i64>,
    /// The frequency correction at the end.
    rate: i64,
}

struct Noise(u64);
impl Noise {
    /// Within +-`bound`.
    fn next(&mut self, bound: i64) -> i64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        if bound == 0 {
            0
        } else {
            (self.0 % (2 * bound as u64 + 1)) as i64 - bound
        }
    }
}

/// The closed loop as BusyBox ntpd drives it: the guest's oscillator is `drift` ppm off, each
/// poll measures the offset with noise and sends it with the constant ntpd derives from the poll
/// exponent (`hack` takes one off, as ntpd does for a large offset against the jitter).
fn simulate(drift: i64, exponents: &[u32], noise: i64, hack: u32) -> Loop {
    let (mut d, mut anchor) = (Discipline::new(), Anchor::default());
    let mut rng = Noise(0x1234_5678_9abc_def1);
    // The monotonic clock of the guest runs by its oscillator: `mono` is its reading and the
    // server's time runs `1 - drift` of it.
    let mut mono = SECOND;
    let server = |mono: u64| i128::from(mono) - i128::from(mono) * i128::from(drift) / 1_000_000;
    anchor.value_ns = server(mono);
    anchor.monotonic_ns = mono;
    adjust(&mut d, &mut anchor, ntpd(0, 0), mono);
    let mut measured = Vec::new();
    for &exponent in exponents {
        mono += SECOND << exponent;
        let offset = (server(mono) - anchor.realtime_ns(mono).unwrap()) as i64 + rng.next(noise);
        measured.push(offset);
        // ntpd steps past 1 s and clamps the slew to 500 ms.
        assert!(offset.abs() < 1_000 * MS, "the loop ran away: {measured:?}");
        let constant = exponent.saturating_sub(4).saturating_sub(hack);
        adjust(
            &mut d,
            &mut anchor,
            ntpd(offset.clamp(-500 * MS, 500 * MS), constant),
            mono,
        );
    }
    Loop {
        measured,
        rate: anchor.rate,
    }
}

/// The ppm left of the frequency error, in thousandths.
fn residue(found: &Loop, drift: i64) -> i64 {
    ((found.rate + drift * PPM) * 1000) / PPM
}

/// The greatest offset of the last `n` polls.
fn tail(found: &Loop, n: usize) -> i64 {
    found
        .measured
        .iter()
        .rev()
        .take(n)
        .map(|o| o.abs())
        .max()
        .unwrap()
}

/// How often the offset changed its sign with an amplitude past `floor`.
fn swings(found: &Loop, floor: i64) -> usize {
    let mut last = 0;
    let mut count = 0;
    for &o in &found.measured {
        if o.abs() > floor {
            if last != 0 && o.signum() != last {
                count += 1;
            }
            last = o.signum();
        }
    }
    count
}

#[test]
fn the_closed_loop_learns_the_drift_at_every_poll_interval_without_swinging() {
    for exponent in 5..=12 {
        for drift in [-100, -20, 20, 100] {
            for hack in [0, 1] {
                // A poll exponent of 5 counts the constant 1; the first poll has none to take.
                let polls = std::vec![exponent; 600];
                let found = simulate(drift, &polls, 0, hack);
                let what = (exponent, drift, hack);
                let left = residue(&found, drift);
                std::println!(
                    "poll 2^{exponent} drift {drift:4} ppm hack {hack}: greatest {:9} us, last {:6} us, frequency left {left} ppm/1000, swings {}",
                    found.measured.iter().map(|o| o.abs()).max().unwrap() / 1000,
                    tail(&found, 20) / 1000,
                    swings(&found, MS),
                );
                assert!(
                    left.abs() < 500,
                    "{what:?}: frequency off by {left} ppm/1000"
                );
                assert!(tail(&found, 20) < MS, "{what:?}: {:?}", tail(&found, 20));
                assert!(swings(&found, MS) <= 1, "{what:?}: {}", swings(&found, MS));
            }
        }
    }
}

#[test]
fn the_closed_loop_stays_bounded_with_noise_and_a_growing_poll() {
    // As ntpd goes: a few polls of each interval from 32 s up to 4096 s.
    let polls: Vec<u32> = (5..=12)
        .flat_map(|e| std::iter::repeat_n(e, 40))
        .chain(std::iter::repeat_n(12, 200))
        .collect();
    for drift in [-100, -20, 0, 20, 100] {
        for noise in [MS / 10, MS, 5 * MS] {
            let found = simulate(drift, &polls, noise, 0);
            std::println!(
                "growing poll drift {drift:4} noise {:4} us: greatest {:8} us, last {:6} us, frequency left {} ppm/1000",
                noise / 1000,
                found.measured.iter().map(|o| o.abs()).max().unwrap() / 1000,
                tail(&found, 50) / 1000,
                residue(&found, drift),
            );
            assert!(
                tail(&found, 50) < 8 * noise + 2 * MS,
                "{drift} {noise}: {}",
                tail(&found, 50)
            );
        }
    }
}

/// What goes wrong on the way to the server: a sample whose answer is late (its number, the round
/// trip, all of it on one side), a shift of the offset from a second on (a jump of the guest's
/// clock, or with `server` a change to a server that stands elsewhere), and round trips at the
/// edge of the gate with the whole error one way and then the other.
#[derive(Clone, Copy, Default)]
struct Faults {
    late: Option<(u32, i64)>,
    shift: Option<(u64, i64)>,
    server: bool,
    edge: bool,
}

/// The measurement of the frequency that stafeto's ntpd adds (`NTPD_MEASURE` in
/// tools/build-busybox.py), rule for rule, in ns of the calendar.
#[derive(Default)]
struct Measure {
    seen: bool,
    done: bool,
    server: u32,
    span: u64,
    gained: i128,
    intervals: u32,
    last: Option<u64>,
    first_delay: i64,
    last_delay: i64,
}

impl Measure {
    /// The frequency to set, when the sample at `mono` ends a measurement. `rest` is what is left
    /// of the offset ordered last, `rate` the frequency since the last sample.
    fn sample(
        &mut self,
        mono: u64,
        offset: i64,
        delay: i64,
        server: u32,
        rest: i64,
        rate: i64,
    ) -> Option<i64> {
        const WINDOW: u64 = 300 * SECOND;
        const NEAR: i64 = 4 * MS;
        if !self.seen {
            (self.seen, self.done) = (true, rate != 0);
        }
        if self.done {
            return None;
        }
        let whole = offset != 0 && offset.abs() < 500 * MS;
        if server != self.server || !whole {
            self.last = None;
        }
        self.server = server;
        if let Some(last) = self.last {
            let dt = mono - last;
            let moved =
                i128::from(offset - rest) + ((i128::from(rate) * i128::from(dt)) >> RATE_SHIFT);
            let outlier = self.span > 0 && {
                let span = i128::from(self.span);
                let off = moved - self.gained * i128::from(dt) / span;
                let bound = i128::from((self.last_delay + delay) / 2)
                    + i128::from(dt)
                        * (i128::from((self.first_delay + self.last_delay) / 2) * 100_000 + span)
                        / (span * 100_000);
                off.abs() > bound
            };
            if outlier {
                self.last = None;
            } else {
                self.span += dt;
                self.gained += moved;
                self.intervals += 1;
            }
        }
        if self.last.is_some() {
            self.last = Some(mono);
        } else {
            (self.span, self.gained, self.intervals) = (0, 0, 0);
            if whole && delay < NEAR {
                (self.first_delay, self.last) = (delay, Some(mono));
            }
        }
        self.last_delay = delay;
        // Both ends together bound the error to 3 ppm of the span.
        if self.span >= WINDOW
            && self.intervals >= 3
            && i128::from((self.first_delay + delay) / 2) <= i128::from(self.span) * 3 / 1_000_000
        {
            let rate = ((self.gained << RATE_SHIFT) / i128::from(self.span)) as i64;
            if rate.abs() > 500 * PPM {
                self.last = None;
                (self.span, self.gained, self.intervals) = (0, 0, 0);
                return None;
            }
            self.done = true;
            return Some(rate);
        }
        None
    }
}

/// What `ntpd_loop` saw: greatest offsets in ns past 15 min, past 6 h and past 24 h, the
/// frequency left in thousandths of a ppm, the count of steps and whether a reading of the
/// calendar was below the one before.
struct Days {
    /// The error of the frequency the measurement set, in thousandths of a ppm.
    set: Option<i64>,
    steps: usize,
    went_back: bool,
    past_15m: i64,
    past_6h: i64,
    past_24h: i64,
    left: i64,
}

/// The loop under the rules of BusyBox ntpd with one server, a guest `behind` ns behind at
/// the start, run to `end` seconds: a step past 1 s; three polls a second apart and then the
/// poll interval, from 32 s to 4096 s by the offset against the jitter; the first 11 and more
/// samples leave the frequency alone (STA_FREQHOLD, one more for each 32 ms of the first
/// offset); the constant is the poll exponent less four, and one less for an offset of twice
/// the jitter; the offset sent is within 500 ms.
fn ntpd_loop(behind: i64, drift: i64, noise: i64, end: u64) -> Days {
    ntpd_path(behind, drift, noise, end, Faults::default())
}

fn ntpd_path(behind: i64, drift: i64, noise: i64, end: u64, faults: Faults) -> Days {
    let (mut d, mut anchor) = (Discipline::new(), Anchor::default());
    let mut rng = Noise(0x1234_5678_9abc_def1);
    let hour = 3600 * SECOND;
    let server = |mono: u64| {
        i128::from(mono) - i128::from(mono) * i128::from(drift) / 1_000_000 + i128::from(behind)
    };
    let mut mono = SECOND;
    anchor.value_ns = i128::from(mono);
    anchor.monotonic_ns = mono;
    let (mut poll, mut count) = (5u32, 0i32);
    let (mut jitter, mut last) = (0.002f64, 0.0f64);
    let mut hold: Option<u32> = None;
    let mut days = Days {
        set: None,
        steps: 0,
        went_back: false,
        past_15m: 0,
        past_6h: 0,
        past_24h: 0,
        left: 0,
    };
    let (mut sent, mut read) = (0, i128::MIN);
    let mut measure = Measure::default();
    while mono < end * SECOND {
        // The round trip is at least twice the error it brought.
        let error = rng.next(noise);
        let mut delay = (2 * error.abs()).max(MS / 5);
        let mut offset = (server(mono) - anchor.realtime_ns(mono).unwrap()) as i64 + error;
        let shifted = faults.shift.is_some_and(|(at, _)| mono >= at * SECOND);
        if let (Some((_, by)), true) = (faults.shift, shifted) {
            offset += by;
        }
        if let Some((_, trip)) = faults.late.filter(|(n, _)| *n == sent) {
            (delay, offset) = (trip, offset + trip / 2);
        }
        if faults.edge {
            delay = NEAR_EDGE;
            offset += if mono < 150 * SECOND {
                -delay / 2
            } else {
                delay / 2
            };
        }
        let seconds = offset as f64 / 1e9;
        let step = seconds.abs() > 1.0;
        let mut ratio = 0;
        if step {
            days.steps += 1;
            anchor.value_ns = anchor.realtime_ns(mono).unwrap() + i128::from(offset);
            anchor.monotonic_ns = mono;
            d.stepped(&mut anchor, mono);
            (poll, count, offset, last) = (poll.clamp(5, 9), 0, 0, 0.0);
        } else {
            if mono > 900 * SECOND {
                days.past_15m = days.past_15m.max(offset.abs());
            }
            if mono > 6 * hour {
                days.past_6h = days.past_6h.max(offset.abs());
            }
            if mono > 24 * hour {
                days.past_24h = days.past_24h.max(offset.abs());
            }
            ratio = (seconds.abs() / jitter) as u32;
            let square = jitter * jitter;
            jitter = (square + ((seconds - last) * (seconds - last) - square) / 4.0)
                .sqrt()
                .max(0.002);
            last = seconds;
        }
        let micros = offset.clamp(-500 * MS, 500 * MS) / 1000;
        let left = hold.get_or_insert(11 + (micros >> 15).unsigned_abs() as u32);
        let held = *left > 0;
        *left = left.saturating_sub(1);
        let constant = (poll - 4).saturating_sub(u32::from(ratio >= 2));
        let mut request = ntpd(micros * 1000, constant);
        if held {
            request.status |= status::FREQHOLD;
        }
        let from = u32::from(faults.server && shifted);
        let rest = d.state(anchor, mono).offset;
        let seen = if step { 0 } else { offset };
        if let Some(rate) = measure.sample(mono, seen, delay, from, rest, anchor.rate) {
            request.mask |= mask::RATE;
            request.rate = rate;
            request.status |= status::FREQHOLD;
            days.set = Some(((rate + drift * PPM) * 1000) / PPM);
        }
        adjust(&mut d, &mut anchor, request, mono);
        if !step {
            count += if ratio <= 4 { 5 } else { -2 * poll as i32 };
            if count > 40 {
                (poll, count) = ((poll + 1).min(12), 0);
            } else if count < -40 || (ratio > 4 && poll > 9) {
                (poll, count) = ((poll - 1).max(5), 0);
            }
        }
        sent += 1;
        let interval = if sent < 3 { SECOND } else { SECOND << poll };
        // The calendar between this poll and the next; a step alone moves it back.
        if step {
            read = i128::MIN;
        }
        for part in 0..=64 {
            let value = anchor.realtime_ns(mono + interval / 64 * part).unwrap();
            days.went_back |= value < read;
            read = value;
        }
        mono += interval;
    }
    days.left = ((anchor.rate + drift * PPM) * 1000) / PPM;
    days
}

#[test]
fn the_loop_of_ntpd_settles_at_every_drift_up_to_500_ppm() {
    for drift in [-500, -250, -100, 0, 100, 250, 500] {
        for noise in [MS / 10, MS, 5 * MS] {
            let found = ntpd_loop(3600 * SECOND as i64, drift, noise, 48 * 3600);
            let what = (drift, noise, found.past_6h, found.past_24h, found.left);
            std::println!("ntpd loop {what:?}");
            assert_eq!(found.steps, 1, "{what:?}");
            assert!(found.past_6h < 80 * MS, "{what:?}");
            assert!(found.past_24h < 10 * MS + 3 * noise, "{what:?}");
            assert!(found.left.abs() < 1000, "{what:?}");
        }
    }
}

/// The round trip of `Faults::edge`, under the gate by a little.
const NEAR_EDGE: i64 = 3_900_000;

/// A sample that misleads must not end in the frequency: whatever is set stays within 5 ppm of
/// the drift.
#[test]
fn a_measurement_is_not_misled_by_a_late_answer_a_jump_or_another_server() {
    let none = Faults::default();
    let cases = [
        (
            "a step and a late answer",
            2000 * MS,
            Faults {
                late: Some((1, 100 * MS)),
                ..none
            },
        ),
        (
            "a jump of 0.1 s",
            0,
            Faults {
                shift: Some((200, 100 * MS)),
                ..none
            },
        ),
        (
            "a jump of 0.9 s",
            0,
            Faults {
                shift: Some((200, 900 * MS)),
                ..none
            },
        ),
        (
            "a server 10 ms away",
            0,
            Faults {
                shift: Some((200, 10 * MS)),
                server: true,
                ..none
            },
        ),
        ("round trips at the gate", 0, Faults { edge: true, ..none }),
    ];
    for (name, behind, faults) in cases {
        for drift in [-50, 1, 50] {
            let found = ntpd_path(behind, drift, 0, 6 * 3600, faults);
            let set = found
                .set
                .unwrap_or_else(|| panic!("{name} {drift}: nothing set"));
            assert!(set.abs() <= 5000, "{name} {drift}: {set}");
            assert!(
                found.left.abs() <= 5000,
                "{name} {drift}: left {}",
                found.left
            );
        }
    }
}

/// #1444: a clock half a second off at the start (770 ms is the offset of the boot measured on
/// EC2) is slewed there without overshoot of the frequency, and a constant drift of 50 ppm or
/// less is measured over the first five minutes: within 10 ms from 15 minutes on. The loop
/// alone holds the frequency for its first updates and is 23 ms off at 50 ppm.
#[test]
fn an_offset_of_half_a_second_is_gone_within_fifteen_minutes() {
    for behind in [-770 * MS, -500 * MS, 0, 360 * MS, 500 * MS, 770 * MS] {
        for drift in [-50, -20, -5, 0, 5, 20, 50] {
            for noise in [0, MS / 10, MS] {
                let found = ntpd_loop(behind, drift, noise, 48 * 3600);
                let what = (behind / MS, drift, noise, found.past_15m, found.past_24h);
                std::println!("ntpd loop {what:?}");
                assert_eq!(found.steps, 0, "{what:?}");
                assert!(!found.went_back, "{what:?}");
                assert!(found.past_15m <= 10 * MS, "{what:?}");
                assert!(found.past_24h <= 10 * MS, "{what:?}");
            }
        }
    }
}
