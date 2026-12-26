// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use crate::page::{self, Anchor, Place, RATE_LIMIT, RATE_SHIFT, SLEW_LIMIT, Writer};
use core::cell::{Cell, RefCell};
use core::sync::atomic::Ordering;

extern crate std;
use std::vec::Vec;

const WORDS: usize = 64;

fn anchor(value_ns: i128, mono: u64, rate: i64, slew_rate: i64, slew_span: u64) -> Anchor {
    Anchor {
        value_ns,
        monotonic_ns: mono,
        generation: 42,
        rate,
        slew_rate,
        slew_span,
    }
}

fn page_of(sequence: u64, a: Anchor) -> [u64; WORDS] {
    let mut words = [u64::MAX; WORDS];
    words[page::SEQUENCE / 8] = sequence;
    let base = (page::PLACES + (sequence % 2) as usize * page::PLACE_SIZE) / 8;
    words[base..base + page::PLACE_WORDS].copy_from_slice(&a.words(1, 7, -3));
    words
}

fn places_fit() {
    const { assert!(page::PLACES + 2 * page::PLACE_SIZE <= WORDS * 8) };
}

#[test]
fn both_places_give_the_whole_anchor_in_read_order() {
    places_fit();
    for sequence in [0, 1, u64::MAX - 1, u64::MAX] {
        for value in [i128::MIN, -1_000_000_001, 0, i128::MAX] {
            let a = anchor(value, 500, -RATE_LIMIT, RATE_LIMIT, 9);
            let words = page_of(sequence, a);
            let base = page::PLACES + (sequence % 2) as usize * page::PLACE_SIZE;
            let expected: Vec<usize> = [page::SEQUENCE]
                .into_iter()
                .chain(
                    [
                        page::LOW,
                        page::HIGH,
                        page::MONO,
                        page::GENERATION,
                        page::RATE,
                        page::SLEW_RATE,
                        page::SLEW_SPAN,
                    ]
                    .map(|field| base + field),
                )
                .collect();
            let mut count = 0;
            let actual = page::read_timed_once(
                |offset, ordering| {
                    assert_eq!(offset, expected[count]);
                    assert_eq!(ordering == Ordering::Acquire, count == 0);
                    count += 1;
                    words[offset / 8]
                },
                || (123, sequence),
            );
            assert_eq!(actual, Some((a, 123)));
            assert_eq!(page::read_anchor_once(|o, _| words[o / 8]), Some(a));
        }
    }
}

#[test]
fn a_moved_counter_defers_the_read_once() {
    let a = anchor(-123, 500, 0, 0, 0);
    for sequence in [0_u64, 1, u64::MAX] {
        for advance in [1, 2] {
            let words = page_of(sequence, a);
            let again = sequence.wrapping_add(advance);
            assert_eq!(
                page::read_timed_once(|o, _| words[o / 8], || (1, again)),
                None
            );
        }
    }
}

#[test]
fn realtime_addition_checks_overflow_and_monotonic_rollback() {
    let mut a = anchor(-1_000_000_001, 500, 0, 0, 0);
    assert_eq!(a.realtime_ns(501), Some(-1_000_000_000));
    assert_eq!(a.realtime_ns(499), Some(-1_000_000_001));
    a.value_ns = i128::MAX;
    assert_eq!(a.realtime_ns(500), Some(i128::MAX));
    assert_eq!(a.realtime_ns(501), None);
    a.value_ns = i128::MIN;
    a.monotonic_ns = 0;
    assert_eq!(
        a.realtime_ns(u64::MAX),
        Some(i128::MIN + i128::from(u64::MAX))
    );
}

#[test]
fn a_slew_adds_its_offset_over_its_span_and_ends_there() {
    // 500 ppm for 2 s is 1 ms, and the same after the end.
    let a = anchor(0, 1_000, 0, RATE_LIMIT, 2_000_000_000);
    let at = |dt: u64| a.realtime_ns(1_000 + dt).unwrap() - i128::from(dt);
    assert_eq!(at(0), 0);
    assert!((999_999..=1_000_000).contains(&at(2_000_000_000)));
    assert_eq!(at(3_600_000_000_000), at(2_000_000_000));
    // The steady rate goes on: 100 ppm of an hour is 360 ms.
    let ppm100 = RATE_LIMIT / 5;
    let b = anchor(0, 0, ppm100, 0, 0);
    let gained = b.realtime_ns(3_600_000_000_000).unwrap() - 3_600_000_000_000;
    assert!((359_999_999..=360_000_000).contains(&gained), "{gained}");
}

/// The one shift of the sum: two negative rates rounded apart would step the calendar back by 1 ns
/// where both floors fall on the same nanosecond.
#[test]
fn no_pair_of_rates_takes_the_calendar_back_by_a_nanosecond() {
    for (rate, slew) in [
        (-RATE_LIMIT, -RATE_LIMIT),
        (-RATE_LIMIT, RATE_LIMIT),
        (RATE_LIMIT, -RATE_LIMIT),
    ] {
        let a = anchor(0, 0, rate, slew, 3_000_000);
        let mut last = a.realtime_ns(0).unwrap();
        for t in 1..4_000_000 {
            let now = a.realtime_ns(t).unwrap();
            assert!(now >= last, "back at {t}: {last} then {now}");
            last = now;
        }
    }
    assert_eq!(RATE_LIMIT, ((500_u128 << RATE_SHIFT) / 1_000_000) as i64);
}

/// A small repeatable generator for the random chains.
struct Random(u64);
impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn rate(&mut self) -> i64 {
        match self.below(4) {
            0 => RATE_LIMIT,
            1 => -RATE_LIMIT,
            2 => 0,
            _ => self.below(2 * RATE_LIMIT as u64) as i64 - RATE_LIMIT,
        }
    }
    fn anchor(&mut self, mono: u64) -> Anchor {
        let span = match self.below(3) {
            0 => self.below(2_000_000),
            1 => self.below(10_000_000_000),
            _ => 0,
        };
        // A frequency or a one-time correction, or else the slew of a phase.
        let slew = match self.below(4) {
            0 => SLEW_LIMIT,
            1 => -SLEW_LIMIT,
            _ => self.rate(),
        };
        anchor(0, mono, self.rate(), slew, span)
    }
}

#[test]
fn when_is_the_least_instant_of_a_value() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    for _ in 0..20_000 {
        let mono = random.below(1 << 40);
        let mut a = random.anchor(mono);
        a.value_ns = i128::from(random.below(1 << 62));
        let scale = 1 << random.below(50);
        let value = a.value_ns + i128::from(random.below(scale) + 1);
        let at = a.when(value).unwrap();
        assert!(a.realtime_ns(at).unwrap() >= value, "{a:?} {value}");
        assert!(a.realtime_ns(at - 1).unwrap() < value, "{a:?} {value}");
    }
    let a = anchor(1_000, 500, 0, 0, 0);
    assert_eq!(a.when(999), Some(0));
    assert_eq!(a.when(1_000), Some(0));
    assert_eq!(a.when(1_001), Some(501));
    assert_eq!(a.when(i128::MAX), None);
    assert_eq!(a.when(i128::MIN), Some(0));
}

#[test]
fn join_keeps_the_new_function_over_the_old_one_on_the_whole_window() {
    let mut random = Random(0x2545_f491_4f6c_dd1d);
    for round in 0..3_000 {
        let start = 1_000_000 + random.below(1_000_000);
        let before = random.below(1_000_000);
        let mut old = random.anchor(start - before);
        old.value_ns = i128::from(random.below(1 << 60));
        // Half the rounds end a slew inside the window.
        if round % 2 == 0 {
            old.slew_span = start - old.monotonic_ns + random.below(page::PUBLISH_WINDOW);
        }
        let mut new = random.anchor(start);
        if round % 3 == 0 {
            new.slew_span = random.below(page::PUBLISH_WINDOW);
        }
        let until = start + page::PUBLISH_WINDOW;
        new.value_ns = page::join(old, new, start, until).unwrap();
        // The jump ahead stays within what the rates of the two anchors differ by, over the
        // window, and the rounding: 251 us at the largest slews, one up and one down.
        let jump = new.realtime_ns(start).unwrap() - old.realtime_ns(start).unwrap();
        let apart = i128::from(2 * (RATE_LIMIT + SLEW_LIMIT));
        let most = (apart * i128::from(page::PUBLISH_WINDOW)) >> RATE_SHIFT;
        assert!((0..=most + 4).contains(&jump), "jump {jump}");
        for _ in 0..200 {
            let t = start + random.below(page::PUBLISH_WINDOW + 1);
            assert!(new.realtime_ns(t).unwrap() >= old.realtime_ns(t).unwrap());
        }
    }
}

/// The machine of the model: one counter of 1 ns a tick, the words of the page, and the
/// preemptions a run injects. Every operation of the writer or of a reader is a point; at a point
/// the run may let time pass and let the other side run in full.
struct World {
    time: Cell<u64>,
    words: RefCell<[u64; WORDS]>,
    points: Cell<usize>,
    /// The point at which something happens, and the delay it takes.
    at: usize,
    delay: u64,
    /// The next publication of the run, made at the point `at` of a reader.
    next: Cell<Option<Anchor>>,
    reading: Cell<bool>,
    publishing: Cell<bool>,
    /// Whether the store of the counter notices that the writer was preempted.
    exclusive: bool,
    /// Every finished read: its first and last point and what it gave.
    reads: RefCell<Vec<(usize, usize, i128)>>,
}

impl World {
    fn new(old: Anchor, at: usize, delay: u64, exclusive: bool) -> Self {
        Self {
            time: Cell::new(10_000_000),
            words: RefCell::new(page_of(0, old)),
            points: Cell::new(0),
            at,
            delay,
            next: Cell::new(None),
            reading: Cell::new(false),
            publishing: Cell::new(false),
            exclusive,
            reads: RefCell::new(Vec::new()),
        }
    }

    fn step(&self) -> usize {
        self.points.set(self.points.get() + 1);
        self.time.set(self.time.get() + 1);
        self.points.get()
    }

    /// A point of a reader or of the writer: true when the run preempted it here.
    fn point(&self) -> bool {
        if self.step() != self.at {
            return false;
        }
        self.time.set(self.time.get() + self.delay);
        if self.publishing.get() {
            // The writer is preempted: a reader runs.
            self.read();
        } else if let Some(next) = self.next.take() {
            // A reader is preempted: the writer publishes, and another reader follows.
            self.publish(next);
            self.read();
        }
        true
    }

    fn load(&self, offset: usize) -> u64 {
        self.words.borrow()[offset / 8]
    }

    /// CLOCK_REALTIME as the C library reads it, again until a snapshot holds.
    fn read(&self) {
        if self.reading.replace(true) {
            self.read_body();
            return;
        }
        self.read_body();
        self.reading.set(false);
    }

    fn read_body(&self) {
        let first = self.step();
        let (a, counter) = loop {
            let found = page::read_timed_once(
                |offset, _| {
                    self.point();
                    self.load(offset)
                },
                || {
                    self.point();
                    let counter = self.time.get();
                    self.point();
                    (counter, self.load(page::SEQUENCE))
                },
            );
            if let Some(found) = found {
                break found;
            }
        };
        let value = a.realtime_ns(counter).unwrap();
        let last = self.step();
        self.reads.borrow_mut().push((first, last, value));
    }

    fn publish(&self, next: Anchor) -> bool {
        let old = page::read_anchor_once(|offset, _| self.load(offset)).unwrap();
        self.publishing.set(true);
        let done = page::publish(&mut &*self, Some(old), |from| {
            Some(Place {
                anchor: Anchor {
                    monotonic_ns: from,
                    ..next
                },
                flags: 0,
                max_error: 0,
                tai: 0,
            })
        });
        self.publishing.set(false);
        done.is_some()
    }

    /// No read that began after another ended gave less than it.
    fn check(&self, what: &dyn std::fmt::Debug) -> Result<(), std::string::String> {
        let reads = self.reads.borrow();
        for &(_, end, value) in reads.iter() {
            for &(begin, _, later) in reads.iter() {
                if begin > end && later < value {
                    return Err(std::format!(
                        "back {} ns in {what:?} at point {} delay {}: {reads:?}",
                        value - later,
                        self.at,
                        self.delay
                    ));
                }
            }
        }
        Ok(())
    }
}

impl Writer for &World {
    fn now_ns(&mut self) -> u64 {
        self.point();
        self.time.get()
    }
    fn sequence(&mut self) -> u64 {
        self.point();
        self.load(page::SEQUENCE)
    }
    fn store(&mut self, offset: usize, word: u64) {
        self.point();
        self.words.borrow_mut()[offset / 8] = word;
    }
    fn commit(&mut self, sequence: u64, limit: u64) -> bool {
        // Before the exclusive load, then between the reading of the counter and the store.
        self.point();
        if self.time.get() > limit {
            return false;
        }
        if self.point() && self.exclusive {
            return false;
        }
        self.words.borrow_mut()[page::SEQUENCE / 8] = sequence + 1;
        true
    }
}

/// Publications that lower the rate, raise it, turn a slew round and end one in the window.
fn cases() -> Vec<(Anchor, Anchor)> {
    let base = 1_000_000_000_000_i128;
    let start = 9_000_000;
    let fast = anchor(base, start, RATE_LIMIT, RATE_LIMIT, u64::MAX);
    let slow = anchor(base, start, -RATE_LIMIT, -RATE_LIMIT, u64::MAX);
    let ending = anchor(base, start, 0, RATE_LIMIT, 1_200_000);
    let flat = anchor(base, start, 0, 0, 0);
    // The rates of a phase offset: the largest slew up and down, and each ending in the window.
    let up = anchor(base, start, RATE_LIMIT, SLEW_LIMIT, u64::MAX);
    let down = anchor(base, start, -RATE_LIMIT, -SLEW_LIMIT, u64::MAX);
    let ending_up = anchor(base, start, 0, SLEW_LIMIT, 1_200_000);
    let ending_down = anchor(base, start, 0, -SLEW_LIMIT, 1_200_000);
    std::vec![
        (up, down),
        (down, up),
        (ending_up, down),
        (ending_down, up),
        (ending_up, flat),
        (fast, slow),
        (slow, fast),
        (ending, slow),
        (flat, slow),
        (fast, flat)
    ]
}

/// Every point of preemption of the writer and of a reader, with delays from nothing to far past
/// the window: what a run finds back is an error.
fn run_all(exclusive: bool) -> Result<usize, std::string::String> {
    let mut runs = 0;
    for (old, new) in cases() {
        for delay in [0, 10_000, 899_000, 990_000, 2_000_000, 100_000_000] {
            // The writer preempted: it starts alone, and a reader runs at point `at`; one reader
            // before the publication and one after it.
            for at in 1..60 {
                let world = World::new(old, at, delay, exclusive);
                world.read();
                world.publish(new);
                world.read();
                world.check(&(old, new))?;
                runs += 1;
            }
            // A reader preempted at point `at`, with the publication and a second reader inside.
            for at in 1..14 {
                let world = World::new(old, at, delay, exclusive);
                world.next.set(Some(new));
                world.read();
                world.read();
                world.check(&(old, new))?;
                runs += 1;
            }
        }
    }
    Ok(runs)
}

#[test]
fn no_reading_goes_back_wherever_the_writer_or_a_reader_is_preempted() {
    places_fit();
    assert!(run_all(true).unwrap() > 1_000);
}

/// The same runs with a plain store of the counter: the model sees the step back, so the test
/// above holds the exclusive store to it.
#[test]
fn a_store_that_ignores_preemption_is_caught_by_the_model() {
    let found = run_all(false);
    assert!(found.is_err(), "{found:?}");
}

#[test]
fn a_publication_that_never_gets_through_leaves_the_page_and_ends() {
    struct Late(u64, usize);
    impl Writer for Late {
        fn now_ns(&mut self) -> u64 {
            self.0 += 1;
            self.0
        }
        fn sequence(&mut self) -> u64 {
            4
        }
        fn store(&mut self, _: usize, _: u64) {}
        fn commit(&mut self, _: u64, _: u64) -> bool {
            self.1 += 1;
            false
        }
    }
    let mut writer = Late(0, 0);
    let made = page::publish(&mut writer, None, |from| {
        Some(Place {
            anchor: anchor(0, from, 0, 0, 0),
            flags: 0,
            max_error: 0,
            tai: 0,
        })
    });
    assert!(made.is_none());
    assert_eq!(writer.1, page::PUBLISH_ATTEMPTS);
}
