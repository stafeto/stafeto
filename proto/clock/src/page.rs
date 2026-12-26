// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The page of CLOCK_REALTIME, layout 2: what the clock service publishes, every reader maps, and
//! the one arithmetic of both (the service, the C library, the file services, the process service).
//!
//! The page holds a counter `s` at `SEQUENCE`, the layout number at `LAYOUT` and two places. The
//! service is the only writer: it writes place `(s + 1) mod 2` word by word and then moves the
//! counter to `s + 1` with a store that fails when the writer was preempted or came too late
//! (`publish`). A reader takes `s`, the place `s mod 2`, an Acquire fence, the counter of the
//! machine, and `s` again, ordered after the counter; a moved `s` starts it over
//! (`read_timed_once`). CLOCK_REALTIME is then `Anchor::realtime_ns` at that counter value.
//!
//! No reading goes back across publications (a step, `SET`, may): a counter value read with place
//! `k` was taken before the counter `s` left `k`, the publication of `k + 1` happened before
//! its limit `J`, and `join` puts the new function at or above the old one on all of `[t0, J]`.

use core::sync::atomic::{Ordering, fence};

/// The counter s, a u64 word.
pub const SEQUENCE: usize = 0;
/// The layout of the page, a u64 word; a reader checks it when it maps.
pub const LAYOUT: usize = 8;
pub const LAYOUT_VERSION: u64 = 2;
/// The first place; the second is `PLACE_SIZE` bytes after it.
pub const PLACES: usize = 64;
pub const PLACE_SIZE: usize = 128;
/// The words of a place.
pub const LOW: usize = 0;
pub const HIGH: usize = 8;
pub const MONO: usize = 16;
pub const GENERATION: usize = 24;
pub const RATE: usize = 32;
pub const SLEW_RATE: usize = 40;
pub const SLEW_SPAN: usize = 48;
pub const FLAGS: usize = 56;
pub const MAX_ERROR: usize = 64;
pub const TAI_OFFSET: usize = 72;
/// The words of a place the service writes.
pub const PLACE_WORDS: usize = 10;
/// The size of the object.
pub const SIZE: usize = 4096;

/// Bit 0 of `FLAGS`: a server of time disciplines the clock.
pub const SYNCHRONIZED: u64 = 1;
/// `MAX_ERROR` of an unknown bound.
pub const UNKNOWN_ERROR: u64 = u64::MAX;

/// The fraction bits of `RATE` and `SLEW_RATE`: a rate of `r` adds `r / 2^48` ns a ns.
pub const RATE_SHIFT: u32 = 48;
/// The most `RATE` and the slew of a one-time correction have: 500 parts in a million.
pub const RATE_LIMIT: i64 = (500 * (1_i64 << RATE_SHIFT)) / 1_000_000;
/// The most `SLEW_RATE` of a phase offset of the loop has: one part in eight, the largest
/// offset (500 ms) spread over the shortest time of the loop (4 s).
pub const SLEW_LIMIT: i64 = (1_i64 << RATE_SHIFT) / 8;

/// The time of a publication's promise: the new place is visible before `now + PUBLISH_WINDOW`.
pub const PUBLISH_WINDOW: u64 = 1_000_000;
/// How long before the end of the window the writer's counter must stand at the store.
pub const PUBLISH_MARGIN: u64 = 100_000;
/// The attempts of one publication.
pub const PUBLISH_ATTEMPTS: usize = 8;

/// One place of the page as the readers take it: CLOCK_REALTIME as a function of the monotonic
/// nanoseconds `t`, `value + dt + ((dt * rate + min(dt, slew_span) * slew_rate) >> 48)` with
/// `dt = t - mono`, zero before `mono`. The sum is shifted once, so the function never goes back
/// while `rate + slew_rate` stays above -1.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Anchor {
    pub value_ns: i128,
    pub monotonic_ns: u64,
    /// Grows with each step of the calendar (`SET`), with no other change.
    pub generation: u64,
    /// The steady correction of frequency.
    pub rate: i64,
    /// The rate of the slew of the phase, and for how long after `monotonic_ns` it acts.
    pub slew_rate: i64,
    pub slew_span: u64,
}

impl Anchor {
    /// The nanoseconds the calendar adds to `value_ns` after `dt` monotonic ones.
    fn advance(self, dt: u64) -> i128 {
        let correction = i128::from(dt) * i128::from(self.rate)
            + i128::from(dt.min(self.slew_span)) * i128::from(self.slew_rate);
        i128::from(dt) + (correction >> RATE_SHIFT)
    }

    /// CLOCK_REALTIME at the monotonic instant `now`; `None` past the range of i128.
    pub fn realtime_ns(self, now: u64) -> Option<i128> {
        self.value_ns
            .checked_add(self.advance(now.saturating_sub(self.monotonic_ns)))
    }

    /// The least monotonic instant at which the calendar reads `value` or more: 0 for a value the
    /// anchor already has, `None` for one past the end of the counter. The inverse of
    /// `realtime_ns`, exact.
    pub fn when(self, value: i128) -> Option<u64> {
        if value <= self.value_ns {
            return Some(0);
        }
        let ahead = value.checked_sub(self.value_ns)?;
        // The rates together stay within 1/8 + 1/2000: dt lies within `ahead / 4` of `ahead`.
        let slack = ahead / 4 + 2;
        let top = i128::from(u64::MAX - self.monotonic_ns);
        let (mut low, mut high) = (
            (ahead - slack).clamp(0, top),
            (ahead.checked_add(slack)?).min(top),
        );
        if self.advance(high as u64) < ahead {
            return None;
        }
        // At most 64 halvings of a window of `ahead / 2`.
        while low < high {
            let middle = low + (high - low) / 2;
            if self.advance(middle as u64) >= ahead {
                high = middle;
            } else {
                low = middle + 1;
            }
        }
        Some(self.monotonic_ns + low as u64)
    }

    /// The words of a place, `PLACE_WORDS` of them, with the fields the readers of time skip.
    pub fn words(self, flags: u64, max_error: u64, tai: i64) -> [u64; PLACE_WORDS] {
        [
            self.value_ns as u64,
            (self.value_ns >> 64) as u64,
            self.monotonic_ns,
            self.generation,
            self.rate as u64,
            self.slew_rate as u64,
            self.slew_span,
            flags,
            max_error,
            tai as u64,
        ]
    }
}

/// The least value of `new` (whose own `value_ns` is not used) for which it stands at or above
/// `old` on all of `[from, until]`. Both are straight between the ends of their slews, so the ends
/// of the window and of the slews are all the points there are; 2 ns cover the rounding.
pub fn join(old: Anchor, new: Anchor, from: u64, until: u64) -> Option<i128> {
    let flat = Anchor { value_ns: 0, ..new };
    let ends = [
        old.monotonic_ns.saturating_add(old.slew_span),
        new.monotonic_ns.saturating_add(new.slew_span),
    ];
    let mut value = i128::MIN;
    for point in [from, until]
        .into_iter()
        .chain(ends.into_iter().filter(|&p| p > from && p < until))
    {
        value = value.max(
            old.realtime_ns(point)?
                .checked_sub(flat.realtime_ns(point)?)?,
        );
    }
    value.checked_add(2)
}

/// The writer's side of the page.
pub trait Writer {
    /// The monotonic nanoseconds.
    fn now_ns(&mut self) -> u64;
    /// The counter `s`, which only this writer moves.
    fn sequence(&mut self) -> u64;
    /// A word of a place no reader looks at yet.
    fn store(&mut self, offset: usize, word: u64);
    /// Moves the counter from `sequence` to `sequence + 1` with Release, unless the monotonic
    /// time passed `limit` or anything came between the reading of that time and the store: then
    /// nothing is written and the answer is false.
    fn commit(&mut self, sequence: u64, limit: u64) -> bool;
}

/// What a publication puts into a place.
#[derive(Clone, Copy, Debug)]
pub struct Place {
    pub anchor: Anchor,
    pub flags: u64,
    pub max_error: u64,
    pub tai: i64,
}

/// Publishes the place `build` makes for the instant it is given, at most `PUBLISH_ATTEMPTS`
/// times; `None` when none went through, and then the page is as before. With `old` the new
/// function is raised so that no reading goes back (`join`), whatever `value_ns` `build` gave; a
/// step of the calendar gives no `old`. `build` returning `None` ends the publication.
pub fn publish<W: Writer>(
    writer: &mut W,
    old: Option<Anchor>,
    mut build: impl FnMut(u64) -> Option<Place>,
) -> Option<Place> {
    for _ in 0..PUBLISH_ATTEMPTS {
        let from = writer.now_ns();
        let until = from.saturating_add(PUBLISH_WINDOW);
        let mut place = build(from)?;
        if let Some(old) = old {
            place.anchor.value_ns = join(old, place.anchor, from, until)?;
        }
        let sequence = writer.sequence();
        let base = PLACES + (sequence.wrapping_add(1) % 2) as usize * PLACE_SIZE;
        // The words of the place come after the last move of the counter for every processor: a
        // reader that saw that move and reads this place (as sequence s+2 later) never mixes it
        // with the old one.
        fence(Ordering::Release);
        for (i, word) in place
            .anchor
            .words(place.flags, place.max_error, place.tai)
            .into_iter()
            .enumerate()
        {
            writer.store(base + i * 8, word);
        }
        if writer.commit(sequence, until - PUBLISH_MARGIN) {
            return Some(place);
        }
    }
    None
}

fn words_of(mut load: impl FnMut(usize, Ordering) -> u64, sequence: u64) -> Anchor {
    let place = PLACES + (sequence % 2) as usize * PLACE_SIZE;
    let low = load(place + LOW, Ordering::Relaxed);
    let high = load(place + HIGH, Ordering::Relaxed);
    let monotonic_ns = load(place + MONO, Ordering::Relaxed);
    let generation = load(place + GENERATION, Ordering::Relaxed);
    let rate = load(place + RATE, Ordering::Relaxed) as i64;
    let slew_rate = load(place + SLEW_RATE, Ordering::Relaxed) as i64;
    let slew_span = load(place + SLEW_SPAN, Ordering::Relaxed);
    Anchor {
        value_ns: ((u128::from(high) << 64) | u128::from(low)) as i128,
        monotonic_ns,
        generation,
        rate,
        slew_rate,
        slew_span,
    }
}

/// One snapshot, for a reader that takes its instant before it reads the page (a file service that
/// stamps files: the instant may be a little early, and `join` bounds the value from below). A
/// changed counter defers it. Each call to `load` reads the aligned AtomicU64 at the byte offset
/// in the mapped page with the supplied ordering.
pub fn read_anchor_once(mut load: impl FnMut(usize, Ordering) -> u64) -> Option<Anchor> {
    let sequence = load(SEQUENCE, Ordering::Acquire);
    let anchor = words_of(&mut load, sequence);
    fence(Ordering::Acquire);
    (load(SEQUENCE, Ordering::Relaxed) == sequence).then_some(anchor)
}

/// One snapshot with the counter of the machine taken inside it, for CLOCK_REALTIME: `recheck`
/// reads the counter and then the word at `SEQUENCE`, ordered after that read, and returns both.
/// A counter value is so taken while its place was the current one.
pub fn read_timed_once(
    mut load: impl FnMut(usize, Ordering) -> u64,
    recheck: impl FnOnce() -> (u64, u64),
) -> Option<(Anchor, u64)> {
    let sequence = load(SEQUENCE, Ordering::Acquire);
    let anchor = words_of(&mut load, sequence);
    fence(Ordering::Acquire);
    let (counter, again) = recheck();
    (again == sequence).then_some((anchor, counter))
}
