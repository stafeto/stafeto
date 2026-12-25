// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The record of the activations of the switch thread, for the sliding maximum of its demand
//! (stafeto#1259, feature `demand-record`, off in every release image). An activation runs from the
//! moment the thread wakes to the moment it is about to block again. Each one is a record in a
//! ring of fixed length, with no sampling; the record stops at the first one that does not fit and
//! counts the rest as dropped. A service records one window in its life: `arm` starts it and
//! `freeze` ends it. The service then makes the sliding windows itself (`windows`) and says a few
//! lines, so that no long dump goes through the console.
//!
//! The demand of a window of length W is taken two ways. By begin: the sum of the charged time of
//! every activation that begins in the window, which is what the response-time analysis calls
//! demand. By time inside: an activation that only partly lies in the window counts the part of
//! its charge that can lie in it. Both are maxima observed in one run: neither bounds another run.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};

/// The budget ran out in the activation, or the thread ended it at its low level.
pub const CUT: u32 = 1;

const IDLE: u8 = 0;
const ON: u8 = 1;
const OFF: u8 = 2;

/// One activation, in ticks of the counter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Activation {
    pub wake: u64,
    /// The moment before the thread blocks.
    pub block: u64,
    /// The ticks the kernel counted to the thread since the end of the activation before, at any
    /// level, so the entry and the exit of the wait are in it.
    pub charged: u32,
    pub flags: u32,
}

/// The ring: one writer (the switch thread), read after `freeze`.
pub struct Recorder<const N: usize> {
    records: UnsafeCell<[Activation; N]>,
    len: AtomicUsize,
    dropped: AtomicU64,
    state: AtomicU8,
}

// SAFETY: the writer alone writes a record at `len` and then publishes `len`; a reader reads the
// records below the `len` it loaded, which the writer never writes again.
unsafe impl<const N: usize> Sync for Recorder<N> {}

impl<const N: usize> Default for Recorder<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Recorder<N> {
    pub const fn new() -> Self {
        Recorder {
            records: UnsafeCell::new(
                [Activation {
                    wake: 0,
                    block: 0,
                    charged: 0,
                    flags: 0,
                }; N],
            ),
            len: AtomicUsize::new(0),
            dropped: AtomicU64::new(0),
            state: AtomicU8::new(IDLE),
        }
    }

    /// Starts the window, once in the life of the record; false when it was started before.
    pub fn arm(&self) -> bool {
        self.state
            .compare_exchange(IDLE, ON, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    }

    /// Whether the window is open.
    pub fn on(&self) -> bool {
        self.state.load(Ordering::Acquire) == ON
    }

    /// Takes one activation, while the window is open. The writer alone calls it.
    pub fn push(&self, record: Activation) {
        if !self.on() {
            return;
        }
        let len = self.len.load(Ordering::Relaxed);
        if len == N {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // SAFETY: the slot at `len` is not published, and this is the only writer.
        unsafe {
            self.records
                .get()
                .cast::<Activation>()
                .add(len)
                .write(record)
        };
        self.len.store(len + 1, Ordering::Release);
    }

    /// Ends the record: no more is taken. The length and the dropped count.
    pub fn freeze(&self) -> (usize, u64) {
        self.state.store(OFF, Ordering::Release);
        (
            self.len.load(Ordering::Acquire),
            self.dropped.load(Ordering::Relaxed),
        )
    }

    pub fn get(&self, i: usize) -> Option<Activation> {
        if i >= self.len.load(Ordering::Acquire) {
            return None;
        }
        // SAFETY: `i` is below the published length.
        Some(unsafe { self.records.get().cast::<Activation>().add(i).read() })
    }

    /// The activations of the window, in the order they began; empty before `freeze`.
    pub fn records(&self) -> &[Activation] {
        if self.state.load(Ordering::Acquire) != OFF {
            return &[];
        }
        // SAFETY: the records below the published length are written once, and `OFF` ends the
        // writing.
        unsafe {
            core::slice::from_raw_parts(
                self.records.get().cast::<Activation>(),
                self.len.load(Ordering::Acquire),
            )
        }
    }
}

/// The widths of the windows the service says, in microseconds: the analysis takes 1 ms, and an
/// arrival curve (stafeto#995) takes the rest.
pub const WIDTHS_US: [u64; 7] = [250, 500, 1000, 2000, 4000, 8000, 16000];

/// What the windows of one width hold, in ticks: the most charge of the activations that begin
/// in one window, the most charge that lies in one, the most activations that begin in one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Windows {
    pub by_begin: u64,
    pub inside: u64,
    pub count: usize,
}

/// The sliding windows of `width` ticks over `series`, whose activations follow one another. The
/// windows begin with each activation; for `inside` they also end with each.
pub fn windows(series: &[Activation], width: u64) -> Windows {
    let mut found = Windows::default();
    let (mut sum, mut end) = (0u64, 0);
    for (i, first) in series.iter().enumerate() {
        while end < series.len() && series[end].wake < first.wake + width {
            sum += u64::from(series[end].charged);
            end += 1;
        }
        found.by_begin = found.by_begin.max(sum);
        found.count = found.count.max(end - i);
        sum -= u64::from(first.charged);
    }
    let begins = series.iter().map(|a| a.wake);
    let ends = series.iter().map(|a| a.block.saturating_sub(width));
    found.inside = inside(series, width, begins).max(inside(series, width, ends));
    found
}

/// The most charge that lies in a window of `width` ticks that starts at one of `starts`, which
/// do not fall.
fn inside(series: &[Activation], width: u64, starts: impl Iterator<Item = u64>) -> u64 {
    let (mut first, mut most) = (0, 0);
    for from in starts {
        let to = from + width;
        while first < series.len() && series[first].block <= from {
            first += 1;
        }
        let sum: u64 = series[first..]
            .iter()
            .take_while(|a| a.wake < to)
            .map(|a| share(a, from, to))
            .sum();
        // No thread runs longer than the window is long.
        most = most.max(sum.min(width));
    }
    most
}

/// The most of the charge of `a` that can lie in the window `[from, to)`: all of it when the
/// activation is whole inside, else no more than the time the two share.
fn share(a: &Activation, from: u64, to: u64) -> u64 {
    let charged = u64::from(a.charged);
    if a.wake >= from && a.block <= to {
        charged
    } else {
        charged.min(a.block.min(to).saturating_sub(a.wake.max(from)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(wake: u64, length: u64, charged: u32) -> Activation {
        Activation {
            wake,
            block: wake + length,
            charged,
            flags: 0,
        }
    }

    #[test]
    fn a_full_record_counts_what_it_drops() {
        let r: Recorder<3> = Recorder::new();
        r.push(at(0, 5, 1));
        assert!(r.arm() && !r.arm());
        for i in 0..5 {
            r.push(at(100 * i, 5, 1));
        }
        assert!(r.records().is_empty(), "not before the end of the window");
        assert_eq!(r.freeze(), (3, 2));
        r.push(at(900, 5, 1));
        assert_eq!(r.freeze(), (3, 2), "nothing after the end of the window");
        assert!(!r.arm(), "one window in a life");
        assert_eq!(r.records()[2], at(200, 5, 1));
    }

    #[test]
    fn the_windows_slide_over_every_begin() {
        // Two bursts, one across the line of a fixed grid of 1000.
        let series = [
            at(0, 100, 50),
            at(900, 100, 60),
            at(1100, 100, 70),
            at(1850, 100, 80),
            at(5000, 100, 10),
        ];
        let narrow = windows(&series, 1000);
        assert_eq!((narrow.by_begin, narrow.count), (210, 3));
        let wide = windows(&series, 2000);
        assert_eq!((wide.by_begin, wide.count), (260, 4));
        assert_eq!(windows(&[], 1000), Windows::default());
    }

    #[test]
    fn a_long_activation_counts_by_begin_and_by_its_time_inside() {
        // A long activation that begins just before a window's end, and a short one before it.
        let series = [at(0, 100, 100), at(900, 600, 600)];
        assert_eq!(windows(&series, 1000).by_begin, 700);
        // The window that ends at 1500 holds the whole of the long one and nothing of the short.
        assert_eq!(windows(&series, 1000).inside, 600);
        assert_eq!(windows(&series, 2000).inside, 700);
        // Longer than the window: no more than the window.
        assert_eq!(windows(&[at(0, 5000, 4000)], 1000).inside, 1000);
    }
}
