// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use trace::snapshot::{CELLS, Page, Sample};

#[derive(Default)]
pub(crate) struct Last {
    sample: Sample,
    start: u64,
    resets: u64,
}

impl Last {
    pub fn update(&mut self, s: Sample, now: u64) -> u64 {
        if self.sample.generation != s.generation || self.sample.serial != s.serial {
            self.start = s.start;
            self.resets = 0;
        } else if self.sample.values.iter().zip(s.values).any(|(a, b)| *a > b) {
            self.start = now;
            self.resets = self.resets.saturating_add(1);
        }
        self.sample = s;
        self.start
    }
}

/// Order matches the counted arrays at the two F-Stack reporting sites.
pub const FAST: [&[&str]; 3] = [
    &[
        "ticks",
        "notifications",
        "kicks",
        "sleeps",
        "found_work",
        "passes",
        "rx",
        "tx",
        "bell_rx_passes",
        "bell_rx",
        "bell_tx",
        "sum_tx",
        "sum_rx",
        "tso_tx",
        "rx_layer_ticks",
        "rx_input_ticks",
    ],
    &[
        "tx_send_ticks",
        "tx_rounds",
        "round_pokes",
        "rounds",
        "round_events",
        "round_capped",
        "group_flushes",
        "group_answers",
        "group_pokes",
    ],
    &[
        "wakes.sleeps",
        "wakes.bell",
        "wakes.deadline",
        "wakes.other",
        "wakes.deadline_found",
        "wakes.poked",
        "wakes.rounds",
        "wakes.round_points",
        "wakes.group_flushes",
        "wakes.group_answers",
        "wakes.round_capped",
    ],
];

#[derive(Default)]
pub struct Reader {
    last: [Last; CELLS],
    next: usize,
    skipped: u64,
}

impl Reader {
    /// Offer at most two additional bodies per reporting interval.
    pub fn visit(&mut self, page: &Page, mut emit: impl FnMut(&Sample, u64, u64), now: u64) {
        let mut emitted = 0;
        for _ in 0..CELLS {
            let i = self.next;
            self.next = (i + 1) % CELLS;
            if i >= page.cells() {
                self.next = 0;
                break;
            }
            let Some(s) = page.read(i) else {
                self.skipped = self.skipped.saturating_add(1);
                continue;
            };
            if s.serial == 0 || s.start > now {
                continue;
            }
            let last = &mut self.last[i];
            last.update(s, now);
            emit(&s, last.start, last.resets);
            emitted += 1;
            if emitted == 2 {
                break;
            }
        }
    }
}

#[test]
fn generation_and_decrease_start_new_sums() {
    let p = Page::default();
    p.init(1);
    let mut r = Reader::default();
    let mut points = alloc::vec::Vec::new();
    for (generation, start, value, t) in [
        (1, 10, 30, 31),
        (1, 10, 1, 32),
        (1, 10, 2, 33),
        (2, 40, 0, 50),
    ] {
        let mut s = Sample {
            generation,
            start,
            serial: 1,
            ..Default::default()
        };
        s.values[3] = value;
        p.publish(0, &s);
        r.visit(&p, |_, start, resets| points.push((start, resets)), t);
    }
    assert_eq!(points, [(10, 0), (32, 1), (32, 1), (40, 0)]);
}
