// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use trace::snapshot::{CELLS, Page, Sample};

#[derive(Default)]
struct Last {
    sample: Sample,
    start: u64,
    resets: u64,
}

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
            if last.sample.generation != s.generation || last.sample.serial != s.serial {
                last.start = s.start;
                last.resets = 0;
            } else if last.sample.values.iter().zip(s.values).any(|(a, b)| *a > b) {
                last.start = now;
                last.resets = last.resets.saturating_add(1);
            }
            last.sample = s;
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
