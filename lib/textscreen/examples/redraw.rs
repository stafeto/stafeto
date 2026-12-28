// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Times of a full redraw and of a scroll by one line at 1920x1080, on the host
//! (`cargo run --release -p textscreen --example redraw`). The buffer is ordinary cached
//! memory: the write-combined frame buffer of a board is slower.

use std::hint::black_box;
use std::time::Instant;
use textscreen::{Cell, Format, Layout, Screen};

const RUNS: usize = 201;

/// The middle of `RUNS` times of `work` in milliseconds; `before` is outside the time.
fn median(mut work: impl FnMut(usize, bool)) -> f64 {
    let mut times: Vec<f64> = (0..RUNS)
        .map(|run| {
            work(run, false);
            let start = Instant::now();
            work(run, true);
            start.elapsed().as_secs_f64() * 1e3
        })
        .collect();
    times.sort_by(f64::total_cmp);
    times[RUNS / 2]
}

/// A line of text that differs from its neighbours in most places.
fn line(number: usize, cols: usize) -> String {
    (0..cols - 1)
        .map(|col| char::from(b'!' + ((number * 7 + col) % 94) as u8))
        .collect()
}

fn main() {
    for (name, format) in [("16 bits", Format::R5g6b5), ("32 bits", Format::X8r8g8b8)] {
        let layout = Layout::new(1920, 1080, 1920 * format.bytes(), format).unwrap();
        let (cols, rows) = layout.grid();
        let mut cells = vec![Cell::BLANK; Screen::cells_needed(cols, rows)];
        let mut screen = Screen::new(cols, rows, &mut cells).unwrap();
        let mut buf = vec![0u8; layout.size()];
        for row in 0..rows {
            let text = format!("\r\n{}", line(row, cols));
            screen.feed(text.as_bytes(), usize::MAX, &mut |_| {});
        }
        let full = median(|_, timed| {
            if timed {
                screen.draw(&layout, black_box(&mut buf), usize::MAX);
            } else {
                screen.invalidate();
            }
        });
        let scroll = median(|run, timed| {
            if timed {
                screen.draw(&layout, black_box(&mut buf), usize::MAX);
            } else {
                let text = format!("\r\n{}", line(rows + run, cols));
                screen.feed(text.as_bytes(), usize::MAX, &mut |_| {});
            }
        });
        println!(
            "host, 1920x1080, {name}, {cols}x{rows} cells: full redraw {full:.2} ms, scroll by one line {scroll:.2} ms (median of {RUNS})"
        );
    }
}
