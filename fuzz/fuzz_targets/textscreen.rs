// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The byte stream of the screen console (lib/textscreen). The first bytes of the input pick
//! the shape of the buffer, a place to cut the stream and the bound of a drawing step; the rest
//! is the stream. The same cells must come out however the stream is cut, the drawing in steps
//! must give the picture of one full drawing, and nothing is written past a row or the buffer.

#![no_main]

use libfuzzer_sys::fuzz_target;
use textscreen::{Cell, Format, Layout, Screen};

const GUARD: u8 = 0x5a;

fn cells_of(screen: &Screen) -> Vec<Option<Cell>> {
    let (cols, rows) = screen.size();
    (0..rows * cols)
        .map(|at| screen.cell(at / cols, at % cols))
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let Some((head, stream)) = data.split_first_chunk::<8>() else {
        return;
    };
    let [shape, width, height, padding, cut_low, cut_high, budget_low, budget_high] = *head;
    let format = [Format::R5g6b5, Format::X8r8g8b8, Format::A8b8g8r8][usize::from(shape % 3)];
    // The large font now and then.
    let width = u32::from(width) + if shape & 0x80 != 0 { 1600 } else { 64 };
    let height = u32::from(height % 64) + 64;
    let stride = (width + u32::from(padding % 8)) * format.bytes();
    let layout = Layout::new(width, height, stride, format).unwrap();
    let (cols, rows) = layout.grid();
    // A screen of another size than the buffer now and then.
    let cols = cols + usize::from(shape >> 2 & 3);

    let mut whole_cells = vec![Cell::BLANK; Screen::cells_needed(cols, rows)];
    let mut whole = Screen::new(cols, rows, &mut whole_cells).unwrap();
    let mut whole_reply = Vec::new();
    whole.feed(stream, usize::MAX, &mut |a| whole_reply.extend_from_slice(a));

    let mut cut_cells = vec![Cell::BLANK; Screen::cells_needed(cols, rows)];
    let mut cut = Screen::new(cols, rows, &mut cut_cells).unwrap();
    let mut cut_reply = Vec::new();
    let at = usize::from(u16::from_le_bytes([cut_low, cut_high])) % (stream.len() + 1);
    let budget = usize::from(u16::from_le_bytes([budget_low, budget_high]));
    let mut steps = vec![GUARD; layout.size() + 64];
    for piece in [&stream[..at], &stream[at..]] {
        // In calls of a bounded work: the fuzzer's bound of bytes serves as cells too.
        let mut rest = piece;
        while !rest.is_empty() {
            let taken = cut.feed(rest, budget, &mut |a| cut_reply.extend_from_slice(a));
            assert!(taken > 0);
            rest = &rest[taken..];
        }
        cut.draw(&layout, &mut steps, budget);
    }
    assert_eq!(cells_of(&cut), cells_of(&whole), "cells, cut at {at}");
    assert_eq!(cut.cursor(), whole.cursor(), "cursor, cut at {at}");
    assert_eq!(cut_reply, whole_reply, "answers, cut at {at}");
    let (row, col) = cut.cursor();
    assert!(row < rows && col < cols);

    // Steps of the fuzzer's size, then larger ones so that the run stays short.
    while cut.draw(&layout, &mut steps, budget.max(4096)) {}
    let mut full = vec![GUARD; layout.size() + 64];
    whole.draw(&layout, &mut full, usize::MAX);
    assert!(steps == full, "the picture of the steps");
    let row_bytes = (width * format.bytes()) as usize;
    for line in full[..layout.size()].chunks(stride as usize) {
        assert!(line[row_bytes..].iter().all(|&b| b == GUARD), "past a row");
    }
    assert!(full[layout.size()..].iter().all(|&b| b == GUARD), "past the buffer");
});
