// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use textscreen::Format;

use super::*;

fn layout() -> Layout {
    Layout::new(1920, 1080, 7680, Format::X8r8g8b8).unwrap()
}

#[test]
fn a_line_feed_brings_the_cursor_to_the_start_of_the_line() {
    let mut cells = vec![Cell::BLANK; CELLS];
    let (cols, rows) = grid(&layout());
    let mut screen = Screen::new(cols, rows, &mut cells).unwrap();
    let mut pending = Pending::new();
    pending.push(b"one\ntwo\n");
    assert!(pending.feed(&mut screen) && pending.is_empty());
    assert_eq!(screen.cursor(), (2, 0));
    assert_eq!(screen.cell(1, 0).unwrap().ch, 't');
}

#[test]
fn a_step_of_the_feed_is_bounded_and_loses_nothing() {
    let mut cells = vec![Cell::BLANK; CELLS];
    let (cols, rows) = grid(&layout());
    let mut screen = Screen::new(cols, rows, &mut cells).unwrap();
    let mut pending = Pending::new();
    pending.push(&[b'x'; 5000]);
    let mut steps = 0;
    while pending.feed(&mut screen) {
        steps += 1;
    }
    assert!(pending.is_empty() && steps > 1, "{steps}");
}

#[test]
fn text_beyond_the_room_is_left_out() {
    let mut pending = Pending::new();
    pending.push(&[b'\n'; PENDING]);
    assert_eq!(pending.len, PENDING);
}

#[test]
fn the_service_rests_nine_times_what_it_worked() {
    let mut pace = Pace {
        stale: true,
        ..Pace::default()
    };
    let began = FRAME_NS;
    assert!(pace.draws(began));
    // A frame in progress and a flood alike: the next step after the rest.
    assert_eq!(pace.next(began, began + 1000, true), began + 10_000);
    pace.drawing = false;
    assert_eq!(
        pace.next(began, began + 1000, false),
        began + 1000 + IDLE_NS
    );
    pace.stale = true;
    assert_eq!(pace.next(began, began + 1000, false), began + FRAME_NS);
    assert!(!pace.draws(began + FRAME_NS - 1));
    assert!(pace.draws(began + FRAME_NS));
}
