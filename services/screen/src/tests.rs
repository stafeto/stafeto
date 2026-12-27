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
    assert!(pending.feed(&mut screen, &mut |_| {}) && pending.is_empty());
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
    while pending.feed(&mut screen, &mut |_| {}) {
        steps += 1;
    }
    assert!(pending.is_empty() && steps > 1, "{steps}");
}

#[test]
fn text_beyond_the_room_is_left_out() {
    let mut pending = Pending::new();
    pending.push(&[b'\n'; PENDING]);
    assert!(pending.len <= PENDING && pending.len > PENDING - 3);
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

#[test]
fn an_open_control_string_ends_at_its_line() {
    let mut cells = vec![Cell::BLANK; CELLS];
    let (cols, rows) = grid(&layout());
    let mut screen = Screen::new(cols, rows, &mut cells).unwrap();
    for text in [&b"bad \x1b]0;\n"[..], b"next \x1bP\n", b"last\n"] {
        let mut pending = Pending::new();
        pending.push(text);
        while pending.feed(&mut screen, &mut |_| {}) {}
    }
    assert_eq!(screen.cell(1, 0).unwrap().ch, 'n');
    assert_eq!(screen.cell(2, 0).unwrap().ch, 'l');
}

#[test]
fn a_record_of_the_boot_log_is_known_in_a_ring() {
    let mut shown = Shown::new();
    shown.boot(7);
    shown.boot(5);
    assert!(shown.holds(7) && shown.holds(3) && !shown.holds(8));
}

#[test]
fn the_output_of_a_terminal_goes_as_it_is() {
    let mut pending = Pending::new();
    assert_eq!(pending.room(), PENDING);
    pending.push_terminal(b"a\nb");
    assert_eq!(pending.room(), PENDING - 3);
    let mut cells = vec![Cell::BLANK; CELLS];
    let (cols, rows) = grid(&layout());
    let mut screen = Screen::new(cols, rows, &mut cells).unwrap();
    while pending.feed(&mut screen, &mut |_| {}) {}
    // A line feed alone goes down one row and keeps the column.
    assert_eq!(screen.cell(1, 1).unwrap().ch, 'b');
}

#[test]
fn a_question_of_the_program_on_the_terminal_is_answered() {
    let mut cells = vec![Cell::BLANK; CELLS];
    let (cols, rows) = grid(&layout());
    let mut screen = Screen::new(cols, rows, &mut cells).unwrap();
    let mut pending = Pending::new();
    pending.push_terminal(b"ab\x1b[6n");
    let mut answer = Vec::new();
    while pending.feed(&mut screen, &mut |bytes| answer.extend_from_slice(bytes)) {}
    assert_eq!(answer, b"\x1b[1;3R");
}

#[test]
fn the_log_returns_to_a_screen_a_program_left_in_another_mode() {
    let mut cells = vec![Cell::BLANK; CELLS];
    let (cols, rows) = grid(&layout());
    let mut screen = Screen::new(cols, rows, &mut cells).unwrap();
    let mut pending = Pending::new();
    pending.push_terminal(b"first\x1b[?1049h\x1b[2;5r\x1b[7m\x1b[?25l\x1b]");
    assert!(pending.feed(&mut screen, &mut |_| {}));
    pending.restore();
    pending.push(b"log\n");
    while pending.feed(&mut screen, &mut |_| {}) {}
    assert_eq!(screen.cell(0, 0).unwrap().ch, 'f');
    assert_eq!(screen.cell(1, 0).unwrap().ch, 'l');
    assert_eq!(screen.cursor(), (2, 0));
}
