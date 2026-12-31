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
    assert!(pending.feed(&mut screen, FEED_CELLS, &mut |_| {}) && pending.is_empty());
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
    while pending.feed(&mut screen, FEED_CELLS, &mut |_| {}) {
        steps += 1;
    }
    assert!(pending.is_empty() && steps > 1, "{steps}");
}

#[test]
fn text_beyond_the_room_is_left_out() {
    let mut pending = Pending::new();
    pending.push(&[b'\n'; PENDING]);
    assert!(pending.len <= PENDING && pending.len > PENDING - 10);
}

#[test]
fn a_batch_of_empty_lines_fits_whole() {
    let mut pending = Pending::new();
    let batch = [b'\n'; abi::LOG_BATCH * abi::LOG_TEXT];
    pending.push(&batch);
    let fed = pending.bytes[..pending.len].iter().filter(|&&b| b == b'\n');
    assert_eq!(fed.count(), batch.len());
}

#[test]
fn the_service_rests_nine_times_what_it_worked() {
    let mut pace = Pace::new();
    let began = FRAME_NS;
    assert!(pace.takes(began) && pace.draws(began));
    pace.took(began, began + 1000, true, true, 0);
    assert!(!pace.takes(began + 9_999) && pace.takes(began + 10_000));
    // The log rests by its work alone, a terminal's flood by `LOOK_NS` at least.
    pace.took(began, began + 1000, true, true, LOOK_NS);
    assert!(!pace.takes(began + LOOK_NS) && pace.takes(began + 1000 + LOOK_NS));
    pace.drew(began, began + 2000, true);
    assert!(!pace.draws(began + 19_999) && pace.draws(began + 20_000));
}

#[test]
fn slow_drawing_does_not_delay_intake() {
    let mut pace = Pace::new();
    let mut now = FRAME_NS;
    assert!(pace.draws(now));
    // A slice of 10 ms: the next one comes 90 ms later.
    pace.drew(now, now + 10_000_000, true);
    for _ in 0..10 {
        now = now.max(pace.next());
        assert!(pace.takes(now), "intake waits for the picture at {now}");
        pace.took(now, now + 10_000, true, true, LOOK_NS);
        now += 10_000;
    }
    assert!(now < FRAME_NS + 40_000_000, "{now}");
}

#[test]
fn intake_cannot_stop_drawing() {
    let mut pace = Pace::new();
    let mut now = 0;
    let (mut takes, mut frames) = (0, 0);
    // A flood: every look finds more. A frame is three slices of 1 ms.
    let mut slices = 0;
    while now < 1_000_000_000 {
        if pace.takes(now) {
            pace.took(now, now + 200_000, true, true, LOOK_NS);
            now += 200_000;
            takes += 1;
        }
        if pace.draws(now) {
            slices += 1;
            pace.drew(now, now + 1_000_000, slices % 3 != 0);
            now += 1_000_000;
            frames += u32::from(slices % 3 == 0);
        }
        // Past the time of the step even when nothing was due.
        now = (now + 1000).max(pace.next());
    }
    assert!((25..=30).contains(&frames), "{frames}");
    assert!(takes >= 300, "{takes}");
}

#[test]
fn a_quiet_service_looks_twenty_times_a_second_and_a_told_one_at_once() {
    let mut pace = Pace::new();
    assert!(pace.draws(FRAME_NS));
    pace.drew(FRAME_NS, FRAME_NS, false);
    pace.took(FRAME_NS, FRAME_NS, false, false, LOOK_NS);
    assert_eq!(pace.next(), FRAME_NS + IDLE_NS);
    assert!(!pace.takes(FRAME_NS + 1));
    pace.told();
    assert!(pace.takes(FRAME_NS + 1));
}

#[test]
fn an_open_control_string_ends_at_its_line() {
    let mut cells = vec![Cell::BLANK; CELLS];
    let (cols, rows) = grid(&layout());
    let mut screen = Screen::new(cols, rows, &mut cells).unwrap();
    for text in [&b"bad \x1b]0;\n"[..], b"next \x1bP\n", b"last\n"] {
        let mut pending = Pending::new();
        pending.push(text);
        while pending.feed(&mut screen, FEED_CELLS, &mut |_| {}) {}
    }
    assert_eq!(screen.cell(1, 0).unwrap().ch, 'n');
    assert_eq!(screen.cell(2, 0).unwrap().ch, 'l');
}

#[test]
fn a_scroll_region_of_a_line_ends_with_the_line() {
    let mut cells = vec![Cell::BLANK; CELLS];
    let (cols, rows) = grid(&layout());
    let mut screen = Screen::new(cols, rows, &mut cells).unwrap();
    let mut pending = Pending::new();
    pending.push(b"\x1b[1;2r\n1\n2\n3\n4\n5\n");
    while pending.feed(&mut screen, FEED_CELLS, &mut |_| {}) {}
    // The region homes the cursor, so the lines after it fill rows 1 to 5.
    for (row, ch) in (1..).zip("12345".chars()) {
        assert_eq!(screen.cell(row, 0).unwrap().ch, ch, "row {row}");
    }
    assert_eq!(screen.cursor(), (6, 0));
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
    while pending.feed(&mut screen, FEED_CELLS, &mut |_| {}) {}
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
    while pending.feed(&mut screen, FEED_CELLS, &mut |bytes| {
        answer.extend_from_slice(bytes)
    }) {}
    assert_eq!(answer, b"\x1b[1;3R");
}

#[test]
fn the_log_returns_to_a_screen_a_program_left_in_another_mode() {
    let mut cells = vec![Cell::BLANK; CELLS];
    let (cols, rows) = grid(&layout());
    let mut screen = Screen::new(cols, rows, &mut cells).unwrap();
    let mut pending = Pending::new();
    pending.push_terminal(b"first\x1b[?1h\x1b[?1049h\x1b[2;5r\x1b[7m\x1b[?25l\x1b]");
    assert!(pending.feed(&mut screen, FEED_CELLS, &mut |_| {}));
    pending.restore();
    pending.push(b"log\n");
    while pending.feed(&mut screen, FEED_CELLS, &mut |_| {}) {}
    assert!(!screen.application_cursor());
    assert_eq!(screen.cell(0, 0).unwrap().ch, 'f');
    assert_eq!(screen.cell(1, 0).unwrap().ch, 'l');
    assert_eq!(screen.cursor(), (2, 0));
}
