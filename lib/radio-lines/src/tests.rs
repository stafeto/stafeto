// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use super::model::{FIRMWARE, LINUX, Model};
use super::*;

const LATER: u64 = 1_000_000_000;

fn started() -> Lines<Model> {
    Lines::start(Model::new()).unwrap()
}

/// Raises `line` for `holder` and lets the time pass until it is ready.
fn up(lines: &mut Lines<Model>, line: Line, holder: u64) {
    try_up(lines, line, holder).unwrap();
}

fn try_up(lines: &mut Lines<Model>, line: Line, holder: u64) -> Result<(), Fault> {
    assert_eq!(lines.raise(line, holder, LATER), Ok(false));
    loop {
        let at = lines.next().expect("the line has something to do");
        if let Some(Event::Ready(l, h)) = lines.tick(at)? {
            assert_eq!((l, h), (line, holder));
            return Ok(());
        }
    }
}

fn data(lines: &mut Lines<Model>) -> u32 {
    lines.bus().word(Word::Data) & (WL_ON | BT_ON)
}

#[test]
fn a_start_lowers_both_lines_and_leaves_the_pins_of_linux() {
    let mut lines = started();
    for (word, value) in LINUX {
        let now = lines.bus().word(word);
        let expected = match word {
            Word::Data => value & !(WL_ON | BT_ON),
            _ => value,
        };
        assert_eq!(now, expected, "{word:?}");
    }
    // One write: the levels. Every other word was as it should be.
    assert_eq!(
        lines.bus().writes,
        1,
        "a word that did not differ was written"
    );
}

#[test]
fn a_second_start_writes_nothing() {
    let mut lines = started();
    let mut model = Model::new();
    for (word, _) in LINUX {
        model.set(word, lines.bus().word(word));
    }
    let mut again = Lines::start(model).unwrap();
    assert_eq!(
        again.bus().writes,
        0,
        "a word that did not differ was written"
    );
}

/// Each word in turn starts with our bits as a reset leaves them: they are set right, by the
/// start or by the first raise of Wi-Fi, and every bit that is not ours stays.
#[test]
fn a_change_of_each_word_keeps_the_bits_of_its_neighbours() {
    for word in Word::ALL {
        let mut model = Model::new();
        let before = model.word(word);
        let reset = match word {
            Word::Data | Word::IoDir => before | WL_ON | BT_ON,
            _ => before & !word.ours(),
        };
        model.set(word, reset);
        // A write that loses a neighbour's bit ends in a fault of the read back.
        let lost = |f: Fault| -> ! { panic!("a neighbour of {word:?} was written: {f:?}") };
        let mut lines = Lines::start(model).unwrap_or_else(|f| lost(f));
        try_up(&mut lines, Line::Wlan, 1).unwrap_or_else(|f| lost(f));
        try_up(&mut lines, Line::Bluetooth, 2).unwrap_or_else(|f| lost(f));
        lines.release(1).unwrap_or_else(|f| lost(f));
        lines.release(2).unwrap_or_else(|f| lost(f));
        let after = lines.bus().word(word);
        assert_eq!(
            after & !word.ours(),
            reset & !word.ours(),
            "a neighbour of {word:?} changed"
        );
        let wanted = match word {
            Word::Data | Word::IoDir => 0,
            _ => word.wanted(),
        };
        assert_eq!(after & word.ours(), wanted, "{word:?}");
    }
    // The bits of each port, and no pin in bits 30 and 31 of the pulls.
    assert_eq!(Word::Mux08.ours(), 0xff00_ffff);
    assert_eq!(Word::Pull14.ours(), 0x3f0f_f000);
}

#[test]
fn the_pins_of_sdio_wait_for_the_first_raise_of_wifi() {
    let mut model = Model::new();
    model.set(Word::Mux0c, 0x2222_0000);
    let mut lines = Lines::start(model).unwrap();
    up(&mut lines, Line::Bluetooth, 2);
    assert_eq!(
        lines.bus().word(Word::Mux0c),
        0x2222_0000,
        "SDIO was set early"
    );
    up(&mut lines, Line::Wlan, 1);
    assert_eq!(lines.bus().word(Word::Mux0c), 0x2222_1111);
}

#[test]
fn an_odd_pin_of_sdio_stops_wifi_alone() {
    let mut model = Model::new();
    model.set(Word::Mux0c, 0x2222_1115);
    let mut lines = Lines::start(model).unwrap();
    let writes = lines.bus().writes;
    assert_eq!(
        lines.raise(Line::Wlan, 1, LATER),
        Err(Refusal::Pins(Word::Mux0c, 0x2222_1115))
    );
    assert_eq!(lines.bus().writes, writes);
    assert_eq!(lines.next(), None);
    up(&mut lines, Line::Bluetooth, 2);
}

/// An instance that died between two writes leaves pins of both states in one word.
#[test]
fn a_word_half_written_is_known() {
    let mut model = Model::new();
    model.set(Word::Mux08, 0x0100_0404);
    model.set(Word::Pull14, 0x0858_8a95);
    let mut lines = Lines::start(model).unwrap();
    up(&mut lines, Line::Wlan, 1);
    assert_eq!(lines.bus().word(Word::Mux08), 0x1100_4444);
    assert_eq!(lines.bus().word(Word::Pull14), 0x2858_8a95);
}

#[test]
fn a_line_rises_after_its_time_low_and_is_ready_later() {
    let mut lines = started();
    let at = lines.changed(Line::Bluetooth).unwrap() + LOW_NS;
    assert_eq!(lines.raise(Line::Bluetooth, 1, 0), Ok(false));
    assert_eq!(lines.next(), Some(at));
    assert_eq!(lines.tick(at - 1), Ok(None));
    assert_eq!(data(&mut lines), 0, "the line rose before its time low");
    assert_eq!(lines.tick(at), Ok(Some(Event::Rose(Line::Bluetooth))));
    assert_eq!(data(&mut lines), BT_ON);
    assert_eq!(lines.next(), Some(at + READY_NS));
    assert_eq!(lines.raise(Line::Bluetooth, 1, at), Ok(false));
    assert_eq!(lines.tick(at + READY_NS - 1), Ok(None));
    assert_eq!(
        lines.tick(at + READY_NS),
        Ok(Some(Event::Ready(Line::Bluetooth, 1)))
    );
    assert_eq!(lines.raise(Line::Bluetooth, 1, at), Ok(true));
    assert_eq!(lines.next(), None);
}

#[test]
fn a_line_has_one_holder() {
    let mut lines = started();
    up(&mut lines, Line::Wlan, 1);
    assert_eq!(lines.raise(Line::Wlan, 2, LATER), Err(Refusal::Busy));
    up(&mut lines, Line::Bluetooth, 2);
    assert_eq!(data(&mut lines), WL_ON | BT_ON);
}

#[test]
fn the_end_of_a_session_lowers_its_line() {
    let mut lines = started();
    up(&mut lines, Line::Bluetooth, 2);
    lines.release(7).unwrap();
    assert_eq!(data(&mut lines), BT_ON, "a stranger lowered the line");
    lines.bus().clock = LATER;
    lines.release(2).unwrap();
    assert_eq!(data(&mut lines), 0, "the line stayed up with no session");
    // The next holder waits the time low from the fall.
    let fell = lines.changed(Line::Bluetooth).unwrap();
    assert!(fell > LATER);
    assert_eq!(lines.raise(Line::Bluetooth, 3, LATER), Ok(false));
    assert_eq!(lines.next(), Some(fell + LOW_NS));
    // A session that goes while it waits leaves the line down.
    lines.release(3).unwrap();
    assert_eq!(lines.next(), None);
    assert_eq!(lines.tick(2 * LATER), Ok(None));
    assert_eq!(data(&mut lines), 0);
}

#[test]
fn the_end_of_one_session_leaves_the_other_line() {
    let mut lines = started();
    up(&mut lines, Line::Wlan, 1);
    up(&mut lines, Line::Bluetooth, 2);
    lines.release(2).unwrap();
    assert_eq!(data(&mut lines), WL_ON, "the other line fell too");
    up(&mut lines, Line::Bluetooth, 3);
    lines.release(1).unwrap();
    assert_eq!(data(&mut lines), BT_ON, "the other line fell too");
}

#[test]
fn a_session_that_ends_while_its_line_rises_lowers_it() {
    let mut lines = started();
    let at = lines.changed(Line::Bluetooth).unwrap() + LOW_NS;
    assert_eq!(lines.raise(Line::Bluetooth, 1, 0), Ok(false));
    assert_eq!(lines.tick(at), Ok(Some(Event::Rose(Line::Bluetooth))));
    assert_eq!(data(&mut lines), BT_ON);
    // A new client of the same line waits for the old one to be heard.
    assert_eq!(lines.raise(Line::Bluetooth, 2, at), Err(Refusal::Busy));
    lines.release(1).unwrap();
    assert_eq!(data(&mut lines), 0);
    assert_eq!(lines.next(), None);
    up(&mut lines, Line::Bluetooth, 2);
}

/// The time of one line holds nothing of the other back.
#[test]
fn each_line_has_its_own_times() {
    let mut lines = started();
    let at = lines.changed(Line::Bluetooth).unwrap() + LOW_NS;
    assert_eq!(lines.raise(Line::Bluetooth, 2, 0), Ok(false));
    assert_eq!(lines.tick(at), Ok(Some(Event::Rose(Line::Bluetooth))));
    assert_eq!(lines.raise(Line::Wlan, 1, at + 1), Ok(false));
    assert_eq!(lines.next(), Some(at + 1));
    assert_eq!(lines.tick(at + 1), Ok(Some(Event::Rose(Line::Wlan))));
    assert_eq!(data(&mut lines), WL_ON | BT_ON);
    assert_eq!(
        lines.tick(at + READY_NS),
        Ok(Some(Event::Ready(Line::Bluetooth, 2)))
    );
    assert_eq!(
        lines.tick(at + 1 + READY_NS),
        Ok(Some(Event::Ready(Line::Wlan, 1)))
    );
}

/// The words the board's firmware leaves: the pins of both ports are set as under Linux, and
/// the other pins of each word stay.
#[test]
fn the_words_of_the_firmware_become_those_of_linux() {
    let mut lines = Lines::start(Model::of(FIRMWARE)).unwrap();
    assert_eq!(lines.bus().word(Word::IoDir), !(WL_ON | BT_ON));
    up(&mut lines, Line::Wlan, 1);
    up(&mut lines, Line::Bluetooth, 2);
    for (word, value) in [
        (Word::Mux08, 0x1100_4444),
        (Word::Mux0c, 0x0000_1111),
        (Word::Pull14, 0x2858_8655),
        (Word::Pull18, 0x0aaa_a5aa),
        (Word::Data, 0x0050_0002 | WL_ON | BT_ON),
    ] {
        assert_eq!(lines.bus().word(word), value, "{word:?}");
    }
}

/// A latch an input does not show is cleared before the pin is driven.
#[test]
fn a_line_is_never_driven_with_what_its_latch_held() {
    let mut model = Model::of(FIRMWARE);
    model.set_latches(WL_ON | BT_ON);
    let mut lines = Lines::start(model).unwrap();
    assert_eq!(data(&mut lines), 0, "a line rose at the start");
}

#[test]
fn a_slow_pad_is_no_fault() {
    let mut model = Model::of(FIRMWARE);
    model.lag = 5;
    let mut lines = Lines::start(model).unwrap();
    up(&mut lines, Line::Wlan, 1);
    lines.release(1).unwrap();
}

/// A pad that stays behind past the time it is given stops the owner.
#[test]
fn a_pad_that_never_follows_is_a_fault() {
    let mut lines = Lines::start(Model::of(FIRMWARE)).unwrap();
    lines.bus().lag = 1_000_000;
    assert_eq!(lines.raise(Line::Wlan, 1, LATER), Ok(false));
    assert!(matches!(
        lines.tick(2 * LATER),
        Err(Fault::ReadBack(Word::Data, _))
    ));
}

#[test]
fn an_orderly_stop_lowers_both_lines() {
    let mut lines = started();
    up(&mut lines, Line::Wlan, 1);
    up(&mut lines, Line::Bluetooth, 2);
    lines.stop().unwrap();
    assert_eq!(data(&mut lines), 0, "a line stayed up after the stop");
    assert!(!lines.holds(Line::Wlan, 1) && !lines.holds(Line::Bluetooth, 2));
}

#[test]
fn an_unknown_word_stops_the_start_before_any_write() {
    let cases = [
        // Another function on a pin of the UART, on WL_ON, a pull that is none, a dead block.
        (Word::Mux08, 0x1100_4446),
        (Word::Mux08, 0x1101_4444),
        (Word::Pull14, 0x2858_ba95),
        (Word::Pull14, u32::MAX),
    ];
    for (word, value) in cases {
        let mut model = Model::new();
        model.set(word, value);
        assert_eq!(Lines::start(model).err(), Some(Fault::Unknown(word, value)));
    }
    let mut dead = Model::new();
    for word in Word::ALL {
        dead.set(word, 0);
    }
    assert_eq!(
        Lines::start(dead).err(),
        Some(Fault::Unknown(Word::Mux08, 0))
    );
}

#[test]
fn a_write_that_does_not_read_back_is_a_fault() {
    let mut model = Model::new();
    model.stuck = Some((Word::Data, BT_ON));
    assert!(matches!(
        Lines::start(model),
        Err(Fault::ReadBack(Word::Data, _))
    ));
    // Another output or a direction that changes with a write, and nothing repairs it.
    for (word, bit) in [(Word::Data, 1), (Word::IoDir, 1 << 5)] {
        let mut model = Model::new();
        model.disturb = Some((word, bit));
        assert!(matches!(
            Lines::start(model),
            Err(Fault::ReadBack(found, _)) if found == word
        ));
    }
    // An input that changes between the reads is none.
    let mut model = Model::new();
    model.button = true;
    assert!(Lines::start(model).is_ok());
}

/// Writes that take a millisecond each: the times count from after them.
#[test]
fn the_times_of_a_line_count_from_after_its_writes() {
    const WRITE: u64 = 1_000_000;
    let mut model = Model::of(FIRMWARE);
    model.write_ns = WRITE;
    let mut lines = Lines::start(model).unwrap();
    // The levels and the directions.
    let low = lines.changed(Line::Bluetooth).unwrap();
    assert!(
        low >= 2 * WRITE,
        "the time low counts from before the writes: {low}"
    );
    assert_eq!(lines.raise(Line::Bluetooth, 1, 0), Ok(false));
    assert_eq!(lines.next(), Some(low + LOW_NS));
    let now = lines.bus().clock.max(low + LOW_NS);
    lines.bus().clock = now;
    assert_eq!(lines.tick(now), Ok(Some(Event::Rose(Line::Bluetooth))));
    let rose = lines.changed(Line::Bluetooth).unwrap();
    assert!(
        rose >= now + WRITE,
        "the rise counts from before its write: {rose}"
    );
    assert_eq!(lines.next(), Some(rose + READY_NS));
    for stop in [false, true] {
        let before = lines.bus().clock;
        if stop {
            lines.stop().unwrap();
        } else {
            lines.release(1).unwrap();
        }
        let fell = lines.changed(Line::Bluetooth).unwrap();
        if !stop {
            assert!(
                fell >= before + WRITE,
                "the fall counts from before its write: {fell}"
            );
            up(&mut lines, Line::Bluetooth, 1);
        }
    }
}
