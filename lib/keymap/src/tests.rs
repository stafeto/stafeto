// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use proto_input::Event;

use crate::{Keymap, Layout, layout};

const LSHIFT: u16 = 42;
const RSHIFT: u16 = 54;
const LCTRL: u16 = 29;
const LALT: u16 = 56;
const RALT: u16 = 100;
const A: u16 = 30;

fn down(map: &mut Keymap, code: u16) -> Vec<u8> {
    map.event(Event::key(code, true), 0).as_slice().to_vec()
}

fn up(map: &mut Keymap, code: u16) {
    assert_eq!(map.event(Event::key(code, false), 0).as_slice(), b"");
}

/// What the key writes with the modifiers held, pressed and let go.
fn typed(map: &mut Keymap, modifiers: &[u16], code: u16) -> Vec<u8> {
    for &m in modifiers {
        down(map, m);
    }
    let out = down(map, code);
    up(map, code);
    for &m in modifiers {
        up(map, m);
    }
    out
}

fn text(map: &mut Keymap, modifiers: &[u16], codes: &[u16]) -> String {
    let bytes = codes
        .iter()
        .flat_map(|&c| typed(map, modifiers, c))
        .collect();
    String::from_utf8(bytes).unwrap()
}

/// The keys of the four rows, left to right.
fn rows() -> Vec<u16> {
    (2..=13)
        .chain(16..=27)
        .chain(30..=41)
        .chain(43..=53)
        .collect()
}

fn russian() -> Keymap {
    let mut map = Keymap::default();
    down(&mut map, LALT);
    down(&mut map, LSHIFT);
    up(&mut map, LSHIFT);
    up(&mut map, LALT);
    assert_eq!(map.layout(), Layout::Ru);
    map
}

#[test]
fn the_us_layout_writes_its_characters() {
    let mut map = Keymap::default();
    assert_eq!(
        text(&mut map, &[], &rows()),
        "1234567890-=qwertyuiop[]asdfghjkl;'`\\zxcvbnm,./"
    );
    assert_eq!(
        text(&mut map, &[RSHIFT], &rows()),
        "!@#$%^&*()_+QWERTYUIOP{}ASDFGHJKL:\"~|ZXCVBNM<>?"
    );
    assert_eq!(text(&mut map, &[], &[57, 28, 15, 14, 1]), " \r\t\x7f\x1b");
}

#[test]
fn the_ru_layout_holds_the_whole_alphabet() {
    let mut map = russian();
    for (modifiers, first, extra) in [(&[][..], 0x430, 0x451), (&[LSHIFT][..], 0x410, 0x401)] {
        let mut letters: Vec<char> = text(&mut map, modifiers, &rows())
            .chars()
            .filter(|c| c.is_alphabetic() && *c != '\u{2116}')
            .collect();
        letters.sort_unstable();
        let mut alphabet: Vec<char> = (first..first + 32)
            .chain([extra])
            .map(|c| char::from_u32(c).unwrap())
            .collect();
        alphabet.sort_unstable();
        assert_eq!(letters, alphabet);
    }
    // The first five letters of the top row.
    assert_eq!(
        text(&mut map, &[], &[16, 17, 18, 19, 20]),
        "\u{439}\u{446}\u{443}\u{43a}\u{435}"
    );
    assert_eq!(text(&mut map, &[LSHIFT], &[4, 8, 53]), "\u{2116}?,");
    assert_eq!(layout::US.len(), layout::RU.len());
    assert!(
        layout::US
            .iter()
            .chain(&layout::RU)
            .all(|p| p.0 != '\0' && p.1 != '\0')
    );
}

#[test]
fn caps_lock_raises_letters_alone() {
    let mut map = Keymap::default();
    down(&mut map, 58);
    up(&mut map, 58);
    assert_eq!(text(&mut map, &[], &[A, 2]), "A1", "caps lock");
    assert_eq!(text(&mut map, &[LSHIFT], &[A, 2]), "a!");
    let mut map = russian();
    down(&mut map, 58);
    assert_eq!(text(&mut map, &[], &[A]), "\u{424}");
}

#[test]
fn ctrl_gives_control_characters_in_either_layout() {
    for mut map in [Keymap::default(), russian()] {
        for (code, byte) in [
            (A, 1),
            (46, 3),
            (32, 4),
            (44, 26),
            (26, 27),
            (43, 28),
            (27, 29),
        ] {
            assert_eq!(
                typed(&mut map, &[LCTRL], code),
                [byte],
                "Ctrl with key {code}"
            );
        }
        assert_eq!(typed(&mut map, &[LCTRL], 57), [0]);
        assert_eq!(typed(&mut map, &[LCTRL], 14), [8]);
        assert_eq!(typed(&mut map, &[LCTRL, LALT], 46), [0x1b, 3]);
    }
    for (code, byte) in [(4, 0x1b), (5, 0x1c), (6, 0x1d), (8, 0x1f), (9, 0x7f)] {
        assert_eq!(typed(&mut Keymap::default(), &[LCTRL], code), [byte]);
    }
    // A key without a control character writes its own.
    assert_eq!(typed(&mut Keymap::default(), &[LCTRL], 2), b"1");
}

#[test]
fn alt_puts_an_escape_first() {
    let mut map = Keymap::default();
    assert_eq!(typed(&mut map, &[LALT], A), b"\x1ba");
    assert_eq!(typed(&mut map, &[RALT], 28), b"\x1b\r");
    assert_eq!(typed(&mut russian(), &[LALT], A), b"\x1ba");
    assert_eq!(typed(&mut russian(), &[LALT, LSHIFT], 48), b"\x1bB");
}

#[test]
fn named_keys_write_the_sequences_of_xterm() {
    let mut map = Keymap::default();
    let plain: [(u16, &[u8]); 16] = [
        (103, b"\x1b[A"),
        (108, b"\x1b[B"),
        (106, b"\x1b[C"),
        (105, b"\x1b[D"),
        (102, b"\x1b[H"),
        (107, b"\x1b[F"),
        (110, b"\x1b[2~"),
        (111, b"\x1b[3~"),
        (104, b"\x1b[5~"),
        (109, b"\x1b[6~"),
        (59, b"\x1bOP"),
        (62, b"\x1bOS"),
        (63, b"\x1b[15~"),
        (64, b"\x1b[17~"),
        (68, b"\x1b[21~"),
        (88, b"\x1b[24~"),
    ];
    for (code, bytes) in plain {
        assert_eq!(typed(&mut map, &[], code), bytes, "key {code}");
    }
    assert_eq!(typed(&mut map, &[LCTRL], 106), b"\x1b[1;5C");
    assert_eq!(typed(&mut map, &[LSHIFT], 59), b"\x1b[1;2P");
    assert_eq!(typed(&mut map, &[LSHIFT, LALT, LCTRL], 88), b"\x1b[24;8~");
    assert_eq!(typed(&mut map, &[LSHIFT], 15), b"\x1b[Z");
}

#[test]
fn the_keypad_follows_num_lock() {
    let mut map = Keymap::default();
    assert_eq!(text(&mut map, &[], &[71, 76, 83, 98, 96]), "75./\r");
    down(&mut map, 69);
    up(&mut map, 69);
    assert_eq!(typed(&mut map, &[], 72), b"\x1b[A");
    assert_eq!(typed(&mut map, &[], 76), b"\x1b[E");
    assert_eq!(typed(&mut map, &[], 73), b"\x1b[5~");
    assert_eq!(text(&mut map, &[], &[117, 121, 74]), "=,-");
}

#[test]
fn the_cursor_keys_follow_the_mode_of_the_terminal() {
    let mut map = Keymap::default();
    map.set_application_cursor(true);
    map.release_all();
    for (code, letter) in [
        (103, 'A'),
        (108, 'B'),
        (106, 'C'),
        (105, 'D'),
        (102, 'H'),
        (107, 'F'),
    ] {
        assert_eq!(
            typed(&mut map, &[], code),
            format!("\x1bO{letter}").into_bytes(),
            "application cursor keys"
        );
    }
    assert_eq!(typed(&mut map, &[LCTRL], 103), b"\x1b[1;5A");
    assert_eq!(typed(&mut map, &[], 111), b"\x1b[3~");
    map.set_application_cursor(false);
    assert_eq!(typed(&mut map, &[], 103), b"\x1b[A");
}

#[test]
fn the_key_beside_the_left_shift_writes() {
    let mut map = Keymap::default();
    assert_eq!(text(&mut map, &[], &[86]), "<", "the ISO key");
    assert_eq!(text(&mut map, &[LSHIFT], &[86]), ">");
    map.set_layout(Layout::Ru);
    assert_eq!(map.layout(), Layout::Ru);
    assert_eq!(text(&mut map, &[], &[86]), "/");
    assert_eq!(text(&mut map, &[LSHIFT], &[86]), "|");
}

#[test]
fn alt_and_shift_alone_change_the_layout() {
    let mut map = russian();
    // The other order and the other keys change it back.
    down(&mut map, RSHIFT);
    down(&mut map, RALT);
    up(&mut map, RSHIFT);
    up(&mut map, RALT);
    assert_eq!(map.layout(), Layout::Us);
    // With a key between, or with Ctrl, the layout stays.
    assert_eq!(typed(&mut map, &[LALT, LSHIFT], A), b"\x1bA");
    assert_eq!(map.layout(), Layout::Us, "Alt, Shift and a letter");
    for order in [[LCTRL, LALT, LSHIFT], [LALT, LSHIFT, LCTRL]] {
        for m in order {
            down(&mut map, m);
        }
        for m in order {
            up(&mut map, m);
        }
        assert_eq!(map.layout(), Layout::Us, "with Ctrl");
    }
}

#[test]
fn a_held_key_repeats_from_500_ms_at_30_a_second() {
    let mut map = Keymap::default();
    assert_eq!(map.event(Event::key(A, true), 1000).as_slice(), b"a");
    assert_eq!(map.deadline(), Some(1500));
    assert_eq!(map.repeat(1499).as_slice(), b"");
    assert_eq!(map.repeat(1500).as_slice(), b"a");
    assert_eq!(map.deadline(), Some(1533));
    // A late reader gets one.
    assert_eq!(map.repeat(9000).as_slice(), b"a");
    assert_eq!(
        (map.repeat(9000).as_slice(), map.deadline()),
        (&b""[..], Some(9033))
    );
    // Shift taken while it repeats counts.
    map.event(Event::key(LSHIFT, true), 9010);
    assert_eq!(map.repeat(9033).as_slice(), b"A");
}

#[test]
fn a_released_key_repeats_no_more() {
    let mut map = Keymap::default();
    map.event(Event::key(A, true), 0);
    map.event(Event::key(48, true), 100);
    // The release of the key pressed earlier leaves the later one.
    map.event(Event::key(A, false), 200);
    assert_eq!(map.repeat(600).as_slice(), b"b");
    map.event(Event::key(48, false), 700);
    assert_eq!(map.deadline(), None, "a repeat after the release");
    assert_eq!(map.repeat(10_000).as_slice(), b"");
    map.event(Event::key(A, true), 0);
    map.release_all();
    assert_eq!(map.deadline(), None);
}

#[test]
fn other_events_and_unknown_keys_write_nothing() {
    let mut map = Keymap::default();
    for code in 0..=u16::MAX {
        let out = map.event(Event::key(code, true), 0);
        assert!(out.as_slice().len() <= 8);
        map.event(Event::key(code, false), 0);
    }
    let moved = Event {
        kind: 3,
        code: 0,
        value: 1,
    };
    assert_eq!(map.event(moved, 0).as_slice(), b"");
}
