// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The keys of a keyboard as the bytes of a terminal (stafeto#1620 step 4): the codes of
//! `input-event-codes.h` that the input service passes on, the US layout, Shift, Ctrl, Alt and
//! Caps Lock, the keys of the cursor in the sequences of xterm, and the repeat of a held key,
//! which the input service leaves to the receiver.

#![cfg_attr(not(test), no_std)]

/// The pause before a held key repeats, and between repeats.
pub const REPEAT_DELAY_NS: u64 = 500_000_000;
pub const REPEAT_PERIOD_NS: u64 = 33_000_000;

const ESC: u16 = 1;
const BACKSPACE: u16 = 14;
const TAB: u16 = 15;
const ENTER: u16 = 28;
const LEFT_CTRL: u16 = 29;
const LEFT_SHIFT: u16 = 42;
const RIGHT_SHIFT: u16 = 54;
const LEFT_ALT: u16 = 56;
const SPACE: u16 = 57;
const CAPS_LOCK: u16 = 58;
const KEYPAD_ENTER: u16 = 96;
const RIGHT_CTRL: u16 = 97;
const RIGHT_ALT: u16 = 100;

/// The rows of the layout: the code of the first key, its characters and those with Shift.
const ROWS: [(u16, &[u8], &[u8]); 4] = [
    (2, b"1234567890-=", b"!@#$%^&*()_+"),
    (16, b"qwertyuiop[]", b"QWERTYUIOP{}"),
    (30, b"asdfghjkl;'`", b"ASDFGHJKL:\"~"),
    (43, b"\\zxcvbnm,./", b"|ZXCVBNM<>?"),
];

/// The sequences of the keys that are no character.
const SEQUENCES: [(u16, &[u8]); 14] = [
    (103, b"\x1b[A"),
    (108, b"\x1b[B"),
    (106, b"\x1b[C"),
    (105, b"\x1b[D"),
    (102, b"\x1b[H"),
    (107, b"\x1b[F"),
    (104, b"\x1b[5~"),
    (109, b"\x1b[6~"),
    (110, b"\x1b[2~"),
    (111, b"\x1b[3~"),
    (59, b"\x1bOP"),
    (60, b"\x1bOQ"),
    (61, b"\x1bOR"),
    (62, b"\x1bOS"),
];

/// The bytes of one key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bytes {
    data: [u8; 8],
    len: usize,
}

impl Bytes {
    pub fn as_slice(&self) -> &[u8] {
        &self.data[..self.len]
    }

    fn push(&mut self, bytes: &[u8]) {
        self.data[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }
}

#[derive(Default)]
pub struct Keymap {
    /// A bit for the left key and one for the right.
    shift: u8,
    ctrl: u8,
    alt: u8,
    caps: bool,
    /// The key that repeats and the time of its next repeat.
    held: Option<(u16, u64)>,
}

fn side(mask: &mut u8, bit: u8, pressed: bool) {
    if pressed {
        *mask |= bit;
    } else {
        *mask &= !bit;
    }
}

impl Keymap {
    pub const fn new() -> Keymap {
        Keymap {
            shift: 0,
            ctrl: 0,
            alt: 0,
            caps: false,
            held: None,
        }
    }

    /// A key pressed or released at `now`: the bytes it types.
    pub fn key(&mut self, code: u16, pressed: bool, now: u64) -> Option<Bytes> {
        match code {
            LEFT_SHIFT => side(&mut self.shift, 1, pressed),
            RIGHT_SHIFT => side(&mut self.shift, 2, pressed),
            LEFT_CTRL => side(&mut self.ctrl, 1, pressed),
            RIGHT_CTRL => side(&mut self.ctrl, 2, pressed),
            LEFT_ALT => side(&mut self.alt, 1, pressed),
            RIGHT_ALT => side(&mut self.alt, 2, pressed),
            CAPS_LOCK => self.caps ^= pressed,
            _ => {
                if !pressed {
                    self.held = self.held.filter(|&(held, _)| held != code);
                    return None;
                }
                let bytes = self.typed(code)?;
                self.held = Some((code, now + REPEAT_DELAY_NS));
                return Some(bytes);
            }
        }
        None
    }

    /// Events were lost: no key is held, since its release may be among them.
    pub fn forget(&mut self) {
        *self = Keymap {
            caps: self.caps,
            ..Keymap::new()
        };
    }

    /// The time of the next repeat, while a key is held.
    pub fn next_repeat(&self) -> Option<u64> {
        self.held.map(|(_, at)| at)
    }

    /// The bytes of the held key when its repeat is due at `now`: one repeat a call, so that a
    /// late caller types no burst.
    pub fn repeat(&mut self, now: u64) -> Option<Bytes> {
        let (code, at) = self.held?;
        if now < at {
            return None;
        }
        self.held = Some((code, now + REPEAT_PERIOD_NS));
        self.typed(code)
    }

    /// What the key `code` types with the modifiers held now.
    fn typed(&self, code: u16) -> Option<Bytes> {
        let mut bytes = Bytes::default();
        if let Some((_, sequence)) = SEQUENCES.iter().find(|(c, _)| *c == code) {
            bytes.push(sequence);
            return Some(bytes);
        }
        let shift = self.shift != 0;
        let mut byte = match code {
            ESC => 0x1b,
            BACKSPACE => 0x7f,
            TAB => b'\t',
            ENTER | KEYPAD_ENTER => b'\r',
            SPACE => b' ',
            _ => {
                let (plain, shifted, at) = ROWS.iter().find_map(|&(first, plain, shifted)| {
                    let at = usize::from(code.checked_sub(first)?);
                    (at < plain.len()).then_some((plain, shifted, at))
                })?;
                // Caps Lock turns letters alone.
                let upper = shift ^ (self.caps && plain[at].is_ascii_lowercase());
                if upper { shifted[at] } else { plain[at] }
            }
        };
        if self.ctrl != 0 && !cfg!(feature = "break-keymap-ctrl") {
            byte = match byte {
                b'a'..=b'z' | b'A'..=b'Z' | b'['..=b'_' => byte & 0x1f,
                b' ' | b'@' => 0,
                other => other,
            };
        }
        if self.alt != 0 {
            bytes.push(b"\x1b");
        }
        bytes.push(&[byte]);
        Some(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tap(map: &mut Keymap, code: u16) -> Vec<u8> {
        let typed = map.key(code, true, 0).map(|b| b.as_slice().to_vec());
        map.key(code, false, 0);
        typed.unwrap_or_default()
    }

    #[test]
    fn the_layout_types_its_characters() {
        let mut map = Keymap::new();
        let word: Vec<u8> = [18, 46, 35, 24]
            .iter()
            .flat_map(|&c| tap(&mut map, c))
            .collect();
        assert_eq!(word, b"echo");
        assert_eq!(tap(&mut map, 2), b"1");
        assert_eq!(tap(&mut map, 53), b"/");
        assert_eq!(tap(&mut map, 41), b"`");
        assert_eq!(tap(&mut map, ENTER), b"\r");
        assert_eq!(tap(&mut map, BACKSPACE), [0x7f]);
        assert_eq!(tap(&mut map, 103), b"\x1b[A");
        assert_eq!(tap(&mut map, 200), b"");
    }

    #[test]
    fn shift_and_caps_lock() {
        let mut map = Keymap::new();
        tap(&mut map, CAPS_LOCK);
        assert_eq!(tap(&mut map, 30), b"A");
        assert_eq!(tap(&mut map, 2), b"1");
        map.key(RIGHT_SHIFT, true, 0);
        assert_eq!(tap(&mut map, 30), b"a");
        assert_eq!(tap(&mut map, 2), b"!");
        map.key(RIGHT_SHIFT, false, 0);
        assert_eq!(tap(&mut map, 30), b"A");
    }

    #[test]
    fn ctrl_gives_the_control_characters_and_alt_an_escape() {
        let mut map = Keymap::new();
        map.key(LEFT_CTRL, true, 0);
        assert_eq!(tap(&mut map, 46), [3]);
        assert_eq!(tap(&mut map, 32), [4]);
        assert_eq!(tap(&mut map, 26), [0x1b]);
        map.key(LEFT_CTRL, false, 0);
        map.key(LEFT_ALT, true, 0);
        assert_eq!(tap(&mut map, 48), b"\x1bb");
    }

    #[test]
    fn a_held_key_repeats_until_released() {
        let mut map = Keymap::new();
        assert!(map.key(30, true, 100).is_some());
        assert_eq!(map.repeat(100 + REPEAT_DELAY_NS - 1), None);
        let late = 100 + REPEAT_DELAY_NS + 10 * REPEAT_PERIOD_NS;
        assert_eq!(map.repeat(late).unwrap().as_slice(), b"a");
        assert_eq!(map.repeat(late), None);
        assert_eq!(map.next_repeat(), Some(late + REPEAT_PERIOD_NS));
        map.key(30, false, late);
        assert_eq!(map.next_repeat(), None);
        map.key(LEFT_SHIFT, true, 0);
        map.key(30, true, 0);
        map.forget();
        assert_eq!(map.next_repeat(), None);
        assert_eq!(tap(&mut map, 30), b"a");
    }
}
