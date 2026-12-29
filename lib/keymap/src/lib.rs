// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! From the key events of the input protocol to the bytes a terminal of the
//! xterm family sends: characters of the layouts `us` and `ru` in UTF-8, Ctrl,
//! Alt as a leading ESC, the arrows, the editing and function keys with their
//! modifiers, and the repeat of a held key.
//!
//! The reader of the input service holds a [`Keymap`], gives it each event with
//! the time in milliseconds, writes the bytes to its terminal, and calls
//! [`Keymap::repeat`] at the time [`Keymap::deadline`] names.
//!
//! Alt and Shift pressed together and let go with no other key between them
//! change the layout. Ctrl and Alt take a key by its `us` character in either
//! layout, so the shortcuts of line editors work in both. Neither layout has
//! dead keys or a third level, so the right Alt is a plain Alt; a layout with
//! AltGr changes that. After events were lost (`LOST`) the reader calls
//! [`Keymap::release_all`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod layout;
#[cfg(test)]
mod tests;

use proto_input::{EV_KEY, Event, PRESS, RELEASE};

/// A key starts to repeat after this long, in milliseconds.
pub const DELAY: u64 = 500;
/// The time between two repeats: 30 a second.
pub const PERIOD: u64 = 33;

/// The longest run of bytes of one key.
const ROOM: usize = 8;

/// The bytes of one key, none for a key that writes nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bytes {
    bytes: [u8; ROOM],
    length: usize,
}

impl Bytes {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.length]
    }

    fn push(&mut self, byte: u8) {
        if let Some(place) = self.bytes.get_mut(self.length) {
            *place = byte;
            self.length += 1;
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Layout {
    #[default]
    Us,
    Ru,
}

const ESC: u8 = 0x1b;

/// The modifier keys, one bit each: left and right Shift, Ctrl and Alt.
const MODIFIERS: [u16; 6] = [42, 54, 29, 97, 56, 100];
const SHIFT: u8 = 0b00_0011;
const CTRL: u8 = 0b00_1100;
const ALT: u8 = 0b11_0000;
const CAPS_LOCK: u16 = 58;
const NUM_LOCK: u16 = 69;

/// What a key that writes no character of a layout sends.
#[derive(Clone, Copy)]
enum Named {
    Byte(u8),
    /// `ESC [ letter`, with `1 ; modifiers` when a modifier is held.
    Cursor(u8),
    /// `ESC O letter`, with `ESC [ 1 ; modifiers letter` when one is held.
    Function(u8),
    /// `ESC [ number ~`, with `; modifiers` when one is held.
    Tilde(u8),
}

fn named(code: u16) -> Option<Named> {
    use Named::{Byte, Cursor, Function, Tilde};
    Some(match code {
        1 => Byte(ESC),
        14 => Byte(0x7f),
        15 => Byte(b'\t'),
        28 | 96 => Byte(b'\r'),
        57 => Byte(b' '),
        103 => Cursor(b'A'),
        108 => Cursor(b'B'),
        106 => Cursor(b'C'),
        105 => Cursor(b'D'),
        102 => Cursor(b'H'),
        107 => Cursor(b'F'),
        110 => Tilde(2),
        111 => Tilde(3),
        104 => Tilde(5),
        109 => Tilde(6),
        59..=62 => Function(b'P' + (code - 59) as u8),
        63 => Tilde(15),
        64..=66 => Tilde(17 + (code - 64) as u8),
        67..=68 => Tilde(20 + (code - 67) as u8),
        87..=88 => Tilde(23 + (code - 87) as u8),
        _ => return None,
    })
}

/// The keypad: the character with Num Lock and what the key sends without.
fn keypad(code: u16) -> Option<(u8, Option<Named>)> {
    use Named::{Cursor, Tilde};
    Some(match code {
        71 => (b'7', Some(Cursor(b'H'))),
        72 => (b'8', Some(Cursor(b'A'))),
        73 => (b'9', Some(Tilde(5))),
        75 => (b'4', Some(Cursor(b'D'))),
        76 => (b'5', Some(Cursor(b'E'))),
        77 => (b'6', Some(Cursor(b'C'))),
        79 => (b'1', Some(Cursor(b'F'))),
        80 => (b'2', Some(Cursor(b'B'))),
        81 => (b'3', Some(Tilde(6))),
        82 => (b'0', Some(Tilde(2))),
        83 => (b'.', Some(Tilde(3))),
        55 => (b'*', None),
        74 => (b'-', None),
        78 => (b'+', None),
        98 => (b'/', None),
        117 => (b'=', None),
        121 => (b',', None),
        _ => return None,
    })
}

/// The control character of the `us` character of a key with Ctrl.
fn control(c: char) -> Option<u8> {
    if cfg!(feature = "break-ctrl-map") {
        return None;
    }
    Some(match c {
        'a'..='z' => c as u8 - b'a' + 1,
        '[' => ESC,
        '\\' => 0x1c,
        ']' => 0x1d,
        '2' => 0,
        '3' => ESC,
        '4' => 0x1c,
        '5' => 0x1d,
        '6' => 0x1e,
        '7' | '-' | '/' => 0x1f,
        '8' => 0x7f,
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug)]
pub struct Keymap {
    layout: Layout,
    /// The modifier keys held, a bit for each of [`MODIFIERS`].
    held: u8,
    caps: bool,
    num: bool,
    /// The terminal asked for the application cursor keys (DECCKM).
    application: bool,
    /// Alt and Shift are down and no other key has been.
    toggle: bool,
    /// The key that repeats and the time of its next repeat.
    repeat: Option<(u16, u64)>,
}

impl Default for Keymap {
    fn default() -> Self {
        Keymap {
            layout: Layout::Us,
            held: 0,
            caps: false,
            num: true,
            application: false,
            toggle: false,
            repeat: None,
        }
    }
}

impl Keymap {
    pub fn layout(&self) -> Layout {
        self.layout
    }

    pub fn set_layout(&mut self, layout: Layout) {
        self.layout = layout;
    }

    /// The application cursor mode of the terminal, which it sets on
    /// `ESC [ ? 1 h` and clears on `ESC [ ? 1 l`: the arrows, Home and End
    /// without modifiers then send `ESC O letter`.
    pub fn set_application_cursor(&mut self, on: bool) {
        self.application = on;
    }

    /// Forgets the keys held, after lost events or a new focus. The layout,
    /// the locks and the cursor mode stay.
    pub fn release_all(&mut self) {
        self.held = 0;
        self.toggle = false;
        self.repeat = None;
    }

    /// Takes an event at the time `now` and gives the bytes to write.
    pub fn event(&mut self, event: Event, now: u64) -> Bytes {
        let none = Bytes::default();
        if event.kind != EV_KEY || !matches!(event.value, PRESS | RELEASE) {
            return none;
        }
        let (code, pressed) = (event.code, event.value == PRESS);
        if let Some(bit) = MODIFIERS.iter().position(|&m| m == code) {
            self.modifier(1 << bit, pressed);
            return none;
        }
        if !pressed {
            if self.repeat.is_some_and(|(held, _)| held == code)
                && !cfg!(feature = "break-repeat-after-release")
            {
                self.repeat = None;
            }
            return none;
        }
        if !cfg!(feature = "break-toggle-after-key") {
            self.toggle = false;
        }
        match code {
            CAPS_LOCK => self.caps = !self.caps,
            NUM_LOCK => self.num = !self.num,
            _ => {}
        }
        let bytes = self.bytes(code);
        // The key pressed last is the one that repeats.
        self.repeat = (bytes.length != 0).then(|| (code, now.saturating_add(DELAY)));
        bytes
    }

    fn modifier(&mut self, bit: u8, pressed: bool) {
        let both = |held: u8| held & ALT != 0 && held & SHIFT != 0;
        if pressed {
            self.held |= bit;
            // Ctrl is another key: it spoils the change of layout.
            self.toggle = both(self.held) && self.held & CTRL == 0;
        } else {
            self.held &= !bit;
            if self.toggle && !both(self.held) {
                self.toggle = false;
                self.layout = match self.layout {
                    Layout::Us => Layout::Ru,
                    Layout::Ru => Layout::Us,
                };
            }
        }
    }

    /// The time of the next repeat.
    pub fn deadline(&self) -> Option<u64> {
        self.repeat.map(|(_, at)| at)
    }

    /// The bytes of a repeat that is due at `now`. A reader that comes late
    /// gets one repeat for the time it missed.
    pub fn repeat(&mut self, now: u64) -> Bytes {
        match self.repeat {
            Some((code, at)) if at <= now => {
                let next = at.saturating_add(PERIOD);
                let next = if next <= now {
                    now.saturating_add(PERIOD)
                } else {
                    next
                };
                self.repeat = Some((code, next));
                self.bytes(code)
            }
            _ => Bytes::default(),
        }
    }

    /// The bytes of a key pressed with the modifiers and locks as they are.
    fn bytes(&self, code: u16) -> Bytes {
        let mut out = Bytes::default();
        let shift = self.held & SHIFT != 0;
        let ctrl = self.held & CTRL != 0;
        let alt = self.held & ALT != 0;
        let key = match keypad(code) {
            Some((character, other)) => match other {
                Some(other) if !self.num => Some(other),
                _ => {
                    if alt {
                        out.push(ESC);
                    }
                    out.push(character);
                    return out;
                }
            },
            None => named(code),
        };
        if let Some(named) = key {
            let modifiers = 1 + u8::from(shift) + 2 * u8::from(alt) + 4 * u8::from(ctrl);
            match named {
                Named::Byte(byte) => {
                    if alt {
                        out.push(ESC);
                    }
                    match byte {
                        b'\t' if shift => {
                            for b in [ESC, b'[', b'Z'] {
                                out.push(b);
                            }
                        }
                        0x7f if ctrl => out.push(0x08),
                        b' ' if ctrl => out.push(0),
                        byte => out.push(byte),
                    }
                }
                Named::Cursor(letter) | Named::Function(letter) => {
                    out.push(ESC);
                    if modifiers == 1 {
                        let application = self.application && !cfg!(feature = "break-cursor-mode");
                        out.push(match named {
                            Named::Function(_) => b'O',
                            _ if application => b'O',
                            _ => b'[',
                        });
                    } else {
                        for b in [b'[', b'1', b';', b'0' + modifiers] {
                            out.push(b);
                        }
                    }
                    out.push(letter);
                }
                Named::Tilde(number) => {
                    out.push(ESC);
                    out.push(b'[');
                    if number >= 10 {
                        out.push(b'0' + number / 10);
                    }
                    out.push(b'0' + number % 10);
                    if modifiers != 1 {
                        out.push(b';');
                        out.push(b'0' + modifiers);
                    }
                    out.push(b'~');
                }
            }
            return out;
        }
        let Some(place) = layout::place(code) else {
            return out;
        };
        // Ctrl and Alt take the key by its `us` character, whatever the layout.
        let (plain, shifted) = match self.layout {
            Layout::Ru if !alt && !ctrl => layout::RU[place],
            _ => layout::US[place],
        };
        let byte = if ctrl {
            control(layout::US[place].0)
        } else {
            None
        };
        if alt {
            out.push(ESC);
        }
        if let Some(byte) = byte {
            out.push(byte);
            return out;
        }
        let letter = plain.is_alphabetic();
        let caps = self.caps && (letter || cfg!(feature = "break-caps-on-digits"));
        let character = if shift != caps { shifted } else { plain };
        let mut utf8 = [0; 4];
        for &b in character.encode_utf8(&mut utf8).as_bytes() {
            out.push(b);
        }
        out
    }
}
