// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The bytes a program writes, one at a time, so a stream cut at any place gives the same
//! screen. Every field is bounded: a sequence of any length takes no more memory.

use crate::cell::Color;
use crate::screen::{Pen, Screen};

/// The parameters a control sequence keeps; the further ones are dropped.
const PARAMS: usize = 16;
/// The bytes of a string (`ESC ]` and its kin) after which a lost end is given up.
const STRING_MAX: u16 = 4096;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum State {
    #[default]
    Ground,
    Escape,
    /// `ESC` with intermediate bytes, such as `ESC ( B`.
    EscapeMore,
    Control,
    /// A control sequence that is consumed and does nothing.
    Ignore,
    /// The body of an OSC, DCS, SOS, PM or APC string, and whether `ESC` came last in it.
    String {
        escape: bool,
    },
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Parser {
    state: State,
    params: [u16; PARAMS],
    /// The place of the parameter in hand; `PARAMS` and above are dropped.
    at: usize,
    /// The sequence starts with `?`.
    private: bool,
    /// The bytes of the sequence or string so far.
    length: u16,
    /// A UTF-8 form in hand: the bytes still to come, the value and the least value of a
    /// form of its length.
    more: u8,
    value: u32,
    least: u32,
}

impl Screen<'_> {
    /// Takes bytes of the stream until about `budget` cells were rewritten, and returns how
    /// many it took: one byte at least, and the sequence that passes the bound is done whole.
    /// The caller gives the rest again. The answer to a question of the program (`CSI 6 n`)
    /// goes to `reply`.
    ///
    /// A sequence of two bytes rewrites two whole screens (`ESC c`), so the work of a call
    /// is bounded by the cells, whatever the bytes are.
    pub fn feed(&mut self, bytes: &[u8], budget: usize, reply: &mut dyn FnMut(&[u8])) -> usize {
        self.touched = 0;
        let mut taken = 0;
        for &byte in bytes {
            if taken > 0 && self.touched >= budget && !cfg!(feature = "break-text-feed-budget") {
                break;
            }
            self.byte(byte, reply);
            taken += 1;
        }
        if cfg!(feature = "break-text-split") {
            self.parser = Parser::default();
        }
        taken
    }

    fn byte(&mut self, byte: u8, reply: &mut dyn FnMut(&[u8])) {
        if self.parser.more > 0 {
            if byte & 0xc0 == 0x80 {
                self.continuation(byte);
                return;
            }
            self.parser.more = 0;
            self.print(char::REPLACEMENT_CHARACTER);
        }
        if let State::String { escape } = self.parser.state {
            self.string(byte, escape, reply);
            return;
        }
        match byte {
            0x1b => self.parser.state = State::Escape,
            // CAN and SUB end a sequence.
            0x18 | 0x1a => self.parser.state = State::Ground,
            // The other controls act in the middle of a sequence too.
            0x00..=0x1f => self.control(byte),
            0x7f => {}
            _ => match self.parser.state {
                State::Ground => self.text(byte),
                State::Escape => self.escape(byte),
                State::EscapeMore => match byte {
                    0x20..=0x2f => {}
                    0x30..=0x7e => self.parser.state = State::Ground,
                    _ => self.abandon(byte),
                },
                State::Control | State::Ignore => self.sequence(byte, reply),
                State::String { .. } => {}
            },
        }
    }

    /// A byte no sequence holds: the sequence ends and the byte starts text.
    fn abandon(&mut self, byte: u8) {
        self.parser.state = State::Ground;
        self.text(byte);
    }

    fn control(&mut self, byte: u8) {
        match byte {
            0x08 => self.go(self.row, self.col.saturating_sub(1)),
            0x09 => self.tab(),
            0x0a..=0x0c => self.line_feed(),
            0x0d => self.go(self.row, 0),
            _ => {}
        }
    }

    fn text(&mut self, byte: u8) {
        let parser = &mut self.parser;
        match byte {
            0x00..=0x7f => self.print(char::from(byte)),
            0xc0..=0xdf => {
                (parser.more, parser.value, parser.least) = (1, u32::from(byte & 0x1f), 0x80)
            }
            0xe0..=0xef => {
                (parser.more, parser.value, parser.least) = (2, u32::from(byte & 0x0f), 0x800)
            }
            0xf0..=0xf7 => {
                (parser.more, parser.value, parser.least) = (3, u32::from(byte & 0x07), 0x1_0000);
            }
            _ => self.print(char::REPLACEMENT_CHARACTER),
        }
    }

    fn continuation(&mut self, byte: u8) {
        let parser = &mut self.parser;
        parser.value = parser.value << 6 | u32::from(byte & 0x3f);
        parser.more -= 1;
        if parser.more > 0 {
            return;
        }
        let overlong = parser.value < parser.least && !cfg!(feature = "break-text-utf8");
        match char::from_u32(parser.value).filter(|_| !overlong) {
            // The C1 controls print nothing.
            Some('\u{80}'..='\u{9f}') => {}
            Some(c) => self.print(c),
            None => self.print(char::REPLACEMENT_CHARACTER),
        }
    }

    fn escape(&mut self, byte: u8) {
        self.parser.state = State::Ground;
        match byte {
            b'[' => {
                self.parser.state = State::Control;
                self.parser.params = [0; PARAMS];
                self.parser.at = 0;
                self.parser.private = false;
                self.parser.length = 0;
            }
            b']' | b'P' | b'X' | b'^' | b'_' => {
                self.parser.state = State::String { escape: false };
                self.parser.length = 0;
            }
            b'7' => self.save_cursor(),
            b'8' => self.restore_cursor(),
            b'M' => self.reverse_index(),
            b'c' => self.reset(),
            0x20..=0x2f => self.parser.state = State::EscapeMore,
            0x30..=0x7e => {}
            _ => self.abandon(byte),
        }
    }

    fn string(&mut self, byte: u8, escape: bool, reply: &mut dyn FnMut(&[u8])) {
        // `ESC` after `ESC` passes the bound below.
        self.parser.length = self.parser.length.saturating_add(1);
        match byte {
            0x07 | 0x18 | 0x1a => self.parser.state = State::Ground,
            0x1b => self.parser.state = State::String { escape: true },
            // `ESC \` ends the string; `ESC` and another byte start a new sequence.
            _ if escape => {
                self.parser.state = State::Escape;
                if byte == b'\\' {
                    self.parser.state = State::Ground;
                } else {
                    self.byte(byte, reply);
                }
            }
            _ if self.parser.length >= STRING_MAX => self.parser.state = State::Ground,
            _ => {}
        }
    }

    fn sequence(&mut self, byte: u8, reply: &mut dyn FnMut(&[u8])) {
        let parser = &mut self.parser;
        let first = parser.length == 0;
        parser.length = parser.length.saturating_add(1);
        match byte {
            b'0'..=b'9' => {
                if let Some(param) = parser.params.get_mut(parser.at) {
                    *param = param
                        .saturating_mul(10)
                        .saturating_add(u16::from(byte - b'0'));
                }
            }
            b';' => parser.at = (parser.at + 1).min(PARAMS),
            b'?' if first => parser.private = true,
            // Other markers, sub-parameters and intermediate bytes: none of them is taken.
            0x20..=0x3f => parser.state = State::Ignore,
            0x40..=0x7e => {
                let act = parser.state == State::Control;
                parser.state = State::Ground;
                if act {
                    self.command(byte, reply);
                }
            }
            _ => self.abandon(byte),
        }
    }

    fn command(&mut self, byte: u8, reply: &mut dyn FnMut(&[u8])) {
        let params = self.parser.params;
        let first = usize::from(params[0]);
        let n = first.max(1);
        let second = usize::from(params[1]).max(1);
        let (row, col) = (self.row, self.col);
        if self.parser.private {
            let on = byte == b'h';
            if on || byte == b'l' {
                let count = (self.parser.at + 1).min(PARAMS);
                for &mode in &params[..count] {
                    match mode {
                        1 => self.application_cursor = on,
                        7 => self.autowrap = on,
                        25 => self.cursor_shown = on,
                        1049 => self.second_screen(on),
                        _ => {}
                    }
                }
            }
            return;
        }
        match byte {
            b'A' => self.up(n),
            b'B' => self.down(n),
            b'C' => self.go(row, col.saturating_add(n)),
            b'D' => self.go(row, col.saturating_sub(n)),
            b'G' => self.go(row, n - 1),
            b'd' => self.go(n - 1, col),
            b'H' | b'f' => self.go(n - 1, second - 1),
            b'J' => match first {
                0 => {
                    self.erase(row, col, self.cols);
                    self.erase_rows(row + 1, self.rows);
                }
                1 => {
                    self.erase_rows(0, row);
                    self.erase(row, 0, col + 1);
                }
                2 => self.erase_rows(0, self.rows),
                _ => {}
            },
            b'K' => match first {
                0 => self.erase(row, col, self.cols),
                1 => self.erase(row, 0, col + 1),
                2 => self.erase(row, 0, self.cols),
                _ => {}
            },
            b'L' => self.insert_lines(n),
            b'M' => self.delete_lines(n),
            b'P' => self.delete_chars(n),
            b'@' => self.insert_chars(n),
            b'X' => self.erase(row, col, col.saturating_add(n)),
            b'm' => {
                let count = (self.parser.at + 1).min(PARAMS);
                colours(&mut self.pen, &params[..count]);
            }
            b'r' => {
                let bottom = match usize::from(params[1]) {
                    0 => self.rows,
                    bottom => bottom,
                };
                self.region(n - 1, bottom - 1);
            }
            b's' => self.save_cursor(),
            b'u' => self.restore_cursor(),
            b'n' if first == 6 => {
                let mut answer = [0; 16];
                let mut at = 0;
                for part in [(b"\x1b[", self.row + 1), (b";\0", self.col + 1)] {
                    for &b in part.0.iter().filter(|&&b| b != 0) {
                        answer[at] = b;
                        at += 1;
                    }
                    at += decimal(part.1, &mut answer[at..]);
                }
                answer[at] = b'R';
                reply(&answer[..=at]);
            }
            _ => {}
        }
    }
}

/// Writes `value` (below 1000) and returns the digits written.
fn decimal(value: usize, out: &mut [u8]) -> usize {
    let digits = [value / 100 % 10, value / 10 % 10, value % 10];
    let skip = if value >= 100 {
        0
    } else if value >= 10 {
        1
    } else {
        2
    };
    for (place, &digit) in out.iter_mut().zip(&digits[skip..]) {
        *place = b'0' + digit as u8;
    }
    3 - skip
}

/// `CSI ... m`.
fn colours(pen: &mut Pen, params: &[u16]) {
    let mut rest = params.iter().copied();
    while let Some(p) = rest.next() {
        let index = |n: u16| Color::Index(n as u8);
        match p {
            0 => *pen = Pen::default(),
            1 => pen.bold = true,
            4 => pen.underline = true,
            7 => pen.inverse = true,
            22 => pen.bold = false,
            24 => pen.underline = false,
            27 => pen.inverse = false,
            30..=37 => pen.fg = index(p - 30),
            39 => pen.fg = Color::Default,
            40..=47 => pen.bg = index(p - 40),
            49 => pen.bg = Color::Default,
            90..=97 => pen.fg = index(p - 90 + 8),
            100..=107 => pen.bg = index(p - 100 + 8),
            38 | 48 => {
                let mut value = || rest.next().map(|v| v.min(255) as u8);
                let color = match value() {
                    Some(5) => value().map(Color::Index),
                    Some(2) => match (value(), value(), value()) {
                        (Some(r), Some(g), Some(b)) => {
                            Some(Color::Rgb(u32::from_be_bytes([0, r, g, b])))
                        }
                        _ => None,
                    },
                    _ => None,
                };
                // A colour cut short or of an unknown kind ends the list: what follows it
                // cannot be told apart.
                let Some(color) = color else { return };
                if p == 38 {
                    pen.fg = color;
                } else {
                    pen.bg = color;
                }
            }
            _ => {}
        }
    }
}
