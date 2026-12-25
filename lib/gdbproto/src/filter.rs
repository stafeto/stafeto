// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The filter of a serial line, on the developer's machine, between the
//! debugger and a stub whose line carries other text as well: the log and the
//! output of programs. The debugger sees packets alone.
//!
//! The filter ends the acknowledgements on both sides: it acknowledges the
//! debugger's packets itself and gives it no `+` or `-` of the line, whose
//! direction to the device carries nothing else; the one `+` of the stub for
//! a command is dropped, and every other is text. It passes a packet of the
//! line with a good checksum while an answer is due (a command is open, or the
//! program runs) and gives everything else as text. A `$` starts a new packet,
//! so text with one costs nothing. A packet that the line broke is asked for
//! again with `-` once no good one has followed for [`RESEND_MS`]: asked at
//! once, a broken piece of text would bring a second copy of the answer. No
//! command is sent again, since it may have run.

use crate::PACKET_MAX;
use crate::packet::{Framer, Input};

/// How long after a broken packet the filter asks for it again.
pub const RESEND_MS: u64 = 1_000;
/// How long a command that the stub answers at once may stay without an
/// answer.
pub const ANSWER_MS: u64 = 30_000;

/// The bytes of one packet as it is on the wire, at most.
const WIRE_MAX: usize = PACKET_MAX + 8;

/// Where bytes go.
#[derive(Debug, PartialEq, Eq)]
pub enum Out<'a> {
    Device(&'a [u8]),
    Debugger(&'a [u8]),
    /// Text of the line, for the person.
    Text(&'a [u8]),
}

/// A command that must have an answer had none in [`ANSWER_MS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Silent;

/// The answer that is due.
#[derive(Clone, Copy, Debug)]
enum Due {
    Nothing,
    /// A command sent at this moment.
    Answer(u64),
    /// The stop of a resumed program, which takes any time.
    Stop,
}

/// One side of the line as it arrives: the packet so far, and its bytes.
struct Side {
    framer: Framer<PACKET_MAX>,
    wire: [u8; WIRE_MAX],
    len: usize,
}

impl Side {
    const fn new() -> Self {
        Side {
            framer: Framer::new(),
            wire: [0; WIRE_MAX],
            len: 0,
        }
    }

    fn wire(&self) -> &[u8] {
        self.wire.get(..self.len).unwrap_or_default()
    }

    /// False when the packet has no room left.
    fn keep(&mut self, byte: u8) -> bool {
        let Some(slot) = self.wire.get_mut(self.len) else {
            return false;
        };
        *slot = byte;
        self.len += 1;
        true
    }

    fn drop_packet(&mut self) {
        self.len = 0;
        self.framer = Framer::new();
    }
}

pub struct Filter {
    debugger: Side,
    device: Side,
    /// The last packet given to the debugger, for its `-`.
    last: [u8; WIRE_MAX],
    last_len: usize,
    due: Due,
    /// The stub has a command to acknowledge.
    ack: bool,
    /// When the line's first broken packet since the last good one came.
    broken: Option<u64>,
    /// When the packet now on the line started.
    started: u64,
}

impl Filter {
    pub const fn new() -> Self {
        Filter {
            debugger: Side::new(),
            device: Side::new(),
            last: [0; WIRE_MAX],
            last_len: 0,
            due: Due::Nothing,
            ack: false,
            broken: None,
            started: 0,
        }
    }

    /// Takes bytes of the debugger at `now`, in milliseconds.
    pub fn from_debugger(&mut self, bytes: &[u8], now: u64, out: &mut dyn FnMut(Out)) {
        for &byte in bytes {
            if self.debugger.len == 0 && byte != b'$' {
                match byte {
                    3 => out(Out::Device(&[3])),
                    b'-' => {
                        let last = self.last.get(..self.last_len).unwrap_or_default();
                        out(Out::Debugger(last));
                    }
                    _ => {}
                }
                continue;
            }
            if byte == b'$' {
                self.debugger.drop_packet();
            }
            if !self.debugger.keep(byte) {
                self.debugger.drop_packet();
                continue;
            }
            match self.debugger.framer.feed(byte) {
                Input::Packet => {
                    let command = self.debugger.framer.payload();
                    self.due = if resumes(command) {
                        Due::Stop
                    } else if command == b"k" {
                        Due::Nothing
                    } else {
                        Due::Answer(now)
                    };
                    self.broken = None;
                    self.ack = true;
                    out(Out::Debugger(b"+"));
                    out(Out::Device(self.debugger.wire()));
                    self.debugger.len = 0;
                }
                Input::Bad => {
                    out(Out::Debugger(b"-"));
                    self.debugger.len = 0;
                }
                _ => {}
            }
        }
    }

    /// Takes bytes of the line at `now`.
    pub fn from_device(&mut self, bytes: &[u8], now: u64, out: &mut dyn FnMut(Out)) {
        let mut text = 0;
        for (at, &byte) in bytes.iter().enumerate() {
            if self.device.len == 0 && byte != b'$' {
                // Text goes out whole runs at a time, without the stub's
                // acknowledgement.
                if byte == b'+' && core::mem::take(&mut self.ack) {
                    give_text(bytes.get(text..at), out);
                    text = at + 1;
                }
                continue;
            }
            if self.device.len == 0 {
                give_text(bytes.get(text..at), out);
            }
            text = at + 1;
            if byte == b'$' {
                self.give_up(out);
                self.started = now;
            }
            if !self.device.keep(byte) {
                self.broke(now);
                self.give_up(out);
                continue;
            }
            match self.device.framer.feed(byte) {
                Input::Packet => self.packet(out),
                Input::Bad => {
                    self.broke(now);
                    self.give_up(out);
                }
                _ => {}
            }
        }
        give_text(bytes.get(text..), out);
    }

    /// Does what waits for a moment: call it about each 100 ms.
    pub fn tick(&mut self, now: u64, out: &mut dyn FnMut(Out)) -> Result<(), Silent> {
        // A packet that never ended.
        if self.device.len > 0 && now >= self.started.saturating_add(RESEND_MS) {
            self.broke(self.started);
            self.give_up(out);
        }
        if let Due::Answer(sent) = self.due
            && now >= sent.saturating_add(ANSWER_MS)
        {
            self.due = Due::Nothing;
            return Err(Silent);
        }
        if self.broken.is_some_and(|since| {
            let at_once = cfg!(feature = "break-serial-resend-at-once");
            at_once || now >= since.saturating_add(RESEND_MS)
        }) {
            self.broken = None;
            if !matches!(self.due, Due::Nothing) {
                out(Out::Device(b"-"));
            }
        }
        Ok(())
    }

    fn broke(&mut self, now: u64) {
        if !matches!(self.due, Due::Nothing) {
            self.broken.get_or_insert(now);
        }
    }

    /// The packet on the line was none: its bytes are text.
    fn give_up(&mut self, out: &mut dyn FnMut(Out)) {
        if self.device.len > 0 {
            out(Out::Text(self.device.wire()));
        }
        self.device.drop_packet();
    }

    /// A packet with a good checksum came from the line.
    fn packet(&mut self, out: &mut dyn FnMut(Out)) {
        if matches!(self.due, Due::Nothing) {
            self.give_up(out);
            return;
        }
        let payload = self.device.framer.payload();
        // `O` and its hex: text of the program, with the answer still to come.
        if payload.first() != Some(&b'O') || payload == b"OK" {
            self.due = Due::Nothing;
        }
        self.broken = None;
        let wire = self.device.wire();
        if let Some(last) = self.last.get_mut(..wire.len()) {
            last.copy_from_slice(wire);
            self.last_len = wire.len();
        }
        out(Out::Debugger(wire));
        self.device.len = 0;
    }
}

impl Default for Filter {
    fn default() -> Self {
        Self::new()
    }
}

fn give_text(text: Option<&[u8]>, out: &mut dyn FnMut(Out)) {
    if let Some(text) = text
        && !text.is_empty()
    {
        out(Out::Text(text));
    }
}

/// Whether the answer to `command` is the next stop of the program.
fn resumes(command: &[u8]) -> bool {
    matches!(command.first(), Some(b'c' | b'C' | b's' | b'S')) || command.starts_with(b"vCont;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Line {
        filter: Filter,
        debugger: Vec<u8>,
        device: Vec<u8>,
        text: Vec<u8>,
    }

    fn frame(body: &str) -> Vec<u8> {
        let sum = body.bytes().fold(0u8, |s, b| s.wrapping_add(b));
        format!("${body}#{sum:02x}").into_bytes()
    }

    impl Line {
        fn take<'a>(
            debugger: &'a mut Vec<u8>,
            device: &'a mut Vec<u8>,
            text: &'a mut Vec<u8>,
        ) -> impl FnMut(Out) + 'a {
            move |out| match out {
                Out::Debugger(b) => debugger.extend_from_slice(b),
                Out::Device(b) => device.extend_from_slice(b),
                Out::Text(b) => text.extend_from_slice(b),
            }
        }

        fn ask(&mut self, command: &str, now: u64) {
            let mut out = Self::take(&mut self.debugger, &mut self.device, &mut self.text);
            self.filter.from_debugger(&frame(command), now, &mut out);
        }

        fn line(&mut self, bytes: &[u8], now: u64) {
            let mut out = Self::take(&mut self.debugger, &mut self.device, &mut self.text);
            self.filter.from_device(bytes, now, &mut out);
        }

        fn tick(&mut self, now: u64) -> Result<(), Silent> {
            let mut out = Self::take(&mut self.debugger, &mut self.device, &mut self.text);
            self.filter.tick(now, &mut out)
        }

        /// What the debugger got since the last call.
        fn got(&mut self) -> String {
            String::from_utf8(std::mem::take(&mut self.debugger)).unwrap()
        }

        fn sent(&mut self) -> String {
            String::from_utf8(std::mem::take(&mut self.device)).unwrap()
        }

        fn said(&mut self) -> String {
            String::from_utf8(std::mem::take(&mut self.text)).unwrap()
        }
    }

    fn whole(body: &str) -> String {
        String::from_utf8(frame(body)).unwrap()
    }

    #[test]
    fn the_filter_ends_the_acknowledgements_on_both_sides() {
        let mut l = Line::default();
        l.ask("m0,4", 0);
        assert_eq!((l.got(), l.sent()), ("+".into(), whole("m0,4")));
        l.line(b"+", 1);
        l.line(&frame("0011"), 2);
        assert_eq!((l.got(), l.said()), (whole("0011"), String::new()));
        // Another `+` and a `-` are text of the line.
        l.line(b"a+b-c", 3);
        assert_eq!((l.got(), l.said()), (String::new(), "a+b-c".into()));
        // The debugger's acknowledgement stays with the filter.
        l.filter
            .from_debugger(b"+", 3, &mut |out| panic!("{out:?}"));
    }

    /// The first transcript that failed: `%` of a log line with a `#` after it
    /// reads as a notification with a broken checksum.
    #[test]
    fn a_line_with_percent_and_hash_is_text() {
        let mut l = Line::default();
        let noise = "noise + - $ # % line\r\nnoise + - # % line\r\n";
        l.line(noise.as_bytes(), 0);
        assert_eq!((l.got(), l.said()), (String::new(), noise.into()));
        l.ask("qC", 1);
        l.got();
        l.line(noise.as_bytes(), 2);
        l.line(&frame("QC1"), 3);
        assert_eq!(l.got(), whole("QC1"));
        let said = l.said();
        for part in ["noise ", "# % line", " line\r\n"] {
            assert!(said.contains(part), "{said:?}");
        }
        // Nothing is asked for again: the good answer followed.
        l.sent();
        l.tick(5_000).unwrap();
        assert_eq!(l.sent(), "");
    }

    /// The second: a `-` of the text between the answers made the debugger
    /// send its write twice.
    #[test]
    fn a_minus_of_the_text_sends_no_command_twice() {
        let mut l = Line::default();
        l.line(b"Pubkey auth succeeded with ssh-ed25519 key\r\n", 0);
        l.ask("M10,1:00", 1);
        l.line(b"ssh-ed25519 - - -", 2);
        l.line(&frame("OK"), 3);
        assert_eq!(l.got(), format!("+{}", whole("OK")));
        assert_eq!(l.sent(), whole("M10,1:00"));
    }

    #[test]
    fn a_false_packet_is_passed_on_in_no_case() {
        let mut l = Line::default();
        // With no answer due, one with a good checksum too is text.
        l.line(&frame("OK"), 0);
        assert_eq!((l.got(), l.said()), (String::new(), whole("OK")));
        l.ask("M10,1:00", 1);
        l.got();
        l.line(b"noise $OK#00 line", 2);
        assert_eq!(l.got(), "");
        assert_eq!(l.said(), "noise $OK#00 line");
    }

    #[test]
    fn a_broken_answer_is_asked_for_once_after_a_second() {
        let mut l = Line::default();
        l.ask("qC", 0);
        l.sent();
        l.line(b"$QC1#00", 10);
        l.tick(500).unwrap();
        assert_eq!(l.sent(), "");
        l.tick(1_010).unwrap();
        l.tick(3_000).unwrap();
        assert_eq!(l.sent(), "-");
        l.line(&frame("QC1"), 3_100);
        assert_eq!(l.got(), format!("+{}", whole("QC1")));
    }

    #[test]
    fn a_stop_that_the_line_cut_comes_back() {
        let mut l = Line::default();
        l.ask("vCont;c", 0);
        l.sent();
        l.got();
        // The end of the reply is lost in text, and no `#` comes.
        l.line(b"$T05thread:noise", 100);
        l.tick(1_200).unwrap();
        assert_eq!(l.sent(), "-");
        l.line(&frame("T05thread:1;"), 1_300);
        assert_eq!(l.got(), whole("T05thread:1;"));
        // Text of the program while it runs leaves the stop due.
        l.ask("c", 2_000);
        l.got();
        l.line(&frame("O6869"), 2_100);
        l.line(&frame("T05thread:2;"), 2_200);
        assert_eq!(l.got(), whole("O6869") + &whole("T05thread:2;"));
    }

    #[test]
    fn a_command_with_no_answer_ends_in_silence_and_a_resume_waits() {
        let mut l = Line::default();
        l.ask("c", 0);
        l.tick(10 * ANSWER_MS).unwrap();
        // Ctrl-C goes through.
        l.sent();
        l.filter
            .from_debugger(&[3], 0, &mut |out| assert_eq!(out, Out::Device(&[3])));
        l.line(&frame("T02"), 1);
        l.ask("qC", 100);
        l.tick(100 + ANSWER_MS - 1).unwrap();
        assert_eq!(l.tick(100 + ANSWER_MS), Err(Silent));
    }

    #[test]
    fn a_refusal_of_the_debugger_gets_the_last_packet_again() {
        let mut l = Line::default();
        l.ask("qC", 0);
        l.line(&frame("QC1"), 1);
        l.got();
        l.sent();
        let mut again = Vec::new();
        l.filter.from_debugger(b"-", 2, &mut |out| match out {
            Out::Debugger(b) => again.extend_from_slice(b),
            other => panic!("{other:?}"),
        });
        assert_eq!(again, frame("QC1"));
    }

    /// Random text with the characters of the protocol around good answers,
    /// in pieces of random lengths: every answer arrives, in order, once.
    #[test]
    fn random_text_around_the_answers() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let mut l = Line::default();
        let alphabet = b"+-$#%}* az\r\n";
        for round in 0..2_000u64 {
            let now = round * 10;
            let answer = format!("E{:02x}", round % 256);
            l.ask("qC", now);
            let mut bytes = Vec::new();
            for side in 0..2 {
                for _ in 0..next(40) {
                    bytes.push(alphabet[next(alphabet.len() as u64) as usize]);
                }
                if side == 0 {
                    bytes.extend(frame(&answer));
                }
            }
            let mut rest = &bytes[..];
            while !rest.is_empty() {
                let (piece, after) = rest.split_at(1 + next(rest.len() as u64) as usize);
                l.line(piece, now);
                rest = after;
            }
            assert_eq!(l.got(), format!("+{}", whole(&answer)), "{bytes:?}");
            l.said();
        }
    }
}
