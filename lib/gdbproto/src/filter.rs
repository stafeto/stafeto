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
//! command is sent again, since it may have run. The waits before the repeats
//! differ ([`RESEND_STEP_MS`]): a line that logs at a steady period would
//! otherwise break every copy, each at the same point of the period.
//!
//! An answer that was only late comes twice after such a `-`. So before the
//! command that follows a `-`, the filter sends a query of its own with a
//! number never used before ([`SYNC`]). The stub answers in order, so every
//! copy that was on its way arrives before the answer to the query, and is
//! dropped; then the command goes on. The query changes nothing and is the one
//! command the filter repeats.

use crate::PACKET_MAX;
use crate::packet::{Framer, Input};

/// How long after a broken packet the filter asks for it again.
pub const RESEND_MS: u64 = 1_000;
/// What the wait grows by from one `-` to the next: [`RESEND_MS`], one step
/// more, two steps more, and over again until a good packet comes.
pub const RESEND_STEP_MS: u64 = 370;
/// How long a command that the stub answers at once may stay without an
/// answer.
pub const ANSWER_MS: u64 = 30_000;
/// The query of the barrier after a `-`; the stub answers [`SYNCED`] and the
/// number.
pub const SYNC: &[u8] = b"qStafetoSync:";
pub const SYNCED: &[u8] = b"sync:";
/// How long the answer to the query may take before it is sent again, and how
/// many times it is sent.
pub const SYNC_MS: u64 = 5_000;
pub const SYNC_TRIES: u32 = 6;

/// The bytes of one packet as it is on the wire, at most.
const WIRE_MAX: usize = PACKET_MAX + 8;
/// The bytes of an empty packet on the wire.
const EMPTY: usize = 4;

/// Where bytes go.
#[derive(Debug, PartialEq, Eq)]
pub enum Out<'a> {
    Device(&'a [u8]),
    Debugger(&'a [u8]),
    /// Text of the line, for the person.
    Text(&'a [u8]),
}

/// Why the session cannot go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lost {
    /// A command that must have an answer had none in [`ANSWER_MS`], or the
    /// barrier none after [`SYNC_TRIES`] queries.
    NoAnswer,
    /// The stub does not know the query of the barrier.
    OtherVersion,
}

/// The answer that is due.
#[derive(Clone, Copy, Debug)]
enum Due {
    Nothing,
    /// A command sent at this moment.
    Answer(u64),
    /// The stop of a resumed program, which takes any time.
    Stop,
    /// The answer to the barrier's query; a command waits behind it.
    Barrier(Barrier),
}

#[derive(Clone, Copy, Debug)]
struct Barrier {
    /// The number of the first query of this barrier.
    first: u32,
    /// When the last one went.
    sent: u64,
    tries: u32,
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
    /// The repeats asked for since the last good packet of the line.
    repeats: u32,
    /// When the packet now on the line started.
    started: u64,
    /// A `-` went to the line since the last barrier.
    asked: bool,
    /// The command that waits behind the barrier.
    held: [u8; WIRE_MAX],
    held_len: usize,
    /// An interrupt that came after that command.
    interrupt: bool,
    /// The number of the next query.
    number: u32,
    other_version: bool,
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
            repeats: 0,
            started: 0,
            asked: false,
            held: [0; WIRE_MAX],
            held_len: 0,
            interrupt: false,
            number: 0,
            other_version: false,
        }
    }

    /// Takes bytes of the debugger at `now`, in milliseconds.
    pub fn from_debugger(&mut self, bytes: &[u8], now: u64, out: &mut dyn FnMut(Out)) {
        for &byte in bytes {
            if self.debugger.len == 0 && byte != b'$' {
                match byte {
                    3 if matches!(self.due, Due::Barrier(_)) => self.interrupt = true,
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
                    out(Out::Debugger(b"+"));
                    let len = self.debugger.len;
                    if let (Some(held), Some(wire)) =
                        (self.held.get_mut(..len), self.debugger.wire.get(..len))
                    {
                        held.copy_from_slice(wire);
                        self.held_len = len;
                    }
                    self.debugger.len = 0;
                    if self.asked && !cfg!(feature = "break-serial-no-barrier") {
                        let first = match self.due {
                            Due::Barrier(barrier) => barrier.first,
                            _ => self.number,
                        };
                        self.query(first, 1, now, out);
                    } else {
                        self.forward(now, out);
                    }
                }
                Input::Bad => {
                    out(Out::Debugger(b"-"));
                    self.debugger.len = 0;
                }
                _ => {}
            }
        }
    }

    /// Sends the command that was held, and waits for what answers it.
    fn forward(&mut self, now: u64, out: &mut dyn FnMut(Out)) {
        let wire = self.held.get(..self.held_len).unwrap_or_default();
        let command = wire.get(1..).unwrap_or_default();
        self.due = if resumes(command) {
            Due::Stop
        } else if command.starts_with(b"k#") {
            Due::Nothing
        } else {
            Due::Answer(now)
        };
        self.broken = None;
        self.ack = true;
        out(Out::Device(wire));
        if core::mem::take(&mut self.interrupt) {
            out(Out::Device(&[3]));
        }
    }

    /// Sends a query of the barrier with a number of its own.
    fn query(&mut self, first: u32, tries: u32, now: u64, out: &mut dyn FnMut(Out)) {
        let number = self.number;
        self.number = number.wrapping_add(1);
        let digits = core::array::from_fn::<u8, 8, _>(|n| hex((number >> (4 * (7 - n))) as u8));
        let body = || SYNC.iter().chain(&digits).copied();
        let sum = body().fold(0u8, u8::wrapping_add);
        let end = [b'#', hex(sum >> 4), hex(sum)];
        let mut wire = [0; SYNC.len() + 12];
        let mut len = 0;
        for (slot, byte) in wire
            .iter_mut()
            .zip(b"$".iter().copied().chain(body()).chain(end))
        {
            *slot = byte;
            len += 1;
        }
        self.due = Due::Barrier(Barrier {
            first,
            sent: now,
            tries,
        });
        self.broken = None;
        self.ack = true;
        out(Out::Device(wire.get(..len).unwrap_or_default()));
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
                Input::Packet => self.packet(now, out),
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
    pub fn tick(&mut self, now: u64, out: &mut dyn FnMut(Out)) -> Result<(), Lost> {
        if core::mem::take(&mut self.other_version) {
            self.due = Due::Nothing;
            return Err(Lost::OtherVersion);
        }
        // The deliberate break `break-serial-fixed-resend` waits the same each time.
        let wait = if cfg!(feature = "break-serial-fixed-resend") {
            RESEND_MS
        } else {
            RESEND_MS + RESEND_STEP_MS * u64::from(self.repeats % 3)
        };
        // A packet that never ended.
        if self.device.len > 0 && now >= self.started.saturating_add(RESEND_MS) {
            self.broke(self.started);
            self.give_up(out);
        }
        if let Due::Answer(sent) = self.due
            && now >= sent.saturating_add(ANSWER_MS)
        {
            self.due = Due::Nothing;
            return Err(Lost::NoAnswer);
        }
        let due_again = self.broken.is_some_and(|since| {
            let at_once = cfg!(feature = "break-serial-resend-at-once");
            at_once || now >= since.saturating_add(wait)
        });
        // A query of the barrier is sent again itself, never asked for.
        if let Due::Barrier(barrier) = self.due {
            if due_again || now >= barrier.sent.saturating_add(SYNC_MS) {
                if barrier.tries >= SYNC_TRIES {
                    self.due = Due::Nothing;
                    return Err(Lost::NoAnswer);
                }
                self.repeats = self.repeats.wrapping_add(u32::from(due_again));
                self.query(barrier.first, barrier.tries + 1, now, out);
            }
        } else if due_again {
            self.broken = None;
            if !matches!(self.due, Due::Nothing) {
                self.asked = true;
                self.repeats = self.repeats.wrapping_add(1);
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
    fn packet(&mut self, now: u64, out: &mut dyn FnMut(Out)) {
        self.repeats = 0;
        let payload = self.device.framer.payload();
        // An answer to a query of a barrier is for the filter alone: the
        // current barrier's ends it, any other is late and dropped.
        if let Some(digits) = payload.strip_prefix(SYNCED) {
            let number = core::str::from_utf8(digits)
                .ok()
                .and_then(|d| u32::from_str_radix(d, 16).ok());
            match (self.due, number) {
                (Due::Barrier(barrier), Some(n)) if (barrier.first..self.number).contains(&n) => {
                    self.device.drop_packet();
                    self.asked = false;
                    self.forward(now, out);
                }
                _ => self.give_up(out),
            }
            return;
        }
        match self.due {
            Due::Nothing => {
                self.give_up(out);
                return;
            }
            // Before the barrier's answer every other packet is a copy. An
            // empty one, when the last answer was none, comes from a stub
            // that does not know the query.
            Due::Barrier(_) => {
                self.other_version |= payload.is_empty() && self.last_len != EMPTY;
                self.give_up(out);
                return;
            }
            Due::Answer(_) | Due::Stop => {}
        }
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

fn hex(nibble: u8) -> u8 {
    let n = nibble & 0xf;
    if n < 10 { b'0' + n } else { b'a' + n - 10 }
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

        fn tick(&mut self, now: u64) -> Result<(), Lost> {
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

    /// The device logs once a second, and a line of the log breaks each copy
    /// of the answer that is sent within 50 ms of it.
    #[test]
    fn an_answer_among_a_line_each_second_arrives() {
        let noisy = |at: u64| (at % 1_000).min(1_000 - at % 1_000) <= 50;
        let copy = |now: u64| {
            let mut copy = frame("0011");
            if noisy(now) {
                copy[1] = b'x';
            }
            copy
        };
        let mut l = Line::default();
        l.ask("m0,4", 0);
        l.got();
        l.sent();
        l.line(&copy(0), 0);
        for now in (0..=ANSWER_MS).step_by(100) {
            l.tick(now).unwrap();
            if l.sent() == "-" {
                l.line(&copy(now), now);
            }
            if l.got() == whole("0011") {
                return;
            }
        }
        panic!("no good copy of the answer");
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
        // Text of the program while it runs leaves the stop due. The `-` above
        // makes the next command wait for a barrier.
        l.ask("c", 2_000);
        l.sent();
        l.line(&frame("sync:00000000"), 2_050);
        assert_eq!(l.sent(), whole("c"));
        l.got();
        l.line(&frame("O6869"), 2_100);
        l.line(&frame("T05thread:2;"), 2_200);
        assert_eq!(l.got(), whole("O6869") + &whole("T05thread:2;"));
    }

    /// A filter whose line made it ask again for an answer that was only
    /// late: it got `answer` once.
    fn late(answer: &str) -> Line {
        let mut l = Line::default();
        l.ask("m0,1", 0);
        l.line(b"noise $x#00", 10);
        l.tick(10 + RESEND_MS).unwrap();
        l.line(&frame(answer), 2_000);
        assert_eq!(l.got(), format!("+{}", whole(answer)));
        assert!(l.sent().ends_with('-'));
        l.said();
        l
    }

    const FIRST: &str = "qStafetoSync:00000000";

    #[test]
    fn a_second_copy_before_the_next_command_is_text() {
        let mut l = late("11");
        l.line(&frame("11"), 2_100);
        assert_eq!((l.got(), l.said()), (String::new(), whole("11")));
        l.ask("m1,1", 2_200);
        assert_eq!((l.got(), l.sent()), ("+".into(), whole(FIRST)));
    }

    #[test]
    fn a_second_copy_after_the_next_command_is_not_its_answer() {
        // The second copy is equal to the true answer of the next command,
        // and in the other case differs from it.
        for next in ["22", "11"] {
            let mut l = late("11");
            l.ask("m1,1", 2_200);
            l.sent();
            l.line(&frame("11"), 2_300);
            assert_eq!((l.got(), l.sent()), ("+".into(), String::new()));
            l.line(&frame("sync:00000000"), 2_400);
            assert_eq!(l.sent(), whole("m1,1"));
            l.line(&frame(next), 2_500);
            assert_eq!(l.got(), whole(next));
            // The barrier is over: the command after it goes straight on.
            l.ask("m2,1", 2_600);
            assert_eq!(l.sent(), whole("m2,1"));
        }
    }

    #[test]
    fn a_damaged_answer_of_the_barrier_brings_a_new_number() {
        let mut l = late("11");
        l.ask("m1,1", 3_000);
        l.got();
        l.sent();
        l.line(b"$sync:00000000#00", 3_100);
        l.tick(3_100 + RESEND_MS).unwrap();
        assert_eq!(l.sent(), whole("qStafetoSync:00000001"));
        // The newer number ends the barrier; the older one late is dropped.
        l.line(&frame("sync:00000001"), 4_200);
        assert_eq!(l.sent(), whole("m1,1"));
        l.line(&frame("sync:00000000"), 4_300);
        assert_eq!(l.got(), "");
        l.line(&frame("22"), 4_400);
        assert_eq!(l.got(), whole("22"));
    }

    #[test]
    fn an_interrupt_behind_a_held_resume_follows_it() {
        let mut l = late("11");
        l.ask("c", 3_000);
        l.sent();
        l.filter
            .from_debugger(&[3], 3_001, &mut |out| panic!("{out:?}"));
        l.line(&frame("sync:00000000"), 3_100);
        assert_eq!(l.sent(), whole("c") + "\u{3}");
    }

    #[test]
    fn a_barrier_with_no_answer_ends_the_session() {
        let mut l = late("11");
        l.ask("m1,1", 0);
        for n in 1..SYNC_TRIES {
            l.tick(u64::from(n) * SYNC_MS).unwrap();
        }
        assert_eq!(l.tick(u64::from(SYNC_TRIES) * SYNC_MS), Err(Lost::NoAnswer));
        let mut l = late("11");
        l.ask("m1,1", 3_000);
        l.line(&frame(""), 3_100);
        assert_eq!(l.tick(3_200), Err(Lost::OtherVersion));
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
        assert_eq!(l.tick(100 + ANSWER_MS), Err(Lost::NoAnswer));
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
