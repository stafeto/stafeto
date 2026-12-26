// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The output of the driver (spec 13.5): two streams of bytes, the
//! clients' in a ring of TX_RING bytes and the kernel log's in a ring of
//! LOG_RING bytes that holds the text of several batches, go out to the port as one, a line at a time. A stream whose
//! line has begun goes on with it while it has bytes; at the start of a
//! line the log goes first. When the line of one stream stops for want of
//! bytes and the other has some, a CR LF ends it and the other goes on;
//! the part of a line of the clients cut short this way, up to REPEAT_MAX
//! bytes, goes out again once the log has ended its line and has no more.
//! A CR goes before each LF of a client's WRITE. The bytes of WRITE_SOME,
//! those of the terminal service, go out as they are: the terminal's
//! output processing (OPOST, ONLCR; XBD 11.2.3) made them; an LF among them
//! still ends the line for the turns with the log. The bytes of WRITE_STREAM
//! go out as they are and once: they are a stream that a program reads back,
//! such as the packets of a debugger, where a part written again is a part
//! said twice. A line cut short that holds them does not go out again from
//! its start to their end.

/// The bytes of the ring of the clients.
pub const TX_RING: usize = 4096;
/// The bytes of the text of one batch of the log at most: twelve records,
/// each putting out console_line::RECORD_OUT bytes at most, and the line
/// of the records lost (uart::log::LOST_LINE).
pub const LOG_BYTES: usize = 12 * console_line::RECORD_OUT + crate::log::LOST_LINE;
/// The bytes of the ring of the log's text: what the driver has taken from
/// the kernel's rings and has not put out, about 250 lines. A batch is
/// taken only while LOG_BYTES of it are free.
pub const LOG_RING: usize = 16 * 1024;
/// The longest part of a line of the clients that goes out again.
pub const REPEAT_MAX: usize = 128;

/// Where the output stands in its line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    /// At the start of a line.
    Start,
    /// Inside a line of the clients.
    Client,
    /// Inside a line of the log.
    Log,
}

/// The output: the ring of the clients, the text of the log, and where
/// the line stands.
pub struct Output {
    #[cfg(feature = "mirror")]
    pub mirror: Option<&'static mut crate::mirror::Capture>,
    submitted: u64,
    fence: Option<u64>,
    ring: [u8; TX_RING],
    ring_start: usize,
    ring_len: usize,
    log: [u8; LOG_RING],
    log_start: usize,
    log_len: usize,
    /// The bytes of the log that go before the waiting client bytes: the
    /// log text queued when they came, at most LOG_BYTES of it. Log text
    /// that comes later goes after them, so a client's line and the log
    /// lines of the kernel keep the order they were written in, and a client
    /// waits for a bounded part of the log, whatever stream follows.
    log_owed: usize,
    at: At,
    /// Bytes that go before all others: the CR LF that ends a line cut
    /// short, the LF after the CR of a newline.
    pending: &'static [u8],
    pending_client: bool,
    last_flush: Option<(u64, u64)>,
    /// The part of the line of the clients that went out since its start,
    /// up to REPEAT_MAX bytes; `long` once more went.
    line: [u8; REPEAT_MAX],
    line_len: usize,
    long: bool,
    /// The log cut a line of the clients short: it goes out again once the
    /// log has no more bytes.
    cut: bool,
    /// The bytes of `line` that went out again so far, while they go.
    repeat: Option<usize>,
    /// One bit for each byte of the ring: it came with WRITE_SOME and goes
    /// out as it is.
    raw: [u8; TX_RING / 8],
    /// One bit for each byte of the ring: it came with WRITE_STREAM and is
    /// never written again.
    stream: [u8; TX_RING / 8],
}

impl Output {
    /// An empty output at the start of a line.
    pub const fn new() -> Output {
        Output {
            #[cfg(feature = "mirror")]
            mirror: None,
            submitted: 0,
            fence: None,
            ring: [0; TX_RING],
            ring_start: 0,
            ring_len: 0,
            log: [0; LOG_RING],
            log_start: 0,
            log_len: 0,
            log_owed: 0,
            at: At::Start,
            pending: &[],
            pending_client: false,
            last_flush: None,
            line: [0; REPEAT_MAX],
            line_len: 0,
            long: false,
            cut: false,
            repeat: None,
            raw: [0; TX_RING / 8],
            stream: [0; TX_RING / 8],
        }
    }

    /// The bytes of the clients the ring has room for.
    pub fn room(&self) -> usize {
        TX_RING - self.ring_len
    }

    /// No accepted client bytes or already formed client continuation remain.
    pub fn clients_empty(&self) -> bool {
        self.ring_len == 0 && self.pending.is_empty() && self.repeat.is_none() && !self.cut
    }

    /// The position of the next original client byte, modulo 2^64.
    pub fn submitted(&self) -> u64 {
        self.submitted
    }

    /// The position after all client bytes currently held in the ring.
    pub fn target(&self) -> u64 {
        self.submitted.wrapping_add(self.ring_len as u64)
    }

    /// Hold new hardware loads at this captured client prefix.
    pub fn fence(&mut self, target: Option<u64>) {
        self.fence = target;
    }

    /// All original bytes of the prefix and its translated LF were loaded.
    pub fn at_fence(&self) -> bool {
        self.fence == Some(self.submitted)
            && self.pending.is_empty()
            && self.repeat.is_none()
            && !self.cut
            && !(self.at == At::Log && self.log_has())
    }

    /// The existing log batch finishes before another batch is taken.
    pub fn accepts_log(&self) -> bool {
        self.fence.is_none()
    }

    /// Puts `bytes` of a client into the ring, all or none: false, with
    /// nothing taken, when they do not fit.
    pub fn put(&mut self, bytes: &[u8]) -> bool {
        self.put_as(bytes, false, false)
    }

    /// `put` of the bytes of WRITE_SOME, which go out as they are.
    pub fn put_raw(&mut self, bytes: &[u8]) -> bool {
        self.put_as(bytes, true, false)
    }

    /// `put` of the bytes of WRITE_STREAM, which go out as they are and once.
    pub fn put_stream(&mut self, bytes: &[u8]) -> bool {
        self.put_as(bytes, true, true)
    }

    fn put_as(&mut self, bytes: &[u8], raw: bool, stream: bool) -> bool {
        if bytes.len() > self.room() {
            return false;
        }
        if self.ring_len == 0 {
            // Bytes that find no other waiting: the log text queued now goes
            // before them, what comes later after them.
            self.log_owed = self.log_len.min(LOG_BYTES);
        }
        // In one or two runs of the ring, a copy and the bits of each.
        let mut done = 0;
        while done < bytes.len() {
            let at = (self.ring_start + self.ring_len) % TX_RING;
            let n = (bytes.len() - done).min(TX_RING - at);
            self.ring[at..at + n].copy_from_slice(&bytes[done..done + n]);
            #[cfg(feature = "mirror")]
            if let Some(m) = &mut self.mirror {
                m.client[at..at + n].fill(crate::mirror::now());
            }
            mark(&mut self.raw, at, n, raw);
            mark(&mut self.stream, at, n, stream);
            self.ring_len += n;
            done += n;
        }
        true
    }

    /// The bytes of the clients in the ring go unsent, as if the port took
    /// them: for a stand-in of the driver whose port sends at once (the
    /// measure of the terminal service's steps, tests/tty).
    pub fn discard_clients(&mut self) {
        self.submitted = self.submitted.wrapping_add(self.ring_len as u64);
        self.ring_start = (self.ring_start + self.ring_len) % TX_RING;
        self.ring_len = 0;
    }

    /// Discard the captured software queue and client continuation once.
    /// The submitted position and kernel-log continuation remain unchanged.
    pub fn flush_clients(
        &mut self,
        label: u64,
        nonce: u64,
    ) -> Result<Option<usize>, proto_wire::Status> {
        if nonce == 0 {
            return Err(proto_wire::Status::BadSize);
        }
        if self.last_flush == Some((label, nonce)) {
            return Ok(None);
        }
        let removed = self.ring_len;
        self.ring_start = (self.ring_start + removed) % TX_RING;
        self.ring_len = 0;
        if self.pending_client {
            self.pending = &[];
        }
        self.line_len = 0;
        self.long = false;
        self.cut = false;
        self.repeat = None;
        if self.at == At::Client {
            self.at = At::Start;
        }
        self.last_flush = Some((label, nonce));
        Ok(Some(removed))
    }

    pub fn forget_flush(&mut self, label: u64) {
        if self.last_flush.is_some_and(|(owner, _)| owner == label) {
            self.last_flush = None;
        }
    }

    /// Whether the text of the log went out whole: its ring is empty.
    pub fn log_done(&self) -> bool {
        self.log_len == 0
    }

    /// The bytes the driver holds that did not go out: the text in the
    /// log's ring and what the clients' ring holds. A driver that exits now
    /// loses them.
    pub fn unsent(&self) -> usize {
        self.log_len + self.ring_len
    }

    /// The bytes of the log's ring that are free.
    pub fn log_room(&self) -> usize {
        LOG_RING - self.log_len
    }

    /// Adds `bytes` to the log's ring: false, with nothing taken, when
    /// they do not fit.
    #[cfg(feature = "mirror")]
    pub fn put_log_at(&mut self, bytes: &[u8], ticks: u64) -> bool {
        if bytes.len() > self.log_room() {
            return false;
        }
        if let Some(m) = &mut self.mirror {
            let at = (self.log_start + self.log_len) % LOG_RING;
            let first = bytes.len().min(LOG_RING - at);
            m.log[at..at + first].fill(ticks);
            m.log[..bytes.len() - first].fill(ticks);
        }
        self.put_log(bytes)
    }

    pub fn put_log(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() > self.log_room() {
            return false;
        }
        let at = (self.log_start + self.log_len) % LOG_RING;
        let first = bytes.len().min(LOG_RING - at);
        self.log[at..at + first].copy_from_slice(&bytes[..first]);
        self.log[..bytes.len() - first].copy_from_slice(&bytes[first..]);
        self.log_len += bytes.len();
        true
    }

    fn log_has(&self) -> bool {
        self.log_len > 0
    }

    /// Whether `next_byte` has nothing to give now.
    pub fn is_idle(&self) -> bool {
        if self.at_fence() {
            return true;
        }
        if !self.pending.is_empty() || (self.fence.is_some() && (self.cut || self.repeat.is_some()))
        {
            return false;
        }
        let clients = self.ring_len > 0;
        match self.at {
            At::Start => {
                let repeats = self.cut && !self.long && self.line_len > 0;
                !(self.log_has() || clients || repeats)
            }
            At::Client => {
                let repeats = self.repeat.is_some_and(|i| i < self.line_len);
                !(repeats || clients || self.log_has())
            }
            At::Log => !(self.log_has() || clients),
        }
    }

    /// The next byte for the port, None while nothing waits (the rules
    /// above).
    pub fn next_byte(&mut self) -> Option<u8> {
        loop {
            if self.at_fence() {
                return None;
            }
            if let Some((&b, rest)) = self.pending.split_first() {
                self.pending = rest;
                return Some(b);
            }
            match self.at {
                At::Start => {
                    // The log goes first at a line start while it owes text
                    // to the clients' bytes that wait (`log_owed`).
                    let clients_turn = self.ring_len > 0 && self.log_owed == 0;
                    if self.log_has() && (self.fence.is_none() || self.cut) && !clients_turn {
                        self.at = At::Log;
                    } else if self.cut {
                        self.cut = false;
                        self.at = At::Client;
                        if self.long {
                            self.line_len = 0;
                            self.long = false;
                        } else {
                            self.repeat = Some(0);
                        }
                    } else if self.ring_len > 0 {
                        self.at = At::Client;
                    } else {
                        return None;
                    }
                }
                At::Client => {
                    if let Some(i) = self.repeat {
                        if i < self.line_len {
                            self.repeat = Some(i + 1);
                            return Some(self.line[i]);
                        }
                        self.repeat = None;
                        if self.at_fence() {
                            return None;
                        }
                    }
                    if self.ring_len > 0 {
                        let at = self.ring_start;
                        let raw = self.raw[at / 8] & (1 << (at % 8)) != 0;
                        // Deliberate breakage `break-uart-stream-repeats`: a
                        // stream is kept to be written again like a line.
                        let once = self.stream[at / 8] & (1 << (at % 8)) != 0
                            && !cfg!(feature = "break-uart-stream-repeats");
                        #[cfg(feature = "mirror")]
                        if let Some(m) = &mut self.mirror {
                            m.byte(self.ring[at], false, raw, m.client[at]);
                        }
                        self.ring_start = (at + 1) % TX_RING;
                        self.ring_len -= 1;
                        self.submitted = self.submitted.wrapping_add(1);
                        return Some(self.client_byte(self.ring[at], raw, once));
                    }
                    if !self.log_has() {
                        return None;
                    }
                    self.cut = true;
                    self.end_line();
                }
                At::Log => {
                    if self.log_has() {
                        let b = self.log[self.log_start];
                        #[cfg(feature = "mirror")]
                        if let Some(m) = &mut self.mirror {
                            m.byte(b, true, false, m.log[self.log_start]);
                        }
                        self.log_start = (self.log_start + 1) % LOG_RING;
                        self.log_len -= 1;
                        self.log_owed = self.log_owed.saturating_sub(1);
                        if b == b'\n' {
                            self.at = At::Start;
                            self.pending = b"\n";
                            self.pending_client = false;
                            return Some(b'\r');
                        }
                        return Some(b);
                    }
                    if self.ring_len == 0 && !(self.cut && self.fence.is_some()) {
                        return None;
                    }
                    self.end_line();
                }
            }
        }
    }

    /// Byte `b` of the clients as it goes out: an LF ends the line, with
    /// a CR before it unless the byte is `raw`; any other byte joins the
    /// line.
    /// A byte that goes `once` takes what was kept of its line with it.
    fn client_byte(&mut self, b: u8, raw: bool, once: bool) -> u8 {
        if b == b'\n' {
            self.at = At::Start;
            // Clients' bytes still wait: the log has its turn again, up to a
            // batch of text.
            self.log_owed = if self.ring_len > 0 {
                self.log_len.min(LOG_BYTES)
            } else {
                0
            };
            self.line_len = 0;
            self.long = false;
            if raw {
                return b'\n';
            }
            self.pending = b"\n";
            self.pending_client = true;
            return b'\r';
        }
        if once {
            self.line_len = 0;
            self.long = false;
        } else if self.line_len < REPEAT_MAX {
            self.line[self.line_len] = b;
            self.line_len += 1;
        } else {
            self.long = true;
        }
        b
    }

    /// A line cut short ends with CR LF; the next starts after them.
    fn end_line(&mut self) {
        #[cfg(feature = "mirror")]
        if let Some(m) = &mut self.mirror {
            m.flush();
        }
        self.pending_client = self.at == At::Client;
        self.pending = b"\r\n";
        self.at = At::Start;
    }
}

/// The bits of the `n` bytes of the ring from `at`, which does not
/// wrap: set for `set`, clear otherwise; whole bytes of bits at once.
fn mark(bits: &mut [u8; TX_RING / 8], at: usize, n: usize, set: bool) {
    let (mut i, end) = (at, at + n);
    while i < end {
        if i % 8 == 0 && end - i >= 8 {
            bits[i / 8] = if set { 0xff } else { 0 };
            i += 8;
            continue;
        }
        let bit = 1 << (i % 8);
        if set {
            bits[i / 8] |= bit;
        } else {
            bits[i / 8] &= !bit;
        }
        i += 1;
    }
}

impl Default for Output {
    fn default() -> Output {
        Output::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// The packets of a debugger on the line of the log: a line of the log
    /// that comes after the replies, and between two bytes of one, brings
    /// none of them a second time (#1449).
    #[test]
    fn a_line_of_the_log_writes_no_byte_of_a_stream_twice() {
        let mut output = Output::new();
        assert!(output.put_stream(b"+$OK#9a+$OK#9a"));
        assert_eq!(drain(&mut output), b"+$OK#9a+$OK#9a");
        assert!(output.put_log(b"log\n"));
        assert_eq!(drain(&mut output), b"\r\nlog\r\n");
        assert!(output.put_stream(b"+$09"));
        assert_eq!(drain(&mut output), b"+$09");
        assert!(output.put_log(b"log\n"));
        assert_eq!(drain(&mut output), b"\r\nlog\r\n");
        assert!(output.put_stream(b"7d#3a\n"));
        assert_eq!(drain(&mut output), b"7d#3a\n");
        assert!(output.clients_empty());
    }

    /// A stream after the start of a line of a terminal: nothing of that line
    /// goes out again once the stream has begun.
    #[test]
    fn a_line_with_a_stream_in_it_is_not_written_again() {
        let mut output = Output::new();
        assert!(output.put_raw(b"# "));
        assert!(output.put_stream(b"$#00"));
        assert_eq!(drain(&mut output), b"# $#00");
        assert!(output.put_log(b"log\n"));
        assert_eq!(drain(&mut output), b"\r\nlog\r\n");
    }

    #[test]
    fn unsent_counts_the_rest_of_the_log_and_the_ring() {
        let mut output = Output::new();
        assert_eq!(output.unsent(), 0);
        assert!(output.put_log(b"abcdef"));
        assert_eq!(output.unsent(), 6);
        assert!(output.put_raw(b"xy"));
        assert_eq!(output.unsent(), 8);
        let sent = take(&mut output, 3).len();
        assert_eq!(output.unsent(), 8 - sent);
        drain(&mut output);
        assert_eq!(output.unsent(), 0);
    }

    #[test]
    fn software_flush_preserves_log_and_replay_preserves_new_output() {
        let mut output = Output::new();
        assert!(output.put_raw(b"old"));
        assert_eq!(take(&mut output, 3), b"old");
        assert!(output.put_log(b"log\n"));
        assert_eq!(take(&mut output, 3), b"\r\nl");
        assert!(output.put_raw(b"discard"));
        let submitted = output.submitted();
        assert_eq!(output.flush_clients(1, u64::MAX), Ok(Some(7)));
        assert_eq!(output.submitted(), submitted);
        assert!(output.put_raw(b"new\n"));
        assert_eq!(output.flush_clients(1, u64::MAX), Ok(None));
        assert_eq!(drain(&mut output), b"og\r\nnew\n");
        assert!(output.clients_empty());
    }

    #[test]
    fn software_flush_removes_client_lf_and_partial_repeat_keeps_log_lf() {
        let mut output = Output::new();
        assert!(output.put(b"old\n"));
        assert_eq!(take(&mut output, 4), b"old\r");
        assert_eq!(output.flush_clients(1, 1), Ok(Some(0)));
        assert_eq!(drain(&mut output), b"");
        assert!(output.put_raw(b"repeat"));
        assert_eq!(take(&mut output, 6), b"repeat");
        assert!(output.put_log(b"log\n"));
        assert_eq!(take(&mut output, 6), b"\r\nlog\r");
        assert_eq!(output.flush_clients(1, 2), Ok(Some(0)));
        assert_eq!(drain(&mut output), b"\n");
        assert!(output.put_raw(b"repeat"));
        assert_eq!(take(&mut output, 6), b"repeat");
        assert!(output.put_log(b"log\n"));
        assert_eq!(take(&mut output, 9), b"\r\nlog\r\nre");
        assert_eq!(output.flush_clients(1, 3), Ok(Some(0)));
        assert_eq!(drain(&mut output), b"");
        assert!(output.clients_empty());
    }

    #[test]
    fn paced_fence_resolves_exhausted_replay_at_exact_tx_portion_boundary() {
        let mut output = Output::new();
        output.put_raw(&[b'x'; 32]);
        assert_eq!(take(&mut output, 32), [b'x'; 32]);
        output.put_log(b"k\n");
        assert_eq!(take(&mut output, 5), b"\r\nk\r\n");
        output.fence(Some(output.target()));
        assert!(!output.is_idle());
        assert_eq!(take(&mut output, 32), [b'x'; 32]);
        assert!(
            !output.is_idle(),
            "the next bounded pass must settle replay state"
        );
        assert_eq!(output.next_byte(), None);
        assert!(output.at_fence());
    }

    #[test]
    fn fence_resolves_a_cut_line_too_long_to_replay() {
        let mut output = Output::new();
        output.put_raw(&[b'x'; REPEAT_MAX + 1]);
        assert_eq!(take(&mut output, REPEAT_MAX + 1), [b'x'; REPEAT_MAX + 1]);
        output.put_log(b"k\n");
        assert_eq!(take(&mut output, 5), b"\r\nk\r\n");
        output.fence(Some(output.target()));
        assert!(!output.is_idle());
        assert_eq!(output.next_byte(), None);
        assert!(output.at_fence());
    }

    #[test]
    fn captured_prefix_finishes_an_existing_cut_line_without_loading_new_bytes() {
        let mut output = Output::new();
        output.put_raw(b"old");
        assert_eq!(take(&mut output, 3), b"old");
        output.put_log(b"log\n");
        assert_eq!(take(&mut output, 3), b"\r\nl");
        output.fence(Some(output.target()));
        output.put_raw(b"new");
        assert_eq!(drain(&mut output), b"og\r\nold");
        assert!(output.at_fence());
        output.fence(None);
        assert_eq!(drain(&mut output), b"new");
    }

    #[test]
    fn captured_prefix_finishes_translation_and_keeps_later_bytes() {
        let mut output = Output::new();
        output.put(b"a\n");
        let target = output.target();
        output.fence(Some(target));
        output.put_raw(b"later");
        assert_eq!(output.next_byte(), Some(b'a'));
        assert_eq!(output.next_byte(), Some(b'\r'));
        assert!(
            !output.at_fence(),
            "the translated LF still belongs to prefix"
        );
        assert_eq!(output.next_byte(), Some(b'\n'));
        assert!(output.at_fence());
        assert_eq!(output.next_byte(), None);
        assert!(!output.accepts_log());
        output.fence(None);
        assert_eq!(drain(&mut output), b"later");
    }

    #[test]
    fn captured_prefix_wraps_and_cannot_be_extended_by_log_or_writers() {
        let mut output = Output::new();
        output.submitted = u64::MAX;
        output.put_raw(b"x");
        let target = output.target();
        assert_eq!(target, 0);
        output.put_log(b"log\n");
        output.fence(Some(target));
        output.put_raw(b"y");
        assert_eq!(output.next_byte(), Some(b'x'));
        assert_eq!(output.next_byte(), None);
        assert_eq!(output.submitted(), 0);
        assert!(output.at_fence());
        output.fence(None);
        let rest = drain(&mut output);
        assert!(rest.contains(&b'y'));
        assert!(rest.windows(3).any(|p| p == b"log"));
    }

    /// What `next_byte` gives until it has nothing, 10 000 bytes at most;
    /// the output is idle then.
    fn drain(o: &mut Output) -> Vec<u8> {
        let out: Vec<u8> = core::iter::from_fn(|| o.next_byte()).take(10_000).collect();
        assert!(out.len() < 10_000, "the output does not run dry");
        assert!(o.is_idle());
        out
    }

    /// The first `n` bytes `next_byte` gives.
    fn take(o: &mut Output, n: usize) -> Vec<u8> {
        (0..n).map_while(|_| o.next_byte()).collect()
    }

    #[test]
    fn newlines_go_out_as_cr_lf() {
        let mut o = Output::new();
        assert!(o.put(b"one\ntwo\n\n"));
        assert_eq!(drain(&mut o), b"one\r\ntwo\r\n\r\n");
        assert!(o.put_log(b"k1\nk2\n"));
        assert_eq!(drain(&mut o), b"k1\r\nk2\r\n");
        assert!(o.log_done());
    }

    /// WRITE_SOME's bytes go out as the terminal made them: an LF alone
    /// stays alone; WRITE's LF gets its CR.
    #[test]
    fn the_bytes_of_write_some_go_out_as_they_are() {
        let mut o = Output::new();
        assert!(o.put_raw(b"one\r\ntwo\nx\ry"));
        assert!(o.put(b"\nz\n"));
        assert_eq!(drain(&mut o), b"one\r\ntwo\nx\ry\r\nz\r\n");
        // An LF of WRITE_SOME ends the line: the log goes after it.
        assert!(o.put_raw(b"raw\nmore\n"));
        assert_eq!(take(&mut o, 2), b"ra");
        assert!(o.put_log(b"log\n"));
        assert_eq!(drain(&mut o), b"w\nlog\r\nmore\n");
    }

    /// The marks of WRITE_SOME's bytes hold across the wrap of the ring
    /// and are cleared by WRITE's bytes in the same places.
    #[test]
    fn marks_hold_across_the_wrap() {
        let mut o = Output::new();
        assert!(o.put(&[b'.'; TX_RING - 5]));
        drain(&mut o);
        let raw = b"ab\ncdefghij\nkl\n";
        assert!(o.put_raw(raw));
        assert_eq!(drain(&mut o), raw);
        assert!(o.put(&[b'x'; TX_RING - 8]));
        drain(&mut o);
        assert!(o.put(b"ab\ncdefghij\nkl\n"));
        assert_eq!(drain(&mut o), b"ab\r\ncdefghij\r\nkl\r\n");
    }

    #[test]
    fn log_lines_wait_for_the_end_of_a_client_line() {
        let mut o = Output::new();
        assert!(o.put(b"hello world\n"));
        assert_eq!(take(&mut o, 3), b"hel");
        assert!(o.put_log(b"kernel\n"));
        assert_eq!(drain(&mut o), b"lo world\r\nkernel\r\n");
    }

    #[test]
    fn client_bytes_wait_for_the_end_of_a_log_line() {
        let mut o = Output::new();
        assert!(o.put_log(b"kernel line\n"));
        assert_eq!(take(&mut o, 3), b"ker");
        assert!(o.put(b"abc\n"));
        assert!(!o.log_done());
        assert_eq!(drain(&mut o), b"nel line\r\nabc\r\n");
        // At the start of a line the log text queued before the client's
        // bytes goes first, what is queued after goes after them.
        assert!(o.put_log(b"before\n"));
        assert!(o.put(b"client\n"));
        assert!(o.put_log(b"after\n"));
        assert_eq!(drain(&mut o), b"before\r\nclient\r\nafter\r\n");
    }

    #[test]
    fn an_idle_partial_line_lets_the_log_in_after_a_newline() {
        let mut o = Output::new();
        assert!(o.put(b"stafeto> "));
        assert_eq!(drain(&mut o), b"stafeto> ");
        assert!(o.put_log(b"init: uart ended\n"));
        assert!(!o.is_idle());
        assert!(drain(&mut o).starts_with(b"\r\ninit: uart ended\r\n"));
        // A line of the log that stops lets the clients in the same way.
        let mut o = Output::new();
        assert!(o.put_log(b"half a line"));
        assert_eq!(drain(&mut o), b"half a line");
        assert!(o.log_done());
        assert!(o.put(b"x\n"));
        assert_eq!(drain(&mut o), b"\r\nx\r\n");
    }

    #[test]
    fn an_interrupted_client_line_is_repeated_after_the_log() {
        let mut o = Output::new();
        assert!(o.put(b"stafeto> "));
        assert_eq!(drain(&mut o), b"stafeto> ");
        assert!(o.put_log(b"a\nb\n"));
        assert_eq!(drain(&mut o), b"\r\na\r\nb\r\nstafeto> ");
        assert!(o.put(b"x"));
        assert_eq!(drain(&mut o), b"x");
        // Cut again, the whole line so far comes back.
        assert!(o.put_log(b"c\n"));
        assert_eq!(drain(&mut o), b"\r\nc\r\nstafeto> x");
        // A line longer than REPEAT_MAX does not.
        let mut o = Output::new();
        assert!(o.put(&[b'y'; REPEAT_MAX + 1]));
        assert_eq!(drain(&mut o).len(), REPEAT_MAX + 1);
        assert!(o.put_log(b"k\n"));
        assert_eq!(drain(&mut o), b"\r\nk\r\n");
        assert!(o.put(b"z\n"));
        assert_eq!(drain(&mut o), b"z\r\n");
    }

    #[test]
    fn a_log_line_across_two_batches_stays_whole() {
        let mut o = Output::new();
        assert!(o.put(b"stafeto> "));
        assert_eq!(drain(&mut o), b"stafeto> ");
        assert!(o.put_log(b"process fault: data abort ESR="));
        assert_eq!(drain(&mut o), b"\r\nprocess fault: data abort ESR=");
        assert!(o.log_done());
        assert!(o.put_log(b"0x92000006\n"));
        assert_eq!(drain(&mut o), b"0x92000006\r\nstafeto> ");
    }

    #[test]
    fn the_ring_of_the_log_wraps_and_refuses_what_does_not_fit() {
        let mut o = Output::new();
        let line = [b'a'; 99];
        let mut text = std::vec::Vec::new();
        for _ in 0..3 {
            // Fill to the brim in lines of 100 bytes, then empty it.
            let mut put = 0;
            while o.log_room() >= 100 {
                assert!(o.put_log(&line) && o.put_log(b"\n"));
                put += 100;
            }
            assert!(!o.put_log(&[b'x'; LOG_RING]));
            assert_eq!(o.log_room(), LOG_RING - put);
            text.clear();
            text.extend(core::iter::from_fn(|| o.next_byte()));
            assert!(o.is_idle());
            // Each LF of the log goes out as CR LF.
            assert_eq!(text.len(), put + put / 100);
            assert!(o.log_done());
            assert_eq!(o.log_room(), LOG_RING);
        }
    }

    #[test]
    fn a_client_line_waits_behind_one_batch_of_log_at_most() {
        let mut o = Output::new();
        // Many batches of log, lines of 100 bytes, and one line of a client.
        for n in 0..120 {
            let mut line = [b'a'; 100];
            line[..3].copy_from_slice(&[
                b'0' + (n / 100) as u8,
                b'0' + (n / 10 % 10) as u8,
                b'0' + (n % 10) as u8,
            ]);
            line[99] = b'\n';
            assert!(o.put_log(&line));
        }
        assert!(o.put(b"client line\n"));
        let out: Vec<u8> = core::iter::from_fn(|| o.next_byte()).collect();
        let at = out
            .windows(11)
            .position(|w| w == b"client line")
            .expect("the client's line goes out");
        // After at most LOG_BYTES of log and the line it ended in.
        assert!(at <= LOG_BYTES + 101 + 1, "{at}");
        // Not the end of the log: the log went on after it, whole.
        assert!(out.len() - at > 5000, "{}", out.len() - at);
        let log_bytes = out.iter().filter(|&&b| b == b'a').count();
        assert_eq!(log_bytes, 120 * 96);
        // A steady stream of clients is not starved by it either way: a
        // second client line comes after the next batch.
        let mut o = Output::new();
        for _ in 0..120 {
            assert!(o.put_log(b"log line of the batch, enough to run a while on end\n"));
        }
        assert!(o.put(b"one\ntwo\n"));
        let out: Vec<u8> = core::iter::from_fn(|| o.next_byte()).collect();
        let one = out.windows(3).position(|w| w == b"one").unwrap();
        let two = out.windows(3).position(|w| w == b"two").unwrap();
        assert!(one < two && two - one <= LOG_BYTES + 100, "{one} {two}");
    }

    /// The console dialog after a burst of the log: a client's closing line
    /// and its prompt (no newline) wait behind the log, and the driver's
    /// notice, put into the ring of the log (`say_log`), comes last. Every
    /// line comes whole: the closing line at a turn of the clients, the
    /// prompt cut by the log and repeated, the notice on a line of its own,
    /// never glued to the prompt.
    #[test]
    fn a_driver_notice_never_glues_to_a_prompt_behind_a_burst() {
        let mut o = Output::new();
        for n in 0..100 {
            let mut line = [b'x'; 61];
            line[..3].copy_from_slice(format!("{n:03}").as_bytes());
            line[60] = b'\n';
            assert!(o.put_log(&line));
        }
        assert!(o.put(b"shell: closing line\n"));
        assert!(o.put(b"stafeto> "));
        assert!(o.put_log(b"uart: log backlog peak 45 records\n"));
        let out: Vec<u8> = core::iter::from_fn(|| o.next_byte()).collect();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("stafeto> uart"), "glued: {text:?}");
        let lines: Vec<&str> = text.split("\r\n").collect();
        let at = |what: &str| lines.iter().position(|l| *l == what);
        let closing = at("shell: closing line").expect("the closing line whole");
        let notice = at("uart: log backlog peak 45 records").expect("the notice whole");
        // The closing line has its turn in the middle of the burst, and the
        // 100 lines of the burst come whole around it.
        assert!(0 < closing && closing < 99, "{closing}");
        assert!(
            lines
                .iter()
                .filter(|l| l.len() == 60 && l.ends_with("xxxx"))
                .count()
                == 100
        );
        // The prompt comes whole as a line of its own (cut by the log with a
        // CR LF) and again at the end, after the notice.
        assert!(lines.iter().filter(|l| **l == "stafeto> ").count() >= 1);
        assert!(notice < lines.len() - 1);
        assert_eq!(*lines.last().unwrap(), "stafeto> ");
    }

    /// The terminal dialog under a steady stream of log lines (the services'
    /// tables, the budgets' notices) that goes on while a client's lines are
    /// written: each client line comes out in the order it was written
    /// against the log lines (those queued before it first, those after it
    /// after it), and none waits for more than the log text queued when it
    /// was written, at most LOG_BYTES, however long the stream goes on.
    #[test]
    fn client_lines_keep_their_place_in_a_steady_stream_of_log_lines() {
        let mut o = Output::new();
        let mut text = Vec::new();
        let mut written = 0usize; // log lines written so far
        let mut client_at = Vec::new(); // log lines written when each client line was
        let mut step = 0;
        while step < 3000 || !o.is_idle() {
            // A log line every 40 bytes sent (faster than the port takes them)
            // while the stream lasts.
            if step < 3000 && step % 40 == 0 {
                let line =
                    format!("log {written:04}                                                 \n");
                if o.put_log(line.as_bytes()) {
                    written += 1;
                }
            }
            // A client line now and then, three in all.
            if step % 700 == 350 && client_at.len() < 3 {
                let n = client_at.len();
                if o.put(format!("client {n}\n").as_bytes()) {
                    client_at.push(written);
                }
            }
            if let Some(b) = o.next_byte() {
                text.push(b);
            }
            step += 1;
            assert!(step < 20_000);
        }
        let text = String::from_utf8(text).unwrap();
        let lines: Vec<&str> = text.split("\r\n").collect();
        for (n, &logs_before) in client_at.iter().enumerate() {
            let at = lines
                .iter()
                .position(|l| *l == format!("client {n}"))
                .unwrap();
            let log_lines_before = lines[..at].iter().filter(|l| l.starts_with("log ")).count();
            // Never before the log lines written before it, bar the part of
            // that log past LOG_BYTES, and never after the lines written after
            // it by more than the text it waited for.
            let owed = logs_before.min(LOG_BYTES / 61 + 2);
            assert!(
                log_lines_before >= owed.saturating_sub(1),
                "{n}: {log_lines_before} < {owed}"
            );
            assert!(
                log_lines_before <= logs_before + 1,
                "{n}: {log_lines_before} > {logs_before}"
            );
        }
    }
}
