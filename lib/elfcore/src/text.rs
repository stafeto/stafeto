// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A core as lines of text, for a console that carries lines of other writers
//! as well. Each line starts with `core-dump`, the PID and a word:
//!
//! ```text
//! core-dump 7 begin
//! core-dump 7 0 <base64 of up to LINE bytes of the core>
//! core-dump 7 end <bytes> <crc32>
//! ```
//!
//! The number of a data line counts from 0, so that a reader names the line
//! that was lost.

use crate::{Sink, Stopped};
use core::fmt::Write;

/// The bytes of the core in one line: a multiple of 3, so that only the last
/// line is padded.
pub const LINE: usize = 57;
/// The mark every line starts with.
pub const MARK: &str = "core-dump ";

const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// CRC-32 of IEEE 802.3, continued from `crc` (0 at the start).
pub fn crc32(crc: u32, bytes: &[u8]) -> u32 {
    let mut c = !crc;
    for &byte in bytes {
        c ^= u32::from(byte);
        for _ in 0..8 {
            c = (c >> 1) ^ (0xedb8_8320 & (c & 1).wrapping_neg());
        }
    }
    !c
}

/// A line being built.
struct Line {
    bytes: [u8; 128],
    len: usize,
}

impl Write for Line {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let end = self.len + text.len();
        self.bytes
            .get_mut(self.len..end)
            .ok_or(core::fmt::Error)?
            .copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// A `Sink` that hands whole lines to `out`, several at a time.
pub struct Lines<'a, F: FnMut(&[u8]) -> Result<(), Stopped>> {
    pid: u32,
    out: F,
    /// Whole lines not handed out yet.
    batch: &'a mut [u8],
    batched: usize,
    rest: [u8; LINE],
    held: usize,
    number: u64,
    bytes: u64,
    crc: u32,
}

impl<'a, F: FnMut(&[u8]) -> Result<(), Stopped>> Lines<'a, F> {
    /// Starts the dump of process `pid`; `batch` holds at least one line
    /// (128 bytes).
    pub fn begin(pid: u32, batch: &'a mut [u8], out: F) -> Result<Self, Stopped> {
        let mut lines = Lines {
            pid,
            out,
            batch,
            batched: 0,
            rest: [0; LINE],
            held: 0,
            number: 0,
            bytes: 0,
            crc: 0,
        };
        lines.line(|line, pid| writeln!(line, "{MARK}{pid} begin"))?;
        Ok(lines)
    }

    fn line(
        &mut self,
        build: impl FnOnce(&mut Line, u32) -> core::fmt::Result,
    ) -> Result<(), Stopped> {
        let mut line = Line {
            bytes: [0; 128],
            len: 0,
        };
        build(&mut line, self.pid).map_err(|_| Stopped)?;
        if self.batched + line.len > self.batch.len() {
            self.flush()?;
        }
        self.batch[self.batched..self.batched + line.len].copy_from_slice(&line.bytes[..line.len]);
        self.batched += line.len;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Stopped> {
        let n = core::mem::take(&mut self.batched);
        (self.out)(&self.batch[..n])
    }

    fn data(&mut self) -> Result<(), Stopped> {
        let (rest, held, number) = (self.rest, self.held, self.number);
        self.number += 1;
        self.held = 0;
        self.line(|line, pid| {
            write!(line, "{MARK}{pid} {number} ")?;
            for chunk in rest[..held].chunks(3) {
                let mut three = [0u8; 3];
                three[..chunk.len()].copy_from_slice(chunk);
                let word = u32::from_be_bytes([0, three[0], three[1], three[2]]);
                for i in 0..4 {
                    if i <= chunk.len() {
                        line.write_char(DIGITS[(word >> (18 - 6 * i) & 63) as usize] as char)?;
                    } else {
                        line.write_char('=')?;
                    }
                }
            }
            line.write_char('\n')
        })
    }

    /// The last data line and the end line.
    pub fn end(mut self) -> Result<(), Stopped> {
        if self.held > 0 {
            self.data()?;
        }
        let (bytes, crc) = (self.bytes, self.crc);
        self.line(|line, pid| writeln!(line, "{MARK}{pid} end {bytes} {crc:08x}"))?;
        self.flush()
    }
}

impl<F: FnMut(&[u8]) -> Result<(), Stopped>> Sink for Lines<'_, F> {
    fn write(&mut self, mut bytes: &[u8]) -> Result<(), Stopped> {
        self.crc = crc32(self.crc, bytes);
        self.bytes += bytes.len() as u64;
        while !bytes.is_empty() {
            let n = bytes.len().min(LINE - self.held);
            self.rest[self.held..self.held + n].copy_from_slice(&bytes[..n]);
            self.held += n;
            bytes = &bytes[n..];
            if self.held == LINE {
                self.data()?;
            }
        }
        Ok(())
    }
}

/// What one line of a dump says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parsed<'a> {
    Begin,
    Data { number: u64, base64: &'a str },
    End { bytes: u64, crc: u32 },
}

/// The dump's line in `line`, which may carry other text before the mark
/// (a time stamp of a console's log), with the PID.
pub fn parse(line: &str) -> Option<(u32, Parsed<'_>)> {
    let line = &line[line.find(MARK)? + MARK.len()..];
    let mut words = line.split_ascii_whitespace();
    let pid = words.next()?.parse().ok()?;
    let parsed = match words.next()? {
        "begin" => Parsed::Begin,
        "end" => Parsed::End {
            bytes: words.next()?.parse().ok()?,
            crc: u32::from_str_radix(words.next()?, 16).ok()?,
        },
        number => Parsed::Data {
            number: number.parse().ok()?,
            base64: words.next()?,
        },
    };
    Some((pid, parsed))
}

/// The bytes of a data line into `out`; None for text that is no base64.
pub fn decode(base64: &str, out: &mut [u8; LINE]) -> Option<usize> {
    let text = base64.trim_end_matches('=');
    if !base64.len().is_multiple_of(4) || base64.len() / 4 * 3 > LINE {
        return None;
    }
    let (mut word, mut bits, mut n) = (0u32, 0, 0);
    for c in text.bytes() {
        word = word << 6 | DIGITS.iter().position(|&d| d == c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out[n] = (word >> bits) as u8;
            n += 1;
        }
    }
    Some(n)
}
