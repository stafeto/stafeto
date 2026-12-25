// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The reply being written, in a fixed buffer: `$`, at most [`PACKET_MAX`]
//! bytes of payload, `#` and the checksum.

use crate::PACKET_MAX;

pub(crate) struct Reply {
    buf: [u8; PACKET_MAX + 4],
    /// Bytes of the frame so far, the `$` among them.
    len: usize,
}

const HEX: &[u8; 16] = b"0123456789abcdef";

impl Reply {
    pub const fn new() -> Self {
        Self {
            buf: [0; PACKET_MAX + 4],
            len: 0,
        }
    }

    pub fn start(&mut self) {
        self.len = 0;
        self.put(b'$');
    }

    /// Forgets the frame: a `-` gets nothing.
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// The room left for the payload.
    pub fn room(&self) -> usize {
        (PACKET_MAX + 1).saturating_sub(self.len)
    }

    fn put(&mut self, byte: u8) {
        if let Some(slot) = self.buf.get_mut(self.len) {
            *slot = byte;
            self.len += 1;
        }
    }

    pub fn byte(&mut self, byte: u8) {
        if self.room() > 0 {
            self.put(byte);
        }
    }

    pub fn text(&mut self, text: &str) {
        text.bytes().for_each(|b| self.byte(b));
    }

    /// Bytes as two hex digits each.
    pub fn hex(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.byte(*HEX.get(usize::from(b >> 4)).unwrap_or(&b'0'));
            self.byte(*HEX.get(usize::from(b & 15)).unwrap_or(&b'0'));
        }
    }

    /// A number in hex without leading zeros.
    pub fn number(&mut self, n: u64) {
        let digits = (64 - n.leading_zeros()).div_ceil(4).max(1);
        for i in (0..digits).rev() {
            let nibble = (n >> (4 * i)) as usize & 15;
            self.byte(*HEX.get(nibble).unwrap_or(&b'0'));
        }
    }

    /// One byte of binary data, escaped where the frame needs it. False when
    /// it does not fit whole.
    pub fn binary(&mut self, byte: u8) -> bool {
        let escaped = matches!(byte, b'#' | b'$' | b'}' | b'*');
        if self.room() < 1 + usize::from(escaped) {
            return false;
        }
        if escaped {
            self.put(b'}');
            self.put(byte ^ 0x20);
        } else {
            self.put(byte);
        }
        true
    }

    /// Writes over the payload byte at `at`.
    pub fn patch(&mut self, at: usize, byte: u8) {
        if let Some(slot) = self.buf.get_mut(at.saturating_add(1)) {
            *slot = byte;
        }
    }

    /// Closes the frame.
    pub fn finish(&mut self) {
        let payload = self.buf.get(1..self.len).unwrap_or_default();
        let sum = payload.iter().fold(0u8, |s, &b| s.wrapping_add(b));
        self.put(b'#');
        self.put(*HEX.get(usize::from(sum >> 4)).unwrap_or(&b'0'));
        self.put(*HEX.get(usize::from(sum & 15)).unwrap_or(&b'0'));
    }

    pub fn frame(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }
}
