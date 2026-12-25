// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Objects read in pieces (`qXfer`). An object is written out whole each time
//! and a window keeps the piece that was asked for, so none of them is stored.

use crate::reply::Reply;

pub(crate) struct Window<'a> {
    reply: &'a mut Reply,
    skip: u64,
    take: u64,
    more: bool,
}

impl<'a> Window<'a> {
    /// The reply gets `l`, or `m` when more follows, then the piece.
    pub fn new(reply: &'a mut Reply, offset: u64, length: u64) -> Self {
        reply.byte(b'l');
        Self {
            reply,
            skip: offset,
            take: length,
            more: false,
        }
    }

    pub fn bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.skip > 0 {
                self.skip -= 1;
            } else if !self.more && self.take > 0 && self.reply.binary(b) {
                self.take -= 1;
            } else {
                self.more = true;
            }
        }
    }

    pub fn text(&mut self, text: &str) {
        self.bytes(text.as_bytes());
    }

    fn decimal(&mut self, mut n: u32) {
        let mut digits = [0u8; 10];
        let mut len = 0;
        for slot in digits.iter_mut().rev() {
            *slot = b'0' + (n % 10) as u8;
            n /= 10;
            len += 1;
            if n == 0 {
                break;
            }
        }
        self.bytes(digits.get(10 - len..).unwrap_or_default());
    }

    pub fn hex_number(&mut self, n: u64) {
        let digits = (64 - n.leading_zeros()).div_ceil(4).max(1);
        for i in (0..digits).rev() {
            let nibble = (n >> (4 * i)) as u8 & 15;
            self.bytes(&[if nibble < 10 {
                b'0' + nibble
            } else {
                b'a' + nibble - 10
            }]);
        }
    }

    pub fn finish(self) {
        if self.more {
            self.reply.patch(0, b'm');
        }
    }
}

fn register(w: &mut Window, prefix: &str, index: Option<u32>, bits: u32, kind: &str) {
    w.text("<reg name=\"");
    w.text(prefix);
    if let Some(index) = index {
        w.decimal(index);
    }
    w.text("\" bitsize=\"");
    w.decimal(bits);
    w.text("\" type=\"");
    w.text(kind);
    w.text("\"/>");
}

/// The description of the registers, in the order of [`crate::Registers`].
pub(crate) fn target_description(w: &mut Window) {
    w.text("<?xml version=\"1.0\"?><!DOCTYPE target SYSTEM \"gdb-target.dtd\">");
    w.text("<target version=\"1.0\"><architecture>aarch64</architecture>");
    w.text("<feature name=\"org.gnu.gdb.aarch64.core\">");
    for i in 0..31 {
        register(w, "x", Some(i), 64, "int");
    }
    register(w, "sp", None, 64, "data_ptr");
    register(w, "pc", None, 64, "code_ptr");
    register(w, "cpsr", None, 32, "int");
    w.text("</feature><feature name=\"org.gnu.gdb.aarch64.fpu\">");
    for i in 0..32 {
        register(w, "v", Some(i), 128, "uint128");
    }
    register(w, "fpsr", None, 32, "int");
    register(w, "fpcr", None, 32, "int");
    w.text("</feature></target>");
}
