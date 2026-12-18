// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Protobuf field writers shared by the Perfetto and OTLP encoders.

#![no_std]

extern crate alloc;

use alloc::vec::Vec;

pub trait Sink {
    fn append(&mut self, data: &[u8]);
}

impl Sink for Vec<u8> {
    fn append(&mut self, data: &[u8]) {
        self.extend_from_slice(data);
    }
}

pub fn varint(out: &mut impl Sink, mut n: u64) {
    while n >= 128 {
        out.append(&[n as u8 | 128]);
        n >>= 7;
    }
    out.append(&[n as u8]);
}

pub fn number(out: &mut impl Sink, field: u64, n: u64) {
    varint(out, field << 3);
    varint(out, n);
}

pub fn bytes(out: &mut impl Sink, field: u64, data: &[u8]) {
    varint(out, field << 3 | 2);
    varint(out, data.len() as u64);
    out.append(data);
}

pub fn fixed64(out: &mut impl Sink, field: u64, n: u64) {
    varint(out, field << 3 | 1);
    out.append(&n.to_le_bytes());
}
