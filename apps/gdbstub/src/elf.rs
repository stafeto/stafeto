// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the stub reads of a program's file before it starts it.

/// The bytes of the file it needs.
pub const HEADER: usize = 32;

/// The address of the first instruction of the program in the file that
/// begins with `header`, or why the stub cannot stop there.
pub fn entry(header: &[u8]) -> Result<u64, &'static str> {
    if header.starts_with(b"#!") {
        return Err("a script: start its interpreter, with the script as an argument");
    }
    let Some(header) = header.first_chunk::<HEADER>() else {
        return Err("not a program");
    };
    // 64 bits, little endian.
    if header[..6] != *b"\x7fELF\x02\x01" {
        return Err("not a program");
    }
    let half = |at: usize| u16::from_le_bytes([header[at], header[at + 1]]);
    // ET_EXEC, EM_AARCH64.
    if half(16) != 2 || half(18) != 183 {
        return Err("not a program of this system with a fixed address");
    }
    let mut word = [0; 8];
    word.copy_from_slice(&header[24..32]);
    Ok(u64::from_le_bytes(word))
}
