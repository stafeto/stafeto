// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The check of the bytes of the two files the loader starts, against the list the builder of the
//! disk put beside them (`\stafeto\sha256`, the lines of `sha256sum`): a read of the firmware can
//! answer SUCCESS with wrong bytes (stafeto#1874). It finds accidents; whoever can write the ESP
//! writes the list too.

use sha2::{Digest, Sha256};

/// Whether `bytes` have the digest the line of `name` gives, None when `list` has no such line.
pub fn matches(list: &[u8], name: &str, bytes: &[u8]) -> Option<bool> {
    let hex = list.split(|&b| b == b'\n').find_map(|line| {
        line.strip_suffix(name.as_bytes())?
            .strip_suffix(b"  ")
            .filter(|hex| hex.len() == 64)
    })?;
    let digest = Sha256::digest(bytes);
    let digit = |n: u8| b"0123456789abcdef"[usize::from(n)];
    Some(
        digest
            .iter()
            .flat_map(|&b| [digit(b >> 4), digit(b & 15)])
            .eq(hex.iter().copied()),
    )
}
