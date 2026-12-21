// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the power service of the Raspberry Pi 5 decides apart from the device and the calls:
//! tested on the host.

#![no_std]

/// The count of seconds in `bytes`: digits, then at most white space; None for anything else.
pub fn parse_limit(bytes: &[u8]) -> Option<u64> {
    let end = bytes
        .iter()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(bytes.len());
    let (digits, rest) = bytes.split_at(end);
    if digits.is_empty() || digits.len() > 9 || !rest.iter().all(u8::is_ascii_whitespace) {
        return None;
    }
    digits.iter().try_fold(0u64, |n, d| {
        n.checked_mul(10)?.checked_add(u64::from(d - b'0'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_count_of_seconds_with_white_space_after_it() {
        assert_eq!(parse_limit(b"600"), Some(600));
        assert_eq!(parse_limit(b"600\n"), Some(600));
        assert_eq!(parse_limit(b"0"), Some(0));
    }

    #[test]
    fn anything_else_is_no_limit() {
        for bad in [
            &b""[..],
            b"\n",
            b"x",
            b"60s",
            b"-1",
            b" 5",
            b"1234567890",
            b"6 0",
        ] {
            assert_eq!(parse_limit(bad), None, "{bad:?}");
        }
    }
}
