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

/// The limit when the file of the image cannot be read: an unattended board must come back.
pub const DEFAULT_LIMIT_S: u64 = 600;

/// What the service found at `/etc/wdog-limit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitFile<'a> {
    /// There is no such file: no limit.
    Missing,
    /// It exists and cannot be opened or read, or the file service is not there.
    Unreadable,
    /// Its bytes.
    Bytes(&'a [u8]),
}

/// The limit in seconds, 0 for none. A missing file and a count of 0 mean no limit; a file that
/// cannot be read, or holds no count, means the default, since a board left alone must reset.
pub fn limit_seconds(file: LimitFile<'_>) -> u64 {
    match file {
        LimitFile::Missing => 0,
        LimitFile::Unreadable => DEFAULT_LIMIT_S,
        LimitFile::Bytes(bytes) => parse_limit(bytes).unwrap_or(DEFAULT_LIMIT_S),
    }
}

/// Whether the time limit has passed: `since_boot_ns` is the clock itself (the counter counts from
/// the boot), so a restart of the service never starts the limit again.
pub fn limit_passed(since_boot_ns: u64, limit_s: u64) -> bool {
    limit_s != 0 && since_boot_ns >= limit_s.saturating_mul(1_000_000_000)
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
    fn an_unreadable_file_or_one_without_a_count_means_the_default() {
        assert_eq!(limit_seconds(LimitFile::Missing), 0);
        assert_eq!(limit_seconds(LimitFile::Bytes(b"0\n")), 0);
        assert_eq!(limit_seconds(LimitFile::Bytes(b"120\n")), 120);
        assert_eq!(limit_seconds(LimitFile::Unreadable), 600);
        assert_eq!(limit_seconds(LimitFile::Bytes(b"")), 600);
        assert_eq!(limit_seconds(LimitFile::Bytes(b"soon")), 600);
    }

    #[test]
    fn the_limit_counts_from_the_boot_so_a_restart_does_not_start_it_again() {
        let s = 1_000_000_000;
        assert!(!limit_passed(599 * s, 600));
        assert!(limit_passed(600 * s, 600));
        // The service restarted at 700 s of the boot: the limit has passed already.
        assert!(limit_passed(700 * s, 600));
        assert!(!limit_passed(u64::MAX, 0));
        // A limit too large for the counter never passes.
        assert!(!limit_passed(5 * s, u64::MAX));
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
