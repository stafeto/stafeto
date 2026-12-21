// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The test of `lookup_host` that tells an address from a name (`parse_ipv4_string`, the code of
//! #1015, where a name of four labels read as an address). A text with a letter in it is never an
//! address. A text that `inet_pton` of glibc takes (after the trim the function does) gives
//! the same four bytes. A text of dotted decimal digits that it refuses must be one
//! with a leading zero in a field, which the function reads as decimal, and nothing else.

#![no_main]

use libfuzzer_sys::fuzz_target;
use relibc_dns::lookup::numeric;

/// `inet_pton(AF_INET)` as glibc and musl define it: four decimal fields separated by dots, each
/// of one to three digits with no leading zero (but "0") and at most 255, and nothing else (no
/// space, no sign, no trailing dot). The host's own `inet_pton` is no reference: the one of macOS
/// takes leading zeros and the one of Linux does not.
fn reference(text: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut fields = text.split('.');
    for byte in &mut out {
        let field = fields.next()?;
        let digits = field.bytes().all(|b| b.is_ascii_digit());
        if !(1..=3).contains(&field.len()) || !digits || (field.len() > 1 && field.starts_with('0'))
        {
            return None;
        }
        *byte = field.parse().ok()?;
    }
    fields.next().is_none().then_some(out)
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let got = numeric(&text).map(u32::to_ne_bytes);
    if text.chars().any(|c| c.is_alphabetic()) {
        assert_eq!(
            got, None,
            "a name with a letter read as an address: {text:?}"
        );
    }
    let trimmed = text.trim();
    if trimmed.contains('\0') {
        assert_eq!(got, None);
        return;
    }
    match (reference(trimmed), got) {
        (Some(a), Some(b)) => assert_eq!(a, b, "{text:?}"),
        (Some(_), None) => panic!("inet_pton takes {text:?} and the function refuses it"),
        (None, Some(b)) => {
            // The one allowed difference: a leading zero, read as decimal.
            let fields: Vec<&str> = trimmed.split('.').collect();
            assert_eq!(fields.len(), 4, "{text:?}");
            assert!(
                fields
                    .iter()
                    .all(|f| (1..=3).contains(&f.len()) && f.bytes().all(|b| b.is_ascii_digit())),
                "{text:?}"
            );
            assert!(
                fields.iter().any(|f| f.len() > 1 && f.starts_with('0')),
                "{text:?}"
            );
            let decimal: Vec<u8> = fields.iter().map(|f| f.parse().unwrap()).collect();
            assert_eq!(decimal, b);
        }
        (None, None) => {}
    }
});
