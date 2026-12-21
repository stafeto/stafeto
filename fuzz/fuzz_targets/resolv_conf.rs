// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The reader of `/etc/resolv.conf` of relibc (`parse_nameservers`): arbitrary text. No panic;
//! at most three servers; each is the word after `nameserver` on a line of its own that is no
//! comment, and they come in the order of the file.

#![no_main]

use libfuzzer_sys::fuzz_target;
use relibc_dns::resolv::{LIMIT, nameservers};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let got = nameservers(&text);
    assert!(got.len() <= LIMIT);
    let mut want = Vec::new();
    for line in text.split('\n') {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let mut words = line.split_whitespace();
        if words.next() == Some("nameserver")
            && let Some(address) = words.next()
        {
            want.push(address.to_owned());
        }
    }
    want.truncate(LIMIT);
    assert_eq!(got, want);
});
