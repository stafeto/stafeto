// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The reader of `/etc/hosts` of relibc, forward (`hosts_file`, the names to addresses) and
//! reverse (`hosts_names`, an address to names). The input is four bytes (the address of the
//! reverse lookup), a line that holds the name asked, and the text of the file.
//!
//! No panic. The addresses returned for a name are exactly those of the lines (a comment
//! cut off at `#`) whose first word is an address and whose later words hold the name, in the
//! order of the lines, so a name maps to the address of its own line only. The names returned
//! for an address are the later words of the lines of that address.

#![no_main]

use libfuzzer_sys::fuzz_target;
use relibc_dns::lookup::{hosts_addresses, hosts_name_list, numeric, set_hosts};

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let (address, rest) = data.split_at(4);
    let s_addr = u32::from_ne_bytes(address.try_into().unwrap());
    let cut = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
    let (asked, file) = rest.split_at(cut);
    set_hosts(file);
    let Ok(asked) = std::str::from_utf8(asked) else {
        let _ = hosts_addresses("x");
        let _ = hosts_name_list(s_addr);
        return;
    };
    let Ok(text) = std::str::from_utf8(file) else {
        // A file that is no text gives nothing.
        assert!(hosts_addresses(asked).is_empty());
        assert!(hosts_name_list(s_addr).is_empty());
        return;
    };
    let mut forward = Vec::new();
    let mut backward: Vec<Vec<u8>> = Vec::new();
    for line in text.split('\n') {
        let body = line.split('#').next().unwrap();
        let words: Vec<&str> = body.split_whitespace().collect();
        let Some(&first) = words.first() else {
            continue;
        };
        let Some(line_address) = numeric(first) else {
            continue;
        };
        if words[1..].iter().any(|w| w.eq_ignore_ascii_case(asked)) {
            forward.push(line_address);
        }
        if line_address == s_addr {
            backward.extend(words[1..].iter().map(|w| w.as_bytes().to_vec()));
        }
    }
    assert_eq!(hosts_addresses(asked), forward);
    assert_eq!(hosts_name_list(s_addr), backward);
});
