// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The file `/etc/netd.conf`, the text of `/etc/resolv.conf` made from a lease and the names
//! of the servers asked: small parsers and writers of text that a DHCP server's options reach.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netd::{config, resolv};

fuzz_target!(|data: &[u8]| {
    let _ = config::parse(data);
    let _ = config::parse_ipv4(data);
    if data.len() >= 12 {
        let ip = |i: usize| data[i..i + 4].try_into().unwrap();
        let servers = [
            (data[0] & 1 != 0).then(|| ip(1)),
            (data[0] & 2 != 0).then(|| ip(5)),
            (data[0] & 4 != 0).then(|| ip(8)),
        ];
        let text = resolv::Text::new(&servers);
        let mut out = [0u8; resolv::PAD_MAX];
        let size = usize::from(data[0] >> 3) * 8;
        let (n, _) = resolv::pad(text.as_bytes(), size, &mut out);
        assert!(n <= out.len());
        let _ = resolv::round(
            usize::from(data[11]),
            usize::from(data[10]),
            usize::from(data[9]),
        );
        let _ = resolv::neighbours([10, 0, 2, 15], data[8] % 33, Some(ip(1)), &servers);
    }
});
