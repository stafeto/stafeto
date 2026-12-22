// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The user data of the VPN image as `vpn_userdata::parse` reads it.
//!
//! No panic. Data that parses has 1 to 8 peers with keys in strictly ascending order (so no key
//! twice), no address twice and no address that cannot belong to a peer, and it reads again to
//! the same set from the text that writes it back. Data that does not parse gives an error whose
//! line lies inside the data and whose text holds no key or address of the data.

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::fmt::Write;
use vpn_userdata::{MAX_PEERS, MAX_SIZE, key_text, parse};

fuzz_target!(|data: &[u8]| {
    match parse(data) {
        Ok(read) => {
            assert!(data.len() <= MAX_SIZE);
            let peers = read.peers();
            assert!((1..=MAX_PEERS).contains(&peers.len()));
            for pair in peers.windows(2) {
                assert!(pair[0].key < pair[1].key, "keys ascend without repeats");
            }
            for (i, p) in peers.iter().enumerate() {
                assert_ne!(p.key, [0; 32]);
                assert!(!matches!(p.address, [0 | 127 | 224..=255, ..] | [169, 254, ..]));
                assert!(peers[..i].iter().all(|q| q.address != p.address));
            }
            let mut text = String::new();
            for p in peers {
                let key = String::from_utf8(key_text(&p.key).to_vec()).unwrap();
                writeln!(text, "peer {key} {}", std::net::Ipv4Addr::from(p.address)).unwrap();
            }
            if read.identity_boot {
                text.push_str("identity boot\n");
            }
            if let Some(v) = read.vpc {
                writeln!(text, "vpc {}/{}", std::net::Ipv4Addr::from(v.base), v.prefix).unwrap();
            }
            assert_eq!(parse(text.as_bytes()), Ok(read), "the written set reads back");
        }
        Err(e) => {
            assert!(e.line <= data.len() + 1);
            let said = e.to_string();
            assert!(said.len() < 400 && said.is_ascii());
            // A run of 20 characters of a key or an address never appears in the text of the error
            // (the fixed words of the text are shorter).
            for run in data.windows(20) {
                if run.iter().all(|b| b.is_ascii_alphanumeric() || b"+/=.".contains(b)) {
                    let run = std::str::from_utf8(run).unwrap();
                    assert!(!said.contains(run), "the error repeats the data");
                }
            }
        }
    }
});
