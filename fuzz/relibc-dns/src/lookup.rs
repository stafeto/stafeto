// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `lookup.rs` of relibc, the parts that read their input: the copied items and a few entry
//! points for the targets.

use crate::header::netinet_in::in_addr;

include!("lookup_items.rs");

/// What `/etc/hosts` holds from now on.
pub fn set_hosts(bytes: &[u8]) {
    crate::fs::CONTENT.with(|c| *c.borrow_mut() = bytes.to_vec());
}

/// The addresses (network byte order, as `s_addr`) the hosts file gives to `host`.
pub fn hosts_addresses(host: &str) -> Vec<u32> {
    hosts_file(host).iter().map(|a| a.s_addr).collect()
}

/// The names the hosts file gives to the address `s_addr`.
pub fn hosts_name_list(s_addr: u32) -> Vec<Vec<u8>> {
    hosts_names(&in_addr { s_addr })
}

pub fn numeric(text: &str) -> Option<u32> {
    parse_ipv4_string(text)
}

pub fn reverse_name(data: &[u8]) -> Vec<u8> {
    parse_revdns_answer(data)
}
