// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `linux.rs` of relibc, the reader of `/etc/resolv.conf`: the copied items.

include!("resolv_items.rs");

/// The most servers the reader keeps.
pub const LIMIT: usize = MAX_SERVERS;

pub fn nameservers(text: &str) -> Vec<String> {
    parse_nameservers(text)
}
