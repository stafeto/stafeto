// Copied from stafeto/relibc at commit d7d5e01bf4d63b6bffbea76f0f39eb716f7bbd88 (tag pin-d7d5e01b), file src/header/netdb/dns/query.rs.
// The text below the marker is that file, byte for byte; check-pin.py compares it with the
// source of the pin, and a pin that moves needs the copy refreshed (docs/fuzzing.md).
// ---- relibc source below ----
// Copyright 2016 The Rust Project Developers. See the COPYRIGHT
// file at the top-level directory of this distribution and at
// http://rust-lang.org/COPYRIGHT.
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

use alloc::string::String;

#[derive(Clone, Debug)]
pub struct DnsQuery {
    pub name: String,
    pub q_type: u16,
    pub q_class: u16,
}
