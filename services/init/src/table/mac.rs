// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The table of the probe of the Ethernet address (feature `table-mac`, `cargo xtask
//! device-tree`): one client of tests/svc, which prints the address init read from the device
//! tree and appended to its arguments, and ends.

use super::test::{WATCH, echo};
use super::{Kind, Record, Restart};

pub const TABLE: &[Record] = &[Record {
    kind: Kind::Client,
    restart: Restart::Never,
    console: true,
    mac_alias: Some("ethernet0"),
    ..echo("mac", 30, WATCH, b"a")
}];
