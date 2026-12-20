// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Live OpenTelemetry export of the kernel's time stamps (#952). Off by default: the program
//! sends nothing unless `/etc/otel.conf` names a collector, and the data go to that address in
//! plain HTTP, so the collector belongs on a trusted network or a local relay. This library holds
//! what the program decides, apart from its calls of the system: the configuration, the reader
//! of the rings, the merge, the calls, the clock map, the spans and the sender's wire. The
//! host tests of `cargo test -p traced` run it against rings and a collector in memory.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod budget;
pub mod calls;
pub mod clock;
pub mod config;
#[cfg(feature = "snapshots")]
mod counters;
pub mod export;
pub mod link;
pub mod live;
pub mod merge;
pub mod names;
pub mod reader;

#[cfg(test)]
mod tests;
