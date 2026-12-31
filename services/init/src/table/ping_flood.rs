// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The table of the probe of PING (feature `table-ping-flood`, xtask `ping-flood`,
//! stafeto#1633): one client, `flood`, with every CPU. A thread of its own at 40 on CPU 0 stands
//! where a service stands, and threads at 30 on the other CPUs send PING to init without a pause.

use super::test::echo;
use super::{ALL_CPUS, Kind, Record, Restart};
use crate::PAGE;
use crate::watch::Watch;

const MS: u64 = 1_000_000;
const WATCH: Watch = Watch {
    period_ns: 250 * MS,
    deadline_ns: 1000 * MS,
};

pub const TABLE: &[Record] = &[Record {
    kind: Kind::Client,
    restart: Restart::Never,
    console: true,
    quota: 128 * PAGE,
    cpus: ALL_CPUS,
    ..echo("flood", 42, WATCH, b"F")
}];
