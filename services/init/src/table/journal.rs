// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The table of the probe of the overruns in the journal (feature
//! `table-budget-journal`, xtask `budget-journal`): one service, `burner`
//! (tests/svc, role `b`), with two budgets on CPU 0 of 1 ms for each 10 ms.
//! Its thread under `hog` works without a pause, so the budget runs out in
//! every period; its thread under `quiet` works 100 us of each 10 ms and
//! never runs out. A service, since the tail of the overruns is written at the
//! heartbeat of a record.

use super::{Budget, GENERAL_CPUS, Kind, Record, Restart, Shares};
use crate::PAGE;
use crate::watch::Watch;

const MS: u64 = 1_000_000;

pub const TABLE: &[Record] = &[Record {
    name: "burner",
    program: "svc",
    kind: Kind::Service(Watch {
        period_ns: 20 * MS,
        deadline_ns: 100 * MS,
    }),
    // Above level 32: its 30 % of CPU 0 is over the cap of the low levels (#1301).
    priority: 33,
    ceiling: 33,
    quota: 64 * PAGE,
    handle_limit: 64,
    restart: Restart::Always,
    console: true,
    log: false,
    trace: false,
    #[cfg(feature = "timeline")]
    timeline: None,
    windows: &[],
    bindings: &[],
    connects: &[],
    args: b"b",
    dma: &[],
    pin_holders: 0,
    quiesce: &[],
    start: &[],
    release: &[],
    trusted: false,
    root: false,
    shares: Shares::CREATOR,
    cpus: GENERAL_CPUS,
    waits: &[],
    budgets: &[
        Budget {
            name: "hog",
            cpu: 0,
            c_ns: MS,
            t_ns: 10 * MS,
            low: 1,
        },
        Budget {
            name: "quiet",
            cpu: 0,
            c_ns: 2 * MS,
            t_ns: 10 * MS,
            low: 1,
        },
    ],
    free: 0,
    broken_after: None,
    safe: crate::table::Safety::No,
    follows_exit: None,
    calls_at: 0,
    band_calls: None,
    mac_alias: None,
    ssh_key: false,
    essential: true,
}];
