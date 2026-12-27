// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The table of the probe of init on a very slow machine (feature `table-watch-slow`, xtask
//! `watch-slow`, stafeto#1632). The feature also plants the slowness (serve.rs): init spins 80 ms
//! in each expiry of a service's watchdog, and once, when every service has registered, holds its
//! main loop for 1.3 s. Five services beat as they should, `runaway` registers and spins with no
//! heartbeat, and `window` ends the probe 15 s after its start. All are never restarted, so the
//! line of a silence is its trace.

use super::test::echo;
use super::{Kind, Record, Restart};
use crate::watch::Watch;

const MS: u64 = 1_000_000;
const WATCH: Watch = Watch {
    period_ns: 250 * MS,
    deadline_ns: 1000 * MS,
};

const fn steady(name: &'static str) -> Record {
    Record {
        restart: Restart::Never,
        console: true,
        ..echo(name, 40, WATCH, b"I")
    }
}

pub const TABLE: &[Record] = &[
    steady("one"),
    steady("two"),
    steady("three"),
    steady("four"),
    steady("five"),
    Record {
        kind: Kind::Client,
        restart: Restart::Never,
        console: true,
        connects: &["one"],
        ..echo("window", 36, WATCH, b"O")
    },
    Record {
        restart: Restart::Never,
        console: true,
        ..echo("runaway", 35, WATCH, b"R")
    },
];
