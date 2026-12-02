// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The table of the probe of a service whose loop starts late (feature `table-late-connect`, xtask
//! `late-connect`). Every record runs the program `svc` (tests/svc, late.rs), which names its role
//! by the first byte of its own arguments:
//!
//! * `late` (`L`) sleeps 1500 ms before its REGISTER, so a CONNECT to it waits in init that long.
//! * `early-connect` (`E`) registers and connects to `late`: init holds the CONNECT back, and
//!   the loop starts more than 1000 ms after the REGISTER.
//! * `early-work` (`K`) registers, works 1100 ms and starts its loop: 150 ms before the second
//!   expiry of its watchdog.
//! * `window` (`D`) connects to `late`, waits 3 s after the answer and ends the probe.
//!
//! The watchdog of the three services is 250 ms for the period and 1000 ms for the deadline
//! (that of `late` has 4000 ms for the sleep before its REGISTER), and their policy is never: on
//! the probe image a silent one is killed and not started again, so the line of its silence is
//! the only trace.

use super::test::echo;
use super::{Kind, Record, Restart};
use crate::watch::Watch;

const MS: u64 = 1_000_000;
const WATCH: Watch = Watch {
    period_ns: 250 * MS,
    deadline_ns: 1000 * MS,
};

pub const TABLE: &[Record] = &[
    Record {
        restart: Restart::Never,
        console: true,
        ..echo(
            "late",
            40,
            Watch {
                period_ns: 250 * MS,
                deadline_ns: 4000 * MS,
            },
            b"L",
        )
    },
    Record {
        restart: Restart::Never,
        console: true,
        connects: &["late"],
        ..echo("early-connect", 40, WATCH, b"E")
    },
    Record {
        restart: Restart::Never,
        console: true,
        ..echo("early-work", 40, WATCH, b"K")
    },
    Record {
        kind: Kind::Client,
        restart: Restart::Never,
        console: true,
        connects: &["late"],
        ..echo("window", 30, WATCH, b"D")
    },
];
