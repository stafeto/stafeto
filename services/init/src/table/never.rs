// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The table of the probe of the policy for a silent service (feature `table-never-policy`, xtask
//! `never-policy`). Its image kind is the AWS image's (`table::IMAGE`), and the build adds the
//! feature `never-policy-probe`, which shortens the silence that ends in a reset to 3 s. Every
//! record runs the program `svc` (tests/svc, policy.rs):
//!
//! * `napper` (`N`, never restarted) starts its loop 1700 ms after its REGISTER: kept when found
//!   silent, and `recovered` when it beats.
//! * `stuck` (`S`, never restarted) stops beating for good: kept, then the reset.
//! * `mortal` (`M`, restarted) stops beating for good: killed, as on every image.
//! * `spare` (`M`, never restarted and not essential) stops beating for good: kept for the same
//!   3 s, then killed.

use super::test::echo;
use super::{Record, Restart};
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
        ..echo("napper", 40, WATCH, b"N")
    },
    Record {
        restart: Restart::Never,
        console: true,
        ..echo("stuck", 40, WATCH, b"S")
    },
    Record {
        console: true,
        ..echo("mortal", 40, WATCH, b"M")
    },
    Record {
        restart: Restart::Never,
        essential: false,
        console: true,
        ..echo("spare", 40, WATCH, b"M")
    },
];
