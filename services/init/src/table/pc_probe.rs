// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The image of the probe of the sampler of the program counter
//! (tests/pc-probe, `cargo xtask pc-profile`): the console's driver and one
//! client of init that has the console and the kernel's counters (KSTATS,
//! under the name `log`), which read the ring of samples.

use super::Record;

/// The probe: the entropy probe's record with the console, its quota, and the
/// resource with KSTATS that object_info STAMPS takes.
pub(super) const PROBE: Record = Record {
    name: "pc-probe",
    program: "pc-probe",
    connects: &[],
    args: b"",
    log: true,
    ..super::entropy::TABLE[2]
};

/// The console's driver and the probe.
#[cfg(not(feature = "timeline"))]
pub const TABLE: &[Record] = &[super::normal::TABLE[0], PROBE];

#[cfg(feature = "timeline")]
pub const TABLE: &[Record] = &[
    super::normal::TABLE[0],
    #[cfg(feature = "flight")]
    Record {
        name: "victim",
        program: "victim",
        kind: super::Kind::Service(crate::watch::Watch {
            period_ns: 100_000_000,
            deadline_ns: 500_000_000,
        }),
        priority: 30,
        ceiling: 59,
        log: false,
        ..PROBE
    },
    Record {
        name: if cfg!(feature = "flight") {
            "spinner"
        } else {
            "tl-load"
        },
        timeline: Some(super::TimelineRole::Writer),
        program: "tl-load",
        log: false,
        priority: if cfg!(feature = "flight") { 55 } else { 2 },
        ceiling: if cfg!(feature = "flight") { 55 } else { 2 },
        ..PROBE
    },
    Record {
        timeline: Some(super::TimelineRole::Reader),
        priority: 2,
        ceiling: 2,
        ..PROBE
    },
];
