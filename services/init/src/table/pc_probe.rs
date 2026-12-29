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
#[cfg(not(any(feature = "timeline", feature = "wake-latency")))]
pub const TABLE: &[Record] = &[super::normal::TABLE[0], PROBE];

/// The check of the wake-up latency program (`cargo xtask wake-latency`): the probe has the room
/// and the CPUs of the record of the measurement image (`aws::WAKE_LATENCY`).
#[cfg(all(feature = "wake-latency", not(feature = "timeline")))]
pub const TABLE: &[Record] = &[
    super::normal::TABLE[0],
    Record {
        quota: 4096 * crate::PAGE,
        handle_limit: 64,
        cpus: super::ALL_CPUS,
        log: false,
        priority: super::aws::WAKE_HIGH,
        ceiling: super::aws::WAKE_HIGH,
        free: levels::WAKE_LATENCY.budget().low,
        budgets: super::aws::WAKE_BUDGETS,
        // It calls the console only from 30 (the records go out from there).
        calls_at: 30,
        mac_alias: None,
        ssh_key: false,
        ..PROBE
    },
];

#[cfg(feature = "timeline")]
pub const TABLE: &[Record] = &[
    super::normal::TABLE[0],
    Record {
        name: "tl-load",
        timeline: Some(super::TimelineRole::Writer),
        program: "tl-load",
        log: false,
        priority: 2,
        ceiling: 2,
        ..PROBE
    },
    Record {
        timeline: Some(super::TimelineRole::Reader),
        priority: 2,
        ceiling: 2,
        ..PROBE
    },
];
