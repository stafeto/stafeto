// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The image of the probe of the console driver's watchdog (tests/console-flood, `cargo xtask
//! console-flood`, stafeto#1033): the driver pinned to CPU 0, a spinner at level 31 on that CPU and a
//! writer on CPU 1 that floods the console. Each is a client of init with the console and no
//! connection to any service.

use super::{Record, Wait};

/// The spinner: the entropy probe's record with the console, at level 31 on CPU 0.
pub(super) const SPINNER: Record = Record {
    name: "console-spin",
    program: "console-flood",
    connects: &[],
    args: b"s",
    priority: levels::POSIX_CEILING,
    ceiling: levels::POSIX_CEILING,
    cpus: 1,
    // The spinner starts after the driver and the writer: init's worker, which loads a record,
    // works one above the record's ceiling on CPU 0, and a spinner at 31 would never let go of it
    // for the writer (level 20). The driver does not say READY, so the wait ends at its deadline.
    waits: &[Wait {
        service: "uart",
        deadline_ms: 3_000,
    }],
    ..super::entropy::TABLE[2]
};

/// The console's driver, the spinner and the flooding writer (level 20, CPU 1).
pub const TABLE: &[Record] = &[
    Record {
        cpus: 1,
        ..super::normal::TABLE[0]
    },
    Record {
        name: "console-flood",
        args: b"f",
        priority: 20,
        ceiling: 20,
        cpus: 2,
        waits: &[],
        ..SPINNER
    },
    SPINNER,
];

/// The busy real-time program of the probes of a beat: it spins for ever under SCHED_FIFO at the
/// level of SCHED_FIFO 32 of a program of the shell, on CPU 0, once `service` is READY.
pub(super) const fn beat_spin(waits: &'static [Wait]) -> Record {
    Record {
        name: "beat-spin",
        args: b"F",
        priority: levels::POSIX_CEILING - 1,
        ceiling: levels::POSIX_CEILING - 1,
        waits,
        ..SPINNER
    }
}

/// The same, after a wait at level 1 (`cargo xtask net-cwrelay`).
pub(super) const fn beat_spin_later() -> Record {
    Record {
        args: b"L",
        ..beat_spin(&[])
    }
}
