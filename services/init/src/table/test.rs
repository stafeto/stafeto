// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The table of the image of init's tests (feature `table-test`, spec
//! 15.2): every record runs the program `svc` (tests/svc), whose role the
//! first byte of its own arguments names: `e` echo, `d` device, `x` crash,
//! `s` silent, `k` sink, `m` mute, `c` checker. Byte 1 of the arguments of
//! an echo, `g`, makes it wait at the gate of `echo` before its REGISTER;
//! byte 1 of a silent is the ceiling it raises itself to when it hangs.
//! Services send a heartbeat every 20 ms; the client `checker` runs the
//! tests, prints their lines, and ends: its policy is never.

use super::{Binding, GENERAL_CPUS, Kind, Record, Restart, Shares, Window};
use crate::PAGE;
use crate::watch::Watch;

const MS: u64 = 1_000_000;
/// The heartbeat and the watchdog of most services.
pub(super) const WATCH: Watch = Watch {
    period_ns: 20 * MS,
    deadline_ns: 100 * MS,
};

/// An echo service at `level`, its priority and ceiling, with `watch` and
/// the own arguments `args`.
pub(super) const fn echo(
    name: &'static str,
    level: u8,
    watch: Watch,
    args: &'static [u8],
) -> Record {
    Record {
        name,
        program: "svc",
        kind: Kind::Service(watch),
        priority: level,
        ceiling: level,
        quota: 32 * PAGE,
        handle_limit: 32,
        restart: Restart::Always,
        console: false,
        log: false,
        trace: false,
        #[cfg(feature = "timeline")]
        timeline: None,
        windows: &[],
        bindings: &[],
        connects: &[],
        args,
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
        budgets: &[],
        free: 0,
        broken_after: None,
        safe: crate::table::Safety::No,
        follows_exit: None,
        calls_at: 0,
        band_calls: None,
        mac_alias: None,
        ssh_key: false,
        essential: true,
    }
}

pub const TABLE: &[Record] = &[
    // Marks the session that greets it and, when it goes, asks init for its
    // STATS: the level init's worker runs a kill at (kill_runs_above...).
    echo("sink", 40, WATCH, b"k"),
    echo("echo", 40, WATCH, b"e"),
    // Registers once the checker opened the gate of `echo`, with a
    // watchdog of 1 s.
    Record {
        connects: &["echo"],
        ..echo(
            "slow",
            40,
            Watch {
                period_ns: 20 * MS,
                deadline_ns: 1000 * MS,
            },
            b"eg",
        )
    },
    // The PL031 of QEMU's virt machine and its shared line 34.
    Record {
        windows: &[Window {
            name: "rtc",
            base: 0x0901_0000,
            len: PAGE,
            duplicate: false,
            write_combine: false,
            at: crate::table::At::Fixed,
        }],
        bindings: &[Binding {
            name: "rtc-irq",
            line: 34,
            edge: false,
            of: None,
        }],
        ..echo("device", 40, WATCH, b"d")
    },
    // Fails right after its start: broken after five failures.
    echo("crash", 35, WATCH, b"x"),
    // Connects to sink, and leaves a CONNECT to hog waiting; on HANG it
    // raises itself to its ceiling (32) and spins, so its heartbeat stops
    // and the watchdog restarts it.
    Record {
        ceiling: 32,
        kind: Kind::Service(Watch {
            period_ns: 20 * MS,
            deadline_ns: 300 * MS,
        }),
        connects: &["sink", "hog"],
        ..echo("silent", 30, WATCH, b"s\x20")
    },
    // Never registers, and its HEARTBEAT gets BAD_STATE: the watchdog from
    // its start restarts it until it is broken.
    echo("mute", 30, WATCH, b"m"),
    Record {
        kind: Kind::Client,
        restart: Restart::Never,
        console: true,
        quota: 64 * PAGE,
        handle_limit: 64,
        connects: &[
            "sink", "echo", "slow", "device", "crash", "silent", "mute", "hog", "oneshot",
        ],
        ..echo("checker", 30, WATCH, b"c")
    },
    // Known to the table, but not among the connections of `checker`.
    echo("private", 20, WATCH, b"e"),
    // A quota of 1 TiB, more than init has: its start waits, and so do the
    // CONNECT requests for it.
    Record {
        quota: 1 << 40,
        ..echo("hog", 40, WATCH, b"e")
    },
    // Fails right after its start, and its policy is never: it ends above
    // the checker, before the checker runs.
    Record {
        restart: Restart::Never,
        ..echo("oneshot", 35, WATCH, b"x")
    },
];
