// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The table of the shell on a Raspberry Pi 5 (BCM2712): the dialog of
//! `ramfs::BUSYBOX_DIALOG_TABLE` with the PL011 of the board's debug
//! connector, as the firmware left it, and neither a PL031 nor a Virtio
//! device. The clock starts at 2026-01-01, as on EC2. The entropy service has no
//! driver: its source is the boot seed, which the firmware may not give; the
//! services that need a key then wait, and the shell does not.

use super::aws::named;
#[cfg(not(feature = "pi5-qemu"))]
use super::{Binding, Window};
use super::{Record, Restart};
#[cfg(not(feature = "pi5-qemu"))]
use crate::PAGE as PAGE_BYTES;
#[cfg(not(feature = "pi5-qemu"))]
use crate::PAGE;

/// The console: the UART10 of the SoC bus, `serial@7d001000` under
/// `soc@107c000000`, whose `ranges` put the bus at 0x10_0000_0000.
pub const CONSOLE_PA: u64 = 0x10_7d00_1000;
/// Its line: SPI 0x78 of the tree's `interrupts`, level high; SPIs start at INTID 32.
pub const CONSOLE_LINE: u32 = 32 + 0x78;

const DIALOG: &[Record] = super::ramfs::BUSYBOX_DIALOG_TABLE;

/// The driver of the PL011 with the board's port and line.
#[cfg(not(feature = "pi5-qemu"))]
pub const CONSOLE: Record = Record {
    windows: &[Window {
        name: "regs",
        base: CONSOLE_PA,
        len: PAGE,
        duplicate: false,
        write_combine: false,
        at: super::At::Fixed,
    }],
    bindings: &[Binding {
        name: "irq",
        line: CONSOLE_LINE,
        edge: false,
        of: None,
    }],
    args: &CONSOLE_PA.to_le_bytes(),
    ..super::normal::TABLE[0]
};

/// The page of the watchdog of the power manager (`watchdog@7d200000`).
pub const POWER_PA: u64 = 0x10_7d20_0000;

/// QEMU's virt machine has the PL011 of the normal table and no power manager.
#[cfg(feature = "pi5-qemu")]
pub const CONSOLE: Record = super::normal::TABLE[0];

/// The power service (services/wdog): it feeds the watchdog the firmware armed, keeps the time
/// limit of `/etc/wdog-limit`, and asks init to reset the system when the shell makes `/run/reboot`.
/// The record has the name init answers SHUTDOWN for. A window over the power manager's page, a
/// session with the file service, no console log. Level 45 on CPU 0, above every program of the
/// shell (they end at 31) and below the core services: a program cannot starve it, and a hung init
/// stops the feed through the blocking heartbeat.
pub const POWER: Record = Record {
    name: super::POWER_SERVICE,
    program: "wdog",
    connects: &["ramfs"],
    priority: levels::POWER.level,
    ceiling: levels::POWER.ceiling,
    log: false,
    #[cfg(not(feature = "pi5-qemu"))]
    windows: &[Window {
        name: "regs",
        base: POWER_PA,
        len: PAGE_BYTES,
        duplicate: false,
        write_combine: false,
        at: super::At::Fixed,
    }],
    #[cfg(feature = "pi5-qemu")]
    windows: &[],
    bindings: &[],
    args: &[],
    budgets: &[],
    free: 0,
    ..super::aws::CONSOLE
};

/// The shell and its services: the dialog's without the PL031 and the Virtio RNG.
const BASE_TABLE: &[Record] = &[
    CONSOLE,
    named(DIALOG, "ramfs"),
    named(DIALOG, "posix"),
    named(super::ramfs::POSIX_ABI_TABLE, "clock"),
    named(DIALOG, "pipe"),
    // The shell comes back when it ends (`exit`): the launcher starts it again.
    Record {
        restart: Restart::Always,
        ..named(DIALOG, "busybox-probe")
    },
    named(DIALOG, "tty"),
    super::aws::ENTROPY,
    POWER,
];

/// The shell and its services, as the build makes them: with the program of the wake-up latency
/// measurement when init is built with the feature `pi5-wake`.
#[cfg(not(feature = "pi5-wake"))]
pub const TABLE: &[Record] = BASE_TABLE;

/// The wake-up latency program (tests/wake-latency, `cargo xtask pi5 --wake`): a client of init
/// with the console, a thread at level 30, later 61, that sleeps to deadlines, and hogs, churn
/// threads and a talker at level 5, as on EC2 (`aws::WAKE_LATENCY`). The record is named for the
/// program `pc-capture` of the image, which the measurement shares with the profile's capture. The
/// power service stays: its level, 45, is above the load's, so the watchdog is fed in the hostile
/// phases, and below the measuring thread's 61 of the later phases, which sleeps between wake-ups.
#[cfg(feature = "pi5-wake")]
pub const WAKE: Record = Record {
    name: "pc-capture",
    program: "pc-capture",
    // The churn thread of each of the 4 CPUs holds a child of 512 pages and an object of 1024: the
    // 4096 pages of the EC2 record (2 CPUs) leave the fourth one without memory (NoMemory).
    quota: 8192 * crate::PAGE,
    handle_limit: 64,
    cpus: super::ALL_CPUS,
    log: false,
    ceiling: super::MAX_CEILING,
    calls_at: 30,
    ..super::pc_probe::PROBE
};

#[cfg(all(feature = "pi5-wake", not(feature = "pi5-periods")))]
pub const TABLE: &[Record] = WAKE_TABLE;

#[cfg(feature = "pi5-wake")]
const WAKE_TABLE: &[Record] = &{
    const N: usize = BASE_TABLE.len();
    let mut out = [BASE_TABLE[0]; N + 1];
    let mut at = 0;
    while at < N {
        out[at] = BASE_TABLE[at];
        at += 1;
    }
    out[N] = WAKE;
    out
};

/// The experiment of issue #1152 (`cargo xtask pi5 --compare --periods`): the heartbeat of each
/// service of the table has a period of its own, so that the grid the late wake-ups of the
/// measuring thread follow names the service. The watchdog of a record is three periods at least
/// (1000 ms here), so no period is above 330 ms. Never in a product image.
#[cfg(feature = "pi5-periods")]
pub const PERIODS: &[(&str, u64)] = &[
    ("uart", 210),
    ("ramfs", 230),
    ("posix", 270),
    ("clock", 290),
    ("pipe", 310),
    ("tty", 330),
    ("entropy", 190),
    (super::POWER_SERVICE, 170),
];

#[cfg(feature = "pi5-periods")]
const fn same_name(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(feature = "pi5-periods")]
const fn with_period(r: Record) -> Record {
    let mut i = 0;
    while i < PERIODS.len() {
        if same_name(PERIODS[i].0, r.name)
            && let super::Kind::Service(w) = r.kind
        {
            return Record {
                kind: super::Kind::Service(crate::watch::Watch {
                    period_ns: PERIODS[i].1 * 1_000_000,
                    ..w
                }),
                ..r
            };
        }
        i += 1;
    }
    r
}

#[cfg(feature = "pi5-periods")]
pub const TABLE: &[Record] = &{
    const N: usize = WAKE_TABLE.len();
    let mut out = [WAKE_TABLE[0]; N];
    let mut at = 0;
    while at < N {
        out[at] = with_period(WAKE_TABLE[at]);
        at += 1;
    }
    out
};
