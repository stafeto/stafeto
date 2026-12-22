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

/// The ceiling of the power service in the probe of the feed: its thread above the service's level
/// is made there (a test image, never shipped).
const FEED_PROBE_CEILING: u8 = 47;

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
    cpus: if cfg!(feature = "pi5-feed-probe") {
        super::ALL_CPUS
    } else {
        super::aws::CONSOLE.cpus
    },
    ceiling: if cfg!(feature = "pi5-feed-probe") {
        FEED_PROBE_CEILING
    } else {
        levels::POWER.ceiling
    },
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
    // The probe of the feed (`cargo xtask pi5-feed`) ends the file service once and starts it again.
    if cfg!(feature = "pi5-feed-probe") {
        Record {
            restart: Restart::Always,
            ..named(DIALOG, "ramfs")
        }
    } else {
        named(DIALOG, "ramfs")
    },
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
#[cfg(not(any(feature = "pi5-wake", feature = "pi5-rp1", feature = "pi5-rp1-phy")))]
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
    quota: 4096 * crate::PAGE,
    handle_limit: 64,
    cpus: super::ALL_CPUS,
    log: false,
    ceiling: super::MAX_CEILING,
    calls_at: 30,
    ..super::pc_probe::PROBE
};

#[cfg(feature = "pi5-wake")]
pub const TABLE: &[Record] = &{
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

/// The registers of the PCIe bridge to the RP1 (`pcie@1000120000`): 0x9310 bytes, rounded up.
#[cfg(feature = "pi5-rp1")]
pub const BRIDGE_PA: u64 = 0x10_0012_0000;
/// The CPU side of the bridge's outbound window: the firmware's base (0x1c_0000_0000) and the one
/// of the Linux tree (0x1f_0000_0000), 8 MiB each. The probe reads through one of them only when
/// the bridge's registers put the RP1 there.
#[cfg(feature = "pi5-rp1")]
pub const CPU_WINDOWS: [u64; 2] = [0x1c_0000_0000, 0x1f_0000_0000];

/// The probe of the RP1 (tests/rp1-probe, `cargo xtask pi5 --rp1`, stafeto#1230 step 1): a client
/// of init with the console and windows over the bridge, which reads and writes nothing else. It
/// ends by itself; a table made for it never restarts it. The watch has room for the pauses before
/// the risky reads. On QEMU the bridge window lies over the second flash bank of the virt machine, which
/// `cargo xtask pi5-rp1` backs with a file of zeros (a read of unassigned space ends in an external
/// abort), and there is no CPU window.
#[cfg(feature = "pi5-rp1")]
pub const RP1_PROBE: Record = Record {
    name: "rp1-probe",
    program: "rp1-probe",
    kind: super::Kind::Service(crate::watch::Watch {
        period_ns: 2_000_000_000,
        deadline_ns: 8_000_000_000,
    }),
    priority: 30,
    ceiling: 30,
    quota: 32 * crate::PAGE,
    handle_limit: 32,
    restart: Restart::Never,
    console: true,
    log: false,
    #[cfg(not(feature = "pi5-qemu"))]
    windows: &[
        Window {
            name: "bridge",
            base: BRIDGE_PA,
            len: 0xa000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
        Window {
            name: "cpu1c",
            base: CPU_WINDOWS[0],
            len: 0x80_0000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
        Window {
            name: "cpu1f",
            base: CPU_WINDOWS[1],
            len: 0x80_0000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
    ],
    #[cfg(feature = "pi5-qemu")]
    windows: &[super::Window {
        name: "bridge",
        base: 0x0400_0000,
        len: 0xa000,
        duplicate: false,
        write_combine: false,
        at: super::At::Fixed,
    }],
    bindings: &[],
    connects: &[],
    args: &[],
    budgets: &[],
    free: 0,
    ..super::aws::CONSOLE
};

#[cfg(feature = "pi5-rp1")]
pub const TABLE: &[Record] = &{
    const N: usize = BASE_TABLE.len();
    let mut out = [BASE_TABLE[0]; N + 1];
    let mut at = 0;
    while at < N {
        out[at] = BASE_TABLE[at];
        at += 1;
    }
    out[N] = RP1_PROBE;
    out
};

/// The registers of the PCIe bridge from 0x4000 of its block: one page, the status and the window
/// registers. The external configuration registers lie outside it.
#[cfg(feature = "pi5-rp1-phy")]
pub const BRIDGE_PAGE_PA: u64 = BRIDGE_PA_BASE + 0x4000;
#[cfg(feature = "pi5-rp1-phy")]
const BRIDGE_PA_BASE: u64 = 0x10_0012_0000;
/// BAR1 of the RP1 as the bridge window puts it (the base the firmware leaves, step 1): its start
/// to the end of the first page of the Ethernet controller (0x10_1000 bytes).
#[cfg(feature = "pi5-rp1-phy")]
pub const RP1_BAR1_PA: u64 = 0x1c_0000_0000;

/// The RP1 service (services/rp1, `cargo xtask pi5 --rp1-phy`, stafeto#1230 step 2): a client of
/// init with the console and two windows. It ends by itself. On QEMU the windows lie over the
/// second flash bank, backed by zeros: the link reads down and the service stops at once.
#[cfg(feature = "pi5-rp1-phy")]
pub const RP1_SERVICE: Record = Record {
    name: "rp1",
    program: "rp1",
    kind: super::Kind::Service(crate::watch::Watch {
        period_ns: 6_000_000_000,
        deadline_ns: 30_000_000_000,
    }),
    priority: 30,
    ceiling: 30,
    quota: 32 * crate::PAGE,
    handle_limit: 32,
    restart: Restart::Never,
    console: true,
    log: false,
    #[cfg(not(feature = "pi5-qemu"))]
    windows: &[
        Window {
            name: "bridge",
            base: BRIDGE_PAGE_PA,
            len: 0x1000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
        Window {
            name: "rp1",
            base: RP1_BAR1_PA,
            len: 0x10_1000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
    ],
    #[cfg(feature = "pi5-qemu")]
    windows: &[
        super::Window {
            name: "bridge",
            base: 0x0400_0000,
            len: 0x1000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
        super::Window {
            name: "rp1",
            base: 0x0410_0000,
            len: 0x10_1000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
    ],
    bindings: &[],
    connects: &[],
    args: &[],
    budgets: &[],
    free: 0,
    ..super::aws::CONSOLE
};

#[cfg(feature = "pi5-rp1-phy")]
pub const TABLE: &[Record] = &{
    const N: usize = BASE_TABLE.len();
    let mut out = [BASE_TABLE[0]; N + 1];
    let mut at = 0;
    while at < N {
        out[at] = BASE_TABLE[at];
        at += 1;
    }
    out[N] = RP1_SERVICE;
    out
};
