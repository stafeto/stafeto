// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The table of the shell on a Raspberry Pi 5 (BCM2712): the dialog of
//! `ramfs::BUSYBOX_DIALOG_TABLE` with the PL011 of the board's debug
//! connector, as the firmware left it, and neither a PL031 nor a Virtio
//! device. The clock starts at 2026-01-01, as on EC2. The entropy service has no
//! driver: its source is the boot seed, which the firmware may not give; the
//! services that need a key then wait, and the shell does not.

use super::aws::named;
use super::{Binding, Record, Window};
use crate::PAGE as PAGE_BYTES;
use crate::PAGE;

/// The console: the UART10 of the SoC bus, `serial@7d001000` under
/// `soc@107c000000`, whose `ranges` put the bus at 0x10_0000_0000.
pub const CONSOLE_PA: u64 = 0x10_7d00_1000;
/// Its line: SPI 0x78 of the tree's `interrupts`, level high; SPIs start at INTID 32.
pub const CONSOLE_LINE: u32 = 32 + 0x78;

const DIALOG: &[Record] = super::ramfs::BUSYBOX_DIALOG_TABLE;

/// The driver of the PL011 with the board's port and line.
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
pub const WDOG_PA: u64 = 0x10_7d20_0000;

/// The service that feeds the watchdog the firmware armed (services/wdog): a window over the
/// power manager's page, a low priority so that a starved system resets, and no console log.
pub const WDOG: Record = Record {
    name: "wdog",
    program: "wdog",
    priority: levels::POWER.level,
    ceiling: levels::POWER.ceiling,
    log: false,
    windows: &[Window {
        name: "regs",
        base: WDOG_PA,
        len: PAGE_BYTES,
        duplicate: false,
        write_combine: false,
        at: super::At::Fixed,
    }],
    bindings: &[],
    args: &[],
    budgets: &[],
    free: 0,
    ..super::aws::CONSOLE
};

/// The shell and its services: the dialog's without the PL031 and the Virtio RNG.
pub const TABLE: &[Record] = &[
    CONSOLE,
    named(DIALOG, "ramfs"),
    named(DIALOG, "posix"),
    named(super::ramfs::POSIX_ABI_TABLE, "clock"),
    named(DIALOG, "pipe"),
    named(DIALOG, "busybox-probe"),
    named(DIALOG, "tty"),
    super::aws::ENTROPY,
    WDOG,
];
