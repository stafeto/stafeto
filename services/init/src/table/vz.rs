// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The tables of the boot images of Apple's Virtualization.framework (spec
//! 13.4, 13.5): the driver of the Virtio PCI console under the name of the
//! console's driver, `uart`, with the protocol of the PL011's driver, so
//! that the shell and the POSIX probes connect as on QEMU; then the shell
//! (`TABLE`), the POSIX services and probe (`POSIX_ABI_TABLE`) or the RAM
//! file service and a probe of console input (`BUSYBOX_DIALOG_TABLE`), or
//! rtbench (`RTBENCH_TABLE`).
//!
//! VZ gives the console device 5 of bus 0 whatever else the machine has
//! (checked with an entropy device and a memory balloon added; the driver
//! checks the function's ID before it writes there), and the tree's
//! `interrupt-map` routes INTA of device N to SPI 0x20 + N, level: INTID
//! 64 + N. The device masters the bus with no SMMU (spec 9): the driver is
//! trusted, and init resets the device and clears its command word before
//! the DMA object of an instance that ended goes.

use super::{Binding, Dma, GENERAL_CPUS, Gate, Kind, Record, Restart, Shares, Window, Write};
use crate::PAGE;
use crate::watch::Watch;

const MS: u64 = 1_000_000;
/// The PCI device of the console on bus 0.
const DEVICE: u64 = 5;
/// The page of its function 0 in ECAM, from `reg` of the tree's `pci`.
const FUNCTION: u64 = 0x4000_0000 + (DEVICE << 15);
/// INTA of the device through `interrupt-map`.
const LINE: u32 = 64 + DEVICE as u32;
/// BAR 0, at the start of the host bridge's 64-bit window (`ranges`),
/// where the driver puts it (virtio_console::pci::BAR_BASE).
const BAR: u64 = 0x1_0000_0000;
/// `device_status` of the Virtio common configuration, which VZ puts at
/// the start of BAR 0; the driver checks that in the function's
/// capability list before it starts (virtio_console::pci::common_config).
const DEVICE_STATUS: u64 = 0x14;
/// The command word of the function and its bit of memory decoding.
const COMMAND: u64 = 4;
const MEMORY: u32 = 1 << 1;

/// The driver of the console (services/virtio-console).
pub const CONSOLE: Record = Record {
    name: "uart",
    program: "virtio-console",
    kind: Kind::Service(Watch {
        period_ns: 250 * MS,
        deadline_ns: 1000 * MS,
    }),
    priority: levels::UART.level,
    ceiling: levels::UART.ceiling,
    quota: 64 * PAGE,
    handle_limit: 32,
    restart: Restart::Always,
    console: true,
    log: true,
    trace: false,
    #[cfg(feature = "timeline")]
    timeline: None,
    windows: &[
        Window {
            name: "ecam",
            base: FUNCTION,
            len: PAGE,
            duplicate: false,
            write_combine: false,
            at: crate::table::At::Fixed,
        },
        Window {
            name: "bar",
            base: BAR,
            len: 16 * PAGE,
            duplicate: false,
            write_combine: false,
            at: crate::table::At::Fixed,
        },
    ],
    bindings: &[Binding {
        name: "irq",
        line: LINE,
        edge: false,
        of: None,
    }],
    connects: &[],
    args: &FUNCTION.to_le_bytes(),
    dma: &[Dma {
        name: "dma",
        size: 16 * PAGE,
        uncached: true,
        duplicate: false,
    }],
    // A Virtio reset through `device_status`, which reads 0 once done,
    // while the function decodes its BARs (Write::only_if), then the
    // command word 0: VZ keeps a device's DMA going with bus mastering off
    // alone.
    pin_holders: 0,
    quiesce: &[
        Write {
            window: "bar",
            offset: DEVICE_STATUS,
            bits: 8,
            value: 0,
            settled: 0xFF,
            only_if: Some(Gate {
                window: "ecam",
                offset: COMMAND,
                bits: MEMORY,
                stands: &[],
            }),
            confirm: None,
        },
        // The command word; its status half reads back what it holds. VZ
        // stops the machine at a byte write to the configuration space.
        Write {
            window: "ecam",
            offset: COMMAND,
            bits: 32,
            value: 0,
            settled: 0xFFFF,
            only_if: None,
            confirm: None,
        },
    ],
    start: &[],
    release: &[],
    trusted: true,
    root: false,
    shares: Shares::CREATOR,
    cpus: GENERAL_CPUS,
    waits: &[],
    budgets: super::ramfs::CONSOLE_BUDGETS,
    free: super::ramfs::SERVICE_FREE,
    broken_after: None,
    safe: crate::table::Safety::No,
    follows_exit: None,
    calls_at: 0,
    band_calls: None,
    mac_alias: None,
    ssh_key: false,
    essential: true,
};

/// The walk of bus 0 (tests/pci-walk): one window over the whole ECAM of
/// the bus, 32 devices of 32 KiB, which includes the console's function
/// (whose driver also holds a window there) and the entropy device's. The
/// program ends by itself; it needs no binding and no DMA.
pub const PCI_WALK: Record = Record {
    name: "pci-walk",
    program: "pci-walk",
    priority: 30,
    ceiling: 30,
    restart: Restart::Never,
    windows: &[Window {
        name: "ecam",
        base: 0x4000_0000,
        len: 0x10_0000,
        duplicate: false,
        write_combine: false,
        at: crate::table::At::Fixed,
    }],
    bindings: &[],
    args: &[],
    dma: &[],
    quiesce: &[],
    start: &[],
    release: &[],
    ..super::entropy::RNG_VZ
};

/// The image of the walk: the console's driver for the lines and the walk.
pub const PCI_WALK_TABLE: &[Record] = &[CONSOLE, PCI_WALK];

pub const TABLE: &[Record] = &[
    CONSOLE,
    Record {
        connects: &["uart"],
        ..super::normal::TABLE[1]
    },
];

/// The POSIX services and probe of `ramfs::POSIX_ABI_TABLE`, the probe
/// reading the console through the driver.
pub const POSIX_ABI_TABLE: &[Record] = &[
    CONSOLE,
    super::ramfs::POSIX_ABI_TABLE[0],
    super::ramfs::POSIX_ABI_TABLE[1],
    super::ramfs::POSIX_ABI_TABLE[2],
    super::ramfs::POSIX_ABI_TABLE[3],
    Record {
        connects: &[
            "ramfs",
            "clock",
            "clock-peer",
            "posix",
            "long",
            "uart",
            "entropy",
        ],
        ..super::ramfs::POSIX_ABI_TABLE[4]
    },
    super::ramfs::POSIX_ABI_TABLE[5],
    super::ramfs::POSIX_ABI_TABLE[6],
    super::entropy::RNG_VZ,
    super::entropy::ENTROPY,
];

/// The paid process pool and native loader fixture on VZ's PCI devices.
pub const POSIX_NATIVE_TABLE: &[Record] = &[
    CONSOLE,
    super::ramfs::POSIX_PROCS_TABLE[0],
    super::ramfs::POSIX_PROCS_TABLE[1],
    super::ramfs::POSIX_PROCS_TABLE[2],
    super::ramfs::POSIX_PROCS_TABLE[3],
    super::ramfs::POSIX_PROCS_TABLE[4],
    super::entropy::RNG_VZ,
    super::ramfs::POSIX_PROCS_TABLE[6],
];

/// The RAM file service and a probe that reads the console, as
/// `ramfs::BUSYBOX_DIALOG_TABLE` on QEMU.
pub const BUSYBOX_DIALOG_TABLE: &[Record] = &[
    CONSOLE,
    super::ramfs::RAM_FIFO_CLOCKED,
    super::ramfs::BUSYBOX_DIALOG_TABLE[2],
    // No PL031 on VZ: the clock starts at the time `tools/vz-run.swift`
    // wrote into the boot image.
    super::ramfs::POSIX_ABI_TABLE[2],
    super::ramfs::BUSYBOX_DIALOG_TABLE[4],
    // The launcher takes its stack canary from the entropy service.
    super::ramfs::BUSYBOX_DIALOG_TABLE[5],
    super::ramfs::TTY,
    super::entropy::RNG_VZ,
    super::entropy::ENTROPY,
];

/// The probe of the terminal in C over the Virtio console's driver, as
/// `ramfs::POSIX_TTY_TABLE` on QEMU.
pub const POSIX_TTY_TABLE: &[Record] = &[
    CONSOLE,
    super::ramfs::POSIX_TTY_TABLE[1],
    super::ramfs::POSIX_TTY_TABLE[2],
    super::ramfs::POSIX_TTY_TABLE[3],
    super::ramfs::POSIX_TTY_TABLE[4],
    super::ramfs::POSIX_TTY_TABLE[5],
    super::ramfs::TTY,
    super::entropy::RNG_VZ,
    super::entropy::ENTROPY,
];

/// The probes of console input and interruption, as
/// `ramfs::POSIX_DIALOG_TABLE` on QEMU.
pub const POSIX_DIALOG_TABLE: &[Record] = &[
    CONSOLE,
    super::ramfs::RAM_CLOCKED,
    super::ramfs::POSIX_ABI_TABLE[1],
    super::ramfs::POSIX_ABI_TABLE[2],
    super::ramfs::POSIX_DIALOG_TABLE[4],
    super::entropy::RNG_VZ,
    super::entropy::ENTROPY,
];

/// rtbench as a client beside the driver, which shows its lines: its main
/// thread at 20, its workers up to 30 (tests/rtbench), the driver at 60
/// above them all with its timer of 50 ms.
pub const RTBENCH_TABLE: &[Record] = &[
    CONSOLE,
    Record {
        name: "rtbench",
        program: "rtbench",
        priority: 20,
        ceiling: 30,
        // The lazy_touch row holds 2048 pages of its own (tests/rtbench).
        quota: 3072 * PAGE,
        handle_limit: 64,
        restart: Restart::Never,
        trace: false,
        #[cfg(feature = "timeline")]
        timeline: None,
        ..super::normal::TABLE[1]
    },
];

/// rtbench 2 on VZ: the image of `ramfs::RTBENCH_POSIX_TABLE` with the
/// Virtio console's driver for the console.
pub const RTBENCH_POSIX_TABLE: &[Record] = &[
    CONSOLE,
    super::ramfs::RAM_FIFO_CLOCKED,
    super::ramfs::RTBENCH_POOL,
    super::ramfs::POSIX_ABI_TABLE[2],
    super::ramfs::PIPE,
    Record {
        name: "bench-uart",
        ..super::ramfs::LONG
    },
    super::ramfs::TTY,
    super::ramfs::LOAD,
    super::ramfs::RTBENCH,
    super::entropy::RNG_VZ,
    super::entropy::ENTROPY,
];

/// The probe of the terminal service over the Virtio console's driver, as
/// `ramfs::TTY_TABLE` on QEMU.
pub const TTY_TABLE: &[Record] = &[CONSOLE, super::ramfs::TTY, super::ramfs::TTY_TABLE[2]];
