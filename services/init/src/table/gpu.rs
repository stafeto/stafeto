// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The display service (services/virtio-gpu) and the images of its probe
//! (tests/gpu-probe): `GPU` on QEMU's virtio-mmio, for the images that
//! show a screen.
//!
//! QEMU's `virt` has 32 virtio-mmio transports of 0x200 bytes from
//! 0xa000000, transport i at SPI 16 + i (INTID 48 + i). Init gives no two
//! windows the same page (spec 9), and the page of transports 24 to 31
//! (0xa003000) is the entropy driver's, so the device sits on transport
//! 23, the one at 0xa002e00 on its own page, INTID 71: xtask puts the
//! device there (`-device virtio-gpu-device,bus=virtio-mmio-bus.23`,
//! qemu::GPU). Empty transports on the same page read as a device with ID
//! 0; the driver checks the magic and the ID at its address before it
//! writes.
//!
//! The service holds four DMA objects: `dma` (16 pages, uncached: the two
//! queues, then the commands and their answers), `fb` (`SCREEN_PAGES`, 1024
//! pages, of cached memory: the screen's buffer, which the owner of the
//! screen maps), `pool` (`SCREEN_PAGES` more of cached memory: a buffer the
//! owner may have shown directly, the device's resource 2) and `cursor` (4 pages,
//! uncached: the cursor's picture of 64 by 64 points, resource 3), the
//! last three with DUPLICATE so that the owner gets a copy with MAP_READ and
//! MAP_WRITE only. Their physical addresses come first in the own
//! arguments, in this order, and the transport's address after them
//! (offset 32). The device masters the bus with no SMMU
//! (spec 9): the driver is trusted, and init stops the device before the
//! objects of an instance that ended go: Status 0, which reads 0 once the
//! reset is done.
//!
//! Level 33 (spec 3, section 4): above the processes of POSIX, whose
//! ceilings stay at 31 in the tables, and below the services at 40 and
//! above, which never call it.

use super::{Binding, Dma, GENERAL_CPUS, Kind, Record, Restart, Shares, Window, Write};
use crate::PAGE;
use crate::watch::Watch;

const MS: u64 = 1_000_000;
/// The virtio-mmio transport of the device on QEMU and its line.
pub const TRANSPORT: u64 = 0x0a00_2e00;
pub const LINE: u32 = 48 + 23;
/// `Status` of a virtio-mmio transport (Virtio 1.2, 4.2.2).
const MMIO_STATUS: u64 = 0x70;

/// The pages of the screen's buffer and of the pool: the largest mode the
/// display service supports (`proto_gpu::BUFFER_BYTES`, 4 MiB, the largest
/// contiguous object of the kernel: 1280 by 800 points of 4 bytes), whatever
/// mode the device has. The service takes the mode from the device and uses
/// the first `Mode::pages` of the objects; at the default mode, 640 by 400,
/// that is 250 of the 1024.
pub const SCREEN_PAGES: u64 = 1024;

/// The objects of an instance: the queues and the commands, the buffer of
/// the screen, the pool and the cursor's picture.
pub const DMA: &[Dma] = &[
    Dma {
        name: "dma",
        size: 16 * PAGE,
        uncached: true,
        duplicate: false,
    },
    Dma {
        name: "fb",
        size: SCREEN_PAGES * PAGE,
        uncached: false,
        duplicate: true,
    },
    Dma {
        name: "pool",
        size: SCREEN_PAGES * PAGE,
        uncached: false,
        duplicate: true,
    },
    Dma {
        name: "cursor",
        size: 4 * PAGE,
        uncached: true,
        duplicate: true,
    },
];

/// The display service.
pub const GPU: Record = Record {
    name: "gpu",
    program: "virtio-gpu",
    kind: Kind::Service(Watch {
        period_ns: 250 * MS,
        deadline_ns: 1000 * MS,
    }),
    priority: 33,
    ceiling: 33,
    quota: 96 * PAGE,
    handle_limit: 64,
    restart: Restart::Always,
    console: true,
    log: false,
    trace: false,
    windows: &[Window {
        name: "mmio",
        base: TRANSPORT & !(PAGE - 1),
        len: PAGE,
        duplicate: false,
        at: crate::table::At::Fixed,
    }],
    bindings: &[Binding {
        name: "irq",
        line: LINE,
        edge: false,
        of: None,
    }],
    connects: &[],
    args: &TRANSPORT.to_le_bytes(),
    dma: DMA,
    // A write of 0 to Status resets the device; it reads 0 once done.
    quiesce: &[Write {
        window: "mmio",
        offset: (TRANSPORT & (PAGE - 1)) + MMIO_STATUS,
        bits: 32,
        value: 0,
        settled: 0xFFFF_FFFF,
        only_if: None,
        confirm: None,
    }],
    start: &[],
    release: &[],
    trusted: true,
    root: false,
    shares: Shares::CREATOR,
    cpus: GENERAL_CPUS,
    waits: &[],
    budgets: &[],
    free: 0,
    broken_after: None,
};

/// The first probe, the owner (role `o`): opens the screen, draws and
/// shows, refuses a second owner, and ends holding the screen.
const PROBE: Record = Record {
    name: "gpu-probe",
    program: "gpu-probe",
    kind: Kind::Client,
    priority: 30,
    ceiling: 30,
    quota: 96 * PAGE,
    handle_limit: 32,
    restart: Restart::Never,
    console: true,
    log: false,
    trace: false,
    windows: &[],
    bindings: &[],
    connects: &["gpu"],
    args: b"o",
    dma: &[],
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
};

/// The second probe (role `s`): takes the screen once the first ended,
/// finds the buffer cleared, closes the screen and finds the buffer
/// cleared again, kills the service and opens the screen of the new
/// instance.
const PROBE_B: Record = Record {
    name: "gpu-probe-b",
    args: b"s",
    ..PROBE
};

/// The probe's image on QEMU.
pub const TABLE: &[Record] = &[GPU, PROBE, PROBE_B];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_buffer_and_the_pool_are_the_screen_of_the_largest_mode() {
        assert_eq!(SCREEN_PAGES * PAGE, u64::from(proto_gpu::BUFFER_BYTES));
        let sizes: Vec<(&str, u64)> = DMA.iter().map(|d| (d.name, d.size / PAGE)).collect();
        assert_eq!(
            sizes,
            [("dma", 16), ("fb", 1024), ("pool", 1024), ("cursor", 4)]
        );
        // Each is a contiguous object of the kernel: at most 1024 pages.
        const { assert!(SCREEN_PAGES <= abi::MAX_CONTIGUOUS_PAGES) };
        // The default mode and the largest one both fit.
        for mode in [proto_gpu::Mode::DEFAULT, proto_gpu::Mode::new(1280, 800)] {
            assert!(mode.pages() <= SCREEN_PAGES);
        }
    }
}
