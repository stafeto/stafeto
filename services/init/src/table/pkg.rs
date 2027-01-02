// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The tables of the package stages on QEMU's `virt` machine: the walk of
//! bus 0 (tests/pci-walk), which measures the host bridge, the disk's
//! function and its BAR before a driver relies on them, and the disk
//! service (services/virtio-blk) with its probe (tests/blk-probe), and the package service
//! (services/pkgd) with its probe (tests/store-probe).
//!
//! The disk is the Virtio PCI function at device 1 of bus 0 (xtask's
//! `qemu::store`): the page of its configuration in ECAM, BAR 4 of 16 KiB at
//! the start of the 32-bit window, which the driver measures and sets, and
//! INTA, INTID 36 by the swizzle of the tree's `interrupt-map`
//! (virtio_pci::qemu). The device masters the bus with no SMMU (spec 9): the
//! driver is trusted, and init stops the device before the DMA object of an
//! instance that ended goes, with the Virtio reset while the function
//! decodes its BAR, then the command word 0.

use super::{
    At, Binding, Budget, Confirm, Dma, GENERAL_CPUS, Gate, Kind, Record, Restart, Shares, Wait,
    Window, Write,
};
use crate::PAGE;
use crate::watch::Watch;
use virtio_pci::qemu;

const MS: u64 = 1_000_000;

/// The walk of bus 0 (tests/pci-walk): one window over the ECAM of bus 0,
/// 32 devices of 32 KiB. The program ends by itself; it needs no binding
/// and no DMA.
pub const PCI_WALK_QEMU: Record = Record {
    windows: &[Window {
        name: "ecam",
        base: virtio_pci::qemu::ECAM,
        len: 0x10_0000,
        duplicate: false,
        write_combine: false,
        at: crate::table::At::Fixed,
    }],
    ..super::vz::PCI_WALK
};

/// The image of the walk: the PL011's driver for the lines and the walk.
pub const PCI_WALK_QEMU_TABLE: &[Record] = &[super::normal::TABLE[0], PCI_WALK_QEMU];

/// `device_status` of the Virtio common configuration at the start of
/// BAR 4, the command word of the function and its bit of decoding.
const DEVICE_STATUS: u64 = 0x14;
const COMMAND: u64 = 4;
const MEMORY: u32 = 1 << 1;
/// The machine kind of the driver's arguments: QEMU's `virt`.
const MACHINE_QEMU: u64 = 1;

/// The own arguments of the disk driver after the DMA object's physical
/// address: the function's page of configuration and the machine kind.
const BLK_ARGS: [u8; 16] = {
    let mut args = [0; 16];
    let (function, machine) = (
        qemu::DISK_FUNCTION.to_le_bytes(),
        MACHINE_QEMU.to_le_bytes(),
    );
    let mut i = 0;
    while i < 8 {
        args[i] = function[i];
        args[8 + i] = machine[i];
        i += 1;
    }
    args
};

/// The disk service, level 39: not below its client, `pkgd` (whose ceiling
/// stays at 38 or less), above the network service and the entropy driver,
/// below the services it never calls. Its steps stay under 0.9 of term B,
/// and no more than five requests are with the device.
pub const BLK: Record = Record {
    name: "blk",
    program: "virtio-blk",
    kind: Kind::Service(Watch {
        period_ns: 250 * MS,
        deadline_ns: 1000 * MS,
    }),
    priority: levels::BLK.level,
    ceiling: levels::BLK.ceiling,
    // Beyond the mappings, the client's buffer of 16 pages and the BAR's 4
    // need page tables.
    quota: 64 * PAGE,
    handle_limit: 32,
    restart: Restart::Always,
    console: true,
    log: false,
    trace: false,
    #[cfg(feature = "timeline")]
    timeline: None,
    windows: &[
        Window {
            name: "ecam",
            base: qemu::DISK_FUNCTION,
            len: PAGE,
            duplicate: false,
            write_combine: false,
            at: crate::table::At::Fixed,
        },
        Window {
            name: "bar",
            base: qemu::DISK.bar,
            len: qemu::DISK.len,
            duplicate: false,
            write_combine: false,
            at: crate::table::At::Fixed,
        },
    ],
    bindings: &[Binding {
        name: "irq",
        line: qemu::DISK_LINE,
        edge: false,
        of: None,
    }],
    connects: &[],
    args: &BLK_ARGS,
    // The queue's two pages, the headers, and four cells of 16 KiB
    // (virtio_blk::dma): 32 pages, a power of two.
    dma: &[Dma {
        name: "dma",
        size: 32 * PAGE,
        uncached: true,
        duplicate: false,
    }],
    // As the console on VZ: the Virtio reset while the function decodes
    // its BAR, then the command word 0, which stops its bus mastering.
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
};

/// The bytes of the store of an image with no disk: 256 MiB, the object of the memory disk.
pub const MEMORY_STORE_BYTES: u64 = 256 << 20;

/// The own arguments of the memory disk: the size of its object in bytes.
const MEMBLK_ARGS: [u8; 8] = MEMORY_STORE_BYTES.to_le_bytes();

/// The disk service over a memory object (services/mem-blk), under the name and at the level of
/// the Virtio driver, so `pkgd` finds it the same way. It needs no window, no binding and no
/// DMA. Its quota is the pages of the object and 2 048 for their list, the mappings and the
/// client's buffer. It never restarts: a new instance would show a running `pkgd` an empty
/// disk.
pub const MEMBLK: Record = Record {
    program: "mem-blk",
    quota: (MEMORY_STORE_BYTES / PAGE + 2_048) * PAGE,
    restart: Restart::Never,
    windows: &[],
    bindings: &[],
    args: &MEMBLK_ARGS,
    dma: &[],
    quiesce: &[],
    trusted: false,
    // The store of the packages: without it `pkg` fails and the system goes on.
    essential: false,
    ..BLK
};

/// The PCI id of the NVMe controller of QEMU (`-device nvme`): Red Hat's vendor id and device
/// 0x0010.
pub const QEMU_NVME_ID: u32 = 0x1b36_0010;
/// The bytes of BAR 0 the NVMe service maps: the registers and the doorbells, the MSI-X table
/// and its pending bits lie in the first 16 KiB on EBS and on QEMU.
pub(super) const NVME_BAR_LEN: u64 = 4 * PAGE;
/// `CC` and `CSTS` of the controller (NVM Express Base Specification, the controller
/// properties) and the bits the stop uses.
const NVME_CC: u64 = 0x14;
const NVME_CSTS: u64 = 0x1c;
/// `CC` as the library programs it (`nvme::regs::cc_enable`: enabled, 64-byte submission and
/// 16-byte completion entries) with a normal shutdown asked for (SHN = 01).
const NVME_CC_SHUTDOWN: u32 = 1 | 6 << 16 | 4 << 20 | 1 << 14;
/// `CSTS.RDY`, and `CSTS.SHST` (bits 3:2) at 10, the shutdown processing complete.
const NVME_RDY: u32 = 1;
const NVME_SHST_MASK: u32 = 0b11 << 2;
const NVME_SHST_COMPLETE: u32 = 0b10 << 2;
/// The stop of the controller, in the order of the specification: a normal shutdown (the
/// controller flushes what it holds and says so in `CSTS.SHST`), written only while the
/// controller is ready, then `CC` 0 (the controller stops its DMA, which `CSTS.RDY` 0 says).
/// When a confirmation fails, init keeps the DMA objects and marks the record broken.
static NVME_STOP: [Write; 2] = [
    Write {
        window: "bar",
        offset: NVME_CC,
        bits: 32,
        value: NVME_CC_SHUTDOWN,
        settled: 0,
        only_if: Some(Gate {
            window: "bar",
            offset: NVME_CSTS,
            bits: NVME_RDY,
            stands: &[],
        }),
        confirm: Some(Confirm {
            window: "bar",
            offset: NVME_CSTS,
            mask: NVME_SHST_MASK,
            value: NVME_SHST_COMPLETE,
            named: true,
            csts: true,
        }),
    },
    Write {
        window: "bar",
        offset: NVME_CC,
        bits: 32,
        value: 0,
        settled: 0,
        only_if: None,
        confirm: Some(Confirm {
            window: "bar",
            offset: NVME_CSTS,
            mask: NVME_RDY,
            value: 0,
            named: false,
            csts: true,
        }),
    },
];
/// The command word of the function goes to 0 after the stop (bus mastering and memory
/// decoding off, through the page of its configuration), also when a step of the stop did not
/// confirm.
static NVME_RELEASE: [Write; 1] = [Write {
    window: "ecam",
    offset: 4,
    bits: 32,
    value: 0,
    settled: 0xFFFF,
    only_if: None,
    confirm: None,
}];
/// The command word the start writes: memory decoding, bus mastering and INTx off (`pci::enable`),
/// before each load of the service.
const NVME_COMMAND: u32 = pci::MEMORY | pci::BUS_MASTER | pci::INTX_DISABLE;
static NVME_START: [Write; 1] = [Write {
    window: "ecam",
    offset: 4,
    bits: 32,
    value: NVME_COMMAND,
    settled: NVME_COMMAND,
    only_if: None,
    confirm: None,
}];
/// The memory of the controller: the queues, the lists of PRPs and the buffer of Identify in
/// one uncached object of 32 KiB (`nvme::MEM_BYTES`), and the four cells of 16 KiB, cached (the
/// DMA is coherent on EC2 and under QEMU). The controller addresses both as the physical
/// addresses init gives the service, `nvme` first.
const NVME_DMA: &[Dma] = &[
    Dma {
        name: "nvme",
        size: 8 * PAGE,
        uncached: true,
        duplicate: false,
    },
    Dma {
        name: "cells",
        size: 16 * PAGE,
        uncached: false,
        duplicate: false,
    },
];
/// The two MSI-X vectors of the function: 0 for the admin queue, 1 for the I/O pair. Each is an
/// event of the function's MSI device, bound with the label of its binding.
const NVME_QEMU_BINDINGS: &[Binding] = &[
    Binding::msi_of("irq0", QEMU_NVME_ID, 1, 0),
    Binding::msi_of("irq1", QEMU_NVME_ID, 1, 1),
];
const NVME_QEMU_WINDOWS: &[Window] = &[
    Window {
        name: "bar",
        base: 0,
        len: NVME_BAR_LEN,
        duplicate: false,
        write_combine: false,
        at: At::Bar {
            id: QEMU_NVME_ID,
            index: 1,
            bar: 0,
        },
    },
    Window {
        name: "ecam",
        base: 0,
        len: PAGE,
        duplicate: false,
        write_combine: false,
        at: At::Config {
            id: QEMU_NVME_ID,
            index: 1,
        },
    },
];
/// The budget of the request thread: 100 us of each 10 ms (1 % of CPU 0), at 32 once spent.
/// A request takes one copy of a cell (about 5 us on t4g) and a doorbell, so about 15 commands
/// fit one period, 24 MiB/s, which the store and the keys of the system never come near; the
/// polling of the queue while a command is out (500 us) is counted in it.
pub const NVME_BUDGETS: &[Budget] = &[Budget::of("serve", levels::NVME.budget())];

/// The disk service over the second NVMe controller of QEMU's machine with edk2 (the data disk
/// beside the ESP's: `xtask nvme-persist`), under the name and at the level of the Virtio
/// driver, so `pkgd` finds it the same way. The function is found by its PCI id and index,
/// the walk of the platform gives its BAR as the firmware set it. The DMA of the device is
/// coherent, and init stops the controller before it lets the objects go. Beyond the
/// mappings, the client's buffer of 16 pages and the BAR's 4 need page tables.
pub const NVME_QEMU_BLK: Record = Record {
    program: "nvme-blk",
    quota: 96 * PAGE,
    windows: NVME_QEMU_WINDOWS,
    bindings: NVME_QEMU_BINDINGS,
    args: &[],
    dma: NVME_DMA,
    quiesce: &NVME_STOP,
    start: &NVME_START,
    release: &NVME_RELEASE,
    budgets: NVME_BUDGETS,
    free: super::ramfs::SERVICE_FREE,
    ..BLK
};

/// The own arguments of the data volume of QEMU's machine (`nvme-blk`, after the addresses of the DMA
/// objects): the kind 1 (the serial number of Identify Controller) and the serial of the disk
/// that `xtask nvme-persist` gives the second controller (`serial=stafeto-data`). The service serves
/// a controller with another serial number never: the ESP's is `stafeto-esp`.
const NVME_QEMU_DATA_WANT: &[u8] = b"\x01stafeto-data";

/// The data volume of QEMU's machine with edk2: the NVMe disk service under the name `datadisk`,
/// which `datafs` connects to, with the check of the volume's identity (the serial number). The record
/// is optional on this platform: a machine without the controller has no `datadisk`, and `datafs`
/// serves nothing (`not mounted`).
pub const NVME_QEMU_DATA: Record = Record {
    name: "datadisk",
    args: NVME_QEMU_DATA_WANT,
    ..NVME_QEMU_BLK
};

/// The data volume that the Virtio disk of QEMU's `virt` gives, under the name `datadisk`.
pub const BLK_DATADISK: Record = Record {
    name: "datadisk",
    ..BLK
};

/// The platform of QEMU's `virt` with `highmem-ecam=off` under edk2 (the machines of
/// `xtask efi`): the ECAM of the machine below 4 GiB, buses 0 to 15, the walk over bus 0, which
/// holds every function.
pub const QEMU_PLATFORM: crate::resolve::Platform = crate::resolve::Platform {
    ecam: pci::Ecam {
        base: qemu::ECAM,
        first_bus: 0,
        last_bus: 15,
    },
    scan_last_bus: 0,
    io_shift: 0,
    optional: &["datadisk"],
};

/// BAR 0 of the function, the command and data lines' register of the SD host controller (SD
/// Host Controller 4.20, 2.2.16) and its two reset bits.
const BAR0: u64 = 0x10;
const SD_RESET: u64 = 0x2c;
const SD_RESET_CMD: u32 = 1 << 25;
const SD_RESET_DAT: u32 = 1 << 26;
/// The command word the service runs with: memory decoding and bus mastering, INTx on.
const SD_COMMAND: u32 = pci::MEMORY | pci::BUS_MASTER;
/// Before each load of the service: the BAR of its registers, then the command word.
pub(crate) static SD_START: [Write; 2] = [
    Write {
        window: "ecam",
        offset: BAR0,
        bits: 32,
        value: qemu::SD_BAR as u32,
        settled: 0xFFFF_FFF0,
        only_if: None,
        confirm: None,
    },
    Write {
        window: "ecam",
        offset: COMMAND,
        bits: 32,
        value: SD_COMMAND,
        settled: SD_COMMAND | pci::INTX_DISABLE,
        only_if: None,
        confirm: None,
    },
];
/// The stop of the controller before its memory goes (spec of the controller, 3.10.1): the
/// command line, then the data lines with the DMA, each confirmed by its bit reading 0. The
/// same writes stop the card's clock.
const fn sd_reset(bit: u32) -> Write {
    Write {
        window: "bar",
        offset: SD_RESET,
        bits: 32,
        value: bit,
        settled: 0,
        only_if: Some(Gate {
            window: "ecam",
            offset: COMMAND,
            bits: MEMORY,
            stands: &[],
        }),
        confirm: Some(Confirm {
            window: "bar",
            offset: SD_RESET,
            mask: bit,
            value: 0,
            named: false,
            csts: false,
        }),
    }
}
pub(crate) static SD_STOP: [Write; 2] = [sd_reset(SD_RESET_CMD), sd_reset(SD_RESET_DAT)];
/// The card's memory: the descriptor table and the short answers in one uncached page, and four
/// cells of 16 KiB, cached (the service writes them back and drops them itself). The controller
/// takes 32-bit addresses here: QEMU's machine has its memory below 4 GiB, and the library
/// refuses an object above.
const SD_DMA: &[Dma] = &[
    Dma {
        name: "sd",
        size: PAGE,
        uncached: true,
        duplicate: false,
    },
    Dma {
        name: "cells",
        size: 16 * PAGE,
        uncached: false,
        duplicate: false,
    },
];

/// The record's own bytes of a driver of the card: the type of the partition of this system,
/// then 1 where the service turns the slot's power on (QEMU's firmware powers none).
pub const fn sd_args(power_when_off: bool) -> [u8; 17] {
    let mut args = [0; 17];
    let mut at = 0;
    while at < 16 {
        args[at] = sd_window::TYPE_STAFETO[at];
        at += 1;
    }
    args[16] = power_when_off as u8;
    args
}
const QEMU_SD_ARGS: &[u8] = &sd_args(true);

/// The disk service over one partition of the SD card of QEMU's `virt` (`-device sdhci-pci`
/// and `sd-card`), under the name and at the level of the Virtio driver. The controller masters
/// the bus with no SMMU, so it is trusted.
pub const SD_BLK: Record = Record {
    program: "sd-blk",
    quota: 96 * PAGE,
    windows: &[
        Window {
            name: "ecam",
            base: qemu::SD_FUNCTION,
            len: PAGE,
            duplicate: false,
            write_combine: false,
            at: At::Fixed,
        },
        Window {
            name: "bar",
            base: qemu::SD_BAR,
            len: PAGE,
            duplicate: false,
            write_combine: false,
            at: At::Fixed,
        },
    ],
    bindings: &[Binding {
        name: "irq",
        line: qemu::SD_LINE,
        edge: false,
        of: None,
    }],
    args: QEMU_SD_ARGS,
    dma: SD_DMA,
    quiesce: &SD_STOP,
    start: &SD_START,
    release: &NVME_RELEASE,
    budgets: NVME_BUDGETS,
    free: super::ramfs::SERVICE_FREE,
    // The exit of a controller that cannot reset or of a card that keeps asking for new starts:
    // two in a row, each instance having lived under two minutes, mark the service broken.
    broken_after: Some((8, 2, 2 * crate::restart::WINDOW_NS)),
    ..BLK
};

/// The data volume that the SD card gives, under the name `datadisk`.
pub const SD_DATADISK: Record = Record {
    name: "datadisk",
    ..SD_BLK
};

/// The image of the block probe over the SD card.
pub const BLK_PROBE_SD_TABLE: &[Record] = &[super::normal::TABLE[0], SD_BLK, BLK_PROBE];

/// The image of the data probe over the SD card.
pub const DATA_PROBE_SD_TABLE: &[Record] =
    &[super::normal::TABLE[0], SD_DATADISK, DATAFS, DATA_PROBE];

/// The disk service of the probe of the package service: the Virtio disk, or with the feature
/// `nvme-store` the NVMe disk (`cargo xtask nvme-persist`).
pub const PROBE_BLK: Record = if cfg!(feature = "nvme-store") {
    NVME_QEMU_BLK
} else {
    BLK
};

/// The disk service of the images with a package service: the Virtio disk, or with the feature
/// `memory-store` the memory disk (`cargo xtask pkg-probe memory`).
pub const STORE_BLK: Record = if cfg!(feature = "memory-store") {
    MEMBLK
} else {
    BLK
};

/// The probe of the disk (tests/blk-probe): a client of the service, at 30.
/// It picks its mode from sector 0 of the disk: a pattern and a flush, the
/// check of the pattern with a restart of the service, or the faults the
/// host injects.
pub const BLK_PROBE: Record = Record {
    name: "blk-probe",
    program: "blk-probe",
    kind: Kind::Client,
    priority: 30,
    ceiling: 30,
    // The shared buffer of 16 pages is its own object, mapped in both.
    quota: 64 * PAGE,
    handle_limit: 32,
    restart: Restart::Never,
    console: true,
    log: false,
    trace: false,
    #[cfg(feature = "timeline")]
    timeline: None,
    windows: &[],
    bindings: &[],
    connects: &["blk"],
    args: &[],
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
};

/// The image of the disk probe: the PL011's driver, the disk service and
/// its client.
pub const BLK_PROBE_TABLE: &[Record] = &[super::normal::TABLE[0], BLK, BLK_PROBE];

/// The budgets of the data file service. `serve` is the request thread's: 100 us of each 10 ms
/// (1 % of CPU 0), at 32 once spent. A request is a copy of at most 1 KiB into a job and a reply.
/// `work` is the worker thread's, which does the jobs on the volume at 33: 3 ms of each 10 ms (30 %
/// of CPU 1), at 1 once spent, below every program of POSIX. The level 33 is above the ceiling of
/// the programs (31) and the `SERVICE_LOW` (32) and below the loop of the layer service (34) and
/// the loop of this service (36), which wait for its work: a program that spins on CPU 1 gives way
/// at each wake-up of the worker, and the worker never waits out a quantum of 4 ms. A worker with no budget
/// (a machine with one CPU, a kernel that refuses the budget) stays at `levels::ORDINARY`
/// and is lent the level of the request it serves. It stands on CPU 1 because the budgets
/// of CPU 0 already take 74.5 % of the 75 % the table allows on EC2 (the admission check refuses
/// 30 % more there); the service puts the worker thread on CPU 1 when it has the budget, and a
/// machine with one CPU gets no `work` budget (init gives a budget only to an instance whose mask
/// holds its CPU), so the worker stays on the CPU of the loop with no budget. The budget does not bound the length of
/// a job: a job of seconds (a walk, an RMDIR in a large volume, a long listing) waits for the disk
/// nearly all the time, and a wait spends nothing. It bounds the share of the CPU the worker takes
/// from the programs in the spans where it computes (the checksums of littlefs over blocks in its
/// cache, the compaction of a pair of metadata blocks, a walk over blocks already read): 30 %, and
/// what is left of the period only when nothing else wants the CPU.
pub const DATAFS_BUDGETS: &[Budget] = &[
    Budget::of("serve", levels::DATAFS.budget()),
    Budget::of("work", levels::DATAFS_WORKER.budget()),
];

/// The data file service (services/datafs): the files of `/data` on the data partition of the disk
/// service. Its request thread works at 36 under a budget, above the clients of POSIX (ceiling 31) and
/// below the disk service (39) whose client its worker is, at 33 under its budget (30 without one).
/// Its quota is the worker's stack, the
/// disk buffer and room over. The allocator's window (one bit for
/// each block, 128 KiB for a volume of 4 GiB, 32 pages, and the same again for the copy a walk keeps) and the caches of 512 metadata blocks (2 MiB, 512 pages, for the build of the
/// layer index: stafeto#657) and of 256 blocks of file data (1 MiB, 256 pages: stafeto#951) are in the volume's memory, which is a static of the program in `.bss`: the loader pays for the pages when it makes the process
/// (`rt::loader`, `kernel/src/memory.rs`) and init counts them as a segment at the load
/// (`quota::need_pages` counts the segments of the program besides the quota), so the quota stays
/// at 512 pages. It connects to the disk service and restarts: a new
/// instance mounts the volume again, and a client opens its files again. A service that ends twice in a
/// row with the stuck exit (6, no disk call and no job completed for 20 s with a job waiting) is marked broken: a
/// restart would mount the same volume again and wait on it again, for ever (stafeto#443). A disk that
/// refuses a commit ends it with 7, and it starts again however often that is. A mount that the disk fails again and again leaves the new
/// instance up with no volume.
pub const DATAFS: Record = Record {
    name: "datafs",
    program: "datafsd",
    kind: Kind::Service(Watch {
        period_ns: 250 * MS,
        deadline_ns: 1000 * MS,
    }),
    priority: levels::DATAFS.level,
    ceiling: levels::DATAFS.ceiling,
    quota: 576 * PAGE,
    // The handles the service holds at most: 128 windows (one for each session, until it goes),
    // 128 copies of identity sessions (one for each bound session), 32 identity handles of SESSION
    // requests that wait for a job (`admit::WAITING_MAX`), 24 handles in the jobs in flight (a queued
    // WINDOW, an identity session or a handle for a reply: `admit::JOBS`), and about 40 of its own
    // (the channels, the notifications, the timers, the budgets, the buffer of the disk service and
    // the pages of the clock and of the generations): 352, and a limit of 384.
    handle_limit: 384,
    restart: Restart::Always,
    console: true,
    log: false,
    trace: false,
    #[cfg(feature = "timeline")]
    timeline: None,
    windows: &[],
    bindings: &[],
    connects: &["datadisk"],
    args: &[],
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
    budgets: DATAFS_BUDGETS,
    free: super::ramfs::SERVICE_FREE,
    // Its stuck exit twice in a row, each instance having lived less than a minute: it can come twice
    // within ten minutes on a slow volume walk of EC2, and a storage service marked broken comes back
    // only with a reboot, so it is no more eager than the general window.
    broken_after: Some((6, 2, crate::restart::WINDOW_NS)),
    safe: crate::table::Safety::No,
    follows_exit: Some(7),
    calls_at: 0,
    band_calls: None,
    mac_alias: None,
    ssh_key: false,
    essential: true,
};

/// The budget of the layer service's loop (`serve`): 50 us of each 10 ms on CPU 0 (0.5 %), at 33
/// once spent no more than the 32 of `SERVICE_LOW`, above every program of POSIX. A request is a
/// walk of a path over the index or a batch of a listing, 17,546 ticks at most under `-icount`
/// (the steps of `cargo xtask layer-steps`, 0.9 B), which is a few microseconds of a CPU of EC2:
/// the budget takes eight of the longest steps of each period at the service's own level. The
/// share is the 0.5 % that the table of EC2 left over its 74.5 % on CPU 0 (the data file service 1 %
/// and the NVMe service 1 % are in it): with the layer service the sum of the table is the 75 %
/// the budgets may take, and the reserve of 3 % for the process and package services is whole.
pub const LAYERD_BUDGETS: &[Budget] = &[
    Budget::of("serve", levels::LAYERD.budget()),
    // The hasher thread (the seals and the checks of the layers, the load of a MANIFEST, the merge of
    // a SQUASH and the removal of layers), as the worker of the data file service has one: 1.5 ms of
    // each 10 ms on CPU 1, and once spent it works at the level 1 with the rest.
    Budget::of("work", levels::LAYERD_HASHER.budget()),
    // The worker thread of the copies up and of the writes of COMPOSITION: 0.5 ms of each 10 ms on
    // CPU 1 (5 %), and once spent it works at `levels::ORDINARY` (round robin with the
    // ordinary programs) until the budget fills. A write of COMPOSITION holds the
    // lock of the changes for its data calls, so a thread that spends its budget in the middle of
    // one holds the lock for the rest of the period, 9.5 ms at most.
    Budget::of("copy", levels::LAYERD_WORKER.budget()),
    // The data thread (the reads of the build and of the jobs that open and stat, as orders of the
    // loop): 25 us of each 10 ms on CPU 1 (0.25 %), half of what the hasher gave; once spent it works
    // at `levels::ORDINARY` round robin with the ordinary programs.
    Budget::of("data", levels::LAYERD_DATA.budget()),
    // The change thread (the changes of the name jobs, the commit and the reaper, as orders of the
    // loop, on a session of its own): the other 25 us; once spent it works at `levels::ORDINARY`.
    Budget::of("changes", levels::LAYERD_CHANGES.budget()),
];

/// The layer service (services/layerd): the names of the layered root over the live layer on the
/// data volume. Its loop works at 33, above the clients of POSIX (ceiling 31) and below the data
/// file service (36) it is a native client of; the RAM file service of the lower set runs above
/// both. It connects to the RAM file service (the boot profile, for the lower names) and to the
/// data file service (the label `SERVICE`, for the live layer), and asks the process service who
/// a client is through the notary session init gives a voucher; its root goes to that service
/// with Register (the mark `LAYER`). The loop runs under the budget `LAYERD_BUDGETS` and the
/// thread that registers the root works at the level `free`, 31.
///
/// Two more threads, both at the floor of the services (33) under a budget of their own and on
/// CPU 1, and both lent the level of the highest request they serve while work is queued for them
/// (`rt::lend`, never above the ceiling 34). The worker (`services/layerd/src/worker.rs`) works
/// under the budget `copy` (0.5 ms of each 10 ms): it moves the bytes of a lower file that is
/// written for the first time into the layer and writes COMPOSITION (a write holds the lock of the
/// changes for its calls, so the budget is short and its `low` level is 30, which the lock waits
/// out in 9.5 ms at most), with sessions of its own with the two file services (a second CONNECT
/// to each gives a session of its own: init labels each) and a window of 128 KiB. The hasher
/// (`services/layerd/src/hasher.rs`) works under the budget `work` (1.5 ms of each 10 ms; the worker of
/// the data file service, which also stands at 33 and which it calls, has 3 ms): it
/// hashes the layers (the seal of a frozen layer and the check of a sealed one, SHA-256 in
/// software), loads a sealed layer from its MANIFEST at the start, merges the layers of a SQUASH
/// and removes the files of removed layers, with a third session with the data file service and a
/// window of its own. A thread whose budget the record cannot give (no CPU 1) stands at
/// `levels::ORDINARY` (the hasher at 1) on the CPU of the loop. The work of the RAM file service goes on at its level in steps of 12 KiB, and
/// the work of the data file service under its budget.
///
/// It restarts. A new instance registers its root again (the process service replaces the old
/// one), builds the index of the live layer anew and answers STARTING until it is done; the
/// descriptions of directories the old instance gave out answer STALE (the epoch of the handle),
/// the sessions died with it (a client asks the process service for the root and takes a new
/// session), and the files a program holds belong to the RAM and data file services and live on.
/// The instance ends itself when its session with the data file service answers PEER_CLOSED (exit
/// code 6), and init starts the next one, which waits for the new instance of that service. No
/// exit code marks it broken: a start that fails the same way five times in a minute does (the
/// rule of every record). The start is watched for 30 s (`LAYERD_READY_MS`, set by the measurement of the design
/// report `2026-11-28-layered-fs-c4-aws-2.md`): the first request to the data file service
/// waits for the end of its start (a blank volume is formatted first), and the build of the index
/// of a layer of 8,192 names runs in steps after READY is not yet said.
pub const LAYERD: Record = Record {
    name: "layerd",
    program: "layerd",
    kind: Kind::Service(Watch {
        period_ns: 1000 * MS,
        deadline_ns: super::base::LAYERD_READY_MS as u64 * MS,
    }),
    priority: levels::LAYERD.level,
    ceiling: levels::LAYERD.ceiling,
    // The stack of the loop and of the worker thread, the index (16,384 places, the keys of its
    // directories, their lists of children and the arena: .bss of 1.2 MiB) and the pages of the
    // descriptors are statics that init pays for as segments; the quota is the slots of the sessions the service gives (192), its
    // own channels and the windows of the two threads (`proto_data::WINDOW_BYTES`, 32 pages each, the
    // memory objects of the worker thread and of the hasher).
    quota: (192 + 32 + 32) * PAGE,
    // The handles the service holds at most: 192 copies of identity sessions (one for each bound
    // session, `SESSIONS` of the program), one pass or one Vouch copy in flight, and about 24 of its
    // own (the channels, the notification of the steps, the sessions with the two file services and
    // the notary, the page of the generations, the console, the timers of the heartbeat and of the
    // registrar), 8 of the worker thread (its two sessions, the window, the channel it waits on
    // with the kick, the notification it gives and the thread), 6 of the hasher (its session, the
    // window, the channel, the kick, the notification and the thread) and the 16 copies of channels
    // of programs that wait for a copy or for READY (WAIT with a handle, kept until the copy or the build ends), and 5 of the
    // data thread (its session, its notification, its channel and kick, the thread): 253, and a limit
    // of 256. `layerd::handles` counts them, and a host test of xtask fails when the count changes.
    handle_limit: 256,
    restart: Restart::Always,
    console: true,
    log: false,
    trace: false,
    #[cfg(feature = "timeline")]
    timeline: None,
    windows: &[],
    bindings: &[],
    connects: &["ramfs", "datafs"],
    args: &[],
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
    budgets: LAYERD_BUDGETS,
    free: super::ramfs::SERVICE_FREE,
    // Three exits with the code 8 in a row (the build of the index made no progress for 60 s and the
    // service ended itself, `layerd::buildwatch::STALL_EXIT_CODE`) mark it broken: READY goes to init
    // before the build, so init's watch does not see a stalled build, and each instance lives more
    // than the 60 s of the general rule, so a persistent cause would restart it for ever.
    broken_after: Some((8, 3, 2 * crate::restart::WINDOW_NS)),
    safe: crate::table::Safety::No,
    // The exit with the code 6 (`layerd::DATA_GONE`): the data file service ended and the layer service
    // follows it. The end of the data file service is counted for that service, so it is not counted
    // again for this one (the rule of five failures in a minute would mark both broken at the first
    // instance of this one that fails by itself); the pause still doubles.
    follows_exit: Some(6),
    calls_at: 0,
    band_calls: None,
    mac_alias: None,
    ssh_key: false,
    essential: true,
};

/// The data file service in the tables that have the clock service: it also connects to `clock`, whose
/// page of CLOCK_REALTIME stamps the times of files. The tables of the probes of the volume have no
/// clock service and keep `DATAFS`, whose times the service stamps from its own count. Its identity
/// questions go to the process service through the notary session init gives a service of `VOUCHERS`
/// that asks for `posix` by name (`connects` has no `posix`: a record that connects to it is a POSIX
/// process, and a notary session goes to no such record).
pub const DATAFS_CLOCKED: Record = Record {
    connects: &["datadisk", "clock"],
    ..DATAFS
};

/// The probe of the data file service (tests/data-probe): a client at 30 with a session of the
/// service by name. It starts when the service said READY, the volume mounted or not.
pub const DATA_PROBE: Record = Record {
    name: "data-probe",
    program: "data-probe",
    kind: Kind::Client,
    priority: 30,
    ceiling: 30,
    // The window of the version 4 series (32 pages) beside the probe's own.
    quota: 112 * PAGE,
    handle_limit: 32,
    restart: Restart::Never,
    console: true,
    log: false,
    trace: false,
    #[cfg(feature = "timeline")]
    timeline: None,
    windows: &[],
    bindings: &[],
    connects: &["datafs"],
    args: &[],
    dma: &[],
    pin_holders: 0,
    quiesce: &[],
    start: &[],
    release: &[],
    trusted: false,
    root: false,
    shares: Shares::CREATOR,
    cpus: GENERAL_CPUS,
    waits: &[Wait {
        service: "datafs",
        deadline_ms: 30_000,
    }],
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
};

/// The image of the data probe: the PL011's driver, the disk service, the data file service and the
/// probe.
/// With `nvme-store` the volume lies on the NVMe disk (`cargo xtask data-probe reconnect`).
pub const DATA_PROBE_TABLE: &[Record] = &[
    super::normal::TABLE[0],
    if cfg!(feature = "nvme-store") {
        NVME_QEMU_DATA
    } else {
        BLK_DATADISK
    },
    DATAFS,
    DATA_PROBE,
];

/// The host key service (services/datakey): a client of `datafs` and of the file service that
/// puts the SSH host key of the volume into `/etc/dropbear` and says READY, and keeps a new key on
/// the volume. It is a service for init (READY and the heartbeat, one a second while it waits for
/// the key of the boot script) and, with a volume, stays to keep the account files (`keep.rs`); with
/// no volume it ends once it has said READY. It follows `datafs` in the table, registers before
/// its first call, then asks STATS and beats once a second until `datafs` has ended its search for
/// the volume (200 s at most), and it stands above the programs under a budget
/// (`levels::DATAKEY`), so that a busy program cannot silence its heartbeat. The watch allows it
/// 30 s without a heartbeat.
pub const DATAKEY: Record = Record {
    name: "datakey",
    program: "datakey",
    // Without it the SSH host key and the accounts are not kept over a restart.
    essential: false,
    kind: Kind::Service(Watch {
        period_ns: 1000 * MS,
        deadline_ns: 30_000 * MS,
    }),
    // `break-datakey-plain` puts the service among the programs with no budget, at the lowest
    // level its client's ceiling allows, where a busy SCHED_FIFO 32 program silences it (xtask
    // nvme-persist key busy). The ceiling stays: init takes the expiry of the service's
    // watchdog at it, and must run above that program.
    priority: if cfg!(feature = "break-datakey-plain") {
        levels::POSIX_CEILING - 2
    } else {
        levels::DATAKEY.level
    },
    ceiling: levels::DATAKEY.ceiling,
    quota: 128 * PAGE,
    handle_limit: 64,
    restart: Restart::Never,
    console: true,
    log: false,
    trace: false,
    #[cfg(feature = "timeline")]
    timeline: None,
    windows: &[],
    bindings: &[],
    connects: &["datafs", "ramfs"],
    args: &[],
    dma: &[],
    pin_holders: 0,
    quiesce: &[],
    start: &[],
    release: &[],
    trusted: false,
    root: false,
    shares: Shares::CREATOR,
    cpus: GENERAL_CPUS,
    // No wait: a request to `datafs` is answered once its start is over, the volume mounted or not,
    // and the POSIX launcher may wait for this service (a waited service has no waits of its own).
    waits: &[],
    budgets: if cfg!(feature = "break-datakey-plain") {
        &[]
    } else {
        &[Budget::of("serve", levels::DATAKEY.budget())]
    },
    free: if cfg!(feature = "break-datakey-plain") {
        0
    } else {
        levels::ORDINARY
    },
    broken_after: None,
    safe: crate::table::Safety::No,
    follows_exit: None,
    calls_at: 0,
    band_calls: None,
    mac_alias: None,
    ssh_key: false,
};

/// The probe of the host key service (tests/datakey-probe): the boot script of Dropbear without the
/// shell. Its session with `datakey` (the service registers once it has put the key it found into
/// the file service) holds it back until then; it keeps or makes the key in `/etc/dropbear`.
pub const DATAKEY_PROBE: Record = Record {
    name: "datakey-probe",
    program: "datakey-probe",
    kind: Kind::Client,
    priority: 29,
    ceiling: 29,
    quota: 64 * PAGE,
    handle_limit: 32,
    connects: &["ramfs", "datakey"],
    // The service registers before it looks for the volume, so the probe waits for its READY: the
    // key of the volume is in the file service by then.
    waits: &[Wait {
        service: "datakey",
        deadline_ms: 60_000,
    }],
    ..DATA_PROBE
};

/// The image of the host key probe on the NVMe data disk of QEMU's machine with edk2
/// (`cargo xtask nvme-persist key`): the PL011's driver, the file service, the NVMe disk service, the
/// data file service, the host key service and the probe.
pub const DATAKEY_PROBE_TABLE: &[Record] = &[
    super::normal::TABLE[0],
    super::ramfs::RAM_LEGACY,
    NVME_QEMU_DATA,
    DATAFS,
    DATAKEY,
    DATAKEY_PROBE,
];

/// The image of the host key probe with a busy real-time program on the only CPU, from the moment
/// the key service is READY (`cargo xtask nvme-persist key busy`).
pub const DATAKEY_SPIN_TABLE: &[Record] = &[
    super::normal::TABLE[0],
    super::ramfs::RAM_LEGACY,
    NVME_QEMU_DATA,
    DATAFS,
    DATAKEY,
    DATAKEY_PROBE,
    super::console_flood::beat_spin(&[super::Wait {
        service: "datakey",
        deadline_ms: 60_000,
    }]),
];

/// The image of the disk probe over the NVMe disk of QEMU's machine with edk2
/// (`cargo xtask nvme-persist blk-probe`): the PL011's driver, the NVMe disk service under the name
/// `blk`, which the probe connects to, and the probe.
pub const BLK_PROBE_NVME_TABLE: &[Record] = &[super::normal::TABLE[0], NVME_QEMU_BLK, BLK_PROBE];

/// The package service (pk3-design R2, R5, R15): level 32 for its main thread, below the
/// disk (39) and the file service (48) it calls and above no one it serves but the
/// processes of POSIX (ceiling 31). Its quota is the 16,384 pages of the objects of the
/// packages and 512 of its own. It never restarts: its layers stay in the file service
/// when it ends, and a new instance could not take them over (R12). It connects to the
/// disk and to the file service (the layer session by the name `ramfs/layers`, which init
/// gives a layer client); init gives it the boot image and a notary session of the
/// process service without a record of its own.
pub const PKGD: Record = Record {
    name: "pkgd",
    program: "pkgd",
    // Without it `pkg` fails and the system goes on.
    essential: false,
    kind: Kind::Service(Watch {
        period_ns: 250 * MS,
        deadline_ns: 1000 * MS,
    }),
    priority: levels::PKGD.level,
    ceiling: levels::PKGD.ceiling,
    quota: 16_896 * PAGE,
    handle_limit: 512,
    restart: Restart::Never,
    console: true,
    log: false,
    trace: false,
    #[cfg(feature = "timeline")]
    timeline: None,
    windows: &[],
    bindings: &[],
    connects: &["blk", "ramfs"],
    args: &[],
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
};

/// The probe of the package service (tests/store-probe): the first POSIX process, root,
/// with a session of the package service by name. It starts the program of a package
/// from the disk, so it has the quota of a child of its own.
pub const STORE_PROBE: Record = Record {
    name: "store-probe",
    program: "store-probe",
    args: b"store-probe\0",
    connects: &["ramfs", "clock", "posix", "pkgd", "entropy"],
    root: true,
    quota: super::ramfs::PROCS_QUOTA,
    ..super::ramfs::POSIX
};

/// The image of the store probe: the PL011's driver, the file service, the process, clock
/// and pipe services, the disk and package services and the probe.
pub const STORE_PROBE_TABLE: &[Record] = &[
    super::normal::TABLE[0],
    super::ramfs::RAM_FIFO_CLOCKED,
    Record {
        quota: super::ramfs::POSIX_ABI_TABLE[1].quota + 3 * super::ramfs::PROCS_QUOTA,
        ..super::ramfs::POSIX_ABI_TABLE[1]
    },
    super::ramfs::CLOCK_RTC,
    super::ramfs::PIPE,
    PROBE_BLK,
    PKGD,
    STORE_PROBE,
    super::entropy::RNG,
    super::entropy::ENTROPY,
];

/// The probe of the place `Packages` (tests/pkg-slot): the first POSIX process, root, with a
/// session of the package service by name; its copy forks, spawns and execs.
pub const PKG_SLOT: Record = Record {
    name: "pkg-slot",
    program: "pkg-slot",
    args: b"pkg-slot\0",
    connects: &["ramfs", "pipe", "clock", "posix", "pkgd", "entropy"],
    quota: super::ramfs::PROCS_QUOTA,
    // The disk of the probe is empty: the service formats it before it answers, and the
    // probe starts when it said READY.
    waits: &[Wait {
        service: "pkgd",
        deadline_ms: 30_000,
    }],
    ..STORE_PROBE
};

/// The image of the probe of the place `Packages`: the store probe's services and the probe.
pub const PKG_SLOT_TABLE: &[Record] = &[
    super::normal::TABLE[0],
    STORE_PROBE_TABLE[1],
    STORE_PROBE_TABLE[2],
    STORE_PROBE_TABLE[3],
    STORE_PROBE_TABLE[4],
    BLK,
    PKGD,
    PKG_SLOT,
    super::entropy::RNG,
    super::entropy::ENTROPY,
];

/// The client of the wait probe (xtask init-wait): the program of the store probe, whose
/// file `/test/mode` says `wait` (it prints the time it started and ends), waiting 3 s for
/// the package service's READY.
pub const INIT_WAIT_CLIENT: Record = Record {
    name: "init-wait",
    waits: &[Wait {
        service: "pkgd",
        deadline_ms: 3_000,
    }],
    ..STORE_PROBE
};

/// The image of the wait probe: the store probe's, the client at the end.
pub const INIT_WAIT_TABLE: &[Record] = &[
    super::normal::TABLE[0],
    STORE_PROBE_TABLE[1],
    STORE_PROBE_TABLE[2],
    STORE_PROBE_TABLE[3],
    STORE_PROBE_TABLE[4],
    BLK,
    PKGD,
    INIT_WAIT_CLIENT,
    super::entropy::RNG,
    super::entropy::ENTROPY,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_disk_record_is_where_the_machine_puts_the_disk() {
        assert_eq!(BLK.windows[0].base, 0x3f00_8000);
        assert_eq!(BLK.windows[0].len, PAGE);
        assert_eq!(BLK.windows[1].base, qemu::DISK.bar);
        assert_eq!(BLK.windows[1].len, 0x4000);
        assert_eq!(BLK.bindings[0].line, 36);
        assert!(!BLK.bindings[0].edge);
        assert_eq!(BLK.args[..8], qemu::DISK_FUNCTION.to_le_bytes());
        assert_eq!(BLK.args[8..], 1u64.to_le_bytes());
        assert_eq!(BLK.dma[0].size, 32 * PAGE);
        assert!(BLK.dma[0].uncached && BLK.trusted);
    }

    #[test]
    fn the_memory_disk_is_the_disk_service_with_no_device_and_an_object_of_256_mib() {
        assert_eq!(MEMBLK.name, "blk");
        assert_eq!(MEMBLK.program, "mem-blk");
        assert_eq!(MEMBLK.args, &(256u64 << 20).to_le_bytes());
        assert!(MEMBLK.windows.is_empty() && MEMBLK.bindings.is_empty() && MEMBLK.dma.is_empty());
        assert!(MEMBLK.quiesce.is_empty() && !MEMBLK.trusted);
        assert_eq!(MEMBLK.restart, Restart::Never);
        const { assert!(MEMBLK.quota >= MEMORY_STORE_BYTES) };
        // The level of the driver: above the package service, which calls it.
        assert_eq!((MEMBLK.priority, MEMBLK.ceiling), (39, 39));
        const { assert!(PKGD.ceiling <= MEMBLK.priority) };
        // The store probe's table with the memory disk as its `blk` is a good table.
        let table: Vec<Record> = STORE_PROBE_TABLE
            .iter()
            .map(|r| if r.name == "blk" { MEMBLK } else { *r })
            .collect();
        assert!(crate::table::check(&table).is_ok());
    }

    #[test]
    fn the_host_key_image_is_a_good_table_and_its_service_waits_for_no_one() {
        crate::table::check(DATAKEY_PROBE_TABLE).unwrap();
        // The launcher of a POSIX image may wait for it: a waited service has no waits of its own.
        assert!(DATAKEY.waits.is_empty());
        // The clients of the volume stay below the service that holds it (36).
        const { assert!(DATAKEY.ceiling < DATAFS.priority) };
    }

    #[test]
    fn the_disk_windows_cross_no_other_window_of_its_table() {
        for (i, a) in BLK_PROBE_TABLE.iter().enumerate() {
            for b in &BLK_PROBE_TABLE[i + 1..] {
                for wa in a.windows {
                    for wb in b.windows {
                        assert!(
                            wa.base + wa.len <= wb.base || wb.base + wb.len <= wa.base,
                            "{} and {} overlap",
                            wa.name,
                            wb.name
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn init_stops_the_device_with_the_reset_and_the_command_word() {
        let [reset, command] = BLK.quiesce else {
            panic!("two writes expected");
        };
        assert_eq!((reset.window, reset.offset, reset.bits), ("bar", 0x14, 8));
        assert_eq!(reset.value, 0);
        let gate = reset.only_if.expect("the reset waits for decoding");
        assert_eq!((gate.window, gate.offset, gate.bits), ("ecam", 4, 2));
        assert_eq!(
            (command.window, command.offset, command.bits),
            ("ecam", 4, 32)
        );
        assert_eq!(command.value, 0);
        assert!(command.only_if.is_none());
    }

    #[test]
    fn the_package_service_is_below_the_disk_above_its_clients_and_its_table_is_whole() {
        const { assert!(PKGD.priority <= BLK.priority && PKGD.ceiling <= BLK.priority) };
        assert_eq!((PKGD.priority, PKGD.ceiling), (32, 32));
        for client in STORE_PROBE_TABLE
            .iter()
            .filter(|r| r.connects.contains(&"pkgd"))
        {
            assert!(
                client.ceiling <= PKGD.priority,
                "{} is above pkgd",
                client.name
            );
        }
        assert_eq!(PKGD.quota, (16_384 + 512) * PAGE);
        assert_eq!(PKGD.restart, Restart::Never);
        assert_eq!(PKGD.connects, &["blk", "ramfs"]);
        assert!(!PKGD.is_posix() && !PKGD.trusted && PKGD.dma.is_empty());
        assert!(crate::table::check(STORE_PROBE_TABLE).is_ok());
        assert!(STORE_PROBE.is_posix() && STORE_PROBE.root);
        // The tables of the probes of the wait and of the place Packages: the store probe's
        // services, a client that waits 3 s for pkgd, a POSIX process with its session.
        assert!(crate::table::check(INIT_WAIT_TABLE).is_ok());
        assert!(crate::table::check(PKG_SLOT_TABLE).is_ok());
        assert_eq!(
            INIT_WAIT_CLIENT.waits,
            &[Wait {
                service: "pkgd",
                deadline_ms: 3_000
            }]
        );
        assert!(PKG_SLOT.is_posix() && PKG_SLOT.root && PKG_SLOT.connects.contains(&"pkgd"));
        assert_eq!(PKG_SLOT.waits.len(), 1);
    }

    #[test]
    fn init_gives_pkgd_the_layer_session_the_notary_and_the_image() {
        assert!(crate::table::LAYER_CLIENTS.contains(&"pkgd"));
        assert!(crate::table::VOUCHERS.contains(&"pkgd"));
        assert!(!crate::table::SET_ID_VOUCHERS.contains(&"pkgd"));
        assert!(crate::table::layer_grant(
            &PKGD,
            crate::table::RAM_LAYERS.as_bytes()
        ));
        assert!(!crate::table::layer_grant(
            &STORE_PROBE,
            crate::table::RAM_LAYERS.as_bytes()
        ));
        assert_eq!(crate::table::PACKAGE_SERVICE, "pkgd");
    }

    #[test]
    fn the_probe_is_no_higher_than_the_service() {
        const { assert!(BLK_PROBE.ceiling <= BLK.priority) };
        assert_eq!(BLK_PROBE.connects, &[BLK.name]);
    }

    /// QEMU's machine under edk2: the host bridge, the ESP's NVMe at 00:01.0 and the data
    /// disk's at 00:04.0, each with a 64-bit BAR of 16 KiB above 4 GiB.
    fn qemu_with_two_disks() -> pci::fake::Fake {
        let mut f = pci::fake::Fake::default();
        f.function(pci::Address::new(0, 0, 0), 0x1b36, 0x0008, 0x060000, false);
        f.function(pci::Address::new(0, 1, 0), 0x1b36, 0x0010, 0x010802, false);
        f.mem64(pci::Address::new(0, 1, 0), 0, 0x80_0000_0000, 0x4000);
        f.function(pci::Address::new(0, 4, 0), 0x1b36, 0x0010, 0x010802, false);
        f.mem64(pci::Address::new(0, 4, 0), 0, 0x80_0001_0000, 0x4000);
        f
    }

    fn resolved(table: &[Record]) -> Vec<Record> {
        let mut config = qemu_with_two_disks();
        let store: &'static mut crate::resolve::Store =
            Box::leak(Box::new(crate::resolve::Store::EMPTY));
        crate::resolve::resolve(table, &QEMU_PLATFORM, &mut config, store)
            .unwrap()
            .table
            .to_vec()
    }

    #[test]
    fn the_nvme_disk_is_the_disk_service_at_the_level_of_the_virtio_driver() {
        let r = NVME_QEMU_BLK;
        assert_eq!((r.name, r.program), ("blk", "nvme-blk"));
        assert_eq!((r.priority, r.ceiling), (39, 39));
        const { assert!(PKGD.ceiling <= NVME_QEMU_BLK.priority) };
        assert_eq!(r.restart, Restart::Always);
        assert!(r.trusted && r.connects.is_empty() && r.args.is_empty());
        // The queues' object uncached (8 pages, nvme::MEM_BYTES), the four cells cached.
        let dma: Vec<_> = r.dma.iter().map(|d| (d.name, d.size, d.uncached)).collect();
        assert_eq!(dma, [("nvme", 8 * PAGE, true), ("cells", 16 * PAGE, false)]);
        assert_eq!(r.dma[0].size, nvme::device::MEM_BYTES as u64);
        assert_eq!(r.dma[1].size, nvme::device::CELLS_BYTES as u64);
        // The window of BAR 0 holds the MSI-X table and its pending bits (offsets 0x2000 and
        // 0x3000 on EBS).
        assert_eq!(r.windows[0].len, 4 * PAGE);
        // Vector 0 for the admin queue, 1 for the pair, the second function of the id.
        assert_eq!(
            r.bindings
                .iter()
                .map(|b| (b.name, b.of))
                .collect::<Vec<_>>(),
            [
                ("irq0", Some((QEMU_NVME_ID, 1))),
                ("irq1", Some((QEMU_NVME_ID, 1)))
            ]
        );
        assert_eq!(QEMU_NVME_ID, 0x1b36_0010);
    }

    #[test]
    fn the_nvme_disk_is_stopped_by_a_shutdown_then_cc_zero_and_the_command_word_goes_to_zero() {
        let [shutdown, disable] = NVME_QEMU_BLK.quiesce else {
            panic!("two writes expected");
        };
        // The value is the library's CC with SHN = 01.
        assert_eq!(
            shutdown.value,
            nvme::regs::cc_enable() | nvme::regs::CC_SHN_NORMAL
        );
        assert_eq!((shutdown.offset, u64::from(nvme::regs::CC)), (0x14, 0x14));
        // It goes while the controller is ready, and its confirmation is SHST = 10.
        let gate = shutdown
            .only_if
            .expect("only a controller that runs is told to shut down");
        assert_eq!(
            (gate.window, gate.offset, gate.bits),
            ("bar", u64::from(nvme::regs::CSTS), nvme::regs::CSTS_RDY)
        );
        let confirm = shutdown.confirm.unwrap();
        assert_eq!(
            (confirm.offset, confirm.mask, confirm.value),
            (
                u64::from(nvme::regs::CSTS),
                nvme::regs::CSTS_SHST_MASK,
                nvme::regs::CSTS_SHST_COMPLETE << nvme::regs::CSTS_SHST_SHIFT
            )
        );
        // Then CC = 0, confirmed by RDY = 0.
        assert_eq!((disable.offset, disable.value), (0x14, 0));
        let confirm = disable.confirm.unwrap();
        assert_eq!((confirm.offset, confirm.mask, confirm.value), (0x1c, 1, 0));
        // The command word: 0 after, memory decoding and bus mastering before.
        assert_eq!(NVME_QEMU_BLK.release[0].value, 0);
        assert_eq!(NVME_QEMU_BLK.start[0].value, 0x0406);
    }

    /// A controller whose reset of the data lines may never clear.
    struct SdRegs {
        stuck: u32,
        said: Vec<(&'static str, u64, u32)>,
    }

    impl crate::device::Regs for SdRegs {
        fn write(&mut self, _: &Record, q: &Write) -> bool {
            self.said.push((q.window, q.offset, q.value));
            true
        }

        fn confirmed(&mut self, _: &Record, c: Confirm) -> bool {
            c.mask != self.stuck
        }

        fn gate_open(&mut self, _: &Record, _: Gate) -> bool {
            true
        }
    }

    #[test]
    fn the_sd_controller_is_stopped_by_the_reset_of_its_command_and_data_lines() {
        let [cmd, dat] = SD_BLK.quiesce else {
            panic!("two writes expected");
        };
        for (q, bit) in [(cmd, 1u32 << 25), (dat, 1 << 26)] {
            assert_eq!((q.window, q.offset, q.value), ("bar", 0x2c, bit));
            let c = q.confirm.expect("confirmed");
            assert_eq!((c.offset, c.mask, c.value), (0x2c, bit, 0));
        }
        assert_eq!(SD_BLK.release[0].value, 0);
        let mut good = SdRegs {
            stuck: 0,
            said: Vec::new(),
        };
        assert!(crate::device::stop(&SD_BLK, &mut good));
        assert_eq!(
            good.said,
            [
                ("bar", 0x2c, 1 << 25),
                ("bar", 0x2c, 1 << 26),
                ("ecam", 4, 0)
            ]
        );
        // The data lines never come out of their reset: the stop fails and the command word
        // still goes to zero.
        let mut stuck = SdRegs {
            stuck: 1 << 26,
            said: Vec::new(),
        };
        assert!(!crate::device::stop(&SD_BLK, &mut stuck));
        assert_eq!(stuck.said.last(), Some(&("ecam", 4, 0)));
    }

    /// A controller on a clock of its own: CSTS says the shutdown is complete `takes_ns` after
    /// the write of CC that asks for it, and RDY falls at once.
    struct SlowShutdown {
        takes_ns: u64,
        named_us: u32,
        /// The end of the stop of the system.
        ends: u64,
        at: core::cell::Cell<u64>,
        asked: u64,
        said: Vec<(u64, &'static str, u64)>,
    }

    impl SlowShutdown {
        fn new(takes_ns: u64, named_us: u32, ends: u64) -> Self {
            Self {
                takes_ns,
                named_us,
                ends,
                at: core::cell::Cell::new(0),
                asked: 0,
                said: Vec::new(),
            }
        }

        /// When the command word went to zero.
        fn released(&self) -> u64 {
            let (at, ..) = self.said.last().expect("writes");
            *at
        }
    }

    impl crate::device::Regs for SlowShutdown {
        fn write(&mut self, _: &Record, q: &Write) -> bool {
            if q.confirm.is_some_and(|c| c.named) {
                self.asked = self.at.get();
            }
            self.said.push((self.at.get(), q.window, q.offset));
            true
        }

        fn confirmed(&mut self, _: &Record, c: Confirm) -> bool {
            let (at, asked, takes) = (&self.at, self.asked, self.takes_ns);
            crate::device::wait_confirm(
                c,
                self.named_us,
                // The register shows the state asked for once the shutdown took its time.
                || {
                    if !c.named || at.get() >= asked.saturating_add(takes) {
                        c.value
                    } else {
                        // Ready, the shutdown not complete.
                        NVME_RDY
                    }
                },
                || {
                    at.set(at.get() + 10_000_000);
                    at.get()
                },
                || self.ends,
                || {},
            )
        }

        fn gate_open(&mut self, _: &Record, _: Gate) -> bool {
            true
        }
    }

    const SECOND: u64 = 1_000_000_000;

    #[test]
    fn a_slow_drive_confirms_before_bus_mastering_goes() {
        // 8 s, and the drive names them: init waits, and the command word goes to zero after.
        let mut slow = SlowShutdown::new(8 * SECOND, 8_000_000, u64::MAX);
        assert!(crate::device::stop(&NVME_QEMU_DATA, &mut slow));
        assert!(slow.released() >= 8 * SECOND, "{}", slow.released());
        // The same inside a stop of the system of 30 s.
        let mut stopping = SlowShutdown::new(8 * SECOND, 8_000_000, 30 * SECOND);
        assert!(crate::device::stop(&NVME_QEMU_DATA, &mut stopping));
        // A drive that names no time does not get them.
        let mut silent = SlowShutdown::new(8 * SECOND, 0, u64::MAX);
        assert!(!crate::device::stop(&NVME_QEMU_DATA, &mut silent));
        assert!(silent.released() < 6 * SECOND, "{}", silent.released());
        // One that answers at once costs no more than a look, whatever it names.
        let mut quick = SlowShutdown::new(0, 60_000_000, 30 * SECOND);
        assert!(crate::device::stop(&NVME_QEMU_DATA, &mut quick));
        assert!(quick.released() < SECOND / 10, "{}", quick.released());
    }

    #[test]
    fn a_named_time_stays_inside_the_bounds() {
        // A drive that names an hour and never confirms: the wait ends at 30 s.
        let hour = 3_600_000_000u32;
        let mut never = SlowShutdown::new(u64::MAX, hour, u64::MAX);
        assert!(!crate::device::stop(&NVME_QEMU_DATA, &mut never));
        assert!(
            never.released() < 31 * SECOND,
            "the wait ran {} ns",
            never.released()
        );
        // In a stop of 30 s it leaves the records after the disks their 5 s.
        let mut stopping = SlowShutdown::new(u64::MAX, hour, 30 * SECOND);
        assert!(!crate::device::stop(&NVME_QEMU_DATA, &mut stopping));
        assert!(stopping.released() < 26 * SECOND, "{}", stopping.released());
        // A second drive after the first used up the stop still gets its 2.5 s.
        let mut second = SlowShutdown::new(2 * SECOND, hour, 30 * SECOND);
        second.at.set(29 * SECOND);
        assert!(crate::device::stop(&NVME_QEMU_DATA, &mut second));
    }

    #[test]
    fn a_shutdown_outside_a_stop_gets_five_seconds() {
        // A drive that names no time, or less than it takes.
        for named in [0, 1_000_000] {
            let mut drive = SlowShutdown::new(4 * SECOND, named, u64::MAX);
            assert!(
                crate::device::stop(&NVME_QEMU_DATA, &mut drive),
                "the shutdown of 4 s was cut off at {} ns",
                drive.released()
            );
        }
        // Inside a stop of the system it keeps the 2.5 s.
        let mut stopping = SlowShutdown::new(4 * SECOND, 0, 30 * SECOND);
        assert!(!crate::device::stop(&NVME_QEMU_DATA, &mut stopping));
        assert!(stopping.released() < 3 * SECOND, "{}", stopping.released());
    }

    /// The drives of the data volume and of the system, each complete its own time after the
    /// first write that asks it for its shutdown, on one clock, in a stop that ends after 30 s.
    struct TwoDrives {
        takes: [u64; 2],
        at: core::cell::Cell<u64>,
        /// When each was asked first.
        asked: [Option<u64>; 2],
        /// The drive of the confirmation at hand.
        drive: usize,
    }

    impl TwoDrives {
        /// The worker's teardown of both, the data volume's first, with the other asked ahead.
        fn stop(takes: [u64; 2]) -> [bool; 2] {
            let mut drives = TwoDrives {
                takes,
                at: core::cell::Cell::new(0),
                asked: [None; 2],
                drive: 0,
            };
            assert_eq!(
                crate::device::announce(&NVME_QEMU_BLK, &mut drives),
                !cfg!(feature = "break-init-drives-in-turn")
            );
            [&NVME_QEMU_DATA, &NVME_QEMU_BLK].map(|record| crate::device::stop(record, &mut drives))
        }
    }

    impl crate::device::Regs for TwoDrives {
        fn write(&mut self, record: &Record, q: &Write) -> bool {
            self.drive = usize::from(record.name != NVME_QEMU_DATA.name);
            if q.confirm.is_some_and(|c| c.named) {
                self.asked[self.drive].get_or_insert(self.at.get());
            }
            true
        }

        fn confirmed(&mut self, _: &Record, c: Confirm) -> bool {
            let at = &self.at;
            let takes = self.takes[self.drive];
            let done = self.asked[self.drive].expect("asked").saturating_add(takes);
            // The time the controller names: its own, 30 s for one that hangs.
            let named_us = (takes.min(30 * SECOND) / 1_000) as u32;
            crate::device::wait_confirm(
                c,
                named_us,
                || {
                    if !c.named || at.get() >= done {
                        c.value
                    } else {
                        NVME_RDY
                    }
                },
                || {
                    at.set(at.get() + 10_000_000);
                    at.get()
                },
                || 30 * SECOND,
                || {},
            )
        }

        fn gate_open(&mut self, _: &Record, _: Gate) -> bool {
            true
        }
    }

    #[test]
    fn two_slow_drives_of_one_wave_both_confirm() {
        assert!(crate::device::names_shutdown(&NVME_QEMU_DATA));
        assert!(!crate::device::names_shutdown(&SD_BLK));
        let slow = TwoDrives::stop([23 * SECOND, 20 * SECOND]);
        assert_eq!(slow, [true, true], "the second drive was cut off");
        // A drive that hangs to the end of the stop leaves the other one done.
        let hung = TwoDrives::stop([u64::MAX, 4 * SECOND]);
        assert_eq!(hung, [false, true], "the second drive was cut off");
    }

    /// A controller whose CSTS always shows `csts`, on a clock of its own.
    fn released_after(csts: u32, named_us: u32) -> u64 {
        struct Dead {
            csts: u32,
            named_us: u32,
            at: core::cell::Cell<u64>,
        }
        impl crate::device::Regs for Dead {
            fn write(&mut self, _: &Record, _: &Write) -> bool {
                true
            }

            fn confirmed(&mut self, _: &Record, c: Confirm) -> bool {
                let at = &self.at;
                crate::device::wait_confirm(
                    c,
                    self.named_us,
                    || self.csts,
                    || {
                        at.set(at.get() + 10_000_000);
                        at.get()
                    },
                    || u64::MAX,
                    || {},
                )
            }

            fn gate_open(&mut self, _: &Record, _: Gate) -> bool {
                true
            }
        }
        let mut dead = Dead {
            csts,
            named_us,
            at: core::cell::Cell::new(0),
        };
        assert!(!crate::device::stop(&NVME_QEMU_DATA, &mut dead));
        dead.at.get()
    }

    #[test]
    fn a_controller_that_is_gone_ends_the_wait_at_once() {
        let took = released_after(u32::MAX, 60_000_000);
        assert!(
            took < SECOND / 10,
            "a gone controller was waited for {took} ns"
        );
    }

    #[test]
    fn a_failed_controller_gets_no_named_time() {
        assert_eq!(crate::device::CSTS_CFS, nvme::regs::CSTS_CFS);
        // Ready and failed: 2.5 s for the shutdown and 2.5 s for RDY to fall.
        let took = released_after(NVME_RDY | crate::device::CSTS_CFS, 8_000_000);
        assert!(
            took < 6 * SECOND,
            "a failed controller was waited for {took} ns"
        );
    }

    /// A controller of which only CSTS.RDY matters to the stop.
    struct ReadyRegs(bool);

    impl crate::device::Regs for ReadyRegs {
        fn write(&mut self, _: &Record, _: &Write) -> bool {
            true
        }

        fn confirmed(&mut self, _: &Record, _: Confirm) -> bool {
            true
        }

        fn gate_open(&mut self, _: &Record, _: Gate) -> bool {
            self.0
        }
    }

    #[test]
    fn a_stop_says_when_it_left_the_shutdown_of_a_controller_out() {
        assert!(crate::device::keeps_cache_debt(&NVME_QEMU_DATA));
        assert!(!crate::device::keeps_cache_debt(&SD_BLK));
        for ready in [true, false] {
            let mut skipped = false;
            let held =
                crate::device::stop_noting(&NVME_QEMU_DATA, &mut ReadyRegs(ready), &mut skipped);
            assert!(held);
            assert_eq!(skipped, !ready, "CSTS.RDY = {ready}");
        }
    }

    #[test]
    fn the_word_of_the_cache_debt_lies_in_the_queues_object() {
        let queues = NVME_QEMU_BLK.dma[0];
        assert_eq!(queues.name, "nvme");
        assert!(queues.size >= proto_init::cache_debt::AT as u64 + 4);
        assert_eq!(proto_init::cache_debt::AT, nvme::device::OWNER_AT + 0x1000);
    }

    #[test]
    fn the_nvme_record_finds_the_second_controller_its_bar_and_its_two_vectors() {
        let table: Vec<Record> = STORE_PROBE_TABLE
            .iter()
            .map(|r| if r.name == "blk" { NVME_QEMU_BLK } else { *r })
            .collect();
        let found = resolved(&table);
        let blk = found.iter().find(|r| r.name == "blk").unwrap();
        // The function at 00:04.0 (RID 0x20); the ESP's controller at 00:01.0 (RID 0x08) is index 0.
        let bar = blk.windows.iter().find(|w| w.name == "bar").unwrap();
        assert_eq!((bar.base, bar.len), (0x80_0001_0000, 4 * PAGE));
        let ecam = blk.windows.iter().find(|w| w.name == "ecam").unwrap();
        assert_eq!(ecam.base, QEMU_PLATFORM.ecam.base + (4 << 15));
        let events: Vec<_> = blk.bindings.iter().map(|b| b.event()).collect();
        assert_eq!(events, [Some((0x20, 0)), Some((0x20, 1))]);
        assert_eq!(crate::table::msi_events(blk, 0x20), 2);
        assert!(crate::table::check(&found).is_ok());
    }

    #[test]
    fn the_budgets_of_cpu_zero_with_the_nvme_service_stay_in_the_room_of_the_shell_image() {
        // The shell image's budgets on CPU 0 (the network service 60 %, the three services 8 %,
        // the console driver 1.5 %) and the NVMe service's 1 %, with the reserve of 3 % for the
        // process service and the package service: 73.5 % of the 75 % the table allows.
        let table: Vec<Record> = super::super::base::BASE_TABLE
            .iter()
            .map(|r| if r.name == "blk" { NVME_QEMU_BLK } else { *r })
            .collect();
        let on_zero: u64 = table
            .iter()
            .flat_map(|r| r.budgets.iter())
            .filter(|b| b.cpu == 0)
            .map(Budget::share_ppm)
            .sum();
        assert_eq!(NVME_BUDGETS[0].share_ppm(), 10_000);
        assert_eq!(
            on_zero + crate::table::CPU0_RESERVE_PPM,
            if super::super::ramfs::RAM_BUDGET_ON {
                735_000
            } else {
                685_000
            }
        );
        assert!(on_zero + crate::table::CPU0_RESERVE_PPM <= crate::table::BUDGET_SHARE_MAX_PPM);
        // The table passes the check (the admission of every CPU, `free` below the level).
        let found = resolved(&table);
        assert!(crate::table::check(&found).is_ok());
        let blk = found.iter().find(|r| r.name == "blk").unwrap();
        assert_eq!(blk.free, super::super::ramfs::SERVICE_FREE);
        assert!(blk.free < blk.priority && !blk.budgets.is_empty());
        // The budget has the name the service binds, and the level it works at once spent.
        assert_eq!(NVME_BUDGETS[0].name, "serve");
        assert_eq!(NVME_BUDGETS[0].low, super::super::ramfs::SERVICE_LOW);
    }

    #[test]
    fn a_table_with_the_nvme_disk_left_without_its_second_controller_is_refused() {
        let mut config = pci::fake::Fake::default();
        config.function(pci::Address::new(0, 1, 0), 0x1b36, 0x0010, 0x010802, false);
        config.mem64(pci::Address::new(0, 1, 0), 0, 0x80_0000_0000, 0x4000);
        let store: &'static mut crate::resolve::Store =
            Box::leak(Box::new(crate::resolve::Store::EMPTY));
        let table: Vec<Record> = STORE_PROBE_TABLE
            .iter()
            .map(|r| if r.name == "blk" { NVME_QEMU_BLK } else { *r })
            .collect();
        let refused = crate::resolve::resolve(&table, &QEMU_PLATFORM, &mut config, store);
        assert!(matches!(
            refused,
            Err(crate::resolve::Refusal {
                record: "blk",
                cause: crate::resolve::Cause::NoFunction { index: 1, .. },
                ..
            })
        ));
    }

    #[test]
    fn the_data_volume_is_the_optional_record_datadisk_that_datafs_connects_to() {
        assert_eq!(NVME_QEMU_DATA.name, "datadisk");
        assert_eq!(NVME_QEMU_DATA.program, "nvme-blk");
        assert_eq!(BLK_DATADISK.name, "datadisk");
        assert_eq!(DATAFS.connects, &["datadisk"]);
        // The stuck exit (services/datafs `STUCK`, 6) twice in a row marks the service broken, and
        // no other record has such a rule but the layer service's (the exit 8 of a stalled build,
        // three in a row): a restart of the stuck volume would only repeat it.
        assert_eq!(DATAFS.broken_after, Some((6, 2, crate::restart::WINDOW_NS)));
        for table in [
            crate::table::aws::TABLE,
            crate::table::aws::QEMU_TABLE,
            DATA_PROBE_TABLE,
        ] {
            for record in table
                .iter()
                .filter(|r| r.name != "datafs" && r.name != "layerd")
            {
                assert_eq!(record.broken_after, None, "{}", record.name);
            }
        }
        // The allocator's window of 32 pages and the caches of 512 blocks of metadata and 256 of file data are in a segment of the program, paid at load; the quota
        // does not hold them.
        assert_eq!(DATAFS.quota, 576 * PAGE);
        assert_eq!(DATAKEY_PROBE_TABLE[2].name, "datadisk");
        assert!(DATA_PROBE_TABLE.iter().any(|r| r.name == "datadisk"));
        assert!(DATA_PROBE_TABLE.iter().all(|r| r.name != "blk"));
        assert!(QEMU_PLATFORM.optional.contains(&"datadisk"));
        // The identity wanted comes in the own arguments: the kind 1 (serial) and the value that
        // `xtask nvme-persist` gives the second controller.
        assert_eq!(NVME_QEMU_DATA.args, b"\x01stafeto-data");
        assert!(NVME_QEMU_BLK.args.is_empty());
    }

    #[test]
    fn without_a_data_controller_the_table_goes_on_with_datafs_and_no_datadisk() {
        // A machine with the ESP's controller alone: index 1 of the id is not there.
        let mut config = pci::fake::Fake::default();
        config.function(pci::Address::new(0, 0, 0), 0x1b36, 0x0008, 0x060000, false);
        config.function(pci::Address::new(0, 1, 0), 0x1b36, 0x0010, 0x010802, false);
        config.mem64(pci::Address::new(0, 1, 0), 0, 0x80_0000_0000, 0x4000);
        let store: &'static mut crate::resolve::Store =
            Box::leak(Box::new(crate::resolve::Store::EMPTY));
        let found =
            crate::resolve::resolve(DATAKEY_PROBE_TABLE, &QEMU_PLATFORM, &mut config, store)
                .unwrap();
        assert_eq!(found.skipped[0].unwrap().record, "datadisk");
        assert!(found.table.iter().all(|r| r.name != "datadisk"));
        let datafs = found.table.iter().find(|r| r.name == "datafs").unwrap();
        assert!(datafs.connects.is_empty());
        assert!(crate::table::check(found.table).is_ok());
    }

    /// The layer service sits between the clients of POSIX and the data file service, connects to
    /// the two file services and to nothing else, has a budget and restarts, and the table of its
    /// probe starts it after the data service it is a client of.
    #[test]
    fn the_layer_service_sits_above_the_posix_clients_and_below_the_data_service() {
        use crate::table::ramfs::{LAYER_NAMES_TABLE, POSIX};
        assert_eq!((LAYERD.priority, LAYERD.ceiling), (33, 34));
        const { assert!(POSIX.ceiling < LAYERD.priority && LAYERD.priority < DATAFS.priority) };
        assert_eq!(LAYERD.connects, &["ramfs", "datafs"]);
        assert!(
            !LAYERD.connects.contains(&"posix"),
            "a POSIX record connects to it"
        );
        assert_eq!(LAYERD.budgets, LAYERD_BUDGETS);
        assert_eq!(LAYERD_BUDGETS[0].share_ppm(), 5_000);
        assert_eq!(LAYERD_BUDGETS[0].name, "serve");
        assert_eq!(LAYERD_BUDGETS[0].low, super::super::ramfs::SERVICE_LOW);
        const { assert!(LAYERD.free < LAYERD.priority) };
        assert!(matches!(LAYERD.restart, Restart::Always));
        assert_eq!(
            LAYERD.broken_after,
            Some((8, 3, 2 * crate::restart::WINDOW_NS))
        );
        // 192 identity copies, a pass or a Vouch copy in flight and about 24 of its own.
        const { assert!(LAYERD.handle_limit >= 192 + 1 + 24) };
        let at = |name: &str| {
            LAYER_NAMES_TABLE
                .iter()
                .position(|r| r.name == name)
                .unwrap()
        };
        assert!(at("datafs") < at("layerd") && at("layerd") < at("layer-names"));
        assert!(
            LAYER_NAMES_TABLE[at("layer-names")]
                .waits
                .iter()
                .any(|w| w.service == "layerd")
        );
        assert!(crate::table::check(LAYER_NAMES_TABLE).is_ok());
    }

    #[test]
    fn with_the_data_controller_the_table_keeps_datadisk() {
        let found = resolved(DATAKEY_PROBE_TABLE);
        let datadisk = found.iter().find(|r| r.name == "datadisk").unwrap();
        assert_eq!(datadisk.windows.len(), 2);
        let datafs = found.iter().find(|r| r.name == "datafs").unwrap();
        assert_eq!(datafs.connects, &["datadisk"]);
        assert!(crate::table::check(&found).is_ok());
    }
}
