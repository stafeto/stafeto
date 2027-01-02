// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The network service (services/netd) and the images of its probe
//! (tests/net-probe): `NETD` on QEMU's virtio-mmio, for the images that
//! have a network.
//!
//! QEMU's `virt` has 32 virtio-mmio transports of 0x200 bytes from
//! 0xa000000, transport i at SPI 16 + i (INTID 48 + i). The device sits on
//! transport 7, the one at 0xa000e00 on the page 0xa000000, INTID 55: xtask
//! puts it there (`-device virtio-net-device,bus=virtio-mmio-bus.7`,
//! qemu::net). The page is shared with the empty transports 0 to 6, which
//! read as devices with ID 0, and with no other window of the tables (the
//! input service has 0xa001000); the driver checks the magic and the ID at
//! its address before it writes.
//!
//! The service holds two DMA objects: `dma` (8 pages, uncached: the pages
//! of the two queues) and `net` (a megabyte of cached memory: 512 buffers
//! of 2 KiB for the frames); in `NETD_VZ_TSO`, the record of the VZ image that asks
//! for the segmentation offload, a third, `tails` (4 MiB of cached memory: the
//! tails of the 64 chains of receiving when the device merges segments). The device masters the bus with no SMMU (spec
//! 9): the service is trusted, and init stops the device before the objects
//! of an instance that ended go: Status 0, which reads 0 once the reset is
//! done.
//!
//! On Apple VZ the device is a Virtio PCI function: `NETD_VZ` (and
//! `NETD_VZ2` with a second network device) hold the windows `ecam` (the
//! pages of the functions, device 1 and 2 of bus 0) and `bar` (their BARs
//! 0), and the bindings of INTA, INTID 64 + the device (the numbers are
//! those of `cargo xtask pci-walk-vz`; services/netd/src/pci.rs holds the
//! same, and a test of this crate compares them). The device masters the
//! bus with no SMMU, so init stops it as the console and the entropy
//! device (vz.rs): the Virtio reset through `device_status` at the start
//! of BAR 0 while the function decodes its BARs, then the command word 0.
//!
//! The service connects to the entropy service (the key of the stack) and
//! to the RAM file service (`/etc/netd.conf`, with the boot profile
//! `BOOT_PROFILE_CLIENTS` names). Level 35: below both, above the
//! processes of POSIX, whose ceilings stay at 31 in the tables.

use super::{
    BOOT_PROFILE_CLIENTS, Binding, Budget, Dma, Gate, Kind, NET_SERVICE, NETD_CPUS, Record,
    Restart, Shares, Window, Write,
};
use crate::PAGE;
use crate::watch::Watch;
use virtio_pci::qemu;

const MS: u64 = 1_000_000;
/// The virtio-mmio transport of the device on QEMU and its line.
pub const TRANSPORT: u64 = 0x0a00_0e00;
pub const LINE: u32 = 48 + 7;
/// `Status` of a virtio-mmio transport (Virtio 1.2, 4.2.2).
const MMIO_STATUS: u64 = 0x70;

/// The objects of an instance: the queues' pages, and the buffers.
pub const DMA: &[Dma] = &[
    Dma {
        name: "dma",
        size: 8 * PAGE,
        uncached: true,
        duplicate: false,
    },
    Dma {
        name: "net",
        size: 256 * PAGE,
        uncached: false,
        duplicate: false,
    },
];

/// The objects of an instance on VZ with one device and the segmentation offload: those of `DMA` and the tails of the 64 chains
/// of receiving of a device that merges segments (netd/src/dma.rs maps them when the device takes
/// the segmentation offload): 4 MiB, the most a contiguous object may be. QEMU's device offers no
/// segmentation offload on user networking, so its records keep two objects (and the memory of
/// the guest); the record of two devices has no room for a third (`DMA_TWO`: its start data is
/// full) and keeps the pair of sums.
pub const DMA_TAILS: &[Dma] = &[
    DMA[0],
    DMA[1],
    Dma {
        name: "tails",
        size: 1024 * PAGE,
        uncached: false,
        duplicate: false,
    },
];

/// The time budgets of the network service (kernel spec 8; the layout of CPU 0 is
/// in stafeto-design `tasks/2026-11-14-sched-budgets-design.md`, the column
/// without sound, which no image of this table has on CPU 0): the switch thread,
/// a level above the stack, takes 400 us of each millisecond of CPU 0, and the
/// stack instance on each CPU 200 us of each millisecond (20 %). One stack alone may take
/// more than 2 ms of a window of 10 ms (up to 2.4 ms: a chunk can lag behind the levels
/// above it and come back to back with the next), so the bound is the sum of all the levels
/// above the victim over the busy period, `L - sum(ceil(L/T_i) * C_i)`. With the trusted work
/// (5 %) that leaves the levels below the service at least 24.8 % of CPU 0 in every sliding
/// window of 10 ms (and 20 % in any window of at least 15 ms),
/// (10 - 4 - 2 - 1 - 0.5 - 0.02) / 10 with the switch (0.4; 1), the stack (0.2; 1), the services
/// (1; 10) and the console driver (0.15; 10), the trusted work and two overruns, however much the wire and the consumers send. The
/// bound holds while no busy client without a budget stands above the victim (the POSIX levels
/// up to 31, stafeto-design#712); the derivation is the section "Window guarantee correction" of
/// stafeto-design `plans/2026-11-14-budgets-4-5.md`. The records with two devices have no
/// budgets and no pause, so the levels below them are not protected.
/// A thread whose budget is gone works at level 1 until the
/// next replenishment, so it still runs when nothing else wants the CPU. The
/// names are those the service takes in its start data
/// (services/netd/src/budgets.rs): `switch` for the switch thread and `stackN`
/// for the instance on CPU N. An instance gets the budgets of the CPUs of its
/// mask alone, and binds what it gets.
pub const NETD_BUDGETS: &[Budget] = &[
    Budget::of("switch", levels::NETD_SWITCH.budget()),
    Budget::of("stack0", levels::NETD_STACK0.budget()),
    Budget::of("stack1", levels::NETD_STACK1.budget()),
];

/// The network service (the same record in the image of the shell and in the
/// images of the probe: its `.bss` is the same in both).
pub const NETD: Record = Record {
    name: NET_SERVICE,
    program: "netd",
    kind: Kind::Service(Watch {
        period_ns: 250 * MS,
        deadline_ns: 1000 * MS,
    }),
    priority: levels::NETD_STACK0.level,
    // The switch thread of the service (netd/src/switch.rs) runs at the ceiling, above the stack
    // and the services (`levels::NETD_SWITCH`).
    ceiling: levels::NETD_SWITCH.level,
    // What the kernel charges to this quota is the translation tables of the
    // service's mappings (segments, stack, DMA objects, windows, the clients'
    // buffers) and its kernel objects; init pays for the objects of `.data`,
    // `.bss`, the stack and the DMA objects apart (init::quota::need_pages,
    // worker.rs). `cargo xtask netd-quota` (a host step of ci) computes that
    // need from the release build of netd and fails when a record of the
    // service has less: 103 to 109 pages on 2026-11-05. The number here is
    // still the stage's earlier worst case (the pages of `.bss` and the stack
    // and a reserve) until it is cut to the check's need.
    quota: 4897 * PAGE,
    // 128 operations' handles of notification, the notary sessions (the
    // instances' and the one of the thread that asks for identities), the page
    // of generations, the 16 identity sessions that wait in its queue and the
    // one it asks about (#1837), and a reserve.
    handle_limit: 192 + 17,
    restart: Restart::Always,
    console: true,
    log: false,
    // The images of the time stamps give the service a resource with KSTATS (`bench-stamps`).
    trace: cfg!(feature = "bench-stamps"),
    #[cfg(feature = "timeline")]
    timeline: None,
    windows: &[Window {
        name: "mmio",
        base: TRANSPORT & !(PAGE - 1),
        len: PAGE,
        duplicate: false,
        write_combine: false,
        at: crate::table::At::Fixed,
    }],
    bindings: &[Binding {
        name: "irq",
        line: LINE,
        edge: false,
        of: None,
    }],
    connects: &["entropy", "ramfs"],
    args: &TRANSPORT.to_le_bytes(),
    dma: DMA,
    // A write of 0 to Status resets the device; it reads 0 once done.
    pin_holders: 0,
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
    cpus: NETD_CPUS,
    waits: &[],
    budgets: NETD_BUDGETS,
    free: 0,
    broken_after: None,
    safe: crate::table::Safety::No,
    follows_exit: None,
    // The first thread and the stack call the RAM file service and the entropy service; the
    // switch calls none.
    calls_at: levels::NETD_STACK0.level,
    band_calls: None,
    mac_alias: None,
    ssh_key: false,
    essential: true,
};

/// The PCI devices of the network on VZ's bus 0 (services/netd/src/pci.rs).
const VZ_DEVICE: [u64; 2] = [1, 2];
const VZ_ECAM: u64 = 0x4000_0000;
/// BAR 0 of the first device and the bytes of each BAR 0.
const VZ_BAR: u64 = 0x1_0002_0000;
const VZ_BAR_LEN: u64 = 0x1_0000;
/// `device_status` of the Virtio common configuration, the command word
/// of the function and its bit of memory decoding.
const DEVICE_STATUS: u64 = 0x14;
const COMMAND: u64 = 4;
const MEMORY: u32 = 1 << 1;

/// The page of the function of device `i` in ECAM, and where it lies inside
/// the window `ecam`, which starts at the page of device 0.
const fn vz_function(i: usize) -> u64 {
    VZ_ECAM + (VZ_DEVICE[i] << 15)
}

const fn vz_ecam_offset(i: usize) -> u64 {
    vz_function(i) - vz_function(0)
}

const fn vz_bar_offset(i: usize) -> u64 {
    i as u64 * VZ_BAR_LEN
}

/// The arguments of the record after the objects' addresses: the function
/// of each device, 0 for a device the record has not.
const fn vz_args<const N: usize>() -> [u8; 16] {
    let mut args = [0u8; 16];
    let mut i = 0;
    while i < N {
        let word = vz_function(i).to_le_bytes();
        let mut b = 0;
        while b < 8 {
            args[8 * i + b] = word[b];
            b += 1;
        }
        i += 1;
    }
    args
}

/// The stop of device `i` of the record: the Virtio reset through BAR 0,
/// while the function decodes its BARs (`Write::only_if`), and then the
/// command word 0 (VZ stops the machine at a byte write to the
/// configuration space; the word's status half reads back what it holds).
const fn vz_stop(i: usize) -> [Write; 2] {
    pci_stop(vz_bar_offset(i), vz_ecam_offset(i))
}

/// The stop of a Virtio PCI function whose common configuration lies at
/// `bar` of the window `bar` and whose page at `ecam` of the window `ecam`.
const fn pci_stop(bar: u64, ecam: u64) -> [Write; 2] {
    [
        Write {
            window: "bar",
            offset: bar + DEVICE_STATUS,
            bits: 8,
            value: 0,
            settled: 0xFF,
            only_if: Some(Gate {
                window: "ecam",
                offset: ecam + COMMAND,
                bits: MEMORY,
                stands: &[],
            }),
            confirm: None,
        },
        Write {
            window: "ecam",
            offset: ecam + COMMAND,
            bits: 32,
            value: 0,
            settled: 0xFFFF,
            only_if: None,
            confirm: None,
        },
    ]
}

static VZ_ARGS: [u8; 16] = vz_args::<1>();
static VZ_STOP: [Write; 2] = vz_stop(0);
static VZ2_ARGS: [u8; 16] = vz_args::<2>();
static VZ2_STOP: [Write; 4] = {
    let (a, b) = (vz_stop(0), vz_stop(1));
    [a[0], a[1], b[0], b[1]]
};

/// The objects of an instance with two devices: the first device's two, as
/// in `DMA`, and the second device's own: `dma1` (8 pages, uncached: the
/// pages of its queues) and four objects of 4 MiB of buffers, `net1a` to
/// `net1d` (cached). The service drives the second device on `dma1` and the
/// first megabyte of `net1a` (512 buffers, as the first device's) and keeps
/// the rest for the program that claims the device, which gets copies of
/// all five: they carry DUPLICATE. With `console` these are the eight names
/// of the start data a record may have (START_DATA_MAX).
pub const DMA_TWO: &[Dma] = &[
    DMA[0],
    DMA[1],
    Dma {
        name: "dma1",
        size: 8 * PAGE,
        uncached: true,
        duplicate: true,
    },
    BUFFERS_1[0],
    BUFFERS_1[1],
    BUFFERS_1[2],
    BUFFERS_1[3],
];

/// The objects of buffers of the second device: 1 024 pages each, the most a
/// contiguous object may be (abi::MAX_CONTIGUOUS_PAGES).
const BUFFERS_1: [Dma; 4] = {
    let names = ["net1a", "net1b", "net1c", "net1d"];
    let mut objects = [Dma {
        name: "",
        size: 1024 * PAGE,
        uncached: false,
        duplicate: true,
    }; 4];
    let mut i = 0;
    while i < 4 {
        objects[i].name = names[i];
        i += 1;
    }
    objects
};

/// The service on VZ with the first network device: INTA of device 1 at
/// INTID 65.
pub const NETD_VZ: Record = Record {
    windows: &[
        Window {
            name: "ecam",
            base: VZ_ECAM + (VZ_DEVICE[0] << 15),
            len: super::PAGE,
            duplicate: false,
            write_combine: false,
            at: crate::table::At::Fixed,
        },
        Window {
            name: "bar",
            base: VZ_BAR,
            len: VZ_BAR_LEN,
            duplicate: false,
            write_combine: false,
            at: crate::table::At::Fixed,
        },
    ],
    bindings: &[Binding {
        name: "irq",
        line: 64 + VZ_DEVICE[0] as u32,
        edge: false,
        of: None,
    }],
    args: &VZ_ARGS,
    quiesce: &VZ_STOP,
    ..NETD
};

/// `NETD_VZ` with the tails of the chains of receiving: the image that asks the service for the
/// segmentation offload (`tso 1` in its `netd.conf`) has this record, and so has the VZ record of
/// the switch (`NETD_VZ_SWITCH`), whose consumers get the offload on sending. The other images of
/// VZ do not carry the 4 MiB, and a service that finds no `tails` keeps the pair of sums whatever
/// `netd.conf` says.
pub const NETD_VZ_TSO: Record = Record {
    dma: DMA_TAILS,
    ..NETD_VZ
};

/// The service on VZ with both network devices: the windows hold the pages
/// of the functions of devices 1 and 2 and their BARs, INTA of device 2 is
/// INTID 66, and init stops both devices.
pub const NETD_VZ2: Record = Record {
    windows: &[
        Window {
            name: "ecam",
            base: VZ_ECAM + (VZ_DEVICE[0] << 15),
            len: vz_function(1) + super::PAGE - vz_function(0),
            duplicate: false,
            write_combine: false,
            at: crate::table::At::Fixed,
        },
        // The program that claims the second device gets copies of the
        // window (spec 6, 3.9); the service keeps its own.
        Window {
            name: "bar",
            base: VZ_BAR,
            len: 2 * VZ_BAR_LEN,
            duplicate: true,
            write_combine: false,
            at: crate::table::At::Fixed,
        },
    ],
    bindings: &[
        Binding {
            name: "irq",
            line: 64 + VZ_DEVICE[0] as u32,
            edge: false,
            of: None,
        },
        Binding {
            name: "irq1",
            line: 64 + VZ_DEVICE[1] as u32,
            edge: false,
            of: None,
        },
    ],
    args: &VZ2_ARGS,
    quiesce: &VZ2_STOP,
    dma: DMA_TWO,
    // The eight names of the start data are taken (`DMA_TWO` and `console`). With no budgets
    // and no pause the levels below this service are not protected.
    budgets: &[],
    free: 0,
    ..NETD
};

/// The service on QEMU's machine with an ITS (xtask's `VIRT_ITS`, init's
/// feature `net-its`): the network device is the modern virtio-net-pci at
/// device 2 of bus 0 (`virtio_pci::qemu::NET`) with MSI-X. init makes the
/// MSI device of the function (RID 0x10) and binds event 0, the vector of
/// receiving (`irq`), and event 1, that of sending (`irqtx`), both through
/// the switch thread's channel; the service writes the address and data of
/// each binding into the MSI-X table and turns MSI-X on (services/netd,
/// msix.rs). The window `ecam` is the function's page and `bar` holds BAR 4
/// and, after it, BAR 1 of the table. init stops the device as on VZ.
pub const NETD_ITS: Record = Record {
    windows: &[
        Window {
            name: "ecam",
            base: qemu::NET_FUNCTION,
            len: PAGE,
            duplicate: false,
            write_combine: false,
            at: crate::table::At::Fixed,
        },
        Window {
            name: "bar",
            base: qemu::NET.bar,
            len: qemu::NET.len + qemu::NET_MSIX_LEN,
            duplicate: false,
            write_combine: false,
            at: crate::table::At::Fixed,
        },
    ],
    bindings: &[
        Binding::msi("irq", qemu::NET_RID, 0),
        Binding::msi("irqtx", qemu::NET_RID, 1),
    ],
    args: &qemu::NET_FUNCTION.to_le_bytes(),
    quiesce: &ITS_STOP,
    ..NETD
};

static ITS_STOP: [Write; 2] = pci_stop(0, 0);

/// The record of the network service in the images of QEMU: `NETD_ITS` with
/// the feature `net-its`, `NETD` otherwise.
pub const NETD_QEMU: Record = if cfg!(feature = "net-its") {
    NETD_ITS
} else {
    NETD
};

/// The second virtio-mmio transport of QEMU's `virt` for the image of two
/// devices (`-device virtio-net-device,bus=virtio-mmio-bus.14`): transport
/// 14 at 0xa001c00 on the page 0xa001000, INTID 62.
pub const TRANSPORT1: u64 = 0x0a00_1c00;
pub const LINE1: u32 = 48 + 14;

const fn mmio_args() -> [u8; 16] {
    let (a, b) = (TRANSPORT.to_le_bytes(), TRANSPORT1.to_le_bytes());
    let mut args = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        args[i] = a[i];
        args[8 + i] = b[i];
        i += 1;
    }
    args
}

static MMIO2_ARGS: [u8; 16] = mmio_args();

/// The service with both network devices on QEMU: the Status of each
/// transport written 0 once an instance ended.
pub const NETD_TWO: Record = Record {
    windows: &[
        Window {
            name: "mmio",
            base: TRANSPORT & !(PAGE - 1),
            len: PAGE,
            duplicate: false,
            write_combine: false,
            at: crate::table::At::Fixed,
        },
        // The program that claims the second device gets copies of the
        // window (spec 6, 3.9); the service keeps its own.
        Window {
            name: "mmio1",
            base: TRANSPORT1 & !(PAGE - 1),
            len: PAGE,
            duplicate: true,
            write_combine: false,
            at: crate::table::At::Fixed,
        },
    ],
    bindings: &[
        Binding {
            name: "irq",
            line: LINE,
            edge: false,
            of: None,
        },
        Binding {
            name: "irq1",
            line: LINE1,
            edge: false,
            of: None,
        },
    ],
    args: &MMIO2_ARGS,
    quiesce: &[
        Write {
            window: "mmio",
            offset: (TRANSPORT & (PAGE - 1)) + MMIO_STATUS,
            bits: 32,
            value: 0,
            settled: 0xFFFF_FFFF,
            only_if: None,
            confirm: None,
        },
        Write {
            window: "mmio1",
            offset: (TRANSPORT1 & (PAGE - 1)) + MMIO_STATUS,
            bits: 32,
            value: 0,
            settled: 0xFFFF_FFFF,
            only_if: None,
            confirm: None,
        },
    ],
    dma: DMA_TWO,
    budgets: &[],
    free: 0,
    ..NETD
};

/// The pages the quota of the service grows by when it has a switch (`switch N` in
/// `netd.conf`): the table of flows (`flows 16384`: 32 768 places of 20 bytes, 160 pages),
/// the translation tables of up to eight rings of consumers of 1 288 pages each, and a
/// reserve. The image of scale (`flows 131072`: 262 144 places, 1 280 pages) takes the second.
pub const SWITCH_QUOTA_PAGES: u64 = 256;
pub const SWITCH_SCALE_QUOTA_PAGES: u64 = 1536;

const fn switch_quota(base: Record, pages: u64) -> Record {
    Record {
        quota: base.quota + pages * PAGE,
        ..base
    }
}

/// The service with one device on QEMU and a switch (the images of `nginx-fast` on the
/// switch); the ring of a consumer is the consumer's own memory.
pub const NETD_SWITCH: Record = switch_quota(NETD, SWITCH_QUOTA_PAGES);
pub const NETD_SWITCH_SCALE: Record = switch_quota(NETD, SWITCH_SCALE_QUOTA_PAGES);
/// The same on VZ, with the tails of the chains of receiving (`NETD_VZ_TSO`): the service maps
/// them only when `netd.conf` asks for the segmentation offload (`tso 1`) and the device takes
/// it, so the images of `nginx-fast` on the switch can ask for it.
pub const NETD_VZ_SWITCH: Record = switch_quota(NETD_VZ_TSO, SWITCH_QUOTA_PAGES);
pub const NETD_VZ_SWITCH_SCALE: Record = switch_quota(NETD_VZ, SWITCH_SCALE_QUOTA_PAGES);

/// The roles of the probe (tests/net-probe): `c` the interface's address and
/// 300 pings of the gateway, `b` the registry of ports and the sessions, `sN`
/// N places of the table at once (the digits are N) and 50 pings, `e` the
/// rates of the loopback, `f` the full batch of a step after a hold of the
/// service, `a` every group of sockets with work at once, `w` sixteen and
/// then 128 operations told by one datagram, `i` 150 s of idle, `l` a queue of
/// 16 with blocking ACCEPT and WATCH, `r` the timers, `u` echo requests that
/// fill a frame, `W` the host's datagrams of full frames echoed, `C` CLONE and CLONE_MORE of
/// 1 000 descriptions, `A` ABANDON of 16 operations, `E` epoll (sets, the wait, the step of waking and the drop of sets), `x` passes of EXPORT and ADOPT and the time limits of operations, `k` CRASH of the service and the same as `c` through a new
/// session, `G` 1 MiB through a shared buffer and `B` 64 sessions with shared
/// buffers. The images of the measurement of the steps (`net-sockets-N`) run
/// `s` at 8, 64 and 256 places; the others at the limit of the sockets the
/// service serves (netd::places::SOCKETS_LIMIT, which a test of xtask
/// compares with the number here).
pub const ROLES: &[u8] = if cfg!(feature = "net-sockets-8") {
    b"cs8k"
} else if cfg!(feature = "net-sockets-64") {
    b"cs64k"
} else if cfg!(feature = "net-sockets-256") {
    b"cs256k"
} else if cfg!(feature = "net-echo") {
    b"cek"
} else if cfg!(feature = "net-full-batch") {
    b"cfk"
} else if cfg!(feature = "net-all-groups") {
    b"cak"
} else if cfg!(feature = "net-wakes") {
    b"cwk"
} else if cfg!(feature = "net-wire") {
    b"cuk"
} else if cfg!(feature = "net-wire-echo") {
    b"cWk"
} else if cfg!(feature = "net-clone") {
    b"cCk"
} else if cfg!(feature = "net-abandon") {
    b"cAk"
} else if cfg!(feature = "net-epoll") {
    b"cEk"
} else if cfg!(feature = "net-passes") {
    b"cxk"
} else if cfg!(feature = "net-idle") {
    b"cik"
} else if cfg!(feature = "net-listen") {
    b"clk"
} else if cfg!(feature = "net-census") {
    b"cn"
} else if cfg!(feature = "net-timers") {
    b"crk"
} else if cfg!(feature = "net-buffers") {
    b"cGBk"
} else {
    b"cbs1280k"
};

/// The probe (tests/net-probe).
pub const PROBE: Record = Record {
    name: "net-probe",
    program: "net-probe",
    kind: Kind::Client,
    priority: 30,
    ceiling: 30,
    // Roles `G` and `B` keep a shared buffer of 64 pages, an object of 32
    // and 65 sessions.
    quota: if cfg!(feature = "net-buffers") {
        192 * PAGE
    } else {
        64 * PAGE
    },
    handle_limit: if cfg!(feature = "net-buffers") {
        128
    } else {
        64
    },
    restart: Restart::Never,
    console: true,
    log: false,
    trace: false,
    #[cfg(feature = "timeline")]
    timeline: None,
    windows: &[],
    bindings: &[],
    connects: if cfg!(feature = "net-passes") {
        &[NET_SERVICE, "pipe"]
    } else {
        &[NET_SERVICE]
    },
    args: ROLES,
    dma: &[],
    pin_holders: 0,
    quiesce: &[],
    start: &[],
    release: &[],
    trusted: false,
    root: false,
    shares: Shares::CREATOR,
    cpus: super::GENERAL_CPUS,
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

// NET_TABLE copies the records of the shell's table by number: a table that
// grows would lose its new record in the image with the network.
const _: () = assert!(super::ramfs::BUSYBOX_DIALOG_TABLE.len() == 9);
const _: () = assert!(str_eq(
    super::ramfs::BUSYBOX_DIALOG_TABLE[5].program,
    "ash-launcher"
));
const _: () = assert!(str_eq(
    super::ramfs::BUSYBOX_DIALOG_TABLE[2].program,
    super::ramfs::POSIX_ABI_TABLE[1].program
));

/// The arguments of a launcher that runs the boot script `/etc/rc` beside
/// the shell (tests/ash-launcher): the script runs the files of `/etc/rc.d`
/// in the order it names them, so a service that needs the network and what
/// an earlier file made (the key of `ec2-key`, a server that reads it) is one
/// more name in that list.
pub const RC_LAUNCH_ARGS: &[u8] = b"ash-launch\0/etc/rc\0";

/// The launcher of the shell with a session with the network service: the
/// shell and its commands get the same (the launcher's connections are the
/// shell's). With the feature `net-rc` it runs `/etc/rc` too, as the launcher
/// of the shell on EC2 does.
pub const NET_LAUNCHER: Record = Record {
    args: if cfg!(feature = "net-rc") {
        RC_LAUNCH_ARGS
    } else {
        super::ramfs::BUSYBOX_DIALOG_TABLE[5].args
    },
    connects: &[
        "ramfs",
        "tty",
        "pipe",
        "clock",
        "posix",
        "entropy",
        NET_SERVICE,
    ],
    quota: NET_COMMAND_QUOTA,
    ..super::ramfs::BUSYBOX_DIALOG_TABLE[5]
};

/// The quota of the launcher of the shell with the network, which the shell
/// and its commands get too. curl and openssl link OpenSSL statically (3.2
/// MB programs) and read the 118 root certificates of the CA file (119 with
/// the probe CA) into their heap: `net-tls` passes with 1 325 pages.
///
/// nginx links OpenSSL too (3.7 MB, 803 pages of code and read-only data),
/// and a worker of fork gets the quota less those pages, which the master
/// pays for. Under HTTP/2 a worker serves many streams of a connection at
/// once, each with nginx's two output buffers of 32 KiB and the pool of its
/// request: about 20 pages a stream. h2load's check in `nginx-probe` (10
/// connections of 10 streams, which the hash of SO_REUSEPORT spreads over
/// four workers at random) fails with 1 832 pages and passes with 1 904;
/// all its 100 streams in one worker (one connection of 100 streams) fail
/// with 3 328 pages and pass with 3 584 (bisected). 4 096 pages (16 MiB)
/// carry the worst spread with 14% left. A quota comes off init's at boot;
/// its pages are taken on use. The sixteen quotas of the pool below leave
/// init 26 734 of its 125 743 pages free after the boot of
/// `boot-nginx-probe.img` on 512 MiB (71 342 with 1 472 pages a command).
pub const NET_COMMAND_QUOTA: u64 = 4096 * PAGE;

/// The process service of the image with the network: the pool of the
/// shell's image and sixteen more quotas of a command. `httpd` forks a child
/// for each connection, and the eight simultaneous requests of `net-curl`
/// make eight children over the shell, the server and the launcher; a reload
/// of nginx (SIGHUP) has its master, four old and four new workers alive at
/// once beside the shell, the launcher and `posix-net`. A worker's quota is
/// the command's less nginx's image, so the nine processes of nginx take
/// 4 096 + 8 x 3 293 = 30 440 of the 65 536 pages of the sixteen quotas.
/// Two more quotas are the room a start by a user other than 0 leaves for
/// user 0 (posix_process_service::loaders::USER_RESERVE_QUOTAS, #719): the
/// users' sessions have the sixteen (`net-ssh` asks seven sessions with a
/// terminal of a user; without the two it got six).
pub const NET_PROCESS_SERVICE: Record = Record {
    quota: super::ramfs::POSIX_ABI_TABLE[1].quota
        + super::ramfs::BUSYBOX_DIALOG_POOL
        + (16 + 2) * NET_COMMAND_QUOTA,
    ..super::ramfs::BUSYBOX_DIALOG_TABLE[2]
};

/// The image of the shell with the network service: the shell's programs
/// have a session with it (the place `Net`), and `httpd` serves from it.
pub const NET_TABLE: &[Record] = &network_table(NET_LAUNCHER);

const fn network_table(launcher: Record) -> [Record; 10] {
    [
        super::ramfs::BUSYBOX_DIALOG_TABLE[0],
        super::ramfs::BUSYBOX_DIALOG_TABLE[1],
        NET_PROCESS_SERVICE,
        super::ramfs::BUSYBOX_DIALOG_TABLE[3],
        super::ramfs::BUSYBOX_DIALOG_TABLE[4],
        launcher,
        super::ramfs::BUSYBOX_DIALOG_TABLE[6],
        super::ramfs::BUSYBOX_DIALOG_TABLE[7],
        super::ramfs::BUSYBOX_DIALOG_TABLE[8],
        NETD_QEMU,
    ]
}

/// The live OpenTelemetry exporter (#952, services/traced): a POSIX program with the kernel's
/// counters (`trace`), at level 2 under a budget of 100 us of each 10 ms on CPU 0. It reads
/// `/etc/otel.conf` and sends nothing without a `collector` line. It has a session with the
/// network service for its plain TCP connection to the collector.
pub const TRACED: Record = Record {
    name: "traced",
    program: "traced",
    args: b"traced\0",
    // `tty`: the standard streams of a program of this image come through the terminal service.
    connects: &["ramfs", "tty", "clock", "posix", "entropy", NET_SERVICE],
    // The program's image (1 MiB with its .bss), the queues of the sender (8 requests of 64 KiB at
    // most), the merge of the rings and the stack.
    quota: 1024 * PAGE,
    priority: levels::TRACED.level,
    // One above the level the program works at (the row says so): the layer's lock holders of
    // the process sit above its main thread.
    ceiling: levels::TRACED.ceiling,
    console: true,
    trace: true,
    budgets: &[Budget::of("serve", levels::TRACED.budget())],
    free: 1,
    cpus: 0b0001,
    // One POSIX process of a table is the superuser's (the launcher); this one reads a world-readable file.
    root: false,
    ..NET_LAUNCHER
};

/// The level the threads of `cwrelay` without a budget work at, at most. Its helper threads are
/// ordinary ones, at `levels::ORDINARY`, and go up to this while they hold a lock of the POSIX
/// layer, so the kernel holds the share of the reporter whatever they do.
const CWRELAY_FREE: u8 = 30;
#[cfg(not(feature = "break-cwrelay-hog"))]
const CWRELAY_BUDGETS: &[Budget] = &[Budget::of("serve", levels::CWRELAY.budget())];
#[cfg(feature = "break-cwrelay-hog")]
const CWRELAY_BUDGETS: &[Budget] = &[];

/// The CloudWatch reporter (#1012, services/cwrelay): a POSIX program that init starts at each
/// boot and that ends at once unless the user data of the instance carries the opt-in block
/// (`#stafeto-cloudwatch`) and the instance has a role. It runs at level 32, above the programs,
/// under a budget of 500 us of each 25 ms on CPU 0 that drops it to level 1 once spent
/// (`levels::CWRELAY`), with 8 MiB of memory (decision 0091). Its threads without a budget (the
/// resolver of libcurl) are ordinary ones, at 30 at most (`free`). It has a session with the
/// network service for its HTTPS requests and the pipe service for the resolver of libcurl. It
/// has no kernel counters and no page of any other program but the buffer `traced` hands its span
/// batches in (init maps it read-only, `worker::relay_receiver`).
pub const CWRELAY: Record = Record {
    name: "cwrelay",
    program: "cwrelay",
    args: b"cwrelay\0",
    connects: &[
        "ramfs",
        "tty",
        "pipe",
        "clock",
        "posix",
        "entropy",
        NET_SERVICE,
    ],
    quota: 2048 * PAGE,
    // `break-cwrelay-floor` puts the reporter back at level 1 with no share of a busy CPU;
    // `break-cwrelay-hog` leaves it at level 32 with no budget (xtask net-cwrelay).
    priority: if cfg!(feature = "break-cwrelay-floor") {
        1
    } else {
        levels::CWRELAY.level
    },
    ceiling: if cfg!(feature = "break-cwrelay-floor") {
        2
    } else {
        levels::CWRELAY.ceiling
    },
    console: true,
    trace: false,
    budgets: CWRELAY_BUDGETS,
    free: if cfg!(any(
        feature = "break-cwrelay-floor",
        feature = "break-cwrelay-hog"
    )) {
        0
    } else {
        CWRELAY_FREE
    },
    cpus: 0b0001,
    root: false,
    restart: Restart::Never,
    waits: &[],
    ..NET_LAUNCHER
};

/// The stand-in for `traced` in the guest test of `cwrelay` (tests/relay-probe): it holds the end
/// that sends of the hand-off of span batches and sends the batches the test needs. It works at
/// level 2 as `traced` does, and ends with the channel.
pub const RELAY_PROBE: Record = Record {
    name: "relay-probe",
    program: "relay-probe",
    args: b"relay-probe\0",
    connects: &["ramfs", "tty", "clock", "posix", "entropy"],
    quota: 256 * PAGE,
    priority: levels::TRACED.level,
    ceiling: levels::TRACED.ceiling,
    console: true,
    trace: false,
    budgets: &[],
    free: 0,
    cpus: 0b0001,
    root: false,
    restart: Restart::Never,
    waits: &[],
    ..NET_LAUNCHER
};

const _: () = assert!(NET_TABLE.len() == 10);

/// The table of `NET_RELAY_TABLE` with the real `traced` in place of the stand-in
/// (`cargo xtask net-cwrelay`, the run of `traced` through the channel).
pub const NET_RELAY_TRACED_TABLE: &[Record] = &[
    NET_TABLE[0],
    NET_TABLE[1],
    NET_TABLE[2],
    NET_TABLE[3],
    NET_TABLE[4],
    NET_TABLE[5],
    NET_TABLE[6],
    NET_TABLE[7],
    NET_TABLE[8],
    NET_TABLE[9],
    TRACED,
    CWRELAY,
];

/// The reporter of a table with the data file service: it asks for STATS (#1274) on a session
/// straight from init, which carries no mark (`table::data_mark`).
pub const CWRELAY_DATA: Record = Record {
    connects: &[
        "ramfs",
        "tty",
        "pipe",
        "clock",
        "posix",
        "entropy",
        NET_SERVICE,
        "datafs",
    ],
    ..CWRELAY
};

/// `NET_RELAY_TABLE` with the data volume on the Virtio disk and its file service
/// (`cargo xtask net-cwrelay`, the figures of the system).
pub const NET_RELAY_DATA_TABLE: &[Record] = &[
    NET_TABLE[0],
    NET_TABLE[1],
    NET_TABLE[2],
    NET_TABLE[3],
    NET_TABLE[4],
    NET_TABLE[5],
    NET_TABLE[6],
    NET_TABLE[7],
    NET_TABLE[8],
    NET_TABLE[9],
    RELAY_PROBE,
    super::pkg::BLK_DATADISK,
    super::pkg::DATAFS_CLOCKED,
    CWRELAY_DATA,
];

/// The image of the shell with the network service and the CloudWatch reporter after the
/// launcher's records (`cargo xtask net-cwrelay`): the table of `NET_TABLE`, the stand-in for `traced` and `CWRELAY`.
pub const NET_RELAY_TABLE: &[Record] = &[
    NET_TABLE[0],
    NET_TABLE[1],
    NET_TABLE[2],
    NET_TABLE[3],
    NET_TABLE[4],
    NET_TABLE[5],
    NET_TABLE[6],
    NET_TABLE[7],
    NET_TABLE[8],
    NET_TABLE[9],
    RELAY_PROBE,
    CWRELAY,
];

/// `NET_RELAY_TABLE` with a SCHED_FIFO program at the level of priority 32 that never waits,
/// from a minute after its start (`cargo xtask net-cwrelay load`): the reports go on over the
/// connection the reporter has.
pub const NET_RELAY_FIFO_TABLE: &[Record] = &[
    NET_TABLE[0],
    NET_TABLE[1],
    NET_TABLE[2],
    NET_TABLE[3],
    NET_TABLE[4],
    NET_TABLE[5],
    NET_TABLE[6],
    NET_TABLE[7],
    NET_TABLE[8],
    NET_TABLE[9],
    RELAY_PROBE,
    CWRELAY,
    super::console_flood::beat_spin_later(),
];

/// The image of the shell with the network service and the live exporter after the launcher's
/// records (`cargo xtask otel-live`): the table of `NET_TABLE` and `TRACED`.
pub const NET_TRACED_TABLE: &[Record] = &[
    NET_TABLE[0],
    NET_TABLE[1],
    NET_TABLE[2],
    NET_TABLE[3],
    NET_TABLE[4],
    NET_TABLE[5],
    NET_TABLE[6],
    NET_TABLE[7],
    NET_TABLE[8],
    NET_TABLE[9],
    TRACED,
];

/// The image of the probe of the cache of file data blocks (`cargo xtask nginx-probe cache`): the
/// table of the shell with the network service and, after it, the Virtio disk under the name
/// `datadisk` and the data file service, whose files nginx serves from `/data`.
pub const NGINX_CACHE_TABLE: &[Record] = &[
    NET_TABLE[0],
    NET_TABLE[1],
    NET_TABLE[2],
    NET_TABLE[3],
    NET_TABLE[4],
    NET_TABLE[5],
    NET_TABLE[6],
    NET_TABLE[7],
    NET_TABLE[8],
    NET_TABLE[9],
    super::pkg::BLK_DATADISK,
    super::pkg::DATAFS_CLOCKED,
];

/// The probe of the sessions of a set-ID program with the network service
/// (tests/posix-random, role `net`, `cargo xtask posix-random-net`): the table
/// of the probe of getentropy with the network service on QEMU's user
/// network, and the probe's record has a session with it.
pub const POSIX_RANDOM_NET_TABLE: &[Record] = &[
    super::ramfs::POSIX_RANDOM_TABLE[0],
    super::ramfs::POSIX_RANDOM_TABLE[1],
    super::ramfs::POSIX_RANDOM_TABLE[2],
    super::ramfs::POSIX_RANDOM_TABLE[3],
    super::ramfs::POSIX_RANDOM_TABLE[4],
    super::ramfs::POSIX_RANDOM_TABLE[5],
    Record {
        connects: &["ramfs", "pipe", "clock", "posix", "entropy", NET_SERVICE],
        args: b"posix-random\0net\0",
        ..super::ramfs::POSIX_RANDOM_TABLE[6]
    },
    NETD_QEMU,
];

/// The same for the role `net2` (`cargo xtask posix-random-net-two`): the service runs two stack
/// instances on two CPUs, and the probe's process is homed on the second.
pub const POSIX_RANDOM_NET2_TABLE: &[Record] = &[
    POSIX_RANDOM_NET_TABLE[0],
    POSIX_RANDOM_NET_TABLE[1],
    POSIX_RANDOM_NET_TABLE[2],
    POSIX_RANDOM_NET_TABLE[3],
    POSIX_RANDOM_NET_TABLE[4],
    POSIX_RANDOM_NET_TABLE[5],
    Record {
        args: b"posix-random\0net2\0",
        ..POSIX_RANDOM_NET_TABLE[6]
    },
    POSIX_RANDOM_NET_TABLE[7],
];

/// The image of the shell with both network devices on QEMU (`cargo xtask
/// fast-probe`): a program of the shell claims the second (spec 6, 3.9).
pub const NET_TWO_TABLE: &[Record] = &[
    NET_TABLE[0],
    NET_TABLE[1],
    NET_TABLE[2],
    NET_TABLE[3],
    NET_TABLE[4],
    NET_TABLE[5],
    NET_TABLE[6],
    NET_TABLE[7],
    NET_TABLE[8],
    NETD_TWO,
];

/// The image of the shell with the network service on VZ (`cargo xtask net
/// --machine vz`): the console's driver in place of the PL011's, the
/// shell's table as `vz::BUSYBOX_DIALOG_TABLE` has it (the clock without a
/// PL031: the time `vz-run` writes into the image), the entropy device's
/// driver of VZ for the key of the stack, and `NETD_VZ`.
pub const NET_VZ_TABLE: &[Record] = &[
    super::vz::CONSOLE,
    super::ramfs::RAM_FIFO_CLOCKED,
    NET_PROCESS_SERVICE,
    super::ramfs::POSIX_ABI_TABLE[2],
    super::ramfs::PIPE,
    NET_LAUNCHER,
    super::ramfs::TTY,
    super::entropy::RNG_VZ,
    super::entropy::ENTROPY,
    NETD_VZ_TSO,
];

/// The image of the shell on VZ with both network devices.
pub const NET_VZ2_TABLE: &[Record] = &[
    NET_VZ_TABLE[0],
    NET_VZ_TABLE[1],
    NET_VZ_TABLE[2],
    NET_VZ_TABLE[3],
    NET_VZ_TABLE[4],
    NET_VZ_TABLE[5],
    NET_VZ_TABLE[6],
    NET_VZ_TABLE[7],
    NET_VZ_TABLE[8],
    NETD_VZ2,
];

/// The CPUs of the services and the probe in the images of the measurement of
/// the steps (`net-alone`): the network service has CPU 0 to itself, so that
/// the longest step it measures holds no time of another process (the
/// preemption of a service by others belongs to the analysis of response
/// time). The image runs on two CPUs. The measurement does not use it: under
/// -icount the counter holds the instructions of all the CPUs.
const OTHERS_CPUS: u64 = 0b0010;

const fn on(r: Record, cpus: u64) -> Record {
    Record { cpus, ..r }
}

/// The images of the probe, which differ in the files of the RAM service
/// and in the features of the service: the RAM files, the entropy device's
/// driver and service, the network service and the probe.
pub const NET_PROBE_TABLE: &[Record] = if cfg!(feature = "net-passes") {
    // Role `x` sends a handle of the pipe service's own sessions as a pass.
    &[
        super::ramfs::RAM_LEGACY,
        super::ramfs::PIPE,
        super::entropy::RNG,
        super::entropy::ENTROPY,
        NETD,
        PROBE,
    ]
} else if cfg!(feature = "net-alone") {
    &[
        super::ramfs::RAM_LEGACY,
        on(super::entropy::RNG, OTHERS_CPUS),
        on(super::entropy::ENTROPY, OTHERS_CPUS),
        NETD,
        on(PROBE, OTHERS_CPUS),
    ]
} else {
    &[
        super::ramfs::RAM_LEGACY,
        super::entropy::RNG,
        super::entropy::ENTROPY,
        NETD_QEMU,
        PROBE,
    ]
};

const VPN_NETD_BUDGETS: &[Budget] = &[
    Budget::of("switch", levels::NETD_SWITCH_VPN.budget()),
    Budget::of("stack0", levels::NETD_STACK0_VPN.budget()),
];

/// The network service of the VPN image: the image runs on one CPU, so the service has one
/// instance there, with the rows `netd-switch-vpn` and `netd-stack0-vpn`.
pub const fn vpn_netd(netd: Record) -> Record {
    Record {
        budgets: VPN_NETD_BUDGETS,
        cpus: 0b0001,
        ..netd
    }
}

pub const WGD: Record = Record {
    name: "wgd",
    program: "wgd",
    args: b"",
    priority: levels::WGD_MAIN.level,
    ceiling: levels::WGD_DATA.level,
    calls_at: levels::WGD_DATA.level,
    mac_alias: None,
    ssh_key: false,
    quota: 1024 * PAGE,
    handle_limit: 64,
    connects: &[NET_SERVICE, "entropy"],
    restart: Restart::Always,
    cpus: 0b0001,
    budgets: &[
        Budget::of("data", levels::WGD_DATA.budget()),
        Budget::of("shake", levels::WGD_SHAKE.budget()),
    ],
    ..PROBE
};

pub const VPN_TABLE: &[Record] = &[
    super::ramfs::RAM_LEGACY,
    super::entropy::RNG,
    super::entropy::ENTROPY,
    vpn_netd(NETD),
    WGD,
];

/// The probe's image with both network devices on QEMU (role `c` and
/// `k`): the lease of each and their first interrupts are what the run of
/// xtask looks for.
pub const NET_PROBE_TWO_TABLE: &[Record] = &[
    super::ramfs::RAM_LEGACY,
    super::entropy::RNG,
    super::entropy::ENTROPY,
    NETD_TWO,
    Record {
        args: b"ck",
        ..PROBE
    },
];

// The profile of the boot files goes to the network service.
const _: () = {
    let mut found = false;
    let mut i = 0;
    while i < BOOT_PROFILE_CLIENTS.len() {
        found |= str_eq(BOOT_PROFILE_CLIENTS[i], NET_SERVICE);
        i += 1;
    }
    assert!(found);
};

const fn str_eq(a: &str, b: &str) -> bool {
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
