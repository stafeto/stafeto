// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The table of the shell on EC2 (t4g.small): the dialog of
//! `ramfs::BUSYBOX_DIALOG_TABLE` with the 16550 the SPCR names for the
//! console, polled, and no Virtio window. The optional ENA service `net`
//! and NVMe service `datadisk` each bind two MSI-X vectors.
//! The entropy service has no driver here (the t4g has no device of
//! random bytes): the boot loader puts the seed it took from the firmware
//! in the device tree, the kernel gives it to init, and init to the
//! service (`ENTROPY`). The package service (`pkgd`) keeps its store in memory, on the
//! disk service over a memory object (`MEMBLK`, 256 MiB): the packages installed with
//! `pkg` are gone after a reboot, since their store is in memory whatever the root holds. The second EBS volume of
//! the image (`/dev/sdf`, 2 GiB) is the data volume: the disk service `datadisk` serves it
//! only when the name EBS gives it is `sdf`, `datafs` keeps the files of `/data` on it, and
//! `datakey` keeps the SSH host key there. With a layered root the live layer also
//! keeps changes on that volume. An instance launched without that volume leaves
//! `datadisk` out and makes a new host key at each boot.

use super::{
    At, Binding, Budget, Confirm, Dma, GENERAL_CPUS, Kind, Record, Restart, Shares, Wait, Window,
    Write,
};
use crate::PAGE;
use crate::resolve::Platform;
use crate::watch::Watch;
use pci::Ecam;

const MS: u64 = 1_000_000;
/// The console port of the SPCR of a t4g.small: a 16550 with byte
/// registers one apart (`boot/firmware-tree/tests/fixtures/graviton-t4g`).
pub const SPCR_PORT: u64 = 0x090a_0000;
/// The interrupt of the console port, level-triggered: GSIV 37 of the SPCR (INTID 37, SPI 5).
const SPCR_LINE: u32 = 37;
/// The ECAM of a t4g.small as its MCFG names it: segment 0, buses 0 to 255
/// from 0x20000000 (`fixtures/graviton-t4g/04-MCFG.bin`).
pub const ECAM: Ecam = Ecam {
    base: 0x2000_0000,
    first_bus: 0,
    last_bus: 255,
};
/// The platform the places of this table are found on. The walk covers bus 0
/// alone: every function of the instance is there (`pci.txt` of the fixtures)
/// and the host bridge at 00:00.0 is class 0x0600, so no bridge leads to
/// another bus; a test keeps this true of the fixture. There is no I/O
/// window (`iomem.txt`), so the shift of an I/O BAR is 0.
pub const PLATFORM: Platform = Platform {
    ecam: ECAM,
    scan_last_bus: 0,
    io_shift: 0,
    optional: &[super::NET_SERVICE, "datadisk"],
};
/// The ENA function: Amazon's vendor id and device 0xec20 (`pci.txt` of the
/// fixtures), the first and only one.
pub const ENA_ID: u32 = 0x1d0f_ec20;
/// The least BAR 0 of the ENA holds: 8 KiB on c6gn.xlarge, 16 KiB on t4g.small
/// and c6g. The window covers the whole BAR of the instance, and the driver
/// checks that each doorbell the device names lies inside it.
const ENA_BAR_LEN: u64 = 2 * PAGE;
/// The command word of a function.
const COMMAND: u64 = 4;
/// The registers of BAR 0 the stop writes: `DEV_CTL` and `DEV_STS`, and the
/// words of them (`lib/ena/src/regs.rs`).
const DEV_CTL: u64 = 0x54;
const DEV_STS: u64 = 0x58;
/// `DEV_CTL`: the reset bit with the reason SHUTDOWN (11) in bits 31:28.
const RESET_SHUTDOWN: u32 = 1 | 11 << 28;
/// `DEV_STS.RESET_IN_PROGRESS`.
const IN_PROGRESS: u32 = 0x8;
/// The stop of the ENA, in its order: the device is reset through BAR 0 (the reset
/// bit, then the device's own acknowledgement in `DEV_STS`, then the bit
/// cleared and the end of the reset in `DEV_STS`). `DEV_CTL` is not read back
/// (`settled` 0): the device may not hold what is written to it. When a
/// confirmation fails, init keeps the DMA object and marks the record broken.
static ENA_STOP: [Write; 2] = [
    Write {
        window: "bar",
        offset: DEV_CTL,
        bits: 32,
        value: RESET_SHUTDOWN,
        settled: 0,
        only_if: None,
        confirm: Some(Confirm {
            window: "bar",
            offset: DEV_STS,
            mask: IN_PROGRESS,
            value: IN_PROGRESS,
            named: false,
            csts: false,
        }),
    },
    Write {
        window: "bar",
        offset: DEV_CTL,
        bits: 32,
        value: 0,
        settled: 0,
        only_if: None,
        confirm: Some(Confirm {
            window: "bar",
            offset: DEV_STS,
            mask: IN_PROGRESS,
            value: 0,
            named: false,
            csts: false,
        }),
    },
];
/// The command word of function 0 goes to 0 (bus mastering and memory decoding
/// off, through the page of its configuration in ECAM) after the reset, and also
/// when a step of the reset did not confirm: the device writes no frame once init
/// lets the DMA object go, and a device that did not stop is kept from mastering
/// the bus.
static ENA_RELEASE: [Write; 1] = [Write {
    window: "ecam",
    offset: COMMAND,
    bits: 32,
    value: 0,
    settled: 0xFFFF,
    only_if: None,
    confirm: None,
}];
/// The command word the start writes: memory decoding, bus mastering and INTx
/// off, as `pci::enable` sets them. The stop clears them, and init applies this
/// before each load of the service, so that the next instance reads BAR 0
/// and the device masters the bus.
const ENA_COMMAND: u32 = pci::MEMORY | pci::BUS_MASTER | pci::INTX_DISABLE;
static ENA_START: [Write; 1] = [Write {
    window: "ecam",
    offset: COMMAND,
    bits: 32,
    value: ENA_COMMAND,
    settled: ENA_COMMAND,
    only_if: None,
    confirm: None,
}];
/// The memory of the device: the admin structures and the queue pair in one uncached
/// object of 128 KiB (order 5; the admin structures take 12 KiB and the pair 16 KiB
/// from 16 KiB), and the 512 buffers of frames (`net`, 1 MiB, cached: the t4g has no
/// SMMU, the device addresses physical memory, and its DMA is coherent). The device
/// addresses both as the physical addresses init gives the service, `ena` first.
const ENA_DMA: &[Dma] = &[
    Dma {
        name: "ena",
        size: 32 * PAGE,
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

/// The two MSI-X vectors of the function: 0 for the admin queue and its events, 1 for
/// the pair. Each is an event of the function's MSI device, bound through the
/// switch thread's channel with the label of its binding.
const ENA_BINDINGS: &[Binding] = &[
    Binding::msi_of("irq0", ENA_ID, 0, 0),
    Binding::msi_of("irq1", ENA_ID, 0, 1),
];

/// The network service with the ENA of the instance: the windows are found
/// by the walk of the function (`At`), the two MSI-X vectors of the device are
/// bound as events (`ENA_BINDINGS`), and the record is optional.
pub const NET: Record = Record {
    #[cfg(feature = "timeline")]
    timeline: Some(super::TimelineRole::Writer),
    windows: &[
        Window {
            name: "bar",
            base: 0,
            len: ENA_BAR_LEN,
            duplicate: false,
            write_combine: false,
            at: At::BarWhole {
                id: ENA_ID,
                index: 0,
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
                id: ENA_ID,
                index: 0,
            },
        },
        // The window of the low latency queues: BAR 2 of the function, the whole of it as the
        // walk measures it (the length here is the part the record wants at least), write-combined,
        // and only where the BAR is prefetchable (c6g.medium: 1 MiB; the t4g.small has no BAR 2,
        // and the service then runs without the queues). Init gives it in the start data with the
        // device of MSI of the function (`msi`), under which the service pins memory of its
        // clients for the device (kernel decision llq, 2026-12-18).
        // The MSI-X table and its pending bit array, where the capability of the function puts
        // them outside BAR 0 (c6gn.xlarge: BAR 1). Init gives these windows in the start data.
        Window {
            name: super::MSIX_WINDOW,
            base: 0,
            len: PAGE,
            duplicate: false,
            write_combine: false,
            at: At::MsixTable {
                id: ENA_ID,
                index: 0,
            },
        },
        Window {
            name: super::MSIX_PBA_WINDOW,
            base: 0,
            len: PAGE,
            duplicate: false,
            write_combine: false,
            at: At::MsixPba {
                id: ENA_ID,
                index: 0,
            },
        },
        Window {
            name: "llq",
            base: 0,
            len: PAGE,
            duplicate: false,
            write_combine: true,
            at: At::Bar {
                id: ENA_ID,
                index: 0,
                bar: 2,
            },
        },
    ],
    bindings: ENA_BINDINGS,
    // `/etc/netd.conf` and `/etc/resolv.conf` (the boot profile of the file service), and
    // the key of the stack from the entropy service.
    connects: &["ramfs", "entropy"],
    args: &[],
    dma: ENA_DMA,
    quiesce: &ENA_STOP,
    start: &ENA_START,
    release: &ENA_RELEASE,
    // Init starts the service again after a failure (`FAILED`, 8) it cannot get over;
    // the driver tries three resets a minute before it gives up.
    restart: Restart::Always,
    waits: &[],
    // The consumers of the switch (`switch N` in `netd.conf`): the table of flows and the
    // translation tables of the rings of the consumers.
    quota: super::net::NETD.quota + super::net::SWITCH_QUOTA_PAGES * PAGE,
    ..super::net::NETD
};

/// The kind byte of `uart`'s arguments: a 16550 that is polled.
const KIND_16550: u8 = 1;

/// The register shift and access width of the console, from the same
/// SPCR: byte registers one apart.
const SHIFT: u8 = 0;
const WIDTH: u8 = 1;

const ARGS: [u8; 11] = {
    let base = SPCR_PORT.to_le_bytes();
    [
        base[0], base[1], base[2], base[3], base[4], base[5], base[6], base[7], KIND_16550, SHIFT,
        WIDTH,
    ]
};

/// What a refused binding of a line of `record` does. The console of the 16550 polls its port
/// as well, so it starts without the line and the machine keeps its shell; every other record
/// fails its REGISTER with the error.
pub fn refused_line<E>(record: &Record, error: E) -> Result<(), E> {
    let polled = record.program == "uart" && record.args.get(8) == Some(&KIND_16550);
    if polled && !cfg!(feature = "break-console-line-strict") {
        Ok(())
    } else {
        Err(error)
    }
}

/// The driver of the console: its window over the port and the binding of the port's line, on
/// which it takes input; it polls the port as well.
pub const CONSOLE: Record = Record {
    name: "uart",
    program: "uart",
    kind: Kind::Service(Watch {
        period_ns: 250 * MS,
        deadline_ns: 1000 * MS,
    }),
    priority: levels::UART.level,
    ceiling: levels::UART.ceiling,
    quota: 32 * PAGE,
    handle_limit: 32,
    restart: Restart::Always,
    console: true,
    log: true,
    trace: false,
    #[cfg(feature = "timeline")]
    timeline: None,
    windows: &[Window {
        name: "regs",
        base: SPCR_PORT,
        len: PAGE,
        duplicate: false,
        write_combine: false,
        at: crate::table::At::Fixed,
    }],
    bindings: &[Binding {
        name: "irq",
        line: SPCR_LINE,
        edge: false,
        of: None,
    }],
    connects: &[],
    args: &ARGS,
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

const fn same(a: &str, b: &str) -> bool {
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

/// The record of `table` named `name`: the records of the shell's table are
/// chosen by name, so that a change of their order elsewhere cannot change this
/// image.
pub const fn named(table: &[Record], name: &str) -> Record {
    let mut i = 0;
    while i < table.len() {
        if same(table[i].name, name) {
            return table[i];
        }
        i += 1;
    }
    panic!("the table has no record of that name")
}

const DIALOG: &[Record] = super::ramfs::BUSYBOX_DIALOG_TABLE;

/// The entropy service with no driver to connect to: its source is the boot seed. With
/// no seed either, it says so and keeps every key waiting.
pub const ENTROPY: Record = Record {
    connects: &[],
    ..super::entropy::ENTROPY
};

/// The quota of a command: the launcher's, which the shell and every command it starts get
/// too, is the one of the images of `nginx-fast` (`FAST_COMMAND_QUOTA`): the master of
/// `nginx-fast` (6 MB of code and read-only data) and its workers run beside the shell, and
/// OpenSSL makes the certificate of the instance at its first boot.
pub const COMMAND_QUOTA: u64 = super::fstack::FAST_COMMAND_QUOTA;

/// The quotas of a command in the pool of the process service. The image of the try-out runs
/// at once the boot script and its waiting subshells (about six), the shell of the console,
/// nginx (a master and two workers), nginx-fast (a master and a worker), the SSH server and
/// its sessions (two processes each: the server's child and the shell it starts), and the
/// commands of the visitor (`pkg`, `openssl`, `curl`). Twenty-four hold that with room for
/// four sessions, and two more are the reserve of the superuser, which a process of another real
/// user ID leaves free (#719). A fork that finds the pool empty fails with an out-of-memory
/// error and the system goes on (a login then gets no answer until another session ends).
pub const COMMANDS: u64 = 26;

/// The process service of the shell on EC2: the pool of the shell's image, `COMMANDS`
/// quotas of a command and the places of the grant of the worker of `nginx-fast`
/// (`fstack::AWS_GRANTS`).
pub const PROCESS_SERVICE: Record = Record {
    quota: super::ramfs::POSIX_ABI_TABLE[1].quota
        + super::ramfs::BUSYBOX_DIALOG_POOL
        + COMMANDS * COMMAND_QUOTA
        + super::fstack::AWS_GRANT_PAGES * PAGE,
    args: super::fstack::AWS_GRANTS,
    ..super::net::NET_PROCESS_SERVICE
};

/// The pages the layer client takes in every program of the layered root
/// (`proto_fs::names::CLIENT_PAGES`), as bytes of quota: the quota of a command in the tables with
/// the layer service is the plain one and these, so that a command has the same room on both roots.
pub const LAYER_CLIENT_QUOTA: u64 = proto_fs::names::CLIENT_PAGES * PAGE;

/// The process service of the tables with the layer service: the pool holds the quotas of
/// `COMMANDS` commands that have the layer client's pages besides.
pub const PROCESS_SERVICE_LAYERED: Record = Record {
    quota: PROCESS_SERVICE.quota + COMMANDS * LAYER_CLIENT_QUOTA,
    ..PROCESS_SERVICE
};

/// How long the launcher waits for the host key service.
pub const DATAKEY_READY_MS: u32 = super::base::VOLUME_WAIT_MS;

/// The launcher of the shell with a session with the network service: the shell and its
/// commands get the same (the launcher's connections are the shell's), and the quota of a
/// command that runs `nginx-fast` or links OpenSSL; and the entropy service, for getrandom
/// and the keys of the shell's programs. It runs the boot script `/etc/rc` beside the shell:
/// the script waits for the network itself, so the record needs no order beyond its session
/// with the service.
pub const LAUNCHER: Record = Record {
    args: super::net::RC_LAUNCH_ARGS,
    connects: &[
        "ramfs",
        "tty",
        "pipe",
        "clock",
        "posix",
        "entropy",
        super::NET_SERVICE,
        "pkgd",
    ],
    quota: COMMAND_QUOTA,
    // The shell and its commands run on every CPU that is up; the services stay on CPUs 0
    // and 1 (`GENERAL_CPUS`).
    cpus: super::ALL_CPUS,
    // The shell starts once `pkgd` says READY (the store is formatted at the start); past
    // this it starts without waiting, as on the base image.
    //
    // The boot script starts Dropbear with the key `datakey` has put into `/etc/dropbear`, so
    // the launcher waits for that service too (`DATAKEY_READY_MS`: the search for the volume may
    // pass 120 s).
    waits: &[
        Wait {
            service: "pkgd",
            deadline_ms: super::base::PKGD_READY_MS,
        },
        Wait {
            service: "datakey",
            deadline_ms: DATAKEY_READY_MS,
        },
    ],
    ..named(DIALOG, "busybox-probe")
};

/// The NVMe function of an EBS volume: Amazon's vendor id and device 0x8061 (`pci.txt` of the
/// fixtures), one function per volume in the order of the walk.
pub const EBS_NVME_ID: u32 = 0x1d0f_8061;
/// The walk index of the data volume: the root volume is the function 0 (00:04.0) and the volume
/// attached as `/dev/sdf` the function 1 (00:1f.0) in the measurement of the fixtures
/// (`nvme-map.txt`). The index is a hint: the name EBS writes into Identify Controller decides
/// which volume the service serves, and init tries the other functions for it
/// (`resolve::places`).
const DATA_INDEX: u8 = 1;
/// The own arguments of `datadisk` after the addresses of its DMA objects: the kind 2 (the name of
/// the block device in Identify Controller bytes 3072..3104) and the name `sdf`.
const DATADISK_WANT: &[u8] = b"\x02sdf";
const DATADISK_WINDOWS: &[Window] = &[
    Window {
        name: "bar",
        base: 0,
        len: 4 * PAGE,
        duplicate: false,
        write_combine: false,
        at: At::Bar {
            id: EBS_NVME_ID,
            index: DATA_INDEX,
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
            id: EBS_NVME_ID,
            index: DATA_INDEX,
        },
    },
];
const DATADISK_BINDINGS: &[Binding] = &[
    Binding::msi_of("irq0", EBS_NVME_ID, DATA_INDEX, 0),
    Binding::msi_of("irq1", EBS_NVME_ID, DATA_INDEX, 1),
];

/// The disk service of the data volume: the NVMe service of the QEMU machine's data disk with the
/// function of the second EBS volume and the check of its name. It is optional on this platform
/// (`PLATFORM.optional`): with no second volume init leaves it out and `datafs` says `no disk`.
pub const DATADISK: Record = Record {
    name: "datadisk",
    windows: DATADISK_WINDOWS,
    bindings: DATADISK_BINDINGS,
    args: DATADISK_WANT,
    ..super::pkg::NVME_QEMU_BLK
};

/// The GPIO block of a t4g.small, `GPO0` in its DSDT (`ARMH0061`, a PL061): its page and its
/// interrupt, level-triggered, GSIV 39 (INTID 39, SPI 7). `_AEI` gives pin 3 the power button
/// (`_E03`) as a rising-edge GpioInt. QEMU `virt` has the block at the same place on the same
/// line (`fixtures/graviton-t4g/DSDT.aml`, bytes 3870 to 4060). QEMU `virt` has the block there
/// only when no firmware with ACPI is loaded (with edk2 and ACPI the machine has the GED device
/// and nothing at this address, so a register read ends in an external abort): `QEMU_TABLE`,
/// which also boots under edk2, holds `power` without the block (`POWER_QEMU`), and the record
/// with it is in this table and in the table of the probe of the button (direct boot) alone. Init cannot see the DSDT where it
/// resolves places, and the walk of the PCI functions that leaves `datadisk` out has no
/// counterpart for a device that is not on a bus.
pub const GPIO_BASE: u64 = 0x0903_0000;
pub const GPIO_LINE: u32 = 39;
/// GPIOIE of the PL061: the interrupt mask the stop clears, so that no pin of the block raises
/// the line once the service is gone.
const GPIO_IE: u64 = 0x410;

/// The service of the power button (services/power): the window over the GPIO page and the
/// binding of its line. A press before the service has set the pin up is lost (on EC2 a stop
/// request that came during the boot ends in EC2's forced stop). Init answers its SHUTDOWN by its
/// name (`POWER_SERVICE`). It is a native service that connects to nothing in the normal mode; in
/// the modes below it init gives it a session with the file service and the time after which it
/// restarts the machine (`crate::safe`). A stop of its instance masks the block's
/// interrupts.
pub const POWER: Record = Record {
    name: super::POWER_SERVICE,
    program: "power",
    kind: Kind::Service(Watch {
        period_ns: 250 * MS,
        deadline_ns: 1000 * MS,
    }),
    priority: levels::POWER.level,
    ceiling: levels::POWER.ceiling,
    quota: 32 * PAGE,
    handle_limit: 32,
    restart: Restart::Always,
    console: true,
    log: false,
    args: &[],
    windows: &[Window {
        name: "regs",
        base: GPIO_BASE,
        len: PAGE,
        duplicate: false,
        write_combine: false,
        at: At::Fixed,
    }],
    bindings: &[Binding {
        name: "irq",
        line: GPIO_LINE,
        edge: false,
        of: None,
    }],
    quiesce: &[Write {
        window: "regs",
        offset: GPIO_IE,
        bits: 32,
        value: 0,
        settled: 0xFF,
        only_if: None,
        confirm: None,
    }],
    // The power service is no console driver: it keeps no budget.
    budgets: &[],
    free: 0,
    ..CONSOLE
};

/// The power service on QEMU: the exit from the safe mode (`crate::safe`) without the button.
/// The image boots under edk2 with ACPI too, where the address of the PL061 holds nothing.
const POWER_QEMU: Record = Record {
    windows: &[],
    bindings: &[],
    quiesce: &[],
    ..POWER
};

/// The launcher of the table with the layer service: the shell's programs reach every path of the
/// root through that service, so the launcher waits for its READY (the index of the live layer is
/// built; at most `VOLUME_WAIT_MS`) as well as for the host key service and for the package
/// service (a record waits for three services at most).
pub const LAUNCHER_LAYERED: Record = Record {
    quota: COMMAND_QUOTA + LAYER_CLIENT_QUOTA,
    waits: &[
        Wait {
            service: "layerd",
            deadline_ms: super::base::VOLUME_WAIT_MS,
        },
        Wait {
            service: "datakey",
            deadline_ms: DATAKEY_READY_MS,
        },
        Wait {
            service: "pkgd",
            deadline_ms: super::base::PKGD_READY_MS,
        },
    ],
    ..LAUNCHER
};

/// The capture of the sampler of the program counter (tests/pc-capture, `cargo xtask aws image
/// --profile`): a client of init with the console and the kernel's counters (KSTATS, `log`), which
/// waits for a load and then the quiet after it and writes the fold of the samples to the
/// console. In the image of the profile it takes the place of the power button's service.
#[cfg(all(feature = "pc-capture", not(feature = "wake-latency")))]
pub const PC_CAPTURE: Record = Record {
    #[cfg(feature = "timeline")]
    timeline: Some(super::TimelineRole::Reader),
    name: "pc-capture",
    program: "pc-capture",
    #[cfg(feature = "timeline")]
    priority: 2,
    #[cfg(feature = "timeline")]
    ceiling: 2,
    quota: 64 * PAGE,
    args: b"",
    log: true,
    ..super::pc_probe::PROBE
};

/// The program of the wake-up latency measurement (tests/wake-latency, `cargo xtask aws image
/// --wake`): a client of init with the console, a thread at level 30, later 61 under a budget of
/// 100 us of each ms, that sleeps to deadlines, and hogs, churn threads and a talker at level 5. It takes the place of the power button's
/// service, as the capture of the profile does.
pub const WAKE_LATENCY: Record = Record {
    name: "pc-capture",
    program: "pc-capture",
    quota: 4096 * PAGE,
    handle_limit: 64,
    cpus: super::ALL_CPUS,
    log: false,
    // The measuring thread runs its later phases at 61, above every service but init, the
    // place of SCHED_FIFO 80 on Linux; it starts at 30, as before, and calls the console only
    // from 30 (the records go out from there). A thread with no budget stands at 30 at most.
    priority: WAKE_HIGH,
    ceiling: WAKE_HIGH,
    free: levels::WAKE_LATENCY.budget().low,
    budgets: WAKE_BUDGETS,
    calls_at: 30,
    mac_alias: None,
    ssh_key: false,
    ..super::pc_probe::PROBE
};

/// The top level of the wake-up latency program: the highest ceiling of a record, above the
/// network service (58) and the console's driver (56).
pub const WAKE_HIGH: u8 = levels::WAKE_LATENCY.level;

/// The budget of its measuring thread (`rt::budget::take`, name `wake`).
pub const WAKE_BUDGETS: &[Budget] = &[Budget::of("wake", levels::WAKE_LATENCY.budget())];

/// The program of the counters of `OBJ` under load (tests/obj-watch, `cargo xtask aws image
/// --obj-watch`): a client of init with the console and the kernel's counters (KSTATS, `log`), on
/// CPU 0 at the level of the network service's switch, whose budget bounds its wait. It takes the place of
/// the power button's service, as the capture of the profile does.
#[cfg(feature = "obj-watch")]
pub const OBJ_WATCH: Record = Record {
    name: "obj-watch",
    program: "obj-watch",
    priority: levels::NETD_SWITCH.level,
    ceiling: levels::NETD_SWITCH.level,
    cpus: 0b0001,
    quota: 64 * PAGE,
    args: b"",
    log: true,
    ..super::pc_probe::PROBE
};

/// The table of the shell on EC2 with the layer service and `swap` in the place of the power
/// button's service, for the images with such a program.
const fn in_place_of_power(swap: Record) -> [Record; TABLE_LAYERED.len()] {
    let mut out = [TABLE_LAYERED[0]; TABLE_LAYERED.len()];
    let mut at = 0;
    let mut swapped = 0;
    while at < out.len() {
        out[at] = if same(TABLE_LAYERED[at].name, super::POWER_SERVICE) {
            swapped += 1;
            swap
        } else {
            TABLE_LAYERED[at]
        };
        at += 1;
    }
    assert!(swapped == 1);
    out
}

/// The table of the image of the wake-up latency (`cargo xtask rta` counts its budget too).
pub const TABLE_WAKE: &[Record] = &in_place_of_power(WAKE_LATENCY);

/// The table of the shell on EC2 as the build makes it: with the layer service when init is built
/// with the feature `layered-root`, which xtask gives the shell images unless STAFETO_LAYERED_ROOT=0.
#[cfg(not(any(
    feature = "pc-capture",
    feature = "wake-latency",
    feature = "obj-watch",
    feature = "aws-otel"
)))]
pub const TABLE: &[Record] = if cfg!(feature = "layered-root") {
    TABLE_LAYERED
} else {
    TABLE_PLAIN
};

/// The table of the images of the profile, of the wake-up latency and of the counters of `OBJ`.
#[cfg(all(feature = "wake-latency", not(feature = "obj-watch")))]
pub const TABLE: &[Record] = TABLE_WAKE;
#[cfg(all(
    feature = "pc-capture",
    not(any(feature = "wake-latency", feature = "obj-watch"))
))]
pub const TABLE: &[Record] = &in_place_of_power(PC_CAPTURE);
#[cfg(feature = "obj-watch")]
pub const TABLE: &[Record] = &in_place_of_power(OBJ_WATCH);

/// The table of the debug image (`cargo xtask aws image --otel`): the table with the layer
/// service and, after it, the exporter `traced`, which init joins to `cwrelay` by the channel
/// of span batches. One record more than a table of another image may have (`MAX_RECORDS`).
#[cfg(feature = "aws-otel")]
pub const TABLE: &[Record] = &with_traced::<{ TABLE_LAYERED.len() + 1 }>(TABLE_LAYERED);

/// The record of `traced` in the debug image: on CPU 1, since the budgets of the ordinary table
/// take all of CPU 0 that init allows (750 000 parts per million). The image is for a machine of
/// two CPUs.
#[cfg(feature = "aws-otel")]
const TRACED_AWS: Record = Record {
    budgets: &[Budget::of(
        "serve",
        levels::Budget {
            cpu: 1,
            ..levels::TRACED.budget()
        },
    )],
    cpus: 0b0010,
    ..super::net::TRACED
};

/// `table` and the record of `traced` after it.
#[cfg(feature = "aws-otel")]
const fn with_traced<const N: usize>(table: &[Record]) -> [Record; N] {
    let mut out = [TRACED_AWS; N];
    let mut at = 0;
    while at < table.len() {
        out[at] = table[at];
        at += 1;
    }
    assert!(at + 1 == N);
    out
}

/// The table of the shell on EC2 without the layer service.
#[cfg(any(
    not(any(
        feature = "pc-capture",
        feature = "wake-latency",
        feature = "obj-watch"
    )),
    test
))]
const TABLE_PLAIN: &[Record] = &[
    every_mode(CONSOLE),
    every_mode(named(DIALOG, "ramfs")),
    // The process service with the pool of the shell's image and the quotas of a command of
    // the try-out (nginx, nginx-fast, the SSH server and its sessions).
    every_mode(PROCESS_SERVICE),
    // No PL031 on EC2: the clock starts at the time of the firmware, which the EFI loader writes
    // into the file `boot-time` of the image (UEFI GetTime); without it, at 2026-01-01.
    every_mode(named(super::ramfs::POSIX_ABI_TABLE, "clock")),
    every_mode(named(DIALOG, "pipe")),
    every_mode(ENTROPY),
    every_mode(LAUNCHER),
    every_mode(named(DIALOG, "tty")),
    safe_mode(NET),
    super::pkg::MEMBLK,
    super::pkg::PKGD,
    DATADISK,
    super::pkg::DATAFS_CLOCKED,
    super::pkg::DATAKEY,
    every_mode(POWER),
    super::net::CWRELAY_DATA,
];

/// `r` as a record that starts in every mode of the system, the console alone among them
/// (`crate::safe`).
const fn every_mode(r: Record) -> Record {
    Record {
        safe: super::Safety::Console,
        ..r
    }
}

/// `r` as a record that starts in the safe mode as well: the network.
const fn safe_mode(r: Record) -> Record {
    Record {
        safe: super::Safety::Network,
        ..r
    }
}

const DATAKEY_LAYERED: Record = Record {
    args: b"layered-root",
    ..super::pkg::DATAKEY
};

/// The table of the shell on EC2 with the layer service after the data file service.
pub const TABLE_LAYERED: &[Record] = &[
    every_mode(CONSOLE),
    every_mode(named(DIALOG, "ramfs")),
    // The process service with the pool of the shell's image and the quotas of a command of
    // the try-out (nginx, nginx-fast, the SSH server and its sessions).
    every_mode(PROCESS_SERVICE_LAYERED),
    // No PL031 on EC2: the clock starts at the time of the firmware, which the EFI loader writes
    // into the file `boot-time` of the image (UEFI GetTime); without it, at 2026-01-01.
    every_mode(named(super::ramfs::POSIX_ABI_TABLE, "clock")),
    every_mode(named(DIALOG, "pipe")),
    every_mode(ENTROPY),
    every_mode(LAUNCHER_LAYERED),
    every_mode(named(DIALOG, "tty")),
    safe_mode(NET),
    super::pkg::MEMBLK,
    super::pkg::PKGD,
    DATADISK,
    super::pkg::DATAFS_CLOCKED,
    super::pkg::LAYERD,
    DATAKEY_LAYERED,
    every_mode(POWER),
    super::net::CWRELAY_DATA,
];

/// The table of the VPN image on EC2 (feature `table-aws-vpn`, `cargo xtask aws image --kind vpn`):
/// the console's driver, the RAM files that carry `/etc` of the boot image, the entropy service on
/// the boot seed, the network service with the ENA, the tunnel service and the power button's
/// service. The image has no disk service, no data file service and no shell, so no record holds
/// a handle to a block device (`cargo xtask vpn-writes`, the row of the image checks).
pub const VPN_TABLE: &[Record] = &[
    CONSOLE,
    super::ramfs::RAM_LEGACY,
    ENTROPY,
    super::net::vpn_netd(NET),
    super::net::WGD,
    POWER,
];

/// The closest image on QEMU to the table above (`cargo xtask net-try`): the services of the
/// table of EC2 with the PL011 for the console, the Virtio RNG for the entropy service, and the
/// network service on Virtio over QEMU's user network with the switch (`netd.conf` has
/// `switch 8`), in the order of the shell's image with the network.
#[cfg(feature = "aws-otel")]
pub const QEMU_TABLE: &[Record] =
    &with_traced::<{ QEMU_TABLE_LAYERED.len() + 1 }>(QEMU_TABLE_LAYERED);
#[cfg(not(feature = "aws-otel"))]
pub const QEMU_TABLE: &[Record] = if cfg!(feature = "layered-root") {
    QEMU_TABLE_LAYERED
} else {
    QEMU_TABLE_PLAIN
};

const QEMU_TABLE_PLAIN: &[Record] = &[
    every_mode(super::net::NET_TABLE[0]),
    every_mode(super::net::NET_TABLE[1]),
    every_mode(PROCESS_SERVICE),
    every_mode(super::net::NET_TABLE[3]),
    every_mode(super::net::NET_TABLE[4]),
    every_mode(LAUNCHER),
    every_mode(super::net::NET_TABLE[6]),
    every_mode(super::net::NET_TABLE[7]),
    every_mode(super::net::NET_TABLE[8]),
    safe_mode(super::net::NETD_SWITCH),
    super::pkg::MEMBLK,
    super::pkg::PKGD,
    super::pkg::NVME_QEMU_DATA,
    super::pkg::DATAFS_CLOCKED,
    super::pkg::DATAKEY,
    every_mode(POWER_QEMU),
    super::net::CWRELAY_DATA,
];

/// The table above with the layer service after the data file service.
pub const QEMU_TABLE_LAYERED: &[Record] = &[
    every_mode(super::net::NET_TABLE[0]),
    every_mode(super::net::NET_TABLE[1]),
    every_mode(PROCESS_SERVICE_LAYERED),
    every_mode(super::net::NET_TABLE[3]),
    every_mode(super::net::NET_TABLE[4]),
    every_mode(LAUNCHER_LAYERED),
    every_mode(super::net::NET_TABLE[6]),
    every_mode(super::net::NET_TABLE[7]),
    every_mode(super::net::NET_TABLE[8]),
    safe_mode(super::net::NETD_SWITCH),
    super::pkg::MEMBLK,
    super::pkg::PKGD,
    super::pkg::NVME_QEMU_DATA,
    super::pkg::DATAFS_CLOCKED,
    super::pkg::LAYERD,
    DATAKEY_LAYERED,
    every_mode(POWER_QEMU),
    super::net::CWRELAY_DATA,
];

/// The pages of RAM of a t4g.small: 2 GiB.
#[cfg(test)]
const T4G_SMALL_PAGES: u64 = (2u64 << 30) / PAGE;

#[cfg(test)]
mod tests {
    use super::*;

    /// The shell and its commands are on every CPU, and the network service stays on those of
    /// the services.
    #[test]
    fn the_shell_has_every_cpu_and_the_network_service_stays() {
        assert_eq!(LAUNCHER.cpus, super::super::ALL_CPUS);
        assert_eq!(LAUNCHER_LAYERED.cpus, super::super::ALL_CPUS);
        assert_eq!(NET.cpus, super::super::NETD_CPUS);
    }

    /// The record of the network service has the window `llq` over BAR 2, write-combined,
    /// that goes in the start data with the copy `msi` of the device, and the reply to
    /// REGISTER keeps its four names (kernel decision llq, 2026-12-18).
    #[test]
    fn the_network_record_has_the_llq_window_and_the_msi_device() {
        let llq = NET.windows.iter().find(|w| w.name == "llq").unwrap();
        assert!(llq.write_combine && !llq.duplicate);
        assert!(matches!(llq.at, At::Bar { bar: 2, .. }));
        assert!(crate::table::gives_msi(&NET));
        let register = NET
            .windows
            .iter()
            .filter(|w| !crate::table::is_start_window(w))
            .count()
            + NET.bindings.len();
        assert_eq!(register, 4);
        assert!(crate::table::start_data_names(&NET) <= crate::table::START_DATA_MAX);
        assert!(
            NET.windows
                .iter()
                .filter(|w| w.name == "bar")
                .all(|w| !w.write_combine)
        );
    }

    /// The first record of `table` that maps a window or binds an interrupt of a device other than
    /// the ENA, the console's 16550 and the GPIO block of the power button, or holds device memory
    /// without being the network service.
    fn foreign_device(table: &[Record]) -> Option<String> {
        for r in table {
            for w in r.windows {
                let known = match (r.name, w.at) {
                    (
                        "net",
                        At::Bar { id, .. }
                        | At::BarWhole { id, .. }
                        | At::Config { id, .. }
                        | At::MsixTable { id, .. }
                        | At::MsixPba { id, .. },
                    ) => id == ENA_ID,
                    ("uart", At::Fixed) => w.base == SPCR_PORT,
                    ("power", At::Fixed) => w.base == GPIO_BASE,
                    _ => false,
                };
                if !known {
                    return Some(format!("{} maps a window of another device", r.name));
                }
            }
            for b in r.bindings {
                let known = match r.name {
                    "net" => b.of.is_some_and(|(id, _)| id == ENA_ID),
                    "power" => b.line == GPIO_LINE && b.of.is_none(),
                    "uart" => b.line == SPCR_LINE && b.of.is_none(),
                    _ => false,
                };
                if !known {
                    return Some(format!("{} binds an interrupt of another device", r.name));
                }
            }
            if r.name != "net" && !r.dma.is_empty() {
                return Some(format!("{} holds device memory", r.name));
            }
        }
        None
    }

    /// Any other device fails: the data volume's NVMe function and a record of the table with a
    /// window of a device the image has not listed.
    #[test]
    fn a_record_with_another_device_is_found() {
        let mut with_disk = VPN_TABLE.to_vec();
        with_disk.push(DATADISK);
        assert!(foreign_device(&with_disk).is_some_and(|e| e.contains("datadisk")));
        let mut other = VPN_TABLE.to_vec();
        other[1].windows = POWER.windows;
        assert!(foreign_device(&other).is_some_and(|e| e.contains("ramfs")));
        let mut dma = VPN_TABLE.to_vec();
        dma[4].dma = NET.dma;
        assert!(foreign_device(&dma).is_some_and(|e| e.contains("wgd")));
    }

    /// The VPN image has the services of the tunnel and the power button and no record that serves
    /// or holds a disk: no `datadisk`, no `blk`, no file service of a data volume, no layer service,
    /// no package service. It passes the check of the tables and `power` stops first.
    #[test]
    fn the_vpn_table_has_the_tunnel_and_no_disk() {
        let names: Vec<&str> = VPN_TABLE.iter().map(|r| r.name).collect();
        assert_eq!(names, ["uart", "ramfs", "entropy", "net", "wgd", "power"]);
        for r in VPN_TABLE {
            assert!(
                !matches!(
                    r.program,
                    "nvme-blk"
                        | "virtio-blk"
                        | "mem-blk"
                        | "datafsd"
                        | "layerd"
                        | "pkgd"
                        | "datakey"
                ),
                "{} runs a program that serves or uses a disk",
                r.name
            );
            assert!(
                r.connects
                    .iter()
                    .all(|c| !matches!(*c, "blk" | "datadisk" | "datafs" | "layerd" | "pkgd")),
                "{} connects to a disk",
                r.name
            );
        }
        assert_eq!(foreign_device(VPN_TABLE), None);
        assert!(crate::table::check(VPN_TABLE).is_ok());
        let alive = (1u32 << VPN_TABLE.len()) - 1;
        let first = crate::shutdown::wave(VPN_TABLE, alive);
        assert_ne!(
            first & (1 << VPN_TABLE.iter().position(|r| r.name == "power").unwrap()),
            0
        );
    }

    /// A machine that refuses the console's line still gets its console, which polls.
    #[test]
    fn a_refused_line_of_the_polled_console_is_left_out() {
        assert_eq!(refused_line(&CONSOLE, 7), Ok(()), "the console fails");
        assert_eq!(refused_line(&POWER, 7), Err(7));
        // The console of a PL011 has no poll to go on with.
        let mut pl011 = CONSOLE;
        pl011.args = &ARGS_OF_A_PL011;
        assert_eq!(refused_line(&pl011, 7), Err(7));
    }
    const ARGS_OF_A_PL011: [u8; 8] = [0; 8];

    #[test]
    fn the_console_window_is_the_address_of_the_spcr_of_a_t4g() {
        let spcr = include_bytes!(
            "../../../../boot/firmware-tree/tests/fixtures/graviton-t4g/02-SPCR.bin"
        );
        let base = u64::from_le_bytes(spcr[44..52].try_into().unwrap());
        assert_eq!(base, SPCR_PORT);
        assert_eq!(CONSOLE.windows[0].base, base);
        assert_eq!(&CONSOLE.args[..8], &base.to_le_bytes());
        assert_eq!(CONSOLE.args[8], KIND_16550);
        // The access size of the SPCR is one byte, the registers one apart.
        assert_eq!((CONSOLE.args[9], CONSOLE.args[10]), (0, 1));
        assert_eq!(spcr[43], 1, "GAS access size: byte");
        // GSIV of the SPCR, with the interrupt type of an Arm GIC.
        assert_eq!(spcr[52], 8);
        let gsiv = u32::from_le_bytes(spcr[54..58].try_into().unwrap());
        let [irq] = CONSOLE.bindings else {
            panic!("the console binds one line");
        };
        assert_eq!((irq.name, irq.line, irq.edge), ("irq", gsiv, false));
    }

    #[test]
    fn the_records_are_the_ones_the_names_say() {
        let names: Vec<&str> = TABLE_PLAIN.iter().map(|r| r.name).collect();
        assert_eq!(
            names,
            [
                "uart",
                "ramfs",
                "posix",
                "clock",
                "pipe",
                "entropy",
                "busybox-probe",
                "tty",
                "net",
                "blk",
                "pkgd",
                "datadisk",
                "datafs",
                "datakey",
                "power",
                "cwrelay"
            ]
        );
        // The posix record is the shell dialog's, with its larger quota; the
        // clock is the plain one, without the PL031's window.
        let posix = TABLE_PLAIN.iter().find(|r| r.name == "posix").unwrap();
        assert!(posix.quota > super::super::ramfs::POSIX_ABI_TABLE[1].quota);
        let clock = TABLE_PLAIN.iter().find(|r| r.name == "clock").unwrap();
        assert!(clock.windows.is_empty());
        let launcher = TABLE_PLAIN
            .iter()
            .find(|r| r.name == "busybox-probe")
            .unwrap();
        assert_eq!(launcher.program, "ash-launcher");
        // The launcher runs the boot script of the image next to the shell.
        assert_eq!(launcher.args, b"ash-launch\0/etc/rc\0");
    }

    /// The debug image: each table of it is the ordinary one with `traced` after it, one record
    /// above the limit of the other images, with `traced` and `cwrelay` both in it, which is
    /// what `gives_relay` asks for.
    #[cfg(feature = "aws-otel")]
    #[test]
    fn the_debug_tables_are_the_ordinary_ones_and_traced() {
        for (table, ordinary) in [(TABLE, TABLE_LAYERED), (QEMU_TABLE, QEMU_TABLE_LAYERED)] {
            if let Err(e) = crate::table::check(table) {
                panic!("{e}");
            }
            assert_eq!(table.len(), ordinary.len() + 1);
            assert!(table.len() <= crate::table::MAX_RECORDS);
            for (a, b) in table.iter().zip(ordinary) {
                assert_eq!((a.name, a.quota), (b.name, b.quota));
            }
            assert_eq!(table[ordinary.len()].name, "traced");
            for name in ["traced", "cwrelay"] {
                let r = table.iter().find(|r| r.name == name).unwrap();
                assert!(matches!(r.name, "traced" | "cwrelay"));
            }
        }
    }

    /// The tables that ship leave the place that the QEMU stand adds to `MAX_RECORDS` in a test
    /// build free: one record more in them would pass the checks here and fail at the start.
    #[test]
    fn the_shipped_tables_fit_without_the_place_of_the_stand() {
        for table in [TABLE_PLAIN, TABLE_LAYERED, VPN_TABLE] {
            assert!(table.len() <= 17, "{}", table.len());
        }
    }

    /// The image of the counters of `OBJ`: the table with the layer service holds the checks of a
    /// table with the program in the place of the power button's service, on CPU 0 above the
    /// network service.
    #[cfg(feature = "obj-watch")]
    #[test]
    fn the_obj_watch_table_holds_the_checks_with_the_watcher_above_the_network() {
        if let Err(e) = crate::table::check(TABLE) {
            panic!("{e}");
        }
        assert_eq!(TABLE.len(), TABLE_LAYERED.len());
        assert!(TABLE.iter().all(|r| r.name != crate::table::POWER_SERVICE));
        let watch = TABLE.iter().find(|r| r.name == "obj-watch").unwrap();
        assert!(watch.log);
        assert_eq!(watch.cpus, 0b0001);
        assert!(watch.priority > NET.priority && watch.ceiling >= watch.priority);
    }

    /// The level of the reporter (#1301): above the programs (the ceiling of a program's thread
    /// is below 32), its threads without a budget among them, and once its budget is spent at the
    /// floor.
    #[test]
    fn cwrelay_runs_above_the_programs_and_falls_to_the_floor() {
        let r = crate::table::net::CWRELAY;
        assert_eq!((r.priority, r.ceiling), (32, 33));
        assert!(r.free != 0 && r.free <= 30);
        assert_eq!(r.budgets.len(), 1);
        assert_eq!(r.budgets[0].low, 1);
    }

    /// What init gives `cwrelay` and no more (decision 2026-12-21, Q1, and 2026-12-20, part 4): the
    /// console to print with, the budget it binds, the channel of spans and, mapped read-only, the
    /// mirror of the console (`worker::mirror_reader`) and the buffer of the hand-off. No KSTATS
    /// (`log`, `trace`), no device (windows, bindings, DMA), no root, no handle to any mirror.
    #[test]
    fn cwrelay_has_the_capabilities_the_decision_grants_and_no_others() {
        for table in [
            TABLE_PLAIN,
            TABLE_LAYERED,
            QEMU_TABLE_PLAIN,
            QEMU_TABLE_LAYERED,
        ] {
            let r = table.iter().find(|r| r.name == "cwrelay").unwrap();
            assert!(r.console && !r.log && !r.trace && !r.trusted && !r.root);
            assert!(r.windows.is_empty() && r.bindings.is_empty() && r.dma.is_empty());
            assert!(r.quiesce.is_empty() && r.start.is_empty() && r.release.is_empty());
            assert_eq!(r.budgets.len(), 1);
            assert_eq!(r.budgets[0].name, "serve");
            // `datafs` for STATS alone: the session has no mark of the volume's superuser.
            assert_eq!(
                r.connects,
                [
                    "ramfs", "tty", "pipe", "clock", "posix", "entropy", "net", "datafs"
                ]
            );
            assert_eq!(crate::table::data_mark(r, b"datafs"), None);
            assert_eq!((r.priority, r.ceiling), (32, 33));
            assert_eq!(r.quota, 2048 * PAGE);
            assert_eq!(r.restart, Restart::Never);
            // The start data besides the process and the thread: the console, the two sessions
            // of the process service, the budget. No table of EC2 has `traced`, so no channel.
            assert_eq!(crate::table::start_data_names(r), 4);
        }
    }

    #[test]
    fn only_the_launcher_connects_to_net_the_launcher_and_net_to_entropy_and_only_net_and_datadisk_have_pci_windows()
     {
        for r in TABLE {
            // No driver of random bytes: the boot seed is the source.
            assert!(!r.connects.contains(&"rng"));
            assert_eq!(
                r.connects.contains(&"entropy"),
                r.name == "busybox-probe" || r.name == "net" || r.name == "cwrelay",
                "{}",
                r.name
            );
            assert_eq!(
                r.connects.contains(&"net"),
                r.name == "busybox-probe" || r.name == "cwrelay",
                "{}",
                r.name
            );
            if r.name == "net" || r.name == "datadisk" {
                assert!(r.windows.iter().all(|w| w.at != At::Fixed));
            } else if r.name == "power" {
                assert!(r.windows.iter().all(|w| w.base == GPIO_BASE));
                assert_eq!(r.bindings.len(), 1);
            } else {
                assert!(r.windows.iter().all(|w| w.base == SPCR_PORT));
                assert_eq!(
                    r.bindings.len(),
                    usize::from(r.name == "uart"),
                    "{}",
                    r.name
                );
            }
        }
    }

    /// The window, the line and the pin of the power button are the bytes of the DSDT of the
    /// t4g sample: the device `GPO0` (`ARMH0061`) with Memory32Fixed 0x09030000 of 0x1000 bytes,
    /// the Extended Interrupt 39 (level), and `_AEI` with a rising-edge GpioInt on pin 3 whose
    /// method `_E03` notifies the power button.
    #[cfg(not(any(feature = "pc-capture", feature = "wake-latency")))]
    #[test]
    fn the_power_record_is_the_gpio_block_the_dsdt_names_with_its_interrupt_and_pin() {
        let dsdt =
            include_bytes!("../../../../boot/firmware-tree/tests/fixtures/graviton-t4g/DSDT.aml");
        let find = |needle: &[u8], from: usize| {
            from + dsdt[from..]
                .windows(needle.len())
                .position(|w| w == needle)
                .expect("the bytes are in the DSDT")
        };
        let device = find(b"GPO0", 0);
        assert!(dsdt[device..].starts_with(b"GPO0"));
        let hid = find(b"ARMH0061", device);
        // Memory32Fixed (0x86, length 9): read-write, base, length.
        let mem = find(&[0x86, 0x09, 0x00, 0x01], hid);
        let base = u32::from_le_bytes(dsdt[mem + 4..mem + 8].try_into().unwrap());
        let len = u32::from_le_bytes(dsdt[mem + 8..mem + 12].try_into().unwrap());
        assert_eq!((u64::from(base), u64::from(len)), (GPIO_BASE, PAGE));
        // Extended Interrupt (0x89): flags 0x01 (consumer, level, active high), one
        // interrupt, its number.
        let irq = find(&[0x89, 0x06, 0x00, 0x01, 0x01], mem);
        let line = u32::from_le_bytes(dsdt[irq + 5..irq + 9].try_into().unwrap());
        assert_eq!(line, GPIO_LINE);
        // `_AEI`: GpioInt (0x8C) with edge, active high in its interrupt flags (0x0001), and
        // the pin of its table, for the pins 3 and 4; `_E03` notifies PWRB.
        let aei = find(b"_AEI", irq);
        let gpio = find(&[0x8C, 0x1B, 0x00, 0x01, 0x00], aei);
        assert_eq!(&dsdt[gpio + 7..gpio + 9], [0x01, 0x00], "edge, active high");
        let pin = u16::from_le_bytes(dsdt[gpio + 0x17..gpio + 0x19].try_into().unwrap());
        assert_eq!(u32::from(pin), power::PIN);
        let e03 = find(b"_E03", aei);
        assert!(dsdt[e03..e03 + 16].windows(4).any(|w| w == b"PWRB"));
        // The record has that window and that line, level, as a native service.
        // Only the table of EC2 has the button: QEMU_TABLE boots under edk2 with ACPI too, where
        // the address holds no PL061.
        for table in [QEMU_TABLE_PLAIN, QEMU_TABLE_LAYERED] {
            let record = table.iter().find(|r| r.name == "power").unwrap();
            assert!(record.windows.is_empty() && record.bindings.is_empty());
        }
        {
            let table = TABLE;
            let record = table.iter().find(|r| r.name == "power").unwrap();
            assert_eq!(record.windows.len(), 1);
            assert_eq!(
                (record.windows[0].base, record.windows[0].len),
                (base.into(), len.into())
            );
            assert_eq!(
                record.bindings,
                [Binding {
                    name: "irq",
                    line,
                    edge: false,
                    of: None
                }]
            );
            assert!(!record.is_client() && !record.is_posix() && record.connects.is_empty());
            assert!(record.args.is_empty());
            assert_eq!(record.program, "power");
        }
        assert_eq!((power::BASE, power::LINE), (GPIO_BASE, GPIO_LINE));
        // The stop masks every pin of the block.
        assert_eq!(
            POWER
                .quiesce
                .iter()
                .map(|w| (w.window, w.offset, w.value))
                .collect::<Vec<_>>(),
            [("regs", power::GPIOIE as u64, 0)]
        );
    }

    /// The table with `power` passes the check of the name (`check_power`), and the stop goes
    /// in waves with `power` in the first and the console's driver last.
    #[cfg(not(any(feature = "pc-capture", feature = "wake-latency")))]
    #[test]
    fn power_stops_in_the_first_wave_and_the_console_last() {
        {
            let table = TABLE;
            assert!(crate::table::check(table).is_ok());
            let alive = (1u32 << table.len()) - 1;
            let first = crate::shutdown::wave(table, alive);
            let names = |mask: u32| -> Vec<&str> {
                (0..table.len())
                    .filter(|p| mask & (1 << p) != 0)
                    .map(|p| table[p].name)
                    .collect()
            };
            assert!(
                names(first).contains(&"power"),
                "power has no record that connects to it"
            );
            let mut left = alive & !first;
            let mut last = Vec::new();
            while left != 0 {
                let wave = crate::shutdown::wave(table, left);
                assert_ne!(wave, 0);
                last = names(wave);
                left &= !wave;
            }
            assert_eq!(last, ["uart"]);
        }
    }

    #[cfg(not(any(feature = "pc-capture", feature = "wake-latency")))]
    #[test]
    fn a_power_record_that_is_a_client_or_connects_to_the_process_service_is_refused() {
        let mut client = *TABLE_PLAIN.iter().find(|r| r.name == "power").unwrap();
        client.kind = Kind::Client;
        client.windows = &[];
        client.bindings = &[];
        client.quiesce = &[];
        let bad: Vec<Record> = TABLE
            .iter()
            .map(|r| if r.name == "power" { client } else { *r })
            .collect();
        assert!(matches!(
            crate::table::check(&bad),
            Err(crate::table::TableError::Power { .. })
        ));
    }

    #[test]
    fn the_platform_is_the_mcfg_of_a_t4g_and_its_walk_reaches_every_function() {
        let mcfg = include_bytes!(
            "../../../../boot/firmware-tree/tests/fixtures/graviton-t4g/04-MCFG.bin"
        );
        // The allocation structure follows the 36-byte header and 8 reserved
        // bytes: base (8), segment (2), first bus, last bus.
        let base = u64::from_le_bytes(mcfg[44..52].try_into().unwrap());
        assert_eq!(base, ECAM.base);
        assert_eq!((mcfg[54], mcfg[55]), (ECAM.first_bus, ECAM.last_bus));
        assert_eq!(
            PLATFORM.scan_last_bus, 0,
            "the walk covers bus 0, which the MCFG range holds"
        );
        // Every function of the fixture is on bus 0, and none is a bridge to
        // another bus (class 0x0604): the walk of bus 0 is the walk of all.
        let pci =
            include_str!("../../../../boot/firmware-tree/tests/fixtures/graviton-t4g/pci.txt");
        let mut functions = 0;
        for line in pci.lines().filter(|l| l.starts_with("0000:")) {
            assert!(line.starts_with("0000:00:"), "{line}");
            assert!(!line.contains("class=0x0604"), "{line}");
            functions += 1;
        }
        assert_eq!(functions, 5);
        // The ENA's id is the one of the fixture.
        assert!(pci.contains("vendor=0x1d0f device=0xec20"));
        assert_eq!(ENA_ID, 0x1d0f_ec20);
    }

    #[test]
    fn the_net_record_gets_the_bar_of_the_fixtures_iomem_and_its_page_of_ecam() {
        let mut config = pci::fake::t4g();
        let store: &'static mut crate::resolve::Store =
            Box::leak(Box::new(crate::resolve::Store::EMPTY));
        let found = crate::resolve::resolve(TABLE, &PLATFORM, &mut config, store).unwrap();
        let net = found.table.iter().find(|r| r.name == "net").unwrap();
        // `iomem.txt`: 80004000-80007fff : 0000:00:05.0.
        let iomem =
            include_str!("../../../../boot/firmware-tree/tests/fixtures/graviton-t4g/iomem.txt");
        assert!(iomem.contains("80004000-80007fff : 0000:00:05.0"));
        let bar = net.windows.iter().find(|w| w.name == "bar").unwrap();
        assert_eq!((bar.base, bar.len), (0x8000_4000, 0x4000));
        let ecam = net.windows.iter().find(|w| w.name == "ecam").unwrap();
        assert_eq!((ecam.base, ecam.len), (0x2000_0000 + (5 << 15), PAGE));
        assert!(net.windows.iter().all(|w| w.at == At::Fixed));
        // The resolved table is a good table, and the other records are untouched.
        assert!(crate::table::check(found.table).is_ok());
        assert_eq!(found.table.len(), TABLE.len());
        assert!(found.skipped.iter().all(Option::is_none));
    }

    /// BAR 0 of each instance type recorded, and the window `bar` the record
    /// gets over it: the whole of the BAR.
    #[test]
    fn the_net_window_follows_bar_0_of_the_instance_type() {
        for (kind, config, len) in [
            ("t4g.small", pci::fake::t4g(), 0x4000),
            ("c6g.medium", pci::fake::c6g(), 0x4000),
            ("c6gn.xlarge", pci::fake::c6gn(), 0x2000),
        ] {
            let mut config = config;
            let store: &'static mut crate::resolve::Store =
                Box::leak(Box::new(crate::resolve::Store::EMPTY));
            let found = crate::resolve::resolve(TABLE, &PLATFORM, &mut config, store).unwrap();
            assert!(found.skipped.iter().all(Option::is_none), "{kind}");
            let net = found.table.iter().find(|r| r.name == "net").unwrap();
            let bar = net.windows.iter().find(|w| w.name == "bar").unwrap();
            assert_eq!(bar.len, len, "{kind}");
            assert!(crate::table::check(found.table).is_ok(), "{kind}");
        }
    }

    #[test]
    fn the_net_record_has_the_queues_object_the_buffers_and_the_two_vectors_of_the_function() {
        let mut config = pci::fake::t4g();
        let store: &'static mut crate::resolve::Store =
            Box::leak(Box::new(crate::resolve::Store::EMPTY));
        let found = crate::resolve::resolve(TABLE, &PLATFORM, &mut config, store).unwrap();
        let net = found.table.iter().find(|r| r.name == "net").unwrap();
        // The objects, in the order the service reads their addresses: the queues' memory
        // (uncached) and the 512 buffers (cached, 1 MiB).
        let names: Vec<_> = net
            .dma
            .iter()
            .map(|d| (d.name, d.size, d.uncached))
            .collect();
        assert_eq!(
            names,
            [("ena", 32 * PAGE, true), ("net", 256 * PAGE, false)]
        );
        // The admin structures (12 KiB) and the pair's queues (16 KiB from 16 KiB) fit the
        // first object.
        assert!(0x4000 + 0x4000 <= (32 * PAGE) as usize);
        // Two events of the MSI device of the function at 00:05.0 (RID 0x28), bound by
        // their order: vector 0 for the admin queue, vector 1 for the pair.
        let events: Vec<_> = net.bindings.iter().map(|b| (b.name, b.event())).collect();
        assert_eq!(
            events,
            [("irq0", Some((0x28, 0))), ("irq1", Some((0x28, 1)))]
        );
        assert_eq!(crate::table::msi_events(net, 0x28), 2);
        // The service has the second channel for them, the file service for its settings and
        // the entropy service for its key.
        assert!(crate::table::line_thread(net));
        assert_eq!(net.connects, ["ramfs", "entropy"]);
        // The 128 LPIs the kernel allows (a t4g gives 3 to this record at most).
        assert!(net.bindings.len() <= 128);
    }

    #[test]
    fn without_the_ena_the_net_record_is_left_out_with_its_cause_and_the_table_stays_whole() {
        let mut config = pci::fake::Fake::default();
        config.function(pci::Address::new(0, 1, 0), 0x1d0f, 0x8250, 0x070003, false);
        let store: &'static mut crate::resolve::Store =
            Box::leak(Box::new(crate::resolve::Store::EMPTY));
        let found = crate::resolve::resolve(TABLE, &PLATFORM, &mut config, store).unwrap();
        assert!(found.table.iter().all(|r| r.name != "net"));
        // The volume's record is left out as well: no function of its id is there.
        assert_eq!(found.table.len(), TABLE.len() - 2);
        let left = found.skipped[0].unwrap();
        assert_eq!(left.record, "net");
        assert!(matches!(
            left.cause,
            crate::resolve::Cause::NoFunction {
                id: ENA_ID,
                index: 0
            }
        ));
        assert!(crate::table::check(found.table).is_ok());
    }

    /// The pages the table holds for its records: each record's quota and its DMA objects
    /// (init pays for them apart from the quota).
    fn pages_held(table: &[Record]) -> u64 {
        table
            .iter()
            .map(|r| r.quota / PAGE + r.dma.iter().map(|d| d.size / PAGE).sum::<u64>())
            .sum()
    }

    /// The memory budget of the try-out on a t4g.small (2 GiB): the quotas and DMA objects of
    /// the table, the boot image (about 96 MiB with nginx, nginx-fast, OpenSSL, curl and
    /// Dropbear: its files are in the memory of init), the kernel and its tables (64 MiB), and
    /// the pages init keeps free after the services started (`INIT_RESERVE_PAGES`, which
    /// `cargo xtask pkg-identity` holds the base image to) all fit in the 524 288 pages.
    #[test]
    fn the_quotas_of_the_table_with_nginx_and_nginx_fast_fit_a_t4g_small() {
        const IMAGE_PAGES: u64 = (96 << 20) / PAGE;
        const KERNEL_PAGES: u64 = (64 << 20) / PAGE;
        const INIT_FREE: u64 = crate::table::base::INIT_RESERVE_PAGES;
        let held = pages_held(TABLE);
        // The segments of the programs are paid at the load besides the quotas, and the 96 MiB of
        // the image are the files; the zeroed statics are not in them. The data file service's
        // statics: the memory of the volume (`datafs::Storage`, 2.3 MiB: the caches of 24 open
        // files, the allocator's window of 128 KiB for a volume of 4 GiB and the copy of it a walk keeps, 128 KiB more, the 48 KiB table of the
        // repair of orphans, the 48 KiB map of predecessors of the list of metadata pairs (12 pages), and the cache of 512 metadata blocks, 2 MiB), 61 pages more than the first
        // release's 56 KiB and 512 for the cache, and the server's tables (about 100 KiB, with the
        // 16 KiB table of a walk of a path and the two more of the walks of the deep paths of a job
        // in steps), 30 pages.
        const DATAFS_STATICS_PAGES: u64 = 61 + 32 + 512 + 30 + 12;
        let need = held + IMAGE_PAGES + KERNEL_PAGES + INIT_FREE + DATAFS_STATICS_PAGES;
        // The image of the runs on 1 to 8 cores has a place of the grant for each worker and
        // runs on types of 16 GiB alone.
        let (ram, of) = if cfg!(feature = "all-cpus") {
            (8 * T4G_SMALL_PAGES, "c6gn.2xlarge")
        } else {
            (T4G_SMALL_PAGES, "t4g.small")
        };
        assert!(
            need <= ram,
            "the table holds {held} pages and with the image, the kernel and init's free pages {need} of the {ram} of a {of}"
        );
        // The pool holds the quotas of a command the plan counts for.
        let pool = TABLE_PLAIN.iter().find(|r| r.name == "posix").unwrap();
        assert!(pool.quota >= COMMANDS * COMMAND_QUOTA);
        let launcher = TABLE_PLAIN
            .iter()
            .find(|r| r.name == "busybox-probe")
            .unwrap();
        // nginx-fast's master and worker run under the launcher's quota.
        assert_eq!(launcher.quota, super::super::fstack::FAST_COMMAND_QUOTA);
        // The memory disk of 256 MiB and the package service are in the sum above.
        assert!(
            TABLE
                .iter()
                .any(|r| r.name == "blk" && r.quota >= 256 << 20)
        );
        assert!(TABLE_PLAIN.iter().any(|r| r.name == "pkgd"));
        // The switch of the network service has the pages of its flows and rings.
        let net = TABLE_PLAIN.iter().find(|r| r.name == "net").unwrap();
        assert_eq!(
            net.quota,
            super::super::net::NETD.quota + super::super::net::SWITCH_QUOTA_PAGES * PAGE
        );
    }

    /// The table of the closest image on QEMU is a good table, has the records of EC2's in the
    /// order of the shell's image with the network, and holds the same memory but for the
    /// network service's.
    #[test]
    fn the_qemu_table_is_ec2s_with_the_pl011_the_virtio_rng_and_the_virtio_net() {
        assert!(crate::table::check(QEMU_TABLE).is_ok());
        let names: Vec<&str> = QEMU_TABLE_PLAIN.iter().map(|r| r.name).collect();
        assert_eq!(
            names,
            [
                "uart",
                "ramfs",
                "posix",
                "clock",
                "pipe",
                "busybox-probe",
                "tty",
                "rng",
                "entropy",
                "net",
                "blk",
                "pkgd",
                "datadisk",
                "datafs",
                "datakey",
                "power",
                "cwrelay"
            ]
        );
        let of =
            |table: &'static [Record], name: &str| *table.iter().find(|r| r.name == name).unwrap();
        for name in ["posix", "busybox-probe", "blk", "pkgd"] {
            assert_eq!(of(QEMU_TABLE, name).quota, of(TABLE, name).quota, "{name}");
        }
        // The network service has the same quota with the switch on either device.
        assert_eq!(of(QEMU_TABLE, "net").quota, of(TABLE, "net").quota);
        assert_eq!(
            of(QEMU_TABLE, "busybox-probe").args,
            b"ash-launch\0/etc/rc\0"
        );
        assert!(pages_held(QEMU_TABLE) <= pages_held(TABLE) + 1_000);
    }

    /// The own arguments of `nvme-blk` as the service reads them: the addresses of its DMA
    /// objects, then the record's bytes.
    fn own_arguments(record: &Record) -> Vec<u8> {
        let mut own = vec![0u8; nvme_blk::ADDRESS_BYTES];
        own.extend_from_slice(record.args);
        own
    }

    /// Identify Controller of an EBS volume with `name` in bytes 3072..3104, padded with spaces.
    fn identify(name: &[u8]) -> [u8; 4096] {
        let mut id = [0u8; 4096];
        id[3072..3104].fill(b' ');
        id[3072..3072 + name.len()].copy_from_slice(name);
        id
    }

    #[test]
    fn datadisk_serves_the_volume_named_sdf_and_no_other() {
        let want = nvme_blk::Want::parse(&own_arguments(&DATADISK));
        assert_eq!(DATADISK.args[0], nvme_blk::WANT_EBS_NAME);
        assert!(nvme_blk::identity(&identify(b"sdf"), &want));
        assert!(!nvme_blk::identity(&identify(b"xvda"), &want));
        assert!(!nvme_blk::identity(&identify(b"sda1"), &want));
        assert!(!nvme_blk::identity(&[0; 4096], &want));
        // The QEMU record of the same name asks for a serial number: an EBS name cannot open it.
        let qemu = nvme_blk::Want::parse(&own_arguments(&super::super::pkg::NVME_QEMU_DATA));
        assert!(!nvme_blk::identity(&identify(b"sdf"), &qemu));
    }

    #[test]
    fn datadisk_is_the_second_nvme_function_of_the_instance() {
        let mut config = pci::fake::t4g();
        let store: &'static mut crate::resolve::Store =
            Box::leak(Box::new(crate::resolve::Store::EMPTY));
        let found = crate::resolve::resolve(TABLE, &PLATFORM, &mut config, store).unwrap();
        let disk = found.table.iter().find(|r| r.name == "datadisk").unwrap();
        // `nvme-map.txt`: 00:04.0 is the root volume (walk index 0), 00:1f.0 the volume of
        // /dev/sdf (index 1); `pci.txt`: its BAR at 0x80000000, 16 KiB.
        let nvme_map =
            include_str!("../../../../boot/firmware-tree/tests/fixtures/graviton-t4g/nvme-map.txt");
        assert!(nvme_map.contains("pci=0000:00:1f.0 role=sdf"));
        let bar = disk.windows.iter().find(|w| w.name == "bar").unwrap();
        assert_eq!((bar.base, bar.len), (0x8000_0000, 0x4000));
        let ecam = disk.windows.iter().find(|w| w.name == "ecam").unwrap();
        assert_eq!(ecam.base, ECAM.base + (0x1f << 15));
        let events: Vec<_> = disk.bindings.iter().map(|b| b.event()).collect();
        assert_eq!(events, [Some((0xf8, 0)), Some((0xf8, 1))]);
        assert!(found.skipped.iter().all(Option::is_none));
        assert!(crate::table::check(found.table).is_ok());
        // The net record is on its own function and the two volumes never share one.
        assert_eq!(EBS_NVME_ID, 0x1d0f_8061);
    }

    #[test]
    fn an_instance_without_the_second_volume_leaves_datadisk_out_and_datafs_goes_on() {
        let mut config = pci::fake::Fake::default();
        config.function(pci::Address::new(0, 4, 0), 0x1d0f, 0x8061, 0x010802, false);
        config.mem32(pci::Address::new(0, 4, 0), 0, 0x8000_8000, 0x4000);
        config.function(pci::Address::new(0, 5, 0), 0x1d0f, 0xec20, 0x020000, false);
        config.mem32(pci::Address::new(0, 5, 0), 0, 0x8000_4000, 0x4000);
        let store: &'static mut crate::resolve::Store =
            Box::leak(Box::new(crate::resolve::Store::EMPTY));
        let found = crate::resolve::resolve(TABLE, &PLATFORM, &mut config, store).unwrap();
        assert!(found.table.iter().all(|r| r.name != "datadisk"));
        let left = found.skipped.iter().flatten().next().unwrap();
        assert_eq!(left.record, "datadisk");
        let datafs = found.table.iter().find(|r| r.name == "datafs").unwrap();
        assert_eq!(datafs.connects, &["clock"]);
        assert!(found.table.iter().any(|r| r.name == "datakey"));
        assert!(crate::table::check(found.table).is_ok());
    }

    #[test]
    fn only_datakey_and_the_reporter_connect_to_datafs_on_both_tables() {
        for table in [TABLE_PLAIN, QEMU_TABLE_PLAIN] {
            let clients: Vec<&str> = table
                .iter()
                .filter(|r| r.connects.contains(&"datafs"))
                .map(|r| r.name)
                .collect();
            assert_eq!(clients, ["datakey", "cwrelay"]);
            // The launcher is the POSIX launcher: it only waits for the key service.
            let launcher = table.iter().find(|r| r.name == "busybox-probe").unwrap();
            assert!(!launcher.connects.contains(&"datafs"));
            assert!(!launcher.connects.contains(&"datakey"));
        }
    }

    #[test]
    fn the_launcher_waits_for_pkgd_and_for_the_host_key_service() {
        for table in [TABLE_PLAIN, QEMU_TABLE_PLAIN] {
            let launcher = table.iter().find(|r| r.name == "busybox-probe").unwrap();
            let waited: Vec<_> = launcher.waits.iter().map(|w| w.service).collect();
            assert_eq!(waited, ["pkgd", "datakey"]);
            let datakey = table.iter().find(|r| r.name == "datakey").unwrap();
            assert!(datakey.waits.is_empty());
            assert!(!datakey.is_client());
        }
    }

    /// The budgets on CPU 0 of the EC2 table: the network service 40 % and 20 %, the file
    /// service 5 %, the pipe service 1.5 %, the terminal service 1.5 %, the console driver 1.5 %,
    /// the NVMe service 1 % and the data file service 1 %, and the reserve of 3 % for the process
    /// service and the package service: 74.5 % under the 75 % the table allows. The 0.5 % that is
    /// left is headroom for no known user: the process service and the package service sit inside
    /// the reserve of 3 %, which is theirs, so a new budget on CPU 0 has to come from the cut or the
    /// move of another record's budget.
    #[test]
    fn the_budgets_of_cpu_zero_on_ec2_are_74_5_percent_under_the_cap_of_75() {
        for table in [TABLE_PLAIN, QEMU_TABLE_PLAIN] {
            let on_zero: u64 = table
                .iter()
                .filter(|r| r.priority > levels::SERVICE_LOW)
                .flat_map(|r| r.budgets.iter())
                .filter(|b| b.cpu == 0)
                .map(crate::table::Budget::share_ppm)
                .sum();
            assert_eq!(
                on_zero + crate::table::CPU0_RESERVE_PPM,
                745_000,
                "40 + 20 + 5 + 1.5 + 1.5 + 1.5 + 1 + 1 + 3 per cent"
            );
            assert!(on_zero + crate::table::CPU0_RESERVE_PPM <= crate::table::BUDGET_SHARE_MAX_PPM);
        }
        let share = |name: &str, cpu: u8| {
            let r = TABLE_PLAIN.iter().find(|r| r.name == name).unwrap();
            r.budgets
                .iter()
                .filter(|b| b.cpu == cpu)
                .map(|b| b.share_ppm())
                .sum::<u64>()
        };
        assert_eq!(share("datadisk", 0), 10_000);
        // The data file service: the loop's 1 % on CPU 0, and the worker's 30 % on CPU 1 (CPU 0 has
        // no room for it).
        assert_eq!(share("datafs", 0), 10_000);
        assert_eq!(share("datafs", 1), 300_000);
    }

    /// The tables with the layer service (the feature `layered-root`, which xtask gives the shell images by default): the
    /// service follows the data file service, the launcher waits for it and for the host key
    /// service, and its budget of 0.5 % takes the sum of CPU 0 to the 75 % the budgets may take,
    /// with the reserve of 3 % for the process and package services whole. The plain tables are
    /// the ones before.
    #[test]
    fn the_layered_tables_add_the_layer_service_and_fill_the_budgets_of_cpu_zero() {
        use crate::table::{BUDGET_SHARE_MAX_PPM, CPU0_RESERVE_PPM};
        for (plain, layered) in [
            (TABLE_PLAIN, TABLE_LAYERED),
            (QEMU_TABLE_PLAIN, QEMU_TABLE_LAYERED),
        ] {
            assert!(plain.iter().all(|r| r.name != "layerd"));
            let datakey =
                |table: &[Record]| table.iter().find(|r| r.name == "datakey").unwrap().args;
            assert!(datakey(plain).is_empty());
            assert_eq!(datakey(layered), b"layered-root");
            let names: Vec<&str> = layered.iter().map(|r| r.name).collect();
            let at = |n: &str| names.iter().position(|x| *x == n).unwrap();
            assert_eq!(layered.len(), plain.len() + 1);
            assert!(at("datafs") + 1 == at("layerd") && at("layerd") < at("datakey"));
            let launcher = layered.iter().find(|r| r.name == "busybox-probe").unwrap();
            let waited: Vec<_> = launcher.waits.iter().map(|w| w.service).collect();
            assert_eq!(waited, ["layerd", "datakey", "pkgd"]);
            let on_zero = |table: &[Record]| -> u64 {
                table
                    .iter()
                    .filter(|r| r.priority > levels::SERVICE_LOW)
                    .flat_map(|r| r.budgets.iter())
                    .filter(|b| b.cpu == 0)
                    .map(crate::table::Budget::share_ppm)
                    .sum::<u64>()
                    + CPU0_RESERVE_PPM
            };
            assert_eq!(on_zero(layered), on_zero(plain) + 5_000);
            assert!(on_zero(layered) <= BUDGET_SHARE_MAX_PPM);
        }
        // A command has the room it has without the layer service and the pages of the layer client
        // (`proto_fs::names::CLIENT_PAGES`) beside it, and the pool holds the quotas of all of them.
        for (plain, layered) in [
            (TABLE_PLAIN, TABLE_LAYERED),
            (QEMU_TABLE_PLAIN, QEMU_TABLE_LAYERED),
        ] {
            let quota =
                |table: &[Record], name: &str| table.iter().find(|r| r.name == name).unwrap().quota;
            let client = proto_fs::names::CLIENT_PAGES * PAGE;
            assert_eq!(
                quota(layered, "busybox-probe"),
                quota(plain, "busybox-probe") + client
            );
            assert_eq!(
                quota(layered, "posix"),
                quota(plain, "posix") + COMMANDS * client
            );
        }
        assert_eq!(
            TABLE_LAYERED
                .iter()
                .filter(|r| r.priority > levels::SERVICE_LOW)
                .flat_map(|r| r.budgets.iter())
                .filter(|b| b.cpu == 0)
                .map(crate::table::Budget::share_ppm)
                .sum::<u64>()
                + crate::table::CPU0_RESERVE_PPM,
            crate::table::BUDGET_SHARE_MAX_PPM,
            "74.5 % and the layer service's 0.5 %"
        );
        // The build without the feature has the tables before.
        assert_eq!(
            TABLE.len(),
            TABLE_PLAIN.len() + usize::from(cfg!(feature = "layered-root"))
        );
        assert!(crate::table::check(TABLE_LAYERED).is_ok());
        assert!(crate::table::check(QEMU_TABLE_LAYERED).is_ok());
    }

    #[cfg(feature = "pc-capture")]
    #[test]
    fn the_table_of_the_profile_swaps_the_power_service_for_the_capture_and_passes_the_check() {
        assert_eq!(TABLE.len(), TABLE_LAYERED.len());
        assert!(crate::table::check(TABLE).is_ok());
        assert!(TABLE.iter().all(|r| r.name != crate::table::POWER_SERVICE));
        let c = TABLE.iter().find(|r| r.name == "pc-capture").unwrap();
        assert!(c.log && c.console && c.connects.is_empty());
        assert_eq!(c.program, "pc-capture");
        #[cfg(feature = "timeline")]
        {
            assert_eq!(c.timeline, Some(super::super::TimelineRole::Reader));
            assert_eq!(NET.timeline, Some(super::super::TimelineRole::Writer));
            assert_eq!(CONSOLE.timeline, None);
        }
        let others = |t: &[Record]| {
            t.iter()
                .filter(|r| r.name != "pc-capture" && r.name != crate::table::POWER_SERVICE)
                .map(|r| r.name)
                .collect::<std::vec::Vec<_>>()
        };
        assert_eq!(others(TABLE), others(TABLE_LAYERED));
    }

    #[test]
    fn the_net_record_resets_the_device_through_bar_0_and_clears_the_command_word_after() {
        let q = NET.quiesce;
        // The reset with its reason, confirmed by DEV_STS; then released, confirmed.
        assert_eq!(q.len(), 2);
        assert_eq!(
            (q[0].window, q[0].offset, q[0].value),
            ("bar", 0x54, 0xB000_0001)
        );
        assert_eq!(
            q[0].confirm.map(|c| (c.offset, c.mask, c.value)),
            Some((0x58, 8, 8))
        );
        assert_eq!((q[1].offset, q[1].value), (0x54, 0));
        assert_eq!(
            q[1].confirm.map(|c| (c.offset, c.mask, c.value)),
            Some((0x58, 8, 0))
        );
        // The command word goes to 0 after, whatever the confirmations showed.
        let r = NET.release;
        assert_eq!(r.len(), 1);
        assert_eq!(
            (r[0].window, r[0].offset, r[0].bits, r[0].value),
            ("ecam", 4, 32, 0)
        );
        // The start writes it back: memory, bus master, INTx disable.
        let s = NET.start;
        assert_eq!(s.len(), 1);
        assert_eq!(
            (s[0].window, s[0].offset, s[0].bits, s[0].value),
            ("ecam", 4, 32, 0x0406)
        );
        // The record is restarted by init after a failure.
        assert_eq!(NET.restart, Restart::Always);
    }

    /// A model of the ENA's command word and registers behind the windows of the
    /// record: BAR 0 reads all ones while memory decoding is off, as the device
    /// does, and the reset is acknowledged when `acknowledges`.
    struct Model {
        command: u32,
        reset: bool,
        acknowledges: bool,
        /// The order the accesses came in.
        log: Vec<String>,
    }

    impl Model {
        fn new() -> Self {
            Model {
                command: ENA_COMMAND,
                reset: false,
                acknowledges: true,
                log: Vec::new(),
            }
        }

        /// What a service reads of DEV_STS: all ones with decoding off.
        fn dev_sts(&self) -> u32 {
            if self.command & pci::MEMORY == 0 {
                0xFFFF_FFFF
            } else {
                u32::from(self.reset) * IN_PROGRESS
            }
        }
    }

    impl crate::device::Regs for Model {
        fn write(&mut self, _: &Record, q: &Write) -> bool {
            self.log
                .push(format!("{}@{:#x}={:#x}", q.window, q.offset, q.value));
            match (q.window, q.offset) {
                ("ecam", COMMAND) => {
                    self.command = q.value;
                    true
                }
                ("bar", DEV_CTL) if self.command & pci::MEMORY != 0 => {
                    self.reset = q.value & 1 != 0 && self.acknowledges;
                    true
                }
                _ => false,
            }
        }

        fn confirmed(&mut self, _: &Record, c: Confirm) -> bool {
            self.log.push(format!("confirm {:#x}", c.offset));
            self.dev_sts() & c.mask == c.value
        }

        fn gate_open(&mut self, _: &Record, _: crate::table::Gate) -> bool {
            true
        }
    }

    #[test]
    fn a_restarted_service_finds_decoding_and_bus_mastering_on() {
        let mut device = Model::new();
        assert!(crate::device::stop(&NET, &mut device));
        assert_eq!(device.command, 0);
        // Without the start the next instance reads all ones from BAR 0.
        assert_eq!(device.dev_sts(), 0xFFFF_FFFF);
        assert!(crate::device::start(&NET, &mut device));
        assert_eq!(device.command & (pci::MEMORY | pci::BUS_MASTER), 0x6);
        assert_ne!(device.dev_sts(), 0xFFFF_FFFF);
    }

    #[test]
    fn a_stop_whose_confirmation_fails_still_turns_bus_mastering_off() {
        let mut device = Model::new();
        device.acknowledges = false;
        assert!(!crate::device::stop(&NET, &mut device));
        assert_eq!(device.command & pci::BUS_MASTER, 0);
        assert_eq!(device.command, 0);
        // The first reset step did not confirm, so the second never went.
        assert_eq!(
            device.log,
            ["bar@0x54=0xb0000001", "confirm 0x58", "ecam@0x4=0x0"]
        );
    }

    #[test]
    fn no_window_lies_in_the_ram_of_the_firmware_map() {
        let map =
            include_bytes!("../../../../boot/firmware-tree/tests/fixtures/graviton-t4g/memmap.bin");
        for rec in map.as_chunks::<32>().0 {
            let ty = u64::from_le_bytes(rec[0..8].try_into().unwrap());
            let phys = u64::from_le_bytes(rec[8..16].try_into().unwrap());
            let pages = u64::from_le_bytes(rec[16..24].try_into().unwrap());
            if ty == 7 {
                assert!(!(phys..phys + pages * 4096).contains(&SPCR_PORT));
            }
        }
    }
}
