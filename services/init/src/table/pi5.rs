// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The table of the shell on a Raspberry Pi 5 (BCM2712): the dialog of
//! `ramfs::BUSYBOX_DIALOG_TABLE` with the PL011 of the board's debug
//! connector, as the firmware left it, and neither a PL031 nor a Virtio
//! device. The clock starts at 2026-01-01, as on EC2. The entropy service has no
//! driver: its source is the boot seed, which the firmware may not give; the
//! services that need a key then wait, and the shell does not.

#[cfg(not(feature = "pi5-qemu"))]
use super::Binding;
#[cfg(any(not(feature = "pi5-qemu"), feature = "pi5-fb-probe"))]
use super::Window;
use super::aws::named;
#[cfg(all(feature = "pi5-fb-probe", feature = "pi5-qemu"))]
use super::fb_qemu;
use super::{Record, Restart};
#[cfg(any(not(feature = "pi5-qemu"), feature = "pi5-gem-net"))]
use crate::PAGE as PAGE_BYTES;
#[cfg(not(feature = "pi5-qemu"))]
use crate::PAGE;

/// The console: the UART10 of the SoC bus, `serial@7d001000` under
/// `soc@107c000000`, whose `ranges` put the bus at 0x10_0000_0000.
pub const CONSOLE_PA: u64 = 0x10_7d00_1000;
/// Its line: SPI 0x78 of the tree's `interrupts`, level high; SPIs start at INTID 32.
pub const CONSOLE_LINE: u32 = 32 + 0x78;

#[cfg_attr(
    any(
        feature = "pi5-radio-probe",
        all(feature = "pi5-wlan", feature = "pi5-qemu")
    ),
    allow(dead_code)
)]
const DIALOG: &[Record] = super::ramfs::BUSYBOX_DIALOG_TABLE;

/// The table is that of a probe of the radio on QEMU (`cargo xtask radio-power` and
/// `wlan-probe`): the console and the programs of the radio alone, with no shell and none of its
/// services. Host tests of the shell's table say by this name where such a table departs.
#[cfg(test)]
pub(crate) const RADIO_PROBE_TABLE: bool = cfg!(any(
    feature = "pi5-radio-probe",
    all(feature = "pi5-wlan", feature = "pi5-qemu")
));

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
/// The page of the AVS monitor with the SoC's temperature sensor (`avs-monitor@7d542000`).
pub const SENSOR_PA: u64 = 0x10_7d54_2000;

/// QEMU's virt machine has the PL011 of the normal table and no power manager.
#[cfg(feature = "pi5-qemu")]
pub const CONSOLE: Record = super::normal::TABLE[0];

/// The power service (services/wdog): it feeds the watchdog the firmware armed, keeps the time
/// limit of `/etc/wdog-limit`, and asks init to reset the system when the shell makes `/run/reboot`.
/// The record has a name init answers SHUTDOWN for. A window over the power manager's page, a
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
    windows: &[
        Window {
            name: "regs",
            base: POWER_PA,
            len: PAGE_BYTES,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
        Window::fixed("sensor", SENSOR_PA, PAGE_BYTES, false),
    ],
    #[cfg(feature = "pi5-qemu")]
    windows: &[],
    bindings: &[],
    args: &[],
    budgets: &[],
    free: 0,
    ..super::aws::CONSOLE
};

/// The page of the pin multiplexer of the SoC with the block `pinctrl@7d504100`, and that of
/// `gio` with its block at 0x10_7d50_8500.
#[cfg(not(feature = "pi5-qemu"))]
const RADIO_PINS_PA: u64 = 0x10_7d50_4000;
#[cfg(not(feature = "pi5-qemu"))]
const RADIO_GIO_PA: u64 = 0x10_7d50_8000;
/// The exit code of `radio-power` that says a new start would find the same.
const RADIO_REFUSED: u64 = 5;

/// The power service of the radio chip (services/radio-power, `cargo xtask pi5 --radio`,
/// stafeto#1928): the one owner of the two power lines and of the pins of the chip's ports. Its
/// pages hold pins of other devices, interrupt controllers and I2C, so it is in the trusted
/// base. It runs on CPU 2. On QEMU it has no window and serves a model of the words.
pub const RADIO_POWER: Record = Record {
    name: super::RADIO_SERVICE,
    program: "radio-power",
    kind: super::Kind::Service(crate::watch::Watch {
        period_ns: 2_000_000_000,
        deadline_ns: 6_000_000_000,
    }),
    priority: levels::RADIO_POWER.level,
    ceiling: levels::RADIO_POWER.ceiling,
    quota: 48 * crate::PAGE,
    handle_limit: 32,
    cpus: 0b100,
    restart: Restart::Always,
    broken_after: Some((RADIO_REFUSED, 1, crate::restart::WINDOW_NS)),
    console: true,
    log: false,
    trusted: true,
    #[cfg(not(feature = "pi5-qemu"))]
    windows: &[
        Window::fixed("pins", RADIO_PINS_PA, crate::PAGE, false),
        Window::fixed("gio", RADIO_GIO_PA, crate::PAGE, false),
    ],
    #[cfg(feature = "pi5-qemu")]
    windows: &[],
    bindings: &[],
    connects: &[],
    args: &[],
    budgets: &[],
    free: 0,
    ..super::aws::CONSOLE
};

/// The UART of the radio chip (`serial@7d50c000` of the tree), and its line: SPI 276, level
/// high.
#[cfg_attr(feature = "pi5-qemu", allow(dead_code))]
const RADIO_UART_PA: u64 = 0x10_7d50_c000;
#[cfg_attr(feature = "pi5-qemu", allow(dead_code))]
const RADIO_UART_LINE: u32 = 32 + 276;

/// The Bluetooth driver (services/bthci): it starts the chip, prints its version and ends.
pub const BTHCI: Record = Record {
    name: "bthci",
    program: "bthci",
    kind: super::Kind::Service(crate::watch::Watch {
        period_ns: 5_000_000_000,
        deadline_ns: 15_000_000_000,
    }),
    priority: levels::BTHCI.level,
    ceiling: levels::BTHCI.ceiling,
    quota: 64 * crate::PAGE,
    handle_limit: 32,
    cpus: 0b001,
    restart: Restart::Never,
    console: true,
    log: false,
    trusted: false,
    #[cfg(not(feature = "pi5-qemu"))]
    windows: &[Window::fixed("uart", RADIO_UART_PA, crate::PAGE, false)],
    #[cfg(feature = "pi5-qemu")]
    windows: &[],
    #[cfg(not(feature = "pi5-qemu"))]
    bindings: &[Binding {
        name: "irq",
        line: RADIO_UART_LINE,
        edge: false,
        of: None,
    }],
    #[cfg(feature = "pi5-qemu")]
    bindings: &[],
    connects: &[super::RADIO_SERVICE],
    args: &[],
    budgets: &[super::Budget::of("serve", levels::BTHCI.budget())],
    free: levels::BTHCI.level - 1,
    ..super::aws::CONSOLE
};

/// The page of the SDIO controller of the radio chip, with the block that chooses the SD mode
/// of its pins at 0x400 of it.
#[cfg(all(feature = "pi5-wlan", not(feature = "pi5-qemu")))]
const WLAN_PA: u64 = 0x10_0110_0000;

/// The Wi-Fi driver (services/wlan, stafeto#1925): it asks `radio-power` for its line,
/// recognises the chip over SDIO and ends. It maps the registers of a controller that masters
/// the bus with no SMMU, so it is in the trusted base, and it has no DMA object. On QEMU it
/// drives the SD host controller of the virt machine, whose slot is empty.
#[cfg(feature = "pi5-wlan")]
pub const WLAN: Record = Record {
    name: "wlan",
    program: "wlan",
    kind: super::Kind::Service(crate::watch::Watch {
        period_ns: 2_000_000_000,
        deadline_ns: 8_000_000_000,
    }),
    // One pass with no budget, beside `radio-power`. The data path brings level 44 and a budget.
    priority: levels::WLAN.level,
    ceiling: levels::WLAN.ceiling,
    quota: 48 * crate::PAGE,
    handle_limit: 32,
    cpus: 0b100,
    restart: Restart::Never,
    console: true,
    log: false,
    trusted: true,
    #[cfg(not(feature = "pi5-qemu"))]
    windows: &[super::Window::fixed("bar", WLAN_PA, crate::PAGE, false)],
    #[cfg(feature = "pi5-qemu")]
    windows: super::pkg::SD_BLK.windows,
    bindings: &[],
    connects: &[super::RADIO_SERVICE],
    #[cfg(not(feature = "pi5-qemu"))]
    args: b"board",
    #[cfg(feature = "pi5-qemu")]
    args: &[],
    #[cfg(not(feature = "pi5-qemu"))]
    start: &[],
    #[cfg(feature = "pi5-qemu")]
    start: &super::pkg::SD_START,
    #[cfg(not(feature = "pi5-qemu"))]
    quiesce: &[],
    #[cfg(feature = "pi5-qemu")]
    quiesce: &super::pkg::SD_STOP,
    budgets: &[],
    free: 0,
    ..super::aws::CONSOLE
};

/// A client of the probe on QEMU (tests/radio-power-probe), by the name of the record, which
/// says which line init gives its sessions.
#[cfg(feature = "pi5-radio-probe")]
const fn radio_client(name: &'static str, args: &'static [u8], restart: Restart) -> Record {
    Record {
        name,
        program: "radio-power-probe",
        kind: super::Kind::Client,
        priority: 30,
        ceiling: 30,
        quota: 32 * crate::PAGE,
        handle_limit: 32,
        restart,
        console: true,
        log: false,
        trusted: false,
        windows: &[],
        bindings: &[],
        connects: &[super::RADIO_SERVICE],
        args,
        budgets: &[],
        free: 0,
        cpus: super::ALL_CPUS,
        ..super::aws::CONSOLE
    }
}

/// The agent of the board's probe of `radio-power` (tests/radio-power-probe), of the record
/// `wlan`: it raises and closes the line of Wi-Fi when the driver of the probe tells it.
#[cfg(feature = "pi5-radio-board")]
const RADIO_AGENT: Record = Record {
    name: "wlan",
    program: "radio-power-probe",
    kind: super::Kind::Service(crate::watch::Watch {
        period_ns: 2_000_000_000,
        deadline_ns: 6_000_000_000,
    }),
    // Above the programs, as every service of the image, and over the driver that calls it.
    priority: 31,
    ceiling: 31,
    quota: 32 * crate::PAGE,
    handle_limit: 32,
    restart: Restart::Never,
    console: true,
    log: false,
    trusted: false,
    windows: &[],
    bindings: &[],
    connects: &[super::RADIO_SERVICE],
    args: b"agent",
    budgets: &[],
    free: 0,
    cpus: super::ALL_CPUS,
    ..super::aws::CONSOLE
};

/// The driver of that probe, of the record `bthci`.
#[cfg(feature = "pi5-radio-board")]
const RADIO_DRIVER: Record = Record {
    name: "bthci",
    program: "radio-power-probe",
    kind: super::Kind::Client,
    priority: 30,
    ceiling: 30,
    quota: 32 * crate::PAGE,
    handle_limit: 32,
    restart: Restart::Never,
    console: true,
    log: false,
    trusted: false,
    windows: &[],
    bindings: &[],
    connects: &[super::RADIO_SERVICE, "wlan"],
    args: b"board",
    budgets: &[],
    free: 0,
    cpus: super::ALL_CPUS,
    ..super::aws::CONSOLE
};

/// The image of the board's probe: the shell's, whose power service keeps the time limit, with
/// `radio-power` and the two clients.
#[cfg(feature = "pi5-radio-board")]
pub const TABLE: &[Record] = &{
    const N: usize = BASE_TABLE.len();
    let mut out = [BASE_TABLE[0]; N + 3];
    let mut at = 0;
    while at < N {
        out[at] = BASE_TABLE[at];
        at += 1;
    }
    out[N] = RADIO_POWER;
    out[N + 1] = RADIO_AGENT;
    out[N + 2] = RADIO_DRIVER;
    out
};

/// The image of the power service of the radio chip with its Bluetooth driver (`pi5
/// --radio`). The checks of the tables and the response analysis read it in every build.
pub const RADIO_TABLE: &[Record] = &{
    const N: usize = BASE_TABLE.len();
    let mut out = [BASE_TABLE[0]; N + 2];
    let mut at = 0;
    while at < N {
        out[at] = BASE_TABLE[at];
        at += 1;
    }
    out[N] = RADIO_POWER;
    out[N + 1] = BTHCI;
    out
};

#[cfg(all(
    feature = "pi5-radio",
    not(any(
        feature = "pi5-radio-probe",
        feature = "pi5-radio-board",
        feature = "pi5-wlan"
    ))
))]
pub const TABLE: &[Record] = RADIO_TABLE;

/// The shell with the power service and the Wi-Fi driver.
#[cfg(all(feature = "pi5-wlan", not(feature = "pi5-qemu")))]
pub const TABLE: &[Record] = &{
    const N: usize = BASE_TABLE.len();
    let mut out = [BASE_TABLE[0]; N + 2];
    let mut at = 0;
    while at < N {
        out[at] = BASE_TABLE[at];
        at += 1;
    }
    out[N] = RADIO_POWER;
    out[N + 1] = WLAN;
    out
};

/// On QEMU (`cargo xtask wlan-probe`): the console, the power service and the driver.
#[cfg(all(feature = "pi5-wlan", feature = "pi5-qemu"))]
pub const TABLE: &[Record] = &[CONSOLE, RADIO_POWER, WLAN];

/// The probe's image: the console, the service and its clients, and nothing else.
#[cfg(feature = "pi5-radio-probe")]
pub const TABLE: &[Record] = &[
    CONSOLE,
    RADIO_POWER,
    radio_client("bthci", b"main", Restart::Never),
    radio_client("wlan", b"drop", Restart::Never),
    radio_client("radio-other", b"other", Restart::Never),
];

/// The shell and its services: the dialog's without the PL031 and the Virtio RNG.
#[cfg(not(any(feature = "pi5-shell-net", feature = "pi5-no-shell")))]
#[cfg_attr(
    any(
        feature = "pi5-fb-probe",
        feature = "pi5-uc-probe",
        feature = "pi5-radio-probe",
        all(feature = "pi5-wlan", feature = "pi5-qemu")
    ),
    allow(dead_code)
)]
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

/// The table of the probe of a long stop (`pi5-no-shell`): the services the stop's waves go
/// through, and the power service. No shell and no terminal service.
#[cfg(feature = "pi5-no-shell")]
const BASE_TABLE: &[Record] = &[
    CONSOLE,
    named(DIALOG, "ramfs"),
    named(DIALOG, "posix"),
    named(super::ramfs::POSIX_ABI_TABLE, "clock"),
    named(DIALOG, "pipe"),
    super::aws::ENTROPY,
    POWER,
];

/// The shell and its services, as the build makes them: with the program of the wake-up latency
/// measurement when init is built with the feature `pi5-wake`.
#[cfg(not(any(
    feature = "pi5-wake",
    feature = "pi5-call-cost",
    feature = "pi5-rp1",
    feature = "pi5-rp1-phy",
    feature = "pi5-fb-probe",
    feature = "pi5-uc-probe",
    feature = "pi5-v3d-probe",
    feature = "pi5-screen",
    feature = "pi5-gpio",
    feature = "pi5-user-flood",
    feature = "pi5-sd-read",
    feature = "pi5-radio"
)))]
pub const TABLE: &[Record] = BASE_TABLE;

/// The flood of the probe `user-flood` (tests/user-flood, stafeto#1825): a POSIX program of an
/// ordinary user that loads the services from its threads on the other CPUs.
#[cfg(feature = "pi5-user-flood")]
const USER_FLOOD: Record = Record {
    name: "user-flood",
    program: "user-flood",
    args: b"user-flood\0",
    connects: &["ramfs", "uart", "clock", "posix", "entropy", "pipe", "tty"],
    cpus: super::ALL_CPUS,
    restart: Restart::Never,
    // An ordinary user: the image has one root process, the timer of the probe.
    root: false,
    // Twelve threads hold an object of 4 MiB each.
    quota: 16384 * crate::PAGE,
    ..named(super::ramfs::POSIX_DIALOG_TABLE, "posix-probe")
};

/// The same program for the failing spawns: a child gets the quota of its parent's record.
#[cfg(feature = "pi5-user-flood")]
const USER_FAIL: Record = Record {
    name: "user-fail",
    program: "user-flood",
    args: b"user-flood\0fail\0",
    connects: &["ramfs", "uart", "clock", "posix", "entropy"],
    cpus: super::ALL_CPUS,
    restart: Restart::Never,
    root: false,
    ..named(super::ramfs::POSIX_DIALOG_TABLE, "posix-probe")
};

/// The same program for the end of an aborted exec under a flood (`pi5-user-abort`), with no
/// other beside these two: the one whose exec is ended, of the record of the failing spawns.
#[cfg(feature = "pi5-user-flood")]
const USER_ABORT: Record = Record {
    name: "user-abort",
    args: b"user-flood\0abort\0",
    ..USER_FAIL
};

/// The flood beside it.
#[cfg(feature = "pi5-user-flood")]
const USER_ABORT_FLOOD: Record = Record {
    name: "user-flood",
    args: b"user-flood\0abort-flood\0",
    ..USER_FLOOD
};

/// The same program as root, with SCHED_FIFO timers of 10 ms on CPU 0 and CPU 1; in the timer
/// boot (`pi5-user-timer`) on CPU 1 alone, main thread and all.
#[cfg(feature = "pi5-user-flood")]
const USER_TIMER: Record = Record {
    name: "user-timer",
    program: "user-flood",
    args: b"user-flood\0timer\0",
    connects: &["ramfs", "uart", "clock", "posix", "entropy"],
    cpus: if cfg!(feature = "pi5-user-timer") {
        2
    } else {
        super::ALL_CPUS
    },
    restart: Restart::Never,
    ..named(super::ramfs::POSIX_DIALOG_TABLE, "posix-probe")
};

/// The thread of that probe whose share of CPU 0 is counted (tests/svc, role `V`): at 40, below
/// the services it measures, above every program.
#[cfg(feature = "pi5-user-flood")]
const VICTIM: Record = Record {
    kind: super::Kind::Client,
    restart: Restart::Never,
    console: true,
    cpus: 1,
    ..super::test::echo(
        "victim",
        40,
        crate::watch::Watch {
            period_ns: 250_000_000,
            deadline_ns: 1_000_000_000,
        },
        b"V",
    )
};

/// The witness of CPU 0 in the timer boot (tests/svc, role `Z`): at 53, above the services.
#[cfg(feature = "pi5-user-flood")]
const WITNESS: Record = Record {
    name: "witness",
    args: b"Z",
    priority: 53,
    ceiling: 53,
    ..VICTIM
};

/// The shell image of the board with the probe `user-flood`.
#[cfg(feature = "pi5-user-flood")]
pub const TABLE: &[Record] = &{
    const N: usize = BASE_TABLE.len();
    // The shell's launcher leaves its place to the timer: a table has one root process.
    // With `pi5-user-timer` there is no victim: the thread at 40 keeps the timer's signal
    // waiting for it, so the lateness is read in a boot of its own.
    const M: usize = if cfg!(feature = "pi5-user-abort") {
        N + 1
    } else {
        N + 3
    };
    let mut out = [BASE_TABLE[0]; M];
    let (mut from, mut at) = (0, 0);
    while from < N {
        if !matches!(BASE_TABLE[from].name.as_bytes(), b"busybox-probe") {
            out[at] = BASE_TABLE[from];
            at += 1;
        }
        from += 1;
    }
    assert!(at == N - 1);
    if cfg!(feature = "pi5-user-abort") {
        out[at] = USER_ABORT;
        out[at + 1] = USER_ABORT_FLOOD;
    } else {
        out[at] = USER_TIMER;
        out[at + 1] = USER_FLOOD;
        out[at + 2] = USER_FAIL;
        out[at + 3] = if cfg!(feature = "pi5-user-timer") {
            WITNESS
        } else {
            VICTIM
        };
    }
    out
};

/// Where the bridge's outbound window has to lie for the addresses of this table to reach the RP1:
/// 0x1c_0000_0000, as `rp1` checks before its first write (`rp1::arm`): the low bits of the base in
/// the word 0x4070, the high ones in 0x4080.
#[cfg(any(
    test,
    feature = "pi5-gpio",
    feature = "pi5-gem",
    feature = "pi5-gem-net"
))]
const RP1_WINDOW: [super::Stands; 2] = [
    super::Stands {
        offset: 0x70,
        mask: 0xfff0,
        value: 0,
    },
    super::Stands {
        offset: 0x80,
        mask: u32::MAX,
        value: 0x1c,
    },
];

/// The offset of the link's state in the page of the bridge from 0x4000, and the bit that says the
/// PCIe link carries data.
#[cfg(any(test, feature = "pi5-gpio"))]
const LINK_STATUS: u64 = 0x68;
#[cfg(any(test, feature = "pi5-gpio"))]
const LINK_ACTIVE: u32 = 1 << 5;

/// What turns the pins off once an instance of the pin service ended: the enables of all outputs of
/// the bank first, read back, then the interrupts. A write behind a link that is down stops the
/// machine (stafeto#1627), so each goes while the link carries data.
#[cfg(any(test, feature = "pi5-gpio"))]
const PINS_OFF: [super::Write; 2] = [
    pins_write("rio", 0x4, ALL_PINS),
    pins_write("io", 0x11c, ALL_PINS),
];
#[cfg(any(test, feature = "pi5-gpio"))]
const ALL_PINS: u32 = (1 << 28) - 1;

#[cfg(any(test, feature = "pi5-gpio"))]
const fn pins_write(window: &'static str, offset: u64, settled: u32) -> super::Write {
    super::Write {
        window,
        offset,
        bits: 32,
        value: 0,
        settled,
        only_if: if cfg!(feature = "break-gpio-stop-blind") {
            None
        } else {
            Some(super::Gate {
                window: "link",
                offset: LINK_STATUS,
                bits: LINK_ACTIVE,
                stands: &RP1_WINDOW,
            })
        },
        confirm: None,
    }
}

/// The exit code of `gpio` that says the bank cannot be used: a new start would find the same.
#[cfg(feature = "pi5-gpio")]
const GPIO_NO_BANK: u64 = 5;

/// The pin service (services/gpio, `cargo xtask pi5 --gpio`, stafeto#1774): the three blocks of bank 0
/// of the RP1 and its interrupt. Init keeps the page with the state of the PCIe link for itself. It
/// starts after `rp1` said READY or ended for good, or at its deadline of 40 s when the PHY of the
/// network does not answer, and asks it whether the RP1 may be reached.
/// On QEMU it has no window and serves a model of the bank.
///
/// Its base stands in the band of the real-time programs for its one thread there, which has the budget
/// and serves a control loop at 59. The main thread has none, so `free` holds it at 31. Both are on CPU 3:
/// with fewer CPUs init does not start the service.
#[cfg(feature = "pi5-gpio")]
pub const GPIO: Record = Record {
    name: super::PIN_SERVICE,
    program: "gpio",
    kind: super::Kind::Service(crate::watch::Watch {
        period_ns: 2_000_000_000,
        deadline_ns: 6_000_000_000,
    }),
    priority: levels::GPIO_BAND.level,
    ceiling: levels::GPIO_BAND.ceiling,
    quota: 96 * crate::PAGE,
    handle_limit: 48,
    restart: Restart::Always,
    broken_after: Some((GPIO_NO_BANK, 1, crate::restart::WINDOW_NS)),
    console: true,
    log: false,
    #[cfg(not(feature = "pi5-qemu"))]
    connects: &["ramfs", "rp1"],
    #[cfg(feature = "pi5-qemu")]
    connects: &["ramfs"],
    #[cfg(not(feature = "pi5-qemu"))]
    windows: &[
        Window::fixed("io", RP1_BAR1_PA + 0xd_0000, 0x4000, false),
        Window::fixed("rio", RP1_BAR1_PA + 0xe_0000, 0x4000, false),
        Window::fixed("pads", RP1_BAR1_PA + 0xf_0000, 0x4000, false),
        Window {
            at: super::At::Kept,
            ..Window::fixed("link", BRIDGE_PAGE_PA, PAGE_BYTES, false)
        },
    ],
    #[cfg(feature = "pi5-qemu")]
    windows: &[],
    // SPI 128 + 0: the message of input 0 of the RP1 through the MIP (`rp1::irq`).
    #[cfg(not(feature = "pi5-qemu"))]
    bindings: &[Binding {
        name: "irq",
        line: 32 + 128,
        edge: true,
        of: None,
    }],
    #[cfg(feature = "pi5-qemu")]
    bindings: &[],
    #[cfg(not(feature = "pi5-qemu"))]
    release: &PINS_OFF,
    #[cfg(not(feature = "pi5-qemu"))]
    waits: &[super::Wait {
        service: "rp1",
        deadline_ms: 40_000,
    }],
    args: &[],
    budgets: &[on_band_cpu(levels::GPIO_BAND.budget())],
    free: levels::GPIO.level,
    calls_at: levels::GPIO.level,
    cpus: 1 << BAND_CPU,
    ..super::aws::CONSOLE
};

/// The CPU of the band's records: 3, but for the probe on a machine of one CPU.
#[cfg(feature = "pi5-gpio")]
const BAND_CPU: u8 = if cfg!(feature = "pi5-ctl-one") {
    0
} else {
    levels::GPIO_BAND.budget().cpu
};

#[cfg(feature = "pi5-gpio")]
const fn on_band_cpu(budget: levels::Budget) -> super::Budget {
    // An instruction takes 16 ns on that machine, by an estimate some ten times what it takes on the board.
    let share = if cfg!(feature = "pi5-ctl-one") { 2 } else { 1 };
    super::Budget {
        cpu: BAND_CPU,
        c_ns: share * budget.c_ns,
        ..super::Budget::of("band", budget)
    }
}

/// The control loop of 1 ms (tests/ctl-loop, stafeto#1778): a client of the pin service that calls its
/// thread in the band from there. It opens its pins and prints at 30.
#[cfg(feature = "pi5-ctl")]
pub const CTL_LOOP: Record = Record {
    name: "ctl-loop",
    program: "ctl-loop",
    connects: &[super::PIN_SERVICE],
    quota: 96 * crate::PAGE,
    handle_limit: 24,
    cpus: 1 << BAND_CPU,
    log: false,
    priority: levels::CTL_LOOP.level,
    ceiling: levels::CTL_LOOP.ceiling,
    free: levels::CTL_LOOP.budget().low,
    calls_at: levels::CTL_LOOP.budget().low,
    band_calls: Some(super::PIN_SERVICE),
    // The end of the pin service under it is that service's failure.
    restart: Restart::Always,
    follows_exit: Some(4),
    budgets: &[on_band_cpu(levels::CTL_LOOP.budget())],
    ..super::pc_probe::PROBE
};

/// The load of the probe on one CPU: a thread at the level of the process service that runs 3 ms of each
/// 10 ms. A loop outside the band is late behind it.
#[cfg(feature = "pi5-ctl-one")]
const RIVAL: Record = Record {
    name: "ctl-rival",
    program: "ctl-loop",
    args: b"rival",
    quota: 96 * crate::PAGE,
    cpus: 1,
    log: false,
    priority: levels::POSIX.level,
    ceiling: levels::POSIX.level,
    ..super::pc_probe::PROBE
};

/// The shell image of the board with the pin service; on the board `rp1` stands beside it.
#[cfg(feature = "pi5-gpio")]
pub const TABLE: &[Record] = &{
    const N: usize = BASE_TABLE.len();
    const RP1: usize = cfg!(not(feature = "pi5-qemu")) as usize;
    const LOOP: usize = cfg!(feature = "pi5-ctl") as usize + cfg!(feature = "pi5-ctl-one") as usize;
    let mut out = [BASE_TABLE[0]; N + 1 + RP1 + LOOP];
    let mut at = 0;
    while at < N {
        out[at] = BASE_TABLE[at];
        at += 1;
    }
    #[cfg(not(feature = "pi5-qemu"))]
    {
        out[N] = RP1_SERVICE;
    }
    out[N + RP1] = GPIO;
    #[cfg(feature = "pi5-ctl")]
    {
        out[N + RP1 + 1] = CTL_LOOP;
    }
    #[cfg(feature = "pi5-ctl-one")]
    {
        out[N + RP1 + 2] = RIVAL;
    }
    out
};

/// The console on the screen (services/screen, `cargo xtask pi5 --hdmi`, stafeto#1620): the
/// shell image with the service that shows the kernel log on the monitor. It takes no input. The
/// firmware has set its buffer up, so init writes no register; on QEMU's double it sets up
/// `bochs-display` as the probe of the service does.
#[cfg(feature = "pi5-screen")]
pub const SCREEN: Record = Record {
    #[cfg(not(feature = "pi5-qemu"))]
    windows: &[super::screen::BUFFER],
    #[cfg(not(feature = "pi5-qemu"))]
    start: &[],
    ..super::screen::SCREEN
};

#[cfg(feature = "pi5-screen")]
pub const TABLE: &[Record] = &{
    const N: usize = BASE_TABLE.len();
    let mut out = [BASE_TABLE[0]; N + 1];
    let mut at = 0;
    while at < N {
        out[at] = BASE_TABLE[at];
        at += 1;
    }
    out[N] = SCREEN;
    out
};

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
    priority: levels::WAKE_LATENCY.level,
    ceiling: levels::WAKE_LATENCY.ceiling,
    free: levels::WAKE_LATENCY.budget().low,
    budgets: super::aws::WAKE_BUDGETS,
    calls_at: 30,
    mac_alias: None,
    ssh_key: false,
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

/// The probe of the cost of a call (tests/call-cost, `cargo xtask pi5 --call-cost`): a client of
/// init with the console, whose threads stand at 30 and 5 on CPUs 2 and 3.
#[cfg(feature = "pi5-call-cost")]
pub const CALL_COST: Record = Record {
    name: "call-cost",
    program: "call-cost",
    quota: 4096 * crate::PAGE,
    handle_limit: 64,
    cpus: super::ALL_CPUS,
    log: false,
    priority: 30,
    ceiling: 30,
    ..super::pc_probe::PROBE
};

#[cfg(feature = "pi5-call-cost")]
pub const TABLE: &[Record] = &{
    const N: usize = BASE_TABLE.len();
    let mut out = [BASE_TABLE[0]; N + 1];
    let mut at = 0;
    while at < N {
        out[at] = BASE_TABLE[at];
        at += 1;
    }
    out[N] = CALL_COST;
    out
};

/// The probe of the frame buffer (tests/fb-probe, `cargo xtask pi5 --fb-probe`, stafeto#1620
/// step 1): a client of init with the console and the window over the buffer the device tree
/// names (`super::At::Framebuffer`). It ends by itself and is never restarted.
/// Its quota holds the tables of the pages of a window of 64 MiB.
#[cfg(feature = "pi5-fb-probe")]
pub const FB_PROBE: Record = Record {
    name: "fb-probe",
    program: "fb-probe",
    kind: super::Kind::Service(crate::watch::Watch {
        period_ns: 2_000_000_000,
        deadline_ns: 8_000_000_000,
    }),
    priority: 30,
    ceiling: 30,
    quota: 128 * crate::PAGE,
    handle_limit: 32,
    restart: Restart::Never,
    console: true,
    log: false,
    windows: &[
        Window {
            name: "fb",
            base: 0,
            len: 0,
            duplicate: false,
            write_combine: true,
            at: super::At::Framebuffer,
        },
        // The display of QEMU's virt machine, `-device bochs-display,addr=05.0`: the page of
        // its configuration and its registers, which init sets up as the firmware of the board
        // sets up its buffer.
        #[cfg(feature = "pi5-qemu")]
        Window::fixed("fbconfig", fb_qemu::CONFIG, crate::PAGE, false),
        #[cfg(feature = "pi5-qemu")]
        Window::fixed("fbregs", fb_qemu::REGISTERS, crate::PAGE, false),
    ],
    #[cfg(feature = "pi5-qemu")]
    start: &fb_qemu::START,
    bindings: &[],
    connects: &[],
    args: &[],
    budgets: &[],
    free: 0,
    ..super::aws::CONSOLE
};

/// The probe's image holds the console and the probe: nothing feeds the watchdog, so the board
/// is back in its own system by itself after it.
#[cfg(feature = "pi5-fb-probe")]
pub const TABLE: &[Record] = &[CONSOLE, FB_PROBE];

/// The registers of the SD card slot's host controller (`mmc@fff000` under `soc@107c000000`,
/// the standard registers of SDHCI in the first 0x260 bytes of the page) and its line: SPI 273
/// of the tree, level high.
pub const SD_PA: u64 = 0x10_00ff_f000;
pub const SD_LINE: u32 = 32 + 273;
/// The writes that stop the controller of the slot before its memory goes: the reset of the
/// command line, then of the data lines with the DMA, each confirmed (SD Host Controller 4.20,
/// 3.10.1). The controller is no PCI function, so nothing gates them.
const fn sd_reset(bit: u32) -> super::Write {
    super::Write {
        window: "bar",
        offset: 0x2c,
        bits: 32,
        value: bit,
        settled: 0,
        only_if: None,
        confirm: Some(super::Confirm {
            window: "bar",
            offset: 0x2c,
            mask: bit,
            value: 0,
            named: false,
            csts: false,
        }),
    }
}
static SD_STOP: [super::Write; 2] = [sd_reset(1 << 25), sd_reset(1 << 26)];
const SD_ARGS: &[u8] = &super::pkg::sd_args(false);

/// The driver of the SD card (services/sd-blk) on the board, under the name `datadisk`. The
/// firmware leaves the slot powered and its clock source running, so no write of init prepares
/// it and the service never turns the power on. The controller masters the bus with no SMMU.
pub const SD_SLOT: Record = Record {
    windows: &[super::Window {
        name: "bar",
        base: SD_PA,
        len: crate::PAGE,
        duplicate: false,
        write_combine: false,
        at: super::At::Fixed,
    }],
    bindings: &[super::Binding {
        name: "irq",
        line: SD_LINE,
        edge: false,
        of: None,
    }],
    args: SD_ARGS,
    quiesce: &SD_STOP,
    start: &[],
    release: &[],
    ..super::pkg::SD_DATADISK
};

/// The reader of the card (tests/sd-read): it prints checksums of ranges of the card and ends
/// the driver twice under its reads.
pub const SD_READ: Record = Record {
    name: "sd-read",
    program: "sd-read",
    connects: &["datadisk"],
    ..super::pkg::BLK_PROBE
};

/// The shell with the reading build of the SD card driver and its reader. On QEMU the driver
/// drives the SD host controller of the virt machine.
#[cfg(feature = "pi5-sd-read")]
pub const TABLE: &[Record] = &{
    const N: usize = BASE_TABLE.len();
    let mut out = [BASE_TABLE[0]; N + 2];
    let mut at = 0;
    while at < N {
        out[at] = BASE_TABLE[at];
        at += 1;
    }
    out[N] = if cfg!(feature = "pi5-qemu") {
        super::pkg::SD_DATADISK
    } else {
        SD_SLOT
    };
    out[N + 1] = SD_READ;
    out
};

/// One case of the probe of exclusives and atomics (tests/uc-probe, stafeto#1900): a client of
/// init with the console and a contiguous object of one page, uncached or, with `pi5-uc-cached`,
/// cacheable. `args` holds the number of the case.
#[cfg(feature = "pi5-uc-probe")]
const fn uc_probe(name: &'static str, args: &'static [u8]) -> Record {
    Record {
        name,
        program: "uc-probe",
        kind: super::Kind::Service(crate::watch::Watch {
            period_ns: 20_000_000_000,
            deadline_ns: 60_000_000_000,
        }),
        priority: 30,
        ceiling: 40,
        quota: 128 * crate::PAGE,
        handle_limit: 64,
        restart: Restart::Never,
        console: true,
        log: false,
        cpus: super::ALL_CPUS,
        trusted: true,
        windows: &[],
        bindings: &[],
        connects: &[],
        args,
        dma: UC_DMA,
        budgets: &[],
        free: 0,
        ..super::aws::CONSOLE
    }
}

#[cfg(feature = "pi5-uc-probe")]
const UC_DMA: &[super::Dma] = &[super::Dma {
    name: "uc",
    size: crate::PAGE,
    uncached: !cfg!(feature = "pi5-uc-cached"),
    duplicate: false,
}];

/// The console and the cases of the probe: nothing feeds the watchdog, so the board is back in its
/// own system by itself after the run.
#[cfg(all(
    feature = "pi5-uc-probe",
    not(any(feature = "pi5-uc-cached", feature = "pi5-uc-time"))
))]
pub const TABLE: &[Record] = &[
    CONSOLE,
    uc_probe("uc0", &[0]),
    uc_probe("uc1", &[1]),
    uc_probe("uc2", &[2]),
    uc_probe("uc3", &[3]),
    uc_probe("uc4", &[4]),
    uc_probe("uc5", &[5]),
    uc_probe("uc6", &[6]),
    uc_probe("uc7", &[7]),
    uc_probe("uc8", &[8]),
];

#[cfg(feature = "pi5-uc-cached")]
pub const TABLE: &[Record] = &[
    CONSOLE,
    uc_probe("uc0", &[0]),
    uc_probe("uc1", &[1]),
    uc_probe("uc2", &[2]),
    uc_probe("uc3", &[3]),
    uc_probe("uc4", &[4]),
    uc_probe("uc5", &[5]),
    uc_probe("uc6", &[6]),
    uc_probe("uc7", &[7]),
    uc_probe("uc8", &[8]),
    uc_probe("uc9", &[9]),
];

/// The program that measures: its quota holds a buffer of 16 MiB and three of 4 MiB.
#[cfg(feature = "pi5-uc-time")]
pub const TABLE: &[Record] = &[
    CONSOLE,
    Record {
        quota: 9216 * crate::PAGE,
        ..uc_probe("uc-time", &[255])
    },
];

/// The windows of the probe of the V3D (tests/v3d-probe), in the order of its pages: the power
/// manager, the SMS block, the hub and core 0, with their lengths. On QEMU they are pages of the
/// second flash bank of the virt machine, which `cargo xtask v3d-probe` backs with a file.
#[cfg(feature = "pi5-v3d-probe")]
pub const V3D_PAGES: [(&str, u64, u64); 4] = if cfg!(feature = "pi5-qemu") {
    [
        ("pm", 0x0400_0000, 0x1000),
        ("sms", 0x0400_1000, 0x1000),
        ("hub", 0x0400_2000, 0x2000),
        ("core", 0x0400_4000, 0x1000),
    ]
} else {
    [
        ("pm", 0x10_7d20_0000, 0x1000),
        ("sms", 0x10_0203_0000, 0x1000),
        ("hub", 0x10_0200_0000, 0x2000),
        ("core", 0x10_0200_8000, 0x1000),
    ]
};

/// A window of the probe: `duplicate` gives the handle the right to be copied, so that the
/// program can drop the right to write before it maps the page.
#[cfg(feature = "pi5-v3d-probe")]
const fn v3d_window(n: usize) -> super::Window {
    super::Window {
        name: V3D_PAGES[n].0,
        base: V3D_PAGES[n].1,
        len: V3D_PAGES[n].2,
        duplicate: true,
        write_combine: false,
        at: super::At::Fixed,
    }
}

/// The probe of the V3D (`cargo xtask pi5 --v3d-probe`, stafeto#1902 step 2): a client of init
/// with the console and four windows, which reads 36 registers and writes none. It ends by itself
/// and is never restarted. It runs on CPU 2, away from the power service: a read that does not
/// end holds a CPU, which the kernel's watchdog names (stafeto#1905).
#[cfg(feature = "pi5-v3d-probe")]
pub const V3D_PROBE: Record = Record {
    name: "v3d-probe",
    program: "v3d-probe",
    kind: super::Kind::Service(crate::watch::Watch {
        period_ns: 2_000_000_000,
        deadline_ns: 15_000_000_000,
    }),
    priority: levels::ORDINARY,
    ceiling: levels::ORDINARY,
    quota: 32 * crate::PAGE,
    handle_limit: 32,
    restart: Restart::Never,
    console: true,
    log: false,
    windows: &[v3d_window(0), v3d_window(1), v3d_window(2), v3d_window(3)],
    bindings: &[],
    connects: &[],
    args: &[],
    budgets: &[],
    free: 0,
    cpus: 1 << 2,
    ..super::aws::CONSOLE
};

#[cfg(feature = "pi5-v3d-probe")]
pub const TABLE: &[Record] = &{
    const N: usize = BASE_TABLE.len();
    let mut out = [BASE_TABLE[0]; N + 1];
    let mut at = 0;
    while at < N {
        out[at] = BASE_TABLE[at];
        at += 1;
    }
    out[N] = V3D_PROBE;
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

/// The MIP, the interrupt controller of the MSI messages of the bridge to the RP1.
#[cfg(all(feature = "pi5-rp1-phy", not(feature = "pi5-qemu")))]
pub const MIP_PA: u64 = 0x10_0013_0000;
/// BAR0 of the RP1 (the MSI-X table) for the CPU, where the firmware's assignment puts it. The
/// service `rp1` reads the BAR and leaves the table alone if it lies elsewhere.
#[cfg(all(feature = "pi5-rp1-phy", not(feature = "pi5-qemu")))]
pub const RP1_BAR0_PA: u64 = 0x1c_0041_0000;

/// The exit codes of `rp1` and `netd` the table names: a run of `rp1` that stopped early, and
/// the ends their probes of restarts make.
#[cfg(feature = "pi5-rp1-phy")]
const RP1_NOT_READY: u64 = 5;
#[cfg(feature = "pi5-rp1-phy")]
const RP1_PROBE_END: u64 = 6;
#[cfg(feature = "pi5-gem-net")]
const NETD_CYCLED: u64 = 11;

/// The budget of the `rp1` service; `probe-rp1-cpu1` moves it with the service to CPU 1.
#[cfg(feature = "pi5-rp1-phy")]
const RP1_BUDGET: crate::table::Budget = {
    let mut budget = crate::table::Budget::of("serve", levels::DATAKEY.budget());
    if cfg!(feature = "probe-rp1-cpu1") {
        budget.cpu = 1;
    }
    budget
};

/// The RP1 service (services/rp1, `cargo xtask pi5 --rp1-phy`, stafeto#1230 step 2): a client of
/// init with the console and four windows (the bridge's from 0x4000 to 0xa000 of its block). It ends by itself. On QEMU the windows lie over the
/// second flash bank, backed by zeros: the link reads down and the service stops at once.
#[cfg(feature = "pi5-rp1-phy")]
pub const RP1_SERVICE: Record = Record {
    name: "rp1",
    program: "rp1",
    kind: super::Kind::Service(crate::watch::Watch {
        period_ns: 6_000_000_000,
        deadline_ns: 30_000_000_000,
    }),
    // `break-rp1-plain` leaves the service at the programs' level with no budget, where a busy
    // SCHED_FIFO program silences it (xtask pi5-rp1 beat fifo). The ceiling stays: init takes
    // the expiry of the service's watchdog at it, and must run above that program.
    priority: if cfg!(feature = "break-rp1-plain") {
        levels::ORDINARY
    } else {
        levels::DATAKEY.level
    },
    ceiling: levels::DATAKEY.ceiling,
    quota: 32 * crate::PAGE,
    handle_limit: 32,
    restart: Restart::Always,
    // A run that stopped early is final: the records that wait for READY start at once.
    broken_after: Some((RP1_NOT_READY, 1, crate::restart::WINDOW_NS)),
    safe: crate::table::Safety::No,
    follows_exit: if cfg!(feature = "pi5-gem-cycle") {
        Some(RP1_PROBE_END)
    } else {
        None
    },
    console: true,
    log: false,
    // Its registers (the GEM's and the bridge's inbound windows) together let it write any memory.
    trusted: true,
    #[cfg(not(feature = "pi5-qemu"))]
    windows: &[
        Window {
            name: "bridge",
            base: BRIDGE_PAGE_PA,
            len: 0x6000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
        Window {
            name: "rp1",
            base: RP1_BAR1_PA,
            len: 0x10_9000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
        Window {
            name: "mip",
            base: MIP_PA,
            len: 0x1000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
        Window {
            name: "msix",
            base: RP1_BAR0_PA,
            len: 0x1000,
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
            len: 0x6000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
        super::Window {
            name: "rp1",
            base: 0x0410_0000,
            len: 0x10_9000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
        super::Window {
            name: "mip",
            base: 0x0400_c000,
            len: 0x1000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
        super::Window {
            name: "msix",
            base: 0x0400_e000,
            len: 0x1000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
    ],
    bindings: &[],
    connects: &[],
    args: &[],
    budgets: if cfg!(feature = "break-rp1-plain") {
        &[]
    } else {
        &[RP1_BUDGET]
    },
    free: if cfg!(feature = "break-rp1-plain") {
        0
    } else {
        levels::ORDINARY
    },
    cpus: if cfg!(feature = "probe-rp1-cpu1") {
        0b0010
    } else {
        super::aws::CONSOLE.cpus
    },
    ..super::aws::CONSOLE
};

#[cfg(all(
    feature = "pi5-rp1-phy",
    not(any(feature = "pi5-gem", feature = "pi5-gem-net", feature = "pi5-gpio"))
))]
pub const TABLE: &[Record] = &{
    const N: usize = BASE_TABLE.len();
    const SPIN: usize = cfg!(feature = "probe-beat-spin") as usize;
    let mut out = [BASE_TABLE[0]; N + 1 + SPIN];
    let mut at = 0;
    while at < N {
        out[at] = BASE_TABLE[at];
        at += 1;
    }
    out[N] = RP1_SERVICE;
    if SPIN != 0 {
        out[N + SPIN] = super::console_flood::beat_spin(&[super::Wait {
            service: "rp1",
            deadline_ms: 60_000,
        }]);
    }
    out
};

/// The address of the board on the cable to the host, and the address the probe's ARP requests
/// ask for (the host's alias on that interface).
#[cfg(feature = "pi5-gem")]
pub const GEM_ADDRESS: [u8; 4] = [10, 77, 5, 2];
#[cfg(feature = "pi5-gem")]
pub const GEM_PEER: [u8; 4] = [10, 77, 5, 1];

/// The address of the Ethernet controller that a probe's image is built with
/// (`STAFETO_PI5_MAC`, `cargo xtask pi5 --gem-probe --mac ..`); None in every other build, where
/// init reads it from the device tree of the board (`Record::mac_alias`).
#[cfg(any(feature = "pi5-gem", feature = "pi5-gem-net"))]
const PROBE_MAC: Option<[u8; 6]> = parse_mac(option_env!("STAFETO_PI5_MAC"));
/// The bytes of the address in the arguments of `netd`: those of `PROBE_MAC`, and none when init
/// appends the address of the tree at the same place.
#[cfg(feature = "pi5-gem-net")]
const MAC_ARGS: &[u8] = match &PROBE_MAC {
    Some(mac) => mac,
    None => &[],
};
#[cfg(any(feature = "pi5-gem", feature = "pi5-gem-net"))]
const MAC_ALIAS: Option<&str> = match PROBE_MAC {
    Some(_) => None,
    None => Some("ethernet0"),
};

/// `aa:bb:cc:dd:ee:ff` as six bytes, None when the text is absent; the build ends on any other
/// text.
#[cfg(any(feature = "pi5-gem", feature = "pi5-gem-net"))]
const fn parse_mac(text: Option<&str>) -> Option<[u8; 6]> {
    let Some(text) = text else {
        return None;
    };
    let t = text.as_bytes();
    assert!(t.len() == 17, "STAFETO_PI5_MAC is aa:bb:cc:dd:ee:ff");
    let mut out = [0u8; 6];
    let mut i = 0;
    while i < 6 {
        let (hi, lo) = (hex(t[i * 3]), hex(t[i * 3 + 1]));
        assert!(
            hi <= 15 && lo <= 15 && (i == 5 || t[i * 3 + 2] == b':'),
            "STAFETO_PI5_MAC is aa:bb:cc:dd:ee:ff"
        );
        out[i] = hi << 4 | lo;
        i += 1;
    }
    Some(out)
}

#[cfg(any(feature = "pi5-gem", feature = "pi5-gem-net"))]
const fn hex(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0xff,
    }
}

/// The own arguments of the probe after the two physical addresses: the board's address and the
/// address the requests ask for, then the address of the controller, which is `PROBE_MAC` here
/// or the one init appends from the device tree.
#[cfg(feature = "pi5-gem")]
const GEM_ARGS: [u8; 14] = {
    let mut a = [0u8; 14];
    let mut i = 0;
    while i < 4 {
        a[i] = GEM_ADDRESS[i];
        a[i + 4] = GEM_PEER[i];
        i += 1;
    }
    if let Some(mac) = PROBE_MAC {
        let mut i = 0;
        while i < 6 {
            a[8 + i] = mac[i];
            i += 1;
        }
    }
    a
};
/// `GEM_ARGS` without the room of the address when init appends it.
#[cfg(feature = "pi5-gem")]
const GEM_PROBE_ARGS: &[u8] = match PROBE_MAC {
    Some(_) => &GEM_ARGS,
    None => GEM_ARGS.split_at(8).0,
};

/// The controller's registers: the Ethernet block of the RP1, 0x10_0000 into BAR1 as the bridge
/// window puts it, 16 KiB. On QEMU a place in the flash bank of zeros.
#[cfg(all(
    any(feature = "pi5-gem", feature = "pi5-gem-net"),
    not(feature = "pi5-qemu")
))]
const GEM_PA: u64 = RP1_BAR1_PA + 0x10_0000;

/// The DMA objects of the controller's driver: the rings (uncached, 16 KiB: two rings of 256
/// descriptors of 16 bytes and the dummies of the queues that stay unused) and the 512 buffers
/// of frames (cached, 1 MiB).
#[cfg(feature = "pi5-gem")]
const GEM_DMA: &[super::Dma] = &[
    super::Dma {
        name: "ring",
        size: 4 * PAGE_BYTES,
        uncached: true,
        duplicate: false,
    },
    super::Dma {
        name: "net",
        size: 256 * PAGE_BYTES,
        uncached: false,
        duplicate: false,
    },
];

/// Stops the controller when the instance that drives it ends, before init takes the DMA objects
/// back (design of the driver, section 12.2, finding 2): receiving and sending off (the management
/// port stays), then the wait until the transmitter is idle (TXSR.TXGO = 0). Both only while the
/// PCIe link is up and the bridge leads to the RP1 (`RP1_WINDOW`): a register behind a dead link must
/// not be touched, and another address is not this device's.
#[cfg(any(test, feature = "pi5-gem", feature = "pi5-gem-net"))]
const GEM_STOP: [super::Write; 1] = [super::Write {
    window: "gem",
    offset: 0,
    bits: 32,
    value: 0x10,
    settled: 0xffff_ffff,
    only_if: Some(super::Gate {
        window: "bridge",
        offset: BRIDGE_STATUS,
        bits: BRIDGE_DL_ACTIVE,
        stands: &RP1_WINDOW,
    }),
    confirm: Some(super::Confirm {
        window: "gem",
        offset: 0x14,
        mask: 1 << 3,
        value: 0,
        named: false,
        csts: false,
    }),
}];

/// The status of the PCIe link in the bridge page init gives the drivers (register 0x4068), and
/// its data link layer bit.
#[cfg(any(test, feature = "pi5-gem", feature = "pi5-gem-net"))]
const BRIDGE_STATUS: u64 = 0x68;
#[cfg(any(test, feature = "pi5-gem", feature = "pi5-gem-net"))]
const BRIDGE_DL_ACTIVE: u32 = 1 << 5;

/// The stop of the network service's controller: its interrupts off (IDR, and `ENABLE` of the
/// RP1's `MSIX_CFG_6`), then `GEM_STOP`. Only while its gate is open.
#[cfg(any(test, feature = "pi5-gem-net"))]
const GEM_NET_STOP: [super::Write; 3] = [
    live_write("gem", 0x2c, 0xffff_ffff),
    live_write("msix", 0xc20, 1),
    GEM_STOP[0],
];

/// A write with no read-back, only while the link is up.
#[cfg(any(test, feature = "pi5-gem-net"))]
const fn live_write(window: &'static str, offset: u64, value: u32) -> super::Write {
    super::Write {
        window,
        offset,
        bits: 32,
        value,
        settled: 0,
        only_if: GEM_STOP[0].only_if,
        confirm: None,
    }
}

/// Closes the bridge's inbound window 0 whatever the controller did (it has no sign that the
/// receiver is at rest, so the closed window is the boundary): the size of the PCI side to 0
/// (BAR_LO, 0x402c), then the enable of the CPU side off (REMAP_LO, 0x40ac), each read back.
#[cfg(any(test, feature = "pi5-gem", feature = "pi5-gem-net"))]
const GEM_CLOSE: [super::Write; 2] = [close_word(0x2c), close_word(0xac)];

#[cfg(any(test, feature = "pi5-gem", feature = "pi5-gem-net"))]
const fn close_word(offset: u64) -> super::Write {
    super::Write {
        window: "bridge",
        offset,
        bits: 32,
        value: 0,
        settled: 0xffff_ffff,
        only_if: None,
        confirm: None,
    }
}

/// The probe of the Ethernet controller (tests/gem-probe, `cargo xtask pi5 --gem-probe`,
/// stafeto#1230 step 3): a client of init with the console, the controller's registers and a
/// page of the bridge, and the two DMA objects of the driver. It starts when the RP1 service is
/// ready (the PHY is out of reset with its delays set and the link up), runs 25 s and ends.
#[cfg(feature = "pi5-gem")]
pub const GEM_PROBE: Record = Record {
    name: "gem-probe",
    program: "gem-probe",
    kind: super::Kind::Service(crate::watch::Watch {
        period_ns: 20_000_000_000,
        deadline_ns: 60_000_000_000,
    }),
    priority: 30,
    ceiling: 30,
    quota: 96 * crate::PAGE,
    handle_limit: 32,
    restart: Restart::Never,
    console: true,
    log: false,
    trusted: true,
    #[cfg(not(feature = "pi5-qemu"))]
    windows: &[
        Window {
            name: "gem",
            base: GEM_PA,
            len: 0x4000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
        Window {
            name: "bridge",
            base: BRIDGE_PAGE_PA,
            len: 0x1000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
    ],
    #[cfg(feature = "pi5-qemu")]
    windows: &[
        super::Window {
            name: "gem",
            base: 0x0430_0000,
            len: 0x4000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
        super::Window {
            name: "bridge",
            base: 0x0400_0000,
            len: 0x1000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
    ],
    bindings: &[],
    connects: &[],
    args: GEM_PROBE_ARGS,
    mac_alias: MAC_ALIAS,
    dma: GEM_DMA,
    quiesce: &GEM_STOP,
    start: &[],
    release: &GEM_CLOSE,
    waits: &[super::Wait {
        service: "rp1",
        deadline_ms: 40_000,
    }],
    budgets: &[],
    free: 0,
    ..super::aws::CONSOLE
};

#[cfg(feature = "pi5-gem")]
pub const TABLE: &[Record] = &{
    const N: usize = BASE_TABLE.len();
    let mut out = [BASE_TABLE[0]; N + 2];
    let mut at = 0;
    while at < N {
        out[at] = BASE_TABLE[at];
        at += 1;
    }
    out[N] = RP1_SERVICE;
    out[N + 1] = GEM_PROBE;
    out
};

/// The DMA objects of the network service on the controller: as the probe's, under the names the
/// service takes (`gemring`; `net` is the name of the buffers of every kind of device).
#[cfg(feature = "pi5-gem-net")]
const GEM_NET_DMA: &[super::Dma] = &[
    super::Dma {
        name: "gemring",
        size: 4 * PAGE_BYTES,
        uncached: true,
        duplicate: false,
    },
    super::Dma {
        name: "net",
        size: 256 * PAGE_BYTES,
        uncached: false,
        duplicate: false,
    },
];

/// The network service on the Ethernet controller of the RP1 (services/netd, gem_service.rs,
/// `cargo xtask pi5 --gem-net`, stafeto#1230 step 3): the windows of the controller and of one
/// page of the bridge and the page of the RP1's `MSIX_CFG`, the two DMA objects, the edge
/// interrupt 166 (input 6 of the RP1 through the MIP). It starts when the RP1 service is ready. The address is the file `/etc/netd.conf` of the image. A stop of the
/// instance stops the controller (`GEM_NET_STOP`, `GEM_CLOSE`), and the next one brings it up
/// again.
#[cfg(feature = "pi5-gem-net")]
pub const NETD_GEM: Record = Record {
    #[cfg(not(feature = "pi5-qemu"))]
    windows: &[
        Window {
            name: "gem",
            base: GEM_PA,
            len: 0x4000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
        Window {
            name: "bridge",
            base: BRIDGE_PAGE_PA,
            len: 0x1000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
        Window {
            name: "msix",
            base: RP1_BAR1_PA + 0x10_8000,
            len: 0x1000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
    ],
    #[cfg(feature = "pi5-qemu")]
    windows: &[
        super::Window {
            name: "gem",
            base: 0x0430_0000,
            len: 0x4000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
        super::Window {
            name: "bridge",
            base: 0x0400_0000,
            len: 0x1000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
        super::Window {
            name: "msix",
            base: 0x0420_8000,
            len: 0x1000,
            duplicate: false,
            write_combine: false,
            at: super::At::Fixed,
        },
    ],
    bindings: &[super::Binding {
        name: "irq",
        line: 166,
        edge: true,
        of: None,
    }],
    args: MAC_ARGS,
    mac_alias: MAC_ALIAS,
    dma: GEM_NET_DMA,
    quiesce: &GEM_NET_STOP,
    start: &[],
    release: &GEM_CLOSE,
    restart: Restart::Always,
    follows_exit: if cfg!(feature = "pi5-gem-cycle") {
        Some(NETD_CYCLED)
    } else {
        None
    },
    waits: &[super::Wait {
        service: "rp1",
        deadline_ms: 40_000,
    }],
    ..super::net::NETD
};

#[cfg(all(feature = "pi5-gem-net", not(feature = "pi5-shell-net")))]
pub const TABLE: &[Record] = &{
    const N: usize = BASE_TABLE.len();
    let mut out = [BASE_TABLE[0]; N + 2];
    let mut at = 0;
    while at < N {
        out[at] = BASE_TABLE[at];
        at += 1;
    }
    out[N] = RP1_SERVICE;
    out[N + 1] = NETD_GEM;
    out
};

/// The launcher of the release's image: the one of EC2 without the package service and the key
/// of the data volume, started again when the shell ends (`exit`) and given the public key of
/// the command line, which its boot script writes for `user`.
#[cfg(feature = "pi5-shell-net")]
const SHELL_NET_LAUNCHER: Record = Record {
    connects: &[
        "ramfs",
        "tty",
        "pipe",
        "clock",
        "posix",
        "entropy",
        super::NET_SERVICE,
    ],
    waits: &[],
    restart: Restart::Always,
    // `exit` of the console shell ends the launcher with the code 0: such ends never mark the
    // record broken, so the console keeps its shell.
    follows_exit: Some(0),
    ssh_key: true,
    ..super::aws::LAUNCHER
};

/// The quotas of a command in the pool of the release's image: those of EC2 without the two
/// added there for the superuser (#719), which a board with 1 GiB has no memory for, so users
/// other than 0 have two quotas less here.
#[cfg(feature = "pi5-shell-net")]
const SHELL_NET_COMMANDS: u64 = 24;

/// The process service of the release's image: the one of EC2 with a pool of
/// `SHELL_NET_COMMANDS` quotas of a command and without the two places of the grant of the worker
/// of `nginx-fast`, which a board with 1 GiB has no memory for.
#[cfg(feature = "pi5-shell-net")]
const SHELL_NET_PROCESS_SERVICE: Record = Record {
    quota: super::aws::PROCESS_SERVICE.quota
        - (super::aws::COMMANDS - SHELL_NET_COMMANDS) * super::aws::COMMAND_QUOTA
        - super::fstack::AWS_GRANT_PAGES * crate::PAGE,
    args: super::net::NET_PROCESS_SERVICE.args,
    ..super::aws::PROCESS_SERVICE
};

/// The services of the release's image before its network: the board's with the process service
/// of the pool of EC2 (the SSH server forks for each connection) and no package, disk, layer or
/// CloudWatch service.
#[cfg(feature = "pi5-shell-net")]
const SHELL_NET_BASE: [Record; 9] = [
    CONSOLE,
    named(DIALOG, "ramfs"),
    SHELL_NET_PROCESS_SERVICE,
    named(super::ramfs::POSIX_ABI_TABLE, "clock"),
    named(DIALOG, "pipe"),
    SHELL_NET_LAUNCHER,
    named(DIALOG, "tty"),
    super::aws::ENTROPY,
    POWER,
];

/// The release's table on the board: the RP1 service and the network service on the Ethernet
/// controller. QEMU's virt machine has neither, and its network service drives the Virtio
/// device, so that a probe reaches the SSH server.
#[cfg(all(feature = "pi5-shell-net", not(feature = "pi5-qemu")))]
pub const TABLE: &[Record] = &{
    let mut out = [SHELL_NET_BASE[0]; 11];
    let mut at = 0;
    while at < SHELL_NET_BASE.len() {
        out[at] = SHELL_NET_BASE[at];
        at += 1;
    }
    out[9] = RP1_SERVICE;
    out[10] = NETD_GEM;
    out
};
#[cfg(all(feature = "pi5-shell-net", feature = "pi5-qemu"))]
pub const TABLE: &[Record] = &{
    let mut out = [SHELL_NET_BASE[0]; 10];
    let mut at = 0;
    while at < SHELL_NET_BASE.len() {
        out[at] = SHELL_NET_BASE[at];
        at += 1;
    }
    out[9] = super::net::NETD;
    out
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::{Confirm, Gate, Record, Write};
    use std::vec::Vec;

    /// The frames the kernel of the Raspberry Pi 5 with 1 GiB has free at its start (996 MiB as
    /// it printed them before the range of the USB firmware was kept back, stafeto#1731, so 988
    /// now), and the room for the programs of the image, their stacks and init's own objects.
    #[cfg(all(feature = "pi5-shell-net", not(feature = "pi5-qemu")))]
    const BOARD_FRAMES: u64 = (996 << 20) - kboot::memmap::RP1_USB_FIRMWARE.size;
    #[cfg(all(feature = "pi5-shell-net", not(feature = "pi5-qemu")))]
    const PROGRAMS_ROOM: u64 = 96 << 20;

    /// A record whose quota init cannot give waits for ever: the release's quotas and DMA
    /// objects fit the board of 1 GiB. With the process service of EC2 they do not.
    #[cfg(all(feature = "pi5-shell-net", not(feature = "pi5-qemu")))]
    #[test]
    fn the_quotas_of_the_release_fit_a_board_of_1_gib() {
        let total = |r: &Record| r.quota + r.dma.iter().map(|d| d.size).sum::<u64>();
        let sum: u64 = TABLE.iter().map(total).sum();
        assert!(sum + PROGRAMS_ROOM <= BOARD_FRAMES, "{sum} bytes of quotas");
        let ec2 = sum - SHELL_NET_PROCESS_SERVICE.quota + super::super::aws::PROCESS_SERVICE.quota;
        assert!(ec2 + PROGRAMS_ROOM > BOARD_FRAMES);
    }

    /// The controller of the board's slot: the registers, a line that is level high, no write
    /// before the start, the two resets of the stop, and a driver that never powers the slot.
    #[test]
    fn the_record_of_the_boards_slot_powers_nothing_and_stops_the_controller() {
        struct Regs(Vec<(u64, u32)>, u32);
        impl crate::device::Regs for Regs {
            fn write(&mut self, _: &Record, q: &Write) -> bool {
                self.0.push((q.offset, q.value));
                true
            }
            fn confirmed(&mut self, _: &Record, c: Confirm) -> bool {
                c.mask != self.1
            }
            fn gate_open(&mut self, _: &Record, _: Gate) -> bool {
                false
            }
        }
        let [window] = SD_SLOT.windows else {
            panic!("one window");
        };
        assert_eq!((window.name, window.base), ("bar", 0x10_00ff_f000));
        let [line] = SD_SLOT.bindings else {
            panic!("one line");
        };
        assert_eq!((line.line, line.edge), (305, false));
        assert!(SD_SLOT.trusted && SD_SLOT.start.is_empty() && SD_SLOT.release.is_empty());
        assert_eq!(SD_SLOT.args[..16], sd_window::TYPE_STAFETO);
        assert_eq!(SD_SLOT.args[16..], [0]);
        assert_eq!(super::super::pkg::SD_BLK.args[16..], [1]);
        let mut good = Regs(Vec::new(), 0);
        assert!(crate::device::stop(&SD_SLOT, &mut good));
        assert_eq!(good.0, [(0x2c, 1 << 25), (0x2c, 1 << 26)]);
        let mut stuck = Regs(Vec::new(), 1 << 26);
        assert!(!crate::device::stop(&SD_SLOT, &mut stuck));
        // The reading build stands on the shell's table, which the image with the network has
        // none of.
        #[cfg(not(feature = "pi5-shell-net"))]
        {
            let table = [BASE_TABLE, &[SD_SLOT, SD_READ]].concat();
            assert!(crate::table::check(&table).is_ok());
        }
    }

    /// `rp1` takes these four from the reply to REGISTER and ends with no window when one is
    /// missing: then no Ethernet link comes up on the board.
    #[cfg(feature = "pi5-rp1-phy")]
    #[test]
    fn rp1_gets_its_windows_in_the_reply_to_register() {
        let reply: Vec<&str> = RP1_SERVICE
            .windows
            .iter()
            .filter(|w| !crate::table::is_start_window(w))
            .map(|w| w.name)
            .collect();
        assert_eq!(reply, ["bridge", "rp1", "mip", "msix"]);
    }

    /// `netd` and `rp1` are started again when they end; `rp1`'s early stop is final.
    #[cfg(feature = "pi5-gem-net")]
    #[test]
    fn the_network_services_of_the_board_are_restarted() {
        assert!(NETD_GEM.restart == Restart::Always);
        assert!(RP1_SERVICE.restart == Restart::Always);
        assert_eq!(
            RP1_SERVICE.broken_after.map(|b| (b.0, b.1)),
            Some((RP1_NOT_READY, 1))
        );
    }

    /// The service `rp1` reaches the windows of the bridge and the controller: trusted base.
    #[cfg(feature = "pi5-rp1-phy")]
    #[test]
    fn the_rp1_service_is_in_the_trusted_base() {
        assert!(RP1_SERVICE.trusted);
    }

    /// The bridge's words: the link's state and the place of the outbound window (`window`, the high
    /// word of its base).
    fn bridge(at: u64, link: bool, window: u32) -> u32 {
        match at {
            0x68 => u32::from(link) << 5 | 1 << 4,
            0x70 => 0x3ff0_0000,
            0x80 => window,
            _ => panic!("the gate read {at:#x}"),
        }
    }

    /// A controller behind the bridge: whether the link is up and the transmitter still busy, and
    /// what init wrote.
    struct Model {
        link: bool,
        window: u32,
        busy: bool,
        writes: Vec<(&'static str, u64, u32)>,
    }

    impl crate::device::Regs for Model {
        fn write(&mut self, _: &Record, q: &Write) -> bool {
            self.writes.push((q.window, q.offset, q.value));
            true
        }
        fn confirmed(&mut self, _: &Record, c: Confirm) -> bool {
            assert_eq!((c.window, c.offset, c.mask, c.value), ("gem", 0x14, 8, 0));
            !self.busy
        }
        fn gate_open(&mut self, _: &Record, g: Gate) -> bool {
            assert_eq!(g.window, "bridge");
            g.open(|at| bridge(at, self.link, self.window))
        }
    }

    fn stop(link: bool, busy: bool) -> (bool, Model) {
        stop_at(link, 0x1c, busy)
    }

    fn stop_at(link: bool, window: u32, busy: bool) -> (bool, Model) {
        let record = Record {
            quiesce: &GEM_NET_STOP,
            release: &GEM_CLOSE,
            ..crate::table::aws::CONSOLE
        };
        let mut model = Model {
            link,
            window,
            busy,
            writes: Vec::new(),
        };
        let held = crate::device::stop(&record, &mut model);
        (held, model)
    }

    /// The pins behind the bridge: what init wrote, with the PCIe link up or down.
    struct Pins {
        link: bool,
        window: u32,
        writes: Vec<(&'static str, u64, u32, u32)>,
    }

    impl crate::device::Regs for Pins {
        fn write(&mut self, _: &Record, q: &Write) -> bool {
            self.writes.push((q.window, q.offset, q.value, q.settled));
            true
        }
        fn confirmed(&mut self, _: &Record, _: Confirm) -> bool {
            false
        }
        fn gate_open(&mut self, _: &Record, g: Gate) -> bool {
            assert_eq!(g.window, "link");
            g.open(|at| bridge(at, self.link, self.window))
        }
    }

    #[test]
    fn the_end_of_the_pin_service_turns_every_output_off_while_the_link_is_up() {
        let record = Record {
            release: &PINS_OFF,
            ..crate::table::aws::CONSOLE
        };
        for (link, window) in [(true, 0x1c), (false, 0x1c), (true, 0x1f)] {
            let mut pins = Pins {
                link,
                window,
                writes: Vec::new(),
            };
            assert!(crate::device::stop(&record, &mut pins));
            // The outputs go first, and the write is read back.
            let off = [("rio", 0x4, 0, 0xfff_ffff), ("io", 0x11c, 0, 0xfff_ffff)];
            let want: &[_] = if link && window == 0x1c { &off } else { &[] };
            assert_eq!(
                pins.writes, want,
                "with the link up: {link}, the window at {window:#x}"
            );
        }
    }

    /// The instance gets the three blocks and the interrupt; the bridge stays with init.
    #[cfg(all(feature = "pi5-gpio", not(feature = "pi5-qemu")))]
    #[test]
    fn the_pin_service_gets_no_window_of_the_bridge() {
        let given: Vec<_> = GPIO
            .windows
            .iter()
            .filter(|w| crate::table::is_in_reply(w))
            .map(|w| w.name)
            .collect();
        assert_eq!(given, ["io", "rio", "pads"]);
        assert!(!GPIO.trusted);
        crate::table::check(TABLE).unwrap();
    }

    /// The tables of the board pass init's checks: init refuses a bad table at boot.
    #[cfg(any(
        feature = "pi5-rp1-phy",
        feature = "pi5-rp1",
        feature = "pi5-sd-read",
        feature = "pi5-v3d-probe"
    ))]
    #[test]
    fn the_table_of_the_board_passes_the_checks() {
        crate::table::check(TABLE).unwrap();
    }

    /// The response analysis on the page of the levels reads the images of QEMU and EC2, where
    /// `rp1` is in none. Its budget is the one of `datakey`, and every other budget of the board's
    /// table is in the layered image of EC2, so the response published for `datakey` there is an
    /// upper estimate for `rp1`.
    #[cfg(all(feature = "pi5-shell-net", not(feature = "pi5-qemu")))]
    #[test]
    fn the_analysis_of_ec2_covers_the_budgets_of_the_board() {
        let rp1 = &RP1_SERVICE;
        assert_eq!(
            (rp1.priority, rp1.ceiling, rp1.free),
            (
                levels::DATAKEY.level,
                levels::DATAKEY.ceiling,
                levels::ORDINARY
            )
        );
        assert_eq!(
            rp1.budgets,
            [crate::table::Budget::of("serve", levels::DATAKEY.budget())]
        );
        assert!(TABLE.iter().any(|r| r.name == "rp1"));
        for r in TABLE.iter().filter(|r| r.name != "rp1") {
            for b in r.budgets {
                assert!(
                    crate::table::aws::TABLE_LAYERED.iter().any(|a| {
                        a.priority == r.priority
                            && a.budgets.iter().any(|o| {
                                (o.cpu, o.c_ns, o.t_ns, o.low) == (b.cpu, b.c_ns, b.t_ns, b.low)
                            })
                    }),
                    "{}: budget {b:?} is not in the image of EC2",
                    r.name
                );
            }
        }
    }

    const CLOSE: [(&str, u64, u32); 2] = [("bridge", 0x2c, 0), ("bridge", 0xac, 0)];

    #[test]
    fn a_stopped_controller_gives_its_memory_back_with_the_window_closed() {
        let (held, model) = stop(true, false);
        assert!(held);
        assert_eq!(
            model.writes[..3],
            [("gem", 0x2c, !0), ("msix", 0xc20, 1), ("gem", 0, 0x10)]
        );
        assert_eq!(model.writes[3..], CLOSE);
    }

    #[test]
    fn a_transmitter_that_stays_busy_keeps_the_memory_and_still_closes_the_window() {
        let (held, model) = stop(true, true);
        assert!(!held);
        assert_eq!(model.writes[3..], CLOSE);
    }

    /// The window of the bridge itself is closed all the same: that write stays on this side of it.
    #[test]
    fn a_bridge_that_leads_elsewhere_leaves_the_address_of_the_controller_alone() {
        let (held, model) = stop_at(true, 0x1f, true);
        assert_eq!(model.writes[..], CLOSE, "a write went through the window");
        assert!(held);
    }

    #[test]
    fn a_dead_link_leaves_the_controller_alone_and_closes_the_window() {
        let (held, model) = stop(false, true);
        assert!(held);
        assert_eq!(model.writes[..], CLOSE);
    }
}
