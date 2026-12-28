// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The image of the probe of the console on the screen (services/screen, `cargo xtask
//! screen-probe`, stafeto#1620 step 3): the console's driver and the service, on QEMU with
//! `bochs-display` in the place of the firmware's buffer. With the feature `screen-flood` a
//! program on CPU 0 writes to the log without end.

#[cfg(feature = "screen-flood")]
use super::Wait;
#[cfg(feature = "screen-shell")]
use super::ramfs;
use super::{At, Budget, Kind, Record, Restart, Window, fb_qemu};
use crate::PAGE;
use crate::watch::Watch;

const MS: u64 = 1_000_000;

/// The window over the buffer the device tree names.
pub const BUFFER: Window = Window {
    name: "fb",
    base: 0,
    len: 0,
    duplicate: false,
    write_combine: true,
    at: At::Framebuffer,
};

/// The service. It works on CPU 1, where the console's driver does, so the rings it names as
/// those of the other CPUs stay the same ones; its budget is the bound behind the rest it
/// takes after each step (`screen::PAUSE`).
///
/// `log` gives it the resource that reads the log, and to init it also means a driver of the
/// console: the record stops in the last wave with `uart` and has its time to stop, and init
/// takes the first record with `log` for the console's driver, so `uart` stands ahead of it in
/// every table.
pub const SCREEN: Record = Record {
    name: "screen",
    program: "screen",
    kind: Kind::Service(Watch {
        period_ns: 500 * MS,
        deadline_ns: 4000 * MS,
    }),
    priority: levels::SCREEN.level,
    ceiling: levels::SCREEN.ceiling,
    quota: 512 * PAGE,
    handle_limit: 32,
    restart: Restart::Always,
    console: true,
    log: true,
    cpus: 0b0010,
    windows: &[
        BUFFER,
        Window::fixed("fbconfig", fb_qemu::CONFIG, PAGE, false),
        Window::fixed("fbregs", fb_qemu::REGISTERS, PAGE, false),
    ],
    start: &fb_qemu::START,
    budgets: &[Budget::of("serve", levels::SCREEN.budget())],
    free: levels::SERVICE_FREE,
    ..Record::EMPTY
};

/// The writer of the flood: the role `y` of tests/console-flood, at a level under the
/// service's, on CPU 0.
#[cfg(feature = "screen-flood")]
const FLOOD: Record = Record {
    name: "console-flood",
    program: "console-flood",
    args: if cfg!(feature = "screen-count") {
        b"n"
    } else {
        b"y"
    },
    priority: 20,
    ceiling: 20,
    cpus: 1,
    waits: &[Wait {
        service: "uart",
        deadline_ms: 3_000,
    }],
    ..super::console_flood::TABLE[1]
};

/// The service with a shell and a keyboard (`cargo xtask screen-probe shell`): it opens the
/// screen's terminal with the terminal service and takes the focus of the input service.
#[cfg(feature = "screen-shell")]
const SCREEN_SHELL: Record = Record {
    args: b"shell",
    connects: &["tty", "input"],
    ..SCREEN
};

/// The launcher of the shell: beside the shell of the serial console it starts one on the
/// screen's terminal (`/dev/pts/8`). One POSIX process of init's has root, so both shells are
/// its children.
#[cfg(feature = "screen-shell")]
const LAUNCHER: Record = Record {
    args: b"ash-launch\0--screen\0/etc/rc\0",
    ..ramfs::BUSYBOX_DIALOG_TABLE[5]
};

/// The image with the shell on the screen: the dialog's services, the input service, the
/// screen's service and the launcher of the two shells.
#[cfg(feature = "screen-shell")]
pub const TABLE: &[Record] = &[
    ramfs::BUSYBOX_DIALOG_TABLE[0],
    super::input::INPUT,
    SCREEN_SHELL,
    ramfs::BUSYBOX_DIALOG_TABLE[1],
    Record {
        // Two shells and their commands.
        quota: ramfs::BUSYBOX_DIALOG_TABLE[2].quota + ramfs::BUSYBOX_DIALOG_POOL,
        ..ramfs::BUSYBOX_DIALOG_TABLE[2]
    },
    ramfs::BUSYBOX_DIALOG_TABLE[3],
    ramfs::BUSYBOX_DIALOG_TABLE[4],
    LAUNCHER,
    ramfs::BUSYBOX_DIALOG_TABLE[6],
    ramfs::BUSYBOX_DIALOG_TABLE[7],
    ramfs::BUSYBOX_DIALOG_TABLE[8],
];

#[cfg(not(feature = "screen-shell"))]
pub const TABLE: &[Record] = &[
    super::normal::TABLE[0],
    SCREEN,
    #[cfg(feature = "screen-flood")]
    FLOOD,
];
