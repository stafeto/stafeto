// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the V3D of a Raspberry Pi 5 (stafeto#1902, step 2). The reads, their order and
//! the gates are the library's (`v3d_probe::run`); this file maps the four windows init gives
//! the record `v3d-probe` and reads through them.
//!
//! No write reaches a device. Before a window is mapped, its handle is replaced by a copy with
//! the right MAP_READ alone and the handle from init is closed, so the mapping is made without
//! the right to write; the kernel maps it read-only at EL0. The program then asks for a writable
//! mapping of the page of the power manager and goes on only when the kernel refuses it. The
//! pause before each read is a busy wait of 100 ms on CPU 2: a read that never ends holds that
//! CPU, the kernel's watchdog names it and resets the machine (stafeto#1905). A read that blocks
//! the other CPUs or the registers of the power manager stops the feeds of the firmware's
//! watchdog, which fires within 15 s, perhaps with no line of the kernel.

#![no_std]
#![no_main]

use abi::{Access, Error, Rights};
use rt::handle::{Memory, Resource};
use rt::{Handle, mmio, sys, time};
use v3d_probe::{Hw, Page, Reg, WholeLines};

rt::entry!(main);

/// Where the program maps its windows, two pages apart, in the order of `Page::ALL`.
const AT: usize = 0x10_0000_0000;
/// The pause before each read.
const SETTLE_MS: u64 = 100;
/// The pause after each line, so that the console's driver sends a line before the next one comes,
/// and the wait at the start, for the services that start with the probe to say what they have to
/// say.
const LINE_MS: u64 = 25;
const START_MS: u64 = 1500;
/// The codes of a start that failed: no start data, REGISTER, a window missing, its copy or map,
/// a writable mapping the kernel allowed.
const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 2;
const NO_WINDOW: u64 = 3;
const NOT_MAPPED: u64 = 4;
const WRITABLE: u64 = 5;

fn at(page: Page) -> usize {
    AT + page as usize * 0x2000
}

struct Board;

impl Hw for Board {
    fn read(&self, register: &Reg) -> u32 {
        let len = register.page.bytes();
        assert!(register.offset.is_multiple_of(4) && register.offset + 4 <= len);
        // SAFETY: `main` has mapped the window of each page of `Page::ALL` at `at(page)` for its
        // length as device memory; the offset is aligned and within it.
        unsafe { mmio::read32(at(register.page) + register.offset) }
    }

    fn settle(&self) {
        pause(SETTLE_MS);
    }
}

/// A busy wait of `ms` milliseconds of the counter.
fn pause(ms: u64) {
    let until = time::now() + time::frequency() * ms / 1000;
    while time::now() < until {}
}

/// Maps `window` of `len` bytes at `to` for reading, through a copy of its handle that has no
/// other right.
fn map_to_read(
    s: &rt::startup::Startup,
    window: Handle<Memory>,
    len: usize,
    to: usize,
) -> Result<(), Error> {
    let only = sys::handle_duplicate(&window, Rights::MAP_READ)?;
    drop(window);
    sys::mem_map(&s.process, &only, 0, len as u64, to, Access::Read)
}

fn main(_: u64) -> u64 {
    let Ok(mut s) = rt::startup() else {
        return NO_START_DATA;
    };
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let Ok(channel) = sys::channel_create(1) else {
        return NOT_REGISTERED;
    };
    let Ok(mut got) = rt::service::register(&s.parent, &channel) else {
        return NOT_REGISTERED;
    };
    pause(START_MS);
    rt::println!("v3d: probe starts");
    for page in Page::ALL {
        let name = page.window();
        let Ok(window) = got.take::<Memory>(name) else {
            rt::println!("v3d: no window {name}: the device is missing");
            return NO_WINDOW;
        };
        if let Err(e) = map_to_read(&s, window, page.bytes(), at(page)) {
            rt::println!("v3d: window {name} not mapped: {e:?}");
            return NOT_MAPPED;
        }
    }
    // SAFETY: nothing of the program lies in the windows; a refusal changes nothing.
    let write = unsafe {
        sys::mem_protect(
            &s.process,
            at(Page::Pm),
            Page::Pm.bytes() as u64,
            Access::ReadWrite,
        )
    };
    if write != Err(Error::AccessDenied) {
        rt::println!("v3d: a writable mapping was not refused: {write:?}, nothing is read");
        return WRITABLE;
    }
    rt::println!("v3d: windows mapped read-only, a writable mapping is refused");
    let mut console = WholeLines::new(|line| {
        rt::print!("{line}");
        pause(LINE_MS);
    });
    v3d_probe::run(&Board, &mut console);
    0
}
