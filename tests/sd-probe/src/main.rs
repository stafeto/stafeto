// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the SD card's controller on a Raspberry Pi 5 (stafeto#1616, step 1). The logic
//! is the library's (`sd_probe::run`); this file maps the windows init gives the record
//! `sd-probe` and reads through them. Windows, one page each:
//!
//! - `host`: the controller's standard registers, with the block `cfg` at 0x400;
//! - `gio`: the always-on GPIO bank, at 0xc00 of its page.
//!
//! Both are mapped for reading only, so a write would end the program before it reached a
//! register. On QEMU the record has neither.

#![no_std]
#![no_main]

use abi::Access;
use core::fmt::Write;
use rt::handle::{Memory, Resource};
use rt::{Handle, mmio, sys, time};
use sd_probe::{CFG_LEN, GIO_WORDS, HOST_LEN, Hw};

rt::entry!(main);

/// Where the program maps its windows.
const HOST_AT: usize = 0x10_0000_0000;
const GIO_AT: usize = 0x11_0000_0000;
const PAGE: u64 = 0x1000;
/// The blocks inside the pages.
const CFG_OFFSET: usize = 0x400;
const GIO_OFFSET: usize = 0xc00;
/// The pause before a risky read.
const SETTLE_MS: u64 = 100;
/// The pause after each line, so that the console's driver sends a line before the next one comes
/// (the kernel's log drops records when a program prints faster than the port sends), and the wait
/// at the start, for the services that start with the probe to say what they have to say.
const LINE_MS: u64 = 25;
const START_MS: u64 = 1500;
/// The codes of a start that failed: no start data, REGISTER, a window, its map.
const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 2;
const NO_WINDOW: u64 = 3;
const NOT_MAPPED: u64 = 4;

/// The console as `Write`.
struct Console;

impl Write for Console {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        for line in text.split_inclusive('\n') {
            rt::print!("{line}");
            pause(LINE_MS);
        }
        Ok(())
    }
}

struct Board;

impl Board {
    fn read(at: usize) -> u32 {
        // SAFETY: `at` is an aligned word of a page that `main` mapped as device memory.
        unsafe { mmio::read32(at) }
    }
}

impl Hw for Board {
    fn host(&self, offset: usize) -> u32 {
        assert!(offset.is_multiple_of(4) && offset < HOST_LEN);
        Board::read(HOST_AT + offset)
    }

    fn cfg(&self, offset: usize) -> u32 {
        assert!(offset.is_multiple_of(4) && offset < CFG_LEN);
        Board::read(HOST_AT + CFG_OFFSET + offset)
    }

    fn gio(&self, index: usize) -> u32 {
        assert!(index < GIO_WORDS);
        Board::read(GIO_AT + GIO_OFFSET + index * 4)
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

fn map(s: &rt::startup::Startup, memory: &Handle<Memory>, at: usize) -> bool {
    sys::mem_map(&s.process, memory, 0, PAGE, at, Access::Read).is_ok()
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
    let (Ok(host), Ok(gio)) = (got.take::<Memory>("host"), got.take::<Memory>("gio")) else {
        return NO_WINDOW;
    };
    if !map(&s, &host, HOST_AT) || !map(&s, &gio, GIO_AT) {
        return NOT_MAPPED;
    }
    pause(START_MS);
    sd_probe::run(&Board, &mut Console);
    0
}
