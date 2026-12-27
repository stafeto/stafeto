// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the USB controllers of a Raspberry Pi 5 (stafeto#1619, step 1). The logic is
//! the library's (`usb_probe::run`); this file maps the windows init gives the record of one
//! group and reads through them with `ldar`. The start argument is the group, 1 to 8; the
//! windows are named in `WINDOWS`, and a group has those it reads.
//!
//! The program writes no register: it maps every window for reading only.

#![no_std]
#![no_main]

use abi::Access;
use core::arch::asm;
use core::fmt::Write;
use proto_init::ServiceArgs;
use rp1_probe::BRIDGE_LEN;
use rt::handle::{Memory, Resource};
use rt::{Handle, sys, time};
use usb_probe::{BAR0, BAR1, Hw, IO_BANK2, MIP, MSIX_PAGE, PADS_BANK2, RIO_BANK2, XHCI, XHCI_LEN};

rt::entry!(main);

const PAGE: u64 = 0x1000;
const BRIDGE_AT: usize = 0x10_0000_0000;
/// The windows a group may have: the name in init's table, the CPU address, the length and
/// where the program maps it.
const WINDOWS: [(&str, u64, u64, usize); 8] = [
    ("io", BAR1 + IO_BANK2, PAGE, 0x11_0000_0000),
    ("rio", BAR1 + RIO_BANK2, PAGE, 0x11_1000_0000),
    ("pads", BAR1 + PADS_BANK2, PAGE, 0x11_2000_0000),
    ("xhci0", BAR1 + XHCI[0], XHCI_LEN, 0x12_0000_0000),
    ("xhci1", BAR1 + XHCI[1], XHCI_LEN, 0x12_1000_0000),
    ("msix", BAR1 + MSIX_PAGE, PAGE, 0x13_0000_0000),
    ("bar0", BAR0, PAGE, 0x13_1000_0000),
    ("mip", MIP, PAGE, 0x13_2000_0000),
];
/// The pause before a risky read, the pause after each line, and the pause before a group reads,
/// so that the console has the lines of the group before it.
const SETTLE_MS: u64 = 100;
const LINE_MS: u64 = 25;
const START_MS: u64 = 1500;
/// The codes of a start that failed.
const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 2;
const NO_BRIDGE: u64 = 3;
const NOT_MAPPED: u64 = 4;

/// The console as `Write`, a whole line at a time.
struct Console {
    line: [u8; 160],
    len: usize,
}

impl Console {
    fn send(&mut self) {
        rt::print!(
            "{}",
            core::str::from_utf8(&self.line[..self.len]).unwrap_or("?")
        );
        self.len = 0;
        pause(LINE_MS);
    }
}

impl Write for Console {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        for c in text.chars() {
            if self.len + c.len_utf8() > self.line.len() {
                self.send();
            }
            self.len += c.encode_utf8(&mut self.line[self.len..]).len();
            if c == '\n' {
                self.send();
            }
        }
        Ok(())
    }
}

struct Board {
    mapped: [bool; WINDOWS.len()],
}

/// A read that waits for its data: a register that does not answer ends this process with a
/// fault of its own, where a plain load may end the machine with an SError.
fn load(at: usize) -> u32 {
    let value: u32;
    // SAFETY: `at` is an aligned word of a window that `main` mapped.
    unsafe {
        asm!("ldar {v:w}, [{a}]", a = in(reg) at, v = out(reg) value, options(nostack, preserves_flags))
    };
    value
}

impl Hw for Board {
    fn bridge(&self, offset: usize) -> u32 {
        assert!(offset.is_multiple_of(4) && (offset as u64) + 4 <= BRIDGE_LEN);
        load(BRIDGE_AT + offset)
    }

    fn read(&self, address: u64) -> Option<u32> {
        WINDOWS
            .iter()
            .zip(self.mapped)
            .find(|((_, base, len, _), mapped)| {
                *mapped && address >= *base && address - base + 4 <= *len
            })
            .map(|((_, base, _, at), _)| load(at + (address - base) as usize))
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

fn map(s: &rt::startup::Startup, memory: &Handle<Memory>, len: u64, at: usize) -> bool {
    sys::mem_map(&s.process, memory, 0, len, at, Access::Read).is_ok()
}

fn main(_: u64) -> u64 {
    let Ok(mut s) = rt::startup() else {
        return NO_START_DATA;
    };
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let own = ServiceArgs::read(s.args()).map_or(&[][..], |a| a.own);
    let group = own.first().map_or(1, |b| b.wrapping_sub(b'0'));
    let Ok(channel) = sys::channel_create(1) else {
        return NOT_REGISTERED;
    };
    let Ok(mut got) = rt::service::register(&s.parent, &channel) else {
        return NOT_REGISTERED;
    };
    let Ok(bridge) = got.take::<Memory>("bridge") else {
        return NO_BRIDGE;
    };
    if !map(&s, &bridge, BRIDGE_LEN, BRIDGE_AT) {
        return NOT_MAPPED;
    }
    let mut board = Board {
        mapped: [false; WINDOWS.len()],
    };
    for (i, (name, _, len, at)) in WINDOWS.into_iter().enumerate() {
        if let Ok(window) = got.take::<Memory>(name) {
            board.mapped[i] = map(&s, &window, len, at);
        }
    }
    pause(START_MS);
    usb_probe::run(
        group,
        &board,
        &mut Console {
            line: [0; 160],
            len: 0,
        },
    );
    0
}
