// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the RP1 on a Raspberry Pi 5 (stafeto#1230, step 1). The logic is the library's
//! (`rp1_probe::run`); this file maps the windows init gives the record `rp1-probe` and reads
//! through them. Windows:
//!
//! - `bridge`: the registers of the PCIe bridge, 0xa000 bytes;
//! - `cpu1c` and `cpu1f`: the CPU side of the bridge's outbound window at either of the two
//!   bases the notes name (0x1c_0000_0000 after the firmware, 0x1f_0000_0000 under Linux), 8 MiB
//!   each. The probe reads through one of them only when the bridge's own registers say that the
//!   address lies in its window. On QEMU the record has `bridge` over unrelated device space and
//!   no CPU window.
//!
//! The probe writes no register. The pause before each read that may fail is a busy wait of
//! 100 ms, so that the console has printed the lines before the read: a bus error stops the
//! machine and the last line on the console says what was about to be read.

#![no_std]
#![no_main]

use abi::Access;
use core::fmt::Write;
use rp1_probe::{BRIDGE_LEN, Hw, Outcome};
use rt::handle::{Memory, Resource};
use rt::{Handle, mmio, sys, time};

rt::entry!(main);

/// Where the program maps its windows.
const BRIDGE_AT: usize = 0x10_0000_0000;
const CPU_1C_AT: usize = 0x11_0000_0000;
const CPU_1F_AT: usize = 0x12_0000_0000;
/// The CPU windows' physical bases and their length.
const CPU_1C: u64 = 0x1c_0000_0000;
const CPU_1F: u64 = 0x1f_0000_0000;
const CPU_LEN: u64 = 0x80_0000;
/// The pause before a risky read.
const SETTLE_MS: u64 = 100;
/// The pause after each line, so that the console's driver sends a line before the next one comes
/// (the kernel's log drops records when a program prints faster than the port sends), and the wait
/// at the start, for the services that start with the probe to say what they have to say.
const LINE_MS: u64 = 25;
const START_MS: u64 = 1500;
/// The codes of a start that failed: no start data, REGISTER, the bridge window, its map.
const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 2;
const NO_BRIDGE: u64 = 3;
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

struct Board {
    cpu_1c: bool,
    cpu_1f: bool,
}

impl Board {
    /// Where the mapped window holds the CPU address `address`, aligned to 4.
    fn place(&self, address: u64) -> Option<usize> {
        let at = [
            (self.cpu_1c, CPU_1C, CPU_1C_AT),
            (self.cpu_1f, CPU_1F, CPU_1F_AT),
        ]
        .into_iter()
        .find(|&(held, base, _)| {
            held && address >= base && address.saturating_add(4) <= base + CPU_LEN
        })
        .map(|(_, base, at)| at + (address - base) as usize)?;
        at.is_multiple_of(4).then_some(at)
    }
}

impl Hw for Board {
    fn bridge(&self, offset: usize) -> u32 {
        assert!(offset.is_multiple_of(4) && (offset as u64) + 4 <= BRIDGE_LEN);
        // SAFETY: the window `bridge` is mapped at BRIDGE_AT for BRIDGE_LEN bytes as device
        // memory; the offset is aligned and within it.
        unsafe { mmio::read32(BRIDGE_AT + offset) }
    }

    fn holds(&self, address: u64) -> bool {
        self.place(address).is_some()
    }

    fn cpu(&self, address: u64) -> Option<u32> {
        let at = self.place(address)?;
        // SAFETY: the address lies in a window of the table that is mapped at `at` for CPU_LEN
        // bytes as device memory, and is aligned to 4.
        Some(unsafe { mmio::read32(at) })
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
    sys::mem_map(&s.process, memory, 0, len, at, Access::ReadWrite).is_ok()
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
    let Ok(bridge) = got.take::<Memory>("bridge") else {
        return NO_BRIDGE;
    };
    if !map(&s, &bridge, BRIDGE_LEN, BRIDGE_AT) {
        return NOT_MAPPED;
    }
    let mut board = Board {
        cpu_1c: false,
        cpu_1f: false,
    };
    if let Ok(window) = got.take::<Memory>("cpu1c") {
        board.cpu_1c = map(&s, &window, CPU_LEN, CPU_1C_AT);
    }
    if let Ok(window) = got.take::<Memory>("cpu1f") {
        board.cpu_1f = map(&s, &window, CPU_LEN, CPU_1F_AT);
    }
    pause(START_MS);
    rt::println!(
        "rp1: probe starts, cpu windows 1c {} 1f {}",
        board.cpu_1c,
        board.cpu_1f
    );
    let outcome = rp1_probe::run(&board, &mut Console);
    match outcome {
        Outcome::Read { .. } if outcome.is_match() => rt::println!("rp1: done, match"),
        _ => rt::println!("rp1: done, {outcome:?}"),
    }
    0
}
