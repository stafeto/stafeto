// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The RP1 service, first form (stafeto#1230, step 2). The logic is the library's (`rp1::run`);
//! this file maps the two windows init gives the record `rp1` and carries the reads and writes.
//!
//! - `bridge`: one page of the PCIe bridge's registers, from 0x4000 of its block (the status and
//!   the window registers; the external configuration registers lie outside it);
//! - `rp1`: BAR1 of the RP1 as the bridge window puts it, from its start to the end of the first
//!   page of the Ethernet controller. The code writes the registers of `rp1::allowed` and no
//!   others.
//!
//! The pause after each printed line keeps the kernel's log from dropping records (a program
//! prints faster than the port sends), and the wait at the start lets the services that come up
//! with the program say what they have to say.

#![no_std]
#![no_main]

use abi::Access;
use core::fmt::Write;
use rp1::Hw;
use rt::handle::{Memory, Resource};
use rt::{Handle, mmio, sys, time};

rt::entry!(main);

const BRIDGE_AT: usize = 0x10_0000_0000;
const BRIDGE_LEN: u64 = 0x1000;
/// The offset of the page in the bridge block.
const BRIDGE_BASE: usize = 0x4000;
const RP1_AT: usize = 0x11_0000_0000;
const LINE_MS: u64 = 25;
const START_MS: u64 = 1500;
const SETTLE_MS: u64 = 100;
const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 2;
const NO_WINDOW: u64 = 3;
const NOT_MAPPED: u64 = 4;

struct Console;

impl Write for Console {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        for line in text.split_inclusive('\n') {
            rt::print!("{line}");
            pause_us(LINE_MS * 1000);
        }
        Ok(())
    }
}

/// A wait of `us` microseconds of the counter; it yields to the threads of its own level.
fn pause_us(us: u64) {
    let until = time::now() + time::frequency() * us / 1_000_000;
    while time::now() < until {
        let _ = sys::yield_now();
    }
}

struct Board;

impl Hw for Board {
    fn bridge(&self, offset: usize) -> u32 {
        assert!(offset >= BRIDGE_BASE && offset + 4 <= BRIDGE_BASE + BRIDGE_LEN as usize);
        // SAFETY: the window `bridge` is mapped at BRIDGE_AT for BRIDGE_LEN bytes as device memory
        // and the offset is aligned and within it.
        unsafe { mmio::read32(BRIDGE_AT + offset - BRIDGE_BASE) }
    }

    fn read(&self, offset: u32) -> u32 {
        assert!(offset.is_multiple_of(4) && offset + 4 <= rp1::WINDOW_LEN);
        // SAFETY: the window `rp1` is mapped at RP1_AT for WINDOW_LEN bytes as device memory and
        // the offset is aligned and within it.
        unsafe { mmio::read32(RP1_AT + offset as usize) }
    }

    fn write(&mut self, offset: u32, value: u32) {
        assert!(offset.is_multiple_of(4) && offset + 4 <= rp1::WINDOW_LEN && rp1::allowed(offset));
        // SAFETY: as for `read`; the offset is one of the registers the service may write.
        unsafe { mmio::write32(RP1_AT + offset as usize, value) }
    }

    fn pause_us(&self, us: u32) {
        pause_us(u64::from(us));
    }

    fn settle(&self) {
        pause_us(SETTLE_MS * 1000);
    }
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
    let (Ok(bridge), Ok(rp1)) = (got.take::<Memory>("bridge"), got.take::<Memory>("rp1")) else {
        return NO_WINDOW;
    };
    if !map(&s, &bridge, BRIDGE_LEN, BRIDGE_AT)
        || !map(&s, &rp1, u64::from(rp1::WINDOW_LEN), RP1_AT)
    {
        return NOT_MAPPED;
    }
    pause_us(START_MS * 1000);
    rt::println!("rp1: service starts");
    let outcome = rp1::run(&mut Board, &mut Console);
    rt::println!("rp1: done, {outcome:?}");
    // The records that wait for this one start once the PHY is as the run left it. A run that
    // stopped early says nothing: they start at their deadline and look at the link themselves.
    if outcome.ready() && rt::service::ready(&s.parent).is_err() {
        rt::println!("rp1: READY was refused");
    }
    0
}
