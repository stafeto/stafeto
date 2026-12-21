// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The service that feeds the watchdog of the Raspberry Pi 5. The firmware arms the watchdog of
//! the power manager before it starts the kernel (`kernel_watchdog_timeout` of the boot
//! configuration), and the board resets when nobody feeds it: a kernel that hangs or a system that
//! stops running returns the board to its own system by itself. This service maps the page of the
//! block (window `regs`) and writes the timeout to `PM_WDOG` after every notification it takes,
//! which with the heartbeat of its record is every 250 ms. It runs at a low priority, so that a
//! system that starves it resets. It never stops the watchdog.
//!
//! The registers are those of the power manager of the Raspberry Pi SoCs (the layout of the
//! `bcm2835_wdt` driver of Linux): `PM_WDOG` at 0x24 holds the ticks left, 1/65536 s each, in
//! its low 20 bits, and a write needs the password 0x5a in its top byte.

#![no_std]
#![no_main]

use abi::Access;
use proto_wire::Status;
use rt::handle::{Memory, Resource};
use rt::service::{Answer, Config as ServiceConfig, Heartbeat, Notice, Request, Service, Session};
use rt::{mmio, sys};

rt::entry!(main);

/// Where the service maps the block's page.
const REGS_AT: usize = 0x10_0000_0000;
const PAGE: u64 = 4096;
/// `PM_WDOG`, and the password a write to it needs in the top byte.
const PM_WDOG: usize = 0x24;
const PASSWORD: u32 = 0x5a00_0000;
/// The timeout written at each feed: 15 s of 1/65536 s, the one of the boot configuration.
const FEED: u32 = PASSWORD | (15 << 16);
/// The codes of a start that failed: no start data, REGISTER or the window, the map.
const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 3;
const NOT_MAPPED: u64 = 4;
const STOPPED: u64 = 5;

fn feed() {
    // SAFETY: the window maps the page of the power manager at REGS_AT as device memory, read
    // and write; PM_WDOG is a 32-bit register within it.
    unsafe { mmio::write32(REGS_AT + PM_WDOG, FEED) }
}

fn main(_: u64) -> u64 {
    let Ok(mut s) = rt::startup() else {
        return NO_START_DATA;
    };
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let args = proto_init::ServiceArgs::read(s.args()).ok();
    let level = sys::thread_info(&s.thread).map_or(1, |info| info.base);
    let Ok(channel) = sys::channel_create(1) else {
        return NOT_REGISTERED;
    };
    let Ok(mut got) = rt::service::register(&s.parent, &channel) else {
        return NOT_REGISTERED;
    };
    let Ok(regs) = got.take::<Memory>("regs") else {
        return NOT_REGISTERED;
    };
    if sys::mem_map(&s.process, &regs, 0, PAGE, REGS_AT, Access::ReadWrite).is_err() {
        return NOT_MAPPED;
    }
    feed();
    rt::println!("wdog: feeding the watchdog every 250 ms");
    let mut dog = Dog { _regs: regs };
    let config = ServiceConfig {
        issued: 0,
        heartbeat: Some(Heartbeat {
            to: &s.parent,
            period_ns: args.map_or(0, |a| a.period_ns),
            priority: level,
        }),
    };
    let _ = rt::service::run::<Dog, 1, 0>(&channel, &mut dog, config);
    STOPPED
}

/// The service: the window stays mapped for its life.
struct Dog {
    _regs: rt::Handle<Memory>,
}

impl Service<0> for Dog {
    const VERSION: u16 = 1;
    const METHODS: &'static [u16] = &[];
    type Data = ();

    fn request(&mut self, _: &mut Session<(), 0>, _: &mut Request<'_>) -> Answer {
        Answer::Status(Status::UnknownMethod)
    }

    fn between_notifications(&mut self, _: Notice) {
        feed();
    }
}
