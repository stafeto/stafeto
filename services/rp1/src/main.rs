// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The RP1 service (stafeto#1230). The logic is the library's (`rp1::run`); this file maps the
//! windows init gives the record `rp1`, carries the reads and writes, and stays alive for init to
//! restart it if it ends: a restart beside a running driver leaves the PHY alone. A run that did
//! not do its work ends with `NOT_READY`, which the record takes as final.
//!
//! - `bridge`: the PCIe bridge's registers from 0x4000 to 0xa000 of its block (the status, the
//!   window registers and the external configuration);
//! - `rp1`: BAR1 of the RP1 as the bridge window puts it, from its start to the end of the page
//!   of the `MSIX_CFG` registers. The code writes the registers of `rp1::allowed` and no others.
//! - `mip`, `msix`: the MIP and the first page of BAR0 (the MSI-X table), for the interrupt's
//!   path (`rp1::irq`).
//!
//! The pause after each printed line keeps the kernel's log from dropping records: a program
//! writes them faster than the console's driver takes them.

#![no_std]
#![no_main]

use abi::{Access, Rights, Source};
use proto_wire::Status;
use rp1::Hw;
use rp1::irq::Area;
use rt::handle::{Channel, Memory, Outgoing, Resource, Timer};
use rt::service::{Answer, Config as ServiceConfig, Heartbeat, Notice, Request, Service, Session};
use rt::{Handle, mmio, sys, time};

rt::entry!(main);

const BRIDGE_AT: usize = 0x10_0000_0000;
const BRIDGE_LEN: u64 = 0x6000;
/// The offset of the page in the bridge block.
const BRIDGE_BASE: usize = 0x4000;
const RP1_AT: usize = 0x11_0000_0000;
/// The external configuration's data and index (0x8000 and 0x9000 of the bridge's block).
const CFG_BASE: usize = 0x8000;
const MIP_AT: usize = 0x13_0000_0000;
const TABLE_AT: usize = 0x14_0000_0000;
const PAGE_LEN: u64 = 0x1000;
const LINE_MS: u64 = 5;
const SETTLE_MS: u64 = 100;
const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 2;
const NO_WINDOW: u64 = 3;
const NOT_MAPPED: u64 = 4;
/// The end of a run that stopped early: the record is marked broken at once, so the records that
/// wait for READY start. A run with no PHY does not end: they start at their deadline then.
const NOT_READY: u64 = 5;
/// The loop of the service ended with an error.
const STOPPED: u64 = 7;
/// The end a probe of restarts makes on purpose (`probe-rp1-cycle`, `probe-rp1-follow`).
const PROBE_END: u64 = 6;
/// The label of the timer of the beat, and its period.
const TIMER_LABEL: u64 = 1;
const BEAT_NS: u64 = 2_000_000_000;
/// The period of the look of `probe-rp1-follow`, and the life of `probe-rp1-cycle`.
const LOOK_NS: u64 = 10_000_000;
const CYCLE_NS: u64 = 7_000_000_000;

/// A line of the run, printed. The console's driver takes 12 records of the kernel's log every
/// 2.5 ms, and every 20 ms while idle: a line each `LINE_MS` stays far below that.
fn say(line: &str) {
    rt::print!("{line}");
    pause_us(LINE_MS * 1000);
}

/// A wait of `us` microseconds of the counter; it yields to the threads of its own level.
fn pause_us(us: u64) {
    let until = time::now() + time::frequency() * us / 1_000_000;
    while time::now() < until {
        let _ = sys::yield_now();
    }
}

/// The address of word `offset` of `area` in this process.
fn area_address(area: Area, offset: usize) -> usize {
    let (at, len, from) = match area {
        Area::Bridge => (BRIDGE_AT, BRIDGE_LEN, BRIDGE_BASE),
        Area::Config => (BRIDGE_AT + CFG_BASE - BRIDGE_BASE, 0x2000, 0),
        Area::Mip => (MIP_AT, PAGE_LEN, 0),
        Area::Table => (TABLE_AT, PAGE_LEN, 0),
    };
    assert!(offset.is_multiple_of(4) && offset >= from && offset + 4 <= from + len as usize);
    at + offset - from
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

    fn area(&self, area: Area, offset: usize) -> u32 {
        if area == Area::Bridge {
            return self.bridge(offset);
        }
        let at = area_address(area, offset);
        // SAFETY: `area_address` checked that the word lies in a window mapped as device memory.
        unsafe { mmio::read32(at) }
    }

    fn area_write(&mut self, area: Area, offset: usize, value: u32) {
        let at = area_address(area, offset);
        // SAFETY: as for `area`; `rp1::irq` writes the registers of its own list.
        unsafe { mmio::write32(at, value) }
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
    // The budget the record gives (`levels::DATAKEY`), above the programs.
    let budget = rt::budget::take(&mut s, rt::budget::SERVE);
    if rt::budget::bind("rp1", rt::budget::SERVE, budget, &s.thread).is_err() {
        return NOT_REGISTERED;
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
    let (Ok(mip), Ok(table)) = (got.take::<Memory>("mip"), got.take::<Memory>("msix")) else {
        return NO_WINDOW;
    };
    if !map(&s, &mip, PAGE_LEN, MIP_AT) || !map(&s, &table, PAGE_LEN, TABLE_AT) {
        return NOT_MAPPED;
    }
    if !map(&s, &bridge, BRIDGE_LEN, BRIDGE_AT)
        || !map(&s, &rp1, u64::from(rp1::WINDOW_LEN), RP1_AT)
    {
        return NOT_MAPPED;
    }
    rt::println!("rp1: service starts");
    let outcome = rp1::run(&mut Board, &mut rp1::Lines::new(say));
    rt::println!("rp1: done, {outcome:?}");
    // The probe of the beat (`probe-stay`, QEMU): the link of the stand is down, and the
    // service stays all the same.
    if !outcome.stays() && !cfg!(feature = "probe-stay") {
        return NOT_READY;
    }
    // The records that wait for this one start once the PHY is as the run left it.
    // Without the PHY they start at their deadline.
    if (outcome.ready() || cfg!(feature = "probe-stay")) && rt::service::ready(&s.parent).is_err() {
        rt::println!("rp1: READY was refused");
    }
    stay(&s, &channel)
}

/// When the planted hang of `probe-hold-cpu` begins, from the end of the run.
const HOLD_NS: u64 = 10_000_000_000;

/// The service after its run: it beats for init until init stops it. A stop ends it at once
/// (the default of `Service::stop`): after its run it writes no register, and the driver of the
/// controller uses nothing of it. Work for this service after its start would have to end after
/// the driver's: init stops it before.
struct Stay {
    timer: Handle<Timer>,
    began: u64,
    used: bool,
}

impl Stay {
    /// The look of the probes of restarts, which arms the timer again; a shipping service has
    /// nothing to look for.
    fn look(&mut self) {
        let now = time::ticks_to_ns(time::now());
        if cfg!(feature = "probe-rp1-cycle") && now - self.began >= CYCLE_NS {
            rt::println!("rp1: probe: ending");
            sys::process_exit(PROBE_END);
        }
        #[cfg(feature = "probe-mute")]
        if now - self.began >= HOLD_NS {
            rt::println!("rp1: probe: going silent");
            loop {
                let _ = rt::sys::yield_now();
            }
        }
        #[cfg(feature = "probe-hold-cpu")]
        if now - self.began >= HOLD_NS {
            rt::println!("rp1: probe: holding the CPU");
            // The line wakes the console's driver by an interrupt of this CPU: time for it to
            // be taken before the CPU stops taking any.
            while time::ticks_to_ns(time::now()) - now < 500_000_000 {}
            let how = if cfg!(feature = "probe-hold-obj") {
                1
            } else if cfg!(feature = "probe-hold-two") {
                2
            } else {
                0
            };
            sys::probe_hold_cpu(how);
        }
        let follow = cfg!(feature = "probe-rp1-follow");
        if follow {
            let at_work = rp1::in_use(&Board);
            if self.used && !at_work {
                rt::println!("rp1: probe: ending, the driver's controller stopped");
                sys::process_exit(PROBE_END);
            }
            self.used |= at_work;
        }
        let next = if follow {
            now + LOOK_NS
        } else if cfg!(feature = "probe-rp1-cycle") {
            self.began + CYCLE_NS
        } else if cfg!(any(feature = "probe-hold-cpu", feature = "probe-mute")) {
            self.began + HOLD_NS
        } else {
            return;
        };
        let _ = sys::timer_set(&self.timer, next);
    }
}

impl Service<0> for Stay {
    const VERSION: u16 = 1;
    const METHODS: &'static [u16] = &[rp1::STATE];
    type Data = ();

    fn request(&mut self, _: &mut Session<(), 0>, r: &mut Request<'_>) -> Answer {
        if r.body().finish().is_err() || !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let state = rp1::state(&mut Board);
        let reply = r.reply();
        match reply.u32(Status::Ok.code()).and_then(|()| reply.u32(state)) {
            Ok(()) => Answer::Reply(Outgoing::new()),
            Err(status) => Answer::Status(status),
        }
    }

    fn notification(&mut self, n: Notice) {
        if n.source == Source::Timer && n.label == TIMER_LABEL {
            self.look();
        }
    }
}

/// Serves `channel`, the one init knows the service by and sends the stop notice on.
fn stay(s: &rt::startup::Startup, channel: &Handle<Channel>) -> u64 {
    let Ok(info) = sys::thread_info(&s.thread) else {
        return NOT_REGISTERED;
    };
    // The kernel fires an expired timer at the level of its slot: below the thread's own level, a
    // program on the thread's CPUs would hold the beat back for as long as it runs
    // (`break-low-beat` plants that).
    let level = if cfg!(feature = "break-low-beat") {
        1
    } else {
        info.base
    };
    let Ok(view) = sys::handle_label(channel, Rights::RECEIVE, TIMER_LABEL, level) else {
        return NOT_REGISTERED;
    };
    let Ok(timer) = sys::timer_create(&view, level) else {
        return NOT_REGISTERED;
    };
    let mut service = Stay {
        timer,
        began: time::ticks_to_ns(time::now()),
        used: false,
    };
    service.look();
    let config = ServiceConfig {
        issued: 0,
        heartbeat: Some(Heartbeat {
            to: &s.parent,
            period_ns: BEAT_NS,
            priority: level,
        }),
    };
    let _ = rt::service::run::<Stay, 1, 0>(channel, &mut service, config);
    STOPPED
}
