// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The roles of the probe `late-connect` (xtask `late-connect`, init's table
//! `table-late-connect`): services whose loop starts later than the watchdog
//! allows after their REGISTER, and the client that ends the probe.
//!
//! * `late` sleeps 1500 ms, then registers: a CONNECT to it waits in init that long.
//! * `early-connect` registers, then connects to `late`: init holds the CONNECT back, and the
//!   loop starts when `late` registers, 1000 ms and more after the REGISTER.
//! * `early-work` registers, works (sleeps) 1100 ms, and starts its loop: the second expiry of
//!   its watchdog comes at 1250 ms, 150 ms later, so only a heartbeat at the start of the loop
//!   saves it.
//! * `hold` registers, then connects to `ghost` and waits for ever in that CONNECT, which init
//!   holds back because `ghost` never registers: the watchdog pauses for it, and after the
//!   bound of the pause it must find `hold` silent. `ghost` starts and sleeps, with a watchdog
//!   too long to matter.
//! * `window` connects to `late`, waits 7000 ms after the answer and ends the probe.
//!
//! Their watchdogs are 250 ms and 1000 ms (`late`: 4000 ms for its sleep before the REGISTER).
//! Every line the roles print is whole and starts with the name of the role.

use crate::{FAILED, base, serve};
use proto_wire::Status;
use rt::handle::Resource;
use rt::service::{Answer, Request, Service, Session};
use rt::startup::Startup;
use rt::{sys, time};

const MS: u64 = 1_000_000;
/// How long `late` sleeps before its REGISTER.
const LATE_NS: u64 = 1500 * MS;
/// How long `early-work` works between its REGISTER and its loop.
const WORK_NS: u64 = 1100 * MS;
/// How long the client of `watch-slow` waits after `one` registered.
const SLOW_WINDOW_NS: u64 = 15_000 * MS;
/// How long `window` waits after `late` registered.
const WINDOW_NS: u64 = 7000 * MS;

/// The line the probe ends on.
pub const OVER: &str = "late-connect: window over";

/// Sleeps `ns` of the clock from now on a channel and a timer of the thread's own.
pub(crate) fn sleep(s: &Startup, ns: u64) -> bool {
    let level = base(s);
    let Ok(wait) = sys::channel_create_wait(level) else {
        return false;
    };
    let Ok(timer) = sys::timer_create(&wait, level) else {
        return false;
    };
    let until = time::ticks_to_ns(time::now()) + ns;
    while !time::reached(until) {
        if sys::timer_set(&timer, until).is_err() || sys::receive(&wait).is_err() {
            return false;
        }
    }
    true
}

pub(crate) fn console(s: &mut Startup) {
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
}

/// A service with no methods: its loop sends the heartbeats.
struct Idle;

impl Service<1> for Idle {
    const VERSION: u16 = crate::VERSION;
    const METHODS: &'static [u16] = &[];
    type Data = ();

    fn request(&mut self, _: &mut Session<(), 1>, _: &mut Request<'_>) -> Answer {
        Answer::Status(Status::UnknownMethod)
    }
}

/// `late`.
pub fn late(mut s: Startup) -> u64 {
    console(&mut s);
    let Ok(channel) = sys::channel_create(base(&s)) else {
        return FAILED;
    };
    if !sleep(&s, LATE_NS) || rt::service::register(&s.parent, &channel).is_err() {
        return FAILED;
    }
    rt::println!("late: registered");
    serve(&s, &channel, &mut Idle)
}

/// `early-connect`.
pub fn early_connect(mut s: Startup) -> u64 {
    console(&mut s);
    let Ok(channel) = sys::channel_create(base(&s)) else {
        return FAILED;
    };
    if rt::service::register(&s.parent, &channel).is_err() {
        return FAILED;
    }
    // Held by init until `late` registers.
    let Ok(_session) = rt::service::connect(&s.parent, "late") else {
        return FAILED;
    };
    rt::println!("early-connect: loop starts");
    serve(&s, &channel, &mut Idle)
}

/// `early-work`.
pub fn early_work(mut s: Startup) -> u64 {
    console(&mut s);
    let Ok(channel) = sys::channel_create(base(&s)) else {
        return FAILED;
    };
    if rt::service::register(&s.parent, &channel).is_err() || !sleep(&s, WORK_NS) {
        return FAILED;
    }
    rt::println!("early-work: loop starts");
    serve(&s, &channel, &mut Idle)
}

/// `window`.
pub fn window(mut s: Startup) -> u64 {
    console(&mut s);
    let Ok(_session) = rt::service::connect(&s.parent, "late") else {
        return FAILED;
    };
    if !sleep(&s, WINDOW_NS) {
        return FAILED;
    }
    rt::println!("{OVER}");
    0
}

/// `ghost`: never registers, never ends.
pub fn ghost(s: Startup) -> u64 {
    let Ok(wait) = sys::channel_create_wait(base(&s)) else {
        return FAILED;
    };
    loop {
        let _ = sys::receive(&wait);
    }
}

/// `hold`: registers and waits in a CONNECT that is never answered, with no loop.
pub fn hold(mut s: Startup) -> u64 {
    console(&mut s);
    let Ok(channel) = sys::channel_create(base(&s)) else {
        return FAILED;
    };
    if rt::service::register(&s.parent, &channel).is_err() {
        return FAILED;
    }
    rt::println!("hold: connecting to ghost");
    let _ = rt::service::connect(&s.parent, "ghost");
    FAILED
}

/// A service of the probe `watch-slow`: it registers and beats.
pub fn idle(mut s: Startup) -> u64 {
    console(&mut s);
    let Ok(channel) = sys::channel_create(base(&s)) else {
        return FAILED;
    };
    if rt::service::register(&s.parent, &channel).is_err() {
        return FAILED;
    }
    serve(&s, &channel, &mut Idle)
}

/// The service of `watch-slow` that hangs for good: it registers and spins with no heartbeat.
pub fn runaway(mut s: Startup) -> u64 {
    console(&mut s);
    let Ok(channel) = sys::channel_create(base(&s)) else {
        return FAILED;
    };
    if rt::service::register(&s.parent, &channel).is_err() {
        return FAILED;
    }
    loop {
        core::hint::spin_loop();
    }
}

/// The client of `watch-slow`: ends the probe.
pub fn slow_window(mut s: Startup) -> u64 {
    console(&mut s);
    let Ok(_session) = rt::service::connect(&s.parent, "one") else {
        return FAILED;
    };
    if !sleep(&s, SLOW_WINDOW_NS) {
        return FAILED;
    }
    rt::println!("watch-slow: window over");
    0
}
