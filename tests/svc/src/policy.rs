// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The roles of the probe `never-policy` (xtask `never-policy`, init's table
//! `table-never-policy`, the image kind of the AWS image): services that register and then stop
//! sending heartbeats.
//!
//! * `napper` (`N`) sleeps 1700 ms before its loop: found silent at 1250 ms after its REGISTER,
//!   kept (its record is never restarted), and recovered when its loop starts.
//! * `stuck` (`S`) sleeps for ever: kept, and after the silence of the probe image's window init
//!   resets the machine.
//! * `mortal` (`M`) sleeps for ever and its record is restarted: killed, whatever the image.

use crate::{FAILED, base, serve};
use proto_wire::Status;
use rt::handle::Resource;
use rt::service::{Answer, Request, Service, Session};
use rt::startup::Startup;
use rt::{sys, time};

const MS: u64 = 1_000_000;
const NAP_NS: u64 = 1700 * MS;

struct Idle;

impl Service<1> for Idle {
    const VERSION: u16 = crate::VERSION;
    const METHODS: &'static [u16] = &[];
    type Data = ();

    fn request(&mut self, _: &mut Session<(), 1>, _: &mut Request<'_>) -> Answer {
        Answer::Status(Status::UnknownMethod)
    }
}

/// Registers, says so, and sleeps `ns` of the clock (for ever when 0). None when a call failed.
fn register_and_sleep(
    s: &mut Startup,
    name: &str,
    ns: u64,
) -> Option<rt::Handle<rt::handle::Channel>> {
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let channel = sys::channel_create(base(s)).ok()?;
    rt::service::register(&s.parent, &channel).ok()?;
    rt::println!("{name}: registered, no heartbeat");
    let level = base(s);
    let wait = sys::channel_create_wait(level).ok()?;
    let timer = sys::timer_create(&wait, level).ok()?;
    let until = (ns != 0).then(|| time::ticks_to_ns(time::now()) + ns);
    loop {
        if until.is_some_and(time::reached) {
            return Some(channel);
        }
        if let Some(until) = until {
            sys::timer_set(&timer, until).ok()?;
        }
        sys::receive(&wait).ok()?;
    }
}

/// `napper`.
pub fn napper(mut s: Startup) -> u64 {
    let Some(channel) = register_and_sleep(&mut s, "napper", NAP_NS) else {
        return FAILED;
    };
    rt::println!("napper: loop starts");
    serve(&s, &channel, &mut Idle)
}

/// `stuck` and `mortal`.
pub fn sleeper(mut s: Startup, name: &str) -> u64 {
    let _ = register_and_sleep(&mut s, name, 0);
    FAILED
}
