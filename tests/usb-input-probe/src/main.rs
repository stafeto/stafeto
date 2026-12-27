// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The guest probe of the input service over USB (services/usb-input,
//! `cargo xtask usb-input-probe`). It holds the focus and says each event it
//! reads; the host presses keys, plugs devices and ends the service, and
//! judges the lines. A press of F11 makes the probe leave the events unread
//! for a while, so that the ring fills. When the service ends, the probe
//! connects again and takes the focus again.

#![no_std]
#![no_main]

use abi::MESSAGE_MAX;
use proto_input::{Event, LOST, MAX_READ, Method, read_events};
use proto_wire::{Status, Writer};
use rt::handle::{Channel, Resource};
use rt::wait::Waiter;
use rt::{Handle, sys, time};

rt::entry!(main);

/// The period of the READs.
const POLL_NS: u64 = 20_000_000;
/// The pause a press of F11 makes.
const PAUSE_NS: u64 = 4_000_000_000;
/// The tries to reach a service that init is starting again.
const TRIES: usize = 500;
/// Linux's KEY_F11.
const KEY_F11: u16 = 87;

fn main(_: u64) -> u64 {
    let Ok(mut start) = rt::startup() else {
        return 1;
    };
    if let Ok(console) = start.take::<Resource>("console") {
        rt::console::set(console);
    }
    let level = sys::thread_info(&start.thread).map_or(1, |info| info.base);
    let Ok(channel) = sys::channel_create(level) else {
        return 1;
    };
    let Ok(waiter) = Waiter::new(&channel, 0, level) else {
        return 1;
    };
    let probe = Probe {
        parent: &start.parent,
        channel,
        waiter,
    };
    match probe.run() {
        Ok(()) => 0,
        Err(reason) => {
            rt::println!("usb-input-probe: failed: {reason}");
            2
        }
    }
}

struct Probe<'a> {
    parent: &'a Handle<Channel>,
    channel: Handle<Channel>,
    waiter: Waiter,
}

impl Probe<'_> {
    fn sleep(&self, ns: u64) {
        let deadline = time::ticks_to_ns(time::now()).saturating_add(ns);
        while let Ok(rt::wait::Waited::Got(_)) = self.waiter.receive_until(&self.channel, deadline)
        {
        }
    }

    /// A session of focus, once a service gives one.
    fn focus(&self) -> Result<Handle<Channel>, &'static str> {
        for _ in 0..TRIES {
            if let Ok(display) = rt::service::connect(self.parent, "input")
                && let Ok(mut reply) = sys::send(&display, &Method::Grant.header().bytes())
            {
                let mut buffer = [0; MESSAGE_MAX];
                let status = reply
                    .bytes(&mut buffer)
                    .first_chunk::<4>()
                    .map(|w| Status::from_code(u32::from_le_bytes(*w)));
                if status == Some(Status::Ok)
                    && reply.handles.len() == 1
                    && let Ok(focus) = reply.handles.take::<Channel>(0)
                {
                    // The session init gave stays: its end would end the focus.
                    core::mem::forget(display);
                    return Ok(focus);
                }
            }
            self.sleep(POLL_NS);
        }
        Err("no service gave the focus")
    }

    fn run(&self) -> Result<(), &'static str> {
        let mut focus = self.focus()?;
        rt::println!("usb-input-probe: focus");
        let mut w = Writer::new();
        Method::Read
            .header()
            .write(&mut w)
            .and_then(|()| w.u32(MAX_READ))
            .map_err(|_| "the request of READ")?;
        loop {
            let reply = match sys::send(&focus, w.as_bytes()) {
                Ok(reply) => reply,
                Err(abi::Error::PeerClosed) => {
                    rt::println!("usb-input-probe: the service went");
                    focus = self.focus()?;
                    rt::println!("usb-input-probe: focus");
                    continue;
                }
                Err(_) => return Err("READ"),
            };
            let mut buffer = [0; MESSAGE_MAX];
            let mut events = [Event::default(); MAX_READ as usize];
            let mut count = 0;
            let flags = read_events(reply.bytes(&mut buffer), |e| {
                if let Some(slot) = events.get_mut(count) {
                    *slot = e;
                    count += 1;
                }
            })
            .map_err(|_| "the reply of READ")?;
            if flags & LOST != 0 {
                rt::println!("usb-input-probe: lost");
            }
            let mut pause = false;
            for e in &events[..count] {
                rt::println!("usb-input-probe: ev {} {} {}", e.kind, e.code, e.value);
                pause |= *e == Event::key(KEY_F11, true);
            }
            if pause {
                rt::println!("usb-input-probe: pausing");
                self.sleep(PAUSE_NS);
            }
            if count < MAX_READ as usize {
                self.sleep(POLL_NS);
            }
        }
    }
}
