// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls, the registers and the loop of the service (`main.rs`).

use abi::{Rights, Source};
use proto_init::ServiceArgs;
use proto_radio::{BT_MARK, BUSY, NOT_ALLOWED, PINS, RAISE, VERSION, WLAN_MARK, code};
use proto_wire::Status;
use radio_lines::{Event, Line, Lines, Refusal};
use rt::handle::{Outgoing, Resource, Timer};
use rt::service::{Answer, Config, Heartbeat, Notice, Pending, Request, Service, Session};
use rt::{Handle, sys, time};

rt::entry!(main);

const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 2;
#[cfg(not(feature = "model"))]
const NOT_MAPPED: u64 = 4;
/// An unknown die or pin, or a write that went wrong: a new start would find the same.
const REFUSED: u64 = 5;
const STOPPED: u64 = 6;
#[cfg(feature = "crash")]
const CRASHED: u64 = 8;

/// The level of the service, its timer and its sessions.
const LEVEL: u8 = levels::RADIO_POWER.level;
const TIMER_LABEL: u64 = 1 << 34;
/// The sessions at once.
const PLACES: usize = 8;

#[cfg(not(feature = "model"))]
mod registers {
    use abi::Access;
    use radio_lines::{Bus, Page, Word};
    use rt::handle::Memory;
    use rt::{mmio, sys};

    const AT: usize = 0x11_0000_0000;
    const PAGE: usize = 4096;

    pub struct Registers;

    fn address(word: Word) -> usize {
        let (page, offset) = word.place();
        let at = match page {
            Page::Pins => 0,
            Page::Gio => PAGE,
        };
        AT + at + offset
    }

    impl Bus for Registers {
        fn read(&mut self, word: Word) -> u32 {
            // SAFETY: both pages are mapped as device memory and every word lies in one.
            unsafe { mmio::read32(address(word)) }
        }

        fn write(&mut self, word: Word, value: u32) {
            // SAFETY: as in `read`.
            unsafe { mmio::write32(address(word), value) }
        }
    }

    /// Maps the two windows of the record.
    pub fn map(s: &rt::startup::Startup, got: &mut rt::service::Registered) -> bool {
        [("pins", 0), ("gio", PAGE)].into_iter().all(|(name, at)| {
            got.take::<Memory>(name).is_ok_and(|window| {
                let len = PAGE as u64;
                sys::mem_map(&s.process, &window, 0, len, AT + at, Access::ReadWrite).is_ok()
            })
        })
    }
}
#[cfg(not(feature = "model"))]
type Device = registers::Registers;
#[cfg(feature = "model")]
type Device = radio_lines::model::Model;

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

fn name(line: Line) -> &'static str {
    match line {
        Line::Wlan => "WL_ON",
        Line::Bluetooth => "BT_ON",
    }
}

/// Ends the service: nothing of the words is repaired.
fn refused(why: impl core::fmt::Debug) -> ! {
    rt::println!("radio-power: {why:x?}: nothing more is written");
    sys::process_exit(REFUSED)
}

struct Server {
    lines: Lines<Device>,
    /// The RAISE of each line that waits for its half.
    waiting: [Option<Pending>; 2],
    timer: Handle<Timer>,
}

impl Server {
    /// Does what is due and arms the timer for what comes next.
    fn settle(&mut self) {
        loop {
            match self.lines.tick(now_ns()) {
                Ok(Some(Event::Rose(line))) => rt::println!("radio-power: {} up", name(line)),
                Ok(Some(Event::Ready(line, _))) => {
                    rt::println!("radio-power: {} ready", name(line));
                    if let Some(pending) = self.waiting[line as usize].take() {
                        let _ = pending.answer(&proto_wire::reply(Status::Ok), Outgoing::new());
                    }
                }
                Ok(None) => break,
                Err(fault) => refused(fault),
            }
        }
        if let Some(at) = self.lines.next() {
            let _ = sys::timer_set(&self.timer, at.max(now_ns() + 1_000));
        }
    }

    fn raise(&mut self, line: Line, r: &mut Request<'_>) -> Answer {
        let i = line as usize;
        if self.waiting[i].is_some() {
            return Answer::Status(code(BUSY));
        }
        match self.lines.raise(line, r.label(), now_ns()) {
            Ok(true) => Answer::Status(Status::Ok),
            Ok(false) => {
                self.waiting[i] = r.defer();
                Answer::Deferred
            }
            Err(Refusal::Busy) => Answer::Status(code(BUSY)),
            Err(Refusal::Pins(word, value)) => {
                rt::println!(
                    "radio-power: {word:?} holds {value:#010x}: {} stays low",
                    name(line)
                );
                Answer::Status(code(PINS))
            }
            Err(Refusal::Fault(fault)) => refused(fault),
        }
    }
}

impl Service<0> for Server {
    const VERSION: u16 = VERSION;
    const METHODS: &'static [u16] = &[RAISE];
    type Data = ();

    fn request(&mut self, _: &mut Session<(), 0>, r: &mut Request<'_>) -> Answer {
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        #[cfg(feature = "crash")]
        if r.body().u32() == Ok(u32::MAX) {
            rt::println!("radio-power: probe: ending");
            sys::process_exit(CRASHED);
        }
        if let Err(status) = r.body().finish() {
            return Answer::Status(status);
        }
        let line = if r.label() & BT_MARK != 0 {
            Line::Bluetooth
        } else if r.label() & WLAN_MARK != 0 {
            Line::Wlan
        } else {
            return Answer::Status(code(NOT_ALLOWED));
        };
        let answer = self.raise(line, r);
        self.settle();
        answer
    }

    fn closed(&mut self, label: u64) {
        for line in [Line::Wlan, Line::Bluetooth] {
            if self.lines.holds(line, label) {
                // The reply that waited goes with its session.
                self.waiting[line as usize] = None;
                rt::println!("radio-power: {}: its session ended", name(line));
            }
        }
        if let Err(fault) = self.lines.release(label, now_ns()) {
            refused(fault);
        }
        for line in [Line::Wlan, Line::Bluetooth] {
            if self.lines.holds(line, label) {
                rt::println!("radio-power: {} is still up", name(line));
            }
        }
        self.settle();
    }

    fn notification(&mut self, n: Notice) {
        if n.source == Source::Timer && n.label == TIMER_LABEL {
            self.settle();
        }
    }
}

fn main(_: u64) -> u64 {
    let Ok(mut s) = rt::startup() else {
        return NO_START_DATA;
    };
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let Ok(args) = ServiceArgs::read(s.args()) else {
        return NO_START_DATA;
    };
    // Init appends one byte: whether the device tree names the pin block of a D0.
    #[cfg(not(feature = "model"))]
    if args.own != [1] {
        rt::println!("radio-power: the device tree names no D0: nothing is touched");
        return REFUSED;
    }
    let period_ns = args.period_ns;
    let Ok(channel) = sys::channel_create(1) else {
        return NOT_REGISTERED;
    };
    #[cfg_attr(feature = "model", allow(unused_variables, unused_mut))]
    let Ok(mut got) = rt::service::register(&s.parent, &channel) else {
        return NOT_REGISTERED;
    };
    #[cfg(not(feature = "model"))]
    if !registers::map(&s, &mut got) {
        return NOT_MAPPED;
    }
    #[cfg(not(feature = "model"))]
    let device = registers::Registers;
    #[cfg(feature = "model")]
    let device = radio_lines::model::Model::of(radio_lines::model::FIRMWARE);
    let timer = sys::handle_label(&channel, Rights::RECEIVE, TIMER_LABEL, LEVEL)
        .and_then(|view| sys::timer_create(&view, LEVEL));
    let Ok(timer) = timer else {
        return NOT_REGISTERED;
    };
    let lines = match Lines::start(device, now_ns()) {
        Ok(lines) => lines,
        Err(fault) => refused(fault),
    };
    rt::println!("radio-power: both lines down");
    let mut server = Server {
        lines,
        waiting: [None, None],
        timer,
    };
    let config = Config {
        issued: 0,
        heartbeat: Some(Heartbeat {
            to: &s.parent,
            period_ns,
            priority: LEVEL,
        }),
    };
    let _ = rt::service::run::<Server, PLACES, 0>(&channel, &mut server, config);
    STOPPED
}
