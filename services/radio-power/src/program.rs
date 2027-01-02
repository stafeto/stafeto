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

        fn now_ns(&mut self) -> u64 {
            super::now_ns()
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

/// The words before the service takes them over, and after.
enum Words {
    /// The build for the probe waits for START.
    #[cfg(feature = "probe")]
    Held(Device),
    Taken(Lines<Device>),
    /// For the moment of the take-over.
    #[cfg(feature = "probe")]
    None,
}

struct Server {
    words: Words,
    /// The time of the last rise and of the last fall of each line.
    #[cfg(feature = "probe")]
    times: [[u64; 2]; 2],
    /// The RAISE of each line that waits for its half.
    waiting: [Option<Pending>; 2],
    timer: Handle<Timer>,
}

fn take(device: Device) -> Lines<Device> {
    let lines = match Lines::start(device) {
        Ok(lines) => lines,
        Err(fault) => refused(fault),
    };
    rt::println!("radio-power: both lines down");
    lines
}

impl Server {
    /// The lines, once they are taken over.
    fn lines(&mut self) -> Option<&mut Lines<Device>> {
        match &mut self.words {
            Words::Taken(lines) => Some(lines),
            #[cfg(feature = "probe")]
            _ => None,
        }
    }

    /// Notes the time of a rise (0) or of a fall (1) of `line` for the probe, as the lines
    /// count it.
    fn note(&mut self, line: Line, fall: usize) {
        #[cfg(feature = "probe")]
        if let Some(at) = self.lines().and_then(|lines| lines.changed(line)) {
            self.times[line as usize][fall] = at;
        }
        #[cfg(not(feature = "probe"))]
        let _ = (line, fall);
    }

    #[cfg(feature = "probe")]
    fn words_of(&mut self, r: &mut Request<'_>) -> Answer {
        use radio_lines::Bus;
        let mut words = [0; proto_radio::WORDS_COUNT];
        for (to, word) in words.iter_mut().zip(radio_lines::Word::ALL) {
            *to = match &mut self.words {
                Words::Held(device) => device.read(word),
                Words::Taken(lines) => lines.bus().read(word),
                Words::None => 0,
            };
        }
        let times = self.times;
        let w = r.reply();
        let mut put = || {
            w.u32(Status::Ok.code())?;
            words.iter().try_for_each(|&word| w.u32(word))?;
            times.iter().flatten().try_for_each(|&at| w.u64(at))
        };
        match put() {
            Ok(()) => Answer::Reply(Outgoing::new()),
            Err(status) => Answer::Status(status),
        }
    }

    /// Does what is due and arms the timer for what comes next.
    fn settle(&mut self) {
        loop {
            let Some(lines) = self.lines() else {
                return;
            };
            match lines.tick(now_ns()) {
                Ok(Some(Event::Rose(line))) => {
                    self.note(line, 0);
                    rt::println!("radio-power: {} up", name(line));
                }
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
        if let Some(at) = self.lines().and_then(|lines| lines.next()) {
            let _ = sys::timer_set(&self.timer, at.max(now_ns() + 1_000));
        }
    }

    fn raise(&mut self, line: Line, r: &mut Request<'_>) -> Answer {
        let i = line as usize;
        if self.waiting[i].is_some() {
            return Answer::Status(code(BUSY));
        }
        let label = r.label();
        let Some(lines) = self.lines() else {
            return Answer::Status(code(BUSY));
        };
        match lines.raise(line, label, now_ns()) {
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
    #[cfg(not(feature = "probe"))]
    const METHODS: &'static [u16] = &[RAISE];
    #[cfg(feature = "probe")]
    const METHODS: &'static [u16] = &[RAISE, proto_radio::WORDS, proto_radio::START];
    type Data = ();

    fn request(&mut self, _: &mut Session<(), 0>, r: &mut Request<'_>) -> Answer {
        if !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        #[cfg(feature = "probe")]
        if r.method() == proto_radio::WORDS {
            return self.words_of(r);
        }
        #[cfg(feature = "probe")]
        if r.method() == proto_radio::START {
            self.words = match core::mem::replace(&mut self.words, Words::None) {
                Words::Held(device) => Words::Taken(take(device)),
                taken => taken,
            };
            self.note(Line::Wlan, 1);
            self.note(Line::Bluetooth, 1);
            return Answer::Status(Status::Ok);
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
        let mut held = [false; 2];
        for line in [Line::Wlan, Line::Bluetooth] {
            held[line as usize] = self.lines().is_some_and(|l| l.holds(line, label));
            if held[line as usize] {
                // The reply that waited goes with its session.
                self.waiting[line as usize] = None;
                rt::println!("radio-power: {}: its session ended", name(line));
            }
        }
        let Some(lines) = self.lines() else {
            return;
        };
        if let Err(fault) = lines.release(label) {
            refused(fault);
        }
        for line in [Line::Wlan, Line::Bluetooth] {
            if self.lines().is_some_and(|l| l.holds(line, label)) {
                rt::println!("radio-power: {} is still up", name(line));
            } else if held[line as usize] {
                // The write is read back, so the line is low.
                rt::println!("radio-power: {} down", name(line));
                self.note(line, 1);
            }
        }
        self.settle();
    }

    /// The system stops in order: both lines go down.
    fn stop(&mut self) {
        if let Some(lines) = self.lines() {
            if let Err(fault) = lines.stop() {
                refused(fault);
            }
            rt::println!("radio-power: stopping: both lines down");
        }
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
    // A model lives in its process: a later instance starts from what a dead one leaves.
    #[cfg(feature = "model")]
    let device = radio_lines::model::Model::of(if args.instance == 0 {
        radio_lines::model::FIRMWARE
    } else {
        radio_lines::model::LEFT_UP
    });
    let timer = sys::handle_label(&channel, Rights::RECEIVE, TIMER_LABEL, LEVEL)
        .and_then(|view| sys::timer_create(&view, LEVEL));
    let Ok(timer) = timer else {
        return NOT_REGISTERED;
    };
    #[cfg(feature = "probe")]
    let words = Words::Held(device);
    #[cfg(not(feature = "probe"))]
    let words = Words::Taken(take(device));
    let mut server = Server {
        words,
        #[cfg(feature = "probe")]
        times: [[0; 2]; 2],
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
