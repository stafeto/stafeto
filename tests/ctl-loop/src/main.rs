// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A control loop of 1 ms on the pins of the Raspberry Pi 5 (stafeto#1778), a client of init in the band
//! of the real-time programs: at each step it sets GPIO17 to the parity of the step and reads GPIO17 and
//! GPIO27 in the same call of the pin service. So the pin carries a square wave of 500 Hz whose edges a
//! logic analyzer can time, and with a wire from GPIO17 to GPIO27 the level read has to be the one
//! written.
//!
//! It opens the pins and prints at level 30, where its calls to the other services belong, and goes up to
//! 59 for a phase of steps. A phase ends with lines of its figures:
//!
//!   late    from the time a step was due to the return of its wait
//!   call    the call that writes and reads the pins
//!   done    from the time a step was due to the end of its call
//!
//! After each phase it gives its pins back and takes them again, once the session of the band alone and once
//! both, so the way of the pins through the service is part of each run.
//!
//! With the word `rival` in its record's arguments the program is the load of the probe: a thread above
//! the services that runs 3 ms of each 10 ms.

#![no_std]
#![no_main]

use abi::Policy;
use core::cell::UnsafeCell;
use proto_gpio::{Method, Pull, Setup, read_levels, words};
use proto_wire::{Reader, Status, Writer};
use rt::handle::{Channel, Resource, Thread, Timer};
use rt::{Handle, println, sys, time};

rt::entry!(main);

const OUT: u32 = 1 << 17;
const IN: u32 = 1 << 27;
const PERIOD_NS: u64 = 1_000_000;
/// The level of the steps and of the timer's place, which lends it to the thread it wakes.
const LEVEL: u8 = if cfg!(feature = "break-loop-low") {
    LOW
} else {
    levels::CTL_LOOP.level
};
/// The level of the calls to the other services and of the console.
const LOW: u8 = levels::CTL_LOOP.budget().low;
const STEPS: u64 = if cfg!(feature = "check") {
    2_000
} else {
    60_000
};
/// The phases before the end; none on the board.
const PHASES: u64 = if cfg!(feature = "check") { 2 } else { u64::MAX };

const NO_START_DATA: u64 = 1;
const NO_BUDGET: u64 = 2;
const NO_PINS: u64 = 3;
/// The pin service ended under the loop: init starts both anew.
const SERVICE_GONE: u64 = 4;

/// Times in cells of 250 ns up to 2 ms, and the longest whole.
struct Times {
    cells: [u32; Times::CELLS],
    count: u64,
    most: u64,
}

impl Times {
    const CELLS: usize = 8000;
    const NS: u64 = 250;

    const fn new() -> Times {
        Times {
            cells: [0; Times::CELLS],
            count: 0,
            most: 0,
        }
    }

    fn clear(&mut self) {
        self.cells.fill(0);
        (self.count, self.most) = (0, 0);
    }

    fn note(&mut self, ns: u64) {
        let at = ((ns / Times::NS) as usize).min(Times::CELLS - 1);
        self.cells[at] += 1;
        self.count += 1;
        self.most = self.most.max(ns);
    }

    /// The end of the cell that holds the sample `share` of 1000 of the samples are at or under.
    fn at(&self, share: u64) -> u64 {
        let wanted = (self.count * share).div_ceil(1000);
        let mut seen = 0;
        for (n, cell) in self.cells.iter().enumerate() {
            seen += u64::from(*cell);
            if seen >= wanted {
                return (n as u64 + 1) * Times::NS;
            }
        }
        self.most
    }

    fn say(&self, what: &str) {
        println!(
            "ctl-loop: {what} ns: p50 {} p99 {} p99.9 {} most {}",
            self.at(500),
            self.at(990),
            self.at(999),
            self.most
        );
    }
}

struct Shared(UnsafeCell<[Times; 3]>);
// SAFETY: the one thread of the program takes it once, in `main`.
unsafe impl Sync for Shared {}
static TIMES: Shared = Shared(UnsafeCell::new([const { Times::new() }; 3]));

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

/// A call with `body` and its levels; the status of the service otherwise.
fn levels_of(session: &Handle<Channel>, method: Method, body: &[u32]) -> Result<u32, Status> {
    let mut w = Writer::new();
    words(method, body, &mut w)?;
    let reply = sys::send(session, w.as_bytes())?;
    let mut buffer = [0; abi::MESSAGE_MAX];
    read_levels(reply.bytes(&mut buffer))
}

/// A call answered with a handle.
fn session_of(
    session: &Handle<Channel>,
    method: Method,
    body: &[u32],
) -> Result<Handle<Channel>, Status> {
    let mut w = Writer::new();
    words(method, body, &mut w)?;
    let mut reply = sys::send(session, w.as_bytes())?;
    let mut buffer = [0; abi::MESSAGE_MAX];
    match Status::from_code(Reader::new(reply.bytes(&mut buffer)).u32()?) {
        Status::Ok => reply.handles.take(0).map_err(|_| Status::BadSize),
        status => Err(status),
    }
}

fn setup(session: &Handle<Channel>, pins: u32, output: bool) -> Result<(), Status> {
    let mut w = Writer::new();
    Setup {
        pins,
        output,
        levels: 0,
        pull: Pull::Configured,
    }
    .write(&mut w)?;
    let reply = sys::send(session, w.as_bytes())?;
    let mut buffer = [0; abi::MESSAGE_MAX];
    match Status::from_code(Reader::new(reply.bytes(&mut buffer)).u32()?) {
        Status::Ok => Ok(()),
        status => Err(status),
    }
}

/// The session of the band on the pins of `session`, set up anew.
fn band_of(session: &Handle<Channel>) -> Result<Handle<Channel>, Status> {
    setup(session, IN, false)?;
    setup(session, OUT, true)?;
    session_of(session, Method::Band, &[])
}

/// The session of the pins and that of the band.
fn pins(service: &Handle<Channel>) -> Result<[Handle<Channel>; 2], Status> {
    let session = session_of(service, Method::Open, &[OUT | IN])?;
    let band = band_of(&session)?;
    Ok([session, band])
}

/// `ask` until it is not told that the pins are another's: the end of a session is told to the service
/// after the call that closed it returned.
fn once_back<T>(
    pace: (&Handle<Channel>, &Handle<Timer>),
    mut ask: impl FnMut() -> Result<T, Status>,
) -> Result<T, Status> {
    let mut tries = 0;
    loop {
        match ask() {
            Err(status) if status == proto_gpio::code(proto_gpio::BUSY) && tries < 100 => {
                tries += 1;
                rest(pace)?;
            }
            other => return other,
        }
    }
}

/// Three periods without a step.
fn rest((channel, timer): (&Handle<Channel>, &Handle<Timer>)) -> Result<(), Status> {
    sys::timer_set(timer, now_ns() + 3 * PERIOD_NS)?;
    sys::receive(channel)?;
    Ok(())
}

/// The load of the probe: 3 ms of each 10 ms at the level of its record.
fn rival() -> u64 {
    let level = levels::POSIX.level;
    let Ok(channel) = sys::channel_create(level) else {
        return NO_START_DATA;
    };
    let Ok(timer) = sys::timer_create(&channel, level) else {
        return NO_START_DATA;
    };
    println!("ctl-loop: the rival runs");
    let mut due = now_ns();
    loop {
        due += 10 * PERIOD_NS;
        let until = now_ns() + 3 * PERIOD_NS;
        while now_ns() < until {
            core::hint::spin_loop();
        }
        if sys::timer_set(&timer, due).is_err() || sys::receive(&channel).is_err() {
            return NO_START_DATA;
        }
    }
}

struct Phase {
    late_steps: u64,
    missed: u64,
    wrong: u64,
    /// The step that ended latest, and when it was due.
    worst: (u64, u64),
    /// The most two steps in a row took of the CPU: more than that no window of a period holds.
    pair: u64,
}

/// One phase of steps at the level of the band.
fn phase(
    me: &Handle<Thread>,
    band: &Handle<Channel>,
    (channel, timer): (&Handle<Channel>, &Handle<Timer>),
    seen: u32,
    [late, call, done]: &mut [Times; 3],
) -> Result<Phase, Status> {
    let mut p = Phase {
        late_steps: 0,
        missed: 0,
        wrong: 0,
        worst: (0, 0),
        pair: 0,
    };
    let (mut ran, mut took) = (sys::thread_ran(me)?, 0);
    let mut due = now_ns() + PERIOD_NS;
    for step in 0..STEPS {
        sys::timer_set(timer, due)?;
        sys::receive(channel)?;
        let woken = now_ns();
        let level = if step % 2 == 0 { OUT } else { 0 };
        let read = levels_of(band, Method::Exchange, &[OUT, level])?;
        let end = now_ns();
        let wanted = if level != 0 { seen } else { 0 };
        p.wrong += u64::from(read & seen != wanted);
        late.note(woken.saturating_sub(due));
        call.note(end - woken);
        if end.saturating_sub(due) > done.most {
            p.worst = (step, due);
        }
        done.note(end.saturating_sub(due));
        let now = sys::thread_ran(me)?;
        let step_took = now - ran;
        p.pair = p.pair.max(step_took + took);
        (ran, took) = (now, step_took);
        let behind = end.saturating_sub(due) / PERIOD_NS;
        p.late_steps += u64::from(behind > 0);
        p.missed += behind;
        due += (behind + 1) * PERIOD_NS;
    }
    levels_of(band, Method::Exchange, &[OUT, 0])?;
    Ok(p)
}

fn main(_: u64) -> u64 {
    let Ok(mut start) = rt::startup() else {
        return NO_START_DATA;
    };
    if let Ok(console) = start.take::<Resource>("console") {
        rt::console::set(console);
    }
    if proto_init::ServiceArgs::read(start.args()).is_ok_and(|a| a.own == b"rival") {
        return rival();
    }
    let budget = rt::budget::take(&mut start, "band");
    let me = Handle::<Thread>::borrowed(start.thread.raw());
    let Ok(Some(budget)) = rt::budget::bind("ctl-loop", "the loop", budget, &me) else {
        return NO_BUDGET;
    };
    let lower = || sys::thread_set_priority(&me, LOW, Policy::Fifo);
    if lower().is_err() {
        return NO_BUDGET;
    }
    let no_pins = |status| {
        println!("ctl-loop: no pins: {status:?}");
        if status == Status::Kernel(abi::Error::PeerClosed) {
            SERVICE_GONE
        } else {
            NO_PINS
        }
    };
    let service = match rt::service::connect(&start.parent, "gpio") {
        Ok(service) => service,
        Err(status) => return no_pins(status),
    };
    let [mut session, mut band] = match pins(&service) {
        Ok(sessions) => sessions,
        Err(status) => return no_pins(status),
    };
    // The pin reads its own level; the wire is there when GPIO27 follows it.
    let wired = levels_of(&band, Method::Exchange, &[OUT, OUT]).is_ok_and(|l| l & IN != 0)
        && levels_of(&band, Method::Exchange, &[OUT, 0]).is_ok_and(|l| l & IN == 0);
    let seen = if wired { OUT | IN } else { OUT };
    println!(
        "ctl-loop: GPIO17 drives, GPIO27 {} it",
        if wired { "follows" } else { "does not follow" }
    );
    // A timer fires at the level of its place: these belong to the band.
    let Ok(channel) = sys::channel_create(LEVEL) else {
        return NO_START_DATA;
    };
    let Ok(timer) = sys::timer_create(&channel, LEVEL) else {
        return NO_START_DATA;
    };
    // SAFETY: this thread alone takes the table, and once.
    let times = unsafe { &mut *TIMES.0.get() };
    for n in 1..=PHASES {
        times.iter_mut().for_each(Times::clear);
        // What the lines before took of the budget comes back first.
        if rest((&channel, &timer)).is_err()
            || sys::thread_set_priority(&me, LEVEL, Policy::Fifo).is_err()
        {
            return NO_BUDGET;
        }
        let before = sys::budget_info(&budget);
        let ended = phase(&me, &band, (&channel, &timer), seen, times);
        let after = sys::budget_info(&budget);
        let _ = lower();
        let p = match ended {
            Ok(p) => p,
            Err(status) => {
                println!("ctl-loop: the pin service is gone ({status:?}), the loop ends");
                return SERVICE_GONE;
            }
        };
        let (ran, spent) = match (before, after) {
            (Ok(a), Ok(b)) => (
                time::ticks_to_ns(b.ran - a.ran) / STEPS,
                b.overruns - a.overruns,
            ),
            _ => (0, u64::MAX),
        };
        println!(
            "ctl-loop: phase {n}: {STEPS} steps, {} late, {} periods missed, {} wrong reads, budget spent {spent} times, {ran} ns of it a step",
            p.late_steps, p.missed, p.wrong
        );
        times[0].say("late");
        times[1].say("call");
        times[2].say("done");
        println!(
            "ctl-loop: the step that ended latest was {} of the phase, due at {} us; two steps in a row took {} ns at most",
            p.worst.0,
            p.worst.1 / 1000,
            time::ticks_to_ns(p.pair)
        );
        // The session of the band goes, and the first one gives another.
        drop(band);
        band = match once_back((&channel, &timer), || band_of(&session)) {
            Ok(band) => band,
            Err(status) => return no_pins(status),
        };
        // The first goes, then that of the band: the pins are free only after both.
        drop(session);
        let early = session_of(&service, Method::Open, &[OUT | IN]);
        if early.is_ok() {
            println!("ctl-loop: FAIL the pins were given twice");
            return NO_PINS;
        }
        drop(band);
        [session, band] = match once_back((&channel, &timer), || pins(&service)) {
            Ok(sessions) => sessions,
            Err(status) => return no_pins(status),
        };
        println!("ctl-loop: the pins went back and came again");
    }
    println!("ctl-loop: done");
    // The session of the band goes first or last: the pins come to rest either way.
    drop((band, session));
    0
}
