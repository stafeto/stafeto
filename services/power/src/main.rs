// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The service of the power button: it maps the page of the PL061 GPIO block (window `regs`),
//! makes pin 3 an input that detects the rising edge, enables that pin's interrupt alone (GPIOIE is written whole) and waits for the binding
//! `irq`. On the interrupt it clears the edge (GPIOIC), prints `power: button` and asks init to
//! stop the system with SHUTDOWN, kind off, once. The guest cannot tell a request to reboot from
//! a request to stop, so the answer to the button is always the power-off (`power` of
//! `proto_init`). The service is a native one of init's table: init answers SHUTDOWN to the
//! record named `power` and to the process service.
//!
//! The end of the safe mode: in the modes below the normal one (`init::safe`) the arguments of the
//! record name the seconds after which the machine restarts. The loop of the service holds that
//! time with a timer of its own, says so a minute before and asks init for SHUTDOWN reset, unless
//! the file `/run/stay-safe` is there. A thread of its own looks for the file a little before each
//! of the two times and leaves the answer in a word: the loop never waits for the file service,
//! and a file service that fails or hangs does not cancel the restart.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use abi::{Access, Rights, Source};
use power::{
    CLEAR_ALL, Config, ENABLE, GPIODIR, GPIOIBE, GPIOIC, GPIOIE, GPIOIEV, GPIOIS, GPIOMIS,
    LOOK_AHEAD_S, Look, MASK, PAGE, STAY_FILE, cancels, exit_after_s, exit_times, input, pressed,
    rising_edge,
};
use proto_init::{Method, SHUTDOWN_OFF, SHUTDOWN_RESET, ServiceArgs, ShutdownAsk};
use proto_wire::{Header, Reader, Status, Writer};
use rt::fs::Files;
use rt::handle::{Channel, Interrupt, Memory, Resource, Timer};
use rt::service::{Answer, Config as ServiceConfig, Heartbeat, Notice, Request, Service, Session};
use rt::{Handle, mmio, sys};

rt::entry!(main);

/// Where the service maps the block's page.
const REGS_AT: usize = 0x10_0000_0000;
/// The codes of a start that failed: no start data, REGISTER or the binding, the map.
const NO_START_DATA: u64 = 1;
const NOT_REGISTERED: u64 = 3;
const NOT_MAPPED: u64 = 4;
const STOPPED: u64 = 5;
const NO_EXIT_TIMER: u64 = 6;

/// The level of the thread that looks for the file: the service's own, so that a busy program
/// does not take away a cancel that a person has made.
const EXIT_LEVEL: u8 = levels::POWER.level;
/// The label of the timer of the exit on the service's channel.
const EXIT_LABEL: u64 = 1;
/// The time between two requests that init refused.
const RETRY_NS: u64 = 10_000_000_000;
const NS_PER_S: u64 = 1_000_000_000;
static EXIT_STACK: rt::GuardedStack<{ 16 * 1024 }> = rt::GuardedStack::new();
/// The start of the mode's time, ns of the monotonic clock, and the seconds it lasts: written
/// before the thread starts.
static EXIT_START: AtomicU64 = AtomicU64::new(0);
static EXIT_AFTER_S: AtomicU64 = AtomicU64::new(0);
/// Whether the last look before the line, and before the restart, found the file.
static FOUND: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];

fn reg_read(offset: usize) -> u32 {
    // SAFETY: the window maps the block's page at REGS_AT as device memory, read and write;
    // `offset` is one of the PL061's registers within it, 32-bit aligned.
    unsafe { mmio::read32(REGS_AT + offset) }
}

fn reg_write(offset: usize, value: u32) {
    // SAFETY: as for `reg_read`.
    unsafe { mmio::write32(REGS_AT + offset, value) }
}

/// The registers GPIODIR, GPIOIS, GPIOIEV and GPIOIE as the firmware left them.
struct Found {
    dir: u32,
    is: u32,
    iev: u32,
    ie: u32,
}

/// The block's interrupts masked, the button's pin an input that detects the rising edge, every
/// pending edge cleared, then the interrupt of the button's pin enabled alone: nothing else the
/// firmware left in GPIOIE stays enabled. The other pins keep their direction and detection.
fn set_up() -> Found {
    let found = Found {
        dir: reg_read(GPIODIR),
        is: reg_read(GPIOIS),
        iev: reg_read(GPIOIEV),
        ie: reg_read(GPIOIE),
    };
    reg_write(GPIOIE, 0);
    reg_write(GPIODIR, input(found.dir));
    let c = rising_edge(Config {
        is: found.is,
        ibe: reg_read(GPIOIBE),
        iev: found.iev,
    });
    reg_write(GPIOIS, c.is);
    reg_write(GPIOIBE, c.ibe);
    reg_write(GPIOIEV, c.iev);
    reg_write(GPIOIC, CLEAR_ALL);
    reg_write(GPIOIE, ENABLE);
    found
}

fn main(_: u64) -> u64 {
    let Ok(mut s) = rt::startup() else {
        return NO_START_DATA;
    };
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let args = ServiceArgs::read(s.args()).ok();
    let level = sys::thread_info(&s.thread).map_or(1, |info| info.base);
    let Ok(channel) = sys::channel_create(1) else {
        return NOT_REGISTERED;
    };
    let Ok(mut got) = rt::service::register(&s.parent, &channel) else {
        return NOT_REGISTERED;
    };
    // A record with neither (the stand on QEMU) has no button to watch.
    let device = match (got.take::<Interrupt>("irq"), got.take::<Memory>("regs")) {
        (Ok(irq), Ok(regs)) => Some((irq, regs)),
        (Err(_), Err(_)) => None,
        _ => return NOT_REGISTERED,
    };
    let exit = match args.as_ref().and_then(|a| exit_after_s(a.own)) {
        Some(after) => match Exit::start(&s, &channel, level, after) {
            Some(exit) => Some(exit),
            // No way out of the mode: the service ends and init starts it again, or reports it.
            None => return NO_EXIT_TIMER,
        },
        None => None,
    };
    let irq = match device {
        Some((irq, regs)) => {
            if sys::mem_map(
                &s.process,
                &regs,
                0,
                PAGE as u64,
                REGS_AT,
                Access::ReadWrite,
            )
            .is_err()
            {
                return NOT_MAPPED;
            }
            let found = set_up();
            // The line opens once the pin is set up.
            let _ = sys::irq_ack(&irq);
            rt::println!(
                "power: watching pin {} of the GPIO block (found dir {:#x} is {:#x} iev {:#x} ie {:#x})",
                power::PIN,
                found.dir,
                found.is,
                found.iev,
                found.ie
            );
            Some((irq, regs))
        }
        None => {
            rt::println!("power: no button");
            None
        }
    };
    let mut button = Button {
        parent: &s.parent,
        device: irq,
        asked: false,
        exit,
    };
    let config = ServiceConfig {
        issued: 0,
        heartbeat: Some(Heartbeat {
            to: &s.parent,
            period_ns: args.map_or(0, |a| a.period_ns),
            priority: level,
        }),
    };
    let _ = rt::service::run::<Button, 1, 0>(&channel, &mut button, config);
    STOPPED
}

/// SHUTDOWN with `kind` to init; true when init took it.
fn ask(parent: &Handle<Channel>, kind: u32) -> bool {
    let mut w = Writer::new();
    let ask = ShutdownAsk { kind, flags: 0 };
    let written = Header::new(Method::Shutdown.number(), proto_init::VERSION)
        .write(&mut w)
        .and_then(|()| ask.write(&mut w));
    if written.is_err() {
        return false;
    }
    let reply = sys::send(parent, w.as_bytes()).map(|reply| {
        let mut buffer = [0; abi::MESSAGE_MAX];
        Reader::new(reply.bytes(&mut buffer)).u32()
    });
    reply == Ok(Ok(Status::Ok.code()))
}

/// `s` seconds after `start`, in ns of the monotonic clock.
fn at(start: u64, s: u64) -> u64 {
    start.saturating_add(s.saturating_mul(NS_PER_S))
}

/// What the loop of the service does next about the end of the mode.
#[derive(Clone, Copy)]
enum Step {
    Warn,
    Reset,
    /// init refused: it is asked again.
    Retry,
    Done,
}

/// The end of the mode as the loop of the service holds it.
struct Exit {
    /// The handle with the label of the timer; it lives as long as the timer does.
    _view: Handle<Channel>,
    timer: Handle<Timer>,
    start: u64,
    warn: u64,
    reset: u64,
    step: Step,
}

impl Exit {
    /// Arms the timer on the service's `channel` and starts the thread that looks for the file;
    /// `None` when either could not be made.
    fn start(
        s: &rt::startup::Startup,
        channel: &Handle<Channel>,
        level: u8,
        after_s: u64,
    ) -> Option<Exit> {
        let view = sys::handle_label(channel, Rights::RECEIVE, EXIT_LABEL, level).ok()?;
        let timer = sys::timer_create(&view, level).ok()?;
        let start = sys::clock_now().ok()?;
        let (warn, reset) = exit_times(after_s);
        sys::timer_set(&timer, at(start, warn)).ok()?;
        EXIT_START.store(start, Ordering::Relaxed);
        EXIT_AFTER_S.store(after_s, Ordering::Relaxed);
        start_look(s).then_some(Exit {
            _view: view,
            timer,
            start,
            warn,
            reset,
            step: Step::Warn,
        })
    }

    fn arm(&self, due: u64) {
        if let Err(error) = sys::timer_set(&self.timer, due) {
            rt::println!("power: the timer of the restart is not set: {error:?}");
        }
    }

    /// The timer of the exit expired.
    fn expired(&mut self, parent: &Handle<Channel>) {
        let look = |i: usize| {
            if FOUND[i].load(Ordering::Acquire) {
                Look::Found
            } else {
                Look::NotFound
            }
        };
        let answer = match self.step {
            Step::Warn => Some(look(0)),
            Step::Reset => Some(look(1)),
            Step::Retry => None,
            Step::Done => return,
        };
        if answer.is_some_and(cancels) {
            rt::println!("power: {STAY_FILE} is there, no restart");
            self.step = Step::Done;
            return;
        }
        if let Step::Warn = self.step {
            let left = self.reset - self.warn;
            rt::println!(
                "power: the system restarts in {left} s; touch {STAY_FILE} within {} s to cancel",
                left.saturating_sub(LOOK_AHEAD_S)
            );
            self.step = Step::Reset;
            self.arm(at(self.start, self.reset));
            return;
        }
        if let Step::Reset = self.step {
            rt::println!("power: the mode ends, the system restarts");
        }
        if ask(parent, SHUTDOWN_RESET) {
            self.step = Step::Done;
        } else {
            rt::println!("power: SHUTDOWN refused");
            self.step = Step::Retry;
            let next = sys::clock_now().unwrap_or(0).saturating_add(RETRY_NS);
            self.arm(next);
        }
    }
}

/// Starts the thread that looks for the file; false when it could not be made or started.
fn start_look(s: &rt::startup::Startup) -> bool {
    // SAFETY: the stack and the message buffer are the thread's own, and the thread never ends
    // but with the process.
    let made = EXIT_STACK.guard(&s.process).and_then(|top| unsafe {
        sys::thread_create(
            &s.process,
            look_thread,
            top,
            s.parent.raw().0,
            EXIT_LEVEL,
            abi::Policy::Fifo,
            abi::INIT_MSGBUF as usize + PAGE,
        )
    });
    let started = made.and_then(|thread| {
        let started = sys::thread_start(&thread);
        core::mem::forget(thread);
        started
    });
    if let Err(error) = started {
        rt::println!("power: no thread that looks for {STAY_FILE}: {error:?}");
        return false;
    }
    true
}

/// Waits until `due` (ns of the monotonic clock).
fn wait_until(channel: &Handle<Channel>, timer: &Handle<Timer>, due: u64) {
    while sys::clock_now().is_ok_and(|now| now < due) {
        if sys::timer_set(timer, due).is_err() {
            return;
        }
        let _ = sys::receive(channel);
    }
}

/// Whether `STAY_FILE` is there, through the session of the looks, made at the first one.
fn look(parent: &Handle<Channel>, files: &mut Option<Files>) -> Look {
    if cfg!(feature = "probe-hung-files") {
        // A file service that never answers: a wait on a channel that nothing reaches.
        let silent = sys::channel_create_wait(EXIT_LEVEL).expect("the channel of the probe");
        loop {
            let _ = sys::receive(&silent);
        }
    }
    // A session that failed is made again, once: the file service may have been restarted
    // since the session was made.
    for _ in 0..2 {
        if files.is_none() {
            *files = Files::connect(parent).ok();
        }
        let Some(session) = files else {
            continue;
        };
        match session.open(STAY_FILE, proto_fs::READ_ONLY) {
            Ok(fd) => {
                let _ = session.close(fd);
                return Look::Found;
            }
            Err(Status::Unknown(proto_fs::NO_ENTRY)) => return Look::NotFound,
            Err(_) => *files = None,
        }
    }
    Look::NotFound
}

extern "C" fn look_thread(parent: u64) -> ! {
    let parent = core::mem::ManuallyDrop::new(Handle::<Channel>::from_raw(abi::Handle(parent)));
    let channel = sys::channel_create_wait(EXIT_LEVEL).expect("the channel of the looks");
    let timer = sys::timer_create(&channel, EXIT_LEVEL).expect("the timer of the looks");
    let start = EXIT_START.load(Ordering::Relaxed);
    let (warn, reset) = exit_times(EXIT_AFTER_S.load(Ordering::Relaxed));
    let mut files = None;
    // The session is made now, while the system is young.
    let _ = look(&parent, &mut files);
    for (i, due) in [warn, reset].into_iter().enumerate() {
        wait_until(
            &channel,
            &timer,
            at(start, due.saturating_sub(LOOK_AHEAD_S)),
        );
        let found = look(&parent, &mut files) == Look::Found;
        FOUND[i].store(found, Ordering::Release);
    }
    loop {
        let _ = sys::receive(&channel);
    }
}

/// The service: init's channel, the binding of the line and whether init was asked.
struct Button<'a> {
    parent: &'a rt::Handle<Channel>,
    /// The line of the button and its window, which stays mapped for the service's life.
    device: Option<(rt::Handle<Interrupt>, rt::Handle<Memory>)>,
    asked: bool,
    /// The end of the mode, in the modes below the normal one.
    exit: Option<Exit>,
}

impl Button<'_> {
    /// An interrupt of the line (spec 9): the kernel masked it at delivery. The pin's status is
    /// cleared at the device first, then the line opens again [G26].
    fn interrupt(&mut self) {
        let Some((irq, _)) = &self.device else {
            return;
        };
        let button = pressed(reg_read(GPIOMIS));
        if button {
            reg_write(GPIOIC, MASK);
            // The store reaches the device before the line opens again.
            let _ = reg_read(GPIOMIS);
        }
        let _ = sys::irq_ack(irq);
        if !button || self.asked {
            return;
        }
        rt::println!("power: button");
        if ask(self.parent, SHUTDOWN_OFF) {
            self.asked = true;
        } else {
            rt::println!("power: SHUTDOWN refused");
        }
    }
}

impl Service<0> for Button<'_> {
    const VERSION: u16 = 1;
    const METHODS: &'static [u16] = &[];
    type Data = ();

    fn request(&mut self, _: &mut Session<(), 0>, _: &mut Request<'_>) -> Answer {
        Answer::Status(Status::UnknownMethod)
    }

    fn notification(&mut self, n: Notice) {
        match (n.source, &mut self.exit) {
            (Source::Interrupt, _) => self.interrupt(),
            (Source::Timer, Some(exit)) if n.label == EXIT_LABEL => exit.expired(self.parent),
            _ => {}
        }
    }
}
