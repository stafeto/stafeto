// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The service of the power button: it maps the page of the PL061 GPIO block (window `regs`),
//! makes pin 3 an input that detects the rising edge, enables that pin's interrupt alone (GPIOIE is written whole) and waits for the binding
//! `irq`. On the interrupt it clears the edge (GPIOIC), prints `power: button` and asks init to
//! stop the system with SHUTDOWN, kind off, once. The guest cannot tell a request to reboot from
//! a request to stop, so the answer to the button is always the power-off (`power` of
//! `proto_init`). The service is a native one of init's table: init answers SHUTDOWN only to the
//! record named `power`.
//!
//! The end of the safe mode: in the modes below the normal one (`init::safe`) the arguments of the
//! record name the seconds after which the machine restarts. A thread of its own waits them out,
//! says so a minute before and asks init for SHUTDOWN reset, unless the file `/run/stay-safe` is
//! there. The thread alone uses the file service: the button and the heartbeat never wait for it,
//! and a file service that fails does not cancel the restart.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU64, Ordering};

use abi::{Access, Source};
use power::{
    CLEAR_ALL, Config, ENABLE, GPIODIR, GPIOIBE, GPIOIC, GPIOIE, GPIOIEV, GPIOIS, GPIOMIS, Look,
    MASK, PAGE, STAY_FILE, cancels, exit_after_s, exit_times, input, pressed, rising_edge,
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

/// The level of the thread of the exit: that of the power service's other patient thread, below
/// every program of the shell.
const EXIT_LEVEL: u8 = levels::POWER_POLL.level;
/// The time between two requests that init refused.
const RETRY_NS: u64 = 10_000_000_000;
const NS_PER_S: u64 = 1_000_000_000;
static EXIT_STACK: rt::Stack<{ 16 * 1024 }> = rt::Stack::new();
static EXIT_AFTER_S: AtomicU64 = AtomicU64::new(0);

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
    if let Some(after) = args.as_ref().and_then(|a| exit_after_s(a.own))
        && !start_exit(&s, after)
    {
        // No way out of the mode: the service ends and init starts it again, or reports it.
        return NO_EXIT_TIMER;
    }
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

/// Starts the thread that ends the mode after `after_s` seconds; false when it could not be made
/// or started.
fn start_exit(s: &rt::startup::Startup, after_s: u64) -> bool {
    EXIT_AFTER_S.store(after_s, Ordering::Relaxed);
    // SAFETY: the stack and the message buffer are the thread's own, and the thread never ends
    // but with the process.
    let made = unsafe {
        sys::thread_create(
            &s.process,
            exit_thread,
            EXIT_STACK.top(),
            s.parent.raw().0,
            EXIT_LEVEL,
            abi::Policy::Fifo,
            abi::INIT_MSGBUF as usize + PAGE,
        )
    };
    let started = made.and_then(|thread| {
        let started = sys::thread_start(&thread);
        core::mem::forget(thread);
        started
    });
    if let Err(error) = started {
        rt::println!("power: no thread that ends the mode: {error:?}");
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

/// Whether `STAY_FILE` is there, through a session made at the first look.
fn look(parent: &Handle<Channel>, files: &mut Option<Files>) -> Look {
    if cfg!(feature = "probe-lost-files") {
        return Look::NotFound;
    }
    if files.is_none() {
        *files = Files::connect(parent).ok();
    }
    let Some(files) = files else {
        return Look::NotFound;
    };
    match files.open(STAY_FILE, proto_fs::READ_ONLY) {
        Ok(fd) => {
            let _ = files.close(fd);
            Look::Found
        }
        Err(_) => Look::NotFound,
    }
}

extern "C" fn exit_thread(parent: u64) -> ! {
    let parent = core::mem::ManuallyDrop::new(Handle::<Channel>::from_raw(abi::Handle(parent)));
    let channel = sys::channel_create_wait(EXIT_LEVEL).expect("the channel of the exit");
    let timer = sys::timer_create(&channel, EXIT_LEVEL).expect("the timer of the exit");
    let after = EXIT_AFTER_S.load(Ordering::Relaxed);
    let (warn, reset) = exit_times(after);
    let start = sys::clock_now().unwrap_or(0);
    let at = |s: u64| start.saturating_add(s.saturating_mul(NS_PER_S));
    let mut files = None;
    // The session is made now, while the system is young.
    let _ = look(&parent, &mut files);
    wait_until(&channel, &timer, at(warn));
    let mut cancelled = cancels(look(&parent, &mut files));
    if !cancelled {
        rt::println!(
            "power: the system restarts in {} s; touch {STAY_FILE} to cancel",
            reset - warn
        );
        wait_until(&channel, &timer, at(reset));
        cancelled = cancels(look(&parent, &mut files));
    }
    if cancelled {
        rt::println!("power: {STAY_FILE} is there, no restart");
    } else {
        rt::println!("power: the mode ends, the system restarts");
        while !ask(&parent, SHUTDOWN_RESET) {
            rt::println!("power: SHUTDOWN refused");
            let next = sys::clock_now().unwrap_or(0).saturating_add(RETRY_NS);
            wait_until(&channel, &timer, next);
        }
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
        if n.source == Source::Interrupt {
            self.interrupt();
        }
    }
}
