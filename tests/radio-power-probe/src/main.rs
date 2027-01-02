// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The clients of `radio-power` on QEMU (`cargo xtask radio-power`). The name of a record says
//! which line its sessions get, and its argument what it does:
//!
//! - `main` (the record `bthci`): the rows of the time, the one holder, the end of a session and
//!   the restart of the service;
//! - `drop` (the record `wlan`): ends while its line rises;
//! - `other` (a record of neither name): is refused.
//!
//! With the arguments `board` and `agent` the records run the probe of the board (`board.rs`).
//!
//! Each row prints `radio-power-probe: <row> ok`; a failed one says what came and ends the
//! program. The levels of the lines are in the lines of the service.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod board;

#[cfg(target_os = "none")]
mod program {
    use proto_init::ServiceArgs;
    use proto_radio::{BUSY, NAME, NOT_ALLOWED, RAISE, VERSION};
    use proto_wire::{Header, Reader, Status, Writer};
    use rt::handle::{Channel, Resource};
    use rt::{Handle, sys, time};

    rt::entry!(main);

    /// A RAISE with `word` after the header, and its status; None when the service did not
    /// answer.
    fn raise(session: &Handle<Channel>, word: Option<u32>) -> Option<Status> {
        let mut w = Writer::new();
        w.bytes(&Header::new(RAISE, VERSION).bytes()).ok()?;
        if let Some(word) = word {
            w.u32(word).ok()?;
        }
        let reply = sys::send(session, w.as_bytes()).ok()?;
        let mut buffer = [0; abi::MESSAGE_MAX];
        let mut r = Reader::new(reply.bytes(&mut buffer));
        Some(Status::from_code(r.u32().ok()?))
    }

    fn now_ns() -> u64 {
        time::ticks_to_ns(time::now())
    }

    /// Sleeps `ms`: the thread waits, so that another at its level runs.
    fn pause_ms(ms: u64) {
        let sleep = || {
            let channel = sys::channel_create(1)?;
            let timer = sys::timer_create(&channel, 1)?;
            sys::timer_set(&timer, now_ns() + ms * 1_000_000)?;
            sys::receive(&channel).map(drop)
        };
        if sleep().is_err() {
            rt::println!("radio-power-probe: no sleep FAILED");
        }
    }

    fn fail(row: &str, got: impl core::fmt::Debug) -> u64 {
        rt::println!("radio-power-probe: {row} FAILED: {got:?}");
        1
    }

    fn session(parent: &Handle<Channel>) -> Option<Handle<Channel>> {
        rt::service::connect(parent, NAME).ok()
    }

    /// A RAISE that is answered once the half is ready, and no sooner than the time it takes.
    fn up(parent: &Handle<Channel>, row: &str) -> Result<Handle<Channel>, u64> {
        let until = now_ns() + 5_000_000_000;
        loop {
            let Some(s) = session(parent) else {
                return Err(fail(row, "no session"));
            };
            let from = now_ns();
            match raise(&s, None) {
                Some(Status::Ok) if now_ns() - from >= 150_000_000 => return Ok(s),
                // The end of the session before is not heard yet.
                Some(status) if status == proto_radio::code(BUSY) && now_ns() < until => {
                    pause_ms(5)
                }
                other => return Err(fail(row, (other, (now_ns() - from) / 1_000_000))),
            }
        }
    }

    fn rows(parent: &Handle<Channel>) -> Result<(), u64> {
        let first = up(parent, "raise")?;
        rt::println!("radio-power-probe: raise ok");
        match raise(&first, None) {
            Some(Status::Ok) => rt::println!("radio-power-probe: again ok"),
            other => return Err(fail("again", other)),
        }
        let Some(second) = session(parent) else {
            return Err(fail("one holder", "no session"));
        };
        match raise(&second, None) {
            Some(status) if status == proto_radio::code(BUSY) => {
                rt::println!("radio-power-probe: one holder ok")
            }
            other => return Err(fail("one holder", other)),
        }
        drop(second);
        drop(first);
        let last = up(parent, "session end")?;
        rt::println!("radio-power-probe: session end ok");
        // The service ends with both its lines up; the next instance lowers them.
        match raise(&last, Some(u32::MAX)) {
            None => {}
            other => return Err(fail("restart", other)),
        }
        drop(last);
        let after = up(parent, "restart")?;
        rt::println!("radio-power-probe: restart ok");
        drop(after);
        Ok(())
    }

    static STACK: rt::GuardedStack<{ 16 * 1024 }> = rt::GuardedStack::new();
    const BUFFER: usize = abi::INIT_MSGBUF as usize + 4096;

    extern "C" fn raiser(session: u64) -> ! {
        let session =
            core::mem::ManuallyDrop::new(Handle::<Channel>::borrowed(abi::Handle(session)));
        let _ = raise(&session, None);
        loop {
            pause_ms(1_000);
        }
    }

    /// Asks for the line and ends 60 ms later, while it rises.
    fn drop_out(s: &rt::startup::Startup, level: u8) -> u64 {
        let Some(session) = session(&s.parent) else {
            return fail("drop", "no session");
        };
        let session = session.into_raw();
        let Ok(stack) = STACK.guard(&s.process) else {
            return fail("drop", "no stack");
        };
        // SAFETY: the stack and the page of the message buffer are the thread's alone and live
        // as long as the process.
        let thread = unsafe {
            sys::thread_create(
                &s.process,
                raiser,
                stack,
                session.0,
                level,
                abi::Policy::Fifo,
                BUFFER,
            )
        };
        let Ok(thread) = thread else {
            return fail("drop", "no thread");
        };
        if sys::thread_start(&thread).is_err() {
            return fail("drop", "no start");
        }
        pause_ms(60);
        rt::println!("radio-power-probe: drop ok");
        0
    }

    fn main(_: u64) -> u64 {
        let Ok(mut s) = rt::startup() else {
            return 1;
        };
        if let Ok(console) = s.take::<Resource>("console") {
            rt::console::set(console);
        }
        let Ok(args) = ServiceArgs::read(s.args()) else {
            return 1;
        };
        let level = sys::thread_info(&s.thread).map_or(1, |info| info.base);
        if args.own == b"agent" {
            let period_ns = args.period_ns;
            return crate::board::agent(s, period_ns, level);
        }
        match args.own {
            b"board" => crate::board::drive(&s.parent),
            b"drop" => drop_out(&s, level),
            b"other" => match session(&s.parent).map(|session| raise(&session, None)) {
                Some(Some(status)) if status == proto_radio::code(NOT_ALLOWED) => {
                    rt::println!("radio-power-probe: no mark ok");
                    0
                }
                other => fail("no mark", other),
            },
            _ => match rows(&s.parent) {
                Ok(()) => {
                    rt::println!("radio-power-probe: done, 0 failures");
                    0
                }
                Err(code) => code,
            },
        }
    }
}

#[cfg(not(target_os = "none"))]
fn main() {}
