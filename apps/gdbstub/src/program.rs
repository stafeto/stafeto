// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls of the program: its two threads over [`gdbstub::session`].

use crate::open;

use crate::open::Opened;
use core::cell::Cell;
use core::ffi::{c_char, c_int, c_void};
use gdbstub::line;
use gdbstub::serial::{self, Idle, Line, Options};
use gdbstub::session::Session;
use gdbstub::target::Stub;
use libc_ffi as c;
use rt::handle::{Channel, Handle};
use rt::sys::{self, Received};

#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

/// The level of the channel the line and the notices come to.
const LEVEL: u8 = 1;

const USAGE: &str = "usage: gdbstub [--serial] [--idle SECONDS] PID\n";

const NANOS: u64 = 1_000_000_000;

fn errno() -> i32 {
    c::errno()
}

fn write(fd: c_int, bytes: &[u8]) -> bool {
    line::write_all(
        |part| {
            // SAFETY: the part is readable for its length.
            let n = unsafe { c::write(fd, part.as_ptr(), part.len()) };
            usize::try_from(n).map_err(|_| errno())
        },
        bytes,
    )
}

fn complain(text: &str) {
    write(2, b"gdbstub: ");
    write(2, text.as_bytes());
    write(2, b"\n");
}

/// The input thread: its argument is the value of the channel's handle,
/// which the main thread holds for the program's life.
unsafe extern "C" fn input(channel: *mut c_void) -> *mut c_void {
    let channel = Handle::<Channel>::borrowed(rt::abi::Handle(channel as u64));
    line::pump(
        |piece| {
            // SAFETY: the piece is writable for its length.
            let n = unsafe { c::read(0, piece.as_mut_ptr(), piece.len()) };
            usize::try_from(n).map_err(|_| errno())
        },
        |piece| sys::send(&channel, piece).is_ok(),
    );
    core::ptr::null_mut()
}

/// The command line.
///
/// # Safety
/// `argv` holds `argc` NUL-terminated strings.
unsafe fn options(argc: isize, argv: *mut *mut c_char) -> Option<Options> {
    let count = usize::try_from(argc).ok()?;
    serial::parse((1..count).map(|i| {
        // SAFETY: the caller's promise.
        let word = unsafe { core::ffi::CStr::from_ptr(*argv.add(i)) };
        word.to_str().unwrap_or("")
    }))
}

fn serve(opened: Opened, channel: &Handle<Channel>, options: Options) -> Result<(), &'static str> {
    let mut name = [0; proto_process::NAME_LEN];
    let len = opened.name().len();
    name[..len].copy_from_slice(opened.name());
    let mut session =
        Session::attach(Stub::new(opened.calls, &name[..len])).map_err(|e| match e {
            rt::abi::Error::WouldBlock => "the program did not stop, a CPU did not answer",
            _ => "the program cannot be stopped",
        })?;
    if options.serial {
        session.keep_acks();
        // The terminal maps no newline now.
        write(2, b"gdbstub: attached\r\n");
    } else {
        complain("attached");
    }
    let timer = sys::timer_create(channel, LEVEL).map_err(|_| "no timer")?;
    let mut idle = Idle::new(options.idle * NANOS);
    let mut armed = None;
    let mut thread = 0;
    let raw = channel.raw().0 as usize as *mut c_void;
    // SAFETY: the start routine and its argument live as long as the process.
    if unsafe { c::pthread_create(&mut thread, core::ptr::null(), Some(input), raw) } != 0 {
        return Err("no thread for the input");
    }
    let lost = Cell::new(false);
    let mut link = |bytes: &[u8]| {
        if !write(1, bytes) {
            lost.set(true);
        }
    };
    while !session.done() {
        let now = sys::clock_now().map_err(|_| "no clock")?;
        let end = idle.see(now, session.stub.running, session.packets());
        if end.is_some_and(|end| now >= end) {
            session.hang_up();
            return Err("no packets for the idle limit, the program runs on");
        }
        if end != armed {
            match end {
                Some(end) => sys::timer_set(&timer, end),
                None => sys::timer_cancel(&timer),
            }
            .map_err(|_| "no timer")?;
            armed = end;
        }
        let received = match sys::receive(channel) {
            // A signal whose handler came back.
            Err(rt::abi::Error::Interrupted) => continue,
            received => received.map_err(|_| "the channel of the session is gone")?,
        };
        match received {
            // The loop's top takes the time.
            Received::Notification {
                source: rt::abi::Source::Timer,
                ..
            } => armed = None,
            Received::Notification { .. } => session.notified(&mut link),
            Received::Message {
                len, words, token, ..
            } => {
                let mut piece = [0; line::PIECE];
                let len = len.min(line::PIECE);
                if len <= rt::abi::INLINE_MAX {
                    for (part, word) in piece.chunks_mut(8).zip(words) {
                        part.copy_from_slice(&word.to_le_bytes());
                    }
                } else {
                    rt::msgbuf::read(0, &mut piece[..len]);
                }
                // The input thread reads on while the piece is worked on.
                let _ = token.reply(&[]);
                if options.serial && serial::gives_up(&piece[..len], session.packets()) {
                    session.hang_up();
                    return Err("given up before a debugger spoke, the program runs on");
                }
                session.piece(&piece[..len], &mut link);
            }
        }
        if lost.get() {
            session.hang_up();
        }
    }
    Ok(())
}

#[unsafe(no_mangle)]
extern "C" fn main(argc: isize, argv: *mut *mut c_char, _envp: *mut *mut c_char) -> c_int {
    // SAFETY: the C start gives `argc` strings.
    let Some(options) = (unsafe { options(argc, argv) }) else {
        write(2, USAGE.as_bytes());
        return 2;
    };
    let done = sys::channel_create(LEVEL)
        .map_err(|_| "no channel")
        .and_then(|channel| {
            // Before the session stops the program; its drop puts the mode
            // back before the last line is written.
            let _line = options.serial.then(Line::open).transpose()?;
            let opened = open::open(options.pid, &channel)?;
            serve(opened, &channel, options)
        });
    match done {
        Ok(()) => 0,
        Err(text) => {
            complain(text);
            1
        }
    }
}
