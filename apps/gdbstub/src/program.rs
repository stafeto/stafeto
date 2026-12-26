// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls of the program: its two threads over [`gdbstub::session`].

use crate::open::{self, Opened};
use crate::start::{self, Started};
use core::cell::Cell;
use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use gdbstub::Kernel;
use gdbstub::kernel::Calls;
use gdbstub::line;
use gdbstub::options::{self, Options, Program};
use gdbstub::output::{self, Pipe};
use gdbstub::serial::{self, Idle, Line};
use gdbstub::session::{Forward, NotAtEntry, Session, run_to_entry};
use gdbstub::target::Stub;
use libc_ffi as c;
use rt::abi::{MESSAGE_MAX, Rights};
use rt::handle::{Channel, Handle, Timer};
use rt::sys::{self, Received};

#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

/// The level of the channel the line and the notices come to.
const LEVEL: u8 = 1;

const USAGE: &str = "usage: gdbstub [--serial] [--idle SECONDS] PID\n       \
                     gdbstub [--serial] [--idle SECONDS] [--root] -- PROGRAM [ARGS]\n";

/// The time a started program has to reach its first instruction.
const TO_ENTRY: u64 = 10 * NANOS;

const NANOS: u64 = 1_000_000_000;

/// The label of the handle the output thread sends through.
const OUTPUT: u64 = 1;

const SIGHUP: c_int = 1;
const SIGPIPE: c_int = 13;

// The drain ahead of a reply takes a full pipe.
const _: () = assert!(gdbproto::DRAIN_MAX == proto_pipe::CAPACITY);

unsafe extern "C" {
    fn signal(number: c_int, handler: extern "C" fn(c_int)) -> usize;
    fn _exit(status: c_int) -> !;
}

/// The number of a send that the channel of the session refused.
const EPIPE: i32 = 32;
/// Set when the session is over.
static SERVED: AtomicBool = AtomicBool::new(false);

fn errno() -> i32 {
    c::errno()
}

pub fn write(fd: c_int, bytes: &[u8]) -> bool {
    line::write_all(
        |part| {
            // SAFETY: the part is readable for its length.
            let n = unsafe { c::write(fd, part.as_ptr(), part.len()) };
            usize::try_from(n).map_err(|_| errno())
        },
        bytes,
    )
}

pub fn complain(text: &str) {
    write(2, b"gdbstub: ");
    write(2, text.as_bytes());
    write(2, b"\n");
}

/// The input thread: its argument is the value of the channel's handle,
/// which the main thread holds for the program's life.
unsafe extern "C" fn input(channel: *mut c_void) -> *mut c_void {
    let channel = Handle::<Channel>::borrowed(rt::abi::Handle(channel as u64));
    let done = line::pump(
        |piece| {
            // SAFETY: the piece is writable for its length.
            let n = unsafe { c::read(0, piece.as_mut_ptr(), piece.len()) };
            usize::try_from(n).map_err(|_| errno())
        },
        |piece| match sys::send(&channel, piece) {
            Ok(_) => Ok(()),
            Err(rt::abi::Error::Interrupted) => Err(line::EINTR),
            Err(_) => Err(EPIPE),
        },
    );
    // After the session the channel closes under the thread: nothing to say.
    if done.is_err() && !SERVED.load(Ordering::Acquire) {
        complain("the session takes no more input, the line is not read");
    }
    core::ptr::null_mut()
}

/// The reading end of the program's pipe, for the output thread.
static OUTPUT_FD: AtomicI32 = AtomicI32::new(-1);

/// The output thread: it says that the pipe has something to read, and waits
/// for the answer, which an empty one asks to go on. It reads nothing. Its
/// argument is the value of its handle of the channel.
unsafe extern "C" fn output_ready(channel: *mut c_void) -> *mut c_void {
    let channel = Handle::<Channel>::borrowed(rt::abi::Handle(channel as u64));
    let fd = OUTPUT_FD.load(Ordering::Acquire);
    loop {
        output::readable(fd, -1);
        match sys::send(&channel, &[]) {
            Ok(reply) => {
                let mut buffer = [0; MESSAGE_MAX];
                if !reply.bytes(&mut buffer).is_empty() {
                    break;
                }
            }
            Err(rt::abi::Error::Interrupted) => {}
            Err(_) => break,
        }
    }
    core::ptr::null_mut()
}

/// The command line.
///
/// # Safety
/// `argv` holds `argc` NUL-terminated strings.
unsafe fn options(argc: isize, argv: *mut *mut c_char) -> Option<Options> {
    let count = usize::try_from(argc).ok()?;
    options::parse((1..count).map(|i| {
        // SAFETY: the caller's promise.
        let word = unsafe { core::ffi::CStr::from_ptr(*argv.add(i)) };
        word.to_str().unwrap_or("")
    }))
}

/// The session on the program, which stands: one the stub started stands at
/// its first instruction.
fn begin(
    opened: Opened,
    channel: &Handle<Channel>,
    timer: &Handle<Timer>,
    started: Option<&Started>,
) -> Result<Session<Calls>, &'static str> {
    let mut name = [0; proto_process::NAME_LEN];
    let len = opened.name().len();
    name[..len].copy_from_slice(opened.name());
    let mut stub = Stub::new(opened.calls, &name[..len]);
    if let Some(started) = started {
        stub.started = true;
        stub.kernel.started = Some(started.pid);
        stub.kernel.pipe = Some(Pipe::new(started.output));
        if let Err(why) = to_entry(&mut stub, channel, timer, started) {
            // Before the session closes with the stub.
            let _ = stub.kernel.kill();
            return Err(why);
        }
    }
    Session::attach(stub).map_err(|e| match e {
        rt::abi::Error::WouldBlock => "the program did not stop, a CPU did not answer",
        _ => "the program cannot be stopped",
    })
}

/// Runs the loader of a started program up to its first instruction.
fn to_entry(
    stub: &mut Stub<Calls>,
    channel: &Handle<Channel>,
    timer: &Handle<Timer>,
    started: &Started,
) -> Result<(), &'static str> {
    const NO: &str = "no timer";
    let end = sys::clock_now().map_err(|_| "no clock")? + TO_ENTRY;
    sys::timer_set(timer, end).map_err(|_| NO)?;
    let release = || {
        let _ = posix_abi::process::kill(started.pid, proto_process::SIGCONT.into());
    };
    let wait = || match sys::receive(channel) {
        Ok(Received::Notification {
            source: rt::abi::Source::Timer,
            ..
        }) => false,
        Ok(_) => true,
        Err(error) => error == rt::abi::Error::Interrupted,
    };
    let done = run_to_entry(stub, started.entry, release, wait);
    // A failure to cancel says nothing about the program.
    let _ = sys::timer_cancel(timer);
    done.map_err(|why| match why {
        NotAtEntry::Ended => "the program ended before its first instruction",
        NotAtEntry::Faulted => "the program faulted before its first instruction",
        NotAtEntry::Late => "the program did not reach its first instruction in time",
        NotAtEntry::Refused(_) => "the program cannot be run to its first instruction",
    })
}

fn serve(
    session: &mut Session<Calls>,
    channel: &Handle<Channel>,
    timer: &Handle<Timer>,
    options: Options,
    output: Option<c_int>,
) -> Result<(), &'static str> {
    if options.serial {
        session.keep_acks();
        // The terminal maps no newline now.
        write(2, b"gdbstub: attached\r\n");
    } else {
        complain("attached");
    }
    let mut idle = Idle::new(options.idle * NANOS);
    let mut armed = None;
    let mut thread = 0;
    let raw = channel.raw().0 as usize as *mut c_void;
    // SAFETY: the start routine and its argument live as long as the process.
    if unsafe { c::pthread_create(&mut thread, core::ptr::null(), Some(input), raw) } != 0 {
        return Err("no thread for the input");
    }
    // The thread's own handle, which tells its messages from the line's.
    let labelled = match output {
        Some(fd) => {
            OUTPUT_FD.store(fd, Ordering::Release);
            let handle = sys::handle_label(channel, Rights::SEND, OUTPUT, LEVEL)
                .map_err(|_| "no handle for the program's output")?;
            let raw = handle.raw().0 as usize as *mut c_void;
            // SAFETY: the start routine and its argument live as long as the
            // process.
            if unsafe { c::pthread_create(&mut thread, core::ptr::null(), Some(output_ready), raw) }
                != 0
            {
                return Err("no thread for the program's output");
            }
            Some(handle)
        }
        None => None,
    };
    // The handle stays open for the thread.
    core::mem::forget(labelled);
    let mut held = None;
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
            let why = if session.ends_with_the_line() {
                "no packets for the idle limit, the program is ended"
            } else {
                "no packets for the idle limit, the program runs on"
            };
            session.hang_up();
            return Err(why);
        }
        if end != armed {
            match end {
                Some(end) => sys::timer_set(timer, end),
                None => sys::timer_cancel(timer),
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
                label: OUTPUT,
                token,
                ..
            } => match session.forward(&mut link) {
                Forward::Sent => {
                    let _ = token.reply(&[]);
                }
                // Answered at the next resume.
                Forward::Held => held = Some(token),
                Forward::Over => {
                    let _ = token.reply(&[1]);
                }
            },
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
                    let why = if session.ends_with_the_line() {
                        "given up before a debugger spoke, the program is ended"
                    } else {
                        "given up before a debugger spoke, the program runs on"
                    };
                    session.hang_up();
                    return Err(why);
                }
                session.piece(&piece[..len], &mut link);
            }
        }
        if lost.get() {
            session.hang_up();
        }
        if session.stub.running
            && let Some(token) = held.take()
        {
            let _ = token.reply(&[]);
        }
    }
    Ok(())
}

/// Passes the output of a program the debugger left to standard error, until
/// no writer of the pipe is left. What standard error takes no more is read
/// all the same, so that the program goes on.
fn copy_on(fd: c_int) {
    let mut pipe = Pipe::new(fd);
    let mut piece = [0; line::PIECE];
    loop {
        output::readable(fd, -1);
        match pipe.take(&mut piece) {
            Some(n) => {
                write(2, &piece[..n]);
            }
            None => break,
        }
    }
}

/// Nothing: a signal of a lost line must not end the stub that passes output
/// on.
extern "C" fn stay(_signal: c_int) {}

/// The whole of one session, on a program that runs or on `started`.
fn run(pid: u32, options: Options, started: Option<&Started>) -> Result<(), &'static str> {
    let output = started.map(|started| started.output);
    // A write to a line that was lost gives its error to the writer, which
    // ends the session and leaves the program its pipe. The program was
    // started before this and keeps its own action.
    // SAFETY: the handler does nothing.
    unsafe { signal(SIGPIPE, stay) };
    let ready = (|| {
        let channel = sys::channel_create(LEVEL).map_err(|_| "no channel")?;
        let timer = sys::timer_create(&channel, LEVEL).map_err(|_| "no timer")?;
        // Before the session stops the program; its drop puts the mode back
        // before the last line is written.
        let line = options.serial.then(Line::open).transpose()?;
        let opened = open::open(pid, &channel)?;
        let session = begin(opened, &channel, &timer, started)?;
        Ok::<_, &'static str>((session, line, timer, channel))
    })();
    let (mut session, line, timer, channel) = match ready {
        Ok(ready) => ready,
        Err(why) => {
            if let Some(started) = started {
                let _ = posix_abi::process::kill(started.pid, proto_process::SIGKILL.into());
                start::show(started.output);
            }
            return Err(why);
        }
    };
    let done = serve(&mut session, &channel, &timer, options, output);
    SERVED.store(true, Ordering::Release);
    if done.is_err() {
        session.hang_up();
    }
    let Some(fd) = output.filter(|_| session.leaves_output()) else {
        return done;
    };
    // SAFETY: the handler does nothing.
    unsafe { signal(SIGHUP, stay) };
    // The session closes, and the program runs on.
    drop(session);
    drop(line);
    // Said now: the program may go on for long.
    if let Err(why) = done {
        complain(why);
        copy_on(fd);
        // SAFETY: the process ends here, the complaint is out.
        unsafe { _exit(1) };
    }
    copy_on(fd);
    Ok(())
}

#[unsafe(no_mangle)]
extern "C" fn main(argc: isize, argv: *mut *mut c_char, _envp: *mut *mut c_char) -> c_int {
    // SAFETY: the C start gives `argc` strings.
    let Some(options) = (unsafe { options(argc, argv) }) else {
        write(2, USAGE.as_bytes());
        return 2;
    };
    // The child is made first, while the stub has one thread and no mapping
    // of a session.
    let started = match options.program {
        Program::Pid(_) => Ok(None),
        // SAFETY: the C start's list ends with a null pointer, and `at`
        // counts words after the first.
        Program::Start { at, root } => unsafe { start::start(argv.add(1 + at), root) }.map(Some),
    };
    let done = started.and_then(|started| {
        let pid = match (options.program, &started) {
            (Program::Pid(pid), _) => pid,
            (_, Some(started)) => started.pid as u32,
            _ => return Err("no program"),
        };
        run(pid, options, started.as_ref())
    });
    match done {
        Ok(()) => 0,
        Err(text) => {
            complain(text);
            1
        }
    }
}
