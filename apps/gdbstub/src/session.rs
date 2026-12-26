// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! One session of the debugger: the bytes of its line and the notices of the
//! kernel, in turn, on one thread.

use crate::target::Stub;
use crate::{Kernel, event};
use abi::Error;
use gdbproto::{Registers, Server, Stop, Target};

/// What became of a piece of the program's output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forward {
    /// The debugger has what waited.
    Sent,
    /// The program stands: the pipe keeps its output.
    Held,
    /// No more output comes.
    Over,
}

pub struct Session<K> {
    server: Server,
    pub stub: Stub<K>,
}

/// The STOPs asked before the stub gives up. Each of them waits in the kernel
/// until its limit for the CPUs that run the program.
pub const STOP_TRIES: u32 = 3;

/// What the debugger reads when a running program does not stop.
const NOT_STOPPED: &[u8] =
    b"gdbstub: the program did not stop, a CPU did not answer. Press Ctrl-C to ask again.\n";

/// Stops the process. A CPU that did not answer in time is asked for again,
/// `STOP_TRIES` times in all.
fn stop<K: Kernel>(kernel: &mut K) -> Result<(), Error> {
    let mut done = kernel.stop();
    for _ in 1..STOP_TRIES {
        if done != Err(Error::WouldBlock) {
            break;
        }
        done = kernel.stop();
    }
    done
}

/// Why a started program did not get to its entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotAtEntry {
    /// It ended on the way.
    Ended,
    /// It faulted, or met a breakpoint of its own.
    Faulted,
    /// The time for it is over.
    Late,
    /// The kernel refused a call of the session.
    Refused(Error),
}

/// Runs a program that stands before its first instruction up to `entry`, and
/// leaves it stopped there. `release` takes off the stop that held it before
/// the session did; `wait` waits for a notice of the kernel, and says false
/// when the time is over. One that does not get there is ended while the
/// session still holds it: with the session closed it would run.
pub fn run_to_entry<K: Kernel>(
    stub: &mut Stub<K>,
    entry: u64,
    release: impl FnOnce(),
    wait: impl FnMut() -> bool,
) -> Result<(), NotAtEntry> {
    let done = up_to_entry(stub, entry, release, wait);
    if done.is_err() && !cfg!(feature = "break-gdbstub-entry-leaves") {
        let _ = stub.kernel.kill();
    }
    done
}

fn up_to_entry<K: Kernel>(
    stub: &mut Stub<K>,
    entry: u64,
    release: impl FnOnce(),
    mut wait: impl FnMut() -> bool,
) -> Result<(), NotAtEntry> {
    stop(&mut stub.kernel).map_err(NotAtEntry::Refused)?;
    release();
    stub.insert_breakpoint(entry)
        .map_err(|_| NotAtEntry::Faulted)?;
    stub.kernel.resume(0, 0).map_err(NotAtEntry::Refused)?;
    loop {
        if !wait() {
            return Err(NotAtEntry::Late);
        }
        // A notice with no event says nothing.
        let Ok(event) = stub.kernel.event() else {
            continue;
        };
        match event.kind {
            abi::DEBUG_EVENT_NONE => {}
            abi::DEBUG_EVENT_THREAD_EXIT => {
                stub.kernel.resume(0, 0).map_err(NotAtEntry::Refused)?;
            }
            abi::DEBUG_EVENT_FAULT => break,
            _ => return Err(NotAtEntry::Ended),
        }
    }
    stop(&mut stub.kernel).map_err(NotAtEntry::Refused)?;
    let event = stub.kernel.event().map_err(NotAtEntry::Refused)?;
    let mut registers = Registers::default();
    stub.registers(event.thread, &mut registers)
        .map_err(|_| NotAtEntry::Faulted)?;
    if registers.pc != entry {
        return Err(NotAtEntry::Faulted);
    }
    stub.remove_breakpoint(entry)
        .map_err(|_| NotAtEntry::Faulted)
}

impl<K: Kernel> Session<K> {
    /// Stops the process of `stub` and waits for the debugger.
    pub fn attach(mut stub: Stub<K>) -> Result<Self, Error> {
        let thread =
            stop(&mut stub.kernel).and_then(|()| stub.thread_after(None).ok_or(Error::BadState));
        let thread = match thread {
            Ok(thread) => thread,
            Err(error) => {
                // As in `run_to_entry`: ended before the session closes.
                if stub.started {
                    let _ = stub.kernel.kill();
                }
                return Err(error);
            }
        };
        let first = if stub.started {
            Stop::Trap { thread }
        } else {
            Stop::Interrupted { thread }
        };
        Ok(Self {
            server: Server::new(first),
            stub,
        })
    }

    /// For a line that can spoil a packet (`Server::keep_acks`).
    pub fn keep_acks(&mut self) {
        self.server.keep_acks();
    }

    /// The packets with a good checksum the debugger has sent.
    pub fn packets(&self) -> u64 {
        self.server.packets()
    }

    /// Bytes from the debugger; what goes back is given to `link`.
    pub fn input(&mut self, bytes: &[u8], link: &mut dyn FnMut(&[u8])) {
        // A byte at a time: an interrupt is answered before what follows it.
        for byte in bytes {
            self.server
                .input(core::slice::from_ref(byte), &mut self.stub, link);
            if core::mem::take(&mut self.stub.interrupted) {
                self.halt(link);
            }
        }
    }

    /// A piece of the line; an empty one is its end.
    pub fn piece(&mut self, bytes: &[u8], link: &mut dyn FnMut(&[u8])) {
        if bytes.is_empty() {
            self.hang_up();
        } else {
            self.input(bytes, link);
        }
    }

    /// The program's pipe has something to read while it runs: one `O` packet
    /// of it. A program that stands keeps its output in the pipe, for a
    /// debugger takes none then; the next stop or end drains it.
    pub fn forward(&mut self, link: &mut dyn FnMut(&[u8])) -> Forward {
        if !self.stub.running {
            return Forward::Held;
        }
        let mut piece = [0; gdbproto::OUTPUT_PIECE];
        match self.stub.kernel.output(&mut piece) {
            None => Forward::Over,
            Some(0) => Forward::Sent,
            Some(n) => {
                self.server.console(&piece[..n.min(piece.len())], link);
                Forward::Sent
            }
        }
    }

    /// Whether the debugger left a started program, which may run on with the
    /// stub's pipe as its output: the stub stays then and passes it on.
    pub fn leaves_output(&self) -> bool {
        // Deliberate breakage `break-gdbstub-output-dropped`: the stub ends
        // at once, and the program's next write ends it.
        !cfg!(feature = "break-gdbstub-output-dropped") && self.stub.started && self.stub.detached
    }

    /// The kernel told of the session: an event waits, or the process is gone.
    pub fn notified(&mut self, link: &mut dyn FnMut(&[u8])) {
        // A notice of an event that a resume has cleared says nothing.
        let Ok(event) = self.stub.kernel.event() else {
            return;
        };
        if self.stub.running {
            if event.kind != abi::DEBUG_EVENT_NONE {
                self.halt(link);
            }
        } else if event.kind == abi::DEBUG_EVENT_ENDED
            && let Some(ended) = event::stop_of(&event)
        {
            // The server keeps the end of a program that stands, and the
            // next resume answers with it.
            self.server.stopped(ended, &mut self.stub, link);
        }
    }

    /// Stops the whole process and tells the debugger why it stands: by the
    /// event that waits, or by the debugger's own request.
    fn halt(&mut self, link: &mut dyn FnMut(&[u8])) {
        // BAD_STATE is a process that ended, which the event says.
        if stop(&mut self.stub.kernel) == Err(Error::WouldBlock) {
            // The program counts as running: an interrupt asks again, and
            // the event waits until then.
            self.server.console(NOT_STOPPED, link);
            return;
        }
        let stopped = self
            .stub
            .kernel
            .event()
            .ok()
            .and_then(|event| event::stop_of(&event));
        let stopped = match stopped {
            Some(stopped) => stopped,
            None => Stop::Interrupted {
                thread: self.stub.thread_after(None).unwrap_or(0),
            },
        };
        self.stub.running = false;
        self.server.stopped(stopped, &mut self.stub, link);
    }

    /// The line to the debugger is lost: the program is left to run on. One
    /// that the stub started and the debugger never let run ends with it.
    pub fn hang_up(&mut self) {
        if !self.done() && self.ends_with_the_line() {
            let _ = self.stub.kernel.kill();
        }
        self.server.hang_up(&mut self.stub);
    }

    /// Whether a lost line ends the program: the stub started it, and the
    /// debugger has not let it run.
    pub fn ends_with_the_line(&self) -> bool {
        self.stub.started && !self.stub.resumed && !cfg!(feature = "break-gdbstub-start-runs-on")
    }

    pub fn done(&self) -> bool {
        self.server.done()
    }
}
