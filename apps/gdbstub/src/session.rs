// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! One session of the debugger: the bytes of its line and the notices of the
//! kernel, in turn, on one thread.

use crate::target::Stub;
use crate::{Kernel, event};
use abi::Error;
use gdbproto::{Server, Stop, Target};

pub struct Session<K> {
    server: Server,
    pub stub: Stub<K>,
}

/// Stops the process. A CPU that did not answer in time is asked for again.
fn stop<K: Kernel>(kernel: &mut K) -> Result<(), Error> {
    loop {
        match kernel.stop() {
            Err(Error::WouldBlock) => {}
            done => return done,
        }
    }
}

impl<K: Kernel> Session<K> {
    /// Stops the process of `stub` and waits for the debugger.
    pub fn attach(mut stub: Stub<K>) -> Result<Self, Error> {
        stop(&mut stub.kernel)?;
        let thread = stub.thread_after(None).ok_or(Error::BadState)?;
        Ok(Self {
            server: Server::new(Stop::Interrupted { thread }),
            stub,
        })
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
        let _ = stop(&mut self.stub.kernel);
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

    /// The line to the debugger is lost: the program is left to run on.
    pub fn hang_up(&mut self) {
        self.server.hang_up(&mut self.stub);
    }

    pub fn done(&self) -> bool {
        self.server.done()
    }
}
