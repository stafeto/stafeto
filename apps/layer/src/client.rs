// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The session with the layer service and the requests of the command. TakeRoot gives the root
//! of the service (asked again while it has not registered), SESSION with a copy of the process's
//! identity session gives a session bound to the process, and every request goes through it. A
//! request answered STARTING (the service builds its index) is sent again for the window of the
//! command, one answered BUSY (the service holds no more orders: its queue is full) ten times, a
//! second apart. FREEZE, ROLLBACK, REMOVE and SQUASH that find the service busy are taken and wait
//! in its queue, so they answer WAIT and TAKE ends with the result (stafeto#838). A request that
//! changes the layers is not sent again once the service may have taken it. The long requests answer WAIT with a key, which
//! TAKE asks for until READY; Ctrl+C sends CANCEL.

use crate::sys;
use alloc::vec::Vec;
use layer::STARTING_WINDOW_MS;
use layer::select::Layer;
use layer::wait::{Tries, Window, poll_ms};
use proto_layer as l;
use proto_wire::{Reader, Status, Writer, long};
use rt::abi::{Error, MESSAGE_MAX, Rights};
use rt::handle::{Any, Channel, Handle, Outgoing};
use rt::sys as rts;

/// Why a request did not give its answer.
#[derive(Debug)]
pub enum Fail {
    /// The service refused with this code (or the wire with a status code).
    Code(u32),
    /// The session ended while the service served the request: the service went (a restart).
    Gone,
    /// A signal cut the call off.
    Interrupted,
    /// A signal came before the request went: nothing was sent.
    NotSent,
    /// An answer the protocol does not have.
    Odd,
}

/// Why there is no session.
#[derive(Debug)]
pub enum Open {
    /// The table of init has no layer service.
    Absent,
    /// The service has not registered its root, and did not within the wait.
    NoRoot,
    /// The service has no data volume.
    NoStore,
    Fail(Fail),
}

/// What a long request gave.
pub enum Done {
    Ready(Vec<u8>),
    Cancelled,
}

pub struct Service {
    session: Handle<Channel>,
    verb: &'static str,
}

/// A reply: its bytes and how many are meant.
type Bytes = ([u8; MESSAGE_MAX], usize);

fn status_of(bytes: &[u8]) -> u32 {
    Reader::new(bytes).u32().unwrap_or(u32::MAX)
}

fn call(
    to: &Handle<Channel>,
    request: &[u8],
    handles: impl Into<Outgoing>,
) -> Result<rts::Reply, Fail> {
    rts::send_handles(to, request, handles).map_err(|r| fail_of(r.error))
}

fn fail_of(error: Error) -> Fail {
    match error {
        Error::PeerClosed => Fail::Gone,
        Error::Interrupted => Fail::Interrupted,
        other => Fail::Code(Status::Kernel(other).code()),
    }
}

/// The root of the service from the process service (TakeRoot), asked again for five seconds while
/// it is not registered.
fn take_root() -> Result<Handle<Channel>, Open> {
    let mut w = Writer::new();
    proto_process::take_root(proto_process::ROOT_LAYER, &mut w)
        .map_err(|_| Open::Fail(Fail::Odd))?;
    for _ in 0..500 {
        let mut reply = call(
            posix_abi::process::client().session(),
            w.as_bytes(),
            Outgoing::new(),
        )
        .map_err(Open::Fail)?;
        let mut out = [0; MESSAGE_MAX];
        let status = status_of(reply.bytes(&mut out));
        match status {
            0 => {
                return reply
                    .handles
                    .take::<Channel>(0)
                    .map_err(|e| Open::Fail(fail_of(e)));
            }
            proto_process::UNREGISTERED => sys::pause_ms(10),
            proto_process::ABSENT => return Err(Open::Absent),
            other => return Err(Open::Fail(Fail::Code(other))),
        }
    }
    Err(Open::NoRoot)
}

/// A copy of the identity session of the process, for SESSION to bind the new session to it.
fn identity() -> Option<Handle<Any>> {
    let identity = posix_abi::process::identity()?;
    rts::handle_duplicate(
        identity,
        Rights::NOTIFY | Rights::TRANSFER | Rights::DUPLICATE,
    )
    .ok()
    .map(Handle::erase)
}

impl Service {
    /// The session of this process with the layer service.
    pub fn open(verb: &'static str) -> Result<Service, Open> {
        let root = take_root()?;
        let who = identity().ok_or(Open::Fail(Fail::Odd))?;
        let mut reply =
            call(&root, &l::Method::Session.header().bytes(), [who]).map_err(Open::Fail)?;
        let mut out = [0; MESSAGE_MAX];
        match status_of(reply.bytes(&mut out)) {
            0 => {}
            l::NO_STORE => return Err(Open::NoStore),
            other => return Err(Open::Fail(Fail::Code(other))),
        }
        let session = reply
            .handles
            .take::<Channel>(0)
            .map_err(|e| Open::Fail(fail_of(e)))?;
        Ok(Service { session, verb })
    }

    /// One request and its reply.
    fn exchange(&self, request: &[u8]) -> Result<Bytes, Fail> {
        let reply = rts::send(&self.session, request).map_err(fail_of)?;
        let mut out = [0; MESSAGE_MAX];
        let len = reply.bytes(&mut out).len();
        Ok((out, len))
    }

    /// A request whose reply is a status and what the method says after it.
    fn ask(&self, request: &[u8]) -> Result<Bytes, Fail> {
        let (out, len) = self.exchange(request)?;
        match status_of(&out[..len]) {
            0 => Ok((out, len)),
            code => Err(Fail::Code(code)),
        }
    }

    /// `ask` again while the service says STARTING (for the window of the command) or BUSY (ten
    /// sends a second apart). A signal that cut the call off ends it, as one that came while the
    /// command waits does: nothing is sent after it.
    fn patient(&self, request: &[u8]) -> Result<Bytes, Fail> {
        let mut window = Window::new(STARTING_WINDOW_MS);
        let mut tries = Tries::new();
        loop {
            if sys::interrupted() {
                return Err(Fail::NotSent);
            }
            match self.ask(request) {
                Err(Fail::Code(l::STARTING)) => match window.pause() {
                    Some(ms) => sys::pause_ms(ms),
                    None => return Err(Fail::Code(l::STARTING)),
                },
                Err(Fail::Code(l::BUSY)) => match tries.again() {
                    Some(ms) => sys::pause_ms(ms),
                    None => return Err(Fail::Code(l::BUSY)),
                },
                Err(Fail::Interrupted) if !sys::interrupted() => {}
                done => return done,
            }
        }
    }

    /// STATUS.
    pub fn status(&self) -> Result<l::Stat, Fail> {
        let mut w = Writer::new();
        l::write_empty(l::Method::Status, &mut w).map_err(|_| Fail::Odd)?;
        let (out, len) = self.patient(w.as_bytes())?;
        l::Stat::read(&out[..len]).map_err(|_| Fail::Odd)
    }

    /// STATUS, asked once more after the service said STARTING in a flag: the answer for a request
    /// that stayed BUSY, to say what runs. None when STATUS itself fails.
    pub fn status_once(&self) -> Option<l::Stat> {
        let mut w = Writer::new();
        l::write_empty(l::Method::Status, &mut w).ok()?;
        let (out, len) = self.ask(w.as_bytes()).ok()?;
        l::Stat::read(&out[..len]).ok()
    }

    /// LIST, page by page: the lower set and the layers, bottom up.
    pub fn list(&self) -> Result<Vec<Layer>, Fail> {
        let mut found = Vec::new();
        let mut first = 0;
        for _ in 0..64 {
            let mut w = Writer::new();
            l::write_word(l::Method::List, first, &mut w).map_err(|_| Fail::Odd)?;
            let (out, len) = self.patient(w.as_bytes())?;
            let mut entries = [None; l::LIST_MAX as usize];
            let (count, next) = l::read_list(&out[..len], &mut entries).map_err(|_| Fail::Odd)?;
            for e in entries.iter().take(count as usize).flatten() {
                found.push(Layer::from_entry(e));
            }
            if next == 0 {
                return Ok(found);
            }
            first = next;
        }
        Err(Fail::Odd)
    }

    /// A long request: its READY result, or CANCELLED after a Ctrl+C that came before the service
    /// had committed the change.
    pub fn long(&self, request: &[u8], hint: bool) -> Result<Done, Fail> {
        let (out, len) = self.patient(request)?;
        match long::Reply::read(&out[..len]) {
            Ok(long::Reply::Ready(body)) => Ok(Done::Ready(body.to_vec())),
            Ok(long::Reply::Wait(key)) => self.take(key, hint),
            _ => Err(Fail::Odd),
        }
    }

    /// TAKE until the request is READY. The pause between two asks grows from 2 ms to 64 ms. A
    /// Ctrl+C sends CANCEL once, and what the service answers (CANCELLED, or READY with what is
    /// done) ends the wait; a BUSY to the CANCEL means the service cannot stop the job any more,
    /// and the TAKEs go on.
    fn take(&self, key: u64, hint: bool) -> Result<Done, Fail> {
        let mut take = Writer::new();
        l::write_key(l::Method::Take, key, &mut take).map_err(|_| Fail::Odd)?;
        let mut cancel = Writer::new();
        l::write_key(l::Method::Cancel, key, &mut cancel).map_err(|_| Fail::Odd)?;
        let mut window = Window::new(STARTING_WINDOW_MS);
        let mut polls = 0u32;
        let mut cancelled = false;
        let mut waited_ms = 0u64;
        let mut hinted = false;
        loop {
            let sending_cancel = sys::interrupted() && !cancelled;
            if sending_cancel {
                cancelled = true;
            }
            let request = if sending_cancel { &cancel } else { &take };
            match self.exchange(request.as_bytes()) {
                Ok((out, len)) => match long::Reply::read(&out[..len]) {
                    Ok(long::Reply::Ready(body)) => return Ok(Done::Ready(body.to_vec())),
                    Ok(long::Reply::Cancelled) => return Ok(Done::Cancelled),
                    Ok(long::Reply::Armed) => {
                        let pause = poll_ms(polls);
                        sys::pause_ms(pause);
                        waited_ms += pause;
                        if hint && !hinted && waited_ms >= 1_000 && sys::stderr_is_terminal() {
                            hinted = true;
                            sys::err(layer::faults::WAITING);
                        }
                        polls = polls.saturating_add(1);
                        window = Window::new(STARTING_WINDOW_MS);
                    }
                    Ok(long::Reply::Wait(_)) => return Err(Fail::Odd),
                    Err(Status::Unknown(l::STARTING)) => match window.pause() {
                        Some(ms) => sys::pause_ms(ms),
                        None => return Err(Fail::Code(l::STARTING)),
                    },
                    Err(Status::Unknown(l::BUSY)) if sending_cancel => {
                        // Past the point where the job can stop: a second Ctrl+C leaves the command.
                        sys::err(&layer::faults::past_commit(self.verb));
                        sys::release_interrupt();
                    }
                    Err(status) => return Err(Fail::Code(status.code())),
                },
                Err(Fail::Interrupted) => {}
                Err(e) => return Err(e),
            }
        }
    }
}
