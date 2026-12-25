// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The role `S`: a quiet driver of the console under the name `uart`,
//! for the measure of the terminal service's steps (xtask tty, under
//! -icount). On QEMU the PL011 sends at once, so the driver's interrupts
//! at 60 would run inside every step of the service that writes; this
//! driver has no interrupt. What the service waits for in its call, it
//! does as the PL011's driver does: WRITE_SOME puts the bytes into the
//! driver's ring (uart::writes, uart::output) and the first pass of the
//! transmission takes TX_PASS bytes from it; then the port has sent the
//! rest (Output::discard_clients). It speaks the methods of
//! proto_uart the service sends:
//!
//! - READ_START, READ_TAKE, READ_CANCEL: the bytes FEED gave, as the
//!   PL011's driver gives its input; one read waits at most;
//! - WRITE_SOME: PART bytes at most, none while HOLD holds; the bytes taken
//!   are counted;
//! - ROOM: armed while HOLD holds, room otherwise; the handle of the first
//!   ROOM stays;
//! - FEED (16): bytes of input, after the header;
//! - HOLD (17): a u32, 1 to hold the output, 0 to let it go, which tells
//!   an armed ROOM; 2 holds physical TX, 3 holds the RX notification; 4 also fails input flush;
//! - TAKEN (18): status 0 and the count u64 of the bytes WRITE_SOME took.

use crate::FAILED;
use abi::Error;
use proto_init::ServiceArgs;
use proto_uart::{Method, ReadKey, ReadRequest, RoomReply, VERSION, WriteReply, WriteRequest};
use proto_wire::{Status, long};
use rt::handle::{Channel, Outgoing};
use rt::service::{Answer, Config, Heartbeat, Request, Service, Session};
use rt::startup::Startup;
use rt::{Handle, sys};
use uart::irq::TX_PASS;
use uart::output::Output;
use uart::writes::Writes;

/// The driver's rings, in `.bss`: too big for the stub's stack.
struct Rings {
    output: Output,
    writes: Writes<()>,
}
struct Bss(core::cell::UnsafeCell<Rings>);
// SAFETY: only the stub's one thread reaches it, once (`run`).
unsafe impl Sync for Bss {}
static RINGS: Bss = Bss(core::cell::UnsafeCell::new(Rings {
    output: Output::new(),
    writes: Writes::new(),
}));

pub const FEED: u16 = 16;
pub const HOLD: u16 = 17;
pub const TAKEN: u16 = 18;
/// The most bytes one WRITE_SOME takes.
pub const PART: usize = 300;
/// The bytes of input it keeps.
const INPUT: usize = 512;

struct Stub {
    input: [u8; INPUT],
    len: usize,
    /// The read that waits: its key, its handle, whether it was told, and
    /// the most bytes it takes.
    reader: Option<(u64, Option<Handle<Channel>>, bool, usize)>,
    next_key: u64,
    hold: bool,
    tx_busy: bool,
    rx_hold: bool,
    rx_failed: bool,
    room: Option<Handle<Channel>>,
    armed: bool,
    taken: u64,
    drain_key: Option<u64>,
    last_flush: u64,
    rings: &'static mut Rings,
}

impl Stub {
    /// Up to `max` bytes of input, out of the ring.
    fn take(&mut self, max: usize, out: &mut [u8]) -> usize {
        let n = self.len.min(max).min(out.len());
        out[..n].copy_from_slice(&self.input[..n]);
        self.input.copy_within(n..self.len, 0);
        self.len -= n;
        n
    }

    fn tell_reader(&mut self) {
        if self.len == 0 || self.rx_hold {
            return;
        }
        if let Some((_, Some(notify), told, _)) = self.reader.as_mut()
            && !*told
        {
            *told = true;
            let _ = sys::notify(notify, 1);
        }
    }

    fn read(&mut self, r: &mut Request<'_>, method: Method) -> Answer {
        let mut out = [0; INPUT];
        let reply = match method {
            Method::ReadStart => {
                let Ok(request) = ReadRequest::read(r.body()) else {
                    return Answer::Status(Status::BadSize);
                };
                if self.reader.is_some() {
                    return Answer::Status(Status::Kernel(Error::BadState));
                }
                if self.len > 0 {
                    let n = self.take(request.max as usize, &mut out);
                    return long_answer(r, long::Reply::Ready(&out[..n]));
                }
                self.next_key += 1;
                self.reader = Some((self.next_key, None, false, request.max as usize));
                long::Reply::Wait(self.next_key)
            }
            _ => {
                let Ok(key) = ReadKey::read(r.body()) else {
                    return Answer::Status(Status::BadSize);
                };
                if self.reader.as_ref().is_none_or(|(k, ..)| *k != key.key) {
                    return Answer::Status(Status::Kernel(Error::BadState));
                }
                if self.len > 0 {
                    let max = self.reader.take().map_or(0, |(.., max)| max);
                    let n = self.take(max, &mut out);
                    return long_answer(r, long::Reply::Ready(&out[..n]));
                }
                if method == Method::ReadCancel {
                    self.reader = None;
                    long::Reply::Cancelled
                } else {
                    if !r.handles.is_empty()
                        && let Ok(handle) = r.handles.take::<Channel>(0)
                        && let Some((_, notify, told, _)) = self.reader.as_mut()
                    {
                        *notify = Some(handle);
                        *told = false;
                    }
                    long::Reply::Armed
                }
            }
        };
        long_answer(r, reply)
    }
}

fn long_answer(r: &mut Request<'_>, reply: long::Reply<'_>) -> Answer {
    match reply.write(r.reply()) {
        Ok(()) => Answer::Reply(Outgoing::new()),
        Err(status) => Answer::Status(status),
    }
}

const METHODS: &[u16] = &[
    7,
    8,
    9,
    11,
    12,
    13,
    14,
    15,
    19,
    20,
    proto_uart::Method::OutputFlush.number(),
    FEED,
    HOLD,
    TAKEN,
];

impl Service<0> for Stub {
    const VERSION: u16 = VERSION;
    const METHODS: &'static [u16] = METHODS;
    type Data = ();

    fn request(&mut self, _: &mut Session<(), 0>, r: &mut Request<'_>) -> Answer {
        match r.method() {
            FEED => {
                let bytes = r.body();
                let n = bytes.left().min(INPUT - self.len);
                let Ok(fed) = r.body().bytes(n) else {
                    return Answer::Status(Status::BadSize);
                };
                self.input[self.len..self.len + n].copy_from_slice(fed);
                self.len += n;
                self.tell_reader();
                Answer::Status(Status::Ok)
            }
            HOLD => {
                let Ok(hold) = r.body().u32() else {
                    return Answer::Status(Status::BadSize);
                };
                self.hold = hold == 1;
                self.tx_busy = hold == 2;
                self.rx_hold = matches!(hold, 3 | 4);
                self.rx_failed = hold == 4;
                self.tell_reader();
                if !self.tx_busy
                    && self.drain_key.is_some()
                    && let Some(room) = &self.room
                {
                    let _ = sys::notify(room, 2);
                }
                if !self.hold
                    && core::mem::take(&mut self.armed)
                    && let Some(room) = &self.room
                {
                    let _ = sys::notify(room, 1);
                }
                Answer::Status(Status::Ok)
            }
            TAKEN => {
                let w = r.reply();
                if w.u32(0).is_err() || w.u64(self.taken).is_err() {
                    return Answer::Status(Status::BadSize);
                }
                Answer::Reply(Outgoing::new())
            }
            n => match Method::from_number(n) {
                Some(m @ (Method::ReadStart | Method::ReadTake | Method::ReadCancel)) => {
                    self.read(r, m)
                }
                Some(Method::WriteSome | Method::WriteStream) => {
                    let Ok(request) = WriteRequest::read(r.body()) else {
                        return Answer::Status(Status::BadSize);
                    };
                    let part = &request.bytes[..request.bytes.len().min(PART)];
                    let Rings { output, writes } = &mut *self.rings;
                    let n = if self.hold {
                        0
                    } else {
                        writes.write_some(output, part, false)
                    };
                    for _ in 0..TX_PASS {
                        if output.next_byte().is_none() {
                            break;
                        }
                    }
                    output.discard_clients();
                    self.taken += n as u64;
                    match (WriteReply { written: n as u32 }).write(r.reply()) {
                        Ok(()) => Answer::Reply(Outgoing::new()),
                        Err(status) => Answer::Status(status),
                    }
                }
                // This measurement stand-in's port transmits accepted bytes
                // immediately. Real FIFO/shift-register behavior is tested in
                // the production UART's host tests and the physical driver.
                Some(Method::InputFlush) => {
                    let request = match proto_uart::InputFlush::read(r.body()) {
                        Ok(request) if r.handles.is_empty() => request,
                        _ => return Answer::Status(Status::BadSize),
                    };
                    if self.rx_failed
                        || (self.last_flush != request.nonce
                            && self.last_flush.wrapping_add(1).max(1) != request.nonce)
                    {
                        return Answer::Status(Status::Kernel(Error::BadState));
                    }
                    if self.last_flush != request.nonce {
                        self.len = 0;
                        if let Some((_, _, told, _)) = self.reader.as_mut() {
                            *told = false;
                        }
                        self.last_flush = request.nonce;
                    }
                    Answer::Status(Status::Ok)
                }
                Some(Method::OutputFlush) => {
                    let request = match proto_uart::OutputFlush::read(r.body()) {
                        Ok(request) if r.handles.is_empty() => request,
                        _ => return Answer::Status(Status::BadSize),
                    };
                    let Rings { output, writes } = &mut *self.rings;
                    match output.flush_clients(r.label(), request.nonce) {
                        Ok(Some(_)) => {
                            writes.discard(|_, _| {});
                            Answer::Status(Status::Ok)
                        }
                        Ok(None) => Answer::Status(Status::Ok),
                        Err(status) => Answer::Status(status),
                    }
                }
                Some(Method::DrainState) => {
                    if r.body().finish().is_err() || !r.handles.is_empty() {
                        return Answer::Status(Status::BadSize);
                    }
                    match (proto_uart::DrainReply {
                        ready: !self.tx_busy,
                    })
                    .write(r.reply())
                    {
                        Ok(()) => Answer::Reply(Outgoing::new()),
                        Err(status) => Answer::Status(status),
                    }
                }
                Some(method @ (Method::DrainStart | Method::DrainTake | Method::DrainRelease)) => {
                    let Ok(request) = proto_uart::DrainKey::read(r.body()) else {
                        return Answer::Status(Status::BadSize);
                    };
                    if method == Method::DrainStart {
                        self.drain_key = Some(request.key);
                    } else if self.drain_key != Some(request.key) {
                        return Answer::Status(Status::Kernel(Error::BadState));
                    }
                    if method == Method::DrainRelease {
                        self.drain_key = None;
                    }
                    match (proto_uart::DrainReply {
                        ready: !self.tx_busy,
                    })
                    .write(r.reply())
                    {
                        Ok(()) => Answer::Reply(Outgoing::new()),
                        Err(status) => Answer::Status(status),
                    }
                }
                Some(Method::Room) => {
                    if !r.handles.is_empty()
                        && self.room.is_none()
                        && let Ok(handle) = r.handles.take::<Channel>(0)
                    {
                        self.room = Some(handle);
                    }
                    self.armed = self.hold;
                    let reply = RoomReply {
                        room: if self.hold { 0 } else { 4096 },
                        armed: self.hold,
                    };
                    match reply.write(r.reply()) {
                        Ok(()) => Answer::Reply(Outgoing::new()),
                        Err(status) => Answer::Status(status),
                    }
                }
                _ => Answer::Status(Status::UnknownMethod),
            },
        }
    }
}

pub fn run(mut s: Startup) -> u64 {
    // The image of the budget probe gives the stub the budget of the real driver (`serve`): its
    // request thread runs under it, so the probe holds the time the driver spends for the
    // terminal service to that budget and can read it. The other images give none. (Taken
    // before the arguments are borrowed.)
    if let Some(budget) = rt::budget::take(&mut s, rt::budget::SERVE)
        && rt::budget::bind("uart", "serve", Some(budget), &s.thread).is_err()
    {
        return FAILED;
    }
    let args = ServiceArgs::read(s.args()).ok();
    let level = sys::thread_info(&s.thread).map_or(1, |info| info.base);
    let Ok(channel) = sys::channel_create(1) else {
        return FAILED;
    };
    if rt::service::register(&s.parent, &channel).is_err() {
        return FAILED;
    }
    let mut stub = Stub {
        input: [0; INPUT],
        len: 0,
        reader: None,
        next_key: 0,
        hold: false,
        tx_busy: false,
        rx_hold: false,
        rx_failed: false,
        room: None,
        armed: false,
        taken: 0,
        drain_key: None,
        last_flush: 0,
        // SAFETY: only this thread reaches RINGS, here once.
        rings: unsafe { &mut *RINGS.0.get() },
    };
    let config = Config {
        issued: 0,
        heartbeat: Some(Heartbeat {
            to: &s.parent,
            period_ns: args.map_or(0, |a| a.period_ns),
            priority: level,
        }),
    };
    let _ = rt::service::run::<Stub, 4, 0>(&channel, &mut stub, config);
    FAILED
}
