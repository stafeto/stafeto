// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The pins of the board's header for a program (`<stafeto/gpio.h>`, services/gpio,
//! `proto_gpio`): sets of pins this process holds, each a session with the pin service.
//!
//! The process takes the root of the service from the process service when it opens pins
//! (TakeRoot) and brings a copy of its identity, which the service asks the process service about.
//! No session goes to a child: `fork` leaves the child none, and the pins come to rest when this
//! process closes the set, ends or runs another program.

use crate::constants::{
    EACCES, EBADF, EBUSY, EINTR, EINVAL, EIO, EMFILE, ENODEV, ENOTSUP, EPERM, ETIMEDOUT,
};
use crate::threads;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use proto_gpio::{self as p, Method};
use proto_wire::{Reader, Status, Writer};
use rt::abi::{Error, MESSAGE_MAX, Rights};
use rt::handle::{Any, Channel, Handle, Timer};
use rt::sys;

/// The sets one process holds at once: all the service gives.
const SETS: usize = 8;
/// The tries for a root that is not there yet, a millisecond apart.
const TRIES: u32 = 1000;
/// The label of the timer of a wait on the set's channel.
const TIMED: u64 = 1;
/// The label of the copy the service holds: its end, with the service's or with the next WATCH, is told
/// to the channel and ends a wait.
const HELD: u64 = 2;

/// A set of pins: the session, and the channel its events and the timer of a wait come to.
struct Set {
    used: AtomicBool,
    waiting: AtomicBool,
    session: AtomicU64,
    channel: AtomicU64,
    timer: AtomicU64,
}

static SET: [Set; SETS] = [const {
    Set {
        used: AtomicBool::new(false),
        waiting: AtomicBool::new(false),
        session: AtomicU64::new(0),
        channel: AtomicU64::new(0),
        timer: AtomicU64::new(0),
    }
}; SETS];

fn errno(status: Status) -> i32 {
    match status {
        Status::Unknown(p::NOT_CONFIGURED) => ENODEV,
        Status::Unknown(p::BUSY) => EBUSY,
        Status::Unknown(p::FOREIGN) => EPERM,
        Status::Unknown(p::INVALID) => EINVAL,
        Status::Unknown(p::FULL) => EMFILE,
        Status::Unknown(p::NO_EDGES) => ENOTSUP,
        Status::Unknown(p::NOT_ALLOWED) => EACCES,
        _ => EIO,
    }
}

/// One request to the service. A send that a signal interrupted never reached it, so it goes again.
fn ask(
    to: &Handle<Channel>,
    request: &Writer,
    mut carried: impl FnMut() -> Result<Option<Handle<Any>>, i32>,
) -> Result<sys::Reply, i32> {
    loop {
        let sent = match carried()? {
            None => sys::send(to, request.as_bytes()),
            Some(handle) => {
                sys::send_handles(to, request.as_bytes(), [handle]).map_err(|refused| refused.error)
            }
        };
        match sent {
            Err(Error::Interrupted) => {}
            // The service ended: init turned the pins off, and the set is worth nothing.
            Err(Error::PeerClosed) => return Err(EIO),
            other => return other.map_err(|_| EIO),
        }
    }
}

/// The root of the service. ENODEV on a machine whose image has none.
fn root() -> Result<Handle<Channel>, i32> {
    let mut request = Writer::new();
    proto_process::take_root(proto_process::ROOT_GPIO, &mut request).map_err(|_| EIO)?;
    for _ in 0..TRIES {
        let mut reply = crate::process::send_again(&request).map_err(|_| EIO)?;
        let mut buffer = [0; MESSAGE_MAX];
        match Reader::new(reply.bytes(&mut buffer)).u32() {
            Ok(0) => return reply.handles.take::<Channel>(0).map_err(|_| EIO),
            // The service starts, or init starts it again.
            Ok(proto_process::UNREGISTERED) => {
                threads::sleep::pause(1_000_000).map_err(|_| EINTR)?
            }
            _ => return Err(ENODEV),
        }
    }
    Err(ENODEV)
}

fn words(method: Method, words: &[u32]) -> Result<Writer, i32> {
    let mut request = Writer::new();
    p::words(method, words, &mut request).map_err(errno)?;
    Ok(request)
}

/// The number of a new set that holds `pins`.
pub fn open(pins: u32) -> Result<i32, i32> {
    let number = SET
        .iter()
        .position(|set| !set.used.swap(true, Ordering::AcqRel))
        .ok_or(EMFILE)?;
    let set = &SET[number];
    let made = make(pins);
    match made {
        Ok((session, channel, timer)) => {
            set.channel.store(channel.into_raw().0, Ordering::Release);
            set.timer.store(timer.into_raw().0, Ordering::Release);
            set.session.store(session.into_raw().0, Ordering::Release);
            Ok(number as i32)
        }
        Err(errno) => {
            set.used.store(false, Ordering::Release);
            Err(errno)
        }
    }
}

/// A copy of the identity session for the service to ask about; it moves with the request.
fn identity() -> Result<Handle<Any>, i32> {
    let own = crate::process::identity().ok_or(EIO)?;
    sys::handle_duplicate(own, Rights::NOTIFY | Rights::TRANSFER)
        .map(Handle::erase)
        .map_err(|_| EIO)
}

type Made = (Handle<Channel>, Handle<Channel>, Handle<Timer>);

fn make(pins: u32) -> Result<Made, i32> {
    let level = threads::own_block().base_level.load(Ordering::Relaxed) as u8;
    let channel = sys::channel_create(level).map_err(|_| EIO)?;
    let timer = sys::handle_label(&channel, Rights::RECEIVE, TIMED, level)
        .and_then(|view| sys::timer_create(&view, level))
        .map_err(|_| EIO)?;
    let root = root()?;
    let request = words(Method::Open, &[pins])?;
    let mut reply = ask(&root, &request, || identity().map(Some))?;
    let mut buffer = [0; MESSAGE_MAX];
    match Reader::new(reply.bytes(&mut buffer)).u32() {
        Ok(0) => {}
        Ok(code) => return Err(errno(Status::from_code(code))),
        Err(_) => return Err(EIO),
    }
    let session = reply.handles.take::<Channel>(0).map_err(|_| EIO)?;
    Ok((session, channel, timer))
}

fn set(number: i32) -> Result<&'static Set, i32> {
    usize::try_from(number)
        .ok()
        .and_then(|n| SET.get(n))
        .filter(|set| set.session.load(Ordering::Acquire) != 0)
        .ok_or(EBADF)
}

fn session(set: &Set) -> core::mem::ManuallyDrop<Handle<Channel>> {
    Handle::borrowed(rt::abi::Handle(set.session.load(Ordering::Acquire)))
}

/// Lets the pins go: they come to rest before the service takes another request of them. EBUSY
/// while a thread waits on the set.
pub fn close(number: i32) -> Result<(), i32> {
    let set = set(number)?;
    if set.waiting.swap(true, Ordering::AcqRel) {
        return Err(EBUSY);
    }
    // Another thread closed the set meanwhile, and its place may be a new set's.
    if set.session.load(Ordering::Acquire) == 0 {
        set.waiting.store(false, Ordering::Release);
        return Err(EBADF);
    }
    for word in [&set.session, &set.timer, &set.channel] {
        let raw = word.swap(0, Ordering::AcqRel);
        if raw != 0 {
            drop(core::mem::ManuallyDrop::into_inner(
                Handle::<Any>::borrowed(rt::abi::Handle(raw)),
            ));
        }
    }
    set.waiting.store(false, Ordering::Release);
    set.used.store(false, Ordering::Release);
    Ok(())
}

/// A request answered by its status alone.
fn told(number: i32, request: &Writer) -> Result<(), i32> {
    let reply = ask(&session(set(number)?), request, || Ok(None))?;
    let mut buffer = [0; MESSAGE_MAX];
    match Reader::new(reply.bytes(&mut buffer)).u32() {
        Ok(0) => Ok(()),
        Ok(code) => Err(errno(Status::from_code(code))),
        Err(_) => Err(EIO),
    }
}

/// A request answered by levels.
fn levels(
    number: i32,
    request: &Writer,
    carried: impl FnMut() -> Result<Option<Handle<Any>>, i32>,
) -> Result<u32, i32> {
    let reply = ask(&session(set(number)?), request, carried)?;
    let mut buffer = [0; MESSAGE_MAX];
    p::read_levels(reply.bytes(&mut buffer)).map_err(errno)
}

pub fn setup(number: i32, pins: u32, output: bool, levels: u32, pull: u32) -> Result<(), i32> {
    let pull = p::Pull::from_word(pull).ok_or(EINVAL)?;
    let setup = p::Setup {
        pins,
        output,
        levels,
        pull,
    };
    let mut request = Writer::new();
    setup.write(&mut request).map_err(errno)?;
    told(number, &request)
}

pub fn write(number: i32, pins: u32, levels: u32) -> Result<(), i32> {
    told(number, &words(Method::Write, &[pins, levels])?)
}

pub fn read(number: i32) -> Result<u32, i32> {
    levels(number, &words(Method::Read, &[])?, || Ok(None))
}

pub fn exchange(number: i32, pins: u32, word: u32) -> Result<u32, i32> {
    levels(number, &words(Method::Exchange, &[pins, word])?, || {
        Ok(None)
    })
}

/// Wants the edges of the set: the levels they count from.
pub fn watch(number: i32, rises: u32, falls: u32) -> Result<u32, i32> {
    let set = set(number)?;
    let channel =
        || Handle::<Channel>::borrowed(rt::abi::Handle(set.channel.load(Ordering::Acquire)));
    // Each earlier copy left word of its end on the channel, which has room for about a thousand. One
    // wake stands for all that is taken off.
    if !set.waiting.swap(true, Ordering::AcqRel) {
        // No close goes on from here to the end of the block.
        let channel = channel();
        let mut told = false;
        while let Ok(got) = sys::try_receive(&channel) {
            // The timer's word, and that of the handle it was made with, wake nobody.
            told |= !matches!(got, sys::Received::Notification { label: TIMED, .. });
        }
        if told {
            let _ = sys::notify(&channel, p::WAKE);
        }
        set.waiting.store(false, Ordering::Release);
    }
    levels(number, &words(Method::Watch, &[rises, falls])?, || {
        let rights = Rights::NOTIFY | Rights::TRANSFER;
        let level = threads::own_block().base_level.load(Ordering::Relaxed) as u8;
        sys::handle_label(&channel(), rights, HELD, level)
            .map(|copy| Some(copy.erase()))
            .map_err(|_| EIO)
    })
}

/// The events since the last call, given to `each`: whether some were lost before them.
pub fn events(number: i32, each: impl FnMut(p::Event)) -> Result<bool, i32> {
    let reply = ask(&session(set(number)?), &words(Method::Events, &[])?, || {
        Ok(None)
    })?;
    let mut buffer = [0; MESSAGE_MAX];
    p::read_events(reply.bytes(&mut buffer), each)
        .map(|flags| flags & p::LOST != 0)
        .map_err(errno)
}

/// Waits until the service has told of an event since the last wait: ETIMEDOUT after `timeout_ns`
/// (`u64::MAX` for no limit), EINTR for a signal's handler, EBUSY while another thread waits on the
/// set. An event read before the wait may end it at once, with nothing left to read.
pub fn wait(number: i32, timeout_ns: u64) -> Result<(), i32> {
    let set = set(number)?;
    if set.waiting.swap(true, Ordering::AcqRel) {
        return Err(EBUSY);
    }
    let result = waited(set, timeout_ns);
    set.waiting.store(false, Ordering::Release);
    result
}

fn waited(set: &Set, timeout_ns: u64) -> Result<(), i32> {
    let channel = Handle::<Channel>::borrowed(rt::abi::Handle(set.channel.load(Ordering::Acquire)));
    let timer = Handle::<Timer>::borrowed(rt::abi::Handle(set.timer.load(Ordering::Acquire)));
    let until = crate::wait::now().saturating_add(timeout_ns);
    let limited = timeout_ns != u64::MAX;
    let block = threads::own_block();
    let handled = block.handled.load(Ordering::SeqCst);
    if limited {
        sys::timer_set(&timer, until).map_err(|_| EIO)?;
    }
    let result = loop {
        if crate::signals::pending_unblocked() {
            break Err(EINTR);
        }
        let Ok(guard) = rt::upcall::defer_entries() else {
            break Err(EIO);
        };
        if block.handled.load(Ordering::SeqCst) != handled || crate::signals::pending_unblocked() {
            drop(guard);
            break Err(EINTR);
        }
        let got = sys::receive(&channel);
        drop(guard);
        match got {
            // The timer has the one label of the channel. One of an earlier wait may still come.
            Ok(sys::Received::Notification { label: TIMED, .. }) => {
                if limited && crate::wait::now() >= until {
                    break Err(ETIMEDOUT);
                }
            }
            Ok(_) => break Ok(()),
            // A stop for a fork or an exec of another thread ran no handler.
            Err(Error::Interrupted) if block.handled.load(Ordering::SeqCst) == handled => {}
            Err(Error::Interrupted) => break Err(EINTR),
            Err(_) => break Err(EIO),
        }
    };
    if limited {
        let _ = sys::timer_cancel(&timer);
    }
    if result == Err(EINTR) {
        crate::signals::deliver_now();
    }
    result
}

/// A child has none of its parent's sets: their numbers name nothing here, or another handle.
pub fn after_fork() {
    for set in &SET {
        for word in [&set.session, &set.channel, &set.timer] {
            word.store(0, Ordering::Release);
        }
        set.waiting.store(false, Ordering::Release);
        set.used.store(false, Ordering::Release);
    }
}
