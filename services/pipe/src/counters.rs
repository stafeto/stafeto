// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the sockets with descriptions met, for the probes of the bounds (#893): the sends that
//! ended with AGAIN or waited, by the cause, the refusals ETOOMANYREFS and ENOBUFS, and the most
//! each bound held (descriptions of a session, descriptions in flight of a root and of the
//! service). Always on: a counter is one increment on a path that already refuses or waits, and a
//! mark is one compare where a description is held or put in flight (plain loads and stores: the
//! loop of the service is the one writer). The service prints them only
//! when it is built with the feature `pipe-counters`, after a step (`Counters::line`).

use core::fmt;
use core::sync::atomic::{AtomicU32, Ordering};

/// Why a send met no room: the list of messages with descriptions of the receiver is full
/// (`ANC_MAX`), or the ring (or the room of a datagram socket) is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    List,
    Ring,
}

/// The counters and the marks. In a test each thread has its own, so that tests do not count each
/// other's sends.
pub struct Counters {
    again: [AtomicU32; 2],
    parked: [AtomicU32; 2],
    too_many_refs: AtomicU32,
    no_buffers: AtomicU32,
    held: AtomicU32,
    root_flight: AtomicU32,
    service_flight: AtomicU32,
}

impl Counters {
    const fn new() -> Self {
        Self {
            again: [AtomicU32::new(0), AtomicU32::new(0)],
            parked: [AtomicU32::new(0), AtomicU32::new(0)],
            too_many_refs: AtomicU32::new(0),
            no_buffers: AtomicU32::new(0),
            held: AtomicU32::new(0),
            root_flight: AtomicU32::new(0),
            service_flight: AtomicU32::new(0),
        }
    }

    /// The values: AGAIN to a non-blocking send (list, ring), sends that waited (list, ring),
    /// ETOOMANYREFS, ENOBUFS and the three marks.
    pub fn read(&self) -> Snapshot {
        let get = |a: &AtomicU32| a.load(Ordering::Relaxed);
        Snapshot {
            again: [get(&self.again[0]), get(&self.again[1])],
            parked: [get(&self.parked[0]), get(&self.parked[1])],
            too_many_refs: get(&self.too_many_refs),
            no_buffers: get(&self.no_buffers),
            held: get(&self.held),
            root_flight: get(&self.root_flight),
            service_flight: get(&self.service_flight),
        }
    }
}

#[cfg(not(test))]
static COUNTERS: Counters = Counters::new();

#[cfg(test)]
thread_local! {
    static COUNTERS: Counters = const { Counters::new() };
}

fn with<R>(f: impl FnOnce(&Counters) -> R) -> R {
    #[cfg(not(test))]
    return f(&COUNTERS);
    #[cfg(test)]
    COUNTERS.with(f)
}

fn at(cause: Cause) -> usize {
    match cause {
        Cause::List => 0,
        Cause::Ring => 1,
    }
}

/// One more on `counter`: a plain load and store, as the loop of the service is one thread and the
/// only writer (a locked read-modify-write would cost a loop of instructions on each).
fn bump(counter: &AtomicU32) {
    counter.store(
        counter.load(Ordering::Relaxed).wrapping_add(1),
        Ordering::Relaxed,
    );
}

/// `value` as the mark when it is greater: a load and a compare, a store only for a new greatest.
fn raise(mark: &AtomicU32, value: usize) {
    let value = value as u32;
    if value > mark.load(Ordering::Relaxed) {
        mark.store(value, Ordering::Relaxed);
    }
}

/// A non-blocking send ended with AGAIN.
pub fn again(cause: Cause) {
    with(|c| bump(&c.again[at(cause)]));
}

/// A blocking send found no room and waits.
pub fn parked(cause: Cause) {
    with(|c| bump(&c.parked[at(cause)]));
}

/// A send with descriptions ended with ETOOMANYREFS.
pub fn too_many_refs() {
    with(|c| bump(&c.too_many_refs));
}

/// A send with descriptions ended with ENOBUFS.
pub fn no_buffers() {
    with(|c| bump(&c.no_buffers));
}

/// A session holds `n` descriptions now.
pub fn held(n: usize) {
    with(|c| raise(&c.held, n));
}

/// A root has `root` descriptions in flight and the service `service`.
pub fn in_flight(root: usize, service: usize) {
    with(|c| {
        raise(&c.root_flight, root);
        raise(&c.service_flight, service);
    });
}

/// The counters now.
pub fn read() -> Snapshot {
    with(Counters::read)
}

/// The counters at a moment; `Display` is the line of the probes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub again: [u32; 2],
    pub parked: [u32; 2],
    pub too_many_refs: u32,
    pub no_buffers: u32,
    pub held: u32,
    pub root_flight: u32,
    pub service_flight: u32,
}

/// The bounds the marks stand beside.
pub const HELD_BOUND: usize = crate::HELD_MAX;
pub const ROOT_BOUND: usize = crate::sockets::INFLIGHT_PER_ROOT;
pub const SERVICE_BOUND: usize = crate::sockets::INFLIGHT_MAX;

impl fmt::Display for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "pipe-counters: again list {} ring {} parked list {} ring {} too-many-refs {} no-buffers {} held-max {} of {HELD_BOUND} root-in-flight-max {} of {ROOT_BOUND} service-in-flight-max {} of {SERVICE_BOUND}",
            self.again[0],
            self.again[1],
            self.parked[0],
            self.parked[1],
            self.too_many_refs,
            self.no_buffers,
            self.held,
            self.root_flight,
            self.service_flight
        )
    }
}
