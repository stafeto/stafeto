// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The wire to `cwrelay` (`proto_init::relay`): the sender of the exporter writes an HTTP request
//! as it would to a collector, and this wire reads the body out of it, puts it in the buffer
//! init mapped for writing, and hands it to a helper thread that calls the channel (the call
//! returns when `cwrelay` has sent the batch upstream and says how it went). The wire gives the
//! answer an HTTP server would: 200 for a batch that went up, 400 for one the relay refused for
//! good, 503 for one that may go again; the retries, the lifetime of a batch and the circuit stay
//! with the sender and the link. One batch is in the buffer at a time: the wire opens no second
//! request before the call of the first has returned, and a call that outlives the deadline of
//! the link keeps the wire closed to new requests until it returns. A closed channel (the relay
//! ended) fails every request from then on.
//!
//! What this file decides is here and tested on the host (`cargo test -p traced`); the thread and
//! the call of the channel are the program's (`sys.rs`).

use crate::link::{Wire, WireError};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use proto_init::relay;

const IDLE: u8 = 0;
const PENDING: u8 = 1;
const DONE: u8 = 2;
const CLOSED: u8 = 3;
/// The requests in a row that find the call of an earlier request still pending after which the
/// wire interrupts the helper's call: the deadline of the call is the link's answer deadline
/// (`link::RELAY_READ_MS`) and one retry of it, so a relay that holds a request for good
/// (stuck, or its receiving end held by no one) ends the wait in about half a minute.
pub const STUCK_AFTER: u32 = 2;

/// What the wire and its helper thread share.
#[derive(Debug, Default)]
pub struct Shared {
    state: AtomicU8,
    number: AtomicU32,
    length: AtomicU32,
    /// The number and the outcome in the reply.
    replied: AtomicU32,
    outcome: AtomicU32,
}

/// The channel is closed: the relay ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed;

/// One call of the channel: the request (number, length) goes, the reply (number, outcome)
/// comes. `Err` when the channel is closed.
pub trait Caller {
    fn call(&mut self, number: u32, length: u32) -> Result<(u32, u32), Closed>;
}

impl Shared {
    pub fn new() -> Arc<Shared> {
        Arc::new(Shared::default())
    }

    /// The helper thread's step: makes the call a request waits for and records its answer.
    /// True when it made one.
    pub fn serve_once(&self, caller: &mut impl Caller) -> bool {
        if self.state.load(Ordering::Acquire) != PENDING {
            return false;
        }
        let (number, length) = (
            self.number.load(Ordering::Relaxed),
            self.length.load(Ordering::Relaxed),
        );
        match caller.call(number, length) {
            Ok((replied, outcome)) => {
                self.replied.store(replied, Ordering::Relaxed);
                self.outcome.store(outcome, Ordering::Relaxed);
                self.state.store(DONE, Ordering::Release);
            }
            Err(Closed) => self.state.store(CLOSED, Ordering::Release),
        }
        true
    }

    /// Whether the channel is closed.
    pub fn closed(&self) -> bool {
        self.state.load(Ordering::Acquire) == CLOSED
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Answers with the number of another batch: dropped and counted.
    pub stale: u64,
    /// Batches over the buffer: answered 413 without a call.
    pub too_big: u64,
    /// Requests that found the wire busy with an earlier call.
    pub busy: u64,
}

/// The wire to `cwrelay`. `put` copies a batch into the buffer.
pub struct RelayWire<P: FnMut(&[u8])> {
    shared: Arc<Shared>,
    put: P,
    request: Vec<u8>,
    answer: Vec<u8>,
    sent: usize,
    next: u32,
    asked: u32,
    /// Called once when a call outlives `STUCK_AFTER` requests: it interrupts the helper's call.
    interrupt: fn(),
    stuck: u32,
    pub counts: Counts,
}

impl<P: FnMut(&[u8])> RelayWire<P> {
    pub fn new(shared: Arc<Shared>, put: P, interrupt: fn()) -> RelayWire<P> {
        RelayWire {
            shared,
            put,
            request: Vec::new(),
            answer: Vec::new(),
            sent: 0,
            next: 1,
            asked: 0,
            interrupt,
            stuck: 0,
            counts: Counts::default(),
        }
    }

    fn status(code: u16, reason: &str) -> Vec<u8> {
        alloc::format!("HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\n\r\n").into_bytes()
    }

    /// Takes the request once it is whole: the head, and the body `Content-Length` says.
    fn complete(&mut self) {
        if !self.answer.is_empty() || self.shared.state.load(Ordering::Acquire) == PENDING {
            return;
        }
        let Some(end) = self.request.windows(4).position(|w| w == b"\r\n\r\n") else {
            return;
        };
        let head = &self.request[..end];
        let length = head
            .split(|&b| b == b'\n')
            .filter_map(|line| core::str::from_utf8(line).ok())
            .find_map(|line| {
                let (name, value) = line.trim().split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())?
            });
        let Some(length) = length else {
            self.answer = Self::status(400, "Bad Request");
            return;
        };
        let body = end + 4;
        if self.request.len() < body + length {
            return;
        }
        if length > relay::BATCH_MAX || length == 0 {
            self.counts.too_big += 1;
            self.answer = Self::status(413, "Payload Too Large");
            return;
        }
        (self.put)(&self.request[body..body + length]);
        self.asked = self.next;
        self.next = self.next.wrapping_add(1).max(1);
        self.shared.number.store(self.asked, Ordering::Relaxed);
        self.shared.length.store(length as u32, Ordering::Relaxed);
        self.shared.state.store(PENDING, Ordering::Release);
    }
}

impl<P: FnMut(&[u8])> Wire for RelayWire<P> {
    fn open(&mut self) -> Result<(), WireError> {
        match self.shared.state.load(Ordering::Acquire) {
            CLOSED => Err(WireError::Failed),
            PENDING => {
                // The call of a request the link gave up on has not returned: no second batch in
                // the buffer before its answer.
                self.counts.busy += 1;
                self.stuck += 1;
                if self.stuck == STUCK_AFTER {
                    (self.interrupt)();
                }
                Err(WireError::Failed)
            }
            _ => {
                self.stuck = 0;
                self.shared.state.store(IDLE, Ordering::Release);
                self.request.clear();
                self.answer.clear();
                self.sent = 0;
                Ok(())
            }
        }
    }

    fn connected(&mut self) -> Result<bool, WireError> {
        Ok(true)
    }

    fn write(&mut self, bytes: &[u8]) -> Result<usize, WireError> {
        self.request.extend_from_slice(bytes);
        self.complete();
        Ok(bytes.len())
    }

    fn read(&mut self, out: &mut [u8]) -> Result<usize, WireError> {
        if self.answer.is_empty() {
            match self.shared.state.load(Ordering::Acquire) {
                CLOSED => return Err(WireError::Failed),
                DONE => {
                    let replied = self.shared.replied.load(Ordering::Relaxed);
                    let outcome = self.shared.outcome.load(Ordering::Relaxed);
                    self.shared.state.store(IDLE, Ordering::Release);
                    if replied != self.asked {
                        self.counts.stale += 1;
                        return Err(WireError::Failed);
                    }
                    self.answer = match outcome {
                        relay::SENT => Self::status(200, "OK"),
                        relay::REFUSED => Self::status(400, "Bad Request"),
                        _ => Self::status(503, "Service Unavailable"),
                    };
                }
                _ => return Err(WireError::WouldBlock),
            }
        }
        let n = out.len().min(self.answer.len() - self.sent);
        out[..n].copy_from_slice(&self.answer[self.sent..self.sent + n]);
        self.sent += n;
        Ok(n)
    }

    fn close(&mut self) {
        // A call that is still pending stays pending: `open` refuses until it returns.
        if self.shared.state.load(Ordering::Acquire) == DONE {
            self.shared.state.store(IDLE, Ordering::Release);
        }
        self.request.clear();
        self.answer.clear();
        self.sent = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::RefCell;

    struct Fixed(Vec<Result<(u32, u32), Closed>>);

    impl Caller for Fixed {
        fn call(&mut self, number: u32, _: u32) -> Result<(u32, u32), Closed> {
            match self.0.remove(0) {
                Ok((0, o)) => Ok((number, o)),
                other => other,
            }
        }
    }

    fn request(body: &[u8]) -> Vec<u8> {
        let mut r = alloc::format!(
            "POST /v1/traces HTTP/1.1\r\nHost: cwrelay\r\nContent-Type: application/x-protobuf\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        r.extend_from_slice(body);
        r
    }

    fn answer(wire: &mut impl Wire) -> Vec<u8> {
        let mut out = [0u8; 512];
        let n = wire.read(&mut out).unwrap();
        out[..n].to_vec()
    }

    #[test]
    fn a_batch_is_put_in_the_buffer_called_and_answered_in_http() {
        let shared = Shared::new();
        let kept = RefCell::new(Vec::new());
        let mut wire = RelayWire::new(
            shared.clone(),
            |b: &[u8]| *kept.borrow_mut() = b.to_vec(),
            || {},
        );
        let mut caller = Fixed(vec![Ok((0, relay::SENT))]);
        wire.open().unwrap();
        assert!(wire.connected().unwrap());
        let r = request(b"abc");
        // The request arrives in two writes.
        wire.write(&r[..30]).unwrap();
        assert!(kept.borrow().is_empty());
        wire.write(&r[30..]).unwrap();
        assert_eq!(*kept.borrow(), b"abc");
        assert_eq!(wire.read(&mut [0; 8]), Err(WireError::WouldBlock));
        assert!(shared.serve_once(&mut caller));
        assert!(!shared.serve_once(&mut caller));
        assert!(answer(&mut wire).starts_with(b"HTTP/1.1 200 OK\r\n"));
        // The end of the answer is the end of the stream.
        assert_eq!(wire.read(&mut [0; 8]), Ok(0));
        wire.close();
        wire.open().unwrap();
    }

    #[test]
    fn the_outcomes_are_200_400_and_503() {
        for (outcome, line) in [
            (relay::SENT, "HTTP/1.1 200 OK"),
            (relay::REFUSED, "HTTP/1.1 400 Bad Request"),
            (relay::RETRY, "HTTP/1.1 503 Service Unavailable"),
            (99, "HTTP/1.1 503 Service Unavailable"),
        ] {
            let shared = Shared::new();
            let mut wire = RelayWire::new(shared.clone(), |_: &[u8]| {}, || {});
            wire.open().unwrap();
            wire.write(&request(b"x")).unwrap();
            shared.serve_once(&mut Fixed(vec![Ok((0, outcome))]));
            let a = answer(&mut wire);
            assert!(a.starts_with(line.as_bytes()), "{outcome}: {a:?}");
        }
    }

    #[test]
    fn a_batch_over_the_buffer_or_of_no_bytes_is_not_called() {
        let shared = Shared::new();
        let mut wire = RelayWire::new(shared.clone(), |_: &[u8]| panic!("put"), || {});
        for body in [alloc::vec![0u8; relay::BATCH_MAX + 1], Vec::new()] {
            wire.open().unwrap();
            wire.write(&request(&body)).unwrap();
            assert!(answer(&mut wire).starts_with(b"HTTP/1.1 413"));
            assert!(!shared.serve_once(&mut Fixed(vec![])));
        }
        assert_eq!(wire.counts.too_big, 2);
        // The longest batch goes.
        let mut wire = RelayWire::new(
            shared.clone(),
            |b: &[u8]| assert_eq!(b.len(), relay::BATCH_MAX),
            || {},
        );
        wire.open().unwrap();
        wire.write(&request(&alloc::vec![7u8; relay::BATCH_MAX]))
            .unwrap();
        assert_eq!(shared.state.load(Ordering::Acquire), PENDING);
    }

    #[test]
    fn a_reply_with_the_number_of_another_batch_is_dropped_and_counted() {
        let shared = Shared::new();
        let mut wire = RelayWire::new(shared.clone(), |_: &[u8]| {}, || {});
        wire.open().unwrap();
        wire.write(&request(b"x")).unwrap();
        shared.serve_once(&mut Fixed(vec![Ok((77, relay::SENT))]));
        assert_eq!(wire.read(&mut [0; 8]), Err(WireError::Failed));
        assert_eq!(wire.counts.stale, 1);
    }

    #[test]
    fn a_call_that_outlives_the_link_keeps_the_wire_closed_to_a_second_batch() {
        let shared = Shared::new();
        let mut wire = RelayWire::new(shared.clone(), |_: &[u8]| {}, || {});
        wire.open().unwrap();
        wire.write(&request(b"x")).unwrap();
        // The link gives up and closes; the call has not returned.
        wire.close();
        assert_eq!(wire.open(), Err(WireError::Failed));
        assert_eq!(wire.counts.busy, 1);
        shared.serve_once(&mut Fixed(vec![Ok((0, relay::SENT))]));
        // Now the wire is free again; the old answer is not read.
        wire.close();
        wire.open().unwrap();
        assert_eq!(wire.read(&mut [0; 8]), Err(WireError::WouldBlock));
    }

    static INTERRUPTS: AtomicU32 = AtomicU32::new(0);

    #[test]
    fn a_call_that_stays_pending_is_interrupted_once_and_the_wire_goes_on() {
        let shared = Shared::new();
        let mut wire = RelayWire::new(
            shared.clone(),
            |_: &[u8]| {},
            || {
                INTERRUPTS.fetch_add(1, Ordering::Relaxed);
            },
        );
        wire.open().unwrap();
        wire.write(&request(b"x")).unwrap();
        wire.close();
        for _ in 0..STUCK_AFTER + 3 {
            assert_eq!(wire.open(), Err(WireError::Failed));
        }
        assert_eq!(INTERRUPTS.load(Ordering::Relaxed), 1);
        // The interrupted call returns with a number that is no batch's: the wire is free again.
        shared.serve_once(&mut Fixed(vec![Ok((9, relay::RETRY))]));
        wire.open().unwrap();
        wire.write(&request(b"y")).unwrap();
        assert_eq!(shared.state.load(Ordering::Acquire), PENDING);
    }

    #[test]
    fn a_closed_channel_fails_every_request() {
        let shared = Shared::new();
        let mut wire = RelayWire::new(shared.clone(), |_: &[u8]| {}, || {});
        wire.open().unwrap();
        wire.write(&request(b"x")).unwrap();
        shared.serve_once(&mut Fixed(vec![Err(Closed)]));
        assert!(shared.closed());
        assert_eq!(wire.read(&mut [0; 8]), Err(WireError::Failed));
        assert_eq!(wire.open(), Err(WireError::Failed));
    }

    #[test]
    fn the_numbers_count_up_from_one_and_skip_zero() {
        let shared = Shared::new();
        let mut wire = RelayWire::new(shared.clone(), |_: &[u8]| {}, || {});
        wire.next = u32::MAX;
        for want in [u32::MAX, 1, 2] {
            wire.open().unwrap();
            wire.write(&request(b"x")).unwrap();
            assert_eq!(shared.number.load(Ordering::Relaxed), want);
            shared.serve_once(&mut Fixed(vec![Ok((0, relay::SENT))]));
            answer(&mut wire);
            wire.close();
        }
    }
}
