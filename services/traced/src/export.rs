// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! From finished calls to queued OTLP requests. Each call becomes two spans: `ipc.call` (client)
//! and its child `ipc.serve` (server), in one trace. The attributes are the numbers of the two
//! threads, which the kernel's rings carry, and `process.executable.name` of the program that
//! runs each thread, when the services that made the processes name it (`names`): on the call the
//! caller's name, with the callee's as `callee.process.executable.name`, and on the serve the
//! callee's. A thread with no name leaves the attribute off. Calls wait in a
//! bounded list and go out as one request when 64 calls (128 spans) are ready or the oldest has
//! waited 250 ms. A request that finds the queue of the sender full is dropped and counted.

use crate::calls::Call;
use crate::clock::Clock;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use otlp::sender::{Error as QueueError, Sender};
use otlp::{Kind, Span, Status, Value};

pub const BATCH_CALLS: usize = otlp::MAX_SPANS / if cfg!(feature = "live-ring") { 3 } else { 2 };
pub const FLUSH_MS: u64 = 250;
pub const PENDING_CALLS: usize = 512;
pub const SCOPE: &str = "stafeto.kernel.stamps";
/// The attribute of the program that runs a thread, and that of the callee on the call.
pub const NAME: &str = "process.executable.name";
pub const CALLEE_NAME: &str = "callee.process.executable.name";
/// The serial of the process of a thread, which the probe checks against what init says.
pub const SERIAL: &str = "process.serial";
pub const CALLER_SERIAL: &str = "caller.process.serial";
pub const CALLEE_SERIAL: &str = "callee.process.serial";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub spans: u64,
    pub requests: u64,
    /// Calls the wall clock could not place (unset, or a step crossed them).
    pub unmapped: u64,
    /// Calls pushed out of the waiting list.
    pub dropped_waiting: u64,
    /// Spans of requests the full queue refused.
    pub dropped_queue: u64,
    pub encode_errors: u64,
}

/// A call with the names of the programs of its two threads, when they are known.
#[derive(Clone, Debug)]
pub struct Named {
    pub request: Option<crate::calls::Observation>,
    pub call: Call,
    pub caller: Option<Rc<str>>,
    pub callee: Option<Rc<str>>,
}

struct Timed {
    request: Option<(u64, u64)>,
    call: Call,
    caller: Option<Rc<str>>,
    callee: Option<Rc<str>>,
    start: u64,
    serve: u64,
    end: u64,
}

pub struct Exporter {
    service: String,
    host: String,
    waiting: VecDeque<Timed>,
    oldest_ms: u64,
    buffer: Vec<u8>,
    pub counts: Counts,
}

impl Exporter {
    pub fn metrics(
        &mut self,
        sender: &mut Sender,
        now_ms: u64,
        start: u64,
        now: u64,
        points: &[(&str, otlp::metrics::Measure)],
    ) -> bool {
        let Ok(n) = otlp::metrics::encode(
            &mut self.buffer,
            &self.service,
            "traced",
            start,
            now,
            points,
        ) else {
            return false;
        };
        sender
            .metrics(&self.host, &self.buffer[..n], now_ms)
            .is_ok()
    }

    pub fn new(service: &str, host: String) -> Exporter {
        Exporter {
            service: String::from(service),
            host,
            waiting: VecDeque::new(),
            oldest_ms: 0,
            buffer: alloc::vec![0; otlp::MAX_BATCH],
            counts: Counts::default(),
        }
    }

    pub fn waiting(&self) -> usize {
        self.waiting.len()
    }

    pub fn submit(&mut self, calls: &[Named], clock: &Clock, now_ms: u64) {
        for named in calls {
            let call = named.call;
            let (Some(start), Some(serve), Some(end)) = (
                clock.unix(call.start),
                clock.unix(call.serve_start),
                clock.unix(call.end),
            ) else {
                self.counts.unmapped += 1;
                continue;
            };
            if self.waiting.is_empty() {
                self.oldest_ms = now_ms;
            }
            if self.waiting.len() >= PENDING_CALLS {
                self.waiting.pop_front();
                self.counts.dropped_waiting += 1;
            }
            self.waiting.push_back(Timed {
                request: named
                    .request
                    .and_then(|(a, b, ..)| Some((clock.unix(a)?, clock.unix(b)?))),
                call,
                caller: named.caller.clone(),
                callee: named.callee.clone(),
                start,
                serve,
                end,
            });
        }
    }

    /// Encodes full batches, and a part batch that has waited long enough, into the queue.
    pub fn flush(&mut self, sender: &mut Sender, now_ms: u64) {
        while !self.waiting.is_empty()
            && (self.waiting.len() >= BATCH_CALLS
                || now_ms.saturating_sub(self.oldest_ms) >= FLUSH_MS)
        {
            let n = self.waiting.len().min(BATCH_CALLS);
            let batch: Vec<Timed> = self.waiting.drain(..n).collect();
            self.oldest_ms = now_ms;
            let call_attributes: Vec<Vec<(&str, Value<'_>)>> = batch
                .iter()
                .map(|t| {
                    let mut a = alloc::vec![
                        ("caller.thread", Value::Int(i64::from(t.call.caller))),
                        ("callee.thread", Value::Int(i64::from(t.call.callee))),
                    ];
                    if t.call.caller_serial != 0 {
                        a.push((CALLER_SERIAL, Value::Int(i64::from(t.call.caller_serial))));
                    }
                    if t.call.callee_serial != 0 {
                        a.push((CALLEE_SERIAL, Value::Int(i64::from(t.call.callee_serial))));
                    }
                    if let Some(name) = &t.caller {
                        a.push((NAME, Value::Text(name)));
                    }
                    if let Some(name) = &t.callee {
                        a.push((CALLEE_NAME, Value::Text(name)));
                    }
                    a
                })
                .collect();
            let serve_attributes: Vec<Vec<(&str, Value<'_>)>> = batch
                .iter()
                .map(|t| {
                    let mut a = alloc::vec![("thread", Value::Int(i64::from(t.call.callee)))];
                    if t.call.callee_serial != 0 {
                        a.push((SERIAL, Value::Int(i64::from(t.call.callee_serial))));
                    }
                    if let Some(name) = &t.callee {
                        a.push((NAME, Value::Text(name)));
                    }
                    a
                })
                .collect();
            let observations: Vec<_> = batch
                .iter()
                .map(|t| {
                    let (begin, _, lane, thread, mark) = t.call.observation.unwrap_or_default();
                    #[cfg(feature = "break-live-mark")]
                    let mark = mark.wrapping_add(1);
                    [
                        ("netd.mark", Value::Int(mark as i64)),
                        ("netd.begin", Value::Int(begin as i64)),
                        ("netd.lane", Value::Int(lane.into())),
                        ("netd.dispatch.thread", Value::Int(thread.into())),
                    ]
                })
                .collect();
            let mut spans = Vec::with_capacity(3 * n);
            for (i, t) in batch.iter().enumerate() {
                spans.push(Span {
                    trace_id: t.call.trace_id,
                    span_id: t.call.call_id,
                    parent: None,
                    name: "ipc.call",
                    kind: Kind::Client,
                    start_unix_ns: t.start,
                    end_unix_ns: t.end.max(t.start),
                    attributes: &call_attributes[i],
                    status: Status::Unset,
                });
                spans.push(Span {
                    trace_id: t.call.trace_id,
                    span_id: t.call.serve_id,
                    parent: Some(t.call.call_id),
                    name: "ipc.serve",
                    kind: Kind::Server,
                    start_unix_ns: t.serve.clamp(t.start, t.end.max(t.start)),
                    end_unix_ns: t.end.max(t.start),
                    attributes: &serve_attributes[i],
                    status: Status::Unset,
                });
                if let Some((a, b)) = t.request {
                    let mut id = t.call.serve_id;
                    id[0] ^= 128;
                    if id != [0; 8] && id != t.call.call_id {
                        spans.push(Span {
                            trace_id: t.call.trace_id,
                            span_id: id,
                            parent: Some(t.call.serve_id),
                            name: "netd.request",
                            kind: Kind::Internal,
                            start_unix_ns: a,
                            end_unix_ns: b,
                            attributes: &observations[i],
                            status: Status::Unset,
                        });
                    }
                }
            }
            let size = match otlp::encode(&mut self.buffer, &self.service, &[], SCOPE, &spans) {
                Ok(size) => size,
                Err(_) => {
                    self.counts.encode_errors += 1;
                    continue;
                }
            };
            match sender.enqueue(&self.host, &self.buffer[..size], now_ms) {
                Ok(()) => {
                    self.counts.requests += 1;
                    self.counts.spans += spans.len() as u64;
                }
                Err(QueueError::Full) => self.counts.dropped_queue += spans.len() as u64,
                Err(_) => self.counts.encode_errors += 1,
            }
        }
    }
}
