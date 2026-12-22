// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! One HTTP exchange at a time over a plain TCP connection, as a state machine that never waits:
//! each `step` makes the calls that would not block and returns. The connection serves one
//! request and closes. Connect, the whole write and the whole read each have a deadline of a second. A failure goes
//! to the sender (`failed`), which retries with jitter within its lifetime; three failures in a
//! row open a circuit for five seconds, so a collector that is down costs one connect an
//! attempt window and no more. There is no TLS in this step.

use alloc::vec::Vec;
use otlp::sender::{Outcome, Sender};

pub const CONNECT_MS: u64 = 1000;
pub const IO_MS: u64 = 1000;
/// The deadline of the answer of `cwrelay`: its own transfer to CloudWatch may take a connect of
/// 2 s, a transfer of 5 s and a refresh of the credentials of 3 s, with room.
pub const RELAY_READ_MS: u64 = 12_000;
pub const CIRCUIT_AFTER: u32 = 3;
pub const COOLDOWN_MS: u64 = 5000;
const HEADERS_MAX: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    WouldBlock,
    Failed,
}

/// A non-blocking TCP connection to the collector.
pub trait Wire {
    /// Starts a connection; the socket is non-blocking.
    fn open(&mut self) -> Result<(), WireError>;
    /// Ok(true) when the connection is made, Ok(false) while it is under way.
    fn connected(&mut self) -> Result<bool, WireError>;
    fn write(&mut self, bytes: &[u8]) -> Result<usize, WireError>;
    /// Ok(0) is the end of the stream.
    fn read(&mut self, out: &mut [u8]) -> Result<usize, WireError>;
    fn close(&mut self);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub accepted: u64,
    pub permanent: u64,
    pub retries: u64,
    pub exhausted: u64,
    pub failures: u64,
    pub timeouts: u64,
    pub circuit_opens: u64,
}

enum State {
    Idle,
    Connecting(u64),
    Writing(usize, u64),
    Reading(u64),
}

pub struct Link {
    /// The deadline of the answer.
    read_ms: u64,
    state: State,
    out: Vec<u8>,
    headers: Vec<u8>,
    rng: u32,
    failures: u32,
    quiet_until: u64,
    pub counts: Counts,
    #[cfg(feature = "break-no-retry")]
    drop_next: bool,
}

impl Link {
    pub fn new(seed: u32, read_ms: u64) -> Link {
        Link {
            read_ms,
            state: State::Idle,
            out: Vec::new(),
            headers: Vec::new(),
            rng: seed | 1,
            failures: 0,
            quiet_until: 0,
            counts: Counts::default(),
            #[cfg(feature = "break-no-retry")]
            drop_next: false,
        }
    }

    pub fn busy(&self) -> bool {
        !matches!(self.state, State::Idle)
    }

    fn random(&mut self) -> u32 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.rng = x;
        x
    }

    fn fail(&mut self, now: u64, wire: &mut impl Wire, sender: &mut Sender) {
        wire.close();
        self.state = State::Idle;
        self.counts.failures += 1;
        self.failures += 1;
        if self.failures >= CIRCUIT_AFTER {
            self.failures = 0;
            self.quiet_until = now + COOLDOWN_MS;
            self.counts.circuit_opens += 1;
        }
        let r = self.random();
        match sender.failed(now, || r) {
            Ok(Outcome::RetryAt(_)) => {
                self.counts.retries += 1;
                #[cfg(feature = "break-no-retry")]
                {
                    self.drop_next = true;
                }
            }
            Ok(Outcome::Exhausted) => self.counts.exhausted += 1,
            _ => {}
        }
    }

    /// Makes the progress that does not block.
    pub fn step(
        &mut self,
        now: u64,
        unix_ms: Option<u64>,
        wire: &mut impl Wire,
        sender: &mut Sender,
    ) {
        for _ in 0..8 {
            match self.state {
                State::Idle => {
                    if now < self.quiet_until {
                        return;
                    }
                    let Some(request) = sender.poll(now) else {
                        return;
                    };
                    self.out.clear();
                    self.out.extend_from_slice(request);
                    #[cfg(feature = "break-no-retry")]
                    if core::mem::take(&mut self.drop_next) {
                        let _ = sender.response(b"HTTP/1.1 400 Dropped\r\n\r\n", now, || 0);
                        continue;
                    }
                    self.headers.clear();
                    if wire.open().is_err() {
                        self.fail(now, wire, sender);
                        return;
                    }
                    self.state = State::Connecting(now);
                }
                State::Connecting(since) => match wire.connected() {
                    Ok(true) => self.state = State::Writing(0, now),
                    Ok(false) => {
                        if now.saturating_sub(since) > CONNECT_MS {
                            self.counts.timeouts += 1;
                            self.fail(now, wire, sender);
                        }
                        return;
                    }
                    Err(_) => {
                        self.fail(now, wire, sender);
                        return;
                    }
                },
                State::Writing(sent, since) => match wire.write(&self.out[sent..]) {
                    Ok(n) if n > 0 => {
                        let sent = sent + n;
                        // One deadline for the whole write: a collector that takes a byte a
                        // second does not hold the link.
                        self.state = if sent == self.out.len() {
                            State::Reading(now)
                        } else if now.saturating_sub(since) > IO_MS {
                            self.counts.timeouts += 1;
                            self.fail(now, wire, sender);
                            return;
                        } else {
                            State::Writing(sent, since)
                        };
                    }
                    Ok(_) | Err(WireError::WouldBlock) => {
                        if now.saturating_sub(since) > IO_MS {
                            self.counts.timeouts += 1;
                            self.fail(now, wire, sender);
                        }
                        return;
                    }
                    Err(WireError::Failed) => {
                        self.fail(now, wire, sender);
                        return;
                    }
                },
                State::Reading(since) => {
                    let mut chunk = [0u8; 512];
                    match wire.read(&mut chunk) {
                        Ok(0) | Err(WireError::Failed) => {
                            self.fail(now, wire, sender);
                            return;
                        }
                        Ok(n) => {
                            self.headers.extend_from_slice(&chunk[..n]);
                            let end = self.headers.windows(4).position(|w| w == b"\r\n\r\n");
                            let Some(end) = end else {
                                if self.headers.len() > HEADERS_MAX {
                                    self.fail(now, wire, sender);
                                    return;
                                }
                                continue;
                            };
                            wire.close();
                            self.state = State::Idle;
                            let r = self.random();
                            match sender.response_at(&self.headers[..end + 4], now, unix_ms, || r) {
                                Ok(Outcome::Accepted) => {
                                    self.counts.accepted += 1;
                                    self.failures = 0;
                                }
                                Ok(Outcome::Permanent(_)) => {
                                    self.counts.permanent += 1;
                                    self.failures = 0;
                                }
                                Ok(Outcome::RetryAt(_)) => {
                                    self.counts.retries += 1;
                                    #[cfg(feature = "break-no-retry")]
                                    {
                                        self.drop_next = true;
                                    }
                                }
                                Ok(Outcome::Exhausted) => self.counts.exhausted += 1,
                                Err(_) => {
                                    // A malformed answer: the exchange failed.
                                    self.counts.failures += 1;
                                    let r = self.random();
                                    let _ = sender.failed(now, || r);
                                }
                            }
                        }
                        Err(WireError::WouldBlock) => {
                            if now.saturating_sub(since) > self.read_ms {
                                self.counts.timeouts += 1;
                                self.fail(now, wire, sender);
                            }
                            return;
                        }
                    }
                }
            }
        }
    }
}
