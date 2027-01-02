// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The protocol of the graphics processor service of the Raspberry Pi 5
//! (V3D 7.1), proto_wire: the numbers of its methods, which never change
//! once given, its codes and the bodies of its messages. Its clients are
//! the lower layer of Mesa's v3d driver (ports/mesa/stafeto/v3d), which
//! holds the same layouts in C; `golden.txt` beside this crate holds the
//! bytes of one message of each kind, and the tests of both sides compare
//! with it. Every number goes low byte first. Version 1 may still change
//! until the service ships.
//!
//! | Method | Request after the header | Reply |
//! |---|---|---|
//! | OPEN (1) | `overflow` u32 (bytes of the overflow pool the client adds next), zero u32 | status, `session` u32, `address_limit` u64 |
//! | PARAM (2) | `param` u32, zero u32 | status, zero u32, `value` u64 |
//! | POOL_ADD (3) | `purpose` u32 (0 buffers, 1 overflow), zero u32, `length` u64; one handle, a copy of the memory object | status, `pool` u32, `address` u64 |
//! | POOL_DROP (4) | `pool` u32, zero u32 | status alone, once the pin is gone |
//! | SUBMIT (5) | [`Submit`], 48 bytes | status, zero u32, `seq` u64, `completed` u64, `overflow_peak` u64, `lost` u32, zero u32 |
//! | WAIT (6) | `kind` u32 (0 a number, 1 room in the queue), zero u32, `seq` u64, `timeout_ns` u64 | status, zero u32, `completed` u64 |
//! | STATE (7) | nothing | status, `resets` u32, `completed` u64, `overflow_peak` u64, `lost` u32, zero u32 |
//!
//! Numbers 8 and 9 are kept for the texture formatting unit and the compute
//! queue. A refusal is the status alone.
//!
//! What a service promises:
//!
//! - The jobs of one session run one after another in the order of their
//!   SUBMITs. SUBMIT therefore carries no dependency inside a session. All
//!   contexts of one screen share its session, so their jobs run in the
//!   order the program submits them: a context sees what another one drew
//!   before it, and a long job of one context delays the next job of the
//!   others.
//! - `seq` counts up from 1 in each session. `completed` is the highest
//!   number such that the processor has finished with the job of that
//!   number and of every number below it: it neither reads nor writes
//!   their memory any more. After a reset the dropped jobs count as
//!   completed only once the service has seen the processor stop. The
//!   client gives a range of a pool a new use only below `completed`.
//! - WAIT answers when the number is completed, when the queue has room, or
//!   with TIMED_OUT when `timeout_ns` is over; `u64::MAX` waits with no
//!   limit. After a reset a wait for a dropped job succeeds. A WAIT for a
//!   number the session has not submitted gives INVALID.
//! - `resets` counts the resets charged to this session: a job that hung,
//!   broke the rules of its table or ran out of overflow memory. `lost` is
//!   how many of them were for want of overflow memory, which the client
//!   mends by adding a pool. A job the service holds because its user's
//!   resets came too fast waits; nothing is lost or counted for it.
//! - `overflow_peak` is the most bytes of overflow memory any one job of the
//!   session has been given, the first chunk and every chunk after it; for a
//!   job lost for want of a chunk it is at least the bytes of all the
//!   session's overflow pools. The chunks come from those pools and return
//!   to use when the rendering of their job has ended.
//! - A service checks the size and the rights of the object of a POOL_ADD,
//!   counts the overflow pools really added (OPEN declares only what the
//!   client means to add), and takes an empty binning list
//!   (`bcl_start == bcl_end`) to mean no binning.
//! - `wait_session` and `wait_seq` make a job wait for a number of another
//!   session, for a service of composition that reads a client's buffer. A
//!   number of a session that is gone counts as completed. A service says in
//!   PARAM [`param::CROSS_SESSION_WAIT`] whether it does this; one that
//!   does not refuses a `wait_session` other than 0 with UNSUPPORTED.

#![cfg_attr(not(test), no_std)]

use proto_wire::{Header, Reader, Status, Writer};

pub const VERSION: u16 = 1;

/// The name of the service in init's tables.
pub const NAME: &str = "gpu";

/// The queue of the session holds all the jobs it can: WAIT for room.
pub const FULL: u32 = 1601;
/// The time of a WAIT is over.
pub const TIMED_OUT: u32 = 1602;
/// A word of the request is out of its values.
pub const INVALID: u32 = 1603;
/// Every session or every pool of the session is taken.
pub const LIMIT: u32 = 1604;
/// The service does not have what the request asks for.
pub const UNSUPPORTED: u32 = 1605;
/// The graphics processor is out of use.
pub const DEVICE: u32 = 1606;

/// The size and alignment of a page: pools and their addresses keep it.
pub const PAGE: u64 = 4096;
/// The pools of one session.
pub const POOLS: usize = 16;
/// The bytes of the largest pool.
pub const POOL_MAX: u64 = 256 << 20;
/// The addresses of the processor are 32 bits wide.
pub const ADDRESS_END: u64 = 1 << 32;

/// The flag of SUBMIT: clean the caches of the processor before the job.
pub const FLUSH_CACHE: u32 = 1;

/// The numbers of PARAM: 0 to 16 are those of `enum drm_v3d_param` of
/// Mesa's `v3d_drm.h`.
pub mod param {
    pub const UIFCFG: u32 = 0;
    pub const HUB_IDENT1: u32 = 1;
    pub const CORE0_IDENT2: u32 = 6;
    pub const SUPPORTS_TFU: u32 = 7;
    pub const SUPPORTS_CSD: u32 = 8;
    pub const SUPPORTS_CACHE_FLUSH: u32 = 9;
    pub const SUPPORTS_PERFMON: u32 = 10;
    pub const SUPPORTS_MULTISYNC: u32 = 11;
    pub const SUPPORTS_CPU_QUEUE: u32 = 12;
    pub const GLOBAL_RESET_COUNTER: u32 = 15;
    pub const CONTEXT_RESET_COUNTER: u32 = 16;
    /// Ours: 1 when SUBMIT takes `wait_session`.
    pub const CROSS_SESSION_WAIT: u32 = 64;
}

pub const fn code(code: u32) -> Status {
    Status::Unknown(code)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Open = 1,
    Param = 2,
    PoolAdd = 3,
    PoolDrop = 4,
    Submit = 5,
    Wait = 6,
    State = 7,
}

impl Method {
    pub const ALL: [Method; 7] = [
        Method::Open,
        Method::Param,
        Method::PoolAdd,
        Method::PoolDrop,
        Method::Submit,
        Method::Wait,
        Method::State,
    ];

    pub const fn number(self) -> u16 {
        self as u16
    }

    pub fn from_number(number: u16) -> Option<Method> {
        Method::ALL.into_iter().find(|m| m.number() == number)
    }

    pub const fn header(self) -> Header {
        Header::new(self.number(), VERSION)
    }
}

fn zero(r: &mut Reader<'_>) -> Result<(), Status> {
    match r.u32()? {
        0 => Ok(()),
        _ => Err(Status::BadSize),
    }
}

fn check(ok: bool) -> Result<(), Status> {
    if ok { Ok(()) } else { Err(code(INVALID)) }
}

/// What a POOL_ADD is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// Buffers, shaders, command lists and tile state.
    Buffers = 0,
    /// Memory the binner takes when a frame outgrows its own.
    Overflow = 1,
}

/// The two command lists of a frame and the memory of the binner.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Submit {
    pub bcl_start: u32,
    pub bcl_end: u32,
    pub rcl_start: u32,
    pub rcl_end: u32,
    pub qma: u32,
    pub qms: u32,
    pub qts: u32,
    pub flags: u32,
    pub wait_session: u32,
    pub wait_seq: u64,
}

impl Submit {
    /// The bounds a service checks before the job goes to the processor.
    /// The addresses themselves go through the session's table, so any
    /// value below the limit is allowed. An empty binning list is allowed
    /// (the job renders only); an empty rendering list is not.
    pub fn check(&self) -> Result<(), Status> {
        check(self.bcl_start <= self.bcl_end)?;
        check(self.rcl_start < self.rcl_end)?;
        check(u64::from(self.qma) + u64::from(self.qms) <= ADDRESS_END)?;
        check(u64::from(self.qts) % PAGE == 0)?;
        check(self.flags & !FLUSH_CACHE == 0)?;
        check(self.wait_session != 0 || self.wait_seq == 0)
    }
}

/// A request without its header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Open { overflow: u32 },
    Param { param: u32 },
    PoolAdd { purpose: Purpose, length: u64 },
    PoolDrop { pool: u32 },
    Submit(Submit),
    Wait { target: Target, timeout_ns: u64 },
    State,
}

/// What a WAIT waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Number(u64),
    Room,
}

impl Request {
    pub fn method(&self) -> Method {
        match self {
            Request::Open { .. } => Method::Open,
            Request::Param { .. } => Method::Param,
            Request::PoolAdd { .. } => Method::PoolAdd,
            Request::PoolDrop { .. } => Method::PoolDrop,
            Request::Submit(_) => Method::Submit,
            Request::Wait { .. } => Method::Wait,
            Request::State => Method::State,
        }
    }

    /// The handles that come with the request.
    pub fn handles(&self) -> usize {
        usize::from(matches!(self, Request::PoolAdd { .. }))
    }

    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        self.method().header().write(w)?;
        match *self {
            Request::Open { overflow } => {
                w.u32(overflow)?;
                w.u32(0)
            }
            Request::Param { param } => {
                w.u32(param)?;
                w.u32(0)
            }
            Request::PoolAdd { purpose, length } => {
                w.u32(purpose as u32)?;
                w.u32(0)?;
                w.u64(length)
            }
            Request::PoolDrop { pool } => {
                w.u32(pool)?;
                w.u32(0)
            }
            Request::Submit(s) => {
                for word in [
                    s.bcl_start,
                    s.bcl_end,
                    s.rcl_start,
                    s.rcl_end,
                    s.qma,
                    s.qms,
                    s.qts,
                    s.flags,
                    s.wait_session,
                    0,
                ] {
                    w.u32(word)?;
                }
                w.u64(s.wait_seq)
            }
            Request::Wait { target, timeout_ns } => {
                let (kind, seq) = match target {
                    Target::Number(seq) => (0, seq),
                    Target::Room => (1, 0),
                };
                w.u32(kind)?;
                w.u32(0)?;
                w.u64(seq)?;
                w.u64(timeout_ns)
            }
            Request::State => Ok(()),
        }
    }

    /// A whole request: its size, its zero words and the values of its
    /// fields are checked here, the number of handles by the caller
    /// (`handles`).
    pub fn read(bytes: &[u8]) -> Result<Request, Status> {
        let mut r = Reader::new(bytes);
        let header = Header::read(&mut r)?;
        if header.version != VERSION {
            return Err(Status::BadVersion);
        }
        let method = Method::from_number(header.method).ok_or(Status::UnknownMethod)?;
        let request = match method {
            Method::Open => {
                let overflow = r.u32()?;
                zero(&mut r)?;
                check(u64::from(overflow) % PAGE == 0 && u64::from(overflow) <= POOL_MAX)?;
                Request::Open { overflow }
            }
            Method::Param => {
                let param = r.u32()?;
                zero(&mut r)?;
                Request::Param { param }
            }
            Method::PoolAdd => {
                let purpose = r.u32()?;
                zero(&mut r)?;
                let length = r.u64()?;
                let purpose = match purpose {
                    0 => Purpose::Buffers,
                    1 => Purpose::Overflow,
                    _ => return Err(code(INVALID)),
                };
                check(length != 0 && length % PAGE == 0 && length <= POOL_MAX)?;
                Request::PoolAdd { purpose, length }
            }
            Method::PoolDrop => {
                let pool = r.u32()?;
                zero(&mut r)?;
                Request::PoolDrop { pool }
            }
            Method::Submit => {
                let mut s = Submit {
                    bcl_start: r.u32()?,
                    bcl_end: r.u32()?,
                    rcl_start: r.u32()?,
                    rcl_end: r.u32()?,
                    qma: r.u32()?,
                    qms: r.u32()?,
                    qts: r.u32()?,
                    flags: r.u32()?,
                    wait_session: r.u32()?,
                    wait_seq: 0,
                };
                zero(&mut r)?;
                s.wait_seq = r.u64()?;
                s.check()?;
                Request::Submit(s)
            }
            Method::Wait => {
                let kind = r.u32()?;
                zero(&mut r)?;
                let seq = r.u64()?;
                let timeout_ns = r.u64()?;
                let target = match (kind, seq) {
                    (0, seq) => Target::Number(seq),
                    (1, 0) => Target::Room,
                    _ => return Err(code(INVALID)),
                };
                Request::Wait { target, timeout_ns }
            }
            Method::State => Request::State,
        };
        r.finish()?;
        Ok(request)
    }
}

/// A reply of success without its status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    Open {
        session: u32,
        address_limit: u64,
    },
    Param {
        value: u64,
    },
    PoolAdd {
        pool: u32,
        address: u64,
    },
    PoolDrop,
    Submit {
        seq: u64,
        completed: u64,
        overflow_peak: u64,
        lost: u32,
    },
    Wait {
        completed: u64,
    },
    State {
        resets: u32,
        completed: u64,
        overflow_peak: u64,
        lost: u32,
    },
}

impl Reply {
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(Status::Ok.code())?;
        match *self {
            Reply::Open {
                session,
                address_limit,
            } => {
                w.u32(session)?;
                w.u64(address_limit)
            }
            Reply::Param { value } => {
                w.u32(0)?;
                w.u64(value)
            }
            Reply::PoolAdd { pool, address } => {
                w.u32(pool)?;
                w.u64(address)
            }
            Reply::PoolDrop => w.u32(0),
            Reply::Submit {
                seq,
                completed,
                overflow_peak,
                lost,
            } => {
                w.u32(0)?;
                w.u64(seq)?;
                w.u64(completed)?;
                w.u64(overflow_peak)?;
                w.u32(lost)?;
                w.u32(0)
            }
            Reply::Wait { completed } => {
                w.u32(0)?;
                w.u64(completed)
            }
            Reply::State {
                resets,
                completed,
                overflow_peak,
                lost,
            } => {
                w.u32(resets)?;
                w.u64(completed)?;
                w.u64(overflow_peak)?;
                w.u32(lost)?;
                w.u32(0)
            }
        }
    }

    /// The reply to a request of `method`: the status of a refusal, or the
    /// fields. A pool address must be a page address other than 0, and the
    /// pool must end below the end of the address space (the caller knows
    /// the length).
    pub fn read(method: Method, bytes: &[u8]) -> Result<Reply, Status> {
        let mut r = Reader::new(bytes);
        match Status::from_code(r.u32()?) {
            Status::Ok => {}
            refusal => return Err(refusal),
        }
        let reply = match method {
            Method::Open => {
                let session = r.u32()?;
                let address_limit = r.u64()?;
                check(session != 0 && address_limit != 0 && address_limit <= ADDRESS_END)?;
                Reply::Open {
                    session,
                    address_limit,
                }
            }
            Method::Param => {
                zero(&mut r)?;
                Reply::Param { value: r.u64()? }
            }
            Method::PoolAdd => {
                let pool = r.u32()?;
                let address = r.u64()?;
                check(address != 0 && address % PAGE == 0 && address < ADDRESS_END)?;
                Reply::PoolAdd { pool, address }
            }
            Method::PoolDrop => {
                zero(&mut r)?;
                Reply::PoolDrop
            }
            Method::Submit => {
                zero(&mut r)?;
                let seq = r.u64()?;
                let completed = r.u64()?;
                check(seq != 0 && completed <= seq)?;
                let overflow_peak = r.u64()?;
                let lost = r.u32()?;
                zero(&mut r)?;
                Reply::Submit {
                    seq,
                    completed,
                    overflow_peak,
                    lost,
                }
            }
            Method::Wait => {
                zero(&mut r)?;
                Reply::Wait {
                    completed: r.u64()?,
                }
            }
            Method::State => {
                let resets = r.u32()?;
                let completed = r.u64()?;
                let overflow_peak = r.u64()?;
                let lost = r.u32()?;
                zero(&mut r)?;
                check(lost <= resets)?;
                Reply::State {
                    resets,
                    completed,
                    overflow_peak,
                    lost,
                }
            }
        };
        r.finish()?;
        Ok(reply)
    }
}

#[cfg(test)]
mod tests;
