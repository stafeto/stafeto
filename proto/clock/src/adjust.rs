// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The discipline of CLOCK_REALTIME as the protocol says it: the request and the reply of ADJUST,
//! the bits of its mask and of the status. Times and offsets are nanoseconds, rates are in units
//! of 2^-48 (`page::RATE_SHIFT`).
//!
//! The request is the header, then `mask` u32, `status` u32, `offset` i64, `rate` i64,
//! `max_error` u64, `est_error` u64, `constant` u32, `tai` i32, and, with a mask that is not 0,
//! the caller's identity session as for SET. A mask of 0 reads the state and needs no right.
//! The reply is the call's status u32, then `state` u32, `offset` i64, `singleshot` i64, `rate`
//! i64, `max_error` u64, `est_error` u64, `status` u32, `constant` u32, `tai` i32, the
//! calendar's seconds i64 and nanoseconds u32, and its generation u64.

use proto_wire::{Reader, Status, Writer};

/// The bits of `mask`.
pub mod mask {
    /// `offset` is the measured error of the phase (with STATUS `PLL`).
    pub const OFFSET: u32 = 1 << 0;
    /// `offset` is a one-time correction at 500 ppm (`adjtime`).
    pub const SINGLESHOT: u32 = 1 << 1;
    pub const RATE: u32 = 1 << 2;
    pub const STATUS: u32 = 1 << 3;
    pub const MAX_ERROR: u32 = 1 << 4;
    pub const EST_ERROR: u32 = 1 << 5;
    pub const CONSTANT: u32 = 1 << 6;
    pub const TAI: u32 = 1 << 7;
    /// `offset` is added to the calendar at once.
    pub const STEP: u32 = 1 << 8;
    /// The client works in nanoseconds from now on (`status::NANO`).
    pub const NANO: u32 = 1 << 9;
    /// The client works in microseconds from now on.
    pub const MICRO: u32 = 1 << 10;
    pub const ALL: u32 = (1 << 11) - 1;
}

/// The bits of the status, with the values of `<sys/timex.h>`.
pub mod status {
    pub const PLL: u32 = 0x0001;
    pub const PPSFREQ: u32 = 0x0002;
    pub const PPSTIME: u32 = 0x0004;
    pub const FLL: u32 = 0x0008;
    pub const INS: u32 = 0x0010;
    pub const DEL: u32 = 0x0020;
    pub const UNSYNC: u32 = 0x0040;
    pub const FREQHOLD: u32 = 0x0080;
    pub const NANO: u32 = 0x2000;
    /// The bits a client does not set (`STA_RONLY`).
    pub const READ_ONLY: u32 = 0xff00;
}

/// The answers of `state` (`TIME_OK`, `TIME_ERROR`).
pub const TIME_OK: u32 = 0;
pub const TIME_ERROR: u32 = 5;

/// The most a phase offset of ADJUST is: 500 ms.
pub const MAX_PHASE: i64 = 500_000_000;

/// A request of ADJUST. A field whose bit is not in `mask` is not read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub mask: u32,
    pub status: u32,
    pub offset: i64,
    pub rate: i64,
    pub max_error: u64,
    pub est_error: u64,
    pub constant: u32,
    pub tai: i32,
}

/// What the discipline says after a request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub state: u32,
    /// What is left of the slew of the phase.
    pub offset: i64,
    /// What is left of the one-time correction.
    pub singleshot: i64,
    pub rate: i64,
    pub max_error: u64,
    pub est_error: u64,
    pub status: u32,
    pub constant: u32,
    pub tai: i32,
}

impl Request {
    /// The words after the header.
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(self.mask)?;
        w.u32(self.status)?;
        w.u64(self.offset as u64)?;
        w.u64(self.rate as u64)?;
        w.u64(self.max_error)?;
        w.u64(self.est_error)?;
        w.u32(self.constant)?;
        w.u32(self.tai as u32)
    }

    /// The whole body after the header.
    pub fn read(mut r: Reader<'_>) -> Result<Self, Status> {
        let request = Self {
            mask: r.u32()?,
            status: r.u32()?,
            offset: r.u64()? as i64,
            rate: r.u64()? as i64,
            max_error: r.u64()?,
            est_error: r.u64()?,
            constant: r.u32()?,
            tai: r.u32()? as i32,
        };
        r.finish()?;
        Ok(request)
    }
}

/// The reply of ADJUST that went through.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reply {
    pub state: State,
    pub seconds: i64,
    pub nanos: u32,
    pub generation: u64,
}

impl Reply {
    /// The whole reply, its status 0 first.
    pub fn write(&self, w: &mut Writer) -> Result<(), Status> {
        w.u32(0)?;
        w.u32(self.state.state)?;
        w.u64(self.state.offset as u64)?;
        w.u64(self.state.singleshot as u64)?;
        w.u64(self.state.rate as u64)?;
        w.u64(self.state.max_error)?;
        w.u64(self.state.est_error)?;
        w.u32(self.state.status)?;
        w.u32(self.state.constant)?;
        w.u32(self.state.tai as u32)?;
        w.u64(self.seconds as u64)?;
        w.u32(self.nanos)?;
        w.u64(self.generation)
    }

    /// A reply whose status was found to be 0.
    pub fn read(bytes: &[u8]) -> Result<Self, Status> {
        let mut r = Reader::new(bytes);
        r.u32()?;
        let reply = Self {
            state: State {
                state: r.u32()?,
                offset: r.u64()? as i64,
                singleshot: r.u64()? as i64,
                rate: r.u64()? as i64,
                max_error: r.u64()?,
                est_error: r.u64()?,
                status: r.u32()?,
                constant: r.u32()?,
                tai: r.u32()? as i32,
            },
            seconds: r.u64()? as i64,
            nanos: r.u32()?,
            generation: r.u64()?,
        };
        r.finish()?;
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_and_a_reply_come_back_whole() {
        let request = Request {
            mask: mask::ALL,
            status: status::PLL,
            offset: -5,
            rate: i64::MIN,
            max_error: u64::MAX,
            est_error: 7,
            constant: 9,
            tai: -37,
        };
        let mut w = Writer::new();
        request.write(&mut w).unwrap();
        assert_eq!(Request::read(Reader::new(w.as_bytes())), Ok(request));
        let length = w.as_bytes().len();
        assert_eq!(
            Request::read(Reader::new(&w.as_bytes()[..length - 1])),
            Err(Status::BadSize)
        );
        let reply = Reply {
            state: State {
                state: TIME_ERROR,
                offset: -1,
                singleshot: 2,
                rate: -3,
                max_error: 4,
                est_error: 5,
                status: status::UNSYNC,
                constant: 6,
                tai: 37,
            },
            seconds: 1_800_000_000,
            nanos: 999_999_999,
            generation: 11,
        };
        let mut w = Writer::new();
        reply.write(&mut w).unwrap();
        assert_eq!(Reply::read(w.as_bytes()), Ok(reply));
        assert!(Reply::read(&w.as_bytes()[..w.as_bytes().len() - 1]).is_err());
    }
}
