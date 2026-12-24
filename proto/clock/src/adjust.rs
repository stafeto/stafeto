// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The discipline of CLOCK_REALTIME as the protocol says it: the request and the reply of ADJUST,
//! the bits of its mask and of the status. Times and offsets are nanoseconds, rates are in units
//! of 2^-48 (`page::RATE_SHIFT`).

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
