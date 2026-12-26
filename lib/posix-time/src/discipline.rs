// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The discipline of CLOCK_REALTIME: what ADJUST does to the rates of the calendar, a phase loop
//! and its frequency integrator (no FLL). The formulas and their constants are those of the loop
//! behind Linux's adjtimex(2), which NTP clients are tuned to; D. Mills' NTPv4 (RFC 5905)
//! describes a loop of the same kind with constants of its own.
//!
//! With the time constant `tc` a measured offset is slewed out over `2^(2 + tc)` seconds, at the
//! rate that takes, and the frequency (within 500 ppm) gains `offset * dt / 2^(2 * (4 + tc))`,
//! `dt` the seconds since the offset before, at most `2^(3 + tc)`. A one-time correction
//! (`adjtime`) runs at 500 ppm until it is done.
//!
//! The 500 ppm bounds the frequency alone: the rate of the phase is what its offset and time
//! take. D. Mills' NTPv4 says the same (RFC 5905): `local_clock` bounds the frequency at 500 ppm
//! and `clock_adjust` (appendix A.5.6.1) takes the phase term with no bound. The gain of the
//! frequency counts on it: an offset that stays for many polls is taken for a frequency error.

use proto_clock::adjust::{MAX_PHASE, Request, State, TIME_ERROR, TIME_OK, mask, status};
use proto_clock::page::{Anchor, RATE_LIMIT, RATE_SHIFT, SLEW_LIMIT};

const SECOND: u64 = 1_000_000_000;
/// Past this bound of the error the clock is not synchronized.
const ERROR_LIMIT: u64 = 16 * SECOND;
/// The most a one-time correction is.
const MAX_SINGLESHOT: i64 = 1_000_000 * SECOND as i64;
/// The largest time constant.
const MAX_CONSTANT: u32 = 10;

/// What the clock service keeps of the discipline beside the rates in the anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Discipline {
    pub status: u32,
    pub constant: u32,
    pub max_error: u64,
    /// The monotonic instant `max_error` was said at.
    error_at: u64,
    pub est_error: u64,
    pub tai: i32,
    /// The monotonic instant of the phase offset before.
    offset_at: u64,
    /// The whole of the slew of the anchor, and whether it is a one-time correction.
    slew: i64,
    singleshot: bool,
}

impl Default for Discipline {
    fn default() -> Self {
        Self::new()
    }
}

/// What is left at `now` of a slew of `total` that the anchor runs.
fn left(anchor: Anchor, total: i64, now: u64) -> i64 {
    let ran = now
        .saturating_sub(anchor.monotonic_ns)
        .min(anchor.slew_span);
    let done = (i128::from(ran) * i128::from(anchor.slew_rate)) >> RATE_SHIFT;
    (i128::from(total) - done) as i64
}

/// The anchor of a slew of `total` at `rate`, within `limit`, from its `monotonic_ns` on.
fn slewing(mut anchor: Anchor, total: i64, rate: i64, limit: i64) -> Anchor {
    let rate = rate.clamp(-limit, limit);
    anchor.slew_rate = rate;
    anchor.slew_span = if rate == 0 {
        0
    } else {
        ((i128::from(total) << RATE_SHIFT) / i128::from(rate)).clamp(0, i128::from(u64::MAX)) as u64
    };
    anchor
}

impl Discipline {
    pub const fn new() -> Self {
        Self {
            status: status::UNSYNC,
            constant: 2,
            max_error: ERROR_LIMIT,
            error_at: 0,
            est_error: ERROR_LIMIT,
            tai: 0,
            offset_at: 0,
            slew: 0,
            singleshot: false,
        }
    }

    /// The calendar was set or stepped at `now`: the slew of the phase ends, the frequency
    /// stays, and the clock is not synchronized until a server says so.
    pub fn stepped(&mut self, anchor: &mut Anchor, now: u64) {
        anchor.slew_rate = 0;
        anchor.slew_span = 0;
        self.slew = 0;
        self.singleshot = false;
        self.status |= status::UNSYNC;
        self.max_error = ERROR_LIMIT;
        self.est_error = ERROR_LIMIT;
        self.error_at = now;
    }

    /// The bound of the error at `now`: it grows 500 ppm from what was said, and past 16 s the
    /// clock is not synchronized.
    pub fn error(&self, now: u64) -> (u64, u32) {
        let grown = self
            .max_error
            .saturating_add(now.saturating_sub(self.error_at) / 2000);
        let lost = if grown > ERROR_LIMIT {
            status::UNSYNC
        } else {
            0
        };
        (grown.min(ERROR_LIMIT), self.status | lost)
    }

    /// What the discipline says at `now` of the calendar `anchor`.
    pub fn state(&self, anchor: Anchor, now: u64) -> State {
        let (max_error, status) = self.error(now);
        let rest = left(anchor, self.slew, now);
        State {
            state: if status & status::UNSYNC != 0 {
                TIME_ERROR
            } else {
                TIME_OK
            },
            offset: if self.singleshot { 0 } else { rest },
            singleshot: if self.singleshot { rest } else { 0 },
            rate: anchor.rate,
            max_error,
            est_error: self.est_error,
            status,
            constant: self.constant,
            tai: self.tai,
        }
    }

    /// Applies `request` to the calendar at `now`; `anchor` is rebased to `now` (its value is
    /// the calendar at `now`) and takes the new rates. A STEP is the caller's: it moves the
    /// value and calls `stepped`. The answer is the old rest of a one-time correction, which
    /// `adjtime` returns.
    pub fn apply(&mut self, anchor: &mut Anchor, request: Request, now: u64) -> i64 {
        let ran = now.saturating_sub(anchor.monotonic_ns);
        let rest = left(*anchor, self.slew, now);
        let old_singleshot = if self.singleshot { rest } else { 0 };
        anchor.slew_span = anchor.slew_span.saturating_sub(ran);
        anchor.monotonic_ns = now;
        self.slew = rest;
        if anchor.slew_span == 0 {
            self.slew = 0;
            anchor.slew_rate = 0;
        }
        let (max_error, now_status) = self.error(now);
        self.max_error = max_error;
        self.status = now_status;
        self.error_at = now;

        if request.mask & mask::STATUS != 0 {
            let new = (self.status & status::READ_ONLY) | (request.status & !status::READ_ONLY);
            // The interval of the integrator starts as the loop is switched on.
            if self.status & status::PLL == 0 && new & status::PLL != 0 {
                self.offset_at = now;
            }
            self.status = new;
        }
        if request.mask & mask::NANO != 0 {
            self.status |= status::NANO;
        }
        if request.mask & mask::MICRO != 0 {
            self.status &= !status::NANO;
        }
        if request.mask & mask::RATE != 0 {
            anchor.rate = request.rate.clamp(-RATE_LIMIT, RATE_LIMIT);
        }
        if request.mask & mask::MAX_ERROR != 0 {
            self.max_error = request.max_error.min(ERROR_LIMIT);
        }
        if request.mask & mask::EST_ERROR != 0 {
            self.est_error = request.est_error.min(ERROR_LIMIT);
        }
        if request.mask & mask::CONSTANT != 0 {
            // A client that works in microseconds counts its constant four lower.
            let extra = if self.status & status::NANO == 0 {
                4
            } else {
                0
            };
            self.constant = request.constant.saturating_add(extra).min(MAX_CONSTANT);
        }
        if request.mask & mask::TAI != 0 {
            self.tai = request.tai;
        }
        if request.mask & mask::SINGLESHOT != 0 {
            let total = request.offset.clamp(-MAX_SINGLESHOT, MAX_SINGLESHOT);
            self.slew = total;
            self.singleshot = true;
            *anchor = slewing(*anchor, total, RATE_LIMIT * total.signum(), RATE_LIMIT);
        } else if request.mask & mask::OFFSET != 0 && self.status & status::PLL != 0 {
            let offset = request.offset.clamp(-MAX_PHASE, MAX_PHASE);
            let tc = self.constant;
            if self.status & status::FREQHOLD == 0 {
                let longest = SECOND << (3 + tc);
                let dt = now.saturating_sub(self.offset_at).min(longest);
                // offset [s] * dt [s] / 2^(2 (4 + tc)), in units of 2^-48.
                let gain = (i128::from(offset) * i128::from(dt)) << (RATE_SHIFT - 2 * (4 + tc));
                let gain = gain / (i128::from(SECOND) * i128::from(SECOND));
                anchor.rate = (i128::from(anchor.rate) + gain)
                    .clamp(i128::from(-RATE_LIMIT), i128::from(RATE_LIMIT))
                    as i64;
            }
            self.offset_at = now;
            self.slew = offset;
            self.singleshot = false;
            let tau = i128::from(SECOND << (2 + tc));
            let rate = ((i128::from(offset) << RATE_SHIFT) / tau) as i64;
            *anchor = slewing(*anchor, offset, rate, SLEW_LIMIT);
        }
        old_singleshot
    }
}

#[cfg(test)]
#[path = "discipline_tests.rs"]
mod tests;
