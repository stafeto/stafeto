// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `struct timex` of `<sys/timex.h>` as the C library lays it out, turned into a request of
//! ADJUST, and the service's reply turned back into it.

use proto_clock::adjust::{Reply, Request, mask, status};

/// The bits of `modes`.
pub mod modes {
    pub const OFFSET: u32 = 0x0001;
    pub const FREQUENCY: u32 = 0x0002;
    pub const MAXERROR: u32 = 0x0004;
    pub const ESTERROR: u32 = 0x0008;
    pub const STATUS: u32 = 0x0010;
    pub const TIMECONST: u32 = 0x0020;
    pub const TAI: u32 = 0x0080;
    pub const SETOFFSET: u32 = 0x0100;
    pub const MICRO: u32 = 0x1000;
    pub const NANO: u32 = 0x2000;
    pub const TICK: u32 = 0x4000;
    pub const OFFSET_SINGLESHOT: u32 = 0x8001;
    pub const OFFSET_SS_READ: u32 = 0xa001;
    pub(super) const KNOWN: u32 = OFFSET
        | FREQUENCY
        | MAXERROR
        | ESTERROR
        | STATUS
        | TIMECONST
        | TAI
        | SETOFFSET
        | MICRO
        | NANO
        | TICK;
}

/// The length of one tick of the counter a program may ask for, in microseconds: the only one.
const TICK: i64 = 10_000;
/// The largest TAI offset taken.
const MAX_TAI: i64 = 100_000;
/// The largest frequency in the units of `freq`: 500 ppm times 2^16.
const TOLERANCE: i64 = 500 << 16;
/// The largest constant of the protocol's request.
const MAX_CONSTANT: i64 = 10;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timex {
    pub modes: u32,
    pub offset: i64,
    pub freq: i64,
    pub maxerror: i64,
    pub esterror: i64,
    pub status: i32,
    pub constant: i64,
    pub precision: i64,
    pub tolerance: i64,
    pub time_sec: i64,
    pub time_usec: i64,
    pub tick: i64,
    pub ppsfreq: i64,
    pub jitter: i64,
    pub shift: i32,
    pub stabil: i64,
    pub jitcnt: i64,
    pub calcnt: i64,
    pub errcnt: i64,
    pub stbcnt: i64,
    pub tai: i32,
    pub padding: [i32; 11],
}
const _: () = assert!(core::mem::size_of::<Timex>() == 208);

/// A value of `modes` or of a field that no call takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invalid;

/// Whether the offset of `tx` is in nanoseconds: said by the call, or else by the status in
/// force, which `current` asks for.
pub fn nanoseconds<E>(tx: &Timex, current: impl FnOnce() -> Result<u32, E>) -> Result<bool, E> {
    if tx.modes & modes::OFFSET == 0 || tx.modes >= modes::OFFSET_SINGLESHOT {
        return Ok(false);
    }
    Ok(if tx.modes & modes::MICRO != 0 {
        false
    } else if tx.modes & modes::NANO != 0 {
        true
    } else {
        current()? & status::NANO != 0
    })
}

/// The request `tx` asks for; `nano` as `nanoseconds` says.
pub fn request(tx: &Timex, nano: bool) -> Result<Request, Invalid> {
    let asked = tx.modes;
    let mut r = Request::default();
    // `adjtime`: the offset alone, in microseconds.
    if asked == modes::OFFSET_SS_READ {
        return Ok(r);
    }
    if asked == modes::OFFSET_SINGLESHOT {
        r.mask = mask::SINGLESHOT;
        r.offset = tx.offset.saturating_mul(1_000);
        return Ok(r);
    }
    if asked & !modes::KNOWN != 0 || (asked & modes::TICK != 0 && tx.tick != TICK) {
        return Err(Invalid);
    }
    if asked & modes::OFFSET != 0 {
        r.mask |= mask::OFFSET;
        r.offset = tx.offset.saturating_mul(if nano { 1 } else { 1_000 });
    }
    if asked & modes::SETOFFSET != 0 {
        let scale: i64 = if asked & modes::NANO != 0 { 1 } else { 1_000 };
        if !(0..1_000_000_000 / scale).contains(&tx.time_usec) {
            return Err(Invalid);
        }
        // One offset a request.
        if r.mask & mask::OFFSET != 0 {
            return Err(Invalid);
        }
        r.mask |= mask::STEP;
        r.offset = tx
            .time_sec
            .saturating_mul(1_000_000_000)
            .saturating_add(tx.time_usec * scale);
    }
    if asked & modes::FREQUENCY != 0 {
        r.mask |= mask::RATE;
        // 2^-16 ppm to 2^-48.
        let freq = tx.freq.clamp(-TOLERANCE, TOLERANCE);
        r.rate = ((i128::from(freq) << 32) / 1_000_000) as i64;
    }
    let nanoseconds_of = |usec: i64| (usec.max(0) as u64).saturating_mul(1_000);
    if asked & modes::MAXERROR != 0 {
        r.mask |= mask::MAX_ERROR;
        r.max_error = nanoseconds_of(tx.maxerror);
    }
    if asked & modes::ESTERROR != 0 {
        r.mask |= mask::EST_ERROR;
        r.est_error = nanoseconds_of(tx.esterror);
    }
    if asked & modes::STATUS != 0 {
        r.mask |= mask::STATUS;
        r.status = tx.status as u32 & !status::READ_ONLY;
    }
    if asked & modes::TIMECONST != 0 {
        r.mask |= mask::CONSTANT;
        r.constant = tx.constant.clamp(0, MAX_CONSTANT) as u32;
    }
    // TAI comes in `constant`, as Linux takes it; a value out of range changes nothing.
    if asked & modes::TAI != 0 && (1..=MAX_TAI).contains(&tx.constant) {
        r.mask |= mask::TAI;
        r.tai = tx.constant as i32;
    }
    if asked & modes::NANO != 0 {
        r.mask |= mask::NANO;
    }
    if asked & modes::MICRO != 0 {
        r.mask |= mask::MICRO;
    }
    Ok(r)
}

/// Writes what the service said into `tx`; the value of the call is `reply.state.state`.
pub fn answer(tx: &mut Timex, reply: &Reply) {
    let s = reply.state;
    let adjtime = tx.modes >= modes::OFFSET_SINGLESHOT;
    let nano = s.status & status::NANO != 0;
    let unit = if nano { 1 } else { 1_000 };
    tx.offset = if adjtime {
        s.singleshot / 1_000
    } else {
        s.offset / unit
    };
    tx.freq = ((i128::from(s.rate) * 1_000_000 + (1 << 31)) >> 32) as i64;
    tx.maxerror = (s.max_error / 1_000).min(i64::MAX as u64) as i64;
    tx.esterror = (s.est_error / 1_000).min(i64::MAX as u64) as i64;
    tx.status = s.status as i32;
    tx.constant = i64::from(s.constant);
    tx.precision = 1;
    tx.tolerance = TOLERANCE;
    tx.time_sec = reply.seconds;
    tx.time_usec = i64::from(reply.nanos) / unit;
    tx.tick = TICK;
    (tx.ppsfreq, tx.jitter, tx.shift, tx.stabil) = (0, 0, 0, 0);
    (tx.jitcnt, tx.calcnt, tx.errcnt, tx.stbcnt) = (0, 0, 0, 0);
    tx.tai = s.tai;
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto_clock::adjust::State;

    fn tx(modes: u32) -> Timex {
        Timex {
            modes,
            ..Timex::default()
        }
    }

    #[test]
    fn the_call_of_ntpd_is_in_microseconds_until_the_status_says_otherwise() {
        let mut t = tx(modes::OFFSET | modes::STATUS | modes::TIMECONST);
        (t.offset, t.status, t.constant) = (-500_000, status::PLL as i32, 3);
        assert_eq!(nanoseconds(&t, || Ok::<_, ()>(0)), Ok(false));
        assert_eq!(nanoseconds(&t, || Ok::<_, ()>(status::NANO)), Ok(true));
        assert_eq!(nanoseconds(&t, || Err::<u32, _>(7)), Err(7));
        let r = request(&t, false).unwrap();
        assert_eq!(r.mask, mask::OFFSET | mask::STATUS | mask::CONSTANT);
        assert_eq!((r.offset, r.constant), (-500_000_000, 3));
        t.modes |= modes::NANO;
        assert_eq!(nanoseconds(&t, || Err::<u32, ()>(())), Ok(true));
    }

    #[test]
    fn modes_and_fields_out_of_range_are_invalid() {
        assert_eq!(request(&tx(0x0040), false), Err(Invalid));
        assert_eq!(request(&tx(0x8000), false), Err(Invalid));
        let mut t = tx(modes::TICK);
        t.tick = 10_001;
        assert_eq!(request(&t, false), Err(Invalid));
        t.tick = 10_000;
        assert_eq!(request(&t, false).unwrap().mask, 0);
        let mut t = tx(modes::SETOFFSET);
        t.time_usec = 1_000_000;
        assert_eq!(request(&t, false), Err(Invalid));
        (t.time_sec, t.time_usec) = (-2, 500_000);
        assert_eq!(request(&t, false).unwrap().offset, -1_500_000_000);
        t.modes |= modes::NANO;
        assert_eq!(request(&t, false).unwrap().offset, -1_999_500_000);
    }

    #[test]
    fn adjtime_reads_and_sets_the_one_time_correction_alone() {
        let mut t = tx(modes::OFFSET_SINGLESHOT);
        (t.offset, t.status) = (250, 0x40);
        let r = request(&t, false).unwrap();
        assert_eq!((r.mask, r.offset), (mask::SINGLESHOT, 250_000));
        assert_eq!(request(&tx(modes::OFFSET_SS_READ), false).unwrap().mask, 0);
        answer(
            &mut t,
            &Reply {
                state: State {
                    offset: 9_000,
                    singleshot: -42_000,
                    ..State::default()
                },
                ..Reply::default()
            },
        );
        assert_eq!(t.offset, -42);
    }

    #[test]
    fn a_frequency_comes_back_as_it_went() {
        for freq in [-TOLERANCE, -65_536, -1, 0, 1, 12_345_678, TOLERANCE] {
            let mut t = tx(modes::FREQUENCY);
            t.freq = freq;
            let r = request(&t, false).unwrap();
            let mut back = Timex::default();
            answer(
                &mut back,
                &Reply {
                    state: State {
                        rate: r.rate,
                        ..State::default()
                    },
                    nanos: 1_500,
                    ..Reply::default()
                },
            );
            assert_eq!(back.freq, freq);
            assert_eq!(back.time_usec, 1);
        }
    }
}
