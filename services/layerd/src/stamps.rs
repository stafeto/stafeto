// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The sections of a step of the loop, stamped in ticks (the feature `stamps`, for the measurement
//! of #910: which part of a longest step costs what). With the feature off every function is empty.

/// A reading of the two clocks: the ticks of the clock and the CPU ticks of the thread.
pub type Stamp = (u64, u64);

#[cfg(feature = "stamps")]
mod on {
    use super::Stamp;
    use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    pub const SECTIONS: usize = 25;
    #[allow(clippy::declare_interior_mutable_const)]
    static TOTAL: [AtomicUsize; SECTIONS] = [const { AtomicUsize::new(0) }; SECTIONS];
    #[allow(clippy::declare_interior_mutable_const)]
    static RAN: [AtomicUsize; SECTIONS] = [const { AtomicUsize::new(0) }; SECTIONS];
    static CLOCK: AtomicUsize = AtomicUsize::new(0);
    static CPU: AtomicUsize = AtomicUsize::new(0);

    pub fn set_clock(clock: fn() -> u64) {
        CLOCK.store(clock as usize, Relaxed);
    }

    /// The reader of the CPU ticks of the thread (`sys::thread_ran` of the loop's own).
    pub fn set_cpu(cpu: fn() -> u64) {
        CPU.store(cpu as usize, Relaxed);
    }

    fn call(cell: &AtomicUsize) -> u64 {
        let raw = cell.load(Relaxed);
        if raw == 0 {
            return 0;
        }
        // SAFETY: the value was stored from a `fn() -> u64` by `set_clock` or `set_cpu`.
        let f: fn() -> u64 = unsafe { core::mem::transmute::<usize, fn() -> u64>(raw) };
        f()
    }

    pub fn begin() -> Stamp {
        let ran = call(&CPU);
        (call(&CLOCK), ran)
    }

    pub fn end(section: usize, since: Stamp) {
        let (now, ran) = begin();
        TOTAL[section].fetch_add(now.saturating_sub(since.0) as usize, Relaxed);
        RAN[section].fetch_add(ran.saturating_sub(since.1) as usize, Relaxed);
    }

    /// The sections of the step that ended (clock, CPU), and the counters back to 0.
    pub fn take() -> ([usize; SECTIONS], [usize; SECTIONS]) {
        (
            core::array::from_fn(|i| TOTAL[i].swap(0, Relaxed)),
            core::array::from_fn(|i| RAN[i].swap(0, Relaxed)),
        )
    }
}
#[cfg(feature = "stamps")]
pub use on::*;

#[cfg(not(feature = "stamps"))]
pub fn set_clock(_: fn() -> u64) {}
#[cfg(not(feature = "stamps"))]
pub fn set_cpu(_: fn() -> u64) {}
#[cfg(not(feature = "stamps"))]
#[inline(always)]
pub fn begin() -> Stamp {
    (0, 0)
}
#[cfg(not(feature = "stamps"))]
#[inline(always)]
pub fn end(_: usize, _: Stamp) {}

/// The sections of a step of the loop (#910): a pair with nothing in it (the cost of a stamp), the
/// request before the job, `place_for`, `start_request`, `defer_at` whole and its parts (`r.defer()`,
/// the owner of the place, the job built, the notification of the loop), the order step, the
/// maintenance whole, the lend, the tell of the walk, the build, post and take of an order.
pub const EMPTY: usize = 0;
pub const PLACE: usize = 1;
pub const START: usize = 2;
pub const DEFER: usize = 3;
pub const RDEFER: usize = 4;
pub const OWNER: usize = 5;
pub const JOB: usize = 6;
pub const NOTIFY: usize = 7;
pub const ORDER: usize = 8;
pub const MAINT: usize = 9;
pub const LEND: usize = 10;
pub const TELL: usize = 11;
pub const BUILD: usize = 12;
pub const POST: usize = 13;
pub const TAKE: usize = 14;
pub const REQ: usize = 20;
pub const PRE: usize = 21;
pub const HEAD: usize = 22;
pub const SLOT: usize = 23;
pub const LOOK: usize = 24;
