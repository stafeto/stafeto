// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The sections of a step of the loop, stamped in ticks (the feature `stamps`, for the measurement
//! of #910: which part of a longest step costs what). With the feature off every function is empty.

#[cfg(feature = "stamps")]
mod on {
    use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    pub const SECTIONS: usize = 14;
    #[allow(clippy::declare_interior_mutable_const)]
    static TOTAL: [AtomicUsize; SECTIONS] = [const { AtomicUsize::new(0) }; SECTIONS];
    static CLOCK: AtomicUsize = AtomicUsize::new(0);

    pub fn set_clock(clock: fn() -> u64) {
        CLOCK.store(clock as usize, Relaxed);
    }

    pub fn begin() -> u64 {
        let raw = CLOCK.load(Relaxed);
        if raw == 0 {
            return 0;
        }
        // SAFETY: the value was stored from a `fn() -> u64` by `set_clock`.
        let clock: fn() -> u64 = unsafe { core::mem::transmute::<usize, fn() -> u64>(raw) };
        clock()
    }

    pub fn end(section: usize, since: u64) {
        let now = begin();
        TOTAL[section].fetch_add(now.saturating_sub(since) as usize, Relaxed);
    }

    /// The sections of the step that ended, and the counters back to 0.
    pub fn take() -> [usize; SECTIONS] {
        core::array::from_fn(|i| TOTAL[i].swap(0, Relaxed))
    }
}
#[cfg(feature = "stamps")]
pub use on::*;

#[cfg(not(feature = "stamps"))]
pub fn set_clock(_: fn() -> u64) {}
#[cfg(not(feature = "stamps"))]
#[inline(always)]
pub fn begin() -> u64 {
    0
}
#[cfg(not(feature = "stamps"))]
#[inline(always)]
pub fn end(_: usize, _: u64) {}

/// Request build, post (the copy into the table and the kick), take (the compare, the answer, the
/// decode), the lend, the maintenance, the sweep of answers, the tell of the walk.
pub const BUILD: usize = 0;
pub const POST: usize = 1;
pub const TAKE: usize = 2;
pub const LEND: usize = 3;
pub const MAINT: usize = 4;
pub const SWEEP: usize = 5;
pub const TELL: usize = 6;
pub const APPLY: usize = 7;
