// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the portions of the making of a memory object (feature `uc-portion-time`,
//! stafeto#1900; tests/uc-probe/src/times.rs): how long each portion holds its CPU with
//! interrupts masked, and how much of it the taking of the frames under OBJ is. A portion of
//! `TRIGGER` plain pages prints what was counted and counts anew.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::arch::timer;

const TRIGGER: usize = 5;
const LIMIT_US: u64 = 35;

struct Counted {
    portions: AtomicU64,
    longest: AtomicU64,
    longest_take: AtomicU64,
    over: AtomicU64,
}

/// Plain portions, then cleaned ones.
static COUNTED: [Counted; 2] = [const {
    Counted {
        portions: AtomicU64::new(0),
        longest: AtomicU64::new(0),
        longest_take: AtomicU64::new(0),
        over: AtomicU64::new(0),
    }
}; 2];

/// Counts a portion of `pages` pages that began at `begun`, whose frames were taken at `taken`,
/// and ends now.
pub fn portion(cleaned: bool, pages: usize, begun: u64, taken: u64) {
    let ended = timer::now();
    let ns = |ticks: u64| ticks * 1_000_000_000 / timer::frequency();
    if !cleaned && pages == TRIGGER {
        for (counted, kind) in COUNTED.iter().zip(["plain", "cleaned"]) {
            let portions = counted.portions.swap(0, Relaxed);
            let longest = counted.longest.swap(0, Relaxed);
            let take = counted.longest_take.swap(0, Relaxed);
            let over = counted.over.swap(0, Relaxed);
            if portions > 0 {
                kprintln!(
                    "uc kernel {kind}: portions {portions} longest {} ns, of it take {} ns at most, over {LIMIT_US} us {over}",
                    ns(longest),
                    ns(take)
                );
            }
        }
        return;
    }
    let counted = &COUNTED[usize::from(cleaned)];
    let ticks = ended - begun;
    counted.portions.fetch_add(1, Relaxed);
    counted.longest.fetch_max(ticks, Relaxed);
    counted.longest_take.fetch_max(taken - begun, Relaxed);
    if ns(ticks) > LIMIT_US * 1000 {
        counted.over.fetch_add(1, Relaxed);
    }
}
