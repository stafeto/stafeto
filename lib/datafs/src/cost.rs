// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The time of the stages of a read inside the server, in the build with the feature `read-cost`
//! (stafeto-design/tasks/2026-12-18-datafs-read-cost.md). The library has no clock of its own: the
//! service gives it one with `set_clock`, and says the sums with `sum`.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};

/// From the start of `handle_with` to the start of `run_part` (decoding, the checks, the session).
pub const ROUTE: usize = 0;
/// From the start of `run_part` to the start of `read_into` (the lease, the description).
pub const PART: usize = 1;
/// `place`: the seek of littlefs when the file is not at the position.
pub const PLACE: usize = 2;
/// `fs.read`: littlefs reads the bytes (the cache of blocks and the copies).
pub const READ: usize = 3;
/// The rest of `part_work` after the read, and the lease work of `run_part`.
pub const TAIL: usize = 4;
/// The whole of `handle_with`.
pub const WHOLE: usize = 5;
pub const STAGES: usize = 6;

static CLOCK: AtomicUsize = AtomicUsize::new(0);
static SUM: [AtomicU64; STAGES] = [const { AtomicU64::new(0) }; STAGES];
static MARK: AtomicU64 = AtomicU64::new(0);

pub fn set_clock(f: fn() -> u64) {
    CLOCK.store(f as usize, Relaxed);
}

pub fn now() -> u64 {
    match CLOCK.load(Relaxed) {
        0 => 0,
        // SAFETY: `set_clock` stored a `fn() -> u64`.
        f => unsafe { core::mem::transmute::<usize, fn() -> u64>(f)() },
    }
}

pub fn add(stage: usize, from: u64) {
    SUM[stage].fetch_add(now().saturating_sub(from), Relaxed);
}

/// The instant a stage of the job began, kept for the next stage.
pub fn mark() {
    MARK.store(now(), Relaxed);
}

/// Adds the time since the mark to `stage`, and marks again.
pub fn lap(stage: usize) {
    let t = now();
    SUM[stage].fetch_add(t.saturating_sub(MARK.swap(t, Relaxed)), Relaxed);
}

pub fn sum(stage: usize) -> u64 {
    SUM[stage].load(Relaxed)
}
