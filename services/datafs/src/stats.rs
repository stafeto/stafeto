// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the worker thread tells about its own time, in the build with the feature `wake-stats`
//! (the images of the measurement and of `cargo xtask layer-load`): the job that runs long, and how
//! long the thread takes to wake when the request thread kicks it. Each of the hooks reads the
//! clock, and the hooks stand in the synchronous call the layer service makes into the loop of
//! this service, so a build without the feature has none of them: the step gates (`cargo xtask
//! layer-steps`) count the cost of each clock read.
//! The first shows what was queued when a client waits for the service for seconds; the second
//! shows whether the worker gets the CPU at once or waits behind the programs of a busy CPU
//! (`cargo xtask layer-load` reads it).

// The hooks do nothing without the feature, and what only they use stays unused.
#![cfg_attr(not(feature = "wake-stats"), allow(dead_code))]

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering::Acquire, Ordering::Release};

/// A job that runs this long is told once.
pub const LONG_JOB_NS: u64 = 5_000_000_000;

/// The method number of a job that is no request (the close of a session, the end of a binding).
const NO_METHOD: u16 = u16::MAX;

static SINCE: AtomicU64 = AtomicU64::new(0);
static METHOD: AtomicU16 = AtomicU16::new(NO_METHOD);
static KIND: AtomicU16 = AtomicU16::new(0);
static OWNER: AtomicU64 = AtomicU64::new(0);
static CALLS: AtomicU64 = AtomicU64::new(0);
static TOLD: AtomicBool = AtomicBool::new(false);

fn now_ns() -> u64 {
    rt::time::ticks_to_ns(rt::time::now())
}

/// The worker takes a job: its kind, the method of its request (if it is one) and its client.
pub fn job_begin(kind: u8, request: &[u8], owner: u64) {
    #[cfg(not(feature = "wake-stats"))]
    let _ = (kind, request, owner);
    #[cfg(feature = "wake-stats")]
    job_begin_counted(kind, request, owner);
}

#[cfg(feature = "wake-stats")]
fn job_begin_counted(kind: u8, request: &[u8], owner: u64) {
    let method = match (kind, request.get(..2)) {
        (crate::shared::REQUEST, Some(b)) => u16::from_le_bytes([b[0], b[1]]),
        _ => NO_METHOD,
    };
    METHOD.store(method, Release);
    KIND.store(u16::from(kind), Release);
    OWNER.store(owner, Release);
    CALLS.store(0, Release);
    TOLD.store(false, Release);
    SINCE.store(now_ns().max(1), Release);
}

/// A call to the disk service of the job in hand has completed: a job that has run too long is told
/// now, while it still runs.
pub fn job_disk_call() {
    #[cfg(feature = "wake-stats")]
    job_disk_call_counted();
}

#[cfg(feature = "wake-stats")]
fn job_disk_call_counted() {
    if SINCE.load(Acquire) == 0 {
        return;
    }
    CALLS.fetch_add(1, Release);
    tell_if_long();
}

/// The job ends.
pub fn job_end() {
    #[cfg(feature = "wake-stats")]
    job_end_counted();
}

#[cfg(feature = "wake-stats")]
fn job_end_counted() {
    if SINCE.load(Acquire) == 0 {
        return;
    }
    tell_if_long();
    SINCE.store(0, Release);
}

fn tell_if_long() {
    let since = SINCE.load(Acquire);
    let ran = now_ns().saturating_sub(since);
    if ran < LONG_JOB_NS || TOLD.swap(true, Release) {
        return;
    }
    let (owner, ms, calls) = (OWNER.load(Acquire), ran / 1_000_000, CALLS.load(Acquire));
    match proto_data::Method::from_number(METHOD.load(Acquire)) {
        Some(method) => rt::println!(
            "datafs: job {method:?} of client {owner:#x} running {ms} ms, {calls} disk calls"
        ),
        None if KIND.load(Acquire) == u16::from(crate::shared::UNBIND) => rt::println!(
            "datafs: job UNBIND of client {owner:#x} running {ms} ms, {calls} disk calls"
        ),
        None => rt::println!(
            "datafs: job GONE of client {owner:#x} running {ms} ms, {calls} disk calls"
        ),
    }
}

#[cfg(feature = "wake-stats")]
mod wake {
    use super::*;
    use core::sync::atomic::AtomicU64;

    /// The worker waits on the channel of the kicks (set just before it blocks, cleared when it wakes).
    static IDLE: AtomicBool = AtomicBool::new(false);
    /// The instant of the first kick that found the worker idle and has not been taken.
    static KICK_AT: AtomicU64 = AtomicU64::new(0);
    static SUM_NS: AtomicU64 = AtomicU64::new(0);
    static COUNT: AtomicU64 = AtomicU64::new(0);
    static MAX_NS: AtomicU64 = AtomicU64::new(0);
    static SAID_AT: AtomicU64 = AtomicU64::new(0);
    /// The counts are said at most this often.
    const EVERY_NS: u64 = 1_000_000_000;

    /// A kick that comes between the check of `IDLE` and the store of the instant is not counted,
    /// and so is one that comes while the instant of an earlier kick waits: the counts are
    /// diagnostics and no decision of the service rests on them.
    pub fn kicked() {
        if IDLE.load(Acquire) {
            let _ = KICK_AT.compare_exchange(0, now_ns().max(1), Release, Acquire);
        }
    }

    pub fn sleeping() {
        IDLE.store(true, Release);
    }

    pub fn woke() {
        IDLE.store(false, Release);
        let at = KICK_AT.swap(0, Release);
        if at == 0 {
            return;
        }
        let now = now_ns();
        let wait = now.saturating_sub(at);
        SUM_NS.fetch_add(wait, Release);
        let n = COUNT.fetch_add(1, Release) + 1;
        if wait > MAX_NS.load(Acquire) {
            MAX_NS.store(wait, Release);
        }
        if now.saturating_sub(SAID_AT.load(Acquire)) >= EVERY_NS {
            SAID_AT.store(now, Release);
            let sum = SUM_NS.load(Acquire) / 1000;
            rt::println!(
                "datafs: worker wake mean {} us max {} us over {n}, sum {sum} us",
                sum / n,
                MAX_NS.load(Acquire) / 1000
            );
        }
    }
}

/// The request thread kicks the worker: the instant is stamped when the worker is idle.
pub fn kicked() {
    #[cfg(feature = "wake-stats")]
    wake::kicked();
}

/// The worker is about to block on the channel of the kicks.
pub fn sleeping() {
    #[cfg(feature = "wake-stats")]
    wake::sleeping();
}

/// The worker is awake again: the time from the kick to now is counted.
pub fn woke() {
    #[cfg(feature = "wake-stats")]
    wake::woke();
}
