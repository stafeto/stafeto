// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The time of each stage of a job of the service, in the build with the feature `read-cost`
//! (`cargo xtask nginx-probe cache` with `count`; stafeto-design/tasks/2026-12-18-datafs-read-cost.md).
//! The stages of the worker and of the request thread add the ticks they took into one table, and
//! every `EVERY` jobs the worker says the mean of each. A build without the feature has no hook.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// The stages: the worker's, then the request thread's.
pub const NAMES: [&str; 25] = [
    "next_job",
    "pre",
    "window_get",
    "map",
    "handle",
    "unmap",
    "reply",
    "notify",
    "after",
    "request",
    "settle",
    "nj_gather",
    "nj_sweep",
    "nj_tails",
    "nj_pick",
    "nj_mark",
    "pre_now",
    "pre_vouch",
    "pre_rest",
    "af_tail",
    "af_live",
    "rp_copy",
    "rp_roots",
    "rp_stamp",
    "rp_pairs",
];
pub const NJ_GATHER: usize = 11;
pub const NJ_SWEEP: usize = 12;
pub const NJ_TAILS: usize = 13;
pub const NJ_PICK: usize = 14;
pub const NJ_MARK: usize = 15;
pub const PRE_NOW: usize = 16;
pub const PRE_VOUCH: usize = 17;
pub const PRE_REST: usize = 18;
pub const AF_TAIL: usize = 19;
pub const AF_LIVE: usize = 20;
pub const RP_COPY: usize = 21;
pub const RP_ROOTS: usize = 22;
pub const RP_STAMP: usize = 23;
pub const RP_PAIRS: usize = 24;
pub const NEXT: usize = 0;
pub const PRE: usize = 1;
pub const GET: usize = 2;
pub const MAP: usize = 3;
pub const HANDLE: usize = 4;
pub const UNMAP: usize = 5;
pub const REPLY: usize = 6;
pub const NOTIFY: usize = 7;
pub const AFTER: usize = 8;
pub const REQUEST: usize = 9;
pub const SETTLE: usize = 10;

static SUM: [AtomicU64; NAMES.len()] = [const { AtomicU64::new(0) }; NAMES.len()];
static JOBS: AtomicU64 = AtomicU64::new(0);
static REQUESTS: AtomicU64 = AtomicU64::new(0);
static SETTLES: AtomicU64 = AtomicU64::new(0);
static MAIN_RAN: AtomicU64 = AtomicU64::new(0);
static MAIN_SYS: AtomicU64 = AtomicU64::new(0);

/// Jobs between two lines.
const EVERY: u64 = 1000;

pub fn now() -> u64 {
    rt::time::now()
}

/// The ticks from `from` to now go to `stage`.
pub fn add(stage: usize, from: u64) {
    SUM[stage].fetch_add(now().saturating_sub(from), Relaxed);
}

/// A request reached the queue.
pub fn requested() {
    REQUESTS.fetch_add(1, Relaxed);
}

/// A settle answered a job.
pub fn settled() {
    let n = SETTLES.fetch_add(1, Relaxed) + 1;
    // The request thread's own times, taken every `EVERY` settles (a call each).
    if n.is_multiple_of(EVERY)
        && let Ok(me) = rt::sys::self_thread()
        && let Ok((ran, sys)) = rt::sys::thread_times(&me)
    {
        MAIN_RAN.store(ran, Relaxed);
        MAIN_SYS.store(sys, Relaxed);
    }
}

/// One job of the worker ended; the line every `EVERY` jobs: the mean nanoseconds of each stage for
/// a job (the request thread's stages for a request and a settle), and the times of the threads.
pub fn job_done(worker: Option<(u64, u64)>) {
    let n = JOBS.fetch_add(1, Relaxed) + 1;
    if !n.is_multiple_of(EVERY) {
        return;
    }
    let per =
        |stage: usize, count: u64| rt::time::ticks_to_ns(SUM[stage].load(Relaxed)) / count.max(1);
    let (r, s) = (REQUESTS.load(Relaxed), SETTLES.load(Relaxed));
    rt::println!(
        "datafs: read-cost jobs {n} ns per job: {} {} {} {} {} {} {} {} {} | request ({r}) {} settle ({s}) {}",
        field(0, per(NEXT, n)),
        field(1, per(PRE, n)),
        field(2, per(GET, n)),
        field(3, per(MAP, n)),
        field(4, per(HANDLE, n)),
        field(5, per(UNMAP, n)),
        field(6, per(REPLY, n)),
        field(7, per(NOTIFY, n)),
        field(8, per(AFTER, n)),
        per(REQUEST, r),
        per(SETTLE, s)
    );
    rt::println!(
        "datafs: read-cost parts: {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
        field(11, per(11, n)),
        field(12, per(12, n)),
        field(13, per(13, n)),
        field(14, per(14, n)),
        field(15, per(15, n)),
        field(16, per(16, n)),
        field(17, per(17, n)),
        field(18, per(18, n)),
        field(19, per(19, n)),
        field(20, per(20, n)),
        field(21, per(21, n)),
        field(22, per(22, n)),
        field(23, per(23, n)),
        field(24, per(24, n)),
        NamedNs("route", lib(datafs::cost::ROUTE, n)),
        NamedNs("part", lib(datafs::cost::PART, n)),
        NamedNs("place", lib(datafs::cost::PLACE, n)),
        NamedNs("read", lib(datafs::cost::READ, n)),
    );
    rt::println!(
        "datafs: read-cost server: {} {} {}",
        NamedNs("tail", lib(datafs::cost::TAIL, n)),
        NamedNs("whole", lib(datafs::cost::WHOLE, n)),
        NamedNs("all", 0)
    );
    let t = |x: Option<(u64, u64)>| {
        x.map_or((0, 0), |(ran, sys)| {
            (rt::time::ticks_to_ns(ran), rt::time::ticks_to_ns(sys))
        })
    };
    let (w, m) = (
        t(worker),
        t(Some((MAIN_RAN.load(Relaxed), MAIN_SYS.load(Relaxed)))),
    );
    rt::println!(
        "datafs: read-cost threads since boot: worker ran {} sys {} ns, request thread ran {} sys {} ns",
        w.0,
        w.1,
        m.0,
        m.1
    );
}

fn lib(stage: usize, count: u64) -> u64 {
    rt::time::ticks_to_ns(datafs::cost::sum(stage)) / count.max(1)
}

fn field(i: usize, ns: u64) -> NamedNs {
    NamedNs(NAMES[i], ns)
}

struct NamedNs(&'static str, u64);

impl core::fmt::Display for NamedNs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} {}", self.0, self.1)
    }
}
