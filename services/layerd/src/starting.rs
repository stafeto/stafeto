// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The answers STARTING of the service, counted by the cause. A client that gets STARTING asks
//! again after a pause, so each answer is a wait for it; the measurement of the layered root reads
//! how many there were and why (the line the service prints when the counts grow: `layerd:
//! STARTING answered ...`), before READY (`Build`) and after it.

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Why a request was answered STARTING.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Cause {
    /// The index is being built (before READY).
    Build,
    /// The notary of identities is not ready.
    Notary,
    /// The table of jobs is full, or the session holds its share of it.
    Jobs,
    /// No place for the waiter of a copy or of the event COPY PLACE (16 places, 4 to a session), or a
    /// table of copies that filled between the plan of a change and its reservation. A request that
    /// finds the table full is answered COPYING with the ticket of COPY PLACE.
    Copies,
    /// The arena of names waits for its compaction.
    Compaction,
    /// The queue of the reaper is full.
    Reaper,
    /// No place for the lower directory of a listing.
    Listing,
    /// A change waits for the lock of the changes.
    Lock,
    /// A queued ROLLBACK or REMOVE waits for the jobs in flight to end: no new job is taken until
    /// it has started (`queue::quiescing`).
    Order,
}

/// The names of the causes in the line, in the order of `Cause`.
pub const NAMES: [&str; 9] = [
    "build",
    "notary",
    "jobs",
    "copies",
    "compaction",
    "reaper",
    "listing",
    "lock",
    "order",
];

static COUNTS: [AtomicU32; 9] = [const { AtomicU32::new(0) }; 9];

/// Answers of one cause that come closer than this to each other (ns) belong to one episode: a
/// client asks again after at most 32 ms, so a longer silence means the cause is gone.
const EPISODE_GAP_NS: u64 = 250_000_000;

/// Per cause: the time of the first and of the last answer of the running episode, the longest
/// episode so far and how many episodes there were (ns; measurement of the windows of the causes).
static FIRST: [AtomicU64; 9] = [const { AtomicU64::new(0) }; 9];
static LAST: [AtomicU64; 9] = [const { AtomicU64::new(0) }; 9];
static LONGEST: [AtomicU64; 9] = [const { AtomicU64::new(0) }; 9];
static EPISODES: [AtomicU32; 9] = [const { AtomicU32::new(0) }; 9];

/// The clock of the program in ns (the library has none of its own): `set_clock` installs it.
static CLOCK: AtomicUsize = AtomicUsize::new(0);

/// Installs the clock the episodes are timed with.
pub fn set_clock(clock: fn() -> u64) {
    CLOCK.store(clock as usize, Ordering::Relaxed);
}

fn clock() -> u64 {
    match CLOCK.load(Ordering::Relaxed) {
        0 => 0,
        // SAFETY: the value was stored by `set_clock` from a `fn() -> u64`.
        f => unsafe { core::mem::transmute::<usize, fn() -> u64>(f)() },
    }
}

/// Notes an answer of `cause` at `now`: it extends the running episode or opens a new one.
fn note(cause: usize, now: u64) {
    let last = LAST[cause].load(Ordering::Relaxed);
    let first = FIRST[cause].load(Ordering::Relaxed);
    if last == 0 || now.saturating_sub(last) > EPISODE_GAP_NS {
        if last != 0 {
            LONGEST[cause].fetch_max(last.saturating_sub(first), Ordering::Relaxed);
        }
        FIRST[cause].store(now, Ordering::Relaxed);
        EPISODES[cause].fetch_add(1, Ordering::Relaxed);
    }
    LAST[cause].store(now, Ordering::Relaxed);
}

/// The longest episode of each cause so far in milliseconds (the running one counts), and the
/// number of episodes, in the order of `NAMES`.
pub fn episodes() -> [(u64, u32); 9] {
    core::array::from_fn(|i| {
        let running = LAST[i]
            .load(Ordering::Relaxed)
            .saturating_sub(FIRST[i].load(Ordering::Relaxed));
        (
            LONGEST[i].load(Ordering::Relaxed).max(running) / 1_000_000,
            EPISODES[i].load(Ordering::Relaxed),
        )
    })
}

/// The code of the answer STARTING, for the tests that ask again.
#[cfg(test)]
pub const STARTING_CODE: u32 = proto_layer::STARTING;

/// The cause of the last refusal (the probe of the waits reads it).
#[cfg(feature = "probe-waits")]
static LAST_CAUSE: AtomicUsize = AtomicUsize::new(0);

/// The cause of the last refusal.
#[cfg(feature = "probe-waits")]
pub fn last_cause() -> Cause {
    const ALL: [Cause; 9] = [
        Cause::Build,
        Cause::Notary,
        Cause::Jobs,
        Cause::Copies,
        Cause::Compaction,
        Cause::Reaper,
        Cause::Listing,
        Cause::Lock,
        Cause::Order,
    ];
    ALL[LAST_CAUSE.load(Ordering::Relaxed)]
}

/// Counts an answer STARTING for `cause`; the code of the answer.
pub fn code(cause: Cause) -> u32 {
    #[cfg(feature = "probe-waits")]
    LAST_CAUSE.store(cause as usize, Ordering::Relaxed);
    COUNTS[cause as usize].fetch_add(1, Ordering::Relaxed);
    note(cause as usize, clock());
    proto_layer::STARTING
}

/// Counts an answer for the cause `Build` and gives the code the names answer while the index is
/// built: BUILDING, which a client waits out with WAIT for the event READY. The operations of
/// `proto_layer` (`layer status`) get STARTING (`ops_code`).
pub fn building() -> u32 {
    #[cfg(feature = "probe-waits")]
    LAST_CAUSE.store(Cause::Build as usize, Ordering::Relaxed);
    COUNTS[Cause::Build as usize].fetch_add(1, Ordering::Relaxed);
    note(Cause::Build as usize, clock());
    proto_layer::BUILDING
}

/// The code of an operation of `proto_layer` for a code of the names: BUILDING is STARTING there, as
/// the command and the probes of the operations ask again for the window.
pub const fn ops_code(code: u32) -> u32 {
    if code == proto_layer::BUILDING {
        proto_layer::STARTING
    } else {
        code
    }
}

/// The counts so far, in the order of `NAMES`.
pub fn counts() -> [u32; 9] {
    core::array::from_fn(|i| COUNTS[i].load(Ordering::Relaxed))
}
