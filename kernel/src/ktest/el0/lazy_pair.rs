// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Two CPUs and one lazy page (issue 1098). Each test runs rounds in sweeps. In round r both CPUs
//! reach a barrier, wait a number of turns of a loop that the round fixes (the offset between
//! them sweeps from one CPU far ahead to the other far ahead), and act on the page of the round.
//! The tests count which of the orders happened and fail when one never did:
//!
//! - `Kind::Same`: both CPUs touch the page. The order is who found the page without a frame
//!   (the one that placed it); the page has one frame and is charged once.
//! - `Kind::Unmap`: one CPU touches a page of a range that mem_unmap of the other CPU unmaps.
//!   The orders are the touch before the cut of the mapping, the touch refused while the entry
//!   is busy, and the touch after the unmap ended; no page has a descriptor afterwards, and a
//!   page has a frame exactly when its touch came first.
//! - `Kind::Place`: the quota holds the page of the round and not its table, so that `map_page`
//!   fails after the frame was placed and charged, and both CPUs touch the page. The order is
//!   who placed the frame; the page keeps one frame and one charge, and a touch with the quota
//!   restored maps it.
//!
//! A sweep of rounds that misses an order is repeated on fresh pages (at most `SWEEPS` sweeps
//! and 5 s). The next sweep waits four times as long on the side whose late arrival is the missing
//! order (`widen`), so that the offsets find their range on a machine where one of the two
//! steps takes far longer than the other.
//!
//! The races above call `lazy_fault` in the kernel and judge descriptors alone. TLB maintenance
//! has a test of its own (`start_stale`): one thread reads a lazy page at EL0, a thread on the
//! other CPU unmaps it while the first spins with no call, and the read that follows faults.
//!
//! The touches are made in the kernel (`process::lazy_fault` in a section, as the fault of a
//! thread does), which gives the test the outcome of each; the unmapper is a program that makes
//! the real call. Each test compares the quota with the same steps made one after the other
//! (`calls::lazy_reference`), and the frames of the machine with those before the test.

use super::{
    FIFO, FIXTURE_FAULTS, Fixture, HITS_BUSY, PAGE, PREPARING, PRIORITY, RACE_BASE, RACE_DATA,
    RACE_DIRTY, RACE_LATE, RACE_OBJECT, RACE_VA, check, el0_pair_here, el0_pair_other,
    el0_pair_unmapper, el0_stale_reader, el0_stale_unmapper, here, judge as add_judge, race_word,
    sched_process, sched_thread, set_args, shared, state, word,
};
use crate::arch::timer;
use crate::cleanup;
use crate::ktest::calls::{self, LazyOp};
use crate::memory;
use crate::mm::{pages, phys};
use crate::obj;
use crate::process::{self, Process};
use crate::thread::{self, Thread};
use abi::ProcessState;
use core::ptr::NonNull;
use core::sync::atomic::{
    AtomicPtr, AtomicU8, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};
use kcore::PAGE_SIZE;
use kcore::esr;
use kcore::layout::LINEAR_BASE;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Same,
    Unmap,
    Place,
}

struct Pair {
    kind: Kind,
    rounds: usize,
    /// The pages of the lazy object.
    pages: u64,
    /// The pages one round unmaps (`Kind::Unmap`).
    chunk: usize,
}

const SAME: Pair = Pair {
    kind: Kind::Same,
    rounds: 60,
    pages: 1024,
    chunk: 0,
};
const UNMAP: Pair = Pair {
    kind: Kind::Unmap,
    rounds: 30,
    pages: 7680,
    chunk: 32,
};
const PLACE: Pair = Pair {
    kind: Kind::Place,
    rounds: 60,
    pages: 1024,
    chunk: 0,
};

/// The most sweeps of a test and the most time they take (the counter, in seconds).
const SWEEPS: usize = 8;
const SWEEP_SECONDS: u64 = 5;
/// The most rounds of a test.
const MAX_ROUNDS: usize = 512;
/// Turns of a loop one step of the offset between the CPUs is, and the range of the steps
/// (`skew`).
const UNIT: u64 = 16;
const SPAN: u64 = 256;
/// The most `STRETCH` grows to.
const MAX_STRETCH: u64 = 256;
/// The words of the shared page: the failure code, the round each side reached, the waits of the
/// unmapper and its results (the program reads the same places).
const FAILURE: usize = 1;
const ARRIVED: [usize; 2] = [2, 3];
const GO: usize = 4;
/// The rounds the CPU with role 0 will run, which the other reads at the start of each round.
const LIMIT: usize = 5;
const WAITS: usize = 16;
const RESULTS: usize = 256;

/// What each side saw in each round: bit 0 the page had its frame when the touch began, bit 1
/// the touch resolved, bit 2 the touch met a busy mapping.
static SEEN: [[AtomicU8; MAX_ROUNDS]; 2] = [const { [const { AtomicU8::new(0) }; MAX_ROUNDS] }; 2];
/// Whether the touch of each round was the first, bit by bit (the steps of the reference run).
static WON: [AtomicU64; MAX_ROUNDS / 64] = [const { AtomicU64::new(0) }; MAX_ROUNDS / 64];
/// The kind, rounds and the chunk of the running test, for the calls of the CPUs and the reference.
static KIND: AtomicU8 = AtomicU8::new(0);
/// How many times the offsets of each role are stretched (`widen`).
static STRETCH: [AtomicU64; 2] = [const { AtomicU64::new(1) }; 2];
/// The rounds of a sweep.
static CHUNK_ROUNDS: AtomicU64 = AtomicU64::new(0);
static ROUNDS: AtomicU64 = AtomicU64::new(0);
static CHUNK: AtomicU64 = AtomicU64::new(0);
/// The bytes of quota the test holds back to leave the headroom of one page (`Kind::Place`).
static SPARE: AtomicU64 = AtomicU64::new(0);
/// Free frames and pages of kernel pools together before the test (0: no test is running).
static FRAMES: AtomicU64 = AtomicU64::new(0);
/// The counter when the test began.
static BEGAN: AtomicU64 = AtomicU64::new(0);
static PROCESS: AtomicPtr<Process> = AtomicPtr::new(core::ptr::null_mut());

fn kind() -> Kind {
    match KIND.load(Relaxed) {
        0 => Kind::Same,
        1 => Kind::Unmap,
        _ => Kind::Place,
    }
}

/// The offset between the CPUs in round `r`, in steps: positive when the CPU with role 0 waits,
/// negative when role 1 does; sweeps -SPAN to SPAN over the rounds in an order that is not
/// monotonic.
fn skew(r: usize) -> i64 {
    ((r as u64 * 97) % (2 * SPAN + 1)) as i64 - SPAN as i64
}

/// The turns of the loop role `role` waits in round `r`.
fn wait_turns(role: usize, r: usize) -> u64 {
    let s = skew(r);
    let steps = if role == 0 { s.max(0) } else { (-s).max(0) };
    // The touch is shorter than the unmap call, so that its side needs a longer wait to come after.
    let scale = if role == 0 && kind() == Kind::Unmap {
        4
    } else {
        1
    };
    steps as u64 * UNIT * scale * STRETCH[role].load(Relaxed)
}

/// The page round `r` acts on: its own page, or one of the pages its mem_unmap takes, at an
/// offset that changes from round to round.
fn page_of(r: usize) -> usize {
    match kind() {
        Kind::Unmap => {
            let chunk = CHUNK.load(Relaxed) as usize;
            r * chunk + (r * 5) % chunk
        }
        _ => r,
    }
}

/// How often each order happened in the first `rounds` rounds: for the touches of one page, the
/// CPU with role 0 placed the frame first and the other did; for the unmap, the touch came before
/// the cut, met the busy entry, came after the unmap.
fn tally(kind: Kind, rounds: usize) -> [usize; 3] {
    let mut n = [0; 3];
    for (a, b) in SEEN[0].iter().zip(&SEEN[1]).take(rounds) {
        let s0 = a.load(Relaxed);
        match kind {
            Kind::Same | Kind::Place => {
                n[0] += usize::from(s0 & 1 == 0);
                n[1] += usize::from(b.load(Relaxed) & 1 == 0);
            }
            Kind::Unmap if s0 & 2 != 0 => n[0] += 1,
            Kind::Unmap if s0 & 4 != 0 => n[1] += 1,
            Kind::Unmap => n[2] += 1,
        }
    }
    n
}

/// Whether every order happened in the first `rounds` rounds.
fn complete(kind: Kind, rounds: usize) -> bool {
    let n = tally(kind, rounds);
    n[0] > 0 && n[1] > 0 && (kind != Kind::Unmap || n[2] > 0)
}

/// An order is missing after `rounds` rounds: the side that has to come late for it waits
/// four times as long from here on. An unmap that met no busy entry alone moves nothing: that order
/// lies between the other two, which the same offsets reach.
fn widen(kind: Kind, rounds: usize) {
    let n = tally(kind, rounds);
    let late: [bool; 2] = match kind {
        // Role 0 placed the frame first: role 1 came late. And the other way.
        Kind::Same | Kind::Place => [n[1] == 0, n[0] == 0],
        // The touch after the unmap: role 0 late. The touch before the cut: the unmapper late.
        Kind::Unmap => [n[2] == 0, n[0] == 0],
    };
    for (stretch, late) in STRETCH.iter().zip(late) {
        if late {
            stretch.store((stretch.load(Relaxed) * 4).min(MAX_STRETCH), Relaxed);
        }
    }
}

fn spin(turns: u64) {
    for _ in 0..turns {
        core::hint::spin_loop();
    }
}

/// Waits until word `i` reaches `value`, at most 2 s.
fn wait_for(i: usize, value: u64) -> bool {
    let until = timer::now() + 2 * timer::frequency();
    while race_word(i).load(Acquire) < value {
        if timer::now() > until {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

fn fail(code: u64) {
    race_word(FAILURE).store(code, Relaxed);
}

/// The touch of page `page` of round `r` by `role`, in a section, as the fault of a thread of the
/// process makes it.
fn touch(role: usize, r: usize, page: usize) {
    let p = NonNull::new(PROCESS.load(Relaxed)).expect("the process of the pair");
    let object = NonNull::new(RACE_OBJECT.load(Relaxed)).expect("the object of the pair");
    let _section = obj::lock();
    let had = memory::lazy_frame(object, page) != 0;
    let busy = HITS_BUSY.load(Relaxed);
    let ok = process::lazy_fault(p, (RACE_VA + page * PAGE) as u64);
    let met = HITS_BUSY.load(Relaxed) != busy;
    SEEN[role][r].store(
        u8::from(had) | u8::from(ok) << 1 | u8::from(met) << 2,
        Relaxed,
    );
}

/// Leaves the quota of the process exactly one page of headroom, the page a touch takes for its
/// frame; the rest is held in `SPARE` until `restore`.
fn leave_one_page() -> bool {
    let p = NonNull::new(PROCESS.load(Relaxed)).expect("the process of the pair");
    let _section = obj::lock();
    let q = process::quota(p);
    let head = q.limit() - q.used();
    if head > PAGE_SIZE {
        process::charge(p, head - PAGE_SIZE).expect("the quota has the bytes");
        SPARE.fetch_add(head - PAGE_SIZE, Relaxed);
        true
    } else {
        // The page the last round charged for its frame is the page this one takes.
        let lack = PAGE_SIZE - head;
        let held = SPARE.load(Relaxed) >= lack;
        if held {
            SPARE.fetch_sub(lack, Relaxed);
            process::refund(p, lack);
        }
        held
    }
}

/// Gives the held quota back.
fn restore() {
    let p = NonNull::new(PROCESS.load(Relaxed)).expect("the process of the pair");
    let _section = obj::lock();
    process::refund(p, SPARE.swap(0, Relaxed));
}

/// `svc #SVC_LAZY_PAIR`: the rounds of the race on this CPU. x0 of the thread is its role: 0 for
/// the thread that judges, on this CPU, 1 for the one on the other CPU.
pub(super) fn run(thread: NonNull<Thread>) {
    // SAFETY: the running thread is alive; its x0 was saved by the call.
    let role = unsafe { thread.as_ref() }.regs.x[0] as usize;
    let kind = kind();
    let sweep = CHUNK_ROUNDS.load(Relaxed) as usize;
    let until = BEGAN.load(Relaxed) + SWEEP_SECONDS * timer::frequency();
    let mut limit = sweep;
    let mut r = 0;
    loop {
        race_word(ARRIVED[role]).store(r as u64 + 1, Release);
        if !wait_for(ARRIVED[1 - role], r as u64 + 1) {
            fail(1);
            return;
        }
        let last = if role == 0 {
            limit
        } else {
            race_word(LIMIT).load(Acquire) as usize
        };
        if r >= last {
            break;
        }
        if kind == Kind::Place {
            // Both sides are past the round before: the quota leaves the page of this round
            // and no more, and the other side goes on once it does.
            if role == 0 {
                if !leave_one_page() {
                    fail(4);
                    return;
                }
                race_word(GO).store(r as u64 + 1, Release);
            } else if !wait_for(GO, r as u64 + 1) {
                fail(1);
                return;
            }
        }
        spin(wait_turns(role, r));
        touch(role, r, page_of(r));
        r += 1;
        if role == 0 && r == limit {
            // Another sweep, on fresh pages, while an order is missing.
            let sweeps = r / sweep;
            // The other side says it is past its round: until then the last
            // rounds read as ones it placed first, and a sweep that missed an
            // order passed for a complete one.
            if !wait_for(ARRIVED[1], r as u64 + 1) {
                fail(1);
                return;
            }
            if sweeps < SWEEPS && timer::now() < until && !complete(kind, r) {
                widen(kind, r);
                // The unmapper reads its waits from the shared page: those of the rounds to
                // come, which it has not reached.
                if kind == Kind::Unmap {
                    for later in limit..limit + sweep {
                        race_word(WAITS + later).store(wait_turns(1, later), Relaxed);
                    }
                }
                limit += sweep;
                race_word(LIMIT).store(limit as u64, Release);
            }
        }
    }
    let rounds = r;
    if role == 0 {
        ROUNDS.store(rounds as u64, Relaxed);
    }
    if role == 0 && kind == Kind::Place {
        // The quota is whole again: a touch of each page maps it, with the frame it has.
        restore();
        let p = NonNull::new(PROCESS.load(Relaxed)).expect("the process of the pair");
        for r in 0..rounds {
            let _section = obj::lock();
            if !process::lazy_fault(p, (RACE_VA + r * PAGE) as u64) {
                fail(5);
            }
        }
    }
}

/// The calls of the reference run, which make the same steps one after the other.
fn script(each: &mut dyn FnMut(LazyOp)) {
    let rounds = ROUNDS.load(Relaxed) as usize;
    let chunk = CHUNK.load(Relaxed) as usize;
    for r in 0..rounds {
        match kind() {
            Kind::Unmap => {
                if WON[r / 64].load(Relaxed) >> (r % 64) & 1 != 0 {
                    each(LazyOp::Touch(page_of(r)));
                }
                each(LazyOp::Unmap(r * chunk, chunk));
            }
            _ => each(LazyOp::Touch(r)),
        }
    }
}

fn start(f: &mut Fixture, pair: &Pair) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(crate::ktest::NEEDS_TWO_CPUS);
    }
    // As `race_start`: a thread of the test before may still be ending.
    PREPARING.store(true, Relaxed);
    let until = timer::now() + 2 * timer::frequency();
    while (thread::in_use() != 0 || process::in_use() != 0) && timer::now() < until {
        cleanup::drain();
    }
    PREPARING.store(false, Relaxed);
    RACE_LATE.store(false, Relaxed);
    HITS_BUSY.store(0, Relaxed);
    KIND.store(pair.kind as u8, Relaxed);
    ROUNDS.store(pair.rounds as u64, Relaxed);
    CHUNK_ROUNDS.store(pair.rounds as u64, Relaxed);
    CHUNK.store(pair.chunk as u64, Relaxed);
    SPARE.store(0, Relaxed);
    STRETCH.iter().for_each(|s| s.store(1, Relaxed));
    for side in &SEEN {
        side.iter().for_each(|s| s.store(0, Relaxed));
    }
    WON.iter().for_each(|w| w.store(0, Relaxed));
    BEGAN.store(timer::now(), Relaxed);
    FRAMES.store(phys::free_frames() + pages::taken() as u64, Relaxed);
    sched_process(f)?;
    let p = f.processes[0].expect("the test's process");
    RACE_DATA.store(LINEAR_BASE + f.data as usize, Relaxed);
    PROCESS.store(p.as_ptr(), Relaxed);
    let entry = if pair.kind == Kind::Unmap {
        &raw const el0_pair_unmapper
    } else {
        &raw const el0_pair_other
    };
    let other = sched_thread(f, 0, entry, PRIORITY, FIFO)?;
    let here_thread = sched_thread(f, 1, &raw const el0_pair_here, PRIORITY, FIFO)?;
    PREPARING.store(true, Relaxed);
    let dirty = calls::lazy_dirty(RACE_DIRTY);
    PREPARING.store(false, Relaxed);
    dirty?;
    let made = calls::lazy_race_setup(p, here_thread, pair.pages, RACE_VA)?;
    let slot = f
        .handles
        .iter()
        .position(Option::is_none)
        .expect("room for a handle");
    f.handles[slot] = Some((p, made.own));
    RACE_OBJECT.store(made.object.as_ptr(), Relaxed);
    RACE_BASE.store(process::quota(p).used(), Relaxed);
    race_word(LIMIT).store(pair.rounds as u64, Relaxed);
    for r in 0..pair.rounds * SWEEPS {
        race_word(WAITS + r).store(wait_turns(1, r), Relaxed);
    }
    if pair.kind == Kind::Unmap {
        set_args(
            other,
            &[
                word(0),
                RACE_VA as u64,
                made.own.0,
                0,
                0,
                0,
                pair.chunk as u64 * PAGE_SIZE,
            ],
        );
    }
    thread::set_cpu(other, usize::from(here() == 0));
    f.ends[0] = true;
    Ok(())
}

/// The pages of the object the test looked at: which have a frame, which a descriptor.
fn look(p: NonNull<Process>, object: NonNull<memory::Memory>, page: usize) -> (u64, bool, bool) {
    let frame = {
        let _section = obj::lock();
        memory::lazy_frame(object, page)
    };
    match process::translate(p, RACE_VA + page * PAGE) {
        Some((pa, _)) => (frame, true, pa == frame),
        None => (frame, false, false),
    }
}

/// The judge of the thread that ran the rounds on this CPU: what the rounds saw and the pages
/// end in, then the quota. The quota is compared whatever the rest found, and made good where it
/// differs, so that the teardown finds one that adds up.
fn done(f: &Fixture, t: &Thread, pair: &Pair) -> Result<(), &'static str> {
    if f.threads[0].is_none() || f.slot(t) != 1 {
        return Ok(());
    }
    let judged = judge(f, pair);
    judged.and(quota(f, pair))
}

fn judge(f: &Fixture, pair: &Pair) -> Result<(), &'static str> {
    use super::check;
    let p = f.processes[0].expect("the test's process");
    let failure = shared(f, FAILURE);
    if failure != 0 {
        kprintln!("the pair stored the failure code {failure}");
        return Err("a side of the pair failed: a wait ran out, or a call failed");
    }
    check(
        !RACE_LATE.load(Relaxed),
        "the thread on the other CPU, or the cleanup, did not end",
    )?;
    check(
        matches!(state(f, 0), ProcessState::Alive),
        "a touch was lost: a thread of the process faulted and the process ended",
    )?;
    let object = NonNull::new(RACE_OBJECT.load(Relaxed)).expect("the object of the pair");
    let rounds = ROUNDS.load(Relaxed) as usize;
    let seen = |side: usize, r: usize| SEEN[side][r].load(Relaxed);
    // How often each order happened.
    let (mut a_first, mut b_first, mut won, mut busy, mut gone) = (0, 0, 0, 0, 0);
    match pair.kind {
        Kind::Same | Kind::Place => {
            for r in 0..rounds {
                let (a_had, b_had) = (seen(0, r) & 1 != 0, seen(1, r) & 1 != 0);
                check(
                    a_had != b_had,
                    "both touches placed the frame, or neither did",
                )?;
                let resolved = seen(0, r) & 2 != 0 && seen(1, r) & 2 != 0;
                if pair.kind == Kind::Same {
                    check(
                        resolved,
                        "a touch of a page the other CPU touched was refused",
                    )?;
                } else {
                    check(
                        seen(0, r) & 2 == 0 && seen(1, r) & 2 == 0,
                        "a touch resolved where the table did not fit: the test made no failure of map_page",
                    )?;
                }
                a_first += usize::from(!a_had);
                b_first += usize::from(!b_had);
            }
            kprintln!(
                "{rounds} rounds ({} sweeps): the CPU with role 0 placed the frame first in {a_first}, the other CPU in {b_first}",
                rounds / pair.rounds
            );
            check(
                a_first > 0 && b_first > 0,
                "one of the two orders never happened: the offset did not cross",
            )?;
        }
        Kind::Unmap => {
            for r in 0..rounds {
                let s = seen(0, r);
                check(
                    shared(f, RESULTS + r) == 0,
                    "a mem_unmap of the pair failed",
                )?;
                if s & 2 != 0 {
                    won += 1;
                    WON[r / 64].fetch_or(1 << (r % 64), Relaxed);
                } else if s & 4 != 0 {
                    busy += 1;
                } else {
                    gone += 1;
                }
            }
            kprintln!(
                "{rounds} rounds ({} sweeps): the touch came before the cut in {won}, met the busy entry in {busy}, came after the unmap in {gone}",
                rounds / pair.rounds
            );
            check(won > 0, "the touch never came before the unmap")?;
            check(
                busy + gone > 0,
                "the touch never came after the cut of the mapping",
            )?;
            check(
                busy > 0,
                "the touch never met the entry busy with the unmap",
            )?;
            check(gone > 0, "the touch never came after the unmap ended")?;
        }
    }
    let took = timer::now() - BEGAN.load(Relaxed);
    kprintln!(
        "the rounds took {} ms",
        timer::clock().ticks_to_ns(took) / 1_000_000
    );
    // The state of every page.
    let mut frames = 0;
    for page in 0..pair.pages as usize {
        let (frame, mapped, right) = look(p, object, page);
        frames += u64::from(frame != 0);
        match pair.kind {
            Kind::Same | Kind::Place => {
                check(
                    (frame != 0) == (page < rounds),
                    "a page has a frame it should not have, or lacks its frame",
                )?;
                check(
                    mapped == (page < rounds) && (!mapped || right),
                    "a page shows no descriptor, or a frame other than its own",
                )?;
            }
            Kind::Unmap => {
                check(
                    !mapped,
                    "a page of a range that was unmapped has a descriptor",
                )?;
                let r = page / pair.chunk;
                let touched = r < rounds && page_of(r) == page;
                check(
                    (frame != 0) == (touched && seen(0, r) & 2 != 0),
                    "a page has a frame its touch should not have taken, or lacks the one it took",
                )?;
            }
        }
    }
    check(
        memory::info(object).pages == frames,
        "the object counts other pages than the ones that have a frame",
    )?;
    Ok(())
}

fn quota(f: &Fixture, pair: &Pair) -> Result<(), &'static str> {
    let p = f.processes[0].expect("the test's process");
    let paid = process::quota(p).used() - RACE_BASE.load(Relaxed);
    // The reference run cleans up with the fixture held, which the hooks of the cleanup would take.
    PREPARING.store(true, Relaxed);
    let want = calls::lazy_reference(pair.pages, RACE_VA, script);
    PREPARING.store(false, Relaxed);
    let want = want?;
    if paid != want {
        kprintln!("the pair paid {paid} bytes, the same steps one after the other {want}");
        // What the quota lacks or holds past the steps is made good, so that the teardown of the
        // test finds a quota that adds up.
        let _section = obj::lock();
        if paid > want {
            process::refund(p, paid - want);
        } else {
            let _ = process::charge(p, want - paid);
        }
        drop(_section);
        return Err("the quota paid other than the same steps one after the other");
    }
    Ok(())
}

/// A lazy page read at EL0 and unmapped by a thread on the other CPU while the reader spins:
/// the next read of the reader faults (`el0_stale_reader`), whatever its TLB held.
pub(super) fn start_stale(f: &mut Fixture) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(crate::ktest::NEEDS_TWO_CPUS);
    }
    // As `start`: a thread of the test before may still be ending.
    PREPARING.store(true, Relaxed);
    let until = timer::now() + 2 * timer::frequency();
    while (thread::in_use() != 0 || process::in_use() != 0) && timer::now() < until {
        cleanup::drain();
    }
    PREPARING.store(false, Relaxed);
    FRAMES.store(phys::free_frames() + pages::taken() as u64, Relaxed);
    FIXTURE_FAULTS.store(true, Relaxed);
    sched_process(f)?;
    let p = f.processes[0].expect("the test's process");
    let reader = sched_thread(f, 0, &raw const el0_stale_reader, PRIORITY, FIFO)?;
    let unmapper = sched_thread(f, 2, &raw const el0_stale_unmapper, PRIORITY, FIFO)?;
    let made = calls::lazy_race_setup(p, reader, 1, RACE_VA)?;
    let slot = f
        .handles
        .iter()
        .position(Option::is_none)
        .expect("room for a handle");
    f.handles[slot] = Some((p, made.own));
    set_args(reader, &[word(0), RACE_VA as u64]);
    set_args(
        unmapper,
        &[word(0), RACE_VA as u64, made.own.0, PAGE as u64],
    );
    thread::set_cpu(unmapper, usize::from(here() == 0));
    // Both end by a fault or thread_exit; the judge below them runs after.
    f.ends[0] = true;
    f.ends[2] = true;
    add_judge(f, 1)
}

/// The reader faulted on the page the other CPU unmapped. The shared page goes back with the
/// faulted process, so the judge reads the end of the process alone.
pub(super) fn done_stale(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) != 1 {
        return Ok(());
    }
    let ProcessState::Fault { esr, far, .. } = state(f, 0) else {
        return Err("a read after the unmap succeeded: the TLB kept the page");
    };
    check(
        esr::ec(esr) == esr::EC_DABT_LOWER
            && esr::is_translation_fault(esr)
            && far == RACE_VA as u64,
        "the reader did not fault on the unmapped page",
    )
}

/// After the test went: the frames of the machine are those before it.
pub(super) fn frames_returned() -> Result<(), &'static str> {
    let before = FRAMES.swap(0, Relaxed);
    if before == 0 {
        return Ok(());
    }
    let until = timer::now() + 2 * timer::frequency();
    loop {
        cleanup::drain();
        let now = phys::free_frames() + pages::taken() as u64;
        if now == before {
            return Ok(());
        }
        if timer::now() > until {
            kprintln!("frames before the test {before}, after {now}");
            return Err("the frames of the machine are not those before the test");
        }
    }
}

macro_rules! pair_test {
    ($start:ident, $done:ident, $pair:expr) => {
        pub(super) fn $start(f: &mut Fixture) -> Result<(), &'static str> {
            start(f, &$pair)
        }
        pub(super) fn $done(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
            done(f, t, &$pair)
        }
    };
}
pair_test!(start_same, done_same, SAME);
pair_test!(start_unmap, done_unmap, UNMAP);
pair_test!(start_place, done_place, PLACE);
