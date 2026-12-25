// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Time without a system call (spec 10): the virtual counter and its
//! frequency, which the kernel lets EL0 read (CNTKCTL_EL1), and the scale
//! of the system (abi::time::Scale), which `_start` works out from the
//! frequency before `main`: the kernel converts clock_now and the
//! deadlines of timer_set with the same one.

use abi::time::Scale;
use core::arch::asm;
use core::cell::UnsafeCell;

/// The scale `init` sets before `main` and nothing changes after it.
struct Once(UnsafeCell<Option<Scale>>);

// SAFETY: the one write happens in `init`, before `main` and so before any
// other thread of the program exists; every access after it reads.
unsafe impl Sync for Once {}

static SCALE: Once = Once(UnsafeCell::new(None));

/// Works out the scale of the counter's frequency; `_start` calls it once,
/// before `main`. The kernel does not start a program on a counter
/// without a frequency.
pub(crate) fn init() {
    // SAFETY: the only write, while the program has one thread (`Once`).
    unsafe { *SCALE.0.get() = Scale::new(frequency()) };
}

/// The scale of the system (spec 10).
pub fn scale() -> Scale {
    // SAFETY: `init` wrote the value before `main`; it is only read now.
    let scale = unsafe { *SCALE.0.get() };
    scale.expect("rt works out the scale before main")
}

/// The virtual counter, CNTVCT_EL0. The ISB before it keeps the read from
/// being taken early; the asm may touch memory as far as the compiler
/// knows, so no load or store moves across it either. On the Allwinner A64
/// this read needs the counter erratum workaround (spec 10): re-read while
/// `((v + 1) & 0x1FF) <= 1`, at most 150 times, or the kernel traps EL0
/// reads; decided with the PinePhone port.
pub fn now() -> u64 {
    let ticks: u64;
    // SAFETY: reading the counter has no side effects.
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) ticks, options(nostack, preserves_flags)) };
    ticks
}

/// The counter without the ISB of `now`. The ISB drains the pipeline (16.5 ns against 0.5 ns for
/// the bare read in a loop on Apple silicon), and what it buys is the order against the
/// instructions before the read. The read may then be taken a little early, by the instructions
/// in flight (tens of nanoseconds), never late, and two such reads may come out of order: a caller
/// subtracts with `saturating_sub`. For budgets and soft shares of time, where that much does not
/// matter; a deadline taken from the read (`reached`) and a span a probe reports use `now`.
#[inline(always)]
pub fn now_relaxed() -> u64 {
    let ticks: u64;
    // SAFETY: reading the counter has no side effects.
    unsafe { asm!("mrs {}, cntvct_el0", out(reg) ticks, options(nostack, preserves_flags)) };
    ticks
}

/// The counter, and then `word` read after it: the load takes its address from the counter's
/// value, so no processor makes it before the counter is read (as Linux's
/// `arch_counter_enforce_ordering`). For a snapshot that a moving counter word guards.
#[inline(always)]
pub fn now_then_load(word: &core::sync::atomic::AtomicU64) -> (u64, u64) {
    let ticks: u64;
    let value: u64;
    // SAFETY: reading the counter has no side effects; the load reads the aligned word the
    // reference names, at an offset of zero computed from the counter.
    unsafe {
        asm!(
            "isb",
            "mrs {ticks}, cntvct_el0",
            "eor {zero}, {ticks}, {ticks}",
            "ldr {value}, [{word}, {zero}]",
            ticks = out(reg) ticks,
            value = out(reg) value,
            zero = out(reg) _,
            word = in(reg) word.as_ptr(),
            options(nostack, preserves_flags),
        )
    };
    (ticks, value)
}

/// Stores `next` into `word` with Release if the counter still stands at or below `limit` and
/// nothing came between that reading and the store: an exception of any kind (preemption, an
/// interrupt, a move to another processor, a hypervisor taking the virtual one away) clears the
/// exclusive monitor and the store writes nothing. The caller is the only writer of `word`.
/// No barrier stands inside the pair. A counter read that has not retired when an exception comes
/// is made again after it, and one the processor makes a little early costs no more than the
/// margin the caller leaves in `limit`.
/// False when nothing was written.
#[inline(always)]
pub fn store_release_before(word: &core::sync::atomic::AtomicU64, next: u64, limit: u64) -> bool {
    let failed: u32;
    // SAFETY: the pair reads and writes only the aligned word the reference names; a store
    // that fails writes nothing, and CLREX leaves the monitor open.
    unsafe {
        asm!(
            "ldxr {old}, [{word}]",
            "mrs {ticks}, cntvct_el0",
            "cmp {ticks}, {limit}",
            "b.hi 2f",
            "stlxr {failed:w}, {next}, [{word}]",
            "b 3f",
            "2:",
            "clrex",
            "mov {failed:w}, #1",
            "3:",
            old = out(reg) _,
            ticks = out(reg) _,
            failed = out(reg) failed,
            next = in(reg) next,
            limit = in(reg) limit,
            word = in(reg) word.as_ptr(),
            options(nostack),
        )
    };
    failed == 0
}

/// The counter's frequency in Hz, CNTFRQ_EL0.
pub fn frequency() -> u64 {
    let hz: u64;
    // SAFETY: as in `now`.
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nomem, nostack, preserves_flags)) };
    hz
}

/// The least counter value at which `ticks_to_ns` reaches `ns`: the tick a
/// timer with the deadline `ns` fires at, never earlier (spec 10);
/// saturates at u64::MAX.
pub fn ns_to_ticks(ns: u64) -> u64 {
    scale().ns_to_ticks(ns)
}

/// Whether the counter reached the deadline `ns`: the tick where the
/// kernel fires a timer with that deadline (`ns_to_ticks`). An expiry that
/// comes before is stale, one of an earlier deadline that timer_cancel or
/// timer_set left in the timer's slot (spec 10).
pub fn reached(ns: u64) -> bool {
    now() >= ns_to_ticks(ns)
}

/// Nanoseconds in `ticks` on the scale, rounded down, as clock_now gives
/// them; saturates at u64::MAX.
pub fn ticks_to_ns(ticks: u64) -> u64 {
    scale().ticks_to_ns(ticks)
}
