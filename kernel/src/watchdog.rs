// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The watchdog over init (stafeto#998). The holder of the right
//! abi::Rights::WATCHDOG arms it with the call `watchdog` and keeps feeding
//! it; a machine that goes without a feed is reset through PSCI. The word
//! of the deadline and its steps are `kcore::watchdog`. The deadline is
//! part of the nearest deadline that `timer::first_for_decide` and
//! `timer::first_for_hand_off` give, so both places that arm a CPU's timer
//! take it, and each CPU looks at it in its timer interrupt before any lock
//! (`sched::timer_fired`). A CPU takes the deadline at its next decision of
//! the scheduler after the arming; a CPU that never ran one does not look.
//!
//! What it cannot see: a kernel that loops with interrupts masked on every
//! CPU that looks (one CPU: any such loop), CPUs that all queue on `OBJ`
//! behind a stuck holder, and a hang before the first call.

use crate::arch::cpu;
use crate::arch::timer as clock;
use core::sync::atomic::{AtomicBool, Ordering};
use kcore::watchdog::{Check, Watchdog};

static DOG: Watchdog = Watchdog::new();
/// Set by the first feed, for good: the panic path alone reads it.
static ARMED: AtomicBool = AtomicBool::new(false);
/// `stafeto.watchdog=off` on the command line: the call succeeds, arms
/// nothing and says so.
static OFF: AtomicBool = AtomicBool::new(false);

pub fn turn_off(off: bool) {
    if off && !cfg!(feature = "break-watchdog-off-ignored") {
        OFF.store(true, Ordering::Relaxed);
    }
}

/// Arms or feeds: the deadline is `period` ticks from now. True when the
/// watchdog is armed; false, with nothing armed, under
/// `stafeto.watchdog=off` and on a machine with no PSCI to reset it through.
/// `None` when the word did not take the write: nothing is armed or fed then.
pub fn feed(period: u64) -> Option<bool> {
    let resets = crate::psci::can_reset() && !OFF.load(Ordering::Relaxed);
    if !resets {
        return Some(cfg!(feature = "break-watchdog-says-armed"));
    }
    if !DOG.feed(clock::now(), period) {
        return None;
    }
    ARMED.store(true, Ordering::Relaxed);
    if cfg!(feature = "break-watchdog-panic-reset") {
        crate::psci::ask_panic_reset(true);
    }
    Some(true)
}

/// The word of the deadline every CPU's timer comes by
/// (kcore::watchdog), 0 when unarmed.
#[inline(always)]
pub fn word() -> u64 {
    DOG.word()
}

/// Whether a panic has to end in a reset.
pub fn armed() -> bool {
    ARMED.load(Ordering::Relaxed) && !cfg!(feature = "break-watchdog-panic-off")
}

/// A report that stops the machine begins.
pub fn panic_begins() {
    if armed() {
        DOG.panicked(clock::now());
    }
}

/// The look of this CPU at `now`, in its timer interrupt.
pub fn check(now: u64) {
    if cfg!(feature = "break-watchdog-no-check")
        || (cfg!(feature = "break-watchdog-one-cpu") && cpu::this().index() != 0)
    {
        return;
    }
    match DOG.check(now) {
        Check::Quiet | Check::Suspect => {}
        step => fired(step, now),
    }
}

#[cold]
#[inline(never)]
fn fired(step: Check, now: u64) {
    if crate::testpoint::watchdog_fired() {
        return;
    }
    if step == Check::Reset {
        crate::psci::reset_quietly();
    }
    let ms = clock::clock().ticks_to_ns(DOG.since_fed(now)) / 1_000_000;
    // A CPU that panics now waits for this report, as for a panic's.
    crate::panicking::begin_report();
    kprintln!("stafeto: watchdog: no feed for {ms} ms, resetting");
    crate::psci::system_reset()
}

/// What the kernel's tests do to the watchdog: take it back, and look at a
/// time they choose.
#[cfg(feature = "ktest")]
pub mod test {
    use super::{ARMED, DOG};
    use core::sync::atomic::Ordering;

    pub fn deadline() -> Option<u64> {
        DOG.deadline()
    }

    pub fn disarm() {
        DOG.disarm();
        ARMED.store(false, Ordering::Relaxed);
    }

    /// As `stafeto.watchdog=off` does, and back.
    pub fn set_off(off: bool) {
        super::OFF.store(off, Ordering::Relaxed);
    }

    pub fn is_off() -> bool {
        super::OFF.load(Ordering::Relaxed)
    }

    /// Whether the machine is armed, whatever the breaks say.
    pub fn armed() -> bool {
        ARMED.load(Ordering::Relaxed)
    }
}
