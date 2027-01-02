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
//! Each CPU also gives a sign of life (stafeto#1905, `kcore::watchdog::Alive`): its timer
//! interrupt and its turns of `SGI_CMD` and `SGI_ALIVE` stamp a word of its own. A feed asks
//! the CPUs that gave none since the last feed, one SGI each after the section of the call. A
//! CPU held with interrupts masked answers neither: the first feed that finds it missing leaves
//! the deadline where it stands, the next one names it and resets the machine.
//!
//! What it cannot see: a kernel that loops with interrupts masked on every
//! CPU that looks (one CPU: any such loop), CPUs that all queue on `OBJ`
//! behind a stuck holder, and a hang before the first call.

use crate::arch::cpu;
use crate::arch::timer as clock;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use kcore::gic::SGI_ALIVE;
use kcore::watchdog::{Alive, Check, Feed, Watchdog};

static DOG: Watchdog = Watchdog::new();
static ALIVE: Alive<{ cpu::MAX_CPUS }> = Alive::new();
/// The CPUs a feed has yet to ask and to report: the feed decides them under `OBJ`, and
/// [`after_feed`] acts once the section ended.
static ASK: AtomicU32 = AtomicU32::new(0);
static SILENT: AtomicU32 = AtomicU32::new(0);
/// A feed judges no ask younger than this: init repeats a refused call at once.
const YOUNG_NS: u64 = 1_000_000_000;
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
    let now = clock::now();
    let plan = judge(now);
    match plan {
        // The deadline stays where it stands.
        Feed::Silent(cpus) => {
            SILENT.store(cpus, Ordering::Relaxed);
            return Some(true);
        }
        Feed::Refuse { ask, .. } => {
            ALIVE.apply(now, plan);
            ASK.store(ask, Ordering::Relaxed);
            return Some(true);
        }
        Feed::Young { hold: true } => return Some(true),
        Feed::Young { hold: false } | Feed::Take { .. } => {}
    }
    if !DOG.feed(now, period) {
        return None;
    }
    ALIVE.apply(now, plan);
    if let Feed::Take { ask } = plan {
        ASK.store(ask, Ordering::Relaxed);
    }
    ARMED.store(true, Ordering::Relaxed);
    if cfg!(feature = "break-watchdog-panic-reset") {
        crate::psci::ask_panic_reset(true);
    }
    Some(true)
}

/// What this feed does about the signs of life of the other CPUs.
fn judge(now: u64) -> Feed {
    let up = (1u64 << crate::smp::cpus()) - 1;
    let others = up as u32 & !(1 << cpu::this().index());
    let young = clock::clock().ns_to_ticks(YOUNG_NS);
    let plan = ALIVE.plan(now, young, others);
    // The planted fault: every feed is taken, whoever is silent.
    if cfg!(feature = "break-watchdog-no-progress") {
        return Feed::Take { ask: 0 };
    }
    plan
}

/// This CPU takes an interrupt: its sign of life.
#[inline]
pub fn stamp() {
    ALIVE.stamp(cpu::this().index());
}

/// What a feed left to do once its section ended: the SGIs of the ask, which need no lock,
/// and the report of a silent CPU.
pub fn after_feed() {
    let ask = ASK.swap(0, Ordering::Relaxed);
    // The planted fault: nobody is asked, so a CPU with nothing to do never answers.
    if ask != 0 && !cfg!(feature = "break-watchdog-no-ask") {
        crate::arch::gic::send_sgi_to(ask, SGI_ALIVE);
    }
    let silent = SILENT.swap(0, Ordering::Relaxed);
    if silent != 0 {
        report_silent(silent);
    }
}

/// The CPUs of a mask, each with its number.
struct Named(u32);

impl core::fmt::Display for Named {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        (0..32)
            .filter(|c| self.0 & 1 << c != 0)
            .try_for_each(|c| write!(f, " {c}"))
    }
}

#[cold]
#[inline(never)]
fn report_silent(cpus: u32) {
    if crate::testpoint::watchdog_fired() {
        return;
    }
    // Should the report or the reset stick, the deadline a quarter away resets with no report.
    DOG.reporting(clock::now());
    crate::panicking::begin_report();
    let named = Named(cpus);
    kprintln!("stafeto: watchdog: silent CPUs{named} (mask {cpus:#x}), resetting");
    crate::psci::system_reset()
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
    stamp();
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
        super::ALIVE.forget();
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
