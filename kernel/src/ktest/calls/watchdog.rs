// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The kernel tests of the watchdog over init (stafeto#998). A firing is
//! counted here and resets nothing (`testpoint::watchdog_fired`).

use super::{check, with_caller};
use crate::arch::{self, gic};
use crate::boot::Boot;
use crate::object::Object;
use crate::psci;
use crate::watchdog;
use abi::{Call, Error, Rights, WATCHDOG_MAX_NS, WATCHDOG_MIN_NS};
use arch::timer;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use kboot::bootinfo::PsciConduit;
use kcore::gic::SGI_CMD;

/// The firings since the test began, and the CPU of the first.
static FIRED: AtomicU32 = AtomicU32::new(0);
static FIRED_ON: AtomicUsize = AtomicUsize::new(usize::MAX);
/// A firing from a timer interrupt takes the watchdog back: its deadline
/// stays in the past, so the CPU would take the interrupt again for ever.
static ONCE: AtomicBool = AtomicBool::new(false);

/// Takes a firing for the running test: the machine goes on.
pub fn fired() -> bool {
    let cpu = arch::cpu::this().index();
    let _ = FIRED_ON.compare_exchange(usize::MAX, cpu, Ordering::AcqRel, Ordering::Relaxed);
    if ONCE.load(Ordering::Acquire) {
        watchdog::test::disarm();
    }
    FIRED.fetch_add(1, Ordering::AcqRel);
    true
}

/// The count and the first CPU start again; with `once` the first firing
/// disarms.
pub fn expect_no_firing_yet(once: bool) {
    ONCE.store(once, Ordering::Release);
    FIRED.store(0, Ordering::Release);
    FIRED_ON.store(usize::MAX, Ordering::Release);
}

pub fn firings() -> u32 {
    FIRED.load(Ordering::Acquire)
}

fn ticks(ns: u64) -> u64 {
    timer::clock().ns_to_ticks(ns)
}

fn armed_at() -> Result<u64, &'static str> {
    watchdog::test::deadline().ok_or("the watchdog is not armed")
}

/// The word of the deadline rounds it by up to 3 ticks (kcore::watchdog).
fn near(a: u64, b: u64) -> bool {
    a.abs_diff(b) <= 3
}

/// The checks of the call: the values first, then the handle and its right;
/// the right is WATCHDOG and no other; a call that fails arms nothing. The
/// answer says whether the call armed: not with the watchdog turned off, nor
/// on a machine with no PSCI.
pub fn watchdog_checks_its_call(boot: &Boot) -> Result<(), &'static str> {
    let n = Call::Watchdog.number();
    watchdog::test::disarm();
    let result = with_caller(|c| {
        let r = c.insert(Object::Resource, abi::INIT_RESOURCE_RIGHTS)?;
        let plain = c.insert(
            Object::Resource,
            Rights::DEVICE | Rights::DEBUG | Rights::KSTATS | Rights::BUDGET,
        )?;
        for (period, x2) in [
            (0, 0),
            (WATCHDOG_MIN_NS - 1, 0),
            (WATCHDOG_MAX_NS + 1, 0),
            (u64::MAX, 0),
            (WATCHDOG_MIN_NS, 1),
        ] {
            c.fails(n, &[0x7777, period, x2], Error::InvalidArgs)?;
        }
        c.fails(n, &[0x7777, WATCHDOG_MIN_NS, 0], Error::BadHandle)?;
        let ch = c.created(Call::CreateChannel.number(), &[10, 0])?;
        c.fails(n, &[ch.0, WATCHDOG_MIN_NS, 0], Error::WrongType)?;
        c.fails(n, &[plain.0, WATCHDOG_MIN_NS, 0], Error::AccessDenied)?;
        check(
            watchdog::test::deadline().is_none() && !watchdog::test::armed(),
            "a refused call armed the watchdog",
        )?;
        for period in [WATCHDOG_MIN_NS, WATCHDOG_MAX_NS] {
            let before = timer::now();
            c.succeeds(n, &[r.0, period, 0], &[1])?;
            let at = armed_at()?;
            check(
                at + 3 >= before + ticks(period) && at <= timer::now() + ticks(period) + 3,
                "the deadline is not a period from the call",
            )?;
        }
        check(watchdog::test::armed(), "a call did not arm the panic path")?;
        let was_off = watchdog::test::is_off();
        for (off, conduit) in [(true, boot.info.psci), (false, PsciConduit::None)] {
            watchdog::test::disarm();
            watchdog::test::set_off(off);
            psci::set_conduit(conduit);
            let answer = c.succeeds(n, &[r.0, WATCHDOG_MIN_NS, 0], &[0]);
            psci::set_conduit(boot.info.psci);
            watchdog::test::set_off(was_off);
            answer?;
            check(
                watchdog::test::deadline().is_none() && !watchdog::test::armed(),
                "a call that said it armed nothing armed the watchdog",
            )?;
        }
        Ok(())
    });
    watchdog::test::disarm();
    result
}

/// Looks at chosen times: nothing before the deadline, a quarter more at the
/// first expiry and no firing, a feed starts over, a jump of the counter
/// gets the same quarter, then the report and the silent reset.
pub fn watchdog_fires_without_a_feed_and_is_quiet_with_one(_: &Boot) -> Result<(), &'static str> {
    let n = Call::Watchdog.number();
    watchdog::test::disarm();
    expect_no_firing_yet(false);
    let result = with_caller(|c| {
        let r = c.insert(Object::Resource, abi::INIT_RESOURCE_RIGHTS)?;
        let quarter = ticks(WATCHDOG_MIN_NS) / 4;
        c.succeeds(n, &[r.0, WATCHDOG_MIN_NS, 0], &[1])?;
        let first = armed_at()?;
        watchdog::check(first - 1);
        check(
            armed_at()? == first && firings() == 0,
            "a look before the deadline did something",
        )?;
        watchdog::check(first);
        check(firings() == 0, "the first expiry fired")?;
        check(
            near(armed_at()?, first + quarter),
            "the first expiry did not grant a quarter",
        )?;
        c.succeeds(n, &[r.0, WATCHDOG_MIN_NS, 0], &[1])?;
        watchdog::check(first + quarter);
        check(firings() == 0, "a fed watchdog fired")?;
        // A jump of the counter past a fed deadline.
        c.succeeds(n, &[r.0, WATCHDOG_MIN_NS, 0], &[1])?;
        let jumped = armed_at()? + 1000 * ticks(WATCHDOG_MIN_NS);
        watchdog::check(jumped);
        check(firings() == 0, "a jump of the counter fired at once")?;
        watchdog::check(armed_at()?);
        check(firings() == 1, "no report without a feed")?;
        // The programs of other CPUs still feed while the report prints.
        c.succeeds(n, &[r.0, WATCHDOG_MIN_NS, 0], &[1])?;
        watchdog::check(jumped + 2 * quarter + 8);
        check(firings() == 2, "no silent reset after the report")
    });
    watchdog::test::disarm();
    result
}

/// CPU 0 spins with interrupts masked, as a stuck kernel does, and the CPU 1
/// that had passed a decision since the arming finds the deadline.
pub fn watchdog_of_a_stuck_cpu_is_caught_by_another(_: &Boot) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(crate::ktest::NEEDS_TWO_CPUS);
    }
    watchdog::test::disarm();
    expect_no_firing_yet(true);
    assert!(watchdog::feed(ticks(50_000_000)) == Some(true));
    // The command queue is empty: CPU 1 only takes the interrupt and decides
    // again, which arms its timer.
    gic::send_sgi(1, SGI_CMD);
    let until = timer::now() + 2 * timer::frequency();
    while firings() == 0 && timer::now() < until {
        core::hint::spin_loop();
    }
    let (count, cpu) = (firings(), FIRED_ON.load(Ordering::Acquire));
    watchdog::test::disarm();
    check(count != 0, "no CPU found the deadline of a stuck one")?;
    check(cpu == 1, "the deadline was found on the stuck CPU")
}
