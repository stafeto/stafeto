// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The order of the writes init makes to a device of a record: the stop after an
//! instance ended (`Record::quiesce`, then `Record::release`) and the start before
//! the next one (`Record::start`). The worker supplies the register access
//! (`Regs`), the host tests a model of the device.

use crate::table::{Confirm, Gate, Record, Write};

/// The longest init waits for a device to show a confirmation it names no time for: above the
/// 2000 ms reset timeout an ENA reports in its capabilities (t4g), so a device that is slow but
/// alive confirms, and a dead one lets the stop go on after a bounded wait.
pub const CONFIRM_NS: u64 = 2_500_000_000;
/// The least an NVMe shutdown gets outside a stop of the system, and what a controller whose
/// RTD3E is 0 gets there: the default and the least of Linux (`shutdown_timeout`,
/// drivers/nvme/host/core.c).
pub const SHUTDOWN_NS: u64 = 5_000_000_000;
/// `CSTS.CFS`, the controller fatal status (NVM Express Base Specification).
pub const CSTS_CFS: u32 = 1 << 1;
/// The most init waits for a shutdown whose device names its time, whatever it names.
pub const NAMED_MOST_NS: u64 = 30_000_000_000;
/// Added to the time a device names, so that one that takes just that long is not cut off.
pub const NAMED_SLACK_NS: u64 = 500_000_000;
/// What a named wait leaves of a stop of the system to the records that stop after the disks.
pub const AFTER_DEVICES_NS: u64 = 5_000_000_000;

/// When a wait for a confirmation that began at `began` gives up: `shutdown` says it is the
/// shutdown of a controller, `named_us` is the time the device names for it in microseconds
/// (0: none), `ends` the end of the stop of the system (`u64::MAX` while the system does not
/// stop). Never earlier than `CONFIRM_NS` after `began`, so each of two drives gets that much
/// even when the first used up the stop; a shutdown outside a stop gets `SHUTDOWN_NS`.
pub fn confirm_deadline(shutdown: bool, began: u64, named_us: u32, ends: u64) -> u64 {
    // Deliberate break (host test `a_shutdown_outside_a_stop_gets_five_seconds`): the shutdown
    // of a controller gets what every confirmation gets.
    let least = if shutdown && ends == u64::MAX && !cfg!(feature = "break-init-shutdown-short") {
        SHUTDOWN_NS
    } else {
        CONFIRM_NS
    };
    let floor = began.saturating_add(least);
    // Deliberate break (host test `a_slow_drive_confirms_before_bus_mastering_goes`): the time
    // the device names is not followed.
    if named_us == 0 || cfg!(feature = "break-init-shutdown-fixed") {
        return floor;
    }
    let named = (u64::from(named_us) * 1_000)
        .saturating_add(NAMED_SLACK_NS)
        .min(NAMED_MOST_NS);
    // Deliberate break (host test `a_named_time_stays_inside_the_bounds`): the time the device
    // names is the only bound.
    if cfg!(feature = "break-init-shutdown-unbounded") {
        return began.saturating_add(u64::from(named_us) * 1_000);
    }
    began
        .saturating_add(named)
        .min(ends.saturating_sub(AFTER_DEVICES_NS))
        .max(floor)
}

/// Reads the register of `c` with `read` until it shows its state or the time is over
/// (`confirm_deadline`). `now` is the time in nanoseconds, `ends` the end of the stop as it
/// stands at each look, and `pause` is called between two looks once the wait passed
/// `CONFIRM_NS`, so that a long wait leaves the CPU to others.
pub fn wait_confirm(
    c: Confirm,
    named_us: u32,
    mut read: impl FnMut() -> u32,
    mut now: impl FnMut() -> u64,
    ends: impl Fn() -> u64,
    mut pause: impl FnMut(),
) -> bool {
    let named_us = if c.named { named_us } else { 0 };
    let began = now();
    loop {
        let shown = read();
        if shown & c.mask == c.value {
            return true;
        }
        // Deliberate break (host test `a_controller_that_is_gone_ends_the_wait_at_once`).
        if c.csts && shown == u32::MAX && !cfg!(feature = "break-init-gone-waits") {
            return false;
        }
        // A controller that has failed gets what every confirmation gets. Deliberate break
        // (host test `a_failed_controller_gets_no_named_time`).
        let failed = c.csts && shown & CSTS_CFS != 0 && !cfg!(feature = "break-init-cfs-named");
        let named_us = if failed { 0 } else { named_us };
        let at = now();
        if at >= confirm_deadline(c.named && !failed, began, named_us, ends()) {
            return false;
        }
        if at.saturating_sub(began) >= CONFIRM_NS {
            pause();
        }
    }
}

/// The access to the registers of a device through the windows of its record.
pub trait Regs {
    /// Writes `q` and reads its register back until the bits of `q.settled`
    /// show the value (no read when `settled` is 0); false when the window does
    /// not come or the value does not settle.
    fn write(&mut self, record: &Record, q: &Write) -> bool;
    /// Whether the register of `c` shows its state within the time the worker
    /// allows; false when it does not or the window does not come.
    fn confirmed(&mut self, record: &Record, c: Confirm) -> bool;
    /// Whether the register of `g` shows one of its bits and the words it names beside
    /// it stand (`Gate::open`); a register that cannot be read counts as open.
    fn gate_open(&mut self, record: &Record, g: Gate) -> bool;
}

/// One write with its gate and its confirmation. `skipped` is set when the gate left out a
/// write the device acknowledges: a shutdown, which commits what the device holds.
fn step(record: &Record, regs: &mut impl Regs, q: &Write, skipped: &mut bool) -> bool {
    if let Some(g) = q.only_if
        && !regs.gate_open(record, g)
    {
        *skipped |= q.confirm.is_some() && !cfg!(feature = "break-init-skip-silent");
        return true;
    }
    regs.write(record, q) && q.confirm.is_none_or(|c| regs.confirmed(record, c))
}

/// Whether the stop of `record` has a shutdown whose time the device names: a drive.
pub fn names_shutdown(record: &Record) -> bool {
    record
        .quiesce
        .iter()
        .any(|q| q.confirm.is_some_and(|c| c.named))
}

/// Asks the drive of `record`, whose service ended, for its shutdown ahead of its teardown, so
/// that the drives of one stop of the system shut down at the same time: the writes with a named
/// confirmation and their gates, and no wait. `stop` writes the same again and waits. A drive
/// whose service ignores the stop is not asked ahead, and gets the floor of `CONFIRM_NS` when
/// a dead one before it used up the stop. True when it wrote.
pub fn announce(record: &Record, regs: &mut impl Regs) -> bool {
    // Deliberate break (host test `two_slow_drives_of_one_wave_both_confirm`): each drive is
    // asked when its turn comes.
    if cfg!(feature = "break-init-drives-in-turn") {
        return false;
    }
    let mut wrote = false;
    for q in record.quiesce {
        if q.confirm.is_some_and(|c| c.named) && q.only_if.is_none_or(|g| regs.gate_open(record, g))
        {
            wrote |= regs.write(record, q);
        }
    }
    wrote
}

/// Stops the device of `record` once an instance ended: the writes of
/// `quiesce` in their order up to the first that does not settle or confirm,
/// then the writes of `release`, each one whatever came before (a device that
/// did not stop still has bus mastering off). True when every step held.
pub fn stop(record: &Record, regs: &mut impl Regs) -> bool {
    stop_noting(record, regs, &mut false)
}

/// `stop`, which also says whether a shutdown of `quiesce` was left out (`step`).
pub fn stop_noting(record: &Record, regs: &mut impl Regs, skipped: &mut bool) -> bool {
    let mut held = true;
    for q in record.quiesce {
        if !step(record, regs, q, skipped) {
            held = false;
            break;
        }
    }
    if cfg!(feature = "break-keep-master") && !held {
        return false;
    }
    for q in record.release {
        held &= step(record, regs, q, &mut false);
    }
    held
}

/// Makes the device of `record` ready for an instance about to load: the writes
/// of `start` in their order. False at the first that does not hold.
pub fn start(record: &Record, regs: &mut impl Regs) -> bool {
    if cfg!(feature = "break-no-start") {
        return true;
    }
    record
        .start
        .iter()
        .all(|q| step(record, regs, q, &mut false))
}

/// Whether the disk service of `record` keeps what its volatile write cache owes in its first
/// DMA object (`proto_init::cache_debt`).
pub fn keeps_cache_debt(record: &Record) -> bool {
    record.program == "nvme-blk"
}
