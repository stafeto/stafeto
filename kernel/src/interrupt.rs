// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Interrupts (spec 8.1, 9). PSTATE masks them inside the kernel: one
//! taken while a program runs at EL0 stays pending, and the way out of the
//! kernel (sched::resume) acknowledges and handles it, as it does between
//! two portions of cleanup and after the idle wait (gic::wait). The
//! scheduler decides afterwards who runs.

use crate::arch::{gic, timer};
use crate::{irq, sched};
use kcore::gic::{Ack, has_mask};

/// Takes the interrupt that is pending at this CPU, if one is, with the
/// CPU's interrupts masked: the boot's probes wait this way.
#[inline(never)]
pub fn poll() {
    if crate::arch::irq_pending()
        && let Some(ack) = gic::acknowledge()
    {
        handle(ack);
    }
}

/// Handles an interrupt acknowledged at the GIC and ends it: the kernel's
/// timer; a line bound to a channel, which is masked and posts to it
/// (irq::deliver); any other line is masked and ended, since nothing
/// serves it (spec 9). An LPI may close the CPU's gate of LPIs
/// (sched::lpi_arrived). O(1) but for the timer's part.
pub fn handle(ack: Ack) {
    // The time of the visit is the system's, never the running thread's
    // (spec 8); a visit that began at an entry from EL0 did this already.
    sched::interrupt_handled();
    let intid = ack.intid();
    if intid < 16 {
        // A software-generated interrupt: a command from another CPU, or the
        // probe's. `smp::handle` ends it.
        crate::stamps::sgi_got(intid);
        return crate::smp::handle(ack);
    }
    #[cfg(feature = "trace")]
    crate::log::interrupt(intid);
    crate::stamps::irq(intid);
    if intid == timer::INTID {
        // A level line may reach the GIC once more after the EOI that
        // followed a disarm: without the timer's condition the interrupt is
        // spurious.
        if timer::fired() {
            crate::stamps::pc_missed();
            // The line is level-triggered and has to be quiet before the
            // EOI: the scheduler turns the timer off, ends a quantum that is
            // over and queues the firing of each level whose timers of
            // programs expired (spec 10), and arms the timer for its next
            // deadline on the way out.
            sched::timer_fired();
            crate::testpoint::timer_fired();
        }
    } else if ack.is_lpi() {
        // An LPI has no line to mask and no active state: the EOI below
        // ends it, delivered or not (spec 9).
        crate::obj::serving(crate::obj::ENTRY_INTERRUPT);
        crate::arch::its::seen(intid);
        // Every LPI counts, one with no binding too: a binding that went
        // leaves an LPI that may still come until the ITS dropped it.
        #[cfg(not(feature = "break-lpi-gate-bound-only"))]
        let close = sched::lpi_arrived();
        #[cfg(feature = "break-lpi-gate-bound-only")]
        let close = irq::lpi_is_bound(intid) && sched::lpi_arrived();
        // The break: the gate never closes. A gate left closed while the LPIs
        // go on would move the end of its window on with each batch, and the
        // timer of this CPU would fire without a stop at the first of them.
        #[cfg(all(feature = "break-lpi-gate-open", feature = "ktest"))]
        if close {
            sched::gate_restart(0, crate::arch::timer::now());
        }
        let close = close && !cfg!(feature = "break-lpi-gate-open");
        #[cfg(feature = "ktest")]
        sched::lpi_counted(close);
        let _ = irq::deliver_lpi(intid, close);
        if close {
            gic::lpis(false);
        }
    } else {
        // `deliver` looks the line up without a lock and enters the section
        // of its own for the post (irq.rs).
        crate::obj::serving(crate::obj::ENTRY_INTERRUPT);
        // Only a shared line has a mask to set: the INTIDs of 1024 and up
        // that are no LPIs are the extended ranges the kernel does not use
        // (spec 9).
        if !irq::deliver(intid) && has_mask(intid) {
            gic::mask(intid);
        }
    }
    gic::end(ack);
}
