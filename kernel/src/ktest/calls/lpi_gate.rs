// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The limit on the rate of LPIs (spec 9), from the boot context of CPU 0:
//! INT raises the LPIs, `take_line` takes them as the way out of the kernel
//! does. The tests with threads are in ktest::el0::lpi_gate. All of them end at
//! once on a machine with no ITS.

use super::{
    Handle, NO_WAIT, RID, arch, check, cleanup, irq, irq_info_of, resource_and_channel, sched,
    take_line, with_caller,
};
use crate::arch::{gic, timer};
use crate::boot::Boot;
use abi::{Call, Error};
use kcore::gic::{LPI_BATCH, LPI_GATE_MASK, LPI_WITNESS_PRIORITY, PRIORITY_MASK, SGI_PING};

/// Raises the LPI of event 0 of the test's device.
fn raise() {
    let pos = arch::its::send(&[kcore::its::Command::int(RID as u32, 0)]);
    arch::its::wait(pos, "INT");
}

/// Sets the gate so that the window of the batch begins a second ahead: it
/// cannot end while the test runs, whatever the host does meanwhile.
fn long_window() {
    sched::gate_restart(0, timer::now() + timer::frequency());
}

/// Runs `body` with a binding of event 0 of an MSI device through the copy of
/// a channel, on CPU 0 at priority 20.
fn with_event(
    body: impl FnOnce(&super::Caller, Handle, Handle, u32) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(crate::ktest::NEEDS_ITS);
    }
    with_caller(|c| {
        let (r, h, copy) = resource_and_channel(c)?;
        let m = c.created(Call::MsiCreate.number(), &[r.0, RID, 1])?;
        let x = c.call(Call::IrqBind.number(), &[m.0, 0, copy.0, 20, 0, 0]);
        check(x[0] == 0, "irq_bind of an event failed")?;
        let b = Handle(x[1]);
        let lpi = irq_info_of(c, b)?.lpi_number as u32;
        let result = body(c, h, b, lpi);
        sched::gate_restart(0, 0);
        for handle in [b, m, copy, h, r] {
            c.close(handle)?;
        }
        cleanup::drain();
        result
    })
}

/// Sixteen LPIs inside a window close the gate of the CPU: the mask drops
/// below the priority of the LPIs, the seventeenth waits in the
/// redistributor, and the timer and an SGI pass. The binding counts one
/// close.
pub fn lpi_gate_closes_after_a_batch(_: &Boot) -> Result<(), &'static str> {
    with_event(|c, h, b, lpi| {
        long_window();
        for _ in 0..LPI_BATCH {
            check(
                gic::priority_mask() == PRIORITY_MASK,
                "the gate closed before the batch was full",
            )?;
            raise();
            take_line(lpi)?;
        }
        check(
            gic::priority_mask() == LPI_GATE_MASK,
            "a batch inside the window did not close the gate",
        )?;
        check(
            irq_info_of(c, b)?.gate_closes == 1,
            "the binding did not count the close",
        )?;
        raise();
        check(
            gic::acknowledge().is_none(),
            "an LPI passed the closed gate",
        )?;
        check(
            timer::self_test(0),
            "the timer did not pass the closed gate",
        )?;
        gic::send_sgi(0, SGI_PING);
        let ack = (0..1000)
            .find_map(|_| gic::acknowledge())
            .ok_or("an SGI did not pass the closed gate")?;
        let sgi = ack.intid() == SGI_PING;
        gic::end(ack);
        check(sgi, "another interrupt came through the closed gate")?;
        sched::gate_restart(0, 0);
        take_line(lpi)?;
        check(
            c.call(Call::Receive.number(), &[h.0, NO_WAIT])[0] == 0,
            "the channel holds no notification",
        )?;
        c.fails(Call::Receive.number(), &[h.0, NO_WAIT], Error::WouldBlock)
    })
}

/// An LPI that finds no binding counts: the gate closes all the same.
pub fn lpi_gate_counts_unbound(_: &Boot) -> Result<(), &'static str> {
    with_event(|c, h, b, lpi| {
        long_window();
        let hidden = irq::hide_lpi(lpi);
        let mut taken = Ok(());
        for _ in 0..LPI_BATCH {
            raise();
            taken = taken.and_then(|()| take_line(lpi));
        }
        let mask = gic::priority_mask();
        irq::show_lpi(lpi, hidden);
        taken?;
        check(
            mask == LPI_GATE_MASK,
            "LPIs with no binding did not close the gate",
        )?;
        check(
            irq_info_of(c, b)?.gate_closes == 0,
            "a binding that was not found counted a close",
        )?;
        c.fails(Call::Receive.number(), &[h.0, NO_WAIT], Error::WouldBlock)
    })
}

/// The boot's check of the mask judges its two LPIs alone: an SGI that comes
/// while the gate is closed is taken meanwhile and does not turn MSI off. The
/// witness is event 1 of the device, at the witness's priority.
pub fn lpi_gate_boot_check_takes_other_interrupts(_: &Boot) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(crate::ktest::NEEDS_ITS);
    }
    with_caller(|c| {
        let (r, h, copy) = resource_and_channel(c)?;
        let m = c.created(Call::MsiCreate.number(), &[r.0, RID, 2])?;
        let mut bindings = [h; 2];
        let mut lpis = [0; 2];
        for event in 0..2 {
            let x = c.call(Call::IrqBind.number(), &[m.0, event, copy.0, 20, 0, 0]);
            check(x[0] == 0, "irq_bind of an event failed")?;
            bindings[event as usize] = Handle(x[1]);
            lpis[event as usize] = irq_info_of(c, Handle(x[1]))?.lpi_number as u32;
        }
        let [lpi, witness] = lpis;
        arch::its::set_property(witness, Some(LPI_WITNESS_PRIORITY));
        let pos = arch::its::send(&[kcore::its::Command::inv(RID as u32, 1)]);
        arch::its::wait(pos, "INV");
        let holds = arch::its::gate_holds(timer::frequency(), lpi, witness, || {
            gic::send_sgi(0, SGI_PING);
            raise();
            let pos = arch::its::send(&[kcore::its::Command::int(RID as u32, 1)]);
            arch::its::wait(pos, "INT");
        });
        sched::gate_restart(0, 0);
        for handle in [bindings[1], bindings[0], m, copy, h, r] {
            c.close(handle)?;
        }
        cleanup::drain();
        check(holds, "another interrupt read as a mask that does not hold")
    })
}

/// Times in counter ticks (spec 15.3): msi_create, irq_bind of an event, and
/// the three paths of the gate: an LPI delivered with the gate open, one that
/// closes it, and the timer's interrupt that opens it.
pub fn lpi_path_ticks_are_printed(_: &Boot) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(crate::ktest::NEEDS_ITS);
    }
    with_caller(|c| {
        let (r, h, copy) = resource_and_channel(c)?;
        let start = timer::now();
        let m = c.created(Call::MsiCreate.number(), &[r.0, RID, 1])?;
        let msi_create = timer::now() - start;
        let start = timer::now();
        let x = c.call(Call::IrqBind.number(), &[m.0, 0, copy.0, 20, 0, 0]);
        let bind = timer::now() - start;
        check(x[0] == 0, "irq_bind of an event failed")?;
        let b = Handle(x[1]);
        let lpi = irq_info_of(c, b)?.lpi_number as u32;
        let result = gate_paths(c, h, lpi);
        // The gate open again, the timer off and its deadline forgotten.
        sched::forget_deadline();
        for handle in [b, m, copy, h, r] {
            c.close(handle)?;
        }
        cleanup::drain();
        let [post, close, open] = result?;
        kprintln!(
            "lpi path ticks: post={post} close={close} open={open} msi_create={msi_create} bind={bind}"
        );
        Ok(())
    })
}

/// The ticks of the handling of an LPI that is posted, of one that closes the
/// gate and of the timer's interrupt that opens it.
fn gate_paths(c: &super::Caller, h: Handle, lpi: u32) -> Result<[u64; 3], &'static str> {
    let timed = |intid: u32| -> Result<u64, &'static str> {
        let ack = (0..1_000_000)
            .find_map(|_| gic::acknowledge())
            .ok_or("an interrupt did not arrive")?;
        let came = ack.intid();
        let start = timer::now();
        crate::interrupt::handle(ack);
        let took = timer::now() - start;
        check(came == intid, "another interrupt arrived")?;
        Ok(took)
    };
    long_window();
    raise();
    let post = timed(lpi)?;
    // The next post finds the slot empty, as the first did.
    check(
        c.call(Call::Receive.number(), &[h.0, NO_WAIT])[0] == 0,
        "the channel holds no notification",
    )?;
    sched::gate_restart(LPI_BATCH - 1, timer::now() + timer::frequency());
    raise();
    let close = timed(lpi)?;
    let until = close_for_a_moment(lpi)?;
    timer::arm(until);
    let open = timed(timer::INTID)?;
    check(
        gic::priority_mask() == PRIORITY_MASK,
        "the timer did not open the gate",
    )?;
    Ok([post, close, open])
}

/// Closes the gate by a batch whose window ends 1 ms from now, and returns
/// that end. A machine that stands still past it lets the gate roll its window
/// and stay open, as it should: the counter shows that the window is over, and
/// the step is done again, at most CLOSE_TRIES times.
fn close_for_a_moment(lpi: u32) -> Result<u64, &'static str> {
    const CLOSE_TRIES: u32 = 5;
    for _ in 0..CLOSE_TRIES {
        let end = timer::now() + timer::frequency() / 1_000;
        sched::gate_restart(LPI_BATCH - 1, end - sched::lpi_window());
        raise();
        take_line(lpi)?;
        if let Some(until) = sched::gate_closed_until() {
            return Ok(until);
        }
        check(timer::now() >= end, "the gate did not close")?;
    }
    Err("the window of the gate was over at every try")
}
