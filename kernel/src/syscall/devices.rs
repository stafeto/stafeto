// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls of devices (spec 9, 11): device_window_create, msi_create,
//! irq_bind and irq_ack.

use super::{Args, Values, caller, caller_ceiling, cause, lookup, notify_channel};
use crate::arch::its::{self, Position};
use crate::memory;
use crate::msi;
use crate::object::Object;
use crate::process;
use crate::thread::Thread;
use crate::{arch, channel, irq};
use abi::{Error, OWNER_RIGHTS, Rights, WINDOW_RIGHTS};
use core::ptr::NonNull;
use kcore::args::{cpu_arg, event_flags_arg, line_arg, priority_arg, trigger_arg, under_ceilings};

/// device_window_create(x0 system resource with DEVICE, x1 address, x2
/// length, x3 flags): a device window, a memory object over the physical range
/// rounded out to whole pages (spec 9); x1 returns a handle to it with
/// abi::WINDOW_RIGHTS, which mem_map shows as Device-nGnRE, never
/// executable (spec 7.4). With abi::WINDOW_WRITE_COMBINE in x3 its pages are
/// Normal Non-cacheable (and never executable). The checks in the
/// order of spec 11: a bit of x3 other than WINDOW_WRITE_COMBINE
/// (INVALID_ARGS, first), a length of 0, a range that wraps around, ends past 2^48 or holds more than
/// abi::MAX_MEMORY (INVALID_ARGS, kcore::window::round_out); x0
/// (BAD_HANDLE, WRONG_TYPE, ACCESS_DENIED without DEVICE); a page of the
/// range shared with RAM or a device of the kernel (INVALID_ARGS,
/// memory::check_window); a write-combined window over a page of the
/// console's port (INVALID_ARGS); then the resources in the order the call takes
/// them: room in the caller's table (LIMIT_REACHED), a page of the caller's
/// pool of memory objects and a block of its table (NO_MEMORY). A window
/// whose handle did not go in goes again. A window over a page of the
/// console's port takes the port from the kernel while it lives (spec
/// 3.2, memory::create_window).
#[inline(never)]
pub(super) fn device_window_create(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    if a[3] & !abi::WINDOW_WRITE_COMBINE != 0 {
        return Err(Error::InvalidArgs);
    }
    let write_combine = a[3] & abi::WINDOW_WRITE_COMBINE != 0;
    let (base, pages) = kcore::window::round_out(a[1], a[2])?;
    lookup(thread, a[0], Rights::DEVICE, Object::resource)?;
    memory::check_window(base, pages)?;
    if write_combine
        && !cfg!(feature = "break-window-wc-console")
        && crate::console::covers_port(base, pages)
    {
        return Err(Error::InvalidArgs);
    }
    process::handle_room(caller(thread))?;
    let m = memory::create_window(caller(thread), base, pages as usize, write_combine)?;
    let h = process::insert_handle(caller(thread), Object::Memory(m), WINDOW_RIGHTS);
    // SAFETY: the reference `create_window` handed out goes; the handle, if
    // it went in, holds the window, and without it the window goes.
    unsafe { memory::release(m, cause(thread)) };
    Ok(Values::new(&[h?.0]))
}

/// irq_bind(x0 system resource with DEVICE, x1 line, x2 channel with
/// NOTIFY, x3 priority, x4 flags): the line's interrupts come as
/// notifications of the channel (spec 9), bit 0 into a slot of the
/// priority with the label of the handle; x1 returns a handle to the
/// binding with DUPLICATE, TRANSFER and MANAGE (abi::OWNER_RIGHTS). The
/// channel may be a registration handle a service gave init: NOTIFY is
/// the right to post into it. The line is edge-triggered with
/// abi::TRIGGER_EDGE in the flags, level-triggered without, and open at
/// once. The checks in the order of spec 11: a line outside the shared
/// ones, a priority outside 1-63 and a flag
/// other than TRIGGER_EDGE (INVALID_ARGS); x0 (BAD_HANDLE, WRONG_TYPE,
/// ACCESS_DENIED without DEVICE), x2 (BAD_HANDLE, WRONG_TYPE,
/// ACCESS_DENIED without NOTIFY); the priority above the caller's ceiling
/// (ACCESS_DENIED); a line with a binding (BAD_STATE), a closed channel
/// (PEER_CLOSED); then the resources in the order the call takes them:
/// room in the caller's table (LIMIT_REACHED), a slot of the channel
/// (LIMIT_REACHED, spec 6.5), a page of the caller's pool of bindings and
/// a block of its table (NO_MEMORY). A binding whose handle did not go in
/// goes again, and its line with it. x5 is the CPU the interrupt goes to; it
/// is read first, before any other check (INVALID_ARGS for a CPU past
/// those the kernel has). The line abi::LOG_LINE takes the branch
/// of the log (`irq_bind_log`), before any check of a line.
#[inline(never)]
pub(super) fn irq_bind(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let cpu = cpu_arg(a[5], arch::cpu::MAX_CPUS)?;
    // The kind of x0 picks the call: an MSI device binds an event, the
    // system resource a line; a handle that is neither goes the way of the
    // line, whose checks give its errors.
    // The lookup is inside the section: the pointer it gives holds no
    // reference, and another CPU may close the device meanwhile.
    let mut commands = None;
    let result = super::objects(|| {
        // No event of a device has the number of the log's line, and no
        // line of the GIC: its checks come first, whatever x0 is.
        if a[1] == abi::LOG_LINE {
            return irq_bind_log(thread, a, cpu);
        }
        let device = lookup(thread, a[0], Rights::MANAGE, Object::msi);
        if !matches!(device, Err(Error::WrongType | Error::BadHandle)) {
            irq_bind_event(thread, a, cpu, device, &mut commands)
        } else {
            irq_bind_line(thread, a, cpu)
        }
    });
    // The commands of an event are in the queue (spec 8.1): the ITS is told
    // outside the section, and the call waits one segment for it, no more.
    // The mapping is in force once the ITS ran the commands, which the
    // driver sees as a notification after it unmasks its vector and looks
    // at its queues once (spec 9).
    if let Some(pos) = commands {
        its::ring();
        let mapped = its::wait_once(pos);
        return result.map(|mut values| {
            values.push(u64::from(mapped));
            values
        });
    }
    result
}

/// The part of irq_bind that binds a shared line (see `irq_bind`).
fn irq_bind_line(thread: NonNull<Thread>, a: &Args, cpu: u32) -> Result<Values, Error> {
    let line = line_arg(a[1], arch::gic::lines())?;
    let priority = priority_arg(a[3])?;
    let edge = trigger_arg(a[4])?;
    check_cpu(cpu)?;
    lookup(thread, a[0], Rights::DEVICE, Object::resource)?;
    let (c, label) = notify_channel(thread, a[2])?;
    under_ceilings(priority, &[caller_ceiling(thread)])?;
    if irq::is_bound(line) {
        return Err(Error::BadState);
    }
    if channel::is_closed(c) {
        return Err(Error::PeerClosed);
    }
    process::handle_room(caller(thread))?;
    let b = irq::bind(caller(thread), c, label, line, priority, edge, cpu)?;
    let h = process::insert_handle(caller(thread), Object::Irq(b), OWNER_RIGHTS);
    // SAFETY: the reference `bind` handed out goes; the handle, if it went
    // in, holds the binding, and without it the binding and its line go.
    unsafe { irq::release_handle(b, cause(thread)) };
    Ok(Values::new(&[h?.0]))
}

/// The part of irq_bind that binds the kernel log (spec 9, 11): x0 a system
/// resource with KSTATS, x1 abi::LOG_LINE, x2 a channel with NOTIFY, x3 the
/// priority, x4 flags, which are 0 (the line is level-triggered), x5 the CPU,
/// checked as a line's and unused. The caller has a device window, as the
/// console's driver does for the shift of `seen` (object_info LOG). The
/// checks in the order of spec 11: priority, flags and CPU outside the
/// values (INVALID_ARGS); x0 (BAD_HANDLE, WRONG_TYPE, ACCESS_DENIED without
/// KSTATS), no device window (ACCESS_DENIED), x2 (BAD_HANDLE, WRONG_TYPE,
/// ACCESS_DENIED without NOTIFY); the priority above the caller's ceiling
/// (ACCESS_DENIED); a binding of the log (BAD_STATE), a closed channel
/// (PEER_CLOSED); then the resources as for a line. The binding is born
/// masked and unarmed; irq_ack arms it.
fn irq_bind_log(thread: NonNull<Thread>, a: &Args, cpu: u32) -> Result<Values, Error> {
    let priority = priority_arg(a[3])?;
    if a[4] != 0 {
        return Err(Error::InvalidArgs);
    }
    check_cpu(cpu)?;
    lookup(thread, a[0], Rights::KSTATS, Object::resource)?;
    if !process::has_device_window(caller(thread)) {
        return Err(Error::AccessDenied);
    }
    let (c, label) = notify_channel(thread, a[2])?;
    under_ceilings(priority, &[caller_ceiling(thread)])?;
    if irq::log_is_bound() {
        return Err(Error::BadState);
    }
    if channel::is_closed(c) {
        return Err(Error::PeerClosed);
    }
    process::handle_room(caller(thread))?;
    let b = irq::bind_log(caller(thread), c, label, priority, cpu)?;
    let h = process::insert_handle(caller(thread), Object::Irq(b), OWNER_RIGHTS);
    // SAFETY: the reference `bind_log` handed out goes; the handle, if it
    // went in, holds the binding, and without it the binding goes with it.
    unsafe { irq::release_handle(b, cause(thread)) };
    Ok(Values::new(&[h?.0]))
}

/// The part of irq_bind that binds an event of an MSI device (spec 9): x0
/// a device with MANAGE, x1 the event, x2 a channel with NOTIFY, x3 the
/// priority, x4 flags, which are 0 (an LPI is always edge-triggered), x5
/// the CPU. The checks in the order of spec 11: priority, flags and CPU
/// outside the values (INVALID_ARGS); x0 (WRONG_TYPE, ACCESS_DENIED without
/// MANAGE), the event past the device's (INVALID_ARGS), x2 (BAD_HANDLE,
/// WRONG_TYPE, ACCESS_DENIED without NOTIFY); the priority above the
/// caller's ceiling (ACCESS_DENIED); an event with a binding (BAD_STATE), a
/// closed channel (PEER_CLOSED); then the resources: room in the caller's
/// table (LIMIT_REACHED), a slot of the channel and a free LPI
/// (LIMIT_REACHED), the room for its commands in the ITS queue
/// (LIMIT_REACHED), a page of the caller's pool of bindings and a block of
/// its table (NO_MEMORY). Returns x1 the binding, x2 the MSI address, x3
/// the MSI data, x4 (added by `irq_bind`) 1 when the ITS ran the commands
/// of the mapping and 0 when it did not yet, and in `commands` the count the commands of the ITS are
/// at in the queue.
fn irq_bind_event(
    thread: NonNull<Thread>,
    a: &Args,
    cpu: u32,
    device: Result<NonNull<msi::Msi>, Error>,
    commands: &mut Option<Position>,
) -> Result<Values, Error> {
    let priority = priority_arg(a[3])?;
    event_flags_arg(a[4])?;
    check_cpu(cpu)?;
    let device = device?;
    let event = msi::claim(device, a[1])?;
    let (c, label) = notify_channel(thread, a[2])?;
    under_ceilings(priority, &[caller_ceiling(thread)])?;
    if channel::is_closed(c) {
        return Err(Error::PeerClosed);
    }
    process::handle_room(caller(thread))?;
    let (b, pos) = irq::bind_event(caller(thread), c, label, device, event, priority, cpu)?;
    *commands = Some(pos);
    let info = irq::info(b);
    let h = process::insert_handle(caller(thread), Object::Irq(b), OWNER_RIGHTS);
    // SAFETY: the reference `bind_event` handed out goes; the handle, if it
    // went in, holds the binding, and without it the binding and its event
    // go with it.
    unsafe { irq::release_handle(b, cause(thread)) };
    let h = h?;
    Ok(Values::new(&[h.0, info.msi_address, info.msi_data]))
}

/// INVALID_ARGS for a CPU that is not up.
fn check_cpu(cpu: u32) -> Result<(), Error> {
    if arch::cpu::is_up(cpu as usize) {
        Ok(())
    } else {
        Err(Error::InvalidArgs)
    }
}

/// msi_create(x0 system resource with DEVICE, x1 requester ID, x2 events):
/// the MSI device of a PCI function (spec 9); x1 returns a handle to it with
/// abi::OWNER_RIGHTS. The checks in the order of spec 11: the values (events
/// outside 1..=abi::MAX_MSI_EVENTS, a requester ID the device tree's
/// `msi-map` does not name, a DeviceID past the device table, no ITS:
/// INVALID_ARGS); x0 (BAD_HANDLE, WRONG_TYPE, ACCESS_DENIED without
/// DEVICE); a DeviceID that has a device (BAD_STATE); then the resources:
/// room in the caller's table, a place in DEVICES (LIMIT_REACHED), a place
/// in the pool of devices of the caller, which grows by a page the quota
/// pays for (NO_MEMORY), and the room for the MAPD in the ITS queue
/// (LIMIT_REACHED). The MAPD goes into the queue in the section and the ITS
/// is told after it; the call does not wait for the ITS (spec 8.1, 9).
///
/// With x1 = abi::MSI_NO_REQUESTER and x2 = 0 the device is a pin holder
/// (msi::create_holder): INVALID_ARGS for x2 other than 0, then x0, the
/// room in the caller's table and the place in the pool; no ITS is needed.
#[inline(never)]
pub(super) fn msi_create(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    // None for a pin holder, which has no DeviceID.
    let device_id = if a[1] == abi::MSI_NO_REQUESTER {
        if a[2] != 0 || cfg!(feature = "break-pin-holder-its") && !its::present() {
            return Err(Error::InvalidArgs);
        }
        None
    } else {
        Some(msi::check(a[1], a[2])?)
    };
    let mut commands = None;
    let result = super::objects(|| {
        lookup(thread, a[0], Rights::DEVICE, Object::resource)?;
        process::handle_room(caller(thread))?;
        let m = match device_id {
            Some(device_id) => {
                let (m, pos) = msi::create(caller(thread), device_id, a[2] as u32)?;
                commands = Some(pos);
                m
            }
            None => msi::create_holder(caller(thread))?,
        };
        let h = process::insert_handle(caller(thread), Object::Msi(m), OWNER_RIGHTS);
        // SAFETY: the reference `create` handed out goes; the handle, if it
        // went in, holds the device, and without it the device goes.
        unsafe { msi::release(m, cause(thread)) };
        Ok(Values::new(&[h?.0]))
    });
    if commands.is_some() {
        its::ring();
    }
    result
}

/// dma_pin(x0 MSI device with MANAGE, x1 memory object with MAP_READ): the
/// device holds a reference to the object (spec 9); x1 returns the number of
/// the pin. The checks in the order of spec 11: x0 (BAD_HANDLE, WRONG_TYPE,
/// ACCESS_DENIED without MANAGE), x1 (BAD_HANDLE, WRONG_TYPE, ACCESS_DENIED
/// without MAP_READ); a device window (WRONG_TYPE), the boot image and a lazy
/// object (INVALID_ARGS), through a pin holder an object that was not cleaned
/// at its creation (INVALID_ARGS), an object the device holds (BAD_STATE), no
/// free number (LIMIT_REACHED). The kernel does not check that the device only
/// reads: a driver whose device writes to the object checks MAP_WRITE on the
/// handle it pins. One section of constant length (kernel decision llq,
/// 2026-12-18).
#[inline(never)]
pub(super) fn dma_pin(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let device = lookup(thread, a[0], Rights::MANAGE, Object::msi)?;
    let object = lookup(thread, a[1], Rights::MAP_READ, Object::memory)?;
    if memory::is_window(object) && !cfg!(feature = "break-dma-pin-window") {
        return Err(Error::WrongType);
    }
    if memory::is_boot(object) && !cfg!(feature = "break-dma-pin-window") {
        return Err(Error::InvalidArgs);
    }
    // The pages of a lazy object have no frame until a touch gives one.
    if memory::is_lazy(object) {
        return Err(Error::InvalidArgs);
    }
    // A pin holder stands for a device that may read memory past the cache,
    // which finds there what the object held before its first owner unless
    // it was cleaned.
    if msi::is_holder(device)
        && !memory::is_cleaned(object)
        && !cfg!(feature = "break-pin-holder-any")
    {
        return Err(Error::InvalidArgs);
    }
    let number = msi::pin(device, object)?;
    Ok(Values::new(&[u64::from(number)]))
}

/// dma_unpin(x0 MSI device with MANAGE, x1 the number of a pin or
/// abi::DMA_UNPIN_ALL): the device gives back the reference of the pin, or
/// of every pin (spec 9). INVALID_ARGS for a number with no pin. At most
/// abi::DMA_PINS_MAX releases of a reference, each constant.
#[inline(never)]
pub(super) fn dma_unpin(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let device = lookup(thread, a[0], Rights::MANAGE, Object::msi)?;
    msi::unpin(device, a[1], cause(thread))?;
    Ok(Values::new(&[]))
}

/// irq_ack(x0 binding with MANAGE): the line an interrupt masked opens
/// again (spec 9); an open line stays open, 0 all the same. PEER_CLOSED once
/// the binding's channel closed, and the line stays masked. For an event of
/// an MSI device WOULD_BLOCK while the ITS has not run the commands of its
/// mapping (irq_bind returned x4 = 0): the driver asks again before it
/// unmasks its vector (spec 9). The check goes after the section and
/// reads a register of the ITS only while the mapping has not been seen run
/// (once it has, one load). The binding of the log arms the log's wake when
/// it opens, and a ring that holds a record the driver has not passed posts
/// at once, with this call's way out of the kernel (`log::recheck`, after the
/// section); an open binding does nothing.
#[inline(never)]
pub(super) fn irq_ack(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let mut mapping = None;
    let mut recheck = false;
    super::objects(|| {
        let b = lookup(thread, a[0], Rights::MANAGE, Object::irq)?;
        irq::ack(b, &mut mapping, &mut recheck)
    })?;
    if recheck {
        crate::log::recheck();
    }
    if mapping.is_some_and(|at| !its::mapped(at)) {
        return Err(Error::WouldBlock);
    }
    Ok(Values::none())
}
