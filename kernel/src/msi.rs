// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The MSI device (spec 4, 9): the kernel's object for one PCI function that
//! raises MSI-X vectors through the ITS. msi_create gives a process that
//! holds the system resource with DEVICE the device of the function with a
//! requester ID the device tree's `msi-map` names; the ITS maps its
//! DeviceID to an ITT, a table of its events that lives in the object, 1
//! KiB at most, which the creator's quota pays for with the object's place
//! in its pool (spec 7.5). The device is the right to bind its events
//! (irq_bind, `MANAGE`): the binding is an LPI (irq.rs). The ITS commands
//! that map and unmap the device: the call that makes the device puts its
//! MAPD in the queue inside its section, so that the queue holds the
//! commands in the order of the sections (its.rs, spec 8.1), tells the ITS
//! after the section and does not wait; the portion that takes it apart
//! sends its MAPD with V = 0 before its own section and goes on to the
//! section once the ITS ran it, a later portion if it did not. One device
//! a DeviceID: DEVICES names them, 64 at most.
//!
//! A device lives while references to it are left: its handles and the
//! binding of each of its events.
//!
//! A pin holder (`create_holder`, x1 abi::MSI_NO_REQUESTER) is a device with
//! no event: no DeviceID, no place in DEVICES and no ITS command, so that a
//! machine with no ITS has it too.
//!
//! A device also holds up to `abi::DMA_PINS_MAX` pins, references to memory
//! objects a driver hands to its device (`dma_pin`, kernel decision llq,
//! 2026-12-18): the frames of a pinned object stay out of the allocator while
//! the device lives, whatever becomes of the handles and mappings of the
//! object, and the pins go in the last portion of the device's cleanup.

use crate::arch::its::{self, Position};
use crate::cleanup::{self, Item};
use crate::memory::{self, Memory};
use crate::obj::Guarded;
use crate::object::{Live, Object, Refs};
use crate::process::{self, Process};
use abi::{Error, MsiInfo};
use core::ptr::NonNull;
use kcore::its::{
    Command, ITT_ALIGN, ITT_MAX_BYTES, MAX_MSI_EVENTS, Step, Wait, event_bits, itt_bytes,
};
use kcore::layout::LINEAR_BASE;

/// The devices at most, one for each DeviceID (spec 7.8).
pub const MAX_DEVICES: usize = 64;

/// An MSI device: its ITT first, 256-byte aligned as MAPD needs it, then its
/// fields; the pool of the creator's process holds three to a page.
#[repr(C, align(256))]
pub struct Msi {
    itt: [u8; ITT_MAX_BYTES],
    /// Its handles and the bindings of its events: the references that
    /// keep it.
    refs: Refs,
    device_id: u32,
    events: u32,
    /// The events that have a binding, a bit each.
    bound: u64,
    /// The process whose pool holds it, and whose shell it holds.
    payer: NonNull<Process>,
    /// The memory objects pinned to it, a reference each, under `OBJ`.
    pins: [Option<NonNull<Memory>>; PINS],
    /// The wait of its portion for the MAPD with V = 0 to run.
    wait: Wait,
    /// Its place in the cleanup queue once nothing refers to it.
    cleanup: Item,
}

/// The pins of a device.
const PINS: usize = abi::DMA_PINS_MAX as usize;

const _: () = ::core::assert!(core::mem::align_of::<Msi>() == ITT_ALIGN);
// Three devices go in a page of the pool of the creator's process.
const _: () = ::core::assert!(3 * core::mem::size_of::<Msi>() <= 4096);
// The poison of a device that went (Live::gone) reaches its count.
const _: () = ::core::assert!(core::mem::offset_of!(Msi, refs) >= 8);

// SAFETY: devices are reached under the kernel's rules (spec 8.1).
unsafe impl Send for Msi {}

/// The device of each DeviceID that has one: (DeviceID, address of the
/// device), 0 for a free place. Under `OBJ`.
struct Devices([(u32, usize); MAX_DEVICES]);

static DEVICES: Guarded<Devices> = Guarded::new(Devices([(0, 0); MAX_DEVICES]));

/// Devices whose places have not gone back.
static LIVE: Live = Live::new();

/// The checks of msi_create that read the tree and the ITS, in the order of
/// spec 11: INVALID_ARGS for events outside 1..=MAX_MSI_EVENTS, no ITS, a
/// requester ID the `msi-map` does not name, a DeviceID past the device
/// table, or an ITT that does not fit its 1 KiB. Returns the DeviceID.
pub fn check(rid: u64, events: u64) -> Result<u32, Error> {
    if !(1..=MAX_MSI_EVENTS).contains(&events) || rid >> 32 != 0 || !its::present() {
        return Err(Error::InvalidArgs);
    }
    let device_id = its::device_id(rid as u32).ok_or(Error::InvalidArgs)?;
    if device_id > its::max_device_id() || itt_bytes(events, its::itt_entry() as u64).is_none() {
        return Err(Error::InvalidArgs);
    }
    Ok(device_id)
}

/// A device for `device_id` with `events` events, as msi_create checked
/// them (spec 9), in the pool of `payer`, the process of the thread that
/// makes it, whose quota pays for a page when the pool grows (spec 7.8):
/// BAD_STATE when the DeviceID has a device, LIMIT_REACHED when DEVICES is
/// full or the ITS queue has no room for the MAPD, NO_MEMORY when the
/// quota falls short; nothing changes then. The device holds the payer's
/// shell; the caller gets the first reference, and the count the MAPD is
/// at in the queue, which it tells the ITS about once its section ended.
pub fn create(
    payer: NonNull<Process>,
    device_id: u32,
    events: u32,
) -> Result<(NonNull<Msi>, Position), Error> {
    let mut devices = DEVICES.lock();
    if devices.0.iter().any(|&(id, at)| at != 0 && id == device_id) {
        return Err(Error::BadState);
    }
    let free = devices
        .0
        .iter()
        .position(|&(_, at)| at == 0)
        .ok_or(Error::LimitReached)?;
    if !its::room(MAP_COMMANDS) {
        return Err(Error::LimitReached);
    }
    let msi = device(payer, device_id, events);
    let m = process::paid_alloc(payer, msi)?;
    process::retain_shell(payer);
    LIVE.made();
    devices.0[free] = (device_id, m.as_ptr() as usize);
    // SAFETY: the device was just made, and nothing else refers to it.
    let itt = unsafe { (*m.as_ptr()).itt.as_ptr() } as usize;
    its::publish_itt(itt, ITT_MAX_BYTES);
    let pos = its::enqueue(&[
        Command::mapd(
            device_id,
            (itt - LINEAR_BASE) as u64,
            event_bits(u64::from(events)),
            true,
        ),
        Command::sync(its::rdbase(0)),
    ]);
    Ok((m, pos))
}

/// The fields of a new device of `payer`.
fn device(payer: NonNull<Process>, device_id: u32, events: u32) -> Msi {
    Msi {
        itt: [0; ITT_MAX_BYTES],
        refs: Refs::one(),
        device_id,
        events,
        bound: 0,
        payer,
        pins: [None; PINS],
        wait: Wait::new(),
        cleanup: Item::new(),
    }
}

/// A pin holder in the pool of `payer`, the process of the thread that
/// makes it, whose quota pays for a page when the pool grows (NO_MEMORY).
/// The device holds the payer's shell; the caller gets the first reference.
pub fn create_holder(payer: NonNull<Process>) -> Result<NonNull<Msi>, Error> {
    let m = process::paid_alloc(payer, device(payer, u32::MAX, 0))?;
    process::retain_shell(payer);
    LIVE.made();
    Ok(m)
}

/// Whether `m`, which the caller holds, is a pin holder: a device with no
/// event.
pub fn is_holder(m: NonNull<Msi>) -> bool {
    // SAFETY: the caller holds a reference to the device; only the field is
    // read.
    unsafe { (*m.as_ptr()).events == 0 }
}

/// The commands msi_create puts in the queue: MAPD and SYNC.
const MAP_COMMANDS: usize = 2;

/// The count of references to `m`, through the raw pointer.
///
/// # Safety
/// `m` is alive, and nothing else borrows the count.
#[must_use]
unsafe fn refs<'a>(m: NonNull<Msi>) -> &'a mut Refs {
    // SAFETY: the caller's promise; only the field is borrowed.
    unsafe { &mut (*m.as_ptr()).refs }
}

/// Adds a reference to `m`: a new handle, or the binding of an event.
pub fn retain(m: NonNull<Msi>) {
    // SAFETY: the caller holds a reference to the device; only the count is
    // touched.
    unsafe { refs(m) }.retain();
}

/// Drops a reference to `m`; the last one queues the device for cleanup at
/// `cause` (spec 7.7). O(1).
///
/// # Safety
/// The reference is the caller's, and the caller does not use it
/// afterwards.
pub unsafe fn release(m: NonNull<Msi>, cause: u8) {
    // SAFETY: the caller's reference keeps the device alive until here.
    unsafe {
        if refs(m).release() {
            let item = NonNull::new_unchecked(&raw mut (*m.as_ptr()).cleanup);
            cleanup::enqueue(item, Object::Msi(m), cause);
        }
    }
}

/// The DeviceID of `m`, which the caller holds.
pub fn device_id(m: NonNull<Msi>) -> u32 {
    // SAFETY: the caller holds a reference to the device; only the field
    // is read.
    unsafe { (*m.as_ptr()).device_id }
}

/// Marks `event` of `m` bound: INVALID_ARGS for an event past the device's,
/// BAD_STATE for one that has a binding (spec 9).
pub fn claim(m: NonNull<Msi>, event: u64) -> Result<u32, Error> {
    // SAFETY: the caller holds a reference to the device; only the fields
    // are touched, in a section.
    unsafe {
        let p = m.as_ptr();
        if event >= u64::from((*p).events) {
            return Err(Error::InvalidArgs);
        }
        if (*p).bound & 1 << event != 0 {
            return Err(Error::BadState);
        }
        Ok(event as u32)
    }
}

/// Takes `event` (a free event `claim` named) for a binding.
pub fn take(m: NonNull<Msi>, event: u32) {
    // SAFETY: as in `claim`.
    unsafe { (*m.as_ptr()).bound |= 1 << event };
}

/// Gives `event` back: its binding is gone and its mapping discarded.
pub fn give(m: NonNull<Msi>, event: u32) {
    // SAFETY: the binding held a reference to the device; only the field
    // is touched, in a section.
    unsafe { (*m.as_ptr()).bound &= !(1 << event) };
}

/// Pins `memory` to `m`, which the caller holds, in a section: the device
/// takes a reference to the object, and the number of the pin returns.
/// BAD_STATE for an object the device holds already, LIMIT_REACHED when
/// every number is taken.
pub fn pin(m: NonNull<Msi>, memory: NonNull<Memory>) -> Result<u32, Error> {
    // SAFETY: the caller holds the device; only the field is touched, in a
    // section.
    let pins = unsafe { &mut (*m.as_ptr()).pins };
    if pins.contains(&Some(memory)) && !cfg!(feature = "break-dma-pin-twice") {
        return Err(Error::BadState);
    }
    let free = pins
        .iter()
        .position(Option::is_none)
        .ok_or(Error::LimitReached)?;
    if !cfg!(feature = "break-dma-pin-no-ref") {
        memory::retain(memory);
    }
    pins[free] = Some(memory);
    Ok(free as u32)
}

/// The object pinned under `number`, which `m` holds while it lives.
pub fn pinned(m: NonNull<Msi>, number: u64) -> Option<NonNull<Memory>> {
    // SAFETY: the caller holds the device; only the field is read.
    let pins = unsafe { &(*m.as_ptr()).pins };
    usize::try_from(number)
        .ok()
        .and_then(|n| pins.get(n))
        .copied()
        .flatten()
}

/// Gives back the pin `number` of `m`, or every pin for
/// abi::DMA_UNPIN_ALL, in a section: the references go as a closed handle's
/// does, at most `PINS` of them. INVALID_ARGS for a number with no pin.
pub fn unpin(m: NonNull<Msi>, number: u64, cause: u8) -> Result<(), Error> {
    if number == abi::DMA_UNPIN_ALL {
        // SAFETY: as in `pin`.
        unsafe { release_pins(m, cause) };
        return Ok(());
    }
    pinned(m, number).ok_or(Error::InvalidArgs)?;
    // SAFETY: as in `pin`; the number names a pin, and the reference leaves
    // the table before it goes.
    unsafe {
        if let Some(object) = (*m.as_ptr()).pins[number as usize].take()
            && !cfg!(feature = "break-dma-pin-no-ref")
        {
            release_pinned(object, cause);
        }
    }
    Ok(())
}

/// Drops the reference of a pin to `object` for a call or a portion at
/// `cause`. The last reference queues the object no higher than the ceiling
/// of the process that pays for it: a driver or init gives a pin back at a
/// level above every program, and the cleanup of a large object there would
/// hold real-time threads off.
///
/// # Safety
/// The reference is the pin's, which left the device's table.
unsafe fn release_pinned(object: NonNull<Memory>, cause: u8) {
    let level = if cfg!(feature = "break-unpin-level") {
        cause
    } else {
        // SAFETY: the object holds the shell of its payer, which keeps its
        // ceiling.
        cause.min(unsafe { memory::payer(object).as_ref() }.ceiling())
    };
    // SAFETY: the caller's promise.
    unsafe { memory::release(object, level) };
}

/// Drops the reference of every pin of `m`, in a section.
///
/// # Safety
/// The caller holds the device, or the device is in its last portion.
unsafe fn release_pins(m: NonNull<Msi>, cause: u8) {
    for k in 0..PINS {
        // SAFETY: the caller's promise; the reference leaves the table
        // before it goes.
        unsafe {
            if let Some(object) = (*m.as_ptr()).pins[k].take()
                && !cfg!(feature = "break-dma-pin-no-ref")
            {
                release_pinned(object, cause);
            }
        }
    }
}

/// object_info MSI_DEVICE of `m`, which the caller holds (spec 11).
pub fn info(m: NonNull<Msi>) -> MsiInfo {
    // SAFETY: as for `device_id`.
    unsafe {
        MsiInfo {
            device_id: if (*m.as_ptr()).events == 0 {
                abi::MSI_NO_REQUESTER
            } else {
                u64::from((*m.as_ptr()).device_id)
            },
            events: u64::from((*m.as_ptr()).events),
            bound: u64::from((*m.as_ptr()).bound.count_ones()),
        }
    }
}

/// The ITS side of the portion of a device nothing refers to
/// (cleanup::portion), outside `OBJ`: MAPD with V = 0 and the SYNC, which
/// the portion looks at once before its section (spec 7.7, 8.1). `Done`
/// when the ITS ran them, before the ITT goes back; otherwise the portion
/// queues the device again and a later one looks again.
///
/// # Safety
/// Nothing refers to the device, and it is in no queue.
#[inline(never)]
pub unsafe fn unmap(m: NonNull<Msi>) -> Step {
    // A pin holder has no DeviceID that the ITS could know of.
    if is_holder(m) && !cfg!(feature = "break-pin-holder-unmap") {
        return Step::Done;
    }
    // SAFETY: the caller's promise; only the fields are read and the wait
    // is the portion's alone.
    let (device_id, itt, wait) = unsafe {
        (
            (*m.as_ptr()).device_id,
            (*m.as_ptr()).itt.as_ptr() as usize,
            &mut (*m.as_ptr()).wait,
        )
    };
    its::step(
        wait,
        &[
            Command::mapd(device_id, (itt - LINEAR_BASE) as u64, 1, false),
            Command::sync(its::rdbase(0)),
        ],
        "MAPD",
    )
}

/// The place of the device in the cleanup queue, for the portion that
/// queues it again after `unmap`.
///
/// # Safety
/// `m` is alive, and the caller is its portion.
pub unsafe fn cleanup_item(m: NonNull<Msi>) -> NonNull<Item> {
    // SAFETY: the caller's promise; the address of a field.
    unsafe { NonNull::new_unchecked(&raw mut (*m.as_ptr()).cleanup) }
}

/// The portion of a device nothing refers to, after `unmap`, in a section:
/// DEVICES lets go of it, its place goes back to the payer's pool, and the
/// reference to the payer's shell goes last.
///
/// # Safety
/// Nothing refers to the device, it is in no queue, and `unmap` said `Done`.
#[inline(never)]
pub unsafe fn clean(m: NonNull<Msi>, level: u8) {
    if !is_holder(m) {
        let mut devices = DEVICES.lock();
        let at = m.as_ptr() as usize;
        for entry in devices.0.iter_mut().filter(|e| e.1 == at) {
            *entry = (0, 0);
        }
    }
    // SAFETY: the caller's promise; the pins go first, the payer's pool is
    // there, since the device holds its shell, whose reference goes last.
    unsafe {
        release_pins(m, level);
        let payer = (*m.as_ptr()).payer;
        process::paid_free(payer, m);
        LIVE.gone(m);
        process::release_shell(payer, level);
    }
}

#[cfg(feature = "ktest")]
pub use test_access::{bound_events, in_use, places_taken};

/// What the kernel tests read here (crate::ktest).
#[cfg(feature = "ktest")]
mod test_access {
    use super::*;

    /// Devices whose places have not gone back.
    pub fn in_use() -> usize {
        LIVE.count()
    }

    /// The places of DEVICES that name a device.
    pub fn places_taken() -> usize {
        let _section = crate::obj::lock();
        DEVICES.lock().0.iter().filter(|&&(_, at)| at != 0).count()
    }

    /// The bitmap of bound events of `m`, which the test holds.
    pub fn bound_events(m: NonNull<Msi>) -> u64 {
        // SAFETY: the test holds a reference; only the field is read.
        unsafe { (*m.as_ptr()).bound }
    }
}
