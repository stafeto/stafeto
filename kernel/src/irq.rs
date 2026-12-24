// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Interrupt bindings (spec 4, 6.5, 9): irq_bind ties a shared line of the
//! GIC to a channel, one binding a line. A binding is a source of
//! notifications of the channel (channel::Source): it holds the channel
//! with a counted reference and one of its slots, and its own slot of the
//! priority irq_bind gave, with the label of the channel handle it was
//! made through. It lies in the pool of bindings of the process that made
//! it, which pays for it by the page (spec 7.8), and holds that process's
//! shell until its place goes back. The table LINES names the binding of
//! each line, so that the interrupt finds it in O(1). Each interrupt of a
//! bound line masks the line at the distributor and posts bit 0 into the
//! binding's slot at the slot's priority (`deliver`); the line stays
//! masked until irq_ack, and a closed channel keeps it masked for good. The
//! line is edge- or level-triggered as irq_bind said, written to
//! GICD_ICFGR while the line is masked. A binding lives while references
//! to it are left: its handles, the one `bind` hands out, and its slot's
//! while the slot stands in the channel's queue. Its handles, with the
//! reference `bind` hands out, are counted apart: the last of them masks
//! the line and frees it in the table at once, in O(1), even while the
//! slot stays queued, so that a new irq_bind of the line succeeds from then
//! on. The last reference queues the binding (spec 7.7), whose portion
//! gives the channel's slot and reference back and lets the payer's shell
//! go.
//!
//! An event of an MSI device is an LPI: it has no mask of its own. Each CPU
//! takes LPI_BATCH of them in a window of LPI_WINDOW_US at most
//! (kcore::gic::LpiGate): the gate then closes by the priority mask until the
//! window ends, and an LPI that comes meanwhile waits in the redistributor.
//! The binding counts the times one of its interrupts closed the gate.
//!
//! One binding is no line of the GIC: the log's (`bind_log`, the line
//! abi::LOG_LINE), which the console's driver makes with KSTATS and a device
//! window. It is born masked and unarmed; irq_ack opens it, which arms the
//! log's wake (`log::arm`), and a record that lands while it is armed makes the
//! way out of the kernel post bit 0 into its slot and mask it again
//! (`deliver_log`), so that any number of records give one notification
//! until the next irq_ack. Its last handle clears `LOG_BINDING` and the
//! arming. No branch of the GIC touches it (`Irq::log`).

use crate::arch::its::Position;
use crate::arch::{gic, its};
use crate::channel::{self, Channel, Owner, Source};
use crate::cleanup::{self, Item};
use crate::msi::{self, Msi};
use crate::obj::Guarded;
use crate::object::{Live, Object, Refs};
use crate::process::{self, Process};
use crate::qsbr::{self, Deferred};
use abi::{Error, IrqInfo};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, Ordering};
use kcore::gic::{FIRST_LPI, FIRST_SPI, FIRST_SPURIOUS, LPI_PRIORITY};
use kcore::its::{Command, LpiMap, MAX_LPIS, Step, Wait};

/// The bits of an interrupt (spec 6.5): bit 0 at each delivery.
const IRQ_BITS: u64 = 1;

/// The shared lines a binding may take: INTID 32-1019.
const LINE_COUNT: usize = (FIRST_SPURIOUS - FIRST_SPI) as usize;

/// The event of an MSI device a binding stands for.
#[derive(Clone, Copy)]
struct Event {
    device: NonNull<Msi>,
    id: u32,
}

pub struct Irq {
    /// Its source of notifications: the slot of its interrupts, the label
    /// of the channel handle it was made through (spec 5.3) and the
    /// channel.
    source: Source,
    /// Its handles, the reference `bind` hands out, and its slot's while
    /// the slot is queued: the references that keep it.
    refs: Refs,
    /// Its handles and the reference `bind` hands out: the references
    /// that keep its line.
    handles: u32,
    /// Its line, an INTID of 32-1019; for an event of an MSI device its LPI
    /// (`event`), an INTID of 8192 and up.
    line: u32,
    /// The CPU its interrupts go to.
    cpu: u32,
    /// The event this binding is, with the device it belongs to, which it
    /// holds with a counted reference; None for a binding of a line.
    event: Option<Event>,
    /// The line is edge-triggered; otherwise level-triggered.
    edge: bool,
    /// An interrupt masked the line, and no irq_ack opened it since; for the
    /// binding of the log, no irq_ack since the post (or since it was made).
    masked: bool,
    /// The binding of the log's line (`bind_log`): no line of the GIC.
    log: bool,
    /// The process whose pool of bindings holds it, and whose shell it
    /// holds.
    payer: NonNull<Process>,
    /// The level the cleanup that retired the binding ran at, for the
    /// release of its payer's shell once the memory goes (`reclaim`).
    level: u8,
    /// The wait of its portion for the DISCARD of its event to run.
    wait: Wait,
    /// The count of commands its mapping is at in the ITS queue: the
    /// mapping is in force once the ITS has run that many (`ack`); 0 for a
    /// binding of a line.
    mapped_at: u64,
    /// The times an LPI of the binding closed the gate of a CPU, wrapping.
    gate_closes: u32,
    /// Its place in the cleanup queue once nothing refers to it.
    cleanup: Item,
    /// The binding waits in the list of retired objects for the end of a
    /// quiescent period (qsbr), since another CPU may read `LINES` and hold
    /// the binding without a lock.
    deferred: Deferred,
}

impl Irq {
    /// A binding of `line` (an LPI for an `event`) with one reference and
    /// one handle, not yet attached to its channel.
    fn new(
        c: NonNull<Channel>,
        payer: NonNull<Process>,
        line: u32,
        cpu: u32,
        event: Option<Event>,
        edge: bool,
    ) -> Irq {
        Irq {
            source: Source::new(c),
            refs: Refs::one(),
            handles: 1,
            line,
            cpu,
            event,
            edge,
            masked: false,
            log: false,
            payer,
            level: 0,
            wait: Wait::new(),
            mapped_at: 0,
            gate_closes: 0,
            cleanup: Item::new(),
            deferred: Deferred::new(),
        }
    }
}

// SAFETY: bindings are reached under the kernel's rules (spec 8.1): the OBJ
// section guards their state, interrupts are masked inside the kernel.
unsafe impl Send for Irq {}

/// The binding of each shared line, the first for INTID 32: 988 entries
/// of 8 bytes, outside every quota, like the table of thread numbers (spec
/// 7.8). An entry names a binding from `bind` until its last handle, or is
/// null. Written under `OBJ` with release, read without a lock with acquire
/// (`line_binding`): the binding a reader loaded stays in place until every
/// CPU passed a quiescent point after it left the table (qsbr).
static LINES: [AtomicPtr<Irq>; LINE_COUNT] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; LINE_COUNT];

/// The binding of each LPI the kernel hands out, the first for INTID
/// 8192: 1 024 entries of 8 bytes, outside every quota (spec 7.8), `.bss`.
/// Written under `OBJ` with release, read without a lock with acquire
/// (`lpi_binding`), as LINES is.
static LPIS: [AtomicPtr<Irq>; MAX_LPIS] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_LPIS];

/// The LPIs taken (spec 7.8): a number goes back when the period after its
/// binding left LPIS has passed (`reclaim`). Under `OBJ`.
static LPI_MAP: Guarded<LpiMap> = Guarded::new(LpiMap::new());

/// The LPIs the distributor gives (`its::lpi_limit`): `bind_event` refuses
/// with LIMIT_REACHED past them. Set once at boot, before any binding.
static LPI_LIMIT: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(MAX_LPIS as u32);

/// Restricts the LPIs handed out to the first `limit` (at boot).
pub fn set_lpi_limit(limit: u32) {
    LPI_LIMIT.store(limit, Ordering::Relaxed);
}

/// The binding of the log's line, or null: written under `OBJ` (`bind_log`,
/// the last handle in `release_handle`), read under it (`deliver_log`).
static LOG_BINDING: AtomicPtr<Irq> = AtomicPtr::new(core::ptr::null_mut());

/// Bindings whose places have not gone back.
static LIVE: Live = Live::new();

/// The entry of `line`, a shared line.
fn entry(line: u32) -> usize {
    (line - FIRST_SPI) as usize
}

/// Whether `line`, a shared line irq_bind checked, has a binding (spec 9):
/// irq_bind of it fails with BAD_STATE.
pub fn is_bound(line: u32) -> bool {
    line_binding(line).is_some()
}

/// The binding of `line`, read without a lock (see LINES).
fn line_binding(line: u32) -> Option<NonNull<Irq>> {
    NonNull::new(LINES[entry(line)].load(Ordering::Acquire))
}

/// A binding of `line`, a shared line with no binding, to `c`, an open
/// channel, as irq_bind checked them (spec 9): its slot has `priority` and
/// `label`, and the line is edge-triggered when `edge`. It takes one of the
/// channel's slots, LIMIT_REACHED past abi::MAX_SLOTS, then a place in the
/// pool of bindings of `payer`, the process of the thread that makes it,
/// whose quota pays for a page when the pool grows (spec 7.8), NO_MEMORY
/// when it falls short; nothing changes on either. Then the binding goes
/// into LINES, the kind of trigger into GICD_ICFGR while the line is still
/// masked, and the line opens: the binding waits for its first interrupt.
/// It holds the channel and the payer's shell; the caller gets the first
/// reference, which counts as a handle (`release_handle`).
pub fn bind(
    payer: NonNull<Process>,
    c: NonNull<Channel>,
    label: u64,
    line: u32,
    priority: u8,
    edge: bool,
    cpu: u32,
) -> Result<NonNull<Irq>, Error> {
    channel::reserve_source(c)?;
    let irq = Irq::new(c, payer, line, cpu, None, edge);
    let b = process::paid_alloc(payer, irq).inspect_err(|_| channel::remove_source(c))?;
    // SAFETY: the binding was just made, and nothing else refers to it.
    unsafe { (*b.as_ptr()).source.attach(Owner::Irq(b), priority, label) };
    process::retain_shell(payer);
    LIVE.made();
    LINES[entry(line)].store(b.as_ptr(), Ordering::Release);
    gic::set_trigger(line, edge);
    gic::set_route(line, cpu as usize);
    gic::unmask(line);
    Ok(b)
}

/// Whether the log's line has a binding (spec 9): irq_bind of it fails with
/// BAD_STATE. Under `OBJ`.
pub fn log_is_bound() -> bool {
    !LOG_BINDING.load(Ordering::Acquire).is_null()
}

/// The binding of the log's line, `bind` for abi::LOG_LINE as irq_bind
/// checked it: no binding of it yet. Like `bind` but for the GIC, which it
/// leaves alone: the binding is born masked and unarmed, and the first
/// irq_ack arms it. Under `OBJ`.
pub fn bind_log(
    payer: NonNull<Process>,
    c: NonNull<Channel>,
    label: u64,
    priority: u8,
    cpu: u32,
) -> Result<NonNull<Irq>, Error> {
    channel::reserve_source(c)?;
    let mut irq = Irq::new(c, payer, abi::LOG_LINE as u32, cpu, None, false);
    irq.log = true;
    irq.masked = true;
    let b = process::paid_alloc(payer, irq).inspect_err(|_| channel::remove_source(c))?;
    // SAFETY: the binding was just made, and nothing else refers to it.
    unsafe { (*b.as_ptr()).source.attach(Owner::Irq(b), priority, label) };
    process::retain_shell(payer);
    LIVE.made();
    crate::log::disarm();
    LOG_BINDING.store(b.as_ptr(), Ordering::Release);
    Ok(b)
}

/// A binding of `event` of `device`, an MSI device with MANAGE, to `c`, an
/// open channel, as irq_bind checked them (spec 9): its slot has
/// `priority` and `label`, and its interrupts go to CPU `cpu`. It takes one
/// of the channel's slots, then a free LPI (LIMIT_REACHED when all
/// MAX_LPIS are taken, or the ITS queue has no room for the commands), then
/// a place in the pool of bindings of `payer` (NO_MEMORY when the quota
/// falls short); nothing changes on either. The
/// binding goes into LPIS and holds the device and the payer's shell. The
/// LPI is edge-triggered and the kernel masks nothing (spec 9): the
/// property byte is set and the commands of the ITS are put in the queue
/// here, in the section, and the caller tells the ITS about them, and waits
/// at most a segment, once its section ended. The caller gets the first
/// reference, which counts as a handle, and the count the commands are at.
pub fn bind_event(
    payer: NonNull<Process>,
    c: NonNull<Channel>,
    label: u64,
    device: NonNull<Msi>,
    event: u32,
    priority: u8,
    cpu: u32,
) -> Result<(NonNull<Irq>, Position), Error> {
    if !its::room(MAP_COMMANDS) {
        return Err(Error::LimitReached);
    }
    channel::reserve_source(c)?;
    let Some(lpi) = LPI_MAP
        .lock()
        .take_within(LPI_LIMIT.load(Ordering::Relaxed))
    else {
        channel::remove_source(c);
        return Err(Error::LimitReached);
    };
    let irq = Irq::new(c, payer, lpi, cpu, Some(Event { device, id: event }), true);
    let b = match process::paid_alloc(payer, irq) {
        Ok(b) => b,
        Err(e) => {
            LPI_MAP.lock().give(lpi);
            channel::remove_source(c);
            return Err(e);
        }
    };
    // SAFETY: the binding was just made, and nothing else refers to it.
    unsafe { (*b.as_ptr()).source.attach(Owner::Irq(b), priority, label) };
    process::retain_shell(payer);
    msi::retain(device);
    msi::take(device, event);
    LIVE.made();
    LPIS[(lpi - FIRST_LPI) as usize].store(b.as_ptr(), Ordering::Release);
    its::set_property(lpi, Some(LPI_PRIORITY));
    let device_id = msi::device_id(device);
    let pos = its::enqueue(&[
        Command::mapti(device_id, event, lpi, cpu as u16),
        Command::inv(device_id, event),
        Command::sync(its::rdbase(cpu as usize)),
    ]);
    // SAFETY: the binding was just made, and nothing else refers to it.
    unsafe { (*b.as_ptr()).mapped_at = pos.count() };
    Ok((b, pos))
}

/// The commands irq_bind of an event puts in the queue: MAPTI, INV, SYNC.
const MAP_COMMANDS: usize = 3;

/// The count of references to `b`, through the raw pointer.
///
/// # Safety
/// `b` is alive, and nothing else borrows the count.
#[must_use]
unsafe fn refs<'a>(b: NonNull<Irq>) -> &'a mut Refs {
    // SAFETY: the caller's promise; only the field is borrowed.
    unsafe { &mut (*b.as_ptr()).refs }
}

/// The source of `b`, which lives as long as the binding.
fn source(b: NonNull<Irq>) -> NonNull<Source> {
    // SAFETY: the caller holds a reference to the binding, or LINES names
    // it; only the field's address is taken.
    unsafe { NonNull::new_unchecked(&raw mut (*b.as_ptr()).source) }
}

/// The label of `b`, which receive reports with its slot.
pub fn label(b: NonNull<Irq>) -> u64 {
    // SAFETY: the slot of the binding is being taken, and it holds the
    // binding; only the field is read.
    unsafe { (*b.as_ptr()).source.label() }
}

/// Adds the reference of `b`'s slot when the slot just went into the
/// channel's queue (channel::post), which holds the binding until receive
/// or the stage Close takes the slot (spec 6.5), or of a new handle
/// (`retain_handle`).
pub fn retain(b: NonNull<Irq>) {
    // SAFETY: the caller holds a reference to the binding; only the count
    // is touched.
    unsafe { refs(b) }.retain();
}

/// Drops a reference to `b`. The last one queues the binding for cleanup
/// at `cause` (spec 7.7); its line went with its last handle. O(1).
///
/// # Safety
/// The reference is the caller's, and the caller does not use it
/// afterwards.
pub unsafe fn release(b: NonNull<Irq>, cause: u8) {
    // SAFETY: the caller's reference keeps the binding alive until here;
    // the pool keeps it in place until its portion.
    unsafe {
        if refs(b).release() {
            let item = NonNull::new_unchecked(&raw mut (*b.as_ptr()).cleanup);
            cleanup::enqueue(item, Object::Irq(b), cause);
        }
    }
}

/// Adds the reference of a new handle to `b`.
pub fn retain_handle(b: NonNull<Irq>) {
    // SAFETY: the caller holds a handle to the binding; only the count is
    // touched.
    unsafe { (*b.as_ptr()).handles += 1 };
    retain(b);
}

/// Drops the reference of a handle to `b`, or the one `bind` handed out.
/// The last of them masks the line and frees it in LINES, so that no
/// interrupt finds the binding and irq_bind of the line succeeds from now
/// on, though its slot may still stand in the channel's queue; then the
/// reference goes as `release` lets it. O(1).
///
/// # Safety
/// As for `release`.
pub unsafe fn release_handle(b: NonNull<Irq>, cause: u8) {
    // SAFETY: the caller's reference keeps the binding alive until here;
    // only the fields are touched.
    unsafe {
        let p = b.as_ptr();
        (*p).handles -= 1;
        if (*p).handles == 0 {
            if (*p).log {
                // The log's line has no line in the GIC: no post finds the
                // binding, and no record posts any more.
                LOG_BINDING.store(core::ptr::null_mut(), Ordering::Release);
                crate::log::disarm();
            } else if (*p).event.is_some() {
                // An LPI has no mask in the GIC: no interrupt finds the
                // binding, and its enable byte goes; DISCARD follows in the
                // portion that takes the binding apart.
                LPIS[((*p).line - FIRST_LPI) as usize]
                    .store(core::ptr::null_mut(), Ordering::Release);
                its::set_property((*p).line, None);
            } else {
                gic::mask((*p).line);
                LINES[entry((*p).line)].store(core::ptr::null_mut(), Ordering::Release);
            }
        }
        release(b, cause);
    }
}

/// irq_ack (spec 9) of `b`, which the caller's handle holds: PEER_CLOSED
/// once the channel closed, and the line stays masked for good; for an event
/// the count its mapping is at goes to `mapping`; otherwise
/// a line an interrupt masked opens again, and a line that is open stays
/// so. The binding of the log opens on the same rule, and only on the
/// transition from masked to open does it arm the log's wake and set
/// `recheck`, which asks the caller to look at the rings once its section
/// ended (`log::recheck`); an open one does nothing, so that two irq_ack
/// after one record give one notification. O(1).
pub fn ack(b: NonNull<Irq>, mapping: &mut Option<u64>, recheck: &mut bool) -> Result<(), Error> {
    let p = b.as_ptr();
    // SAFETY: the caller's handle holds the binding, which holds its
    // channel; only the fields are touched.
    unsafe {
        if channel::is_closed((*p).source.channel()) {
            return Err(Error::PeerClosed);
        }
        // An event: the count its mapping is at, which the caller compares
        // with the commands run once its section ended, since a first look
        // at the count reads a register of the ITS.
        if (*p).event.is_some() {
            *mapping = Some((*p).mapped_at);
        }
        if (*p).masked {
            (*p).masked = false;
            if (*p).log {
                crate::log::arm();
                *recheck = true;
            } else {
                gic::unmask((*p).line);
            }
        }
    }
    Ok(())
}

/// object_info IRQ of `b`, which the caller holds (spec 11): its line,
/// whether it is masked until irq_ack, and whether it is edge-triggered.
pub fn info(b: NonNull<Irq>) -> IrqInfo {
    // SAFETY: the caller holds a reference to the binding; only the fields
    // are read.
    let (line, masked, edge, cpu, event, gate_closes) = unsafe {
        let p = b.as_ptr();
        (
            (*p).line,
            (*p).masked,
            (*p).edge,
            (*p).cpu,
            (*p).event,
            (*p).gate_closes,
        )
    };
    let mut info = IrqInfo::line(line.into(), masked, edge, cpu.into());
    if let Some(event) = event {
        info.lpi = true;
        info.lpi_number = line.into();
        info.msi_address = its::translater();
        info.msi_data = event.id.into();
        info.gate_closes = gate_closes.into();
    }
    info
}

/// An interrupt of `line`, acknowledged at the GIC, before its EOI
/// (interrupt::handle, spec 9): false when no binding holds the line. A
/// bound line that is masked already, an interrupt that reached the CPU
/// before the mask did, gets nothing more. Otherwise the line is masked at
/// the distributor, and bit 0 goes into the binding's slot at the slot's
/// priority, the level of whatever the post lets go (spec 7.7); a closed
/// channel takes nothing, and the line stays masked. O(1).
pub fn deliver(line: u32) -> bool {
    if !(FIRST_SPI..FIRST_SPURIOUS).contains(&line) {
        return false;
    }
    // The lookup takes no lock: the binding stays in place until this CPU
    // passes a quiescent point, which it does not before this returns.
    let Some(b) = line_binding(line) else {
        return false;
    };
    crate::testpoint::line_read(line);
    let _section = crate::obj::lock();
    // The line may have been unbound meanwhile, by a CPU that held `OBJ`.
    if line_binding(line) != Some(b) {
        return false;
    }
    let p = b.as_ptr();
    // SAFETY: LINES names the binding still, under OBJ, so handles to it are
    // left, each with its reference, and none goes during the post: the
    // binding and its attached source live until it returns.
    unsafe {
        if (*p).masked {
            return true;
        }
        gic::mask(line);
        (*p).masked = true;
        post(b);
    }
    true
}

/// Posts bit 0 into the slot of `b` at the slot's priority, the level of
/// whatever the post lets go (spec 7.7), with the stamp origin of an
/// interrupt.
///
/// # Safety
/// The binding of `b` lives, with its source attached, and none goes during
/// the post.
unsafe fn post(b: NonNull<Irq>) {
    // SAFETY: the caller's promise.
    unsafe {
        let priority = (*b.as_ptr()).source.priority();
        crate::stamps::origin(abi::WAKE_IRQ);
        let _ = Source::post(source(b), IRQ_BITS, priority);
        crate::stamps::origin(0);
    }
}

/// The post of the log's wake (`log::take_wake`, made in the turn of the SGI `SGI_LOG`
/// that the record's claimant sent its CPU, `smp::handle`): when the log's
/// binding lives and is open, it masks it and posts bit 0 into its slot at
/// the slot's priority, the level of whatever the post lets go (spec 7.7);
/// a closed channel takes nothing, and the binding stays masked. One take
/// of `OBJ`, O(1), the same hold as `deliver`, in a turn of its own that no call
/// shares. A flag that outlived the
/// binding, or one an irq_ack already served, posts nothing.
pub fn deliver_log() {
    crate::obj::serving(crate::obj::ENTRY_INTERRUPT);
    let _section = crate::obj::lock();
    let Some(b) = NonNull::new(LOG_BINDING.load(Ordering::Acquire)) else {
        return;
    };
    // SAFETY: LOG_BINDING names the binding still, under OBJ, so a handle to
    // it is left with its reference, and none goes during the post.
    unsafe {
        let p = b.as_ptr();
        if (*p).masked {
            return;
        }
        (*p).masked = true;
        post(b);
    }
}

/// Whether `lpi` has a binding, for the break that counts those alone.
#[cfg(feature = "break-lpi-gate-bound-only")]
pub fn lpi_is_bound(lpi: u32) -> bool {
    lpi.checked_sub(FIRST_LPI)
        .and_then(|i| LPIS.get(i as usize))
        .is_some_and(|b| !b.load(Ordering::Acquire).is_null())
}

/// An interrupt of the LPI `lpi`, acknowledged at the GIC, before its EOI
/// (interrupt::handle, spec 9): false when no binding holds the LPI, which
/// the EOI then ends all the same. An LPI has no active state and no mask in
/// the GIC: notifications that come before the driver serves the device
/// merge in its slot, and bit 0 goes into the slot at the slot's priority,
/// the level of whatever the post lets go (spec 7.7); a closed channel takes
/// nothing. `closed`: this LPI closed the gate of the CPU, which the binding
/// counts. O(1).
pub fn deliver_lpi(lpi: u32, closed: bool) -> bool {
    let Some(index) = lpi
        .checked_sub(FIRST_LPI)
        .filter(|&i| (i as usize) < MAX_LPIS)
    else {
        return false;
    };
    // The lookup takes no lock: the binding stays in place until this CPU
    // passes a quiescent point, which it does not before this returns.
    let Some(b) = NonNull::new(LPIS[index as usize].load(Ordering::Acquire)) else {
        return false;
    };
    crate::testpoint::line_read(lpi);
    let _section = crate::obj::lock();
    // The binding may have been unbound meanwhile, by a CPU that held `OBJ`.
    if NonNull::new(LPIS[index as usize].load(Ordering::Acquire)) != Some(b) {
        return false;
    }
    // SAFETY: LPIS names the binding still, under OBJ, so handles to it are
    // left, each with its reference, and none goes during the post: the
    // binding and its attached source live until it returns.
    unsafe {
        if closed {
            let closes = &raw mut (*b.as_ptr()).gate_closes;
            closes.write(closes.read().wrapping_add(1));
        }
        post(b);
    }
    true
}

/// The ITS side of the portion of a binding nothing refers to
/// (cleanup::portion), outside `OBJ` (spec 8.1): for an event of an MSI
/// device, INV of its disabled property byte, DISCARD of its mapping and
/// SYNC, which the portion looks at once before its section. `Done` when
/// the ITS ran them, and always for a binding of a line; otherwise the
/// portion queues the binding again, and a later one looks again.
///
/// # Safety
/// Nothing refers to the binding, and it is in no queue.
#[inline(never)]
pub unsafe fn unmap(b: NonNull<Irq>) -> Step {
    // SAFETY: the caller's promise; only the fields are read, and the
    // device lives while the binding holds its reference.
    let Some(event) = (unsafe { (*b.as_ptr()).event }) else {
        return Step::Done;
    };
    let device_id = msi::device_id(event.device);
    // SAFETY: as above; the wait is the portion's alone.
    let (cpu, wait) = unsafe { ((*b.as_ptr()).cpu, &mut (*b.as_ptr()).wait) };
    its::step(
        wait,
        &[
            Command::inv(device_id, event.id),
            Command::discard(device_id, event.id),
            Command::sync(its::rdbase(cpu as usize)),
        ],
        "DISCARD",
    )
}

/// The place of the binding in the cleanup queue, for the portion that
/// queues it again after `unmap`.
///
/// # Safety
/// `b` is alive, and the caller is its portion.
pub unsafe fn cleanup_item(b: NonNull<Irq>) -> NonNull<Item> {
    // SAFETY: the caller's promise; the address of a field.
    unsafe { NonNull::new_unchecked(&raw mut (*b.as_ptr()).cleanup) }
}

/// The portion of a binding nothing refers to (cleanup::portion), at
/// `level`: its source goes, which gives its slot in the channel back and
/// lets the channel go (Source::detach), its place goes back to the
/// payer's pool, and then the reference to the payer's shell goes; each may
/// queue what it held at `level`. Its line was freed with its last
/// handle, and its slot is in no queue: a queued slot holds the
/// binding. O(1).
///
/// # Safety
/// Nothing refers to the binding, and it is in no queue.
pub unsafe fn clean(b: NonNull<Irq>, level: u8) {
    // SAFETY: the caller's promise; nothing uses the binding afterwards;
    // the payer's pool is there, since the binding holds the payer's shell,
    // whose reference goes last.
    unsafe {
        (*b.as_ptr()).source.detach(level);
        (*b.as_ptr()).level = level;
        // DISCARD ran (`unmap`): the event is free for a new binding, and
        // the device may go once nothing else holds it.
        if let Some(event) = (*b.as_ptr()).event {
            msi::give(event.device, event.id);
            msi::release(event.device, level);
        }
        // Another CPU may read the binding from LINES as long as no period
        // passed since the line let go of it.
        qsbr::retire(NonNull::from(&mut (*b.as_ptr()).deferred), reclaim);
    }
}

/// Gives the memory of a binding back once the period passed: its place in
/// the payer's pool, and the reference to the payer's shell, which goes
/// last.
///
/// # Safety
/// `d` is the `deferred` of a retired binding, in a section under `OBJ`.
unsafe fn reclaim(d: NonNull<Deferred>) {
    let offset = core::mem::offset_of!(Irq, deferred);
    // SAFETY: the node is the field of a binding, which stays alive until
    // here; the payer's pool is there, since the binding holds its shell.
    unsafe {
        let b = NonNull::new_unchecked(d.as_ptr().byte_sub(offset).cast::<Irq>());
        let (payer, level) = ((*b.as_ptr()).payer, (*b.as_ptr()).level);
        let event = (*b.as_ptr()).event;
        let lpi = (*b.as_ptr()).line;
        process::paid_free(payer, b);
        LIVE.gone(b);
        if event.is_some() {
            // No CPU reads the binding from LPIS any more: its number may
            // be taken again.
            LPI_MAP.lock().give(lpi);
        }
        process::release_shell(payer, level);
    }
}

// The poison of a binding that went (Live::gone) reaches its count.
const _: () = ::core::assert!(core::mem::offset_of!(Irq, refs) >= 8);

#[cfg(feature = "ktest")]
pub use test_access::{bound, hide_lpi, in_use, payer, show_lpi};

/// What the kernel tests read here (crate::ktest).
#[cfg(feature = "ktest")]
mod test_access {
    use super::*;

    /// Bindings whose places have not gone back.
    pub fn in_use() -> usize {
        LIVE.count()
    }

    /// The binding LINES names for `line`, a shared line.
    pub fn bound(line: u32) -> Option<NonNull<Irq>> {
        line_binding(line)
    }

    /// Takes the binding of `lpi` out of LPIS and leaves the LPI mapped and
    /// enabled: what a redistributor that keeps the property byte until INV
    /// gives the kernel after the last handle went. Returns what was there.
    pub fn hide_lpi(lpi: u32) -> *mut Irq {
        LPIS[(lpi - FIRST_LPI) as usize].swap(core::ptr::null_mut(), Ordering::AcqRel)
    }

    /// Puts back what `hide_lpi` took.
    pub fn show_lpi(lpi: u32, b: *mut Irq) {
        LPIS[(lpi - FIRST_LPI) as usize].store(b, Ordering::Release);
    }

    /// The process that pays for `b`, which the test holds.
    pub fn payer(b: NonNull<Irq>) -> NonNull<Process> {
        // SAFETY: the test holds a reference to the binding; only the field
        // is read.
        unsafe { (*b.as_ptr()).payer }
    }
}
