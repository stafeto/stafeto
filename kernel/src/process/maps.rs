// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The mappings of a process (spec 7.4, 7.5, 7.7): a table of up to
//! abi::MAX_MAPPINGS entries (kcore::maps) in one paid page recorded in
//! the process page log, charged to it whoever maps into it. An entry
//! shows pages of a memory object and holds a reference to it, so the
//! object lives while it is mapped anywhere. mem_map, mem_unmap and
//! mem_protect change one entry a portion at a time, PORTION pages, or
//! EXEC_PORTION when the pages become executable, with how far they came
//! kept in the calling thread (thread::Long) and the entry marked busy
//! meanwhile; every portion first checks that the process lives. mem_map
//! charges the tables its range may take to the process's quota up front
//! (kcore::paging::tables_bound), so that its portions never fail, and
//! gives back what they did not take; the tables stay until the space
//! goes. The entries go at the stage Mappings, after the stage Space took
//! the ASID and with it every TLB entry of the process.

use super::{
    AddressSpace, Error, KernelPages, Memory, NonNull, PAGE_SIZE, PaidPages, Process, charge,
    check_alive, refund, thread,
};
use crate::arch::cache;
use crate::memory;
use abi::{Access, Call, Rights};
use core::mem::{align_of, size_of};
use kcore::maps::{Mapping, Maps};
use kcore::must::Must;
use kcore::slab::PageSource;

/// The mapping table of a process: MAX_MAPPINGS entries in one paid page
/// recorded in its page log. The page lives until the process shell is freed.
pub type Table = Maps<NonNull<Memory>>;

const _: () = ::core::assert!(
    size_of::<Table>() <= PAGE_SIZE as usize && align_of::<Table>() <= PAGE_SIZE as usize
);

/// Pages a portion of mem_map, mem_unmap or mem_protect takes at most
/// (spec 7.7).
pub const PORTION: u32 = 16;

/// Pages a portion takes at most when they become executable (mem_map or
/// mem_protect with RX): the instruction cache is made coherent for each
/// of them first (spec 7.4, 7.7).
pub const EXEC_PORTION: u32 = 8;

/// Pages a portion of mem_map takes at most when its object is lazy: the
/// pages that have frames map with their tables, up to six for 16 pages,
/// which would hold OBJ past its bound.
pub const LAZY_PORTION: u32 = 8;

/// Threads a process may have for mem_map to look at their buffers in the
/// section that makes the entry; with more it looks in a section of its own
/// (`step_change`), after the entry stands.
pub const BUFFERS_NOW: u32 = 16;

/// What a long call does to its entry (spec 7.4, 7.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// mem_map: the pages get `access`; `prepaid` bytes of the quota of
    /// the target are charged for tables and not spent yet.
    Map { access: Access, prepaid: u64 },
    /// mem_unmap.
    Unmap,
    /// mem_protect: the pages get `access`.
    Protect { access: Access },
}

/// The entry of the table of `target` that a long call changes (spec 7.7),
/// by its index, which stays while the entry is busy, its pages the call
/// is done with, from its start, and what the call does. The call holds a
/// reference to `target`, so its quota is there to refund, though the
/// process may end meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Change {
    pub target: NonNull<Process>,
    done: u32,
    /// The place of the entry in the table, at most MAX_MAPPINGS.
    index: u16,
    /// False for a mem_map until the message buffers of the threads of the
    /// process have been looked at against its range (`step_change`).
    buffers_checked: bool,
    op: Op,
}

impl Change {
    /// Whether the pages get execute access (a device window excepted,
    /// which `exec_frames` finds out).
    pub fn is_executable(&self) -> bool {
        matches!(
            self.op,
            Op::Map {
                access: Access::ReadExec,
                ..
            } | Op::Protect {
                access: Access::ReadExec
            }
        )
    }

    /// The call that makes the change.
    pub fn call(&self) -> Call {
        match self.op {
            Op::Map { .. } => Call::MemMap,
            Op::Unmap => Call::MemUnmap,
            Op::Protect { .. } => Call::MemProtect,
        }
    }
}

/// The first mapping of `process`, which the caller holds, that ends past
/// `address`: its first address, pages, access and object. Under OBJ.
pub fn next_mapping(
    process: NonNull<Process>,
    address: u64,
) -> Option<(u64, u64, abi::Access, NonNull<Memory>)> {
    crate::obj::assert_held();
    // SAFETY: the caller's promise; OBJ guards the table.
    let table = unsafe { table(process) }?;
    table
        .iter()
        .filter(|m| m.start + (u64::from(m.pages) << kcore::PAGE_SHIFT) > address)
        .min_by_key(|m| m.start)
        .map(|m| (m.start, u64::from(m.pages), m.access(), m.object))
}

/// The mapping table of `process`, if it has one.
///
/// # Safety
/// `process` is alive, and nothing else borrows its table meanwhile.
pub(super) unsafe fn table<'a>(process: NonNull<Process>) -> Option<&'a mut Table> {
    // SAFETY: the caller's promise; the paid page holds the table from its
    // first mapping on (`add_mapping`).
    unsafe { (*process.as_ptr()).maps.map(|t| &mut *t.as_ptr()) }
}

/// The entry `on` changes, which is in the table of its process.
///
/// # Safety
/// As for `table`; the process lives, so the entry is there.
unsafe fn entry(on: &Change) -> Mapping<NonNull<Memory>> {
    // SAFETY: the caller's promise.
    let table = unsafe { table(on.target) }.must("a table with a busy entry");
    *table.get(on.index as usize)
}

/// The address space of `process`, which lives.
///
/// # Safety
/// As for `table`.
unsafe fn space<'a>(process: NonNull<Process>) -> &'a mut AddressSpace {
    // SAFETY: the caller's promise; only the field is borrowed.
    unsafe { (*process.as_ptr()).space() }
}

/// The address of page `page` of `m`.
fn page_address(m: &Mapping<NonNull<Memory>>, page: u32) -> u64 {
    m.start + (u64::from(page) << kcore::PAGE_SHIFT)
}

/// INVALID_ARGS when `pages` pages from `va` touch a page of `process`
/// that a mapping or the message buffer of one of its threads holds (spec
/// 6.2, 7.4): step (5) of mem_map. The threads are those that have not
/// ended, at most abi::MAX_THREADS. The caller holds a reference to the
/// process.
pub fn check_free(process: NonNull<Process>, va: u64, pages: u64) -> Result<(), Error> {
    // SAFETY: the caller holds a reference to the process; only the table
    // is read.
    if let Some(table) = unsafe { table(process) } {
        table.check_free(va, pages)?;
    }
    check_buffers(process, va, pages)
}

/// INVALID_ARGS when `pages` pages from `va` touch the message buffer of a
/// thread of `process` (`check_free` without the mappings).
pub fn check_buffers(process: NonNull<Process>, va: u64, pages: u64) -> Result<(), Error> {
    let end = va + (pages << kcore::PAGE_SHIFT);
    // SAFETY: the caller holds a reference to the process; only the list of
    // threads is read.
    unsafe {
        let mut next = (*process.as_ptr()).threads;
        while let Some(t) = next {
            if thread::buffer_page(t).is_some_and(|b| (va..end).contains(&(b as u64))) {
                return Err(Error::InvalidArgs);
            }
            next = (*t.as_ptr()).siblings.and_then(|s| s.next);
        }
    }
    Ok(())
}

/// The number of threads of `process`, which the caller holds.
pub fn threads(process: NonNull<Process>) -> u32 {
    // SAFETY: the caller holds a reference to the process; only the count
    // is read.
    unsafe { (*process.as_ptr()).thread_count }
}

/// The table of mappings of `target`, made when it has none: NO_MEMORY when
/// its quota falls short for the page, which is the table's afterwards.
/// True when the table is new, and holds no mapping.
fn make_table(target: NonNull<Process>) -> Result<bool, Error> {
    crate::obj::assert_held();
    let p = target.as_ptr();
    // SAFETY: the caller's promise; only these fields are borrowed.
    unsafe {
        if (*p).maps.is_none() {
            let (quota, log) = (&mut (*p).quota, &mut (*p).pages);
            let page = PaidPages::new(KernelPages, quota, log)
                .alloc_page()
                .ok_or(Error::NoMemory)?;
            let t = page.cast::<Table>();
            t.write(Table::new());
            (*p).maps = Some(t);
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether page `va` of `process`, which the caller holds, lies in one of
/// its mappings, whose pages may not be mapped yet (thread_create, spec
/// 6.2).
pub fn in_mapping(process: NonNull<Process>, va: usize) -> bool {
    // SAFETY: the caller holds a reference to the process; only the table
    // is read.
    unsafe { table(process) }.is_some_and(|t| t.holds_page(va as u64))
}

/// The entry of mem_map, steps (5) and (6), `mapping`: INVALID_ARGS when its
/// range shares a page with a mapping (the buffers of the threads are
/// checked in this section when `buffers_checked`, else in the next,
/// `step_change`), LIMIT_REACHED when
/// `target` has abi::MAX_MAPPINGS mappings, NO_MEMORY when its quota falls
/// short for the page of its table at its first mapping, which then stays
/// the table's. The entry goes in, busy, with a new reference to its object:
/// the range is taken from now on, whatever section comes next, so that no
/// call of another CPU can take it or put a message buffer in it, and the
/// checks do not repeat. `fund_mapping` pays for the tables; until then the
/// change holds no bytes. The caller holds a reference to `target`, which
/// lives.
pub fn reserve_mapping(
    target: NonNull<Process>,
    mapping: Mapping<NonNull<Memory>>,
    access: Access,
    buffers_checked: bool,
) -> Result<Change, Error> {
    crate::obj::assert_held();
    #[cfg(feature = "window-probe")]
    crate::window::map_checked();
    let fresh = make_table(target)?;
    // SAFETY: as above; the table was just made.
    let table = unsafe { table(target) }.must("the table was just made");
    // A table that was just made holds no mapping, so the range shares no
    // page with one and the table has room: the first place takes it.
    let index = if fresh {
        table.insert_first(mapping.with_access(access))
    } else {
        table.insert_checked(mapping.with_access(access))?
    };
    table.set_busy(index, true);
    memory::retain_mapping(mapping.object);
    Ok(Change {
        target,
        index: index as u16,
        buffers_checked,
        done: 0,
        op: Op::Map { access, prepaid: 0 },
    })
}

/// The tables the range of the reserved entry `on` may take are charged to
/// the quota of its process (spec 7.5): NO_MEMORY when it falls short. The
/// process lives: the section looked at it (`step_change`, `add_mapping`).
/// On an error the caller gives the change up (`abandon_change`).
fn fund_mapping(on: &mut Change) -> Result<(), Error> {
    crate::obj::assert_held();
    // SAFETY: the process lives, and the entry is the call's.
    let m = unsafe { entry(on) };
    let prepaid = kcore::paging::tables_bound(m.start, m.pages.into()) * PAGE_SIZE;
    charge(on.target, prepaid)?;
    if let Op::Map { prepaid: held, .. } = &mut on.op {
        *held = prepaid;
    }
    Ok(())
}

/// The resources of mem_map and its entry in one step: `reserve_mapping`
/// and `fund_mapping`; a failure leaves the table page and no entry. The
/// caller holds a reference to `target`, which lives.
pub fn add_mapping(
    target: NonNull<Process>,
    mapping: Mapping<NonNull<Memory>>,
    access: Access,
) -> Result<Change, Error> {
    // The callers checked the buffers with the range (`check_free`).
    let mut on = reserve_mapping(target, mapping, access, true)?;
    if let Err(e) = fund_mapping(&mut on) {
        // SAFETY: nothing uses the change afterwards.
        unsafe { abandon_change(on, 1) };
        return Err(e);
    }
    Ok(on)
}

/// Begins a mem_unmap of `pages` pages from `va` in the table of `target`,
/// which the caller holds (spec 7.4, 7.7, step (5)): see `cut`.
pub fn begin_unmap(target: NonNull<Process>, va: u64, pages: u64) -> Result<Change, Error> {
    cut(target, va, pages, Op::Unmap)
}

/// Begins a mem_protect of `pages` pages from `va` to `access` in the
/// table of `target`, which the caller holds (spec 7.4, 7.7, step (5)):
/// see `cut`; ACCESS_DENIED, after BAD_STATE and before the places, when
/// the access needs a right the mapping was not made with.
pub fn begin_protect(
    target: NonNull<Process>,
    va: u64,
    pages: u64,
    access: Access,
) -> Result<Change, Error> {
    cut(target, va, pages, Op::Protect { access })
}

/// Begins the long call `op` on `pages` pages from `va`, which have to lie
/// inside one mapping of `target`: INVALID_ARGS when no mapping holds the
/// whole range, BAD_STATE when a long call works on that mapping,
/// ACCESS_DENIED for a protect beyond the rights of the mapping,
/// LIMIT_REACHED when the table lacks the places for the edges the range
/// leaves; nothing changes then. Else the mapping is cut so that the range
/// is an entry of its own (`kcore::maps::Maps::split`), busy, and each
/// edge that is left, idle and unchanged, holds a new reference to the
/// object. Whatever stops the call, the edges stay whole.
fn cut(target: NonNull<Process>, va: u64, pages: u64, op: Op) -> Result<Change, Error> {
    crate::obj::assert_held();
    // SAFETY: the caller holds a reference to the process; only the table
    // is changed.
    let table = unsafe { table(target) }.ok_or(Error::InvalidArgs)?;
    let index = table.find_inside(va, pages)?;
    let m = *table.get(index);
    if m.is_busy() {
        return Err(Error::BadState);
    }
    if let Op::Protect { access } = op
        && !m.rights.contains(access.rights())
    {
        return Err(Error::AccessDenied);
    }
    for _ in 0..table.split(index, va, pages)? {
        memory::retain_mapping(m.object);
    }
    // The pages of a lazy object that a touch maps while the call runs take
    // the access it gives: the entry shows it from the start, and the touch
    // finds the entry busy with a protect, which it may work in (`lazy_fault`).
    if let Op::Protect { access } = op
        && memory::is_lazy(m.object)
    {
        // The entry of the range stays at `index` (`Maps::split`).
        table.set_protecting(index, access);
    }
    Ok(Change {
        target,
        index: index as u16,
        buffers_checked: true,
        done: 0,
        op,
    })
}

/// One portion of `on`, a mem_map, mem_unmap or mem_protect (spec 7.4,
/// 7.7): BAD_STATE when its process ended, and nothing is touched; else up
/// to PORTION pages of the entry, EXEC_PORTION when they become executable,
/// from where the call stopped: mem_map maps them to the frames of the
/// object, with tables from what it paid for up front; mem_unmap unmaps
/// them; mem_protect gives them the new access, the attributes of the
/// object's pages (memory::attrs: Device-nGnRE and never executable for a
/// device window). Pages that become executable have the instruction cache
/// made coherent first ([G18], `exec_frames`, before the section of this
/// portion); the TLB entries of pages unmapped or changed go before the
/// portion ends ([G13]). True once every page of the entry is done.
pub fn step_change(on: &mut Change, ready: Option<&[u64]>) -> Result<bool, Error> {
    crate::obj::assert_held();
    // A kill on another CPU may have begun the end of the process since the
    // section that read the frames of this portion, whose tables the portion
    // leaves alone (obj.rs, rule 3).
    #[cfg(not(feature = "break-alive-check"))]
    check_alive(on.target)?;
    #[cfg(feature = "break-alive-check")]
    if !on.is_executable() {
        check_alive(on.target)?;
    }
    // A change of pages that show a copy of the debugger gives them back
    // first, one in a section of its own (crate::debug).
    if !matches!(on.op, Op::Map { .. })
        && let Some(s) = super::debug_session(on.target)
    {
        // SAFETY: the process lives, and the entry is the call's.
        let m = unsafe { entry(on) };
        let from = page_address(&m, on.done);
        let pages = PORTION.min(m.pages - on.done);
        let to = from + (u64::from(pages) << kcore::PAGE_SHIFT);
        if crate::debug::give_back_in(s, from, to) {
            return Ok(false);
        }
    }
    // The tables the range may take are paid for by the first portion of a
    // mem_map, after the poll that follows its checks.
    // SAFETY: the process lives, and the entry is the call's.
    let (m, space) = unsafe { (entry(on), space(on.target)) };
    // The message buffers of the threads of a process of many threads are
    // looked at in a section of their own, which maps no page. The entry
    // that stands takes the range from every other call (`thread_create`
    // looks at the table under OBJ), so no buffer joins it meanwhile, and the
    // ones there are the ones there were. A buffer in the range ends the
    // call with INVALID_ARGS, which gives the entry up.
    if !on.buffers_checked {
        #[cfg(not(feature = "break-map-late-buffers"))]
        check_buffers(on.target, m.start, m.pages.into())?;
        on.buffers_checked = true;
        return Ok(false);
    }
    // The pages of a lazy object map when they are touched, and the tables
    // are charged then (`lazy_fault`): its mem_map pays for none and maps
    // none, and its unmap and protect skip the pages that have no frame.
    let lazy = memory::is_lazy(m.object);
    if matches!(on.op, Op::Map { prepaid: 0, .. }) && !lazy {
        fund_mapping(on)?;
    }
    let (n, exec) = portion_size(on, &m);
    if lazy {
        let va = page_address(&m, on.done);
        match &on.op {
            // The pages that have frames map now: a program that locked its
            // memory has no touch that enters the kernel for them. The tables
            // they take are charged to the process as a touch's are, and a
            // quota that falls short ends the call.
            Op::Map { access, .. } => {
                let target = on.target;
                let attrs = memory::attrs(m.object, *access);
                for k in 0..n {
                    let i = (m.offset + on.done + k) as usize;
                    let frame = memory::lazy_frame(m.object, i);
                    if frame != 0 {
                        let at = page_address(&m, on.done + k) as usize;
                        if let Err(e) = super::map_page(target, at, frame, attrs) {
                            // The entry keeps the pages of the portions that
                            // ended, and no page of this one: what it mapped
                            // goes, so that no descriptor outlives the entry
                            // (the frames of the object go back with it).
                            // SAFETY: the process lives, as above.
                            unsafe { self::space(target) }
                                .unmap_present(page_address(&m, on.done), u64::from(k));
                            return Err(e);
                        }
                    }
                }
            }
            Op::Protect { access } => {
                space.protect_present(va, n.into(), memory::attrs(m.object, *access))
            }
            Op::Unmap if cfg!(feature = "break-lazy-unmap-keeps") => {}
            Op::Unmap => space.unmap_present(va, n.into()),
        }
        on.done += n;
        return Ok(on.done == m.pages);
    }
    let mut found = [0; PORTION as usize];
    let frames = match ready {
        Some(ready) => {
            assert!(
                ready.len() == n as usize,
                "the frames are not this portion's"
            );
            ready
        }
        None => {
            fill_frames(on, &m, &mut found[..n as usize]);
            &found[..n as usize]
        }
    };
    let va = page_address(&m, on.done);
    // The caller made the instruction cache coherent for these frames
    // (`exec_frames`), since the pages become executable.
    match &mut on.op {
        Op::Map { access, prepaid } => {
            space.map_pages(va, frames, memory::attrs(m.object, *access), prepaid)
        }
        Op::Protect { access } => {
            space.protect_pages(va, n.into(), memory::attrs(m.object, *access))
        }
        Op::Unmap => space.unmap_pages(va, n.into()),
    }
    on.done += n;
    if exec {
        crate::testpoint::code_mapped(frames);
    }
    Ok(on.done == m.pages)
}

/// What `debug_page` found at an address.
pub enum DebugPage {
    /// The frame of the page.
    Frame(u64),
    /// A page of a lazy object that has no frame and reads as zeros.
    Zero,
    /// A page of a lazy object that a write is to give its frame, in the
    /// mapping at this index of the table.
    Absent(u32),
}

/// The byte `va` of `process`, which lives, for debug_memory: the address of
/// its page's frame, None for a lazy page that has no frame and is read.
/// INVALID_ARGS for an address nothing maps; ACCESS_DENIED for a mapping
/// with no access, for a device window and uncached memory and for a write
/// outside a ReadWrite mapping or into a message buffer; NO_MEMORY for a
/// write of a lazy page whose frame the process cannot pay for; BAD_STATE
/// for a page a long call has not mapped yet. Under OBJ, O(1): the scan of
/// the table and the list of threads.
///
/// The frame of a lazy page is taken in two sections. The first, with `place`
/// None, finds the mapping and answers `Absent`; the second, with its index
/// in `place`, takes the frame with no walk of the table (BAD_STATE when
/// the mapping there holds `va` no more).
pub fn debug_page(
    process: NonNull<Process>,
    va: u64,
    write: bool,
    place: Option<u32>,
) -> Result<DebugPage, Error> {
    crate::obj::assert_held();
    let page = va & !(PAGE_SIZE - 1);
    let present = || super::translate(process, page as usize).map(|(pa, _)| pa & !(PAGE_SIZE - 1));
    // SAFETY: the caller holds the process; only the table is read.
    let found = unsafe { table(process) }.and_then(|t| {
        let i = match place {
            Some(i) => Some(i as usize)
                .filter(|&i| cfg!(feature = "break-debug-place-trusted") || t.holds_at(i, va)),
            None => t.holding(va),
        }?;
        Some((i, *t.get(i)))
    });
    let Some((index, m)) = found else {
        if place.is_some() {
            return Err(Error::BadState);
        }
        if check_buffers(process, page, 1).is_ok() {
            return Err(Error::InvalidArgs);
        }
        return match present() {
            _ if write => Err(Error::AccessDenied),
            Some(pa) => Ok(DebugPage::Frame(pa)),
            None => Err(Error::InvalidArgs),
        };
    };
    // A mem_protect records the new access at its end, and the frames of
    // its portions are made coherent before that.
    if write && m.is_busy() && !cfg!(feature = "break-debug-write-busy") {
        return Err(Error::BadState);
    }
    if m.access() == Access::None
        || (!memory::is_plain(m.object) && !cfg!(feature = "break-debug-device"))
        || (write && m.access() != Access::ReadWrite)
    {
        return Err(Error::AccessDenied);
    }
    if let Some(pa) = present() {
        return Ok(DebugPage::Frame(pa));
    }
    if !memory::is_lazy(m.object) {
        return Err(Error::BadState);
    }
    let i = ((page - m.start) >> kcore::PAGE_SHIFT) as usize + m.offset as usize;
    let frame = memory::lazy_frame(m.object, i);
    if frame != 0 {
        return Ok(DebugPage::Frame(frame));
    }
    if !write && !cfg!(feature = "break-debug-read-commits") {
        return Ok(DebugPage::Zero);
    }
    if place.is_none() {
        return Ok(DebugPage::Absent(index as u32));
    }
    if !lazy_fault_in(process, m, va) {
        if cfg!(feature = "break-debug-nomemory") {
            return Ok(DebugPage::Zero);
        }
        return Err(Error::NoMemory);
    }
    present().map(DebugPage::Frame).ok_or(Error::NoMemory)
}

/// Whether the page `va` of `process`, which lives, may show a copy of the
/// debugger: a page of a ReadExec mapping of plain memory that no long call
/// works on and that is mapped. Under OBJ.
pub fn patchable(process: NonNull<Process>, va: u64) -> Result<(), Error> {
    crate::obj::assert_held();
    // SAFETY: the caller holds the process; only the table is read.
    let m = unsafe { table(process) }
        .and_then(|t| t.holding(va).map(|i| *t.get(i)))
        .ok_or(Error::InvalidArgs)?;
    if m.is_busy() {
        return Err(Error::BadState);
    }
    if !memory::is_plain(m.object) || m.access() != Access::ReadExec {
        return Err(Error::AccessDenied);
    }
    super::translate(process, va as usize)
        .map(drop)
        .ok_or(Error::BadState)
}

/// The mapped page `va` of `process`, which lives, shows `frame` from now on,
/// with the access of its mapping: the descriptor breaks, its TLB entry
/// goes, and the new one follows ([G14]). The tables are there. Under OBJ.
pub fn show_page(process: NonNull<Process>, va: u64, frame: u64) {
    crate::obj::assert_held();
    // SAFETY: the caller holds the process, which lives; the page lies in a
    // mapping of its table.
    let m = unsafe { table(process) }
        .and_then(|t| t.holding(va).map(|i| *t.get(i)))
        .must("a mapping holds a shown page");
    super::unmap_page(process, va as usize).must("a shown page is mapped");
    super::map_page(
        process,
        va as usize,
        frame,
        memory::attrs(m.object, m.access()),
    )
    .unwrap_or_else(|_| kcore::fail_here!("the tables of a shown page are there"));
}

/// The page `va` of `process` shows the frame of its mapping's object again.
/// Under OBJ.
pub fn show_own_page(process: NonNull<Process>, va: u64) {
    // SAFETY: the caller holds the process, which lives; the page lies in a
    // mapping of its table.
    let m = unsafe { table(process) }
        .and_then(|t| t.holding(va).map(|i| *t.get(i)))
        .must("a mapping holds a shown page");
    show_page(process, va, own_frame(&m, va));
}

/// The frame that the object of `m` holds for its page `va`, 0 for a lazy
/// page with none.
fn own_frame(m: &Mapping<NonNull<Memory>>, va: u64) -> u64 {
    let i = ((va - m.start) >> kcore::PAGE_SHIFT) as usize + m.offset as usize;
    if memory::is_lazy(m.object) {
        memory::lazy_frame(m.object, i)
    } else {
        memory::frame(m.object, i)
    }
}

/// The word at `va` in the page of the object mapped there, whatever the page shows now. Under OBJ.
pub fn own_word_at(process: NonNull<Process>, va: u64) -> Option<u32> {
    crate::obj::assert_held();
    // SAFETY: the caller holds the process; only the table is read.
    let m = unsafe { table(process) }.and_then(|t| t.holding(va).map(|i| *t.get(i)))?;
    let frame = own_frame(&m, va & !(PAGE_SIZE - 1));
    if frame == 0 {
        return None;
    }
    let at = crate::mm::phys::linear(frame + (va & (PAGE_SIZE - 1) & !3)).cast::<u32>();
    // SAFETY: the frame belongs to the object, which the mapping holds.
    Some(unsafe { at.read_volatile() })
}

/// How many pages the next portion of `on` takes, and whether they become
/// executable.
fn portion_size(on: &Change, m: &Mapping<NonNull<Memory>>) -> (u32, bool) {
    let access = match on.op {
        Op::Map { access, .. } | Op::Protect { access } => Some(access),
        Op::Unmap => None,
    };
    // A device window carries no MAP_EXEC right (abi::WINDOW_RIGHTS, spec
    // 5.2, 9), so this excludes it on its own; the check stands so that
    // cache::sync_icache_frames never walks a page outside the linear map.
    let exec = access == Some(Access::ReadExec) && !memory::is_window(m.object);
    let lazy_map = matches!(on.op, Op::Map { .. })
        && memory::is_lazy(m.object)
        && !cfg!(feature = "break-map-lazy-portion");
    let most = if exec {
        EXEC_PORTION
    } else if lazy_map {
        LAZY_PORTION
    } else {
        PORTION
    };
    (most.min(m.pages - on.done), exec)
}

/// The frames of the object that the next pages of `on` map to, for mem_map
/// and the executable pages of mem_protect; nothing for the rest.
fn fill_frames(on: &Change, m: &Mapping<NonNull<Memory>>, frames: &mut [u64]) {
    if matches!(on.op, Op::Map { .. }) || portion_size(on, m).1 {
        memory::frames(m.object, (m.offset + on.done) as usize, frames);
    }
}

/// The frames of a portion that becomes executable: their number, and the
/// frames in the first words.
pub type Frames = (usize, [u64; EXEC_PORTION as usize]);

/// The frames of `ready` for `step_change`.
pub fn frames_of(ready: &Option<Frames>) -> Option<&[u64]> {
    ready.as_ref().map(|(n, frames)| &frames[..*n])
}

/// The frames of the next portion of `on` when its pages become executable,
/// for the caller to make the instruction cache coherent with them: their
/// number and the frames, or None when the portion is not executable.
/// Called in the section that checked the life of the process (`reserve_mapping`,
/// `cut` or `step_change` of the portion before), so the entry is there. The
/// frames are the object's and no table maps them yet: cache maintenance on
/// them is no change of a link, and goes outside any section (obj.rs, rule
/// 3). The portion that maps them takes a section of its own and looks at
/// the process again.
pub fn exec_frames(on: &Change) -> Option<Frames> {
    crate::obj::assert_held();
    if !on.is_executable() || !on.buffers_checked {
        return None;
    }
    // SAFETY: the process lives, and the entry is the call's.
    let m = unsafe { entry(on) };
    let (n, exec) = portion_size(on, &m);
    if !exec {
        return None;
    }
    let mut frames = [0; EXEC_PORTION as usize];
    fill_frames(on, &m, &mut frames[..n as usize]);
    Some((n as usize, frames))
}

/// The end of `on` after its last portion (spec 7.4, 7.7): the entry of
/// mem_map or mem_protect goes idle, and what mem_map did not spend on
/// tables goes back to the quota of the process; the entry of mem_unmap
/// leaves the table, and its reference to the object goes at `cause`.
///
/// # Safety
/// `on` ended with its last portion, its process lives, and nothing uses
/// it afterwards.
pub unsafe fn finish_change(on: Change, cause: u8) {
    crate::obj::assert_held();
    // SAFETY: the caller's promise.
    let table = unsafe { table(on.target) }.must("a table with a busy entry");
    let index = on.index as usize;
    match on.op {
        Op::Map { prepaid, .. } => {
            table.set_busy(index, false);
            refund(on.target, prepaid);
        }
        Op::Protect { access } => {
            table.set_access(index, access);
            table.set_busy(index, false);
        }
        Op::Unmap => {
            let m = table.remove(index);
            crate::testpoint::mapping_released();
            // SAFETY: the entry went, and its reference with it.
            unsafe { memory::release_mapping(m.object, cause) };
        }
    }
}

/// Maps the whole of `m`, which the caller holds, at `va` of `target`, a
/// process that lives, with `access` (spec 13.3), as mem_map maps it: its
/// range checked against the mappings and the message buffers of the
/// process (`check_free`), then its resources, its entry with a reference
/// to the object and the rights of `access` alone, and every portion in a
/// row, each in a section of its own (the caller holds none): only the
/// kernel's loading of init at boot and the tests map this way, with
/// nothing to end the process meanwhile. Executable pages have the
/// instruction cache made coherent first. INVALID_ARGS, LIMIT_REACHED and NO_MEMORY as for mem_map, and
/// nothing is mapped then.
pub fn map_whole(
    target: NonNull<Process>,
    m: NonNull<Memory>,
    va: usize,
    access: Access,
) -> Result<(), Error> {
    let pages = memory::pages(m) as u32;
    let (mut on, mut ready) = {
        let _section = crate::obj::lock();
        check_free(target, va as u64, pages.into())?;
        let mapping = Mapping::new(va as u64, pages, 0, m, access.rights());
        let on = add_mapping(target, mapping, access)?;
        (on, exec_frames(&on))
    };
    loop {
        if let Some((n, frames)) = &ready {
            cache::sync_icache_frames(&frames[..*n]);
        }
        let _section = crate::obj::lock();
        let done = step_change(&mut on, frames_of(&ready))
            .expect("a process that lives takes every portion");
        if done {
            // SAFETY: the change ended with its last portion, the process
            // lives, and a mem_map releases nothing at the end, whatever
            // the level.
            unsafe { finish_change(on, 1) };
            return Ok(());
        }
        ready = exec_frames(&on);
    }
}

/// `on` stops for good midway (spec 7.7): its thread ended with its
/// process, or its `svc` changed, or its process ended. While the process
/// lives, its entry keeps what the portions did, in O(1): mem_map's keeps
/// the pages it mapped, and leaves the table without one; mem_unmap's
/// loses the pages it unmapped, and leaves without one left; mem_protect's
/// goes idle with some pages of the new access and the rest of the old,
/// each within the rights of the entry and W^X, and a lazy entry records the
/// access it had before the call. An entry that went leaves
/// its reference to the object at `cause`. A process that ended keeps its
/// entries for its stage Mappings, and the call touches none of its tables.
/// What mem_map did not spend on tables goes back to the quota either way.
///
/// # Safety
/// Nothing uses `on` afterwards.
pub unsafe fn abandon_change(on: Change, cause: u8) {
    crate::obj::assert_held();
    if check_alive(on.target).is_ok() {
        // SAFETY: the process lives, and the entry is the call's.
        let table = unsafe { table(on.target) }.must("a table with a busy entry");
        let index = on.index as usize;
        let gone = match on.op {
            Op::Map { .. } => table.shrink_to(index, on.done),
            Op::Unmap => table.drop_prefix(index, on.done),
            Op::Protect { .. } => {
                // The entry shows the access it had before the call: the
                // pages the call did not reach, mapped or not, have it. Of
                // the pages it reached, those with a descriptor keep the new
                // access, and those without one get the old access when
                // they take a frame later (#1109).
                if memory::is_lazy(table.get(index).object)
                    && !cfg!(feature = "break-protect-abandon-new")
                {
                    table.restore_access(index);
                }
                table.set_busy(index, false);
                None
            }
        };
        if let Some(object) = gone {
            crate::testpoint::mapping_released();
            // SAFETY: the entry went, and its reference with it.
            unsafe { memory::release_mapping(object, cause) };
        }
    }
    if let Op::Map { prepaid, .. } = on.op {
        refund(on.target, prepaid);
    }
}

/// The fault of a thread of `process` at `va`, a translation fault of a data
/// access at EL0 (kernel decision lazy, 2026-12-21): true when the page lies
/// in a mapping of a lazy object whose access allows a touch and the touch
/// now has its page, so the instruction runs again. The page that has no
/// frame takes one and is charged to the quota of the process, which is the
/// object's payer: NO_MEMORY from the quota stops the work, and the fault
/// goes its usual way, to the entry of the thread or the end of the process;
/// so does a fault outside any lazy mapping, in a mapping a long call
/// works on, or in a mapping with no access. The page is mapped with the
/// access of its mapping, and the tables it takes are charged to the
/// process; a page that another thread mapped meanwhile is as good. In one
/// section under OBJ, constant: a scan of the table, at most 3 frames taken
/// and zeroed (`memory::place`), one page mapped.
pub fn lazy_fault(process: NonNull<Process>, va: u64) -> bool {
    crate::obj::assert_held();
    if check_alive(process).is_err() && !cfg!(feature = "break-lazy-no-alive") {
        crate::testpoint::lazy_refused(false);
        return false;
    }
    // SAFETY: the thread that faulted holds its process, which lives; only
    // the table is read.
    let Some(table) = (unsafe { table(process) }) else {
        return false;
    };
    let Some(index) = table.holding(va) else {
        return false;
    };
    let m = *table.get(index);
    lazy_fault_in(process, m, va)
}

/// `lazy_fault` for the mapping `m` of the living `process`, which holds
/// `va`. Under OBJ, with no walk of the table of mappings.
fn lazy_fault_in(process: NonNull<Process>, m: Mapping<NonNull<Memory>>, va: u64) -> bool {
    if m.is_busy() && !m.is_protecting() && !cfg!(feature = "break-lazy-no-busy") {
        crate::testpoint::lazy_refused(true);
        return false;
    }
    if !memory::is_lazy(m.object) || memory::payer(m.object) != process {
        return false;
    }
    let access = if m.is_protecting() && cfg!(feature = "break-lazy-stale-access") {
        Access::ReadWrite
    } else {
        m.access()
    };
    if access == Access::None && !cfg!(feature = "break-lazy-no-access") {
        return false;
    }
    let page = va & !(PAGE_SIZE - 1);
    if super::translate(process, page as usize).is_some()
        && !cfg!(feature = "break-lazy-charge-twice")
        && !cfg!(feature = "break-lazy-pair-taken")
    {
        // Another thread of the process took this page meanwhile.
        return true;
    }
    let offset = if cfg!(feature = "break-lazy-offset") {
        0
    } else {
        m.offset as usize
    };
    let i = ((page - m.start) >> kcore::PAGE_SHIFT) as usize + offset;
    let mut frame = memory::lazy_frame(m.object, i);
    let charged_now = frame == 0;
    if (frame == 0 || cfg!(feature = "break-lazy-charge-twice"))
        && charge(process, PAGE_SIZE).is_err()
    {
        return false;
    }
    if frame == 0 {
        frame = memory::place(m.object, i);
    }
    memory::note_fault(m.object);
    let mapped = super::map_page(
        process,
        page as usize,
        frame,
        memory::attrs(m.object, access),
    );
    // The break gives the page's charge back when its table did not fit, so that the page keeps
    // its frame and no charge.
    if mapped.is_err() && charged_now && cfg!(feature = "break-lazy-fail-refund") {
        refund(process, PAGE_SIZE);
    }
    mapped.is_ok() || cfg!(feature = "break-lazy-charge-twice")
}

/// Shows page `i` of the lazy object `m`, which `mem_commit` just gave the
/// frame `frame`, where the payer's mappings have it (kernel decision lazy,
/// 2026-12-21): the pages of a stack that is to run with no fault have their
/// descriptors as well as their frames. The mappings a long call works on are
/// left to it (a mem_map maps the pages that have frames, a mem_protect's
/// entry is taken as `lazy_fault` takes it). NO_MEMORY when the quota falls
/// short for a table; the page keeps its frame and its charge. Shows the page
/// in one mapping, the first of those that lack it, and says whether more of
/// them wait (the caller comes again in a section of its own, so that a
/// section holds the tables of one mapping). In a section under OBJ; the walk
/// of the table, at most `PLACED_MAPPINGS` found, one page mapped.
pub fn map_placed(
    process: NonNull<Process>,
    m: NonNull<Memory>,
    i: usize,
    frame: u64,
) -> Result<bool, Error> {
    crate::obj::assert_held();
    // SAFETY: the caller holds the payer, which lives while a section is held
    // by a call of its thread; only the table is read.
    let Some(table) = (unsafe { table(process) }) else {
        return Ok(false);
    };
    let mut found = [None; PLACED_MAPPINGS];
    let mut n = 0;
    for e in table.iter() {
        let inside = (e.offset as usize..(e.offset + e.pages) as usize).contains(&i);
        if e.object == m && inside && (!e.is_busy() || e.is_protecting()) && n < found.len() {
            found[n] = Some(*e);
            n += 1;
        }
    }
    let mut mapped = false;
    for e in found.into_iter().flatten() {
        let at = e.start as usize + ((i - e.offset as usize) << kcore::PAGE_SHIFT);
        if e.access() == Access::None || super::translate(process, at).is_some() {
            continue;
        }
        if mapped {
            return Ok(true);
        }
        super::map_page(process, at, frame, memory::attrs(m, e.access()))?;
        mapped = true;
    }
    Ok(false)
}

/// Mappings of one object `map_placed` shows a page in at most.
const PLACED_MAPPINGS: usize = 4;

/// A device window among the mappings of a process.
#[derive(Clone, Copy)]
pub struct Window {
    pub va: u64,
    pub pa: u64,
    pub len: u64,
    /// The rights of the handle it was mapped through.
    pub rights: Rights,
}

/// The device windows among the mappings of `process`, which the caller
/// holds (spec 7.9): the report of an SError names them. Up to
/// abi::MAX_MAPPINGS entries, each O(1). Takes no lock: while another CPU
/// changes the table or frees an object of it, an entry may be stale.
pub fn windows(process: NonNull<Process>) -> impl Iterator<Item = Window> {
    // SAFETY: the caller holds a reference to the process; only the table
    // is read.
    let table = unsafe { table(process) };
    table.into_iter().flat_map(|t| t.iter()).filter_map(|m| {
        let base = memory::window_base(m.object)?;
        Some(Window {
            va: m.start,
            pa: base + u64::from(m.offset) * PAGE_SIZE,
            len: u64::from(m.pages) * PAGE_SIZE,
            rights: m.rights,
        })
    })
}

/// Whether `process`, which the caller holds, has a device window mapped:
/// the question of a system call, which reads no frame of the windows. Up to
/// abi::MAX_MAPPINGS entries, each O(1). Inline: the walk stays in the
/// section of its caller, where `wcet bound` sees the lock it holds.
#[inline(always)]
pub fn has_device_window(process: NonNull<Process>) -> bool {
    // SAFETY: the caller holds a reference to the process; only the table
    // is read.
    let table = unsafe { table(process) };
    table.is_some_and(|t| t.iter().any(|m| memory::is_window(m.object)))
}

/// How many device windows `process`, which the caller holds, has mapped.
pub fn device_windows(process: NonNull<Process>) -> usize {
    windows(process).count()
}

/// The entries of the table of mappings a portion of the stage Mappings
/// takes, in one section under OBJ.
pub const MAPPINGS_PORTION: usize = 16;

/// A portion of the stage Mappings (spec 7.7): up to MAPPINGS_PORTION
/// entries of the table, busy or not, leave it, each letting its reference
/// to the object go at `level`, inside the caller's section; true once the table is
/// empty, which then leaves the process. Its paid page stays in the page log
/// until shell cleanup. The stage Space took the ASID, so no TLB entry maps
/// a frame of an object that goes. Each entry O(1), the table's scan
/// abi::MAX_MAPPINGS slots.
///
/// # Safety
/// `process` is alive and on its stages.
pub(super) unsafe fn release_all(process: NonNull<Process>, level: u8) -> bool {
    let p = process.as_ptr();
    crate::obj::assert_held();
    // The copies of the debugger: no table maps them after the stage Space.
    super::drop_debug_copy(process, level);
    // SAFETY: the caller's promise; only the table and its references are
    // touched, and each entry's reference goes with the entry.
    unsafe {
        let Some(t) = (*p).maps else {
            return true;
        };
        let empty = (*t.as_ptr()).drain(MAPPINGS_PORTION, |m| {
            memory::release_mapping(m.object, level)
        });
        if empty {
            // The table owns one paid page; PageLog returns it with the shell.
            (*p).maps = None;
        }
        empty
    }
}
