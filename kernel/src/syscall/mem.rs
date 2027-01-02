// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls of memory objects (spec 7, 11): mem_create, mem_map, mem_unmap and mem_protect, long calls in portions.

use super::{Args, Values, caller, cause, lookup, objects, restart, run_portions, set_result};
use crate::arch::timer as clock;
use crate::memory::{self, Memory};
use crate::object::Object;
use crate::process::{self, BUFFERS_NOW, Change, Frames};
use crate::thread::{self, Long, Thread};
use crate::{arch, cleanup, sched};
use abi::{Call, DMA_MEMORY_RIGHTS, Error, Handle, LAZY_MEMORY_RIGHTS, MEMORY_RIGHTS, Rights};
use core::ptr::NonNull;
use kcore::PAGE_SIZE;
use kcore::args::{
    MemoryKind, access_arg, commit_range_arg, memory_kind_arg, memory_size_arg, protect_access_arg,
    range_arg,
};
use kcore::maps::Mapping;

/// mem_create(x0 size, x1 flags, x2 resource): a memory object of `size`
/// bytes, whole pages from one page to abi::MAX_MEMORY, whose frames the
/// kernel takes and zeroes at once, in portions (spec 7.3, 7.7); x1
/// returns a handle to it with abi::MEMORY_RIGHTS once it is whole. With
/// abi::MEM_CONTIGUOUS the object is one block of the frame allocator,
/// whose frames are also cleaned out of the data cache, x2 names a system
/// resource with DEVICE, the handle carries abi::DMA_MEMORY_RIGHTS and x2
/// returns the block's physical address; with abi::MEM_UNCACHED as well
/// its mappings are Normal Non-cacheable. With abi::MEM_CLEANED alone the
/// pages lie anywhere, each zeroed, then cleaned and invalidated out of the
/// data cache, memory::CLEANED_PORTION a portion, and the handle carries
/// abi::DMA_MEMORY_RIGHTS; x2 is not read. The checks in the order of spec
/// 11: the size, then the flags, an unknown bit, MEM_UNCACHED alone, or a
/// contiguous size other than a power of two of pages up to
/// abi::MAX_CONTIGUOUS_PAGES (INVALID_ARGS); x2 with MEM_CONTIGUOUS alone
/// (BAD_HANDLE, WRONG_TYPE, ACCESS_DENIED without DEVICE); then the
/// resources in the order the call takes them: room in the caller's table
/// (LIMIT_REACHED) and a chunk for it (NO_MEMORY;
/// process::reserve_handles), a place in the caller's pool of memory
/// objects, whose page the caller's quota pays for when the pool grows,
/// and the object's budget, its pages and the nodes of their list, from
/// the caller's quota at once (NO_MEMORY; memory::create), and for a
/// contiguous object its block (NO_MEMORY; memory::create_contiguous). A
/// call that fails there changes nothing but a chunk of the table or a page
/// of the pool, which stay the caller's. Then the portions (`make`); the
/// call writes its own result. With abi::MEM_LAZY alone the object takes
/// no frame but the nodes of its list, which the caller's quota pays for at
/// once (`memory::create_lazy`); its handle carries abi::LAZY_MEMORY_RIGHTS
/// and the object is whole at once, so the first portion of `make` ends the
/// call.
pub(super) fn mem_create(thread: NonNull<Thread>, a: &Args) {
    let entry = clock::now();
    let made = objects(|| {
        memory_size_arg(a[0]).and_then(|pages| {
            let kind = memory_kind_arg(a[1], pages)?;
            if matches!(kind, MemoryKind::Contiguous { .. }) {
                lookup(thread, a[2], Rights::DEVICE, Object::resource)?;
            }
            process::reserve_handles(caller(thread), 1)?;
            match kind {
                MemoryKind::Pages { cleaned } => {
                    memory::create_pages(caller(thread), pages, cleaned)
                }
                MemoryKind::Lazy => memory::create_lazy(caller(thread), pages),
                MemoryKind::Contiguous { order, uncached } => {
                    memory::create_contiguous(caller(thread), order, uncached)
                }
            }
        })
    });
    match made {
        Ok(m) => {
            thread::begin_long(thread, Long::Create(m));
            // The checks and the making of the object were this entry's
            // section: the interrupt is polled before the first portion, which
            // takes OBJ again (one take between two polls).
            cleanup::count_portion(entry);
            sched::entry_polled();
            if arch::irq_pending() {
                return restart(thread);
            }
            sched::entry_started();
            make(thread, m, clock::now())
        }
        Err(e) => set_result(thread, Err(e)),
    }
}

/// The portions of the mem_create of `thread` for `m`, which the thread's
/// long call holds (spec 7.7), from `entry`, the counter when the kernel
/// took the call: each takes up to memory::CREATE_PORTION pages. Each
/// stretch between two polls for interrupts counts toward the longest
/// portion (KERNEL_STATS x5): the first with the checks of its entry, the
/// last with the handle and the end of the call. After a portion that
/// leaves pages, with an interrupt pending the call starts over at its
/// `svc` (`restart`), and its next entry comes back here; otherwise the
/// next portion follows. Once the object is whole its handle goes into the
/// caller's table, where the first entry made room; when other threads of
/// the process took the room meanwhile, the call fails with LIMIT_REACHED
/// or NO_MEMORY, the only error that comes late, and the object goes at
/// the caller's priority.
#[inline(never)]
pub(super) fn make(thread: NonNull<Thread>, m: NonNull<Memory>, entry: u64) {
    // A portion fills the object (one section for its frames); once it is
    // whole, the stretch after the next poll puts its handle in the table.
    let Some((_, start)) = run_portions(thread, entry, || {
        crate::obj::serving(crate::obj::call_kind(Call::MemCreate.number()));
        if memory::is_whole(m) {
            Ok(true)
        } else {
            memory::fill(m);
            Ok(false)
        }
    }) else {
        return;
    };
    thread::end_long(thread);
    let _section = crate::obj::lock();
    let base = memory::contiguous_base(m);
    // A device writes past the instruction cache and past the rule of write
    // or execute, so memory made for one has no MAP_EXEC.
    let for_device =
        base.is_some() || (memory::is_cleaned(m) && !cfg!(feature = "break-cleaned-exec"));
    let rights = if for_device {
        DMA_MEMORY_RIGHTS
    } else if memory::is_lazy(m) && !cfg!(feature = "break-lazy-rights") {
        LAZY_MEMORY_RIGHTS
    } else {
        MEMORY_RIGHTS
    };
    let h = process::insert_handle(caller(thread), Object::Memory(m), rights);
    // SAFETY: the reference `create` handed out, which the long call held,
    // goes; the handle, if it went in, holds the object, and without it
    // the object goes.
    unsafe { memory::release(m, cause(thread)) };
    set_result(
        thread,
        h.map(|h| match base {
            Some(pa) => Values::new(&[h.0, pa]),
            None => Values::new(&[h.0]),
        }),
    );
    cleanup::count_portion(start);
}

/// mem_map(x0 process with MANAGE, x1 memory object, x2 offset, x3 length,
/// x4 address, x5 access): shows `length` bytes of the object from byte
/// `offset` at `address` of the process, with access R, RW or RX
/// (abi::Access, spec 7.4); only x0 returns. The checks in the order of
/// spec 11: the values, the offset, the length and the address whole
/// pages, the length not 0, the range in the lower half, and the access
/// (INVALID_ARGS); x0 (BAD_HANDLE, WRONG_TYPE, ACCESS_DENIED without
/// MANAGE), x1 (BAD_HANDLE, WRONG_TYPE, ACCESS_DENIED without MAP_READ, or
/// MAP_WRITE for W, or MAP_EXEC for X); the process lives (BAD_STATE); the
/// range lies in the object and touches no mapping of the process and no
/// message buffer of its threads (INVALID_ARGS, process::check_free; with
/// more than process::BUFFERS_NOW threads the buffers are looked at in the
/// section after the one that makes the entry, process::step_change, and
/// another call that meets the entry meanwhile gets its refusal, though this
/// call may then end with INVALID_ARGS); then
/// the resources, which the process pays for whoever calls: a place in its
/// table of mappings (LIMIT_REACHED), the block of the table and the most
/// tables the range may take (NO_MEMORY, process::reserve_mapping and fund_mapping). A call
/// that fails changes nothing but the block. Then the portions
/// (`portions`), which never fail but for a process that ends meanwhile;
/// the entry records the rights of x1 to map, which bound its mem_protect.
pub(super) fn change_map(thread: NonNull<Thread>, a: &Args) {
    let entry = clock::now();
    // One section for the checks, and the range is taken with a busy entry
    // in it: no mapping and no buffer of another call joins it after the
    // checks, so they are made once (maps::reserve_mapping). The page of the
    // table of a process that has none is made in it, after the checks that
    // need no table (and no mapping stands in a process with no table, so
    // the checks that come after it cannot fail). The tables the range may
    // take are paid for by the first portion, which follows a poll for an
    // interrupt (maps::step_change).
    #[cfg(feature = "window-probe")]
    crate::window::map_begins();
    let first = objects(|| {
        let on = map_reserve(thread, a)?;
        Ok((on, process::exec_frames(&on)))
    });
    #[cfg(feature = "window-probe")]
    {
        crate::window::map_gap();
        crate::window::map_ends();
    }
    begin(thread, entry, first)
}

/// What mem_map's first section looks up, before and after the table: the
/// process, the object, the rights it gives, and the pages, after the
/// checks of the values, the handles, the state of the process and the
/// range in the object.
fn map_lookups(
    thread: NonNull<Thread>,
    a: &Args,
) -> Result<
    (
        NonNull<crate::process::Process>,
        NonNull<Memory>,
        Rights,
        u64,
    ),
    Error,
> {
    let pages = range_arg(a[4], a[3])?;
    if !a[2].is_multiple_of(PAGE_SIZE) {
        return Err(Error::InvalidArgs);
    }
    let access = access_arg(a[5])?;
    let target = lookup(thread, a[0], Rights::MANAGE, Object::process)?;
    // SAFETY: the calling thread holds its process.
    let (m, rights) = unsafe { caller(thread).as_ref() }.lookup_with_rights(
        Handle(a[1]),
        access.rights(),
        Object::memory,
    )?;
    process::check_alive(target)?;
    // A lazy object shows its pages for writing only in the address space of
    // the process that pays for them, so that a touch is charged to the one
    // whose program makes it; another process maps it read-only (the child of
    // a fork reads the parent's stacks that way): the pages that have frames
    // show, and a touch of any other faults there, since `lazy_fault` takes a
    // frame for the payer alone (abi::MEM_LAZY).
    if memory::is_lazy(m)
        && memory::payer(m) != target
        && access != abi::Access::Read
        && !cfg!(feature = "break-lazy-foreign-map")
    {
        return Err(Error::InvalidArgs);
    }
    let size = memory::pages(m) as u64 * PAGE_SIZE;
    if a[2].checked_add(a[3]).is_none_or(|end| end > size) {
        return Err(Error::InvalidArgs);
    }
    Ok((target, m, rights, pages))
}

/// The first section of mem_map: everything up to the range touching no
/// mapping and no message buffer (INVALID_ARGS), then the entry, busy
/// (LIMIT_REACHED).
fn map_reserve(thread: NonNull<Thread>, a: &Args) -> Result<Change, Error> {
    let (target, m, rights, pages) = map_lookups(thread, a)?;
    // A process of few threads has its buffers looked at here, before the
    // entry is made. One of many has them looked at in the section after
    // this (`process::step_change`), which the entry's range makes safe, and
    // a call that fails here for want of room looks first, so that the
    // buffer that overlaps is the error it was.
    let now = cfg!(feature = "break-map-one-section") || process::threads(target) <= BUFFERS_NOW;
    if now {
        process::check_buffers(target, a[4], pages)?;
    }
    let access = access_arg(a[5])?;
    let map = Rights::MAP_READ | Rights::MAP_WRITE | Rights::MAP_EXEC;
    let offset = (a[2] / PAGE_SIZE) as u32;
    // A lazy object in the space of another process than its payer is read
    // alone, whatever the handle allows: a mem_protect of the mapping could
    // not make it writable then (the payer's frames are not that process's).
    let kept = if memory::is_lazy(m) && memory::payer(m) != target {
        Rights::MAP_READ
    } else {
        Rights(rights.0 & map.0)
    };
    let mapping = Mapping::new(a[4], pages as u32, offset, m, kept);
    let on = match process::reserve_mapping(target, mapping, access, now) {
        Ok(on) => on,
        Err(e @ (Error::LimitReached | Error::NoMemory)) if !now => {
            process::check_buffers(target, a[4], pages)?;
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    process::retain(target);
    Ok(on)
}

/// mem_unmap(x0 process with MANAGE, x1 address, x2 length): the pages of
/// that range, inside one mapping of the process, go with their TLB
/// entries, and the mapping keeps the pages on either side (spec 7.4); only
/// x0 returns. The checks in the order of spec
/// 11: the values, the address and the length whole pages, the length not
/// 0, the range in the lower half (INVALID_ARGS); x0 (BAD_HANDLE,
/// WRONG_TYPE, ACCESS_DENIED without MANAGE); the process lives
/// (BAD_STATE); one mapping holds the whole range, and the page of a
/// message buffer is no mapping (INVALID_ARGS); no long call works on it
/// (BAD_STATE); the table has the places for the edges the range leaves,
/// each a new entry (LIMIT_REACHED). Then the first entry cuts the mapping
/// and the portions unmap the range, a stretch of it at a time; the
/// reference of its entry to the object goes at the end, after the last
/// `dsb ish`.
pub(super) fn mem_unmap(thread: NonNull<Thread>, a: &Args) -> Result<Change, Error> {
    let pages = range_arg(a[1], a[2])?;
    let target = lookup(thread, a[0], Rights::MANAGE, Object::process)?;
    process::check_alive(target)?;
    let on = process::begin_unmap(target, a[1], pages)?;
    process::retain(target);
    Ok(on)
}

/// mem_protect(x0 process with MANAGE, x1 address, x2 length, x3 access):
/// the pages of that range, inside one mapping of the process, get access
/// None, R, RW or RX (spec 7.4); only x0 returns. The checks in the order
/// of spec 11: the range as mem_unmap takes it and the access
/// (INVALID_ARGS); x0 (BAD_HANDLE, WRONG_TYPE, ACCESS_DENIED without
/// MANAGE); the process lives (BAD_STATE); one mapping holds the whole
/// range (INVALID_ARGS), no long call works on it (BAD_STATE), the access
/// needs no right the mapping was not made with (ACCESS_DENIED), and the
/// table has the places for the edges the range leaves, each a new entry
/// (LIMIT_REACHED). Then the first entry cuts the mapping and the portions
/// change the range.
pub(super) fn mem_protect(thread: NonNull<Thread>, a: &Args) -> Result<Change, Error> {
    let pages = range_arg(a[1], a[2])?;
    let access = protect_access_arg(a[3])?;
    let target = lookup(thread, a[0], Rights::MANAGE, Object::process)?;
    process::check_alive(target)?;
    let on = process::begin_protect(target, a[1], pages, access)?;
    process::retain(target);
    Ok(on)
}

/// The first entry of mem_unmap or mem_protect, whose checks and resources
/// are `first`'s, in one section: a call that passed them begins its long
/// call, and one that failed writes the error.
pub(super) fn change(
    thread: NonNull<Thread>,
    a: &Args,
    first: fn(NonNull<Thread>, &Args) -> Result<Change, Error>,
) {
    let entry = clock::now();
    begin(
        thread,
        entry,
        objects(|| {
            let on = first(thread, a)?;
            Ok((on, process::exec_frames(&on)))
        }),
    )
}

/// What a change does after the section of its checks (`change`,
/// `change_map`): the long call begins, the instruction cache is made
/// coherent with the frames of the first portion if its pages become
/// executable (`sync_next`), the interrupt is polled, and the first portion
/// follows, which takes OBJ once. The checks were this entry's stretch.
fn begin(thread: NonNull<Thread>, entry: u64, first: Result<(Change, Option<Frames>), Error>) {
    match first {
        Ok((on, next)) => {
            thread::begin_long(thread, Long::Change(on));
            let ready = sync_next(on.target, next);
            cleanup::count_portion(entry);
            sched::entry_polled();
            if arch::irq_pending() {
                return restart(thread);
            }
            sched::entry_started();
            portions(thread, on, clock::now(), ready)
        }
        Err(e) => set_result(thread, Err(e)),
    }
}

/// The instruction cache is made coherent with the frames of the next
/// portion, `next`, read in the section before, outside any section (the
/// frames are the object's, which no table maps yet, so cache maintenance
/// on them changes no link; obj.rs, rule 3). They go on to the portion,
/// which maps them in its section and looks at the life of the process
/// there.
fn sync_next(target: NonNull<crate::process::Process>, next: Option<Frames>) -> Option<Frames> {
    let (n, frames) = next.as_ref()?;
    arch::cache::sync_icache_frames(&frames[..*n]);
    #[cfg(feature = "window-probe")]
    crate::window::exec_gap(target);
    #[cfg(not(feature = "window-probe"))]
    let _ = target;
    next
}

/// The portions of the change of a mapping `long` of `thread` (spec 7.7),
/// each up to process::PORTION pages or process::EXEC_PORTION with
/// execution, from `entry`, the counter when the kernel took the call.
/// Each stretch between two polls for interrupts counts toward the longest
/// portion (KERNEL_STATS x5): the first with the checks of its entry, the
/// last with the end of the call. A portion is one section: the life of the
/// process is looked at, the pages are changed, and the section also reads
/// the frames of the portion after it when those pages become executable;
/// their instruction cache is made coherent outside it, before the poll.
/// After a portion that leaves pages, with an interrupt pending the call
/// starts over at its `svc` (`restart`), and its next entry comes back
/// here with the frames read again in its section; otherwise the next
/// portion follows. The last portion ends the call in its section with 0
/// (process::finish_change); a process that ended meanwhile ends it with
/// BAD_STATE (process::abandon_change). Either way the call's reference to
/// the process goes, at the caller's priority.
#[inline(never)]
pub(super) fn portions(
    thread: NonNull<Thread>,
    mut on: Change,
    entry: u64,
    mut ready: Option<Frames>,
) {
    let Some((_, start)) = run_portions(thread, entry, || {
        // A section a call takes after its first names its kind again: the
        // end of the one before cleared the name, and an unnamed section
        // counts toward no bound (obj::serving).
        crate::obj::serving(crate::obj::call_kind(on.call().number()));
        let section = crate::obj::lock();
        let step = process::step_change(&mut on, process::frames_of(&ready.take()));
        match step {
            Ok(false) => {
                thread::update_long(thread, Long::Change(on));
                let next = process::exec_frames(&on);
                drop(section);
                ready = sync_next(on.target, next);
            }
            done => end_change(thread, on, done.map(|_| ())),
        }
        step
    }) else {
        return;
    };
    cleanup::count_portion(start);
}

/// The end of the call in the section of its last portion: the long call
/// ends, the entry is finished or given up, the call's reference to the
/// process goes, and the result is written.
fn end_change(thread: NonNull<Thread>, on: Change, result: Result<(), Error>) {
    thread::end_long(thread);
    // SAFETY: the call is over, and its reference to the process goes last.
    unsafe {
        match result {
            Ok(()) => process::finish_change(on, cause(thread)),
            Err(_) => process::abandon_change(on, cause(thread)),
        }
        process::release(on.target, cause(thread));
    }
    set_result(thread, result.map(|()| Values::none()));
}

/// mem_commit(x0 lazy memory object with MAP_WRITE, x1 offset, x2 length):
/// takes the frames of the pages of the range that have none yet, now, as
/// abi::Call::MemCommit says (kernel decision lazy, 2026-12-21); only x0
/// returns. The checks in the order of spec 11: the range, whole pages
/// inside the object (INVALID_ARGS; the object's size is known after the
/// lookup, so a range is checked there), x0 (BAD_HANDLE, WRONG_TYPE,
/// ACCESS_DENIED without MAP_WRITE), an object that is not lazy or that
/// another process pays for (INVALID_ARGS); then the price of the whole
/// range is charged to the caller's quota (NO_MEMORY, nothing taken). The
/// portions (`commit_portions`) take one page's frame each, scanning the
/// pages that have theirs; the price of those goes back at the end.
pub(super) fn mem_commit(thread: NonNull<Thread>, a: &Args) {
    let entry = clock::now();
    let started = objects(|| {
        let m = lookup(thread, a[0], Rights::MAP_WRITE, Object::memory)?;
        if !memory::is_lazy(m) || memory::payer(m) != caller(thread) {
            return Err(Error::InvalidArgs);
        }
        let (first, count) = commit_range_arg(a[1], a[2], memory::pages(m))?;
        process::charge(memory::payer(m), count as u64 * PAGE_SIZE)?;
        // The call's reference to the object, which the thread's end gives
        // back (thread::drop_long).
        memory::retain(m);
        Ok(Long::Commit {
            object: m,
            next: first as u32,
            end: (first + count) as u32,
            skipped: 0,
            pending: 0,
        })
    });
    match started {
        Ok(long) => {
            thread::begin_long(thread, long);
            cleanup::count_portion(entry);
            sched::entry_polled();
            if arch::irq_pending() {
                return restart(thread);
            }
            sched::entry_started();
            commit_portions(thread, long, clock::now())
        }
        Err(e) => set_result(thread, Err(e)),
    }
}

/// The portions of the mem_commit of `thread`, which its long call holds
/// (`Long::Commit`), from `entry`: each, one section, takes the frame of one
/// page of the range that has none (`memory::commit_step`). The last ends
/// the call in its section: the reference to the object goes, and the price
/// of the pages that had their frames goes back to the quota. Each stretch
/// between two polls counts toward the longest portion (KERNEL_STATS x5).
#[inline(never)]
pub(super) fn commit_portions(thread: NonNull<Thread>, long: Long, entry: u64) {
    let Long::Commit {
        object,
        mut next,
        end,
        mut skipped,
        mut pending,
    } = long
    else {
        unreachable!("the portions of a mem_commit hold its long call");
    };
    let Some((_, start)) = run_portions(thread, entry, || {
        crate::obj::serving(crate::obj::CALL_MEM_COMMIT);
        let section = crate::obj::lock();
        // A portion takes the frame of one page, or shows the page that took
        // its frame in one more of the payer's mappings: the descriptors come
        // one mapping a portion, so that the section holds at most 3 frames
        // and the tables of one mapping (3 more), whatever the payer maps.
        let step = if pending != 0 {
            let i = pending as usize - 1;
            Some((i, memory::lazy_frame(object, i)))
        } else {
            memory::commit_step(object, &mut next, end, &mut skipped)
        };
        // The page that took its frame gets its descriptor where the payer
        // maps it, so that the thread that locked it never enters the kernel
        // for it. A quota short for a table ends the call.
        if let Some((i, frame)) = step {
            match process::map_placed(memory::payer(object), object, i, frame) {
                Ok(more) => pending = if more { i as u32 + 1 } else { 0 },
                Err(e) => {
                    thread::end_long(thread);
                    process::refund(
                        memory::payer(object),
                        u64::from(end - next + skipped) * PAGE_SIZE,
                    );
                    // SAFETY: the reference the call took goes with its end.
                    unsafe { memory::release(object, cause(thread)) };
                    set_result(thread, Err(e));
                    return Ok(true);
                }
            }
        }
        if next < end || pending != 0 {
            thread::update_long(
                thread,
                Long::Commit {
                    object,
                    next,
                    end,
                    skipped,
                    pending,
                },
            );
            drop(section);
            return Ok(false);
        }
        thread::end_long(thread);
        process::refund(memory::payer(object), u64::from(skipped) * PAGE_SIZE);
        // SAFETY: the reference the call took goes with its end.
        unsafe { memory::release(object, cause(thread)) };
        set_result(thread, Ok(Values::none()));
        Ok(true)
    }) else {
        return;
    };
    cleanup::count_portion(start);
}
