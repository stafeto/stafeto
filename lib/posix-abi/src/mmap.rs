// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The program's mappings (POSIX `mmap`, `munmap`, `mprotect`, `madvise`,
//! `mlock`; spec 2, 3.4): small anonymous private mappings are pages of the
//! heap, which lose their access when unmapped (#187), and a large one
//! (64 KiB or more) has a memory object of its own that `mem_unmap`
//! returns. A range across several pieces of the memory map is walked one
//! piece at a time (`State::protect`, `State::unmap`).

use crate::allocation::{LIMIT_AS, LIMIT_DATA, Source, State, heap};
use crate::constants::*;
use core::sync::atomic::{AtomicBool, Ordering};
use posix_map::space::State as Page;
use rt::abi::Access;

const PAGE: usize = 4096;
/// The size from which a mapping has an object of its own (256 KiB). A
/// smaller one is pages of the heap: the table of the kernel holds 128
/// mappings, and 62 threads with stacks of 64 KiB must fit in it.
const OWN_FROM: usize = 64;

pub const PROT_NONE: i32 = 0;
pub const PROT_READ: i32 = 1;
pub const PROT_WRITE: i32 = 2;
pub const PROT_EXEC: i32 = 4;
pub const MAP_SHARED: i32 = 1;
pub const MAP_PRIVATE: i32 = 2;
pub const MAP_FIXED: i32 = 0x10;
pub const MAP_ANONYMOUS: i32 = 0x20;

/// The access `prot` asks for: write means read too, and code means read
/// too. Write together with code is ENOTSUP: no page is writable and
/// executable at once (the kernel has no such access, and SCTLR_EL1.WXN
/// forbids it).
fn access_of(prot: i32) -> Result<Access, i32> {
    if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
        return Err(EINVAL);
    }
    if prot & PROT_EXEC != 0 {
        if prot & PROT_WRITE != 0 {
            return Err(ENOTSUP);
        }
        return Ok(Access::ReadExec);
    }
    Ok(match prot & (PROT_READ | PROT_WRITE) {
        0 => Access::None,
        PROT_READ => Access::Read,
        _ => Access::ReadWrite,
    })
}

/// The pages of the range as `(state, first, pages)` runs of the room
/// (pages outside it are left out).
fn runs(state: &State, address: usize, pages: usize, mut f: impl FnMut(Page, usize, usize)) {
    let mut at = address;
    let end = address + pages * PAGE;
    while at < end {
        let Some(page) = state.space.get(at) else {
            at += PAGE;
            continue;
        };
        let mut to = at + PAGE;
        while to < end && state.space.get(to) == Some(page) {
            to += PAGE;
        }
        f(page, at, (to - at) / PAGE);
        at = to;
    }
}

fn whole_pages(len: usize) -> Result<usize, i32> {
    len.checked_next_multiple_of(PAGE)
        .filter(|&bytes| bytes != 0)
        .map(|bytes| bytes / PAGE)
        .ok_or(EINVAL)
}

/// Gives back the pages of the program's mappings in the range: those of
/// the heap lose their access, those of an object of their own are
/// unmapped. Pages in no mapping are left alone.
fn release(state: &mut State, address: usize, pages: usize) -> Result<(), i32> {
    // The middle of a mapping of a memfd needs a place in the table for its second half; with
    // none free nothing is released (as Linux refuses a split past max_map_count).
    if !state.memfd.can_forget(address, pages) {
        return Err(ENOMEM);
    }
    // The buffer of the screen goes with the screen's owner only (spec 3,
    // 7.3), and the shared buffer with the network service with the layer.
    if state.map.meets_special(address, pages) {
        return Err(EINVAL);
    }
    // The holes the range touches go first: they are no mapping, and the
    // runs below must not see them.
    state.map.trim_holes(address, pages, |at, count| {
        state.space.set(at, count, Page::Unbacked);
    });
    // The runs first: the calls below change the states.
    let mut list = [(Page::Free, 0usize, 0usize); posix_map::MAX_PIECES * 2];
    let mut n = 0;
    let mut full = false;
    runs(state, address, pages, |page, at, count| {
        if matches!(page, Page::User | Page::Own) {
            if n < list.len() {
                list[n] = (page, at, count);
                n += 1;
            } else {
                full = true;
            }
        }
    });
    if full {
        return Err(ENOMEM);
    }
    for &(page, at, count) in &list[..n] {
        match page {
            Page::User => state.give(at, count),
            _ => {
                state.unmap(at, count)?;
                state.space.set(at, count, Page::Unbacked);
            }
        }
    }
    // The entries of the memfd mappings follow the pages.
    state.memfd.forget(address, pages);
    Ok(())
}

static LIMITS_LOADED: AtomicBool = AtomicBool::new(false);

/// Reads RLIMIT_DATA and RLIMIT_AS from the process service once, outside the
/// heap's lock.
fn load_limits() {
    if LIMITS_LOADED.load(Ordering::Acquire) {
        return;
    }
    // The service starts both at the process's quota, which the kernel
    // enforces on its own; the layer counts only a limit below it.
    let quota = rt::sys::process_memory(crate::allocation::process()).map_or(u64::MAX, |m| m.quota);
    for (resource, cell) in [(2, &LIMIT_DATA), (9, &LIMIT_AS)] {
        if let Ok(limit) = crate::resources::get(resource) {
            cell.store(
                if limit.soft >= quota {
                    u64::MAX
                } else {
                    limit.soft
                },
                Ordering::Relaxed,
            );
        }
    }
    LIMITS_LOADED.store(true, Ordering::Release);
}

/// A child of `fork` reads the limits again: its record in the process
/// service has its own (a place of a grant of quota raises them), and the
/// values and the quota the parent compared them with are not its.
pub(crate) fn forget_limits() {
    LIMITS_LOADED.store(false, Ordering::Release);
}

/// `setrlimit` of RLIMIT_DATA or RLIMIT_AS (Linux's 2 and 9): the soft
/// limit the heap's section checks.
pub(crate) fn set_limit(resource: i32, soft: u64) {
    let cell = if resource == 2 {
        &LIMIT_DATA
    } else {
        &LIMIT_AS
    };
    cell.store(soft, Ordering::Relaxed);
}

/// What a mapping of a file keeps to write its pages back: the pin of the
/// file's description the layer holds for it and the byte of the file the
/// object starts at.
pub use posix_map::Back;

/// The object of a shared mapping of a file: one the process service gave
/// (`existing`, whose first page is the file's first page), or a new one
/// that covers the file from its first page; `offset_pages` is where the
/// mapping starts in it; `back` is the file it writes to.
pub struct FileSource {
    pub existing: Option<rt::handle::Handle<rt::handle::Memory>>,
    pub offset_pages: usize,
    pub back: Back,
    /// The descriptor was open for writing: the program may map the object
    /// writable now or by `mprotect`.
    pub may_write: bool,
    /// The mapping asks for write access: its pages go back to the file.
    pub writable: bool,
}

/// A duplicate of the object that shows the page at `address` and the pages
/// it covers, for the process service (Put, Attach).
pub fn object_at(address: usize) -> Option<(rt::handle::Handle<rt::handle::Memory>, usize)> {
    use rt::abi::Rights;
    let (raw, pages) = heap(|state| {
        let index = state.map.find(address)?;
        let object = state.map.piece(index).object();
        let pages = state
            .map
            .pieces_of(object)
            .map(|p| p.offset() + p.pages())
            .max()?;
        Some((state.map.object(object).handle.raw(), pages))
    })?;
    let held = rt::handle::Handle::<rt::handle::Memory>::borrowed(raw);
    rt::sys::handle_duplicate(
        &*held,
        Rights::MAP_READ | Rights::MAP_WRITE | Rights::DUPLICATE | Rights::TRANSFER,
    )
    .ok()
    .map(|copy| (copy, pages))
}

/// `mmap`: the address, or an errno. A shared mapping has an object of
/// its own and goes to a forked child as the same pages; a private one is
/// pages of the heap, or an object of its own from 256 KiB. `file` is the
/// object and the file of a shared mapping of a file; the pages are zeros
/// and the caller fills a mapping of a file and then gives it its access
/// (`mprotect`), so `prot` of such a mapping includes PROT_WRITE.
pub fn mmap(
    addr: usize,
    len: usize,
    prot: i32,
    flags: i32,
    file: Option<FileSource>,
) -> Result<usize, i32> {
    let anonymous = file.is_none();
    let made = mmap0(addr, len, prot, flags, file);
    // The stacks of threads that ended hold their frames until a thread is made or ends: at
    // the edge of the quota or of RLIMIT_DATA they go back first, and the call is made once
    // more. A mapping of an object that is there already takes no frames. Inside a critical
    // section (relibc's allocator) the collection, which may wait for services, is the
    // caller's to make once it left the section.
    if made == Err(ENOMEM)
        && anonymous
        && !posix_sync::critical()
        && !cfg!(feature = "break-mmap-ended-stack")
    {
        crate::relibc::collect();
        return mmap0(addr, len, prot, flags, None);
    }
    made
}

fn mmap0(
    addr: usize,
    len: usize,
    prot: i32,
    flags: i32,
    file: Option<FileSource>,
) -> Result<usize, i32> {
    crate::allocation::probe_pause();
    load_limits();
    let access = access_of(prot)?;
    if len == 0 {
        return Err(EINVAL);
    }
    let kind = flags & (MAP_SHARED | MAP_PRIVATE);
    if kind == 0 || kind == (MAP_SHARED | MAP_PRIVATE) {
        return Err(EINVAL);
    }
    let shared = kind == MAP_SHARED;
    // Code in a shared mapping waits for a consumer (spec 2, 3.4).
    if shared && access == Access::ReadExec {
        return Err(ENOTSUP);
    }
    let pages = whole_pages(len)?;
    // Under mlockall(MCL_FUTURE) a mapping is to be locked (EAGAIN past
    // the limit of locked memory).
    crate::resources::future_check((pages * PAGE) as u64)?;
    if flags & MAP_FIXED != 0 {
        forget_past_end(addr, addr.saturating_add(pages * PAGE));
    }
    let fixed = flags & MAP_FIXED != 0;
    if fixed && !addr.is_multiple_of(PAGE) {
        return Err(EINVAL);
    }
    let source = match file.filter(|_| shared) {
        Some(file) => Source {
            existing: file.existing,
            offset: file.offset_pages,
            back: Some(file.back),
            may_write: file.may_write,
            dirty: file.writable,
            wait_key: 0,
            lazy: false,
        },
        None => Source {
            // An anonymous shared object is named for waits by address
            // between the processes that show it by a key of the process
            // service's making, which enters this process as its writer
            // (and a forked child with it); 0 for no key.
            wait_key: if shared {
                crate::shares::anon().unwrap_or(0)
            } else {
                0
            },
            ..Source::anonymous()
        },
    };
    // An object that is there already is mapped as asked at once; a new one
    // is written first (zeros, or the file) and gets its access after.
    // Pages of code have an object of their own, so that they do not cut the
    // heap into pieces of writable and executable pages.
    let code = access == Access::ReadExec;
    let wait_key = source.wait_key;
    let first = if source.existing.is_some() {
        access
    } else {
        Access::ReadWrite
    };
    let made = heap(|state| {
        state.within_data(pages)?;
        let result = if fixed {
            let end = addr.checked_add(pages * PAGE).ok_or(ENOMEM)?;
            if addr < state.space.base() || end > state.space.limit() {
                return Err(ENOMEM);
            }
            release(state, addr, pages)?;
            if !shared && !code && state.space.all(addr, pages, Page::Free) {
                state.take_at(addr, pages).map(|()| {
                    // SAFETY: the heap gave these pages to this caller alone.
                    unsafe { core::ptr::write_bytes(addr as *mut u8, 0, pages * PAGE) };
                    addr
                })
            } else {
                state
                    .make_own(Some(addr), pages, first, shared, source, 0)
                    .map(|(_, at)| at)
            }
        } else if shared || code || pages >= OWN_FROM {
            state
                .make_own(None, pages, first, shared, source, 0)
                .map(|(_, at)| at)
        } else {
            let at = state.take(pages)?;
            // SAFETY: the heap gave these pages to this caller alone.
            unsafe { core::ptr::write_bytes(at as *mut u8, 0, pages * PAGE) };
            Ok(at)
        }?;
        if access != first
            && let Err(error) = state.protect(result, pages, access)
        {
            release(state, result, pages)?;
            return Err(error);
        }
        Ok(result)
    });
    // An object that was not made leaves its entry with the process
    // service, which this process uses no more.
    if made.is_err() && wait_key != 0 {
        crate::shares::detach(wait_key);
    }
    made
}

/// One piece of a mapping of a memfd: the memory object of a part of the file, the first page of
/// the mapping it covers and the first page of the object that shows there.
pub struct PartMap {
    pub handle: Option<rt::handle::Handle<rt::handle::Memory>>,
    /// The first page of the piece, counted from the start of the mapping.
    pub at: usize,
    pub pages: usize,
    /// The first page of the object that shows at `at`.
    pub offset: usize,
}

/// A mapping of `pages` pages of the pieces `parts` of a memfd, with `prot`, at `addr` when
/// `fixed` and else anywhere: the address. The pieces are objects of the file that other
/// processes show too (shared, with no file to write to, so a forked child gets the same pages);
/// `writable` says the program may give them write access with `mprotect`. The pages at and past
/// the page `tail` (the file has no page there) are a mapping with no access, which the caller
/// marks as past the end of the file (`mark_past_end`); `tail` is `pages` when there are none.
/// `free` (with `fixed`) asks for a range nothing maps: ENOMEM otherwise, and nothing is taken
/// from another mapping.
#[allow(clippy::too_many_arguments)]
pub fn memory_parts(
    addr: usize,
    pages: usize,
    prot: i32,
    fixed: bool,
    free: bool,
    writable: bool,
    tail: usize,
    parts: &mut [PartMap],
) -> Result<usize, i32> {
    crate::allocation::probe_pause();
    load_limits();
    let access = access_of(prot)?;
    // Code in a shared mapping waits for a consumer (spec 2, 3.4).
    if access == Access::ReadExec {
        return Err(ENOTSUP);
    }
    if pages == 0 || tail > pages {
        return Err(EINVAL);
    }
    crate::resources::future_check((pages * PAGE) as u64)?;
    if fixed {
        if !addr.is_multiple_of(PAGE) {
            return Err(EINVAL);
        }
        forget_past_end(addr, addr.saturating_add(pages * PAGE));
    }
    // The pieces are made with read access at least; no access is given afterwards.
    let first = if access == Access::None {
        Access::Read
    } else {
        access
    };
    heap(|state| {
        let covered: usize = parts.iter().map(|p| p.pages).sum();
        state.within_data(covered + (pages - tail))?;
        let base = if fixed {
            let end = addr.checked_add(pages * PAGE).ok_or(ENOMEM)?;
            if addr < state.space.base() || end > state.space.limit() {
                return Err(ENOMEM);
            }
            if free {
                let mut clear = true;
                runs(state, addr, pages, |page, _, _| {
                    clear &= page == Page::Unbacked
                });
                let covered: usize = {
                    let mut seen = 0;
                    runs(state, addr, pages, |_, _, count| seen += count);
                    seen
                };
                if !clear || covered != pages {
                    return Err(ENOMEM);
                }
            }
            release(state, addr, pages)?;
            addr
        } else {
            state.find_unbacked(pages, true).ok_or(ENOMEM)?
        };
        let made = (|| {
            for part in parts.iter_mut() {
                let Some(handle) = part.handle.take() else {
                    continue;
                };
                let source = Source {
                    existing: Some(handle),
                    offset: part.offset,
                    back: None,
                    may_write: writable,
                    dirty: false,
                    wait_key: 0,
                    lazy: false,
                };
                state.make_own(
                    Some(base + part.at * PAGE),
                    part.pages,
                    first,
                    true,
                    source,
                    0,
                )?;
            }
            if tail < pages {
                // Pages of an object of their own that nothing may touch: they keep the place
                // of the mapping free of the others.
                state.make_own(
                    Some(base + tail * PAGE),
                    pages - tail,
                    Access::None,
                    false,
                    Source::anonymous(),
                    0,
                )?;
            }
            if access == Access::None && tail > 0 {
                state.protect(base, tail, Access::None)?;
            }
            Ok(())
        })();
        match made {
            Ok(()) => Ok(base),
            Err(error) => {
                let _ = release(state, base, pages);
                Err(error)
            }
        }
    })
}

/// The key, the pages, a copy of the object and the pin (place and
/// generation) of a shared object a forked child joins.
type Attach = (u64, usize, rt::handle::Handle<rt::handle::Memory>, i32, u64);

/// A forked child joins the process service's entries of the shared objects
/// it inherited, so that they live as long as it maps them.
pub(crate) fn attach_shared() {
    use rt::handle::{Handle, Memory};
    let mut found: [Option<Attach>; posix_map::MAX_OBJECTS] =
        [const { None }; posix_map::MAX_OBJECTS];
    heap(|state| {
        let mut n = 0;
        for (index, object) in state.map.objects() {
            let Some(back) = object.back.filter(|b| b.registered) else {
                continue;
            };
            let pages = state
                .map
                .pieces_of(index)
                .map(|p| p.offset() + p.pages())
                .max()
                .unwrap_or(0);
            let held = Handle::<Memory>::borrowed(object.handle.raw());
            let rights =
                rt::abi::Rights::MAP_READ | rt::abi::Rights::DUPLICATE | rt::abi::Rights::TRANSFER;
            if let Ok(copy) = rt::sys::handle_duplicate(&*held, rights | rt::abi::Rights::MAP_WRITE)
                .or_else(|_| rt::sys::handle_duplicate(&*held, rights))
            {
                found[n] = Some((back.key, pages, copy, back.pin, back.pin_generation));
                n += 1;
            }
        }
    });
    for (key, pages, copy, pin, generation) in found.iter().flatten() {
        let pin = posix_fs::PinRef::new(*pin as usize, *generation);
        if crate::shares::grant_pin(pin).is_ok() {
            let _ = crate::shares::attach(*key, *pages, copy);
        }
    }
}

/// A piece of a shared mapping of a file in a range: its address, its
/// pages, the pin the layer holds and the byte of the file it starts at.
#[derive(Clone, Copy)]
pub struct FilePiece {
    pub address: usize,
    pub pages: usize,
    pub pin: posix_fs::PinRef,
    pub offset: u64,
    /// The identity of the file the pin keeps.
    pub key: u64,
    /// The access of the piece now.
    pub access: Access,
}

impl Default for FilePiece {
    fn default() -> Self {
        FilePiece {
            address: 0,
            pages: 0,
            pin: posix_fs::PinRef::default(),
            offset: 0,
            key: 0,
            access: Access::Read,
        }
    }
}

/// The pieces of shared mappings of files in the range, up to `out.len()`:
/// how many. With `dirty` only those of objects the program had writable
/// (what a write back writes); else all (what a refresh reads).
pub fn file_pieces(addr: usize, len: usize, dirty: bool, out: &mut [FilePiece]) -> usize {
    let Ok(pages) = whole_pages(len) else {
        return 0;
    };
    pieces_in(addr, pages, dirty, out)
}

/// As `file_pieces` for every page of the room from `addr` on, for the
/// write back at `exit` and `exec`.
pub fn file_pieces_from(addr: usize, out: &mut [FilePiece]) -> usize {
    let (base, limit) = heap(|state| (state.space.base(), state.space.limit()));
    let from = addr.max(base);
    pieces_in(from, (limit - from) / PAGE, true, out)
}

fn pieces_in(addr: usize, pages: usize, dirty: bool, out: &mut [FilePiece]) -> usize {
    heap(|state| {
        let mut n = 0;
        for (index, from, count) in state.map.walk(addr, pages) {
            let piece = state.map.piece(index);
            let object = state.map.object(piece.object());
            let Some(back) = object.back.filter(|_| object.shared) else {
                continue;
            };
            if dirty && !object.dirty {
                continue;
            }
            if n < out.len() {
                out[n] = FilePiece {
                    address: from,
                    pages: count,
                    pin: posix_fs::PinRef::new(back.pin as usize, back.pin_generation),
                    offset: back.offset()
                        + ((piece.offset() + (from - piece.address) / PAGE) * PAGE) as u64,
                    key: back.key,
                    access: piece.access(),
                };
                n += 1;
            }
        }
        n
    })
}

/// The pins and keys of the files whose shared mappings `munmap` took since
/// the last call, up to `out.len()`: how many. The caller gives back the
/// pins and tells the process service of the keys.
pub fn closed_files(out: &mut [crate::allocation::Closed]) -> usize {
    if !crate::allocation::closed_pending() {
        return 0;
    }
    heap(|state| state.take_closed(out))
}

/// The stack of a thread (`pthread_create`): an object of its own of `size`
/// bytes, writable, with `guard` bytes of hole just below it: pages of the
/// room that no mapping, no later `mmap` and no entry of the kernel's table
/// takes, so that a stack that overflows faults there and the guard costs
/// no memory and no place in the table. Returns the lowest address of the
/// stack. `munmap` of the stack with its guard (from the address `guard`
/// bytes below, `size + guard` bytes) gives both back.
pub fn stack_map(size: usize, guard: usize) -> Result<usize, i32> {
    load_limits();
    if size == 0 || !size.is_multiple_of(PAGE) || !guard.is_multiple_of(PAGE) {
        return Err(EINVAL);
    }
    let (pages, hole) = (size / PAGE, guard / PAGE);
    if hole > posix_map::space::ROOM_PAGES {
        return Err(ENOMEM);
    }
    crate::resources::future_check(size as u64)?;
    // The pages of a stack take their frames at the first touch, but the top
    // STACK_HOT_PAGES, which the thread's first frames use, and the whole
    // stack of a thread that is to meet its deadlines with no fault: under
    // `mlockall(MCL_FUTURE)` and with an explicit SCHED_FIFO or SCHED_RR
    // policy in the attributes (kernel decision lazy, 2026-12-21).
    let realtime = !cfg!(feature = "break-realtime-lazy") && crate::sched::next_is_realtime();
    let whole = crate::resources::locked_future() || realtime;
    if whole && !cfg!(feature = "break-lock-ended-stack") {
        // The stacks of threads that ended give their frames back first.
        crate::relibc::collect();
    }
    let hot = if cfg!(feature = "break-stack-top-cold") {
        0
    } else if whole {
        pages
    } else {
        pages.min(STACK_HOT_PAGES)
    };
    let lazy = match rt::sys::mem_create_lazy(size as u64) {
        Ok(object) => Some(object),
        // A kernel that does not know the flag: the stack takes its frames at once.
        Err(rt::abi::Error::InvalidArgs) => None,
        Err(_) => return Err(ENOMEM),
    };
    heap(|state| {
        // RLIMIT_DATA counts the pages that have their frames; the whole of
        // the stack counts in the address space (`make_own`).
        state.within_data(if lazy.is_some() { hot } else { pages })?;
        let Some(object) = lazy else {
            return state
                .make_own(
                    None,
                    pages,
                    Access::ReadWrite,
                    false,
                    Source::anonymous(),
                    hole,
                )
                .map(|(_, at)| at);
        };
        let source = Source {
            existing: Some(object),
            lazy: true,
            ..Source::anonymous()
        };
        state.lazy_room = true;
        let made = state.make_own(None, pages, Access::ReadWrite, false, source, hole);
        state.lazy_room = false;
        let (index, at) = made?;
        let first = (pages - hot) * PAGE;
        if hot > 0
            && rt::sys::mem_commit(
                &state.map.object(index).handle,
                first as u64,
                (hot * PAGE) as u64,
            )
            .is_err()
        {
            let _ = state.unmap(at, pages);
            state.space.set(at, pages, Page::Unbacked);
            return Err(ENOMEM);
        }
        Ok(at)
    })
}

/// Pages of a lazy stack that take their frames when it is made: 64 KiB.
const STACK_HOT_PAGES: usize = 16;

#[cfg(feature = "change-probe")]
pub mod exec_watermark {
    use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    pub(super) static BASE: AtomicUsize = AtomicUsize::new(0);
    pub static DEPTH: AtomicUsize = AtomicUsize::new(0);
    pub static ENTRIES: AtomicUsize = AtomicUsize::new(0);

    pub(crate) fn entry(frame: &rt::upcall::Context) {
        let base = BASE.load(Relaxed);
        if base != 0 && (frame.sp as usize).wrapping_sub(base) < super::EXEC_PAGES * super::PAGE {
            let at = core::ptr::from_ref(frame) as usize;
            assert!(
                at.wrapping_sub(base) < super::EXEC_PAGES * super::PAGE,
                "entry outside private exec stack"
            );
            ENTRIES.fetch_add(1, Relaxed);
        }
    }
}

const EXEC_PAGES: usize = 16;

/// Exec has masked signals and stopped the other threads. Use the private
/// mmap path with a dedicated object and a guard below it. On failure the
/// caller is back on its original stack before the object is released.
#[inline(never)]
pub(crate) fn on_exec_stack(body: impl FnOnce() -> i32) -> i32 {
    const PAGES: usize = EXEC_PAGES;
    load_limits();
    if crate::resources::future_check((PAGES * PAGE) as u64).is_err() {
        return ENOMEM;
    }
    let Ok((_, at)) = heap(|state| {
        state.within_data(PAGES)?;
        state.make_own(
            None,
            PAGES,
            Access::ReadWrite,
            false,
            Source::anonymous(),
            1,
        )
    }) else {
        return ENOMEM;
    };
    let mut error = ENOMEM;
    let alternate = crate::altstack::range().is_some();
    #[cfg(feature = "change-probe")]
    if alternate {
        // SAFETY: the new private object has no live frames yet.
        unsafe { core::ptr::write_bytes(at as *mut u8, 0xa5, PAGES * PAGE) };
        exec_watermark::BASE.store(at, Ordering::Relaxed);
    }
    // The POSIX mask leaves router entries enabled. A private SP outside
    // the alternate range would start them over a live handler at its top.
    if alternate && rt::upcall::set_stack(0, 0).is_err() {
        error = EIO;
    } else {
        // SAFETY: the fresh guarded mapping is exclusive until the call returns.
        unsafe { crate::altstack::on_stack((at + PAGES * PAGE) as u64, || error = body()) };
        if alternate {
            crate::altstack::reinstate().expect("restore the validated alternate stack");
        }
    }
    #[cfg(feature = "change-probe")]
    if exec_watermark::BASE.swap(0, Ordering::Relaxed) == at {
        let end = at + PAGES * PAGE;
        let mut p = at;
        // SAFETY: the stack is inactive and still mapped.
        while p < end && unsafe { (p as *const u8).read_volatile() } == 0xa5 {
            p += 1;
        }
        exec_watermark::DEPTH.fetch_max(end - p, Ordering::Relaxed);
    }
    heap(|state| {
        state.unmap(at, PAGES).expect("private exec stack");
        state.space.set(at, PAGES, Page::Unbacked);
    });
    error
}

/// Takes the frames of every page of the lazy objects of the program that
/// has none (`mlockall(MCL_CURRENT)`, a thread's stack in a policy of real
/// time): EAGAIN, with the pages of the objects before it taken, when the
/// quota falls short. With `address` the piece that holds it alone.
fn commit_lazy(address: Option<usize>, limit: u64) -> Result<(), i32> {
    heap(|state| {
        // Keep the set of mappings stable until the commit finishes. A fault
        // between these reads can only overestimate the cost.
        if limit != u64::MAX {
            let missing = state.lazy_missing(false).map_err(|_| EAGAIN)?;
            let used = rt::sys::process_memory(crate::allocation::process())
                .map_err(|_| EAGAIN)?
                .used;
            if used.saturating_add((missing * PAGE) as u64) > limit {
                return Err(ENOMEM);
            }
        }
        let commit = |piece: &posix_map::Piece| {
            let object = state.map.object(piece.object());
            // A stack that a thread has left takes no frames with the rest.
            if !object.lazy || (address.is_none() && state.dead_stack(piece.object())) {
                return Ok(());
            }
            rt::sys::mem_commit(
                &object.handle,
                (piece.offset() * PAGE) as u64,
                (piece.pages() * PAGE) as u64,
            )
            .map_err(|_| EAGAIN)
        };
        match address {
            Some(address) => match state.map.find(address) {
                Some(index) => commit(state.map.piece(index)),
                None => Ok(()),
            },
            None => state.map.iter().try_for_each(commit),
        }
    })
}

pub(crate) fn commit_current(limit: u64) -> Result<(), i32> {
    commit_lazy(None, limit)
}

pub(crate) fn commit_stack(address: usize) -> Result<(), i32> {
    if cfg!(feature = "break-realtime-lazy") {
        return Ok(());
    }
    commit_lazy(Some(address), u64::MAX)
}

/// The main thread's stack, which the loader made right under
/// `abi::INIT_STACK_TOP` (a lazy object unless the program is small), takes
/// the frames of all its pages: the main thread goes to, or starts in, a
/// policy of real time. EAGAIN when the quota falls short.
pub(crate) fn commit_main_stack() -> Result<(), i32> {
    if cfg!(feature = "break-stack-hot") {
        return Ok(());
    }
    commit_lazy(Some(rt::abi::INIT_STACK_TOP as usize - 1), u64::MAX)
}

/// `mlock` of the range from `start` to `end` (whole pages): the pages of the
/// lazy objects in it take their frames now, since a locked page is resident
/// (a thread's stack, the main stack). EAGAIN when the quota falls short for
/// a piece, with nothing taken from that piece.
pub fn commit_range(start: usize, end: usize) -> Result<(), i32> {
    if cfg!(feature = "break-mlock-no-commit") {
        return Ok(());
    }
    heap(|state| {
        for piece in state.map.iter() {
            let object = state.map.object(piece.object());
            let (from, to) = (start.max(piece.address), end.min(piece.end()));
            if !object.lazy || piece.access() == Access::None || from >= to {
                continue;
            }
            let offset = (piece.offset() * PAGE + (from - piece.address)) as u64;
            rt::sys::mem_commit(&object.handle, offset, (to - from) as u64).map_err(|_| EAGAIN)?;
        }
        Ok(())
    })
}

/// The lowest address and the size of the main thread's stack, the stack the
/// loader made right under `abi::INIT_STACK_TOP`: None when the map holds no
/// piece there (a program of a boot image has its stack outside the map).
pub fn main_stack() -> Option<(usize, usize)> {
    let top = rt::abi::INIT_STACK_TOP as usize;
    heap(|state| {
        let piece = state.map.piece(state.map.find(top - 1)?);
        Some((piece.address, top - piece.address))
    })
}

/// Whether a fault at `address`, a translation fault of a data access, is
/// one of a lazy stack the quota could not pay for: the page is in a lazy
/// piece with access, so the layer meant it to have a frame (SIGBUS).
pub(crate) fn is_lazy_page(address: usize) -> bool {
    heap(|state| {
        state.map.find(address).is_some_and(|index| {
            let piece = state.map.piece(index);
            piece.access() != Access::None && state.map.object(piece.object()).lazy
        })
    })
}

/// `munmap`: the pages of the range lose their mapping; a range with no
/// mapping in it is not an error.
pub fn munmap(addr: usize, len: usize) -> Result<(), i32> {
    forget_past_end(addr, addr.saturating_add(len));
    if !addr.is_multiple_of(PAGE) || len == 0 {
        return Err(EINVAL);
    }
    let pages = whole_pages(len)?;
    addr.checked_add(pages * PAGE).ok_or(EINVAL)?;
    heap(|state| release(state, addr, pages))
}

/// Whether every page of the range is in a mapping of the program.
fn mapped(state: &State, address: usize, pages: usize) -> bool {
    let mut all = true;
    let mut seen = 0;
    runs(state, address, pages, |page, _, count| {
        all &= matches!(page, Page::User | Page::Own);
        seen += count;
    });
    all && seen == pages
}

/// `mprotect`: the pages of the range get the access, across several
/// pieces of the map; ENOMEM when a page is in no mapping of the program.
pub fn mprotect(addr: usize, len: usize, prot: i32) -> Result<(), i32> {
    let access = access_of(prot)?;
    if !addr.is_multiple_of(PAGE) {
        return Err(EINVAL);
    }
    if len == 0 {
        return Ok(());
    }
    let pages = whole_pages(len)?;
    addr.checked_add(pages * PAGE).ok_or(ENOMEM)?;
    heap(|state| {
        // The map holds the program's segments too, which lie outside the
        // room `mapped` checks: write access to an object that may not be
        // written is refused first.
        if access == Access::ReadWrite
            && state
                .map
                .walk(addr, pages)
                .any(|(i, ..)| !state.map.object(state.map.piece(i).object()).may_write)
        {
            return Err(EACCES);
        }
        // Code in a shared mapping waits for a consumer (spec 2, 3.4).
        if access == Access::ReadExec
            && state
                .map
                .walk(addr, pages)
                .any(|(i, ..)| state.map.object(state.map.piece(i).object()).shared)
        {
            return Err(ENOTSUP);
        }
        if state.map.meets_special(addr, pages) {
            return Err(EINVAL);
        }
        if !mapped(state, addr, pages) {
            return Err(ENOMEM);
        }
        state.protect(addr, pages, access)
    })
}

/// Checks the range of `madvise`, `posix_madvise`, `mlock` and `msync`:
/// aligned, and in mappings (ENOMEM otherwise).
pub fn check_range(addr: usize, len: usize) -> Result<(), i32> {
    if !addr.is_multiple_of(PAGE) {
        return Err(EINVAL);
    }
    if len == 0 {
        return Ok(());
    }
    let pages = whole_pages(len)?;
    addr.checked_add(pages * PAGE).ok_or(ENOMEM)?;
    heap(|state| {
        if state.map.covers(addr, pages) {
            Ok(())
        } else {
            Err(ENOMEM)
        }
    })
}

/// Whether the page of `address` in the layer's room is no mapping of the
/// program: one `munmap` gave back (the layer keeps it without access),
/// one never mapped, or a hole. A page outside the room (the program's
/// segments, the stack) is none of these.
pub(crate) fn is_unmapped(address: usize) -> bool {
    heap(|state| {
        matches!(
            state.space.get(address & !(PAGE - 1)),
            Some(Page::Free | Page::Unbacked)
        )
    })
}

/// The word of shared memory at `address` as the service names it for waits
/// by address: the kind of the key (0 a file, 1 anonymous memory), the key
/// and the offset of the word in the object. None for an address in no
/// shared mapping, for an object without a key, and for an object the
/// process may not write (the process service gives the right to wait and
/// wake on a word to a holder of the object for writing alone).
pub(crate) fn wait_word(address: usize) -> Option<(u64, u64, u64)> {
    heap(|state| {
        let index = state.map.find(address)?;
        let piece = state.map.piece(index);
        let object = state.map.object(piece.object());
        if !object.shared {
            return None;
        }
        let in_object = (piece.offset() * PAGE + (address - piece.address)) as u64;
        match object.back {
            Some(back) => (back.registered && object.may_write).then_some((
                0,
                back.key,
                back.offset() + in_object,
            )),
            None => (object.wait_key != 0).then_some((1, object.wait_key, in_object)),
        }
    })
}

/// The triple `wait_word` gives for `address`, for the probes: None for a
/// word the layer does not wait on through the service.
pub fn probe_wait_word(address: usize) -> Option<(u64, u64, u64)> {
    wait_word(address)
}

/// A wait by address on a word of shared memory through the pipe service
/// (`posix_sync::set_remote`).
pub(crate) fn wait_remote(
    address: usize,
    still: &dyn Fn() -> bool,
    deadline: Option<u64>,
) -> posix_sync::Remote {
    use posix_sync::Remote;
    let Some(word) = wait_word(address) else {
        return Remote::Unavailable;
    };
    match crate::ipc::wait_address(word, deadline.unwrap_or(crate::ipc::NO_DEADLINE), still) {
        Ok(()) => Remote::Woken,
        Err(EINTR) => Remote::Entry,
        Err(ETIMEDOUT) => Remote::TimedOut,
        // The word changed (the caller knows), or the table of waiters of
        // the service is full.
        Err(_) => Remote::Unavailable,
    }
}

/// A wake by address on a word of shared memory; None for a word without
/// a key (`posix_sync::set_remote`).
pub(crate) fn wake_remote(address: usize, count: u32) -> Option<u32> {
    let word = wait_word(address)?;
    Some(crate::ipc::wake_address(word, count))
}

/// Whether `address` lies in a mapping other processes share (MAP_SHARED):
/// a wait there cannot be woken from another process, so it polls
/// (`posix_sync::set_shared`).
pub(crate) fn is_shared(address: usize) -> bool {
    heap(|state| {
        state
            .map
            .find(address)
            .is_some_and(|index| state.map.object(state.map.piece(index).object()).shared)
    })
}

/// The ranges of a mapping of a file that lie wholly past the end of the
/// file (no access): a reference to one is a SIGBUS (`is_past_end`).
const PAST_END_MAX: usize = 16;
static PAST_END: [[core::sync::atomic::AtomicUsize; 3]; PAST_END_MAX] =
    [const { [const { core::sync::atomic::AtomicUsize::new(0) }; 3] }; PAST_END_MAX];

/// Notes that `[start, end)` is past the end of the file it maps, and that
/// `prot` was asked for it.
pub fn mark_past_end(start: usize, end: usize, prot: i32) {
    for range in &PAST_END {
        if range[1]
            .compare_exchange(0, end, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            range[2].store(prot as usize, Ordering::Release);
            range[0].store(start, Ordering::Release);
            return;
        }
    }
}

/// Forgets the ranges that touch `[start, end)` (they are unmapped or
/// mapped anew).
fn forget_past_end(start: usize, end: usize) {
    for range in &PAST_END {
        let (low, high) = (
            range[0].load(Ordering::Acquire),
            range[1].load(Ordering::Acquire),
        );
        if high != 0 && low < end && start < high {
            range[1].store(0, Ordering::Release);
        }
    }
}

/// Whether the fault of a read or, with `write`, a write at `address` is a
/// reference past the end of a file that the protection asked for allowed
/// (else it is a violation of the protection, and SIGSEGV).
pub fn is_past_end(address: usize, write: bool) -> bool {
    PAST_END.iter().any(|range| {
        let high = range[1].load(Ordering::Acquire);
        let prot = range[2].load(Ordering::Acquire) as i32;
        let wanted = if write { PROT_WRITE } else { PROT_READ };
        high != 0
            && range[0].load(Ordering::Acquire) <= address
            && address < high
            && prot & wanted != 0
    })
}

/// The access of the first page of `[address, address + pages)` as a `prot`, when it is in the
/// map: what `mremap` gives the pages it adds.
pub(crate) fn prot_at(address: usize) -> Option<i32> {
    heap(|state| {
        let piece = state.map.piece(state.map.find(address)?);
        Some(match piece.access() {
            Access::None => PROT_NONE,
            Access::Read => PROT_READ,
            Access::ReadWrite => PROT_READ | PROT_WRITE,
            Access::ReadExec => PROT_READ | PROT_EXEC,
        })
    })
}

/// `f` on the table of the mappings of memfds, under the heap's lock.
pub(crate) fn heap_memfd<R>(f: impl FnOnce(&mut crate::memfd::Maps) -> R) -> R {
    heap(|state| f(&mut state.memfd))
}
