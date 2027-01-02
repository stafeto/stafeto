// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The process's pages under a lock of the layer (spec 2, 3.4): relibc's
//! anonymous mappings (its stacks, TCBs and the large blocks of its
//! dlmalloc) come from here, whole pages with no header. The calling
//! thread allocates itself, its holder at the ceiling of the process
//! (LayerLock::raising), and grows the heap (`mem_create`, `mem_map`)
//! under the same lock. No helper thread. An entry of signals inside the
//! section waits for its end. This does not establish a bounded real-time
//! allocator: a section that grows the heap or splits a long free list is
//! longer.
//!
//! The layer keeps the handle of every memory object of the process (spec
//! 2, 3.2): each chunk the heap takes goes into the memory map under the
//! same lock (`regions`), and startup adds what the loader mapped (`adopt`),
//! so that `fork` can copy all of the process's memory. A mapping made past
//! the layer by a direct call of the kernel is not in the map, and a
//! forked child does not get it (a known limit).

use crate::constants::*;
use core::{
    cell::UnsafeCell,
    ptr::NonNull,
    sync::atomic::{AtomicBool, Ordering},
};
use posix_map::{
    Map, Object, Refused,
    space::{Space, State as Page},
};
use posix_sync::LayerLock;
use rt::{
    abi::{Access, Rights},
    handle::{Handle, Memory, Process},
    sys,
};

const BASE: usize = 0x1000_0000;
const PAGE: usize = 4096;
// The room of a process that grew is all of the loader's heap room, and no
// more: a copy of the room in a forked child is admitted by the loader.
const _: () = {
    assert!(BASE == proto_loader::HEAP_ROOM.start as usize);
    assert!(BASE + posix_map::space::ROOM_MAX * PAGE == proto_loader::HEAP_ROOM.end as usize);
};
/// The pages of the first chunk of the heap (64 KiB); each chunk is twice
/// the one before, up to MAX_CHUNK (64 MiB): a process with a big quota
/// needs hundreds of megabytes in fewer chunks than the kernel's table has
/// places (a sixteenth of what the quota has left keeps a small process from
/// taking a big chunk it never fills).
const FIRST_CHUNK: usize = 16;
const MAX_CHUNK: usize = 16_384;
/// A process with a quota above this (64 MiB, in bytes) may grow its room
/// from 32 MiB to 1 GiB (`extend_room`), and so may a process that maps a network
/// device; the others keep the small one.
const BIG_QUOTA: u64 = 64 << 20;
/// The quota from which a lazy stack makes the room grow past 32 MiB though the quota is
/// not above `BIG_QUOTA`: a process with the quota of a command keeps the small room.
const LAZY_ROOM_QUOTA: u64 = 16 << 20;
/// The places of the table kept for objects of the program's own and the
/// heap's chunks when freed pages lose their access.
const RESERVE: usize = 16;
/// The places of the table kept for the stacks of threads (an object each,
/// 63 at most): the heap stops cutting its pieces when fewer are left.
const STACK_RESERVE: usize = 64;
/// The pieces the map gains before `take` joins the free runs again.
const COMPACT_AFTER: usize = 4;

struct Config {
    process: Handle<Process>,
}
struct Once(UnsafeCell<Option<Config>>);
// SAFETY: startup writes once before any allocation; READY publishes it and
// it stays immutable thereafter.
unsafe impl Sync for Once {}
static CONFIG: Once = Once(UnsafeCell::new(None));
static READY: AtomicBool = AtomicBool::new(false);
/// The use of the room, the memory map and the size of the last chunk, all
/// under HEAP_LOCK.
pub(crate) struct State {
    pub(crate) space: Space,
    pub(crate) map: Map<Handle<Memory>>,
    /// The pages of the last chunk the heap took.
    chunk: usize,
    /// The places of the map when `compact` last ran.
    compacted: usize,
    /// The entries of the kernel's table the map does not show: a program
    /// started by init maps its own segments, every program the clock's
    /// page and its record's. A guess that the kernel's refusals raise.
    hidden: usize,
    /// How many chunks `grow` took and the longest time one took with the
    /// heap's lock held, in counter ticks (`probe_heap`).
    grows: u64,
    grow_longest: u64,
    /// The pins of files whose last shared mapping went, until the caller
    /// lets go of them (`take_closed`).
    closed: [Closed; CLOSED_MAX],
    closed_len: usize,
    /// A piece of the arena of the file cache is being mapped: a room that is full does not take
    /// the arena's other pieces back for it.
    making_cache: bool,
    /// A lazy stack is being mapped: the room grows past 32 MiB whatever the
    /// quota, since the stack costs its address space and the frames of the
    /// pages a thread touches, and not its whole size (kernel decision lazy,
    /// 2026-12-21).
    pub(crate) lazy_room: bool,
    /// The mappings of memfds (`memfd::remap` finds the file of a mapping here).
    pub(crate) memfd: crate::memfd::Maps,
}

/// A shared mapping of a file that went: its pin (place and generation),
/// the key of its file, and whether the layer tells the process service
/// that the process maps the file's object no more.
pub type Closed = (i32, u64, u64, bool);

/// The places of the list of `Closed`: twice the objects of a map. Every
/// call that unmaps empties the list before it returns (`take_closed`), so
/// the list holds the objects one call unmapped, and a second call that
/// runs in another thread meanwhile has the same bound.
const CLOSED_MAX: usize = 2 * posix_map::MAX_OBJECTS;

/// How many entries the list of `Closed` holds, for a look without the
/// heap's lock: nearly every `mmap` finds none.
static CLOSED_PENDING: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Whether a shared mapping went and its pin has not been given back.
pub fn closed_pending() -> bool {
    CLOSED_PENDING.load(core::sync::atomic::Ordering::Acquire) != 0
}

/// RLIMIT_AS and RLIMIT_DATA, soft, in bytes (u64::MAX for none): the
/// layer reads them from the process service at its first mapping and
/// `setrlimit` keeps them (`resources::set`), so that the heap's lock never
/// waits for a message.
pub(crate) static LIMIT_AS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(u64::MAX);
pub(crate) static LIMIT_DATA: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(u64::MAX);

/// The entries of the kernel's table not in the map, until a refusal says
/// there are more.
const HIDDEN: usize = 8;
struct Heap(UnsafeCell<State>);
// SAFETY: only `heap` borrows it, under HEAP_LOCK (and `adopt`, at startup
// before any other thread).
unsafe impl Sync for Heap {}
static HEAP: Heap = Heap(UnsafeCell::new(State {
    space: Space::new(BASE),
    map: Map::new(),
    chunk: 0,
    compacted: 0,
    hidden: HIDDEN,
    grows: 0,
    grow_longest: 0,
    closed: [(0, 0, 0, false); CLOSED_MAX],
    closed_len: 0,
    making_cache: false,
    lazy_room: false,
    memfd: crate::memfd::Maps::new(),
}));
static HEAP_LOCK: LayerLock = LayerLock::raising();
/// The thread pointer of the thread inside the heap's section, else 0, for
/// the probes: threads of one process run on several CPUs at once.
#[cfg(feature = "thread-probe")]
static INSIDE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "thread-probe")]
fn thread_pointer() -> u64 {
    let pointer: u64;
    // SAFETY: reading TPIDR_EL0 has no effect.
    unsafe { core::arch::asm!("mrs {}, tpidr_el0", out(reg) pointer, options(nomem, nostack)) };
    pointer
}

/// Initialize once during single-threaded startup, before any allocation call.
/// The process heap and its mappings share the room from BASE.
///
/// # Safety
/// Called while startup has exclusive heap initialization access, before any
/// client thread uses allocation. The reserved heap range must be unused.
pub unsafe fn init(process: Handle<Process>) -> Result<(), rt::abi::Error> {
    if READY.load(Ordering::Acquire) {
        return Err(rt::abi::Error::BadState);
    }
    // SAFETY: startup has exclusive access; no client exists yet.
    unsafe { *CONFIG.0.get() = Some(Config { process }) };
    READY.store(true, Ordering::Release);
    Ok(())
}

/// What the map's handle of an object holds: MAP_READ, MAP_WRITE and
/// MAP_EXEC (code is written through a writable mapping and then made
/// executable by `mprotect`), and DUPLICATE and TRANSFER for the copy a
/// `fork` hands its loader. No MANAGE.
const KEPT: Rights = Rights::MAP_READ
    .union(Rights::MAP_WRITE)
    .union(Rights::MAP_EXEC)
    .union(Rights::DUPLICATE)
    .union(Rights::TRANSFER);

/// The most pieces of the kind `Source` a process holds: the pool buffer and
/// the cursor picture of the display driver (the target is a `Display` piece).
/// `after_fork` keeps room for this many.
pub(crate) const SOURCE_PIECES: usize = 2;
/// The buffers of the windows of a process: eight windows of three buffers.
pub(crate) const WINDOW_PIECES: usize = 24;

/// `heap` for a caller that must not wait for the lock: None while another
/// thread holds it.
pub(crate) fn try_heap<R>(f: impl FnOnce(&mut State) -> R) -> Option<R> {
    let _guard = HEAP_LOCK.try_lock()?;
    // SAFETY: the lock gives this borrow alone.
    Some(f(unsafe { &mut *HEAP.0.get() }))
}

/// Runs `f` on the heap and the map under the heap's lock.
pub(crate) fn heap<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let _guard = HEAP_LOCK.lock();
    #[cfg(feature = "thread-probe")]
    INSIDE.store(thread_pointer(), Ordering::SeqCst);
    // SAFETY: the lock gives this borrow alone.
    let result = f(unsafe { &mut *HEAP.0.get() });
    #[cfg(feature = "thread-probe")]
    INSIDE.store(0, Ordering::SeqCst);
    result
}

/// Snapshot a pipe write under the heap lock. The transient mapping is gone
/// before the caller can wait, and the kernel charges the page to the writer.
pub(crate) fn pipe_page(bytes: &[u8]) -> Result<Handle<Memory>, i32> {
    let page = sys::mem_create(PAGE as u64).map_err(|_| ENOMEM)?;
    heap(|state| {
        state.within_address_space(1)?;
        let at = state.find_unbacked(1, true).ok_or(ENOMEM)?;
        sys::mem_map(
            &config().process,
            &page,
            0,
            PAGE as u64,
            at,
            Access::ReadWrite,
        )
        .map_err(|_| ENOMEM)?;
        // SAFETY: the lock reserves this unbacked page through the unmap.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), at as *mut u8, bytes.len().min(PAGE));
            sys::mem_unmap(&config().process, at, PAGE as u64).map_err(|_| ENOMEM)?;
        }
        Ok(page)
    })
}

/// Whether the calling thread is inside the heap's section, for the probes.
#[cfg(feature = "thread-probe")]
pub fn probe_inside() -> bool {
    INSIDE.load(Ordering::SeqCst) == thread_pointer()
}

/// The bytes the heap took from the kernel so far, for the guest probes.
#[cfg(feature = "thread-probe")]
pub fn probe_committed() -> usize {
    heap(|state| state.space.count(Page::Free) * PAGE + state.space.count(Page::User) * PAGE)
}

/// The pages of the room in objects of their own, holes of guards
/// included, for the guest probes.
#[cfg(feature = "thread-probe")]
pub fn probe_own_pages() -> usize {
    heap(|state| state.space.count(Page::Own))
}

/// The pages of the room now (8192, or 262144 once it grew), for the
/// guest probes.
pub fn room_pages() -> usize {
    heap(|state| state.space.pages())
}

/// What the heap holds, for the probes and the glue of the stack: the pages
/// of the room, those unbacked, free, taken from chunks and in objects of
/// their own, the places of the map and the entries the map does not show,
/// the chunks `grow` took and the longest time one held the lock, in
/// nanoseconds.
pub fn probe_heap() -> [u64; 9] {
    heap(|state| {
        let count = |page| state.space.count(page) as u64;
        [
            state.space.pages() as u64,
            count(Page::Unbacked),
            count(Page::Free),
            count(Page::User),
            count(Page::Own),
            state.map.len() as u64,
            state.hidden as u64,
            state.grows,
            rt::time::ticks_to_ns(state.grow_longest),
        ]
    })
}

/// Runs `run` holding the heap's lock, for the guest probes.
#[cfg(feature = "thread-probe")]
pub fn probe_hold(run: impl FnOnce()) {
    heap(|_| run());
}

/// Runs `run` holding the heap's lock, for the probes of a fork while
/// another thread holds it.
pub(crate) fn hold(run: impl FnOnce()) {
    heap(|_| run());
}

fn config() -> &'static Config {
    // SAFETY: called after successful startup, which wrote it once.
    unsafe { (*CONFIG.0.get()).as_ref().expect("heap initialized") }
}

/// Adds an object the loader mapped to the memory map: `pages` pages at
/// `address` with `access`, `handle` the layer's, `lazy` for an object of
/// lazy pages (the main stack). The handle goes if the map refuses it.
///
/// # Safety
/// Called while startup has exclusive access, after `init`: no other
/// thread of the process runs.
pub unsafe fn adopt(
    address: usize,
    pages: usize,
    access: Access,
    handle: Handle<Memory>,
    lazy: bool,
) -> Result<(), Refused> {
    // SAFETY: the caller's promise gives this borrow alone.
    let state = unsafe { &mut *HEAP.0.get() };
    // The loader's code and read-only data are the image: immutable, and a
    // forked child maps the same object (spec 2, 3.12.1).
    let mut object = Object::new(handle, false, None);
    if matches!(access, Access::Read | Access::ReadExec) {
        object.image = true;
        object.may_write = false;
    }
    object.lazy = lazy;
    state.map.push(address, pages, access, 0, object).map(drop)
}

/// Where a mapping of its own gets its object: a handle the process service
/// gave (`existing`) or a new object, covering `offset` pages before the
/// mapping's own, and the file a shared object writes back to.
pub(crate) struct Source {
    pub existing: Option<Handle<Memory>>,
    pub offset: usize,
    pub back: Option<posix_map::Back>,
    /// The program may map the object writable.
    pub may_write: bool,
    /// The mapping asked for write access: its pages go back to the file.
    pub dirty: bool,
    /// The key of a new anonymous shared object for waits by address (0:
    /// none).
    pub wait_key: u64,
    /// The object is lazy (abi::MEM_LAZY): a thread's stack.
    pub lazy: bool,
}

impl Source {
    /// A new object, nothing behind it.
    pub fn anonymous() -> Source {
        Source {
            existing: None,
            offset: 0,
            back: None,
            may_write: true,
            dirty: false,
            wait_key: 0,
            lazy: false,
        }
    }
}

/// What a forked child takes from the parent's object that starts at an
/// address: the address, the file, the access it may get, whether it is
/// dirty, the guard pages, the key for waits by address.
type Inherited = (usize, Option<posix_map::Back>, bool, bool, usize, u64);

/// One entry of a forked child's memory map (the loader's `ForkEntry`): the
/// handle is None for an entry that shows the object of the one before.
pub struct ChildEntry {
    pub address: usize,
    pub pages: usize,
    pub access: Access,
    pub offset: usize,
    pub handle: Option<Handle<Memory>>,
    pub shared: bool,
    /// The entry shows an object of the program's image.
    pub image: bool,
    /// The entry shows a lazy object the child made (a thread's stack).
    pub lazy: bool,
}

/// The heap of a forked child (spec 2, 3.2): its own process `process`,
/// and the entries of its map in `map`, which its loader made at the
/// parent's addresses; the parent's handles in the copy of the map and of
/// the configuration go without a close (they name nothing of the
/// child's). The use of the room is the parent's at the fork, so the heap
/// goes on where the parent's was.
///
/// # Safety
/// The child's only thread, before anything else of the layer runs.
pub unsafe fn after_fork(
    process: Handle<Process>,
    map: impl Iterator<Item = ChildEntry>,
) -> Result<(), Refused> {
    // SAFETY: the caller's promise gives these borrows alone.
    let (config, state) = unsafe { (&mut *CONFIG.0.get(), &mut *HEAP.0.get()) };
    if let Some(parent) = config.replace(Config { process }) {
        core::mem::forget(parent);
    }
    // The files the parent's shared mappings write to: the child's pins
    // are the parent's places.
    let mut backs: [Inherited; posix_map::MAX_PIECES] =
        [(0usize, None::<posix_map::Back>, true, false, 0usize, 0u64); posix_map::MAX_PIECES];
    for (slot, piece) in backs.iter_mut().zip(state.map.iter()) {
        let object = state.map.object(piece.object());
        *slot = (
            piece.address,
            object.back,
            object.may_write,
            object.dirty,
            piece.guard(),
            object.wait_key,
        );
    }
    let room_map = state.space.bitmap_address();
    // The parent's display piece, network buffer piece and file buffer piece are no mappings
    // of the child's: their pages of the room are free again.
    let display = state.map.display_piece();
    let network = state.map.kind_piece(posix_map::Kind::NetBuffer);
    let files = state.map.kind_piece(posix_map::Kind::FileBuffer);
    // The window of `/data`, when the parent made one (a scan of the map costs instructions that a
    // process without one has no use for).
    #[cfg(feature = "data")]
    let data_window = if crate::datawin::ready() {
        state.map.kind_piece(posix_map::Kind::DataWindow)
    } else {
        None
    };
    #[cfg(not(feature = "data"))]
    let data_window: Option<(usize, usize)> = None;
    let mut generations = [(0usize, 0usize); posix_map::cache::MOUNTS];
    for (slot, piece) in generations
        .iter_mut()
        .zip(state.map.kind_pieces(posix_map::Kind::DataGenerations))
    {
        *slot = piece;
    }
    // The arena of the file cache: up to eight pieces (filecache::PIECES_MAX).
    let mut cache = [(0usize, 0usize); 8];
    for (slot, piece) in cache
        .iter_mut()
        .zip(state.map.kind_pieces(posix_map::Kind::FileCache))
    {
        *slot = piece;
    }
    // The buffers of the parent's windows (up to three pieces each).
    let mut windows = [(0usize, 0usize); WINDOW_PIECES];
    for (slot, piece) in windows
        .iter_mut()
        .zip(state.map.kind_pieces(posix_map::Kind::Window))
    {
        *slot = piece;
    }
    // The sources of the display driver the parent held (the pool and the
    // cursor picture).
    let mut sources = [(0usize, 0usize); SOURCE_PIECES];
    for (slot, piece) in sources
        .iter_mut()
        .zip(state.map.kind_pieces(posix_map::Kind::Source))
    {
        *slot = piece;
    }
    state.map.forget();
    // The pieces a read of the forking thread uses came to the child as copies (`inflight`):
    // they stay in use, as plain mappings of the child's.
    use posix_map::Kind as Own;
    let gone = |kind, piece: (usize, usize)| {
        (piece.1 != 0 && !crate::inflight::keeps(kind, piece.0, piece.1)).then_some(piece)
    };
    for (address, pages) in [display, network]
        .into_iter()
        .flatten()
        .chain(files.and_then(|piece| gone(Own::FileBuffer, piece)))
        .chain(data_window.and_then(|piece| gone(Own::DataWindow, piece)))
        .chain(
            cache
                .into_iter()
                .filter_map(|piece| gone(Own::FileCache, piece)),
        )
        .chain(
            generations
                .into_iter()
                .filter_map(|piece| gone(Own::DataGenerations, piece)),
        )
        .chain(windows.into_iter().filter(|piece| piece.1 != 0))
        .chain(sources.into_iter().filter(|piece| piece.1 != 0))
    {
        state.space.set(address, pages, Page::Unbacked);
    }
    let mut last = None;
    for entry in map {
        if entry.shared {
            posix_sync::note_shared();
        }
        let object = match (entry.handle, last) {
            (Some(handle), _) => {
                let object =
                    state
                        .map
                        .push(entry.address, entry.pages, entry.access, entry.offset, {
                            let inherited = backs
                                .iter()
                                .find(|(address, ..)| entry.shared && *address == entry.address);
                            let mut object = Object::new(
                                handle,
                                entry.shared,
                                inherited.and_then(|(_, back, ..)| *back),
                            );
                            if let Some(&(_, _, may_write, dirty, _, wait_key)) = inherited {
                                object.may_write = may_write;
                                object.dirty = dirty;
                                object.wait_key = wait_key;
                            }
                            if entry.image {
                                object.image = true;
                                object.may_write = false;
                            }
                            object.lazy = entry.lazy;
                            if room_map == Some(entry.address) {
                                object.kind = posix_map::Kind::RoomMap;
                            }
                            object
                        })?;
                last = Some(object);
                restore_hole(state, &backs, entry.address);
                continue;
            }
            (None, Some(object)) => object,
            (None, None) => return Err(Refused::Malformed),
        };
        state.map.push_piece(
            entry.address,
            entry.pages,
            entry.access,
            entry.offset,
            object,
        )?;
        restore_hole(state, &backs, entry.address);
    }
    Ok(())
}

/// The piece the child's loader mapped at `address` has the hole the
/// parent's piece there had (the room's use is copied whole).
fn restore_hole(state: &mut State, backs: &[Inherited], address: usize) {
    let guard = backs
        .iter()
        .find(|entry| entry.0 == address)
        .map_or(0, |entry| entry.4);
    if guard != 0
        && let Some(index) = state.map.find(address)
    {
        state.map.set_guard(index, guard);
    }
}

/// Runs `f` on the pieces of the memory map, by address, under the heap's
/// lock.
pub fn regions<R>(f: impl FnOnce(&Map<Handle<Memory>>) -> R) -> R {
    heap(|state| f(&state.map))
}

/// The errno of a refused kernel call on a mapping.
fn kernel_errno(error: rt::abi::Error) -> i32 {
    match error {
        rt::abi::Error::AccessDenied => EACCES,
        rt::abi::Error::LimitReached | rt::abi::Error::NoMemory => ENOMEM,
        _ => EINVAL,
    }
}

impl State {
    /// The places left in the kernel's table, as far as the map knows.
    pub(crate) fn room(&self) -> usize {
        posix_map::MAX_PIECES.saturating_sub(self.hidden + self.map.len())
    }

    /// The errno of a refusal of the kernel on a mapping; a table the
    /// kernel found full when the map saw room raises the guess of the
    /// entries the map does not show.
    fn refused(&mut self, error: rt::abi::Error) -> i32 {
        if error == rt::abi::Error::LimitReached {
            self.hidden = self
                .hidden
                .max(posix_map::MAX_PIECES.saturating_sub(self.map.len() + 1));
        }
        kernel_errno(error)
    }

    /// `protect`, and when the table has no places the free runs are joined
    /// (`compact`) and the call is tried once more.
    fn protect_or_compact(
        &mut self,
        address: usize,
        pages: usize,
        access: Access,
    ) -> Result<(), i32> {
        match self.protect(address, pages, access) {
            Err(ENOMEM) if self.map.covers(address, pages) => {
                self.compact();
                self.protect(address, pages, access)
            }
            other => other,
        }
    }

    /// Makes the pieces the free range meets writable whole, with no cut: the
    /// last resort when the table has no place for the edges. A piece that
    /// holds a page in use is left alone (ENOMEM). The pages of the pieces
    /// outside the range, free ones, are writable then until they are
    /// given back again.
    fn restore_whole(&mut self, address: usize, pages: usize) -> Result<(), i32> {
        let mut at = address;
        let end = address + pages * PAGE;
        while at < end {
            let index = self.map.find(at).ok_or(ENOMEM)?;
            let piece = *self.map.piece(index);
            if piece.access() != Access::ReadWrite {
                if !self.space.all(piece.address, piece.pages(), Page::Free) {
                    return Err(ENOMEM);
                }
                // SAFETY: free pages, which nothing uses.
                unsafe {
                    sys::mem_protect(
                        &config().process,
                        piece.address,
                        (piece.pages() * PAGE) as u64,
                        Access::ReadWrite,
                    )
                }
                .map_err(|e| self.refused(e))?;
                self.map
                    .protect(index, piece.address, piece.pages(), Access::ReadWrite)
                    .map_err(|_| ENOMEM)?;
            }
            at = piece.end();
        }
        Ok(())
    }

    /// Gives the pages of the range `access` (`mem_protect`), one piece of
    /// the map at a time; pieces that have it already are left alone.
    /// ENOMEM when a page of the range is in no piece or the cuts need more
    /// places than the table has (nothing changes then), EACCES when the
    /// object's rights stop short of `access`.
    pub(crate) fn protect(
        &mut self,
        address: usize,
        pages: usize,
        access: Access,
    ) -> Result<(), i32> {
        if !self.map.covers(address, pages) {
            return Err(ENOMEM);
        }
        let mut needed = 0;
        for (index, from, count) in self.map.walk(address, pages) {
            let piece = self.map.piece(index);
            if piece.access() != access {
                needed += usize::from(from > piece.address)
                    + usize::from(from + count * PAGE < piece.end());
            }
        }
        if needed > self.room() {
            return Err(ENOMEM);
        }
        let end = address + pages * PAGE;
        let mut at = address;
        while at < end {
            let index = self.map.find(at).ok_or(ENOMEM)?;
            let piece = *self.map.piece(index);
            let to = end.min(piece.end());
            if piece.access() != access {
                // SAFETY: the callers give up what the new access takes away
                // (they hand out or take back whole pages of the program's own
                // mappings).
                unsafe { sys::mem_protect(&config().process, at, (to - at) as u64, access) }
                    .map_err(|e| self.refused(e))?;
                self.map
                    .protect(index, at, (to - at) / PAGE, access)
                    .map_err(|_| ENOMEM)?;
            }
            if access == Access::ReadWrite && self.map.object(piece.object()).shared {
                self.map.object_mut(piece.object()).dirty = true;
            }
            at = to;
        }
        Ok(())
    }

    /// Unmaps the pages of the range (`mem_unmap`), one piece at a time;
    /// ENOMEM when a page is in no piece or the cuts need more places
    /// than the table has. The objects left without a piece close.
    pub(crate) fn unmap(&mut self, address: usize, pages: usize) -> Result<(), i32> {
        if !self.map.covers(address, pages) {
            return Err(ENOMEM);
        }
        if self.map.edges(address, pages) > self.room() {
            return Err(ENOMEM);
        }
        let end = address + pages * PAGE;
        let mut at = address;
        while at < end {
            let index = self.map.find(at).ok_or(ENOMEM)?;
            let piece = *self.map.piece(index);
            let to = end.min(piece.end());
            // SAFETY: the caller gives up these pages.
            unsafe { sys::mem_unmap(&config().process, at, (to - at) as u64) }
                .map_err(|e| self.refused(e))?;
            if at == piece.address && piece.guard() != 0 {
                // The piece loses its first page: nothing guards it now.
                self.space.set(piece.hole(), piece.guard(), Page::Unbacked);
            }
            let gone = self
                .map
                .unmap(index, at, (to - at) / PAGE)
                .map_err(|_| ENOMEM)?;
            if let Some(object) = gone {
                // Each object holds one reference of its pin, and gives it
                // back with its last piece. The key is told to the process
                // service with the last object that has it registered. The
                // list holds an entry for every object of the map at most,
                // since the caller empties it after each call. An anonymous
                // shared object has a key of the service's and no pin.
                let entry = match object.back {
                    Some(back) => {
                        let key_used = self.map.objects().any(|(_, o)| {
                            o.back.is_some_and(|b| b.key == back.key && b.registered)
                        });
                        Some((
                            back.pin,
                            back.pin_generation,
                            back.key,
                            back.registered && !key_used,
                        ))
                    }
                    None if object.shared && object.wait_key != 0 => {
                        let key_used = self
                            .map
                            .objects()
                            .any(|(_, o)| o.back.is_none() && o.wait_key == object.wait_key);
                        Some((-1, 0, object.wait_key, !key_used))
                    }
                    None => None,
                };
                if let Some(entry) = entry
                    && self.closed_len < self.closed.len()
                {
                    self.closed[self.closed_len] = entry;
                    self.closed_len += 1;
                    CLOSED_PENDING.store(self.closed_len, core::sync::atomic::Ordering::Release);
                }
            }
            at = to;
        }
        Ok(())
    }

    /// The buffer of the screen `handle` (`pages` pages, MAP_READ and
    /// MAP_WRITE) becomes the display piece of the map, in an object of its
    /// own at an address of the room (spec 3, 7.3); the address. EBUSY when
    /// the map has one already, ENOMEM past the room, the limits or the
    /// table. The handle goes if the map refuses it.
    pub(crate) fn map_display(
        &mut self,
        handle: Handle<Memory>,
        pages: usize,
    ) -> Result<usize, i32> {
        self.map_special(handle, pages, posix_map::Kind::Display)
    }

    /// `handle` (`pages` pages, MAP_READ and MAP_WRITE) becomes the piece
    /// of `kind` (the display piece or the network buffer piece), in an
    /// object of its own at an address of the room; the address. EBUSY
    /// when the map has one of the kind already, ENOMEM past the room, the
    /// limits or the table. The handle goes if the map refuses it.
    pub(crate) fn map_special(
        &mut self,
        handle: Handle<Memory>,
        pages: usize,
        kind: posix_map::Kind,
    ) -> Result<usize, i32> {
        if self.map.kind_piece(kind).is_some() {
            return Err(EBUSY);
        }
        self.map_special_more(handle, pages, kind)
    }

    /// As `map_special`, for a kind that has several pieces (the arena of the file cache).
    pub(crate) fn map_special_more(
        &mut self,
        handle: Handle<Memory>,
        pages: usize,
        kind: posix_map::Kind,
    ) -> Result<usize, i32> {
        self.within_data(pages)?;
        let source = Source {
            existing: Some(handle),
            ..Source::anonymous()
        };
        self.making_cache = kind == posix_map::Kind::FileCache;
        let access = if kind == posix_map::Kind::DataGenerations {
            Access::Read
        } else {
            Access::ReadWrite
        };
        let made = self.make_own(None, pages, access, false, source, 0);
        self.making_cache = false;
        let (index, address) = made?;
        self.map.object_mut(index).kind = kind;
        Ok(address)
    }

    /// A piece of the claimed network device (`posix_map::Kind::Fast`):
    /// `pages` pages of `handle` from page `offset`, read and write, at an
    /// address of the room; the address. ENOMEM past the room, the limits
    /// or the table; the handle goes if the map refuses it. The pieces stay
    /// until the process ends.
    pub(crate) fn map_fast(
        &mut self,
        handle: Handle<Memory>,
        pages: usize,
        offset: usize,
    ) -> Result<usize, i32> {
        self.within_data(pages)?;
        let source = Source {
            existing: Some(handle),
            offset,
            ..Source::anonymous()
        };
        let (index, address) = self.make_own(None, pages, Access::ReadWrite, false, source, 0)?;
        self.map.object_mut(index).kind = posix_map::Kind::Fast;
        Ok(address)
    }

    /// A buffer of the process's window (`posix_map::Kind::Window`): `handle`
    /// (`pages` pages, MAP_READ and MAP_WRITE) becomes a piece of its own, at
    /// an address of the room; the address. ENOMEM past the room, the limits
    /// or the table; the handle goes if the map refuses it.
    #[cfg(feature = "window")]
    pub(crate) fn map_window(
        &mut self,
        handle: Handle<Memory>,
        pages: usize,
    ) -> Result<usize, i32> {
        self.map_special_more(handle, pages, posix_map::Kind::Window)
    }

    /// The buffer of a window at `address` leaves the process (`mem_unmap`) and
    /// its object closes; EINVAL for an address that is no window buffer. A
    /// refusal of the kernel gives its errno and the piece stays.
    #[cfg(feature = "window")]
    pub(crate) fn unmap_window_piece(&mut self, address: usize) -> Result<(), i32> {
        let Some(pages) = self.map.kind_piece_at(posix_map::Kind::Window, address) else {
            return Err(EINVAL);
        };
        // SAFETY: the pages are the layer's own piece of the window's buffer,
        // which the caller gives up.
        unsafe { sys::mem_unmap(&config().process, address, (pages * PAGE) as u64) }
            .map_err(|e| self.refused(e))?;
        self.map.unmap_kind_at(posix_map::Kind::Window, address);
        self.space.set(address, pages, Page::Unbacked);
        Ok(())
    }

    /// A source of the display driver (`posix_map::Kind::Source`): `handle`
    /// (`pages` pages, MAP_READ and MAP_WRITE) becomes a piece of its own, at
    /// an address of the room; the address. ENOMEM past the room, the limits
    /// or the table; the handle goes if the map refuses it.
    #[cfg(feature = "wfd")]
    pub(crate) fn map_source(
        &mut self,
        handle: Handle<Memory>,
        pages: usize,
    ) -> Result<usize, i32> {
        self.map_special_more(handle, pages, posix_map::Kind::Source)
    }

    /// Every source of the display driver leaves the process and its objects
    /// close; Ok when there are none.
    #[cfg(feature = "wfd")]
    pub(crate) fn unmap_sources(&mut self) -> Result<(), i32> {
        while self.map.kind_piece(posix_map::Kind::Source).is_some() {
            self.unmap_special(posix_map::Kind::Source)?;
        }
        Ok(())
    }

    /// The display piece leaves the process (`mem_unmap`) and its object
    /// closes; Ok when there is none.
    pub(crate) fn unmap_display(&mut self) -> Result<(), i32> {
        self.unmap_special(posix_map::Kind::Display)
    }

    #[cfg(all(feature = "data", feature = "trace"))]
    pub(crate) fn has_generation_page(&self) -> bool {
        self.map
            .kind_piece(posix_map::Kind::DataGenerations)
            .is_some()
    }

    /// The piece of `kind` leaves the process (`mem_unmap`) and its object
    /// closes; Ok when there is none.
    pub(crate) fn unmap_special(&mut self, kind: posix_map::Kind) -> Result<(), i32> {
        let Some((address, pages)) = self.map.kind_piece(kind) else {
            return Ok(());
        };
        // SAFETY: the pages are the layer's own piece of `kind`, which the
        // caller gives up.
        unsafe { sys::mem_unmap(&config().process, address, (pages * PAGE) as u64) }
            .map_err(|e| self.refused(e))?;
        self.map.unmap_kind(kind);
        self.space.set(address, pages, Page::Unbacked);
        Ok(())
    }

    /// The piece of the file cache's arena at `address` (`pages` pages) leaves the process
    /// (`mem_unmap`) and its object closes. The arena's pieces are of a kind that `unmap` refuses
    /// (the program cannot unmap them), so the cache takes them back through this.
    pub(crate) fn unmap_cache_piece(&mut self, address: usize, pages: usize) -> Result<(), i32> {
        if self.map.cache_piece(address) != Some(pages) {
            return Err(EINVAL);
        }
        // SAFETY: the pages are the layer's own piece of the arena, which the caller (the cache,
        // holding its lock, with no entry in the piece) gives up.
        unsafe { sys::mem_unmap(&config().process, address, (pages * PAGE) as u64) }
            .map_err(|e| self.refused(e))?;
        self.map.unmap_cache_piece(address);
        self.space.set(address, pages, Page::Unbacked);
        Ok(())
    }

    /// The pins of `closed`, moved to `out`: how many.
    pub(crate) fn take_closed(&mut self, out: &mut [Closed]) -> usize {
        let n = self.closed_len.min(out.len());
        out[..n].copy_from_slice(&self.closed[..n]);
        self.closed.copy_within(n..self.closed_len, 0);
        self.closed_len -= n;
        CLOSED_PENDING.store(self.closed_len, core::sync::atomic::Ordering::Release);
        n
    }

    /// ENOMEM when `pages` more pages would pass RLIMIT_AS.
    fn within_address_space(&self, pages: usize) -> Result<(), i32> {
        let limit = LIMIT_AS.load(Ordering::Relaxed);
        if limit != u64::MAX && ((self.map.pages() + pages) * PAGE) as u64 > limit {
            return Err(ENOMEM);
        }
        Ok(())
    }

    /// ENOMEM when `pages` more pages of the program's mappings would pass
    /// RLIMIT_DATA.
    pub(crate) fn within_data(&self, pages: usize) -> Result<(), i32> {
        let limit = LIMIT_DATA.load(Ordering::Relaxed);
        if limit == u64::MAX {
            return Ok(());
        }
        let upper = self.space.count(Page::User) + self.space.count(Page::Own)
            - self.map.guard_pages()
            + pages;
        let allowed = limit / PAGE as u64;
        if upper as u64 <= allowed {
            return Ok(());
        }
        let missing = self.lazy_missing(true).map_err(|_| ENOMEM)?;
        if upper.saturating_sub(missing) as u64 > allowed {
            return Err(ENOMEM);
        }
        Ok(())
    }

    /// The pages of the lazy objects that have no frame yet: a missing frame
    /// reduces the DATA charge and increases the cost of MCL_CURRENT. With
    /// `counted` only the objects the room holds count (the stacks of the
    /// threads): the pages of the main stack, which lies outside the room, are
    /// no part of what RLIMIT_DATA counts, so no frame they lack lowers it.
    /// Whether the lazy object `object` is the stack of a thread that is past
    /// its life for the process (`relibc::dead_stacks`).
    pub(crate) fn dead_stack(&self, object: usize) -> bool {
        !cfg!(feature = "break-lock-ended-stack")
            && crate::relibc::dead_stacks().any(|at| {
                self.map
                    .find(at)
                    .is_some_and(|piece| self.map.piece(piece).object() == object)
            })
    }

    pub(crate) fn lazy_missing(&self, counted: bool) -> Result<usize, rt::abi::Error> {
        let mut missing = 0;
        for (index, object) in self.map.objects().filter(|(_, object)| object.lazy) {
            let in_room = |piece: &posix_map::Piece| self.space.get(piece.address).is_some();
            // The break counts every lazy object, the main stack too.
            let counts = !counted
                || cfg!(feature = "break-data-all-lazy")
                || self.map.pieces_of(index).next().is_some_and(in_room);
            if !counts || (!counted && self.dead_stack(index)) {
                continue;
            }
            let pages: usize = self.map.pieces_of(index).map(|piece| piece.pages()).sum();
            let held = sys::memory_info(&object.handle)?.pages as usize;
            missing += pages.saturating_sub(held);
        }
        Ok(missing)
    }

    /// A run of `pages` unbacked pages of the room, from the bottom or the
    /// top; the room grows (`extend_room`) once when it has none.
    pub(crate) fn find_unbacked(&mut self, pages: usize, from_top: bool) -> Option<usize> {
        if let Some(at) = self.space.find(pages, Page::Unbacked, from_top) {
            return Some(at);
        }
        if self.extend_room().is_ok() {
            return self.space.find(pages, Page::Unbacked, from_top);
        }
        // The room is full: the copies of files the arena holds give way (they are copies; the
        // service has the files).
        if !self.making_cache && crate::filecache::release(self) {
            return self.space.find(pages, Page::Unbacked, from_top);
        }
        None
    }

    /// The room grows from 32 MiB to 1 GiB, once, for a process with a quota above
    /// 64 MiB, for one that maps a network device (the pieces of `Kind::Fast`: the objects of
    /// the second device take about 16 MiB of the addresses and nothing of the quota), and
    /// for one with a lazy stack and a quota of `LAZY_ROOM_QUOTA`. The bitmap of the big room is an object of 16 pages of
    /// its own, the first pages above the old room: the map holds it like
    /// any object (a forked child gets it at the same address, with the
    /// `Space` the copy of the data holds), and its pages are the room's.
    /// Nothing changes for any other process.
    fn extend_room(&mut self) -> Result<(), i32> {
        if self.space.grown() {
            return Err(ENOMEM);
        }
        let quota = sys::process_memory(&config().process)
            .map_err(|_| ENOMEM)?
            .quota;
        // Deliberate breakage (`break-fast-room`): a process with a network device keeps the
        // small room, and the step of 160 connections of `cargo xtask fast-probe nginx` fails.
        let fast = !cfg!(feature = "break-fast-room")
            && self.map.kind_piece(posix_map::Kind::Fast).is_some();
        if quota <= BIG_QUOTA && !fast && !(self.lazy_room && quota >= LAZY_ROOM_QUOTA) {
            return Err(ENOMEM);
        }
        if self.room() == 0 || !self.map.has_room_for_object() {
            return Err(ENOMEM);
        }
        let pages = posix_map::space::MAX_BITS_BYTES / PAGE;
        let address = self.space.limit();
        self.within_address_space(pages)?;
        let length = (pages * PAGE) as u64;
        let memory = sys::mem_create(length).map_err(|_| ENOMEM)?;
        let kept = sys::handle_duplicate(&memory, KEPT).map_err(|_| ENOMEM)?;
        drop(memory);
        sys::mem_map(
            &config().process,
            &kept,
            0,
            length,
            address,
            Access::ReadWrite,
        )
        .map_err(|e| self.refused(e))?;
        self.map
            .push(
                address,
                pages,
                Access::ReadWrite,
                0,
                Object {
                    kind: posix_map::Kind::RoomMap,
                    ..Object::new(kept, false, None)
                },
            )
            .map_err(|_| ENOMEM)?;
        // SAFETY: the object is new, so its bytes are zeros; the map keeps
        // it for as long as the process lives (its kind refuses `munmap`,
        // `mprotect` and `MAP_FIXED` over it), and the heap's lock gives
        // this borrow alone.
        unsafe { self.space.extend(address as *mut u8) };
        self.space.set(address, pages, Page::Own);
        Ok(())
    }

    /// A new chunk of the heap with room for `needed` pages: twice the last
    /// one, 64 KiB to 64 MiB, or less when the room has no run so long.
    fn grow(&mut self, needed: usize) -> Result<(), i32> {
        let began = rt::time::now();
        let result = self.grow_chunk(needed);
        self.grows += 1;
        self.grow_longest = self.grow_longest.max(rt::time::now().wrapping_sub(began));
        result
    }

    fn grow_chunk(&mut self, needed: usize) -> Result<(), i32> {
        // Twice the last chunk, but no more than a sixteenth of what the
        // process's quota has left: a small process does not pay for a big
        // chunk it never fills (it keeps 64 KiB chunks), and a process with
        // megabytes grows by doubling.
        let spare = sys::process_memory(&config().process).map_or(MAX_CHUNK, |m| {
            (m.quota.saturating_sub(m.used) as usize / PAGE / 16).max(FIRST_CHUNK)
        });
        let wanted = (self.chunk * 2)
            .clamp(FIRST_CHUNK, MAX_CHUNK)
            .min(spare)
            .max(needed);
        let (pages, address) = match self.find_unbacked(wanted, false) {
            Some(at) => (wanted, at),
            None => (needed, self.find_unbacked(needed, false).ok_or(ENOMEM)?),
        };
        // A chunk the map has no room for is not made: the kernel's limit
        // of mappings is the map's.
        if self.room() == 0 || !self.map.has_room_for_object() {
            return Err(ENOMEM);
        }
        self.within_address_space(pages)?;
        let length = pages * PAGE;
        let memory = sys::mem_create(length as u64).map_err(|_| ENOMEM)?;
        // The map keeps a narrowed copy, and the full handle goes.
        let kept = sys::handle_duplicate(&memory, KEPT).map_err(|_| ENOMEM)?;
        drop(memory);
        sys::mem_map(
            &config().process,
            &kept,
            0,
            length as u64,
            address,
            Access::ReadWrite,
        )
        .map_err(|_| ENOMEM)?;
        self.map
            .push(
                address,
                pages,
                Access::ReadWrite,
                0,
                Object::new(kept, false, None),
            )
            .map_err(|_| ENOMEM)?;
        self.space.set(address, pages, Page::Free);
        self.chunk = pages;
        Ok(())
    }

    /// `pages` pages of the heap, writable again if they had lost their
    /// access, in the use `use_` (User); the pages are not zeroed.
    pub(crate) fn take(&mut self, pages: usize) -> Result<usize, i32> {
        for attempt in 0..2 {
            if let Some(address) = self.space.find(pages, Page::Free, false) {
                // The places the stacks of threads need stay free: below
                // them the pages come whole, with no cut (`restore_whole`).
                // A joining that found nothing to join is not tried again
                // until the map has grown by a few pieces.
                if self.room() <= STACK_RESERVE && self.map.len() >= self.compacted + COMPACT_AFTER
                {
                    self.compact();
                }
                if self.room() <= STACK_RESERVE
                    || self
                        .protect_or_compact(address, pages, Access::ReadWrite)
                        .is_err()
                {
                    self.restore_whole(address, pages)?;
                }
                self.space.set(address, pages, Page::User);
                return Ok(address);
            }
            if attempt == 0 {
                self.grow(pages)?;
            }
        }
        Err(ENOMEM)
    }

    /// As `take` for the Free pages exactly at `address`; ENOMEM for any
    /// other state.
    pub(crate) fn take_at(&mut self, address: usize, pages: usize) -> Result<(), i32> {
        if !self.space.all(address, pages, Page::Free) {
            return Err(ENOMEM);
        }
        self.protect(address, pages, Access::ReadWrite)?;
        self.space.set(address, pages, Page::User);
        Ok(())
    }

    /// An object of its own for `pages` pages, mapped with `access` (any
    /// but ReadExec) at `at`, or at the top of the room's free address
    /// space; `shared` objects carry the flag for `fork`. The pages are
    /// zeros. The returned index is the object's in the map.
    pub(crate) fn make_own(
        &mut self,
        at: Option<usize>,
        pages: usize,
        access: Access,
        shared: bool,
        source: Source,
        guard: usize,
    ) -> Result<(usize, usize), i32> {
        // A hole below the pages is kept free of anything else: its pages
        // are the room's, no entry of the kernel's table.
        let address = match at {
            Some(address) if self.space.all(address, pages, Page::Unbacked) => address,
            Some(_) => return Err(ENOMEM),
            None => self.find_unbacked(pages + guard, true).ok_or(ENOMEM)? + guard * PAGE,
        };
        if self.room() == 0 || !self.map.has_room_for_object() {
            return Err(ENOMEM);
        }
        self.within_address_space(pages)?;
        let length = (pages * PAGE) as u64;
        let Source {
            existing,
            offset,
            back,
            may_write,
            dirty,
            wait_key,
            lazy,
        } = source;
        let kept = match existing {
            Some(kept) => kept,
            None => {
                // An object for a file covers it from its first page.
                let memory =
                    sys::mem_create(((offset + pages) * PAGE) as u64).map_err(|_| ENOMEM)?;
                let kept = sys::handle_duplicate(&memory, KEPT).map_err(|_| ENOMEM)?;
                drop(memory);
                kept
            }
        };
        let first = if access == Access::None {
            Access::ReadWrite
        } else {
            access
        };
        sys::mem_map(
            &config().process,
            &kept,
            (offset * PAGE) as u64,
            length,
            address,
            first,
        )
        .map_err(|e| self.refused(e))?;
        if shared {
            posix_sync::note_shared();
        }
        let index = self
            .map
            .push(address, pages, first, offset, {
                let mut object = Object::new(kept, shared, back);
                object.may_write = may_write;
                object.dirty = dirty;
                object.wait_key = wait_key;
                object.lazy = lazy;
                object
            })
            .map_err(|_| ENOMEM)?;
        self.space.set(address, pages, Page::Own);
        if guard != 0 {
            self.space.set(address - guard * PAGE, guard, Page::Own);
            let piece = self.map.find(address).ok_or(ENOMEM)?;
            self.map.set_guard(piece, guard);
        }
        if access == Access::None {
            // The object has one piece and the table has room for the
            // piece, so only the failure of the kernel can refuse this.
            if let Err(error) = self.protect(address, pages, Access::None) {
                let _ = self.unmap(address, pages);
                self.space.set(address, pages, Page::Unbacked);
                return Err(error);
            }
        }
        Ok((index, address))
    }

    /// The pages of a `take` go back to the heap and lose their access
    /// (#187): the next touch is a fault. The kernel never joins mappings,
    /// so each cut stays; when the table runs short of places, the free runs
    /// are joined first (`compact`), and when that does not help the pages
    /// go back with their access: unmapping never fails for want of a place.
    pub(crate) fn give(&mut self, address: usize, pages: usize) {
        self.space.set(address, pages, Page::Free);
        if self.room() < RESERVE + 2 {
            self.compact();
        }
        let _ = self.protect_or_compact(address, pages, Access::None);
    }

    /// Joins the pieces of each run of free pages into as few as the
    /// object's chunks allow, with no access: the pieces are unmapped and
    /// the object mapped again over the same pages, which keep their
    /// frames. Nothing in a free run is in use, and the heap's lock is held.
    fn compact(&mut self) {
        let base = self.space.base();
        let mut from = 0;
        // A run at a time: the words of the room with no free page cost
        // one comparison each (`Space::next_run`).
        while let Some((first, count)) = self.space.next_run(from, Page::Free) {
            let (at, pages) = (base + first * PAGE, count);
            from = first + count;
            let inside = self
                .map
                .walk(at, pages)
                .filter(|&(i, from, count)| {
                    let piece = self.map.piece(i);
                    piece.address == from && piece.pages() == count
                })
                .count();
            if inside >= 2 && self.map.edges(at, pages) <= self.room() {
                self.repaint(at, pages);
            }
        }
        self.compacted = self.map.len();
    }

    /// Makes the free pages of the range pieces of no access, as few as
    /// the objects allow. On a refusal of the kernel the pages that could
    /// not be mapped again are taken out of use (state User): nothing of
    /// the layer touches them.
    fn repaint(&mut self, address: usize, pages: usize) {
        // (address, pages, object, first page of the object)
        let mut seen = [(0usize, 0usize, 0usize, 0usize); posix_map::MAX_PIECES];
        let mut n = 0;
        let end = address + pages * PAGE;
        let mut at = address;
        while at < end {
            let Some(index) = self.map.find(at) else {
                return;
            };
            let piece = *self.map.piece(index);
            let to = end.min(piece.end());
            let count = (to - at) / PAGE;
            let first = piece.offset() + (at - piece.address) / PAGE;
            // SAFETY: free pages, which nothing uses.
            if unsafe { sys::mem_unmap(&config().process, at, (to - at) as u64) }.is_err() {
                // Nothing of this piece changed; what was unmapped before
                // is mapped again below.
                break;
            }
            if self.map.unmap_keep(index, at, count).is_err() {
                return;
            }
            seen[n] = (at, count, piece.object(), first);
            n += 1;
            at = to;
        }
        let mut i = 0;
        while i < n {
            let (start, mut count, object, first) = seen[i];
            let mut j = i + 1;
            while j < n
                && seen[j].2 == object
                && seen[j].0 == start + count * PAGE
                && seen[j].3 == first + count
            {
                count += seen[j].1;
                j += 1;
            }
            let handle = &self.map.object(object).handle;
            let mapped = sys::mem_map(
                &config().process,
                handle,
                (first * PAGE) as u64,
                (count * PAGE) as u64,
                start,
                Access::Read,
            );
            if mapped.is_err()
                || self
                    .map
                    .push_piece(start, count, Access::Read, first, object)
                    .is_err()
            {
                self.space.set(start, count, Page::User);
            } else if self.protect(start, count, Access::None).is_err() {
                // The pages stay readable: no harm.
            }
            i = j;
        }
    }
}

/// The nanoseconds the next `map_pages` sleeps before the heap's section,
/// 0 for none: for the probe of relibc's allocator across a fork (its
/// lock held by a thread that waits in the kernel outside the layer's
/// sections).
static PROBE_SLEEP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static PROBE_SLEEP_ENTERED: AtomicBool = AtomicBool::new(false);

/// The next `map_pages` sleeps `ns` nanoseconds first, for the probes.
pub fn probe_sleep_next(ns: u64) {
    PROBE_SLEEP_ENTERED.store(false, Ordering::Release);
    PROBE_SLEEP.store(ns, Ordering::Release);
}

/// Sleeps as long as the armed probe says, once, before a mapping.
pub(crate) fn probe_pause() {
    let ns = PROBE_SLEEP.swap(0, Ordering::AcqRel);
    if ns != 0 {
        PROBE_SLEEP_ENTERED.store(true, Ordering::Release);
        crate::threads::sleep::probe_pause(ns);
    }
}

/// Whether an actual mapping consumed the armed allocator sleep probe.
pub fn probe_sleep_entered() -> bool {
    PROBE_SLEEP_ENTERED.load(Ordering::Acquire)
}

/// Whether heap ownership was published by startup.
pub(crate) fn ready() -> bool {
    READY.load(Ordering::Acquire)
}

/// Bootstrap admission never registers a waiter with its temporary Block.
/// The pages keep their access: nothing here calls the kernel for a
/// mapping.
pub(crate) fn try_map_pages(size: usize) -> Result<NonNull<u8>, i32> {
    if !ready() {
        return Err(crate::constants::EAGAIN);
    }
    let _guard = HEAP_LOCK.try_lock().ok_or(crate::constants::EAGAIN)?;
    // SAFETY: this successful guard provides the only heap/map borrow.
    let state = unsafe { &mut *HEAP.0.get() };
    let pages = size / PAGE;
    let address = state.take(pages)?;
    // SAFETY: the room gave this exact mapping exclusively to admission.
    unsafe { core::ptr::write_bytes(address as *mut u8, 0, size) };
    NonNull::new(address as *mut u8).ok_or(ENOMEM)
}

/// Give an ended or unpublished native page back without blocking under TABLE.
/// # Safety
/// The caller owns these whole pages and has ended every reader and waiter.
pub(crate) unsafe fn try_unmap_pages(pointer: NonNull<u8>, size: usize) -> bool {
    let Some(_guard) = HEAP_LOCK.try_lock() else {
        return false;
    };
    // SAFETY: the guard gives the only borrow; the caller owns the pages.
    let state = unsafe { &mut *HEAP.0.get() };
    state
        .space
        .set(pointer.as_ptr() as usize, size / PAGE, Page::Free);
    true
}

/// Maps the `pages` pages of `memory`, read and write, at a free address of
/// the room of the layer's mappings; the address. The layer takes the handle,
/// and the mapping stays until the process ends. ENOMEM past the room, the
/// limits or the table. A process with such a mapping can no longer fork or
/// exec.
pub fn map_object(memory: Handle<Memory>, pages: usize) -> Result<usize, i32> {
    heap(|state| state.map_fast(memory, pages, 0))
}

/// Zeroed whole pages for an anonymous mapping (relibc's mmap): no header,
/// so any whole pages of them go back with `unmap_pages`.
pub fn map_pages(size: usize) -> Result<NonNull<u8>, i32> {
    probe_pause();
    if size == 0 || !size.is_multiple_of(PAGE) {
        return Err(EINVAL);
    }
    let address = heap(|state| state.take(size / PAGE))?;
    // SAFETY: the heap gave `size` bytes there to this caller alone.
    unsafe { core::ptr::write_bytes(address as *mut u8, 0, size) };
    NonNull::new(address as *mut u8).ok_or(ENOMEM)
}

/// Gives back whole pages of a mapping of `map_pages`: they lose their
/// access (#187).
///
/// # Safety
/// The pages came from `map_pages`, are not given back yet, and nothing
/// uses them any more.
pub unsafe fn unmap_pages(pointer: NonNull<u8>, size: usize) {
    heap(|state| state.give(pointer.as_ptr() as usize, size / PAGE));
}

/// Borrow the process handle kept alive by the initialized heap.
pub fn process() -> &'static Handle<Process> {
    assert!(READY.load(Ordering::Acquire), "published heap process");
    &config().process
}
