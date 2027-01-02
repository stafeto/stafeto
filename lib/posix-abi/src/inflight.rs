// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The records of the calls under way in a thread, on the stacks of the calls: the long
//! operations a service holds (`Long`, long.rs), which a jump or the end of the thread cancels,
//! the holds of descriptions by calls outside the lock (`Loan`, shared.rs), which it gives back,
//! and the reads that use memory `fork` leaves out of a child: the arena of the file cache,
//! the generation pages and the buffer of the large reads (the cells of the data window have
//! records of their own in `datawin`).
//!
//! A handler may fork in the middle of such a read, and the child returns into it. The fork looks
//! at the records of its thread and gives the child private copies of the memory they name
//! (`keeps`), so the interrupted code reads what the parent's read at the fork. Only the forking
//! thread's records count: the child has no other thread.
//!
//! A record lies on the stack of its read, linked into the list of its thread's place, newest
//! first; its own address is its frame. A jump out of a handler (`siglongjmp`, `longjmp`), the
//! end of the thread and a fork walk the list while the frames are intact. A program that leaves
//! a handler by `longjmp` to another stack in the middle of a read and frees the read's stack
//! without resuming it leaves a record that points into freed memory.
//!
//! A child that forked out of a read keeps the file cache as copied and turns it off; its own
//! children inherit that until `exec`. A jump out of a read that takes or holds the lock of the
//! cache turns the cache of the process off as well: the table under the lock may be half changed.
//!
//! The requests that a child does not send with the parent's handles are the ones made from
//! these reads: SNAPSHOT_FD and the portions of a fill of the file cache, GENERATION of a data
//! file, and the read through the buffer. Other requests of an interrupted frame still name the
//! parent's handles (#1948).

use crate::change::frame_at;
use crate::filecache;
use core::cell::Cell;
use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering, compiler_fence};
use entries::nested;
use posix_fs::Target;
use posix_map::{Kind, PAGE};

/// A record of a read through the file cache.
pub(crate) const CACHE: u32 = 1;
/// A record of a read through the buffer of the large reads.
pub(crate) const BUFFER: u32 = 2;
/// The thread takes or holds the lock of the file cache: it may go on to any of the pieces.
const LOCKED: u32 = 4;
/// The entry the record pins is this call's to fill.
const FILLING: u32 = 8;
/// The record of a long operation that a service holds for the thread (`Long`).
const LONG: u32 = 16;
/// The record of the hold of a description by a call (`Loan`).
const LOAN: u32 = 32;
/// The bytes of the longest cancel of a long operation.
const CANCEL_MAX: usize = 48;

/// No entry, no cell.
const NONE: u32 = u32::MAX;

/// The record of one read, on the read's stack. All but `previous` is the reading thread's alone.
pub(crate) struct Node {
    previous: AtomicPtr<Node>,
    what: AtomicU32,
    /// The entry of the cache the read pins, `NONE` for none.
    entry: AtomicU32,
    /// The cell of the read buffer the read holds, `NONE` for none.
    cell: AtomicU32,
    /// An address in the piece of the arena the read uses, 0 for none.
    at: AtomicUsize,
    /// The forks that had made the process when the read began.
    forks: AtomicU32,
}

/// The head of a thread's list, on a cache line of its own: a read writes its own thread's
/// alone. The lock of the cache, the reader counts and the hit counter stay shared.
#[repr(align(64))]
struct Head(AtomicPtr<Node>);

/// The newest record of the thread of each place.
static HEADS: [Head; crate::relibc::PLACES] =
    [const { Head(AtomicPtr::new(ptr::null_mut())) }; crate::relibc::PLACES];
/// The forks that made this process, counted from the first program.
static FORKS: AtomicU32 = AtomicU32::new(0);

fn head() -> Option<&'static AtomicPtr<Node>> {
    let place = usize::try_from(crate::relibc::current())
        .ok()?
        .checked_sub(1)?;
    HEADS.get(place).map(|head| &head.0)
}

/// The place of the number `id` goes to a new thread, with no reads under way.
pub(crate) fn reset_place(id: u64) {
    if let Some(head) = HEADS.get(usize::try_from(id).unwrap_or(0).wrapping_sub(1)) {
        head.0.store(ptr::null_mut(), Ordering::Relaxed);
    }
}

/// The forks that made this process.
pub(crate) fn forks() -> u32 {
    FORKS.load(Ordering::Relaxed)
}

impl Node {
    pub(crate) const fn new() -> Node {
        Node {
            previous: AtomicPtr::new(ptr::null_mut()),
            what: AtomicU32::new(0),
            entry: AtomicU32::new(NONE),
            cell: AtomicU32::new(NONE),
            at: AtomicUsize::new(0),
            forks: AtomicU32::new(0),
        }
    }

    /// Links the record into the calling thread's list. None for a thread with no place, whose
    /// read goes by the service. The borrow holds the record where it is until it leaves.
    pub(crate) fn enter(&self, what: u32) -> Option<Record<'_>> {
        Self::enter_at(ptr::from_ref(self), what)
    }

    /// `enter` of the record at `at`, which may be the first field of a larger one.
    fn enter_at<'a>(at: *const Node, what: u32) -> Option<Record<'a>> {
        // SAFETY: the caller's borrow of the record, which the returned value carries on.
        let node: &'a Node = unsafe { &*at };
        let head = head()?;
        node.what.store(what, Ordering::Relaxed);
        node.forks.store(forks(), Ordering::Relaxed);
        node.previous
            .store(head.load(Ordering::Relaxed), Ordering::Relaxed);
        // A handler of this thread sees a whole record once it sees it at all.
        head.store(at.cast_mut(), Ordering::Release);
        Some(Record {
            node,
            head,
            not_send: PhantomData,
        })
    }
}

/// A long operation a service holds for the thread: what cancels it for a call that will not come
/// back to it. The record is the first field, so the list's pointer names the whole.
#[repr(C)]
pub(crate) struct Long {
    node: Node,
    session: u64,
    authenticated: bool,
    duplicable: bool,
    len: u8,
    cancel: [u8; CANCEL_MAX],
}

impl Long {
    /// None for a request longer than any cancel of the services.
    pub(crate) fn new(
        session: u64,
        authenticated: bool,
        duplicable: bool,
        request: &[u8],
    ) -> Option<Long> {
        debug_assert!(
            request.len() <= CANCEL_MAX,
            "a cancel longer than its record"
        );
        let mut cancel = [0; CANCEL_MAX];
        cancel.get_mut(..request.len())?.copy_from_slice(request);
        Some(Long {
            node: Node::new(),
            session,
            authenticated,
            duplicable,
            len: request.len() as u8,
            cancel,
        })
    }

    /// Links the record, as `Node::enter`.
    pub(crate) fn enter(&self) -> Option<Record<'_>> {
        Node::enter_at(ptr::from_ref(self).cast::<Node>(), LONG)
    }

    /// Sends the cancel. A child of `fork` sends none: the operation is the parent's.
    fn leave_behind(&self) {
        // The deliberate break `break-jump-keeps-waits`: the service keeps the operation.
        if cfg!(feature = "break-jump-keeps-waits")
            || self.node.forks.load(Ordering::Relaxed) != forks()
        {
            return;
        }
        let _masked = crate::open_driver::Masked::enter();
        crate::long::send_left(
            self.session,
            &self.cancel[..usize::from(self.len)],
            self.authenticated,
            self.duplicable,
        );
    }
}

/// The hold of a description by a call that runs outside the lock of the files (`shared::held`).
/// A call that will not come back to give it back would keep the description open and its place
/// of the table of holds taken.
#[repr(C)]
pub(crate) struct Loan {
    node: Node,
    target: Cell<Option<Target>>,
}

impl Loan {
    pub(crate) const fn new() -> Loan {
        Loan {
            node: Node::new(),
            target: Cell::new(None),
        }
    }

    /// Links the record of the hold of `target`, as `Node::enter`: under the lock of the files,
    /// with the hold itself.
    pub(crate) fn enter(&self, target: Target) -> Option<Record<'_>> {
        self.target.set(Some(target));
        Node::enter_at(ptr::from_ref(self).cast::<Node>(), LOAN)
    }

    /// Gives the hold back. A child of `fork` has no holds of its own to give.
    fn leave_behind(&self) {
        // The deliberate break `break-jump-keeps-waits`.
        if cfg!(feature = "break-jump-keeps-waits")
            || self.node.forks.load(Ordering::Relaxed) != forks()
        {
            return;
        }
        let Some(target) = self.target.take() else {
            return;
        };
        // A jump runs this under a deferral of the kernel, where a send answers Interrupted as
        // long as another entry is pending: the release of a description closed meanwhile
        // would go round for ever, or be lost.
        let _masked = crate::open_driver::Masked::enter();
        if let Ok(Some(release)) = crate::shared::with_files(|files| Ok(files.unhold(target))) {
            let _ = crate::shared::release_target(release);
        }
    }
}

/// A linked record, unlinked when the value drops. A jump out of a handler and the end of the
/// thread unlink it from their hooks, with what it holds.
pub(crate) struct Record<'a> {
    node: &'a Node,
    head: &'static AtomicPtr<Node>,
    not_send: PhantomData<*const ()>,
}

/// The link of the list of `head` that names `node`, None when none does.
fn link_to(head: &'static AtomicPtr<Node>, node: *const Node) -> Option<&'static AtomicPtr<Node>> {
    let mut link = head;
    loop {
        let next = link.load(Ordering::Acquire);
        if ptr::eq(next, node) {
            return Some(link);
        }
        // SAFETY: a linked record lies in a frame that is still there (the module's contract);
        // the link is used no longer than the walk.
        link = unsafe { &next.as_ref()?.previous };
    }
}

impl Record<'_> {
    /// Whether a fork happened since the read began: this is the child, and the handles and
    /// the shared memory the read started with are the parent's.
    pub(crate) fn forked(&self) -> bool {
        self.node.forks.load(Ordering::Relaxed) != forks()
    }

    fn set(&self, on: u32, off: u32) {
        let what = self.node.what.load(Ordering::Relaxed);
        self.node.what.store(what & !off | on, Ordering::Release);
    }

    /// The thread is about to take the lock of the cache. From here to `unlocked` a jump out of
    /// the read counts the lock as held.
    pub(crate) fn locking(&self) {
        self.set(LOCKED, 0);
    }

    pub(crate) fn unlocked(&self) {
        self.set(0, LOCKED);
    }

    /// The read uses the arena at `at`.
    pub(crate) fn reads(&self, at: usize) {
        self.node.at.store(at, Ordering::Release);
    }

    /// The read holds a pin of `entry`; `filling` for the pin of a fill.
    pub(crate) fn pins(&self, entry: u16, filling: bool) {
        if filling {
            self.set(FILLING, 0);
        } else {
            self.set(0, FILLING);
        }
        self.node.entry.store(u32::from(entry), Ordering::Release);
    }

    /// The pin is about to be given back or handed on. Said first: a jump in between leaves the
    /// pin where it is and gives it back once at most. A jump between this and the verdict of a
    /// fill leaves the entry Filling for the life of the process, with its pages (64 at most).
    pub(crate) fn unpins(&self) {
        self.node.entry.store(NONE, Ordering::Release);
    }

    /// The read holds the cell `index` of the read buffer, None once it is about to give it back.
    pub(crate) fn holds_cell(&self, index: Option<u32>) {
        self.node
            .cell
            .store(index.unwrap_or(NONE), Ordering::Release);
    }
}

impl Drop for Record<'_> {
    fn drop(&mut self) {
        // The newest record is this one, unless a handler switched stacks between reads.
        if let Some(link) = link_to(self.head, self.node) {
            link.store(
                self.node.previous.load(Ordering::Relaxed),
                Ordering::Release,
            );
            // No later write to the frame of the node moves above the unlink: a handler
            // that finds the node finds it whole.
            compiler_fence(Ordering::SeqCst);
        }
    }
}

/// `send`, which names the parent's handles by number, unless the process is a child that
/// `forked` out of the middle of the call: there a number may name another object, and a service
/// would write into it. The entries are masked from the look to the reply, so no handler forks in
/// between. `send` takes no lock of the layer: `stop_others` counts a masked thread that awaits a
/// reply as stopped. Handlers and cancellation wait for the one request: the queue of the service
/// and one step of a read at most. A request the service had taken could not be interrupted
/// before either, and SIGKILL ends the process all the same.
pub(crate) fn unforked<T>(forked: impl FnOnce() -> bool, send: impl FnOnce() -> T) -> Option<T> {
    let _masked = crate::open_driver::Masked::enter();
    (!forked()).then(send)
}

/// Gives back what the record holds; the record is unlinked by the caller.
fn release(node: &Node) {
    let what = node.what.load(Ordering::Acquire);
    if what & LOAN != 0 {
        // SAFETY: only `Loan::enter` links with this bit, by a pointer to its whole record.
        unsafe { &*ptr::from_ref(node).cast::<Loan>() }.leave_behind();
        return;
    }
    if what & LONG != 0 {
        // SAFETY: only `Long::enter` links with this bit, by a pointer to its whole record.
        unsafe { &*ptr::from_ref(node).cast::<Long>() }.leave_behind();
        return;
    }
    // The deliberate break `break-posix-fork-lock-kept`: the cache stays on under its lock.
    if what & LOCKED != 0 && !cfg!(feature = "break-posix-fork-lock-kept") {
        filecache::turn_off();
    }
    let entry = node.entry.swap(NONE, Ordering::AcqRel);
    if entry != NONE {
        filecache::abandoned(entry as u16, what & FILLING != 0);
    }
    let cell = node.cell.swap(NONE, Ordering::AcqRel);
    // A child's buffer is a new one: a cell of the parent's is not given to it.
    if cell != NONE && node.forks.load(Ordering::Relaxed) == forks() {
        crate::filebuf::give_back(cell);
    }
}

/// Unlinks and releases the calling thread's records that `over` names.
fn end(over: impl Fn(&Node) -> bool) {
    let Some(head) = head() else {
        return;
    };
    let mut link = head;
    loop {
        // SAFETY: as in `link_to`.
        let Some(node) = (unsafe { link.load(Ordering::Acquire).as_ref() }) else {
            return;
        };
        if over(node) {
            release(node);
            link.store(node.previous.load(Ordering::Relaxed), Ordering::Release);
        } else {
            link = &node.previous;
        }
    }
}

/// A jump of the calling thread to the frame `target`: its reads with frames below are over.
pub(crate) fn abandon(target: entries::Frame) {
    // The deliberate break `break-posix-fork-record-kept`: a jump leaves the records.
    if cfg!(feature = "break-posix-fork-record-kept") {
        return;
    }
    end(|node| nested(frame_at(ptr::from_ref(node) as u64), target));
}

/// The calling thread ends: all its reads are over.
pub(crate) fn abandon_thread() {
    end(|_| true);
}

/// The calling thread's records, newest first.
fn mine() -> impl Iterator<Item = &'static Node> {
    // SAFETY: as in `link_to`; the walk ends before the caller's frame does.
    let next = |at: *mut Node| unsafe { at.as_ref() };
    core::iter::successors(
        head().and_then(|head| next(head.load(Ordering::Acquire))),
        move |node| next(node.previous.load(Ordering::Acquire)),
    )
}

/// Whether the calling thread is inside a read through the file cache.
pub(crate) fn reads_cache() -> bool {
    mine().any(|slot| slot.what.load(Ordering::Acquire) & CACHE != 0)
}

/// Whether a child of a fork by this thread gets a copy of the piece of `kind` at `address`.
/// The child asks the same of its copy of the records before it changes them.
pub(crate) fn keeps(kind: Kind, address: usize, pages: usize) -> bool {
    // The deliberate break `break-posix-fork-pieces`: the child gets none of them.
    if cfg!(feature = "break-posix-fork-pieces") {
        return false;
    }
    match kind {
        Kind::FileCache => mine().any(|slot| {
            let what = slot.what.load(Ordering::Acquire);
            let at = slot.at.load(Ordering::Acquire);
            what & CACHE != 0 && (what & LOCKED != 0 || at.wrapping_sub(address) < pages * PAGE)
        }),
        Kind::DataGenerations => reads_cache(),
        Kind::FileBuffer => mine().any(|slot| slot.what.load(Ordering::Acquire) & BUFFER != 0),
        #[cfg(feature = "data")]
        Kind::DataWindow => crate::datawin::probe_live_calls() != 0,
        _ => false,
    }
}

/// A forked child has one thread: the lists of the other places are empty.
pub(crate) fn after_fork() {
    FORKS.fetch_add(1, Ordering::Relaxed);
    let own = head().map(ptr::from_ref);
    for Head(list) in &HEADS {
        if own != Some(ptr::from_ref(list)) {
            list.store(ptr::null_mut(), Ordering::Relaxed);
        }
    }
}

// ---------------------------------------------------------------- the probe of the reads

/// The places of a read where the probe's hook is called: the lock of the cache just taken, before
/// the copy of a hit of a data file, of an immutable file, of a fill, between the portions of a
/// fill, before the copy into or out of a cell of the data window, out of the read buffer.
pub(crate) const AT_LOCK: i32 = 1;
#[cfg(feature = "data")]
pub(crate) const AT_HIT: i32 = 2;
pub(crate) const AT_IMMUTABLE: i32 = 3;
#[cfg(feature = "data")]
pub(crate) const AT_FILL: i32 = 4;
pub(crate) const AT_PORTION: i32 = 5;
#[cfg(feature = "data")]
pub(crate) const AT_CELL: i32 = 6;
pub(crate) const AT_BUFFER: i32 = 7;
/// Just after a read of a data file linked its record.
#[cfg(feature = "data")]
pub(crate) const AT_ENTERED: i32 = 8;

// The hook is built with the feature `read-probe` alone: a read of any other program has no
// indirect call, and the start path's stack bound (`cargo xtask start-stack`) none to follow.
#[cfg(feature = "read-probe")]
static HOOK: AtomicUsize = AtomicUsize::new(0);

/// Sets the function the reads call at their places, None for none (the guest probe: its
/// handler forks there).
pub fn probe_set_hook(hook: Option<extern "C" fn(i32)>) {
    #[cfg(feature = "read-probe")]
    HOOK.store(hook.map_or(0, |f| f as usize), Ordering::Release);
    #[cfg(not(feature = "read-probe"))]
    let _ = hook;
}

pub(crate) fn point(place: i32) {
    #[cfg(feature = "read-probe")]
    {
        let hook = HOOK.load(Ordering::Relaxed);
        if hook != 0 {
            // SAFETY: only `probe_set_hook` stores here, an `extern "C" fn(i32)`.
            let hook: extern "C" fn(i32) = unsafe { core::mem::transmute(hook) };
            hook(place);
        }
    }
    #[cfg(not(feature = "read-probe"))]
    let _ = place;
}

/// The records of the calling thread now.
pub fn probe_records() -> u32 {
    mine().count() as u32
}
