// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The core file of a process that a signal ends (docs/crash-core.md). The
//! dying process writes it itself: nobody else can read its registers.
//!
//! It is off until RLIMIT_CORE says otherwise, and the file is its owner's
//! alone, since it holds whatever secrets the memory holds. A process that
//! is set-ID, that changed a user or group identifier, or whose program its
//! caller may not read leaves none.
//!
//! The thread the signal ends takes the dump. It asks every other thread
//! for its entry; each publishes the context the entry saved and sleeps for
//! good. A thread parked for an exec or a fork takes no entry: it publishes
//! its context as it parks and withdraws it as it goes on. A thread inside a critical section of the layer does so as it
//! leaves the section, so once all have published the layer's locks are
//! free. The dumper runs at the usual level from then on.
//!
//! The crashed thread may have next to no stack left and the process next to
//! no memory, so the room of the dump (a page no access reaches, the stack of
//! the dump and what it works in) is mapped ahead: when the soft RLIMIT_CORE
//! becomes more than 0, by `setrlimit` or at the start of a program that
//! inherits such a limit; `fork` copies it. A process with no room takes no
//! core and asks nothing. The dump runs on the stack of the room;
//! `cargo xtask start-stack` holds its chain within that stack.

use crate::allocation::try_heap;
use crate::constants::*;
use crate::mmap::{MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE};
use crate::names::AT_FDCWD;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use elfcore::{CodeId, PAGE, Region, Run, Stopped, Thread, text};
use posix_thread::{Block, flag};
use rt::abi::{Access, Policy, ThreadState};
use rt::handle::{Channel, Handle};
use rt::{sys, upcall};

/// The threads of one core: the table of threads of the layer.
const THREADS: usize = crate::relibc::PLACES;
/// The segments of one core.
const RUNS: usize = 2048;
/// The stack of the dump: more than twice the deepest chain of the calls of
/// the data file service.
const STACK: usize = 128 * 1024;
/// The regions: every piece of the map, the writable segments of the image
/// and a stack of each thread outside the map.
const REGIONS: usize = posix_map::MAX_PIECES + 4 + THREADS;
/// How long the dumper waits for the other threads.
const WAIT_NS: u64 = 1_000_000_000;
const LOOK_NS: u64 = 1_000_000;
/// The time the whole dump has; past it the core is cut.
const TOTAL_NS: u64 = 30_000_000_000;
/// The longest value of STAFETO_CORE the dumper keeps.
const DESTINATION: usize = 128;
/// The console takes the lines in pieces of this many bytes.
const CONSOLE_PIECE: usize = 256;
const POLLOUT: i16 = 4;
/// How close to a fault a stack pointer lies that ran off its stack.
const OVERFLOW_REACH: u64 = 64 * 1024;

/// The place of each thread's published context (`rt::upcall::Context`): 0
/// until the thread stands or parks. The context lies on the thread's stack and
/// lives as long as the process for a thread that stands, since it never goes
/// on, and as long as the park for a parked one (`parked`).
static CONTEXTS: [AtomicUsize; THREADS] = [const { AtomicUsize::new(0) }; THREADS];
/// The block of the thread that dumps, 0 while none does.
static DUMPER: AtomicUsize = AtomicUsize::new(0);
/// The room of the dump, 0 while the process has none.
static ROOM: AtomicUsize = AtomicUsize::new(0);
/// The bytes of the room.
const ROOM_SIZE: usize = (PAGE + STACK + size_of::<Work>()).next_multiple_of(PAGE);
/// Whether a core was tried: WCOREDUMP of the status.
static ATTEMPTED: AtomicBool = AtomicBool::new(false);
/// The name of the program, set at its start.
static NAME: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
/// The ELF headers of the program and of the shared library in memory.
static IMAGE: AtomicUsize = AtomicUsize::new(0);
static LIBRARY: AtomicUsize = AtomicUsize::new(0);
static REFUSED: AtomicBool = AtomicBool::new(false);
/// STAFETO_CORE as the program started with it, and its length plus one (0
/// for none, more than `DESTINATION` for a value too long to keep).
static VALUE: [AtomicU8; DESTINATION] = [const { AtomicU8::new(0) }; DESTINATION];
static VALUE_LEN: AtomicUsize = AtomicUsize::new(0);

/// What the start of a program tells the dumper: its name (argv\[0\]), its
/// ELF header (0 where the image has none to name), where the shared library
/// lies (0 for none), whether it may leave no core (set-ID, or a file its
/// caller cannot read) and the value of STAFETO_CORE.
pub fn configure(
    name: &[u8],
    image: usize,
    library: usize,
    refused: bool,
    destination: Option<&[u8]>,
) {
    let base = name.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
    let mut bytes = [0u8; 16];
    let len = name[base..].len().min(15);
    bytes[..len].copy_from_slice(&name[base..base + len]);
    let (words, _) = bytes.as_chunks::<8>();
    for (slot, word) in NAME.iter().zip(words) {
        slot.store(u64::from_le_bytes(*word), Ordering::Relaxed);
    }
    IMAGE.store(image, Ordering::Relaxed);
    LIBRARY.store(library, Ordering::Relaxed);
    REFUSED.store(refused, Ordering::Relaxed);
    if let Some(value) = destination {
        for (slot, &byte) in VALUE.iter().zip(value) {
            slot.store(byte, Ordering::Relaxed);
        }
        VALUE_LEN.store(value.len() + 1, Ordering::Relaxed);
    }
}

/// Runs `wait`, the park of the calling thread for a stop, with the thread's
/// context published for a core that is taken meanwhile. `native` is the
/// frame of the entry that brought the park, or null. A process with no room
/// for a dump takes no core and pays one load here.
#[inline(always)]
pub(crate) fn parked(me: &Block, native: *const upcall::Context, wait: impl FnOnce()) {
    if ROOM.load(Ordering::Relaxed) == 0 || cfg!(feature = "break-core-park-unpublished") {
        return wait();
    }
    if native.is_null() {
        parked_here(me, wait);
    } else {
        publish(me, native);
        wait();
        withdraw(me, native);
    }
}

/// `parked` for a park with no entry: the context is taken here, in a frame of
/// its own, so that a park with dumps off holds no room for it.
#[inline(never)]
fn parked_here(me: &Block, wait: impl FnOnce()) {
    let context = here();
    publish(me, &raw const context);
    wait();
    withdraw(me, core::ptr::null());
}

fn publish(me: &Block, context: *const upcall::Context) {
    if let Some(slot) = CONTEXTS.get((me.thread_id as usize).wrapping_sub(1)) {
        slot.store(context as usize, Ordering::SeqCst);
    }
}

/// Takes the context of a thread that goes on out of its place. A dump that
/// began meanwhile may hold it already: the thread then stands, deeper in the
/// same frames. The store comes first, so a dumper that reads the place later
/// finds it empty.
fn withdraw(me: &Block, native: *const upcall::Context) {
    publish(me, core::ptr::null());
    if active() {
        // SAFETY: the frame of this entry, or null.
        unsafe { stand(native) };
    }
}

/// In a forked child only the calling thread exists: no context of the
/// parent's threads stays.
pub(crate) fn after_fork() {
    for slot in &CONTEXTS {
        slot.store(0, Ordering::Relaxed);
    }
}

/// Whether a thread is taking a core now.
#[inline(always)]
pub(crate) fn active() -> bool {
    DUMPER.load(Ordering::SeqCst) != 0
}

/// Whether `me` is the thread that takes the core.
#[inline(always)]
pub(crate) fn is_dumper(me: &Block) -> bool {
    DUMPER.load(Ordering::SeqCst) == core::ptr::from_ref(me) as usize
}

/// The signals whose default action is to end the process with a core
/// (XBD signal.h).
fn dumps(signal: i32) -> bool {
    use posix_types::constants as c;
    [
        c::SIGQUIT,
        c::SIGILL,
        c::SIGTRAP,
        c::SIGABRT,
        c::SIGBUS,
        c::SIGFPE,
        c::SIGSEGV,
        c::SIGSYS,
        c::SIGXCPU,
        c::SIGXFSZ,
    ]
    .contains(&signal)
}

/// The bytes a core of this process may take: RLIMIT_CORE, within
/// RLIMIT_FSIZE, and `proto_process::CORE_UNLIMITED_BYTES` for an unlimited
/// RLIMIT_CORE; 0 for no core.
fn limit() -> u64 {
    let refused = REFUSED.load(Ordering::Relaxed)
        || (!cfg!(feature = "break-core-credentials") && crate::process::credentials_changed())
        || crate::process::getuid() != crate::process::geteuid()
        || crate::process::getgid() != crate::process::getegid();
    if refused {
        return 0;
    }
    let soft = |resource| crate::resources::get(resource).map_or(0, |l| l.soft);
    // RLIMIT_CORE is 4, RLIMIT_FSIZE 1.
    proto_process::core_bytes(soft(4), soft(1))
}

/// The end of the process by `signal`, with its core where one is wanted.
/// `native` is the frame of the entry that brought the signal (null without
/// one) and `address` the address of a fault.
///
/// # Safety
/// `native` is null or the live frame of this entry.
#[inline(never)]
#[cold]
pub(crate) unsafe fn end(
    signal: i32,
    native: *const upcall::Context,
    code: i32,
    address: u64,
) -> ! {
    if dumps(signal) && !posix_sync::critical() {
        // SAFETY: the caller's promise.
        unsafe { dump(signal, native, code, address) };
    }
    // The end that `proto_process::End` reads as WCOREDUMP.
    let core = if ATTEMPTED.load(Ordering::SeqCst) {
        0x80
    } else {
        0
    };
    crate::signals::sys_exit_signal(signal | core)
}

/// What the thread that dumps hands down its stacks.
struct Request {
    signal: i32,
    code: i32,
    address: u64,
    context: usize,
    me: &'static Block,
}

/// Maps the room of the dump, once: for a soft RLIMIT_CORE above 0, in a
/// program that may leave a core. With no memory for it the process goes on
/// and leaves no core.
pub fn prepare() {
    if REFUSED.load(Ordering::Relaxed) || ROOM.load(Ordering::SeqCst) != 0 {
        return;
    }
    let mapped = crate::mmap::mmap(
        0,
        ROOM_SIZE,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        None,
    );
    let at = match mapped {
        Ok(at) => at,
        Err(error) => {
            rt::println!(
                "core dumps are off for process {}: no memory for their room (errno {error})",
                crate::process::getpid()
            );
            return;
        }
    };
    let _ = crate::mmap::mprotect(at, PAGE, 0);
    if ROOM
        .compare_exchange(0, at, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        // Another thread mapped it first.
        let _ = crate::mmap::munmap(at, ROOM_SIZE);
    }
}

/// Takes the core of the process, if it may leave one. Returns when the core
/// is written or cannot be, and at once for a fault inside the dump.
///
/// # Safety
/// `native` is null or the live frame of this entry.
#[inline(never)]
unsafe fn dump(signal: i32, native: *const upcall::Context, code: i32, address: u64) {
    let room = ROOM.load(Ordering::SeqCst);
    if room == 0 {
        return;
    }
    let me = crate::threads::own_block();
    let owner = core::ptr::from_ref(me) as usize;
    if let Err(other) = DUMPER.compare_exchange(0, owner, Ordering::SeqCst, Ordering::SeqCst) {
        if other == owner {
            return;
        }
        // SAFETY: the caller's promise.
        unsafe { stand(native) };
    }
    // No handler and no cancellation from here on.
    me.mask.store(!0, Ordering::SeqCst);
    me.flags.fetch_or(flag::CANCEL_DISABLED, Ordering::SeqCst);
    let own;
    let context = if native.is_null() {
        own = here();
        &raw const own
    } else {
        native
    };
    // An entry that comes during the dump stays on the stack it interrupts:
    // the alternate stack may hold the frames of the crash.
    let _ = upcall::set_stack(0, 0);
    let request = Request {
        signal,
        code,
        address,
        context: context as usize,
        me,
    };
    let top = room + PAGE + STACK;
    // SAFETY: the holder of `DUMPER` alone runs on the stack of the room, the
    // `STACK` bytes below `top`, and works in the `Work` above it.
    unsafe {
        crate::altstack::on_stack(top as u64, || {
            // Every field of `Work` takes zeros.
            core::ptr::write_bytes(top as *mut u8, 0, size_of::<Work>());
            take_on_stack(
                &mut *(top as *mut Work),
                &request,
                &(room..room + ROOM_SIZE),
            );
        });
    }
}

/// The registers of the caller, for a thread that stands without an entry's
/// frame: what a debugger needs to walk its stack.
#[inline(always)]
fn here() -> upcall::Context {
    let mut context = upcall::Context {
        registers: [0; 31],
        sp: 0,
        pc: 0,
        pstate: 0,
        tls: 0,
        ipc: 0,
        vectors: [0; 32],
        fpcr: 0,
        fpsr: 0,
    };
    // SAFETY: reads the registers that a call keeps, the stack pointer and
    // the thread pointer into the context.
    unsafe {
        core::arch::asm!(
            "stp x19, x20, [{c}, #152]",
            "stp x21, x22, [{c}, #168]",
            "stp x23, x24, [{c}, #184]",
            "stp x25, x26, [{c}, #200]",
            "stp x27, x28, [{c}, #216]",
            "stp x29, x30, [{c}, #232]",
            "mov {t}, sp",
            "str {t}, [{c}, #248]",
            "adr {t}, .",
            "str {t}, [{c}, #256]",
            "mrs {t}, tpidr_el0",
            "str {t}, [{c}, #272]",
            c = in(reg) &mut context,
            t = out(reg) _,
            options(nostack),
        );
    }
    context
}

/// The calling thread stands for the core of another: it publishes its
/// context and sleeps until the process ends.
///
/// # Safety
/// `native` is null or the live frame of this entry.
#[inline(never)]
#[cold]
pub(crate) unsafe fn stand(native: *const upcall::Context) -> ! {
    let own;
    let context = if native.is_null() {
        own = here();
        &raw const own
    } else {
        native
    };
    let block = crate::threads::own_block();
    let _ = upcall::mask();
    publish(block, context);
    let raw = block.channel.load(Ordering::Relaxed);
    let channel = Handle::<Channel>::borrowed(rt::abi::Handle(raw));
    loop {
        if raw == 0 || crate::fast::receive(&channel).is_err() {
            let _ = sys::yield_now();
        }
    }
}

/// A thread of the core: its number and its published context (0: none).
#[derive(Clone, Copy)]
struct Seat {
    id: u32,
    context: usize,
}

/// A region with what `page` needs to skip the pages with no frame.
#[derive(Clone, Copy)]
struct Piece {
    region: Region,
    /// The handle of a lazy object (0 for any other) and the page of the
    /// object the region starts at.
    lazy: u64,
    first: u64,
    /// A thread's stack pointer lies in it, or in the hole below it.
    stack: bool,
}

/// What the dump works in, in its room.
struct Work {
    runs: [Run; RUNS],
    page: [u8; PAGE],
    /// Whole lines, or the bytes of the file, on their way out.
    out: [u8; PAGE],
    pieces: [Piece; REGIONS],
    seats: [Seat; THREADS],
    count: usize,
    threads: usize,
    /// The time, in nanoseconds of the monotonic clock, past which the dump
    /// reads and writes no more.
    deadline: u64,
}

struct Process<'a> {
    pieces: &'a [Piece],
    seats: &'a [Seat],
    deadline: u64,
}

impl elfcore::Target for Process<'_> {
    fn threads(&self) -> usize {
        self.seats.len()
    }

    fn thread(&self, index: usize) -> Thread {
        let seat = self.seats[index];
        let mut thread = Thread::new(seat.id);
        // SAFETY: a published context lives as long as the process, and the
        // first seat's frame lives while the dump runs.
        if let Some(c) = unsafe { (seat.context as *const upcall::Context).as_ref() } {
            thread.x = c.registers;
            thread.sp = c.sp;
            thread.pc = c.pc;
            thread.pstate = c.pstate;
            thread.tls = c.tls;
            thread.vectors = c.vectors;
            thread.fpsr = c.fpsr as u32;
            thread.fpcr = c.fpcr as u32;
        }
        thread
    }

    fn regions(&self, each: &mut dyn FnMut(Region)) {
        // The stacks first: a core cut short keeps its backtraces.
        for p in self.pieces.iter().filter(|p| p.stack) {
            each(p.region);
        }
        for p in self.pieces.iter().filter(|p| !p.stack) {
            each(p.region);
        }
    }

    fn late(&self) -> bool {
        now() >= self.deadline
    }

    fn page(&self, address: u64, page: &mut [u8; PAGE]) -> bool {
        let Some(p) = self.pieces.iter().find(|p| {
            address
                .checked_sub(p.region.address)
                .is_some_and(|at| at < (p.region.pages * PAGE) as u64)
        }) else {
            return false;
        };
        if p.lazy != 0 {
            let memory = Handle::<rt::handle::Memory>::borrowed(rt::abi::Handle(p.lazy));
            let number = p.first + (address - p.region.address) / PAGE as u64;
            // A page with no frame stays without one.
            if !sys::memory_present(&memory, number, 1).is_ok_and(|(bits, _)| bits & 1 != 0) {
                return false;
            }
        }
        // SAFETY: a readable page of the process's map, its image or a
        // stack; every other thread stands.
        unsafe {
            core::ptr::copy_nonoverlapping(address as *const u8, page.as_mut_ptr(), PAGE);
        }
        true
    }
}

fn add(work: &mut Work, address: usize, end: usize, flags: u32, lazy: u64, first: u64) {
    if address < end && work.count < REGIONS {
        work.pieces[work.count] = Piece {
            region: Region {
                address: address as u64,
                pages: (end - address) / PAGE,
                flags,
            },
            lazy,
            first,
            stack: false,
        };
        work.count += 1;
    }
}

fn covered(work: &Work, address: usize) -> bool {
    work.pieces[..work.count].iter().any(|p| {
        address
            .checked_sub(p.region.address as usize)
            .is_some_and(|at| at < p.region.pages * PAGE)
    })
}

/// Marks the piece of each thread's stack: the one that holds its stack
/// pointer, or, for a thread that ran off its stack, the nearest writable
/// one above.
fn mark_stacks(work: &mut Work) {
    for i in 0..work.threads {
        // SAFETY: as in `Process::thread`.
        let context = unsafe { (work.seats[i].context as *const upcall::Context).as_ref() };
        let Some(sp) = context.map(|c| c.sp) else {
            continue;
        };
        let pieces = &mut work.pieces[..work.count];
        let end = |p: &Piece| p.region.address + (p.region.pages * PAGE) as u64;
        let at = pieces
            .iter()
            .position(|p| sp > p.region.address && sp <= end(p))
            .or_else(|| {
                (0..pieces.len())
                    .filter(|&n| {
                        pieces[n].region.address >= sp
                            && pieces[n].region.flags & elfcore::WRITE != 0
                    })
                    .min_by_key(|&n| pieces[n].region.address)
            });
        if let Some(at) = at {
            pieces[at].stack = true;
        }
    }
}

/// The memory of the process: the readable pieces of the layer's map that
/// are its own (no code, no device, no file shared with others), the
/// writable segments of an image the map does not show, and the stacks
/// outside the map. False when a thread holds the heap's lock.
fn collect(work: &mut Work, cut: &core::ops::Range<usize>, request: &Request) -> bool {
    let top = rt::abi::INIT_STACK_TOP as usize;
    // Whether the map holds the main stack.
    let mut mapped = false;
    let taken = try_heap(|state| {
        mapped = state.map.find(top - 1).is_some();
        for piece in state.map.iter() {
            let object = state.map.object(piece.object());
            let access = piece.access();
            if access == Access::None
                || access == Access::ReadExec
                || object.special()
                || (object.shared && object.back.is_some())
            {
                continue;
            }
            let flags = elfcore::READ
                | if access == Access::ReadWrite {
                    elfcore::WRITE
                } else {
                    0
                };
            let start = piece.address;
            let end = start + piece.pages() * PAGE;
            let lazy = if object.lazy {
                object.handle.raw().0
            } else {
                0
            };
            // The dump's own room is no part of the core.
            for (from, to) in [(start, end.min(cut.start)), (start.max(cut.end), end)] {
                if from < to {
                    let first = (piece.offset() * PAGE + (from - start)) / PAGE;
                    add(work, from, to, flags, lazy, first as u64);
                }
            }
        }
    });
    if taken.is_none() {
        return false;
    }
    if let Some(image) = Image::at(IMAGE.load(Ordering::Relaxed)) {
        for segment in image.segments() {
            if segment.kind == 1 && segment.flags & elfcore::WRITE != 0 {
                let address = segment.address.wrapping_add(image.bias);
                let start = address as usize & !(PAGE - 1);
                if !covered(work, start) {
                    let end = ((address + segment.memory) as usize).next_multiple_of(PAGE);
                    add(work, start, end, elfcore::READ | elfcore::WRITE, 0, 0);
                }
            }
        }
    }
    for i in 0..work.threads {
        // SAFETY: as in `Process::thread`.
        let context = unsafe { (work.seats[i].context as *const upcall::Context).as_ref() };
        let Some(sp) = context.map(|c| c.sp as usize) else {
            continue;
        };
        // A program init started has its main stack outside the map: from
        // its stack pointer to its top. A pointer that ran off that stack
        // points below its pages, which nothing here may read.
        let overflowed = i == 0
            && request.signal == posix_types::constants::SIGSEGV
            && (sp as u64).abs_diff(request.address) < OVERFLOW_REACH;
        if !mapped && !overflowed && sp < top && top - sp < 8 << 20 && !covered(work, sp) {
            add(
                work,
                sp & !(PAGE - 1),
                top,
                elfcore::READ | elfcore::WRITE,
                0,
                0,
            );
        }
    }
    mark_stacks(work);
    true
}

/// Asks every other thread to stand and waits for them, WAIT_NS at most;
/// fills the seats after the first and returns how many are taken and the
/// caller's own native handle.
fn stop(seats: &mut [Seat; THREADS], me: &Block, total: u64) -> (usize, Option<u64>) {
    let level = (me.base_level.load(Ordering::Relaxed) as u8).max(1);
    let timer = sys::channel_create_wait(level).ok().and_then(|channel| {
        sys::timer_create(&channel, level)
            .ok()
            .map(|timer| (channel, timer))
    });
    let deadline = (now() + WAIT_NS).min(total);
    let mut asked = 0u64;
    let mut own = None;
    #[cfg(feature = "break-core-stop-retry")]
    crate::signals::hold_for_core(me);
    loop {
        // Every delivery of another thread finds the stop held and stands. A
        // stop that was being released is taken on a later pass, and all are
        // asked again.
        if !cfg!(feature = "break-core-stop-retry") && crate::signals::hold_for_core(me) {
            asked = 0;
        }
        let mut waiting = false;
        let mut taken = 1;
        crate::relibc::each_live(|index, native, block| {
            if core::ptr::eq(block, me) {
                own = Some(native);
                return;
            }
            if cfg!(feature = "break-core-one-thread") {
                return;
            }
            let thread = Handle::<rt::handle::Thread>::borrowed(rt::abi::Handle(native));
            let state = sys::thread_info(&thread).map(|info| info.state);
            if matches!(
                state,
                Ok(ThreadState::Ended | ThreadState::Stopped) | Err(_)
            ) {
                return;
            }
            let context = CONTEXTS[index].load(Ordering::SeqCst);
            if context == 0 {
                waiting = true;
                if block.flags.load(Ordering::SeqCst) & flag::SIGNALS_READY != 0
                    && asked & 1 << index == 0
                {
                    asked |= 1 << index;
                    let _ = sys::thread_upcall_request(&thread);
                }
            }
            if taken < THREADS {
                seats[taken] = Seat {
                    id: block.thread_id as u32,
                    context,
                };
                taken += 1;
            }
        });
        if !waiting || now() >= deadline {
            return (taken, own);
        }
        match &timer {
            Some((channel, timer)) => {
                if sys::timer_set(timer, now() + LOOK_NS).is_ok() {
                    let _ = crate::fast::receive(channel);
                }
            }
            None if cfg!(feature = "break-core-no-wait") => return (taken, own),
            // No quota for the channel and the timer: the others run while
            // this thread yields, until the same deadline. It yields at the
            // ordinary level, so that threads below its own run too.
            None => {
                lower(me, own);
                let _ = sys::yield_now();
            }
        }
    }
}

fn now() -> u64 {
    rt::time::ticks_to_ns(rt::time::now())
}

/// Writes all of `bytes` to `fd` before `deadline`.
fn put(fd: i32, mut bytes: &[u8], deadline: u64) -> Result<(), Stopped> {
    while !bytes.is_empty() {
        if now() >= deadline {
            return Err(Stopped);
        }
        match crate::write(fd, bytes) {
            Ok(n) if n > 0 => bytes = &bytes[n..],
            Err(EINTR) => {}
            _ => return Err(Stopped),
        }
    }
    Ok(())
}

/// Writes `bytes` to the terminal on descriptor 2, waiting for it no longer
/// than until `deadline`.
fn put_terminal(mut bytes: &[u8], deadline: u64) -> Result<(), Stopped> {
    while !bytes.is_empty() {
        let left = deadline.checked_sub(now()).ok_or(Stopped)?;
        let mut items = [posix_types::PollFd {
            fd: 2,
            events: POLLOUT,
            revents: 0,
        }];
        match crate::wait::poll(&mut items, Some(left), None) {
            Ok(1..) => {}
            Err(EINTR) => continue,
            _ => return Err(Stopped),
        }
        let n = bytes.len().min(CONSOLE_PIECE);
        put(2, &bytes[..n], deadline)?;
        bytes = &bytes[n..];
    }
    Ok(())
}

/// Whether `fd` is a terminal: the console way of a core goes nowhere else,
/// so that no socket carries it away and no full pipe holds the dump.
fn terminal(fd: u32) -> bool {
    use posix_fs::Target;
    crate::shared::held(fd, |transport, target| {
        Ok(transport.terminal_number(target).is_some()
            || matches!(target, Target::Input | Target::Output | Target::Error))
    })
    .unwrap_or(false)
}

/// The bytes of the file, a page at a time, up to the limit.
struct File<'a> {
    fd: i32,
    room: &'a mut [u8; PAGE],
    held: usize,
    left: u64,
    written: u64,
    deadline: u64,
}

impl File<'_> {
    fn flush(&mut self) -> Result<(), Stopped> {
        let n = core::mem::take(&mut self.held);
        put(self.fd, &self.room[..n], self.deadline)?;
        self.written += n as u64;
        Ok(())
    }
}

impl elfcore::Sink for File<'_> {
    fn write(&mut self, mut bytes: &[u8]) -> Result<(), Stopped> {
        while !bytes.is_empty() {
            let n = bytes
                .len()
                .min(PAGE - self.held)
                .min(usize::try_from(self.left).unwrap_or(usize::MAX));
            if n == 0 {
                return Err(Stopped);
            }
            self.room[self.held..self.held + n].copy_from_slice(&bytes[..n]);
            self.held += n;
            self.left -= n as u64;
            bytes = &bytes[n..];
            if self.held == PAGE {
                self.flush()?;
            }
        }
        Ok(())
    }
}

/// The lines of a dump, up to the limit counted in bytes of the core.
struct Capped<'a, 'b, F: FnMut(&[u8]) -> Result<(), Stopped>> {
    lines: &'a mut text::Lines<'b, F>,
    left: u64,
}

impl<F: FnMut(&[u8]) -> Result<(), Stopped>> elfcore::Sink for Capped<'_, '_, F> {
    fn write(&mut self, bytes: &[u8]) -> Result<(), Stopped> {
        let n = bytes
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        self.lines.write(&bytes[..n])?;
        self.left -= n as u64;
        if n < bytes.len() {
            Err(Stopped)
        } else {
            Ok(())
        }
    }
}

/// `directory`/core.`pid` into `out`, NUL not included.
fn path<'a>(out: &'a mut [u8; 256], directory: &[u8], pid: u32) -> Option<&'a [u8]> {
    let mut number = [0u8; 10];
    let mut at = number.len();
    let mut n = pid;
    loop {
        at -= 1;
        number[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    let parts: [&[u8]; 4] = [
        directory,
        if directory.is_empty() { b"" } else { b"/" },
        b"core.",
        &number[at..],
    ];
    let mut len = 0;
    for part in parts {
        out.get_mut(len..len + part.len())?.copy_from_slice(part);
        len += part.len();
    }
    Some(&out[..len])
}

/// A new file for the core, the owner's alone: an older one of the name
/// goes, and a link put in its place is not followed (O_EXCL).
fn create(path: &[u8]) -> Option<i32> {
    let _ = crate::names::unlinkat(AT_FDCWD, path, 0);
    crate::open_policy(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600, 0).ok()
}

/// The ELF header of an image in memory: what the dump takes from it.
struct Image {
    header: usize,
    /// Added to an address of the file to give the address in memory.
    bias: u64,
}

impl Image {
    /// The image whose header lies at `header` (0 for none).
    fn at(header: usize) -> Option<Image> {
        let image = Image { header, bias: 0 };
        if header == 0 {
            return None;
        }
        // The first PT_LOAD holds the header at its start.
        let bias = image
            .segments()
            .find(|s| s.kind == 1)
            .map_or(0, |s| header as u64 - s.address);
        Some(Image { header, bias })
    }

    fn word(&self, at: usize) -> u64 {
        // SAFETY: the ELF header and its program headers, which lld maps
        // with the read-only data.
        unsafe { core::ptr::read_unaligned((self.header + at) as *const u64) }
    }

    fn entry(&self) -> u64 {
        self.word(24).wrapping_add(self.bias)
    }

    fn headers(&self) -> u64 {
        self.header as u64 + self.word(32)
    }

    fn segments(&self) -> impl Iterator<Item = Segment> + '_ {
        let offset = self.word(32) as usize;
        let count = (self.word(56) & 0xffff) as usize;
        (0..count).map(move |i| {
            let at = offset + 56 * i;
            let first = self.word(at);
            Segment {
                kind: first as u32,
                flags: (first >> 32) as u32,
                address: self.word(at + 16),
                file: self.word(at + 32),
                memory: self.word(at + 40),
            }
        })
    }

    /// The identity of the code: the first executable PT_LOAD.
    fn code(&self) -> Option<CodeId> {
        let segment = self
            .segments()
            .find(|s| s.kind == 1 && s.flags & elfcore::EXEC != 0)?;
        // SAFETY: the code of the image, mapped read and execute.
        let bytes = unsafe {
            core::slice::from_raw_parts(
                segment.address.wrapping_add(self.bias) as *const u8,
                segment.file as usize,
            )
        };
        Some(CodeId {
            crc: text::crc32(0, bytes),
            len: segment.file,
        })
    }
}

struct Segment {
    kind: u32,
    flags: u32,
    address: u64,
    file: u64,
    memory: u64,
}

/// The value of STAFETO_CORE into `out`: None without one, an empty slice
/// for a value too long to use.
fn destination(out: &mut [u8; DESTINATION]) -> Option<&[u8]> {
    let len = VALUE_LEN.load(Ordering::Relaxed).checked_sub(1)?;
    if len > DESTINATION {
        return Some(&[]);
    }
    for (byte, slot) in out.iter_mut().zip(&VALUE[..len]) {
        *byte = slot.load(Ordering::Relaxed);
    }
    Some(&out[..len])
}

/// The dump itself, on its own stack.
#[unsafe(export_name = "stafeto_core_take")]
#[inline(never)]
extern "C" fn take_on_stack(work: &mut Work, request: &Request, room: &core::ops::Range<usize>) {
    let limit = limit();
    if limit == 0 {
        return;
    }
    ATTEMPTED.store(true, Ordering::SeqCst);
    let pid = crate::process::getpid() as u32;
    work.deadline = now() + TOTAL_NS;
    let deadline = work.deadline;
    // The other threads stop first. The heap's lock is free once every
    // thread stands; a thread that does not answer may hold it, and then
    // there is no core.
    work.seats[0] = Seat {
        id: request.me.thread_id as u32,
        context: request.context,
    };
    let (threads, own) = stop(&mut work.seats, request.me, deadline);
    work.threads = threads;
    lower(request.me, own);
    if !collect(work, room, request) {
        rt::println!("core-dump {pid} skipped: a thread holds the heap");
        return;
    }
    let mut name = [0u8; 16];
    let (words, _) = name.as_chunks_mut::<8>();
    for (word, slot) in words.iter_mut().zip(&NAME) {
        *word = slot.load(Ordering::Relaxed).to_le_bytes();
    }
    let len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    let image = Image::at(IMAGE.load(Ordering::Relaxed));
    let library = Image::at(LIBRARY.load(Ordering::Relaxed));
    let info = elfcore::Info {
        pid,
        ppid: crate::process::getppid() as u32,
        uid: crate::process::geteuid(),
        gid: crate::process::getegid(),
        signal: request.signal,
        code: request.code,
        address: request.address,
        name: &name[..len],
        entry: image.as_ref().map_or(0, Image::entry),
        phdr: image.as_ref().map_or(0, Image::headers),
        base: library.as_ref().map_or(0, |l| l.header as u64),
        program_code: image.as_ref().and_then(Image::code),
        library_code: library.as_ref().and_then(Image::code),
    };
    let target = Process {
        pieces: &work.pieces[..work.count],
        seats: &work.seats[..work.threads],
        deadline,
    };
    let room = elfcore::Room {
        runs: &mut work.runs,
        page: &mut work.page,
        limit,
    };
    let mut value = [0u8; DESTINATION];
    let chosen = destination(&mut value);
    if chosen == Some(b"console") {
        if !terminal(2) {
            rt::println!("core-dump {pid} skipped: descriptor 2 is no terminal");
            return;
        }
        let Ok(mut lines) =
            text::Lines::begin(pid, &mut work.out, |bytes| put_terminal(bytes, deadline))
        else {
            return;
        };
        let mut capped = Capped {
            lines: &mut lines,
            left: limit,
        };
        let cut = elfcore::write(&info, &target, room, &mut capped).is_err();
        let _ = lines.end();
        if cut {
            rt::println!("core-dump {pid} cut");
        }
        return;
    }
    let mut buffer = [0u8; 256];
    let mut opened = None;
    let directories: [&[u8]; 2] = match chosen {
        Some(directory) => [directory, directory],
        None => [b"/data", b""],
    };
    for directory in directories {
        if chosen.is_some() && directory.is_empty() {
            break;
        }
        if let Some(path) = path(&mut buffer, directory, pid)
            && let Some(fd) = create(path)
        {
            opened = Some((fd, path.len()));
            break;
        }
    }
    let Some((fd, len)) = opened else {
        rt::println!("core-dump {pid} skipped: no file for the dump");
        return;
    };
    let mut file = File {
        fd,
        room: &mut work.out,
        held: 0,
        left: limit,
        written: 0,
        deadline,
    };
    let result = elfcore::write(&info, &target, room, &mut file);
    let flushed = file.flush();
    let written = file.written;
    let _ = crate::close(fd);
    let path = core::str::from_utf8(&buffer[..len]).unwrap_or("?");
    let cut = if result.is_err() || flushed.is_err() {
        " (cut short)"
    } else {
        ""
    };
    rt::println!("core-dump {pid} wrote {written} bytes to {path}{cut}");
}

/// Lowers the dumper to the level of an ordinary thread once the others
/// stand: a thread of a high level reads its memory below the services it
/// would delay.
fn lower(me: &Block, own: Option<u64>) {
    let Some(native) = own else {
        return;
    };
    let Ok((level, _)) = crate::sched::level_of(crate::sched::SCHED_OTHER, 0) else {
        return;
    };
    if u32::from(level) < me.base_level.load(Ordering::Relaxed) {
        let thread = Handle::<rt::handle::Thread>::borrowed(rt::abi::Handle(native));
        let _ = sys::thread_set_priority(&thread, level, Policy::RoundRobin);
    }
}
