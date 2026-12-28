// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The thread control block (TCB) of a POSIX thread in relibc's layout
//! (spec 2, 3.5), and the block of the POSIX layer in it.
//!
//! `TPIDR_EL0` holds the address of a word, and the word the address of
//! the TCB: relibc's ABI word on AArch64, 16 bytes before the static TLS,
//! whose end the TCB starts at (relibc `Tcb::os_new`, `os_arch_activate`).
//! The TCB starts with relibc's `GenericTcb` (`tls_end`, `tls_len`,
//! `tcb_ptr`, `tcb_len`, 32 bytes), and its `os_specific` is the layer's
//! `Block`, 240 bytes aligned to 16, which relibc sees as `[u64; 30]`.
//! The layer finds its block with two loads and an add, and never writes
//! the register around its calls.
//!
//! Until relibc builds the TCB (5a′), the layer builds it in a page of its
//! own (`Page`): the ABI word at its start, the TCB 16 bytes on, the TLS
//! empty between them, as relibc's layout gives with a TLS of 0 bytes.
//! The main thread's page is in `.bss`, another thread's above its stack.

#![no_std]

use core::arch::asm;
use core::mem::{offset_of, size_of};
use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize};

/// relibc's `GenericTcb` without its `os_specific` (relibc generic-rt).
#[repr(C)]
pub struct GenericTcb {
    /// The end of the static TLS, where the TCB starts.
    pub tls_end: *mut u8,
    /// The bytes of the static TLS: none before relibc.
    pub tls_len: usize,
    /// This TCB.
    pub tcb_ptr: *mut Tcb,
    /// The bytes given to the TCB: its page.
    pub tcb_len: usize,
}

/// Bits of `Block::flags`; the depth of the thread's critical sections
/// (posix-sync) takes the bits from DEPTH_SHIFT up.
pub mod flag {
    /// The thread waits in sigwait for the signals of `Block::wait_set`.
    pub const SIGNAL_WAIT: u32 = 1 << 0;
    /// The thread holds the lock of a bucket (one at most).
    pub const BUCKET: u32 = 1 << 1;
    /// An entry came inside a critical section and waits for its end.
    pub const ENTRY_DEFERRED: u32 = 1 << 2;
    /// Cancellation was asked for.
    pub const CANCEL_PENDING: u32 = 1 << 3;
    /// Cancellation is disabled.
    pub const CANCEL_DISABLED: u32 = 1 << 4;
    /// The type of cancellation is asynchronous.
    pub const CANCEL_ASYNCHRONOUS: u32 = 1 << 5;
    /// The thread runs its cleanup and destructors on its way out.
    pub const EXITING: u32 = 1 << 6;
    /// The entry of signals is bound and enabled.
    pub const SIGNALS_READY: u32 = 1 << 7;
    /// A handler without SA_RESTART ran since a wait cleared this.
    pub const NO_RESTART: u32 = 1 << 8;
    /// The thread is in a wait by address (posix-sync), from the link of
    /// its node to the wait's last look at it.
    pub const WAITING: u32 = 1 << 9;
    /// The locks of the layer that raise their holder to the ceiling of
    /// the process (posix-sync, LayerLock::raising) the thread holds or
    /// waits for: a lock adds RAISED_ONE; while any is, the thread stays at
    /// the ceiling.
    pub const RAISED_SHIFT: u32 = 10;
    pub const RAISED_ONE: u32 = 1 << RAISED_SHIFT;
    pub const RAISED_MASK: u32 = 0x3f << RAISED_SHIFT;
    /// The thread waits with a timerfd of its own process in the set of a poll, a select or an
    /// epoll wait, or reads one: a `timerfd_settime` of another thread tells its channel to look
    /// again (`posix_abi::timerfd`).
    pub const TIMERFD_WAIT: u32 = 1 << 16;
    /// The thread waits with a signalfd of its own process in the set of a poll, a select or an
    /// epoll wait: `Block::wait_set` holds the signals it blocks and a signalfd reads, and the
    /// router and the senders of a signal to one thread tell its channel when one comes
    /// (`posix_abi::signalfd`). A sigwait sets SIGNAL_WAIT for the same two paths.
    pub const SIGNAL_POLL: u32 = 1 << 17;
    /// The depth of the scopes of `restart` (an operation that a handler without SA_RESTART ends):
    /// four bits, the most that a scope counts is RESTART_MAX.
    pub const RESTART_SHIFT: u32 = 18;
    pub const RESTART_ONE: u32 = 1 << RESTART_SHIFT;
    pub const RESTART_MASK: u32 = 0xf << RESTART_SHIFT;
    pub const RESTART_MAX: u32 = 0xf;
    /// The depth of the critical sections: a section adds DEPTH_ONE.
    pub const DEPTH_SHIFT: u32 = 22;
    pub const DEPTH_ONE: u32 = 1 << DEPTH_SHIFT;
}

/// Independent fields of the resident scope word.
pub mod levels;
pub mod restart;
pub mod scope;
pub mod turn;

/// The block of the POSIX layer for one thread: relibc's `os_specific`:
/// its signals, cancellation, its channel and timer, its node in the table
/// of waits by address, its end and its number. errno and the file state
/// are relibc's and the process's.
#[repr(C, align(16))]
pub struct Block {
    /// The thread's signal mask and its pending signals.
    pub mask: AtomicU64,
    pub pending: AtomicU64,
    /// The signals sigwait takes while `flag::SIGNAL_WAIT` is set.
    pub wait_set: AtomicU64,
    /// `flag` bits.
    pub flags: AtomicU32,
    /// The thread's own base level.
    pub base_level: AtomicU32,
    /// Handles: the thread with MANAGE, its channel, its timer. `waker`
    /// keeps its place for a copy of the channel with label 0 and NOTIFY
    /// for wakers in other processes (5b); 0 until then, nothing reads it.
    pub thread: AtomicU64,
    pub channel: AtomicU64,
    pub timer: AtomicU64,
    pub waker: AtomicU64,
    /// The node of a wait by address: its neighbours in its bucket, the
    /// address it waits on and the level it waits at.
    pub previous: AtomicUsize,
    pub next: AtomicUsize,
    pub address: AtomicUsize,
    pub level: AtomicU32,
    /// Nonzero once the thread ended; `result` is its value.
    pub end: AtomicU32,
    pub result: AtomicUsize,
    /// Room that kept the fields after it in their places when errno and
    /// the file state left (5a′).
    /// Process-origin job assignments, tagged with their epoch.
    pub stop_origin: AtomicU64,
    pub cont_origin: AtomicU64,
    /// Resident scope depth, class, delivery preparation and errno snapshot.
    pub scope: AtomicU64,
    /// The pthread number of the thread; 0 for a thread pthread does not
    /// know. Under relibc, the thread's number in the layer's table of
    /// threads plus 1 (its OsTid).
    pub thread_id: u64,
    /// Not 0 while the thread is inside a cancellation point of the layer:
    /// a request of cancellation interrupts its wait then.
    pub cancel_point: AtomicU64,
    /// Not 0 while the thread waits in the console phase of a read, for
    /// the guest probes.
    pub probe: AtomicU64,
    /// Of the pending signals, those that came from the process's page:
    /// their sender's information is the layer's, and they go back to the
    /// page when the thread blocks them or leaves.
    pub process: AtomicU64,
    /// How many handlers of signals ran on the thread: a wait that an
    /// entry ended looks whether one ran (EINTR) or none (it goes on).
    pub handled: AtomicU64,
    /// The thread's policy of scheduling (abi::Policy as a number): 0, round
    /// robin, by default (spec 2: SCHED_OTHER); FIFO when asked for. The
    /// raising locks of the layer move the thread with it.
    pub policy: AtomicU64,
    /// Epoch and pending bits for job stops and continuation.
    pub stop_word: AtomicU64,
    pub cont_word: AtomicU64,
    /// The POSIX scheduling of the thread (posix-abi sched): the policy in
    /// bits 0-7 (0 SCHED_OTHER, 1 SCHED_FIFO, 2 SCHED_RR), the priority in
    /// bits 8-15. A thread starts with its creator's.
    pub sched: AtomicU64,
    /// The scheduling for the next thread this thread makes (pthread_create
    /// with PTHREAD_EXPLICIT_SCHED), in the form of `sched` with bit 63 set;
    /// 0 for none.
    pub next_sched: AtomicU64,
    /// The levels of the PTHREAD_PRIO_PROTECT mutexes the thread holds, a
    /// byte each (0: empty); the thread runs at the highest of them.
    pub protect: AtomicU64,
    /// The level the waiters for the PTHREAD_PRIO_INHERIT mutexes the thread
    /// holds lend it: the highest of their levels, 0 for none.
    pub inherited: AtomicU32,
    /// The number of the thread that holds the PTHREAD_PRIO_INHERIT mutex
    /// this thread waits for (0 for none), the word it waits at, and the
    /// level it lends that thread.
    pub pi_owner: AtomicU32,
    pub pi_level: AtomicU32,
    /// The level the thread's timer was made at: a wait whose deadline
    /// uses the timer makes it again at `base_level` when they differ
    /// (posix-sync `wait_timer`).
    pub timer_level: AtomicU32,
    pub pi_addr: AtomicUsize,
}

/// The level the thread runs at while it holds no lock of the layer: its
/// base level, or higher when waiters for a mutex it holds lend it theirs
/// (PTHREAD_PRIO_INHERIT) or a mutex it holds has a ceiling above it
/// (PTHREAD_PRIO_PROTECT).
pub fn effective_level(block: &Block) -> u8 {
    let base = block.base_level.load(core::sync::atomic::Ordering::Relaxed) as u8;
    let inherited = block.inherited.load(core::sync::atomic::Ordering::Relaxed) as u8;
    // Every unlock of the layer comes here, and a thread holds no such mutex as a rule: one load
    // and one branch then. An iterator over the eight bytes compiles to some fifty instructions
    // and calls in the C library.
    let protect = match block.protect.load(core::sync::atomic::Ordering::Relaxed) {
        0 => 0,
        levels => highest_level(levels),
    };
    base.max(inherited).max(protect)
}

/// The highest of the levels in `Block::protect`.
#[cold]
#[inline(never)]
fn highest_level(levels: u64) -> u8 {
    levels
        .to_le_bytes()
        .into_iter()
        .map(|b| b & !levels::KEPT)
        .max()
        .unwrap_or(0)
}

/// The TCB: relibc's `Tcb` starts so, its `os_specific` the block.
#[repr(C)]
pub struct Tcb {
    pub generic: GenericTcb,
    pub block: Block,
}

/// The offset of the block in the TCB and its size: relibc's
/// `OsSpecific` must have this size (5a′ checks it).
pub const BLOCK_OFFSET: usize = 32;
pub const BLOCK_SIZE: usize = 240;
/// The offset of the TCB in a `Page`: the ABI word and its padding.
pub const TCB_OFFSET: usize = 16;
pub const PAGE_SIZE: usize = 4096;

const _: () = {
    assert!(size_of::<GenericTcb>() == BLOCK_OFFSET);
    assert!(offset_of!(Tcb, block) == BLOCK_OFFSET);
    assert!(size_of::<Block>() == BLOCK_SIZE);
    assert!(core::mem::align_of::<Block>() == 16);
    assert!(offset_of!(Block, flags) == 24);
    assert!(offset_of!(Block, thread) == 32);
    assert!(offset_of!(Block, previous) == 64);
    assert!(offset_of!(Block, end) == 92);
    assert!(offset_of!(Block, result) == 96);
    assert!(offset_of!(Block, scope) == 120);
    assert!(offset_of!(Block, thread_id) == 128);
    assert!(offset_of!(Block, cancel_point) == 136);
    assert!(offset_of!(Page, tcb) == TCB_OFFSET);
    assert!(size_of::<Page>() == PAGE_SIZE);
};

/// The page the layer builds a TCB in before relibc: the ABI word, the TCB
/// after it (the TLS between them is empty). relibc puts the word at the
/// end of a page of its own and starts the TCB on the next page, with
/// `tcb_len` the size of the page; here the TCB is 16 bytes into the page
/// and `tcb_len` is the rest of it. Nothing reads these until relibc builds
/// its own TCB (5a').
#[repr(C, align(4096))]
pub struct Page {
    abi: [usize; 2],
    tcb: Tcb,
    rest: [u8; PAGE_SIZE - TCB_OFFSET - size_of::<Tcb>()],
}

impl Page {
    /// A page of zeros, for a static.
    pub const fn new() -> Self {
        Page {
            abi: [0; 2],
            tcb: Tcb {
                generic: GenericTcb {
                    tls_end: ptr::null_mut(),
                    tls_len: 0,
                    tcb_ptr: ptr::null_mut(),
                    tcb_len: 0,
                },
                block: Block::new(),
            },
            rest: [0; PAGE_SIZE - TCB_OFFSET - size_of::<Tcb>()],
        }
    }
}

impl Default for Page {
    fn default() -> Self {
        Self::new()
    }
}

impl Block {
    pub const fn new() -> Self {
        Block {
            mask: AtomicU64::new(0),
            pending: AtomicU64::new(0),
            wait_set: AtomicU64::new(0),
            flags: AtomicU32::new(0),
            base_level: AtomicU32::new(0),
            thread: AtomicU64::new(0),
            channel: AtomicU64::new(0),
            timer: AtomicU64::new(0),
            waker: AtomicU64::new(0),
            previous: AtomicUsize::new(0),
            next: AtomicUsize::new(0),
            address: AtomicUsize::new(0),
            level: AtomicU32::new(0),
            end: AtomicU32::new(0),
            result: AtomicUsize::new(0),
            stop_origin: AtomicU64::new(0),
            cont_origin: AtomicU64::new(0),
            scope: AtomicU64::new(0),
            thread_id: 0,
            cancel_point: AtomicU64::new(0),
            probe: AtomicU64::new(0),
            process: AtomicU64::new(0),
            handled: AtomicU64::new(0),
            policy: AtomicU64::new(0),
            stop_word: AtomicU64::new(0),
            cont_word: AtomicU64::new(0),
            sched: AtomicU64::new(0),
            next_sched: AtomicU64::new(0),
            protect: AtomicU64::new(0),
            inherited: AtomicU32::new(0),
            pi_owner: AtomicU32::new(0),
            pi_level: AtomicU32::new(0),
            timer_level: AtomicU32::new(0),
            pi_addr: AtomicUsize::new(0),
        }
    }
}

impl Default for Block {
    fn default() -> Self {
        Self::new()
    }
}

/// Builds a TCB with an empty block in `page`, `len` bytes from the ABI
/// word on, which `activate` installs; returns the TCB.
///
/// # Safety
/// `page` is aligned to 16, writable for `TCB_OFFSET + size_of::<Tcb>()`
/// bytes, and nothing else uses them while a thread runs on the TCB.
pub unsafe fn build(page: *mut u8, len: usize) -> *mut Tcb {
    // SAFETY: the caller's promise covers the word and the TCB.
    unsafe {
        let tcb = page.add(TCB_OFFSET).cast::<Tcb>();
        tcb.write(Tcb {
            generic: GenericTcb {
                // The TLS is empty: it ends where the TCB starts.
                tls_end: tcb.cast(),
                tls_len: 0,
                tcb_ptr: tcb,
                tcb_len: len - TCB_OFFSET,
            },
            block: Block::new(),
        });
        // relibc's ABI word: the end of the TLS, which is the TCB.
        page.cast::<*mut Tcb>().write(tcb);
        tcb
    }
}

/// `TPIDR_EL0` of the calling thread: the address of its ABI word, or 0.
pub fn thread_pointer() -> usize {
    let pointer: usize;
    // SAFETY: reading the thread's own register changes no memory.
    unsafe {
        asm!("mrs {}, tpidr_el0", out(reg) pointer, options(nomem, nostack, preserves_flags))
    };
    pointer
}

/// The register names the ABI word of `page` from now on (0: none).
///
/// # Safety
/// `page` is 0, or holds a TCB `build` made that lives while the register
/// names it.
pub unsafe fn activate(page: *mut u8) {
    // SAFETY: the caller's promise.
    unsafe { asm!("msr tpidr_el0, {}", in(reg) page, options(nostack, preserves_flags)) };
}

/// The calling thread's TCB through the register and the ABI word; null
/// for a thread without one.
pub fn tcb() -> *mut Tcb {
    let word = thread_pointer();
    if word == 0 {
        return ptr::null_mut();
    }
    // SAFETY: a register that is not 0 names a live ABI word (`activate`).
    unsafe { *(word as *const *mut Tcb) }
}

/// The calling thread's block: its TCB plus BLOCK_OFFSET; null for a
/// thread without a TCB.
pub fn block() -> *mut Block {
    let tcb = tcb();
    if tcb.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: the block lies inside the TCB.
    unsafe { tcb.cast::<u8>().add(BLOCK_OFFSET).cast() }
}
