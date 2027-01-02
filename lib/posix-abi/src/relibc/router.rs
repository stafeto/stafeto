// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The thread of the library that routes the process's signals in a process
//! with a thread of real time (#1845). The service asks for the entry of one
//! thread, the router, when it sets a signal on the page. A router among the
//! program's threads waits for the processor behind every thread above it,
//! and so do the signals of all the others. This thread stands at the ceiling
//! of the process, blocks every signal and only runs `signals::route`: the
//! thread that gets a signal, and when it runs, follows from the program's own
//! priorities. It has no budget, so the kernel holds it at the `free` level of
//! the process like every such thread: where the program's highest threads
//! stand there too, it takes turns with them.
//!
//! It is made at the first moment the process has a thread of real time and
//! another one: in `create`, for the thread just made, or after a change of
//! policy (`sched::thread_set`). It stays for the life of the image, on the
//! CPU of the first thread of real time it saw. It holds a place of the table
//! of threads and stays out of what counts the program's threads: the page's
//! mask of threads and the question whether a thread is the last.
//!
//! The default actions that end or stop the process are its own: it takes the
//! signal from the page itself, so that a busy thread above the one that lets the
//! signal through delays nothing. The action comes all the same only while a
//! thread of the program lets the signal through. Its mask never opens.

use super::{EXITED, LIVE, PLACES, ROUTER, ROUTER_LOCK, TABLE, TABLE_LOCK, borrowed};
use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use posix_thread::{Block, flag};
use rt::handle::{Channel, Handle, Thread};

/// The router's stack: `route`, and the delivery of a default action.
const STACK: usize = 16 * 1024;
/// relibc's PTHREAD_CREATE_DETACHED.
const DETACHED: c_int = 1;
/// Every signal the kernel of signals lets a thread block: the routing thread's mask.
pub(super) const BLOCKED: u64 = !posix_signals::UNBLOCKABLE;
/// Every signal a program may block, as `pthread_sigmask` takes it.
const ALL: u64 = posix_signals::VALID & !posix_signals::UNBLOCKABLE;

/// The number of the routing thread, 0 while there is none.
static THREAD: AtomicU64 = AtomicU64::new(0);
/// The number of the thread that is making it, 0 while nobody is.
static MAKING: AtomicU64 = AtomicU64::new(0);
/// The CPU it is to be made on.
static CPU: AtomicU8 = AtomicU8::new(0);
/// The CPU each place's thread was made on: a thread never moves.
static CPU_OF: [AtomicU8; PLACES] = [const { AtomicU8::new(0) }; PLACES];

/// relibc's `pthread_attr_t`.
#[repr(C, align(8))]
struct Attr([u8; 56]);

unsafe extern "C" {
    fn pthread_attr_init(attr: *mut Attr) -> c_int;
    fn pthread_attr_setstacksize(attr: *mut Attr, size: usize) -> c_int;
    fn pthread_attr_setdetachstate(attr: *mut Attr, state: c_int) -> c_int;
    fn pthread_create(
        thread: *mut *mut c_void,
        attr: *const Attr,
        start: extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> c_int;
}

/// A hook of the posix-threads probe, run while MAKING is set.
#[cfg(feature = "thread-probe")]
static MAKING_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "thread-probe")]
pub fn probe_router_hook(hook: fn()) {
    MAKING_HOOK.store(hook as usize, Ordering::SeqCst);
}

#[cfg(feature = "thread-probe")]
pub fn probe_router_making() -> bool {
    MAKING.load(Ordering::SeqCst) != 0
}

#[cfg(feature = "thread-probe")]
fn probe_making() {
    let hook = MAKING_HOOK.swap(0, Ordering::SeqCst);
    if hook != 0 {
        // SAFETY: only `probe_router_hook` stores a value, a `fn()`.
        let hook: fn() = unsafe { core::mem::transmute::<usize, fn()>(hook) };
        hook();
    }
}

/// Whether thread `id` is the routing thread.
pub(crate) fn is_router(id: u64) -> bool {
    id != 0 && THREAD.load(Ordering::Acquire) == id
}

/// How many places of the table the routing thread holds.
pub(super) fn count() -> usize {
    usize::from(THREAD.load(Ordering::Acquire) != 0)
}

/// Records the CPU of the thread in place `index`, made with `cpu` for
/// `thread_create_on`: the CPU plus one, or 0 for the caller's.
pub(super) fn made_on(index: usize, cpu: u8) {
    let cpu = match cpu {
        0 => crate::cpus::current(),
        cpu => usize::from(cpu) - 1,
    };
    CPU_OF[index].store(cpu as u8, Ordering::Release);
}

/// For `create` called by thread `me`: when it makes the routing thread, the
/// CPU for `thread_create_on`.
pub(super) fn being_made_by(me: u64) -> Option<u8> {
    (me != 0 && MAKING.load(Ordering::Acquire) == me).then(|| CPU.load(Ordering::Acquire) + 1)
}

/// `create` made the routing thread, number `id`.
pub(super) fn made(id: u64) {
    THREAD.store(id, Ordering::Release);
}

/// The start of thread `id` was refused.
pub(super) fn refused(id: u64) {
    let _ = THREAD.compare_exchange(id, 0, Ordering::AcqRel, Ordering::Acquire);
}

/// A forked child has one thread, number `id`, and no routing thread.
pub(super) fn after_fork(id: u64) {
    THREAD.store(0, Ordering::Release);
    MAKING.store(0, Ordering::Release);
    if let Some(index) = (id as usize).checked_sub(1).filter(|i| *i < PLACES) {
        made_on(index, 0);
    }
}

/// The CPU of the first thread of real time in the table.
fn first_real_time_cpu() -> Option<u8> {
    let _guard = TABLE_LOCK.lock();
    TABLE.iter().enumerate().find_map(|(index, place)| {
        if place.state.flags() & (LIVE | EXITED) != LIVE {
            return None;
        }
        // SAFETY: a LIVE place's block lives until the place goes, and only
        // `collect` frees a place, under TABLE_LOCK, after EXITED.
        let block = unsafe { (place.block.load(Ordering::Acquire) as *const Block).as_ref() }?;
        (block.flags.load(Ordering::SeqCst) & flag::EXITING == 0
            && crate::sched::real_time(block.sched.load(Ordering::Relaxed)))
        .then(|| CPU_OF[index].load(Ordering::Acquire))
    })
}

/// Makes the routing thread when the process has a thread of real time and
/// another one, and no routing thread yet. A lack of a place or of memory
/// leaves the routing where it is; the next thread or change of policy tries
/// again.
pub(crate) fn ensure_router() {
    // The routing thread is made with pthread_create, which allocates.
    debug_assert!(!posix_sync::critical(), "a thread is made inside a section");
    if cfg!(feature = "break-router-main-only")
        || THREAD.load(Ordering::Acquire) != 0
        || MAKING.load(Ordering::Acquire) != 0
        || crate::process::page()
            .threads
            .load(Ordering::Acquire)
            .count_ones()
            < 2
    {
        return;
    }
    let Some(mut cpu) = first_real_time_cpu() else {
        return;
    };
    if cfg!(feature = "break-router-cpu") {
        cpu = (usize::from(cpu) + 1).rem_euclid(crate::cpus::count()) as u8;
    }
    let me = crate::threads::own_block().thread_id;
    if me == 0 {
        return;
    }
    // While MAKING names this thread, `create` on it makes the routing thread: a handler of the
    // program that ran here would make threads of its own, fork or leave by siglongjmp. Signals
    // stay blocked and cancellation disabled until the mark is gone, and both come back as they
    // were.
    let shut = !cfg!(feature = "break-router-handlers-open");
    let cancel = shut && crate::relibc::set_cancel_enabled(false) == Ok(true);
    let mask = shut
        .then(|| {
            crate::signals::pthread_sigmask(posix_types::constants::SIG_SETMASK, Some(ALL)).ok()
        })
        .flatten();
    make(me, cpu);
    if cancel {
        let _ = crate::relibc::set_cancel_enabled(true);
    }
    if let Some(mask) = mask {
        let _ = crate::signals::pthread_sigmask(posix_types::constants::SIG_SETMASK, Some(mask));
    }
}

/// Makes the routing thread on `cpu`, unless another thread is making it.
fn make(me: u64, cpu: u8) {
    if MAKING
        .compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    #[cfg(feature = "thread-probe")]
    probe_making();
    // Another thread may have made it since the look above.
    if THREAD.load(Ordering::Acquire) == 0 {
        CPU.store(cpu, Ordering::Release);
        let mut attr = Attr([0; 56]);
        let mut thread = core::ptr::null_mut();
        // SAFETY: relibc's calls on an attribute object of its size, and a
        // start routine that never returns.
        unsafe {
            if pthread_attr_init(&mut attr) == 0
                && pthread_attr_setstacksize(&mut attr, STACK) == 0
                && pthread_attr_setdetachstate(&mut attr, DETACHED) == 0
            {
                let _ = pthread_create(&mut thread, &attr, route_signals, core::ptr::null_mut());
            }
        }
    }
    MAKING.store(0, Ordering::Release);
}

/// Takes the router's role from the program thread that has it; false when the process service
/// did not get it.
fn take_role(own: u64) -> bool {
    let _order = ROUTER_LOCK.lock();
    let Some(place) = (own as usize).checked_sub(1).and_then(|i| TABLE.get(i)) else {
        return false;
    };
    let native = borrowed::<Thread>(place.native.load(Ordering::Acquire));
    let Ok(copy) = crate::process::router_copy(&native) else {
        return false;
    };
    let before = ROUTER.swap(own, Ordering::AcqRel);
    // The service asks for the entry once it took the router: the mask of the
    // kernel keeps the exchange whole.
    let _ = rt::upcall::mask();
    let sent = crate::process::send_router(copy).is_ok();
    if !sent {
        ROUTER.store(before, Ordering::Release);
    }
    // SAFETY: the mask above is this function's own.
    let _ = unsafe { rt::upcall::enable() };
    sent
}

extern "C" fn route_signals(_: *mut c_void) -> *mut c_void {
    let block = crate::threads::own_block();
    block
        .flags
        .fetch_or(flag::CANCEL_DISABLED, Ordering::SeqCst);
    // The process service refuses for a lack of room alone: the thread asks again, less often
    // each time, and meanwhile the thread with the role routes.
    let mut pause = 1_000_000i64;
    while !take_role(block.thread_id) {
        let _ = crate::threads::sleep::nanosleep(crate::metadata::Timespec {
            tv_sec: pause / 1_000_000_000,
            tv_nsec: pause % 1_000_000_000,
        });
        pause = (pause * 2).min(1_000_000_000);
    }
    let channel =
        Handle::<Channel>::borrowed(rt::abi::Handle(block.channel.load(Ordering::Relaxed)));
    loop {
        // What came before the role, and what a notice to the channel says.
        crate::signals::route_and_deliver();
        // The entry that the service asks for interrupts this wait and routes.
        let _ = crate::fast::receive(&channel);
    }
}
