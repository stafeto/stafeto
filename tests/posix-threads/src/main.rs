// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Real interrupted pthread requests and application-thread process lifetime.
//! The probe is a C program on relibc: posix-crt starts it, relibc calls
//! its `main`; relibc's pthreads come through libc-ffi, the layer's
//! internals through the layer's Rust interface.

#![no_std]
#![no_main]

use core::{
    ffi::{c_char, c_int, c_void},
    ptr,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};
use libc_ffi::{self as ffi, PTHREAD_CANCEL_DISABLE};
#[cfg(not(feature = "cancel-input"))]
use libc_ffi::{
    PTHREAD_CANCEL_ENABLE, PTHREAD_DESTRUCTOR_ITERATIONS, PTHREAD_MUTEX_ERRORCHECK,
    PTHREAD_MUTEX_RECURSIVE, PTHREAD_STACK_MIN,
};
use posix_abi::{self as abi, threads};
#[cfg(not(feature = "cancel-input"))]
use posix_abi::{constants::*, tls};
#[cfg(not(feature = "cancel-input"))]
use rt::handle::Channel;
use rt::{
    abi::ThreadState,
    handle::{Handle, Thread},
    sys,
};

#[cfg(not(feature = "cancel-input"))]
mod blocks;
#[cfg(not(feature = "cancel-input"))]
mod borrow_guards;
#[cfg(not(feature = "cancel-input"))]
mod cancellation;
#[cfg(not(feature = "cancel-input"))]
mod capacity;
#[cfg(not(feature = "cancel-input"))]
mod clocks;
#[cfg(not(feature = "cancel-input"))]
mod credentials;
#[cfg(not(feature = "cancel-input"))]
mod entry_calls;
#[cfg(not(feature = "cancel-input"))]
mod futex;
#[cfg(not(feature = "cancel-input"))]
#[path = "gap.rs"]
mod gap;
#[cfg(not(feature = "cancel-input"))]
mod guard;
#[cfg(not(feature = "cancel-input"))]
mod heap_lock;
#[cfg(feature = "cancel-input")]
mod input;
#[cfg(not(feature = "cancel-input"))]
mod kill_collect;
#[cfg(not(feature = "cancel-input"))]
mod layer;
#[cfg(not(feature = "cancel-input"))]
mod long;
#[cfg(not(feature = "cancel-input"))]
#[path = "making.rs"]
mod making;
#[cfg(not(feature = "cancel-input"))]
mod mutex;
#[cfg(not(feature = "cancel-input"))]
mod native_jump;
#[cfg(not(feature = "cancel-input"))]
mod native_mode;
#[cfg(not(feature = "cancel-input"))]
mod native_scopes;
#[cfg(not(feature = "cancel-input"))]
mod once;
#[cfg(not(feature = "cancel-input"))]
mod one_thread;
#[cfg(not(feature = "cancel-input"))]
mod reentry;
#[cfg(not(feature = "cancel-input"))]
#[path = "relink.rs"]
mod relink;
#[cfg(not(feature = "cancel-input"))]
mod router;
#[cfg(not(feature = "cancel-input"))]
mod signal_context;
#[cfg(not(feature = "cancel-input"))]
mod signal_preparation;
#[cfg(not(feature = "cancel-input"))]
mod signal_wait;
#[cfg(not(feature = "cancel-input"))]
mod signals;
#[cfg(not(feature = "cancel-input"))]
mod sleep;
#[cfg(not(feature = "cancel-input"))]
mod specific;
#[cfg(not(feature = "cancel-input"))]
mod spread;
#[cfg(not(feature = "cancel-input"))]
mod statstorm;
#[cfg(not(feature = "cancel-input"))]
mod table_hold;
#[cfg(not(feature = "cancel-input"))]
mod tcb;
#[cfg(not(feature = "cancel-input"))]
mod timed;
#[cfg(not(feature = "cancel-input"))]
mod upcall;
#[path = "futex_watchdog.rs"]
mod watchdog;

#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;
/// The main thread's relibc `pthread_t`, which a later thread joins.
#[cfg(not(feature = "cancel-input"))]
static MAIN: AtomicU64 = AtomicU64::new(0);
static PROCESS: AtomicU64 = AtomicU64::new(0);
#[cfg(not(feature = "cancel-input"))]
static MAIN_BASE: AtomicU64 = AtomicU64::new(0);
#[cfg(not(feature = "cancel-input"))]
static TARGET: AtomicU64 = AtomicU64::new(0);
#[cfg(not(feature = "cancel-input"))]
static JOINED: AtomicUsize = AtomicUsize::new(0);
static CALLS: AtomicUsize = AtomicUsize::new(0);
#[cfg(not(feature = "cancel-input"))]
const VALUE: usize = 0x5678;

/// The top of the levels of these guests: priority 32 of SCHED_FIFO and SCHED_RR.
#[cfg(not(feature = "cancel-input"))]
const TOP_LEVEL: u8 = 30;

/// Moves the calling thread to kernel level `level` (below the top) the way
/// a program does, with pthread_setschedparam and SCHED_RR; true when the
/// thread's base is that level afterwards.
#[cfg(not(feature = "cancel-input"))]
fn lower_to(level: u8) -> bool {
    // The priority of the level under a top of 30 (`posix_thread::levels`).
    let Some(priority) = (1..=32).find(|p| 3 + ((p - 1) * 27 + 15) / 31 == i32::from(level)) else {
        return false;
    };
    let param = ffi::SchedParam {
        sched_priority: priority,
        sched_ss_low_priority: 0,
        sched_ss_repl_period: [0; 2],
        sched_ss_init_budget: [0; 2],
        sched_ss_max_repl: 0,
    };
    let me = ffi::pthread_self();
    if unsafe { ffi::pthread_setschedparam(me, 2, &param) } != 0 {
        return false;
    }
    let Ok(native) = (unsafe { threads::probe_native(me) }) else {
        return false;
    };
    sys::thread_info(&native).is_ok_and(|info| info.base == level)
}

/// Attributes of small stacks, for a probe that makes many threads of real
/// time: each takes the frames of its whole stack as it is made.
#[cfg(not(feature = "cancel-input"))]
fn small_stacks() -> Option<ffi::Attr> {
    let mut attr = ffi::Attr::default();
    (unsafe { ffi::pthread_attr_init(&mut attr) } == 0
        && unsafe { ffi::pthread_attr_setstacksize(&mut attr, 64 << 10) } == 0)
        .then_some(attr)
}

/// Runs a probe whose threads spin below the top while main goes on: main,
/// SCHED_OTHER below them all, takes the top, SCHED_RR 32, for its time, and
/// the threads it makes then take that over.
#[cfg(not(feature = "cancel-input"))]
fn at_the_top(probe: fn() -> bool) -> bool {
    if !lower_to(TOP_LEVEL) {
        return failed(448);
    }
    let passed = probe();
    let param = ffi::SchedParam {
        sched_priority: 0,
        sched_ss_low_priority: 0,
        sched_ss_repl_period: [0; 2],
        sched_ss_init_budget: [0; 2],
        sched_ss_max_repl: 0,
    };
    if unsafe { ffi::pthread_setschedparam(ffi::pthread_self(), 0, &param) } != 0 {
        return failed(447);
    }
    passed
}

/// Ends its thread with thread_exit, past the library: no EXIT reaches the
/// owner, only the kernel's notification of the thread's end.
#[cfg(not(feature = "cancel-input"))]
unsafe extern "C" fn past_the_library(_: *mut c_void) -> *mut c_void {
    sys::thread_exit()
}

unsafe extern "C" fn returning(argument: *mut c_void) -> *mut c_void {
    CALLS.fetch_add(1, Ordering::AcqRel);
    argument
}
#[cfg(not(feature = "cancel-input"))]
unsafe extern "C" fn gated(argument: *mut c_void) -> *mut c_void {
    let gate = Handle::<Channel>::borrowed(rt::abi::Handle(argument as u64));
    sys::receive(&gate).expect("target release");
    VALUE as *mut c_void
}
#[cfg(not(feature = "cancel-input"))]
unsafe extern "C" fn joiner(_: *mut c_void) -> *mut c_void {
    let errno = unsafe { ffi::__errno_location() };
    unsafe { *errno = 777 };
    let mut value = ptr::null_mut();
    let status = unsafe { ffi::pthread_join(TARGET.load(Ordering::Acquire), &mut value) };
    let passed = status == 0 && value as usize == VALUE && unsafe { *errno } == 777;
    JOINED.store(if passed { 1 } else { 2 }, Ordering::Release);
    value
}

#[cfg(not(feature = "cancel-input"))]
fn waiting(thread: &Handle<Thread>) -> bool {
    waiting_registered(thread, || true)
}

#[cfg(not(feature = "cancel-input"))]
fn waiting_registered(thread: &Handle<Thread>, registered: impl Fn() -> bool) -> bool {
    // In a request of a service, or in receive on a channel of its own; the registered wait is
    // checked once the setup RPCs finished.
    poll_until("a thread waiting in a request or receive", || {
        sys::thread_info(thread).is_ok_and(|info| {
            matches!(
                info.state,
                ThreadState::AwaitingReply | ThreadState::Receiving
            )
        }) && registered()
    })
}

/// The guest time `poll_until` waits for its condition at most. The wait guards against a hang
/// and nothing else: a loaded machine (the jobs of a pool share the host's CPUs) may need much
/// longer than the 1 ms the condition takes alone.
const POLL_LIMIT_NS: u64 = 10_000_000_000;
/// The wait after which `poll_until` says how long the condition took.
const POLL_SLOW_NS: u64 = 200_000_000;

/// Polls `condition` every millisecond of guest time until it holds, for `POLL_LIMIT_NS` at most;
/// a wait that took more than `POLL_SLOW_NS` says so. False when the limit passed.
fn poll_until(what: &str, mut condition: impl FnMut() -> bool) -> bool {
    let wake = sys::channel_create(30).expect("poll wake channel");
    let timer = sys::timer_create(&wake, 30).expect("poll timer");
    let begun = sys::clock_now().expect("poll clock");
    loop {
        if condition() {
            let took = sys::clock_now().expect("poll clock") - begun;
            if took > POLL_SLOW_NS {
                rt::println!("posix-thread-probe: {what} took {} ms", took / 1_000_000);
            }
            return true;
        }
        let now = sys::clock_now().expect("poll clock");
        if now - begun >= POLL_LIMIT_NS {
            rt::println!(
                "posix-thread-probe: {what} not seen in {} ms",
                (now - begun) / 1_000_000
            );
            return false;
        }
        let deadline = now + 1_000_000;
        sys::timer_set(&timer, deadline).expect("poll deadline");
        watchdog::receive(deadline, rt::abi::Error::Interrupted, |_| {
            sys::receive(&wake)
        })
        .expect("poll wake");
    }
}

/// Whether pthread `id` waits by address (its node linked in a bucket, posix-sync), seen within
/// `POLL_LIMIT_NS`.
#[cfg(not(feature = "cancel-input"))]
fn futex_blocked(id: u64) -> bool {
    poll_until("a thread blocking by address", || {
        threads::probe_futex_waiting(id)
    })
}

#[cfg(not(feature = "cancel-input"))]
static REUSED_SIGNALLED: AtomicUsize = AtomicUsize::new(0);

#[cfg(not(feature = "cancel-input"))]
unsafe extern "C" fn reused_signal(_: i32) {
    REUSED_SIGNALLED.fetch_add(1, Ordering::SeqCst);
}

/// Made after main was joined: waits up to 1 s for its signal, then
/// returns 0x55.
#[cfg(not(feature = "cancel-input"))]
unsafe extern "C" fn after_main(_: *mut c_void) -> *mut c_void {
    let pause = abi::metadata::Timespec {
        tv_sec: 0,
        tv_nsec: 1_000_000,
    };
    for _ in 0..1000 {
        if REUSED_SIGNALLED.load(Ordering::SeqCst) != 0 {
            break;
        }
        let _ = unsafe { crate::layer::sleep::nanosleep(&pause, ptr::null_mut()) };
    }
    0x55 as *mut c_void
}

#[cfg(not(feature = "cancel-input"))]
unsafe extern "C" fn last_thread(_: *mut c_void) -> *mut c_void {
    // Main exited through pthread_exit. Its join must still yield its value.
    let mut value = ptr::null_mut();
    let passed = unsafe { ffi::pthread_join(MAIN.load(Ordering::Acquire), &mut value) } == 0
        && value as usize == VALUE;
    // The destructors of main's keys are those of a round of the second boot.
    let destroyed = cfg!(feature = "rounds-first") || specific::main_completed();
    if !passed || !destroyed {
        sys::process_exit(70);
    }
    // Files and allocation owners stay usable after main has ended.
    let block = unsafe { ffi::malloc(64) };
    if block.is_null() {
        sys::process_exit(71);
    }
    unsafe { ffi::free(block) };
    if unsafe { ffi::open(c"/etc/motd".as_ptr(), O_RDONLY) } < 0 {
        sys::process_exit(72);
    }
    // A thread made after main was joined has a block of its own: its
    // signal and its value are its own.
    let action = crate::layer::signals::SigAction {
        handler: reused_signal as *const () as u64,
        mask: 0,
        flags: 0,
    };
    let mut reused = 0;
    let mut value = ptr::null_mut();
    if unsafe { crate::layer::signals::sigaction(SIGUSR2, &action, ptr::null_mut()) } != 0
        || unsafe {
            ffi::pthread_create(&mut reused, ptr::null(), Some(after_main), ptr::null_mut())
        } != 0
        || ffi::pthread_kill(reused, SIGUSR2) != 0
        || unsafe { ffi::pthread_join(reused, &mut value) } != 0
        || value as usize != 0x55
        || REUSED_SIGNALLED.load(Ordering::SeqCst) != 1
    {
        rt::println!(
            "posix-thread-probe: after main, value {:#x}, signalled {}",
            value as usize,
            REUSED_SIGNALLED.load(Ordering::SeqCst)
        );
        sys::process_exit(73);
    }
    rt::println!("posix-thread-probe: main exit and last application thread ok");
    rt::println!("posix-thread-probe: ok");
    ptr::null_mut()
}

/// The channels that fill the table of handles (`fill_handles`).
#[cfg(not(feature = "cancel-input"))]
static HELD: [AtomicU64; 1024] = [const { AtomicU64::new(0) }; 1024];

/// The table of handles filled with channels until `channel_create`
/// fails; they close when it drops.
#[cfg(not(feature = "cancel-input"))]
struct Filled(usize);
#[cfg(not(feature = "cancel-input"))]
impl Filled {
    /// Whether the table filled before the room of HELD did.
    fn full(&self) -> bool {
        self.0 != 0 && self.0 != HELD.len()
    }
    /// Gives back the last channel.
    fn release_last(&mut self) {
        self.0 -= 1;
        let raw = HELD[self.0].swap(0, Ordering::Relaxed);
        drop(Handle::<Channel>::from_raw(rt::abi::Handle(raw)));
    }
}
#[cfg(not(feature = "cancel-input"))]
impl Drop for Filled {
    fn drop(&mut self) {
        while self.0 != 0 {
            self.release_last();
        }
    }
}
#[cfg(not(feature = "cancel-input"))]
fn fill_handles() -> Filled {
    let mut count = 0;
    while count < HELD.len() {
        let Ok(channel) = sys::channel_create(1) else {
            break;
        };
        HELD[count].store(channel.into_raw().0, Ordering::Relaxed);
        count += 1;
    }
    Filled(count)
}

/// Waits until the layer took back what the joined threads held (it does
/// so once the kernel says they ended): their places, handles and memory.
fn settle() -> bool {
    settled(1)
}

/// Waits until `expected` places are occupied. A thread that was joined or
/// detached still has to run its last call (`thread_exit`), and a thread
/// below the caller's level never runs while the caller yields: a yield
/// passes the processor to the same level only. Between its passes the wait
/// therefore sleeps 1 ms, which lets every level run (a sleep takes no
/// handle of the process, which the quota probes count), and its bound is
/// a time (two seconds).
fn settled(expected: usize) -> bool {
    let limit = sys::clock_now().expect("settle clock") + 2_000_000_000;
    let pause = abi::metadata::Timespec {
        tv_sec: 0,
        tv_nsec: 1_000_000,
    };
    loop {
        abi::relibc::collect();
        if abi::relibc::occupied() == expected {
            return true;
        }
        if sys::clock_now().expect("settle clock") >= limit {
            return false;
        }
        let _ = abi::threads::sleep::nanosleep(pause);
    }
}

fn failed(stage: usize) -> bool {
    rt::println!("posix-thread-probe: failed stage {}", stage);
    false
}

/// The holders of the locks of the heap and of the files run at the process ceiling, which the
/// init table puts one above main, once the process has a second thread; while it has its first
/// alone they stay at main's level (no thread can delay them), and the second thread moves them
/// up at its making. The process has no helper thread.
#[cfg(not(feature = "cancel-input"))]
fn priorities() -> bool {
    // Main is SCHED_OTHER, at the level of the ordinary programs.
    let top = TOP_LEVEL;
    let main = MAIN_BASE.load(Ordering::Acquire) as u8;
    if main != 2 {
        rt::println!("posix-thread-probe: main stands at {}", main);
        return failed(449);
    }
    let me = unsafe { threads::probe_native(ffi::pthread_self()) }.expect("own handle");
    let level = || sys::thread_info(&me).map_or(0, |info| info.base);
    let held = || {
        let (mut heap, mut files) = (0, 0);
        abi::allocation::probe_hold(|| heap = level());
        abi::shared::probe_hold(|| files = level());
        (heap, files)
    };
    // The first thread alone: no call of the kernel for a section.
    let (heap, files) = held();
    if !posix_sync::solo() || heap != main || files != main || level() != main {
        rt::println!(
            "posix-thread-probe: alone: main {} heap {} files {}",
            main,
            heap,
            files
        );
        return failed(452);
    }
    // The second thread: the holders go up to the ceiling, also the one of a section that stands
    // while the thread is made.
    let mut child = 0;
    let mut during = 0;
    {
        let _section = posix_sync::raise_section();
        if level() != main {
            return failed(454);
        }
        if unsafe { ffi::pthread_create(&mut child, ptr::null(), Some(noop), ptr::null_mut()) } == 0
        {
            during = level();
        }
    }
    if child == 0
        || during != top + 1
        || unsafe { ffi::pthread_join(child, ptr::null_mut()) } != 0
        || posix_sync::solo()
    {
        rt::println!("posix-thread-probe: second thread: section at {}", during);
        return failed(453);
    }
    let (heap, files) = held();
    if heap != top + 1 || files != heap || level() != main {
        rt::println!(
            "posix-thread-probe: main {} heap {} files {}",
            main,
            heap,
            files
        );
        return failed(451);
    }
    rt::println!(
        "priority-probe: alone at main's level, at the ceiling above main from the second thread, no helper thread"
    );
    true
}

#[cfg(not(feature = "cancel-input"))]
unsafe extern "C" fn noop(argument: *mut c_void) -> *mut c_void {
    argument
}

#[cfg(not(feature = "cancel-input"))]
fn run(clocks: &clocks::Peers, parent: &Handle<Channel>) -> bool {
    let expected = abi::process::client()
        .query()
        .expect("the snapshot of the process's record");
    let errno = unsafe { ffi::__errno_location() };
    unsafe { *errno = 123 };
    if expected.pid < proto_process::RECORDS as u32
        || expected.parent != proto_process::INIT_PID
        || abi::process::getpid() != expected.pid as i32
        || abi::process::getppid() != expected.parent as i32
        || unsafe { *errno } != 123
    {
        return failed(450);
    }
    rt::println!(
        "process-identity-probe: Rust PID/PPID match the process service's record and preserve errno"
    );
    if !one_thread::run() {
        return false;
    }
    if !priorities() {
        return false;
    }
    making::arm();
    if !spread::run() || !making::held() {
        return false;
    }
    if !credentials::run(parent) {
        return false;
    }
    let mut child = 0;
    let mut value = ptr::null_mut();
    let errno = unsafe { ffi::__errno_location() };
    unsafe { *errno = 123 };
    if unsafe {
        ffi::pthread_create(
            &mut child,
            ptr::null(),
            Some(returning),
            VALUE as *mut c_void,
        )
    } != 0
        || unsafe { ffi::pthread_join(child, &mut value) } != 0
        || value as usize != VALUE
        || CALLS.load(Ordering::Acquire) != 1
        || unsafe { *errno } != 123
    {
        return failed(1);
    }
    rt::println!("posix-thread-probe: a joined thread gives its value and keeps errno");
    let process =
        Handle::<rt::handle::Process>::borrowed(rt::abi::Handle(PROCESS.load(Ordering::Acquire)));
    if !settle() {
        return failed(2);
    }
    let _ = settle();
    let baseline = sys::process_handles(&process)
        .expect("handle baseline")
        .live;
    let mut held = fill_handles();
    if !held.full() {
        return failed(3);
    }
    // Leave one handle slot for the stack memory, forcing thread_create to
    // fail after the stack has actually been mapped by the real owner.
    held.release_last();
    let _ = settle();
    let occupied = sys::process_handles(&process)
        .expect("occupied handles")
        .live;
    let charged = sys::process_memory(&process)
        .expect("failure quota baseline")
        .used;
    child = 987;
    if unsafe { ffi::pthread_create(&mut child, ptr::null(), Some(returning), ptr::null_mut()) }
        != EAGAIN
        || child != 987
        || unsafe { *errno } != 123
        || sys::process_handles(&process)
            .expect("failure handles")
            .live
            != occupied
        || sys::process_memory(&process).expect("failure quota").used != charged
    {
        return failed(4);
    }
    drop(held);
    let _ = settle();
    let charged = sys::process_memory(&process)
        .expect("reuse quota baseline")
        .used;
    for index in 0..32 {
        if unsafe {
            ffi::pthread_create(
                &mut child,
                ptr::null(),
                Some(returning),
                (index + 1) as *mut c_void,
            )
        } != 0
            || unsafe { ffi::pthread_join(child, &mut value) } != 0
            || value as usize != index + 1
            || !settle()
            || sys::process_handles(&process).expect("reuse handles").live != baseline
            || sys::process_memory(&process).expect("reuse quota").used != charged
        {
            return failed(5);
        }
    }
    rt::println!("posix-thread-probe: failed creation and joined stacks restore handles and quota");

    let gate = sys::channel_create(1).expect("target gate");
    let mut target = 0;
    if unsafe {
        ffi::pthread_create(
            &mut target,
            ptr::null(),
            Some(gated),
            gate.raw().0 as *mut c_void,
        )
    } != 0
    {
        return failed(6);
    }
    TARGET.store(target, Ordering::Release);
    if unsafe { ffi::pthread_create(&mut child, ptr::null(), Some(joiner), ptr::null_mut()) } != 0 {
        return failed(7);
    }
    // The gate keeps the target live; the waiting joiner cannot finish yet.
    let native = unsafe { threads::probe_native(child) }.expect("live joiner handle");
    for _ in 0..3 {
        if !waiting(&native) || sys::thread_interrupt(&native).is_err() {
            return failed(8);
        }
        let _ = sys::yield_now();
        if JOINED.load(Ordering::Acquire) != 0 {
            return failed(9);
        }
    }
    if !waiting(&native) || sys::notify(&gate, 1).is_err() {
        return failed(10);
    }
    // Stop using the borrowed handle before allowing the joiner to terminate.
    if unsafe { ffi::pthread_join(child, &mut value) } != 0
        || value as usize != VALUE
        || JOINED.load(Ordering::Acquire) != 1
        || unsafe { *errno } != 123
    {
        return failed(11);
    }
    rt::println!("posix-thread-probe: live join interruption retries without EINTR");

    // The rounds of the first boot and of the second (features `rounds-first` and `rounds-rest`).
    if !cfg!(feature = "rounds-rest") && (!tcb::run() || !at_the_top(futex::run)) {
        return false;
    }
    if !cfg!(feature = "rounds-first")
        && (!relink::run()
            || !gap::run()
            || !blocks::run()
            || !at_the_top(heap_lock::run)
            || !long::run(parent)
            || !clocks::run(clocks)
            || !capacity::run()
            || !guard::run()
            || !specific::run()
            || !once::run()
            || !statstorm::run()
            || !mutex::run()
            || !timed::run()
            || !sleep::run()
            || !at_the_top(upcall::run)
            || !borrow_guards::run()
            || !at_the_top(reentry::run)
            || !signal_preparation::run()
            || !at_the_top(signals::run)
            || !at_the_top(signal_context::run)
            || !at_the_top(native_jump::run)
            || !at_the_top(entry_calls::run)
            || !at_the_top(kill_collect::run)
            || !at_the_top(table_hold::run)
            || !at_the_top(signal_wait::run)
            || !at_the_top(cancellation::run))
    {
        return false;
    }

    // A thread that ends past the library and that nobody joins: the
    // process still ends with its last application thread.
    let mut unjoined = 0;
    if unsafe {
        ffi::pthread_create(
            &mut unjoined,
            ptr::null(),
            Some(past_the_library),
            ptr::null_mut(),
        )
    } != 0
    {
        return failed(14);
    }
    if unsafe { ffi::pthread_create(&mut child, ptr::null(), Some(last_thread), ptr::null_mut()) }
        != 0
    {
        return failed(12);
    }
    // This call ends main only. The child verifies main's value and becomes the
    // last application thread; internal owners must not keep the process alive.
    unsafe { ffi::pthread_exit(VALUE as *mut c_void) }
}

#[cfg(not(feature = "cancel-input"))]
#[inline(never)]
fn native_only(expected_parent: u32) -> c_int {
    let parent = abi::process::getppid();
    if parent <= proto_process::INIT_PID as i32 || parent as u32 != expected_parent {
        return 10;
    }
    let block = posix_thread::block();
    if block.is_null() || posix_thread::thread_pointer() == 0 {
        return 11;
    }
    // SAFETY: startup installed this caller's TCB before entering main.
    let block = unsafe { &*block };
    if block.thread_id == 0
        || block.flags.load(Ordering::SeqCst) & posix_thread::flag::SIGNALS_READY == 0
        || block.channel.load(Ordering::SeqCst) == 0
        || block.timer.load(Ordering::SeqCst) == 0
        || !sys::is_current_thread(&threads::main_handle()).unwrap_or(false)
        || !abi::fork::probe_resume_read_exec()
    {
        return 12;
    }
    PROCESS.store(abi::allocation::process().raw().0, Ordering::Release);
    // The probe of the scopes lowers main below its level: main takes the top first.
    if !lower_to(TOP_LEVEL) {
        return 18;
    }
    rt::println!("native-scopes: loader-ready parent={parent}");
    if !native_scopes::run() {
        return 13;
    }
    rt::println!("native-scopes: survivor and join ok");
    if !router::run() {
        return 17;
    }
    0
}

/// The probe's C main, which relibc calls once posix-crt started the
/// process (files, clocks, heap, the process service) and relibc the
/// thread.
#[unsafe(no_mangle)]
extern "C" fn main(_argc: isize, _argv: *mut *mut c_char, _: *mut *mut c_char) -> c_int {
    #[cfg(not(feature = "cancel-input"))]
    if _argc > 1 && !_argv.is_null() {
        // SAFETY: libc supplies argc live NUL-terminated argument strings.
        let argument = unsafe { *_argv.add(1) };
        if !argument.is_null()
            && unsafe { core::ffi::CStr::from_ptr(argument) }.to_bytes() == native_mode::ARGUMENT
        {
            if _argc != 2 {
                return 14;
            }
            unsafe extern "C" {
                fn getenv(name: *const c_char) -> *mut c_char;
            }
            // SAFETY: the test environment is read before any worker starts.
            let value = unsafe { getenv(c"NATIVE_SCOPES_PARENT".as_ptr()) };
            if value.is_null() {
                return 15;
            }
            // SAFETY: getenv returned a live NUL-terminated environment value.
            let Some(parent) =
                native_mode::parent_pid(unsafe { core::ffi::CStr::from_ptr(value).to_bytes() })
            else {
                return 16;
            };
            return native_only(parent);
        }
    }
    #[cfg(not(feature = "cancel-input"))]
    let parent = posix_crt::parent();
    #[cfg(not(feature = "cancel-input"))]
    let Ok(clocks) = clocks::Peers::connect(&parent) else {
        return 5;
    };
    PROCESS.store(abi::allocation::process().raw().0, Ordering::Release);
    #[cfg(not(feature = "cancel-input"))]
    {
        let main = ffi::pthread_self();
        MAIN.store(main, Ordering::Release);
        let native = unsafe { threads::probe_native(main) }.expect("main's handle");
        MAIN_BASE.store(
            sys::thread_info(&native).map_or(0, |info| info.base as u64),
            Ordering::Release,
        );
    }
    #[cfg(feature = "cancel-input")]
    let passed = input::run();
    #[cfg(not(feature = "cancel-input"))]
    let passed = run(&clocks, &parent);
    if !passed {
        rt::println!("posix-thread-probe: failed");
        return 4;
    }
    0
}
