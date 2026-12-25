// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A signal that reaches a thread while it waits by address, with a lock of
//! the layer on the signal path held by another thread: the delivery must
//! leave the list of the wait before it takes that lock. Main waits on a
//! word with a second waiter behind it, a holder keeps the lock of the table
//! of threads, and a third thread sends a signal to the process, which main
//! alone takes. Both waiters wake afterwards. With several CPUs the round
//! runs again with the holder and the sender on a second one.
use super::*;
use crate::layer::signals::{self as api, SigAction};
use core::sync::atomic::AtomicU32;
use ffi::{
    Cleanup, Mutex, pthread_join, pthread_mutex_lock, pthread_mutex_unlock, pthread_setcanceltype,
};
use posix_sync::{CLOCK_MONOTONIC, ETIMEDOUT, futex_wait, futex_wake};

/// The words to wait on: one of them has a bucket of its own, apart from
/// the lock of the table.
static WORDS: [AtomicU32; 8] = [const { AtomicU32::new(0) }; 8];
static WORD: AtomicUsize = AtomicUsize::new(0);
static HELD: AtomicUsize = AtomicUsize::new(0);
static HANDLED: AtomicUsize = AtomicUsize::new(0);
static CONTENDERS: AtomicUsize = AtomicUsize::new(0);
/// How long the holder keeps the lock once it has it.
const HOLD_NS: u64 = 200_000_000;
/// The deadline of the second waiter.
const LOST_NS: u64 = 5_000_000_000;

fn word() -> &'static AtomicU32 {
    &WORDS[WORD.load(Ordering::SeqCst)]
}

/// Waits on the word until `done`. A wait may end with nothing having woken
/// it (a delivery that interrupts a wait leaves its wake for a later one),
/// so each wait of the rounds repeats.
fn wait_until(done: impl Fn() -> bool) {
    while !done() {
        let _ = futex_wait(word(), 0, CLOCK_MONOTONIC, None);
    }
}

fn handled() -> bool {
    HANDLED.load(Ordering::SeqCst) != 0
}

unsafe extern "C" fn handler(_: c_int) {
    HANDLED.fetch_add(1, Ordering::SeqCst);
}

/// The waiter behind main: ends with 1 when the wake reached it.
unsafe extern "C" fn second(_: *mut c_void) -> *mut c_void {
    if !crate::poll_until("main in its wait", || {
        posix_sync::bucket_waiters(word()) == 1
    }) {
        return ptr::null_mut();
    }
    let deadline = rt::time::ticks_to_ns(rt::time::now()) + LOST_NS;
    while word().load(Ordering::SeqCst) == 0 {
        if futex_wait(word(), 0, CLOCK_MONOTONIC, Some(deadline)) == Err(ETIMEDOUT) {
            return ptr::null_mut();
        }
    }
    core::ptr::dangling_mut()
}

unsafe extern "C" fn holder(_: *mut c_void) -> *mut c_void {
    if !crate::poll_until("two waiters", || posix_sync::bucket_waiters(word()) == 2) {
        return ptr::null_mut();
    }
    let wake = sys::channel_create(30).expect("relink hold channel");
    let timer = sys::timer_create(&wake, 30).expect("relink hold timer");
    abi::relibc::probe_hold_table(|| {
        HELD.store(1, Ordering::SeqCst);
        let deadline = sys::clock_now().expect("relink clock") + HOLD_NS;
        sys::timer_set(&timer, deadline).expect("relink hold deadline");
        while matches!(sys::receive(&wake), Err(rt::abi::Error::Interrupted)) {}
        CONTENDERS.store(abi::relibc::probe_table_waiters(), Ordering::SeqCst);
    });
    core::ptr::dangling_mut()
}

unsafe extern "C" fn sender(_: *mut c_void) -> *mut c_void {
    if !crate::poll_until("the table held", || HELD.load(Ordering::SeqCst) == 1) {
        return ptr::null_mut();
    }
    usize::from(abi::process::kill(abi::process::getpid(), SIGUSR1).is_ok()) as *mut c_void
}

/// One round; `others` is the mask of CPUs the holder and the sender are
/// made under, with main's own mask back after them.
fn round(others: Option<(u8, u8)>, stage: usize) -> bool {
    HELD.store(0, Ordering::SeqCst);
    HANDLED.store(0, Ordering::SeqCst);
    CONTENDERS.store(0, Ordering::SeqCst);
    let Some(apart) = (0..WORDS.len())
        .find(|&i| posix_sync::bucket_of(&WORDS[i]) != abi::relibc::probe_table_bucket())
    else {
        return failed(stage);
    };
    WORD.store(apart, Ordering::SeqCst);
    word().store(0, Ordering::SeqCst);
    let blocked = 1u64 << (SIGUSR1 - 1);
    let mut old_mask = 0u64;
    if unsafe { api::pthread_sigmask(SIG_BLOCK, &blocked, &mut old_mask) } != 0 {
        return failed(stage + 1);
    }
    let mut threads = [0; 3];
    let entries: [unsafe extern "C" fn(*mut c_void) -> *mut c_void; 3] = [second, holder, sender];
    for (index, (thread, entry)) in threads.iter_mut().zip(entries).enumerate() {
        if let Some((mask, _)) = others
            && index == 1
            && abi::cpus::setaffinity(0, &[mask]).is_err()
        {
            return failed(stage + 2);
        }
        if unsafe { ffi::pthread_create(thread, ptr::null(), Some(entry), ptr::null_mut()) } != 0 {
            return failed(stage + 3);
        }
    }
    if let Some((_, mask)) = others
        && abi::cpus::setaffinity(0, &[mask]).is_err()
    {
        return failed(stage + 2);
    }
    if unsafe { api::pthread_sigmask(SIG_SETMASK, &old_mask, ptr::null_mut()) } != 0 {
        return failed(stage + 1);
    }
    wait_until(handled);
    word().store(1, Ordering::SeqCst);
    let woke = futex_wake(word(), u32::MAX);
    let mut results = [ptr::null_mut(); 3];
    for (thread, result) in threads.into_iter().zip(&mut results) {
        if unsafe { pthread_join(thread, result) } != 0 {
            return failed(stage + 4);
        }
    }
    let left = posix_sync::bucket_waiters(word());
    let contenders = CONTENDERS.load(Ordering::SeqCst);
    let handled = HANDLED.load(Ordering::SeqCst);
    if results.iter().any(|result| result.is_null()) || handled != 1 || left != 0 {
        rt::println!(
            "relink: a waiter is lost: woke {woke}, second {}, handled {handled}, left {left}, contenders {contenders}",
            results[0] as usize
        );
        return failed(stage + 5);
    }
    // Main and the sender both waited for the lock: the path was taken.
    if contenders < 2 {
        rt::println!("relink: {contenders} waiters of the table, the path was not taken");
        return failed(stage + 6);
    }
    crate::settled(1) || failed(stage + 7)
}

/// The mutex a thread of these rounds holds while a handler of another one
/// locks it.
static BUSY: Mutex = Mutex::new();
static BUSY_HELD: AtomicUsize = AtomicUsize::new(0);
/// Main's way to the sender from inside its delivery, and back.
static LATE_GO: AtomicU64 = AtomicU64::new(0);
static LATE_DONE: AtomicU64 = AtomicU64::new(0);
static MAIN: AtomicU64 = AtomicU64::new(0);

fn borrowed(word: &AtomicU64) -> core::mem::ManuallyDrop<Handle<Channel>> {
    Handle::borrowed(rt::abi::Handle(word.load(Ordering::Acquire)))
}

fn wait_on(channel: &Handle<Channel>) {
    while matches!(sys::receive(channel), Err(rt::abi::Error::Interrupted)) {}
}

fn take_busy() {
    let mutex = ptr::from_ref(&BUSY).cast_mut();
    // SAFETY: a static mutex, given back at once.
    unsafe {
        pthread_mutex_lock(mutex);
        pthread_mutex_unlock(mutex);
    }
}

unsafe extern "C" fn locking_handler(_: c_int) {
    take_busy();
    HANDLED.fetch_add(1, Ordering::SeqCst);
}

unsafe extern "C" fn locking_cleanup(_: *mut c_void) {
    take_busy();
}

/// Holds BUSY until someone waits for it, and a while longer.
unsafe extern "C" fn busy(_: *mut c_void) -> *mut c_void {
    let mutex = ptr::from_ref(&BUSY).cast_mut();
    // SAFETY: a static mutex, given back below.
    if unsafe { pthread_mutex_lock(mutex) } != 0 {
        return ptr::null_mut();
    }
    BUSY_HELD.store(1, Ordering::SeqCst);
    let wake = sys::channel_create(30).expect("relink busy channel");
    let timer = sys::timer_create(&wake, 30).expect("relink busy timer");
    let deadline = sys::clock_now().expect("relink clock") + HOLD_NS;
    sys::timer_set(&timer, deadline).expect("relink busy deadline");
    wait_on(&wake);
    // SAFETY: as above.
    unsafe { pthread_mutex_unlock(mutex) };
    core::ptr::dangling_mut()
}

/// Runs in main's delivery, after its look at its own pending signals.
fn late() {
    sys::notify(&borrowed(&LATE_GO), 1).expect("relink late go");
    wait_on(&borrowed(&LATE_DONE));
}

/// Makes main take a delivery with no signal of its own, and sends it one
/// from the window `late` opens.
unsafe extern "C" fn late_sender(_: *mut c_void) -> *mut c_void {
    if !crate::poll_until("two waiters and the mutex", || {
        posix_sync::bucket_waiters(word()) == 2 && BUSY_HELD.load(Ordering::SeqCst) == 1
    }) {
        return ptr::null_mut();
    }
    // Every thread blocks SIGUSR2: it stays on the process's page.
    let mut ok = abi::process::kill(abi::process::getpid(), SIGUSR2).is_ok();
    // SAFETY: main lives.
    let native = unsafe { threads::probe_native(MAIN.load(Ordering::SeqCst)) };
    ok &= native.is_ok_and(|native| sys::thread_upcall_request(&native).is_ok());
    wait_on(&borrowed(&LATE_GO));
    ok &= ffi::pthread_kill(MAIN.load(Ordering::SeqCst), SIGUSR1) == 0;
    sys::notify(&borrowed(&LATE_DONE), 1).expect("relink late done");
    usize::from(ok) as *mut c_void
}

/// The waiter that a cancellation ends, with a cleanup handler that waits for
/// a mutex.
unsafe extern "C" fn cancelled(_: *mut c_void) -> *mut c_void {
    let mut cleanup = Cleanup::new();
    // SAFETY: the node lives until the thread ends.
    unsafe { ffi::cleanup_push(&mut cleanup, Some(locking_cleanup), ptr::null_mut()) };
    let mut old = 0;
    unsafe { pthread_setcanceltype(ffi::PTHREAD_CANCEL_ASYNCHRONOUS, &mut old) };
    wait_until(|| word().load(Ordering::SeqCst) != 0);
    unsafe { ffi::cleanup_pop(&mut cleanup, 0) };
    ptr::null_mut()
}

fn spawn(entry: unsafe extern "C" fn(*mut c_void) -> *mut c_void) -> Option<ffi::pthread_t> {
    let mut thread = 0;
    (unsafe { ffi::pthread_create(&mut thread, ptr::null(), Some(entry), ptr::null_mut()) } == 0)
        .then_some(thread)
}

fn join(thread: ffi::pthread_t) -> Option<*mut c_void> {
    let mut result = ptr::null_mut();
    (unsafe { pthread_join(thread, &mut result) } == 0).then_some(result)
}

/// Sets the word, wakes its waiters and says whether `second` was one.
fn release(second: ffi::pthread_t, stage: usize) -> bool {
    word().store(1, Ordering::SeqCst);
    futex_wake(word(), u32::MAX);
    let woken = join(second).is_some_and(|result| !result.is_null());
    let left = posix_sync::bucket_waiters(word());
    if !woken || left != 0 {
        rt::println!("relink: a waiter is lost: woken {woken}, left {left}");
        return failed(stage);
    }
    true
}

/// A signal that reaches main after its delivery looked at its pending ones:
/// the handler that waits for a mutex must find main's wait ended. With
/// `leftover` a wake with no waker waits in main's channel, as one does that
/// a delivery leaves behind, so that main's first wait ends at once.
fn late_round(leftover: bool) -> bool {
    word().store(0, Ordering::SeqCst);
    HANDLED.store(0, Ordering::SeqCst);
    BUSY_HELD.store(0, Ordering::SeqCst);
    let go = sys::channel_create(30).expect("relink late channel");
    let done = sys::channel_create(30).expect("relink late channel");
    LATE_GO.store(go.raw().0, Ordering::Release);
    LATE_DONE.store(done.raw().0, Ordering::Release);
    MAIN.store(ffi::pthread_self(), Ordering::SeqCst);
    let action = SigAction {
        handler: locking_handler as *const () as u64,
        mask: 0,
        flags: 0,
    };
    let blocked = 1u64 << (SIGUSR2 - 1);
    let mut old_mask = 0u64;
    if unsafe { api::sigaction(SIGUSR1, &action, ptr::null_mut()) } != 0
        || unsafe { api::pthread_sigmask(SIG_BLOCK, &blocked, &mut old_mask) } != 0
    {
        return failed(2030);
    }
    abi::signals::probe_delivery_hook(late);
    let (Some(second), Some(holder), Some(sender)) =
        (spawn(second), spawn(busy), spawn(late_sender))
    else {
        return failed(2031);
    };
    if leftover {
        posix_sync::resume_wait(true);
        posix_sync::abandon();
    }
    wait_until(handled);
    if !release(second, 2032) {
        return false;
    }
    let sent = join(sender).is_some_and(|result| !result.is_null());
    if join(holder).is_none() || !sent || HANDLED.load(Ordering::SeqCst) != 1 {
        return failed(2033);
    }
    // Ignoring discards the signal that waits.
    let ignore = SigAction {
        handler: 1,
        mask: 0,
        flags: 0,
    };
    if unsafe { api::sigaction(SIGUSR2, &ignore, ptr::null_mut()) } != 0
        || unsafe { api::sigaction(SIGUSR2, &posix_signals::INITIAL, ptr::null_mut()) } != 0
        || unsafe { api::pthread_sigmask(SIG_SETMASK, &old_mask, ptr::null_mut()) } != 0
    {
        return failed(2034);
    }
    crate::settled(1) || failed(2035)
}

/// Asynchronous cancellation of a thread in a wait, with a cleanup handler
/// that waits for a mutex.
fn cancel_round() -> bool {
    word().store(0, Ordering::SeqCst);
    BUSY_HELD.store(0, Ordering::SeqCst);
    let Some(target) = spawn(cancelled) else {
        return failed(2040);
    };
    let (Some(second), Some(holder)) = (spawn(second), spawn(busy)) else {
        return failed(2041);
    };
    if !crate::poll_until("two waiters and the mutex", || {
        posix_sync::bucket_waiters(word()) == 2 && BUSY_HELD.load(Ordering::SeqCst) == 1
    }) || ffi::pthread_cancel(target) != 0
        || join(target).is_none()
    {
        return failed(2042);
    }
    if !release(second, 2043) || join(holder).is_none() {
        return false;
    }
    crate::settled(1) || failed(2044)
}

/// Four threads, each on a CPU of its own when there are four, take the lock
/// of one bucket 25 000 times each: the count under it is exact.
static SHARED_COUNT: AtomicU64 = AtomicU64::new(0);
static LONGEST: AtomicU64 = AtomicU64::new(0);
const PAIRS: u64 = 25_000;

unsafe extern "C" fn contender(_: *mut c_void) -> *mut c_void {
    let address = ptr::from_ref(&SHARED_COUNT) as usize;
    for _ in 0..PAIRS {
        let asked = rt::time::now();
        posix_sync::hold_bucket(address, || {
            LONGEST.fetch_max(rt::time::now() - asked, Ordering::Relaxed);
            let count = SHARED_COUNT.load(Ordering::Relaxed);
            SHARED_COUNT.store(count + 1, Ordering::Relaxed);
        });
    }
    ptr::null_mut()
}

fn bucket_round(own: u8) -> bool {
    SHARED_COUNT.store(0, Ordering::SeqCst);
    let mut threads = [0; 4];
    let mut rest = own;
    for thread in &mut threads {
        if rest == 0 {
            rest = own;
        }
        let one = rest.isolate_lowest_one();
        rest &= !one;
        if abi::cpus::setaffinity(0, &[one]).is_err() {
            return failed(2050);
        }
        let Some(made) = spawn(contender) else {
            return failed(2051);
        };
        *thread = made;
    }
    if abi::cpus::setaffinity(0, &[own]).is_err() {
        return failed(2050);
    }
    for thread in threads {
        if join(thread).is_none() {
            return failed(2052);
        }
    }
    let count = SHARED_COUNT.load(Ordering::SeqCst);
    if count != 4 * PAIRS {
        rt::println!("relink: {count} under the lock of a bucket");
        return failed(2053);
    }
    rt::println!(
        "relink: {count} holds of one bucket, longest wait {} ticks",
        LONGEST.load(Ordering::SeqCst)
    );
    crate::settled(1) || failed(2054)
}

pub(super) fn run() -> bool {
    let action = SigAction {
        handler: handler as *const () as u64,
        mask: 0,
        flags: 0,
    };
    let mut old = posix_signals::INITIAL;
    if unsafe { api::sigaction(SIGUSR1, &action, &mut old) } != 0 || !crate::settled(1) {
        return failed(2000);
    }
    if !round(None, 2010) {
        return false;
    }
    let mut mask = [0u8; 8];
    if abi::cpus::getaffinity(0, &mut mask).is_err() {
        return failed(2001);
    }
    let own = mask[0];
    // Main's CPU is the lowest of the mask; the second lowest is apart.
    let second = own & own.wrapping_sub(1);
    if second != 0 {
        if !round(Some((second.isolate_lowest_one(), own)), 2020) {
            return false;
        }
        rt::println!("relink: both waiters woke, one CPU and two");
    } else {
        rt::println!("relink: both waiters woke, one CPU");
    }
    if !late_round(false) || !late_round(true) || !cancel_round() || !bucket_round(own) {
        return false;
    }
    rt::println!("relink: a late signal and a cancellation lose no waiter");
    if unsafe { api::sigaction(SIGUSR1, &old, ptr::null_mut()) } != 0 {
        return failed(2002);
    }
    true
}
