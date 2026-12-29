// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A storm of stats on the RAM root with no layered root: 24 threads of one process stat a name at
//! once, 100 calls each. The RAM file service has 16 path jobs for a session, so a seventeenth call
//! meets its limit; a stat holds no description, so it waits for a place (`names::ram_limit`) and no
//! call ends with EMFILE.

use super::*;

const THREADS: usize = 24;
const CALLS: usize = 100;

static START: Start = Start(core::cell::UnsafeCell::new(ffi::Barrier::new()));
struct Start(core::cell::UnsafeCell<ffi::Barrier>);
// SAFETY: the barrier is made before the threads, and its calls take it from any of them.
unsafe impl Sync for Start {}
static FAILED: AtomicUsize = AtomicUsize::new(0);
static EMFILE_SEEN: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn storm(_: *mut c_void) -> *mut c_void {
    // Asleep until all are there: at main's level a thread that spins may keep main from making them.
    unsafe { ffi::pthread_barrier_wait(START.0.get()) };
    let mut st = ffi::Stat::new();
    for _ in 0..CALLS {
        if unsafe { ffi::stat(c"/".as_ptr(), &mut st) } != 0 {
            FAILED.fetch_add(1, Ordering::Relaxed);
            if unsafe { *ffi::__errno_location() } == EMFILE {
                EMFILE_SEEN.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    ptr::null_mut()
}

/// Main's policy, which the threads it makes take over.
fn policy(policy: c_int, priority: c_int) -> bool {
    let param = ffi::SchedParam {
        sched_priority: priority,
        sched_ss_low_priority: 0,
        sched_ss_repl_period: [0; 2],
        sched_ss_init_budget: [0; 2],
        sched_ss_max_repl: 0,
    };
    unsafe { ffi::pthread_setschedparam(ffi::pthread_self(), policy, &param) == 0 }
}

pub fn run() -> bool {
    // SCHED_FIFO 1: the reply to a call puts such a thread behind the others of its level, so their
    // calls are under way together. A thread of SCHED_OTHER keeps its slice over its calls.
    if !policy(1, 1) {
        return failed(83);
    }
    if unsafe { ffi::pthread_barrier_init(START.0.get(), ptr::null(), THREADS as u32) } != 0 {
        return failed(85);
    }
    let mut ids = [0; THREADS];
    for id in &mut ids {
        if unsafe { ffi::pthread_create(id, ptr::null(), Some(storm), ptr::null_mut()) } != 0 {
            return failed(80);
        }
    }
    for id in ids {
        let mut value = ptr::null_mut();
        if unsafe { ffi::pthread_join(id, &mut value) } != 0 {
            return failed(81);
        }
    }
    if !policy(0, 0) {
        return failed(84);
    }
    let retries = abi::names::limit_retries();
    rt::println!(
        "posix-thread-probe: stat storm of {} threads: {} failed, {} EMFILE, {retries} retries",
        THREADS,
        FAILED.load(Ordering::Relaxed),
        EMFILE_SEEN.load(Ordering::Relaxed)
    );
    if FAILED.load(Ordering::Relaxed) != 0 {
        return failed(82);
    }
    true
}
