// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The threads of the program.

use core::ffi::{CStr, c_char, c_int, c_void};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use libc_ffi as c;

#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

unsafe extern "C" {
    fn usleep(microseconds: u32) -> c_int;
}

// The names a debugger reads.
#[unsafe(no_mangle)]
static A_COUNT: AtomicU64 = AtomicU64::new(0);
#[unsafe(no_mangle)]
static B_COUNT: AtomicU64 = AtomicU64::new(0);
#[unsafe(no_mangle)]
static SHORT_COUNT: AtomicU64 = AtomicU64::new(0);
#[unsafe(no_mangle)]
static END_SHORT: AtomicU32 = AtomicU32::new(0);

static LOCK: c::Mutex = c::Mutex::new();
static SLEEPS: AtomicBool = AtomicBool::new(false);

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn spin_a() {
    A_COUNT.fetch_add(1, Ordering::Relaxed);
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn spin_b() {
    B_COUNT.fetch_add(1, Ordering::Relaxed);
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn short_step() {
    SHORT_COUNT.fetch_add(1, Ordering::Relaxed);
}

fn sleeping() -> ! {
    loop {
        // SAFETY: no memory is involved.
        unsafe { usleep(500_000) };
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn worker_a(_: *mut c_void) -> *mut c_void {
    if SLEEPS.load(Ordering::Relaxed) {
        sleeping();
    }
    loop {
        spin_a();
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn worker_b(_: *mut c_void) -> *mut c_void {
    if SLEEPS.load(Ordering::Relaxed) {
        sleeping();
    }
    loop {
        spin_b();
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn worker_short(_: *mut c_void) -> *mut c_void {
    while END_SHORT.load(Ordering::Relaxed) == 0 {
        short_step();
        // SAFETY: no memory is involved.
        unsafe { usleep(10_000) };
    }
    core::ptr::null_mut()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn worker_blocked(_: *mut c_void) -> *mut c_void {
    // SAFETY: the lock is a static the main thread holds for good.
    unsafe { c::pthread_mutex_lock(LOCK.get()) };
    core::ptr::null_mut()
}

#[unsafe(no_mangle)]
extern "C" fn main(argc: isize, argv: *mut *mut c_char, _envp: *mut *mut c_char) -> c_int {
    // SAFETY: the C start gives `argc` strings.
    if argc == 2 && unsafe { CStr::from_ptr(*argv.add(1)) } == c"wait" {
        SLEEPS.store(true, Ordering::Relaxed);
    }
    // SAFETY: the lock is a static.
    unsafe {
        if c::pthread_mutex_lock(LOCK.get()) != 0 {
            return 1;
        }
    }
    for start in [worker_a, worker_b, worker_short, worker_blocked] {
        let mut thread = 0;
        // SAFETY: the start routines take no argument.
        if unsafe {
            c::pthread_create(
                &mut thread,
                core::ptr::null(),
                Some(start),
                core::ptr::null_mut(),
            )
        } != 0
        {
            return 2;
        }
    }
    sleeping();
}
