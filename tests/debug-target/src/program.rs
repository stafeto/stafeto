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
    fn write(fd: c_int, bytes: *const c_void, count: usize) -> isize;
    fn fork() -> c_int;
    fn getppid() -> c_int;
    fn setpgid(pid: c_int, group: c_int) -> c_int;
    fn execv(path: *const c_char, argv: *const *const c_char) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
}

/// Runs `gdbstub` on this program from a child in a process group of its own,
/// so that the child's line of parents is all that stands against the session.
/// The exit status is the child's.
fn debugged_by_a_child() -> c_int {
    // SAFETY: the process has one thread.
    let child = unsafe { fork() };
    if child < 0 {
        return 3;
    }
    if child == 0 {
        let mut pid = [0u8; 12];
        // SAFETY: no memory is involved.
        let mut n = unsafe { getppid() }.unsigned_abs();
        let mut at = pid.len() - 1;
        loop {
            at -= 1;
            pid[at] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        let argv = [
            c"gdbstub".as_ptr(),
            pid[at..].as_ptr().cast(),
            core::ptr::null(),
        ];
        // SAFETY: the strings end with NUL and the list with a null pointer.
        unsafe {
            if setpgid(0, 0) == 0 {
                execv(c"/bin/gdbstub".as_ptr(), argv.as_ptr());
            }
        }
        return 4;
    }
    let mut status = 0;
    // SAFETY: the status is writable.
    if unsafe { waitpid(child, &mut status, 0) } != child {
        return 5;
    }
    status >> 8 & 0xff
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
#[unsafe(no_mangle)]
static GO: AtomicU32 = AtomicU32::new(0);

static LOCK: c::Mutex = c::Mutex::new();
static SLEEPS: AtomicBool = AtomicBool::new(false);
/// The spinning workers wait for `GO` first (`all-spin`), so that the guest
/// is idle until the debugger says.
static HELD: AtomicBool = AtomicBool::new(false);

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

/// Waits for a word from the debugger in `GO`, says so, and computes with no
/// system call from then on.
fn spinning() -> ! {
    while GO.load(Ordering::Relaxed) == 0 {
        // SAFETY: no memory is involved.
        unsafe { usleep(100_000) };
    }
    let line = b"debug-target: spinning\n";
    // SAFETY: the bytes are readable for their length.
    unsafe { write(1, line.as_ptr().cast(), line.len()) };
    loop {
        spin_a();
    }
}

fn wait_for_go() {
    while HELD.load(Ordering::Relaxed) && GO.load(Ordering::Relaxed) == 0 {
        // SAFETY: no memory is involved.
        unsafe { usleep(100_000) };
    }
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
    wait_for_go();
    loop {
        spin_a();
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn worker_b(_: *mut c_void) -> *mut c_void {
    if SLEEPS.load(Ordering::Relaxed) {
        sleeping();
    }
    wait_for_go();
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
    let mode = (argc == 2).then(|| unsafe { CStr::from_ptr(*argv.add(1)) });
    if mode == Some(c"above") {
        return debugged_by_a_child();
    }
    if mode == Some(c"spin") {
        spinning();
    }
    if mode == Some(c"wait") {
        SLEEPS.store(true, Ordering::Relaxed);
    }
    // SAFETY: the lock is a static.
    unsafe {
        if c::pthread_mutex_lock(LOCK.get()) != 0 {
            return 1;
        }
    }
    let all_and_computing = mode == Some(c"all-spin");
    HELD.store(all_and_computing, Ordering::Relaxed);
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
    // The line the probe waits for: every thread is there.
    let ready = b"debug-target: ready\n";
    // SAFETY: the bytes are readable for their length.
    unsafe { write(1, ready.as_ptr().cast(), ready.len()) };
    if all_and_computing {
        spinning();
    }
    sleeping();
}
