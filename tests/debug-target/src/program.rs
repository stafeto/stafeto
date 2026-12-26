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
    fn sched_getcpu() -> c_int;
    fn sched_getaffinity(pid: c_int, size: usize, mask: *mut u64) -> c_int;
    fn sched_setaffinity(pid: c_int, size: usize, mask: *const u64) -> c_int;
}

/// The mask of the CPUs in the `cpu_set_t` of the C library.
type Cpus = [u64; 16];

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

/// The CPU each of the two that compute started on; a thread stays there.
#[unsafe(no_mangle)]
static A_CPU: AtomicU32 = AtomicU32::new(u32::MAX);
#[unsafe(no_mangle)]
static B_CPU: AtomicU32 = AtomicU32::new(u32::MAX);

/// The turns of a lap, after which a thread that computes passes `lap_a` or
/// `lap_b`: long enough for a thread on another CPU to run meanwhile.
const LAP: u64 = 1 << 23;

static LOCK: c::Mutex = c::Mutex::new();
static SLEEPS: AtomicBool = AtomicBool::new(false);
/// The spinning workers wait for `GO` first (`all-spin`, `spread`), so that
/// the guest is idle until the debugger says.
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
extern "C" fn lap_a() {
    core::hint::black_box(());
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn lap_b() {
    // A body of its own, so that the two stay two functions.
    core::hint::black_box(1);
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
    // SAFETY: no memory is involved.
    A_CPU.store(unsafe { sched_getcpu() }.unsigned_abs(), Ordering::Relaxed);
    wait_for_go();
    loop {
        spin_a();
        if A_COUNT.load(Ordering::Relaxed).is_multiple_of(LAP) {
            lap_a();
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn worker_b(_: *mut c_void) -> *mut c_void {
    if SLEEPS.load(Ordering::Relaxed) {
        sleeping();
    }
    // SAFETY: no memory is involved.
    B_CPU.store(unsafe { sched_getcpu() }.unsigned_abs(), Ordering::Relaxed);
    wait_for_go();
    loop {
        spin_b();
        if B_COUNT.load(Ordering::Relaxed).is_multiple_of(LAP) {
            lap_b();
        }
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

/// Writes where nothing is mapped, once the debugger sets `GO` (`fault`).
#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn fault_here() {
    let nowhere = core::hint::black_box(8 as *mut u32);
    // SAFETY: none; the fault is what the program is for.
    unsafe { nowhere.write_volatile(1) };
}

/// Makes the next thread start on CPU `cpu`, or on any of `all` for None.
fn start_on(all: &Cpus, cpu: Option<usize>) -> bool {
    let mut one: Cpus = [0; 16];
    let mask = match cpu {
        Some(cpu) => {
            one[0] = 1 << cpu;
            &one
        }
        None => all,
    };
    // SAFETY: the mask is readable for its size.
    unsafe { sched_setaffinity(0, size_of::<Cpus>(), mask.as_ptr()) == 0 }
}

#[unsafe(no_mangle)]
extern "C" fn main(argc: isize, argv: *mut *mut c_char, _envp: *mut *mut c_char) -> c_int {
    // SAFETY: the C start gives `argc` strings.
    let mode = (argc == 2).then(|| unsafe { CStr::from_ptr(*argv.add(1)) });
    if mode == Some(c"above") {
        return debugged_by_a_child();
    }
    if mode == Some(c"fault") {
        let ready = b"debug-target: ready\n";
        // SAFETY: the bytes are readable for their length.
        unsafe { write(1, ready.as_ptr().cast(), ready.len()) };
        HELD.store(true, Ordering::Relaxed);
        wait_for_go();
        fault_here();
        return 7;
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
    // `spread`: the two that compute on CPU 0 and CPU 1, the rest where the
    // creator is.
    let spread = mode == Some(c"spread");
    let mut all: Cpus = [0; 16];
    // SAFETY: the mask is writable for its size.
    if spread && unsafe { sched_getaffinity(0, size_of::<Cpus>(), all.as_mut_ptr()) } != 0 {
        return 6;
    }
    HELD.store(all_and_computing || spread, Ordering::Relaxed);
    let starts = [worker_a, worker_b, worker_short, worker_blocked];
    for (start, cpu) in starts.into_iter().zip([Some(0), Some(1), None, None]) {
        if spread && !start_on(&all, cpu) {
            return 6;
        }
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
