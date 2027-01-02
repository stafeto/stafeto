// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls of the C library the program makes: the memory allocator over `malloc` and `free`,
//! the output to the descriptors 1 and 2, the pause, the user, the arguments and the signal of
//! Ctrl+C. The output goes through `write` of the C library, so that `layer list | wc -l` and a
//! redirection work.

use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{AtomicBool, Ordering};
use libc_ffi::{self as c, Timespec};

unsafe extern "C" {
    fn posix_memalign(out: *mut *mut c_void, align: usize, size: usize) -> c_int;
    fn nanosleep(request: *const Timespec, rest: *mut Timespec) -> c_int;
    fn geteuid() -> u32;
    fn signal(signal: c_int, handler: usize) -> usize;
    fn isatty(fd: c_int) -> c_int;
}

/// The allocator of the program: the C library's `malloc`, and `posix_memalign` for an alignment
/// above 16.
pub struct Malloc;

// SAFETY: `malloc`, `posix_memalign` and `free` of the C library are a correct allocator; they
// are called as the trait says.
unsafe impl GlobalAlloc for Malloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() <= 16 {
            // SAFETY: any size is allowed.
            return unsafe { c::malloc(layout.size()) };
        }
        let mut out: *mut c_void = core::ptr::null_mut();
        // SAFETY: the alignment is a power of two that is a multiple of a pointer's size.
        if unsafe { posix_memalign(&mut out, layout.align(), layout.size()) } != 0 {
            return core::ptr::null_mut();
        }
        out.cast()
    }

    unsafe fn dealloc(&self, pointer: *mut u8, _: Layout) {
        // SAFETY: `pointer` came from `alloc` above.
        unsafe { c::free(pointer) };
    }
}

const EINTR: c_int = 4;
const SIGINT: c_int = 2;

/// Writes all of `bytes` to the descriptor `fd`.
fn write_all(fd: c_int, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        // SAFETY: the pointer and the length are those of a live slice.
        let n = unsafe { c::write(fd, bytes.as_ptr(), bytes.len()) };
        if n <= 0 {
            if n < 0 && c::errno() == EINTR {
                continue;
            }
            return;
        }
        bytes = &bytes[n as usize..];
    }
}

/// A line to the standard output.
pub fn out(line: &str) {
    write_all(1, layer::output::printable(line.as_bytes()).as_bytes());
    write_all(1, b"\n");
}

/// A line to the standard error.
pub fn err(line: &str) {
    write_all(2, layer::output::printable(line.as_bytes()).as_bytes());
    write_all(2, b"\n");
}

/// Waits `ms` milliseconds; a signal ends the wait early.
pub fn pause_ms(ms: u64) {
    let t = Timespec {
        tv_sec: (ms / 1000) as i64,
        tv_nsec: ((ms % 1000) * 1_000_000) as i64,
    };
    // SAFETY: a valid request and no remainder wanted.
    unsafe { nanosleep(&t, core::ptr::null_mut()) };
}

/// Whether a file of this name is there.
pub fn exists(path: &core::ffi::CStr) -> bool {
    unsafe extern "C" {
        fn access(path: *const c_char, mode: c_int) -> c_int;
    }
    // SAFETY: the path ends with a zero byte; mode 0 asks for existence.
    unsafe { access(path.as_ptr(), 0) == 0 }
}

/// Whether the process runs as the superuser.
pub fn is_root() -> bool {
    // SAFETY: no arguments.
    unsafe { geteuid() == 0 }
}

/// Whether Ctrl+C (SIGINT) came since `catch_interrupt`.
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_interrupt(_: c_int) {
    INTERRUPTED.store(true, Ordering::Relaxed);
}

/// From now on SIGINT sets a flag, which the long requests read and answer with a CANCEL.
pub fn catch_interrupt() {
    // SAFETY: the handler only stores into an atomic.
    unsafe { signal(SIGINT, on_interrupt as extern "C" fn(c_int) as usize) };
}

/// SIGINT is the default again: a second Ctrl+C leaves the command, and the job goes on in the service.
pub fn release_interrupt() {
    const SIG_DFL: usize = 0;
    // SAFETY: `signal` with the default action takes no handler.
    unsafe { signal(SIGINT, SIG_DFL) };
}

/// Whether the standard error is a terminal.
pub fn stderr_is_terminal() -> bool {
    // SAFETY: a plain call.
    unsafe { isatty(2) == 1 }
}

pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::Relaxed)
}

/// The words of `argv` as strings; a word that is not UTF-8 is cut at the bad byte's place.
///
/// # Safety
/// `argv` holds `argc` NUL-terminated strings, as the C start gives them.
pub unsafe fn arguments(argc: isize, argv: *mut *mut c_char) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..argc.max(0) {
        // SAFETY: by the caller's promise.
        let word = unsafe { core::ffi::CStr::from_ptr(*argv.offset(i)) };
        out.push(String::from_utf8_lossy(word.to_bytes()).into_owned());
    }
    out
}
