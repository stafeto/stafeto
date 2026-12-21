// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A C main on relibc whose threads the layer makes, with the layer's
//! views the C side checks (threads.c).

#![no_std]
#![no_main]

use core::ffi::{c_int, c_ulong};

#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

/// The calling thread's window of cancellation (0 outside a point).
#[unsafe(no_mangle)]
extern "C" fn relibc_threads_cancel_window() -> u64 {
    posix_abi::threads::probe_cancel_active()
}

/// Whether the thread whose relibc `pthread_t` is `thread` has ended for
/// the kernel (its place stays until relibc releases it).
#[unsafe(no_mangle)]
extern "C" fn relibc_threads_ended(thread: u64) -> c_int {
    // SAFETY: the thread keeps its place until its detach or join.
    let ended = unsafe { posix_abi::threads::probe_native(thread) }.is_ok_and(|native| {
        rt::sys::thread_info(&native).is_ok_and(|info| info.state == rt::abi::ThreadState::Ended)
    });
    c_int::from(ended)
}

/// The places of the layer's table of threads that hold a thread.
#[unsafe(no_mangle)]
extern "C" fn relibc_threads_places() -> c_int {
    posix_abi::relibc::occupied() as c_int
}

/// Fills `out` with index, flags and kernel state of each occupied place.
///
/// # Safety
/// `out` has room for `len` triples.
#[unsafe(no_mangle)]
unsafe extern "C" fn relibc_threads_report(out: *mut u64, len: c_int) -> c_int {
    // SAFETY: the caller's promise.
    let slice = unsafe { core::slice::from_raw_parts_mut(out.cast::<[u64; 3]>(), len as usize) };
    posix_abi::relibc::occupied_report(slice) as c_int
}

/// Frees what the ended and released threads held.
#[unsafe(no_mangle)]
extern "C" fn relibc_threads_collect() {
    posix_abi::relibc::collect();
}

/// The bytes the layer's heap took from the kernel so far.
#[unsafe(no_mangle)]
extern "C" fn relibc_threads_heap() -> c_ulong {
    posix_abi::allocation::probe_committed() as c_ulong
}

/// Moves the calling thread to kernel level `level`.
#[unsafe(no_mangle)]
extern "C" fn relibc_threads_set_level(level: c_int) -> c_int {
    match posix_abi::threads::set_level(level as u8) {
        Ok(()) => 0,
        Err(errno) => errno,
    }
}

/// CLOCK_REALTIME through the clock service's page, and the generation of
/// its anchor: -1 without the page.
///
/// # Safety
/// `seconds` and `nanos` are writable.
#[unsafe(no_mangle)]
unsafe extern "C" fn relibc_threads_realtime(seconds: *mut i64, nanos: *mut i64) -> i64 {
    match posix_abi::clock::probe_realtime() {
        Ok((time, generation)) => {
            // SAFETY: the caller's promise.
            unsafe {
                seconds.write(time.seconds);
                nanos.write(time.nanos);
            }
            generation as i64
        }
        Err(_) => -1,
    }
}

/// The kernel calls of the process so far (rt, feature count-calls).
#[unsafe(no_mangle)]
extern "C" fn relibc_threads_calls() -> u64 {
    rt::sys::calls()
}

/// How many threads wait by address now, in all the buckets.
#[unsafe(no_mangle)]
extern "C" fn relibc_threads_waiting() -> u32 {
    posix_sync::waiters_total()
}

/// The base level and the level the kernel has the thread work at now of
/// the thread whose relibc `pthread_t` is `thread`; 0 or an errno.
///
/// # Safety
/// `base` and `priority` are writable; the thread keeps its place.
#[unsafe(no_mangle)]
unsafe extern "C" fn relibc_threads_info(
    thread: u64,
    base: *mut c_int,
    priority: *mut c_int,
) -> c_int {
    // SAFETY: the thread keeps its place while this reads it.
    let Ok(native) = (unsafe { posix_abi::threads::probe_native(thread) }) else {
        return 3;
    };
    let Ok(info) = rt::sys::thread_info(&native) else {
        return 5;
    };
    // SAFETY: the caller's promise.
    unsafe {
        base.write(c_int::from(info.base));
        priority.write(c_int::from(info.priority));
    }
    0
}

/// The lazy objects of the program (the stacks of its threads) as quadruples of
/// the address of their first page, their pages, the pages with frames and the touches that entered the kernel, up
/// to `len` of them; returns how many it wrote.
///
/// # Safety
/// `out` has room for `len` quadruples.
#[unsafe(no_mangle)]
unsafe extern "C" fn relibc_threads_lazy(out: *mut u64, len: c_int) -> c_int {
    // SAFETY: the caller's promise.
    let out = unsafe { core::slice::from_raw_parts_mut(out.cast::<[u64; 4]>(), len as usize) };
    let mut n = 0;
    posix_abi::allocation::regions(|map| {
        for piece in map.iter() {
            let object = map.object(piece.object());
            if object.lazy && n < out.len() {
                let present = rt::sys::memory_info(&object.handle).map_or(0, |info| info.pages);
                let faults = rt::sys::memory_faults(&object.handle).unwrap_or(0);
                out[n] = [piece.address as u64, piece.pages() as u64, present, faults];
                n += 1;
            }
        }
    });
    n as c_int
}

/// Sets (or clears) a function that runs in each new thread once its TCB is
/// set up, before its start routine.
#[unsafe(no_mangle)]
extern "C" fn relibc_threads_started_hook(hook: Option<extern "C" fn()>) {
    posix_abi::relibc::probe_started_hook(hook);
}

/// The layer refuses the start of the next thread (probe).
#[unsafe(no_mangle)]
extern "C" fn relibc_threads_fail_next_start() {
    posix_abi::relibc::probe_fail_start();
}
