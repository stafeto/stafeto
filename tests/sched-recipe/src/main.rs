// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A C main on relibc that runs a periodic control loop beside busy
//! ordinary threads and programs (recipe.c).

#![no_std]
#![no_main]

#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

/// The kernel's base level of the calling thread, 0 when the kernel does not
/// tell.
#[unsafe(no_mangle)]
extern "C" fn recipe_level() -> u32 {
    rt::sys::self_thread()
        .and_then(|thread| rt::sys::thread_info(&thread))
        .map_or(0, |info| u32::from(info.base))
}

/// Returns a signal the caller never held (the row forged of signal.c); 0 or an error number.
#[cfg(feature = "signal-rows")]
#[unsafe(no_mangle)]
extern "C" fn recipe_raw_return(signal: i32, pid: i32, code: i32, status: i32, value: u64) -> i32 {
    posix_abi::signals::probe_raw_return(signal, pid, code, status, value)
}

/// The notice of an aio request for the caller's process (the row held-aio of signal.c).
#[cfg(feature = "signal-rows")]
#[unsafe(no_mangle)]
extern "C" fn recipe_aio_notice(signal: i32, value: u64) -> i32 {
    posix_abi::process::sigqueue_asyncio(signal, value)
        .err()
        .unwrap_or(0)
}

/// A copy of the session of a child, 0 for none (the row held-zombie of signal.c).
#[cfg(feature = "signal-rows")]
#[unsafe(no_mangle)]
extern "C" fn recipe_child_session(pid: i32) -> u64 {
    posix_abi::signals::probe_child_session(pid as u32)
}

/// A return through that session; whether the service took it.
#[cfg(feature = "signal-rows")]
#[unsafe(no_mangle)]
extern "C" fn recipe_return_through(session: u64, signal: i32) -> bool {
    posix_abi::signals::probe_return_through(session, signal as u32)
}

/// How many threads hold the signal of the process (the row held-two of signal.c).
#[cfg(feature = "signal-rows")]
#[unsafe(no_mangle)]
extern "C" fn recipe_holders(signal: i32) -> u32 {
    posix_abi::signals::probe_holders(signal)
}

/// Ends the calling thread by the call of `rt`, without pthread_exit (the rows past-* of signal.c).
#[unsafe(no_mangle)]
extern "C" fn recipe_end_thread() -> ! {
    rt::sys::thread_exit()
}

/// The layer notes the handlers it calls from now on (the row handler-jump of signal.c).
#[unsafe(no_mangle)]
extern "C" fn recipe_note_handlers() {
    posix_abi::handlers::track();
}

/// Whether the calling thread is inside a noted handler (the same row).
#[unsafe(no_mangle)]
extern "C" fn recipe_in_handler() -> bool {
    posix_abi::handlers::active()
}

/// Whether the program runs the rows of signal.c (`cargo xtask sched-recipe signal`).
#[unsafe(no_mangle)]
extern "C" fn recipe_signal_rows() -> bool {
    cfg!(feature = "signal-rows")
}
