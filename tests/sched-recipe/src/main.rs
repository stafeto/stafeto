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

/// Whether the program runs the rows of signal.c (`cargo xtask sched-recipe signal`).
#[unsafe(no_mangle)]
extern "C" fn recipe_signal_rows() -> bool {
    cfg!(feature = "signal-rows")
}
