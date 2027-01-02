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
