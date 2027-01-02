// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The C probe of the reading paths of `/data` (data.c) on relibc: posix-crt starts the layer (with
//! the data file service, feature `data`), relibc starts C. The program's own Rust tells the memory it uses.

#![no_std]
#![no_main]

#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

/// Ends the calling thread by the call of `rt`, without pthread_exit.
#[unsafe(no_mangle)]
extern "C" fn posix_data_end_thread() -> ! {
    rt::sys::thread_exit()
}

/// The pages the kernel charges to the program now, 0 when it does not say.
#[unsafe(no_mangle)]
extern "C" fn posix_data_pages() -> u64 {
    rt::sys::process_memory(posix_abi::allocation::process()).map_or(0, |m| m.used / 4096)
}
