// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The client of the desk's probe (client.c) on relibc: posix-crt, built with
//! its feature `window`, starts the layer and carries the functions of
//! `<stafeto/window.h>`; relibc starts C.

#![no_std]
#![no_main]

#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

/// The kernel level the calling thread was given as its base, or -1 when it cannot be read:
/// the probe checks the level the manager gave the program it started.
#[unsafe(no_mangle)]
extern "C" fn desk_client_level() -> i32 {
    let Ok(me) = rt::sys::self_thread() else {
        return -1;
    };
    rt::sys::thread_info(&me).map_or(-1, |info| i32::from(info.base))
}
