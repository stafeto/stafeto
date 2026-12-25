// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `debug-target [wait]`: the program under the debugger in
//! `cargo xtask debug-probe`. Two threads compute, one ends when the
//! debugger sets `END_SHORT`, one waits for a lock that is never given, and
//! the main thread sleeps. With `wait` the two that compute sleep as well,
//! so that every thread waits.

#![cfg_attr(target_os = "none", no_std, no_main)]

#[cfg(target_os = "none")]
mod program;

/// The program runs on stafeto alone; the host builds it for its lints.
#[cfg(not(target_os = "none"))]
fn main() {}
