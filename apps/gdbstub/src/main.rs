// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `gdbstub PID` and `gdbstub -- PROGRAM ARGS`: the GDB remote protocol of
//! one program on standard input and output. Everything else goes to standard error. `--serial` is for a
//! serial line of the console (`gdbstub::serial`), `--idle` sets how long a
//! standing program waits for packets.
//!
//! One thread reads standard input and sends what it read to the channel of
//! the session's notices; the main thread takes both in turn. The end of the
//! line (the debugger left, or the SSH connection was lost) takes the
//! breakpoints out and ends the stub, whose handles the kernel closes: the
//! program runs on. A stub that is killed lets it go the same way.

#![cfg_attr(target_os = "none", no_std, no_main)]

#[cfg(target_os = "none")]
mod open;
#[cfg(target_os = "none")]
mod program;
#[cfg(target_os = "none")]
mod start;

/// The program runs on stafeto alone; the host builds it for its lints.
#[cfg(not(target_os = "none"))]
fn main() {}
