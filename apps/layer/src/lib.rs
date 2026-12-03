// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the command `layer` decides, apart from the calls it makes: the command line, the layers
//! a word names (a number, or a chain id given in full or by a prefix of at least 12 digits that
//! LIST resolves), the waits, the line of every refusal and every line it prints. Everything here
//! takes bytes and numbers and gives decisions and text, so `cargo test -p layer` exercises it on
//! the host; the program (`main`, `client`, `sys`) makes the calls and decides nothing.
//!
//! The command speaks the protocol of the layer service (`proto_layer`) through a session of its
//! own (TakeRoot with `ROOT_LAYER`, then SESSION). The requests that change the layers (FREEZE,
//! ROLLBACK, SQUASH, REMOVE and CHECK, which marks a layer damaged) are the superuser's: the
//! program refuses another user before it sends anything, and the service asks again.
//!
//! Exit codes: 0 when the command did what it was asked (a check that found nothing included),
//! 1 when it was refused, failed or found a difference (one line on the standard error names the
//! code of the refusal), 2 for a bad command line (the usage on the standard error).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod cli;
pub mod faults;
pub mod output;
pub mod select;
pub mod wait;

/// The exit codes: done, refused or different, a bad command line.
pub const EXIT_OK: i32 = 0;
pub const EXIT_REFUSED: i32 = 1;
pub const EXIT_USAGE: i32 = 2;

/// How long the command waits for a layer service that builds its index (the answer STARTING),
/// in milliseconds: twice the 4.5 s the service takes from the start to READY on a t4g.small with
/// 8,192 names (the measurement of 3 December 2026). The window is provisional: that measurement
/// has a rebuild of 30.6 s (about 62 s to READY) after a kill under load, and the rollback to READY
/// was not measured; the window of #675 moved to 0.8.0. A command that ends with STARTING after a
/// restart of the service means "run it again".
pub const STARTING_WINDOW_MS: u64 = 9_000;

/// How many times a request that is answered BUSY is sent, and the pause between two sends in
/// milliseconds.
pub const BUSY_TRIES: u32 = 10;
pub const BUSY_PAUSE_MS: u64 = 1_000;

/// The fewest digits of a chain id a word may give (the rest is looked up in LIST).
pub const PREFIX_MIN: usize = 12;

/// The longest note of a snapshot, in bytes (printable ASCII).
pub const NOTE_MAX: usize = proto_layer::NOTE_MAX;
