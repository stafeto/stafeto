// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The server side of the GDB remote serial protocol for AArch64.
//!
//! The crate keeps the protocol and the breakpoints. The process under the
//! debugger is behind [`Target`], and the line to the debugger is the caller's:
//! bytes go in through [`Server::input`] and come out through a callback. Every
//! buffer has a fixed size, nothing is allocated, and any input ends in a reply
//! or in silence.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::panic)
)]

pub mod arm;
pub mod filter;
pub mod packet;
mod reply;
mod server;
pub mod signal;
mod target;
mod xfer;

pub use server::Server;
pub use target::{CHUNK_MAX, Fault, PAGE, Region, Registers, Resume, Stop, Target};

/// The longest payload of a packet, in either direction.
pub const PACKET_MAX: usize = 4096;
/// The most bytes of the program's output one `O` packet carries: each takes
/// two hex digits, after the `O`.
pub const OUTPUT_PIECE: usize = (PACKET_MAX - 1) / 2;
/// The most bytes of output sent ahead of one reply of a stop or an end: what
/// a full pipe holds.
pub const DRAIN_MAX: usize = 4096;
/// The most breakpoints at once, those of a step among them.
pub const BREAKPOINTS_MAX: usize = 64;

#[cfg(test)]
mod tests;
