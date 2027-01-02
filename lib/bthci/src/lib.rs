// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The Host Controller Interface of Bluetooth over the UART transport H4 (Bluetooth Core
//! Specification, Vol 4, Part A and Part E), as much of it as the driver of the chip of a
//! Raspberry Pi 5 needs (stafeto#1929). The chip is not trusted: every length is checked
//! against a limit or against the bytes that are there, and no input panics.
//!
//! - [`h4`] cuts the byte stream of the chip into packets.
//! - [`event`] reads the events and the return parameters of the commands.
//! - [`command`] holds the credits and the deadline of the one command that is out.
//! - [`filter`] says which commands a client of the driver may send.
//! - [`hcd`] checks a firmware file before the first byte of it goes to the chip.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

#[cfg(any(test, feature = "model"))]
extern crate alloc;

pub mod bringup;
#[cfg(any(test, feature = "model"))]
pub mod chip;
pub mod command;
pub mod event;
pub mod filter;
pub mod h4;
pub mod hcd;

/// The opcode of a command: the group in the upper six bits, the command in the lower ten.
pub const fn opcode(group: u16, command: u16) -> u16 {
    group << 10 | command
}
