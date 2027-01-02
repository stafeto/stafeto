// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The power service of the radio chip of the Raspberry Pi 5 (stafeto#1928): the program. The
//! rules are the library's (`radio_lines`); this file maps the two pages, asks for the die,
//! answers `proto_radio` and keeps the times with one timer.
//!
//! The record of init's table gives the service the only windows over these pages: the words
//! hold pins of other devices, and a second writer would lose its changes or theirs. The pages
//! hold interrupt controllers and I2C too, so the service is in the trusted base.
//!
//! An end of the service leaves the lines as they stand: the chip stays powered until the next
//! instance, which lowers both at its start. A word the service does not know and a write that
//! goes wrong end it with [`REFUSED`], which init takes as final.
//!
//! With the feature `model` a model of the words stands in the place of the registers, for the
//! probe on QEMU.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod program;

#[cfg(not(target_os = "none"))]
fn main() {}
