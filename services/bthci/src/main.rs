// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The Bluetooth driver of the Raspberry Pi 5's radio chip (stafeto#1928), up to the chip's
//! answer to a reset: it asks `radio-power` for `BT_ON`, sets up the UART of the chip, resets
//! it, reads its version and maker, prints them and ends, which gives `BT_ON` back. It loads no
//! firmware and starts no radio. The rules are the library's (`bthci::bringup`); this file maps
//! the port, takes its interrupt and keeps the times.
//!
//! The pins of the UART are `radio-power`'s to set. A kill leaves the port as it was, with its
//! interrupt masked by the kernel once the handle of the line closes, and the end of the session
//! takes the chip's power.
//!
//! With the feature `model` a model of the chip behind the model of the port stands in the place
//! of the registers, for the probe on QEMU.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod program;

#[cfg(not(target_os = "none"))]
fn main() {}
