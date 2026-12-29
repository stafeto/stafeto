// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The pin service of the Raspberry Pi 5 (stafeto#1774): the program. The rules are the library's
//! (`gpio::Pins`, `gpio_bank::Bank`); this file maps the three blocks of bank 0, reads
//! `/etc/gpio.conf` once, takes the interrupt of the bank and answers `proto_gpio`.
//!
//! The service touches a register only after `rp1` said that the RP1 may be reached: a write behind
//! a PCIe link that is down stops the machine (stafeto#1627). Its record gives init the write that
//! turns every output off when an instance ends, however it ended.
//!
//! A program of init's reaches the service by its `connects`. A process of the process service takes
//! the root (`TakeRoot`) and brings a copy of its identity: root and the group `proto_gpio::GROUP`
//! may open pins.
//!
//! With the feature `model` a model of the bank stands in the place of the registers, with GPIO17
//! wired to GPIO27, for the probe on QEMU.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod program;

#[cfg(not(target_os = "none"))]
fn main() {}
