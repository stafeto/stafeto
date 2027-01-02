// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The Wi-Fi driver of the Raspberry Pi 5 (stafeto#1925), first steps: it asks `radio-power`
//! for the power of its half of the chip, recognises the chip over SDIO (`sdhci::sdio`), loads
//! the firmware of its slot where the owner of the board filled it (`cyw::load`), says what it
//! found and ends. No command goes to the firmware: no country and no transmission is asked
//! for. The session of the power is closed once the work on the card is over, which leaves the
//! clock of the card stopped, and never before it.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod program;

#[cfg(not(target_os = "none"))]
fn main() {}
