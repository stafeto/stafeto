// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The interrupt of the Ethernet controller as the RP1 passes it on (RP1 Peripherals, section
//! 6.2; OpenBSD rpone.c, ISC, for the registers): input 6 of the RP1 has the MSI-X vector 6 and
//! the register `MSIX_CFG_6` in the page 0x10_8000 of BAR1. The RP1 sends the message when the
//! line of the input rises and, with `IACK_EN`, again after an `IACK` while the line is still up.
//! Without the `IACK` no further message comes.

/// The input of the RP1 the controller's interrupt line drives, and its MSI-X vector.
pub const INPUT: u32 = 6;
/// The page of BAR1 with the registers `MSIX_CFG_n`.
pub const PAGE: u32 = 0x10_8000;
/// `MSIX_CFG_6` in that page, and its aliases that set and clear bits.
pub const CFG: usize = 0x008 + 4 * INPUT as usize;
pub const CFG_SET: usize = CFG + 0x800;
pub const CFG_CLR: usize = CFG + 0xc00;
pub const ENABLE: u32 = 1 << 0;
/// Sends a message as if the line rose, while it is set.
pub const TEST: u32 = 1 << 1;
/// Acknowledges the last message.
pub const IACK: u32 = 1 << 2;
pub const IACK_EN: u32 = 1 << 3;
