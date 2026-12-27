// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Where each table of the DMA object of a controller lies: 32 pages of
//! 4 KiB, no table across a page.

pub const PAGE: u32 = 4096;
pub const OBJECT: u32 = 32 * PAGE;

/// The input context, at most 33 contexts of 64 bytes.
pub const INPUT: u32 = 0;
pub const INPUT_LEN: u32 = 33 * 64;
/// Two command rings used in turn: a command after an abort never has the
/// address of the one that was aborted.
pub const COMMANDS: u32 = 0x840;
pub const COMMAND_TRBS: u32 = 32;
pub const COMMANDS_SPARE: u32 = COMMANDS + COMMAND_TRBS * 16;
/// The device context base address array: entry 0 and one a slot.
pub const DCBAA: u32 = 0xc40;
pub const SCRATCH_ARRAY: u32 = 0xcc0;
/// The event ring segment table of one entry.
pub const SEGMENTS: u32 = 0xd00;

pub const EVENTS: u32 = PAGE;
pub const EVENT_TRBS: u32 = 256;

/// The page of device `n`.
pub const fn device(n: usize) -> u32 {
    (2 + n as u32) * PAGE
}
// Within the page of a device.
pub const CONTEXT_LEN: u32 = 2048;
pub const CONTROL_RING: u32 = 0x800;
pub const CONTROL_TRBS: u32 = 32;
pub const fn report_ring(n: usize) -> u32 {
    0xa00 + n as u32 * 0x100
}
pub const REPORT_TRBS: u32 = 16;
pub const BUFFER: u32 = 0xc00;
pub const BUFFER_LEN: u32 = 512;
pub const fn report(n: usize) -> u32 {
    0xe00 + n as u32 * 64
}
pub const REPORT_LEN: u32 = 64;

/// The most scratchpad pages the controller may ask for.
pub const SCRATCHPADS: u32 = 8;
pub const fn scratchpad(n: u32) -> u32 {
    (10 + n) * PAGE
}
