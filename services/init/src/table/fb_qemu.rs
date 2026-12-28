// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the firmware of the board does, done for QEMU: the BARs of `bochs-display`, its
//! memory decoding and its mode. The probes of the frame buffer and of the console on the
//! screen use it.

use super::Write;

/// The page of the function 00:05.0 in the ECAM of the virt machine of the probes
/// (`highmem-ecam=off`).
pub const CONFIG: u64 = 0x3f02_8000;
/// Where the start puts BAR 2, the registers; BAR 0, the buffer, goes to 0x1000_0000, the
/// place xtask writes into the tree (`xtask/src/pi5/fb.rs`).
pub const REGISTERS: u64 = 0x1100_0000;
const BUFFER: u32 = 0x1000_0000;

/// The mode: 1920x1080 in 16 bits with lines of 1984 pixels, as the firmware of the board
/// pads them; 32 bits, or 1280x720.
const WIDTH: u32 = if cfg!(feature = "pi5-fb-mode-720") {
    1280
} else {
    1920
};
const HEIGHT: u32 = if cfg!(feature = "pi5-fb-mode-720") {
    720
} else {
    1080
};
const BITS: u32 = if cfg!(feature = "pi5-fb-mode-32") {
    32
} else {
    16
};
const LINE: u32 = if cfg!(any(feature = "pi5-fb-mode-32", feature = "pi5-fb-mode-720")) {
    WIDTH
} else {
    1984
};

const fn write(window: &'static str, offset: u64, value: u32) -> Write {
    Write {
        window,
        offset,
        bits: 32,
        value,
        settled: 0,
        only_if: None,
        confirm: None,
    }
}

/// The registers of the mode are 16 bits wide, from 0x500; QEMU takes a write of 32 bits as
/// two of them.
pub static START: [Write; 7] = [
    write("fbconfig", 0x10, BUFFER),
    write("fbconfig", 0x18, REGISTERS as u32),
    // The command word: memory decoding.
    write("fbconfig", 0x04, 2),
    // ID, XRES.
    write("fbregs", 0x500, 0xb0c5 | WIDTH << 16),
    // YRES, BPP.
    write("fbregs", 0x504, HEIGHT | BITS << 16),
    // VIRT_WIDTH, VIRT_HEIGHT.
    write("fbregs", 0x50c, LINE | HEIGHT << 16),
    // ENABLE (enabled, linear buffer), BANK.
    write("fbregs", 0x508, 0x41),
];
