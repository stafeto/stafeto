// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Stage marks for the first boot on a machine whose console the kernel does
//! not write yet (feature `early-marks`, never in a shipped kernel). The
//! loader passes in x1 the physical address of a 16550 with byte registers
//! one apart (with the feature `early-marks-pl011`, of a PL011, which the build
//! names itself when the loader passes none). `head.S` writes `A` (the first instruction), `B` (at EL1),
//! `C` (the MMU is on) and keeps the address in `EARLY_PORT_PA`; this file
//! writes `D` to `F` from `kernel_main` and `G` to `K` after later steps. A mark waits for room in the
//! transmitter for at most 1000 reads of LSR (65535 reads of FR with `early-marks-pl011`), then writes anyway.

use core::arch::asm;
use kcore::layout::LINEAR_BASE;

/// The port's physical address, set by `head.S` after `.bss` is cleared; 0
/// when the loader gave none.
#[unsafe(no_mangle)]
static mut EARLY_PORT_PA: u64 = 0;

/// The port's physical address, if the loader gave one.
pub fn port() -> Option<u64> {
    // SAFETY: written once by `head.S` before `kernel_main`.
    let pa = unsafe { core::ptr::addr_of!(EARLY_PORT_PA).read() };
    (pa != 0).then_some(pa)
}

/// Writes the letter `c` and a line end to the port through the linear map:
/// the console of EC2 shows a line once it is complete.
pub fn mark(c: u8) {
    put(c);
    put(b'\n');
}

fn put(c: u8) {
    let Some(pa) = port() else { return };
    let base = LINEAR_BASE + pa as usize;
    #[cfg(feature = "early-marks-pl011")]
    {
        let mut spins = 0;
        loop {
            let fr: u32;
            // SAFETY: FR of the PL011, mapped as device memory (head.S, kmap.rs); one `ldr`.
            unsafe {
                asm!("ldr {v:w}, [{a}]", a = in(reg) base + 0x18, v = out(reg) fr, options(nostack, preserves_flags))
            };
            spins += 1;
            // FR.TXFF (bit 5): the transmit FIFO is full.
            if fr & (1 << 5) == 0 || spins >= 65535 {
                break;
            }
        }
        // SAFETY: DR of the same PL011, one `str`.
        unsafe {
            asm!("str {v:w}, [{a}]", a = in(reg) base, v = in(reg) u32::from(c), options(nostack, preserves_flags))
        };
        return;
    }
    #[cfg(not(feature = "early-marks-pl011"))]
    put_16550(base, c);
}

#[cfg(not(feature = "early-marks-pl011"))]
fn put_16550(base: usize, c: u8) {
    let mut spins = 0;
    loop {
        let lsr: u32;
        // SAFETY: LSR of the port; the boot tables and then the kernel tables
        // map its page as device memory (head.S, kmap.rs), one `ldrb` [G34].
        unsafe {
            asm!("ldrb {v:w}, [{a}]", a = in(reg) base + 5, v = out(reg) lsr, options(nostack, preserves_flags))
        };
        spins += 1;
        if lsr & (1 << 5) != 0 || spins >= 1000 {
            break;
        }
    }
    // SAFETY: THR of the same port, one `strb`.
    unsafe {
        asm!("strb {v:w}, [{a}]", a = in(reg) base, v = in(reg) u32::from(c), options(nostack, preserves_flags))
    };
}

struct Line;

impl core::fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        s.bytes().for_each(put);
        Ok(())
    }
}

/// `P` and the panic's message with its place, on one line.
pub fn panic_line(info: &core::panic::PanicInfo<'_>) {
    use core::fmt::Write as _;
    put(b'P');
    put(b' ');
    let _ = write!(Line, "{info}");
    put(b'\n');
}
