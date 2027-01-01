// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The kernel's access to device registers (spec 9): one `ldr` or `str` of
//! the register's width with the address in a register, no writeback and
//! no pair, which a hypervisor emulates from the syndrome of the fault
//! [G34]. `read_volatile` does not promise that form. rt::mmio has the
//! same for programs. A `nop` follows each access: the compiler does not
//! see the access inside the assembly, so its workaround of the Cortex-A53
//! erratum 835769 (a 64-bit multiply-accumulate right after a load or a
//! store) cannot keep one of a caller away from it.

use core::arch::asm;

/// Reads the 32-bit register at `addr`.
///
/// # Safety
///
/// `addr` is a 4-byte aligned register of a device the kernel tables map
/// as device memory.
pub unsafe fn read32(addr: usize) -> u32 {
    let value: u32;
    // SAFETY: the caller's promise.
    unsafe {
        asm!("ldr {v:w}, [{a}]", "nop", a = in(reg) addr, v = out(reg) value, options(nostack, preserves_flags))
    };
    value
}

/// Writes the 32-bit register at `addr`.
///
/// # Safety
///
/// As for `read32`.
pub unsafe fn write32(addr: usize, value: u32) {
    // SAFETY: the caller's promise.
    unsafe {
        asm!("str {v:w}, [{a}]", "nop", a = in(reg) addr, v = in(reg) value, options(nostack, preserves_flags))
    };
}

/// Reads the 64-bit register at `addr`.
///
/// # Safety
///
/// `addr` is an 8-byte aligned register of a device the kernel tables map
/// as device memory.
pub unsafe fn read64(addr: usize) -> u64 {
    let value: u64;
    // SAFETY: the caller's promise.
    unsafe {
        asm!("ldr {v}, [{a}]", "nop", a = in(reg) addr, v = out(reg) value, options(nostack, preserves_flags))
    };
    value
}

/// Writes the 64-bit register at `addr`.
///
/// # Safety
///
/// As for `read64`.
pub unsafe fn write64(addr: usize, value: u64) {
    // SAFETY: the caller's promise.
    unsafe {
        asm!("str {v}, [{a}]", "nop", a = in(reg) addr, v = in(reg) value, options(nostack, preserves_flags))
    };
}

/// Reads the byte register at `addr`.
///
/// # Safety
///
/// `addr` is a byte register of a device the kernel tables map as device memory.
pub unsafe fn read8(addr: usize) -> u8 {
    let value: u32;
    // SAFETY: the caller's promise.
    unsafe {
        asm!("ldrb {v:w}, [{a}]", "nop", a = in(reg) addr, v = out(reg) value, options(nostack, preserves_flags))
    };
    value as u8
}

/// Writes the byte register at `addr`.
///
/// # Safety
///
/// As for `read8`.
pub unsafe fn write8(addr: usize, value: u8) {
    // SAFETY: the caller's promise.
    unsafe {
        asm!("strb {v:w}, [{a}]", "nop", a = in(reg) addr, v = in(reg) u32::from(value), options(nostack, preserves_flags))
    };
}
