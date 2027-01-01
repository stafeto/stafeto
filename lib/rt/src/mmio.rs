// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Access to the registers of a device window (spec 9): each access is one
//! load or `str` of the register's width with the address in a register, no
//! writeback and no pair, which a hypervisor emulates from the syndrome of
//! the fault [G34]. Under QEMU's HVF any other form of access to an emulated
//! device stops QEMU whole; `read_volatile` does not promise the form.
//!
//! A read is a load with acquire semantics (`ldar`). A register where nothing
//! answers may then end the reading program with a data abort, where a plain
//! `ldr` raises an SError that stops the machine: seen on the Raspberry Pi 5
//! for one register (stafeto#1627), and promised by Arm for Neoverse V1 and
//! later. A write stays `str`, and its error still comes as an SError.
//!
//! A `nop` follows each access. The compiler does not see the access inside the
//! assembly, so its workaround of the Cortex-A53 erratum 835769 (a 64-bit
//! multiply-accumulate right after a load or a store) cannot keep one of a caller
//! away from it.

use core::arch::asm;

/// Reads the 8-bit register at `addr`.
///
/// # Safety
///
/// `addr` is a register of the width read, aligned to it, in a device
/// window the process maps.
pub unsafe fn read8(addr: usize) -> u8 {
    let value: u8;
    // SAFETY: the caller's promise.
    unsafe {
        asm!("ldarb {v:w}, [{a}]", "nop", a = in(reg) addr, v = out(reg) value, options(nostack, preserves_flags))
    };
    value
}

/// Writes the 8-bit register at `addr`.
///
/// # Safety
///
/// As for `read8`.
pub unsafe fn write8(addr: usize, value: u8) {
    // SAFETY: the caller's promise.
    unsafe {
        asm!("strb {v:w}, [{a}]", "nop", a = in(reg) addr, v = in(reg) value, options(nostack, preserves_flags))
    };
}

/// Reads the 16-bit register at `addr`.
///
/// # Safety
///
/// As for `read8`.
pub unsafe fn read16(addr: usize) -> u16 {
    let value: u16;
    // SAFETY: the caller's promise.
    unsafe {
        asm!("ldarh {v:w}, [{a}]", "nop", a = in(reg) addr, v = out(reg) value, options(nostack, preserves_flags))
    };
    value
}

/// Writes the 16-bit register at `addr`.
///
/// # Safety
///
/// As for `read8`.
pub unsafe fn write16(addr: usize, value: u16) {
    // SAFETY: the caller's promise.
    unsafe {
        asm!("strh {v:w}, [{a}]", "nop", a = in(reg) addr, v = in(reg) value, options(nostack, preserves_flags))
    };
}

/// Reads the 32-bit register at `addr`.
///
/// # Safety
///
/// As for `read8`.
pub unsafe fn read32(addr: usize) -> u32 {
    let value: u32;
    // SAFETY: the caller's promise.
    unsafe {
        asm!("ldar {v:w}, [{a}]", "nop", a = in(reg) addr, v = out(reg) value, options(nostack, preserves_flags))
    };
    value
}

/// Writes the 32-bit register at `addr`.
///
/// # Safety
///
/// As for `read8`.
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
/// As for `read8`.
pub unsafe fn read64(addr: usize) -> u64 {
    let value: u64;
    // SAFETY: the caller's promise.
    unsafe {
        asm!("ldar {v}, [{a}]", "nop", a = in(reg) addr, v = out(reg) value, options(nostack, preserves_flags))
    };
    value
}

/// Writes the 64-bit register at `addr`.
///
/// # Safety
///
/// As for `read8`.
pub unsafe fn write64(addr: usize, value: u64) {
    // SAFETY: the caller's promise.
    unsafe {
        asm!("str {v}, [{a}]", "nop", a = in(reg) addr, v = in(reg) value, options(nostack, preserves_flags))
    };
}

/// Orders the stores to memory before it ahead of the stores to device
/// registers after it: a descriptor in memory reaches the device before
/// the doorbell that tells it to look (`dmb oshst`, [G34]).
pub fn wmb() {
    // SAFETY: a barrier has no other effect.
    unsafe { asm!("dmb oshst", options(nostack, preserves_flags)) };
}
