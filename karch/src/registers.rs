// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Reads of the system registers the kernel needs.

/// The GIC driver and the kernel tests (kernel/src/ktest/registers.rs) read
/// more registers with it.
#[macro_export]
macro_rules! read_sysreg {
    ($name:literal) => {{
        let v: u64;
        // SAFETY: reading this system register at EL1 has no side effects.
        unsafe { core::arch::asm!(concat!("mrs {}, ", $name), out(reg) v, options(nomem, nostack, preserves_flags)) };
        v
    }};
}

pub fn esr_el1() -> u64 {
    read_sysreg!("esr_el1")
}

pub fn far_el1() -> u64 {
    read_sysreg!("far_el1")
}

pub fn id_aa64dfr0_el1() -> u64 {
    read_sysreg!("id_aa64dfr0_el1")
}

/// This CPU's affinity (kcore::gic::irouter).
pub fn mpidr_el1() -> u64 {
    read_sysreg!("mpidr_el1")
}

/// The part and maker of this CPU (`kcore::idlepoll::enabled`).
pub fn midr_el1() -> u64 {
    read_sysreg!("midr_el1")
}

/// The cache type of this CPU: IDC (bit 28) and DIC (bit 29) say whether
/// the data cache clean and the instruction cache invalidate may be skipped.
pub fn ctr_el0() -> u64 {
    read_sysreg!("ctr_el0")
}

pub fn ttbr0_el1() -> u64 {
    read_sysreg!("ttbr0_el1")
}

pub fn id_aa64mmfr0_el1() -> u64 {
    read_sysreg!("id_aa64mmfr0_el1")
}

pub fn id_aa64pfr0_el1() -> u64 {
    read_sysreg!("id_aa64pfr0_el1")
}

pub fn id_aa64pfr1_el1() -> u64 {
    read_sysreg!("id_aa64pfr1_el1")
}

pub fn mair_el1() -> u64 {
    read_sysreg!("mair_el1")
}

pub fn tcr_el1() -> u64 {
    read_sysreg!("tcr_el1")
}

pub fn ttbr1_el1() -> u64 {
    read_sysreg!("ttbr1_el1")
}

/// The exception level the kernel runs at, 1 or 2 (CurrentEL [3:2]).
pub fn current_el() -> u64 {
    read_sysreg!("currentel") >> 2
}
