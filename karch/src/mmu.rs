// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Translation registers and the TLB: replacing the kernel's tables (TTBR1)
//! while running from them, switching TTBR0 between address spaces, and
//! TLB maintenance, with the barriers of the Arm template (DSB ISHST, TLBI,
//! DSB ISH, ISB). None of the asm here is `nomem`: each block also keeps
//! the compiler from moving table stores across it.

use super::symbols;
use core::arch::asm;
use kcore::layout::image_pa;

unsafe extern "C" {
    fn switch_ttbr1(new_root: u64, identity_root: u64, empty_root: u64, trampoline: u64);
    fn ttbr1_trampoline();
}

/// Switches TTBR1 to the tables whose root is at physical address `new_root`.
///
/// # Safety
/// The new tables must map the kernel image, its stack and everything the
/// kernel touches next at the same virtual addresses as now. The caller
/// must mask interrupts (DAIF) for the duration of the call: the switch
/// runs part of the way with TTBR0 pointed at the identity map and does not
/// tolerate being re-entered. Only one CPU may be running: the TLB flushes
/// here are local to this core (`tlbi vmalle1`, `dsb nsh`) and reach no
/// other core. `kernel_pa` must be the kernel image's actual physical load
/// address, or the physical addresses computed from it are wrong.
pub unsafe fn replace_ttbr1(new_root: u64, kernel_pa: u64) {
    let pa = |va: usize| image_pa(kernel_pa, va);
    let trampoline = pa(ttbr1_trampoline as *const () as usize);
    // SAFETY: head.S's identity map covers the kernel's GiB, so the trampoline
    // runs at its physical address; the caller vouches for the new tables.
    unsafe {
        switch_ttbr1(
            new_root,
            pa(symbols::identity_table()),
            pa(symbols::empty_table()),
            trampoline,
        )
    }
}

/// Writes TTBR0_EL1, root and ASID at once, and synchronizes.
///
/// # Safety
/// `ttbr` names the root of a table tree that maps user pages only and that
/// lives while TTBR0 holds it.
pub unsafe fn set_ttbr0(ttbr: u64) {
    // SAFETY: the caller vouches for the tables; the kernel runs from TTBR1.
    unsafe { asm!("msr ttbr0_el1, {}", "isb", in(reg) ttbr, options(nostack, preserves_flags)) };
}

/// Lets the table walker see earlier table stores: `dsb ishst` with no
/// `isb` (spec 7.4; [G13], [G14], [G15]). An entry that goes from invalid
/// to valid needs nothing more, as the TLB never holds invalid entries.
/// No `isb` is needed either: the tables of a program become live through
/// `eret`, which synchronizes, and the kernel's own tree goes live in
/// `switch_ttbr1`, which has barriers of its own.
pub fn tables_written() {
    // SAFETY: a barrier has no other effect.
    unsafe { asm!("dsb ishst", options(nostack, preserves_flags)) };
}

/// The entries written into the live tree are used from here on: `dsb ishst`
/// for the table walker, `isb` for this CPU ([G14]).
pub fn tables_live() {
    // SAFETY: barriers have no other effect.
    unsafe { asm!("dsb ishst", "isb", options(nostack, preserves_flags)) };
}

/// Drops the TLB entry of one page of a program with `tlbi vale1is` and no
/// barrier: a batch of them stands between `tables_written` and
/// `user_pages_invalidated` ([G13]); `operand` comes from
/// kcore::asid::tlbi_page.
pub fn invalidate_user_page(operand: u64) {
    #[cfg(not(feature = "break-unmap-local"))]
    // SAFETY: TLB maintenance only drops cached translations.
    unsafe {
        asm!("tlbi vale1is, {}", in(reg) operand, options(nostack, preserves_flags))
    };
    // The probe kernel drops the entry of this CPU alone (xtask smp-asid).
    #[cfg(feature = "break-unmap-local")]
    // SAFETY: as above.
    unsafe {
        asm!("tlbi vale1, {}", in(reg) operand, options(nostack, preserves_flags))
    };
}

/// Completes the TLB invalidations before it on every CPU: `dsb ish` with
/// no `isb` (spec 7.4; [G13], [G15]).
pub fn user_pages_invalidated() {
    // SAFETY: a barrier has no other effect.
    unsafe { asm!("dsb ish", options(nostack, preserves_flags)) };
}

/// Drops every TLB entry of one ASID, walk-cache entries included; `operand`
/// comes from kcore::asid::tlbi_asid. No `isb`: an ASID of a program maps
/// no page of the kernel, and the way back to EL0 synchronizes ([G13]).
pub fn invalidate_asid(operand: u64) {
    // SAFETY: TLB maintenance only drops cached translations.
    unsafe {
        asm!("dsb ishst", "tlbi aside1is, {}", "dsb ish", in(reg) operand, options(nostack, preserves_flags))
    };
}

/// Drops every EL1&0 TLB entry of this CPU, after earlier table stores
/// reach its walker, so that no walk between the stores and the TLBI brings
/// an old descriptor back (Linux's local_flush_tlb_all).
pub fn flush_tlb() {
    // SAFETY: as in `invalidate_asid`.
    unsafe {
        asm!(
            "dsb nshst",
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            options(nostack, preserves_flags)
        )
    };
}
