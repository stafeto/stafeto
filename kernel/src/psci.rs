// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! PSCI calls to the firmware. The conduit (HVC or SMC) comes from `/psci` in
//! the device tree; until it is known, power-off just parks the CPU.

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use kboot::bootinfo::PsciConduit;

const SYSTEM_OFF: u64 = 0x8400_0008;
const SYSTEM_RESET: u64 = 0x8400_0009;
/// CPU_ON, SMC64 calling convention (PSCI 1.x, 5.6) [G37].
const CPU_ON: u64 = 0xC400_0003;
static CONDUIT: AtomicU8 = AtomicU8::new(0);
static PANIC_RESET: AtomicBool = AtomicBool::new(cfg!(feature = "stop-reset"));

pub fn set_conduit(c: PsciConduit) {
    let v = match c {
        PsciConduit::None => 0,
        PsciConduit::Hvc => 1,
        PsciConduit::Smc => 2,
    };
    CONDUIT.store(v, Ordering::Relaxed);
}

/// Whether the machine can be reset: the device tree named a conduit.
pub fn can_reset() -> bool {
    CONDUIT.load(Ordering::Relaxed) != 0
}

/// Makes a panic end in SYSTEM_RESET (`BootInfo::panic_reset`). A build with the feature
/// `stop-reset` has that from the start; the command line can only add it.
pub fn ask_panic_reset(asked: bool) {
    if asked {
        PANIC_RESET.store(true, Ordering::Relaxed);
    }
}

/// Whether `stop_end` resets the machine: a board whose kernel does this cannot be switched
/// off by the system.
pub fn stop_resets() -> bool {
    PANIC_RESET.load(Ordering::Relaxed)
}

/// The end of a panic or of a request to power off: SYSTEM_RESET when the command line asked
/// for it (`stafeto.panic=reset`), SYSTEM_OFF otherwise.
pub fn stop_end() -> ! {
    if PANIC_RESET.load(Ordering::Relaxed) {
        system_reset()
    } else {
        system_off()
    }
}

/// Powers the machine off once the console's transmitter is idle, up to
/// 10 ms (console::drain, spec 16.1); parks the CPU when no conduit is
/// known or the call returns.
pub fn system_off() -> ! {
    crate::console::drain();
    // SAFETY: SYSTEM_OFF does not return when it succeeds; the SMC calling
    // convention clobbers x0-x17, which clobber_abi("C") covers.
    unsafe {
        match CONDUIT.load(Ordering::Relaxed) {
            1 => core::arch::asm!("hvc #0", inout("x0") SYSTEM_OFF => _, clobber_abi("C")),
            2 => core::arch::asm!("smc #0", inout("x0") SYSTEM_OFF => _, clobber_abi("C")),
            _ => {}
        }
    }
    loop {
        // SAFETY: waiting for an event has no side effects.
        unsafe { core::arch::asm!("wfe", options(nomem, nostack)) };
    }
}

/// Set by the probe of a board whose command line asks for a reset call that sticks.
#[cfg(feature = "hold-cpu-probe")]
static STUCK: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "hold-cpu-probe")]
pub fn stick() {
    STUCK.store(true, Ordering::Relaxed);
}

/// The planted fault `break-psci-reset-hangs`, and the same asked at run time
/// (`stick`): the call that resets never comes back.
fn stuck_call() {
    #[cfg(feature = "hold-cpu-probe")]
    let asked = STUCK.load(Ordering::Relaxed);
    #[cfg(not(feature = "hold-cpu-probe"))]
    let asked = false;
    if cfg!(feature = "break-psci-reset-hangs") || asked {
        loop {
            core::hint::spin_loop();
        }
    }
}

/// Resets the machine through PSCI SYSTEM_RESET once the console's
/// transmitter is idle, up to 10 ms. When no conduit is known the CPU
/// parks (system_off). A call that returns (SYSTEM_RESET returns only with an error)
/// prints its status in one line and powers the machine off: a stopped machine is better than a
/// hung one. With `stafeto.panic=reset` (the board builds) the CPU parks and no off follows: an off
/// would halt a board whose firmware waits for a button after one, and a watchdog can reset a
/// parked CPU.
pub fn system_reset() -> ! {
    crate::console::drain();
    stuck_call();
    let mut status = SYSTEM_RESET;
    // SAFETY: SYSTEM_RESET does not return when it succeeds; the SMC calling
    // convention clobbers x0-x17, which clobber_abi("C") covers.
    unsafe {
        match CONDUIT.load(Ordering::Relaxed) {
            1 => core::arch::asm!("hvc #0", inout("x0") status, clobber_abi("C")),
            2 => core::arch::asm!("smc #0", inout("x0") status, clobber_abi("C")),
            // No conduit: system_off parks the CPU as well.
            _ => system_off(),
        }
    }
    kprintln!("stafeto: PSCI SYSTEM_RESET returned {}", status as i32);
    if PANIC_RESET.load(Ordering::Relaxed) {
        // No SYSTEM_OFF after a refused reset on a board whose firmware halts at an off (a
        // Raspberry Pi 5 waits for its power button): the CPU parks, and a watchdog resets it.
        loop {
            // SAFETY: waiting for an event has no side effects.
            unsafe { core::arch::asm!("wfe", options(nomem, nostack)) };
        }
    }
    // Elsewhere a stopped machine is better than a hung one.
    system_off()
}

/// SYSTEM_RESET with no drain of the console and no output: the watchdog's
/// last step, for a machine whose report stuck. A call that returns parks
/// the CPU.
pub fn reset_quietly() -> ! {
    stuck_call();
    // SAFETY: as in `system_reset`.
    unsafe {
        match CONDUIT.load(Ordering::Relaxed) {
            1 => core::arch::asm!("hvc #0", inout("x0") SYSTEM_RESET => _, clobber_abi("C")),
            2 => core::arch::asm!("smc #0", inout("x0") SYSTEM_RESET => _, clobber_abi("C")),
            _ => {}
        }
    }
    loop {
        // SAFETY: waiting for an event has no side effects.
        unsafe { core::arch::asm!("wfe", options(nomem, nostack)) };
    }
}

/// PSCI CPU_ON: starts the CPU of `mpidr` (the affinity fields) at the
/// physical address `entry` with the MMU and the caches off, `context` in
/// x0. The return value is the PSCI status: 0 for success, negative for an
/// error (-4 ALREADY_ON, -2 INVALID_PARAMETERS); `None` when the device
/// tree names no conduit.
pub fn cpu_on(mpidr: u64, entry: u64, context: u64) -> Option<i32> {
    let mut status = CPU_ON;
    // SAFETY: the SMC calling convention clobbers x0-x17, which
    // clobber_abi("C") covers; CPU_ON starts another CPU and changes
    // nothing of this one.
    unsafe {
        match CONDUIT.load(Ordering::Relaxed) {
            1 => {
                core::arch::asm!("hvc #0", inout("x0") status, in("x1") mpidr, in("x2") entry, in("x3") context, clobber_abi("C"))
            }
            2 => {
                core::arch::asm!("smc #0", inout("x0") status, in("x1") mpidr, in("x2") entry, in("x3") context, clobber_abi("C"))
            }
            _ => return None,
        }
    }
    Some(status as i32)
}
