// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};

/// Set by the first panic. Panics come only after `kernel_main` starts, when
/// the MMU and caches are on, so the atomic swap is safe to use.
static PANICKING: AtomicBool = AtomicBool::new(false);

/// The kernel's panic (spec 16.1): it takes the console's port back,
/// whoever has it, shows the records of the kernel log that nobody showed
/// or took, then its report and the backtrace, and powers the machine
/// off once the port's transmitter is idle (`stop`).
#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    mark_the_panic(info);
    if PANICKING.swap(true, Ordering::Relaxed) {
        // The handler itself failed, e.g. its stop call faulted. Anything more
        // than a line on the console could fail again and recurse.
        kprintln!("\nKERNEL PANIC while panicking; parking");
        if crate::watchdog::armed() {
            crate::psci::reset_quietly()
        }
        park()
    }
    begin_report();
    // The probe of a report that sticks (xtask watchdog-probe): only another
    // CPU can end it.
    #[cfg(feature = "wdog-stuck-report")]
    if crate::watchdog::armed() {
        // CPU 1 passes a decision of the scheduler, which arms its timer, as
        // a CPU that runs a service does.
        crate::arch::gic::send_sgi(1, kcore::gic::SGI_PING);
        park()
    }
    // A check of `failure` has no place of its own to name: its message
    // stands alone and the backtrace gives the place.
    match info.location() {
        Some(at) if at.file() == kcore::must::FILE || at.file() == kboot::must::FILE => {
            kprintln!("\nKERNEL PANIC: {}", info.message());
        }
        _ => kprintln!("\nKERNEL PANIC: {info}"),
    }
    crate::arch::backtrace::print();
    stop()
}

/// The first boot on EC2 cannot show the report (feature `early-marks`): a
/// line says that the kernel panicked, before the report that the console
/// of the kernel may not be able to show.
#[cfg(feature = "early-marks")]
fn mark_the_panic(info: &PanicInfo<'_>) {
    crate::arch::marks::panic_line(info);
}

#[cfg(not(feature = "early-marks"))]
fn mark_the_panic(_: &PanicInfo<'_>) {}

/// The start of a report that stops the machine: an armed watchdog gives it
/// one period, then resets (watchdog::panic_begins).
pub(crate) fn begin_report() {
    crate::watchdog::panic_begins();
    take_console();
}

/// The start of every report that ends in a panic (spec 16.1): the
/// console's port comes back to the kernel, whoever has it, and the
/// records of the kernel log that nobody showed or took go out first,
/// once (crate::log::show_unshown).
pub(crate) fn take_console() {
    crate::console::take_back();
    crate::log::show_unshown();
}

fn park() -> ! {
    loop {
        // SAFETY: waiting for an event has no side effects.
        unsafe { core::arch::asm!("wfe", options(nomem, nostack)) };
    }
}

/// Powers the machine off through PSCI SYSTEM_OFF after reporting the panic, or resets it
/// through SYSTEM_RESET when the command line says `stafeto.panic=reset` or the watchdog is
/// armed. A reset the firmware refuses then ends as without the watchdog.
pub(crate) fn stop() -> ! {
    if crate::watchdog::armed() {
        crate::psci::system_reset()
    }
    crate::psci::stop_end()
}
