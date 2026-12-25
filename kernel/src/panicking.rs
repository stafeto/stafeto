// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Set for the probe of a second panic.
#[cfg(feature = "wdog-second-panic")]
pub(crate) static SECOND: AtomicBool = AtomicBool::new(false);
/// The hook runs once: an exception report begins twice, and two waits would
/// take the whole period of the report.
#[cfg(feature = "wdog-second-panic")]
static HOOKED: AtomicBool = AtomicBool::new(false);

/// Set by the first panic. Panics come only after `kernel_main` starts, when
/// the MMU and caches are on, so the atomic swap is safe to use.
static PANICKING: AtomicBool = AtomicBool::new(false);

/// The CPU whose report came first.
static REPORTER: AtomicUsize = AtomicUsize::new(NOBODY);
const NOBODY: usize = usize::MAX;

/// Whether another CPU's report is under way while the watchdog is armed:
/// this CPU must leave the machine up for it.
fn another_reports() -> bool {
    let first = REPORTER.load(Ordering::Relaxed);
    crate::watchdog::armed()
        && first != NOBODY
        && first != crate::arch::cpu::this().index()
        && !cfg!(feature = "break-watchdog-second-resets")
}

/// The report belongs to the first CPU that comes for it. A CPU that comes
/// while another one has it waits here when the watchdog is armed, and leaves
/// PANICKING alone: the first CPU's panic at the end of an exception report
/// is then no panic inside a panic.
fn claim_the_report() {
    let _ = REPORTER.compare_exchange(
        NOBODY,
        crate::arch::cpu::this().index(),
        Ordering::Relaxed,
        Ordering::Relaxed,
    );
    if another_reports() {
        kprintln!("\nKERNEL PANIC on a second CPU; it waits for the first report");
        wait_for_the_report()
    }
}

/// A CPU that has nothing to say while another reports. Its interrupts are
/// masked, so it looks at the watchdog's deadline itself: the report that
/// sticks ends here.
fn wait_for_the_report() -> ! {
    loop {
        crate::watchdog::check(crate::arch::timer::now());
        core::hint::spin_loop();
    }
}

/// The kernel's panic (spec 16.1): it takes the console's port back,
/// whoever has it, shows the records of the kernel log that nobody showed
/// or took, then its report and the backtrace, and powers the machine
/// off once the port's transmitter is idle (`stop`).
#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    mark_the_panic(info);
    let panicking_first = cfg!(feature = "break-watchdog-panicking-first");
    let early = panicking_first && PANICKING.swap(true, Ordering::Relaxed);
    claim_the_report();
    let nested = if panicking_first {
        early
    } else {
        PANICKING.swap(true, Ordering::Relaxed)
    };
    if nested {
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
    claim_the_report();
    crate::watchdog::panic_begins();
    take_console();
    // The probe of a second panic during a report: CPU 1 panics while this
    // report has not printed yet, and waits for it.
    #[cfg(feature = "wdog-second-panic")]
    if crate::watchdog::armed() && !HOOKED.swap(true, Ordering::Relaxed) {
        SECOND.store(true, Ordering::Release);
        crate::arch::gic::send_sgi(1, kcore::gic::SGI_PING);
        let until = crate::arch::timer::now() + crate::arch::timer::frequency() / 2;
        while crate::arch::timer::now() < until {
            core::hint::spin_loop();
        }
    }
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
