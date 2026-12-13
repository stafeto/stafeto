// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the idle loop (feature `idle-probe`): the deliberate breaks
//! of the bell and of the drain act once the test of the pairs arms them,
//! and the watch judges the windows of the poll. Without the feature the
//! functions the loop calls are empty, and the kernel is the one that has
//! no probe at all (as in stamps.rs).

#[cfg(feature = "idle-probe")]
pub use probe_on::*;

#[cfg(not(feature = "idle-probe"))]
pub use probe_off::*;

#[cfg(feature = "idle-probe")]
mod probe_on {
    use crate::arch;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    /// The deliberate breaks act once the test of the pairs asks for them
    /// (`arm`), so that the earlier tests of the group run on a sound
    /// kernel and the break shows as a call that hangs.
    static ARMED: AtomicBool = AtomicBool::new(false);

    /// The test of the pairs arms the breaks (debug_write "idle-probe arm").
    pub fn arm() {
        ARMED.store(true, Ordering::Relaxed);
        WATCH.store(true, Ordering::Relaxed);
    }

    /// The test of the place of a thread ends its break (debug_write
    /// "idle-probe disarm"): what it held is sound again, and the test of
    /// the pairs arms it anew.
    pub fn disarm() {
        ARMED.store(false, Ordering::Relaxed);
    }

    /// The test of the place of a thread arms the break alone, with no watch
    /// of the window (debug_write "idle-probe arm-place").
    pub fn arm_place() {
        ARMED.store(true, Ordering::Relaxed);
    }

    /// The break this kernel has, as the test of the place of a thread asks
    /// (debug_write "idle-probe which"): 0 none, 1 `break-idle-drain`,
    /// 2 `break-idle-bell`.
    pub fn which_break() -> usize {
        if cfg!(feature = "break-idle-drain") {
            1
        } else if cfg!(feature = "break-idle-bell") {
            2
        } else {
            0
        }
    }

    /// The probe kernels print their line about an interrupt pending at the
    /// end of a window from the start of the test of the pairs (`arm`) to
    /// the end of the test of the interrupt (`watch(false)`).
    static WATCH: AtomicBool = AtomicBool::new(false);

    /// The quiet windows the watch judged, and those that met a stall of the
    /// host (a span of `kcore::idlepoll::SPAN_MAX` ticks or more from the
    /// last look at the interrupt to the look after the window): the test of
    /// the interrupt prints both with the end of the watch, so that a kernel
    /// that lengthens every window shows in the count of stalls.
    static JUDGED: AtomicU32 = AtomicU32::new(0);
    static STALLED: AtomicU32 = AtomicU32::new(0);

    /// The test of the interrupt stops the watch.
    pub fn watch(on: bool) {
        if !on && WATCH.load(Ordering::Relaxed) {
            kprintln!(
                "idle poll  windows judged {}, stalled {}",
                JUDGED.load(Ordering::Relaxed),
                STALLED.load(Ordering::Relaxed)
            );
        }
        WATCH.store(on, Ordering::Relaxed);
    }

    /// Whether a break is in force.
    pub fn armed() -> bool {
        ARMED.load(Ordering::Relaxed)
    }

    /// The judgment of one poll: the counter at the last look at the
    /// interrupt.
    pub struct Judge {
        look_at: u64,
    }

    impl Judge {
        pub fn new() -> Judge {
            Judge { look_at: 0 }
        }

        /// A look at the interrupt is about to be made.
        #[inline(always)]
        pub fn look(&mut self) {
            self.look_at = arch::timer::now();
        }

        /// The poll ended: `quiet` when the window ran out, `rung` when a
        /// bell came.
        pub fn end(&self, quiet: bool, rung: bool) {
            if quiet && !rung && WATCH.load(Ordering::Relaxed) {
                use kcore::idlepoll::{Window, judge_window};
                let pending = arch::irq_pending();
                let span = arch::timer::now().saturating_sub(self.look_at);
                JUDGED.fetch_add(1, Ordering::Relaxed);
                match judge_window(span, pending) {
                    Window::Quiet => {}
                    Window::Late => {
                        kprintln!("idle poll  an interrupt was pending at the end of the window");
                    }
                    Window::Stalled => {
                        STALLED.fetch_add(1, Ordering::Relaxed);
                    }
                    Window::StalledPending => {
                        STALLED.fetch_add(1, Ordering::Relaxed);
                        kprintln!(
                            "idle poll  a stall of {span} ticks lay before the look: not counted"
                        );
                    }
                }
            }
        }
    }
}

#[cfg(not(feature = "idle-probe"))]
mod probe_off {
    /// No break is in force.
    #[inline(always)]
    pub fn armed() -> bool {
        false
    }

    /// The judgment of one poll: none.
    pub struct Judge;

    impl Judge {
        #[inline(always)]
        pub fn new() -> Judge {
            Judge
        }

        #[inline(always)]
        pub fn look(&mut self) {}

        #[inline(always)]
        pub fn end(&self, _quiet: bool, _rung: bool) {}
    }
}
