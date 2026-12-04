// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The wait of a flock at the full inode ends at once: when the thread is about to sleep for the
//! lock, a signal is raised for it, so that the wait makes one park and no more steps.
use core::sync::atomic::{AtomicBool, Ordering};
use posix_abi::WaitProbe;

static ARMED: AtomicBool = AtomicBool::new(false);
unsafe extern "C" {
    fn core_flock_sleeping();
}
fn hook(phase: WaitProbe, _: proto_fs::WaitKey) -> bool {
    if phase == WaitProbe::Receive && ARMED.swap(false, Ordering::AcqRel) {
        // SAFETY: the C fixture of the probe supplies the callback.
        unsafe { core_flock_sleeping() };
    }
    false
}
#[unsafe(no_mangle)]
pub extern "C" fn core_flock_arm() {
    ARMED.store(true, Ordering::Release);
    posix_abi::probe_wait_hook(Some(hook));
}
#[unsafe(no_mangle)]
pub extern "C" fn core_flock_disarm() {
    posix_abi::probe_wait_hook(None);
    ARMED.store(false, Ordering::Release);
}
