// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Reading the clock service's page (`proto_clock::page`) where a program mapped it.

use core::sync::atomic::{AtomicU64, Ordering};
use proto_clock::page::{self, Anchor};

/// The word at `offset` of the page at `base`.
///
/// # Safety
/// The clock's page is mapped for reading at `base` for as long as the word is used, and
/// `offset` is an aligned offset inside it.
pub unsafe fn word<'a>(base: usize, offset: usize) -> &'a AtomicU64 {
    // SAFETY: the caller's promise.
    unsafe { &*((base + offset) as *const AtomicU64) }
}

/// The word at `offset`, loaded.
///
/// # Safety
/// As for `word`.
pub unsafe fn load(base: usize, offset: usize, ordering: Ordering) -> u64 {
    // SAFETY: the caller's promise.
    unsafe { word(base, offset) }.load(ordering)
}

/// Whether the page at `base` has the layout this code reads.
///
/// # Safety
/// As for `word`.
pub unsafe fn understood(base: usize) -> bool {
    // SAFETY: the caller's promise.
    unsafe { load(base, page::LAYOUT, Ordering::Relaxed) == page::LAYOUT_VERSION }
}

/// The anchor and the monotonic nanoseconds it was current at, for CLOCK_REALTIME: the counter
/// is read inside the snapshot, which starts over while the service publishes.
///
/// # Safety
/// The clock's page is mapped for reading at `base`.
pub unsafe fn read(base: usize) -> (Anchor, u64) {
    loop {
        let found = page::read_timed_once(
            // SAFETY: the caller's promise; the offsets are those of the page.
            |offset, ordering| unsafe { load(base, offset, ordering) },
            || {
                // SAFETY: as above.
                let (ticks, sequence) =
                    rt::time::now_then_load(unsafe { word(base, page::SEQUENCE) });
                (rt::time::ticks_to_ns(ticks), sequence)
            },
        );
        if let Some(found) = found {
            return found;
        }
    }
}
