// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The scope of an operation that a handler without SA_RESTART ends (`posix_abi::long::
//! OuterRestart`). The outermost scope of a thread clears `flag::NO_RESTART` and stashes the bit it
//! found; a handler that runs inside it, in any inner wait or between two of them, leaves the bit
//! set, and every check of `ending` inside the scope sees it. A scope that opens inside another
//! one only counts: it neither clears the bit nor restores it, so a handler that ran before an
//! inner wait began still ends it. The depth of the scopes is a field of `Block::flags`
//! (`flag::RESTART_SHIFT`). A break (`break-outer-restart-nested-clears`) gives back the first
//! version, in which every scope cleared the bit: a handler that ran between two waits was lost.

use crate::flag;
use core::sync::atomic::{AtomicU32, Ordering};

/// What `enter` leaves for `leave`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Saved {
    /// The scope was counted in the depth field.
    counted: bool,
    /// The bit to put back when the scope ends (0 for none).
    restore: u32,
}

/// Opens a scope on the flags word of the calling thread.
pub fn enter(flags: &AtomicU32) -> Saved {
    let mut old = flags.load(Ordering::SeqCst);
    loop {
        let depth = (old & flag::RESTART_MASK) >> flag::RESTART_SHIFT;
        let clears = depth == 0 || cfg!(feature = "break-outer-restart-nested-clears");
        let (new, saved) = if depth >= flag::RESTART_MAX {
            // Deeper than the field holds: no more than a scope that does nothing.
            (
                old,
                Saved {
                    counted: false,
                    restore: 0,
                },
            )
        } else if clears {
            (
                (old & !flag::NO_RESTART) + flag::RESTART_ONE,
                Saved {
                    counted: true,
                    restore: old & flag::NO_RESTART,
                },
            )
        } else {
            (
                old + flag::RESTART_ONE,
                Saved {
                    counted: true,
                    restore: 0,
                },
            )
        };
        match flags.compare_exchange_weak(old, new, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return saved,
            Err(seen) => old = seen,
        }
    }
}

/// Ends the scope `saved` came from.
pub fn leave(flags: &AtomicU32, saved: Saved) {
    if saved.counted {
        // A jump that left scopes (`abandon`) has set the depth to 0: a scope that is still live
        // then leaves nothing to count down.
        let _ = flags.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |old| {
            (old & flag::RESTART_MASK != 0).then(|| old - flag::RESTART_ONE)
        });
    }
    if saved.restore != 0 {
        flags.fetch_or(saved.restore, Ordering::SeqCst);
    }
}

/// A jump out of calls (siglongjmp, relibc's `longjmp`) never runs the end of their scopes: the
/// depth that they left would make every later scope of the thread an inner one, and the bit of
/// an old handler would end a call that no handler touched. The jump sets the depth to 0; a scope
/// that the jump did not leave then counts as the outermost one for the calls after it.
pub fn abandon(flags: &AtomicU32) {
    flags.fetch_and(!flag::RESTART_MASK, Ordering::SeqCst);
}

/// A handler runs inside the operation it interrupted, but the calls it makes are operations of
/// their own: the handler's first scope clears the bit and puts it back, as every outermost scope
/// does. `suspend` sets the depth to 0 before the handler and gives back the depth to restore.
pub fn suspend(flags: &AtomicU32) -> u32 {
    flags.fetch_and(!flag::RESTART_MASK, Ordering::SeqCst) & flag::RESTART_MASK
}

/// Puts back the depth that `suspend` took, after the handler.
pub fn resume(flags: &AtomicU32, depth: u32) {
    let _ = flags.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |old| {
        Some((old & !flag::RESTART_MASK) | depth)
    });
}

/// Whether a wait that ends with EINTR on a handler without SA_RESTART ends now.
pub fn ending(flags: &AtomicU32) -> bool {
    flags.load(Ordering::SeqCst) & flag::NO_RESTART != 0
}
