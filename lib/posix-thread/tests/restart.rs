// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The nesting rule of the scope of an operation that a handler without SA_RESTART ends
//! (`posix_thread::restart`).

use core::sync::atomic::{AtomicU32, Ordering};
use posix_thread::flag;
use posix_thread::restart::{abandon, ending, enter, leave, resume, suspend};

fn set_by_handler(flags: &AtomicU32) {
    flags.fetch_or(flag::NO_RESTART, Ordering::SeqCst);
}

/// A handler that ran before the outermost scope is no part of the operation: the scope
/// clears it, and puts it back at its end.
#[test]
#[cfg(not(feature = "break-outer-restart-nested-clears"))]
fn a_handler_before_the_outermost_scope_is_ignored() {
    let flags = AtomicU32::new(flag::NO_RESTART | flag::CANCEL_DISABLED);
    let outer = enter(&flags);
    assert!(!ending(&flags));
    leave(&flags, outer);
    // The stale bit is back for the code above, and the other bits are as they were.
    assert_eq!(
        flags.load(Ordering::SeqCst),
        flag::NO_RESTART | flag::CANCEL_DISABLED
    );
}

/// A handler that runs inside the outermost scope between two inner waits, or inside an inner
/// one, ends every inner wait that comes after: the inner scopes do not clear the bit.
#[test]
#[cfg(not(feature = "break-outer-restart-nested-clears"))]
fn a_handler_inside_the_scope_ends_the_inner_waits_that_follow() {
    let flags = AtomicU32::new(0);
    let outer = enter(&flags);
    // Between two inner waits: the next inner wait begins with the bit set.
    set_by_handler(&flags);
    let inner = enter(&flags);
    assert!(ending(&flags), "the inner scope kept the bit");
    leave(&flags, inner);
    assert!(ending(&flags));
    // During an inner wait, two levels down: the outer scope's checks see it too.
    let inner = enter(&flags);
    let deeper = enter(&flags);
    leave(&flags, deeper);
    leave(&flags, inner);
    assert!(ending(&flags));
    leave(&flags, outer);
    assert_eq!(
        flags.load(Ordering::SeqCst) & flag::RESTART_MASK,
        0,
        "balanced"
    );
}

/// A handler during an inner scope of a call that no outer scope covers ends that wait, and
/// the next wait of a later call begins clean.
#[test]
fn a_handler_inside_a_lone_scope_ends_it_and_the_next_call_begins_clean() {
    let flags = AtomicU32::new(0);
    let scope = enter(&flags);
    set_by_handler(&flags);
    assert!(ending(&flags));
    leave(&flags, scope);
    // The bit stays for the code above (as it did), and the next scope clears it.
    let next = enter(&flags);
    assert!(!ending(&flags));
    leave(&flags, next);
}

/// Scopes deeper than the field holds count nothing and restore nothing, and the depth
/// returns to 0.
#[test]
fn scopes_past_the_depth_of_the_field_are_balanced() {
    let flags = AtomicU32::new(0);
    let mut scopes = Vec::new();
    for _ in 0..40 {
        scopes.push(enter(&flags));
    }
    assert_eq!(
        (flags.load(Ordering::SeqCst) & flag::RESTART_MASK) >> flag::RESTART_SHIFT,
        flag::RESTART_MAX
    );
    while let Some(scope) = scopes.pop() {
        leave(&flags, scope);
    }
    assert_eq!(flags.load(Ordering::SeqCst) & flag::RESTART_MASK, 0);
}

/// The first version: every scope cleared the bit, so a handler that ran between two waits
/// was lost (the break of the row `building`).
#[test]
#[cfg(feature = "break-outer-restart-nested-clears")]
fn the_first_version_loses_a_handler_between_two_waits() {
    let flags = AtomicU32::new(0);
    let outer = enter(&flags);
    set_by_handler(&flags);
    let inner = enter(&flags);
    assert!(!ending(&flags), "the inner scope cleared the bit");
    leave(&flags, inner);
    leave(&flags, outer);
}

/// A jump out of a call leaves its scope open: the next calls must not count as inner ones, or the
/// bit of an old handler would end a call that no handler touched (#920, posix-tty).
#[test]
#[cfg(not(feature = "break-outer-restart-nested-clears"))]
fn a_jump_out_of_a_scope_does_not_make_later_scopes_inner() {
    let flags = AtomicU32::new(0);
    let leaked = enter(&flags);
    // The jump never runs the end of the scope: `leaked` is simply not left.
    let _ = leaked;
    set_by_handler(&flags);
    abandon(&flags);
    let next = enter(&flags);
    assert!(!ending(&flags), "the next call began clean");
    leave(&flags, next);
    assert_eq!(flags.load(Ordering::SeqCst) & flag::RESTART_MASK, 0);
}

/// A scope that a jump did not leave ends after the jump has set the depth to 0: no underflow.
#[test]
fn a_live_scope_that_ends_after_a_jump_leaves_the_depth_at_zero() {
    let flags = AtomicU32::new(0);
    let live = enter(&flags);
    abandon(&flags);
    leave(&flags, live);
    assert_eq!(flags.load(Ordering::SeqCst) & flag::RESTART_MASK, 0);
}

/// A handler without SA_RESTART runs inside a wait, sets the bit, and reads: its read is an
/// operation of its own, begins clean, and the bit of the interrupted wait is back after it.
#[test]
#[cfg(not(feature = "break-outer-restart-nested-clears"))]
fn the_calls_of_a_handler_are_operations_of_their_own() {
    let flags = AtomicU32::new(0);
    let wait = enter(&flags);
    set_by_handler(&flags);
    let depth = suspend(&flags);
    let read = enter(&flags);
    assert!(!ending(&flags), "the read of the handler begins clean");
    leave(&flags, read);
    resume(&flags, depth);
    assert!(
        ending(&flags),
        "the interrupted wait still sees its handler"
    );
    leave(&flags, wait);
    assert_eq!(flags.load(Ordering::SeqCst) & flag::RESTART_MASK, 0);
}
