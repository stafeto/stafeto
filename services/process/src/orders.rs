// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The level the service names when it ends, stops or continues a process
//! (stafeto#1895).
//!
//! `process_kill` and `process_control` refuse a level above the caller's
//! effective priority, and that priority falls to the service's `low` once
//! its budget is spent. The service names the level 1, which the kernel
//! never refuses. The kernel takes the higher of the named level and the
//! level of the process's teardown, and that one is at least the priority of
//! the exit notification from the creation of the process on. The service
//! puts that notification at the process's ceiling (`records::exit_place`),
//! and no record has a level above its ceiling, so the teardown, its stages
//! and a continuation run where they would with the target's level named.

/// The level named for a process whose record has the level `target`.
pub const fn level(target: u8) -> u8 {
    // Deliberate breakage `break-level-of-target`: the target's level is
    // named, and a service with its budget spent is refused.
    if cfg!(feature = "break-level-of-target") {
        target
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_level_named_is_never_refused() {
        for target in 1..64 {
            assert_eq!(level(target), 1);
        }
    }
}
