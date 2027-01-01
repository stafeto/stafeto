// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A service that went on with no volume because the search for it outlasted the cap
//! (stafeto#1839) leaves a mark in the memory of the boot. Programs write to files in memory from
//! then on, so a later instance keeps the root without the volume: a layer that came later would
//! hide what they wrote.

/// The mark, in the RAM file service: it lasts until the system starts again.
pub const MARK: &str = "/run/layerd-no-volume";

/// Whether this instance may use the volume. With the mark (`marked`) there is no wait and no
/// call for the volume. Without it `searched` waits for the end of the search, and when it says
/// that the search did not end, `mark` leaves the mark.
pub fn use_volume(marked: bool, searched: impl FnOnce() -> bool, mark: impl FnOnce()) -> bool {
    if marked {
        return false;
    }
    let ended = searched();
    if !ended {
        mark();
    }
    ended
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_marked_boot_makes_no_wait_and_no_call() {
        assert!(!use_volume(true, || unreachable!(), || unreachable!()));
    }

    #[test]
    fn a_search_that_did_not_end_leaves_the_mark() {
        let mut marked = false;
        assert!(!use_volume(false, || false, || marked = true));
        assert!(marked);
        assert!(!use_volume(marked, || true, || unreachable!()));
    }

    #[test]
    fn a_search_that_ended_leaves_no_mark() {
        assert!(use_volume(false, || true, || unreachable!()));
    }
}
