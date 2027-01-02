// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What an instance may make of the volume, by the marks earlier instances of this boot left in the
//! memory of the system (stafeto#1839).
//!
//! An instance that ends its start with no layers to serve, before any instance served them, leaves
//! a mark: programs write to files in memory from then on, and a layer that came later would hide
//! what they wrote. An instance that is about to switch the write guard of the root on leaves the
//! mark of the root: programs live on the layers from then on, and a later instance waits for the
//! volume for as long as the search takes, since the image's root in its place would show them
//! another /etc.

use crate::names::State;

/// An earlier instance ended its start with no layers.
pub const NO_LAYERS_MARK: &str = "/run/layerd-no-volume";
/// An earlier instance gave up the wait for the volume at its cap. The `layer` command reads this
/// name too.
pub const LATE_MARK: &str = "/run/layerd-late-volume";
/// An earlier instance served the layered root.
pub const ROOT_MARK: &str = "/run/layerd-root";

/// The marks an instance finds at its start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Marks {
    pub no_layers: bool,
    pub late: bool,
    pub root: bool,
}

/// What an instance does about the volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan {
    /// No wait and no call for the volume.
    Skip,
    /// The wait for the end of the search, up to its cap or with none.
    Wait { capped: bool },
}

pub fn plan(marks: Marks) -> Plan {
    if marks.root && !cfg!(feature = "break-layerd-cap-after-root") {
        return Plan::Wait { capped: false };
    }
    if marks.no_layers || marks.late {
        Plan::Skip
    } else {
        Plan::Wait { capped: true }
    }
}

/// Whether this instance may use the volume, by `plan`. `searched` waits for the end of the search
/// (its argument: whether the wait has a cap); when it says that the search did not end,
/// `mark_late` leaves `LATE_MARK`.
pub fn use_volume(
    plan: Plan,
    searched: impl FnOnce(bool) -> bool,
    mark_late: impl FnOnce(),
) -> bool {
    match plan {
        Plan::Skip => false,
        Plan::Wait { capped } => {
            let ended = searched(capped);
            if !ended {
                mark_late();
            }
            ended
        }
    }
}

/// Whether an instance whose start ends in `state` leaves `NO_LAYERS_MARK`.
pub fn leaves_mark(rooted: bool, state: State) -> bool {
    !rooted && !matches!(state, State::Starting | State::Ready)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: Marks = Marks {
        no_layers: false,
        late: false,
        root: false,
    };

    #[test]
    fn a_marked_boot_makes_no_wait_and_no_call() {
        for marks in [
            Marks {
                no_layers: true,
                ..NONE
            },
            Marks { late: true, ..NONE },
        ] {
            assert!(!use_volume(
                plan(marks),
                |_| unreachable!(),
                || unreachable!()
            ));
        }
    }

    #[test]
    fn a_boot_that_lived_on_the_layers_waits_with_no_cap() {
        let marks = Marks { root: true, ..NONE };
        assert_eq!(plan(marks), Plan::Wait { capped: false });
        assert_eq!(plan(NONE), Plan::Wait { capped: true });
    }

    #[test]
    fn a_search_that_did_not_end_leaves_the_late_mark() {
        let mut marked = false;
        assert!(!use_volume(plan(NONE), |_| false, || marked = true));
        assert!(marked);
        assert!(use_volume(plan(NONE), |_| true, || unreachable!()));
    }

    #[test]
    fn a_start_with_no_layers_leaves_a_mark_unless_the_root_was_served() {
        for state in [State::NoStore, State::Damaged, State::Failed(1)] {
            assert!(leaves_mark(false, state));
            assert!(!leaves_mark(true, state));
        }
        assert!(!leaves_mark(false, State::Starting));
        assert!(!leaves_mark(false, State::Ready));
    }
}
