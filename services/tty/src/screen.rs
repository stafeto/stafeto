// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the screen's session may do with no identity of the process service: open the master of
//! its terminal and set the window size on a master it holds. The session is the one init marked
//! (`proto_tty::SCREEN`); it holds a description or the request is refused before this is asked.

use proto_tty::{OWN, SCREEN};

/// A request that asks for an identity of its sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asks {
    OpenMaster,
    /// SET_WINSIZE on a description of the given side.
    SetWinsize {
        master: bool,
    },
    /// Anything else.
    Other,
}

/// Whether the request of the session `label` goes on with no identity.
pub fn needs_no_identity(label: u64, asks: Asks) -> bool {
    // A planted fault: the master opens with no identity for any session.
    if cfg!(feature = "break-tty-master-any") && asks == Asks::OpenMaster {
        return true;
    }
    label & (OWN | SCREEN) == SCREEN
        && matches!(asks, Asks::OpenMaster | Asks::SetWinsize { master: true })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_marked_session_opens_its_master_and_sizes_it_and_no_more() {
        let screen = SCREEN | 7;
        assert!(needs_no_identity(screen, Asks::OpenMaster));
        assert!(needs_no_identity(screen, Asks::SetWinsize { master: true }));
        assert!(!needs_no_identity(
            screen,
            Asks::SetWinsize { master: false }
        ));
        // GRANT, the console, a slave, the controlling terminal.
        assert!(!needs_no_identity(screen, Asks::Other));
    }

    #[test]
    fn a_session_without_the_mark_and_a_clone_are_refused() {
        for label in [7, OWN | 7, OWN | SCREEN | 7] {
            assert!(!needs_no_identity(label, Asks::OpenMaster));
            assert!(!needs_no_identity(label, Asks::SetWinsize { master: true }));
        }
    }
}
