// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The session every clone of the clock service shares (#1835).
//!
//! A session of the clock holds no state a child needs of its own, so CLONE gives a copy of one
//! handle of the label `SHARED`: a clone takes no place, no memory and no table of the service,
//! and no process can use up what another needs for its fork. Every process but init's own
//! clients sends its requests through that label, so the service keeps nothing under it that one
//! process may use for another: no identity, and no subscription that a second WATCH replaces.
#![cfg_attr(not(test), no_std)]

/// The mark of the labels the service gives itself: bit 63, which no label of init has.
pub const OWN: u64 = 1 << 63;

/// The label of the session that the clones share.
pub const SHARED: u64 = OWN | 1;

/// Whether the service keeps the identity a request of `label` brought for its later requests.
pub const fn keeps_identity(label: u64) -> bool {
    // Deliberate break: the shared session keeps the identity one process showed.
    label != SHARED || cfg!(feature = "break-clock-shared-identity")
}

/// The place of the table of subscriptions for a WATCH of `label`, where `held` names the label
/// of each place: the one the session holds already, which it replaces, or else a free one. A
/// subscription through the shared session takes a free place each time.
pub fn watch_place(held: impl Iterator<Item = Option<u64>> + Clone, label: u64) -> Option<usize> {
    let own = (label != SHARED)
        .then(|| held.clone().position(|of| of == Some(label)))
        .flatten();
    let mut held = held;
    own.or_else(|| held.position(|of| of.is_none()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shared_session_keeps_no_identity() {
        assert!(!keeps_identity(SHARED));
        for label in [1, 17, OWN | 2] {
            assert!(keeps_identity(label));
        }
    }

    #[test]
    fn a_watch_replaces_its_own_session_only() {
        let held = [Some(17), None, Some(SHARED), None];
        assert_eq!(watch_place(held.into_iter(), 17), Some(0));
        assert_eq!(watch_place(held.into_iter(), 18), Some(1));
        assert_eq!(watch_place(held.into_iter(), SHARED), Some(1));
        let full = [Some(17), Some(SHARED)];
        assert_eq!(watch_place(full.into_iter(), SHARED), None);
        assert_eq!(watch_place(full.into_iter(), 17), Some(0));
    }
}
