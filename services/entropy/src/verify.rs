// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! VERIFY_SESSION (proto_entropy): which channel a loader may give a set-ID
//! program as its Entropy session. The decision is O(1): the label the kernel
//! reports for the channel (`copy_label` of a copy of the service's own
//! channel, which fails for any other channel) against the clones the service
//! made. A channel that is not the service's has no label here and is
//! replaced by a new clone, so it never receives a request.

use proto_entropy::ROOT;
use proto_wire::clones::Clones;

/// The mark of the labels the service gives itself.
pub const OWN: u64 = 1 << 63;
/// The label of the session that the clones share once the generator is seeded (#1837): a SEED
/// is answered at once then, so the session holds nothing a child needs of its own, and a clone
/// takes no place of the service. No clone of the table has this label (`give` counts from one).
pub const SHARED: u64 = OWN | 1;
/// The mark of the labels of the notary sessions of the process service.
const NOTARY: u64 = 1 << 62;

/// Whether the channel whose label `label` is (None for a channel that is not
/// a copy of the service's channel) is a live session of a client: an init
/// client's session, whose label is none of the service's own marks, the shared session, or a
/// clone that is alive (its place holds its label). The root session and a
/// label of a notary are no client's to give.
pub fn genuine<const N: usize, const BITS: u32>(
    clones: &Clones<N, BITS>,
    label: Option<u64>,
) -> bool {
    let Some(label) = label else {
        return false;
    };
    if label == 0 || label == ROOT {
        return false;
    }
    if label == SHARED {
        return true;
    }
    if label & OWN != 0 {
        return clones.place_of(label).is_some();
    }
    label & NOTARY == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLONES: usize = 8;

    #[test]
    fn a_live_session_of_a_client_verifies() {
        let mut clones = Clones::<CLONES>::new();
        // An init client's session.
        assert!(genuine(&clones, Some(5)));
        // A clone the service made and that is alive.
        let clone = clones.give(OWN, 5).unwrap();
        assert!(genuine(&clones, Some(clone)));
    }

    #[test]
    fn a_forged_channel_does_not_verify() {
        let clones = Clones::<CLONES>::new();
        // A channel that is no copy of the service's has no label here.
        assert!(!genuine(&clones, None));
        assert!(!genuine(&clones, Some(0)));
        // A label that a client made up for a clone finds no place.
        assert!(!genuine(&clones, Some(OWN | 3 << 16 | 2)));
        assert!(!genuine(&clones, Some(OWN | 2)));
        // The session the clones share is the service's own.
        assert!(genuine(&clones, Some(SHARED)));
    }

    #[test]
    fn a_closed_session_does_not_verify() {
        let mut clones = Clones::<CLONES>::new();
        let clone = clones.give(OWN, 5).unwrap();
        assert!(genuine(&clones, Some(clone)));
        clones.gone(clone);
        assert!(!genuine(&clones, Some(clone)));
        // A new clone of the same place has another label.
        let next = clones.give(OWN, 5).unwrap();
        assert_ne!(next, clone);
        assert!(genuine(&clones, Some(next)));
        assert!(!genuine(&clones, Some(clone)));
    }

    #[test]
    fn the_roots_label_and_a_notary_are_no_client_session() {
        let clones = Clones::<CLONES>::new();
        assert!(!genuine(&clones, Some(ROOT)));
        assert!(!genuine(&clones, Some(1 << 62 | 7)));
    }

    /// A chain of clones, each made by the one before, is charged to the root of its tree: it
    /// stops at the tree's share, and another tree still has places.
    #[test]
    fn a_chain_of_clones_stops_at_the_share_of_its_tree() {
        use proto_entropy::ROOT_CLONES;
        use proto_wire::clones::ROOT_PLACES;
        let mut clones = Clones::<{ ROOT_CLONES + ROOT_PLACES + 8 }>::new();
        let mut last = 5;
        let mut made = 0;
        while let Ok(label) =
            clones.give_within_keeping(OWN, clones.tree_of(last), ROOT_CLONES, ROOT_PLACES)
        {
            last = label;
            made += 1;
        }
        assert_eq!(made, ROOT_CLONES);
        assert_eq!(clones.tree_of(last), 5);
        assert!(
            clones
                .give_within_keeping(OWN, 6, ROOT_CLONES, ROOT_PLACES)
                .is_ok()
        );
    }
}
