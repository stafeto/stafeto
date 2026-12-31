// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The identity a CLONE is counted for (#1837): what the process service
//! vouched for, and who may wait in the queue of the thread that asks it.
//! The queue is in `roots.rs`; the rule of its places is here.

/// The requests for an identity that wait or are being asked about, over all
/// instances.
pub const ASKS: usize = 16;
/// The places of the queue that only a session charged to the superuser, or
/// to no user, takes.
pub const ASKS_FOR_ROOT: usize = 4;
/// The places of the queue that the sessions charged to one user take.
pub const ASKS_OF_A_USER: usize = 4;

/// What the process service vouched for a session: the real user ID and the
/// generation of the record it was read in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Who {
    pub uid: u32,
    pub index: u32,
    pub generation: u64,
    /// The identity is a loader's: it serves one request.
    pub loader: bool,
}

/// A request that holds a place of the queue: the instance and the label of
/// its session, and the user the session is charged to (0 for none).
#[derive(Clone, Copy, Debug)]
pub struct Waiting {
    pub instance: u8,
    pub label: u64,
    pub charged: u32,
}

/// Whether the session `asking` may take a place of the queue beside
/// `waiting`: one request of a session at a time, `ASKS_OF_A_USER` of the
/// sessions charged to one user, and the last `ASKS_FOR_ROOT` places for the
/// sessions charged to user 0 or to none.
pub fn may_wait(waiting: impl Iterator<Item = Waiting>, asking: Waiting) -> bool {
    let (mut all, mut users, mut same) = (0, 0, 0);
    for other in waiting {
        if other.instance == asking.instance && other.label == asking.label {
            return false;
        }
        all += 1;
        users += usize::from(other.charged != 0);
        same += usize::from(other.charged == asking.charged);
    }
    if all >= ASKS {
        return false;
    }
    asking.charged == 0 || (same < ASKS_OF_A_USER && users < ASKS - ASKS_FOR_ROOT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(label: u64, charged: u32) -> Waiting {
        Waiting {
            instance: 0,
            label,
            charged,
        }
    }

    #[test]
    fn a_session_waits_once_and_a_user_four_times() {
        let waiting = [session(1, 1000), session(2, 1000), session(3, 1000)];
        let ask = |a| may_wait(waiting.into_iter(), a);
        assert!(!ask(session(1, 1000)));
        assert!(ask(session(4, 1000)));
        let four = [1, 2, 3, 4].map(|l| session(l, 1000));
        assert!(!may_wait(four.into_iter(), session(5, 1000)));
        assert!(may_wait(four.into_iter(), session(5, 1001)));
        assert!(may_wait(four.into_iter(), session(5, 0)));
    }

    #[test]
    fn the_last_places_are_for_the_sessions_of_no_user() {
        let users: [Waiting; 12] =
            core::array::from_fn(|i| session(i as u64 + 1, 1000 + i as u32 / 4));
        assert!(!may_wait(users.into_iter(), session(20, 2000)));
        assert!(may_wait(users.into_iter(), session(20, 0)));
        let full: [Waiting; ASKS] = core::array::from_fn(|i| session(i as u64 + 1, 0));
        assert!(!may_wait(full.into_iter(), session(20, 0)));
        // The same label of another instance is another session.
        let other = Waiting {
            instance: 1,
            ..session(1, 0)
        };
        assert!(may_wait([session(1, 0)].into_iter(), other));
    }
}
