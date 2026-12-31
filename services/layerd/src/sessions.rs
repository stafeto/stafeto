// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The table of the sessions of the service: a session for each process that uses the layered root,
//! and the root's own. A process holds `PER_PROCESS` places at most, so that none fills the table,
//! and the last `ROOT_PLACES` stay for SESSION through the root, the request with which a loader
//! gives a started program its session (a program of any user, a set-ID program among them). A
//! process whose CLONEs fill the other places cannot stop the next start.
//!
//! Each place counts for a real user ID, the one the process service vouched for (#1837): a user
//! other than 0 holds `USER_MOST` places at most and leaves `RESERVE` free, which holds the root's
//! places. A CLONE of a session that no identity was bound to, made for user 0 or for nobody, counts
//! for `UNNAMED`: a program of the 0.11 series clones before it binds.

use proto_wire::clones::{OTHER_USERS_MIN, ROOT_PLACES, UNNAMED};

/// The sessions the loop and the table of identities keep: a session for each process that uses
/// the layered root, and the root's own. A session of a process that never sends a request holds
/// a place of the table of identities only.
pub const SESSIONS: usize = 192;
/// The sessions one process holds at most (one for the process and some for its clones).
pub const PER_PROCESS: usize = 16;
/// The places of one user other than 0 at most.
pub const USER_MOST: usize = 112;
/// The places that the users other than 0 leave free.
pub const RESERVE: usize = 32;
/// The places of `UNNAMED` at most.
pub const UNNAMED_MOST: usize = 32;
const _: () = assert!(
    USER_MOST + UNNAMED_MOST + RESERVE + OTHER_USERS_MIN <= SESSIONS && ROOT_PLACES <= RESERVE,
    "a user's share, the unnamed and the reserve leave places to the other users"
);
const _: () = assert!(
    PER_PROCESS + ROOT_PLACES < SESSIONS,
    "a process's share and the places kept for the root fit the table"
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// No place is free for this request.
    Full,
    /// The process holds `PER_PROCESS` places.
    PerProcess,
}

/// Whether a session may be made for a process that holds `held` of the table's places, when
/// `free` places are free: SESSION through the root (`root`) takes any free place, a CLONE leaves
/// the last `ROOT_PLACES`.
pub fn admit(held: usize, free: usize, root: bool) -> Result<(), Refused> {
    if held >= PER_PROCESS {
        return Err(Refused::PerProcess);
    }
    let kept = if root { 0 } else { ROOT_PLACES };
    if free <= kept {
        return Err(Refused::Full);
    }
    Ok(())
}

/// Whether `user`, who holds `held` places, may have another when `free` are free.
pub fn user_room(user: u32, held: usize, free: usize) -> bool {
    let most = match user {
        0 => return true,
        UNNAMED => UNNAMED_MOST,
        _ => USER_MOST,
    };
    free > RESERVE && held < most
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The users other than 0 stop at their shares and at the reserve; user 0 does not.
    #[test]
    fn a_user_stops_at_its_share_and_at_the_reserve() {
        assert!(user_room(1000, USER_MOST - 1, SESSIONS - USER_MOST));
        assert!(!user_room(1000, USER_MOST, SESSIONS - USER_MOST));
        assert!(user_room(UNNAMED, UNNAMED_MOST - 1, SESSIONS));
        assert!(!user_room(UNNAMED, UNNAMED_MOST, SESSIONS));
        assert!(!user_room(1001, 0, RESERVE), "the reserve");
        assert!(user_room(1001, 0, RESERVE + 1));
        assert!(user_room(0, SESSIONS, 1));
    }

    /// A table filled by clones of many processes still has its places for the root's SESSION.
    #[test]
    fn a_full_table_of_clones_still_admits_a_session_through_the_root() {
        let mut free = SESSIONS;
        let mut taken = 0;
        // Each process takes its share by CLONE, until the clones are refused.
        'fill: for _process in 0.. {
            for held in 0..PER_PROCESS {
                match admit(held, free, false) {
                    Ok(()) => {
                        free -= 1;
                        taken += 1;
                    }
                    Err(Refused::Full) => break 'fill,
                    Err(Refused::PerProcess) => unreachable!(),
                }
            }
        }
        assert_eq!(free, ROOT_PLACES);
        assert_eq!(taken, SESSIONS - ROOT_PLACES);
        assert_eq!(admit(0, free, false), Err(Refused::Full));
        for _ in 0..ROOT_PLACES {
            assert_eq!(admit(0, free, true), Ok(()));
            free -= 1;
        }
        assert_eq!(
            admit(0, free, true),
            Err(Refused::Full),
            "the table is full"
        );
    }

    /// A process at its share is refused while another process still has a place; the places
    /// come back when its sessions end.
    #[test]
    fn a_process_at_its_share_is_refused_and_another_is_not() {
        let mut free = SESSIONS;
        for held in 0..PER_PROCESS {
            assert_eq!(admit(held, free, false), Ok(()));
            free -= 1;
        }
        assert_eq!(admit(PER_PROCESS, free, false), Err(Refused::PerProcess));
        assert_eq!(admit(PER_PROCESS, free, true), Err(Refused::PerProcess));
        assert_eq!(admit(0, free, false), Ok(()), "another process");
        // The process ends: its sessions go (CLIENT_GONE of each).
        free += PER_PROCESS;
        assert_eq!(free, SESSIONS);
        assert_eq!(admit(0, free, false), Ok(()));
    }
}
