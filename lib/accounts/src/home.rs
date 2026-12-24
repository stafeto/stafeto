// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The home of `user` on the data volume: what a boot has to change there, from two looks that
//! change nothing, and the wait for a volume that holds its changes back.
//!
//! After a stop that was not clean the data file service walks the volume and answers every change
//! WALKING until the walk ends, while looks are served. `datakey` looks first, so a volume whose
//! home is whole costs no wait, and a change that is needed is asked again until its time is up.

/// What a look at a directory of the volume gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dir {
    pub uid: u32,
    pub mode: u32,
}

/// The right to pass through a directory, for its group and for the others.
const PASS: u32 = 0o011;

/// The changes a boot has to make, in this order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Work {
    /// The directory of the homes is not there.
    pub make_homes: bool,
    /// The directory of the homes shuts its accounts out: the mode it needs.
    pub open_homes: Option<u32>,
    /// The home is not there.
    pub make_home: bool,
    /// The home is still root's: it is new, or a boot ended between its making and its change of
    /// owner.
    pub own_home: bool,
}

impl Work {
    /// The changes for the directory of the homes and the home as they were found (None: not there).
    pub fn needed(homes: Option<Dir>, home: Option<Dir>) -> Work {
        Work {
            make_homes: homes.is_none(),
            open_homes: homes
                .filter(|d| d.mode & PASS != PASS)
                .map(|d| d.mode & 0o7777 | PASS),
            make_home: home.is_none(),
            own_home: home.is_none_or(|d| d.uid == 0),
        }
    }

    /// Nothing is to be changed.
    pub fn is_empty(&self) -> bool {
        *self == Work::default()
    }
}

/// Asks for one change until it is answered with something else than "held back": `held` tells that
/// answer, and `pause` waits before the next ask and says whether there is time for it. Without
/// time the last answer is given back.
pub fn ask_until<T, E>(
    mut ask: impl FnMut() -> Result<T, E>,
    held: impl Fn(&E) -> bool,
    mut pause: impl FnMut() -> bool,
) -> Result<T, E> {
    loop {
        match ask() {
            Err(error) if held(&error) && pause() => {}
            answer => return answer,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const HOMES: Dir = Dir {
        uid: 0,
        mode: 0o755,
    };
    const HOME: Dir = Dir {
        uid: 1000,
        mode: 0o700,
    };

    #[test]
    fn a_whole_home_needs_no_change() {
        assert!(Work::needed(Some(HOMES), Some(HOME)).is_empty());
        // The mode of a home is its owner's to choose.
        let open = Dir {
            mode: 0o755,
            ..HOME
        };
        assert!(Work::needed(Some(HOMES), Some(open)).is_empty());
    }

    #[test]
    fn a_volume_with_no_home_gets_both_directories() {
        let work = Work::needed(None, None);
        assert!(work.make_homes && work.make_home && work.own_home);
        assert_eq!(work.open_homes, None);
        let work = Work::needed(Some(HOMES), None);
        assert!(!work.make_homes && work.make_home && work.own_home);
    }

    /// A boot script with the mask 077 made `/home` before 0.10: its mode was 0700, and the server
    /// could not reach the key of `user` through it.
    #[test]
    fn a_directory_of_homes_that_shuts_its_accounts_out_is_opened() {
        let shut = Dir {
            mode: 0o700,
            ..HOMES
        };
        let work = Work::needed(Some(shut), Some(HOME));
        assert_eq!(work.open_homes, Some(0o711));
        assert!(!work.make_homes && !work.make_home && !work.own_home);
    }

    #[test]
    fn a_home_that_a_cut_left_with_root_gets_its_owner() {
        let work = Work::needed(Some(HOMES), Some(Dir { uid: 0, ..HOME }));
        assert!(work.own_home && !work.make_home);
    }

    /// `answers` in turn, `time` pauses at most: the last answer and the number of asks.
    fn asked(answers: &[Result<u32, u32>], time: usize) -> (Result<u32, u32>, usize) {
        let mut left: Vec<_> = answers.iter().rev().copied().collect();
        let (mut asks, mut pauses) = (0, 0);
        let last = ask_until(
            || {
                asks += 1;
                left.pop().unwrap()
            },
            |&e| e == 1225,
            || {
                pauses += 1;
                pauses <= time
            },
        );
        (last, asks)
    }

    #[test]
    fn a_change_that_is_held_back_is_asked_again_until_it_is_made() {
        let held = Err(1225);
        assert_eq!(asked(&[Ok(7)], 0), (Ok(7), 1));
        assert_eq!(asked(&[held, held, Ok(7)], 5), (Ok(7), 3));
        // Another refusal ends the wait, and so does the end of the time.
        assert_eq!(asked(&[held, Err(1209), Ok(7)], 5), (Err(1209), 2));
        assert_eq!(asked(&[held, held, held, Ok(7)], 2), (held, 3));
    }
}
