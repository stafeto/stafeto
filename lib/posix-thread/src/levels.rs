// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The levels of the POSIX priorities of a process, as arithmetic the host
//! tests: where a policy and priority land under the process's top level and
//! its ceiling, and what level and top a child of a spawn or exec starts
//! with (`posix_abi::sched` makes the calls).
//!
//! SCHED_OTHER stands at `levels::ORDINARY`, below every priority of
//! SCHED_FIFO and SCHED_RR, whatever the top is.
//!
//! The top is the level SCHED_FIFO and SCHED_RR priority 32 map to; a child
//! that starts below its parent keeps the parent's top (carried in its start
//! word), so that its own priorities map as its parent's did. The ceiling
//! is the process's: a thread's level stays strictly below it, where the
//! holders of the layer's locks run.

pub const SCHED_OTHER: i32 = 0;
pub const SCHED_FIFO: i32 = 1;
pub const SCHED_RR: i32 = 2;
/// The least and the greatest priority of SCHED_FIFO and SCHED_RR.
pub const MIN_PRIORITY: i32 = 1;
pub const MAX_PRIORITY: i32 = 32;

const EPERM: i32 = 1;
const EINVAL: i32 = 22;

/// The level of SCHED_OTHER under `top`: the level of the ordinary programs, or
/// the top of a process whose top is below it.
pub const fn other_level(top: u8) -> u8 {
    if top < levels::ORDINARY {
        top
    } else {
        levels::ORDINARY
    }
}

/// The level of SCHED_FIFO and SCHED_RR `priority` under `top`: `n`, one
/// less than the number of levels the priorities have, is at most 31 and ends
/// at `top`, so that they stand from `top - n`, above SCHED_OTHER, to `top`.
/// The 32 priorities are spread over them in order, rounded to the nearest
/// level. A top of 35 and more gives each priority its own level (`top - 32 +
/// priority`); the top of the ordinary programs, 30, gives 28 levels, where
/// the pairs 4 and 5, 12 and 13, 20 and 21, 28 and 29 share one.
const fn real_time_level(priority: i32, top: u8) -> i32 {
    let lowest = levels::ORDINARY as i32 + 1;
    let steps = MAX_PRIORITY - MIN_PRIORITY;
    let room = top as i32 - lowest;
    let n = if room < 0 {
        0
    } else if room > steps {
        steps
    } else {
        room
    };
    top as i32 - n + ((priority - MIN_PRIORITY) * n + steps / 2) / steps
}

/// The highest level a thread of a process with `ceiling` may have: one
/// below it, at least 1.
pub const fn highest(ceiling: u8) -> u8 {
    if ceiling > 1 { ceiling - 1 } else { 1 }
}

/// The highest level a thread may be given under `top` and `ceiling`: one
/// below the ceiling, or the top itself when the top is the process's own
/// (a process whose ceiling is its top, such as init's POSIX_FILES_TABLE,
/// keeps the mapping it had); a top inherited from a parent is above what
/// the ceiling allows.
pub const fn most(top: u8, ceiling: u8, inherited: bool) -> u8 {
    let below = highest(ceiling);
    if !inherited && top > below {
        top
    } else {
        below
    }
}

/// The base level of `policy` and `priority` under `top` and `ceiling`:
/// EINVAL for a policy or priority out of range, EPERM for a level the
/// ceiling does not allow (SCHED_OTHER goes down to the highest level that
/// is allowed, as it has no priority to refuse). `inherited`: the top came
/// from the parent's start word.
pub fn level_for(
    policy: i32,
    priority: i32,
    top: u8,
    ceiling: u8,
    inherited: bool,
) -> Result<u8, i32> {
    let most = most(top, ceiling, inherited);
    match policy {
        // At the ordinary level, which a process with that ceiling has whole.
        SCHED_OTHER if priority == 0 => Ok(other_level(top).min(ceiling)),
        SCHED_FIFO | SCHED_RR if (MIN_PRIORITY..=MAX_PRIORITY).contains(&priority) => {
            // Above SCHED_OTHER, at most the top.
            let level = real_time_level(priority, top);
            // A process of the ordinary ceiling has no policy of real time:
            // the kernel gives it no FIFO thread, and a round robin thread at
            // its one level is what SCHED_OTHER is.
            if ceiling <= levels::ORDINARY || level > i32::from(most) {
                Err(EPERM)
            } else {
                Ok(level as u8)
            }
        }
        _ => Err(EINVAL),
    }
}

/// The level of a priority-protect mutex of ceiling `priority`: the level of
/// the priority, held down to the highest a thread may have (a mutex asks
/// for no error beyond EINVAL for a priority out of range, so it is clamped,
/// not refused).
pub fn protect_level(priority: i32, top: u8, ceiling: u8, inherited: bool) -> Result<u8, i32> {
    if !(MIN_PRIORITY..=MAX_PRIORITY).contains(&priority) {
        return Err(EINVAL);
    }
    let level = real_time_level(priority, top);
    Ok(level.min(i32::from(most(top, ceiling, inherited))) as u8)
}

/// The mark of a level in `Block::protect` that no unlock takes back.
pub const KEPT: u8 = 0x80;

/// The highest level of `levels` that no unlock takes back (`KEPT`), 0 for none.
pub fn kept(levels: u64) -> u8 {
    if levels & u64::from_ne_bytes([KEPT; 8]) == 0 {
        return 0;
    }
    let kept = levels.to_le_bytes().into_iter().filter(|b| b & KEPT != 0);
    kept.map(|b| b & !KEPT).max().unwrap_or(0)
}

/// Puts `level` into a free place of the levels a thread holds for mutexes of
/// PTHREAD_PRIO_PROTECT (a byte each, 0 for a free one); None when all eight
/// are taken.
pub fn hold(levels: u64, level: u8) -> Option<u64> {
    let mut bytes = levels.to_le_bytes();
    let free = bytes.iter().position(|b| *b == 0)?;
    bytes[free] = level;
    Some(u64::from_le_bytes(bytes))
}

/// Frees one place with `level`, if there is one. An unlock asks for the level
/// its mutex raises to, whoever the caller is by then: a lock that raised
/// nothing (a user's SCHED_OTHER thread) finds no place or takes back the raise
/// of another mutex of that level, whose own unlock then finds none. No raise
/// stays after the last unlock.
pub fn release(levels: u64, level: u8) -> u64 {
    let mut bytes = levels.to_le_bytes();
    if let Some(at) = bytes.iter().position(|b| *b == level) {
        bytes[at] = 0;
    }
    u64::from_le_bytes(bytes)
}

/// Where a child of a spawn or exec starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Child {
    /// The level of its loader and its main thread's start.
    pub level: u8,
    /// A spawn with a scheduling that puts it below the caller's top: the
    /// process service gives it the ceiling of its level plus one.
    pub lowered: bool,
    /// The top its priorities map from, when it is not its start level.
    pub top: Option<u8>,
    /// `top` is one the child took from a parent: it cuts the child's levels
    /// at its ceiling less one. False for a child that starts below its own
    /// top only because its scheduling stands there: its top stays its own.
    pub inherits: bool,
}

/// What a child starts with. `spec` is the scheduling the spawn asks for (None:
/// the caller's own, `own`), `own_level` the base level of the calling thread,
/// `top` the caller's top, `inherited` whether that top came from a parent
/// that started below its own, `ceiling` the caller's process's.
pub fn child_start(
    spec: Option<(i32, i32)>,
    own: (i32, i32),
    own_level: u8,
    top: u8,
    inherited: bool,
    ceiling: u8,
) -> Result<Child, i32> {
    let (policy, priority) = spec.unwrap_or(own);
    let level = level_for(policy, priority, top, ceiling, inherited)?;
    let real_time = matches!(policy, SCHED_FIFO | SCHED_RR);
    if spec.is_some() && real_time && level < top {
        return Ok(Child {
            level,
            lowered: true,
            top: Some(top),
            inherits: true,
        });
    }
    if inherited {
        return Ok(Child {
            level: if spec.is_some() { level } else { own_level },
            lowered: false,
            top: Some(top),
            inherits: true,
        });
    }
    // The loader runs at the level the program gets, so that it takes no time
    // from the threads that stand above the program.
    Ok(Child {
        level: level.min(top),
        lowered: false,
        top: (level < top).then_some(top),
        inherits: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_of_the_ordinary_ceiling_has_no_real_time_policy() {
        assert_eq!(level_for(SCHED_FIFO, 1, 1, 2, false), Err(EPERM));
        assert_eq!(level_for(SCHED_RR, 1, 1, 2, false), Err(EPERM));
    }

    #[test]
    fn a_process_of_the_ordinary_ceiling_keeps_its_ordinary_level() {
        // A user other than 0: ceiling 2, a top taken from a parent above it,
        // or its own.
        for inherited in [false, true] {
            assert_eq!(level_for(SCHED_OTHER, 0, 30, 2, inherited), Ok(2));
            assert_eq!(level_for(SCHED_OTHER, 0, 2, 2, inherited), Ok(2));
        }
        assert_eq!(level_for(SCHED_FIFO, 1, 30, 2, true), Err(EPERM));
        assert_eq!(level_for(SCHED_RR, 32, 30, 2, true), Err(EPERM));
    }

    #[test]
    fn ordinary_stands_below_every_real_time_priority() {
        // Top 30, ceiling 31.
        assert_eq!(level_for(SCHED_OTHER, 0, 30, 31, false), Ok(2));
        assert_eq!(level_for(SCHED_FIFO, 1, 30, 31, false), Ok(3));
        assert_eq!(level_for(SCHED_FIFO, 2, 30, 31, false), Ok(4));
        assert_eq!(level_for(SCHED_RR, 10, 30, 31, false), Ok(11));
        assert_eq!(level_for(SCHED_RR, 32, 30, 31, false), Ok(30));
        assert_eq!(level_for(SCHED_OTHER, 1, 30, 31, false), Err(EINVAL));
        assert_eq!(level_for(SCHED_RR, 33, 30, 31, false), Err(EINVAL));
        // A top above the priorities: the same rule.
        assert_eq!(level_for(SCHED_OTHER, 0, 40, 41, false), Ok(2));
        assert_eq!(level_for(SCHED_RR, 1, 40, 41, false), Ok(9));
        // A process at or below the level of the programs has one level.
        assert_eq!(level_for(SCHED_OTHER, 0, 2, 3, false), Ok(2));
        assert_eq!(level_for(SCHED_RR, 1, 2, 3, false), Ok(2));
        assert_eq!(level_for(SCHED_OTHER, 0, 1, 2, false), Ok(1));
        assert_eq!(level_for(SCHED_RR, 32, 1, 2, false), Err(EPERM));
    }

    #[test]
    fn the_priorities_spread_over_the_levels_of_every_top() {
        for top in 1..=35u8 {
            let at = |p| level_for(SCHED_RR, p, top, (top + 1).max(3), false).unwrap();
            let levels: [u8; 32] = core::array::from_fn(|i| at(i as i32 + 1));
            assert!(levels.windows(2).all(|w| w[0] <= w[1]), "top {top}");
            assert_eq!(levels[31], top);
            if top >= 3 {
                assert!(levels[0] > other_level(top), "top {top}");
            }
        }
        for p in 1..32 {
            let shares = |top| real_time_level(p, top) == real_time_level(p + 1, top);
            assert_eq!(shares(30), matches!(p, 4 | 12 | 20 | 28), "priority {p}");
            assert!(!shares(35), "priority {p}");
        }
    }

    #[test]
    fn a_process_whose_ceiling_is_its_top_keeps_its_mapping() {
        // init's POSIX_FILES_TABLE: priority 40, ceiling 40.
        assert_eq!(level_for(SCHED_RR, 32, 40, 40, false), Ok(40));
        assert_eq!(level_for(SCHED_RR, 1, 40, 40, false), Ok(9));
        assert_eq!(level_for(SCHED_OTHER, 0, 40, 40, false), Ok(2));
        assert_eq!(most(40, 40, false), 40);
        assert_eq!(most(40, 40, true), 39);
        assert_eq!(most(30, 31, false), 30);
    }

    #[test]
    fn a_protect_mutex_is_clamped_to_what_a_thread_may_have() {
        // A lowered child: top 30 inherited, ceiling 29.
        assert_eq!(protect_level(30, 30, 29, true), Ok(28));
        assert_eq!(protect_level(32, 30, 29, true), Ok(28));
        assert_eq!(protect_level(5, 30, 29, true), Ok(6));
        assert_eq!(protect_level(1, 30, 31, false), Ok(3));
        // A process at its top: the mapping stays, also with ceiling == top.
        assert_eq!(protect_level(32, 40, 40, false), Ok(40));
        assert_eq!(protect_level(32, 30, 31, false), Ok(30));
        assert_eq!(protect_level(0, 30, 31, false), Err(EINVAL));
        assert_eq!(protect_level(33, 30, 31, false), Err(EINVAL));
    }

    #[test]
    fn a_top_inherited_above_the_ceiling_refuses_the_levels_it_has_no_room_for() {
        // The child of a spawn at RR 30 from top 30: level 28, ceiling 29.
        assert_eq!(level_for(SCHED_RR, 30, 30, 29, true), Ok(28));
        assert_eq!(level_for(SCHED_RR, 29, 30, 29, true), Ok(27));
        assert_eq!(level_for(SCHED_RR, 31, 30, 29, true), Err(EPERM));
        assert_eq!(level_for(SCHED_RR, 32, 30, 29, true), Err(EPERM));
        assert_eq!(level_for(SCHED_FIFO, 32, 30, 29, true), Err(EPERM));
        // SCHED_OTHER stands where every program's does.
        assert_eq!(level_for(SCHED_OTHER, 0, 30, 29, true), Ok(2));
        assert_eq!(highest(29), 28);
        assert_eq!(highest(1), 1);
    }

    #[test]
    fn a_spawn_below_the_top_starts_there_and_carries_the_top() {
        let child = child_start(Some((SCHED_RR, 30)), (SCHED_OTHER, 0), 30, 30, false, 31).unwrap();
        assert_eq!(
            child,
            Child {
                level: 28,
                lowered: true,
                top: Some(30),
                inherits: true
            }
        );
        // The same priority as the top: not below it.
        let same = child_start(Some((SCHED_RR, 32)), (SCHED_OTHER, 0), 30, 30, false, 31).unwrap();
        assert_eq!(
            same,
            Child {
                level: 30,
                lowered: false,
                top: None,
                inherits: false
            }
        );
        // SCHED_OTHER asked for explicitly does not lower the ceiling.
        let other = child_start(Some((SCHED_OTHER, 0)), (SCHED_RR, 5), 4, 30, false, 31).unwrap();
        assert!(!other.lowered);
    }

    #[test]
    fn a_plain_spawn_or_exec_from_a_lowered_child_stays_where_it_is() {
        // The lowered child: top 30 inherited, level 28, ceiling 29, RR 30.
        let plain = child_start(None, (SCHED_RR, 30), 28, 30, true, 29).unwrap();
        assert_eq!(
            plain,
            Child {
                level: 28,
                lowered: false,
                top: Some(30),
                inherits: true
            }
        );
        // An explicit scheduling it may take.
        let lower = child_start(Some((SCHED_RR, 20)), (SCHED_RR, 30), 28, 30, true, 29).unwrap();
        assert_eq!(lower.level, 20);
        assert!(lower.lowered);
        // One it may not take.
        assert_eq!(
            child_start(Some((SCHED_RR, 32)), (SCHED_RR, 30), 28, 30, true, 29),
            Err(EPERM)
        );
        // The child of an ordinary program starts with the ordinary programs
        // and keeps the top.
        let plain = child_start(None, (SCHED_OTHER, 0), 2, 30, false, 31).unwrap();
        assert_eq!(
            plain,
            Child {
                level: 2,
                lowered: false,
                top: Some(30),
                inherits: false
            }
        );
    }

    #[test]
    fn a_plain_spawn_below_the_top_starts_at_the_level_of_its_program() {
        // The caller runs at RR 1 under a top of 30, level 3: the loader too,
        // and the top goes on as the child's own.
        assert_eq!(
            child_start(None, (SCHED_RR, 1), 3, 30, false, 31),
            Ok(Child {
                level: 3,
                lowered: false,
                top: Some(30),
                inherits: false
            })
        );
        // SCHED_OTHER under a top with room for the priorities.
        let other = child_start(None, (SCHED_OTHER, 0), 2, 35, false, 36).unwrap();
        assert_eq!(
            (other.level, other.top, other.inherits),
            (2, Some(35), false)
        );
    }

    #[test]
    fn a_release_takes_back_one_level_and_no_more() {
        let held = hold(hold(0, 30).unwrap(), 8).unwrap();
        let held = release(held, 30);
        assert_eq!(held.to_le_bytes(), [0, 8, 0, 0, 0, 0, 0, 0]);
        // The unlock of a mutex that raised nothing finds no place.
        assert_eq!(release(held, 30), held);
        assert_eq!(release(held, 8), 0);
    }

    #[test]
    fn a_thread_holds_eight_and_a_kept_level_stays() {
        let mut held = hold(0, KEPT | 30).unwrap();
        for _ in 0..7 {
            held = hold(held, 30).unwrap();
        }
        assert_eq!(hold(held, 30), None);
        for _ in 0..8 {
            held = release(held, 30);
        }
        assert_eq!(held.to_le_bytes(), [KEPT | 30, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(kept(hold(held, 33).unwrap()), 30);
        assert_eq!(kept(hold(0, 33).unwrap()), 0);
    }
}
