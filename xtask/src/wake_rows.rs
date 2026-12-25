// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The rows of the sections that wake several threads under one hold of `OBJ`
//! (wake_sections_are_measured, #1325) against their limits.

use crate::{
    Artifacts, CLEANUP_HOLD_MAX, TIMER_PORTION_ROWS, guard_margin, icount_lines, qemu, ticks_of,
};

/// The columns of each line `wake <section> ticks` (wake_sections_are_measured): the threads of
/// the section by their budgets.
const WAKE_ROWS: [&str; 6] = ["none", "idle", "armed", "debt", "single", "beside"];
/// The lines of `WAKE_ROWS` and their limits (#1325). A portion of the continuation or of the
/// stage Close is one section under `OBJ`, held to 3 500 as a portion of the stage Threads is
/// (`THREADS_MAX`). The stage Replies and the firing of timers are judged by the longest hold of
/// `OBJ`, within `CLEANUP_HOLD_MAX`: what other CPUs wait for. The firing takes its entries out
/// of the heap outside `OBJ`, and a portion of 32 plain clients stands at 3 650 with about 200
/// of those outside the section; both count in B.
const WAKE_LINES: [(&str, u64); 5] = [
    ("wake replies holds", CLEANUP_HOLD_MAX),
    ("wake continuation", 3_500),
    ("wake close_send", 3_500),
    ("wake close_receive", 3_500),
    ("wake fire", CLEANUP_HOLD_MAX),
];
/// The longest portion of the firing of timers (the row `fire` of `timer portions`), with
/// receivers whose wakes put an event into a full heap: interrupts are masked for all of it, the
/// removals from the heap included (#1325).
pub(crate) const TIMER_FIRE_MAX: u64 = 5_000;

/// The lines `WAKE_LINES` against their limits, and the row `fire` of `timer portions` against
/// `TIMER_FIRE_MAX`. The error names every column past its limit.
pub(crate) fn check(name: &str, lines: &[String]) -> Result<(), String> {
    let mut past = Vec::new();
    for (what, max) in WAKE_LINES {
        let ticks = ticks_of(lines, what, &WAKE_ROWS)?;
        let longest = ticks.iter().copied().max().unwrap_or(0);
        println!("{what} on {name}: longest={longest} of {max}");
        for (row, &n) in WAKE_ROWS.iter().zip(&ticks) {
            if n > max {
                past.push(format!("{what} {row}={n} is past {max}"));
            }
        }
    }
    let fire = ticks_of(lines, "timer portions", &TIMER_PORTION_ROWS)?;
    let room = guard_margin(
        "timer portions",
        &TIMER_PORTION_ROWS,
        &fire,
        "fire",
        TIMER_FIRE_MAX,
    );
    match room {
        Ok(room) => println!("timer fire margin on {name}: {room} of {TIMER_FIRE_MAX}"),
        Err(e) => past.push(e),
    }
    if past.is_empty() {
        Ok(())
    } else {
        Err(past.join("; "))
    }
}

/// The wake lines of the image `a` of the kernel tests under -icount, judged as `kernel_tests`
/// judges them: for the breaks of the weights of a wake.
pub(crate) fn rows_of(a: &Artifacts) -> Result<(), String> {
    check(qemu::VIRT.name, &icount_lines(a)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(replies: u64, continuation: u64, fire: u64) -> Vec<String> {
        let wake = |what: &str, n: u64| {
            format!("{what} ticks: none=1 idle=1 armed=1 debt={n} single=1 beside=0")
        };
        vec![
            wake("wake replies holds", replies),
            wake("wake continuation", continuation),
            wake("wake close_send", 1),
            wake("wake close_receive", 1),
            wake("wake fire", 1),
            format!("timer portions ticks: interrupt=1 fire={fire} set=1 timers_8192=1"),
        ]
    }

    #[test]
    fn a_wake_row_or_a_firing_portion_past_its_limit_is_named() {
        assert_eq!(
            check("m", &lines(CLEANUP_HOLD_MAX, 3_500, TIMER_FIRE_MAX)),
            Ok(())
        );
        let past = check("m", &lines(CLEANUP_HOLD_MAX + 1, 3_501, TIMER_FIRE_MAX + 1)).unwrap_err();
        for name in [
            "wake replies holds debt=3801",
            "wake continuation debt=3501",
            "fire=5001",
        ] {
            assert!(past.contains(name), "{name}: {past}");
        }
    }
}
