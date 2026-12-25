// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The decision of the gate before EL0 (spec 7.7): whether a thread of a
//! process stops there, from the gate of the process and the flags of the
//! thread.

/// The bit of the gate that process_control sets and clears.
pub const GATE_SUSPENDED: u8 = 1;
/// The bit of the gate that the end of the process sets, for good.
pub const GATE_ENDING: u8 = 2;
/// The bit of the gate that a debug session sets and clears. The deliberate
/// break gives it the bit of process_control.
pub const GATE_DEBUG: u8 = if cfg!(feature = "break-debug-one-bit") {
    1
} else {
    4
};

/// The flag of a thread that runs alone: it passes a gate that only the
/// debug session holds.
pub const FLAG_ALONE: u8 = 4;

/// Whether a thread with `flags` stops at a gate that reads `gate`: at any
/// gate but one that the debug session alone holds while the thread runs
/// alone.
pub const fn holds(gate: u8, flags: u8) -> bool {
    if cfg!(feature = "break-debug-only-ending") {
        // The end of the process is forgotten for a thread that runs alone.
        return gate != 0 && !(gate & GATE_SUSPENDED == 0 && flags & FLAG_ALONE != 0);
    }
    gate != 0 && !(gate == GATE_DEBUG && flags & FLAG_ALONE != 0)
}

/// What a waiting STOP looks at: the epoch the CPUs of its process must pass,
/// and the counter value by which a CPU that has not passed it is lost. A
/// later STOP writes both anew, so they are one value.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Wait {
    pub epoch: u64,
    pub limit: u64,
}

/// What the next look of a waiting STOP does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Every CPU passed the epoch: the wait is over.
    Over,
    /// Ask the CPUs that have not passed `epoch` again and look later.
    Again { epoch: u64 },
    /// A CPU did not pass in time: the wait ends in an error.
    Late,
}

/// The step of a waiting STOP at counter `now`. `read` gives the pair as it
/// stands, under the lock of the STOPs that write it, and `passed` says
/// whether every CPU passed an epoch.
pub fn wait_step(mut read: impl FnMut() -> Wait, passed: impl Fn(u64) -> bool, now: u64) -> Step {
    let wait = if cfg!(feature = "break-debug-torn-wait") {
        // The pair read in two looks: another STOP writes between them.
        let limit = read().limit;
        Wait {
            limit,
            epoch: read().epoch,
        }
    } else {
        read()
    };
    if passed(wait.epoch) {
        Step::Over
    } else if now >= wait.limit {
        Step::Late
    } else {
        Step::Again { epoch: wait.epoch }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gate_holds_by_every_combination_of_its_bits_and_the_flags() {
        for gate in 0..=u8::MAX {
            for flags in 0..=u8::MAX {
                let alone = flags & FLAG_ALONE != 0;
                let expected = match gate {
                    0 => false,
                    GATE_DEBUG => !alone,
                    _ => true,
                };
                assert_eq!(holds(gate, flags), expected, "gate {gate}, flags {flags}");
            }
        }
    }

    /// Two holders, step by step. The first STOP waits for epoch 1 by 2000 and
    /// is not picked until 5000. A second STOP writes epoch 2 by 9000 right
    /// after the first one's look; the CPUs passed epoch 1 and not yet 2.
    #[test]
    fn a_stop_never_takes_the_epoch_of_one_wait_with_the_limit_of_another() {
        let first = Wait {
            epoch: 1,
            limit: 2000,
        };
        let second = Wait {
            epoch: 2,
            limit: 9000,
        };
        let passed = |epoch| epoch <= 1;
        let mut session = first;
        let step = wait_step(|| core::mem::replace(&mut session, second), passed, 5000);
        assert_eq!(step, Step::Over, "the pair of one wait");
        let step = wait_step(|| session, passed, 5000);
        assert_eq!(step, Step::Again { epoch: 2 });
        assert_eq!(wait_step(|| session, passed, 9000), Step::Late);
    }
}
