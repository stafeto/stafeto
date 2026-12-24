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
}
