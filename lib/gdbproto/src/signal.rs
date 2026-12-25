// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The signal numbers of the protocol. They are the debugger's own, which
//! differ from the numbers of the system from 7 on.

pub const INT: u8 = 2;
pub const ILL: u8 = 4;
pub const TRAP: u8 = 5;
pub const ABRT: u8 = 6;
pub const FPE: u8 = 8;
pub const BUS: u8 = 10;
pub const SEGV: u8 = 11;

/// A signal of the system (the numbers of musl) as the protocol counts it.
pub fn of_system(signal: u8) -> u8 {
    // The system's number is the index, the protocol's the value.
    const TABLE: [u8; 32] = [
        0, 1, 2, 3, 4, 5, 6, 10, 8, 9, 30, 11, 31, 13, 14, 15, 143, 20, 19, 17, 18, 21, 22, 16, 24,
        25, 26, 27, 28, 23, 32, 12,
    ];
    TABLE.get(usize::from(signal)).copied().unwrap_or(143)
}

/// The signal of a fault, from the syndrome of the exception (`ESR_ELx`).
pub fn of_fault(esr: u64) -> u8 {
    match esr >> 26 & 0x3F {
        // Instruction and data aborts from EL0: alignment, or an address.
        0x20 | 0x24 => {
            if esr & 0x3F == 0x21 {
                BUS
            } else {
                SEGV
            }
        }
        0x22 | 0x26 => BUS, // PC and SP alignment
        0x2C => FPE,
        0x3C => TRAP, // BRK
        _ => ILL,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_numbers_turned_into_the_protocol_s() {
        assert_eq!(of_system(2), INT);
        assert_eq!(of_system(6), ABRT);
        assert_eq!(of_system(7), BUS);
        assert_eq!(of_system(9), 9);
        assert_eq!(of_system(11), SEGV);
        assert_eq!(of_system(10), 30); // SIGUSR1
        assert_eq!(of_system(200), 143); // unknown to the protocol
    }

    #[test]
    fn faults_by_their_syndrome() {
        assert_eq!(of_fault(0x24 << 26 | 0x07), SEGV);
        assert_eq!(of_fault(0x24 << 26 | 0x21), BUS);
        assert_eq!(of_fault(0x20 << 26 | 0x0F), SEGV);
        assert_eq!(of_fault(0x22 << 26), BUS);
        assert_eq!(of_fault(0x3C << 26), TRAP);
        assert_eq!(of_fault(0), ILL);
    }
}
