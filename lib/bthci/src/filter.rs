// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The commands a client of the driver may send once the chip runs: those of a passive scan
//! and of the questions before it. The group of the vendor holds the writes into the memory
//! of the chip; the driver uses it to load the firmware and no client ever does.

use crate::{h4, opcode};

pub const VENDOR_GROUP: u16 = 0x3f;

pub const RESET: u16 = opcode(0x03, 0x003);
pub const SET_EVENT_MASK: u16 = opcode(0x03, 0x001);
pub const READ_LOCAL_NAME: u16 = opcode(0x03, 0x014);
pub const READ_LOCAL_VERSION: u16 = opcode(0x04, 0x001);
pub const LE_SET_EVENT_MASK: u16 = opcode(0x08, 0x001);
pub const LE_READ_BUFFER_SIZE: u16 = opcode(0x08, 0x002);
pub const LE_SET_RANDOM_ADDRESS: u16 = opcode(0x08, 0x005);
pub const LE_SET_SCAN_PARAMETERS: u16 = opcode(0x08, 0x00b);
pub const LE_SET_SCAN_ENABLE: u16 = opcode(0x08, 0x00c);

/// Read BD_ADDR is left out: the address of the factory stays in the chip.
const CLIENT: [u16; 9] = [
    RESET,
    SET_EVENT_MASK,
    READ_LOCAL_NAME,
    READ_LOCAL_VERSION,
    LE_SET_EVENT_MASK,
    LE_READ_BUFFER_SIZE,
    LE_SET_RANDOM_ADDRESS,
    LE_SET_SCAN_PARAMETERS,
    LE_SET_SCAN_ENABLE,
];

pub fn client_may(opcode: u16) -> bool {
    if cfg!(feature = "break-bt-vendor-open") && opcode >> 10 == VENDOR_GROUP {
        return true;
    }
    CLIENT.contains(&opcode)
}

/// The opcode of the H4 packet of a client that holds one whole command it may send.
pub fn client_command(packet: &[u8]) -> Option<u16> {
    let &[h4::COMMAND, low, high, len, ref params @ ..] = packet else {
        return None;
    };
    let opcode = u16::from_le_bytes([low, high]);
    (params.len() == usize::from(len) && client_may(opcode)).then_some(opcode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_commands_of_the_vendor_are_closed_to_a_client() {
        // The speed, the download and the write and start of memory.
        for op in [0xfc18, 0xfc2e, 0xfc4c, 0xfc4e, 0xfc00, 0xffff] {
            assert!(!client_may(op), "the vendor command {op:#06x} is open");
        }
    }

    #[test]
    fn a_client_sends_whole_commands_of_the_list() {
        assert_eq!(RESET, 0x0c03);
        assert_eq!(client_command(&[1, 0x03, 0x0c, 0]), Some(RESET));
        assert_eq!(
            client_command(&[1, 0x0c, 0x20, 2, 1, 1]),
            Some(LE_SET_SCAN_ENABLE)
        );
        for bad in [
            &[1, 0x03, 0x0c][..],
            &[1, 0x03, 0x0c, 1],
            &[1, 0x03, 0x0c, 0, 0],
            &[2, 0x03, 0x0c, 0],
            // Read BD_ADDR and Write Local Name.
            &[1, 0x09, 0x10, 0],
            &[1, 0x13, 0x0c, 0],
            &[],
        ] {
            assert_eq!(client_command(bad), None, "{bad:?}");
        }
    }
}
