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

/// The commands and the exact length of the parameters of each. Read BD_ADDR is left out:
/// the address of the factory stays in the chip.
pub const CLIENT: [(u16, usize); 9] = [
    (RESET, 0),
    (SET_EVENT_MASK, 8),
    (READ_LOCAL_NAME, 0),
    (READ_LOCAL_VERSION, 0),
    (LE_SET_EVENT_MASK, 8),
    (LE_READ_BUFFER_SIZE, 0),
    (LE_SET_RANDOM_ADDRESS, 6),
    (LE_SET_SCAN_PARAMETERS, 7),
    (LE_SET_SCAN_ENABLE, 2),
];

/// The random address, the one address of its own a client may scan with: an active scan
/// sends it on the air.
const RANDOM: u8 = 1;

/// Whether the parameters of a command of the list are ones a client may send.
fn may(opcode: u16, params: &[u8]) -> bool {
    if cfg!(feature = "break-bt-vendor-open") && opcode >> 10 == VENDOR_GROUP {
        return true;
    }
    if !CLIENT.contains(&(opcode, params.len())) {
        return false;
    }
    match (opcode, params) {
        // The type, the interval, the window, the own address, the filter policy.
        (LE_SET_SCAN_PARAMETERS, &[_, i0, i1, w0, w1, own, _]) => {
            (own == RANDOM || cfg!(feature = "break-bt-scan-address"))
                && u16::from_le_bytes([w0, w1]) <= u16::from_le_bytes([i0, i1])
        }
        _ => true,
    }
}

/// The opcode of the H4 packet of a client that holds one whole command it may send.
pub fn client_command(packet: &[u8]) -> Option<u16> {
    let &[h4::COMMAND, low, high, len, ref params @ ..] = packet else {
        return None;
    };
    let opcode = u16::from_le_bytes([low, high]);
    (params.len() == usize::from(len) && may(opcode, params)).then_some(opcode)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(opcode: u16, params: &[u8]) -> Vec<u8> {
        let [low, high] = opcode.to_le_bytes();
        [&[h4::COMMAND, low, high, params.len() as u8], params].concat()
    }

    #[test]
    fn the_commands_of_the_vendor_are_closed_to_a_client() {
        // The speed, the download and the write and start of memory.
        for op in [0xfc18, 0xfc2e, 0xfc4c, 0xfc4e, 0xfc00, 0xffff] {
            for len in [0, 2, 6, 8] {
                assert_eq!(
                    client_command(&packet(op, &vec![0; len])),
                    None,
                    "the vendor command {op:#06x} is open"
                );
            }
        }
    }

    #[test]
    fn each_command_of_the_list_has_one_length() {
        assert_eq!(RESET, 0x0c03);
        for (opcode, len) in CLIENT {
            for other in 0..12 {
                let mut params = vec![0; other];
                if opcode == LE_SET_SCAN_PARAMETERS && other == 7 {
                    params = vec![0, 48, 0, 48, 0, 1, 0];
                }
                assert_eq!(
                    client_command(&packet(opcode, &params)),
                    (other == len).then_some(opcode),
                    "{opcode:#06x} with {other} bytes"
                );
            }
        }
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

    #[test]
    fn a_scan_uses_the_random_address_and_a_window_within_its_interval() {
        let scan = |window: u8, own: u8| {
            client_command(&packet(
                LE_SET_SCAN_PARAMETERS,
                &[1, 160, 0, window, 0, own, 0],
            ))
        };
        assert_eq!(scan(48, 1), Some(LE_SET_SCAN_PARAMETERS));
        assert_eq!(scan(160, 1), Some(LE_SET_SCAN_PARAMETERS));
        assert_eq!(scan(161, 1), None);
        for own in [0, 2, 3, 0xff] {
            assert_eq!(scan(48, own), None, "a scan with the address type {own}");
        }
    }
}
