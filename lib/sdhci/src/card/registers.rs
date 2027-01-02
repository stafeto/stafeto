// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the card says about itself, as pure readers of its bytes (Physical Layer Simplified
//! Specification 9.10). Nothing here trusts a length or a pointer of the card.

/// The card status of an R1 response (4.10.1): the bits that report an error. `CARD_IS_LOCKED`
/// (bit 25) is a state and is judged apart.
pub const R1_ERRORS: u32 = 0xFDF8_0000;
/// `OUT_OF_RANGE`, which a read that ends at the last block of the card may set (4.3.3).
pub const R1_OUT_OF_RANGE: u32 = 1 << 31;
/// `ERROR`, `CC_ERROR`, `CARD_ECC_FAILED` and `WP_VIOLATION`: they may speak of a write that
/// was already answered, and the card clears them once they are read (4.10.1).
pub const R1_LOST: u32 = (1 << 19) | (1 << 20) | (1 << 21) | (1 << 26);
/// `ILLEGAL_COMMAND` and `COM_CRC_ERROR`: they speak of the command before this one.
pub const R1_PREVIOUS: u32 = (1 << 23) | (1 << 22);
pub const R1_LOCKED: u32 = 1 << 25;
pub const R1_READY: u32 = 1 << 8;
pub const R1_APP: u32 = 1 << 5;
pub const R1_STATE_SHIFT: u32 = 9;
pub const STATE_TRAN: u32 = 4;

/// The current state field of a card status.
pub fn state(status: u32) -> u32 {
    (status >> R1_STATE_SHIFT) & 0xF
}

/// The blocks of 512 bytes of a card, from the words of the response to CMD9. The controller
/// gives bit n of the register at bit n - 8 of the response (Host Controller 2.2.7). Only the
/// register of version 2.0, the one of the high and extended capacity cards, is taken (5.3.3).
pub fn csd_sectors(response: [u32; 4]) -> Option<u64> {
    let structure = (response[3] >> 22) & 3;
    let block_len = (response[2] >> 8) & 0xF;
    if structure != 1 || block_len != 9 {
        return None;
    }
    let size = u64::from((response[1] >> 8) & 0x3F_FFFF);
    Some((size + 1) * 1024)
}

/// The SD configuration register (5.6), as its 8 bytes arrive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scr {
    /// The card takes CMD6 (physical layer 1.10 and later).
    pub switch: bool,
    /// The card takes a bus of 4 lines.
    pub wide: bool,
    /// The card takes CMD48 and CMD49, the extension registers.
    pub extension: bool,
}

impl Scr {
    pub fn parse(b: &[u8; 8]) -> Option<Scr> {
        if b[0] >> 4 != 0 {
            return None;
        }
        Some(Scr {
            switch: b[0] & 0xF >= 1,
            wide: b[1] & 0x04 != 0,
            extension: b[3] & 0x04 != 0,
        })
    }
}

/// Function 1 of group 1 in the status block of CMD6: High Speed at 3.3 V, SDR25 at 1.8 V
/// (4.3.10.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Switch {
    pub supported: bool,
    /// The function the card will switch to (mode 0) or switched to (mode 1).
    pub selected: bool,
    pub busy: bool,
}

impl Switch {
    pub fn parse(b: &[u8; 64]) -> Switch {
        Switch {
            supported: b[13] & 0x02 != 0,
            selected: b[16] & 0x0F == 1,
            // The busy bits exist from version 1 of the structure on.
            busy: b[17] >= 1 && b[29] & 0x02 != 0,
        }
    }
}

/// The function code of the performance enhancement function (5.8.2).
pub const SFC_PERFORMANCE: u16 = 2;
/// The byte of its register set whose bit 0 says that the cache is on.
pub const CACHE_ENABLE: u32 = 260;

/// The register set of a function of code `code`, from page 0 of the general information
/// (5.7.3): the function number and the start address. None when the page names no such
/// function or names it in a way that does not hold together.
pub fn find_function(page: &[u8; 512], code: u16) -> Option<(u32, u32)> {
    let le16 = |at: usize| {
        if cfg!(feature = "break-trusted-pointer") {
            return Some(u16::from_le_bytes([page[at], page[at + 1]]));
        }
        Some(u16::from_le_bytes([*page.get(at)?, *page.get(at + 1)?]))
    };
    let count = page[4].min(15);
    let mut at = 16;
    for _ in 0..count {
        let next = usize::from(le16(at + 0x28)?);
        if le16(at)? == code {
            if *page.get(at + 0x2A)? == 0 {
                return None;
            }
            let set = u32::from(le16(at + 0x2C)?) | (u32::from(le16(at + 0x2E)?) << 16);
            return Some(((set >> 18) & 0xF, set & 0x1_FFFF));
        }
        if next <= at {
            return None;
        }
        at = next;
    }
    None
}

/// The argument of CMD48 for `len` bytes at `address` of function `function` (5.7.2.1).
pub fn read_extension(function: u32, address: u32, len: u32) -> u32 {
    (function << 27) | ((address & 0x1_FFFF) << 9) | (len - 1)
}
