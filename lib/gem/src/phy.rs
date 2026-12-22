// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The standard registers of a PHY (IEEE 802.3 clause 22 and clause 40) and the decoding of the
//! link they report.

pub const BMCR: u32 = 0;
pub const BMSR: u32 = 1;
pub const ID1: u32 = 2;
pub const ID2: u32 = 3;
pub const ANAR: u32 = 4;
pub const ANLPAR: u32 = 5;
/// 1000BASE-T control and status.
pub const GBCR: u32 = 9;
pub const GBSR: u32 = 10;

pub const BMCR_SPEED_1000: u16 = 1 << 6;
pub const BMCR_FULL: u16 = 1 << 8;
pub const BMCR_RESTART_AN: u16 = 1 << 9;
pub const BMCR_POWER_DOWN: u16 = 1 << 11;
pub const BMCR_AN_ENABLE: u16 = 1 << 12;
pub const BMCR_SPEED_100: u16 = 1 << 13;
/// The link bit latches low: a read after a loss of the link shows 0 once.
pub const BMSR_LINK: u16 = 1 << 2;
pub const BMSR_AN_DONE: u16 = 1 << 5;
pub const GBCR_1000_FULL: u16 = 1 << 9;
pub const GBCR_1000_HALF: u16 = 1 << 8;
pub const GBSR_PARTNER_1000_FULL: u16 = 1 << 11;
pub const GBSR_PARTNER_1000_HALF: u16 = 1 << 10;
pub const AN_100_FULL: u16 = 1 << 8;
pub const AN_100_HALF: u16 = 1 << 7;
pub const AN_10_FULL: u16 = 1 << 6;
pub const AN_10_HALF: u16 = 1 << 5;

/// The 32-bit identifier of the PHY from its two identifier registers.
pub fn id(id1: u16, id2: u16) -> u32 {
    u32::from(id1) << 16 | u32::from(id2)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Duplex {
    Half,
    Full,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    Down,
    Up { mbit: u16, duplex: Duplex },
}

/// The link from a read of the registers. `bmsr` is a read after the latch was cleared. With
/// auto-negotiation on, the speed is the best one both ends advertise (`gbcr`/`gbsr` for 1000,
/// `anar`/`anlpar` below); with it off, the forced speed of `bmcr`.
pub fn link(bmcr: u16, bmsr: u16, anar: u16, anlpar: u16, gbcr: u16, gbsr: u16) -> Link {
    if bmsr & BMSR_LINK == 0 {
        return Link::Down;
    }
    use Duplex::{Full, Half};
    let up = |mbit, duplex| Link::Up { mbit, duplex };
    if bmcr & BMCR_AN_ENABLE == 0 {
        let mbit = if bmcr & BMCR_SPEED_1000 != 0 {
            1000
        } else if bmcr & BMCR_SPEED_100 != 0 {
            100
        } else {
            10
        };
        return up(mbit, if bmcr & BMCR_FULL != 0 { Full } else { Half });
    }
    if bmsr & BMSR_AN_DONE == 0 {
        return Link::Down;
    }
    if gbcr & GBCR_1000_FULL != 0 && gbsr & GBSR_PARTNER_1000_FULL != 0 {
        return up(1000, Full);
    }
    if gbcr & GBCR_1000_HALF != 0 && gbsr & GBSR_PARTNER_1000_HALF != 0 {
        return up(1000, Half);
    }
    let common = anar & anlpar;
    for (bit, mbit, duplex) in [
        (AN_100_FULL, 100, Full),
        (AN_100_HALF, 100, Half),
        (AN_10_FULL, 10, Full),
        (AN_10_HALF, 10, Half),
    ] {
        if common & bit != 0 {
            return up(mbit, duplex);
        }
    }
    Link::Down
}

/// The words the console shows: `link down`, `link up 1000 full`.
pub fn describe(link: Link, out: &mut impl core::fmt::Write) {
    let _ = match link {
        Link::Down => write!(out, "link down"),
        Link::Up { mbit, duplex } => write!(
            out,
            "link up {mbit} {}",
            if duplex == Duplex::Full {
                "full"
            } else {
                "half"
            }
        ),
    };
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::string::String;

    const AN: u16 = BMCR_AN_ENABLE | BMCR_SPEED_1000 | BMCR_FULL;
    const UP: u16 = BMSR_LINK | BMSR_AN_DONE;

    #[test]
    fn the_identifier_joins_the_two_registers() {
        assert_eq!(id(0x600d, 0x84a2), 0x600d_84a2);
    }

    #[test]
    fn a_gigabit_partner_gives_1000_full() {
        let l = link(
            AN,
            UP,
            0x01e1,
            0x41e1,
            GBCR_1000_FULL,
            GBSR_PARTNER_1000_FULL,
        );
        assert_eq!(
            l,
            Link::Up {
                mbit: 1000,
                duplex: Duplex::Full
            }
        );
        let mut text = String::new();
        describe(l, &mut text);
        assert_eq!(text, "link up 1000 full");
    }

    #[test]
    fn a_partner_without_gigabit_gives_the_best_common_speed() {
        let l = link(AN, UP, 0x01e1, 0x0061, GBCR_1000_FULL, 0);
        assert_eq!(
            l,
            Link::Up {
                mbit: 10,
                duplex: Duplex::Full
            }
        );
        let l = link(AN, UP, 0x01e1, 0x0181, GBCR_1000_FULL, 0);
        assert_eq!(
            l,
            Link::Up {
                mbit: 100,
                duplex: Duplex::Full
            }
        );
    }

    #[test]
    fn no_link_bit_or_unfinished_negotiation_is_down() {
        assert_eq!(link(AN, BMSR_AN_DONE, 0, 0, 0, 0), Link::Down);
        assert_eq!(
            link(
                AN,
                BMSR_LINK,
                0x01e1,
                0x41e1,
                GBCR_1000_FULL,
                GBSR_PARTNER_1000_FULL
            ),
            Link::Down
        );
        let mut text = String::new();
        describe(Link::Down, &mut text);
        assert_eq!(text, "link down");
    }

    #[test]
    fn a_forced_speed_comes_from_the_control_register() {
        assert_eq!(
            link(BMCR_SPEED_100 | BMCR_FULL, BMSR_LINK, 0, 0, 0, 0),
            Link::Up {
                mbit: 100,
                duplex: Duplex::Full
            }
        );
        assert_eq!(
            link(0, BMSR_LINK, 0, 0, 0, 0),
            Link::Up {
                mbit: 10,
                duplex: Duplex::Half
            }
        );
    }
}
