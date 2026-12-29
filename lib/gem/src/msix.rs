// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The interrupt of the Ethernet controller as the RP1 passes it on (RP1 Peripherals, section
//! 6.2; OpenBSD rpone.c, ISC, for the registers): input 6 of the RP1 has the MSI-X vector 6 and
//! the register `MSIX_CFG_6` in the page 0x10_8000 of BAR1. The RP1 sends the message when the
//! line of the input rises and, with `IACK_EN`, again after an `IACK` while the line is still up.
//! Without the `IACK` no further message comes.

/// The input of the RP1 the controller's interrupt line drives, and its MSI-X vector.
pub const INPUT: u32 = 6;
/// The page of BAR1 with the registers `MSIX_CFG_n`.
pub const PAGE: u32 = 0x10_8000;
/// `MSIX_CFG_6` in that page, and its aliases that set and clear bits.
pub const CFG: usize = 0x008 + 4 * INPUT as usize;
pub const CFG_SET: usize = CFG + 0x800;
pub const CFG_CLR: usize = CFG + 0xc00;
/// The input the pins of bank 0 drive (`services/gpio`), and its vector.
pub const PINS_INPUT: u32 = 0;
pub const fn cfg(input: u32) -> usize {
    0x008 + 4 * input as usize
}
/// The aliases of `MSIX_CFG_n` in the page that set and clear bits.
pub const fn cfg_set(input: u32) -> usize {
    0x808 + 4 * input as usize
}
pub const fn cfg_clr(input: u32) -> usize {
    0xc08 + 4 * input as usize
}
pub const ENABLE: u32 = 1 << 0;
/// Sends a message as if the line rose, while it is set.
pub const TEST: u32 = 1 << 1;
/// Acknowledges the last message.
pub const IACK: u32 = 1 << 2;
pub const IACK_EN: u32 = 1 << 3;

/// Makes the vector's messages flow for a new owner of the line. A stop clears `ENABLE`, and an
/// owner that ended between a message and its `IACK` left the RP1 waiting for it, after which no
/// message comes.
pub fn open(bus: &mut impl crate::Bus) {
    if cfg!(feature = "break-msix-not-opened") {
        return;
    }
    bus.write(CFG_SET, ENABLE | IACK_EN);
    bus.write(CFG_SET, IACK);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Bus;

    /// `MSIX_CFG_6` as the RP1 treats it: a message goes out when the line is enabled, up and no
    /// message waits for its `IACK`.
    #[derive(Default)]
    struct Vector {
        cfg: u32,
        waits: bool,
        messages: u32,
    }

    impl Vector {
        fn send(&mut self) {
            if self.cfg & (ENABLE | TEST) == ENABLE | TEST && !self.waits {
                self.messages += 1;
                self.waits = self.cfg & IACK_EN != 0;
            }
        }
    }

    impl Bus for Vector {
        fn read(&self, _: usize) -> u32 {
            self.cfg
        }
        fn write(&mut self, offset: usize, value: u32) {
            match offset {
                CFG_SET => {
                    if value & IACK != 0 {
                        self.waits = false;
                    }
                    self.cfg |= value & !IACK;
                    self.send();
                }
                CFG_CLR => self.cfg &= !value,
                _ => panic!("{offset:#x}"),
            }
        }
        fn pause_us(&self, _: u32) {}
    }

    #[test]
    fn a_new_owner_gets_messages_after_a_stop_and_a_lost_acknowledgement() {
        // What the service `rp1` set, one message not acknowledged, then init's stop.
        let mut v = Vector {
            cfg: ENABLE | IACK_EN,
            waits: true,
            messages: 0,
        };
        v.write(CFG_CLR, ENABLE);
        open(&mut v);
        v.write(CFG_SET, TEST);
        assert_eq!(v.messages, 1);
    }
}
