// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Which die of the BCM2712 the board has, for the power service of its radio chip
//! (`table::RADIO_SERVICE`): the registers of the pins of D0 lie elsewhere than those of C0,
//! and the device tree of the firmware names the block.

use kboot::fdt::{Event, Fdt};

/// The `compatible` of the pin block of a D0.
const D0: &[u8] = b"brcm,bcm2712d0-pinctrl";

/// Whether a node of `tree` is the pin block of a D0. False for a tree that does not parse.
pub fn d0(tree: &[u8]) -> bool {
    let Ok(fdt) = Fdt::new(tree) else {
        return false;
    };
    let mut found = false;
    let walked = fdt.walk(|event| {
        if let Event::Prop { name, value } = event {
            found |= name == "compatible" && value.split(|&b| b == 0).any(|one| one == D0);
        }
    });
    walked.is_ok() && found
}

#[cfg(test)]
mod tests {
    use super::*;
    use kboot::fdt::Builder;

    fn tree(compatible: &[u8]) -> Vec<u8> {
        Builder::new()
            .begin("")
            .begin("pinctrl@7d504100")
            .prop("compatible", compatible)
            .end()
            .end()
            .finish()
    }

    #[test]
    fn the_die_is_named_by_the_pin_block() {
        assert!(d0(&tree(b"brcm,bcm2712d0-pinctrl\0")));
        assert!(d0(&tree(b"x\0brcm,bcm2712d0-pinctrl\0")));
        assert!(!d0(&tree(
            b"brcm,bcm2712c0-pinctrl\0brcm,bcm2712-pinctrl\0"
        )));
        assert!(!d0(&tree(b"brcm,bcm2712d0-pinctrl-aon\0")));
        assert!(!d0(b""));
    }
}
