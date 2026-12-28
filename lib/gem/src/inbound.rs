// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The inbound window of the PCIe bridge of the BCM2712: what the RP1's controller reaches in
//! memory. The standard window (the one of the board's device tree, `dma-ranges`) maps PCI
//! addresses 0x10_0000_0000 and up to physical addresses from 0, 64 GiB: every byte of RAM. The
//! window has no narrower form here: a controller that is wrong reaches the kernel, the programs
//! and the firmware's memory while the window is open.
//!
//! Register layout and size field: OpenBSD bcm2711_pcie.c (ISC), `bcmpcie_setup_inbound`: window
//! `i` has its PCI base and size at 0x402c + 8 i (low word: the base's low bits and the size
//! field in bits 4:0; high word: the base's upper 32 bits) and its CPU side at 0x40ac + 8 i (low
//! word: the physical base with bit 0 as the enable; high word). A size of 2^s bytes has the
//! field s - 15 for s from 16 to 36.

/// The registers of the bridge, by offset in its block.
pub trait Bridge {
    fn read(&self, offset: usize) -> u32;
    fn write(&mut self, offset: usize, value: u32);
}

/// The bridge's registers that say whether the RP1 can be touched: the state of the PCIe link and
/// the CPU base of the outbound window (OpenBSD bcm2711_pcie.c, ISC).
pub const PCIE_STATUS: usize = 0x4068;
pub const WIN0_BASE_LIMIT: usize = 0x4070;
pub const WIN0_BASE_HI: usize = 0x4080;
pub const STATUS_PHYLINKUP: u32 = 1 << 4;
pub const STATUS_DL_ACTIVE: u32 = 1 << 5;
/// Where the firmware puts the RP1 for the CPU: the base of the addresses the drivers map.
pub const CPU_BASE: u64 = 0x1c_0000_0000;

/// Why the RP1 must not be touched: an access to it can end in an SError, which stops the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unreachable {
    /// The status of the link without both of its bits.
    LinkDown(u32),
    /// The CPU base of the outbound window.
    WrongWindow(u64),
    /// The firmware's window for the USB controllers is still open (stafeto#1731).
    #[cfg(feature = "usb-window-check")]
    UsbFirmwareWindowOpen,
}

/// Whether the RP1 is behind a link that is up and at the address the windows of the drivers
/// have. Reads the bridge only; all ones (a bridge in reset) is refused by the base.
pub fn reachable(bridge: &impl Bridge) -> Result<(), Unreachable> {
    let status = bridge.read(PCIE_STATUS);
    let up = STATUS_PHYLINKUP | STATUS_DL_ACTIVE;
    if status & up != up && !cfg!(feature = "break-link-unchecked") {
        return Err(Unreachable::LinkDown(status));
    }
    let base_limit = bridge.read(WIN0_BASE_LIMIT);
    let base = u64::from(base_limit & 0xfff0) << 16 | u64::from(bridge.read(WIN0_BASE_HI)) << 32;
    if base != CPU_BASE && !cfg!(feature = "break-link-unchecked") {
        return Err(Unreachable::WrongWindow(base));
    }
    #[cfg(feature = "usb-window-check")]
    if usb_firmware_window_open(bridge) {
        return Err(Unreachable::UsbFirmwareWindowOpen);
    }
    Ok(())
}

/// The window that is opened and closed: the bring-up asks for it once the rings are complete.
pub trait Inbound {
    fn open(&mut self);
    fn close(&mut self);
}

/// The window the standard map uses: the first of the three.
pub const INDEX: usize = 0;
pub const BAR_LO: usize = 0x402c + 8 * INDEX;
pub const BAR_HI: usize = BAR_LO + 4;
pub const REMAP_LO: usize = 0x40ac + 8 * INDEX;
pub const REMAP_HI: usize = REMAP_LO + 4;
pub const REMAP_EN: u32 = 1;
/// The PCI address of physical address 0, and the size field of 64 GiB (2^36).
pub const PCI_BASE: u64 = 0x10_0000_0000;
pub const SIZE_FIELD: u32 = 36 - 15;

/// The window of one driver. What the registers held before it was opened is never put back: it
/// may be the open window of an instance that died, and `close` must end with a closed one.
pub struct Window<B: Bridge> {
    bridge: B,
    open: bool,
}

impl<B: Bridge> Window<B> {
    pub fn new(bridge: B) -> Window<B> {
        Window {
            bridge,
            open: false,
        }
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    pub fn bridge(&self) -> &B {
        &self.bridge
    }
}

impl<B: Bridge> Inbound for Window<B> {
    /// Opens the window: the CPU side first (physical base 0, enabled), then the PCI side, whose
    /// low word with the size is written last, so that the window is never half made.
    fn open(&mut self) {
        if self.open {
            return;
        }
        self.open = true;
        self.bridge.write(REMAP_HI, 0);
        self.bridge.write(REMAP_LO, REMAP_EN);
        self.bridge.write(BAR_HI, (PCI_BASE >> 32) as u32);
        self.bridge
            .write(BAR_LO, (PCI_BASE as u32 & !0x1f) | SIZE_FIELD);
    }

    /// Closes it: the PCI side first (size 0), then the CPU side (not enabled), each read back so
    /// that the write has arrived when the call returns.
    fn close(&mut self) {
        self.bridge.write(BAR_LO, 0);
        let _ = self.bridge.read(BAR_LO);
        self.bridge.write(REMAP_LO, 0);
        let _ = self.bridge.read(REMAP_LO);
        self.open = false;
    }
}

/// Inbound window 1, which the firmware opens for the RP1's USB controllers (stafeto#1731):
/// `services/rp1` shuts it, and `netd` looks at it before it opens window 0.
pub const WIN1_BAR_LO: usize = 0x402c + 8;
pub const WIN1_BAR_HI: usize = WIN1_BAR_LO + 4;
pub const WIN1_REMAP_LO: usize = 0x40ac + 8;
pub const WIN1_REMAP_HI: usize = WIN1_REMAP_LO + 4;

/// The end of the PCI addresses of window 0 (64 GiB from [`PCI_BASE`]).
const OWN_END: u64 = PCI_BASE + (1 << 36);

// A window of the firmware based below 4 GiB cannot reach the addresses of window 0: its base is
// aligned to its size, and the largest size is 64 GiB.
const _: () = assert!(PCI_BASE >= 1 << 36);

/// The size of an inbound window from the size field of its low word (0 when it is off).
pub fn window_size(low: u32) -> u64 {
    match low & 0x1f {
        code @ 0x1c..=0x1f => 1 << (12 + u64::from(code) - 0x1c),
        code @ 1..=21 => 1 << (15 + u64::from(code)),
        _ => 0,
    }
}

/// Whether window 1 is open with a PCI base below the end of window 0's addresses: the firmware's
/// window, still there. A window above them (the USB driver's, at 0x20_0000_0000, when there is
/// one) is its owner's.
pub fn usb_firmware_window_open(bridge: &impl Bridge) -> bool {
    let low = bridge.read(WIN1_BAR_LO);
    if cfg!(feature = "break-usb-window-unseen") || window_size(low) == 0 {
        return false;
    }
    u64::from(low & !0x1f) | u64::from(bridge.read(WIN1_BAR_HI)) << 32 < OWN_END
}

#[cfg(test)]
mod usb_window_tests {
    use super::*;

    /// A bridge with a link and window 1 of the two words of its PCI side.
    struct Words(u32, u32);

    impl Bridge for Words {
        fn read(&self, offset: usize) -> u32 {
            match offset {
                PCIE_STATUS => STATUS_PHYLINKUP | STATUS_DL_ACTIVE,
                WIN0_BASE_HI => (CPU_BASE >> 32) as u32,
                WIN1_BAR_LO => self.0,
                WIN1_BAR_HI => self.1,
                _ => 0,
            }
        }

        fn write(&mut self, _: usize, _: u32) {
            unreachable!("the check reads only");
        }
    }

    #[test]
    fn the_firmwares_window_is_seen_while_it_is_open() {
        assert!(
            usb_firmware_window_open(&Words(0x3b00_0008, 0)),
            "the open window was not seen"
        );
        assert!(!usb_firmware_window_open(&Words(0, 0)), "a shut window");
        assert!(
            !usb_firmware_window_open(&Words(8, 0x20)),
            "the USB driver's window"
        );
    }

    #[test]
    fn no_window_based_below_4_gib_reaches_the_addresses_of_window_0() {
        for code in 0..32 {
            let size = window_size(code);
            if size == 0 {
                continue;
            }
            // The highest base below 4 GiB that is aligned to the size.
            let top = ((1u64 << 32) - 1) / size * size;
            assert!(top + size <= PCI_BASE, "size {size:#x}");
        }
    }

    #[cfg(feature = "usb-window-check")]
    #[test]
    fn an_rp1_with_the_firmwares_window_open_is_out_of_reach() {
        assert_eq!(reachable(&Words(0, 0)), Ok(()));
        assert_eq!(
            reachable(&Words(0x3b00_0008, 0)),
            Err(Unreachable::UsbFirmwareWindowOpen)
        );
    }
}
