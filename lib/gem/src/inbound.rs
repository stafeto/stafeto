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

/// What the window held before it was opened, restored by `close`.
pub struct Window<B: Bridge> {
    bridge: B,
    saved: Option<[u32; 4]>,
}

impl<B: Bridge> Window<B> {
    pub fn new(bridge: B) -> Window<B> {
        Window {
            bridge,
            saved: None,
        }
    }

    pub fn is_open(&self) -> bool {
        self.saved.is_some()
    }

    pub fn bridge(&self) -> &B {
        &self.bridge
    }
}

impl<B: Bridge> Inbound for Window<B> {
    /// Opens the window: the CPU side first (physical base 0, enabled), then the PCI side, whose
    /// low word with the size is written last, so that the window is never half made.
    fn open(&mut self) {
        if self.saved.is_some() {
            return;
        }
        self.saved = Some([
            self.bridge.read(BAR_LO),
            self.bridge.read(BAR_HI),
            self.bridge.read(REMAP_LO),
            self.bridge.read(REMAP_HI),
        ]);
        self.bridge.write(REMAP_HI, 0);
        self.bridge.write(REMAP_LO, REMAP_EN);
        self.bridge.write(BAR_HI, (PCI_BASE >> 32) as u32);
        self.bridge
            .write(BAR_LO, (PCI_BASE as u32 & !0x1f) | SIZE_FIELD);
    }

    /// Closes it: the PCI side first (size back to what it was), then the CPU side.
    fn close(&mut self) {
        let Some(saved) = self.saved.take() else {
            return;
        };
        self.bridge.write(BAR_LO, saved[0]);
        self.bridge.write(BAR_HI, saved[1]);
        self.bridge.write(REMAP_LO, saved[2]);
        self.bridge.write(REMAP_HI, saved[3]);
    }
}
