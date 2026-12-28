// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The register window of the controller. Every access is 32 bits wide and goes through the
//! accessors of `rt`, so that the way the system reads a device register reaches this driver.

/// The registers of one slot mapped at `va`.
#[derive(Clone, Copy, Debug)]
pub struct Window {
    va: usize,
}

impl Window {
    /// # Safety
    ///
    /// `va` is the start of `regs::WINDOW` bytes of device window the process maps read and
    /// write, for as long as the value is used.
    pub const unsafe fn new(va: usize) -> Window {
        Window { va }
    }

    pub fn read32(&self, offset: u32) -> u32 {
        assert!(offset < crate::regs::WINDOW && offset.is_multiple_of(4));
        // SAFETY: a register of the window (`new`'s promise and the assert).
        unsafe { rt::mmio::read32(self.va + offset as usize) }
    }

    pub fn write32(&self, offset: u32, value: u32) {
        assert!(offset < crate::regs::WINDOW && offset.is_multiple_of(4));
        // SAFETY: as for `read32`.
        unsafe { rt::mmio::write32(self.va + offset as usize, value) }
    }
}
