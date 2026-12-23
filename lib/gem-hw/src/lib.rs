// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The controller of `gem` as the board has it (stafeto#1230): registers and the bridge's window through `rt::mmio`,
//! the rings (uncached memory) through volatile accesses and the buffers (cached) through the
//! cache maintenance of `rt::dma`.

#![no_std]

use gem::Bus;
use gem::inbound::Bridge;
use gem::ring::{BUFFER_LEN, Mem};

/// The registers of the controller: a window mapped at `va`.
pub struct Regs {
    va: usize,
    len: usize,
}

impl Regs {
    /// # Safety
    ///
    /// `va` is the start of `len` bytes of device window the process maps read and write.
    pub unsafe fn new(va: usize, len: usize) -> Regs {
        Regs { va, len }
    }
}

/// A wait of `us` microseconds of the counter, yielding to threads of the same level.
pub fn pause(us: u32) {
    let until = rt::time::now() + rt::time::frequency() * u64::from(us) / 1_000_000;
    while rt::time::now() < until {
        let _ = rt::sys::yield_now();
    }
}

impl Bus for Regs {
    fn read(&self, offset: usize) -> u32 {
        assert!(offset.is_multiple_of(4) && offset + 4 <= self.len);
        // SAFETY: `new`'s promise and the assert.
        unsafe { rt::mmio::read32(self.va + offset) }
    }

    fn write(&mut self, offset: usize, value: u32) {
        assert!(offset.is_multiple_of(4) && offset + 4 <= self.len);
        // SAFETY: as for `read`.
        unsafe { rt::mmio::write32(self.va + offset, value) }
    }

    fn pause_us(&self, us: u32) {
        pause(us);
    }
}

/// The registers of the bridge from 0x4000 of its block: `va` maps that offset.
pub struct BridgeRegs {
    va: usize,
    len: usize,
}

const BRIDGE_BASE: usize = 0x4000;

impl BridgeRegs {
    /// # Safety
    ///
    /// `va` is the start of `len` bytes of the bridge's block from offset 0x4000, mapped read and
    /// write as device memory.
    pub unsafe fn new(va: usize, len: usize) -> BridgeRegs {
        BridgeRegs { va, len }
    }
}

impl Bridge for BridgeRegs {
    fn read(&self, offset: usize) -> u32 {
        let at = offset - BRIDGE_BASE;
        assert!(at.is_multiple_of(4) && at + 4 <= self.len);
        // SAFETY: `new`'s promise and the assert.
        unsafe { rt::mmio::read32(self.va + at) }
    }

    fn write(&mut self, offset: usize, value: u32) {
        let at = offset - BRIDGE_BASE;
        assert!(at.is_multiple_of(4) && at + 4 <= self.len);
        // SAFETY: as for `read`.
        unsafe { rt::mmio::write32(self.va + at, value) }
    }
}

/// The rings' object (mapped uncached at `ring`) and the buffers' object (cached, at `net`).
pub struct HwMem {
    ring: usize,
    net: usize,
}

impl HwMem {
    /// # Safety
    ///
    /// `ring` maps the object of the rings (`ring::OBJECT_BYTES`, uncached) and `net` the object
    /// of the buffers (512 of `BUFFER_LEN`, cached), both read and write, for as long as the
    /// value lives.
    pub unsafe fn new(ring: usize, net: usize) -> HwMem {
        HwMem { ring, net }
    }

    /// The address of buffer `n` in this process.
    pub fn buffer(&self, n: u16) -> usize {
        self.net + n as usize * BUFFER_LEN
    }
}

impl Mem for HwMem {
    fn read(&mut self, at: usize) -> u32 {
        assert!(at.is_multiple_of(4) && at < gem::ring::OBJECT_BYTES);
        // SAFETY: `at` is a word of the object of the rings (`new`).
        unsafe { core::ptr::read_volatile((self.ring + at) as *const u32) }
    }

    fn write(&mut self, at: usize, value: u32) {
        assert!(at.is_multiple_of(4) && at < gem::ring::OBJECT_BYTES);
        // SAFETY: as for `read`.
        unsafe { core::ptr::write_volatile((self.ring + at) as *mut u32, value) }
    }

    fn wmb(&mut self) {
        rt::dma::wmb();
    }

    fn rmb(&mut self) {
        rt::dma::rmb();
    }

    fn clean(&mut self, n: u16, from: usize, len: usize) {
        rt::dma::clean(self.buffer(n) + from, len);
    }

    fn clean_invalidate(&mut self, n: u16, from: usize, len: usize) {
        rt::dma::clean_invalidate(self.buffer(n) + from, len);
    }
}
