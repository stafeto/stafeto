// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The breakpoints of the process, as words changed in private copies of its
//! pages. A page with a breakpoint has a slot of the copy object; the last
//! breakpoint to leave it gives the page back. A program that unmaps or
//! protects such a page takes the copy away (the kernel does), which the
//! table finds out on its next use of the page.

use crate::{Kernel, PAGE};
use abi::{DEBUG_COPIES, DEBUG_MEMORY_MAX, Error};
use gdbproto::arm::BRK;

const WORDS: usize = PAGE as usize / 4;

#[derive(Clone, Copy)]
struct Slot {
    page: u64,
    /// One bit for each word of the page that holds a breakpoint. All zero
    /// marks a free slot.
    set: [u64; WORDS / 64],
}

impl Slot {
    const FREE: Slot = Slot {
        page: 0,
        set: [0; WORDS / 64],
    };

    fn used(&self) -> bool {
        self.set.iter().any(|&w| w != 0)
    }

    fn has(&self, word: usize) -> bool {
        self.set[word / 64] & (1 << (word % 64)) != 0
    }

    fn put(&mut self, word: usize, on: bool) {
        let bit = 1 << (word % 64);
        if on {
            self.set[word / 64] |= bit;
        } else {
            self.set[word / 64] &= !bit;
        }
    }
}

pub struct Pages {
    slots: [Slot; DEBUG_COPIES],
}

fn split(address: u64) -> Result<(u64, usize), Error> {
    if !address.is_multiple_of(4) {
        return Err(Error::InvalidArgs);
    }
    let page = address & !(PAGE - 1);
    Ok((page, ((address - page) / 4) as usize))
}

fn word(copy: &[u8; PAGE as usize], at: usize) -> u32 {
    let mut bytes = [0; 4];
    bytes.copy_from_slice(&copy[at * 4..at * 4 + 4]);
    u32::from_le_bytes(bytes)
}

fn set_word(copy: &mut [u8; PAGE as usize], at: usize, value: u32) {
    copy[at * 4..at * 4 + 4].copy_from_slice(&value.to_le_bytes());
}

impl Default for Pages {
    fn default() -> Self {
        Self::new()
    }
}

impl Pages {
    pub const fn new() -> Self {
        Self {
            slots: [Slot::FREE; DEBUG_COPIES],
        }
    }

    /// The slot of `page`, if the process still shows its copy: every word
    /// with a breakpoint reads as `BRK`. A slot whose copy is gone is freed.
    fn shown<K: Kernel>(&mut self, kernel: &mut K, page: u64) -> Option<usize> {
        let index = self.slots.iter().position(|s| s.used() && s.page == page)?;
        let slot = self.slots[index];
        for at in (0..WORDS).filter(|&at| slot.has(at)) {
            let mut bytes = [0; 4];
            let read = kernel.read(page + at as u64 * 4, &mut bytes);
            if read.is_err() || u32::from_le_bytes(bytes) != BRK {
                self.slots[index] = Slot::FREE;
                return None;
            }
        }
        Some(index)
    }

    /// Puts a breakpoint at `address` and returns the word it covers.
    pub fn insert<K: Kernel>(&mut self, kernel: &mut K, address: u64) -> Result<u32, Error> {
        let (page, at) = split(address)?;
        if let Some(index) = self.shown(kernel, page) {
            let original = word(kernel.copy(index), at);
            set_word(kernel.copy(index), at, BRK);
            // PATCH of a page shown already makes the CPUs see the new word.
            if let Err(error) = kernel.patch(page, index) {
                set_word(kernel.copy(index), at, original);
                return Err(error);
            }
            self.slots[index].put(at, true);
            return Ok(original);
        }
        let index = self
            .slots
            .iter()
            .position(|s| !s.used())
            .ok_or(Error::NoMemory)?;
        let mut piece = [0; DEBUG_MEMORY_MAX];
        for offset in (0..PAGE as usize).step_by(DEBUG_MEMORY_MAX) {
            kernel.read(page + offset as u64, &mut piece)?;
            kernel.copy(index)[offset..offset + DEBUG_MEMORY_MAX].copy_from_slice(&piece);
        }
        let original = word(kernel.copy(index), at);
        set_word(kernel.copy(index), at, BRK);
        kernel.patch(page, index)?;
        self.slots[index].page = page;
        self.slots[index].put(at, true);
        Ok(original)
    }

    /// Takes the breakpoint at `address` away, whose word was `original`.
    /// One that went with its page counts as removed.
    pub fn remove<K: Kernel>(
        &mut self,
        kernel: &mut K,
        address: u64,
        original: u32,
    ) -> Result<(), Error> {
        let (page, at) = split(address)?;
        let Some(index) = self.shown(kernel, page) else {
            return Ok(());
        };
        if !self.slots[index].has(at) {
            return Ok(());
        }
        set_word(kernel.copy(index), at, original);
        let mut left = self.slots[index];
        left.put(at, false);
        let done = if left.used() {
            kernel.patch(page, index)
        } else {
            kernel.unpatch(page)
        };
        if let Err(error) = done {
            set_word(kernel.copy(index), at, BRK);
            return Err(error);
        }
        self.slots[index] = left;
        Ok(())
    }
}
