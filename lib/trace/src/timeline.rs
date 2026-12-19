// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Single-writer streams for a deadline snapshot. The mapping fixes
//! the thread role: switch, stack zero, stack one.

use core::sync::atomic::{
    AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};

pub const SLOTS: usize = 4096;
pub const STREAMS: usize = 3;
pub const BEGIN: u8 = 19;
pub const END: u8 = 20;
pub const BYTES: u64 = core::mem::size_of::<Streams>().next_multiple_of(4096) as u64;
pub const AT: usize = 0x14_0000_0000;
pub const GATE: usize = AT + BYTES as usize;
pub const LIMIT: usize = 28 * 1024;
pub const EVENT: usize = 12;

/// Two little-endian 48-bit fields: ticks since arming, then CPU/point/key.
pub fn pack([tick, data]: [u64; 2], arm: u64) -> Option<[u8; EVENT]> {
    let elapsed = tick.checked_sub(arm)?;
    if (elapsed | data) >> 48 != 0 {
        return None;
    }
    let mut pair = [0; EVENT];
    pair[..6].copy_from_slice(&elapsed.to_le_bytes()[..6]);
    pair[6..].copy_from_slice(&data.to_le_bytes()[..6]);
    Some(pair)
}

#[repr(C)]
pub struct Streams {
    pub epoch: AtomicU64,
    pub rings: [Ring; STREAMS],
}

#[repr(C)]
pub struct Ring {
    pub head: AtomicU64,
    slots: [[AtomicU64; 2]; SLOTS],
}

impl Ring {
    pub fn point(&self, stop: &AtomicU64, tick: u64, id: u8, key: u32) {
        if tick >= stop.load(Acquire) {
            return;
        }
        let n = self.head.load(Relaxed);
        self.head.store(n.wrapping_add(1), Release);
        let slot = &self.slots[n as usize % SLOTS];
        slot[0].store(tick, Relaxed);
        slot[1].store((u64::from(id) << 32) | u64::from(key), Release);
    }

    pub fn read(&self, n: u64) -> [u64; 2] {
        let slot = &self.slots[n as usize % SLOTS];
        let packed = slot[1].load(Acquire);
        [slot[0].load(Relaxed), packed]
    }
}
