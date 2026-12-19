// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use core::sync::atomic::{AtomicU64, Ordering};
use rt::{abi::Access, handle::Memory, startup::Startup, sys};
use trace::timeline::{AT, BYTES, GATE, Streams};

pub fn install(start: &mut Startup) -> bool {
    for (name, at, size, access) in [
        ("tl-ring", AT, BYTES, Access::ReadWrite),
        ("tl-gate", GATE, 4096, Access::Read),
    ] {
        let Ok(mem) = start.take::<Memory>(name) else {
            return false;
        };
        if sys::mem_map(&start.process, &mem, 0, size, at, access).is_err() {
            return false;
        }
    }
    // SAFETY: the mapping lives through process exit.
    unsafe { &*(AT as *const Streams) }
        .epoch
        .fetch_add(1, Ordering::Release);
    true
}

pub fn point(index: usize, tick: u64, id: u8, key: u32) {
    // SAFETY: ENA maps both objects before it starts its threads.
    let (rings, gate) = unsafe { (&*(AT as *const Streams), &*(GATE as *const AtomicU64)) };
    if let Some(ring) = rings.rings.get(index) {
        ring.point(gate, tick, id, key);
    }
}
