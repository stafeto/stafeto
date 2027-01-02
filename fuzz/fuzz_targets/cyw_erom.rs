// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! Any words as the list of the cores of the Wi-Fi chip and as the banks of its memory: no
//! panic, every address inside the chip's bus, the needed cores there, and a memory within
//! its limit.

#![no_main]

use cyw::erom::{self, BUS, CORE_ARM_CR4, CORE_SDIO, CORES, MEMORY_MAX};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let word = |n: usize| {
        data.get(4 * n..4 * n + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    if let Some(first) = word(0) {
        let _ = erom::chip(first);
        if let Ok(size) = erom::memory_size(first, |bank| word(1 + bank as usize)) {
            assert!(size > 0 && size <= MEMORY_MAX);
        }
    }
    if let Ok(cores) = erom::scan(word) {
        assert!(cores.list().len() <= CORES);
        for id in [CORE_SDIO, CORE_ARM_CR4] {
            let core = cores.find(id).unwrap();
            assert!(core.base != 0 && core.wrapper != 0);
        }
        for core in cores.list() {
            for address in [core.base, core.wrapper] {
                assert!(
                    address == 0 || BUS.contains(&address),
                    "a core outside the bus"
                );
            }
        }
    }
});
