// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What an SD card says about itself (`sdhci::card`). The input: the four words of the response
//! with the card's size register, the configuration register (8 bytes), the status block of the
//! function switch (64 bytes) and a page of the extension registers (512 bytes), short parts
//! filled with zeros.

#![no_main]

use libfuzzer_sys::fuzz_target;
use sdhci::card::{self, Scr, Switch};

fn take<const N: usize>(data: &mut &[u8]) -> [u8; N] {
    let mut out = [0; N];
    let n = data.len().min(N);
    out[..n].copy_from_slice(&data[..n]);
    *data = &data[n..];
    out
}

fuzz_target!(|data: &[u8]| {
    let mut data = data;
    let response: [u8; 16] = take(&mut data);
    let words = core::array::from_fn(|i| {
        u32::from_le_bytes(response[4 * i..4 * i + 4].try_into().expect("four bytes"))
    });
    if let Some(sectors) = card::csd_sectors(words) {
        assert!(sectors >= 1024 && sectors % 1024 == 0 && sectors <= 1 << 32);
    }
    let _ = Scr::parse(&take(&mut data));
    let _ = Switch::parse(&take(&mut data));
    let page: [u8; 512] = take(&mut data);
    if let Some((function, address)) = card::find_function(&page, card::SFC_PERFORMANCE) {
        assert!(function < 16 && address < 1 << 17);
        let argument = card::read_extension(function, address, 1);
        assert_eq!(argument >> 27, function);
    }
});
