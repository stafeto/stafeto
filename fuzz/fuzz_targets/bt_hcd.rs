// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The check of a firmware file of the Bluetooth chip (`lib/bthci::hcd`) over any bytes. The
//! seed is made up by hand; no real file is used.
//!
//! No panic. A file that is accepted holds writes and one start, the start last, fills the
//! length it reports, and only zeros follow it. With no sum known, no file is accepted.

#![no_main]

use bthci::hcd::{LAUNCH, MAX, Sums, WRITE, accept};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut copy = vec![0; data.len()];
    assert!(
        accept(data, &mut copy, Sums::Known(&[])).is_err(),
        "a file of an unknown sum was taken"
    );
    let Ok(firmware) = accept(data, &mut copy, Sums::Any) else {
        return;
    };
    assert!(data.len() <= MAX);
    let mut total = 0;
    let mut last = 0;
    for record in firmware.records() {
        assert_ne!(last, LAUNCH);
        assert!(record.opcode == WRITE || record.opcode == LAUNCH);
        total += 3 + record.params.len();
        last = record.opcode;
    }
    assert_eq!(last, LAUNCH);
    assert_eq!(total, firmware.len());
    assert!(data[total..].iter().all(|&b| b == 0), "a tail was taken");
});
