// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The answers of a TPM as the probe build of the EFI loader parses them (`tpm-wire`). The input
//! is the answer itself: every parser reads it as an answer to every command, and the whole
//! probe runs against a TPM whose every answer is the input.
//!
//! No panic, no read past the input. A slice a parser returns lies inside the input.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tpm_wire::probe::{self, Tpm};
use tpm_wire::{
    HEADER, parse_commands, parse_digest, parse_properties, parse_response,
};

struct Echo<'a>(&'a [u8]);

impl Tpm for Echo<'_> {
    fn submit(&mut self, _command: &[u8], answer: &mut [u8]) -> Result<(), u64> {
        let n = self.0.len().min(answer.len());
        answer[..n].copy_from_slice(&self.0[..n]);
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = parse_response(data) {
        assert!(r.body.len() + HEADER <= data.len());
        for handles in 0..4 {
            if let Ok(p) = r.params(handles) {
                assert!(p.len() <= r.body.len());
                let mut pairs = [(0, 0); 8];
                let _ = parse_properties(p, &mut pairs);
                let mut list = [0u16; 8];
                let _ = parse_commands(p, &mut list);
                let _ = tpm_wire::parse_clock(p);
                if let Ok(d) = parse_digest(p, 32) {
                    assert!(d.len() <= 32);
                }
            }
        }
        let _ = r.handle();
    }
    let _ = probe::run(&mut Echo(data), &mut |_| {});
});
