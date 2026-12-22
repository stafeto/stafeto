// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `EFI_TCG2_PROTOCOL.SubmitCommand` as the way to the TPM for the probe and the identity of the
//! VPN image (`tpm-wire`).

use tpm_wire::probe::Tpm;
use uefi::proto::tcg::v2::Tcg;

pub struct Protocol<'a>(pub &'a mut Tcg);

impl Tpm for Protocol<'_> {
    fn submit(&mut self, command: &[u8], answer: &mut [u8]) -> Result<(), u64> {
        self.0
            .submit_command(command, answer)
            .map_err(|e| e.status().0 as u64)
    }

    fn pause(&mut self, millis: u32) {
        uefi::boot::stall(core::time::Duration::from_millis(u64::from(millis)));
    }
}
