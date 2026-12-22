// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The `tpm-probe` build only: looks for `EFI_TCG2_PROTOCOL`, asks the TPM what it is, tries
//! `GetRandom` and the derivation of the server identity, and says the results (stafeto-design
//! tasks/2026-12-22-vpn-keys-decision.md, section 1). The commands and the parsing are in the
//! host-tested crate `tpm-wire`. Nothing here prints a secret, a random byte or a key: the one
//! derived value that is said is a hash of a public key. No TPM, a TPM that fails and a TPM that
//! answers with errors each end in a line, and the boot goes on.

use alloc::format;
use tpm_wire::probe::{self, Tpm};
use uefi::boot;
use uefi::proto::tcg::v2::Tcg;

/// `SubmitCommand` of the protocol as the way to the TPM.
struct Protocol<'a>(&'a mut Tcg);

impl Tpm for Protocol<'_> {
    fn submit(&mut self, command: &[u8], answer: &mut [u8]) -> Result<(), u64> {
        self.0
            .submit_command(command, answer)
            .map_err(|e| e.status().0 as u64)
    }
}

/// The probe, to be called while the boot services run.
pub fn probe() {
    let say = |text: &str| crate::say(text);
    let handle = match boot::get_handle_for_protocol::<Tcg>() {
        Ok(handle) => handle,
        Err(e) => {
            say(&format!(
                "efi-loader: tpm: no EFI_TCG2_PROTOCOL ({:?}): the boot goes on without a TPM\n",
                e.status()
            ));
            return;
        }
    };
    let mut tcg = match boot::open_protocol_exclusive::<Tcg>(handle) {
        Ok(tcg) => tcg,
        Err(e) => {
            say(&format!(
                "efi-loader: tpm: EFI_TCG2_PROTOCOL found but not opened ({:?})\n",
                e.status()
            ));
            return;
        }
    };
    say("efi-loader: tpm: EFI_TCG2_PROTOCOL found\n");
    match tcg.get_capability() {
        Ok(c) => {
            say(&format!(
                "efi-loader: tpm: protocol {}.{}, tpm present {}, manufacturer id {:#x}, max command {} response {}, hash algorithms {:#x}, active banks {:#x}\n",
                c.protocol_version.major,
                c.protocol_version.minor,
                c.tpm_present(),
                c.manufacturer_id,
                c.max_command_size,
                c.max_response_size,
                c.hash_algorithm_bitmap.bits(),
                c.active_pcr_banks.bits()
            ));
            if !c.tpm_present() {
                say("efi-loader: tpm: the protocol reports no TPM present: the boot goes on\n");
                return;
            }
        }
        Err(e) => say(&format!(
            "efi-loader: tpm: protocol GetCapability failed ({:?})\n",
            e.status()
        )),
    }
    let report = probe::run(&mut Protocol(&mut tcg), &mut |args| {
        say(&format!("efi-loader: {args}"));
    });
    say(&format!(
        "efi-loader: tpm: summary: version {}, commands {}, random {}, fingerprint {}, stable in this boot {}\n",
        report.properties,
        report.commands.is_some(),
        report.random,
        report.fingerprint.is_some(),
        report.stable
    ));
}
