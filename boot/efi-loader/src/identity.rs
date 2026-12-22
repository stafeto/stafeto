// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The `vpn-identity` build only (stafeto-design tasks/2026-12-22-vpn-keys-decision.md, sections 1
//! and 4): the identity seed of the VPN server from the TPM, and 32 bytes of `TPM2_GetRandom` for
//! the boot seed. The commands and the parsing are in the host-tested crate `tpm-wire`.
//!
//! What this module says on the console: whether the protocol and a TPM are there, each failed
//! command with its response code, and the public key of the identity with a fingerprint of it.
//! It says no byte of the seed, of the HMAC output or of the random bytes. The secrets live in
//! arrays on the stack and are erased with volatile stores (`posix_random::erase`) as soon as
//! they are used or refused; the loader's heap never frees, so none is ever put in a `Vec`
//! except the random bytes, which `rng::collect` erases in place after mixing them.

use crate::tcg::Protocol;
use alloc::format;
use alloc::vec::Vec;
use tpm_wire::{derive, probe};
use uefi::boot;
use uefi::proto::tcg::v2::Tcg;

/// The code of `stafeto,identity-failed` when no source of random bytes counted at all: no
/// identity is given then (`abi::IDENTITY_FAILED`).
pub const NO_ENTROPY: u32 = 3;

// The other codes are those of `tpm_wire::probe` (1 a command failed, 2 the TPM lacks one, 4 the
// protocol could not be used, 5 it says no TPM is present); `abi::IDENTITY_FAILED_*` names all.

/// What the TPM gave.
pub struct Found {
    /// The identity seed, secret: moved into the tree and erased by the caller.
    pub seed: Option<[u8; 32]>,
    /// A TPM was found and made no identity: the code for the tree.
    pub failed: Option<u32>,
    /// The bytes of `TPM2_GetRandom`, a source for the boot seed; `rng::collect` erases them.
    pub random: Option<Vec<u8>>,
}

fn say(text: &str) {
    crate::say(text);
}

/// Looks for the TPM and asks it. No handle with the protocol gives nothing and no failure
/// code: the server then keeps a key for one boot (the VPN service says so). Anything else that
/// goes wrong gives a code, and the VPN service starts no tunnel.
pub fn collect() -> Found {
    let none = Found {
        seed: None,
        failed: None,
        random: None,
    };
    // Only "no handle has the protocol" is "no TPM on this machine". Every other error of the
    // lookup, an open that fails, a protocol that cannot be asked and a protocol that says
    // no TPM is present are failures with a code of their own: the key never changes without
    // the owner asking, and `identity boot` in the user data is the way out.
    let fail = |code: u32, why: &str| {
        say(&format!(
            "efi-loader: identity: {why} (code {code}): the VPN will not start; the line `identity boot` in the user data gives a key for one boot\n"
        ));
        Found {
            seed: None,
            failed: Some(code),
            random: None,
        }
    };
    let handle = match boot::get_handle_for_protocol::<Tcg>() {
        Ok(handle) => handle,
        Err(e) => {
            return match probe::lookup_failure(e.status().0 as u64) {
                None => {
                    say(
                        "efi-loader: identity: no EFI_TCG2_PROTOCOL: no TPM on this machine, no identity seed\n",
                    );
                    none
                }
                Some(code) => fail(
                    code,
                    &format!("the lookup of EFI_TCG2_PROTOCOL failed ({:?})", e.status()),
                ),
            };
        }
    };
    let mut tcg = match boot::open_protocol_exclusive::<Tcg>(handle) {
        Ok(tcg) => tcg,
        Err(e) => {
            return fail(
                probe::FAILED_PROTOCOL,
                &format!("EFI_TCG2_PROTOCOL not opened ({:?})", e.status()),
            );
        }
    };
    match tcg.get_capability() {
        Ok(c) => {
            if let Some(code) = probe::presence_failure(c.tpm_present()) {
                return fail(code, "the protocol says that no TPM is present");
            }
        }
        Err(e) => {
            return fail(
                probe::FAILED_PROTOCOL,
                &format!("the protocol's GetCapability failed ({:?})", e.status()),
            );
        }
    }
    let mut log = |args: core::fmt::Arguments<'_>| say(&format!("efi-loader: {args}"));
    let mut tpm = Protocol(&mut tcg);
    let random = probe::random_bytes(&mut tpm, &mut log).map(|mut bytes| {
        let v = bytes.to_vec();
        posix_random::erase(&mut bytes);
        v
    });
    if random.is_none() {
        say(
            "efi-loader: identity: TPM2_GetRandom gave nothing: no second source for the boot seed\n",
        );
    }
    match probe::identity_seed(&mut tpm, &mut log) {
        Ok(seed) => Found {
            seed: Some(seed),
            failed: None,
            random,
        },
        Err(code) => {
            say(&format!(
                "efi-loader: identity: a TPM is there and gave no identity (code {code}): the VPN will not start; the line `identity boot` in the user data gives a key for one boot\n"
            ));
            Found {
                seed: None,
                failed: Some(code),
                random,
            }
        }
    }
}

/// Says the public key of `seed` and a fingerprint of it, the two values the owner reads on the
/// console to set up a client: both are public, and no way back to the seed.
pub fn announce(seed: &[u8; 32]) {
    let mut public = derive::public_key(seed);
    let text = derive::base64(&public);
    let mut hash = derive::fingerprint_of(&public);
    posix_random::erase(&mut public);
    let mut hex = [0u8; 64];
    for (i, b) in hash.iter().enumerate() {
        hex[2 * i] = b"0123456789abcdef"[usize::from(b >> 4)];
        hex[2 * i + 1] = b"0123456789abcdef"[usize::from(b & 15)];
    }
    posix_random::erase(&mut hash);
    say(&format!(
        "efi-loader: identity: public key {} fingerprint {}\n",
        core::str::from_utf8(&text).unwrap_or("?"),
        core::str::from_utf8(&hex).unwrap_or("?")
    ));
}
