// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! From what the TPM's HMAC gave to a private key and the fingerprint of its public key
//! (stafeto-design tasks/2026-12-22-vpn-keys-decision.md, section 1). HMAC-SHA-256 and the
//! HKDF of RFC 5869 over the `sha2` crate, X25519 over `x25519-dalek`.

use posix_random::erase;
use sha2::{Digest, Sha256};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};

/// The string the TPM's key is asked to authenticate: one fixed input gives one fixed output.
pub const LABEL: &[u8] = b"stafeto vpn identity 1";
/// The `info` of the HKDF step that makes the X25519 private key.
const INFO: &[u8] = b"stafeto vpn x25519 1";
/// The prefix of the hash that is printed.
const FINGERPRINT_LABEL: &[u8] = b"stafeto tpm fingerprint 1";

const BLOCK: usize = 64;

/// HMAC-SHA-256 (RFC 2104) of `message` under `key` (a key over 64 bytes is hashed first).
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; BLOCK];
    let mut outer_pad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        inner_pad[i] ^= block[i];
        outer_pad[i] ^= block[i];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let mut inner_hash: [u8; 32] = inner.finalize().into();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_hash);
    let out = outer.finalize().into();
    erase(&mut block);
    erase(&mut inner_pad);
    erase(&mut outer_pad);
    erase(&mut inner_hash);
    out
}

/// HKDF-SHA-256 (RFC 5869) with one block of output: extract with `salt`, expand with `info`
/// (at most 63 bytes).
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let mut prk = hmac_sha256(salt, ikm);
    let mut input = [0u8; 64];
    let n = info.len().min(input.len() - 1);
    input[..n].copy_from_slice(&info[..n]);
    input[n] = 1;
    let out = hmac_sha256(&prk, &input[..=n]);
    erase(&mut prk);
    erase(&mut input);
    out
}

/// The X25519 private key made from the 32 bytes the TPM's HMAC gave.
pub fn private_key(tpm_output: &[u8; 32]) -> [u8; 32] {
    hkdf_sha256(&[0u8; 32], tpm_output, INFO)
}

/// SHA-256 of the label and the X25519 public key of `private`: a value that says which key
/// this is and gives no way back to it.
pub fn fingerprint(private: &[u8; 32]) -> [u8; 32] {
    let mut public = x25519(*private, X25519_BASEPOINT_BYTES);
    let mut hash = Sha256::new();
    hash.update(FINGERPRINT_LABEL);
    hash.update(public);
    erase(&mut public);
    hash.finalize().into()
}
