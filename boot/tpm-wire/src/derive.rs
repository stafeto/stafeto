// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! From what the TPM's HMAC gave to a private key and the fingerprint of its public key
//! (stafeto-design tasks/2026-12-22-vpn-keys-decision.md, section 1). HMAC-SHA-256 and the
//! HKDF of RFC 5869 over the `sha2` crate, X25519 over `x25519-dalek`.

use posix_random::erase;
use sha2::{Digest, Sha256};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};

/// The string the TPM's key is asked to authenticate: one fixed input gives one fixed output.
///
/// The label names the purpose and the version: a change of the derivation takes a new label,
/// so that two versions never give one key. The break `break-identity-label` changes it, which
/// the fixed vectors of the tests catch.
pub const LABEL: &[u8] = if cfg!(feature = "break-identity-label") {
    b"stafeto vpn identity 2"
} else {
    b"stafeto vpn identity 1"
};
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

/// The identity seed made from the 32 bytes the TPM's HMAC gave: the X25519 private key before
/// clamping (`x25519-dalek` clamps in its function, and so does `wgd`).
pub fn private_key(tpm_output: &[u8; 32]) -> [u8; 32] {
    hkdf_sha256(&[0u8; 32], tpm_output, INFO)
}

/// The X25519 public key of the identity seed `private`.
pub fn public_key(private: &[u8; 32]) -> [u8; 32] {
    x25519(*private, X25519_BASEPOINT_BYTES)
}

/// SHA-256 of the label and an X25519 public key: a value that says which key this is and gives
/// no way back to it.
pub fn fingerprint_of(public: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(FINGERPRINT_LABEL);
    hash.update(public);
    hash.finalize().into()
}

/// `fingerprint_of` the public key of `private`.
pub fn fingerprint(private: &[u8; 32]) -> [u8; 32] {
    let mut public = public_key(private);
    let out = fingerprint_of(&public);
    erase(&mut public);
    out
}

/// The standard base64 of 32 bytes, 44 characters with one `=`, as `wg pubkey` prints a key.
pub fn base64(bytes: &[u8; 32]) -> [u8; 44] {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = [b'='; 44];
    for (i, chunk) in bytes.chunks(3).enumerate() {
        let n = chunk.len();
        let v = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for j in 0..=n {
            out[4 * i + j] = DIGITS[((v >> (18 - 6 * j)) & 63) as usize];
        }
    }
    out
}
