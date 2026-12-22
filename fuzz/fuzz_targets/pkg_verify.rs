// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `trust::verify` and the checks of signatures. The input is a byte that picks a signed object and
//! a list of edits (three bytes each: a position and the byte xored into it). The objects are real
//! or valid: the revocation list of the tree with its block and the official root, a release
//! certificate of the tree under the official root, a package signed by a release key with a
//! certificate, a package signed by a direct key, an index with its block.
//!
//! Without an edit the check accepts. With edits that leave the bytes as they were it accepts. With
//! any changed byte, in the signed data, the block or the certificate, it refuses: no signature
//! check accepts a changed byte. A second mode hands a block, a certificate and the trust the bytes
//! describe to the checks and asks no more than that they do not panic.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pkgfmt::cert::Certificate;
use pkgfmt::sig::{BLOCK_SIZE, Block, Kind};
use pkgfmt::{Key, Package, Trust, sha, trust};

mod pkgcommon;
use pkgcommon::*;

fn verify_block(block: &[u8], kind: Kind, data: &[u8], trust: &Trust) -> bool {
    let Ok(block) = Block::parse(block) else {
        return false;
    };
    trust::verify(
        &block,
        kind,
        &sha::sha256(data),
        data.len() as u64,
        trust,
        &[],
    )
    .is_ok()
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, script)) = data.split_first() else {
        return;
    };
    let f = fixture();
    let official = [official_root()];
    let own_root = [root_key()];
    let own_direct = [direct_key()];
    match which % 6 {
        0 => {
            // The real list and its block, the official root.
            let (mut list, mut block) = (REAL_REVOKED.to_vec(), REAL_REVOKED_SIG.to_vec());
            let half = script.len() / 2;
            edit(&mut list, &script[..half]);
            edit(&mut block, &script[half..]);
            let trust = Trust {
                roots: &official,
                direct: &[],
            };
            let ok = verify_block(&block, Kind::Revoked, &list, &trust);
            assert_eq!(ok, list == REAL_REVOKED && block == REAL_REVOKED_SIG);
        }
        1 => {
            // The real certificate: the official root checks it, or the bytes are the file's.
            let mut bytes = REAL_CERT.to_vec();
            edit(&mut bytes, script);
            let ok =
                Certificate::parse(&bytes).is_ok_and(|c| c.check_signature(&official[0].public));
            assert_eq!(ok, bytes == REAL_CERT);
        }
        2 | 3 => {
            let original = if which % 6 == 2 {
                &f.certified
            } else {
                &f.direct
            };
            let mut bytes = original.clone();
            edit(&mut bytes, script);
            let trust = if which % 6 == 2 {
                Trust {
                    roots: &own_root,
                    direct: &[],
                }
            } else {
                Trust {
                    roots: &[],
                    direct: &own_direct,
                }
            };
            let ok = Package::parse(&bytes)
                .and_then(|p| p.verify(&trust, &[]))
                .is_ok();
            assert_eq!(ok, bytes == *original, "a changed byte is accepted");
        }
        4 => {
            let (mut text, mut block) = (f.index.0.clone(), f.index.1.clone());
            let half = script.len() / 2;
            edit(&mut text, &script[..half]);
            edit(&mut block, &script[half..]);
            let trust = Trust {
                roots: &[],
                direct: &own_direct,
            };
            let ok = verify_block(&block, Kind::Index, &text, &trust);
            assert_eq!(ok, text == f.index.0 && block == f.index.1);
        }
        _ => {
            // Whatever the bytes say.
            let _ = Block::parse(script);
            let _ = Certificate::parse(script);
            if script.len() >= BLOCK_SIZE
                && let Ok(block) = Block::parse(&script[..BLOCK_SIZE])
            {
                assert_eq!(block.to_bytes(), script[..BLOCK_SIZE]);
                let key = Key {
                    name: block.key,
                    public: [7; 32],
                };
                let trust = Trust {
                    roots: &[key],
                    direct: &[key],
                };
                for kind in [Kind::Package, Kind::Index, Kind::Revoked] {
                    let _ = trust::verify(&block, kind, &block.digest, block.covered, &trust, &[]);
                }
            }
        }
    }
});
