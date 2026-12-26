// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The small readers of the package formats: the key files, the block and the certificate, the
//! times, base64, `meta` and the manifest. The first byte picks the reader.
//!
//! No panic. What a reader accepts has one spelling: a block and a certificate written again are
//! the bytes read, a public key line and a time are the text read, base64 decodes to what encodes
//! back to the text, and `meta` written again is the text without its optional lines, which the
//! writer of this tree has none of.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pkgfmt::cert::{Certificate, SIZE};
use pkgfmt::sig::{BLOCK_SIZE, Block};
use pkgfmt::{b64, keyfile, manifest::Manifest, meta::Meta, time};

fuzz_target!(|data: &[u8]| {
    let Some((&which, body)) = data.split_first() else {
        return;
    };
    let text = std::str::from_utf8(body);
    match (which % 8, text) {
        (0, Ok(text)) => {
            if let Ok(key) = keyfile::parse_public(text) {
                assert_eq!(keyfile::public_line(&key), text);
            }
        }
        (1, Ok(text)) => {
            // The input is the base64 body; the armor is put around it here.
            let armored = format!(
                "-----{} PRIVATE KEY-----\n{text}-----{} PRIVATE KEY-----\n",
                "BEGIN", "END"
            );
            if let Ok(seed) = keyfile::parse_private(&armored) {
                let pem = keyfile::private_pem(&seed);
                assert_eq!(keyfile::parse_private(&pem), Ok(seed));
            }
        }
        (2, _) => {
            if let Ok(block) = Block::parse(body) {
                assert_eq!(block.to_bytes()[..], body[..BLOCK_SIZE]);
            }
        }
        (3, _) => {
            if let Ok(c) = Certificate::parse(body) {
                assert_eq!(c.to_bytes()[..], body[..SIZE]);
            }
        }
        (4, Ok(text)) => {
            if let Some(t) = time::parse(text) {
                let mut buf = [0u8; time::TEXT_LEN];
                assert_eq!(time::format(t, &mut buf), Some(text));
            }
        }
        (5, Ok(text)) => {
            let mut out = [0u8; 96];
            if let Ok(n) = b64::decode(text, &mut out) {
                let mut enc = [0u8; 128];
                assert_eq!(b64::encode(&out[..n], &mut enc), text);
            }
        }
        (6, Ok(text)) => {
            if let Ok(m) = Meta::parse(text) {
                let plain: String = text
                    .split_inclusive('\n')
                    .filter(|l| !l.starts_with('?'))
                    .collect();
                assert_eq!(m.to_text().as_deref(), Ok(plain.as_str()));
            }
        }
        (7, Ok(text)) => {
            if let Ok(m) = Manifest::parse(text) {
                assert_eq!(m.entries().count(), m.len() as usize);
                for (i, e) in m.entries().enumerate() {
                    assert_eq!(m.entry(i as u32), Some(e));
                }
                assert!(m.entry(m.len()).is_none());
            }
        }
        _ => {}
    }
});
