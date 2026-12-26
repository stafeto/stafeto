// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The bytes of the formats a later release of the same series has to read:
//! a signed package, an index with its signature block, the superblock and
//! the table of the store, the settings blob. The round trip tests of each
//! pass when its writer and its reader move together; a digest of one sample,
//! built by the real writer from fixed inputs, does not. Ed25519 signs
//! without noise here (`pkgfmt::sig::sign`), so every sample is the same in
//! every run. The keys are of the test alone.

use crate::store::{
    BLOCK, DEPENDENCY, NO_REPO, PACKAGE, REVOKED_LIST, REVOKED_SLOT, Record, SETTINGS,
    SETTINGS_SLOT, Superblock, Table, WORLD, to_field,
};
use pkgfmt::cert::{Certificate, PURPOSE_PACKAGES};
use pkgfmt::container::write::{Content, Item, container, sign};
use pkgfmt::index::{self, Entry, Header};
use pkgfmt::meta::Meta;
use pkgfmt::sha::{hex, sha256};
use pkgfmt::{Block, Kind, Name, sig};

const ROOT_SEED: [u8; 32] = [0x11; 32];
const RELEASE_SEED: [u8; 32] = [0x22; 32];
const TIME: u64 = 1_796_428_800;
const HEX64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn name(text: &str) -> Name {
    Name::new(text).unwrap()
}

/// A package with a certificate: every part of the file, a hard link included.
fn package() -> Vec<u8> {
    let meta = Meta {
        name: "sample",
        version: "1.0",
        release: "2",
        arch: "aarch64",
        series: "0.11",
        license: "MIT",
        depends: "libsample",
        provides: "example",
        needs: "display input net",
        summary: "A sample package",
        url: "https://example.invalid/sample-1.0.tar.gz",
        sha256: HEX64,
        recipe: HEX64,
        commit: "0123456789abcdef0123456789abcdef01234567",
        relibc: "pin-01234567",
        size: 0,
    };
    let items = [
        Item {
            path: "/bin",
            mode: 0o040755,
            content: Content::Directory,
        },
        Item {
            path: "/bin/sample",
            mode: 0o100755,
            content: Content::Data(b"the program"),
        },
        Item {
            path: "/bin/other",
            mode: 0o100755,
            content: Content::Same("/bin/sample"),
        },
        Item {
            path: "/bin/link",
            mode: 0o120777,
            content: Content::Data(b"sample"),
        },
    ];
    let certificate = Certificate::issue(
        &ROOT_SEED,
        name("test-root"),
        name("test-release"),
        sig::public_key(&RELEASE_SEED),
        PURPOSE_PACKAGES,
        TIME - 1,
        TIME + 1,
    );
    let covered = container(&meta, &items, TIME).unwrap();
    sign(
        covered,
        &RELEASE_SEED,
        name("test-release"),
        Some(certificate.to_bytes()),
        TIME,
    )
    .unwrap()
}

/// The text of an index with every optional line, and the signature block
/// that is published beside it.
fn signed_index() -> Vec<u8> {
    let header = Header {
        repository: "test",
        series: "0.11",
        arch: "aarch64",
        serial: 7,
        expires: TIME,
    };
    let entry = Entry {
        name: "sample",
        version: "1.0-2",
        provides: Some("example"),
        depends: Some("libsample"),
        needs: Some("display input net"),
        license: "MIT",
        size: 4096,
        sha256: HEX64,
        recipe: HEX64,
        file: "sample-1.0-2.stpkg",
        source: Some("src/sample-1.0-2-src.tar.xz"),
        summary: "A sample package",
    };
    let text = index::write(&header, &[entry]).unwrap();
    let block = Block::sign(
        &RELEASE_SEED,
        Kind::Index,
        text.len() as u64,
        sha256(text.as_bytes()),
        TIME,
        name("test-release"),
        None,
    );
    let mut out = text.into_bytes();
    out.extend_from_slice(&block.to_bytes());
    out
}

fn superblock() -> Vec<u8> {
    Superblock {
        blocks: 0x0102_0304,
        generation: 0x1112_1314_1516,
        table_first: 0x2122,
        table_len: 5 * BLOCK as u32,
        table_sha: [0x5a; 32],
    }
    .encode()
    .to_vec()
}

/// A table with a repository and one record of each kind, every field set to
/// a value of its own.
fn table() -> Vec<u8> {
    let record = |kind, flags, repo| Record {
        kind,
        flags,
        repo,
        first: 0x0102_0304_0506,
        blocks: 0x0708_090a,
        length: 0x1112_1314_1516,
        number: 0x2122_2324_2526,
        installed: 0x3132_3334_3536,
        sha256: [0x42; 32],
        name: name("sample").to_field(),
        version: to_field(b"1.0-2").unwrap(),
    };
    let mut table = Box::new(Table::zeroed());
    table.init(0x4142_4344);
    assert!(table.set_repo(1, b"test", 7));
    table.set_record(0, &record(PACKAGE, WORLD | DEPENDENCY, 1));
    table.set_record(SETTINGS_SLOT, &record(SETTINGS, 0, NO_REPO));
    table.set_record(REVOKED_SLOT, &record(REVOKED_LIST, 0, NO_REPO));
    table.0.to_vec()
}

fn settings_blob() -> Vec<u8> {
    proto_pkg::blob::write(&[
        ("repositories", b"test https://example.invalid/repo\n"),
        ("keys/test.pub", b"ed25519 test\n"),
    ])
}

#[test]
fn the_bytes_of_each_format_are_the_pinned_ones() {
    /// The format, what carries its version, its sample and the digest.
    type Pin = (&'static str, &'static str, fn() -> Vec<u8>, &'static str);
    let pins: [Pin; 5] = [
        (
            "the signed package",
            "the version of the container, of the signature block or of the certificate (lib/bootimg, lib/pkgfmt)",
            package,
            "1e894e51b3930afa3ade080cbe9df5474e191170568922f8974fcaa2dce455b9",
        ),
        (
            "the repository index",
            "the `format` line of the index and the version of the signature block (lib/pkgfmt)",
            signed_index,
            "00cfadf34a3dd404fd0454670c4f6297c4f35247560051bbba8129a55e7ca6f4",
        ),
        (
            "the superblock of the store",
            "`store::VERSION` (services/pkgd)",
            superblock,
            "8c11a9c5cc0297969a6c906e271242b1776ecf7d3921cf17f75ce6eea5f72700",
        ),
        (
            "the table of the store",
            "`store::VERSION` (services/pkgd)",
            table,
            "7839abb984c2a4a596e36e86346b353a9254c329f0cb9d8afd3c5bbcfd965ddb",
        ),
        (
            "the settings blob STAFSET1",
            "`blob::VERSION` (proto/pkg)",
            settings_blob,
            "79e9b54eeae8824ee11e0dcaeabbf98dfb245d6495e79c22d0da1ac10f7f0267",
        ),
    ];
    let mut moved = Vec::new();
    for (format, version, sample, pinned) in pins {
        let mut out = [0; 64];
        let digest = hex(&sha256(&sample()), &mut out);
        if digest != pinned {
            moved.push(format!(
                "{format} moved: an installed system of this series reads the old bytes. Restore them, or raise {version}, keep the reader of the old form and pin {digest}"
            ));
        }
    }
    assert!(moved.is_empty(), "\n{}", moved.join("\n"));
}
