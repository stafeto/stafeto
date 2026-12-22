// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the targets of the package formats share: the real files of the tree (the revocation list,
//! its signature, the official root and a release certificate), a package built from the items of a
//! real package and signed with keys of the fuzzer, the signed index, and the edits a target applies
//! to them.

#![allow(dead_code)]

use pkgfmt::cert::{Certificate, PURPOSE_PACKAGES};
use pkgfmt::container::write::{Content, Item, container, sign};
use pkgfmt::sig::{self, Block, Kind};
use pkgfmt::{Key, Name, Package, sha};
use std::sync::OnceLock;

pub const REAL_REVOKED: &[u8] = include_bytes!("../../keys/revoked");
pub const REAL_REVOKED_SIG: &[u8] = include_bytes!("../../keys/revoked.sig");
pub const REAL_CERT: &[u8] = include_bytes!("../../keys/stafeto-release-2026.cert");
/// A real package: the items of the packages the fuzzer builds come from it.
pub const REAL_PACKAGE: &[u8] = include_bytes!("../seeds/pkg_package/toybox-0.8.15-1.stpkg");

pub const ROOT_SEED: [u8; 32] = [1; 32];
pub const REL_SEED: [u8; 32] = [2; 32];
pub const DIRECT_SEED: [u8; 32] = [3; 32];
pub const SIGNED_AT: u64 = 1_800_000_000;

pub fn n(s: &str) -> Name {
    Name::new(s).unwrap()
}

/// The keys the fuzzer signs with: a root, a release key under it and a key trusted directly.
pub fn root_key() -> Key {
    Key {
        name: n("fz-root"),
        public: sig::public_key(&ROOT_SEED),
    }
}
pub fn direct_key() -> Key {
    Key {
        name: n("fz-direct"),
        public: sig::public_key(&DIRECT_SEED),
    }
}
pub fn release_certificate() -> Certificate {
    Certificate::issue(
        &ROOT_SEED,
        n("fz-root"),
        n("fz-release"),
        sig::public_key(&REL_SEED),
        PURPOSE_PACKAGES,
        1000,
        3_000_000_000,
    )
}

/// The real official root.
pub fn official_root() -> Key {
    pkgfmt::official_roots().unwrap()[0]
}

/// The items of a parsed package, as the writer takes them: a file shared by two entries is
/// written as the second one's `Same` of the first.
pub fn items_of<'a>(p: &Package<'a>) -> Vec<Item<'a>> {
    let mut first: std::collections::HashMap<u32, &'a str> = Default::default();
    let mut out = Vec::new();
    for i in 0..p.rootfs.len() as u32 {
        let e = p.rootfs.entry(i);
        let content = if e.is_directory() {
            Content::Directory
        } else if let Some(&path) = first.get(&e.file) {
            Content::Same(path)
        } else {
            first.insert(e.file, e.path);
            Content::Data(p.content(i))
        };
        out.push(Item {
            path: e.path,
            mode: e.mode,
            content,
        });
    }
    out
}

pub struct Fixture {
    /// A package signed by a release key with a certificate of the root.
    pub certified: Vec<u8>,
    /// A package signed by a key trusted directly.
    pub direct: Vec<u8>,
    /// An index and its signature block, by the direct key.
    pub index: (Vec<u8>, Vec<u8>),
}

pub fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let real = Package::parse(REAL_PACKAGE).unwrap();
        let items = items_of(&real);
        let covered = container(&real.meta, &items, real.rootfs.time()).unwrap();
        let certified = sign(
            covered.clone(),
            &REL_SEED,
            n("fz-release"),
            Some(release_certificate().to_bytes()),
            SIGNED_AT,
        )
        .unwrap();
        let direct = sign(covered, &DIRECT_SEED, n("fz-direct"), None, SIGNED_AT).unwrap();
        let index = signed_index(&real);
        Fixture {
            certified,
            direct,
            index,
        }
    })
}

/// An index of one entry that describes `p`, and its block.
fn signed_index(p: &Package<'_>) -> (Vec<u8>, Vec<u8>) {
    use pkgfmt::index::{Entry, Header, write};
    let mut hex = [0u8; 64];
    let digest = sha::hex(&sha::sha256(REAL_PACKAGE), &mut hex).to_owned();
    let file = format!(
        "{}-{}-{}.stpkg",
        p.meta.name, p.meta.version, p.meta.release
    );
    let version = format!("{}-{}", p.meta.version, p.meta.release);
    let entry = Entry {
        name: p.meta.name,
        version: &version,
        provides: None,
        depends: None,
        needs: None,
        license: p.meta.license,
        size: REAL_PACKAGE.len() as u64,
        sha256: &digest,
        recipe: p.meta.recipe,
        file: &file,
        source: None,
        summary: p.meta.summary,
    };
    let header = Header {
        repository: "stafeto",
        series: p.meta.series,
        arch: "aarch64",
        serial: 1,
        expires: 4_000_000_000,
    };
    let text = write(&header, &[entry]).unwrap().into_bytes();
    let block = Block::sign(
        &DIRECT_SEED,
        Kind::Index,
        text.len() as u64,
        sha::sha256(&text),
        SIGNED_AT,
        n("fz-direct"),
        None,
    );
    (text, block.to_bytes().to_vec())
}

/// Reads edits from `script`: three bytes each, a position (two bytes, taken modulo the length) and
/// the byte to xor into it. A zero is no edit. Returns whether a byte changed.
pub fn edit(bytes: &mut [u8], script: &[u8]) -> bool {
    let mut changed = false;
    if bytes.is_empty() {
        return false;
    }
    for e in script.chunks_exact(3).take(16) {
        let at = usize::from(u16::from_le_bytes([e[0], e[1]])) % bytes.len();
        if e[2] != 0 {
            bytes[at] ^= e[2];
            changed = true;
        }
    }
    changed
}

/// `covered` signed with the release key under the root of the fuzzer.
pub fn fixture_from(covered: &[u8]) -> Vec<u8> {
    sign(
        covered.to_vec(),
        &REL_SEED,
        n("fz-release"),
        Some(release_certificate().to_bytes()),
        SIGNED_AT,
    )
    .unwrap()
}
