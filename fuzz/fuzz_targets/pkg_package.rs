// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The package file `.stpkg` as `Package::parse` reads it (the reader of pkgd and of the installer).
//!
//! No panic and no out-of-memory on any input. A package that parses is walked whole (every entry,
//! every content file, the manifest, the policy) and then written again from what the reader gave:
//! the new file parses, holds the same entries (path, mode, content, links that share a file stay
//! shared) and the same `meta` and time, and writing it once more gives the same bytes. The
//! trailer is checked against two trust sets with no key in them: it never verifies.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pkgfmt::container::write::container;
use pkgfmt::{Package, Trust};

mod pkgcommon;

fn entries(p: &Package<'_>) -> Vec<(String, u32, Vec<u8>, bool)> {
    let mut shared = std::collections::HashMap::new();
    (0..p.rootfs.len() as u32)
        .map(|i| {
            let e = p.rootfs.entry(i);
            let again = !e.is_directory() && shared.insert(e.file, i).is_some();
            (e.path.to_owned(), e.mode, p.content(i).to_vec(), again)
        })
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let Ok(p) = Package::parse(data) else {
        return;
    };
    let before = entries(&p);
    assert_eq!(before.len(), p.manifest.len() as usize);
    for (path, mode, content, _) in &before {
        assert!(path.starts_with('/'));
        if mode & 0o170000 == 0o040000 {
            assert!(content.is_empty());
        }
    }
    let _ = pkgfmt::manifest::Manifest::check(&p);
    let _ = p.check_policy(p.meta.name);
    let _ = p.check_policy("x");
    assert_eq!(p.covered().len() + 4096, data.len());
    let none = Trust {
        roots: &[],
        direct: &[],
    };
    assert!(p.verify(&none, &[]).is_err());

    let items = pkgcommon::items_of(&p);
    let Ok(rewritten) = container(&p.meta, &items, p.rootfs.time()) else {
        return;
    };
    // The writer gives the covered part; the trailer is another page.
    let mut file = rewritten.clone();
    file.extend_from_slice(&[0; 4096]);
    // Without a trailer the file is no package; the reader of the covered part is the container.
    assert!(Package::parse(&file).is_err());
    let again = pkgcommon::fixture_from(&rewritten);
    let q = Package::parse(&again).expect("a package written from a parsed one parses");
    let after = entries(&q);
    assert_eq!(before.len(), after.len());
    for (a, b) in before.iter().zip(&after) {
        assert_eq!(a.0, b.0);
        assert_eq!(a.1, b.1);
        assert_eq!(a.2, b.2);
        assert_eq!(a.3, b.3, "the sharing of files of {}", a.0);
    }
    assert_eq!(p.meta, q.meta);
    assert_eq!(p.rootfs.time(), q.rootfs.time());
    let items = pkgcommon::items_of(&q);
    let third = container(&q.meta, &items, q.rootfs.time()).unwrap();
    assert_eq!(
        rewritten, third,
        "writing a package twice gives the same bytes"
    );
});
