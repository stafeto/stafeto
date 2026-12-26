// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The repository index `INDEX` as `Index::parse` reads it.
//!
//! No panic. An index that parses has `len` entries, names strictly ascending (so unique), every
//! entry found again by its name, its dependency list read without a panic, and it is the text the
//! writer gives for the header and the entries: the format has one spelling, apart from the
//! optional lines, which the writer of this tree has none of.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pkgfmt::index::{Index, write};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(index) = Index::parse(text) else {
        return;
    };
    let entries: Vec<_> = index.entries().collect();
    assert_eq!(entries.len(), index.len() as usize);
    assert_eq!(entries.is_empty(), index.is_empty());
    for pair in entries.windows(2) {
        assert!(pair[0].name < pair[1].name, "names ascend without repeats");
    }
    for e in &entries {
        assert_eq!(index.find(e.name).as_ref(), Some(e));
        let _ = e.depends().count();
        assert!(e.file.len() <= pkgfmt::index::LINE_MAX);
    }
    assert!(index.find("").is_none() || entries.iter().any(|e| e.name.is_empty()));
    let again = write(&index.header, &entries).expect("the writer takes what the reader gave");
    let plain: String = text
        .split_inclusive('\n')
        .filter(|l| !l.starts_with('?'))
        .collect();
    assert_eq!(again, plain, "one spelling");
});
