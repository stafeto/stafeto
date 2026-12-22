// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The revocation list as `Revoked::parse` reads it.
//!
//! No panic. A list that parses has names ascending without repeats, and it is the text the writer
//! gives for its serial and entries. The list also bounds a lookup: a key named in it is refused
//! for a block signed at or after its time, and for no earlier one (`trust::verify` with a block
//! whose signature is valid for that key).

#![no_main]

use libfuzzer_sys::fuzz_target;
use pkgfmt::Error;
use pkgfmt::revoked::{Revoked, write};
use pkgfmt::sig::{self, Block, Kind};
use pkgfmt::trust::{self, Key, Trust};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(list) = Revoked::parse(text) else {
        return;
    };
    let entries: Vec<_> = list.entries().collect();
    for pair in entries.windows(2) {
        assert!(pair[0].name.as_str() < pair[1].name.as_str());
    }
    assert_eq!(write(list.serial, &entries).expect("written again"), text);
    // The key of the first entry, signing at the entry's time and just before it.
    let Some(first) = entries.first() else {
        return;
    };
    let seed = [9u8; 32];
    let key = Key {
        name: first.name,
        public: sig::public_key(&seed),
    };
    let trust = Trust {
        roots: &[],
        direct: &[key],
    };
    let digest = [5u8; 32];
    let mut cases = vec![(first.since, true)];
    if let Some(later) = first.since.checked_add(1) {
        cases.push((later, true));
    }
    if let Some(earlier) = first.since.checked_sub(1) {
        cases.push((earlier, false));
    }
    for (time, revoked) in cases {
        // An earlier entry of the same name cannot exist: names are unique.
        let block = Block::sign(&seed, Kind::Package, 10, digest, time, first.name, None);
        let got = trust::verify(&block, Kind::Package, &digest, 10, &trust, &entries);
        match got {
            Err(Error::Revoked) => assert!(revoked && entries.iter().any(|r| r.name == first.name)),
            Ok(_) => assert!(!revoked),
            Err(e) => panic!("{e:?}"),
        }
    }
});
