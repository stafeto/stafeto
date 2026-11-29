// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The seal of a layer made by the host, with code of its own: the MANIFEST, the INODES, the
//! fs-verity digest of a file, the root and the chain id of a frozen layer of a probe volume, and
//! the COMPOSITION text that says so. The layer service has its own implementation (`layerd::
//! verity`, `layerd::manifest`, `layerd::seal`), so a probe that boots a volume sealed here proves
//! that the two agree: a layer whose root the service does not find in its MANIFEST raises the
//! root and fails the probe.

use crate::data_image::LayerEntry;
use pkgfmt::sha::sha256;

/// What the seal of a layer makes.
pub struct Sealed {
    pub manifest: Vec<u8>,
    pub inodes: Vec<u8>,
    pub root: [u8; 32],
    /// The sum of the sizes of the files.
    pub bytes: u64,
}

/// The fs-verity digest of `data` (SHA-256, blocks of 4,096 bytes, no salt): the SHA-256 of the
/// 256-byte descriptor over the root hash of the Merkle tree.
pub fn verity(data: &[u8]) -> [u8; 32] {
    let mut root = [0u8; 32];
    if !data.is_empty() {
        let mut level: Vec<[u8; 32]> = data
            .chunks(4096)
            .map(|c| {
                let mut block = [0u8; 4096];
                block[..c.len()].copy_from_slice(c);
                sha256(&block)
            })
            .collect();
        while level.len() > 1 {
            level = level
                .chunks(128)
                .map(|hashes| {
                    let mut block = [0u8; 4096];
                    for (i, h) in hashes.iter().enumerate() {
                        block[32 * i..32 * i + 32].copy_from_slice(h);
                    }
                    sha256(&block)
                })
                .collect();
        }
        root = level[0];
    }
    let mut descriptor = [0u8; 256];
    descriptor[0] = 1;
    descriptor[1] = 1;
    descriptor[2] = 12;
    descriptor[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
    descriptor[16..48].copy_from_slice(&root);
    sha256(&descriptor)
}

pub fn hex(d: &[u8; 32]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// The chain id of a layer over the layer whose chain id is `parent` (None at the bottom).
pub fn chain(parent: Option<[u8; 32]>, root: [u8; 32]) -> [u8; 32] {
    match parent {
        None => root,
        Some(p) => sha256(format!("sha256:{} sha256:{}", hex(&p), hex(&root)).as_bytes()),
    }
}

/// The seal of the layer `layer` of `entries`, the entries of the volume in the order they are
/// written (the number of an entry without one is its place in the list plus two, as the volume
/// maker gives it).
pub fn seal(entries: &[LayerEntry], layer: u8) -> Sealed {
    let prefix = format!("/.layers/{layer:02}/");
    let mut lines: Vec<(Vec<&str>, usize)> = entries
        .iter()
        .enumerate()
        .filter_map(|(i, e)| {
            let rest = e.path.strip_prefix(&prefix)?;
            Some((rest.split('/').collect(), i))
        })
        .collect();
    // Component by component, a directory before its contents.
    lines.sort_by(|a, b| a.0.cmp(&b.0));
    let (mut manifest, mut inodes, mut bytes) = (String::new(), Vec::new(), 0u64);
    for (parts, i) in &lines {
        let e = &entries[*i];
        let ino = if e.ino != 0 { e.ino } else { *i as u64 + 2 };
        let path = format!("/{}", parts.join("/"));
        match e.bytes {
            None => manifest.push_str(&format!(
                "- 0 {:06o} {} {} {path}\n",
                0o040_000 | (e.mode & 0o7777),
                e.uid,
                e.gid
            )),
            Some(data) => {
                bytes += data.len() as u64;
                manifest.push_str(&format!(
                    "{} {} {:06o} {} {} {path}\n",
                    hex(&verity(data)),
                    data.len(),
                    0o100_000 | (e.mode & 0o7777),
                    e.uid,
                    e.gid
                ));
            }
        }
        inodes.extend_from_slice(&ino.to_le_bytes());
    }
    let manifest = manifest.into_bytes();
    Sealed {
        root: sha256(&manifest),
        manifest,
        inodes,
        bytes,
    }
}

/// One layer line of a COMPOSITION.
pub struct Row {
    pub number: u8,
    pub state: &'static str,
    pub sealed: Option<(String, String, u64)>,
    pub parent: Option<u8>,
    pub time: u64,
}

/// The text of a COMPOSITION version 2 with `rows` from the bottom up.
pub fn composition(next: u8, ino: u64, rows: &[Row]) -> String {
    let mut text = format!("STAFLAYR 2\nnext {next:02}\nino {ino}\nlower -\n");
    for r in rows {
        let (seal, root, chain, bytes) = match &r.sealed {
            Some((root, chain, bytes)) => ("sealed", root.as_str(), chain.as_str(), *bytes),
            None => ("unsealed", "-", "-", 0),
        };
        let parent = r.parent.map_or("-".to_string(), |p| format!("{p:02}"));
        text.push_str(&format!(
            "layer {:02} {} {seal} {root} {chain} {parent} ok {} {bytes} -\n",
            r.number, r.state, r.time
        ));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The 12 vectors of the C0 note: byte i of a file of n bytes is `(i * 31 + 7) mod 256`.
    #[test]
    fn the_digest_is_the_one_of_fsverity() {
        let file = |n: usize| -> Vec<u8> { (0..n).map(|i| (i * 31 + 7) as u8).collect() };
        for (n, want) in [
            (
                0,
                "3d248ca542a24fc62d1c43b916eae5016878e2533c88238480b26128a1f1af95",
            ),
            (
                4097,
                "f1cb62ef1feb05bc757be84f91a8255db0fc05d7e14e03a1c7777dab069f1aac",
            ),
            (
                524289,
                "c70e69710c65608a99d186abb84d34d672f34ccab0c4aa68084710d06e290a61",
            ),
            (
                1048576,
                "dd7a61801bf4acc8eb6df745b444c2dd34d2e1d403a18e1065ad15a6dd108dbd",
            ),
        ] {
            assert_eq!(hex(&verity(&file(n))), want, "{n}");
        }
    }

    /// The sealed volume of the scale probe, made by this file, read by the code of the service: its
    /// COMPOSITION parses, each chain id is the one the service works out from the roots bottom up,
    /// and each MANIFEST passes the strict reader of the service and has the root COMPOSITION holds.
    #[test]
    fn the_chain_ids_and_manifests_of_the_scale_volume_are_those_the_service_works_out() {
        let entries = crate::data_image::layer_steps_entries();
        let bytes_of = |path: &str| {
            entries
                .iter()
                .find(|e| e.path == path)
                .and_then(|e| e.bytes)
                .unwrap_or_else(|| panic!("{path} is not on the volume"))
        };
        let c = layerd::composition::Composition::parse(bytes_of("/.layers/COMPOSITION")).unwrap();
        let mut below: Option<[u8; 32]> = None;
        for l in c.layers().iter().filter(|l| l.sealed) {
            let root = l.root.unwrap();
            let want = layerd::manifest::chain(below.as_ref(), &root);
            assert_eq!(l.chain, Some(want), "layer {}", l.number);
            below = Some(want);
            let manifest = bytes_of(&format!("/.layers/{:02}.MANIFEST", l.number));
            assert_eq!(sha256(manifest), root);
            let mut reader = layerd::manifest::Reader::new();
            let mut rest = manifest;
            let mut lines = 0u64;
            while !rest.is_empty() {
                if reader
                    .feed(&mut rest)
                    .expect("the strict reader of the service takes the line")
                {
                    lines += 1;
                }
            }
            assert_eq!(
                bytes_of(&format!("/.layers/{:02}.INODES", l.number)).len() as u64,
                8 * lines
            );
        }
        assert!(below.is_some());
    }

    #[test]
    fn a_layer_seals_to_lines_in_the_canonical_order() {
        let entries = [
            LayerEntry::dir("/.layers/00", 0o755, 0, 0),
            LayerEntry::dir("/.layers/00/b", 0o755, 5, 5),
            LayerEntry::file("/.layers/00/b-c", 0o644, 0, 0, b"x"),
            LayerEntry::file("/.layers/00/b/f", 0o600, 1, 2, b""),
            LayerEntry::dir("/.layers/01", 0o755, 0, 0),
            LayerEntry::file("/.layers/01/z", 0o644, 0, 0, b"zz"),
        ];
        let s = seal(&entries, 0);
        let text = String::from_utf8(s.manifest.clone()).unwrap();
        let paths: Vec<&str> = text
            .lines()
            .map(|l| l.splitn(6, ' ').nth(5).unwrap())
            .collect();
        assert_eq!(paths, ["/b", "/b/f", "/b-c"]);
        assert_eq!(s.bytes, 1);
        assert_eq!(s.inodes.len(), 24);
        // The number of an entry is its place in the list plus two.
        assert_eq!(&s.inodes[..8], &3u64.to_le_bytes());
        assert_eq!(s.root, sha256(&s.manifest));
    }
}
