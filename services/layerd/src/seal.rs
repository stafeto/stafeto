// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The seal of a frozen layer (the layered file system, step C5 part B), a job of the worker
//! thread. It walks `/.layers/NN` in the canonical order (`walk`), writes the lines of the
//! MANIFEST to `work/m<NN>` and the numbers of the entries to `work/i<NN>`, syncs both, and
//! renames them to `/.layers/NN.MANIFEST` and `/.layers/NN.INODES`. The root of the layer is the
//! SHA-256 of the bytes of the MANIFEST, hashed as they are written. The loop then commits a
//! COMPOSITION in which the layer is sealed (`commit::Kind::Seal`).
//!
//! A cut at any point is resumed: the start queues a seal for every frozen layer that is
//! unsealed, and a MANIFEST left beside an unsealed layer is written over by the rename.

use crate::cut;
use crate::manifest::{self, LINE_MAX};
use crate::volume::{Bulk, R};
use crate::walk::{Step, Walk};
use proto_data as d;
use proto_wire::Status;
use sha2::{Digest, Sha256};

/// The bytes a write to the volume takes in one call.
const CALL: usize = 900;
const M_STAGE: usize = CALL + LINE_MAX;
const I_STAGE: usize = CALL + 8;

pub const MANIFEST_SUFFIX: &[u8] = b".MANIFEST";
pub const INODES_SUFFIX: &[u8] = b".INODES";

fn two(n: u8) -> [u8; 2] {
    [b'0' + n / 10, b'0' + n % 10]
}

/// `/.layers/NN.MANIFEST` and `/.layers/NN.INODES`.
pub fn manifest_path(n: u8) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[..9].copy_from_slice(b"/.layers/");
    out[9..11].copy_from_slice(&two(n));
    out[11..].copy_from_slice(MANIFEST_SUFFIX);
    out
}

pub fn inodes_path(n: u8) -> [u8; 18] {
    let mut out = [0u8; 18];
    out[..9].copy_from_slice(b"/.layers/");
    out[9..11].copy_from_slice(&two(n));
    out[11..].copy_from_slice(INODES_SUFFIX);
    out
}

/// `/.layers/work/m<NN>` and `/.layers/work/i<NN>`.
fn work_path(kind: u8, n: u8) -> [u8; 17] {
    let mut out = *b"/.layers/work/x00";
    out[14] = kind;
    out[15..].copy_from_slice(&two(n));
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    OpenM,
    OpenI,
    Walking,
    Drain,
    SyncM,
    SyncI,
    CloseM,
    CloseI,
    RenameM,
    RenameI,
}

/// What a unit ended with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    More,
    /// The layer is walked and its files are in place: the root, the sum of the sizes of the files
    /// and the number of lines.
    Done {
        root: [u8; 32],
        bytes: u64,
        lines: u64,
    },
}

pub struct Seal {
    state: State,
    layer: u8,
    sha: Option<Sha256>,
    m: Option<u32>,
    i: Option<u32>,
    mstage: [u8; M_STAGE],
    mlen: usize,
    istage: [u8; I_STAGE],
    ilen: usize,
    lines: u64,
    mid_cut: bool,
    root: [u8; 32],
}

impl Seal {
    pub const fn new() -> Seal {
        Seal {
            state: State::Idle,
            layer: 0,
            sha: None,
            m: None,
            i: None,
            mstage: [0; M_STAGE],
            mlen: 0,
            istage: [0; I_STAGE],
            ilen: 0,
            lines: 0,
            mid_cut: false,
            root: [0; 32],
        }
    }

    /// Begins the seal of the layer `layer`.
    pub fn start(&mut self, layer: u8) {
        *self = Seal::new();
        self.layer = layer;
        self.sha = Some(Sha256::new());
        self.state = State::OpenM;
    }

    /// The files hashed so far (the progress of the job in STATUS).
    pub fn files(&self, walk: &Walk) -> u64 {
        walk.files
    }

    /// Gives back what a seal that stops early holds, and removes its files in `work/`.
    pub fn abort<B: Bulk>(&mut self, walk: &mut Walk, bulk: &mut B) {
        walk.abort(bulk);
        if let Some(h) = self.m.take() {
            let _ = bulk.close(h);
        }
        if let Some(h) = self.i.take() {
            let _ = bulk.close(h);
        }
        if self.state != State::Idle {
            let _ = bulk.unlink(&work_path(b'm', self.layer));
            let _ = bulk.unlink(&work_path(b'i', self.layer));
        }
        self.state = State::Idle;
    }

    fn append_line(&mut self, walk: &Walk) -> R<()> {
        let (line, ino) = walk.line();
        let n = manifest::render(&line, &mut self.mstage[self.mlen..]).ok_or(Status::BadSize)?;
        if let Some(sha) = self.sha.as_mut() {
            sha.update(&self.mstage[self.mlen..self.mlen + n]);
        }
        self.mlen += n;
        self.istage[self.ilen..self.ilen + 8].copy_from_slice(&manifest::inode_bytes(ino));
        self.ilen += 8;
        self.lines += 1;
        Ok(())
    }

    /// One call: up to `CALL` bytes of a stage go to its file.
    fn flush<B: Bulk>(bulk: &mut B, h: u32, stage: &mut [u8], len: &mut usize) -> R<()> {
        let take = (*len).min(CALL);
        let k = bulk.write(h, &stage[..take])?;
        if k == 0 {
            return Err(Status::Unknown(d::NO_SPACE));
        }
        stage.copy_within(k..*len, 0);
        *len -= k;
        Ok(())
    }

    /// One unit of work. An error stops the seal: `abort` gives back what it holds.
    pub fn step<B: Bulk>(&mut self, walk: &mut Walk, bulk: &mut B) -> R<Progress> {
        let r = self.step_inner(walk, bulk);
        if r.is_err() {
            self.abort(walk, bulk);
        }
        r
    }

    fn step_inner<B: Bulk>(&mut self, walk: &mut Walk, bulk: &mut B) -> R<Progress> {
        let flags = d::WRITE | d::CREATE | d::TRUNCATE;
        match self.state {
            State::Idle => Err(Status::BadSize),
            State::OpenM => {
                self.m = Some(bulk.open(&work_path(b'm', self.layer), flags, 0o600)?);
                self.state = State::OpenI;
                Ok(Progress::More)
            }
            State::OpenI => {
                self.i = Some(bulk.open(&work_path(b'i', self.layer), flags, 0o600)?);
                walk.start(&crate::names::layer_root(self.layer));
                self.state = State::Walking;
                Ok(Progress::More)
            }
            State::Walking => {
                // A stage that holds a call's worth goes to the volume before the walk goes on.
                if self.mlen >= CALL
                    && let Some(h) = self.m
                {
                    Self::flush(bulk, h, &mut self.mstage, &mut self.mlen)?;
                    return Ok(Progress::More);
                }
                if self.ilen >= CALL
                    && let Some(h) = self.i
                {
                    Self::flush(bulk, h, &mut self.istage, &mut self.ilen)?;
                    return Ok(Progress::More);
                }
                match walk.step(bulk)? {
                    Step::More => {}
                    Step::Entry => self.append_line(walk)?,
                    Step::Done => self.state = State::Drain,
                }
                if cut::armed(cut::SEAL_MID) && !self.mid_cut && walk.files >= 2 {
                    self.mid_cut = true;
                    bulk.cut(cut::SEAL_MID);
                }
                Ok(Progress::More)
            }
            State::Drain => {
                match (self.mlen > 0, self.m, self.ilen > 0, self.i) {
                    (true, Some(h), _, _) => {
                        Self::flush(bulk, h, &mut self.mstage, &mut self.mlen)?
                    }
                    (_, _, true, Some(h)) => {
                        Self::flush(bulk, h, &mut self.istage, &mut self.ilen)?
                    }
                    _ => self.state = State::SyncM,
                }
                Ok(Progress::More)
            }
            State::SyncM => {
                if let Some(h) = self.m {
                    bulk.fsync(h)?;
                }
                self.state = State::SyncI;
                Ok(Progress::More)
            }
            State::SyncI => {
                if let Some(h) = self.i {
                    bulk.fsync(h)?;
                }
                self.state = State::CloseM;
                Ok(Progress::More)
            }
            State::CloseM => {
                if let Some(h) = self.m.take() {
                    bulk.close(h)?;
                }
                self.state = State::CloseI;
                Ok(Progress::More)
            }
            State::CloseI => {
                if let Some(h) = self.i.take() {
                    bulk.close(h)?;
                }
                self.state = State::RenameM;
                Ok(Progress::More)
            }
            State::RenameM => {
                bulk.rename(&work_path(b'm', self.layer), &manifest_path(self.layer))?;
                self.state = State::RenameI;
                Ok(Progress::More)
            }
            State::RenameI => {
                bulk.rename(&work_path(b'i', self.layer), &inodes_path(self.layer))?;
                if cut::armed(cut::SEAL_RENAMED) {
                    bulk.cut(cut::SEAL_RENAMED);
                }
                self.root = self.sha.take().map_or([0; 32], |s| s.finalize().into());
                self.state = State::Idle;
                Ok(Progress::Done {
                    root: self.root,
                    bytes: walk.bytes,
                    lines: self.lines,
                })
            }
        }
    }
}

impl Default for Seal {
    fn default() -> Self {
        Seal::new()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testkit::{FakeBulk, FakeLower, FakeVolume};
    use crate::verity::Verity;

    fn layer(v: &mut FakeVolume) {
        v.dir("/.layers", 0o700, 0)
            .dir("/.layers/work", 0o700, 0)
            .dir("/.layers/01", 0o755, 0);
        v.dir("/.layers/01/etc", 0o755, 0)
            .file("/.layers/01/etc/hosts", 0o644, 0, b"127.0.0.1 localhost\n")
            .file("/.layers/01/etc/empty", 0o600, 0, b"")
            .file("/.layers/01/.wh.old", 0o000, 0, b"")
            .dir("/.layers/01/z", 0o700, 7);
    }

    pub fn sealed(bulk: &mut FakeBulk<'_>, layer: u8) -> (Progress, usize) {
        let mut walk = std::boxed::Box::new(Walk::new());
        let mut seal = std::boxed::Box::new(Seal::new());
        seal.start(layer);
        let mut units = 0;
        loop {
            units += 1;
            if let Progress::Done { .. } = seal.step(&mut walk, bulk).unwrap() {
                return (
                    Progress::Done {
                        root: seal.root,
                        bytes: walk.bytes,
                        lines: seal.lines,
                    },
                    units,
                );
            }
        }
    }

    #[test]
    fn a_seal_writes_the_manifest_and_the_numbers_and_gives_the_root_of_the_manifest() {
        let mut v = FakeVolume::new();
        layer(&mut v);
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(&mut v, &mut lower);
        let (done, _) = sealed(&mut bulk, 1);
        let Progress::Done { root, bytes, lines } = done else {
            unreachable!()
        };
        assert_eq!(bytes, 20);
        assert_eq!(lines, 5);
        let m = v.nodes[b"/.layers/01.MANIFEST".as_slice()].data.clone();
        let i = v.nodes[b"/.layers/01.INODES".as_slice()].data.clone();
        assert_eq!(Sha256::digest(&m).as_slice(), root);
        assert_eq!(i.len(), 5 * 8);
        // The names in the order, the numbers of the entries in the order of the lines.
        let text = std::string::String::from_utf8(m).unwrap();
        let paths: std::vec::Vec<&str> = text
            .lines()
            .map(|l| l.splitn(6, ' ').nth(5).unwrap())
            .collect();
        assert_eq!(
            paths,
            ["/.wh.old", "/etc", "/etc/empty", "/etc/hosts", "/z"]
        );
        let ino_of = |p: &str| v.nodes[format!("/.layers/01{p}").as_bytes()].ino;
        for (n, p) in paths.iter().enumerate() {
            assert_eq!(manifest::inode_of(&i[8 * n..8 * n + 8]), Some(ino_of(p)));
        }
        // The line of a file carries its fs-verity digest.
        let mut ver = Verity::new();
        ver.update(b"127.0.0.1 localhost\n");
        let sum = ver.finish().unwrap();
        let mut hex = [0u8; 64];
        manifest::hex_of(&sum, &mut hex);
        assert!(text.contains(&std::format!(
            "{} 20 100644 0 0 /etc/hosts\n",
            std::str::from_utf8(&hex).unwrap()
        )));
        // `work/` holds nothing and no descriptor is open.
        assert!(!v.nodes.contains_key(b"/.layers/work/m01".as_slice()));
        assert!(!v.nodes.contains_key(b"/.layers/work/i01".as_slice()));
    }

    #[test]
    fn a_layer_of_many_names_is_written_in_calls_of_900_bytes_and_the_same_root_comes_out() {
        let mut v = FakeVolume::new();
        v.dir("/.layers", 0o700, 0)
            .dir("/.layers/work", 0o700, 0)
            .dir("/.layers/02", 0o755, 0);
        for k in 0..300 {
            v.file(
                &std::format!("/.layers/02/file-with-a-longer-name-{k:04}"),
                0o644,
                0,
                &[k as u8; 10],
            );
        }
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(&mut v, &mut lower);
        let (done, _) = sealed(&mut bulk, 2);
        let Progress::Done { root, lines, .. } = done else {
            unreachable!()
        };
        assert_eq!(lines, 300);
        let m = &v.nodes[b"/.layers/02.MANIFEST".as_slice()].data;
        assert_eq!(Sha256::digest(m).as_slice(), root);
        assert!(m.len() > 5 * CALL);
        assert_eq!(v.nodes[b"/.layers/02.INODES".as_slice()].data.len(), 2400);
    }

    #[test]
    fn a_failed_call_leaves_nothing_in_work_and_no_open_descriptor() {
        for call in ["write", "fsync", "rename", "read_dir_attr", "read_frozen"] {
            let mut v = FakeVolume::new();
            layer(&mut v);
            let mut lower = FakeLower::new();
            let mut bulk = FakeBulk::new(&mut v, &mut lower);
            bulk.fail = Some((call, Status::Unknown(d::NO_SPACE)));
            let mut walk = std::boxed::Box::new(Walk::new());
            let mut seal = std::boxed::Box::new(Seal::new());
            seal.start(1);
            let mut failed = false;
            for _ in 0..1000 {
                match seal.step(&mut walk, &mut bulk) {
                    Err(_) => {
                        failed = true;
                        break;
                    }
                    Ok(Progress::Done { .. }) => break,
                    Ok(_) => {}
                }
            }
            assert!(failed, "{call}");
            assert_eq!(bulk.open_fds(), 0);
            drop(bulk);
            assert!(
                !v.nodes.contains_key(b"/.layers/work/m01".as_slice()),
                "{call}"
            );
            assert!(
                !v.nodes.contains_key(b"/.layers/work/i01".as_slice()),
                "{call}"
            );
            assert!(
                !v.nodes.contains_key(b"/.layers/01.MANIFEST".as_slice()),
                "{call}"
            );
        }
    }

    #[test]
    fn a_manifest_left_beside_an_unsealed_layer_is_written_over() {
        let mut v = FakeVolume::new();
        layer(&mut v);
        v.file("/.layers/01.MANIFEST", 0o600, 0, b"stale\n");
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(&mut v, &mut lower);
        let (done, _) = sealed(&mut bulk, 1);
        let Progress::Done { root, .. } = done else {
            unreachable!()
        };
        let m = &v.nodes[b"/.layers/01.MANIFEST".as_slice()].data;
        assert_eq!(Sha256::digest(m).as_slice(), root);
        assert_ne!(m.as_slice(), b"stale\n");
    }
}
