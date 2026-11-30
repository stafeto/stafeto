// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The removal of a layer (the layered file system, step C5 part C, JOB_REMOVE): the files and the
//! directories of `/.layers/NN` bottom up, then `NN.MANIFEST` and `NN.INODES`, then READ_WRITE for
//! the layer so that its number may be used again. The hasher thread runs it a unit at a time, one
//! call to the data file service in each unit (an `rmdir` may cost up to 2 s on a large volume,
//! stafeto#646, and no step of the loop waits for it).
//!
//! The walk lists a directory a batch of `BATCH` names at a time, removes them (a file is unlinked,
//! a directory is entered and removed once it is empty) and lists the directory again, since what
//! was listed is gone; an empty directory is removed and the walk goes up. A name that cannot be
//! removed ends the job with the error after `RETRIES` tries; a layer that is not on the volume
//! (a job that goes on after a cut) is passed over.

use crate::volume::{BATCH_BYTES, Bulk, R};
use proto_data as d;
use proto_wire::Status;

/// The names one listing takes before their removal.
const BATCH: usize = 8;
/// The failed removals after which the job ends with the error.
const RETRIES: u8 = 8;
const PATH: usize = d::MAX_PATH;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Open,
    Read(u32),
    Close(u32),
    Names(usize),
    Rmdir,
    Manifest,
    Inodes,
    Forget,
    Done,
}

/// What a unit ended with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    More,
    Done,
}

pub struct Remove {
    path: [u8; PATH],
    plen: usize,
    root_len: usize,
    layer: u8,
    names: [[u8; d::NAME_MAX]; BATCH],
    lens: [u8; BATCH],
    kinds: [u32; BATCH],
    listed: usize,
    batch: [u8; BATCH_BYTES],
    phase: Phase,
    fails: u8,
    /// The list of the moves of a SQUASH whose second write went in: this job takes it away first
    /// (the commit helper holds the lock of the changes and does not make the call).
    list: Option<u8>,
    /// The files and directories removed so far.
    pub files: u64,
}

impl Remove {
    pub const fn new() -> Remove {
        Remove {
            path: [0; PATH],
            plen: 0,
            root_len: 0,
            layer: 0,
            names: [[0; d::NAME_MAX]; BATCH],
            lens: [0; BATCH],
            kinds: [0; BATCH],
            listed: 0,
            batch: [0; BATCH_BYTES],
            phase: Phase::Idle,
            fails: 0,
            list: None,
            files: 0,
        }
    }

    /// Begins the removal of the layer `layer`.
    pub fn start(&mut self, layer: u8) {
        let root = crate::names::layer_root(layer);
        self.path[..root.len()].copy_from_slice(&root);
        self.plen = root.len();
        self.root_len = root.len();
        self.layer = layer;
        self.fails = 0;
        self.files = 0;
        self.list = None;
        self.phase = Phase::Open;
    }

    /// The list `q<n>` of a SQUASH goes with the first unit of the job.
    pub fn with_list(&mut self, n: Option<u8>) {
        self.list = n;
    }

    /// Gives back the description a job that stops early holds.
    pub fn abort<B: Bulk>(&mut self, bulk: &mut B) {
        if let Phase::Read(h) | Phase::Close(h) = self.phase {
            let _ = bulk.close(h);
        }
        self.phase = Phase::Idle;
    }

    /// One unit: one call to the data file service. An error ends the job.
    pub fn step<B: Bulk>(&mut self, bulk: &mut B) -> R<Progress> {
        let result = self.step_inner(bulk);
        if result.is_err() {
            self.abort(bulk);
        }
        result
    }

    fn failed(&mut self, e: Status) -> R<Progress> {
        self.fails += 1;
        if self.fails >= RETRIES {
            Err(e)
        } else {
            Ok(Progress::More)
        }
    }

    fn step_inner<B: Bulk>(&mut self, bulk: &mut B) -> R<Progress> {
        match self.phase {
            Phase::Idle => Err(Status::BadSize),
            Phase::Done => Ok(Progress::Done),
            Phase::Open => {
                if let Some(n) = self.list.take() {
                    let _ = bulk.unlink(&crate::squash::q_path(n));
                    return Ok(Progress::More);
                }
                match bulk.open(&self.path[..self.plen], d::READ | d::DIRECTORY, 0) {
                    Ok(h) => self.phase = Phase::Read(h),
                    // Not there: the layer is gone already (a job that goes on after a cut).
                    Err(Status::Unknown(d::NO_ENTRY | d::NOT_DIRECTORY)) => {
                        self.phase = if self.plen == self.root_len {
                            Phase::Manifest
                        } else {
                            Phase::Rmdir
                        };
                    }
                    Err(e) => return Err(e),
                }
                Ok(Progress::More)
            }
            Phase::Read(h) => {
                self.listed = 0;
                let (len, _more) = bulk.read_dir_attr(h, &mut self.batch)?;
                let mut at = 0;
                while at < len && self.listed < BATCH {
                    let (e, next) =
                        d::dir_attr_entry(&self.batch[..len], at).ok_or(Status::BadSize)?;
                    at = next;
                    if e.name == b"." || e.name == b".." || e.name.len() > d::NAME_MAX {
                        continue;
                    }
                    let i = self.listed;
                    self.names[i][..e.name.len()].copy_from_slice(e.name);
                    self.lens[i] = e.name.len() as u8;
                    self.kinds[i] = e.kind;
                    self.listed += 1;
                }
                self.phase = Phase::Close(h);
                Ok(Progress::More)
            }
            Phase::Close(h) => {
                bulk.close(h)?;
                self.phase = if self.listed == 0 {
                    Phase::Rmdir
                } else {
                    Phase::Names(0)
                };
                Ok(Progress::More)
            }
            Phase::Names(i) => {
                let len = usize::from(self.lens[i]);
                let at = self.plen + 1 + len;
                if at > PATH {
                    return Err(Status::Unknown(d::NAME_TOO_LONG));
                }
                let plen = self.plen;
                self.path[plen] = b'/';
                self.path[plen + 1..at].copy_from_slice(&self.names[i][..len]);
                if self.kinds[i] == d::KIND_DIRECTORY {
                    // Enter it: its listing is next, and the names left of this batch are listed
                    // again when the walk comes back.
                    self.plen = at;
                    self.phase = Phase::Open;
                    return Ok(Progress::More);
                }
                match bulk.unlink(&self.path[..at]) {
                    Ok(()) => {
                        self.files += 1;
                        if self.files == HALF && crate::cut::armed(crate::cut::REMOVE_MID) {
                            bulk.cut(crate::cut::REMOVE_MID);
                        }
                    }
                    Err(Status::Unknown(d::NO_ENTRY)) => {}
                    Err(e) => {
                        self.phase = Phase::Names(i);
                        return self.failed(e);
                    }
                }
                self.phase = if i + 1 < self.listed {
                    Phase::Names(i + 1)
                } else {
                    Phase::Open
                };
                Ok(Progress::More)
            }
            Phase::Rmdir => {
                match bulk.rmdir(&self.path[..self.plen]) {
                    Ok(()) => self.files += 1,
                    Err(Status::Unknown(d::NO_ENTRY)) => {}
                    Err(e) => return self.failed(e),
                }
                if self.plen == self.root_len {
                    self.phase = Phase::Manifest;
                } else {
                    let up = self.path[..self.plen]
                        .iter()
                        .rposition(|&b| b == b'/')
                        .unwrap_or(self.root_len);
                    self.plen = up.max(self.root_len);
                    self.phase = Phase::Open;
                }
                Ok(Progress::More)
            }
            Phase::Manifest => {
                match bulk.unlink(&crate::seal::manifest_path(self.layer)) {
                    Ok(()) | Err(Status::Unknown(d::NO_ENTRY)) => {}
                    Err(e) => return self.failed(e),
                }
                self.phase = Phase::Inodes;
                Ok(Progress::More)
            }
            Phase::Inodes => {
                match bulk.unlink(&crate::seal::inodes_path(self.layer)) {
                    Ok(()) | Err(Status::Unknown(d::NO_ENTRY)) => {}
                    Err(e) => return self.failed(e),
                }
                self.phase = Phase::Forget;
                Ok(Progress::More)
            }
            Phase::Forget => {
                bulk.read_write(&crate::names::layer_root(self.layer))?;
                self.phase = Phase::Done;
                Ok(Progress::Done)
            }
        }
    }
}

/// The number of files removed at which the cut point `REMOVE_MID` is.
const HALF: u64 = 4;

impl Default for Remove {
    fn default() -> Self {
        Remove::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{FakeBulk, FakeLower, FakeVolume};

    fn tree(v: &mut FakeVolume, files: usize) {
        v.dir("/.layers", 0o700, 0)
            .dir("/.layers/03", 0o755, 0)
            .dir("/.layers/03/a", 0o755, 0)
            .dir("/.layers/03/a/b", 0o755, 0)
            .dir("/.layers/03/a/b/c", 0o755, 0)
            .dir("/.layers/04", 0o755, 0);
        v.file("/.layers/04/keep", 0o644, 0, b"k");
        v.file("/.layers/03.MANIFEST", 0o600, 0, b"m");
        v.file("/.layers/03.INODES", 0o600, 0, b"i");
        v.file("/.layers/04.MANIFEST", 0o600, 0, b"m");
        for i in 0..files {
            v.file(&std::format!("/.layers/03/f{i}"), 0o644, 0, b"x");
            v.file(&std::format!("/.layers/03/a/g{i}"), 0o644, 0, b"x");
        }
        v.file("/.layers/03/a/b/c/deep", 0o644, 0, b"d");
        v.file("/.layers/03/.wh.gone", 0o644, 0, b"");
    }

    fn run(v: &mut FakeVolume, layer: u8) -> (R<Progress>, usize) {
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(v, &mut lower);
        let mut job = Box::new(Remove::new());
        job.start(layer);
        let mut steps = 0;
        loop {
            steps += 1;
            assert!(steps < 5000);
            match job.step(&mut bulk) {
                Ok(Progress::More) => {}
                other => return (other, steps),
            }
        }
    }

    #[test]
    fn a_layer_goes_bottom_up_with_its_manifest_and_inodes_and_its_neighbours_stay() {
        let mut v = FakeVolume::new();
        tree(&mut v, 20);
        let (r, _) = run(&mut v, 3);
        assert_eq!(r, Ok(Progress::Done));
        assert!(v.nodes.keys().all(|k| !k.starts_with(b"/.layers/03")));
        assert!(v.nodes.contains_key(b"/.layers/04/keep".as_slice()));
        assert!(v.nodes.contains_key(b"/.layers/04.MANIFEST".as_slice()));
        // The number may be written again.
        assert!(
            v.read_only.iter().all(|p| p != b"/.layers/03"),
            "READ_WRITE was sent"
        );
    }

    #[test]
    fn a_layer_that_is_gone_is_passed_over_and_a_failed_unlink_ends_the_job_after_its_tries() {
        let mut v = FakeVolume::new();
        tree(&mut v, 2);
        let (r, _) = run(&mut v, 3);
        assert_eq!(r, Ok(Progress::Done));
        // Again, with nothing left: the files that are not there are no error.
        let (r, _) = run(&mut v, 3);
        assert_eq!(r, Ok(Progress::Done));
        let mut v = FakeVolume::new();
        tree(&mut v, 2);
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(&mut v, &mut lower);
        bulk.fail = Some(("unlink", Status::Unknown(d::NO_SPACE)));
        let mut job = Box::new(Remove::new());
        job.start(3);
        let mut ended = None;
        for _ in 0..200 {
            match job.step(&mut bulk) {
                Ok(Progress::More) => {}
                other => {
                    ended = Some(other);
                    break;
                }
            }
        }
        assert_eq!(ended, Some(Err(Status::Unknown(d::NO_SPACE))));
    }
}
