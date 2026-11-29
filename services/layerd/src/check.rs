// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The check of a sealed layer (the layered file system, step C5 part B), a job of the worker
//! thread. It walks the layer in the canonical order (`walk`) and compares each line it makes with
//! the next line of the MANIFEST, field by field, and at the end the SHA-256 of the MANIFEST with
//! the root of the layer. The first difference stops the job: the path it names is the first one
//! that is on the volume and not in the MANIFEST, or in the MANIFEST and not on the volume, or
//! whose line differs. A MANIFEST that is not a MANIFEST, or whose root is not the layer's, names
//! itself.
//!
//! The MANIFEST is read a cell of 64 KiB a unit into a buffer of the job (the second cell of the
//! window is the walk's), and hashed as it is read.

use crate::manifest::{self, Line};
use crate::seal::{inodes_path, manifest_path};
use crate::volume::{Bulk, CELL, R};
use crate::walk::{Step, Walk};
use core::cmp::Ordering;
use sha2::{Digest, Sha256};

/// What a unit ended with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    More,
    /// Every line matched and the root is the layer's: the files hashed.
    Clean {
        files: u64,
    },
    /// A difference: the path is in `Check::bad`.
    Bad,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    Open,
    Walking,
    /// A line of the walk waits for the line of the MANIFEST.
    Compare,
    /// The line matched: the number of the entry is compared with the one of INODES.
    Number,
    /// The MANIFEST has no line left: INODES has no number left either.
    Numbers,
    /// The walk is done: no line of the MANIFEST may be left.
    Tail,
    Close,
}

enum Fetch {
    Line,
    /// A call was made (a cell of the MANIFEST read): the next unit goes on.
    Called,
    End,
    /// The MANIFEST is not one.
    Broken,
}

pub struct Check {
    state: State,
    layer: u8,
    root: [u8; 32],
    roots: [[u8; 32]; proto_layer::LAYERS_MAX],
    roots_n: usize,
    chain: Option<[u8; 32]>,
    sha: Option<Sha256>,
    handle: Option<u32>,
    offset: u64,
    buf: [u8; CELL],
    pos: usize,
    len: usize,
    eof: bool,
    reader: manifest::Reader,
    /// INODES, read a cell at a time as the MANIFEST is: the numbers of the entries.
    ihandle: Option<u32>,
    ioffset: u64,
    ibuf: [u8; CELL],
    ipos: usize,
    ilen: usize,
    ieof: bool,
    /// The path of the first difference.
    bad: [u8; manifest::PATH_MAX],
    bad_len: usize,
    done: Option<Progress>,
}

/// The name a damaged MANIFEST gives.
pub const MANIFEST_NAME: &[u8] = b"MANIFEST";
/// The name a damaged INODES gives.
pub const INODES_NAME: &[u8] = b"INODES";
/// The name a chain id that is not the roots' gives.
pub const CHAIN_NAME: &[u8] = b"chain";

impl Check {
    pub const fn new() -> Check {
        Check {
            state: State::Idle,
            layer: 0,
            root: [0; 32],
            roots: [[0; 32]; proto_layer::LAYERS_MAX],
            roots_n: 0,
            chain: None,
            sha: None,
            handle: None,
            offset: 0,
            buf: [0; CELL],
            pos: 0,
            len: 0,
            eof: false,
            reader: manifest::Reader::new(),
            ihandle: None,
            ioffset: 0,
            ibuf: [0; CELL],
            ipos: 0,
            ilen: 0,
            ieof: false,
            bad: [0; manifest::PATH_MAX],
            bad_len: 0,
            done: None,
        }
    }

    /// Begins the check of the layer `layer` whose root is `root`.
    /// The roots from the bottom of the main stack to the layer and the chain id COMPOSITION holds
    /// for it: at the end the chain id is worked out again from the roots.
    pub fn set_chain(&mut self, roots: &[[u8; 32]], chain: Option<[u8; 32]>) {
        self.roots[..roots.len()].copy_from_slice(roots);
        self.roots_n = roots.len();
        self.chain = chain;
    }

    fn chain_holds(&self) -> bool {
        let Some(kept) = self.chain else {
            return true;
        };
        let mut below: Option<[u8; 32]> = None;
        for root in &self.roots[..self.roots_n] {
            below = Some(manifest::chain(below.as_ref(), root));
        }
        below.is_none_or(|c| c == kept)
    }

    pub fn start(&mut self, layer: u8, root: [u8; 32]) {
        self.state = State::Open;
        self.layer = layer;
        self.root = root;
        self.sha = Some(Sha256::new());
        self.roots_n = 0;
        self.chain = None;
        self.handle = None;
        self.offset = 0;
        self.pos = 0;
        self.len = 0;
        self.eof = false;
        self.reader.reset();
        self.ihandle = None;
        self.ioffset = 0;
        self.ipos = 0;
        self.ilen = 0;
        self.ieof = false;
        self.bad_len = 0;
        self.done = None;
    }

    /// The path of the difference `step` ended with.
    pub fn bad(&self) -> &[u8] {
        &self.bad[..self.bad_len]
    }

    pub fn abort<B: Bulk>(&mut self, walk: &mut Walk, bulk: &mut B) {
        walk.abort(bulk);
        if let Some(h) = self.handle.take() {
            bulk.close_frozen(h);
        }
        if let Some(h) = self.ihandle.take() {
            bulk.close_frozen(h);
        }
        self.state = State::Idle;
    }

    /// The next number of INODES: a call is made when the buffer is out (`Called`); `End` when
    /// the file has no number left.
    fn next_number<B: Bulk>(&mut self, bulk: &mut B) -> R<(Fetch, u64)> {
        if self.ipos + 8 <= self.ilen {
            let n = u64::from_le_bytes(
                self.ibuf[self.ipos..self.ipos + 8]
                    .try_into()
                    .unwrap_or([0; 8]),
            );
            self.ipos += 8;
            return Ok((Fetch::Line, n));
        }
        if self.ipos < self.ilen {
            // A number cut short.
            return Ok((Fetch::Broken, 0));
        }
        if self.ieof {
            return Ok((Fetch::End, 0));
        }
        let h = self.ihandle.ok_or(proto_wire::Status::BadSize)?;
        let n = bulk.read_frozen(h, self.ioffset, CELL, CELL)?.min(CELL);
        self.ibuf[..n].copy_from_slice(&bulk.second_cell()[..n]);
        self.ioffset += n as u64;
        self.ipos = 0;
        self.ilen = n;
        if n < CELL {
            self.ieof = true;
        }
        Ok((Fetch::Called, 0))
    }

    fn name(&mut self, path: &[u8]) {
        let n = path.len().min(self.bad.len());
        self.bad[..n].copy_from_slice(&path[..n]);
        self.bad_len = n;
    }

    /// The next line of the MANIFEST, reading a cell when the buffer is out of bytes.
    fn fetch<B: Bulk>(&mut self, bulk: &mut B) -> R<Fetch> {
        loop {
            if self.pos < self.len {
                let mut rest = &self.buf[self.pos..self.len];
                let before = rest.len();
                let r = self.reader.feed(&mut rest);
                self.pos += before - rest.len();
                match r {
                    Ok(true) => return Ok(Fetch::Line),
                    Ok(false) => continue,
                    Err(_) => return Ok(Fetch::Broken),
                }
            }
            if self.eof {
                return Ok(if self.reader.at_boundary() {
                    Fetch::End
                } else {
                    Fetch::Broken
                });
            }
            let h = self.handle.ok_or(proto_wire::Status::BadSize)?;
            let n = bulk.read_frozen(h, self.offset, CELL, CELL)?.min(CELL);
            self.buf[..n].copy_from_slice(&bulk.second_cell()[..n]);
            if let Some(sha) = self.sha.as_mut() {
                sha.update(&self.buf[..n]);
            }
            self.offset += n as u64;
            self.pos = 0;
            self.len = n;
            if n < CELL {
                self.eof = true;
            }
            return Ok(Fetch::Called);
        }
    }

    fn finish<B: Bulk>(&mut self, walk: &mut Walk, bulk: &mut B, result: Progress) -> Progress {
        walk.abort(bulk);
        self.state = State::Close;
        self.done = Some(result);
        result
    }

    /// One unit of work. An error stops the check: `abort` gives back what it holds.
    pub fn step<B: Bulk>(&mut self, walk: &mut Walk, bulk: &mut B) -> R<Progress> {
        let r = self.step_inner(walk, bulk);
        if r.is_err() {
            self.abort(walk, bulk);
        }
        r
    }

    fn step_inner<B: Bulk>(&mut self, walk: &mut Walk, bulk: &mut B) -> R<Progress> {
        match self.state {
            State::Idle => Err(proto_wire::Status::BadSize),
            State::Open => {
                self.handle = Some(bulk.open_frozen(&manifest_path(self.layer))?);
                self.ihandle = Some(bulk.open_frozen(&inodes_path(self.layer))?);
                walk.start(&crate::names::layer_root(self.layer));
                self.state = State::Walking;
                Ok(Progress::More)
            }
            State::Walking => {
                match walk.step(bulk)? {
                    Step::More => {}
                    Step::Entry => self.state = State::Compare,
                    Step::Done => self.state = State::Tail,
                }
                Ok(Progress::More)
            }
            State::Compare => match self.fetch(bulk)? {
                Fetch::Called => Ok(Progress::More),
                Fetch::Broken => {
                    self.name(MANIFEST_NAME);
                    Ok(self.finish(walk, bulk, Progress::Bad))
                }
                Fetch::End => {
                    let path = walk.line().0.path;
                    self.name(path);
                    Ok(self.finish(walk, bulk, Progress::Bad))
                }
                Fetch::Line => {
                    let (made, _) = walk.line();
                    let Some(kept) = self.reader.line() else {
                        self.name(MANIFEST_NAME);
                        return Ok(self.finish(walk, bulk, Progress::Bad));
                    };
                    if same(&made, &kept) {
                        self.state = State::Number;
                        return Ok(Progress::More);
                    }
                    // The first path of the two in the canonical order is the one that is not in
                    // the other; when the paths are the same the line differs.
                    let path = match manifest::order(made.path, kept.path) {
                        Ordering::Greater => kept.path,
                        _ => made.path,
                    };
                    let mut copy = [0u8; manifest::PATH_MAX];
                    copy[..path.len()].copy_from_slice(path);
                    let n = path.len();
                    self.name(&copy[..n]);
                    Ok(self.finish(walk, bulk, Progress::Bad))
                }
            },
            State::Number => {
                let (got, n) = self.next_number(bulk)?;
                match got {
                    Fetch::Called => Ok(Progress::More),
                    Fetch::Line
                        if n == walk.line().1 || cfg!(feature = "break-layerd-check-no-read") =>
                    {
                        self.state = State::Walking;
                        Ok(Progress::More)
                    }
                    _ => {
                        // A number that is not the entry's, or INODES with none left for it.
                        let path = walk.line().0.path;
                        self.name(path);
                        Ok(self.finish(walk, bulk, Progress::Bad))
                    }
                }
            }
            State::Numbers => {
                let (got, _) = self.next_number(bulk)?;
                match got {
                    Fetch::Called => Ok(Progress::More),
                    Fetch::End if !self.chain_holds() => {
                        self.name(CHAIN_NAME);
                        Ok(self.finish(walk, bulk, Progress::Bad))
                    }
                    Fetch::End => {
                        let files = walk.files;
                        Ok(self.finish(walk, bulk, Progress::Clean { files }))
                    }
                    _ => {
                        self.name(INODES_NAME);
                        Ok(self.finish(walk, bulk, Progress::Bad))
                    }
                }
            }
            State::Tail => match self.fetch(bulk)? {
                Fetch::Called => Ok(Progress::More),
                Fetch::Broken => {
                    self.name(MANIFEST_NAME);
                    Ok(self.finish(walk, bulk, Progress::Bad))
                }
                Fetch::Line => {
                    let mut copy = [0u8; manifest::PATH_MAX];
                    let path = self.reader.line().map_or(MANIFEST_NAME, |l| l.path);
                    copy[..path.len()].copy_from_slice(path);
                    let n = path.len();
                    self.name(&copy[..n]);
                    Ok(self.finish(walk, bulk, Progress::Bad))
                }
                Fetch::End => {
                    let digest: [u8; 32] = self.sha.take().map_or([0; 32], |s| s.finalize().into());
                    // The deliberate break `break-layerd-check-no-read`: the check compares the
                    // names and sizes and skips the sums (see `same`) and the root.
                    if digest != self.root && !cfg!(feature = "break-layerd-check-no-read") {
                        self.name(MANIFEST_NAME);
                        return Ok(self.finish(walk, bulk, Progress::Bad));
                    }
                    self.state = State::Numbers;
                    Ok(Progress::More)
                }
            },
            State::Close => {
                if let Some(h) = self.handle.take() {
                    bulk.close_frozen(h);
                }
                if let Some(h) = self.ihandle.take() {
                    bulk.close_frozen(h);
                }
                self.state = State::Idle;
                Ok(self.done.take().unwrap_or(Progress::Bad))
            }
        }
    }
}

/// The lines are the same line.
fn same(a: &Line<'_>, b: &Line<'_>) -> bool {
    if cfg!(feature = "break-layerd-check-no-read") {
        return a.path == b.path && a.size == b.size;
    }
    a == b
}

impl Default for Check {
    fn default() -> Self {
        Check::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seal;
    use crate::testkit::{FakeBulk, FakeLower, FakeVolume};
    use proto_data as d;
    use proto_wire::Status;
    use std::vec::Vec;

    fn volume() -> (FakeVolume, [u8; 32]) {
        let mut v = FakeVolume::new();
        v.dir("/.layers", 0o700, 0)
            .dir("/.layers/work", 0o700, 0)
            .dir("/.layers/01", 0o755, 0);
        v.dir("/.layers/01/etc", 0o755, 0)
            .file("/.layers/01/etc/hosts", 0o644, 0, b"127.0.0.1 localhost\n")
            .file("/.layers/01/etc/empty", 0o600, 0, b"")
            .file("/.layers/01/a", 0o644, 0, &[9; 70_000])
            .dir("/.layers/01/z", 0o700, 7);
        let mut lower = FakeLower::new();
        let root = {
            let mut bulk = FakeBulk::new(&mut v, &mut lower);
            let (done, _) = seal::tests::sealed(&mut bulk, 1);
            let seal::Progress::Done { root, .. } = done else {
                unreachable!()
            };
            root
        };
        (v, root)
    }

    fn run(v: &mut FakeVolume, root: [u8; 32]) -> (Progress, Vec<u8>) {
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(v, &mut lower);
        let mut walk = std::boxed::Box::new(Walk::new());
        let mut check = std::boxed::Box::new(Check::new());
        check.start(1, root);
        loop {
            match check.step(&mut walk, &mut bulk).unwrap() {
                Progress::More => {}
                done => {
                    assert_eq!(bulk.open_fds(), 0);
                    return (done, check.bad().to_vec());
                }
            }
        }
    }

    #[test]
    fn a_layer_that_matches_its_manifest_is_clean() {
        let (mut v, root) = volume();
        assert_eq!(
            run(&mut v, root),
            (Progress::Clean { files: 3 }, Vec::new())
        );
        // The check changed nothing on the volume.
        assert!(v.nodes.contains_key(b"/.layers/01.MANIFEST".as_slice()));
    }

    #[test]
    fn one_byte_of_a_file_names_the_file() {
        let (mut v, root) = volume();
        v.nodes
            .get_mut(b"/.layers/01/etc/hosts".as_slice())
            .unwrap()
            .data[3] ^= 1;
        assert_eq!(run(&mut v, root), (Progress::Bad, b"/etc/hosts".to_vec()));
        // A byte past the first cell of a big file.
        let (mut v, root) = volume();
        v.nodes.get_mut(b"/.layers/01/a".as_slice()).unwrap().data[69_999] ^= 1;
        assert_eq!(run(&mut v, root), (Progress::Bad, b"/a".to_vec()));
    }

    #[test]
    fn a_name_added_a_name_gone_and_a_mode_changed_are_found() {
        let (mut v, root) = volume();
        v.file("/.layers/01/etc/new", 0o644, 0, b"x");
        assert_eq!(run(&mut v, root), (Progress::Bad, b"/etc/new".to_vec()));
        let (mut v, root) = volume();
        v.nodes.remove(b"/.layers/01/etc/empty".as_slice());
        assert_eq!(run(&mut v, root), (Progress::Bad, b"/etc/empty".to_vec()));
        let (mut v, root) = volume();
        v.nodes.get_mut(b"/.layers/01/z".as_slice()).unwrap().mode = 0o755;
        assert_eq!(run(&mut v, root), (Progress::Bad, b"/z".to_vec()));
        let (mut v, root) = volume();
        v.nodes.get_mut(b"/.layers/01/a".as_slice()).unwrap().uid = 3;
        assert_eq!(run(&mut v, root), (Progress::Bad, b"/a".to_vec()));
        // The last name of the layer gone: the MANIFEST has a line the volume does not.
        let (mut v, root) = volume();
        v.nodes.remove(b"/.layers/01/z".as_slice());
        assert_eq!(run(&mut v, root), (Progress::Bad, b"/z".to_vec()));
    }

    #[test]
    fn a_number_of_inodes_that_is_not_the_entrys_names_the_file() {
        // The lines in order: /a, /etc, /etc/empty, /etc/hosts, /z.
        let (mut v, root) = volume();
        v.nodes
            .get_mut(b"/.layers/01.INODES".as_slice())
            .unwrap()
            .data[8] ^= 1;
        assert_eq!(run(&mut v, root), (Progress::Bad, b"/etc".to_vec()));
        // A number too many, and one too few.
        let (mut v, root) = volume();
        v.nodes
            .get_mut(b"/.layers/01.INODES".as_slice())
            .unwrap()
            .data
            .extend_from_slice(&[0; 8]);
        assert_eq!(run(&mut v, root), (Progress::Bad, INODES_NAME.to_vec()));
        let (mut v, root) = volume();
        v.nodes
            .get_mut(b"/.layers/01.INODES".as_slice())
            .unwrap()
            .data
            .truncate(24);
        assert_eq!(run(&mut v, root).0, Progress::Bad);
    }

    #[test]
    fn a_damaged_manifest_names_itself() {
        let (mut v, root) = volume();
        // A byte of a sum: the line differs from the volume's first.
        let m = v.nodes.get_mut(b"/.layers/01.MANIFEST".as_slice()).unwrap();
        m.data[3] = if m.data[3] == b'0' { b'1' } else { b'0' };
        let (done, path) = run(&mut v, root);
        assert_eq!(done, Progress::Bad);
        assert!(path == b"/a" || path == MANIFEST_NAME, "{path:?}");
        // Trailing bytes after the last line: the lines match, the root does not.
        let (mut v, root) = volume();
        v.nodes
            .get_mut(b"/.layers/01.MANIFEST".as_slice())
            .unwrap()
            .data
            .push(b'\n');
        let (done, path) = run(&mut v, root);
        assert_eq!(done, Progress::Bad);
        assert_eq!(path, MANIFEST_NAME);
    }

    #[test]
    fn a_failed_read_ends_the_check_with_no_descriptor_open() {
        let (mut v, root) = volume();
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(&mut v, &mut lower);
        bulk.fail = Some(("read_frozen", Status::Unknown(d::IO)));
        let mut walk = std::boxed::Box::new(Walk::new());
        let mut check = std::boxed::Box::new(Check::new());
        check.start(1, root);
        let mut failed = false;
        for _ in 0..100 {
            if check.step(&mut walk, &mut bulk).is_err() {
                failed = true;
                break;
            }
        }
        assert!(failed);
        assert_eq!(bulk.open_fds(), 0);
    }
}
