// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The start from MANIFEST (the layered file system, step C5 part B): the worker's side. For a
//! sealed frozen layer the build of the index reads no directory of the volume and no content: the
//! worker reads `NN.MANIFEST` and `NN.INODES` and gives the loop the lines of the MANIFEST with
//! the number of each entry, in chunks of whole lines (`Chunk`), and the loop puts them into the
//! index (`Scan::load_step`).
//!
//! The job reads the MANIFEST twice. The first pass, the check, reads it a cell of 64 KiB a unit
//! through the second cell of the window, hashes it, holds its lines to the format and the order,
//! notes the directories that hold the opaque marker (`Opaque`: the loop must know a directory is
//! opaque before it takes the names of the directory, and the marker sorts among them), and compares
//! the root with the one COMPOSITION has, and the size of INODES with eight bytes a line. A layer
//! that does not match ends the job as `Mismatch` before the loop has had a name of it. The second
//! pass hands the chunks over. No content of a file is read.

use crate::manifest::{self, LINE_MAX};
use crate::scan::{Special, special};
use crate::seal::{inodes_path, manifest_path};
use crate::volume::{Bulk, CELL, R};
use proto_data as d;
use proto_wire::Status;
use sha2::{Digest, Sha256};

/// The lines a layer may have for the service to start from its MANIFEST: the bits of `Opaque`.
pub const LINES_MAX: usize = 1 << 17;
/// The directory at this depth below the root of the layer (the deepest path has 247).
const DEPTH: usize = crate::walk::DEPTH_MAX + 1;

/// The directories of the layer that hold an opaque marker, by the number of their line in the
/// MANIFEST, and the root of the layer.
pub struct Opaque {
    bits: [u8; LINES_MAX / 8],
    pub root: bool,
}

impl Opaque {
    pub const fn new() -> Opaque {
        Opaque {
            bits: [0; LINES_MAX / 8],
            root: false,
        }
    }

    pub fn clear(&mut self) {
        self.bits.fill(0);
        self.root = false;
    }

    fn set(&mut self, line: u64) {
        if let Some(b) = self.bits.get_mut((line / 8) as usize) {
            *b |= 1 << (line % 8);
        }
    }

    /// Whether the directory of the line `line` holds the marker.
    pub fn get(&self, line: u64) -> bool {
        self.bits
            .get((line / 8) as usize)
            .is_some_and(|b| b >> (line % 8) & 1 != 0)
    }
}

impl Default for Opaque {
    fn default() -> Self {
        Opaque::new()
    }
}

/// What the loop needs of a line, made by the worker: the offset of the line in the text, the
/// name and its place in the line, the depth, the kind, the owner, the permission bits and the
/// number of the entry. The loop does no pass over a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineMeta {
    pub at: u32,
    pub ino: u64,
    pub uid: u32,
    pub gid: u32,
    pub name_at: u16,
    pub mode: u16,
    pub name_len: u8,
    pub depth: u8,
    pub dir: bool,
}

const NO_LINE: LineMeta = LineMeta {
    at: 0,
    ino: 0,
    uid: 0,
    gid: 0,
    name_at: 0,
    mode: 0,
    name_len: 0,
    depth: 0,
    dir: false,
};

/// The lines a chunk holds at most: at 19 bytes a line.
pub const LINES_PER_CHUNK: usize = (CELL + LINE_MAX) / 19 + 1;

/// A chunk of whole lines, and what the loop needs of each.
pub struct Chunk {
    pub text: [u8; CELL + LINE_MAX],
    pub len: usize,
    pub meta: [LineMeta; LINES_PER_CHUNK],
    pub lines: usize,
    /// The number of the first line of the chunk in the MANIFEST.
    pub first: u64,
    /// No line follows.
    pub last: bool,
}

impl Chunk {
    pub const fn new() -> Chunk {
        Chunk {
            text: [0; CELL + LINE_MAX],
            len: 0,
            meta: [NO_LINE; LINES_PER_CHUNK],
            lines: 0,
            first: 0,
            last: false,
        }
    }

    /// The name of the line `i`.
    pub fn name(&self, i: usize) -> &[u8] {
        let m = &self.meta[i];
        let from = m.at as usize + usize::from(m.name_at);
        &self.text[from..from + usize::from(m.name_len)]
    }

    /// A copy of what the chunk holds (the tests, which keep chunks apart).
    pub fn copy_from(&mut self, other: &Chunk) {
        self.text[..other.len].copy_from_slice(&other.text[..other.len]);
        self.meta[..other.lines].copy_from_slice(&other.meta[..other.lines]);
        (self.len, self.lines, self.first, self.last) =
            (other.len, other.lines, other.first, other.last);
    }
}

impl Default for Chunk {
    fn default() -> Self {
        Chunk::new()
    }
}

/// What a unit ended with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Out {
    More,
    /// A chunk is ready in the `Chunk` given to `step`; the next call goes on past it.
    Chunk,
    /// Every chunk is given.
    Loaded,
    /// The second read of the MANIFEST hashes to another root than the first.
    Changed,
    /// The layer does not match its manifest: the file is not one, its root or the size of INODES
    /// is not the one expected, or a file is missing.
    Mismatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    CheckOpen,
    CheckRead,
    CheckEnd,
    FeedOpen,
    FeedOpenInodes,
    FeedRead,
    FeedInodes,
    FeedOut,
}

pub struct Feeder {
    state: State,
    layer: u8,
    root: [u8; 32],
    sha: Option<Sha256>,
    /// The hash of the second read.
    again: Option<Sha256>,
    handle: Option<u32>,
    inodes: Option<u32>,
    offset: u64,
    reader: manifest::Reader,
    /// The line of the last directory at each depth, for the notes of the opaque markers.
    dirs: [u64; DEPTH],
    lines: u64,
    /// The bytes of a partial line the chunk holds after its whole lines, and the lines and bytes
    /// of the chunk being made.
    carry: usize,
    chunk_bytes: usize,
    chunk_lines: usize,
    eof: bool,
    next_line: u64,
}

impl Feeder {
    pub const fn new() -> Feeder {
        Feeder {
            state: State::Idle,
            layer: 0,
            root: [0; 32],
            sha: None,
            again: None,
            handle: None,
            inodes: None,
            offset: 0,
            reader: manifest::Reader::new(),
            dirs: [0; DEPTH],
            lines: 0,
            carry: 0,
            chunk_bytes: 0,
            chunk_lines: 0,
            eof: false,
            next_line: 0,
        }
    }

    /// Begins the load of the layer `layer`, whose root is `root`.
    pub fn start(&mut self, layer: u8, root: [u8; 32], opaque: &mut Opaque) {
        *self = Feeder::new();
        self.layer = layer;
        self.root = root;
        self.sha = Some(Sha256::new());
        self.state = State::CheckOpen;
        opaque.clear();
    }

    /// Gives back what a job that stops early holds.
    pub fn abort<B: Bulk>(&mut self, bulk: &mut B) {
        if let Some(h) = self.handle.take() {
            bulk.close_frozen(h);
        }
        if let Some(h) = self.inodes.take() {
            bulk.close_frozen(h);
        }
        self.state = State::Idle;
    }

    /// Whether the second read of the MANIFEST (the chunks) has begun.
    #[cfg(test)]
    pub fn in_second_pass(&self) -> bool {
        matches!(
            self.state,
            State::FeedOpen
                | State::FeedOpenInodes
                | State::FeedRead
                | State::FeedInodes
                | State::FeedOut
        )
    }

    /// The lines of the layer, once the check is done.
    pub fn lines(&self) -> u64 {
        self.lines
    }

    fn note(&mut self, line: &manifest::Line<'_>, opaque: &mut Opaque) {
        let path = line.path;
        let depth = path.iter().filter(|&&c| c == b'/').count();
        let name = path.rsplit(|&c| c == b'/').next().unwrap_or(b"");
        if line.is_dir() {
            if let Some(slot) = self.dirs.get_mut(depth) {
                *slot = self.lines;
            }
        } else if special(name) == Special::Opaque {
            if depth == 1 {
                opaque.root = true;
            } else if let Some(&dir) = self.dirs.get(depth - 1) {
                opaque.set(dir);
            }
        }
    }

    /// One unit of work. An error stops the job: `abort` gives back what it holds.
    pub fn step<B: Bulk>(
        &mut self,
        bulk: &mut B,
        chunk: &mut Chunk,
        opaque: &mut Opaque,
    ) -> R<Out> {
        let r = self.step_inner(bulk, chunk, opaque);
        if matches!(
            r,
            Err(_) | Ok(Out::Mismatch) | Ok(Out::Loaded) | Ok(Out::Changed)
        ) {
            self.abort(bulk);
        }
        r
    }

    /// The end of the second read: its hash must be the root of the first.
    fn loaded<B: Bulk>(&mut self, bulk: &mut B) -> R<Out> {
        let digest: [u8; 32] = self.again.take().map_or([0; 32], |s| s.finalize().into());
        self.abort(bulk);
        Ok(if digest == self.root {
            Out::Loaded
        } else {
            Out::Changed
        })
    }

    fn mismatch<B: Bulk>(&mut self, bulk: &mut B) -> R<Out> {
        self.abort(bulk);
        Ok(Out::Mismatch)
    }

    fn step_inner<B: Bulk>(
        &mut self,
        bulk: &mut B,
        chunk: &mut Chunk,
        opaque: &mut Opaque,
    ) -> R<Out> {
        match self.state {
            State::Idle => Err(Status::BadSize),
            State::CheckOpen => {
                match bulk.open_frozen(&manifest_path(self.layer)) {
                    Ok(h) => self.handle = Some(h),
                    Err(Status::Unknown(d::NO_ENTRY)) => return self.mismatch(bulk),
                    Err(e) => return Err(e),
                }
                self.state = State::CheckRead;
                Ok(Out::More)
            }
            State::CheckRead => {
                let h = self.handle.ok_or(Status::BadSize)?;
                let n = bulk.read_frozen(h, self.offset, CELL, CELL)?.min(CELL);
                let cell = &bulk.second_cell()[..n];
                if let Some(sha) = self.sha.as_mut() {
                    sha.update(cell);
                }
                self.offset += n as u64;
                let mut rest = cell;
                while !rest.is_empty() {
                    match self.reader.feed(&mut rest) {
                        Ok(false) => {}
                        Ok(true) => {
                            if self.lines as usize >= LINES_MAX {
                                return Err(Status::Unknown(d::TOO_BIG));
                            }
                            // The line was checked by the reader; it is parsed again to be noted.
                            if let Some(line) = self.reader.line() {
                                let line = manifest::Line { ..line };
                                // The reader borrows `self`; the note needs the line apart.
                                let mut copy = [0u8; manifest::PATH_MAX];
                                let p = line.path;
                                copy[..p.len()].copy_from_slice(p);
                                let plain = manifest::Line {
                                    path: &copy[..p.len()],
                                    ..line
                                };
                                self.note(&plain, opaque);
                            }
                            self.lines += 1;
                        }
                        Err(_) => return self.mismatch(bulk),
                    }
                }
                if n < CELL {
                    self.state = State::CheckEnd;
                }
                Ok(Out::More)
            }
            State::CheckEnd => {
                if !self.reader.at_boundary() {
                    return self.mismatch(bulk);
                }
                let digest: [u8; 32] = self.sha.take().map_or([0; 32], |s| s.finalize().into());
                if digest != self.root {
                    return self.mismatch(bulk);
                }
                match bulk.stat(&inodes_path(self.layer)) {
                    Ok(s) if s.size == 8 * self.lines => {}
                    Ok(_) | Err(Status::Unknown(d::NO_ENTRY)) => return self.mismatch(bulk),
                    Err(e) => return Err(e),
                }
                if let Some(h) = self.handle.take() {
                    bulk.close_frozen(h);
                }
                self.state = State::FeedOpen;
                Ok(Out::More)
            }
            State::FeedOpen => {
                self.handle = Some(bulk.open_frozen(&manifest_path(self.layer))?);
                self.offset = 0;
                self.again = Some(Sha256::new());
                self.state = State::FeedOpenInodes;
                Ok(Out::More)
            }
            State::FeedOpenInodes => {
                self.inodes = Some(bulk.open_frozen(&inodes_path(self.layer))?);
                self.state = State::FeedRead;
                Ok(Out::More)
            }
            State::FeedRead => {
                if self.eof && self.carry == 0 {
                    return self.loaded(bulk);
                }
                let h = self.handle.ok_or(Status::BadSize)?;
                let n = if self.eof {
                    0
                } else {
                    let n = bulk.read_frozen(h, self.offset, CELL, CELL)?.min(CELL);
                    chunk.text[self.carry..self.carry + n]
                        .copy_from_slice(&bulk.second_cell()[..n]);
                    if let Some(sha) = self.again.as_mut() {
                        sha.update(&bulk.second_cell()[..n]);
                    }
                    self.offset += n as u64;
                    if n < CELL {
                        self.eof = true;
                    }
                    n
                };
                let total = self.carry + n;
                let aligned = chunk.text[..total]
                    .iter()
                    .rposition(|&c| c == b'\n')
                    .map_or(0, |i| i + 1);
                if self.eof && aligned < total {
                    // A last line with no newline.
                    return self.mismatch(bulk);
                }
                if aligned == 0 && !self.eof {
                    if total >= LINE_MAX {
                        return self.mismatch(bulk);
                    }
                    self.carry = total;
                    return Ok(Out::More);
                }
                self.chunk_bytes = aligned;
                self.chunk_lines = chunk.text[..aligned]
                    .iter()
                    .filter(|&&c| c == b'\n')
                    .count();
                self.carry = total - aligned;
                self.state = State::FeedInodes;
                Ok(Out::More)
            }
            State::FeedInodes => {
                let h = self.inodes.ok_or(Status::BadSize)?;
                let want = 8 * self.chunk_lines;
                if want > 0 {
                    let got = bulk.read_frozen(h, 8 * self.next_line, CELL, want)?;
                    if got != want {
                        return self.mismatch(bulk);
                    }
                }
                // What the loop needs of each line, from the line and its number.
                let numbers = &bulk.second_cell()[..want];
                let mut at = 0;
                for i in 0..self.chunk_lines {
                    let rest = &chunk.text[at..self.chunk_bytes];
                    let Some(end) = rest.iter().position(|&c| c == b'\n') else {
                        return self.mismatch(bulk);
                    };
                    let Some(q) = manifest::parse_quick(&rest[..end]) else {
                        return self.mismatch(bulk);
                    };
                    let Some(slash) = q.path.iter().rposition(|&c| c == b'/') else {
                        return self.mismatch(bulk);
                    };
                    let path_at = end - q.path.len();
                    let name_len = q.path.len() - slash - 1;
                    if name_len == 0 || name_len > 255 {
                        return self.mismatch(bulk);
                    }
                    let depth = q.path.iter().filter(|&&c| c == b'/').count();
                    chunk.meta[i] = LineMeta {
                        at: at as u32,
                        ino: u64::from_le_bytes(
                            numbers[8 * i..8 * i + 8].try_into().unwrap_or([0; 8]),
                        ),
                        uid: q.uid,
                        gid: q.gid,
                        name_at: (path_at + slash + 1) as u16,
                        mode: (q.mode & 0o7777) as u16,
                        name_len: name_len as u8,
                        depth: depth.min(255) as u8,
                        dir: q.dir,
                    };
                    at += end + 1;
                }
                chunk.len = self.chunk_bytes;
                chunk.lines = self.chunk_lines;
                chunk.first = self.next_line;
                chunk.last = self.eof && self.carry == 0;
                self.next_line += self.chunk_lines as u64;
                self.state = State::FeedOut;
                Ok(Out::Chunk)
            }
            State::FeedOut => {
                // The loop took the chunk: what is left of the cell (a partial line) moves to the
                // front.
                chunk
                    .text
                    .copy_within(self.chunk_bytes..self.chunk_bytes + self.carry, 0);
                self.state = State::FeedRead;
                if self.eof && self.carry == 0 {
                    return self.loaded(bulk);
                }
                Ok(Out::More)
            }
        }
    }
}

impl Default for Feeder {
    fn default() -> Self {
        Feeder::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{FakeBulk, FakeLower, FakeVolume};
    use std::boxed::Box;
    use std::vec::Vec;

    fn sealed_volume() -> (FakeVolume, [u8; 32]) {
        let mut v = FakeVolume::new();
        v.dir("/.layers", 0o700, 0)
            .dir("/.layers/work", 0o700, 0)
            .dir("/.layers/01", 0o755, 0);
        v.file("/.layers/01/.wh..wh..opq", 0o000, 0, b"")
            .dir("/.layers/01/a", 0o755, 0)
            .file("/.layers/01/a/f", 0o644, 0, b"fff")
            .dir("/.layers/01/b", 0o755, 0)
            .file("/.layers/01/b/.wh..wh..opq", 0o000, 0, b"")
            .file("/.layers/01/b/g", 0o644, 0, b"g")
            .dir("/.layers/01/c", 0o755, 0)
            .dir("/.layers/01/c/d", 0o755, 0)
            .file("/.layers/01/c/d/.wh..wh..opq", 0o000, 0, b"");
        for k in 0..40 {
            v.file(&std::format!("/.layers/01/c/n{k:03}"), 0o644, 0, b"x");
        }
        let mut lower = FakeLower::new();
        let root = {
            let mut bulk = FakeBulk::new(&mut v, &mut lower);
            let (done, _) = crate::seal::tests::sealed(&mut bulk, 1);
            let crate::seal::Progress::Done { root, .. } = done else {
                unreachable!()
            };
            root
        };
        (v, root)
    }

    struct Fed {
        out: Out,
        text: Vec<u8>,
        inodes: Vec<u8>,
        chunks: usize,
        opaque: Box<Opaque>,
    }

    fn run(v: &mut FakeVolume, root: [u8; 32]) -> Fed {
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(v, &mut lower);
        let mut feeder = Box::new(Feeder::new());
        let mut chunk = Box::new(Chunk::new());
        let mut opaque = Box::new(Opaque::new());
        feeder.start(1, root, &mut opaque);
        let (mut text, mut inodes, mut chunks) = (Vec::new(), Vec::new(), 0);
        for _ in 0..10_000 {
            match feeder.step(&mut bulk, &mut chunk, &mut opaque).unwrap() {
                Out::More => {}
                Out::Chunk => {
                    chunks += 1;
                    assert_eq!(chunk.first as usize * 8, inodes.len());
                    text.extend_from_slice(&chunk.text[..chunk.len]);
                    for m in &chunk.meta[..chunk.lines] {
                        inodes.extend_from_slice(&m.ino.to_le_bytes());
                    }
                }
                out => {
                    assert_eq!(bulk.open_fds(), 0);
                    return Fed {
                        out,
                        text,
                        inodes,
                        chunks,
                        opaque,
                    };
                }
            }
        }
        panic!("the feed does not end");
    }

    #[test]
    fn a_layer_that_matches_gives_its_lines_and_numbers_and_notes_the_opaque_directories() {
        let (mut v, root) = sealed_volume();
        let fed = run(&mut v, root);
        assert_eq!(fed.out, Out::Loaded);
        assert_eq!(fed.text, v.nodes[b"/.layers/01.MANIFEST".as_slice()].data);
        assert_eq!(fed.inodes, v.nodes[b"/.layers/01.INODES".as_slice()].data);
        assert_eq!(fed.chunks, 1);
        // The lines in order: /.wh..wh..opq 0, /a 1, /a/f 2, /b 3, /b/.wh..wh..opq 4, /b/g 5, /c 6,
        // /c/d 7, /c/d/.wh..wh..opq 8, /c/n000... The opaque ones are the root, /b and /c/d.
        assert!(fed.opaque.root);
        let opaque: Vec<u64> = (0..60).filter(|&i| fed.opaque.get(i)).collect();
        assert_eq!(opaque, [3, 7]);
    }

    #[test]
    fn a_manifest_that_is_not_the_one_sealed_is_a_mismatch_before_any_chunk() {
        let (mut v, root) = sealed_volume();
        // A changed byte, a wrong root, a missing manifest, a missing INODES, an INODES of
        // another size.
        let mut a = v.nodes.clone();
        let mut b = FakeVolume::new();
        std::mem::swap(&mut b.nodes, &mut a);
        b.nodes
            .get_mut(b"/.layers/01.MANIFEST".as_slice())
            .unwrap()
            .data[40] ^= 1;
        assert_eq!(run(&mut b, root).out, Out::Mismatch);
        assert_eq!(run(&mut v, [7; 32]).out, Out::Mismatch);
        let mut b = FakeVolume::new();
        b.nodes = v.nodes.clone();
        b.nodes.remove(b"/.layers/01.MANIFEST".as_slice());
        assert_eq!(run(&mut b, root).out, Out::Mismatch);
        let mut b = FakeVolume::new();
        b.nodes = v.nodes.clone();
        b.nodes.remove(b"/.layers/01.INODES".as_slice());
        assert_eq!(run(&mut b, root).out, Out::Mismatch);
        let mut b = FakeVolume::new();
        b.nodes = v.nodes.clone();
        b.nodes
            .get_mut(b"/.layers/01.INODES".as_slice())
            .unwrap()
            .data
            .truncate(16);
        let fed = run(&mut b, root);
        assert_eq!((fed.out, fed.chunks), (Out::Mismatch, 0));
    }

    #[test]
    fn a_manifest_that_changes_between_the_two_reads_is_changed_not_loaded() {
        let (mut v, root) = sealed_volume();
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(&mut v, &mut lower);
        let mut feeder = Box::new(Feeder::new());
        let mut chunk = Box::new(Chunk::new());
        let mut opaque = Box::new(Opaque::new());
        feeder.start(1, root, &mut opaque);
        let mut flipped = false;
        for _ in 0..10_000 {
            if feeder.in_second_pass() && !flipped {
                flipped = true;
                // The second read finds another byte in the MANIFEST (the sums stay the same
                // length: the first line's size field).
                bulk.volume
                    .nodes
                    .get_mut(b"/.layers/01.MANIFEST".as_slice())
                    .unwrap()
                    .data[70] ^= 1;
            }
            match feeder.step(&mut bulk, &mut chunk, &mut opaque).unwrap() {
                Out::More | Out::Chunk => {}
                out => {
                    assert!(flipped);
                    assert_eq!(out, Out::Changed);
                    return;
                }
            }
        }
        panic!("the feed does not end");
    }

    #[test]
    fn a_manifest_of_several_cells_comes_in_chunks_of_whole_lines() {
        let mut v = FakeVolume::new();
        v.dir("/.layers", 0o700, 0)
            .dir("/.layers/work", 0o700, 0)
            .dir("/.layers/01", 0o755, 0);
        for k in 0..13 {
            v.dir(&std::format!("/.layers/01/d{k:02}"), 0o755, 0);
            for j in 0..100 {
                v.file(
                    &std::format!("/.layers/01/d{k:02}/a-file-with-a-name-of-some-length-{j:05}"),
                    0o644,
                    0,
                    b"y",
                );
            }
        }
        let mut lower = FakeLower::new();
        let root = {
            let mut bulk = FakeBulk::new(&mut v, &mut lower);
            let (done, _) = crate::seal::tests::sealed(&mut bulk, 1);
            let crate::seal::Progress::Done { root, .. } = done else {
                unreachable!()
            };
            root
        };
        let m = v.nodes[b"/.layers/01.MANIFEST".as_slice()].data.len();
        assert!(m > CELL, "{m}");
        let fed = run(&mut v, root);
        assert_eq!(fed.out, Out::Loaded);
        assert!(fed.chunks >= 2);
        assert_eq!(fed.text, v.nodes[b"/.layers/01.MANIFEST".as_slice()].data);
        assert_eq!(fed.inodes.len(), 8 * 1_313);
    }
}
