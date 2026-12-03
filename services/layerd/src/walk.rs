// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The canonical walk of a layer on the volume (the layered file system, step C5 part B): the lines
//! of its MANIFEST in their order, one after the other, by units of work that the worker thread
//! interleaves with its other jobs. A unit is one call to the data file service or one cell of a
//! file hashed (`Walk::step`).
//!
//! The walk holds one sorted listing of one directory at a time (at most `DIR_ENTRIES_MAX` names,
//! in a static of the worker) and a stack of cursors by depth, the name each directory was left
//! at. A subdirectory is entered right after its line, so the contents of a directory come before
//! the next name of its parent; when the walk comes back the parent is listed again and goes on
//! after its cursor, so a directory is listed 1 + (its subdirectories) times. The bytes of a file
//! come through the second cell of the window (64 KiB a unit) into `verity`.

use crate::manifest::{Line, TYPE_DIR, TYPE_FILE};
use crate::verity::Verity;
use crate::volume::{BATCH_BYTES, Bulk, CELL, R};
use proto_data as d;
use proto_wire::Status;

/// The levels of directories below the root of the layer: a path of `proto_data::MAX_PATH` bytes
/// less the root, each level a slash and a name of at least one byte.
pub const DEPTH_MAX: usize = 247;
/// The bytes of the names and heads of the entries of one directory.
const ARENA: usize = d::DIR_ENTRIES_MAX * (d::DIR_ATTR_ENTRY_HEAD + d::NAME_MAX);
/// The path of the volume: the root of the layer and the path inside it.
const PATH: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    ListOpen,
    ListRead(u32),
    ListClose(u32),
    Next,
    /// The entry that was given was a directory: the walk goes into it.
    Descend,
    FileOpen,
    FileRead(u32, u64),
    FileClose(u32),
    Done,
    Failed,
}

/// What a unit ended with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    More,
    /// A line is ready (`Walk::line`); the next call goes on.
    Entry,
    Done,
}

pub struct Walk {
    arena: [u8; ARENA],
    used: usize,
    /// The offsets in `arena` of the entries, sorted by name.
    order: [u32; d::DIR_ENTRIES_MAX],
    count: usize,
    at: usize,
    batch: [u8; BATCH_BYTES],
    cursors: [[u8; d::NAME_MAX]; DEPTH_MAX + 1],
    cursor_len: [u8; DEPTH_MAX + 1],
    /// The length of the path of the directory at each depth.
    dir_len: [u16; DEPTH_MAX + 1],
    depth: usize,
    path: [u8; PATH],
    /// The length of the root of the layer in `path`.
    root_len: usize,
    /// The length of the path of the entry given.
    entry_len: usize,
    entry: Given,
    verity: Verity,
    state: State,
    /// The files hashed and the bytes of them since `start`.
    pub files: u64,
    pub bytes: u64,
}

#[derive(Clone, Copy)]
struct Given {
    dir: bool,
    mode: u32,
    uid: u32,
    gid: u32,
    ino: u64,
    size: u64,
    sum: [u8; 32],
}

impl Walk {
    pub const fn new() -> Walk {
        Walk {
            arena: [0; ARENA],
            used: 0,
            order: [0; d::DIR_ENTRIES_MAX],
            count: 0,
            at: 0,
            batch: [0; BATCH_BYTES],
            cursors: [[0; d::NAME_MAX]; DEPTH_MAX + 1],
            cursor_len: [0; DEPTH_MAX + 1],
            dir_len: [0; DEPTH_MAX + 1],
            depth: 0,
            path: [0; PATH],
            root_len: 0,
            entry_len: 0,
            entry: Given {
                dir: false,
                mode: 0,
                uid: 0,
                gid: 0,
                ino: 0,
                size: 0,
                sum: [0; 32],
            },
            verity: Verity::new(),
            state: State::Idle,
            files: 0,
            bytes: 0,
        }
    }

    /// Begins the walk of the layer whose root on the volume is `root` (`/.layers/NN`).
    pub fn start(&mut self, root: &[u8]) {
        self.path[..root.len()].copy_from_slice(root);
        self.root_len = root.len();
        self.dir_len[0] = root.len() as u16;
        self.depth = 0;
        self.cursor_len[0] = 0;
        self.files = 0;
        self.bytes = 0;
        self.state = State::ListOpen;
    }

    /// Gives back the description a walk that stops early holds.
    pub fn abort<B: Bulk>(&mut self, bulk: &mut B) {
        match self.state {
            State::ListRead(h) | State::ListClose(h) => {
                let _ = bulk.close(h);
            }
            State::FileRead(h, _) | State::FileClose(h) => bulk.close_frozen(h),
            _ => {}
        }
        self.state = State::Idle;
    }

    /// The line given by the last `Step::Entry`, and the number of its entry (for INODES).
    pub fn line(&self) -> (Line<'_>, u64) {
        let e = &self.entry;
        let line = Line {
            sum: (!e.dir).then_some(e.sum),
            size: e.size,
            mode: e.mode,
            uid: e.uid,
            gid: e.gid,
            path: &self.path[self.root_len..self.entry_len],
        };
        (line, e.ino)
    }

    fn name_at(arena: &[u8], at: u32) -> &[u8] {
        let (e, _) = d::dir_attr_entry(arena, at as usize).unwrap_or((
            d::DirAttrEntry {
                ino: 0,
                kind: 0,
                mode: 0,
                uid: 0,
                gid: 0,
                name: b"",
            },
            0,
        ));
        e.name
    }

    /// Takes the entries of a batch into the listing.
    fn take(&mut self, len: usize) -> R<()> {
        let mut at = 0;
        while at < len {
            let (_, next) = d::dir_attr_entry(&self.batch[..len], at).ok_or(Status::BadSize)?;
            // A directory the data file service would not let be made (a volume made offline): the
            // listing of the walk holds no more than the service allows.
            if self.count == d::DIR_ENTRIES_MAX || self.used + (next - at) > ARENA {
                return Err(Status::Unknown(d::TOO_BIG));
            }
            self.arena[self.used..self.used + (next - at)].copy_from_slice(&self.batch[at..next]);
            self.order[self.count] = self.used as u32;
            self.used += next - at;
            self.count += 1;
            at = next;
        }
        Ok(())
    }

    /// Sorts the listing by the bytes of the names and puts the position after the cursor of the
    /// depth.
    fn settle(&mut self) {
        let arena = &self.arena[..self.used];
        // The deliberate break `break-layerd-manifest-order`: the names stay in the order the
        // volume lists them.
        if !cfg!(feature = "break-layerd-manifest-order") {
            self.order[..self.count]
                .sort_unstable_by(|&a, &b| Self::name_at(arena, a).cmp(Self::name_at(arena, b)));
        }
        let n = usize::from(self.cursor_len[self.depth]);
        self.at = if n == 0 {
            0
        } else {
            let cursor = &self.cursors[self.depth][..n];
            // The first name after the cursor (the listing is sorted, names are distinct).
            self.order[..self.count]
                .iter()
                .position(|&o| Self::name_at(arena, o) > cursor)
                .unwrap_or(self.count)
        };
    }

    /// One unit of work. An error stops the walk: `abort` gives back what it holds.
    pub fn step<B: Bulk>(&mut self, bulk: &mut B) -> R<Step> {
        let result = self.step_inner(bulk);
        if result.is_err() {
            self.abort(bulk);
            self.state = State::Failed;
        }
        result
    }

    fn step_inner<B: Bulk>(&mut self, bulk: &mut B) -> R<Step> {
        loop {
            match self.state {
                State::Idle | State::Failed => return Err(Status::BadSize),
                State::Done => return Ok(Step::Done),
                State::Descend => {
                    if self.depth + 1 > DEPTH_MAX {
                        return Err(Status::Unknown(d::NAME_TOO_LONG));
                    }
                    self.depth += 1;
                    self.dir_len[self.depth] = self.entry_len as u16;
                    self.cursor_len[self.depth] = 0;
                    self.state = State::ListOpen;
                }
                State::ListOpen => {
                    let path = &self.path[..usize::from(self.dir_len[self.depth])];
                    let h = bulk.open(path, d::READ | d::DIRECTORY, 0)?;
                    self.used = 0;
                    self.count = 0;
                    self.state = State::ListRead(h);
                    return Ok(Step::More);
                }
                State::ListRead(h) => {
                    let (len, more) = bulk.read_dir_attr(h, &mut self.batch)?;
                    self.take(len)?;
                    if !more {
                        self.state = State::ListClose(h);
                    }
                    return Ok(Step::More);
                }
                State::ListClose(h) => {
                    bulk.close(h)?;
                    self.settle();
                    self.state = State::Next;
                    return Ok(Step::More);
                }
                State::Next => {
                    if self.at == self.count {
                        if self.depth == 0 {
                            self.state = State::Done;
                            return Ok(Step::Done);
                        }
                        // Back in the parent: it is listed again and goes on after its cursor.
                        self.depth -= 1;
                        self.state = State::ListOpen;
                        continue;
                    }
                    let off = self.order[self.at] as usize;
                    self.at += 1;
                    let (e, _) =
                        d::dir_attr_entry(&self.arena[..self.used], off).ok_or(Status::BadSize)?;
                    let dir_len = usize::from(self.dir_len[self.depth]);
                    let end = dir_len + 1 + e.name.len();
                    if end > d::MAX_PATH {
                        return Err(Status::Unknown(d::NAME_TOO_LONG));
                    }
                    self.path[dir_len] = b'/';
                    self.path[dir_len + 1..end].copy_from_slice(e.name);
                    self.entry_len = end;
                    let n = e.name.len();
                    self.cursors[self.depth][..n].copy_from_slice(e.name);
                    self.cursor_len[self.depth] = n as u8;
                    let dir = e.kind == d::KIND_DIRECTORY;
                    self.entry = Given {
                        dir,
                        mode: (e.mode & 0o7777) | if dir { TYPE_DIR } else { TYPE_FILE },
                        uid: e.uid,
                        gid: e.gid,
                        ino: e.ino,
                        size: 0,
                        sum: [0; 32],
                    };
                    if dir {
                        self.state = State::Descend;
                        return Ok(Step::Entry);
                    }
                    self.state = State::FileOpen;
                }
                State::FileOpen => {
                    let h = bulk.open_frozen(&self.path[..self.entry_len])?;
                    self.verity.reset();
                    self.state = State::FileRead(h, 0);
                    return Ok(Step::More);
                }
                State::FileRead(h, offset) => {
                    let n = bulk.read_frozen(h, offset, CELL, CELL)?;
                    let n = n.min(CELL);
                    self.verity.update(&bulk.second_cell()[..n]);
                    self.bytes += n as u64;
                    self.state = if n < CELL {
                        State::FileClose(h)
                    } else {
                        State::FileRead(h, offset + n as u64)
                    };
                    return Ok(Step::More);
                }
                State::FileClose(h) => {
                    bulk.close_frozen(h);
                    let sum = self.verity.finish().ok_or(Status::Unknown(d::TOO_BIG))?;
                    self.entry.size = self.verity.size();
                    self.entry.sum = sum;
                    self.files += 1;
                    self.state = State::Next;
                    return Ok(Step::Entry);
                }
            }
        }
    }
}

impl Default for Walk {
    fn default() -> Self {
        Walk::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{self, render};
    use crate::testkit::{FakeBulk, FakeLower, FakeVolume};
    use std::string::String;
    use std::vec::Vec;

    /// The lines and numbers of a walk of `root`, and the units it took.
    pub fn walked(bulk: &mut FakeBulk<'_>, root: &str) -> (Vec<u8>, Vec<u64>, usize) {
        let mut walk = std::boxed::Box::new(Walk::new());
        walk.start(root.as_bytes());
        let mut text = Vec::new();
        let mut inodes = Vec::new();
        let mut units = 0;
        loop {
            units += 1;
            match walk.step(bulk).unwrap() {
                Step::More => {}
                Step::Entry => {
                    let (line, ino) = walk.line();
                    let mut out = [0u8; manifest::LINE_MAX];
                    let n = render(&line, &mut out).unwrap();
                    text.extend_from_slice(&out[..n]);
                    inodes.push(ino);
                }
                Step::Done => return (text, inodes, units),
            }
        }
    }

    fn tree(v: &mut FakeVolume) {
        v.dir("/.layers", 0o700, 0).dir("/.layers/01", 0o755, 0);
        // Names that sort in an order the map of the fake does not give.
        v.dir("/.layers/01/b", 0o755, 5)
            .file("/.layers/01/b/z", 0o600, 5, b"zz")
            .dir("/.layers/01/b/m", 0o700, 5)
            .file("/.layers/01/b/m/deep", 0o644, 5, b"deep file")
            .file("/.layers/01/b-c", 0o644, 0, b"dash")
            .file("/.layers/01/a", 0o644, 0, b"")
            .file("/.layers/01/.wh.gone", 0o000, 0, b"")
            .file("/.layers/01/.wh..wh.lnk.sym", 0o777, 0, b"/target")
            .dir("/.layers/01/opq", 0o755, 0)
            .file("/.layers/01/opq/.wh..wh..opq", 0o000, 0, b"")
            .file("/.layers/01/opq/x y", 0o644, 0, b"space");
    }

    #[test]
    fn a_tree_of_three_levels_gives_its_lines_in_the_canonical_order() {
        let mut v = FakeVolume::new();
        tree(&mut v);
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(&mut v, &mut lower);
        let (text, inodes, _) = walked(&mut bulk, "/.layers/01");
        let lines: Vec<&[u8]> = text
            .split(|&c| c == b'\n')
            .filter(|l| !l.is_empty())
            .collect();
        let paths: Vec<String> = lines
            .iter()
            .map(|l| String::from_utf8(manifest::parse(l).unwrap().path.to_vec()).unwrap())
            .collect();
        assert_eq!(
            paths,
            [
                "/.wh..wh.lnk.sym",
                "/.wh.gone",
                "/a",
                "/b",
                "/b/m",
                "/b/m/deep",
                "/b/z",
                "/b-c",
                "/opq",
                "/opq/.wh..wh..opq",
                "/opq/x y",
            ]
        );
        assert_eq!(inodes.len(), 11);
        // The sums are the fs-verity digests of the contents; an empty file has the sum of the
        // empty file.
        let parsed: Vec<_> = lines.iter().map(|l| manifest::parse(l).unwrap()).collect();
        let empty = parsed[2];
        assert_eq!(empty.size, 0);
        let mut ver = Verity::new();
        assert_eq!(empty.sum, ver.finish());
        let deep = parsed[5];
        assert_eq!(deep.size, 9);
        let mut ver = Verity::new();
        ver.update(b"deep file");
        assert_eq!(deep.sum, ver.finish());
        assert!(parsed[3].is_dir() && parsed[3].sum.is_none() && parsed[3].size == 0);
        assert_eq!((parsed[3].mode, parsed[3].uid), (0o040755, 5));
        assert_eq!(parsed[0].mode, 0o100777);
        // The text is a MANIFEST that the reader takes in order.
        let mut r = manifest::Reader::new();
        let mut rest = &text[..];
        let mut n = 0;
        while !rest.is_empty() {
            if r.feed(&mut rest).unwrap() {
                n += 1;
            }
        }
        assert_eq!(n, 11);
    }

    #[test]
    fn the_order_does_not_depend_on_the_order_the_volume_lists_in() {
        let mut v = FakeVolume::new();
        tree(&mut v);
        let mut lower = FakeLower::new();
        let first = {
            let mut bulk = FakeBulk::new(&mut v, &mut lower);
            walked(&mut bulk, "/.layers/01").0
        };
        // The same files listed back to front, in batches of one name.
        let mut w = FakeVolume::new();
        w.batch = 1;
        w.dir("/.layers", 0o700, 0).dir("/.layers/01", 0o755, 0);
        let mut lower2 = FakeLower::new();
        w.reverse_listing = true;
        tree(&mut w);
        let mut bulk = FakeBulk::new(&mut w, &mut lower2);
        let (second, _, _) = walked(&mut bulk, "/.layers/01");
        // Inode numbers differ between the two fakes but the text does not carry them.
        assert_eq!(first, second);
    }

    #[test]
    fn a_file_of_more_than_one_cell_is_hashed_in_cells() {
        let mut v = FakeVolume::new();
        v.dir("/.layers", 0o700, 0).dir("/.layers/01", 0o755, 0);
        let big: Vec<u8> = (0..(CELL * 2 + 100) as u64)
            .map(|i| (i.wrapping_mul(31).wrapping_add(7) & 255) as u8)
            .collect();
        v.file("/.layers/01/big", 0o644, 0, &big);
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(&mut v, &mut lower);
        let (text, _, _) = walked(&mut bulk, "/.layers/01");
        let line = manifest::parse(text.strip_suffix(b"\n").unwrap()).unwrap();
        assert_eq!(line.size, big.len() as u64);
        let mut ver = Verity::new();
        ver.update(&big);
        assert_eq!(line.sum, ver.finish());
        // Three reads of the file, each into the second cell.
        assert_eq!(
            bulk.reads,
            [(0, CELL), (CELL as u64, CELL), (2 * CELL as u64, CELL)]
        );
        assert_eq!(bulk.open_fds(), 0);
    }

    #[test]
    fn a_directory_of_more_than_the_maximum_entries_is_too_big_and_the_maximum_is_walked() {
        for (entries, ok) in [(d::DIR_ENTRIES_MAX, true), (d::DIR_ENTRIES_MAX + 1, false)] {
            let mut v = FakeVolume::new();
            v.dir("/.layers", 0o700, 0).dir("/.layers/01", 0o755, 0);
            v.dir("/.layers/01/many", 0o755, 0);
            for k in 0..entries {
                v.file(&format!("/.layers/01/many/f{k:04}"), 0o644, 0, b"");
            }
            let mut lower = FakeLower::new();
            let mut bulk = FakeBulk::new(&mut v, &mut lower);
            let mut walk = std::boxed::Box::new(Walk::new());
            walk.start(b"/.layers/01");
            let mut outcome = None;
            let mut done = false;
            for _ in 0..100_000 {
                match walk.step(&mut bulk) {
                    Err(e) => {
                        outcome = Some(e);
                        break;
                    }
                    Ok(Step::Done) => {
                        done = true;
                        break;
                    }
                    Ok(_) => {}
                }
            }
            if ok {
                assert_eq!(outcome, None);
                assert!(done, "the walk ran out of its steps before its end");
            } else {
                assert_eq!(outcome, Some(Status::Unknown(d::TOO_BIG)));
            }
            assert_eq!(bulk.open_fds(), 0);
        }
    }

    #[test]
    fn a_failed_call_stops_the_walk_and_gives_back_what_it_holds() {
        let mut v = FakeVolume::new();
        tree(&mut v);
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(&mut v, &mut lower);
        bulk.fail = Some(("read_frozen", Status::Unknown(d::IO)));
        let mut walk = std::boxed::Box::new(Walk::new());
        walk.start(b"/.layers/01");
        let mut failed = false;
        for _ in 0..1000 {
            match walk.step(&mut bulk) {
                Err(_) => {
                    failed = true;
                    break;
                }
                Ok(Step::Done) => break,
                Ok(_) => {}
            }
        }
        assert!(failed);
        assert_eq!(bulk.open_fds(), 0);
        assert!(walk.step(&mut bulk).is_err());
    }
}
