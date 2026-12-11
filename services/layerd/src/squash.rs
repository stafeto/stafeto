// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! SQUASH (the layered file system, step C5 part C): the lines of the MANIFESTs of the layers
//! `Fi..Fj` merged into one list, and what is done with the list.
//!
//! `Merge` is the job of the hasher thread that makes the list `work/qtmp`: one line for each name
//! of the merged view of the range, in the canonical order, as `<layer NN> <number, 16 hex digits>
//! <MANIFEST line>` (the layer the name lies in and its number from the INODES of that layer). It
//! reads each MANIFEST twice. The first pass collects the marks of deletion and the opaque markers
//! of every layer (`Marks`), since a mark may come after the names it hides in the canonical order;
//! the second one merges the MANIFESTs: the line of the highest layer that no mark, no opaque
//! directory above it and no file that replaces its directory hides wins. Marks and opaque markers
//! are kept as lines of the list. The sums come with the lines: no file is read.
//!
//! `Mover` reads the list in pieces and gives the moves one by one: a directory is made in the new
//! layer with its number (MKDIR_NUMBERED), any other file is renamed from its layer into the new one.
//! Each move keeps the merged view whole: the new layer stands above the range, and the moved name
//! was the top one in the range (the loop does the calls and takes the index along, `ops`).
//!
//! `Join` is the job of the hasher thread that writes `N.MANIFEST` and `N.INODES` from the list
//! (the lines the new layer holds, the sums carried over) and works the root out.

use crate::cut;
use crate::manifest::{self, Line, Reader};
use crate::volume::{Bulk, R};
use proto_data as d;
use proto_wire::Status;
use sha2::{Digest, Sha256};

/// The layers one SQUASH merges at most (a volume holds 16).
pub const SOURCES_MAX: usize = proto_layer::LAYERS_MAX;
/// The marks and opaque markers a SQUASH holds, and the bytes of their paths.
pub const MARKS_MAX: usize = 1024;
const MARK_ARENA: usize = 48 * 1024;
/// The bytes of a MANIFEST a source reads in one call.
const SRC_BUF: usize = 1024;
const INO_BUF: usize = 64 * 8;
/// The bytes of the list the job gathers before one call writes them.
const OUT: usize = 4096;
/// What `Mover::settle` ended with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settle {
    /// The piece starts with a line of this pass, or holds no whole line.
    Done,
    /// The lines of the other pass went on past the bound of a step: ask again.
    Again,
    /// A line that is not one.
    Bad,
}

/// The lines of the other pass that one call of `settle` goes past.
const SETTLE_LINES: usize = 8;

/// The lines a unit of the merge may take before it ends (no call between them).
const LINES_PER_UNIT: usize = 16;
/// The path of the list while the merge is made, and of the list of the layer `n`.
pub const QTMP: &[u8] = b"/.layers/work/qtmp";

/// `/.layers/work/qNN`, the list of the SQUASH whose new layer is `n`.
pub fn q_path(n: u8) -> [u8; 17] {
    let mut out = *b"/.layers/work/q00";
    out[15] = b'0' + n / 10;
    out[16] = b'0' + n % 10;
    out
}

// ---------------------------------------------------------------------------------- the list

/// The prefix of a line of the list: the layer, a space, the number in 16 hex digits, a space.
pub const PREFIX: usize = 2 + 1 + 16 + 1;

/// A line of the list read back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub layer: u8,
    pub ino: u64,
    pub line: Line<'a>,
}

/// The line in `text` (before its newline).
pub fn parse_entry(text: &[u8]) -> Option<Entry<'_>> {
    if text.len() < PREFIX + 8 || text[2] != b' ' || text[PREFIX - 1] != b' ' {
        return None;
    }
    let layer = match (text[0], text[1]) {
        (a @ b'0'..=b'9', b @ b'0'..=b'9') => (a - b'0') * 10 + (b - b'0'),
        _ => return None,
    };
    let mut ino = 0u64;
    for &c in &text[3..19] {
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => return None,
        };
        ino = ino << 4 | u64::from(v);
    }
    let line = manifest::parse(&text[PREFIX..]).ok()?;
    Some(Entry { layer, ino, line })
}

/// The text of an entry with its newline in `out`; the length.
fn render_entry(layer: u8, ino: u64, line: &Line<'_>, out: &mut [u8]) -> Option<usize> {
    if out.len() < PREFIX {
        return None;
    }
    out[0] = b'0' + layer / 10;
    out[1] = b'0' + layer % 10;
    out[2] = b' ';
    for i in 0..16 {
        let v = (ino >> (60 - 4 * i) & 15) as u8;
        out[3 + i] = if v < 10 { b'0' + v } else { b'a' + v - 10 };
    }
    out[19] = b' ';
    Some(PREFIX + manifest::render(line, &mut out[PREFIX..])?)
}

// ---------------------------------------------------------------------------------- the marks

/// The kind of name a line of a MANIFEST is, by its last component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Special<'a> {
    /// A mark of deletion `.wh.<name>`: the directory (`""` for the root) and the name it hides.
    Mark(&'a [u8], &'a [u8]),
    /// The opaque marker of the directory (`""` for the root).
    Opaque(&'a [u8]),
    /// The file that holds a link (`.wh..wh.lnk.<name>`), or any other name.
    Plain,
}

pub fn special(path: &[u8]) -> Special<'_> {
    let slash = path.iter().rposition(|&c| c == b'/').unwrap_or(0);
    let (dir, name) = (&path[..slash], &path[slash + 1..]);
    if name == b".wh..wh..opq" {
        Special::Opaque(dir)
    } else if name.starts_with(b".wh..wh.lnk.") {
        Special::Plain
    } else if let Some(hidden) = name.strip_prefix(b".wh.") {
        Special::Mark(dir, hidden)
    } else {
        Special::Plain
    }
}

#[derive(Clone, Copy)]
struct MarkEntry {
    off: u32,
    len: u16,
    opaque: bool,
    layer: u8,
}

/// The marks of deletion and the opaque markers of the sources: for a mark the path it hides, for
/// an opaque marker the directory, each with the highest layer (the index of the source) that says
/// so.
pub struct Marks {
    arena: [u8; MARK_ARENA],
    used: usize,
    entries: [MarkEntry; MARKS_MAX],
    count: usize,
}

impl Marks {
    pub const fn new() -> Marks {
        Marks {
            arena: [0; MARK_ARENA],
            used: 0,
            entries: [MarkEntry {
                off: 0,
                len: 0,
                opaque: false,
                layer: 0,
            }; MARKS_MAX],
            count: 0,
        }
    }

    pub fn clear(&mut self) {
        self.used = 0;
        self.count = 0;
    }

    fn key(&self, e: &MarkEntry) -> &[u8] {
        &self.arena[e.off as usize..e.off as usize + usize::from(e.len)]
    }

    /// Takes the line of the source `layer` if it is a mark or an opaque marker. False when the
    /// table is full.
    pub fn take(&mut self, layer: u8, path: &[u8]) -> bool {
        let (key_a, key_b, opaque): (&[u8], &[u8], bool) = match special(path) {
            Special::Mark(dir, name) => (dir, name, false),
            Special::Opaque(dir) => (dir, b"", true),
            Special::Plain => return true,
        };
        let len = if opaque {
            key_a.len()
        } else {
            key_a.len() + 1 + key_b.len()
        };
        if self.count == MARKS_MAX || self.used + len > MARK_ARENA {
            return false;
        }
        let at = self.used;
        self.arena[at..at + key_a.len()].copy_from_slice(key_a);
        if !opaque {
            self.arena[at + key_a.len()] = b'/';
            self.arena[at + key_a.len() + 1..at + len].copy_from_slice(key_b);
        }
        self.entries[self.count] = MarkEntry {
            off: at as u32,
            len: len as u16,
            opaque,
            layer,
        };
        self.used += len;
        self.count += 1;
        true
    }

    /// Sorts the entries by key and kind and keeps the highest layer of each pair.
    pub fn settle(&mut self) {
        let (arena, entries) = (&self.arena, &mut self.entries[..self.count]);
        let key = |e: &MarkEntry| &arena[e.off as usize..e.off as usize + usize::from(e.len)];
        entries.sort_unstable_by(|a, b| {
            key(a)
                .cmp(key(b))
                .then(a.opaque.cmp(&b.opaque))
                .then(a.layer.cmp(&b.layer))
        });
        // Of equal keys the last one (the highest layer) stays.
        let mut kept = 0;
        for i in 0..entries.len() {
            let same_next = entries
                .get(i + 1)
                .is_some_and(|n| key(n) == key(&entries[i]) && n.opaque == entries[i].opaque);
            if !same_next {
                entries[kept] = entries[i];
                kept += 1;
            }
        }
        self.count = kept;
    }

    /// The highest layer that says `key` of the kind `opaque`, if any.
    fn highest(&self, key: &[u8], opaque: bool) -> Option<u8> {
        let entries = &self.entries[..self.count];
        entries
            .binary_search_by(|e| self.key(e).cmp(key).then(e.opaque.cmp(&opaque)))
            .ok()
            .map(|i| entries[i].layer)
    }

    /// Whether the name at `path` of the source `m` is hidden by a mark of a layer above `m` (for
    /// the path or a directory above it), or by an opaque marker of a layer above `m` on a
    /// directory above it.
    pub fn hides(&self, path: &[u8], m: u8) -> bool {
        let mut at = 1;
        loop {
            let end = path[at..]
                .iter()
                .position(|&c| c == b'/')
                .map_or(path.len(), |p| at + p);
            // The path or a directory above it.
            if self.highest(&path[..end], false).is_some_and(|k| k > m) {
                return true;
            }
            if end == path.len() {
                break;
            }
            at = end + 1;
        }
        // The opaque markers of the root and of the directories above the name.
        if self.highest(b"", true).is_some_and(|k| k > m) {
            return true;
        }
        let mut from = 1;
        while let Some(p) = path[from..].iter().position(|&c| c == b'/') {
            let end = from + p;
            if self.highest(&path[..end], true).is_some_and(|k| k > m) {
                return true;
            }
            from = end + 1;
        }
        false
    }
}

impl Default for Marks {
    fn default() -> Self {
        Marks::new()
    }
}

// ---------------------------------------------------------------------------------- one source

/// One MANIFEST of the range, read in pieces with its INODES beside it.
struct Source {
    reader: Reader,
    buf: [u8; SRC_BUF],
    pos: usize,
    len: usize,
    eof: bool,
    manifest: Option<u32>,
    inodes: Option<u32>,
    ibuf: [u8; INO_BUF],
    ipos: usize,
    ilen: usize,
    ieof: bool,
    /// The reader holds a complete line: the head of the source.
    head: bool,
    /// The number of the head, once read.
    ino: Option<u64>,
    done: bool,
    layer: u8,
}

/// What a source needs next.
enum Need {
    /// The head is whole.
    Head,
    /// The MANIFEST has no more bytes: the source is exhausted.
    Done,
    /// A read of the MANIFEST.
    Manifest,
    /// A read of the INODES.
    Inodes,
}

impl Source {
    const fn new() -> Source {
        Source {
            reader: Reader::new(),
            buf: [0; SRC_BUF],
            pos: 0,
            len: 0,
            eof: false,
            manifest: None,
            inodes: None,
            ibuf: [0; INO_BUF],
            ipos: 0,
            ilen: 0,
            ieof: false,
            head: false,
            ino: None,
            done: false,
            layer: 0,
        }
    }

    fn reset(&mut self, layer: u8) {
        self.reader.reset();
        self.pos = 0;
        self.len = 0;
        self.eof = false;
        self.ipos = 0;
        self.ilen = 0;
        self.ieof = false;
        self.head = false;
        self.ino = None;
        self.done = false;
        self.layer = layer;
    }

    /// Brings the source to a head (and its number when `inodes`), or says what call it needs.
    fn need(&mut self, inodes: bool) -> R<Need> {
        if self.done {
            return Ok(Need::Done);
        }
        if !self.head {
            loop {
                if self.pos < self.len {
                    let mut bytes = &self.buf[self.pos..self.len];
                    let before = bytes.len();
                    let r = self.reader.feed(&mut bytes);
                    self.pos += before - bytes.len();
                    match r {
                        Ok(true) => {
                            self.head = true;
                            self.ino = None;
                            break;
                        }
                        Ok(false) => {}
                        Err(_) => return Err(Status::BadSize),
                    }
                }
                if self.pos >= self.len {
                    if self.eof {
                        if !self.reader.at_boundary() {
                            return Err(Status::BadSize);
                        }
                        self.done = true;
                        return Ok(Need::Done);
                    }
                    return Ok(Need::Manifest);
                }
            }
        }
        if inodes && self.ino.is_none() {
            if self.ipos + 8 <= self.ilen {
                self.ino = manifest::inode_of(&self.ibuf[self.ipos..self.ipos + 8]);
                self.ipos += 8;
            } else if self.ieof {
                return Err(Status::BadSize);
            } else {
                return Ok(Need::Inodes);
            }
        }
        Ok(Need::Head)
    }

    /// The call `need` asked for.
    fn read<B: Bulk>(&mut self, bulk: &mut B, need: &Need) -> R<()> {
        match need {
            Need::Manifest => {
                let h = self.manifest.ok_or(Status::BadSize)?;
                let n = bulk.read(h, &mut self.buf)?;
                self.pos = 0;
                self.len = n;
                self.eof = n == 0;
            }
            Need::Inodes => {
                let h = self.inodes.ok_or(Status::BadSize)?;
                // What is left of an entry that was cut stays in front.
                self.ibuf.copy_within(self.ipos..self.ilen, 0);
                self.ilen -= self.ipos;
                self.ipos = 0;
                let n = bulk.read(h, &mut self.ibuf[self.ilen..])?;
                self.ilen += n;
                self.ieof = n == 0;
            }
            _ => {}
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------- the merge

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    /// The first pass: open the MANIFEST of source `i`, read it, close it.
    Pass1Open(usize),
    Pass1Read(usize),
    Pass1Close(usize),
    /// The second pass: open both files of each source, then merge.
    Pass2Open(usize),
    OpenList,
    Merging,
    Drain,
    Sync,
    CloseList,
    CloseSources(usize),
    Done,
}

/// What a unit of a job ended with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    More,
    /// The list is whole in `work/qtmp`; the lines it holds.
    Done {
        lines: u64,
    },
}

pub struct Merge {
    phase: Phase,
    layers: [u8; SOURCES_MAX],
    count: usize,
    sources: [Source; SOURCES_MAX],
    marks: Marks,
    out: [u8; OUT + manifest::LINE_MAX + PREFIX],
    out_len: usize,
    list: Option<u32>,
    /// The paths where a layer has a file (or a link) that replaces what a layer below it has as a
    /// directory: the names under such a path are hidden from every source below that layer. The
    /// entries are prefixes of `shadow` (the deepest path), the length of each and the source.
    shadow: [u8; manifest::PATH_MAX],
    shadows: [(u16, u8); DEPTH_MAX + 1],
    shadow_n: usize,
    lines: u64,
}

/// The levels of directories a path holds.
const DEPTH_MAX: usize = 247;

impl Merge {
    pub const fn new() -> Merge {
        Merge {
            phase: Phase::Idle,
            layers: [0; SOURCES_MAX],
            count: 0,
            sources: [const { Source::new() }; SOURCES_MAX],
            marks: Marks::new(),
            out: [0; OUT + manifest::LINE_MAX + PREFIX],
            out_len: 0,
            list: None,
            shadow: [0; manifest::PATH_MAX],
            shadows: [(0, 0); DEPTH_MAX + 1],
            shadow_n: 0,
            lines: 0,
        }
    }

    /// Begins the merge of the layers `layers`, bottom first.
    pub fn start(&mut self, layers: &[u8]) {
        self.count = layers.len().min(SOURCES_MAX);
        self.layers[..self.count].copy_from_slice(&layers[..self.count]);
        for (i, s) in self.sources[..self.count].iter_mut().enumerate() {
            s.reset(i as u8);
            s.manifest = None;
            s.inodes = None;
        }
        self.marks.clear();
        self.out_len = 0;
        self.list = None;
        self.shadow_n = 0;
        self.lines = 0;
        self.phase = Phase::Pass1Open(0);
    }

    /// Gives back what a merge that stops early holds and removes the list.
    pub fn abort<B: Bulk>(&mut self, bulk: &mut B) {
        for s in &mut self.sources[..self.count] {
            if let Some(h) = s.manifest.take() {
                let _ = bulk.close(h);
            }
            if let Some(h) = s.inodes.take() {
                let _ = bulk.close(h);
            }
        }
        if let Some(h) = self.list.take() {
            let _ = bulk.close(h);
        }
        if self.phase != Phase::Idle {
            let _ = bulk.unlink(QTMP);
        }
        self.phase = Phase::Idle;
    }

    /// One unit of work. An error stops the merge: `abort` gives back what it holds.
    pub fn step<B: Bulk>(&mut self, bulk: &mut B) -> R<Progress> {
        let r = self.step_inner(bulk);
        if r.is_err() {
            self.abort(bulk);
        }
        r
    }

    fn step_inner<B: Bulk>(&mut self, bulk: &mut B) -> R<Progress> {
        match self.phase {
            Phase::Idle | Phase::Done => Err(Status::BadSize),
            Phase::Pass1Open(i) => {
                let path = crate::seal::manifest_path(self.layers[i]);
                self.sources[i].manifest = Some(bulk.open(&path, d::READ, 0)?);
                self.sources[i].reset(i as u8);
                self.phase = Phase::Pass1Read(i);
                Ok(Progress::More)
            }
            Phase::Pass1Read(i) => {
                // Every line of the chunk goes to the marks.
                loop {
                    match self.sources[i].need(false)? {
                        Need::Head => {
                            let s = &mut self.sources[i];
                            if let Some(line) = s.reader.line()
                                && !self.marks.take(i as u8, line.path)
                            {
                                return Err(Status::Unknown(d::NO_SPACE));
                            }
                            s.head = false;
                        }
                        Need::Done => {
                            self.phase = Phase::Pass1Close(i);
                            return Ok(Progress::More);
                        }
                        need => {
                            self.sources[i].read(bulk, &need)?;
                            return Ok(Progress::More);
                        }
                    }
                }
            }
            Phase::Pass1Close(i) => {
                if let Some(h) = self.sources[i].manifest.take() {
                    bulk.close(h)?;
                }
                self.phase = if i + 1 < self.count {
                    Phase::Pass1Open(i + 1)
                } else {
                    self.marks.settle();
                    Phase::Pass2Open(0)
                };
                Ok(Progress::More)
            }
            Phase::Pass2Open(k) => {
                // Two calls for each source: the MANIFEST at an even step, the INODES at an odd one.
                let i = k / 2;
                if k % 2 == 0 {
                    let path = crate::seal::manifest_path(self.layers[i]);
                    self.sources[i].manifest = Some(bulk.open(&path, d::READ, 0)?);
                    self.sources[i].reset(i as u8);
                } else {
                    let path = crate::seal::inodes_path(self.layers[i]);
                    self.sources[i].inodes = Some(bulk.open(&path, d::READ, 0)?);
                }
                self.phase = if k + 1 < 2 * self.count {
                    Phase::Pass2Open(k + 1)
                } else {
                    Phase::OpenList
                };
                Ok(Progress::More)
            }
            Phase::OpenList => {
                self.list = Some(bulk.open(QTMP, d::WRITE | d::CREATE | d::TRUNCATE, 0o600)?);
                self.phase = Phase::Merging;
                Ok(Progress::More)
            }
            Phase::Merging => self.merge_unit(bulk),
            Phase::Drain => {
                if self.out_len > 0 {
                    self.flush(bulk)?;
                } else {
                    self.phase = Phase::Sync;
                }
                Ok(Progress::More)
            }
            Phase::Sync => {
                if let Some(h) = self.list {
                    bulk.fsync(h)?;
                }
                self.phase = Phase::CloseList;
                Ok(Progress::More)
            }
            Phase::CloseList => {
                if let Some(h) = self.list.take() {
                    bulk.close(h)?;
                }
                self.phase = Phase::CloseSources(0);
                Ok(Progress::More)
            }
            Phase::CloseSources(k) => {
                let i = k / 2;
                let slot = if k % 2 == 0 {
                    self.sources[i].manifest.take()
                } else {
                    self.sources[i].inodes.take()
                };
                if let Some(h) = slot {
                    bulk.close(h)?;
                }
                if k + 1 < 2 * self.count {
                    self.phase = Phase::CloseSources(k + 1);
                    return Ok(Progress::More);
                }
                if cut::armed(cut::SQUASH_LISTED) {
                    bulk.cut(cut::SQUASH_LISTED);
                }
                self.phase = Phase::Done;
                Ok(Progress::Done { lines: self.lines })
            }
        }
    }

    fn flush<B: Bulk>(&mut self, bulk: &mut B) -> R<()> {
        let Some(h) = self.list else {
            return Err(Status::BadSize);
        };
        let take = self.out_len.min(OUT);
        let k = bulk.write(h, &self.out[..take])?;
        if k == 0 {
            return Err(Status::Unknown(d::NO_SPACE));
        }
        self.out.copy_within(k..self.out_len, 0);
        self.out_len -= k;
        Ok(())
    }

    /// Takes the shadows that `path` is not under off the stack.
    fn prune_shadows(&mut self, path: &[u8]) {
        while self.shadow_n > 0 {
            let (len, _) = self.shadows[self.shadow_n - 1];
            let len = usize::from(len);
            if path.len() > len && path.starts_with(&self.shadow[..len]) && path[len] == b'/' {
                break;
            }
            self.shadow_n -= 1;
        }
    }

    /// Whether the name `path` of the source `m` is under a file of a source above `m` that
    /// replaces the directory the name lies in (`prune_shadows` first).
    fn shadowed(&self, m: u8) -> bool {
        self.shadows[..self.shadow_n].iter().any(|&(_, w)| w > m)
    }

    /// Up to `LINES_PER_UNIT` lines of the merge, or one call.
    fn merge_unit<B: Bulk>(&mut self, bulk: &mut B) -> R<Progress> {
        if self.out_len >= OUT {
            self.flush(bulk)?;
            return Ok(Progress::More);
        }
        for _ in 0..LINES_PER_UNIT {
            // Every source has its head and its number, or is exhausted.
            for i in 0..self.count {
                match self.sources[i].need(true)? {
                    Need::Head | Need::Done => {}
                    need => {
                        self.sources[i].read(bulk, &need)?;
                        return Ok(Progress::More);
                    }
                }
            }
            // The least path among the heads.
            let mut least: Option<usize> = None;
            for i in 0..self.count {
                if !self.sources[i].head {
                    continue;
                }
                let Some(line) = self.sources[i].reader.line() else {
                    continue;
                };
                least = match least {
                    None => Some(i),
                    Some(j) => {
                        let other = self.sources[j].reader.line().map_or(&[][..], |l| l.path);
                        if manifest::order(line.path, other) == core::cmp::Ordering::Less {
                            Some(i)
                        } else {
                            Some(j)
                        }
                    }
                };
            }
            let Some(first) = least else {
                self.phase = Phase::Drain;
                return Ok(Progress::More);
            };
            let mut path = [0u8; manifest::PATH_MAX];
            let len = {
                let line = self.sources[first].reader.line().ok_or(Status::BadSize)?;
                path[..line.path.len()].copy_from_slice(line.path);
                line.path.len()
            };
            let path = &path[..len];
            // The sources that have the path, and the winner among them: the highest one that
            // nothing hides. The highest source that has a file (no directory) there hides what
            // lies under the path in the sources below it.
            self.prune_shadows(path);
            let mut winner = None;
            let mut replacer = None;
            for i in 0..self.count {
                if !self.sources[i].head {
                    continue;
                }
                let Some(l) = self.sources[i].reader.line() else {
                    continue;
                };
                if l.path != path {
                    continue;
                }
                if !l.is_dir() {
                    replacer = Some(i);
                }
                if !self.marks.hides(path, i as u8) && !self.shadowed(i as u8) {
                    winner = Some(i);
                }
            }
            if let Some(w) = winner {
                let ino = self.sources[w].ino.ok_or(Status::BadSize)?;
                let line = self.sources[w].reader.line().ok_or(Status::BadSize)?;
                // A directory over a file of a layer of the range, which in turn was over a
                // directory below: only an opaque marker above the file keeps the layers below the
                // range hidden, and the new layer would have none. No live layer makes that shape
                // (a name that is deleted and made again is a mark and an opaque marker); the merge
                // refuses it.
                if line.is_dir()
                    && let Some(f) = replacer
                    && f < w
                    && !self
                        .marks
                        .highest(path, true)
                        .is_some_and(|k| k as usize > f)
                {
                    return Err(Status::Unknown(proto_layer::BAD_RANGE));
                }
                let at = self.out_len;
                let n = render_entry(self.layers[w], ino, &line, &mut self.out[at..])
                    .ok_or(Status::BadSize)?;
                self.out_len += n;
                self.lines += 1;
            }
            if let Some(r) = replacer
                && self.shadow_n <= DEPTH_MAX
            {
                self.shadow[..len].copy_from_slice(path);
                self.shadows[self.shadow_n] = (len as u16, r as u8);
                self.shadow_n += 1;
            }
            // The sources that had the path go on to their next line.
            for i in 0..self.count {
                let s = &mut self.sources[i];
                if s.head && s.reader.line().is_some_and(|l| l.path == path) {
                    s.head = false;
                }
            }
            if self.out_len >= OUT {
                break;
            }
        }
        Ok(Progress::More)
    }
}

impl Default for Merge {
    fn default() -> Self {
        Merge::new()
    }
}

// ---------------------------------------------------------------------------------- the moves

/// A move of the SQUASH: what the loop does with one line of the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Move<'a> {
    /// The layer the name lies in now, the number and the line.
    pub entry: Entry<'a>,
}

/// The state of the loop's reading of the list: a piece of it, and where the next line starts. The
/// list is read twice: first every name that is no mark and no opaque marker, then the marks and
/// the opaque markers. A mark that moves into the new layer hides the name it names in every layer
/// below the new layer, the layers of the range that are above the layer of the mark included, so
/// it moves after every name has: then nothing the merged view shows is left in the range.
pub struct Mover {
    buf: [u8; 2048],
    len: usize,
    pos: usize,
    eof: bool,
    /// The second pass: the marks and the opaque markers.
    pub marks: bool,
    /// The lines given so far.
    pub lines: u64,
}

impl Mover {
    pub const fn new() -> Mover {
        Mover {
            buf: [0; 2048],
            len: 0,
            pos: 0,
            eof: false,
            marks: false,
            lines: 0,
        }
    }

    pub fn reset(&mut self) {
        self.len = 0;
        self.pos = 0;
        self.eof = false;
        self.marks = false;
        self.lines = 0;
    }

    /// The first pass is over: the list is read again from its start for the marks.
    pub fn second_pass(&mut self) {
        self.len = 0;
        self.pos = 0;
        self.eof = false;
        self.marks = true;
    }

    /// The bytes the next read of the list fills; the caller reads the list in order.
    pub fn space(&mut self) -> &mut [u8] {
        self.buf.copy_within(self.pos..self.len, 0);
        self.len -= self.pos;
        self.pos = 0;
        &mut self.buf[self.len..]
    }

    /// `n` bytes were read into `space`; 0 is the end of the list.
    pub fn filled(&mut self, n: usize) {
        self.len += n;
        self.eof = n == 0;
    }

    /// Goes past the lines of the other pass that stand first in the piece (the marks of the first
    /// pass, the names of the second), so that a piece that holds nothing else is given back to
    /// `space`. False for a line that is not one.
    pub fn settle(&mut self) -> Settle {
        for _ in 0..SETTLE_LINES {
            let rest = &self.buf[self.pos..self.len];
            let Some(end) = rest.iter().position(|&c| c == b'\n') else {
                return Settle::Done;
            };
            // The path is the last of the six fields after the prefix: only it is looked at.
            let line = &rest[..end];
            let Some(path) = line
                .get(PREFIX..)
                .and_then(|text| text.splitn(6, |&c| c == b' ').nth(5))
            else {
                return Settle::Bad;
            };
            if !matches!(special(path), Special::Plain) == self.marks {
                return Settle::Done;
            }
            self.pos += end + 1;
        }
        Settle::Again
    }

    /// The next line of this pass (after `settle`): `Ok(Some((entry, bytes)))` for a line
    /// (`advance(bytes)` goes past it), `Ok(None)` when the piece holds none and the list goes on
    /// (read again), `Err(true)` at the end, `Err(false)` for a line that is not one. The line
    /// borrows from the piece.
    pub fn peek(&self) -> Result<Option<(Entry<'_>, usize)>, bool> {
        let rest = &self.buf[self.pos..self.len];
        let Some(end) = rest.iter().position(|&c| c == b'\n') else {
            return if self.eof && rest.is_empty() {
                Err(true)
            } else if self.eof || rest.len() >= self.buf.len() {
                Err(false)
            } else {
                Ok(None)
            };
        };
        match parse_entry(&rest[..end]) {
            Some(e) => Ok(Some((e, end + 1))),
            None => Err(false),
        }
    }

    /// The next line whatever pass it is of (the join writes the files of the whole list).
    pub fn peek_any(&self) -> Result<Option<(Entry<'_>, usize)>, bool> {
        let rest = &self.buf[self.pos..self.len];
        let Some(end) = rest.iter().position(|&c| c == b'\n') else {
            return if self.eof && rest.is_empty() {
                Err(true)
            } else if self.eof || rest.len() >= self.buf.len() {
                Err(false)
            } else {
                Ok(None)
            };
        };
        match parse_entry(&rest[..end]) {
            Some(e) => Ok(Some((e, end + 1))),
            None => Err(false),
        }
    }

    pub fn advance(&mut self, by: usize) {
        self.pos += by;
        self.lines += 1;
    }
}

impl Default for Mover {
    fn default() -> Self {
        Mover::new()
    }
}

/// The layer the moves go into: the new layer `n`. The deliberate break
/// `break-layerd-squash-in-place` moves them down into `lowest`, the lowest layer of the range.
pub fn into_layer(n: u8, lowest: u8) -> u8 {
    if cfg!(feature = "break-layerd-squash-in-place") {
        lowest
    } else {
        n
    }
}

/// The path of the entry inside the layer `n`: `/.layers/NN` and the path of the line.
pub fn path_in(n: u8, path: &[u8], out: &mut [u8; 512]) -> usize {
    let root = crate::names::layer_root(n);
    out[..root.len()].copy_from_slice(&root);
    out[root.len()..root.len() + path.len()].copy_from_slice(path);
    root.len() + path.len()
}

/// One call of the move of the entry `e` into the layer `n`; `sub` counts the calls the line has
/// made, and the result says whether the line is done. A directory is made with its number and
/// then given its owner (when it is not the superuser's); any other name is renamed out of the layer
/// it lies in. A move that is made again after a cut finds the directory there and the name gone from
/// its old place, and passes over them.
pub fn move_step<V: crate::volume::Volume>(
    volume: &mut V,
    n: u8,
    e: &Entry<'_>,
    sub: &mut u8,
) -> R<bool> {
    let mut to = [0u8; 512];
    let to_len = path_in(n, e.line.path, &mut to);
    if e.line.is_dir() {
        if *sub == 0 {
            match volume.mkdir_numbered(&to[..to_len], e.line.mode & 0o7777, e.ino) {
                Ok(()) | Err(Status::Unknown(d::EXISTS)) => {}
                Err(e) => return Err(e),
            }
            if e.line.uid == 0 && e.line.gid == 0 {
                return Ok(true);
            }
            *sub = 1;
            return Ok(false);
        }
        volume.chown(&to[..to_len], e.line.uid, e.line.gid)?;
        return Ok(true);
    }
    let mut from = [0u8; 512];
    let from_len = path_in(e.layer, e.line.path, &mut from);
    match volume.rename(&from[..from_len], &to[..to_len]) {
        Ok(()) | Err(Status::Unknown(d::NO_ENTRY)) => Ok(true),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------------- the join

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JoinPhase {
    Idle,
    OpenList,
    OpenM,
    OpenI,
    Lines,
    Drain,
    SyncM,
    SyncI,
    CloseM,
    CloseI,
    CloseList,
    RenameM,
    RenameI,
}

/// The files of the new layer from the list: `N.MANIFEST` and `N.INODES`, the root and the bytes.
pub struct Join {
    phase: JoinPhase,
    layer: u8,
    mover: Mover,
    list: Option<u32>,
    m: Option<u32>,
    i: Option<u32>,
    mstage: [u8; JOIN_CALL + manifest::LINE_MAX],
    mlen: usize,
    istage: [u8; JOIN_CALL + 8],
    ilen: usize,
    sha: Option<Sha256>,
    lines: u64,
    bytes: u64,
    mid_cut: bool,
}

const JOIN_CALL: usize = 900;

fn work_path(kind: u8, n: u8) -> [u8; 17] {
    let mut out = *b"/.layers/work/x00";
    out[14] = kind;
    out[15] = b'0' + n / 10;
    out[16] = b'0' + n % 10;
    out
}

/// What a unit of the join ended with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Joined {
    More,
    Done {
        root: [u8; 32],
        bytes: u64,
        lines: u64,
    },
}

impl Join {
    pub const fn new() -> Join {
        Join {
            phase: JoinPhase::Idle,
            layer: 0,
            mover: Mover::new(),
            list: None,
            m: None,
            i: None,
            mstage: [0; JOIN_CALL + manifest::LINE_MAX],
            mlen: 0,
            istage: [0; JOIN_CALL + 8],
            ilen: 0,
            sha: None,
            lines: 0,
            bytes: 0,
            mid_cut: false,
        }
    }

    /// Begins the files of the layer `layer` from `work/q<layer>`.
    pub fn start(&mut self, layer: u8) {
        self.layer = layer;
        self.mover.reset();
        self.list = None;
        self.m = None;
        self.i = None;
        self.mlen = 0;
        self.ilen = 0;
        self.sha = Some(Sha256::new());
        self.lines = 0;
        self.bytes = 0;
        self.mid_cut = false;
        self.phase = JoinPhase::OpenList;
    }

    pub fn abort<B: Bulk>(&mut self, bulk: &mut B) {
        for h in [self.list.take(), self.m.take(), self.i.take()]
            .into_iter()
            .flatten()
        {
            let _ = bulk.close(h);
        }
        if self.phase != JoinPhase::Idle {
            let _ = bulk.unlink(&work_path(b'm', self.layer));
            let _ = bulk.unlink(&work_path(b'i', self.layer));
        }
        self.phase = JoinPhase::Idle;
    }

    pub fn step<B: Bulk>(&mut self, bulk: &mut B) -> R<Joined> {
        let r = self.step_inner(bulk);
        if r.is_err() {
            self.abort(bulk);
        }
        r
    }

    fn flush<B: Bulk>(bulk: &mut B, h: u32, stage: &mut [u8], len: &mut usize) -> R<()> {
        let take = (*len).min(JOIN_CALL);
        let k = bulk.write(h, &stage[..take])?;
        if k == 0 {
            return Err(Status::Unknown(d::NO_SPACE));
        }
        stage.copy_within(k..*len, 0);
        *len -= k;
        Ok(())
    }

    fn step_inner<B: Bulk>(&mut self, bulk: &mut B) -> R<Joined> {
        let flags = d::WRITE | d::CREATE | d::TRUNCATE;
        match self.phase {
            JoinPhase::Idle => Err(Status::BadSize),
            JoinPhase::OpenList => {
                self.list = Some(bulk.open(&q_path(self.layer), d::READ, 0)?);
                self.phase = JoinPhase::OpenM;
                Ok(Joined::More)
            }
            JoinPhase::OpenM => {
                self.m = Some(bulk.open(&work_path(b'm', self.layer), flags, 0o600)?);
                self.phase = JoinPhase::OpenI;
                Ok(Joined::More)
            }
            JoinPhase::OpenI => {
                self.i = Some(bulk.open(&work_path(b'i', self.layer), flags, 0o600)?);
                self.phase = JoinPhase::Lines;
                Ok(Joined::More)
            }
            JoinPhase::Lines => {
                if self.mlen >= JOIN_CALL
                    && let Some(h) = self.m
                {
                    Self::flush(bulk, h, &mut self.mstage, &mut self.mlen)?;
                    return Ok(Joined::More);
                }
                if self.ilen >= JOIN_CALL
                    && let Some(h) = self.i
                {
                    Self::flush(bulk, h, &mut self.istage, &mut self.ilen)?;
                    return Ok(Joined::More);
                }
                for _ in 0..LINES_PER_UNIT {
                    match self.mover.peek_any() {
                        Ok(Some((e, used))) => {
                            let n = manifest::render(&e.line, &mut self.mstage[self.mlen..])
                                .ok_or(Status::BadSize)?;
                            if let Some(sha) = self.sha.as_mut() {
                                sha.update(&self.mstage[self.mlen..self.mlen + n]);
                            }
                            self.mlen += n;
                            self.istage[self.ilen..self.ilen + 8]
                                .copy_from_slice(&manifest::inode_bytes(e.ino));
                            self.ilen += 8;
                            if !e.line.is_dir() {
                                self.bytes += e.line.size;
                            }
                            self.lines += 1;
                            self.mover.advance(used);
                            if self.mlen >= JOIN_CALL || self.ilen >= JOIN_CALL {
                                break;
                            }
                        }
                        Ok(None) => {
                            let h = self.list.ok_or(Status::BadSize)?;
                            let n = bulk.read(h, self.mover.space())?;
                            self.mover.filled(n);
                            return Ok(Joined::More);
                        }
                        Err(true) => {
                            self.phase = JoinPhase::Drain;
                            return Ok(Joined::More);
                        }
                        Err(false) => return Err(Status::BadSize),
                    }
                }
                Ok(Joined::More)
            }
            JoinPhase::Drain => {
                match (self.mlen > 0, self.m, self.ilen > 0, self.i) {
                    (true, Some(h), _, _) => {
                        Self::flush(bulk, h, &mut self.mstage, &mut self.mlen)?
                    }
                    (_, _, true, Some(h)) => {
                        Self::flush(bulk, h, &mut self.istage, &mut self.ilen)?
                    }
                    _ => self.phase = JoinPhase::SyncM,
                }
                Ok(Joined::More)
            }
            JoinPhase::SyncM => {
                if let Some(h) = self.m {
                    bulk.fsync(h)?;
                }
                self.phase = JoinPhase::SyncI;
                Ok(Joined::More)
            }
            JoinPhase::SyncI => {
                if let Some(h) = self.i {
                    bulk.fsync(h)?;
                }
                self.phase = JoinPhase::CloseM;
                Ok(Joined::More)
            }
            JoinPhase::CloseM => {
                if let Some(h) = self.m.take() {
                    bulk.close(h)?;
                }
                self.phase = JoinPhase::CloseI;
                Ok(Joined::More)
            }
            JoinPhase::CloseI => {
                if let Some(h) = self.i.take() {
                    bulk.close(h)?;
                }
                self.phase = JoinPhase::CloseList;
                Ok(Joined::More)
            }
            JoinPhase::CloseList => {
                if let Some(h) = self.list.take() {
                    bulk.close(h)?;
                }
                self.phase = JoinPhase::RenameM;
                Ok(Joined::More)
            }
            JoinPhase::RenameM => {
                bulk.rename(
                    &work_path(b'm', self.layer),
                    &crate::seal::manifest_path(self.layer),
                )?;
                self.phase = JoinPhase::RenameI;
                Ok(Joined::More)
            }
            JoinPhase::RenameI => {
                bulk.rename(
                    &work_path(b'i', self.layer),
                    &crate::seal::inodes_path(self.layer),
                )?;
                if cut::armed(cut::SQUASH_WRITTEN) {
                    bulk.cut(cut::SQUASH_WRITTEN);
                }
                let root = self.sha.take().map_or([0; 32], |s| s.finalize().into());
                self.phase = JoinPhase::Idle;
                Ok(Joined::Done {
                    root,
                    bytes: self.bytes,
                    lines: self.lines,
                })
            }
        }
    }
}

impl Default for Join {
    fn default() -> Self {
        Join::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{FakeBulk, FakeLower, FakeVolume};
    use std::boxed::Box;
    use std::collections::{BTreeMap, BTreeSet};
    use std::string::String;
    use std::vec::Vec;

    #[derive(Debug, PartialEq, Eq, Clone)]
    enum V {
        Dir,
        File(Vec<u8>),
    }

    fn root(l: u8, path: &str) -> Vec<u8> {
        format!("/.layers/{l:02}{path}").into_bytes()
    }

    /// The merged view of the layers (bottom first) by the textbook rules, directory by
    /// directory: the highest layer that has a name or a mark for it decides; a directory merges
    /// with the directories below it until a file, a mark or the layer of an opaque marker.
    fn view(v: &FakeVolume, layers: &[u8]) -> BTreeMap<String, V> {
        let mut out = BTreeMap::new();
        walk(v, layers, "", &mut out);
        out
    }

    fn walk(v: &FakeVolume, layers: &[u8], path: &str, out: &mut BTreeMap<String, V>) {
        let mut start = 0;
        for (i, &l) in layers.iter().enumerate() {
            let mut opq = root(l, path);
            opq.extend_from_slice(b"/.wh..wh..opq");
            if v.nodes.contains_key(&opq) {
                start = i;
            }
        }
        let layers = &layers[start..];
        let mut names = BTreeSet::new();
        for &l in layers {
            for (name, _) in v.children(&root(l, path)) {
                let name = String::from_utf8(name.rsplit(|&c| c == b'/').next().unwrap().to_vec())
                    .unwrap();
                if name == ".wh..wh..opq" || name.starts_with(".wh..wh.lnk.") {
                    continue;
                }
                match name.strip_prefix(".wh.") {
                    Some(t) => names.insert(t.to_owned()),
                    None => names.insert(name),
                };
            }
        }
        for x in names {
            let child = format!("{path}/{x}");
            let mut kind: Option<V> = None;
            let mut sub = Vec::new();
            for &l in layers.iter().rev() {
                let mark = v.nodes.contains_key(&root(l, &format!("{path}/.wh.{x}")));
                let Some(n) = v.nodes.get(&root(l, &child)) else {
                    if mark {
                        break;
                    }
                    continue;
                };
                match (&kind, n.dir) {
                    (None, true) => {
                        kind = Some(V::Dir);
                        sub.push(l);
                    }
                    (None, false) => {
                        kind = Some(V::File(n.data.clone()));
                        break;
                    }
                    (Some(_), true) => sub.push(l),
                    (Some(_), false) => break,
                }
                // A name and a mark of the same layer: the name wins and what is below stays hidden.
                if mark {
                    break;
                }
            }
            if let Some(k) = kind {
                let dir = k == V::Dir;
                out.insert(child.clone(), k);
                if dir {
                    sub.reverse();
                    walk(v, &sub, &child, out);
                }
            }
        }
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    /// A random layer the service could have made: names a, b, c of one directory are each absent,
    /// a file, a directory, or a mark of deletion; a name that is made over a lower name of
    /// another kind, or over a lower mark, comes with a mark of its own (the name was deleted
    /// first) and a directory with the opaque marker.
    fn make_layer(v: &mut FakeVolume, rng: &mut Rng, l: u8, path: &str, depth: u32) {
        for name in ["a", "b", "c"] {
            let p = format!("/.layers/{l:02}{path}/{name}");
            let kind = match rng.next(8) {
                0..=1 => 0,
                2 | 3 => 1,
                4 | 5 if depth < 3 => 2,
                6 => 3,
                _ => 1,
            };
            let lower = |what: &str| -> Option<bool> {
                (0..l).rev().find_map(|m| {
                    v.nodes
                        .get(format!("/.layers/{m:02}{path}/{what}").as_bytes())
                        .map(|n| n.dir)
                })
            };
            let lower_mark = (0..l).any(|m| {
                v.nodes
                    .contains_key(format!("/.layers/{m:02}{path}/.wh.{name}").as_bytes())
            });
            match kind {
                0 => {}
                1 | 2 => {
                    let dir = kind == 2;
                    let below = lower(name);
                    let replaces = below.is_some_and(|d| d != dir) || lower_mark;
                    if replaces {
                        v.file(&format!("/.layers/{l:02}{path}/.wh.{name}"), 0o000, 0, b"");
                    }
                    if dir {
                        v.dir(&p, 0o755, if rng.next(4) == 0 { 7 } else { 0 });
                        if replaces || rng.next(6) == 0 {
                            v.file(&format!("{p}/.wh..wh..opq"), 0o000, 0, b"");
                        }
                        make_layer(v, rng, l, &format!("{path}/{name}"), depth + 1);
                    } else {
                        let data = format!("{l}{path}/{name}{}", rng.next(3));
                        v.file(&p, 0o644, 0, data.as_bytes());
                    }
                }
                _ => {
                    v.file(&format!("/.layers/{l:02}{path}/.wh.{name}"), 0o000, 0, b"");
                }
            }
        }
    }

    fn stack(seed: u64, layers: u8) -> FakeVolume {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut v = FakeVolume::new();
        v.dir("/.layers", 0o700, 0).dir("/.layers/work", 0o700, 0);
        for l in 0..layers {
            v.dir(&format!("/.layers/{l:02}"), 0o755, 0);
            if rng.next(8) == 0 {
                v.file(&format!("/.layers/{l:02}/.wh..wh..opq"), 0o000, 0, b"");
            }
            make_layer(&mut v, &mut rng, l, "", 0);
        }
        v
    }

    fn seal(v: &mut FakeVolume, layers: &[u8]) {
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(v, &mut lower);
        for &l in layers {
            crate::seal::tests::sealed(&mut bulk, l);
        }
    }

    /// The list `Merge` makes of the layers.
    fn merged(job: &mut Merge, v: &mut FakeVolume, layers: &[u8]) -> Vec<u8> {
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(v, &mut lower);
        job.start(layers);
        let mut units = 0;
        loop {
            units += 1;
            assert!(units < 200_000);
            if let Progress::Done { .. } = job.step(&mut bulk).unwrap() {
                break;
            }
        }
        v.nodes[QTMP].data.clone()
    }

    fn entries(list: &[u8]) -> Vec<(u8, u64, Vec<u8>, bool)> {
        list.split(|&c| c == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| {
                let e = parse_entry(l).unwrap();
                (e.layer, e.ino, e.line.path.to_vec(), e.line.is_dir())
            })
            .collect()
    }

    fn two_sealed() -> FakeVolume {
        let mut v = FakeVolume::new();
        v.dir("/.layers", 0o700, 0).dir("/.layers/work", 0o700, 0);
        v.dir("/.layers/00", 0o755, 0)
            .dir("/.layers/00/etc", 0o755, 0)
            .file("/.layers/00/etc/a", 0o644, 0, b"a0")
            .file("/.layers/00/etc/b", 0o644, 0, b"b0")
            .dir("/.layers/00/opt", 0o755, 0)
            .file("/.layers/00/opt/x", 0o644, 0, b"x0");
        v.dir("/.layers/01", 0o755, 0)
            .dir("/.layers/01/etc", 0o755, 0)
            .file("/.layers/01/etc/a", 0o644, 0, b"a1")
            .file("/.layers/01/etc/.wh.b", 0o000, 0, b"")
            .file("/.layers/01/opt", 0o644, 0, b"opt is a file now");
        seal(&mut v, &[0, 1]);
        v
    }

    #[test]
    fn the_list_has_the_top_line_of_each_name_and_keeps_the_marks() {
        let mut v = two_sealed();
        let mut job = Box::new(Merge::new());
        let list = merged(&mut job, &mut v, &[0, 1]);
        let got: Vec<(u8, Vec<u8>)> = entries(&list).into_iter().map(|e| (e.0, e.2)).collect();
        // /etc is the top layer's directory, a is the top one, b is hidden by the mark that stays,
        // and /opt/x is under a file that replaced its directory.
        let want: Vec<(u8, &[u8])> = vec![
            (1, b"/etc"),
            (1, b"/etc/.wh.b"),
            (1, b"/etc/a"),
            (1, b"/opt"),
        ];
        let want: Vec<(u8, Vec<u8>)> = want.into_iter().map(|(l, p)| (l, p.to_vec())).collect();
        assert_eq!(got, want);
        // The inodes come with the lines: the number of the name in its layer.
        let mut seen = BTreeSet::new();
        for e in entries(&list) {
            assert!(seen.insert(e.1));
            assert_eq!(
                v.nodes[&root(e.0, std::str::from_utf8(&e.2).unwrap())].ino,
                e.1
            );
        }
    }

    #[test]
    fn a_mark_that_sorts_after_the_name_it_hides_still_hides_it() {
        // `+x` sorts before `.wh.+x`'s target position? The mark `.wh.-x` sorts after `-x` ('.' is
        // above '-'), so a stream that decides line by line would emit `-x` first.
        let mut v = FakeVolume::new();
        v.dir("/.layers", 0o700, 0).dir("/.layers/work", 0o700, 0);
        v.dir("/.layers/00", 0o755, 0)
            .file("/.layers/00/-x", 0o644, 0, b"low")
            .dir("/.layers/00/-d", 0o755, 0)
            .file("/.layers/00/-d/inner", 0o644, 0, b"i");
        v.dir("/.layers/01", 0o755, 0)
            .file("/.layers/01/.wh.-x", 0o000, 0, b"")
            .file("/.layers/01/.wh.-d", 0o000, 0, b"");
        seal(&mut v, &[0, 1]);
        let mut job = Box::new(Merge::new());
        let list = merged(&mut job, &mut v, &[0, 1]);
        let paths: Vec<Vec<u8>> = entries(&list).into_iter().map(|e| e.2).collect();
        assert_eq!(paths, [b"/.wh.-d".to_vec(), b"/.wh.-x".to_vec()]);
    }

    /// Runs the moves of a list into the layer `n` over the volume, a step at a time; `each` looks
    /// at the volume after every call. `stop` ends the run after that many calls (a cut).
    fn moves(
        v: &mut FakeVolume,
        n: u8,
        list: &[u8],
        stop: Option<usize>,
        mut each: impl FnMut(&FakeVolume),
    ) -> bool {
        let mut calls = 0;
        // The names first, then the marks and the opaque markers.
        for marks in [false, true] {
            for line in list.split(|&c| c == b'\n').filter(|l| !l.is_empty()) {
                let e = parse_entry(line).unwrap();
                if e.layer == n || !matches!(special(e.line.path), Special::Plain) != marks {
                    continue;
                }
                let mut sub = 0;
                loop {
                    if stop == Some(calls) {
                        return false;
                    }
                    calls += 1;
                    let done = move_step(v, n, &e, &mut sub).unwrap();
                    each(v);
                    if done {
                        break;
                    }
                }
            }
        }
        true
    }

    #[test]
    fn the_moves_keep_the_merged_view_after_every_call_and_the_new_layer_holds_all_of_it() {
        let mut v = two_sealed();
        let before = view(&v, &[0, 1]);
        assert!(before.contains_key("/etc/a") && !before.contains_key("/etc/b"));
        let mut job = Box::new(Merge::new());
        let list = merged(&mut job, &mut v, &[0, 1]);
        v.dir("/.layers/05", 0o755, 0);
        moves(&mut v, 5, &list, None, |v| {
            assert_eq!(view(v, &[0, 1, 5]), before)
        });
        // The new layer alone is the same view.
        assert_eq!(view(&v, &[5]), before);
    }

    #[test]
    fn the_join_writes_the_files_a_seal_of_the_new_layer_would() {
        let mut v = two_sealed();
        let mut job = Box::new(Merge::new());
        let list = merged(&mut job, &mut v, &[0, 1]);
        v.dir("/.layers/05", 0o755, 0);
        v.file("/.layers/work/q05", 0o600, 0, &list);
        moves(&mut v, 5, &list, None, |_| {});
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(&mut v, &mut lower);
        let mut join = Box::new(Join::new());
        join.start(5);
        let (root, bytes) = loop {
            match join.step(&mut bulk).unwrap() {
                Joined::More => {}
                Joined::Done { root, bytes, .. } => break (root, bytes),
            }
        };
        let joined_m = v.nodes[b"/.layers/05.MANIFEST".as_slice()].data.clone();
        let joined_i = v.nodes[b"/.layers/05.INODES".as_slice()].data.clone();
        // A seal of the layer over the files the moves left gives the same bytes and the same root.
        v.nodes.remove(b"/.layers/05.MANIFEST".as_slice());
        v.nodes.remove(b"/.layers/05.INODES".as_slice());
        let mut lower = FakeLower::new();
        let mut bulk = FakeBulk::new(&mut v, &mut lower);
        let (sealed, _) = crate::seal::tests::sealed(&mut bulk, 5);
        let crate::seal::Progress::Done {
            root: sealed_root,
            bytes: sealed_bytes,
            ..
        } = sealed
        else {
            panic!()
        };
        assert_eq!(v.nodes[b"/.layers/05.MANIFEST".as_slice()].data, joined_m);
        assert_eq!(v.nodes[b"/.layers/05.INODES".as_slice()].data, joined_i);
        assert_eq!((root, bytes), (sealed_root, sealed_bytes));
    }

    #[test]
    fn two_to_five_random_sealed_layers_squash_to_the_same_view_at_every_call_and_after_a_cut() {
        let mut job = Box::new(Merge::new());
        let cases: u64 = std::env::var("LAYERD_SQUASH_CASES")
            .ok()
            .and_then(|t| t.parse().ok())
            .unwrap_or(10_000);
        for seed in 1..=cases {
            let range = 2 + (seed % 4) as u8;
            // A base layer below the range holds names the marks of the range may hide.
            let mut v = stack(seed, range + 1);
            let all: Vec<u8> = (0..=range).collect();
            let layers: Vec<u8> = (1..=range).collect();
            seal(&mut v, &layers);
            let before = view(&v, &all);
            let list = merged(&mut job, &mut v, &layers);
            let n = 20;
            v.dir("/.layers/20", 0o755, 0);
            let into = into_layer(n, layers[0]);
            let mut with_n = all.clone();
            with_n.push(n);
            let mut calls = 0usize;
            let mut at = v_clone(&v);
            moves(&mut v, into, &list, None, |v| {
                calls += 1;
                assert_eq!(view(v, &with_n), before, "seed {seed} call {calls}");
            });
            let mut base_and_n = vec![0u8, n];
            base_and_n.sort_unstable();
            assert_eq!(view(&v, &base_and_n), before, "seed {seed}");
            // A cut after some calls and the moves again from the start give the same layer.
            if calls > 1 {
                let cut = 1 + (seed as usize) % (calls - 1);
                assert!(!moves(&mut at, into, &list, Some(cut), |_| {}));
                moves(&mut at, into, &list, None, |_| {});
                assert_eq!(snapshot(&at, n), snapshot(&v, n), "seed {seed} cut {cut}");
                assert_eq!(view(&at, &with_n), before, "seed {seed}");
            }
        }
    }

    fn v_clone(v: &FakeVolume) -> FakeVolume {
        let mut c = FakeVolume::new();
        c.nodes = v.nodes.clone();
        c
    }

    /// What the layer `n` holds: path, kind and bytes.
    fn snapshot(v: &FakeVolume, n: u8) -> Vec<(Vec<u8>, bool, Vec<u8>, u64)> {
        let prefix = format!("/.layers/{n:02}/").into_bytes();
        v.nodes
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(k, x)| (k.clone(), x.dir, x.data.clone(), x.ino))
            .collect()
    }

    /// The data service walks its volume and answers WALKING to the first call of a move: the step
    /// returns the status with nothing moved and `sub` as it was, and the same step made again moves
    /// the name (a directory: makes it, and gives it its owner in the step after).
    #[test]
    fn a_move_that_meets_the_walk_of_the_data_service_changes_nothing_and_goes_on_when_asked_again()
    {
        for (call, dir, mode) in [
            ("rename", false, 0o100_644),
            ("mkdir_numbered", true, 0o040_755),
        ] {
            let mut v = FakeVolume::default();
            crate::volume::Volume::walk_waits(&mut v, false);
            v.dir("/.layers/00", 0o755, 0).dir("/.layers/01", 0o755, 0);
            if !dir {
                v.file("/.layers/00/f", 0o644, 0, b"x");
            }
            let line = Line {
                sum: None,
                size: 0,
                mode,
                uid: 7,
                gid: 7,
                path: if dir { b"/d" } else { b"/f" },
            };
            let e = Entry {
                layer: 0,
                ino: 5,
                line,
            };
            v.walking_at = Some(call);
            let mut sub = 0;
            assert_eq!(
                move_step(&mut v, 1, &e, &mut sub),
                Err(Status::Unknown(d::WALKING)),
                "{call}"
            );
            assert_eq!(sub, 0);
            assert!(v.walking_at.is_none(), "{call}: the call was not reached");
            if dir {
                assert!(!v.nodes.contains_key(b"/.layers/01/d".as_slice()));
            } else {
                assert!(v.nodes.contains_key(b"/.layers/00/f".as_slice()));
                assert!(!v.nodes.contains_key(b"/.layers/01/f".as_slice()));
            }
            // Asked again, the move goes on.
            let mut steps = 0;
            while !move_step(&mut v, 1, &e, &mut sub).unwrap() {
                steps += 1;
                assert!(steps < 4);
            }
            let moved = if dir {
                "/.layers/01/d"
            } else {
                "/.layers/01/f"
            };
            assert!(v.nodes.contains_key(moved.as_bytes()), "{call}");
        }
    }

    #[test]
    fn the_marks_table_is_full_at_its_limit() {
        let mut m = Marks::new();
        for i in 0..MARKS_MAX {
            assert!(m.take(1, format!("/d/.wh.n{i}").as_bytes()), "{i}");
        }
        assert!(!m.take(1, b"/d/.wh.more"));
        // Names that are no marks never count.
        assert!(m.take(1, b"/d/plain"));
        m.settle();
        assert!(m.hides(b"/d/n7", 0));
        assert!(m.hides(b"/d/n7/below", 0));
        assert!(!m.hides(b"/d/n7", 1));
        assert!(!m.hides(b"/d/other", 0));
    }
}
