// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The build of the index from the live layer, in steps (section 5.1: "a job by steps up to
//! READY"). A step is one of: open the next directory of the queue (the root of the layer is
//! statted first), or read one batch of entries of the directory that is open (a READDIR_ATTR of
//! the data file service, at most one message of entries with the mode, owner and group of each). A directory is listed once; its subdirectories join the queue, whose size the
//! table bounds (a directory is an entry). The root of the layer is `/.layers/NN`.
//!
//! In a listing the name `.wh..wh..opq` makes its directory opaque, `.wh.<name>` is the mark of
//! deletion of `<name>`, `.wh..wh.lnk.<name>` is the symbolic link `<name>` (a file whose bytes are
//! its target), and any other name that begins `.wh..wh.` is reserved and ignored. The attributes of a
//! directory come from the listing of its parent (the root's from its stat); those of the files the listing does not
//! need.

use crate::index::{Error, Fields, Index, Kind, OPAQUE, SLOTS, UNSCANNED};
use crate::manifest;
use crate::volume::{BATCH_BYTES, LoadPoll, Volume};
use proto_data::{DIRECTORY, KIND_DIRECTORY, READ, dir_attr_entry};
use proto_wire::Status;

/// The directories one step of the pass of `index.lift` takes.
const LIFTS_PER_STEP: usize = 64;

pub const OPAQUE_NAME: &[u8] = b".wh..wh..opq";
pub const WHITEOUT_PREFIX: &[u8] = b".wh.";
const RESERVED: &[u8] = b".wh..wh.";
/// The prefix of the file that holds a symbolic link of the layer (littlefs has none).
pub const LINK_PREFIX: &[u8] = b".wh..wh.lnk.";

/// What a name of a layer means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Special<'a> {
    /// An ordinary name.
    None,
    /// `.wh..wh..opq`: the directory is opaque.
    Opaque,
    /// `.wh.<name>`: the name is deleted.
    Whiteout(&'a [u8]),
    /// `.wh..wh.lnk.<name>`: the name is a symbolic link.
    Link(&'a [u8]),
    /// `.wh..wh.*` other than the opaque marker.
    Reserved,
}

pub fn special(name: &[u8]) -> Special<'_> {
    if name == OPAQUE_NAME {
        Special::Opaque
    } else if let Some(rest) = name.strip_prefix(LINK_PREFIX) {
        if rest.is_empty() {
            Special::Reserved
        } else {
            Special::Link(rest)
        }
    } else if name.starts_with(RESERVED) {
        Special::Reserved
    } else if let Some(rest) = name.strip_prefix(WHITEOUT_PREFIX) {
        if rest.is_empty() {
            Special::Reserved
        } else {
            Special::Whiteout(rest)
        }
    } else {
        Special::None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The layer does not match its manifest (`feed`).
    Mismatch,
    /// The index is full: the arena has no room for the names of the layer.
    NoSpace,
    /// Both buckets of a name are full: the build starts again under another seed.
    Reseed,
    /// The volume answered with this status.
    Volume(Status),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    More,
    Done,
}

/// The entries of a batch one step takes into the index.
pub const ENTRIES_PER_STEP: usize = 12;
/// The bytes of the lines of a MANIFEST one step takes into the index, at least one line.
pub const LOAD_BYTES_PER_STEP: usize = 512;

pub struct Scan {
    queue: [u32; SLOTS],
    /// Where the pass that lets each directory reach as far as its children stands (`index.lift`),
    /// counting down the queue; 0 before the pass starts.
    lifted: usize,
    /// The batch of the open directory (`Volume::read_dir_raw`) and how far it is taken; whether
    /// no more batches follow it.
    batch: [u8; BATCH_BYTES],
    batch_len: usize,
    batch_pos: usize,
    batch_last: bool,
    /// The directory whose start is in progress: its id and the length of its path in `dir_path`,
    /// and whether its attributes are known (a directory below the root has them from the listing
    /// of its parent; the root's come from a STAT).
    dir: Option<(u32, usize)>,
    dir_path: [u8; 512],
    statted: bool,
    head: usize,
    tail: usize,
    /// The directory that is open: its id and the handle.
    open: Option<(u32, u32)>,
    /// The root has been taken from the queue.
    started: bool,
    /// The steps taken (for the probe's report).
    pub steps: u32,
    /// The directories left unlisted because their path passes the volume's limit.
    pub skipped: u32,
    /// Whether a name that finds both buckets full ends the build (it starts again under another
    /// seed); once the seeds are used up the name is left out and the build goes on.
    pub patient: bool,
    /// The names (and the directories among them, whose subtrees go with them) and the marks the
    /// build left out for the buckets.
    pub skipped_names: u32,
    pub skipped_marks: u32,
    /// The sweep of an opaque directory of the layer being built: the key of the directory, and
    /// where the sweep stands (`Index::opaque_step`). It ends before another name is taken.
    sweep: Option<(u32, u16)>,
    /// The directory being started has been looked at for its opaque marker.
    marker_checked: bool,
    /// The load of a sealed layer from its MANIFEST (`load_step`).
    load: Load,
}

/// Where the load of a layer from its MANIFEST stands: the chunk being taken, and the directories
/// the lines went through, by depth.
struct Load {
    /// A chunk is held and `pos` bytes of it are taken, `done` of its lines.
    have: bool,
    pos: usize,
    done: usize,
    /// The worker has no chunk: the loop waits for its notification.
    waiting: bool,
    /// The lines have all been taken: the directories reach as far as their children next.
    lifting: bool,
    /// The directory at each depth (`SKIPPED` for one left out), and the length of its path; the
    /// path of the deepest.
    dirs: [u32; crate::walk::DEPTH_MAX + 1],
    plen: [u16; crate::walk::DEPTH_MAX + 1],
    path: [u8; 512],
    deep: usize,
}

const SKIPPED: u32 = u32::MAX;
const LOAD_NEW: Load = Load {
    have: false,
    pos: 0,
    done: 0,
    waiting: false,
    lifting: false,
    dirs: [0; crate::walk::DEPTH_MAX + 1],
    plen: [0; crate::walk::DEPTH_MAX + 1],
    path: [0; 512],
    deep: 0,
};

impl Scan {
    pub const fn new() -> Scan {
        Scan {
            queue: [0; SLOTS],
            lifted: 0,
            batch: [0; BATCH_BYTES],
            batch_len: 0,
            batch_pos: 0,
            batch_last: false,
            dir: None,
            dir_path: [0; 512],
            statted: false,
            head: 0,
            tail: 0,
            open: None,
            started: false,
            steps: 0,
            skipped: 0,
            patient: true,
            skipped_names: 0,
            skipped_marks: 0,
            sweep: None,
            marker_checked: false,
            load: LOAD_NEW,
        }
    }

    /// Whether the loop waits for the worker (a load with no chunk yet).
    pub fn waits(&self) -> bool {
        self.load.waiting
    }

    pub fn reset(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.batch_len = 0;
        self.batch_pos = 0;
        self.batch_last = false;
        self.dir = None;
        self.statted = false;
        self.open = None;
        self.started = false;
        self.steps = 0;
        self.skipped = 0;
        self.skipped_names = 0;
        self.skipped_marks = 0;
        self.lifted = 0;
        self.sweep = None;
        self.marker_checked = false;
        self.load = LOAD_NEW;
    }

    /// The start of the next layer of the stack: the names the build has taken stay, the counters
    /// of the layers add up.
    pub fn next_layer(&mut self) {
        let (steps, skipped, names, marks) = (
            self.steps,
            self.skipped,
            self.skipped_names,
            self.skipped_marks,
        );
        self.reset();
        (
            self.steps,
            self.skipped,
            self.skipped_names,
            self.skipped_marks,
        ) = (steps, skipped, names, marks);
    }

    fn push(&mut self, id: u32) {
        // At most one id for each entry, and the root: the ring cannot be over `SLOTS + 1`, and
        // the root leaves it first.
        self.queue[self.tail % SLOTS] = id;
        self.tail += 1;
    }

    /// The path of a directory of the layer on the volume, `root` (`/.layers/NN`) and the path
    /// inside the layer in 512 bytes, the volume's own limit with room to spare (`proto_data::MAX_PATH`
    /// is 506). A directory whose path does not fit is NAME_TOO_LONG, which fails the
    /// build (`Failure::Volume`), and so does a name the volume would refuse; the names the layer
    /// holds were made through the volume, so they fit it.
    pub fn volume_path(index: &Index, root: &[u8], id: u32, out: &mut [u8; 512]) -> Option<usize> {
        let n = root.len();
        out.get_mut(..n)?.copy_from_slice(root);
        if id == 0 {
            return Some(n);
        }
        let inside = index.path_of(id, &mut out[n..])?;
        Some(n + inside)
    }

    /// The start of a directory, a step for each part: its path (a deep path takes the longest
    /// walk up the index), the attributes of the root (STAT), its description (OPEN).
    fn start_directory<V: Volume>(
        &mut self,
        index: &mut Index,
        volume: &mut V,
        root: &[u8],
    ) -> Result<Progress, Failure> {
        let Some((id, n)) = self.dir else {
            if self.head == self.tail {
                // Every directory is listed: the directories reach as far as their children, the
                // last first, a few in each step.
                if self.lifted == 0 {
                    self.lifted = self.tail;
                }
                let mut taken = 0;
                while self.lifted > 1 && taken < LIFTS_PER_STEP {
                    self.lifted -= 1;
                    index.lift(self.queue[self.lifted % SLOTS]);
                    taken += 1;
                }
                return Ok(if self.lifted > 1 {
                    Progress::More
                } else {
                    Progress::Done
                });
            }
            let id = self.queue[self.head % SLOTS];
            self.head += 1;
            // A directory whose path the volume would refuse is left out of the index and told
            // of (`skipped`), so that one over-long name does not stop the build.
            let n = match Self::volume_path(index, root, id, &mut self.dir_path) {
                Some(n) if n <= proto_data::MAX_PATH => n,
                _ => {
                    self.skipped += 1;
                    return Ok(Progress::More);
                }
            };
            self.dir = Some((id, n));
            self.statted = id != 0;
            return Ok(Progress::More);
        };
        let path = &self.dir_path[..n];
        if !self.statted {
            let stat = volume.stat(path).map_err(Failure::Volume)?;
            if stat.kind != proto_data::KIND_DIRECTORY {
                return Err(Failure::Volume(proto_data::code(proto_data::NOT_DIRECTORY)));
            }
            index.set_attr(
                id,
                stat.ino,
                stat.uid,
                stat.gid,
                (stat.mode & 0o7777) as u16,
            );
            self.statted = true;
            return Ok(Progress::More);
        }
        // The marker of an opaque directory is looked for before the first batch: a name that sorts
        // below `.wh..wh..opq` (`.cfg`, `-x`) comes first in the listing, and the names of the lower
        // layers must be out of the directory before the names of this layer go in.
        if !self.marker_checked {
            let mut marker = [0u8; 512];
            let m = n + 1 + OPAQUE_NAME.len();
            // A directory so deep that its marker would pass the volume's limit on paths has none.
            if m <= marker.len() && m <= proto_data::MAX_PATH {
                marker[..n].copy_from_slice(path);
                marker[n] = b'/';
                marker[n + 1..m].copy_from_slice(OPAQUE_NAME);
                match volume.stat(&marker[..m]) {
                    Ok(_) => {
                        index.set_flags(id, OPAQUE, 0);
                        if let Some(key) = index.dir_key(id) {
                            self.sweep = Some((key, 0));
                        }
                    }
                    Err(Status::Unknown(proto_data::NO_ENTRY)) => {}
                    Err(e) => return Err(Failure::Volume(e)),
                }
            }
            self.marker_checked = true;
            return Ok(Progress::More);
        }
        let handle = volume
            .open(path, READ | DIRECTORY, 0)
            .map_err(Failure::Volume)?;
        self.marker_checked = false;
        index.set_flags(id, 0, UNSCANNED);
        self.open = Some((id, handle));
        self.dir = None;
        self.statted = false;
        Ok(Progress::More)
    }

    /// One step. `root` is the path of the layer on the volume, `/.layers/NN`.
    pub fn step<V: Volume>(
        &mut self,
        index: &mut Index,
        volume: &mut V,
        root: &[u8],
        layer: u8,
    ) -> Result<Progress, Failure> {
        self.steps += 1;
        // What the layers above replaced is taken out first, a few entries in each step, so that
        // no step holds a whole subtree.
        if index.pruning() {
            index.prune_step();
            return Ok(Progress::More);
        }
        if let Some((key, from)) = self.sweep {
            self.sweep = index.opaque_step(key, layer, from).map(|next| (key, next));
            return Ok(Progress::More);
        }
        if !self.started {
            self.started = true;
            self.push(0);
        }
        let Some((id, handle)) = self.open else {
            return self.start_directory(index, volume, root);
        };
        // A batch of the directory in the stash: read in one step, taken in steps of
        // `ENTRIES_PER_STEP` entries (an insertion is about 450 ticks under -icount, a batch of a
        // directory of short names holds 48 entries).
        if self.batch_pos == self.batch_len && !self.batch_last {
            self.batch_pos = 0;
            self.batch_len = 0;
            match volume.read_dir_attr_raw(handle, &mut self.batch) {
                Ok((len, more)) => {
                    self.batch_len = len;
                    self.batch_last = !more;
                }
                Err(e) => {
                    let _ = volume.close(handle);
                    self.open = None;
                    return Err(Failure::Volume(e));
                }
            }
            if self.batch_len > 0 {
                return Ok(Progress::More);
            }
        }
        let mut found_queue = [0u32; ENTRIES_PER_STEP];
        let mut found = 0;
        let mut taken = 0;
        let mut failure = None;
        while taken < ENTRIES_PER_STEP {
            let Some((entry, next)) = dir_attr_entry(&self.batch[..self.batch_len], self.batch_pos)
            else {
                break;
            };
            self.batch_pos = next;
            taken += 1;
            let (ino, kind, name) = (entry.ino, entry.kind, entry.name);
            let (name, kind) = match special(name) {
                Special::Opaque => {
                    // The sweep of the layers below ran before the listing (`start_directory`).
                    index.set_flags(id, OPAQUE, 0);
                    continue;
                }
                Special::Reserved => continue,
                Special::Whiteout(target) => (target, Kind::Whiteout),
                Special::Link(target) => (target, Kind::Link),
                Special::None if kind == KIND_DIRECTORY => (name, Kind::Dir),
                Special::None => (name, Kind::File),
            };
            let fields = Fields {
                kind,
                layer,
                number: ino,
                uid: 0,
                gid: 0,
                mode: 0,
            };
            match index.insert_shallow(id, name, fields) {
                Ok(child) => {
                    if kind == Kind::Dir {
                        index.set_attr(
                            child,
                            ino,
                            entry.uid,
                            entry.gid,
                            (entry.mode & 0o7777) as u16,
                        );
                        found_queue[found] = child;
                        found += 1;
                    }
                }
                Err(Error::Buckets) if self.patient => {
                    failure = Some(Failure::Reseed);
                    break;
                }
                Err(Error::Buckets) => {
                    if kind == Kind::Whiteout {
                        self.skipped_marks += 1;
                    } else {
                        self.skipped_names += 1;
                    }
                }
                Err(_) => {
                    failure = Some(Failure::NoSpace);
                    break;
                }
            }
        }
        if let Some(f) = failure {
            let _ = volume.close(handle);
            self.open = None;
            return Err(f);
        }
        for &child in &found_queue[..found] {
            self.push(child);
        }
        // The batch is taken and no more follow: the directory is done.
        if self.batch_pos >= self.batch_len && self.batch_last {
            let _ = volume.close(handle);
            self.open = None;
            self.batch_len = 0;
            self.batch_pos = 0;
            self.batch_last = false;
        }
        Ok(Progress::More)
    }
}

impl Scan {
    /// One step of the load of a sealed layer from its MANIFEST: a few lines of the chunk the
    /// worker gave go into the index, as the entries of a directory listing do (`step`). The marker
    /// of an opaque directory is known from the check of the worker (`Volume::load_opaque`), so the
    /// names of the lower layers are out of the directory before the names of this layer go in.
    pub fn load_step<V: Volume>(
        &mut self,
        index: &mut Index,
        volume: &mut V,
        layer: u8,
    ) -> Result<Progress, Failure> {
        self.steps += 1;
        self.load.waiting = false;
        if index.pruning() {
            index.prune_step();
            return Ok(Progress::More);
        }
        if let Some((key, from)) = self.sweep {
            self.sweep = index.opaque_step(key, layer, from).map(|next| (key, next));
            return Ok(Progress::More);
        }
        if !self.started {
            self.started = true;
            self.push(0);
        }
        if self.load.lifting {
            self.head = self.tail;
            return self.lift_pass(index);
        }
        if !self.load.have {
            match volume.load_poll().map_err(Failure::Volume)? {
                LoadPoll::Wait => {
                    self.load.waiting = true;
                    return Ok(Progress::More);
                }
                LoadPoll::Mismatch => return Err(Failure::Mismatch),
                LoadPoll::Done => {
                    self.load.lifting = true;
                    return Ok(Progress::More);
                }
                LoadPoll::Chunk => {
                    self.load.have = true;
                    self.load.pos = 0;
                    self.load.done = 0;
                    if volume.load_chunk().is_some_and(|c| c.first == 0)
                        && volume.load_root_opaque()
                    {
                        index.set_flags(0, OPAQUE, 0);
                        if let Some(key) = index.dir_key(0) {
                            self.sweep = Some((key, 0));
                        }
                    }
                    return Ok(Progress::More);
                }
            }
        }
        let mut taken = 0;
        let mut bytes = 0;
        let (pos, done) = (self.load.pos, self.load.done);
        let mut at = (pos, done);
        let mut ended = false;
        let mut result = Ok(());
        {
            let Some(chunk) = volume.load_chunk() else {
                return Err(Failure::Mismatch);
            };
            while taken < ENTRIES_PER_STEP && at.1 < chunk.lines {
                let rest = &chunk.text[at.0..chunk.len];
                let Some(end) = rest.iter().position(|&c| c == b'\n') else {
                    return Err(Failure::Mismatch);
                };
                let line_no = chunk.first + at.1 as u64;
                let ino_at = 8 * at.1;
                let Some(ino) = manifest::inode_of(&chunk.inodes[ino_at..ino_at + 8]) else {
                    return Err(Failure::Mismatch);
                };
                let Some(line) = manifest::parse_quick(&chunk.text[at.0..at.0 + end]) else {
                    return Err(Failure::Mismatch);
                };
                bytes += end + 1;
                at = (at.0 + end + 1, at.1 + 1);
                taken += 1;
                result = self.load_line(index, &*volume, layer, &line, ino, line_no);
                // A step takes lines up to a count and up to a number of bytes of them, since the
                // work on a line grows with its path (a chain of 246 directories has lines of 500
                // bytes).
                if result.is_err()
                    || self.sweep.is_some()
                    || index.pruning()
                    || bytes >= LOAD_BYTES_PER_STEP
                {
                    break;
                }
            }
            if at.1 >= chunk.lines {
                ended = true;
            }
        }
        self.load.pos = at.0;
        self.load.done = at.1;
        result?;
        if ended {
            self.load.have = false;
            volume.load_release();
        }
        Ok(Progress::More)
    }

    /// One line of the MANIFEST into the index.
    fn load_line<V: Volume>(
        &mut self,
        index: &mut Index,
        volume: &V,
        layer: u8,
        line: &manifest::Quick<'_>,
        ino: u64,
        line_no: u64,
    ) -> Result<(), Failure> {
        let path = line.path;
        let depth = path.iter().filter(|&&c| c == b'/').count();
        let slash = path
            .iter()
            .rposition(|&c| c == b'/')
            .ok_or(Failure::Mismatch)?;
        let name = &path[slash + 1..];
        // The parent is the last directory at the depth above, and its path is the path of the
        // line up to the last slash: the lines come with the parent before its children.
        let parent = if depth == 1 {
            0
        } else {
            if depth - 1 > self.load.deep
                || usize::from(self.load.plen[depth - 1]) != slash
                || self.load.path[..slash] != path[..slash]
            {
                return Err(Failure::Mismatch);
            }
            self.load.dirs[depth - 1]
        };
        let dir = line.dir;
        let (name, kind) = match special(name) {
            Special::Opaque | Special::Reserved => return Ok(()),
            Special::Whiteout(target) => (target, Kind::Whiteout),
            Special::Link(target) => (target, Kind::Link),
            Special::None if dir => (name, Kind::Dir),
            Special::None => (name, Kind::File),
        };
        if dir {
            self.load.deep = depth;
            self.load.plen[depth] = path.len() as u16;
            self.load.path[..path.len()].copy_from_slice(path);
            self.load.dirs[depth] = SKIPPED;
        }
        if parent == SKIPPED {
            self.skipped_names += 1;
            return Ok(());
        }
        let fields = Fields {
            kind,
            layer,
            number: ino,
            uid: 0,
            gid: 0,
            mode: 0,
        };
        match index.insert_shallow(parent, name, fields) {
            Ok(child) => {
                if dir {
                    index.set_attr(child, ino, line.uid, line.gid, (line.mode & 0o7777) as u16);
                    index.set_flags(child, 0, UNSCANNED);
                    self.push(child);
                    self.load.dirs[depth] = child;
                    if volume.load_opaque(line_no) {
                        index.set_flags(child, OPAQUE, 0);
                        if let Some(key) = index.dir_key(child) {
                            self.sweep = Some((key, 0));
                        }
                    }
                }
                Ok(())
            }
            Err(Error::Buckets) if self.patient => Err(Failure::Reseed),
            Err(Error::Buckets) => {
                if kind == Kind::Whiteout {
                    self.skipped_marks += 1;
                } else {
                    self.skipped_names += 1;
                }
                Ok(())
            }
            Err(_) => Err(Failure::NoSpace),
        }
    }

    /// The pass that lets each directory reach as far as its children, a few in each step.
    fn lift_pass(&mut self, index: &mut Index) -> Result<Progress, Failure> {
        if self.lifted == 0 {
            self.lifted = self.tail;
        }
        let mut taken = 0;
        while self.lifted > 1 && taken < LIFTS_PER_STEP {
            self.lifted -= 1;
            index.lift(self.queue[self.lifted % SLOTS]);
            taken += 1;
        }
        Ok(if self.lifted > 1 {
            Progress::More
        } else {
            Progress::Done
        })
    }
}

impl Default for Scan {
    fn default() -> Self {
        Scan::new()
    }
}
