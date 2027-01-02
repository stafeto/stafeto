// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A data volume and a lower set in memory, for the tests of the service.

use crate::volume::{Bulk, CELL, Lower, LowerStat, R, Visit, Volume};
use proto_data as d;
use proto_wire::{Status, Writer};
use std::collections::BTreeMap;
use std::string::String;
use std::vec::Vec;

fn st(code: u32) -> Status {
    Status::Unknown(code)
}

#[derive(Clone, Debug)]
pub struct Node {
    pub dir: bool,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub ino: u64,
    pub data: Vec<u8>,
    pub times: (i64, i64),
}

/// A step of another session that runs between the two passes of a step.
pub type Between = std::boxed::Box<dyn FnMut(&mut FakeVolume)>;

#[derive(Default)]
pub struct FakeVolume {
    pub nodes: BTreeMap<Vec<u8>, Node>,
    next_ino: u64,
    handles: BTreeMap<u32, (Vec<u8>, usize)>,
    /// The empty places of the clients (`place`), and what `open_into` filled them with.
    places: std::collections::BTreeSet<u32>,
    pub filled: BTreeMap<u32, u32>,
    next_place: u32,
    next_handle: u32,
    /// The entries one batch of a listing holds.
    pub batch: usize,
    /// The calls made, by name.
    pub calls: Vec<String>,
    /// The paths and flags of the opens.
    pub opens: Vec<(Vec<u8>, u32)>,
    pub not_ready: bool,
    /// The handles opened for writing that are still open (WRITERS counts them by path).
    pub writing: std::collections::BTreeSet<u32>,
    /// A count WRITERS answers whatever the fake holds (a test that has a writer the fake does not
    /// see).
    pub writers_forced: Option<u32>,
    /// The paths READ_ONLY was told.
    pub read_only: Vec<Vec<u8>>,
    /// A listing gives the names back to front.
    pub reverse_listing: bool,
    /// The calls of the posting mode (`post_begin`) answer `wait()` once each, as a data thread
    /// that has not answered yet does, and with the real answer when they are asked again
    /// (`cargo test -p layerd --features test-wait`, `waits_every_call`).
    pub waits_every_call: bool,
    /// Every call of a posting step is answered `wait()` for ever: the answer of the order never
    /// comes back (the stall of the build, `buildwatch`).
    pub waits_forever: bool,
    posting: bool,
    /// The posting-mode CLOSEs that answer `wait()` first (a place of the table of orders that is
    /// busy), one for each count.
    pub close_busy: u32,
    /// The changing calls (a name made, removed or moved) that answer WALKING while the caller asked
    /// for no wait (`Volume::walk_waits(false)`), one for each count: the data service that walks
    /// its volume after a stop that was not clean.
    pub walking_for: u32,
    /// The next call of this name (`unlink`, `truncate`, ...) answers WALKING once, while the caller
    /// asked for no wait.
    pub walking_at: Option<&'static str>,
    /// The place and the path of each OPEN_INTO asked, answered or not.
    pub fills: std::vec::Vec<(u32, std::vec::Vec<u8>)>,
    /// The next call of this name is refused with this status, once.
    pub refuse_at: Option<(&'static str, Status)>,
    no_wait: bool,
    waited: Option<std::string::String>,
    /// The waits given, for a test that wants to see the path was taken twice.
    pub waits_given: u32,
    /// A step of another session that runs between the two passes of a step (the test's own
    /// `Interleave`), once.
    pub between: Option<Between>,
    /// The loads of sealed layers from their MANIFEST (`Volume::load_begin`): off, the layers are
    /// read by their directories.
    pub no_loader: bool,
    /// The layers a load was begun for.
    pub loaded: Vec<u8>,
    /// A call of the load that fails (by name of `FakeBulk`), and whether one did.
    pub load_fail: Option<&'static str>,
    load_failed: bool,
    chunks: std::collections::VecDeque<crate::feed::Chunk>,
    current: Option<std::boxed::Box<crate::feed::Chunk>>,
    load_end: Option<crate::feed::Out>,
    opaque: Option<std::boxed::Box<crate::feed::Opaque>>,
}

impl FakeVolume {
    pub fn new() -> FakeVolume {
        let mut v = FakeVolume {
            next_ino: 10_000,
            next_handle: 1,
            batch: 3,
            ..Default::default()
        };
        v.nodes.insert(
            b"/".to_vec(),
            Node {
                dir: true,
                mode: 0o755,
                uid: 0,
                gid: 0,
                ino: 1,
                data: Vec::new(),
                times: (0, 0),
            },
        );
        v
    }

    pub fn dir(&mut self, path: &str, mode: u32, uid: u32) -> &mut Self {
        let ino = self.fresh();
        self.nodes.insert(
            path.as_bytes().to_vec(),
            Node {
                dir: true,
                mode,
                uid,
                gid: uid,
                ino,
                data: Vec::new(),
                times: (0, 0),
            },
        );
        self
    }

    pub fn file(&mut self, path: &str, mode: u32, uid: u32, data: &[u8]) -> &mut Self {
        let ino = self.fresh();
        self.file_numbered(path, mode, uid, ino, data)
    }

    pub fn file_numbered(
        &mut self,
        path: &str,
        mode: u32,
        uid: u32,
        ino: u64,
        data: &[u8],
    ) -> &mut Self {
        self.nodes.insert(
            path.as_bytes().to_vec(),
            Node {
                dir: false,
                mode,
                uid,
                gid: uid,
                ino,
                data: data.to_vec(),
                times: (0, 0),
            },
        );
        self
    }

    fn fresh(&mut self) -> u64 {
        self.next_ino += 1;
        self.next_ino
    }

    fn check(&mut self, call: &str) -> R<()> {
        self.calls.push(call.into());
        if let Some((_, status)) = self.refuse_at.take_if(|(name, _)| *name == call) {
            return Err(status);
        }
        if self.no_wait && self.walking_at == Some(call) {
            self.walking_at = None;
            return Err(st(d::WALKING));
        }
        if self.walking_for > 0
            && self.no_wait
            && matches!(
                call,
                "unlink"
                    | "rmdir"
                    | "rename"
                    | "mkdir"
                    | "open_numbered"
                    | "write"
                    | "fsync"
                    | "chown"
                    | "chmod"
                    | "truncate"
            )
        {
            self.walking_for -= 1;
            return Err(st(d::WALKING));
        }
        if self.not_ready {
            Err(st(d::NOT_READY))
        } else {
            Ok(())
        }
    }

    /// An empty place of a client, as EMPTY of the data file service gives it.
    pub fn place(&mut self) -> u32 {
        self.next_place += 1;
        self.places.insert(self.next_place);
        self.next_place
    }

    /// A client closes the description it holds: no call of the layer service.
    pub fn drop_handle(&mut self, handle: u32) {
        self.handles.remove(&handle);
        self.writing.remove(&handle);
    }

    /// The path of the file behind a handle, which a test reads as the pass of it.
    pub fn export(&mut self, handle: u32) -> R<Vec<u8>> {
        let (path, _) = self.handles.get(&handle).ok_or(st(d::BAD_HANDLE))?;
        Ok(path.clone())
    }

    fn open_at(&mut self, path: &[u8], flags: u32, mode: u32, ino: Option<u64>) -> R<u32> {
        self.opens.push((path.to_vec(), flags));
        if !self.nodes.contains_key(path) {
            if flags & d::CREATE == 0 {
                return Err(st(d::NO_ENTRY));
            }
            let parent = match path.iter().rposition(|&b| b == b'/') {
                Some(0) => b"/".to_vec(),
                Some(i) => path[..i].to_vec(),
                None => return Err(st(d::INVALID)),
            };
            if !self.nodes.get(&parent).is_some_and(|n| n.dir) {
                return Err(st(d::NO_ENTRY));
            }
            let ino = ino.unwrap_or_else(|| self.fresh());
            self.nodes.insert(
                path.to_vec(),
                Node {
                    dir: false,
                    mode,
                    uid: 0,
                    gid: 0,
                    ino,
                    data: Vec::new(),
                    times: (0, 0),
                },
            );
        } else if flags & d::CREATE != 0 && flags & d::EXCLUSIVE != 0 {
            return Err(st(d::EXISTS));
        }
        let node = &self.nodes[path];
        if flags & d::DIRECTORY != 0 && !node.dir {
            return Err(st(d::NOT_DIRECTORY));
        }
        if flags & d::TRUNCATE != 0 {
            self.nodes.get_mut(path).unwrap().data.clear();
        }
        let h = self.next_handle;
        self.next_handle += 1;
        self.handles.insert(h, (path.to_vec(), 0));
        if flags & d::WRITE != 0 {
            self.writing.insert(h);
        }
        Ok(h)
    }

    pub fn children(&self, dir: &[u8]) -> Vec<(Vec<u8>, Node)> {
        let prefix: Vec<u8> = if dir == b"/" {
            b"/".to_vec()
        } else {
            [dir, b"/"].concat()
        };
        let mut all: Vec<(Vec<u8>, Node)> = self
            .nodes
            .iter()
            .filter(|(p, _)| {
                p.len() > prefix.len()
                    && p.starts_with(&prefix)
                    && !p[prefix.len()..].contains(&b'/')
            })
            .map(|(p, n)| (p[prefix.len()..].to_vec(), n.clone()))
            .collect();
        if self.reverse_listing {
            all.reverse();
        }
        all
    }

    fn mkdir_at(&mut self, path: &[u8], mode: u32, number: Option<u64>) -> R<()> {
        if self.nodes.contains_key(path) {
            return Err(st(d::EXISTS));
        }
        let parent = match path.iter().rposition(|&b| b == b'/') {
            Some(0) => b"/".to_vec(),
            Some(i) => path[..i].to_vec(),
            None => return Err(st(d::INVALID)),
        };
        if !self.nodes.get(&parent).is_some_and(|n| n.dir) {
            return Err(st(d::NO_ENTRY));
        }
        let ino = number.unwrap_or_else(|| self.fresh());
        self.nodes.insert(
            path.to_vec(),
            Node {
                dir: true,
                mode,
                uid: 0,
                gid: 0,
                ino,
                data: Vec::new(),
                times: (0, 0),
            },
        );
        Ok(())
    }

    pub fn handle_path(&self, handle: u32) -> Option<Vec<u8>> {
        self.handles.get(&handle).map(|(p, _)| p.clone())
    }

    pub fn calls_of(&self, name: &str) -> usize {
        self.calls.iter().filter(|c| *c == name).count()
    }
}

fn stat_of(n: &Node) -> d::Stat {
    d::Stat {
        kind: if n.dir {
            d::KIND_DIRECTORY
        } else {
            d::KIND_FILE
        },
        mode: n.mode,
        uid: n.uid,
        gid: n.gid,
        size: n.data.len() as u64,
        ino: n.ino,
        atime: 1_000_000_000,
        mtime: 2_000_000_000,
        ctime: 3_000_000_000,
        nlink: 1,
    }
}

impl FakeVolume {
    /// The gate of the posting mode: `wait()` for the first asking of a call, and the call itself
    /// for the asking after it.
    fn gate(&mut self, call: std::string::String) -> R<()> {
        if self.posting && self.waits_forever {
            self.waits_given += 1;
            return Err(crate::volume::wait());
        }
        if !self.posting || !(self.waits_every_call || cfg!(feature = "test-wait")) {
            return Ok(());
        }
        // A change that waited is an order sent once: the step must come back to it, and not go on to
        // another call while the order is at the thread (it would never take its answer).
        if let Some(waiting) = &self.waited
            && waiting != &call
        {
            let change = |c: &str| {
                [
                    "open_numbered",
                    "truncate",
                    "chmod",
                    "chown",
                    "utimens",
                    "write",
                    "fsync",
                    "mkdir",
                    "mkdir_numbered",
                    "rename",
                    "unlink",
                    "rmdir",
                    "read_dir ",
                    "read ",
                ]
                .iter()
                .any(|m| c.starts_with(m))
            };
            assert!(
                !change(waiting),
                "the step went on to `{call}` while the order `{waiting}` waits for its answer"
            );
        }
        if self.waited.as_ref() == Some(&call) {
            self.waited = None;
            return Ok(());
        }
        // A step that makes two calls and asks for them again in the same order never passes the
        // first one a second time: a bug of the job, which would send the first call twice.
        assert!(
            self.waits_given < 50_000,
            "a step waits for ever, the last call {call}"
        );
        self.waited = Some(call);
        self.waits_given += 1;
        if let Some(mut between) = self.between.take() {
            between(self);
        }
        Err(crate::volume::wait())
    }
}

impl Volume for FakeVolume {
    fn walk_waits(&mut self, wait: bool) {
        self.no_wait = !wait;
    }

    fn post_begin(&mut self, _owner: usize) {
        self.posting = true;
    }

    fn post_begin_changes(&mut self, _owner: usize) {
        self.posting = true;
    }

    fn post_end(&mut self) {
        self.posting = false;
    }

    fn open(&mut self, path: &[u8], flags: u32, mode: u32) -> R<u32> {
        self.gate(std::format!("open {path:?} {flags} {mode}"))?;
        // An open that creates is a change of the tree: it meets the walk of the data service.
        if flags & (d::CREATE | d::TRUNCATE) != 0 && self.walking_for > 0 && self.no_wait {
            self.calls.push("open".into());
            self.walking_for -= 1;
            return Err(st(d::WALKING));
        }
        self.check("open")?;
        self.open_at(path, flags, mode, None)
    }

    fn open_into(&mut self, place: u32, pid: u32, flags: u32, path: &[u8], name: &[u8]) -> R<()> {
        self.gate(std::format!(
            "open_into {place} {pid} {path:?} {flags} {name:?}"
        ))?;
        if flags & d::TRUNCATE != 0 && self.walking_for > 0 && self.no_wait {
            self.calls.push("open_into".into());
            self.walking_for -= 1;
            return Err(st(d::WALKING));
        }
        self.fills.push((place, path.to_vec()));
        self.check("open_into")?;
        if !self.places.contains(&place) {
            return Err(st(d::BAD_HANDLE));
        }
        if !name.is_empty() && self.nodes.contains_key(name) {
            return Err(st(d::EXISTS));
        }
        let handle = self.open_at(path, flags, 0, None)?;
        if !name.is_empty() {
            let node = self.nodes.remove(path).ok_or(st(d::NO_ENTRY))?;
            self.nodes.insert(name.to_vec(), node);
            if let Some(h) = self.handles.get_mut(&handle) {
                h.0 = name.to_vec();
            }
        }
        self.places.remove(&place);
        self.filled.insert(place, handle);
        Ok(())
    }

    fn open_numbered(&mut self, path: &[u8], flags: u32, mode: u32, ino: u64) -> R<u32> {
        self.gate(std::format!("open_numbered {path:?} {flags} {mode} {ino}"))?;
        self.check("open_numbered")?;
        if self.nodes.contains_key(path) {
            return Err(st(d::EXISTS));
        }
        self.open_at(path, flags, mode, Some(ino))
    }

    fn truncate(&mut self, handle: u32, size: u64) -> R<()> {
        self.gate(std::format!("truncate {handle} {size}"))?;
        self.check("truncate")?;
        let (path, _) = self.handles.get(&handle).ok_or(st(d::BAD_HANDLE))?;
        self.nodes
            .get_mut(path.as_slice())
            .unwrap()
            .data
            .resize(size as usize, 0);
        Ok(())
    }

    fn chmod(&mut self, path: &[u8], mode: u32) -> R<()> {
        self.gate(std::format!("chmod {path:?} {mode}"))?;
        self.check("chmod")?;
        self.nodes.get_mut(path).ok_or(st(d::NO_ENTRY))?.mode = mode;
        Ok(())
    }

    fn chown(&mut self, path: &[u8], uid: u32, gid: u32) -> R<()> {
        self.gate(std::format!("chown {path:?} {uid} {gid}"))?;
        self.check("chown")?;
        let n = self.nodes.get_mut(path).ok_or(st(d::NO_ENTRY))?;
        if uid != d::UID_KEEP {
            n.uid = uid;
        }
        if gid != d::UID_KEEP {
            n.gid = gid;
        }
        // A change of owner clears the set-ID bits of a file.
        if !n.dir {
            n.mode &= !0o6000;
        }
        Ok(())
    }

    fn utimens(&mut self, path: &[u8], atime: i64, mtime: i64) -> R<()> {
        self.gate(std::format!("utimens {path:?} {atime} {mtime}"))?;
        self.check("utimens")?;
        self.nodes.get_mut(path).ok_or(st(d::NO_ENTRY))?.times = (atime, mtime);
        Ok(())
    }

    fn read_only(&mut self, path: &[u8]) -> R<()> {
        self.check("read_only")?;
        if !self.read_only.iter().any(|p| p == path) {
            self.read_only.push(path.to_vec());
        }
        Ok(())
    }

    fn read_write(&mut self, path: &[u8]) -> R<()> {
        self.check("read_write")?;
        self.read_only.retain(|p| p != path);
        Ok(())
    }

    fn writers(&mut self, path: &[u8]) -> R<u32> {
        self.check("writers")?;
        if let Some(n) = self.writers_forced {
            return Ok(n);
        }
        let under = |p: &[u8]| {
            p.starts_with(path) && (p.len() == path.len() || p.get(path.len()) == Some(&b'/'))
        };
        Ok(self
            .writing
            .iter()
            .filter(|h| self.handles.get(h).is_some_and(|(p, _)| under(p)))
            .count() as u32)
    }

    fn close(&mut self, handle: u32) -> R<()> {
        if self.posting && self.close_busy > 0 {
            self.close_busy -= 1;
            return Err(crate::volume::wait());
        }
        self.check("close")?;
        self.writing.remove(&handle);
        self.handles
            .remove(&handle)
            .map(|_| ())
            .ok_or(st(d::BAD_HANDLE))
    }

    fn read(&mut self, handle: u32, out: &mut [u8]) -> R<usize> {
        self.gate(std::format!("read {handle} {}", out.len()))?;
        self.check("read")?;
        let (path, pos) = self.handles.get_mut(&handle).ok_or(st(d::BAD_HANDLE))?;
        let data = &self.nodes[path.as_slice()].data;
        let n = out.len().min(data.len().saturating_sub(*pos));
        out[..n].copy_from_slice(&data[*pos..*pos + n]);
        *pos += n;
        Ok(n)
    }

    fn write(&mut self, handle: u32, bytes: &[u8]) -> R<usize> {
        self.gate(std::format!("write {handle} {bytes:?}"))?;
        self.check("write")?;
        let (path, _) = self.handles.get(&handle).ok_or(st(d::BAD_HANDLE))?;
        self.nodes
            .get_mut(path.as_slice())
            .unwrap()
            .data
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn fsync(&mut self, handle: u32) -> R<()> {
        self.gate(std::format!("fsync {handle}"))?;
        self.check("fsync")
    }

    fn stat(&mut self, path: &[u8]) -> R<d::Stat> {
        self.gate(std::format!("stat {path:?}"))?;
        self.check("stat")?;
        self.nodes.get(path).map(stat_of).ok_or(st(d::NO_ENTRY))
    }

    fn mkdir(&mut self, path: &[u8], mode: u32) -> R<()> {
        self.gate(std::format!("mkdir {path:?} {mode}"))?;
        self.check("mkdir")?;
        self.mkdir_at(path, mode, None)
    }

    fn mkdir_numbered(&mut self, path: &[u8], mode: u32, ino: u64) -> R<()> {
        self.gate(std::format!("mkdir_numbered {path:?} {mode} {ino}"))?;
        self.check("mkdir_numbered")?;
        self.mkdir_at(path, mode, Some(ino))
    }

    fn rename(&mut self, from: &[u8], to: &[u8]) -> R<()> {
        self.gate(std::format!("rename {from:?} {to:?}"))?;
        self.check("rename")?;
        let node = self.nodes.get(from).cloned().ok_or(st(d::NO_ENTRY))?;
        if let Some(over) = self.nodes.get(to) {
            if node.dir != over.dir {
                return Err(st(if over.dir {
                    d::IS_DIRECTORY
                } else {
                    d::NOT_DIRECTORY
                }));
            }
            if over.dir && !self.children(to).is_empty() {
                return Err(st(d::NOT_EMPTY));
            }
        }
        // A directory takes everything below it along.
        let prefix = [from, b"/"].concat();
        let below: Vec<Vec<u8>> = self
            .nodes
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        for old in below {
            let n = self.nodes.remove(&old).unwrap();
            let mut new = to.to_vec();
            new.extend_from_slice(&old[from.len()..]);
            self.nodes.insert(new, n);
        }
        self.nodes.remove(from);
        self.nodes.insert(to.to_vec(), node);
        // An open file follows its name.
        for (path, _) in self.handles.values_mut() {
            if path == from {
                *path = to.to_vec();
            }
        }
        Ok(())
    }

    fn unlink(&mut self, path: &[u8]) -> R<()> {
        self.gate(std::format!("unlink {path:?}"))?;
        self.check("unlink")?;
        if self.nodes.get(path).is_some_and(|n| n.dir) {
            return Err(st(d::IS_DIRECTORY));
        }
        self.nodes.remove(path).map(|_| ()).ok_or(st(d::NO_ENTRY))
    }

    fn rmdir(&mut self, path: &[u8]) -> R<()> {
        self.gate(std::format!("rmdir {path:?}"))?;
        self.check("rmdir")?;
        if !self.children(path).is_empty() {
            return Err(st(d::NOT_EMPTY));
        }
        self.nodes.remove(path).map(|_| ()).ok_or(st(d::NO_ENTRY))
    }

    fn read_dir(&mut self, handle: u32, visit: Visit<'_>) -> R<bool> {
        self.gate(std::format!("read_dir {handle}"))?;
        self.check("read_dir")?;
        let batch = self.batch;
        let (path, pos) = self
            .handles
            .get(&handle)
            .cloned()
            .ok_or(st(d::BAD_HANDLE))?;
        let mut all: Vec<(Vec<u8>, u64, u32)> = vec![
            (b".".to_vec(), 0, d::KIND_DIRECTORY),
            (b"..".to_vec(), 0, d::KIND_DIRECTORY),
        ];
        for (name, n) in self.children(&path) {
            all.push((
                name,
                n.ino,
                if n.dir {
                    d::KIND_DIRECTORY
                } else {
                    d::KIND_FILE
                },
            ));
        }
        let end = (pos + batch).min(all.len());
        for (name, ino, kind) in &all[pos..end] {
            visit(*ino, *kind, name);
        }
        self.handles.get_mut(&handle).unwrap().1 = end;
        Ok(end < all.len())
    }

    fn read_dir_attr_raw(
        &mut self,
        handle: u32,
        out: &mut [u8; crate::volume::BATCH_BYTES],
    ) -> R<(usize, bool)> {
        self.gate(std::format!("read_dir_attr {handle}"))?;
        self.check("read_dir")?;
        let batch = self.batch;
        let (path, pos) = self
            .handles
            .get(&handle)
            .cloned()
            .ok_or(st(d::BAD_HANDLE))?;
        // The position counts the children (there is no `.` and `..` to pass).
        let all = self.children(&path);
        let end = (pos + batch).min(all.len());
        let mut len = 0;
        for (name, n) in &all[pos..end] {
            let kind = if n.dir {
                d::KIND_DIRECTORY
            } else {
                d::KIND_FILE
            };
            let mut batch = d::DirBatch::new();
            assert!(batch.push_attr(&d::DirAttrEntry {
                ino: n.ino,
                kind,
                mode: n.mode,
                uid: n.uid,
                gid: n.gid,
                name,
            }));
            let mut w = Writer::new();
            batch.write(false, &mut w).unwrap();
            let bytes = &w.as_bytes()[4..];
            out[len..len + bytes.len()].copy_from_slice(bytes);
            len += bytes.len();
        }
        self.handles.get_mut(&handle).unwrap().1 = end;
        Ok((len, end < all.len()))
    }

    fn load_begin(&mut self, layer: u8, root: &[u8; 32]) -> R<bool> {
        use crate::feed::{Chunk, Feeder, Opaque, Out};
        if self.no_loader {
            return Ok(false);
        }
        self.loaded.push(layer);
        self.chunks.clear();
        let mut feeder = std::boxed::Box::new(Feeder::new());
        let mut chunk = std::boxed::Box::new(Chunk::new());
        let mut opaque = std::boxed::Box::new(Opaque::new());
        feeder.start(layer, *root, &mut opaque);
        let mut lower = FakeLower::new();
        let end = {
            let fail = self.load_fail;
            let mut bulk = FakeBulk::new(self, &mut lower);
            if let Some(call) = fail {
                bulk.fail = Some((call, st(d::IO)));
            }
            loop {
                match feeder.step(&mut bulk, &mut chunk, &mut opaque) {
                    Ok(Out::More) => {}
                    Ok(Out::Chunk) => {
                        let mut copy = Chunk::new();
                        copy.copy_from(&chunk);
                        bulk.volume.chunks.push_back(copy);
                    }
                    Ok(end) => break Some(end),
                    Err(_) => break None,
                }
            }
        };
        self.load_failed = end.is_none();
        self.load_end = end;
        self.opaque = Some(opaque);
        Ok(true)
    }

    fn load_poll(&mut self) -> R<crate::volume::LoadPoll> {
        use crate::volume::LoadPoll;
        if self.current.is_some() {
            return Ok(LoadPoll::Chunk);
        }
        if let Some(c) = self.chunks.pop_front() {
            self.current = Some(std::boxed::Box::new(c));
            return Ok(LoadPoll::Chunk);
        }
        match self.load_end {
            Some(crate::feed::Out::Loaded) => Ok(LoadPoll::Done),
            Some(crate::feed::Out::Changed) => Ok(LoadPoll::Changed),
            None if self.load_failed => Ok(LoadPoll::Failed),
            _ => Ok(LoadPoll::Mismatch),
        }
    }

    fn load_chunk(&self) -> Option<&crate::feed::Chunk> {
        self.current.as_deref()
    }

    fn load_release(&mut self) {
        self.current = None;
    }

    fn load_opaque(&self, line: u64) -> bool {
        self.opaque.as_ref().is_some_and(|o| o.get(line))
    }

    fn load_root_opaque(&self) -> bool {
        self.opaque.as_ref().is_some_and(|o| o.root)
    }
}

/// A lower set: nodes by path, a directory listing by its children.
#[derive(Default)]
pub struct FakeLower {
    pub nodes: BTreeMap<Vec<u8>, (u32, u64)>,
    /// The mode, owner and group of a name; 0755 or 0644 and user 0 where none is set.
    pub attrs: BTreeMap<Vec<u8>, (u32, u32, u32)>,
    pub stats: usize,
    pub opened: usize,
    pub closed: usize,
    /// The entries `next` gave (and the ones it found at the end), for the cost of a request.
    pub nexts: usize,
    /// The polls an open or a stat answers None to before its answer, as the steps of the RAM
    /// file service do.
    pub delay: u32,
    /// The polls made, the preparations in flight and the most that were, and the ones given back
    /// before their answer.
    pub polls: usize,
    pub live: usize,
    pub most: usize,
    pub cancelled: usize,
    /// The answers that come back as stale after the delay (the tree changed under the resolve):
    /// the poll says None again, and the delay runs once more.
    pub stale: u32,
    /// The preparations the session holds at most (0 for no limit): a start past it is refused
    /// with TOO_MANY_OPEN_FILES.
    pub limit: usize,
    /// The poll after which a resolve fails with INVALID_ARGUMENT, counted over all of them.
    pub fail_at: Option<usize>,
    /// The bytes of a file, the text of a link, and the times of a name (access and modification,
    /// nanoseconds; 4,000 and 5,000 where none is set).
    pub data: BTreeMap<Vec<u8>, Vec<u8>>,
    pub texts: BTreeMap<Vec<u8>, Vec<u8>>,
    pub times: BTreeMap<Vec<u8>, (i64, i64)>,
    /// The reads of links in flight, as the stats are.
    pub links: usize,
    /// The GUARD requests the lower set got.
    pub guards: usize,
}

/// A read of a link in flight.
pub struct FakeLink {
    path: Vec<u8>,
    left: u32,
    spent: bool,
}

pub struct LowerDir {
    entries: Vec<(u64, u32, Vec<u8>)>,
    pos: usize,
    /// The polls left before the open is done; None once it is.
    opening: Option<(Vec<u8>, u32)>,
}

/// A stat in flight.
pub struct FakeProbe {
    path: Vec<u8>,
    left: u32,
    spent: bool,
}

impl FakeLower {
    pub fn new() -> FakeLower {
        let mut l = FakeLower::default();
        l.nodes.insert(b"/".to_vec(), (1, 1));
        l
    }

    pub fn dir(&mut self, path: &str, ino: u64) -> &mut Self {
        self.nodes.insert(path.as_bytes().to_vec(), (1, ino));
        self
    }

    pub fn file(&mut self, path: &str, ino: u64) -> &mut Self {
        self.nodes.insert(path.as_bytes().to_vec(), (2, ino));
        self
    }

    pub fn link(&mut self, path: &str, ino: u64) -> &mut Self {
        self.nodes.insert(path.as_bytes().to_vec(), (5, ino));
        self
    }

    pub fn bytes(&mut self, path: &str, data: &[u8]) -> &mut Self {
        self.data.insert(path.as_bytes().to_vec(), data.to_vec());
        self
    }

    pub fn text(&mut self, path: &str, text: &str) -> &mut Self {
        self.texts
            .insert(path.as_bytes().to_vec(), text.as_bytes().to_vec());
        self
    }

    pub fn times_of(&mut self, path: &str, atime: i64, mtime: i64) -> &mut Self {
        self.times.insert(path.as_bytes().to_vec(), (atime, mtime));
        self
    }

    pub fn attr(&mut self, path: &str, mode: u32, uid: u32, gid: u32) -> &mut Self {
        self.attrs
            .insert(path.as_bytes().to_vec(), (mode, uid, gid));
        self
    }
}

impl FakeLower {
    fn begin(&mut self) -> R<()> {
        if self.limit != 0 && self.live >= self.limit {
            return Err(st(proto_fs::TOO_MANY_OPEN_FILES));
        }
        self.live += 1;
        self.most = self.most.max(self.live);
        Ok(())
    }

    /// Whether this poll is the one that fails.
    fn failing(&self) -> bool {
        self.fail_at == Some(self.polls)
    }

    fn open_now(&mut self, path: &[u8]) -> R<Vec<(u64, u32, Vec<u8>)>> {
        match self.nodes.get(path) {
            None => return Err(st(proto_fs::NO_ENTRY)),
            Some((2, _)) => return Err(st(proto_fs::NOT_DIRECTORY)),
            _ => {}
        }
        self.opened += 1;
        let prefix: Vec<u8> = if path == b"/" {
            b"/".to_vec()
        } else {
            [path, b"/"].concat()
        };
        let mut entries = vec![(1, 1, b".".to_vec()), (1, 1, b"..".to_vec())];
        for (p, (kind, ino)) in &self.nodes {
            if p.len() > prefix.len()
                && p.starts_with(&prefix)
                && !p[prefix.len()..].contains(&b'/')
            {
                entries.push((*ino, *kind, p[prefix.len()..].to_vec()));
            }
        }
        Ok(entries)
    }

    fn stat_now(&mut self, path: &[u8]) -> R<LowerStat> {
        self.stats += 1;
        // A name below a file or a link is no name.
        let mut at = 0;
        while let Some(i) = path[at + 1..].iter().position(|&b| b == b'/') {
            at += 1 + i;
            if matches!(self.nodes.get(&path[..at]), Some((k, _)) if *k != 1) {
                return Err(st(proto_fs::NOT_DIRECTORY));
            }
        }
        let (kind, ino) = *self.nodes.get(path).ok_or(st(proto_fs::NO_ENTRY))?;
        let (mode, uid, gid) =
            self.attrs
                .get(path)
                .copied()
                .unwrap_or((if kind == 1 { 0o755 } else { 0o644 }, 0, 0));
        let (atime, mtime) = self.times.get(path).copied().unwrap_or((4_000, 5_000));
        Ok(LowerStat {
            kind,
            mode,
            uid,
            gid,
            ino,
            size: self.data.get(path).map_or(0, |d| d.len() as u64),
            atime,
            mtime,
        })
    }
}

impl Lower for FakeLower {
    type Dir = LowerDir;
    type Probe = FakeProbe;
    type Link = FakeLink;

    fn guard(&mut self) -> R<()> {
        self.guards += 1;
        Ok(())
    }

    fn open_dir_start(&mut self, path: &[u8]) -> R<LowerDir> {
        self.begin()?;
        Ok(LowerDir {
            entries: Vec::new(),
            pos: 0,
            opening: Some((path.to_vec(), self.delay)),
        })
    }

    fn open_dir_poll(&mut self, dir: &mut LowerDir) -> R<bool> {
        let Some((path, left)) = dir.opening.as_mut() else {
            return Ok(true);
        };
        self.polls += 1;
        if self.fail_at == Some(self.polls) {
            dir.opening = None;
            self.live -= 1;
            return Err(st(proto_fs::INVALID_ARGUMENT));
        }
        if *left > 0 {
            *left -= 1;
            return Ok(false);
        }
        if self.stale > 0 {
            self.stale -= 1;
            *left = self.delay;
            return Ok(false);
        }
        let path = std::mem::take(path);
        dir.opening = None;
        self.live -= 1;
        dir.entries = self.open_now(&path)?;
        Ok(true)
    }

    fn next(&mut self, dir: &mut LowerDir, name: &mut [u8; 256]) -> R<Option<(u64, u32, usize)>> {
        assert!(dir.opening.is_none(), "next on a directory being opened");
        self.nexts += 1;
        let Some((ino, kind, n)) = dir.entries.get(dir.pos) else {
            return Ok(None);
        };
        dir.pos += 1;
        name[..n.len()].copy_from_slice(n);
        Ok(Some((*ino, *kind, n.len())))
    }

    fn close_dir(&mut self, dir: LowerDir) {
        if dir.opening.is_some() {
            self.live -= 1;
            self.cancelled += 1;
        } else {
            self.closed += 1;
        }
    }

    fn readlink_start(&mut self, path: &[u8]) -> R<FakeLink> {
        self.begin()?;
        self.links += 1;
        Ok(FakeLink {
            path: path.to_vec(),
            left: self.delay,
            spent: false,
        })
    }

    fn readlink_poll(&mut self, link: &mut FakeLink, out: &mut [u8; 512]) -> R<Option<usize>> {
        assert!(!link.spent, "poll of a spent read");
        self.polls += 1;
        if link.left > 0 {
            link.left -= 1;
            return Ok(None);
        }
        link.spent = true;
        self.live -= 1;
        match (self.nodes.get(&link.path), self.texts.get(&link.path)) {
            (Some((5, _)), Some(text)) => {
                out[..text.len()].copy_from_slice(text);
                Ok(Some(text.len()))
            }
            (None, _) => Err(st(proto_fs::NO_ENTRY)),
            _ => Err(st(proto_fs::INVALID_ARGUMENT)),
        }
    }

    fn readlink_cancel(&mut self, link: FakeLink) {
        if !link.spent {
            self.live -= 1;
            self.cancelled += 1;
        }
    }

    fn stat_start(&mut self, path: &[u8], _follow: bool) -> R<FakeProbe> {
        self.begin()?;
        Ok(FakeProbe {
            path: path.to_vec(),
            left: self.delay,
            spent: false,
        })
    }

    fn stat_poll(&mut self, probe: &mut FakeProbe) -> R<Option<LowerStat>> {
        assert!(!probe.spent, "poll of a spent stat");
        self.polls += 1;
        if self.failing() {
            probe.spent = true;
            self.live -= 1;
            return Err(st(proto_fs::INVALID_ARGUMENT));
        }
        if probe.left > 0 {
            probe.left -= 1;
            return Ok(None);
        }
        if self.stale > 0 {
            self.stale -= 1;
            probe.left = self.delay;
            return Ok(None);
        }
        probe.spent = true;
        self.live -= 1;
        self.stat_now(&probe.path.clone()).map(Some)
    }

    fn stat_cancel(&mut self, probe: FakeProbe) {
        if !probe.spent {
            self.live -= 1;
            self.cancelled += 1;
        }
    }
}

/// The names of the volume of the scale probe (`xtask::data_image::layer_steps_entries`: 8,192
/// names, the chain of 246 directories, `/long`, `/etc` with 1,024 files, `d00` and on) and, as
/// that volume has them after the part that adds the marks, `/opq` and `/marks` with `marks` marks.
/// Each name is inserted in the index in the order the build lists them: the directory, the id, the
/// name and the id it got.
pub fn scale_set(
    ix: &mut crate::index::Index,
    marks: usize,
) -> Result<Vec<(u32, Vec<u8>, u32)>, crate::index::Error> {
    use crate::index::{Fields, Kind};
    let fields = |kind| Fields {
        kind,
        layer: 0,
        number: 1,
        uid: 0,
        gid: 0,
        mode: 0o755,
    };
    let mut out = Vec::new();
    let mut put = |ix: &mut crate::index::Index,
                   parent: u32,
                   name: &str,
                   kind: Kind|
     -> Result<u32, crate::index::Error> {
        let id = ix.insert_shallow(parent, name.as_bytes(), fields(kind))?;
        out.push((parent, name.as_bytes().to_vec(), id));
        Ok(id)
    };
    let mut names = 0;
    let mut at = 0;
    for _ in 0..246 {
        at = put(ix, at, "a", Kind::Dir)?;
        names += 1;
    }
    put(ix, at, "f", Kind::File)?;
    names += 1;
    let long = put(ix, 0, "long", Kind::Dir)?;
    put(ix, long, &"n".repeat(200), Kind::File)?;
    names += 2;
    let etc = put(ix, 0, "etc", Kind::Dir)?;
    names += 1;
    for k in 0..1024 {
        put(ix, etc, &std::format!("x{k:04}"), Kind::File)?;
        names += 1;
    }
    let mut d = 0;
    while names < 8192 {
        let dir = put(ix, 0, &std::format!("d{d:02}"), Kind::Dir)?;
        names += 1;
        let mut k = 0;
        while k < 1024 && names < 8192 {
            put(ix, dir, &std::format!("n{k:04}"), Kind::File)?;
            names += 1;
            k += 1;
        }
        d += 1;
    }
    put(ix, 0, "opq", Kind::Dir)?;
    let dir = put(ix, 0, "marks", Kind::Dir)?;
    for k in 0..marks {
        put(ix, dir, &std::format!("m{k:04}"), Kind::Whiteout)?;
    }
    Ok(out)
}

/// The calls of a copy over the tree of the volume and the lower set the test holds (`Core`'s own
/// two), with a cell of its own.
pub struct FakeBulk<'a> {
    pub volume: &'a mut FakeVolume,
    pub lower: &'a mut FakeLower,
    pub cell: Vec<u8>,
    pub cell1: Vec<u8>,
    fds: BTreeMap<u32, Vec<u8>>,
    next: u32,
    /// The calls made, by name, and the reads of the lower file as (offset, count).
    pub calls: Vec<String>,
    pub reads: Vec<(u64, usize)>,
    /// The call that fails (by name), with the status.
    pub fail: Option<(&'static str, Status)>,
    /// The writes of a cell, as (offset, count).
    pub writes: Vec<(u64, usize)>,
    /// A write that stops short: the count it does (None for all).
    pub short: Option<usize>,
    /// The pauses asked for, in milliseconds.
    pub pauses: Vec<u64>,
    /// The forced writers of the volume are gone after this many pauses (None: they stay).
    pub writers_close_after: Option<usize>,
}

impl<'a> FakeBulk<'a> {
    pub fn new(volume: &'a mut FakeVolume, lower: &'a mut FakeLower) -> FakeBulk<'a> {
        FakeBulk {
            volume,
            lower,
            cell: vec![0; CELL],
            cell1: vec![0; CELL],
            fds: BTreeMap::new(),
            next: 1,
            calls: Vec::new(),
            reads: Vec::new(),
            fail: None,
            writes: Vec::new(),
            short: None,
            pauses: Vec::new(),
            writers_close_after: None,
        }
    }

    fn call(&mut self, name: &'static str) -> R<()> {
        self.calls.push(name.into());
        match self.fail {
            Some((n, status)) if n == name => Err(status),
            _ => Ok(()),
        }
    }

    pub fn open_fds(&self) -> usize {
        self.fds.len()
    }
}

impl Bulk for FakeBulk<'_> {
    fn pause(&mut self, ms: u64) {
        self.pauses.push(ms);
        if self.writers_close_after == Some(self.pauses.len()) {
            self.volume.writers_forced = None;
        }
    }

    fn open_lower(&mut self, path: &[u8]) -> R<u32> {
        self.call("open_lower")?;
        match self.lower.nodes.get(path) {
            Some((2, _)) => {}
            Some(_) => return Err(st(proto_fs::INVALID_ARGUMENT)),
            None => return Err(st(proto_fs::NO_ENTRY)),
        }
        let fd = self.next;
        self.next += 1;
        self.fds.insert(fd, path.to_vec());
        Ok(fd)
    }

    fn read_lower(&mut self, fd: u32, offset: u64, at: usize, len: usize) -> R<usize> {
        self.call("read_lower")?;
        assert!(len <= proto_fs::READ_PORTION && at.is_multiple_of(4096) && at + len <= CELL);
        self.reads.push((offset, len));
        let path = self.fds.get(&fd).ok_or(st(proto_fs::BAD_FD))?;
        let data = self.lower.data.get(path).map(Vec::as_slice).unwrap_or(&[]);
        let from = (offset as usize).min(data.len());
        let n = len.min(data.len() - from);
        self.cell[at..at + n].copy_from_slice(&data[from..from + n]);
        Ok(n)
    }

    fn cell(&self) -> &[u8] {
        &self.cell
    }

    fn second_cell(&self) -> &[u8] {
        &self.cell1
    }

    fn close_lower(&mut self, fd: u32) {
        let _ = self.call("close_lower");
        self.fds.remove(&fd);
    }

    fn open_frozen(&mut self, path: &[u8]) -> R<u32> {
        self.call("open_frozen")?;
        self.volume.open(path, d::READ, 0)
    }

    fn read_frozen(&mut self, handle: u32, offset: u64, at: usize, len: usize) -> R<usize> {
        self.call("read_frozen")?;
        assert!(len <= CELL && (at == 0 || at == CELL));
        self.reads.push((offset, len));
        let path = self.volume.handle_path(handle).ok_or(st(d::BAD_HANDLE))?;
        let data = &self.volume.nodes.get(&path).ok_or(st(d::NO_ENTRY))?.data;
        let from = (offset as usize).min(data.len());
        let n = len.min(data.len() - from);
        let cell = if at == 0 {
            &mut self.cell
        } else {
            &mut self.cell1
        };
        cell[..n].copy_from_slice(&data[from..from + n]);
        Ok(n)
    }

    fn close_frozen(&mut self, handle: u32) {
        let _ = self.call("close_frozen");
        let _ = self.volume.close(handle);
    }

    fn open_work(&mut self, path: &[u8], mode: u32, ino: u64) -> R<u32> {
        self.call("open_work")?;
        self.volume
            .open_numbered(path, d::WRITE | d::CREATE | d::EXCLUSIVE, mode, ino)
    }

    fn write_cell(&mut self, handle: u32, offset: u64, count: usize) -> R<usize> {
        self.call("write_cell")?;
        self.writes.push((offset, count));
        let count = self.short.map_or(count, |s| s.min(count));
        let path = self.volume.handle_path(handle).ok_or(st(d::BAD_HANDLE))?;
        let node = self.volume.nodes.get_mut(&path).ok_or(st(d::NO_ENTRY))?;
        assert_eq!(node.data.len() as u64, offset, "the cells go in order");
        node.data.extend_from_slice(&self.cell[..count]);
        Ok(count)
    }

    fn fsync(&mut self, handle: u32) -> R<()> {
        self.call("fsync")?;
        self.volume.fsync(handle)
    }

    fn chown(&mut self, path: &[u8], uid: u32, gid: u32) -> R<()> {
        self.call("chown")?;
        self.volume.chown(path, uid, gid)
    }

    fn chmod(&mut self, path: &[u8], mode: u32) -> R<()> {
        self.call("chmod")?;
        self.volume.chmod(path, mode)
    }

    fn utimens(&mut self, path: &[u8], atime: i64, mtime: i64) -> R<()> {
        self.call("utimens")?;
        self.volume.utimens(path, atime, mtime)
    }

    fn close(&mut self, handle: u32) -> R<()> {
        self.call("close")?;
        self.volume.close(handle)
    }

    fn mkdir(&mut self, path: &[u8], mode: u32) -> R<()> {
        self.call("mkdir")?;
        self.volume.mkdir(path, mode)
    }

    fn stat(&mut self, path: &[u8]) -> R<d::Stat> {
        self.call("stat")?;
        self.volume.stat(path)
    }

    fn open(&mut self, path: &[u8], flags: u32, mode: u32) -> R<u32> {
        self.call("open")?;
        self.volume.open(path, flags, mode)
    }

    fn write(&mut self, handle: u32, bytes: &[u8]) -> R<usize> {
        self.call("write")?;
        self.volume.write(handle, bytes)
    }

    fn writers(&mut self, path: &[u8]) -> R<u32> {
        self.call("writers")?;
        self.volume.writers(path)
    }

    fn read_only(&mut self, path: &[u8]) -> R<()> {
        self.call("read_only")?;
        Volume::read_only(&mut *self.volume, path)
    }

    fn read_write(&mut self, path: &[u8]) -> R<()> {
        self.call("read_write")?;
        Volume::read_write(&mut *self.volume, path)
    }

    fn rename(&mut self, from: &[u8], to: &[u8]) -> R<()> {
        self.call("rename")?;
        self.volume.rename(from, to)
    }

    fn unlink(&mut self, path: &[u8]) -> R<()> {
        self.call("unlink")?;
        self.volume.unlink(path)
    }

    fn rmdir(&mut self, path: &[u8]) -> R<()> {
        self.call("rmdir")?;
        self.volume.rmdir(path)
    }

    fn read_dir_attr(
        &mut self,
        handle: u32,
        out: &mut [u8; crate::volume::BATCH_BYTES],
    ) -> R<(usize, bool)> {
        self.call("read_dir_attr")?;
        self.volume.read_dir_attr_raw(handle, out)
    }

    fn read(&mut self, handle: u32, out: &mut [u8]) -> R<usize> {
        self.call("read")?;
        self.volume.read(handle, out)
    }
}
