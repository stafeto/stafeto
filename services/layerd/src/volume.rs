// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the service asks of the data file service (the data volume, `proto_data`) and of the RAM
//! file service (the lower set, its boot profile), as two traits the program implements with
//! calls and the host tests with a tree in memory. A status is the status of the reply: a code of
//! `proto_data` for the volume, a code of `proto_fs` for the lower set.

use proto_data::Stat;
use proto_wire::Status;

pub type R<T> = Result<T, Status>;

/// The code of the status a posted call gives while its answer is not there (`posted`): the step
/// that gets it stays in its stage and asks again when the data thread has answered (#663). No
/// code of `proto_data` or `proto_fs` is this one.
pub const WAIT_CODE: u32 = 0xFFFF_0001;

/// The status of a call whose answer is not there yet.
pub const fn wait() -> Status {
    Status::Unknown(WAIT_CODE)
}

/// Whether `status` says the answer is not there yet.
pub fn is_wait(status: &Status) -> bool {
    *status == wait()
}

/// Whose orders the calls of a step are: a place of the table of orders (`orders`).
pub type Owner = usize;

/// The entry a directory listing visits: the number, the kind of `proto_data` (`KIND_FILE`,
/// `KIND_DIRECTORY`) and the name.
pub type Visit<'a> = &'a mut dyn FnMut(u64, u32, &[u8]);

/// The data volume.
pub trait Volume {
    /// A pass for a description (EXPORT), which a program spends with ADOPT.
    type Pass;

    /// The reads of the calls that follow, until `post_end`, are orders of the data thread for
    /// `owner`: a read whose answer is not there gives `wait()` and the step asks again, a CLOSE
    /// goes out as an order with no reply. A volume that makes its calls itself does nothing.
    fn post_begin(&mut self, owner: Owner) {
        let _ = owner;
    }
    /// The calls that follow, until `post_end`, are orders of the change thread for `owner`: the
    /// changes among them are sent once, and the step stays in its stage until the thread has
    /// answered (`posted`). A volume that makes its calls itself does nothing.
    fn post_begin_changes(&mut self, owner: Owner) {
        let _ = owner;
    }
    /// The calls go back to the caller's own thread.
    fn post_end(&mut self) {}
    /// Whether a call the data service answers WALKING waits for the end of its walk (the default)
    /// or comes back at once with that status, so that the loop can go on with other steps and ask
    /// again later. A volume that is never walked does nothing.
    fn walk_waits(&mut self, wait: bool) {
        let _ = wait;
    }
    /// A job or the build takes the place `owner`: an order of an earlier owner that is still at
    /// the thread, or whose answer is not taken, is not the new owner's.
    fn new_owner(&mut self, owner: Owner) {
        let _ = owner;
    }
    /// The pass of the description whose handle (as the data thread took it) is `raw`; None for a
    /// volume that gives passes by `export`.
    fn adopt_pass(&mut self, raw: u64) -> Option<Self::Pass> {
        let _ = raw;
        None
    }

    fn open(&mut self, path: &[u8], flags: u32, mode: u32) -> R<u32>;
    /// OPEN_INTO: the file at `path` is opened into the empty place `place` of a client's session
    /// of the data file service, whose process is `pid`.
    fn open_into(&mut self, place: u32, pid: u32, flags: u32, path: &[u8]) -> R<()>;
    /// OPEN with CREATE and EXCLUSIVE that gives the new file the number `ino` (a native client's
    /// request).
    fn open_numbered(&mut self, path: &[u8], flags: u32, mode: u32, ino: u64) -> R<u32>;
    /// The size of the open file `handle` is set to `size`.
    fn truncate(&mut self, handle: u32, size: u64) -> R<()>;
    fn chmod(&mut self, path: &[u8], mode: u32) -> R<()>;
    /// `uid` and `gid` of `proto_data::UID_KEEP` leave the field as it is.
    fn chown(&mut self, path: &[u8], uid: u32, gid: u32) -> R<()>;
    /// The times, in the words of `proto_data::TimeSpec`.
    fn utimens(&mut self, path: &[u8], atime: i64, mtime: i64) -> R<()>;
    fn close(&mut self, handle: u32) -> R<()>;
    fn read(&mut self, handle: u32, out: &mut [u8]) -> R<usize>;
    fn write(&mut self, handle: u32, bytes: &[u8]) -> R<usize>;
    fn fsync(&mut self, handle: u32) -> R<()>;
    fn stat(&mut self, path: &[u8]) -> R<Stat>;
    fn mkdir(&mut self, path: &[u8], mode: u32) -> R<()>;
    /// MKDIR with the number `ino` for the new directory (a native client's request).
    fn mkdir_numbered(&mut self, path: &[u8], mode: u32, ino: u64) -> R<()>;
    fn rename(&mut self, from: &[u8], to: &[u8]) -> R<()>;
    /// The descriptions of the data file service open for writing at `path` or under it (WRITERS).
    fn writers(&mut self, path: &[u8]) -> R<u32>;
    /// The files at `path` and under it may not be changed by a description (READ_ONLY): a frozen
    /// layer.
    fn read_only(&mut self, path: &[u8]) -> R<()>;
    /// The path leaves the table of READ_ONLY (READ_WRITE): a layer whose files are gone.
    fn read_write(&mut self, path: &[u8]) -> R<()>;
    /// A cut point of the build for `cargo xtask layer-cut` (`crate::cut`): stops there for good
    /// when the build names `point`. No other build calls it.
    fn cut(&mut self, _point: u8) {}
    fn unlink(&mut self, path: &[u8]) -> R<()>;
    fn rmdir(&mut self, path: &[u8]) -> R<()>;
    /// One batch of the entries of the directory description `handle`, `.` and `..` included;
    /// whether more follow.
    fn read_dir(&mut self, handle: u32, visit: Visit<'_>) -> R<bool>;
    /// One batch of the entries of the directory description `handle` with their attributes and
    /// without `.` and `..` (READDIR_ATTR), as the bytes of the reply after its `more` word (for
    /// each entry the number u64, the kind u32, the length of the name u32, the mode, owner and
    /// group u32 and the name: `proto_data::dir_attr_entry` reads them) copied to `out`; the length
    /// and whether more follow. The build of the index reads a batch in one step and takes its
    /// entries in others.
    fn read_dir_attr_raw(&mut self, handle: u32, out: &mut [u8; BATCH_BYTES]) -> R<(usize, bool)>;
    /// The pass of the description `handle`.
    fn export(&mut self, handle: u32) -> R<Self::Pass>;
    /// Starts the load of the sealed layer `layer` from its MANIFEST (the worker reads
    /// `NN.MANIFEST` and `NN.INODES`, `feed`): `root` is the root COMPOSITION has. False when
    /// the volume has no loader and the layer is read by its directories.
    fn load_begin(&mut self, layer: u8, root: &[u8; 32]) -> R<bool> {
        let _ = (layer, root);
        Ok(false)
    }
    /// How the load stands: a chunk is there (`load_chunk`, until `load_release`), the worker has
    /// none yet, the layer does not match, or every chunk was taken.
    fn load_poll(&mut self) -> R<LoadPoll> {
        Ok(LoadPoll::Done)
    }
    /// The chunk `load_poll` said was there. No bytes are copied: the loop reads the lines where
    /// the worker made them, and hands the chunk back with `load_release` when it has taken them.
    fn load_chunk(&self) -> Option<&crate::feed::Chunk> {
        None
    }
    /// The chunk is taken: the worker goes on to the next.
    fn load_release(&mut self) {}
    /// Whether the directory of the line `line` of the MANIFEST holds the opaque marker, and
    /// whether the root of the layer does (known from the first chunk on).
    fn load_opaque(&self, line: u64) -> bool {
        let _ = line;
        false
    }
    fn load_root_opaque(&self) -> bool {
        false
    }
    /// The load stops before its end: the worker lets go of what it holds.
    fn load_cancel(&mut self) {}
    /// One batch of the entries of the directory description `handle` as the bytes of the reply
    /// after its `more` word (`proto_data::read_dir_reply`: for each entry the number u64, the kind
    /// u32, the length of the name u32 and the name) copied to `out`; the length and whether more
    /// follow. The build of the index reads a batch in one step and takes its entries in others.
    fn read_dir_raw(&mut self, handle: u32, out: &mut [u8; BATCH_BYTES]) -> R<(usize, bool)> {
        let mut len = 0;
        let mut full = false;
        let more = self.read_dir(handle, &mut |ino, kind, name| {
            let end = len + ENTRY_HEAD + name.len();
            if end > out.len() {
                full = true;
                return;
            }
            out[len..len + 8].copy_from_slice(&ino.to_le_bytes());
            out[len + 8..len + 12].copy_from_slice(&kind.to_le_bytes());
            out[len + 12..len + 16].copy_from_slice(&(name.len() as u32).to_le_bytes());
            out[len + ENTRY_HEAD..end].copy_from_slice(name);
            len = end;
        })?;
        if full {
            return Err(Status::BadSize);
        }
        Ok((len, more))
    }
}

/// What the load of a sealed layer from its MANIFEST (`feed`) has for the loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadPoll {
    /// The worker has no chunk yet: it tells the loop when it has.
    Wait,
    /// A chunk is there (`Volume::load_chunk`).
    Chunk,
    /// The layer does not match its manifest.
    Mismatch,
    /// A call failed while the MANIFEST was read: a failure of the volume, no mismatch.
    Failed,
    /// The MANIFEST read the second time is not the one read the first time: the build starts
    /// again.
    Changed,
    /// Every chunk was taken.
    Done,
}

/// The bytes of a batch of a listing: a message less its status and its `more` word.
pub const BATCH_BYTES: usize = abi::MESSAGE_MAX;
/// The bytes before the name of an entry of a batch.
pub const ENTRY_HEAD: usize = 16;

/// The entry at `at` of a raw batch (`Volume::read_dir_raw`): the number, the kind, the name and
/// the offset after it; None past the end or for a broken entry.
pub fn raw_entry(batch: &[u8], at: usize) -> Option<(u64, u32, &[u8], usize)> {
    let head = batch.get(at..at + ENTRY_HEAD)?;
    let ino = u64::from_le_bytes(head[..8].try_into().ok()?);
    let kind = u32::from_le_bytes(head[8..12].try_into().ok()?);
    let len = u32::from_le_bytes(head[12..16].try_into().ok()?) as usize;
    let end = at + ENTRY_HEAD + len;
    Some((ino, kind, batch.get(at + ENTRY_HEAD..end)?, end))
}

/// What the lower set says of a name: the kind of `NodeInfo` (1 directory, 2 file, 5 symbolic
/// link, others for the rest), the mode, the owner, the number, the size in bytes and the times
/// (nanoseconds, in the words of `proto_data::TimeSpec`, which a copy gives its copy).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LowerStat {
    pub kind: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub ino: u64,
    pub size: u64,
    pub atime: i64,
    pub mtime: i64,
}

/// The lower set: the tree of the RAM file service as the boot profile of the service sees it. A
/// directory is read by its path and kept open between the requests of a listing.
///
/// A path of the lower set is resolved one step a call: the RAM file service walks a path in steps
/// that its caller polls, and each step costs it about 1,400 ticks, so a path of many components is
/// never resolved inside one step of the loop. `stat_start` and `open_dir_start` make the
/// preparation (one round trip), the `poll` of each is one more round trip of the resolve or of
/// its finishing call, and the caller asks again until the answer comes. After an answer or an
/// error of a poll the preparation is spent; a caller that drops one earlier gives it back with
/// `stat_cancel` or `close_dir`, which are no-ops for a spent one.
pub trait Lower {
    /// A directory of the lower set: being opened, then open.
    type Dir;
    /// A stat in flight.
    type Probe;
    /// A read of a link in flight.
    type Link;

    /// Starts the open of the directory at `path`; the directory is not open until `open_dir_poll`
    /// says so.
    fn open_dir_start(&mut self, path: &[u8]) -> R<Self::Dir>;
    /// One step of the open of `dir`; true when it is open. An error spends the preparation.
    fn open_dir_poll(&mut self, dir: &mut Self::Dir) -> R<bool>;
    /// The next entry: the number, the kind of `NodeInfo` and the name copied to `name`; None at
    /// the end. `.` and `..` are among them.
    fn next(&mut self, dir: &mut Self::Dir, name: &mut [u8; 256]) -> R<Option<(u64, u32, usize)>>;
    /// Closes a directory, open or still being opened.
    fn close_dir(&mut self, dir: Self::Dir);
    /// Starts the read of the text of the link at `path`; the text is not there until
    /// `readlink_poll` says so.
    fn readlink_start(&mut self, path: &[u8]) -> R<Self::Link>;
    /// One step of the read: the length of the text, copied to `out`, when it is in, None while the
    /// service works. An answer or an error spends the preparation.
    fn readlink_poll(&mut self, link: &mut Self::Link, out: &mut [u8; 512]) -> R<Option<usize>>;
    /// Gives a read that is not answered back.
    fn readlink_cancel(&mut self, link: Self::Link);
    /// Starts the stat of `path`; a link at the end is looked at (not followed) when `follow` is
    /// false.
    fn stat_start(&mut self, path: &[u8], follow: bool) -> R<Self::Probe>;
    /// One step of the stat: the attributes when the answer is in, None while the resolve goes
    /// on. NO_ENTRY and NOT_DIRECTORY say there is no such name. An answer or an error spends the
    /// preparation.
    fn stat_poll(&mut self, probe: &mut Self::Probe) -> R<Option<LowerStat>>;
    /// Gives a stat that is not answered back.
    fn stat_cancel(&mut self, probe: Self::Probe);
    /// Switches on the write guard of the lower set's service (GUARD): from now a POSIX session
    /// cannot write a name of the root outside the pass-through names, so every write goes through
    /// this service. One way, and a repeat changes nothing.
    fn guard(&mut self) -> R<()> {
        Ok(())
    }
}

/// The bytes of a copy of a lower file, moved by the worker thread of the service: its own sessions
/// with the data file service and with the RAM file service, and a window of one object of
/// `proto_data::WINDOW_BYTES` that is the place of both (a cell of `CELL` bytes of it). Each call is
/// one round trip. A status is the status of the reply.
pub trait Bulk {
    /// Opens the lower file at `path` (the canonical path of the lower set) for reading.
    fn open_lower(&mut self, path: &[u8]) -> R<u32>;
    /// Reads up to `len` bytes (at most `proto_fs::READ_PORTION`) at `offset` of the lower file
    /// `fd` into the cell at `at` (a whole page); the count read.
    fn read_lower(&mut self, fd: u32, offset: u64, at: usize, len: usize) -> R<usize>;
    /// The bytes of the cell.
    fn cell(&self) -> &[u8];
    /// The bytes of the second cell of the window, which the hash jobs read into.
    fn second_cell(&self) -> &[u8];
    fn close_lower(&mut self, fd: u32);
    /// Opens the file of a frozen layer at `path` on the volume (`/.layers/NN/...`) for reading.
    fn open_frozen(&mut self, path: &[u8]) -> R<u32>;
    /// Reads up to `len` bytes at `offset` of the frozen file `handle` into the cell at `at` (0 for
    /// the first cell, `CELL` for the second): PREAD_INTO of the data file service, the bytes moving
    /// from the volume into the cell with no copy in this service; the count read.
    fn read_frozen(&mut self, handle: u32, offset: u64, at: usize, len: usize) -> R<usize>;
    fn close_frozen(&mut self, handle: u32);
    /// A cut point of the build for `cargo xtask layer-cut` (`crate::cut`).
    fn cut(&mut self, _point: u8) {}
    /// Waits `ms` milliseconds: the programs go on meanwhile.
    fn pause(&mut self, ms: u64);
    /// Makes the file at `path` on the volume with the number `ino` (CREATE and EXCLUSIVE).
    fn open_work(&mut self, path: &[u8], mode: u32, ino: u64) -> R<u32>;
    /// Writes `count` bytes of the cell at `offset` of the file `handle` as one part with no
    /// lease; the count written.
    fn write_cell(&mut self, handle: u32, offset: u64, count: usize) -> R<usize>;
    fn fsync(&mut self, handle: u32) -> R<()>;
    fn chown(&mut self, path: &[u8], uid: u32, gid: u32) -> R<()>;
    fn chmod(&mut self, path: &[u8], mode: u32) -> R<()>;
    fn utimens(&mut self, path: &[u8], atime: i64, mtime: i64) -> R<()>;
    fn close(&mut self, handle: u32) -> R<()>;
    /// The calls of a FREEZE (`crate::freeze`): the directory of the new live layer, its stat (the
    /// clock of the data file service), COMPOSITION under a temporary name, the rename that commits
    /// it, and the cleanup of a freeze that failed before the rename.
    fn mkdir(&mut self, path: &[u8], mode: u32) -> R<()>;
    fn stat(&mut self, path: &[u8]) -> R<Stat>;
    fn open(&mut self, path: &[u8], flags: u32, mode: u32) -> R<u32>;
    fn write(&mut self, handle: u32, bytes: &[u8]) -> R<usize>;
    /// The descriptions of the data file service open for writing at `path` or under it (WRITERS).
    fn writers(&mut self, path: &[u8]) -> R<u32>;
    /// READ_ONLY for the layer just frozen.
    fn read_only(&mut self, path: &[u8]) -> R<()>;
    /// READ_WRITE for a layer whose files were removed.
    fn read_write(&mut self, path: &[u8]) -> R<()>;
    fn rename(&mut self, from: &[u8], to: &[u8]) -> R<()>;
    fn unlink(&mut self, path: &[u8]) -> R<()>;
    fn rmdir(&mut self, path: &[u8]) -> R<()>;
    /// One batch of the entries of the directory description `handle` with their attributes
    /// (`Volume::read_dir_attr_raw`).
    fn read_dir_attr(&mut self, handle: u32, out: &mut [u8; BATCH_BYTES]) -> R<(usize, bool)>;
    /// Reads up to `out.len()` bytes (at most `proto_data::MAX_READ`) from the file `handle`, from
    /// its position.
    fn read(&mut self, handle: u32, out: &mut [u8]) -> R<usize>;
}

/// The bytes of a cell of a copy.
pub const CELL: usize = proto_data::CELL_BYTES;
