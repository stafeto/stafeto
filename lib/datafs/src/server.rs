// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The requests of `proto_data` on a volume: the table of the open descriptions, the sessions that
//! hold them, the passes of EXPORT, the canonical form of a path, and the mapping of the volume's
//! errors to the protocol's codes. The service runs `Server::handle` on its worker thread; the tests
//! run it against the device in memory.
//!
//! A description (an open file or directory) has its own position and flags and a count of the
//! references to it: each session that holds it counts one, each unspent pass one. The descriptions of
//! one path share one open file of the volume (a `Node`), because littlefs keeps a file's size and
//! blocks in each open of it and a second open does not see the writes of the first. A read or a
//! write seeks the shared file to the description's position first (skipped while the file is
//! already there), so the work of one description in a row costs what it did before.
//!
//! littlefs also detaches an open file from its name when the name is removed or renamed, and may
//! reuse its blocks (`tests_open`). A file that is open and unlinked, or replaced by a rename, is
//! therefore moved under `/.orphans` first, with the file closed and reopened at the new name around
//! the move; the last description to close removes it, and `clean_orphans` removes what a stop or a
//! cut left, at the next mount. A rename of an open file closes and reopens it the same way, after a
//! sync that a failing volume can refuse without harm to the file. A rename over an open file makes two
//! commits; the old target carries a mark (a token that its name spells, and its home name) from
//! before the first, so that a mount puts it back when the cut came between them (`recover_orphans`).

use crate::admit;
use crate::attr::{
    ATTR_COUNTER_TYPE, ATTR_FORMAT_TYPE, ATTR_TYPE, Attr, Entry as Record, INO_BLOCK,
    RESERVE_BLOCKS, Standing, VOLUME_FORMAT, default_attr, read_entry,
};
use crate::binding::{self, Binding, Caller, Root, Vouched};
use crate::fs::{Dir, Error, File, Fs, Kind, Open, PathEntry, Whence, blocks_of};
use crate::{BLOCK, DIRS, Device, FILES};
use mask::Mask;
use posix_perm::{self as perm, Denial, TimesRequest};
use proto_data as p;
use proto_data::Method;
use proto_wire::clones::UNNAMED;
use proto_wire::{HEADER_LEN, Header, Reader, Status, Writer};

mod deep;
mod grow;
mod lease;
mod mask;
mod mount;
mod names;
mod owed;
mod tail;

pub use deep::Prewalk;
pub use grow::{GROW_SLICE, Growth};
pub use lease::{
    CANDIDATES_MAX, Call, Candidate, LEASE_CLIENT_BASE_NS, LEASE_CLIENT_CAP_NS, LEASE_GAP_NS,
    LEASE_PART_BYTES, LEASE_PART_NS, LEASE_SHORT_PARTS, Lapse, Pick, gaps_allowed,
};
pub use mount::{Mounted, Recovered, StartWork, Step, bump_epoch, ensure_orphans, recover_orphans};
use names::{denied, entry_of, split, stat_record};
pub use owed::quiet_request;
pub use tail::{GONE_REQUEST, TAIL_SLICE_BLOCKS};

/// The memory of one cell of a window for the job of one part (`Server::handle_with`): the worker
/// maps the cell for the job, read only for a part that writes the file and read-write for a part
/// that reads it, and passes the bytes of the part. The client may change a cell while the job runs,
/// which spoils only its own bytes: the service reads no field of the protocol from a cell.
pub enum Cell<'a> {
    /// No cell is mapped (a request that names none, or a worker that could not map it).
    Absent,
    /// The bytes a part that writes the file takes (WRITE_FROM, PWRITE_FROM): `count` of them.
    Source(&'a [u8]),
    /// The room a part that reads the file fills (READ_INTO, PREAD_INTO): `count` bytes.
    Sink(&'a mut [u8]),
}

/// The method, the cell and the count of a request that is a part (READ_INTO, PREAD_INTO,
/// WRITE_FROM, PWRITE_FROM) of the right shape, None for any other request or a part that
/// `proto_data::read_part` refuses (the server answers that one itself). The worker maps the cell
/// before the job from this.
pub fn part_of(request: &[u8]) -> Option<(Method, u32, u32)> {
    let mut r = Reader::new(request);
    let header = Header::read(&mut r).ok()?;
    if header.version != p::VERSION {
        return None;
    }
    let method = Method::from_number(header.method)?;
    let part = p::read_part(method, r).ok()?;
    Some((method, part.part.cell, part.part.count))
}

/// The sessions of the table: the loop of the service holds as many.
pub const SESSIONS: usize = 128;
const _: () = assert!(
    admit::USER_MOST + admit::UNNAMED_MOST + admit::RESERVE + proto_wire::clones::OTHER_USERS_MIN
        <= SESSIONS
        && admit::SERVICE_SESSIONS <= admit::RESERVE,
    "a user's share, the unnamed and the reserve leave places to the other users"
);
// A description is held by every session and pass at most; its count of them is a byte.
const _: () = assert!(SESSIONS + PASSES <= u8::MAX as usize);
const _: () = assert!(
    admit::USER_DESCRIPTIONS + admit::RESERVE_DESCRIPTIONS + proto_wire::clones::OTHER_USERS_MIN
        <= DESCRIPTIONS
        && NATIVE_DESCRIPTIONS <= admit::RESERVE_DESCRIPTIONS
        // (The break `break-datafs-files-24` has a smaller table.)
        && (crate::FILES < 64
            || admit::USER_FILES + admit::RESERVE_FILES + proto_wire::clones::OTHER_USERS_MIN
                <= crate::FILES)
        && NATIVE_FILES <= admit::RESERVE_FILES
        && admit::USER_DIRS + admit::RESERVE_DIRS < crate::DIRS,
    "a user's share and the reserve of each table of open things leave places to the other users"
);
/// The descriptions open at once (a bit of a session's mask each; a handle names one in a byte).
pub const DESCRIPTIONS: usize = 256;
const _: () = assert!(DESCRIPTIONS <= 256);
/// The longest path the service takes.
pub const MAX_PATH: usize = p::MAX_PATH;
/// The descriptions one session holds at most: above the minimum of the protocol
/// (`proto_data::HELD_MAX`), so that one worker of a server may hold the files of 40 transfers.
pub const HELD_MAX: usize = 64;
const _: () = assert!(HELD_MAX >= p::HELD_MAX);
/// The descriptions CLONE and CLONE_MORE carry at most.
pub const CLONE_MAX: usize = p::CLONE_MAX;
/// The passes one process tree has made and not spent at once.
pub const PASSES_MAX: usize = p::PASSES_MAX;
/// The live clones of one process tree.
pub const ROOT_CLONES: usize = p::ROOT_CLONES;
/// The distinct descriptions the sessions of one process tree hold together (the service keeps
/// more than the minimum of the protocol, `proto_data::ROOT_DESCRIPTIONS`).
pub const ROOT_DESCRIPTIONS: usize = 96;
const _: () =
    assert!(ROOT_DESCRIPTIONS >= p::ROOT_DESCRIPTIONS && ROOT_DESCRIPTIONS <= DESCRIPTIONS);
/// The entries of one directory at most (the service keeps the minimum of the protocol).
pub const DIR_ENTRIES_MAX: usize = p::DIR_ENTRIES_MAX;
/// The metadata pairs at which a creation stops, and the directories at which MKDIR stops (see
/// `proto_data::PAIRS_MAX`).
pub const PAIRS_MAX: u64 = p::PAIRS_MAX;
pub const DIRS_MAX: u64 = p::DIRS_MAX;
/// The passes alive at once.
pub const PASSES: usize = 16;
/// The directories whose count of entries the server remembers.
const COUNT_CACHE: usize = 8;
/// The descriptions and the files of the volume that only a native client may take the last of: a
/// process tree of programs cannot take the whole table.
pub const NATIVE_DESCRIPTIONS: usize = 8;
pub const NATIVE_FILES: usize = 4;
/// The paths READ_ONLY keeps.
pub const READ_ONLY_MAX: usize = 16;
/// The hidden directory of the files that are unlinked and still open.
pub const ORPHANS: &[u8] = b"/.orphans";
/// The user attribute of an orphan that a rename over an open file made: its token and home name.
const ATTR_HOME: u8 = 0x68;
/// The user attribute of the root: the count of the mounts, the epoch of the instance.
const ATTR_EPOCH: u8 = 0x65;
/// The bits of the epoch a handle carries (bits 16 to 31).
pub const EPOCH_BITS: u32 = 16;
const EPOCH_MASK: u32 = (1 << EPOCH_BITS) - 1;

/// Whether the descriptions of the sessions of `root` are bounded as a tree: a client of init
/// and its clones. The processes, whose logins are one tree or many, are bounded by their real
/// user ID (`admit::table_room`).
fn tree_bounded(root: Root) -> bool {
    matches!(root, Root::Label(_)) || cfg!(feature = "break-datafs-open-share")
}

#[derive(Clone, Copy)]
struct PathBuf {
    bytes: [u8; MAX_PATH],
    len: usize,
}

impl PathBuf {
    const EMPTY: PathBuf = PathBuf {
        bytes: [0; MAX_PATH],
        len: 0,
    };

    fn set(&mut self, path: &[u8]) {
        self.bytes[..path.len()].copy_from_slice(path);
        self.len = path.len();
    }

    fn get(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

#[derive(Clone, Copy)]
struct Description {
    used: bool,
    generation: u8,
    kind: Kind,
    /// A file: the index of its `Node`. A directory: its slot in the volume, or, for one opened
    /// only for search (`searched`), the description's own number, whose path is `searches`.
    object: u8,
    /// A directory opened with no access bits (for `chdir`, `fchdir` and `O_SEARCH`): it holds
    /// its path and no place of the volume, so that the current directories of many processes
    /// never take the places a listing needs.
    searched: bool,
    /// An empty place (EMPTY): it names nothing until OPEN_INTO fills it. `kind` is Directory
    /// with `searched`, so that it takes no place of the volume; `find` refuses it.
    empty: bool,
    read: bool,
    write: bool,
    append: bool,
    /// Every write is durable before its reply.
    sync: bool,
    pos: u32,
    /// The sessions that hold it and the passes that name it.
    refs: u8,
    /// The real user ID it counts for (`admit::table_room`) until its last close: of the session
    /// that opened it; none while `passing`.
    user: u32,
    /// A native client opened it for a program and no session has taken it with ADOPT yet: it
    /// counts for nobody, and the session that takes it pays.
    passing: bool,
}

impl Description {
    const EMPTY: Description = Description {
        used: false,
        generation: 0,
        kind: Kind::File,
        object: 0,
        searched: false,
        empty: false,
        read: false,
        write: false,
        append: false,
        sync: false,
        pos: 0,
        refs: 0,
        user: 0,
        passing: false,
    };
}

/// The open file of the volume that the descriptions of one path share.
#[derive(Clone, Copy)]
struct Node {
    used: bool,
    slot: u8,
    /// The descriptions that use it.
    refs: u8,
    /// Under `ORPHANS`: removed when the last description goes.
    orphan: bool,
    /// The volume failed while it was closed and reopened: every operation answers IO.
    broken: bool,
    /// Where the file of the volume is positioned now, so that the next operation at that place
    /// does not seek (a seek of a file that was written makes littlefs flush it).
    at: Option<u32>,
    /// The open file may hold blocks that no entry of the tree names: set before every write and
    /// truncation, so that a call that fails half way counts, and cleared by a sync that succeeded.
    /// A walk beside the changes syncs these files first; without that their blocks look free.
    unsynced: bool,
    /// The place of the walk that counts the file's blocks in steps.
    count: Option<crate::fs::WalkCursor>,
    /// Writes the file had not synced were given up with it: each close answers IO.
    discarded: bool,
    /// Written since the attribute was last written: the time of the last write (`mtime` and
    /// `ctime`) and the clearing of the set-ID bits wait for the sync or the last close.
    wrote: bool,
    wrote_at: i64,
    /// What the handle is known to hold past the last byte written (`tail.rs`).
    tail: tail::Tail,
    /// The error of a step of the copy that failed, for the next job that flushes the node: the
    /// close of the last description gives it too, though littlefs closes a file that failed with
    /// no sync.
    tail_err: Option<Error>,
    /// The sync a lapse of a `SYNC` lease makes failed: no later part says its parts are on the
    /// disk.
    lapse_unsynced: bool,
    /// The growth by a gap that is under way (`grow.rs`).
    grow: Option<grow::Grow>,
    path: PathBuf,
}

impl Node {
    /// Whether a walk beside the changes has to sync the file before it looks at the tree.
    fn holds_blocks_of_no_entry(&self) -> bool {
        // The break: the mark of the pending times, which a change of the attributes clears.
        if cfg!(feature = "break-datafs-walk-unsynced") {
            return self.wrote;
        }
        self.unsynced
    }

    const EMPTY: Node = Node {
        used: false,
        slot: 0,
        refs: 0,
        orphan: false,
        broken: false,
        at: None,
        unsynced: false,
        count: None,
        discarded: false,
        wrote: false,
        wrote_at: 0,
        tail: tail::Tail::None,
        tail_err: None,
        lapse_unsynced: false,
        grow: None,
        path: PathBuf::EMPTY,
    };
}

#[derive(Clone, Copy)]
struct Session {
    used: bool,
    label: u64,
    /// The descriptions held, a bit each.
    held: Mask,
    /// Who the client is (rules 1 and 2).
    binding: Binding,
    /// For a session made by CLONE: the session that made it, and the birth number while the child
    /// has sent nothing (0 after its first request).
    parent: u64,
    birth: u16,
    /// The client at the top of the tree of sessions this session belongs to (its own label for a
    /// client of init, the root of the expenditure for a session made by SESSION): the limits of a
    /// process tree count by it.
    root: Root,
    /// The real user ID the session counts for (`admit::user_room`), 0 for user 0 or for nobody.
    user: u32,
    /// The session gave the service a window (WINDOW): the worker holds its handle. Parts with a
    /// cell are served only while this is set.
    window: bool,
}

impl Session {
    const EMPTY: Session = Session {
        used: false,
        label: 0,
        held: Mask::EMPTY,
        binding: Binding::Unbound,
        parent: 0,
        birth: 0,
        root: Root::Label(0),
        user: 0,
        window: false,
    };
}

#[derive(Clone, Copy)]
struct Pass {
    used: bool,
    label: u64,
    /// The root of the session that made it.
    owner: Root,
    description: u8,
}

/// What a directory's listing keeps between two READDIR calls: the entry that did not fit the
/// reply of the last one.
#[derive(Clone, Copy)]
struct Pending {
    ino: u64,
    /// The mode, owner and group of the entry, read with it (READDIR sends only its number and
    /// kind, not these three).
    mode: u32,
    uid: u32,
    gid: u32,
    kind: Kind,
    name: [u8; crate::NAME_MAX],
    len: usize,
}

/// What the server knows of the metadata pairs and the directories of the volume: the count of the
/// last walk of the list, the most that the commits since have added to the pairs (each MKDIR 2: its
/// own pair and a split of its parent's; each creation, each RENAME into another directory and each
/// RENAME to a longer name 1), the directories (exact: counted with the pairs, then 1 for each MKDIR
/// and RMDIR), whether a refusal was made on an exact count and no removal has come since, and the
/// count the worker has not yet told in its line.
#[derive(Clone, Copy)]
struct Pairs {
    known: Option<u64>,
    since: u64,
    dirs: Option<u64>,
    refused: bool,
    dirs_refused: bool,
    report: Option<(u64, u64)>,
    mismatch: Option<(u64, u64)>,
}

impl Pairs {
    const NONE: Pairs = Pairs {
        known: None,
        since: 0,
        dirs: None,
        refused: false,
        dirs_refused: false,
        report: None,
        mismatch: None,
    };
}

/// The table a walk of a path fills (`Fs::path_attrs`): the root and each entry of the longest path
/// the protocol accepts (`MAX_PATH` bytes is at most `ceil(MAX_PATH / 2)` components of one letter
/// and a slash), with the bytes of the attribute of each. About 16 KiB, in the server's static, never
/// on the worker's stack.
struct PathWalk {
    entries: [PathEntry; WALK_ENTRIES],
    bytes: [u8; WALK_ENTRIES * WALK_EACH],
}

impl PathWalk {
    const EMPTY: PathWalk = PathWalk {
        entries: [PathEntry::EMPTY; WALK_ENTRIES],
        bytes: [0; WALK_ENTRIES * WALK_EACH],
    };
}

/// The places of the table: the root and the most components a path can have.
const WALK_ENTRIES: usize = 1 + MAX_PATH.div_ceil(2);
/// The bytes of attribute kept for an entry: the record of 48 bytes, with room to see that an
/// attribute on the volume is longer (a record of exactly `ATTR_LEN` bytes is trusted, no other).
const WALK_EACH: usize = 56;

/// The largest numbers of sessions, descriptions and open files in use at once.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Peaks {
    pub sessions: usize,
    pub descriptions: usize,
    pub files: usize,
}

/// A directory whose count of entries the server remembers.
#[derive(Clone, Copy)]
struct Counted {
    used: bool,
    path: PathBuf,
    entries: usize,
}

pub struct Server {
    generations: Option<&'static p::generations::Page>,
    /// The most sessions, descriptions and open files of the volume in use at once so far.
    peaks: Peaks,
    /// The directories whose files a description may not change (READ_ONLY): the frozen layers.
    read_only: [PathBuf; READ_ONLY_MAX],
    read_only_len: usize,
    descriptions: [Description; DESCRIPTIONS],
    pending: [Option<Pending>; DIRS],
    walk: PathWalk,
    /// The walks of the deep paths of the job that runs, in steps (`deep.rs`).
    deep: deep::Deep,
    /// The walk of the volume in steps is under way: the requests that change the tree are answered
    /// WALKING (`changes_tree`), since a change between two steps could move a block into the part
    /// already walked.
    walking: bool,
    counts: [Counted; COUNT_CACHE],
    counts_hand: usize,
    /// The count of the metadata pairs of the volume: what the last walk of the list found
    /// (None before the first MKDIR after the mount) and the pairs the commits since may have added.
    pairs: Pairs,
    /// The conversion job of the mount work, while it has steps to do (`convert_step`).
    conversion: Option<mount::Conversion>,
    /// The caps (`PAIRS_MAX` and `DIRS_MAX`; the tests lower them).
    pairs_max: u64,
    dirs_max: u64,
    /// The present moment in nanoseconds, which the service sets before each job (the clock page).
    now: i64,
    /// The next file number to hand out and the end of the block reserved in the counter.
    ino_next: u64,
    ino_end: u64,
    /// The volume's format is above this service's: every request answers NOT_READY.
    refused: bool,
    nodes: [Node; FILES],
    dirs: [PathBuf; DIRS],
    /// The paths of the directories opened for search only, by the number of the description.
    searches: [PathBuf; DESCRIPTIONS],
    sessions: [Session; SESSIONS],
    passes: [Pass; PASSES],
    generation: u8,
    epoch: u32,
    birth_seq: u16,
    orphan_seq: u32,
    /// The leases on files (`lease.rs`) and the monotonic clock of the worker, in nanoseconds.
    leases: [lease::Lease; p::LEASES],
    mono: u64,
    /// A client was told WALKING while no walk was on and none has begun since (a tail copy has to
    /// end first): the worker begins the walk (`owed_walk`), and the client waits for its end
    /// (`walkwait`).
    walk_owed: bool,
    /// The nodes the walk beside the changes still has to sync before its traversal starts.
    prep_mask: u128,
    /// What began the last walk beside the changes, and the gain, the blocks free in the window and
    /// the shortfall at that moment, for the service's log.
    pub begin_note: (&'static str, u64, u64, u64),
    /// The walks of requests since the start, for the tests.
    #[cfg(test)]
    pub(crate) walks: u32,
    /// The instant the request thread queued the job that runs, and the parts that answered
    /// `UNLEASED` so far.
    job_queued: u64,
    /// The loop's stalled time (`set_stalled`) now and when the job about to run was queued.
    stalled: u64,
    job_stalled: u64,
    unleased: u64,
    /// The last lapse that jobs of the file waited for (`lease::Lapse`), for the probes.
    lapse: lease::Lapse,
    /// The numbers of the last call in parts that ended (`call_told`).
    call: Option<lease::Call>,
    /// The service stops: a copy goes on to its end before that of another file.
    tail_whole: bool,
    /// The node whose copy of a tail ran a step last (`tail.rs`), and, in the tests, the steps run.
    tail_after: usize,
    /// A write ran since the last scan that found every node free of a tail (`owed.rs`).
    tail_hint: bool,
    /// A lease was taken since the last scan that found none held (`owed.rs`).
    lease_hint: bool,
    /// The leases held changed since the worker published their numbers; a job that may have
    /// changed the volume ran since the worker last found nothing to do after a job (`owed.rs`).
    lease_unpub: bool,
    /// The lease whose part the last choice of `pick` ran at a place borrowed from a waiter: the
    /// next choice goes to the oldest job beside that lease.
    borrowed: core::cell::Cell<Option<usize>>,
    work_hint: bool,
    #[cfg(test)]
    pub(crate) tail_steps: u32,
    #[cfg(test)]
    pub(crate) fail_reopen: bool,
    #[cfg(test)]
    pub(crate) fail_second: bool,
    /// Tests: the conversion job fails at the entry of this path.
    #[cfg(test)]
    pub(crate) fail_convert: Option<&'static [u8]>,
    /// Tests: every session starts as a native client's (user 0), as before permissions; the
    /// permission tests turn it off.
    #[cfg(test)]
    pub(crate) default_service: bool,
    /// A part of the request under way left bytes in the file that no sync has put on the disk.
    part_stranded: bool,
}

impl Default for Server {
    fn default() -> Self {
        Self::new()
    }
}

/// `path` in its canonical form: absolute, no empty component, no `.`, no `..`; the root is `/`.
pub fn canonical(path: &[u8], out: &mut [u8; MAX_PATH]) -> Result<usize, Status> {
    // The slash that says the name is a directory's is no part of the path: one byte more.
    if path.len() - usize::from(path.ends_with(b"/")) > MAX_PATH {
        return Err(p::code(p::NAME_TOO_LONG));
    }
    if path.first() != Some(&b'/') {
        return Err(p::code(p::INVALID));
    }
    let mut n = 0;
    for part in path.split(|&b| b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => return Err(p::code(p::INVALID)),
            _ => {
                if part.len() > crate::NAME_MAX {
                    return Err(p::code(p::NAME_TOO_LONG));
                }
                out[n] = b'/';
                out[n + 1..n + 1 + part.len()].copy_from_slice(part);
                n += 1 + part.len();
            }
        }
    }
    if n == 0 {
        out[0] = b'/';
        n = 1;
    }
    Ok(n)
}

/// The protocol's status for an error of the volume.
pub fn status_of(error: Error) -> Status {
    p::code(match error {
        Error::Io => p::IO,
        Error::Corrupt => p::CORRUPT,
        Error::NoEntry | Error::NoAttr => p::NO_ENTRY,
        Error::Exists => p::EXISTS,
        Error::NotDirectory => p::NOT_DIRECTORY,
        Error::IsDirectory => p::IS_DIRECTORY,
        Error::NotEmpty => p::NOT_EMPTY,
        Error::BadDescriptor => p::BAD_HANDLE,
        Error::TooBig => p::TOO_BIG,
        Error::Invalid => p::INVALID,
        Error::NoSpace => p::NO_SPACE,
        Error::NoMemory => p::TABLE_FULL,
        Error::NameTooLong => p::NAME_TOO_LONG,
        Error::Other(_) => p::IO,
    })
}

fn kind_word(kind: Kind) -> u32 {
    match kind {
        Kind::File => p::KIND_FILE,
        Kind::Directory => p::KIND_DIRECTORY,
    }
}

type Res<T> = Result<T, Status>;

fn volume<T>(result: Result<T, Error>) -> Res<T> {
    result.map_err(status_of)
}

/// Whether `inner` is `outer` or lies under it.
fn within(inner: &[u8], outer: &[u8]) -> bool {
    inner.starts_with(outer)
        && (outer == b"/" || inner.len() == outer.len() || inner[outer.len()] == b'/')
}

fn bad_handle() -> Status {
    p::code(p::BAD_HANDLE)
}

/// The path of an orphan: `ORPHANS`, a slash and its token in decimal.
fn orphan_path(token: u64) -> ([u8; 32], usize) {
    let mut out = [0u8; 32];
    out[..ORPHANS.len()].copy_from_slice(ORPHANS);
    let mut n = ORPHANS.len();
    out[n] = b'/';
    n += 1;
    let mut digits = [0u8; 20];
    let mut count = 0;
    let mut v = token;
    loop {
        digits[count] = b'0' + (v % 10) as u8;
        count += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while count > 0 {
        count -= 1;
        out[n] = digits[count];
        n += 1;
    }
    (out, n)
}

/// The token an orphan's name spells, if it spells one.
fn token_of(name: &[u8]) -> Option<u64> {
    if name.is_empty() || name.len() > 20 {
        return None;
    }
    name.iter().try_fold(0u64, |v, &b| {
        b.is_ascii_digit()
            .then(|| v.checked_mul(10)?.checked_add(u64::from(b - b'0')))
            .flatten()
    })
}

/// A path that names the hidden directory or something under it.
fn hidden(path: &[u8]) -> bool {
    within(path, ORPHANS)
}

/// The directory of the layers of the layered root (the layer service's own, step C3): the
/// service's native client reaches it, no session of a program does, whatever the identity of the
/// program (the superuser would write a layer past the index of the service).
pub const LAYERS: &[u8] = b"/.layers";

/// `Ok` for a path the caller may name: not the orphans' directory, and not the layers' unless
/// the caller is a native client (`native`).
fn visible(path: &[u8], native: bool) -> Res<()> {
    let layers =
        cfg!(not(feature = "break-datafs-layers-visible")) && !native && within(path, LAYERS);
    if hidden(path) || layers {
        Err(p::code(p::NO_ENTRY))
    } else {
        Ok(())
    }
}
/// Whether the request may change the tree of the volume (a name, a file, an attribute): the jobs
/// that do are answered WALKING while the volume is walked in steps. A read, a listing, a STATFS, a close and the
/// calls on a session or a handle go on.
pub fn changes_tree(request: &[u8]) -> bool {
    let mut r = Reader::new(request);
    let Ok(header) = Header::read(&mut r) else {
        return false;
    };
    match Method::from_number(header.method) {
        Some(
            Method::Write
            | Method::Pwrite
            | Method::WriteFrom
            | Method::PwriteFrom
            | Method::Fsync
            | Method::Truncate
            | Method::Mkdir
            | Method::MkdirNumbered
            | Method::OpenNumbered
            | Method::Unlink
            | Method::Rmdir
            | Method::Rename
            | Method::Chmod
            | Method::Chown
            | Method::Fchmod
            | Method::Fchown
            | Method::Utimens
            | Method::Futimens,
        ) => true,
        Some(Method::Open) => r
            .u32()
            .is_ok_and(|flags| flags & (p::CREATE | p::TRUNCATE) != 0),
        Some(Method::OpenInto) => changes_as_it_fills(r),
        _ => false,
    }
}

/// Whether the OPEN_INTO after its header makes, cuts or names a file.
fn changes_as_it_fills(r: Reader<'_>) -> bool {
    p::read_open_into(r)
        .is_ok_and(|into| into.flags & (p::CREATE | p::TRUNCATE) != 0 || !into.name.is_empty())
}

/// Whether the request is an OPEN_INTO that gives its file a name.
fn names_as_it_fills(request: &[u8]) -> bool {
    let mut r = Reader::new(request);
    Header::read(&mut r).is_ok() && p::read_open_into(r).is_ok_and(|into| !into.name.is_empty())
}

/// The files the walk beside the changes syncs in one step (a sync reads about what a part does).
pub const PREP_FILES_PER_STEP: usize = 4;
/// The descriptions a step of the end of a session closes (`Server::gone_step`).
pub const GONE_PER_STEP: usize = 4;
// `prep_mask` has one bit for each open file.
const _: () = assert!(FILES <= u128::BITS as usize);

/// Whether the request makes a file grow or a name: the writes, the truncations, the new
/// directories and the files made or truncated at the open. A rename or a removal is none of them.
pub fn grows(request: &[u8]) -> bool {
    let mut r = Reader::new(request);
    let Ok(header) = Header::read(&mut r) else {
        return false;
    };
    match Method::from_number(header.method) {
        Some(
            Method::Write
            | Method::Pwrite
            | Method::WriteFrom
            | Method::PwriteFrom
            | Method::Truncate
            | Method::Mkdir
            | Method::MkdirNumbered
            | Method::OpenNumbered,
        ) => true,
        Some(Method::Open) => r
            .u32()
            .is_ok_and(|flags| flags & (p::CREATE | p::TRUNCATE) != 0),
        Some(Method::OpenInto) => changes_as_it_fills(r),
        _ => false,
    }
}

/// Whether the request may take blocks from the allocator: a write, a new directory, a file made or
/// grown, a rename (which may split a directory). With an empty window such a request walks the
/// whole volume to find its blocks; while the service stops, the worker answers it with the stop
/// status and does not walk the volume inside the stop (`services/datafs`), where a walk would
/// not fit in the time of the stop.
pub fn needs_blocks(request: &[u8]) -> bool {
    let mut r = Reader::new(request);
    let Ok(header) = Header::read(&mut r) else {
        return false;
    };
    match Method::from_number(header.method) {
        Some(
            Method::Write
            | Method::Pwrite
            | Method::WriteFrom
            | Method::PwriteFrom
            | Method::Mkdir
            | Method::MkdirNumbered
            | Method::Truncate
            | Method::Rename
            | Method::OpenNumbered,
        ) => true,
        Some(Method::Open) => r
            .u32()
            .is_ok_and(|flags| flags & (p::CREATE | p::TRUNCATE) != 0),
        Some(Method::OpenInto) => changes_as_it_fills(r),
        _ => false,
    }
}

impl Server {
    /// A server whose handles carry the epoch 1.
    pub const fn new() -> Self {
        Self::with_epoch(1)
    }

    /// A server of the instance `epoch` (its low `EPOCH_BITS` bits, 0 made 1): the handles it gives carry it, and a handle
    /// of another epoch, which a client kept over a restart, answers STALE.
    pub const fn with_epoch(epoch: u32) -> Self {
        Self {
            generations: None,
            read_only: [PathBuf::EMPTY; READ_ONLY_MAX],
            read_only_len: 0,
            peaks: Peaks {
                sessions: 0,
                descriptions: 0,
                files: 0,
            },
            descriptions: [Description::EMPTY; DESCRIPTIONS],
            pending: [None; DIRS],
            walk: PathWalk::EMPTY,
            deep: deep::Deep::new(),
            walking: false,
            counts: [Counted {
                used: false,
                path: PathBuf::EMPTY,
                entries: 0,
            }; COUNT_CACHE],
            counts_hand: 0,
            pairs: Pairs::NONE,
            conversion: None,
            pairs_max: PAIRS_MAX,
            dirs_max: DIRS_MAX,
            now: 0,
            ino_next: 0,
            ino_end: 0,
            refused: false,
            nodes: [Node::EMPTY; FILES],
            dirs: [PathBuf::EMPTY; DIRS],
            searches: [PathBuf::EMPTY; DESCRIPTIONS],
            sessions: [Session::EMPTY; SESSIONS],
            passes: [Pass {
                used: false,
                label: 0,
                owner: Root::Label(0),
                description: 0,
            }; PASSES],
            generation: 0,
            epoch: if epoch & EPOCH_MASK == 0 {
                1
            } else {
                epoch & EPOCH_MASK
            },
            birth_seq: 0,
            orphan_seq: 0,
            leases: [lease::Lease::EMPTY; p::LEASES],
            mono: 0,
            walk_owed: false,
            prep_mask: 0,
            begin_note: ("", 0, 0, 0),
            #[cfg(test)]
            walks: 0,
            job_queued: 0,
            stalled: 0,
            job_stalled: 0,
            unleased: 0,
            part_stranded: false,
            lapse: lease::Lapse::EMPTY,
            call: None,
            tail_whole: false,
            tail_after: 0,
            tail_hint: false,
            lease_hint: false,
            lease_unpub: false,
            borrowed: core::cell::Cell::new(None),
            work_hint: false,
            #[cfg(test)]
            tail_steps: 0,
            #[cfg(test)]
            fail_reopen: false,
            #[cfg(test)]
            fail_second: false,
            #[cfg(test)]
            fail_convert: None,
            #[cfg(test)]
            default_service: true,
        }
    }

    /// Sets the epoch of this instance (as `with_epoch` does) on a server made by `new`: the service
    /// keeps its server in a static, because the tables are too large for the worker's stack.
    pub fn set_epoch(&mut self, epoch: u32) {
        self.epoch = if epoch & EPOCH_MASK == 0 {
            1
        } else {
            epoch & EPOCH_MASK
        };
    }

    /// The walk of the volume in steps begins or ends: while it is under way the requests that change
    /// the tree are answered WALKING.
    pub fn set_walking(&mut self, on: bool) {
        self.walking = on;
    }

    pub fn walking(&self) -> bool {
        self.walking
    }

    pub fn open_count(&self) -> usize {
        self.descriptions.iter().filter(|d| d.used).count()
    }

    /// The peaks so far, when one of them passed 50, 75 or 90 percent of its table since the last
    /// call (the service prints a line then).
    pub fn take_peaks(&mut self) -> Option<Peaks> {
        let now = Peaks {
            sessions: self.session_count(),
            descriptions: self.open_count(),
            files: self.node_count(),
        };
        let was = self.peaks;
        self.peaks = Peaks {
            sessions: was.sessions.max(now.sessions),
            descriptions: was.descriptions.max(now.descriptions),
            files: was.files.max(now.files),
        };
        // Told at 50, 75 and 90 percent of a table, not at each step up.
        let level = |v: usize, limit: usize| match v * 100 / limit {
            90.. => 3,
            75.. => 2,
            50.. => 1,
            _ => 0,
        };
        let (a, b) = (self.peaks, was);
        let raised = level(a.sessions, SESSIONS) > level(b.sessions, SESSIONS)
            || level(a.descriptions, DESCRIPTIONS) > level(b.descriptions, DESCRIPTIONS)
            || level(a.files, FILES) > level(b.files, FILES);
        raised.then_some(self.peaks)
    }

    /// The sessions the server knows.
    pub fn session_count(&self) -> usize {
        self.sessions.iter().filter(|s| s.used).count()
    }

    /// The passes made and not spent.
    pub fn pass_count(&self) -> usize {
        self.passes.iter().filter(|p| p.used).count()
    }

    /// The files of the volume open (shared by the descriptions of a path).
    pub fn node_count(&self) -> usize {
        self.nodes.iter().filter(|n| n.used).count()
    }

    /// The handle of a description: its place (bits 0 to 7), its generation (8 to 15) and
    /// the epoch of the instance (16 to 31).
    fn handle_of(&self, index: usize) -> u32 {
        index as u32 | (u32::from(self.descriptions[index].generation) << 8) | (self.epoch << 16)
    }

    /// The description a handle names for the session `si`: STALE for a handle of another epoch,
    /// BAD_HANDLE for one that names nothing the session holds.
    fn find(&self, si: usize, handle: u32) -> Res<usize> {
        let di = self.find_any(si, handle)?;
        if self.descriptions[di].empty && !cfg!(feature = "break-datafs-place-open") {
            return Err(bad_handle());
        }
        Ok(di)
    }

    /// `find` that takes an empty place too.
    fn find_any(&self, si: usize, handle: u32) -> Res<usize> {
        let epoch = handle >> 16;
        if epoch == 0 {
            return Err(bad_handle());
        }
        if epoch != self.epoch {
            return Err(p::code(p::STALE));
        }
        let index = (handle & 0xFF) as usize;
        let d = &self.descriptions[index];
        if !d.used
            || u32::from(d.generation) != (handle >> 8) & 0xFF
            || !self.sessions[si].held.has(index)
        {
            return Err(bad_handle());
        }
        Ok(index)
    }

    /// The session of `label`, made when it has none. A request of a clone's label ends its birth.
    /// A label of the service's own (`OWN`) gets its session from CLONE or SESSION (`bind_new`)
    /// alone: one that has none has ended, and a job or a BIND or a WINDOW of it that comes late
    /// is refused, since nobody would close a new session (stafeto#1894).
    fn session(&mut self, label: u64) -> Res<usize> {
        if let Some(i) = self
            .sessions
            .iter()
            .position(|s| s.used && s.label == label)
        {
            self.sessions[i].birth = 0;
            return Ok(i);
        }
        if label & p::OWN != 0 && !cfg!(feature = "break-datafs-gone-session") {
            return Err(bad_handle());
        }
        let i = self.free_session()?;
        self.sessions[i] = Session {
            used: true,
            label,
            root: Root::Label(label),
            binding: self.birth_binding(label),
            ..Session::EMPTY
        };
        Ok(i)
    }

    /// The binding a session starts with: the profile of a native client when its label has the mark.
    fn birth_binding(&self, label: u64) -> Binding {
        #[cfg(test)]
        if self.default_service {
            return Binding::Service;
        }
        binding::initial(label)
    }

    /// A session made by CLONE inherits neither the mark nor the identity.
    fn clone_binding(&self) -> Binding {
        #[cfg(test)]
        if self.default_service {
            return Binding::Service;
        }
        Binding::Unbound
    }

    /// Whether `user` may have one more session (`admit::user_room`).
    fn has_room(&self, user: u32) -> bool {
        let (mut held, mut free) = (0, 0);
        for s in &self.sessions {
            held += usize::from(s.used && s.user == user);
            free += usize::from(!s.used);
        }
        cfg!(feature = "break-datafs-clone-share") || admit::user_room(user, held, free)
    }

    /// The user a clone of the session `si` counts for: the real user ID bound to it now, else the
    /// one its place counts for, `UNNAMED` when that is user 0 or nobody.
    fn clone_user(&self, si: usize) -> u32 {
        let s = &self.sessions[si];
        match (s.binding, s.root) {
            (Binding::Bound(v), _) => v.uid,
            (_, Root::Expense(_)) if s.user == 0 => UNNAMED,
            _ => s.user,
        }
    }

    fn free_session(&self) -> Res<usize> {
        self.sessions
            .iter()
            .position(|s| !s.used)
            .ok_or_else(|| p::code(p::TABLE_FULL))
    }

    /// The sessions a root has besides its own (the session of the client of init that is the root):
    /// the clones made under it and the sessions SESSION made for it. One count for both, so that
    /// no process tree fills the table of sessions by either way.
    fn tree_sessions(&self, root: Root) -> usize {
        self.sessions
            .iter()
            .filter(|s| s.used && s.root == root && root != Root::Label(s.label))
            .count()
    }

    /// The distinct descriptions the sessions of the tree `root` hold.
    fn root_held(&self, root: Root) -> Mask {
        self.sessions
            .iter()
            .filter(|s| s.used && s.root == root)
            .fold(Mask::EMPTY, |all, s| all.union(s.held))
    }

    /// Whether `user` may be charged with one more description of the kind `kind`, which names
    /// the node or directory slot `object` (None: a new one of its table). `without` is a
    /// description that is in the table already and is not yet counted for anybody.
    fn may_charge(
        &self,
        user: u32,
        without: Option<usize>,
        kind: Kind,
        object: Option<u8>,
        searched: bool,
    ) -> bool {
        // Deliberate break (`cargo xtask data-posix clone-share break`): the descriptions
        // are counted for no user, and the tree of processes is the only bound.
        if cfg!(feature = "break-datafs-open-share") {
            return true;
        }
        let others = || {
            self.descriptions
                .iter()
                .enumerate()
                .filter(move |&(i, d)| d.used && Some(i) != without)
                .map(|(_, d)| d)
        };
        let held = others().filter(|d| !d.passing && d.user == user).count();
        let free = DESCRIPTIONS - others().count();
        if !admit::table_room(
            user,
            held,
            free,
            admit::USER_DESCRIPTIONS,
            admit::RESERVE_DESCRIPTIONS,
        ) {
            return false;
        }
        // A directory open for search alone takes no place of the volume.
        if searched {
            return true;
        }
        let in_table = |d: &&Description| d.kind == kind && !d.searched;
        let mut mine = [false; 256];
        for d in others()
            .filter(in_table)
            .filter(|d| !d.passing && d.user == user)
        {
            mine[usize::from(d.object)] = true;
        }
        // A file or a slot the user is charged with already costs it nothing more.
        if object.is_some_and(|o| mine[usize::from(o)]) {
            return true;
        }
        let held = mine.iter().filter(|&&used| used).count();
        let shared = object.is_some_and(|o| others().filter(in_table).any(|d| d.object == o));
        let (most, reserve, mut free) = match kind {
            Kind::File => (
                admit::USER_FILES,
                admit::RESERVE_FILES,
                self.nodes.iter().filter(|n| !n.used).count(),
            ),
            Kind::Directory => (
                admit::USER_DIRS,
                admit::RESERVE_DIRS,
                crate::DIRS - others().filter(in_table).count(),
            ),
        };
        if shared {
            // A file that is open already takes no place of the table: the share alone holds.
            free = usize::MAX;
        } else if kind == Kind::File && object.is_some() {
            // The node of the description that is not counted yet is this one's to count.
            free += 1;
        }
        admit::table_room(user, held, free, most, reserve)
    }

    /// Whether the session `si` may hold the description `di` too: its own limit and its tree's.
    fn may_hold(&self, si: usize, di: usize) -> Res<()> {
        let s = &self.sessions[si];
        if s.held.has(di) {
            return Ok(());
        }
        let tree = self.root_held(s.root);
        if s.held.count() >= HELD_MAX
            || (tree_bounded(s.root) && !tree.has(di) && tree.count() >= ROOT_DESCRIPTIONS)
        {
            return Err(p::code(p::TOO_MANY_OPEN));
        }
        Ok(())
    }

    /// The sessions in use under `label`.
    #[cfg(test)]
    pub(crate) fn test_sessions(&self, label: u64) -> usize {
        let mine = |s: &&Session| s.used && s.label == label;
        self.sessions.iter().filter(mine).count()
    }

    #[cfg(test)]
    pub(crate) fn test_descriptions(&self) -> usize {
        self.descriptions.iter().filter(|d| d.used).count()
    }

    /// Closes everything a session held, or gives up the reference of a pass whose last copy went
    /// (the label went).
    pub fn gone<D: Device>(&mut self, fs: &mut Fs<'_, D>, label: u64) {
        while !self.gone_step(fs, label) {}
    }

    /// A part of `gone` that closes `GONE_PER_STEP` descriptions at most, so that the jobs of
    /// other sessions run between the parts. Whether the label holds nothing any more.
    pub fn gone_step<D: Device>(&mut self, fs: &mut Fs<'_, D>, label: u64) -> bool {
        if let Some(i) = self.passes.iter().position(|p| p.used && p.label == label) {
            self.passes[i].used = false;
            let _ = self.deref(fs, usize::from(self.passes[i].description));
            return true;
        }
        // What the session was growing gets its old size before anything closes it.
        self.grow_end_of(fs, label);
        // The leases of the session end first: each gives back its reference of a description.
        self.leases_end_of(fs, label);
        if let Some(si) = self
            .sessions
            .iter()
            .position(|s| s.used && s.label == label)
        {
            // Deliberate break (host test `the_end_of_a_session_closes_a_few_files_a_step`):
            // one job closes all of them.
            let mut left = if cfg!(feature = "break-datafs-gone-all") {
                DESCRIPTIONS
            } else {
                GONE_PER_STEP
            };
            for di in 0..DESCRIPTIONS {
                if self.sessions[si].held.has(di) {
                    // One that another session still holds costs no disk call and no part.
                    if self.descriptions[di].refs == 1 {
                        if left == 0 {
                            return false;
                        }
                        left -= 1;
                    }
                    self.sessions[si].held.remove(di);
                    let _ = self.deref(fs, di);
                }
            }
            self.sessions[si] = Session::EMPTY;
        }
        true
    }

    /// Closes every file and directory still open, for the stop of the service: a file's data
    /// reaches the volume when it is closed. The files with nothing to copy go first. The tails of the others
    /// are copied in steps while `more` says that there is time, and each file is closed before the copy of the
    /// next begins, so that the time is not spent on several halves; a file whose copy is not done by then keeps what was last synced. The number of the descriptions that did not close whole.
    pub fn close_all<D: Device>(&mut self, fs: &mut Fs<'_, D>, more: impl Fn() -> bool) -> usize {
        self.grows_abort(fs);
        self.leases_end_all(fs);
        let mut failed = 0;
        let mut kept = 0u64;
        let mut large = Mask::EMPTY;
        for i in 0..DESCRIPTIONS {
            let d = &self.descriptions[i];
            if !d.used {
                continue;
            }
            if !cfg!(feature = "break-datafs-stop-tails-first") && self.holds_tail(fs, d) {
                large.insert(i);
                continue;
            }
            failed += usize::from(!self.close_last(fs, i));
        }
        self.tail_whole = true;
        for i in (0..DESCRIPTIONS).filter(|&i| large.has(i)) {
            let ni = usize::from(self.descriptions[i].object);
            self.tail_begin(fs, ni);
            self.tail_after = ni;
            while self.nodes[ni].tail == tail::Tail::Running && more() {
                self.tail_step(fs);
            }
            if self.nodes[ni].tail == tail::Tail::Running {
                let _ = fs.discard(File(self.nodes[ni].slot));
                self.nodes[ni].broken = true;
                self.nodes[ni].tail = tail::Tail::None;
                kept += 1;
            }
            failed += usize::from(!self.close_last(fs, i));
        }
        let failed = failed + kept as usize;
        for s in &mut self.sessions {
            s.held = Mask::EMPTY;
        }
        for pass in &mut self.passes {
            pass.used = false;
        }
        failed
    }

    /// Closes description `i` whoever shares it. Whether it closed.
    fn close_last<D: Device>(&mut self, fs: &mut Fs<'_, D>, i: usize) -> bool {
        self.descriptions[i].refs = 1;
        self.deref(fs, i).is_ok()
    }

    /// Whether the last close of the description's file would copy the tail of a rewrite. A file with no name
    /// left is not written out.
    fn holds_tail<D: Device>(&self, fs: &mut Fs<'_, D>, d: &Description) -> bool {
        let n = &self.nodes[usize::from(d.object)];
        d.kind == Kind::File
            && !n.broken
            && !n.orphan
            && fs.tail(File(n.slot)).is_ok_and(|left| left > 0)
    }

    pub fn publish_generations(&mut self, page: &'static p::generations::Page) {
        const _: () = assert!(FILES <= 512);
        self.generations = Some(page);
    }

    fn invalidate(&self, node: usize) {
        if let Some(page) = self.generations {
            page.invalidate(node);
        }
    }

    /// One reference of a description goes; the last one closes it.
    fn deref<D: Device>(&mut self, fs: &mut Fs<'_, D>, di: usize) -> Result<(), Error> {
        let d = &mut self.descriptions[di];
        d.refs = d.refs.saturating_sub(1);
        if d.refs > 0 {
            return Ok(());
        }
        let d = *d;
        self.descriptions[di].used = false;
        match d.kind {
            Kind::File => {
                // The description generation has only eight bits. Retire its
                // cached copies even if another description keeps the node.
                if !cfg!(feature = "break-generation-close") {
                    self.invalidate(usize::from(d.object));
                }
                let closed = self.node_unref(fs, usize::from(d.object));
                // The close that ends the description is where its writes are answered for.
                let node = &self.nodes[usize::from(d.object)];
                if !node.discarded {
                    closed
                } else {
                    closed.and(Err(Error::Io))
                }
            }
            // A directory opened for search holds no place of the volume.
            Kind::Directory if d.searched => Ok(()),
            Kind::Directory => fs.closedir(Dir(d.object)),
        }
    }

    /// The session `si` lets go of a description.
    fn unhold<D: Device>(&mut self, fs: &mut Fs<'_, D>, si: usize, di: usize) -> Result<(), Error> {
        self.sessions[si].held.remove(di);
        self.deref(fs, di)
    }

    fn node_unref<D: Device>(&mut self, fs: &mut Fs<'_, D>, ni: usize) -> Result<(), Error> {
        let n = &mut self.nodes[ni];
        n.refs = n.refs.saturating_sub(1);
        if n.refs > 0 {
            return Ok(());
        }
        let n = *n;
        self.nodes[ni].used = false;
        // The size of an orphan, before its file closes: the bytes it held come back with its name.
        let size = if n.orphan && !n.broken {
            fs.size(File(n.slot)).unwrap_or(0)
        } else {
            0
        };
        // The last close of a file with writes writes its attribute (not for an orphan, which has
        // no name left; a record this service cannot rewrite is left as it is).
        if n.wrote && !n.orphan && !n.broken {
            self.nodes[ni] = n;
            let _ = self.write_times(fs, ni);
            self.nodes[ni].used = false;
        }
        let closed = if n.broken {
            Ok(())
        } else {
            // littlefs closes a file whose last sync or write failed with no sync and answers
            // success: a sync that the service made by itself (the walk, a rename) told nobody.
            // It is tried once more here, and the close answers its failure.
            let retry = n.unsynced && !n.orphan && n.tail_err.is_none();
            let synced = if retry && !cfg!(feature = "break-datafs-close-unsynced") {
                fs.sync(File(n.slot))
            } else {
                Ok(())
            };
            // What was written to a file with no name left goes with it.
            if n.orphan && !cfg!(feature = "break-datafs-orphan-copied") {
                fs.discard(File(n.slot))
            } else {
                synced.and(fs.close(File(n.slot)))
            }
        };
        // A step of the copy of the tail failed and the rewrite is lost: the close says so.
        let closed = match n.tail_err {
            Some(e) => Err(e),
            None => closed,
        };
        if n.orphan && fs.remove(n.path.get()).is_ok() {
            fs.note_freed_file(size);
        }
        closed
    }

    /// The node of the open file at `path`. A broken node has no file of littlefs (its slot may be
    /// another file's by now), so the name is that of the file on the volume, which opens anew.
    pub(super) fn node_at(&self, path: &[u8]) -> Option<usize> {
        self.nodes.iter().position(|n| {
            n.used
                && !n.orphan
                && (!n.broken || cfg!(feature = "break-datafs-broken-open"))
                && n.path.get() == path
        })
    }

    /// Whether a description holds `path` or something under it, except a file that the rename or
    /// the unlink of that very path handles (`Server::run`).
    fn dir_in_use(&self, path: &[u8]) -> bool {
        if cfg!(feature = "break-datafs-busy") {
            return false;
        }
        self.nodes
            .iter()
            .any(|n| n.used && !n.orphan && !n.broken && within(n.path.get(), path))
            || self.descriptions.iter().enumerate().any(|(di, d)| {
                d.used
                    && !d.empty
                    && d.kind == Kind::Directory
                    && within(self.dir_path(di).get(), path)
            })
    }

    /// The open file `ni` is synced (what the descriptions wrote reaches the volume; a failure
    /// here leaves the node as it was), closed, moved by the volume to `to` and opened again there.
    /// When the move happened the call is Ok and the node has its new path, whether or not it could
    /// be opened again: if it could not, it is broken and answers IO. A file that grows is neither synced nor
    /// closed: its handle follows the name, and the volume keeps the old size under it. With `home`, the file carries
    /// a mark (the `token` and the home name) from before the move, for the recovery at the next
    /// mount (`recover_orphans`).
    fn move_node<D: Device>(
        &mut self,
        fs: &mut Fs<'_, D>,
        ni: usize,
        to: &[u8],
        home: Option<(u64, &[u8])>,
    ) -> Res<()> {
        let node = self.nodes[ni];
        if node.broken {
            return Err(p::code(p::IO));
        }
        // A file that grows keeps its handle: a sync, or a close, would commit the size it has by now.
        if node.grow.is_some() && !cfg!(feature = "break-grow-move-syncs") {
            if !cfg!(feature = "break-generation-move") {
                self.invalidate(ni);
            }
            let moved = Self::rename_marked(fs, node.path.get(), to, home);
            if moved.is_ok() {
                let n = &mut self.nodes[ni];
                n.path.set(to);
                n.orphan = hidden(to);
            }
            // The entry left the handle with the first commit of the move, also when a later one
            // failed: it is looked up again under the name the file has now.
            #[cfg(test)]
            let lost = self.fail_reopen;
            #[cfg(not(test))]
            let lost = false;
            if (lost
                || fs
                    .attach(File(node.slot), self.nodes[ni].path.get())
                    .is_err())
                && !cfg!(feature = "break-grow-attach-kept")
            {
                self.grow_lose(fs, ni);
            }
            return volume(moved);
        }
        // littlefs drops a file at close even when the sync inside it fails, so sync first.
        if let Err(e) = volume(fs.sync(File(node.slot))) {
            // As in `sync_node`: a copy that stopped left the offset inside the tail.
            if !cfg!(feature = "break-datafs-move-keeps-at") {
                self.nodes[ni].at = None;
            }
            return Err(e);
        }
        self.nodes[ni].unsynced = false;
        self.tail_done(ni);
        // The attribute follows the name: the time of the writes goes in before the move.
        let _ = self.write_times(fs, ni);
        if !cfg!(feature = "break-generation-move") {
            self.invalidate(ni);
        }
        self.nodes[ni].broken = true;
        volume(fs.close(File(node.slot)))?;
        let moved = Self::rename_marked(fs, node.path.get(), to, home);
        let n = &mut self.nodes[ni];
        if moved.is_ok() {
            n.path.set(to);
            n.orphan = hidden(to);
        }
        #[cfg(test)]
        let reopened = if self.fail_reopen {
            Err(Error::Io)
        } else {
            fs.open(self.nodes[ni].path.get(), Open::READ_WRITE)
        };
        #[cfg(not(test))]
        let reopened = fs.open(n.path.get(), Open::READ_WRITE);
        let n = &mut self.nodes[ni];
        match reopened {
            Ok(file) => {
                n.slot = file.0;
                n.broken = false;
                n.at = None;
            }
            Err(e) if moved.is_err() => return Err(status_of(e)),
            Err(_) => {}
        }
        volume(moved)
    }

    /// Renames the file at `from` to `to`, with the mark of its home (`move_node`) set before it.
    fn rename_marked<D: Device>(
        fs: &mut Fs<'_, D>,
        from: &[u8],
        to: &[u8],
        home: Option<(u64, &[u8])>,
    ) -> Result<(), Error> {
        if let Some((token, home)) = home {
            let mut mark = [0u8; 8 + MAX_PATH];
            mark[..8].copy_from_slice(&token.to_le_bytes());
            mark[8..8 + home.len()].copy_from_slice(home);
            fs.setattr(from, ATTR_HOME, &mark[..8 + home.len()])?;
        }
        fs.rename(from, to)
    }

    /// A token for a new orphan: the epoch of the instance and a count, which no earlier instance
    /// of the volume has used.
    fn next_token(&mut self) -> u64 {
        self.orphan_seq = self.orphan_seq.wrapping_add(1);
        (u64::from(self.epoch) << 32) | u64::from(self.orphan_seq)
    }

    /// Makes the hidden directory of the orphans when the volume has none and counts it among the
    /// directories (the count of the mount was made before it existed).
    pub fn make_orphans<D: Device>(&mut self, fs: &mut Fs<'_, D>) -> Result<(), Error> {
        match fs.mkdir(ORPHANS) {
            Ok(()) => {
                self.dirs_changed(1);
                Ok(())
            }
            Err(Error::Exists) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// The open file `ni` leaves the tree and stays readable and writable for its descriptions. With
    /// `home`, a rename is replacing it there: the mark lets a mount put it back.
    fn orphan<D: Device>(&mut self, fs: &mut Fs<'_, D>, ni: usize, home: Option<&[u8]>) -> Res<()> {
        let token = self.next_token();
        let (path, len) = orphan_path(token);
        let mark = home.map(|h| (token, h));
        match self.move_node(fs, ni, &path[..len], mark) {
            // The directory is made at the mount; a volume that lost it gets it again here.
            Err(Status::Unknown(p::NO_ENTRY)) => {
                match fs.mkdir(ORPHANS) {
                    Ok(()) => self.dirs_changed(1),
                    Err(Error::Exists) => {}
                    Err(e) => return Err(status_of(e)),
                }
                self.move_node(fs, ni, &path[..len], mark)
            }
            other => other,
        }
    }

    /// Seeks the open file of `ni` to `pos` unless it is there.
    fn place<D: Device>(&mut self, fs: &mut Fs<'_, D>, ni: usize, pos: u32) -> Res<File> {
        let n = &mut self.nodes[ni];
        if n.broken {
            return Err(p::code(p::IO));
        }
        if let Some(e) = n.tail_err.take() {
            n.at = None;
            return Err(status_of(e));
        }
        let file = File(n.slot);
        if n.at != Some(pos) {
            n.at = None;
            let pos = i32::try_from(pos).map_err(|_| p::code(p::TOO_BIG))?;
            volume(fs.seek(file, pos, Whence::Set))?;
            n.at = Some(pos as u32);
        }
        Ok(file)
    }

    /// The reply to `request` (its header and body) from the session `owner`: the status first. The
    /// reply is whole in the returned writer. `aux` is the label the service made for the call: the
    /// new session of CLONE, the pass of EXPORT, the pass the handle of ADOPT names (0 for the rest).
    pub fn handle<D: Device>(
        &mut self,
        fs: &mut Fs<'_, D>,
        owner: u64,
        aux: u64,
        request: &[u8],
    ) -> Writer {
        self.handle_with(fs, owner, aux, request, Cell::Absent)
    }

    /// `handle` for a request that may name a cell of the session's window: `cell` is the memory of
    /// that cell for the job (the worker maps it, see `Cell`), `Absent` when the request names none.
    pub fn handle_with<D: Device>(
        &mut self,
        fs: &mut Fs<'_, D>,
        owner: u64,
        aux: u64,
        request: &[u8],
        cell: Cell<'_>,
    ) -> Writer {
        #[cfg(feature = "read-cost")]
        let cost_whole = crate::cost::now();
        #[cfg(feature = "read-cost")]
        crate::cost::mark();
        let mut w = Writer::new();
        let done = w
            .u32(0)
            .and_then(|()| self.run(fs, owner, aux, request, cell, &mut w));
        // The job ran: the tables of its walks serve no other.
        self.deep.in_hand = false;
        #[cfg(feature = "read-cost")]
        crate::cost::add(crate::cost::WHOLE, cost_whole);
        match done {
            Ok(()) => w,
            Err(status) => {
                let code = status.code();
                if code == p::WALKING {
                    self.note_walking(fs);
                }
                let mut w = Writer::new();
                let _ = w.u32(code);
                w
            }
        }
    }

    fn run<D: Device>(
        &mut self,
        fs: &mut Fs<'_, D>,
        owner: u64,
        aux: u64,
        request: &[u8],
        cell: Cell<'_>,
        w: &mut Writer,
    ) -> Res<()> {
        let mut r = Reader::new(request);
        let header = Header::read(&mut r)?;
        if header.version != p::VERSION {
            return Err(Status::BadVersion);
        }
        let method = Method::from_number(header.method).ok_or(Status::UnknownMethod)?;
        // The channels (rule 15): the root takes SESSION and VERIFY_SESSION, which the worker
        // answers (it holds their handle and asks the process service), and a session takes neither.
        if p::is_root(owner) {
            return Err(p::code(if method.is_root_method() {
                p::INVALID
            } else {
                p::IS_ROOT
            }));
        }
        if method.is_root_method() {
            return Err(p::code(p::IS_ROOT));
        }
        if self.refused || !fs.is_mounted() {
            return Err(p::code(p::NOT_READY));
        }
        // The volume is walked (the stop before was not clean): a change waits for the end of the
        // walk, since one between two steps could move a block into the part already walked. The
        // layer asks again after a pause, with no window.
        if self.walking
            && changes_tree(request)
            && !cfg!(feature = "break-datafs-walking-unanswered")
        {
            self.lease_waits_for_walk(fs, owner, request);
            return Err(p::code(p::WALKING));
        }
        let si = self.session(owner)?;
        // Rules 1 and 2: the identity of the session, and the requests an unbound one may make.
        let who = self.sessions[si].binding.caller();
        if binding::needs_binding(method) && who.is_none() {
            return Err(p::code(p::NOT_BOUND));
        }
        // An unbound session has no identity: the methods it may make read none, and a change that
        // made one read it would see nobody, never the superuser.
        let caller = who.unwrap_or(Caller::NOBODY);
        let native = self.sessions[si].binding == Binding::Service;
        // The window of the allocator holds too few free blocks and a walk could find some: the walk
        // beside the changes starts (it runs a step between the jobs) and the request is asked
        // again. The reads go on. Inside the reserve only the writes that grow a file or make a
        // name wait (the service's own, such as the layer service's COMPOSITION, and the removals,
        // renames and attribute changes use it, so that a nearly full volume can give space back);
        // those wait only when the window holds nothing at all.
        if (needs_blocks(request) || changes_tree(request))
            && self.window_blocked(fs, grows(request) && !native)
        {
            self.begin_note = ("gate", fs.walk_gain(), fs.window_free(), 0);
            // A part of a call that holds a lease keeps it through the wait, and the tail of its
            // file is copied so that the walk can begin (issue 1049).
            self.lease_waits_for_walk(fs, owner, request);
            self.begin_live_walk(fs);
            return Err(p::code(p::WALKING));
        }
        // A rename after the walk has restarted its pass twice for renames waits for its end. An
        // OPEN_INTO with a name renames as well.
        let renames = method == Method::Rename
            || method == Method::OpenInto
                && !cfg!(feature = "break-datafs-into-unbraked")
                && names_as_it_fills(request);
        if renames && fs.walk_rename_blocked() {
            return Err(p::code(p::WALKING));
        }
        let mut path = [0u8; MAX_PATH];
        match method {
            Method::Open => {
                let (flags, mode, raw) = p::read_open(r)?;
                let n = canonical(raw, &mut path)?;
                visible(&path[..n], native)?;
                self.do_open(
                    fs,
                    si,
                    &caller,
                    native,
                    (flags, mode, None),
                    None,
                    &path[..n],
                    w,
                )
            }
            Method::Empty => {
                r.finish()?;
                self.make_place(si, native, w)
            }
            Method::DropEmpty => {
                r.finish()?;
                let mut closed = 0;
                for di in 0..DESCRIPTIONS {
                    if self.sessions[si].held.has(di) && self.descriptions[di].empty {
                        let _ = self.unhold(fs, si, di);
                        closed += 1;
                    }
                }
                self.unbind(owner);
                w.u32(closed)
            }
            Method::OpenInto => {
                let into = p::read_open_into(r)?;
                if !native {
                    return Err(p::code(p::PERMISSION));
                }
                if into.flags & (p::DIRECTORY | p::FOR_PROGRAM) != 0 {
                    return Err(p::code(p::INVALID));
                }
                let n = canonical(into.path, &mut path)?;
                visible(&path[..n], native)?;
                let (owner, di) = self.place_of(into.handle)?;
                match self.sessions[owner].binding {
                    Binding::Bound(v) => {
                        if v.pid != into.pid && !cfg!(feature = "break-datafs-place-pid") {
                            return Err(bad_handle());
                        }
                    }
                    // A file of a session that nobody bound would be counted for the unnamed,
                    // whose part all such sessions have together (#1847).
                    Binding::Unbound if !cfg!(feature = "break-datafs-place-unbound") => {
                        return Err(p::code(p::PLACE_LAPSED));
                    }
                    Binding::Unbound => {}
                    Binding::Service => return Err(bad_handle()),
                }
                let mut name = [0u8; MAX_PATH];
                let named = match into.name {
                    b"" => 0,
                    raw => {
                        let m = canonical(raw, &mut name)?;
                        visible(&name[..m], native)?;
                        m
                    }
                };
                // The name is a new one: the job waits for no tail of a file that the name would
                // replace (`Server::wants`). It is looked for once, here, and the rename takes
                // what was found: no other request runs between the two. The open below may change
                // the times and the pair of the name's directory; the rename reads neither from
                // here. With `path` equal to the name the open may make it, and a rename of a
                // name to itself does nothing.
                let taken = match named {
                    0 => None,
                    m => Some(self.lookup(fs, &caller, false, &name[..m])?),
                };
                if !cfg!(feature = "break-datafs-into-replaces")
                    && taken.as_ref().is_some_and(|found| found.last.is_some())
                {
                    return Err(p::code(p::EXISTS));
                }
                self.do_open(
                    fs,
                    owner,
                    &caller,
                    false,
                    (into.flags, into.mode, None),
                    Some(di),
                    &path[..n],
                    w,
                )?;
                if named == 0 || cfg!(feature = "break-datafs-into-unnamed") {
                    return Ok(());
                }
                // A name that is refused leaves the place filled, and its holder closes it.
                self.do_rename(
                    fs,
                    &caller,
                    native,
                    &path[..n],
                    &name[..named],
                    false,
                    taken,
                )
            }
            Method::Close => {
                let di = self.find_any(si, r.u32()?)?;
                r.finish()?;
                let closed = volume(self.unhold(fs, si, di));
                if cfg!(feature = "break-datafs-close-answer") {
                    return Ok(());
                }
                closed
            }
            Method::Generation => {
                let di = self.find(si, r.u32()?)?;
                r.finish()?;
                let d = self.descriptions[di];
                if d.kind != Kind::File || !d.read {
                    return Err(bad_handle());
                }
                let ni = usize::from(d.object);
                let stamp = self
                    .generations
                    .and_then(|page| page.stamp(ni))
                    .ok_or(p::code(p::INVALID))?;
                w.u32(ni as u32)?;
                w.u64(stamp)?;
                w.u64(self.size_of(fs, ni)?)
            }
            Method::Read => {
                let di = self.find(si, r.u32()?)?;
                let count = (r.u32()? as usize).min(p::MAX_READ);
                r.finish()?;
                let pos = self.descriptions[di].pos;
                let n = self.read_at(fs, di, pos, count, w)?;
                self.descriptions[di].pos = pos + n as u32;
                Ok(())
            }
            Method::Pread => {
                let di = self.find(si, r.u32()?)?;
                let count = (r.u32()? as usize).min(p::MAX_READ);
                let offset = r.u64()?;
                r.finish()?;
                let offset = u32::try_from(offset)
                    .ok()
                    .filter(|&o| o <= i32::MAX as u32)
                    .ok_or_else(|| p::code(p::TOO_BIG))?;
                self.read_at(fs, di, offset, count, w).map(drop)
            }
            Method::Write => {
                let di = self.find(si, r.u32()?)?;
                let data = r.bytes(r.left())?;
                let pos = self.descriptions[di].pos;
                let append = self.descriptions[di].append;
                let (at, n) = self.write_at(
                    fs,
                    di,
                    &caller,
                    pos,
                    append,
                    data,
                    self.descriptions[di].sync,
                )?;
                self.descriptions[di].pos = at + n as u32;
                w.u32(n as u32)
            }
            Method::Pwrite => {
                let di = self.find(si, r.u32()?)?;
                let offset = r.u64()?;
                let data = r.bytes(r.left())?;
                let offset = u32::try_from(offset)
                    .ok()
                    .filter(|&o| o <= i32::MAX as u32)
                    .ok_or_else(|| p::code(p::TOO_BIG))?;
                let (_, n) = self.write_at(
                    fs,
                    di,
                    &caller,
                    offset,
                    false,
                    data,
                    self.descriptions[di].sync,
                )?;
                w.u32(n as u32)
            }
            Method::ReadInto | Method::PreadInto | Method::WriteFrom | Method::PwriteFrom => {
                let part = p::read_part(method, r)?;
                #[cfg(feature = "read-cost")]
                crate::cost::lap(crate::cost::ROUTE);
                self.run_part(fs, si, &caller, method, &part, cell, w)
            }
            // WINDOW carries a handle and RELEASE a lease; the worker takes the handle (see
            // `set_window`), and no lease exists yet, so a lease number is one the service
            // never gave.
            Method::Window => Err(p::code(p::INVALID)),
            Method::Release => {
                let number = p::read_release(r)?;
                match self.lease_lookup(number) {
                    lease::Number::Stale => Err(p::code(p::STALE)),
                    lease::Number::Never => Err(bad_handle()),
                    // A lease that lapsed or ended is over: releasing it again changes nothing.
                    lease::Number::Ended => Ok(()),
                    lease::Number::Live(slot) if self.leases[slot].owner == owner => {
                        self.lease_end(fs, slot);
                        Ok(())
                    }
                    lease::Number::Live(_) => Err(bad_handle()),
                }
            }
            Method::OpenNumbered => {
                // Only a native client names the number of a file: the layered file service.
                if !p::is_service(owner) {
                    return Err(p::code(p::PERMISSION));
                }
                let (flags, mode, ino, raw) = p::read_open_numbered(r)?;
                // The deliberate break `break-datafs-numbered-any`: only the numbers of the
                // counter of the layered file service (bit 62) are taken, and those of the lower set are refused.
                if cfg!(feature = "break-datafs-numbered-any") && ino & p::INO_NUMBERED == 0 {
                    return Err(p::code(p::INVALID));
                }
                let n = canonical(raw, &mut path)?;
                visible(&path[..n], native)?;
                self.do_open(
                    fs,
                    si,
                    &caller,
                    true,
                    (flags, mode, Some(ino)),
                    None,
                    &path[..n],
                    w,
                )
            }
            Method::Seek => {
                let di = self.find(si, r.u32()?)?;
                let offset = r.u64()? as i64;
                let whence = r.u32()?;
                r.finish()?;
                let d = self.descriptions[di];
                if d.kind != Kind::File {
                    return Err(p::code(p::IS_DIRECTORY));
                }
                let base = match whence {
                    p::SEEK_SET => 0,
                    p::SEEK_CUR => i64::from(d.pos),
                    p::SEEK_END => self.size_of(fs, usize::from(d.object))? as i64,
                    _ => return Err(p::code(p::INVALID)),
                };
                let at = base
                    .checked_add(offset)
                    .filter(|&at| at >= 0)
                    .ok_or_else(|| p::code(p::INVALID))?;
                let at = u32::try_from(at)
                    .ok()
                    .filter(|&a| a <= i32::MAX as u32)
                    .ok_or_else(|| p::code(p::TOO_BIG))?;
                self.descriptions[di].pos = at;
                w.u64(u64::from(at))
            }
            Method::Fsync => {
                let di = self.find(si, r.u32()?)?;
                r.finish()?;
                let d = self.descriptions[di];
                match d.kind {
                    Kind::File => self.sync_node(fs, usize::from(d.object)),
                    // Every change of a directory is durable when it returns.
                    Kind::Directory => Ok(()),
                }
            }
            Method::Truncate => {
                let di = self.find(si, r.u32()?)?;
                let size = r.u64()?;
                r.finish()?;
                let d = self.descriptions[di];
                if d.kind != Kind::File {
                    return Err(bad_handle());
                }
                if !d.write {
                    return Err(bad_handle());
                }
                let ni = usize::from(d.object);
                let current = self.size_of(fs, ni)?;
                // The limit is for a file that grows past it: a file already larger may be made
                // smaller (the check of `inode_newsize_ok` of Linux, XSH `ftruncate()`).
                if size > current && size > caller.fsize_limit {
                    return Err(p::code(p::FILE_SIZE_LIMIT));
                }
                if size > p::FILE_MAX {
                    return Err(p::code(p::TOO_BIG));
                }
                if size > current {
                    // Growing is blocks: the reserve and the room apply as to a write.
                    let room = self.room_bytes(fs, &caller)?;
                    if size - current > room {
                        // As in a write: a walk that could find the room runs beside the changes
                        // and the call is asked again; none that could is NO_SPACE.
                        let walks = self.walk_for(fs, blocks_of(size - current - room))?;
                        return Err(p::code(if walks { p::WALKING } else { p::NO_SPACE }));
                    }
                }
                if self.nodes[ni].broken {
                    return Err(p::code(p::IO));
                }
                if let Some(e) = self.nodes[ni].tail_err.take() {
                    self.nodes[ni].at = None;
                    return Err(status_of(e));
                }
                let file = File(self.nodes[ni].slot);
                self.nodes[ni].at = None;
                if !cfg!(any(
                    feature = "break-generation-truncate",
                    feature = "break-generation-truncate-error"
                )) {
                    self.invalidate(ni);
                }
                self.mark_unsynced(ni);
                volume(fs.truncate(file, size as u32))?;
                #[cfg(feature = "break-generation-truncate-error")]
                self.invalidate(ni);
                self.tail_done(ni);
                self.nodes[ni].wrote = true;
                self.nodes[ni].wrote_at = self.now;
                Ok(())
            }
            Method::Stat => {
                let n = canonical(r.bytes(r.left())?, &mut path)?;
                visible(&path[..n], native)?;
                let found = self.lookup(fs, &caller, false, &path[..n])?;
                let (info, entry) = found.last.ok_or_else(|| p::code(p::NO_ENTRY))?;
                let mut attr = entry.attr;
                let size = match self.node_at(&path[..n]) {
                    Some(ni) => {
                        // The write time of a file written and still unsynced shows at once (XBD 4.12).
                        self.overlay_pending(ni, &mut attr);
                        self.size_of(fs, ni)? as u32
                    }
                    None => info.size,
                };
                stat_record(info.kind, size, &attr, 1).write(w)
            }
            Method::Fstat => {
                let di = self.find(si, r.u32()?)?;
                r.finish()?;
                let d = self.descriptions[di];
                match d.kind {
                    Kind::File => {
                        let ni = usize::from(d.object);
                        let size = self.size_of(fs, ni)?;
                        let node_path = self.nodes[ni].path;
                        let entry = entry_of(fs, node_path.get(), Kind::File)?;
                        let mut attr = entry.attr;
                        self.overlay_pending(ni, &mut attr);
                        let nlink = u32::from(!self.nodes[ni].orphan);
                        stat_record(Kind::File, size as u32, &attr, nlink).write(w)
                    }
                    Kind::Directory => {
                        let dir_path = self.dir_path(di);
                        let entry = entry_of(fs, dir_path.get(), Kind::Directory)?;
                        stat_record(Kind::Directory, 0, &entry.attr, 1).write(w)
                    }
                }
            }
            Method::Mkdir => {
                let (mode, raw) = p::read_mode_path(r)?;
                let n = canonical(raw, &mut path)?;
                visible(&path[..n], native)?;
                self.do_mkdir(fs, &caller, mode, None, &path[..n])
            }
            Method::MkdirNumbered => {
                // Only a native client names the number of a directory: the layered file service.
                if !p::is_service(owner) {
                    return Err(p::code(p::PERMISSION));
                }
                let (mode, ino, raw) = p::read_mkdir_numbered(r)?;
                if cfg!(feature = "break-datafs-numbered-any") && ino & p::INO_NUMBERED == 0 {
                    return Err(p::code(p::INVALID));
                }
                let n = canonical(raw, &mut path)?;
                visible(&path[..n], native)?;
                self.do_mkdir(fs, &caller, mode, Some(ino), &path[..n])
            }
            Method::Writers => {
                // Only a native client asks: the layered file service, before it freezes a layer.
                // The deliberate break `break-datafs-writers-any` answers every session.
                if !p::is_service(owner) && !cfg!(feature = "break-datafs-writers-any") {
                    return Err(p::code(p::PERMISSION));
                }
                let n = canonical(r.bytes(r.left())?, &mut path)?;
                w.u32(self.writers_under(&path[..n]))
            }
            Method::ReadOnly => {
                if !p::is_service(owner) {
                    return Err(p::code(p::PERMISSION));
                }
                let n = canonical(r.bytes(r.left())?, &mut path)?;
                self.keep_read_only(&path[..n])
            }
            // The wait for the end of a walk is the request thread's (it brings a handle).
            // The request thread answers STATS with no job.
            Method::Wait | Method::Stats | Method::Lend => Err(p::code(p::INVALID)),
            Method::ReadWrite => {
                // The deliberate break `break-datafs-read-write-ignored` answers 0 and keeps the
                // path.
                if !p::is_service(owner) {
                    return Err(p::code(p::PERMISSION));
                }
                let n = canonical(r.bytes(r.left())?, &mut path)?;
                if !cfg!(feature = "break-datafs-read-write-ignored") {
                    self.forget_read_only(&path[..n]);
                }
                Ok(())
            }
            Method::Unlink | Method::Rmdir => {
                let raw = r.bytes(r.left())?;
                let n = canonical(raw, &mut path)?;
                visible(&path[..n], native)?;
                self.do_remove(
                    fs,
                    &caller,
                    method == Method::Rmdir,
                    &path[..n],
                    raw.ends_with(b"/"),
                )
            }
            Method::Rename => {
                let (from, to) = p::read_rename(r)?;
                let mut other = [0u8; MAX_PATH];
                let n = canonical(from, &mut path)?;
                let m = canonical(to, &mut other)?;
                self.do_rename(
                    fs,
                    &caller,
                    native,
                    &path[..n],
                    &other[..m],
                    from.ends_with(b"/") || to.ends_with(b"/"),
                    None,
                )
            }
            Method::Readdir => {
                let di = self.find(si, r.u32()?)?;
                r.finish()?;
                self.do_readdir(fs, di, native, false, w)
            }
            Method::ReaddirAttr => {
                // Only a native client lists with the attributes: the layered file service.
                if !p::is_service(owner) {
                    return Err(p::code(p::PERMISSION));
                }
                let di = self.find(si, r.u32()?)?;
                r.finish()?;
                self.do_readdir(fs, di, native, true, w)
            }
            Method::Rewind => {
                let di = self.find(si, r.u32()?)?;
                r.finish()?;
                let d = self.descriptions[di];
                if d.kind != Kind::Directory {
                    return Err(p::code(p::NOT_DIRECTORY));
                }
                // A directory opened for search has no listing to start again.
                if d.searched {
                    return Err(bad_handle());
                }
                self.pending[usize::from(d.object)] = None;
                volume(fs.rewinddir(Dir(d.object)))
            }
            Method::Statfs => {
                r.finish()?;
                // From the bits of the allocator's window: no read of the device once the first
                // walk is done (`Fs::free_blocks`), and never more free than there are.
                let free = volume(fs.free_blocks())?;
                w.u64(fs.blocks())?;
                w.u64(free)?;
                w.u64(free.saturating_sub(RESERVE_BLOCKS))?;
                w.u32(p::BLOCK)
            }
            Method::GetFlags => {
                let di = self.find(si, r.u32()?)?;
                r.finish()?;
                let d = self.descriptions[di];
                let mut flags = 0;
                if d.kind == Kind::Directory {
                    flags |= p::DIRECTORY;
                }
                if d.read {
                    flags |= p::READ;
                }
                if d.write {
                    flags |= p::WRITE;
                }
                if d.append {
                    flags |= p::APPEND;
                }
                if d.sync {
                    flags |= p::SYNC;
                }
                w.u32(flags)
            }
            Method::SetFlags => {
                let di = self.find(si, r.u32()?)?;
                let flags = r.u32()?;
                r.finish()?;
                if flags & !p::SET_FLAGS_ALL != 0 || self.descriptions[di].kind != Kind::File {
                    return Err(p::code(p::INVALID));
                }
                self.descriptions[di].append = flags & p::APPEND != 0;
                self.descriptions[di].sync = flags & p::SYNC != 0;
                Ok(())
            }
            Method::Chmod => {
                let (mode, raw) = p::read_mode_path(r)?;
                let n = canonical(raw, &mut path)?;
                visible(&path[..n], native)?;
                self.slash_names_a_directory(fs, &caller, false, &path[..n], raw)?;
                self.change_mode(fs, &caller, true, &path[..n], mode)
            }
            Method::Chown => {
                let (uid, gid, raw) = p::read_chown(r)?;
                let n = canonical(raw, &mut path)?;
                visible(&path[..n], native)?;
                self.slash_names_a_directory(fs, &caller, false, &path[..n], raw)?;
                self.change_owner(fs, &caller, true, &path[..n], uid, gid)
            }
            Method::Utimens => {
                let (atime, mtime, raw) = p::read_utimens(r)?;
                let n = canonical(raw, &mut path)?;
                visible(&path[..n], native)?;
                self.slash_names_a_directory(fs, &caller, false, &path[..n], raw)?;
                self.change_times(fs, &caller, true, &path[..n], atime, mtime)
            }
            Method::Fchmod => {
                let di = self.find(si, r.u32()?)?;
                let mode = p::read_fchmod(r)?;
                let at = self.path_of(di)?;
                self.check_not_read_only(at.get())?;
                self.change_mode(fs, &caller, false, at.get(), mode)
            }
            Method::Fchown => {
                let di = self.find(si, r.u32()?)?;
                let (uid, gid) = p::read_fchown(r)?;
                let at = self.path_of(di)?;
                self.check_not_read_only(at.get())?;
                self.change_owner(fs, &caller, false, at.get(), uid, gid)
            }
            Method::Futimens => {
                let di = self.find(si, r.u32()?)?;
                let (atime, mtime) = p::read_futimens(r)?;
                let at = self.path_of(di)?;
                self.check_not_read_only(at.get())?;
                self.change_times(fs, &caller, false, at.get(), atime, mtime)
            }
            Method::Access => {
                let (bits, flags, raw) = p::read_access(r)?;
                let n = canonical(raw, &mut path)?;
                visible(&path[..n], native)?;
                self.slash_names_a_directory(
                    fs,
                    &caller,
                    flags & p::ACCESS_REAL != 0,
                    &path[..n],
                    raw,
                )?;
                let real = flags & p::ACCESS_REAL != 0;
                let found = self.lookup(fs, &caller, real, &path[..n])?;
                let (info, entry) = found.last.ok_or_else(|| p::code(p::NO_ENTRY))?;
                if bits == 0 {
                    return Ok(());
                }
                perm::access(
                    caller.ids,
                    caller.groups(),
                    &entry.attr.perm(info.kind),
                    bits,
                    real,
                )
                .map_err(denied)
            }
            Method::Where => {
                let di = self.find(si, r.u32()?)?;
                r.finish()?;
                let d = self.descriptions[di];
                if d.kind == Kind::File && self.nodes[usize::from(d.object)].orphan {
                    return Err(p::code(p::NO_ENTRY));
                }
                let at = self.path_of(di)?;
                w.bytes(at.get())
            }
            // BIND, SESSION and VERIFY_SESSION carry a handle of the call and a vouching of the
            // process service, which the worker does (`Server::bind`, `Server::bind_new`).
            Method::Bind | Method::Session | Method::VerifySession => Err(p::code(p::INVALID)),
            Method::Clone => {
                let count = r.u32()?;
                let mut handles = [0; CLONE_MAX];
                let count = p::read_handles(r, count, &mut handles)?;
                if count == 0 {
                    return Err(p::code(p::INVALID));
                }
                let mask = self.mask_of(si, &handles[..count])?;
                if aux == 0 || self.sessions.iter().any(|s| s.used && s.label == aux) {
                    return Err(p::code(p::INVALID));
                }
                // A client of init and its clones have a few sessions alive at once. The processes,
                // whose logins are one tree or many, count by their real user ID.
                let root = self.sessions[si].root;
                let user = self.clone_user(si);
                let room = match root {
                    Root::Label(_) => self.tree_sessions(root) < ROOT_CLONES,
                    Root::Expense(_) => self.has_room(user),
                };
                if !room {
                    return Err(p::code(p::TOO_MANY_OPEN));
                }
                let ci = self.free_session()?;
                self.birth_seq = self.birth_seq.wrapping_add(1).max(1);
                // A clone inherits neither the mark nor the identity: the child binds its own session.
                self.sessions[ci] = Session {
                    used: true,
                    label: aux,
                    held: mask,
                    binding: self.clone_binding(),
                    parent: owner,
                    birth: self.birth_seq,
                    root,
                    user,
                    window: false,
                };
                self.add_refs(mask);
                w.u32((ci as u32 + 1) | (u32::from(self.birth_seq) << 16))
            }
            Method::CloneMore => {
                let birth = r.u32()?;
                let count = r.u32()?;
                let mut handles = [0; CLONE_MAX];
                let count = p::read_handles(r, count, &mut handles)?;
                if count == 0 {
                    return Err(p::code(p::INVALID));
                }
                let mask = self.mask_of(si, &handles[..count])?;
                let ci = ((birth & 0xFFFF) as usize)
                    .checked_sub(1)
                    .filter(|&i| i < SESSIONS)
                    .ok_or_else(bad_handle)?;
                let child = self.sessions[ci];
                if !child.used
                    || child.birth == 0
                    || u32::from(child.birth) != birth >> 16
                    || child.parent != owner
                {
                    return Err(bad_handle());
                }
                let fresh = mask.without(child.held);
                if child.held.union(mask).count() > HELD_MAX {
                    return Err(p::code(p::TOO_MANY_OPEN));
                }
                self.sessions[ci].held = child.held.union(mask);
                self.add_refs(fresh);
                Ok(())
            }
            Method::Export => {
                let di = self.find(si, r.u32()?)?;
                r.finish()?;
                if aux == 0 || self.passes.iter().any(|p| p.used && p.label == aux) {
                    return Err(p::code(p::INVALID));
                }
                let root = self.sessions[si].root;
                let mine = self
                    .passes
                    .iter()
                    .filter(|p| p.used && p.owner == root)
                    .count();
                if mine >= PASSES_MAX {
                    return Err(p::code(p::TOO_MANY_OPEN));
                }
                let free = self
                    .passes
                    .iter()
                    .position(|p| !p.used)
                    .ok_or_else(|| p::code(p::TABLE_FULL))?;
                self.passes[free] = Pass {
                    used: true,
                    label: aux,
                    owner: root,
                    description: di as u8,
                };
                self.descriptions[di].refs += 1;
                Ok(())
            }
            Method::Adopt => {
                r.finish()?;
                let pi = self
                    .passes
                    .iter()
                    .position(|p| p.used && p.label == aux && aux != 0)
                    .ok_or_else(bad_handle)?;
                let di = usize::from(self.passes[pi].description);
                // A session at its limit leaves the pass unspent, and the caller keeps it.
                self.may_hold(si, di)?;
                // A description opened for a program counts for the session that takes it.
                let d = self.descriptions[di];
                if d.passing {
                    let user = self.clone_user(si);
                    if !self.may_charge(user, Some(di), d.kind, Some(d.object), d.searched) {
                        return Err(p::code(p::TABLE_FULL));
                    }
                    self.descriptions[di].user = user;
                    self.descriptions[di].passing = false;
                }
                self.passes[pi].used = false;
                if self.sessions[si].held.has(di) {
                    // The session has it: the reference of the pass goes.
                    let _ = self.deref(fs, di);
                } else {
                    // The reference of the pass becomes the session's.
                    self.sessions[si].held.insert(di);
                }
                w.u32(self.handle_of(di))?;
                w.u32(kind_word(self.descriptions[di].kind))
            }
        }
    }

    /// READ_ONLY: `path` joins the directories whose files a description may not change.
    fn keep_read_only(&mut self, path: &[u8]) -> Res<()> {
        if self.read_only[..self.read_only_len]
            .iter()
            .any(|k| k.get() == path)
        {
            return Ok(());
        }
        if self.read_only_len == READ_ONLY_MAX {
            return Err(p::code(p::TABLE_FULL));
        }
        self.read_only[self.read_only_len].set(path);
        self.read_only_len += 1;
        Ok(())
    }

    /// READ_WRITE: `path` leaves the table; the paths after it move up.
    fn forget_read_only(&mut self, path: &[u8]) {
        let Some(at) = self.read_only[..self.read_only_len]
            .iter()
            .position(|k| k.get() == path)
        else {
            return;
        };
        for i in at..self.read_only_len - 1 {
            let next = self.read_only[i + 1];
            self.read_only[i] = next;
        }
        self.read_only_len -= 1;
        self.read_only[self.read_only_len] = PathBuf::EMPTY;
    }

    fn check_not_read_only(&self, path: &[u8]) -> Res<()> {
        if self.read_only[..self.read_only_len]
            .iter()
            .any(|k| within(path, k.get()))
        {
            return Err(p::code(p::READ_ONLY));
        }
        Ok(())
    }

    /// The descriptions open for writing whose file is at `prefix` or under it. The files that
    /// are unlinked and still open (under `ORPHANS`) are not counted.
    fn writers_under(&self, prefix: &[u8]) -> u32 {
        self.descriptions
            .iter()
            .filter(|d| d.used && d.kind == Kind::File && d.write)
            .filter(|d| {
                let node = &self.nodes[usize::from(d.object)];
                !node.orphan && !hidden(node.path.get()) && within(node.path.get(), prefix)
            })
            .count() as u32
    }

    /// The bits of the descriptions the handles name, all held by `si`.
    fn mask_of(&self, si: usize, handles: &[u32]) -> Res<Mask> {
        let mut mask = Mask::EMPTY;
        for &h in handles {
            mask.insert(self.find(si, h)?);
        }
        Ok(mask)
    }

    fn add_refs(&mut self, mask: Mask) {
        for di in 0..DESCRIPTIONS {
            if mask.has(di) {
                self.descriptions[di].refs += 1;
            }
        }
    }

    /// The path a description is at: its file's current path, or its directory's. The name of a
    /// broken file may be another file's by now.
    fn path_of(&self, di: usize) -> Res<PathBuf> {
        let d = self.descriptions[di];
        Ok(match d.kind {
            Kind::File if self.nodes[usize::from(d.object)].broken => return Err(p::code(p::IO)),
            Kind::File => self.nodes[usize::from(d.object)].path,
            Kind::Directory => self.dir_path(di),
        })
    }

    /// The path of the directory description `di`: from its place of the volume, or the path a
    /// description opened for search keeps.
    fn dir_path(&self, di: usize) -> PathBuf {
        let d = &self.descriptions[di];
        if d.searched {
            self.searches[usize::from(d.object)]
        } else {
            self.dirs[usize::from(d.object)]
        }
    }

    /// The size of a shared file, with what the descriptions wrote and has not been synced.
    fn size_of<D: Device>(&mut self, fs: &mut Fs<'_, D>, ni: usize) -> Res<u64> {
        let n = &self.nodes[ni];
        if n.broken {
            return Err(p::code(p::IO));
        }
        // A file that grows has its old size until the growth ends.
        if let Some(grow) = n.grow.filter(|g| !g.done) {
            return Ok(u64::from(grow.from));
        }
        volume(fs.size(File(n.slot)))
    }

    /// READ and PREAD: up to `count` bytes at `pos` into the reply; the count read.
    fn read_at<D: Device>(
        &mut self,
        fs: &mut Fs<'_, D>,
        di: usize,
        pos: u32,
        count: usize,
        w: &mut Writer,
    ) -> Res<usize> {
        let mut buffer = [0u8; p::MAX_READ];
        let n = self.read_into(fs, di, pos, &mut buffer[..count])?;
        w.u32(n as u32)?;
        w.bytes(&buffer[..n])?;
        Ok(n)
    }

    /// Reads up to `out.len()` bytes at `pos` of the file of description `di` into `out`; the count
    /// read (short only at the end of the file).
    fn read_into<D: Device>(
        &mut self,
        fs: &mut Fs<'_, D>,
        di: usize,
        pos: u32,
        out: &mut [u8],
    ) -> Res<usize> {
        #[cfg(feature = "read-cost")]
        crate::cost::lap(crate::cost::PART);
        let d = self.descriptions[di];
        // A directory read as a file is EISDIR; one opened with no access bits has no READ at all.
        if d.kind != Kind::File {
            return Err(if d.read {
                p::code(p::IS_DIRECTORY)
            } else {
                bad_handle()
            });
        }
        if !d.read {
            return Err(bad_handle());
        }
        let ni = usize::from(d.object);
        let file = self.place(fs, ni, pos)?;
        #[cfg(feature = "read-cost")]
        crate::cost::lap(crate::cost::PLACE);
        self.nodes[ni].at = None;
        let n = volume(fs.read(file, out))?;
        #[cfg(feature = "read-cost")]
        crate::cost::lap(crate::cost::READ);
        self.nodes[ni].at = Some(pos + n as u32);
        Ok(n)
    }

    /// One part of READ_INTO, PREAD_INTO, WRITE_FROM or PWRITE_FROM: the work of READ, PREAD, WRITE
    /// or PWRITE on the bytes of a cell of the session's window, or of the message with `INLINE`.
    /// A part with a cell in a session that gave no window is NO_WINDOW and touches nothing, a lease
    /// included. The first part of a call (`MORE`, lease 0) takes a lease on the file when a limit
    /// allows (else the answer says `UNLEASED` and the part is a call of its own); the next parts
    /// carry its number. A part with the number of a lease that ended or lapsed is not run: the answer
    /// says `LAPSED` and 0 bytes (`lease.rs`). The lease ends with the last part (no `MORE`), a part a limit
    /// stopped, a part that failed, RELEASE, and the end of the session; `SYNC` of the description
    /// runs after the part that ended the call.
    #[allow(clippy::too_many_arguments)]
    fn run_part<D: Device>(
        &mut self,
        fs: &mut Fs<'_, D>,
        si: usize,
        caller: &Caller,
        method: Method,
        part: &p::PartIn<'_>,
        cell: Cell<'_>,
        w: &mut Writer,
    ) -> Res<()> {
        let head = part.part;
        if !part.inline() && !self.sessions[si].window {
            return Err(p::code(p::NO_WINDOW));
        }
        let label = self.sessions[si].label;
        let more = head.flags & p::MORE != 0;
        let writing = matches!(method, Method::WriteFrom | Method::PwriteFrom);
        // The lease the part runs under, or that it found over.
        let (mut held, mut flags): (Option<usize>, u32) = (None, 0);
        if head.lease != 0 {
            match self.lease_lookup(head.lease) {
                lease::Number::Stale => return Err(p::code(p::STALE)),
                lease::Number::Never => return Err(bad_handle()),
                // The lease lapsed or ended: the part is not run, so that a call is never done in
                // pieces with another call's work between them. The answer says `LAPSED` and 0 bytes;
                // the layer returns the sum of the parts done.
                lease::Number::Ended => {
                    let flags = match writing {
                        true => self.after_lapse(fs, si, head.handle),
                        false => p::LAPSED,
                    };
                    return p::write_part_reply(0, flags, 0, &[], w);
                }
                lease::Number::Live(slot) => {
                    if self.leases[slot].owner != label || self.leases[slot].write != writing {
                        return Err(bad_handle());
                    }
                    held = Some(slot);
                    self.lease_client_gap(slot);
                    self.leases[slot].walk_wait = false;
                }
            }
        }
        // A part under a lease names the description of the lease: a CLOSE of it by another thread
        // does not end the call.
        let di = match held {
            Some(slot) => {
                let di = usize::from(self.leases[slot].description);
                if self.handle_of(di) != head.handle {
                    return Err(bad_handle());
                }
                di
            }
            None => self.find(si, head.handle)?,
        };
        let count = head.count as usize;
        let positional = matches!(method, Method::PreadInto | Method::PwriteFrom);
        let offset = if positional {
            Some(
                u32::try_from(head.offset)
                    .ok()
                    .filter(|&o| o <= i32::MAX as u32)
                    .ok_or_else(|| p::code(p::TOO_BIG))?,
            )
        } else {
            None
        };
        // The first part of a call that goes on takes the lease, when the description is a file.
        if held.is_none() && head.lease == 0 && more {
            let d = self.descriptions[di];
            // (The deliberate break `break-datafs-append-end`: an appending call takes no lease.)
            let wanted = d.kind == Kind::File
                && !(cfg!(feature = "break-datafs-append-end") && writing && d.append);
            let taken = wanted
                .then(|| self.lease_take(label, di, usize::from(d.object), writing))
                .flatten();
            match taken {
                Some(number) => held = self.lease_slot(number),
                None => {
                    flags |= p::UNLEASED;
                    self.unleased += 1;
                }
            }
        }
        // Where the part starts, None for an appending write (it starts at the end of the file).
        let start = held.and_then(|slot| {
            let append = writing && offset.is_none() && self.leases[slot].append;
            (!append).then(|| offset.unwrap_or(self.descriptions[di].pos))
        });
        if head.lease != 0
            && let Some(slot) = held
            && !self.lease_goes_on(slot, start)
        {
            let flags = match self.lease_lapse(fs, slot, 0, 0) {
                true => p::LAPSED,
                false => p::LAPSED | p::UNSYNCED,
            };
            return p::write_part_reply(0, flags, 0, &[], w);
        }
        self.part_stranded = false;
        let done = self.part_work(
            fs,
            caller,
            (di, method, offset, more),
            (held, flags),
            part,
            cell,
            w,
        );
        // A part that left bytes in the file has no count the layer could add up.
        let done = match done {
            Err(e) if self.part_stranded && !cfg!(feature = "break-datafs-stranded-unnamed") => {
                // A full volume stays told apart: it is ENOSPC for a call with no earlier part.
                let full =
                    e.code() == p::NO_SPACE && !cfg!(feature = "break-datafs-stranded-space-lost");
                Err(p::code(if full {
                    p::NOT_ON_DISK_NO_SPACE
                } else {
                    p::NOT_ON_DISK
                }))
            }
            done => done,
        };
        // The lease goes on for another gap after a part that leaves more to come, and ends after
        // the last part, after a part that a limit or the end of the file stopped, and after a
        // failure: nobody waits for a call that is over.
        if let Some(slot) = held {
            if let Ok(n) = done {
                self.lease_part_done(slot, n, start);
            }
            match done {
                Ok(n) if more && n == count => self.lease_renew(slot),
                Ok(_) => self.lease_end(fs, slot),
                // A part told WALKING wrote nothing and is sent again after the walk: the call
                // goes on under its lease (issue 1049).
                Err(e) if e.code() == p::WALKING && !cfg!(feature = "break-datafs-lease-walk") => {
                    self.lease_hold_for_walk(fs, slot);
                }
                Err(_) => {
                    // A part that failed with nothing written ends the call: what the parts
                    // before it wrote is made durable now when the call has `SYNC`, since the
                    // layer returns their sum and no later part will. The layer is told a sum
                    // only when that sync succeeded.
                    let mut synced = false;
                    if self.leases[slot].sync && self.leases[slot].write {
                        let ni = usize::from(self.leases[slot].node);
                        // Without the growth made for the part that failed.
                        self.grow_abort(fs, ni);
                        synced = self.sync_node(fs, ni).is_ok();
                    }
                    self.lease_end(fs, slot);
                    // A sum that leaves out bytes that are in the file would have the program
                    // write them again: such a part ends the call with its error.
                    if synced && head.lease != 0 && !self.part_stranded {
                        return p::write_part_reply(0, 0, 0, &[], w);
                    }
                }
            }
        }
        #[cfg(feature = "read-cost")]
        crate::cost::lap(crate::cost::TAIL);
        done.map(drop)
    }

    /// The flags for a write part whose lease ended before it came: `LAPSED`, with `UNSYNCED`
    /// unless the parts of a `SYNC` description are on the disk now.
    fn after_lapse<D: Device>(&mut self, fs: &mut Fs<'_, D>, si: usize, handle: u32) -> u32 {
        let Ok(di) = self.find(si, handle) else {
            return p::LAPSED | p::UNSYNCED;
        };
        let d = self.descriptions[di];
        if d.kind != Kind::File {
            return p::LAPSED;
        }
        // A sync that failed counts whatever `fcntl` made of `SYNC` since.
        let ni = usize::from(d.object);
        if self.nodes[ni].lapse_unsynced || (d.sync && self.sync_node(fs, ni).is_err()) {
            return p::LAPSED | p::UNSYNCED;
        }
        p::LAPSED
    }

    /// The slot a lease number of this instance names.
    fn lease_slot(&self, number: u32) -> Option<usize> {
        match self.lease_lookup(number) {
            lease::Number::Live(slot) => Some(slot),
            _ => None,
        }
    }

    /// The work of one part on the description `di`, and its reply. The count of bytes moved.
    #[allow(clippy::too_many_arguments)]
    fn part_work<D: Device>(
        &mut self,
        fs: &mut Fs<'_, D>,
        caller: &Caller,
        (di, method, offset, more): (usize, Method, Option<u32>, bool),
        (held, flags): (Option<usize>, u32),
        part: &p::PartIn<'_>,
        cell: Cell<'_>,
        w: &mut Writer,
    ) -> Res<usize> {
        let head = part.part;
        let count = head.count as usize;
        // The lease number in the answer is that of a lease still held after the part: found at the end.
        let number_of = |server: &Server, slot: Option<usize>| match slot {
            Some(slot) if more => server.lease_number(slot),
            _ => 0,
        };
        if matches!(method, Method::WriteFrom | Method::PwriteFrom) {
            let data: &[u8] = if part.inline() {
                part.bytes
            } else {
                match cell {
                    Cell::Source(bytes) if bytes.len() == count => bytes,
                    _ => return Err(p::code(p::IO)),
                }
            };
            let d = self.descriptions[di];
            // A call takes the `APPEND` and `SYNC` of its description at its first part.
            let (append, sync) = match held {
                Some(slot) => (self.leases[slot].append, self.leases[slot].sync),
                None => (d.append, d.sync),
            };
            let pos = offset.unwrap_or(d.pos);
            let append = append && offset.is_none();
            // `SYNC` waits for the part that ends the call; a part that holds no lease (a call of
            // one part, or one that found no lease to take) is synced as a write is.
            let last = !more || held.is_none();
            // The part is synced apart from its write: a failure of the sync leaves the bytes in
            // the file. A part that stopped short with more to come is the last of its call.
            let written = self.write_at(fs, di, caller, pos, append, data, false);
            // Without `SYNC` a call ends short by what it counted, as any short write does.
            if written.is_err() {
                self.part_stranded &= sync;
            }
            let (at, n) = written?;
            if sync && ((last && n > 0) || (more && n < count && !last)) {
                self.sync_part(fs, usize::from(d.object))?;
            }
            // The position moves once the part is answered: a program that gets the error of a
            // sync and writes again writes the same place.
            if offset.is_none() {
                self.descriptions[di].pos = at + n as u32;
            }
            let ends = !more || n < count;
            let lease = if ends { 0 } else { number_of(self, held) };
            let waits =
                sync && !last && n == count && !cfg!(feature = "break-datafs-unsynced-unsaid");
            let flags = flags | if waits { p::UNSYNCED } else { 0 };
            p::write_part_reply(n as u32, flags, lease, &[], w)?;
            return Ok(n);
        }
        let pos = offset.unwrap_or(self.descriptions[di].pos);
        let n = if part.inline() {
            let mut buffer = [0u8; p::INLINE_READ];
            let n = self.read_into(fs, di, pos, &mut buffer[..count])?;
            let lease = if !more || n < count {
                0
            } else {
                number_of(self, held)
            };
            p::write_part_reply(n as u32, flags, lease, &buffer[..n], w)?;
            n
        } else {
            let Cell::Sink(out) = cell else {
                return Err(p::code(p::IO));
            };
            if out.len() != count {
                return Err(p::code(p::IO));
            }
            let n = self.read_into(fs, di, pos, out)?;
            let lease = if !more || n < count {
                0
            } else {
                number_of(self, held)
            };
            p::write_part_reply(n as u32, flags, lease, &[], w)?;
            n
        };
        if offset.is_none() {
            self.descriptions[di].pos = pos + n as u32;
        }
        Ok(n)
    }

    /// The bytes a write by `caller` may add to the volume: the free blocks the caller may use
    /// (those above the reserve unless the caller is user 0), as bytes.
    fn room_bytes<D: Device>(&mut self, fs: &mut Fs<'_, D>, caller: &Caller) -> Res<u64> {
        let free = volume(fs.free_blocks())?;
        let usable = if caller.is_superuser() {
            free
        } else {
            free.saturating_sub(RESERVE_BLOCKS)
        };
        Ok(usable * BLOCK as u64)
    }

    /// Starts the walk that fills the allocator's window again when a request is `shortfall` blocks
    /// short of room and the walk could find that many (`Fs::walk_gain`). The walk runs beside the
    /// changes, a step between the jobs of the worker (`begin_live_walk`), so a job never walks the
    /// volume. Whether a walk was started.
    fn walk_for<D: Device>(&mut self, fs: &mut Fs<'_, D>, shortfall: u64) -> Res<bool> {
        if fs.walk_gain() < fs.live_gain_after() + shortfall {
            return Ok(false);
        }
        // A walk could find that many blocks: it runs beside the changes, a step between the jobs
        // (`begin_live_walk`), and the request is told to ask again, or takes what room there is.
        self.begin_note = ("request", fs.walk_gain(), fs.window_free(), shortfall);
        self.begin_live_walk(fs);
        Ok(true)
    }

    /// The window of the allocator holds no free block, and a walk could find some: a request that
    /// takes a block cannot be served from the window, and littlefs would walk the volume inside
    /// the job to fill it again.
    fn window_blocked<D: Device>(&self, fs: &Fs<'_, D>, inside_reserve: bool) -> bool {
        if self.walking || (fs.walk_info().active && !fs.walk_is_live()) {
            return false;
        }
        // A job takes a few blocks at once (a rewrite makes the new copy before the old one is
        // given back, a commit may split a pair): the window holds enough for one when it is not
        // below that reserve, and a job never meets the end of the window in the middle.
        let reserve = (fs.blocks() / 8).clamp(2, 16);
        let limit = if inside_reserve { reserve } else { 1 };
        // A walk that ended and found nothing leaves its gain as the floor: another one is worth it
        // when the gain has grown by the reserve, so a full volume answers NO_SPACE and does not
        // walk again and again.
        fs.window_state().2 != 0
            && fs.window_free() < limit
            && fs.walk_gain() >= fs.live_gain_after() + reserve
    }

    /// Starts the walk beside the changes when none runs: the files that are open and written are
    /// synced first (their blocks are in no entry of the tree yet, and the walk could not count them),
    /// and no file may stand in the middle of the copy of a tail. Whether a walk runs now.
    pub fn begin_live_walk<D: Device>(&mut self, fs: &mut Fs<'_, D>) -> bool {
        if fs.walk_is_live() {
            return true;
        }
        if self.walking || fs.walk_info().active || fs.window_state().2 == 0 || !fs.is_mounted() {
            return false;
        }
        // A handle that may hold a tail starts its copy, a leased file's too (its holder's parts wait
        // for the copy, and the walk does not wait for the end of the call); a copy that runs is
        // finished by the steps between the jobs, and the walk begins after it.
        for ni in 0..self.nodes.len() {
            if self.nodes[ni].used && self.nodes[ni].tail == tail::Tail::Maybe {
                if cfg!(feature = "break-datafs-walk-leased-tail") {
                    self.tail_begin_unleased(fs, ni);
                } else {
                    self.tail_begin(fs, ni);
                }
            }
        }
        if self
            .nodes
            .iter()
            .any(|n| n.used && !matches!(n.tail, tail::Tail::None))
        {
            return false;
        }
        // The files written and not synced are synced a few at a time in the first steps of the walk
        // (`live_step`), before its traversal starts. The marks of the allocator are on from now, so
        // what a file takes meanwhile is counted.
        self.prep_mask = 0;
        for n in &mut self.nodes {
            n.count = None;
        }
        for (ni, n) in self.nodes.iter().enumerate() {
            if n.used && n.holds_blocks_of_no_entry() && !n.broken {
                self.prep_mask |= 1 << ni;
            }
        }
        fs.walk_begin_live();
        self.walk_owed = false;
        if self.prep_mask == 0 {
            fs.walk_release();
        }
        #[cfg(test)]
        {
            self.walks += 1;
        }
        true
    }

    /// A reply WALKING went out: when no walk is on, one is owed to the client that waits.
    fn note_walking<D: Device>(&mut self, fs: &Fs<'_, D>) {
        if !self.walking && !fs.walk_info().active {
            self.walk_owed = true;
        }
    }

    /// A walk is owed to a client, for the tests.
    #[cfg(test)]
    pub(crate) fn owe_walk(&mut self) {
        self.walk_owed = true;
    }

    /// Whether the clients that were told WALKING still wait for a walk: it is on (the mount walk, a
    /// walk beside the changes) or owed. The worker publishes this to the request thread
    /// (`walkwait`).
    pub fn walk_pending<D: Device>(&self, fs: &Fs<'_, D>) -> bool {
        self.walking || fs.walk_info().active || self.walk_owed
    }

    /// The walk a client was told WALKING for begins when no tail copy is in the way; when it cannot
    /// begin at all it is not owed any more and the clients ask again. Whether it is still owed.
    pub fn owed_walk<D: Device>(&mut self, fs: &mut Fs<'_, D>) -> bool {
        if !self.walk_owed {
            return false;
        }
        if self.walking || fs.walk_info().active {
            self.walk_owed = false;
            return false;
        }
        if self.begin_live_walk(fs) {
            return false;
        }
        if self
            .nodes
            .iter()
            .any(|n| n.used && !matches!(n.tail, tail::Tail::None))
        {
            return true;
        }
        self.walk_owed = false;
        false
    }

    /// One step of the walk beside the changes: the sync of a few of the files that were written
    /// when it began (their blocks are in no entry of the tree yet), then, when all are synced, a step
    /// of the traversal of at most `budget` reads.
    pub fn live_step<D: Device>(&mut self, fs: &mut Fs<'_, D>, budget: u32) -> crate::fs::WalkStep {
        if fs.walk_prepared() {
            let mut done = 0;
            for ni in 0..self.nodes.len() {
                if self.prep_mask >> ni & 1 == 0 {
                    continue;
                }
                if done == PREP_FILES_PER_STEP {
                    break;
                }
                let n = self.nodes[ni];
                if !(n.used && n.holds_blocks_of_no_entry() && !n.broken) {
                    // Synced or closed since the walk began: the tree names its blocks.
                    self.prep_mask &= !(1 << ni);
                    continue;
                }
                done += 1;
                // A file that cannot be synced (its copy of a tail failed, or the sync fails
                // now: no room, a device error) still holds its blocks, and the next call on it
                // goes on with them: the walk counts them with no commit. A file that grows is
                // counted the same way: nothing of a growth reaches the volume before its end.
                let skipped = cfg!(feature = "break-datafs-walk-unsynced");
                if n.count.is_none() {
                    let failed_copy = n.tail_err.is_some();
                    let growing = n.grow.is_some() && !cfg!(feature = "break-grow-walk-syncs");
                    if (failed_copy && skipped)
                        || (!failed_copy && !growing && self.sync_node(fs, ni).is_ok())
                    {
                        self.prep_mask &= !(1 << ni);
                        continue;
                    }
                }
                self.nodes[ni].at = None;
                // The count takes a step of its own for each `budget` reads of the lists.
                let mut at = n.count.unwrap_or_default();
                let reads = if cfg!(feature = "break-datafs-walk-file-whole") {
                    u32::MAX
                } else {
                    budget
                };
                match fs.walk_file(File(n.slot), &mut at, reads) {
                    Ok(more) if !skipped => {
                        self.nodes[ni].count = more.then_some(at);
                        if !more {
                            self.prep_mask &= !(1 << ni);
                            if self.prep_mask == 0 {
                                fs.walk_release();
                            }
                        }
                        // The reads of the lists are those of this step: the next file has the
                        // budget of a step of its own.
                        return crate::fs::WalkStep::More;
                    }
                    _ => {
                        fs.walk_cancel();
                        return crate::fs::WalkStep::Failed(Error::Io);
                    }
                }
            }
            if self.prep_mask == 0 {
                fs.walk_release();
            }
            return crate::fs::WalkStep::More;
        }
        fs.walk_step(budget)
    }

    /// The steps of the walk beside the changes to its end, for the tests.
    pub fn live_steps_to_the_end<D: Device>(&mut self, fs: &mut Fs<'_, D>) -> Res<()> {
        while fs.walk_is_live() {
            if let crate::fs::WalkStep::Failed(e) = self.live_step(fs, u32::MAX) {
                return Err(status_of(e));
            }
        }
        Ok(())
    }

    /// The window falls below a quarter of the volume, and a walk could give back a good part of
    /// what is missing: the walk begins before the window is empty, so that a request does not wait.
    pub fn maybe_begin_live_walk<D: Device>(&mut self, fs: &mut Fs<'_, D>) {
        if self.walking || fs.walk_info().active || fs.window_state().2 == 0 {
            return;
        }
        let blocks = fs.blocks();
        let threshold = (blocks / 16).max(64);
        if fs.window_free() * 4 < blocks && fs.walk_gain() >= fs.live_gain_after() + threshold {
            self.begin_note = ("early", fs.walk_gain(), fs.window_free(), 0);
            self.begin_live_walk(fs);
        }
    }

    /// The bytes a write that starts at `start` of a file of `size` bytes may take: the part over
    /// the file's own bytes, and the room for the rest (the gap past the end is zeros that take
    /// blocks too).
    fn write_fits<D: Device>(
        &mut self,
        fs: &mut Fs<'_, D>,
        caller: &Caller,
        start: u64,
        size: u64,
    ) -> Res<u64> {
        let room = self.room_bytes(fs, caller)?;
        Ok(if start < size {
            (size - start).saturating_add(room)
        } else {
            room.saturating_sub(start - size)
        })
    }

    /// WRITE and PWRITE (rule 13): `data` at `pos`, or at the end of the file when `append`, the
    /// end taken now. The write stops short at the file size limit of the caller (and `FILE_MAX`) or
    /// at the last free block the caller may use, and answers the count; a status comes only when no
    /// byte could be written. The place written and the count.
    #[allow(clippy::too_many_arguments)]
    fn write_at<D: Device>(
        &mut self,
        fs: &mut Fs<'_, D>,
        di: usize,
        caller: &Caller,
        pos: u32,
        append: bool,
        data: &[u8],
        sync: bool,
    ) -> Res<(u32, usize)> {
        let d = self.descriptions[di];
        if d.kind != Kind::File || !d.write {
            return Err(bad_handle());
        }
        let ni = usize::from(d.object);
        let size = self.size_of(fs, ni)?;
        let pos = if append {
            u32::try_from(size)
                .ok()
                .filter(|&s| s <= i32::MAX as u32)
                .ok_or_else(|| p::code(p::TOO_BIG))?
        } else {
            pos
        };
        let start = u64::from(pos);
        let limit = caller.fsize_limit.min(p::FILE_MAX);
        let mut allowed = data.len().min(limit.saturating_sub(start) as usize);
        if allowed == 0 && !data.is_empty() {
            return Err(p::code(if caller.fsize_limit <= p::FILE_MAX {
                p::FILE_SIZE_LIMIT
            } else {
                p::TOO_BIG
            }));
        }
        // The blocks the write adds: the part past the end of the file, up to the room.
        let fits = self.write_fits(fs, caller, start, size)?;
        let walks =
            (allowed as u64) > fits && self.walk_for(fs, blocks_of(allowed as u64 - fits))?;
        if (allowed as u64) > fits {
            allowed = fits as usize;
            if allowed == 0 && !data.is_empty() {
                // The room comes from the bits of the allocator's window, which do not see the blocks
                // that rewrites and removals gave back since the last walk. A walk that could find
                // them runs beside the changes: the write is asked again when it has ended.
                return Err(p::code(if walks { p::WALKING } else { p::NO_SPACE }));
            }
        }
        let file = self.place(fs, ni, pos)?;
        self.nodes[ni].at = None;
        // The worker serializes generation requests with every part of
        // a write. Invalidate even when the device reports a partial error.
        if !cfg!(any(
            feature = "break-generation-write",
            feature = "break-generation-write-error"
        )) {
            self.invalidate(ni);
        }
        self.mark_unsynced(ni);
        // A write that fails may have put some of its blocks into the file, which a later sync
        // keeps.
        let n = volume(fs.write(file, &data[..allowed])).inspect_err(|_| {
            self.part_stranded = !cfg!(feature = "break-datafs-write-error-counted");
        })?;
        #[cfg(feature = "break-generation-write-error")]
        self.invalidate(ni);
        self.nodes[ni].at = Some(pos + n as u32);
        if n > 0 {
            self.nodes[ni].wrote = true;
            self.nodes[ni].wrote_at = self.now;
            self.tail_maybe(ni);
            // A description with `SYNC` makes the write durable before the reply; the parts of one
            // call (`last` false) leave it to the part that ends the call.
            if sync {
                self.sync_node(fs, ni)?;
            }
        }
        Ok((pos, n))
    }

    /// The sync of a part that is written. One that fails is made once more (room may have come
    /// back), and the part answers its count when the second succeeds. A part whose bytes are in
    /// the file and on no disk is marked, for the end of the call.
    fn sync_part<D: Device>(&mut self, fs: &mut Fs<'_, D>, ni: usize) -> Res<()> {
        let Err(failed) = self.sync_node(fs, ni) else {
            return Ok(());
        };
        if !cfg!(feature = "break-datafs-part-one-sync") && self.sync_node(fs, ni).is_ok() {
            return Ok(());
        }
        self.part_stranded = !cfg!(feature = "break-datafs-part-stranded");
        Err(failed)
    }

    /// The file of node `ni` is about to change: what it holds past its last sync is at risk from
    /// here on.
    fn mark_unsynced(&mut self, ni: usize) {
        self.nodes[ni].unsynced = true;
    }

    /// The file is synced and its attribute written (the time of the writes, the set-ID bits
    /// cleared): what FSYNC and a description with SYNC make durable.
    fn sync_node<D: Device>(&mut self, fs: &mut Fs<'_, D>, ni: usize) -> Res<()> {
        let n = &mut self.nodes[ni];
        if n.broken {
            return Err(p::code(p::IO));
        }
        if let Some(e) = n.tail_err.take() {
            return Err(status_of(e));
        }
        let slot = n.slot;
        if let Err(e) = volume(fs.sync(File(slot))) {
            // A flush that stopped in the middle of a copy left the file's offset inside it: the
            // next call on the node seeks.
            if !cfg!(feature = "break-datafs-sync-keeps-at") {
                self.nodes[ni].at = None;
            }
            return Err(e);
        }
        self.nodes[ni].unsynced = false;
        self.tail_done(ni);
        self.write_times(fs, ni)
    }

    /// What the attribute of the file of node `ni` will say once its pending writes are folded in:
    /// the time of the last write as `mtime` and `ctime`, the set-ID bits cleared (see `write_times`).
    pub(super) fn overlay_pending(&self, ni: usize, attr: &mut Attr) {
        let n = &self.nodes[ni];
        if n.wrote {
            attr.mtime = n.wrote_at;
            attr.ctime = n.wrote_at;
            attr.mode = perm::mode_after_write(attr.mode);
        }
    }

    /// Before a change of the attribute of the file at `path` (CHMOD, CHOWN, UTIMENS and their
    /// variants by description): the writes still pending on its open node are folded into the
    /// record in memory, so that the checks see the mode and the times the file has, and the one
    /// commit after them writes the change with the writes in it (`write_changed` clears the mark).
    /// A change that is refused writes nothing. The node, when there is a pending write.
    pub(super) fn fold_into(&self, path: &[u8], entry: &mut Record) -> Option<usize> {
        let ni = self.node_at(path).filter(|&ni| self.nodes[ni].wrote)?;
        self.overlay_pending(ni, &mut entry.attr);
        Some(ni)
    }

    /// The attribute of the file of node `ni` takes the time of its writes (`mtime`, `ctime`) and
    /// loses its set-ID bits (rule 10 and 7). CORRUPT for a record of a format this service does not
    /// know: it is never rewritten.
    fn write_times<D: Device>(&mut self, fs: &mut Fs<'_, D>, ni: usize) -> Res<()> {
        let n = self.nodes[ni];
        if !n.wrote {
            return Ok(());
        }
        let entry = entry_of(fs, n.path.get(), Kind::File)?;
        if entry.standing == Standing::Foreign {
            return Err(p::code(p::CORRUPT));
        }
        let mut attr = entry.attr;
        attr.mtime = n.wrote_at;
        attr.ctime = n.wrote_at;
        attr.mode = perm::mode_after_write(attr.mode);
        volume(fs.setattr(n.path.get(), ATTR_TYPE, &attr.to_bytes()))?;
        self.nodes[ni].wrote = false;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn do_open<D: Device>(
        &mut self,
        fs: &mut Fs<'_, D>,
        si: usize,
        caller: &Caller,
        native: bool,
        (flags, mode, number): (u32, u32, Option<u64>),
        into: Option<usize>,
        path: &[u8],
        w: &mut Writer,
    ) -> Res<()> {
        if flags & !p::FLAGS_ALL != 0 {
            return Err(p::code(p::INVALID));
        }
        // A place that is filled is counted in the limits and the table already.
        if into.is_none() {
            self.room_for_description(si)?;
        }
        // The last places are kept for the native clients: the layered file service must always be
        // able to open a file, whatever the programs hold. An open a native client makes for a
        // program (`FOR_PROGRAM`) takes from the places of the programs.
        let passing = native && flags & p::FOR_PROGRAM != 0;
        let user = self.clone_user(si);
        let native = native && flags & p::FOR_PROGRAM == 0;
        let di = match into {
            Some(di) => di,
            None => self.free_description(native)?,
        };
        // One walk of the path, with search on every directory of it first (rule 3).
        let found = self.lookup(fs, caller, false, path)?;
        let id = caller.identity(false);
        let kind = if flags & p::DIRECTORY != 0 {
            Kind::Directory
        } else {
            Kind::File
        };
        let mut description = Description {
            used: true,
            kind,
            refs: 1,
            user,
            passing,
            ..Description::EMPTY
        };
        match kind {
            Kind::Directory => {
                if flags & (p::WRITE | p::CREATE | p::TRUNCATE | p::APPEND) != 0 {
                    return Err(p::code(p::IS_DIRECTORY));
                }
                let (info, entry) = found.last.ok_or_else(|| p::code(p::NO_ENTRY))?;
                if info.kind != Kind::Directory {
                    return Err(p::code(p::NOT_DIRECTORY));
                }
                // With no access bits (exactly DIRECTORY) the open asks search on the directory
                // itself; with READ it asks read.
                let wanted = if flags & p::READ != 0 {
                    perm::READ
                } else {
                    perm::EXEC
                };
                if !perm::permits(id, &entry.attr.perm(Kind::Directory), wanted) {
                    return Err(p::code(p::ACCESS));
                }
                if !passing && !self.may_charge(user, None, kind, None, flags & p::READ == 0) {
                    return Err(p::code(p::TABLE_FULL));
                }
                if flags & p::READ == 0 {
                    // For search only: the path and no place of the volume.
                    self.searches[di].set(path);
                    description.searched = true;
                    description.object = di as u8;
                } else {
                    // The walk of the lookup named the directory's pair: it is opened with no
                    // second walk of the path (nothing was written since, in this request).
                    let opened = match found.pair {
                        Some(pair) => fs.opendir_pair(pair),
                        None => fs.opendir(path),
                    };
                    let slot = match opened {
                        Ok(dir) => dir.0,
                        Err(Error::NoMemory) => return Err(p::code(p::TABLE_FULL)),
                        Err(e) => return Err(status_of(e)),
                    };
                    self.dirs[usize::from(slot)].set(path);
                    self.pending[usize::from(slot)] = None;
                    description.object = slot;
                    description.read = true;
                }
            }
            Kind::File => {
                description.read = flags & p::READ != 0;
                description.write = flags & p::WRITE != 0;
                description.append = flags & p::APPEND != 0;
                description.sync = flags & p::SYNC != 0;
                if !description.read && !description.write {
                    return Err(p::code(p::INVALID));
                }
                let existing = match found.last {
                    // O_CREAT with O_EXCL names an entry that exists: EEXIST, whatever it is.
                    Some(_) if flags & p::CREATE != 0 && flags & p::EXCLUSIVE != 0 => {
                        return Err(p::code(p::EXISTS));
                    }
                    Some((info, _)) if info.kind == Kind::Directory => {
                        return Err(p::code(p::IS_DIRECTORY));
                    }
                    last => last,
                };
                let mut created = None;
                if let Some((_, entry)) = existing {
                    if flags & p::CREATE != 0 && flags & p::EXCLUSIVE != 0 {
                        return Err(p::code(p::EXISTS));
                    }
                    let mut wanted = 0;
                    if flags & p::READ != 0 {
                        wanted |= perm::READ;
                    }
                    if flags & (p::WRITE | p::TRUNCATE) != 0 {
                        wanted |= perm::WRITE;
                    }
                    if !perm::permits(id, &entry.attr.perm(Kind::File), wanted) {
                        return Err(p::code(p::ACCESS));
                    }
                } else {
                    if flags & p::CREATE == 0 {
                        return Err(p::code(p::NO_ENTRY));
                    }
                    // A new file needs write and search on its parent, room in it, and the reserve.
                    let (parent, _) = split(path);
                    let parent_record = found.parent.ok_or_else(|| p::code(p::NO_ENTRY))?;
                    let parent_attr = parent_record.attr.perm(Kind::Directory);
                    perm::place_allowed(id, &parent_attr, None).map_err(denied)?;
                    self.room_in_dir(fs, parent)?;
                    self.room_for_pair(fs)?;
                    self.reserve_allows(fs, caller)?;
                    created = Some((
                        parent_record,
                        self.new_record(fs, caller, &parent_attr, Kind::File, mode, number)?,
                    ));
                }
                // Before anything is made: the share of the user that opens.
                let known = self.node_at(path).map(|ni| ni as u8);
                // Not counted as it stands: the place that is filled.
                if !passing
                    && !(into.is_some() && cfg!(feature = "break-datafs-place-share"))
                    && !self.may_charge(user, into, kind, known, false)
                {
                    return Err(p::code(p::TABLE_FULL));
                }
                let (ni, fresh) = match self.node_at(path) {
                    Some(ni) => (ni, false),
                    None => {
                        if !native && self.nodes.iter().filter(|n| !n.used).count() <= NATIVE_FILES
                        {
                            return Err(p::code(p::TABLE_FULL));
                        }
                        let ni = self
                            .nodes
                            .iter()
                            .position(|n| !n.used)
                            .ok_or_else(|| p::code(p::TABLE_FULL))?;
                        let mut open = Open::READ_WRITE;
                        if created.is_some() {
                            open = open.with(Open::CREATE).with(Open::EXCLUSIVE);
                        }
                        // The record of a new file goes in the commit of its name: without it the
                        // entry would be the closed default.
                        let file = match &created {
                            Some((_, record))
                                if cfg!(feature = "break-datafs-create-two-commits") =>
                            {
                                let file = volume(fs.open(path, open))?;
                                volume(fs.setattr(path, ATTR_TYPE, &record.to_bytes()))?;
                                file
                            }
                            #[cfg(any(test, feature = "break-datafs-create-record-kept"))]
                            Some((_, record))
                                if cfg!(feature = "break-datafs-create-record-kept") =>
                            {
                                let record = record.to_bytes();
                                volume(fs.open_with_attr(path, open, ATTR_TYPE, &record))?
                            }
                            Some((_, record)) => {
                                volume(fs.create(path, open, ATTR_TYPE, &record.to_bytes()))?
                            }
                            None => volume(fs.open(path, open))?,
                        };
                        // The name exists: the count and the directory's time follow now, whatever
                        // comes after.
                        if let Some((parent_record, _)) = &created {
                            let (parent, _) = split(path);
                            self.count_add(parent, 1);
                            self.pairs_added(1);
                            self.touch(fs, parent, *parent_record);
                        }
                        let mut node = Node {
                            used: true,
                            slot: file.0,
                            ..Node::EMPTY
                        };
                        node.path.set(path);
                        self.nodes[ni] = node;
                        (ni, true)
                    }
                };
                // A file may be inline (its bytes inside the pair of its directory) whatever the
                // format mark says: a volume of an older build, an entry the conversion job has not
                // reached or never reaches (a job that was abandoned), a volume that was marked and
                // then written by an older build. littlefs 2.11.3 loses a write at the start or in
                // the middle of such a file with inline data off. A file about to be written or
                // truncated is moved out first (seek to the end, write no byte: one commit) through
                // the node's file, which every description of the path shares. The flag is in
                // memory after the open: a file that is not inline costs no read.
                if existing.is_some() && flags & (p::WRITE | p::TRUNCATE) != 0 {
                    let file = File(self.nodes[ni].slot);
                    if volume(fs.file_inline(file))? {
                        volume(fs.seek(file, 0, Whence::End))?;
                        self.mark_unsynced(ni);
                        volume(fs.write(file, &[]))?;
                    }
                }
                if flags & p::TRUNCATE != 0 {
                    let file = File(self.nodes[ni].slot);
                    self.nodes[ni].at = None;
                    if !cfg!(any(
                        feature = "break-generation-open",
                        feature = "break-generation-open-error"
                    )) {
                        self.invalidate(ni);
                    }
                    self.mark_unsynced(ni);
                    if let Err(e) = fs.truncate(file, 0) {
                        if fresh {
                            self.nodes[ni].refs = 1;
                            let _ = self.node_unref(fs, ni);
                        }
                        return Err(status_of(e));
                    }
                    #[cfg(feature = "break-generation-open-error")]
                    self.invalidate(ni);
                    self.tail_done(ni);
                    self.nodes[ni].wrote = true;
                    self.nodes[ni].wrote_at = self.now;
                }
                self.nodes[ni].refs += 1;
                description.object = ni as u8;
            }
        }
        // A place keeps its handle, which its owner has.
        if into.is_some() {
            description.generation = self.descriptions[di].generation;
            self.descriptions[di] = description;
            return Ok(());
        }
        self.generation = self.generation.wrapping_add(1).max(1);
        description.generation = self.generation;
        self.descriptions[di] = description;
        self.sessions[si].held.insert(di);
        w.u32(self.handle_of(di))?;
        w.u32(kind_word(kind))
    }

    /// Whether the session `si` may open one more description: its limit and its tree's.
    fn room_for_description(&self, si: usize) -> Res<()> {
        let root = self.sessions[si].root;
        if self.sessions[si].held.count() >= HELD_MAX
            || (tree_bounded(root) && self.root_held(root).count() >= ROOT_DESCRIPTIONS)
        {
            return Err(p::code(p::TOO_MANY_OPEN));
        }
        Ok(())
    }

    /// A free place of the table, the last of which are kept for the native clients.
    fn free_description(&self, native: bool) -> Res<usize> {
        if !native && self.descriptions.iter().filter(|d| !d.used).count() <= NATIVE_DESCRIPTIONS {
            return Err(p::code(p::TABLE_FULL));
        }
        self.descriptions
            .iter()
            .position(|d| !d.used)
            .ok_or_else(|| p::code(p::TABLE_FULL))
    }

    /// EMPTY: a description that names nothing, counted as every other.
    fn make_place(&mut self, si: usize, native: bool, w: &mut Writer) -> Res<()> {
        self.room_for_description(si)?;
        let di = self.free_description(native)?;
        let user = self.clone_user(si);
        if !self.may_charge(user, None, Kind::Directory, None, true) {
            return Err(p::code(p::TABLE_FULL));
        }
        self.generation = self.generation.wrapping_add(1).max(1);
        self.descriptions[di] = Description {
            used: true,
            generation: self.generation,
            kind: Kind::Directory,
            searched: true,
            empty: true,
            refs: 1,
            user,
            ..Description::EMPTY
        };
        self.sessions[si].held.insert(di);
        w.u32(self.handle_of(di))
    }

    /// The session that holds the empty place `handle` names, and the place: STALE for a handle
    /// of another epoch, BAD_HANDLE when it names no empty place.
    fn place_of(&self, handle: u32) -> Res<(usize, usize)> {
        let epoch = handle >> 16;
        if epoch != 0 && epoch != self.epoch {
            return Err(p::code(p::STALE));
        }
        let di = (handle & 0xFF) as usize;
        if !self.descriptions[di].used || !self.descriptions[di].empty {
            return Err(bad_handle());
        }
        let si = self
            .sessions
            .iter()
            .position(|s| s.used && s.held.has(di))
            .ok_or_else(bad_handle)?;
        Ok((si, self.find_any(si, handle)?))
    }

    /// The label of the session whose empty place `handle` names: the worker looks at the
    /// generation of its identity before the OPEN_INTO, as before a job of its own.
    pub fn place_owner(&self, handle: u32) -> Option<u64> {
        self.place_of(handle)
            .ok()
            .map(|(si, _)| self.sessions[si].label)
    }

    // ---- What the service's worker does for a session ----

    /// Binds the session of `label` to the identity the process service vouched for (BIND, after
    /// the worker asked it): INVALID for a session that is still bound. A session of a native client is never bound this way.
    pub fn bind(&mut self, label: u64, vouched: Vouched) -> Result<(), Status> {
        // A session the service has not seen is made (a client that connected and sent BIND first),
        // except a label with OWN (`session`).
        let si = self.session(label)?;
        if !binding::may_bind(&self.sessions[si].binding) {
            return Err(p::code(p::INVALID));
        }
        self.sessions[si].binding = Binding::Bound(vouched);
        // A clone counted for the user that made it until now: from here on it is the child's,
        // whatever share that fills.
        self.sessions[si].user = vouched.uid;
        // The child has sent its first request: CLONE_MORE of the parent is over.
        self.sessions[si].birth = 0;
        Ok(())
    }

    /// Makes the session of SESSION: a new session with the label `label` that is bound from its
    /// birth (rule 15), counted under the root of the expenditure the vouching names. TABLE_FULL
    /// when no session is free; TOO_MANY_OPEN past the share of its real user ID.
    pub fn bind_new(&mut self, label: u64, vouched: Vouched) -> Result<(), Status> {
        if label == 0 || self.sessions.iter().any(|s| s.used && s.label == label) {
            return Err(p::code(p::INVALID));
        }
        let root = Root::Expense(vouched.root);
        if !self.has_room(vouched.uid) {
            return Err(p::code(p::TOO_MANY_OPEN));
        }
        let si = self.free_session()?;
        self.sessions[si] = Session {
            user: vouched.uid,
            used: true,
            label,
            root,
            binding: Binding::Bound(vouched),
            ..Session::EMPTY
        };
        Ok(())
    }

    /// The binding of the session of `label`, for the worker's look at its generation before a job.
    pub fn binding_of(&self, label: u64) -> Option<Binding> {
        self.sessions
            .iter()
            .find(|s| s.used && s.label == label)
            .map(|s| s.binding)
    }

    /// Replaces the binding of the session of `label` (the answer of the second vouching, or a lapse).
    pub fn set_binding(&mut self, label: u64, binding: Binding) {
        if let Some(s) = self
            .sessions
            .iter_mut()
            .find(|s| s.used && s.label == label)
        {
            s.binding = binding;
            if let Binding::Bound(v) = binding {
                s.user = v.uid;
            }
        }
    }

    /// The root the session of `label` counts under (a tree of processes, or a client of init
    /// alone), None for a label that is no session. The worker publishes it for the request
    /// thread, which counts the jobs in flight by root.
    pub fn root_of(&self, label: u64) -> Option<Root> {
        self.sessions
            .iter()
            .find(|s| s.used && s.label == label)
            .map(|s| s.root)
    }

    /// The session of `label` has given the service a window (`on`), or the worker let go of its
    /// handle (`!on`: a replaced window is a new `on`). A session the service has not seen is made,
    /// except a label with OWN (`session`).
    pub fn set_window(&mut self, label: u64, on: bool) -> Result<(), Status> {
        if self.refused {
            return Err(p::code(p::NOT_READY));
        }
        if !on {
            if let Some(s) = self
                .sessions
                .iter_mut()
                .find(|s| s.used && s.label == label)
            {
                s.window = false;
            }
            return Ok(());
        }
        let si = self.session(label)?;
        self.sessions[si].window = true;
        Ok(())
    }

    /// Whether the session of `label` has a window: its parts with a cell are served.
    pub fn has_window(&self, label: u64) -> bool {
        self.sessions
            .iter()
            .any(|s| s.used && s.label == label && s.window)
    }

    /// The session of `label` passed VERIFY_SESSION, which only a loader sends, for the session a
    /// parent gave a set-ID program: the binding of the parent's identity ends, and the program's
    /// layer binds the session to its own (BIND). The descriptions it holds stay, with their
    /// rights, and are read without a binding; a session of a native client keeps its profile.
    pub fn unbind(&mut self, label: u64) {
        if let Some(s) = self
            .sessions
            .iter_mut()
            .find(|s| s.used && s.label == label)
            && matches!(s.binding, Binding::Bound(_))
        {
            s.binding = Binding::Unbound;
        }
        // The program that follows has no window of the old one: the worker lets go of the handle.
        let _ = self.set_window(label, false);
    }

    /// Whether `label` is a live session of the service (VERIFY_SESSION).
    pub fn is_live(&self, label: u64) -> bool {
        self.sessions.iter().any(|s| s.used && s.label == label)
    }

    /// The present moment the next requests see, in nanoseconds since the Unix epoch.
    pub fn set_now(&mut self, ns: i64) {
        self.now = ns;
    }
}

/// The longest request the service takes, for its job table.
pub const REQUEST_MAX: usize = abi::MESSAGE_MAX;

const _: () = assert!(HEADER_LEN == 8);

#[cfg(test)]
impl Server {
    /// Tests: the caps of the pairs and of the directories, lowered so that a small volume reaches
    /// them.
    pub(crate) fn set_pairs_max(&mut self, n: u64) {
        self.pairs_max = n;
    }

    pub(crate) fn set_dirs_max(&mut self, n: u64) {
        self.dirs_max = n;
    }

    /// Tests: count the pairs and the directories now, as the mount does.
    pub(crate) fn recount_for_test(&mut self, fs: &mut Fs<'_, crate::mem::MemDevice>) {
        self.recount(fs).unwrap();
    }

    /// Tests: the tracked count of the directories set to `n`, as a change the service did not see
    /// would leave it.
    pub(crate) fn set_dirs_tracked(&mut self, n: u64) {
        self.pairs.dirs = Some(n);
    }

    /// Tests: the server's count of the directories, None before the first count.
    pub(crate) fn dirs_known(&self) -> Option<u64> {
        self.pairs.dirs
    }

    /// Tests: the server's upper bound of the pairs, None before the first count.
    pub(crate) fn pairs_bound(&self) -> Option<u64> {
        self.pairs.known.map(|k| k + self.pairs.since)
    }
}
