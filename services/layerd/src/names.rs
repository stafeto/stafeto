// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The answers to the requests of the layered root (`proto_fs::names`) and of `proto_layer` that
//! this part serves, over the traits of the calls (`Volume`, `Lower`): the program wraps the
//! requests of the wire around `Core`, the host tests drive it with a tree in memory.
//!
//! The rules (sections 4 and 5 and the decisions 1, 5, 6 and 7 of the split):
//!
//! - OPEN walks the path (`lookup`). A name the index does not hold is REDIRECT to the RAM file
//!   service with the whole path. A file of the layer of the user is opened by the service at the
//!   data file service (its own session, user 0) after the service has checked the right to read
//!   by `posix_perm` on the attributes the volume keeps, and the reply is a pass of that
//!   description. A directory with a name in the layer becomes a description of the service (its
//!   listing is merged); a directory of the lower set alone is REDIRECT. A write flag or a create
//!   flag is READ_ONLY_FILESYSTEM.
//! - STAT is answered by the service for both sets: a name of the layer from the data file
//!   service's attributes, a lower name from the RAM file service's information, with `device` 0
//!   (the POSIX layer puts one number in every stat of the layered root).
//! - CHANGE and the creating or writing OPEN are in `change`.

use crate::composition::{Composition, MAX_LINES, MAX_TEXT, State as LayerState};
use crate::descriptions::{Lost, Refused, ShareError, Table};
use crate::identity::Vouched;
use crate::index::{Index, Kind};
use crate::listing;
use crate::lookup::{Hidden, Outcome, Walk, normalize_dots};
use crate::scan::{Failure, Progress, Scan};
use crate::volume::{Lower, R, Volume};
use posix_perm::{EXEC, READ, WRITE, permits};
use proto_data as d;
use proto_fs::names::{self as n, DirReply, OpenAnswer};
use proto_fs::{NodeInfo, Redirect, Timestamp};
use proto_layer as l;
use proto_wire::{Status, Writer};

pub(crate) fn st(code: u32) -> Status {
    Status::Unknown(code)
}

/// The place of FREEZE in the lock of the changes: past the places of the change jobs and of the
/// commit job.
pub const FREEZE_LOCK: u8 = crate::jobs::JOBS as u8 + 1;

/// `/.layers/NN` for the layer number `number`.
pub(crate) fn layer_root(number: u8) -> [u8; 11] {
    let mut out = *b"/.layers/00";
    out[9] = b'0' + number / 10;
    out[10] = b'0' + number % 10;
    out
}

/// The directory of the layers on the volume, the file of the composition, the name it is written
/// under, and the work directory.
pub const LAYERS_DIR: &[u8] = b"/.layers";
pub const COMPOSITION: &[u8] = b"/.layers/COMPOSITION";
pub const COMPOSITION_TMP: &[u8] = b"/.layers/COMPOSITION.tmp";
pub const WORK_DIR: &[u8] = b"/.layers/work";
/// The longest path and name the volume holds, and the names the emptying of a directory takes
/// in a batch.
const PATH_MAX: usize = d::MAX_PATH;
const NAME_MAX: usize = d::NAME_MAX;
const BATCH: usize = 8;

/// Where the emptying of `work/` stands: each phase makes at most two calls to the data service.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkPhase {
    /// The listing of `/.layers` for the directories of layers that COMPOSITION does not name.
    Unnamed,
    /// The removal of the next of them (one call a step).
    UnnamedRm,
    Stat,
    /// The list of the moves of a SQUASH that was cut steps out of `work/`.
    Aside,
    /// The listing of the directory at `path` is to be opened, listed, and its names removed one
    /// at a time.
    Open,
    List,
    Next,
    /// The directory at `path` has no name left: it is removed and the walk goes up.
    Rmdir,
    Restore,
}

/// The state of the emptying of `work/` in steps (`Core::clear_work_step`).
struct WorkClear {
    phase: WorkPhase,
    path: [u8; PATH_MAX],
    len: usize,
    handle: u32,
    names: [[u8; NAME_MAX]; BATCH],
    lens: [usize; BATCH],
    kinds: [u32; BATCH],
    count: usize,
    at: usize,
    kept: bool,
    /// The layers no row names (found by the listing) and the next number to look at.
    unnamed: [bool; 100],
    next: u8,
}

impl WorkClear {
    const fn new() -> WorkClear {
        WorkClear {
            phase: WorkPhase::Unnamed,
            path: [0; PATH_MAX],
            len: 0,
            handle: 0,
            names: [[0; NAME_MAX]; BATCH],
            lens: [0; BATCH],
            kinds: [0; BATCH],
            count: 0,
            at: 0,
            kept: false,
            unnamed: [false; 100],
            next: 0,
        }
    }
}

/// Where the service stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// The volume is read and the index is being built.
    Starting,
    Ready,
    /// There is no data volume: nothing is served.
    NoStore,
    /// COMPOSITION holds what this part does not serve (a frozen layer) or does not parse, or the
    /// live layer is not there.
    Damaged,
    /// The start failed with this code of `proto_layer` (the index is full, the volume failed).
    Failed(u32),
}

/// Who asks: the session's label and the identity it is bound to.
#[derive(Clone, Copy)]
pub struct Client<'a> {
    pub owner: u64,
    pub who: &'a Vouched,
}

/// What a handler has done with the reply: written it, or written it and has a pass to send. The
/// step that goes on (`Continue`) is the rare one and the one a job keeps, so its size is no cost.
#[allow(clippy::large_enum_variant)]
pub enum Done<P> {
    Written,
    Pass(P),
    /// The OPEN of a file of the layer goes on with its next call to the data file service
    /// (`Core::open_continue`); `Core::open` never returns it.
    Continue(OpenCont),
}

/// The times a build starts again under another seed before it leaves names out.
pub const RESEEDS: u8 = 3;

/// A listing holds the directory open in the index from the first name it gives (the first
/// stage, past `.` and `..`) until it closes, the directory goes, or it is put back to the start:
/// a seek may return to any cursor the replies gave, so the entry at one must stay in the list of
/// the directory (as a gone entry when it is removed) for as long as the cursor may be used.
fn settle<D>(index: &mut Index, desc: &mut crate::descriptions::Description<D>) {
    let inside = desc.position.stage == 0 && desc.position.at > 2;
    if inside
        && desc.walk.is_none()
        && let Some(key) = index.dir_key(desc.dir)
        && index.walk_enter(key)
    {
        desc.walk = Some(key);
    }
}

/// The seed of the next build: a mix of the last one and the number of the attempt.
fn next_seed(seed: u64, attempt: u64) -> u64 {
    let mut h = seed ^ attempt.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

pub struct Core<'a, V: Volume, L: Lower> {
    pub volume: V,
    pub lower: L,
    pub index: &'a mut Index,
    scan: &'a mut Scan,
    /// The reaper and the lock of the changes.
    pub(crate) work: &'a mut crate::reaper::Workers,
    pub composition: Composition,
    pub state: State,
    /// The builds that started again under another seed, and the place of the clearing between
    /// two of them (`Index::clear_step`).
    pub(crate) reseeds: u8,
    /// A ROLLBACK or REMOVE waits behind the copies up in work (`queue::holds_copies`): no new
    /// copy up is reserved, the change that needs one is answered STARTING (the cause `order`).
    /// The loop sets it before each step of a change job.
    pub copies_held: bool,
    /// The SQUASH under way (`ops`).
    pub squash: crate::ops::SquashRun,
    clearing: Option<usize>,
    /// The build left names out for the buckets: the root is served read-only.
    pub partial: bool,
    /// The write guard of the lower set's service has been asked for (`guard_lower`).
    guard_sent: bool,
    /// `/.layers/NN`, the live layer's directory.
    live: [u8; 16],
    live_len: usize,
    /// The layers the build reads, bottom first (the frozen layers in the order of COMPOSITION,
    /// then the live one), and the one it is at.
    stack: [u8; MAX_LINES],
    stack_len: usize,
    build_at: usize,
    pub(crate) table: Table<L::Dir>,
    /// The descriptions whose lower directory is being opened (`listing::LISTINGS_RESOLVING`).
    pub(crate) resolving: u32,
    /// What the changes keep between requests (`change`).
    pub(crate) writes: crate::change::Writes,
    /// The copies up (`copy`).
    pub copies: crate::copy::Table,
    /// The names `work/` held when the service started: what an earlier instance left.
    pub cleared: u32,
    /// `work/` is still to be emptied (the first steps of the build do it, so that READY does not
    /// wait for the data service to walk its volume after a stop that was not clean), and whether
    /// the last try came back WALKING.
    pub work_pending: bool,
    work_walking: bool,
    /// The data service answered WALKING to a change of the loop's own calls (a change job, the
    /// commit job, the reaper, the moves of a SQUASH): those steps wait for the next notice and
    /// the loop does not ask for them again at once (`Core::walk_held`).
    pub walk_hold: bool,
    /// The hold is kept until the data file service tells the end of its walk: the change thread
    /// has sent WAIT for it (#910), and the notification `LABEL_WALKEND` clears the hold. Without
    /// a thread the hold is cleared at the next notice, as before.
    pub walk_wait: bool,
    /// The ends of the walk of the data file service the loop has been told of (`LABEL_WALKEND`),
    /// counted. An order that came back WALKING holds its job only when no end came since the order
    /// was posted: the thread tells the end as soon as the walk is over, which can be before the
    /// loop takes the answer, and a hold set after that notice would wait for a notice that is gone
    /// (#966).
    pub walk_ends: u32,
    /// `walk_ends` when the reaper posted the order it waits for.
    pub reap_walk_seen: u32,
    /// The reaper has an order at the change thread and waits for its answer (`LABEL_DATA` clears
    /// it).
    pub reap_waits: bool,
    wipe: WorkClear,
    /// The emptying ended with this step: the loop tells the line.
    work_done: bool,
    /// The directories of layers COMPOSITION does not name that the start removed (empty) and
    /// left (not empty).
    pub unnamed_removed: u32,
    pub unnamed_kept: u32,
    /// The hash jobs: seals, checks and the writes of COMPOSITION they lead to (`hashing`).
    pub hash: crate::hashing::Hashing,
    /// The layer the build is at has been looked at for a load from its manifest, and it is.
    layer_decided: bool,
    loading: bool,
    /// The manifest of a layer did not match and the root is not raised yet.
    pub(crate) raising: bool,
    /// The sealed layers the build read from their manifests.
    pub manifest_layers: u32,
    /// The builds that started again because a MANIFEST changed under the build.
    pub(crate) restarts: u8,
    /// The chain id of the layer the build read last, worked out from the roots.
    chain_below: Option<[u8; 32]>,
    /// The reads of the build and of the jobs that open and stat are orders of the data thread
    /// (`posted`): the loop turns it on once the thread runs. The tests of the volume with no
    /// thread leave it off (`test-wait` turns it on over a volume that answers WAIT once).
    pub posting: bool,
    /// The calls of the step of a change job in hand are orders of the change thread (`posted`,
    /// #910): the loop turns it on around the step of a job when the thread runs, and the tests of
    /// the volume with no thread leave it off (`test-wait` turns it on over a volume that answers
    /// WAIT once).
    pub posting_changes: bool,
    /// The place of the table of orders the next step of a job posts to (`orders`).
    pub post_place: usize,
    /// The OPENs for writing of the jobs that have gone as far as asking the data file service for
    /// the description (from the phase Open to the pass), and so may open it after a FREEZE has
    /// asked WRITERS: a FREEZE, a ROLLBACK, a REMOVE and a SQUASH are BUSY while there is one.
    pub open_writers: u32,
    /// The layer the service's own check gave way at (a queued order took the hasher): the next check
    /// of all the layers starts at it (`hashing::check_yield`).
    pub check_resume: Option<u8>,
    /// The descriptions whose close the loop could not post (the place of the job was busy): the
    /// next answers of the data thread post them again (`drain_closes`). The bound is `JOBS`.
    pending_closes: [u32; crate::orders::JOBS],
    pending_count: usize,
    /// A step of a job is under way: its STAT is an order. The same call in the step of a request
    /// (the break `break-layerd-stat-in-request`) is the loop's own.
    pub in_job: bool,
    /// The last step got `wait()`: it stays in its stage and the loop does not ask for another
    /// until the thread has answered (`take_waiting`).
    waiting: bool,
}

/// What a STAT or an ACCESS of a name of the layer asks of the data file service: the path on the
/// volume, and what the answer is judged by (`Core::stat_finish`).
#[derive(Clone, Copy)]
pub struct StatCont {
    vp: [u8; 512],
    len: usize,
    is_link: bool,
    trailing: bool,
    /// The bits and the flags of an ACCESS; None for a STAT.
    access: Option<(u32, u32)>,
}

/// How far a STAT or an ACCESS got before the call.
#[allow(clippy::large_enum_variant)]
pub enum Begun {
    /// The answer is written (a redirect, or a refusal that is no call).
    Answered,
    /// The call to the data file service is next.
    Ask(StatCont),
}

/// The place of the table of orders the build posts to (the places before it are the jobs').
pub const BUILD_PLACE: usize = crate::orders::BUILD;

/// The result of a walk and the plain path it walked, which a redirect carries.
pub struct Walked {
    pub(crate) outcome: Outcome,
    pub(crate) trailing: bool,
    path: [u8; 512],
    len: usize,
    /// The plain path holds a `..`.
    dotted: bool,
    /// The lower set is hidden from the directory the outcome names (`Walk::hidden`).
    pub(crate) hidden: bool,
}

/// The paths of more components than this are walked in steps of their own (`Prewalk`): a step
/// that walks a path and then asks the data file service (the pass of a file, 16,500 ticks under
/// -icount) has room for about four more components of the 0.9 B of a step, 420 ticks each.
pub const SYNC_COMPONENTS: usize = 3;
/// The paths of more bytes than this are walked in steps too: a few long names cost as much to
/// make plain and to compare as many short ones.
pub const SYNC_BYTES: usize = 96;

/// A walk of a long path in progress: the path as it came, then the plain path (`normalize`, which
/// takes a step of its own) and where the walk stands. A request whose path has more than
/// `SYNC_COMPONENTS` components is made plain and walked `lookup::STEP` components a step, and the
/// step that finishes the request starts from the walk's result (`Core::open_walked` and its like),
/// so that no step holds the walk of a long path and the calls to the volume together.
#[derive(Clone)]
pub struct Prewalk {
    raw: [u8; 512],
    raw_len: usize,
    planned: bool,
    path: [u8; 512],
    len: usize,
    pos: usize,
    cur: u32,
    hidden: Hidden,
    real: bool,
    /// A link at the end of the path is followed.
    follow: bool,
    dotted: bool,
}

impl Prewalk {
    /// Whether `path` is long enough to be walked in steps: more slashes than a short path holds
    /// (a count of bytes, a step of the request that costs a fraction of making the path plain).
    pub fn long(path: &[u8]) -> bool {
        path.len() > SYNC_BYTES || path.iter().filter(|&&b| b == b'/').count() > SYNC_COMPONENTS
    }

    /// The walk of `path` with the real identifiers when `real`.
    pub fn new(path: &[u8], real: bool, follow: bool) -> Prewalk {
        let mut raw = [0u8; 512];
        let raw_len = path.len().min(raw.len());
        raw[..raw_len].copy_from_slice(&path[..raw_len]);
        Prewalk {
            raw,
            raw_len,
            planned: false,
            path: [0; 512],
            len: 0,
            pos: 0,
            cur: 0,
            hidden: Hidden::default(),
            real,
            follow,
            dotted: false,
        }
    }
}

/// What is left of an OPEN of a file of the layer once its name is walked: the three calls to the
/// data file service (the rights of the file, its description, the pass and the close), one in each
/// request of a job. A request that is not deferred runs them one after the other in its own step.
pub struct OpenCont {
    vp: [u8; 512],
    len: usize,
    phase: OpenPhase,
    handle: u32,
    /// The flags of the OPEN: the rights asked and the flags of the description.
    flags: u32,
    /// The OPEN is for writing and counts in `Core::open_writers`.
    counted: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OpenPhase {
    Stat,
    Open,
    Export,
}

impl Walked {
    pub fn path(&self) -> &[u8] {
        &self.path[..self.len]
    }

    /// The walk ended at a name the layer does not hold (the lower set's or none): an OPEN that
    /// creates makes it.
    pub fn is_missing(&self) -> bool {
        matches!(self.outcome, Outcome::Lower | Outcome::Absent)
    }

    /// The walk ended at a name of the lower set: an OPEN for writing copies it up.
    pub fn is_lower(&self) -> bool {
        self.outcome == Outcome::Lower
    }

    /// The path ended with a slash.
    pub fn trailing(&self) -> bool {
        self.trailing
    }
}

/// `from_volume` for the OPEN of a file for a program: the status WALKING of the data service (it did
/// nothing, since an open with TRUNCATE is a change) is answered `proto_layer::WALKING` on purpose,
/// and the client asks again every 20 ms with no limit of time.
/// `break-layerd-walk-open-raw` lets the code of the data service through as it was.
pub(crate) fn open_from_volume(status: Status) -> Status {
    if status == Status::Unknown(d::WALKING) && !cfg!(feature = "break-layerd-walk-open-raw") {
        return st(l::WALKING);
    }
    from_volume(status)
}

/// The mapping of a status of the volume to the status of the names.
pub(crate) fn from_volume(status: Status) -> Status {
    // The answer of a posted read that is not there yet is the step's own business (`wait()`).
    if crate::volume::is_wait(&status) {
        return status;
    }
    // The walk of the data service after a stop that was not clean: the step that met it is made
    // again (`Core::walk_hold`), so the status goes up as it is.
    if status == Status::Unknown(d::WALKING) {
        return status;
    }
    match status {
        Status::Unknown(code) => st(match code {
            d::NO_ENTRY => proto_fs::NO_ENTRY,
            d::NOT_DIRECTORY => proto_fs::NOT_DIRECTORY,
            d::IS_DIRECTORY => proto_fs::IS_DIRECTORY,
            d::ACCESS => proto_fs::ACCESS_DENIED,
            d::PERMISSION => proto_fs::PERMISSION,
            d::NAME_TOO_LONG => proto_fs::NAME_TOO_LONG,
            d::NO_SPACE => proto_fs::NO_SPACE,
            d::TABLE_FULL => proto_fs::TOO_MANY_FILES_IN_SYSTEM,
            d::TOO_MANY_OPEN => proto_fs::TOO_MANY_OPEN_FILES,
            d::READ_ONLY => proto_fs::READ_ONLY_FILESYSTEM,
            d::NOT_READY => l::NO_STORE,
            _ => l::IO,
        }),
        other => other,
    }
}

pub(crate) fn node_from(s: &d::Stat) -> R<NodeInfo> {
    let time = |ns: i64| Timestamp::from_ns(i128::from(ns));
    Ok(NodeInfo {
        kind: if s.kind == d::KIND_DIRECTORY { 1 } else { 2 },
        permissions: s.mode & 0o7777,
        device: 0,
        special_device: 0,
        inode: s.ino,
        links: u64::from(s.nlink.max(1)),
        uid: s.uid,
        gid: s.gid,
        size: s.size,
        block_size: 4096,
        blocks: s.size.div_ceil(512),
        access_time: time(s.atime)?,
        modify_time: time(s.mtime)?,
        change_time: time(s.ctime)?,
    })
}

pub(crate) fn attr_of(s: &d::Stat) -> posix_perm::Attr {
    posix_perm::Attr {
        kind: if s.kind == d::KIND_DIRECTORY {
            posix_perm::Kind::Directory
        } else {
            posix_perm::Kind::File
        },
        mode: s.mode & 0o7777,
        uid: s.uid,
        gid: s.gid,
    }
}

impl<'a, V: Volume, L: Lower> Core<'a, V, L> {
    pub fn new(
        index: &'a mut Index,
        scan: &'a mut Scan,
        work: &'a mut crate::reaper::Workers,
        volume: V,
        lower: L,
        epoch: u16,
    ) -> Core<'a, V, L> {
        Core {
            volume,
            lower,
            index,
            scan,
            work,
            composition: Composition::first(),
            state: State::Starting,
            reseeds: 0,
            copies_held: false,
            squash: crate::ops::SquashRun::new(),
            clearing: None,
            partial: false,
            guard_sent: false,
            live: *b"/.layers/00\0\0\0\0\0",
            live_len: 11,
            stack: [0; MAX_LINES],
            stack_len: 1,
            build_at: 0,
            table: Table::new(epoch),
            resolving: 0,
            writes: crate::change::Writes::default(),
            copies: crate::copy::Table::new(),
            cleared: 0,
            work_pending: false,
            work_walking: false,
            walk_hold: false,
            walk_wait: false,
            walk_ends: 0,
            reap_walk_seen: 0,
            reap_waits: false,
            wipe: WorkClear::new(),
            work_done: false,
            unnamed_removed: 0,
            unnamed_kept: 0,
            hash: crate::hashing::Hashing::new(),
            layer_decided: false,
            loading: false,
            raising: false,
            manifest_layers: 0,
            restarts: 0,
            chain_below: None,
            posting: cfg!(feature = "test-wait"),
            posting_changes: cfg!(feature = "test-wait"),
            post_place: 0,
            in_job: false,
            open_writers: 0,
            check_resume: None,
            pending_closes: [0; crate::orders::JOBS],
            pending_count: 0,
            waiting: false,
        }
    }

    /// Whether the last step got `wait()` (the flag is cleared).
    pub fn take_waiting(&mut self) -> bool {
        core::mem::take(&mut self.waiting)
    }

    /// The step in hand got `wait()`: it asks again when the data thread has answered.
    fn waits(&mut self) {
        self.waiting = true;
    }

    /// The calls of a step are orders of the data thread for `owner`, when the service posts.
    fn post_on(&mut self, owner: usize) {
        if self.posting {
            self.volume.post_begin(owner);
        }
    }

    fn post_off(&mut self) {
        if self.posting {
            self.volume.post_end();
        }
    }

    pub fn epoch(&self) -> u16 {
        self.table.epoch()
    }

    /// There is no data volume (the data file service said NOT_READY): the root has no layers to
    /// merge and is the RAM file service's alone, writes included (design 2.1, point 5). The
    /// service answers every SESSION with NO_STORE, so a program sends its paths to the file service
    /// itself (`posix_abi::layer`), and asks no guard of it.
    pub fn passes_all(&self) -> bool {
        self.state == State::NoStore
    }

    /// Asks the lower set's service for its write guard, once, when the index is built and the
    /// root is served (`State::Ready`): from then on the layer service is the only way to write a
    /// name of the root. Without a volume (`passes_all`) and while the build goes on nothing is
    /// asked. True when the guard is on after the call. An error leaves it unasked; the caller
    /// (`main.rs`) asks again in a later step and ends the instance after a number of refusals.
    pub fn guard_lower(&mut self) -> R<bool> {
        if self.state != State::Ready {
            return Ok(false);
        }
        if !self.guard_sent {
            self.lower.guard()?;
            self.guard_sent = true;
        }
        Ok(true)
    }

    pub fn descriptions(&self) -> usize {
        self.table.count()
    }

    // ------------------------------------------------------------------ FREEZE

    /// A FREEZE is ordered: no description may be opened for writing in the live layer until the
    /// worker has ended it, since the opens that take no lock (a plain open of a file of the layer,
    /// the calls that go on after it, a file that was made meanwhile) would pass the check of the
    /// writers. The answer is STARTING, which the client asks again.
    pub(crate) fn freeze_refuses(&self, flags: u32) -> R<()> {
        if n::open_writes(flags) && self.work.held_by(FREEZE_LOCK) {
            return Err(st(crate::starting::code(crate::starting::Cause::Lock)));
        }
        Ok(())
    }

    /// The decision of FREEZE, under the lock of the changes: the order for the worker, or the code
    /// of the refusal (BUSY while a change job runs, while a copy up is in work, or while a
    /// description is open for writing in the live layer; TOO_MANY at the limit of layers). The
    /// lock stays with the freeze until `freeze_done` or `freeze_abort`.
    pub fn freeze_begin(&mut self, note: &[u8]) -> Result<crate::freeze::Order, u32> {
        let kind = self.freeze_start(note)?;
        Ok(crate::freeze::Order {
            composition: self.composition,
            kind,
        })
    }

    /// `freeze_begin` without the copy of the composition: what the order holds besides it (the
    /// loop's step does not copy 3 KiB more than it must).
    pub fn freeze_start(&mut self, note: &[u8]) -> Result<crate::commit::Kind, u32> {
        if let Err(Status::Unknown(code)) = self.gate_op() {
            return Err(code);
        }
        let note = crate::composition::Note::new(note).ok_or(l::INVALID)?;
        if !self.work.lock(FREEZE_LOCK) {
            return Err(l::BUSY);
        }
        match self.freeze_checks() {
            Ok(()) => Ok(crate::commit::Kind::Freeze(note)),
            Err(code) => {
                self.work.unlock(FREEZE_LOCK);
                Err(code)
            }
        }
    }

    fn freeze_checks(&mut self) -> Result<(), u32> {
        if self.composition.held() >= crate::composition::MAX_LAYERS {
            return Err(l::TOO_MANY);
        }
        // A SQUASH moves names between the layers: no layer is frozen over it.
        if self.squash.phase != crate::ops::SqPhase::Idle {
            return Err(l::BUSY);
        }
        // An OPEN for writing that was asked of the data file service may open its description after
        // the WRITERS of the freeze has counted: it ends first.
        if self.open_writers > 0 {
            return Err(l::BUSY);
        }
        if self.copies.in_work() > 0 {
            return Err(l::BUSY);
        }
        Ok(())
    }

    /// The worker has ended the freeze: the live layer is the new one (the layer that was live is
    /// frozen) and the lock goes; the numbers of the layer frozen and of the new live layer, or the
    /// code of the failure.
    pub fn freeze_done(&mut self, ended: &crate::freeze::Ended) -> Result<(u8, u8), u32> {
        self.work.unlock(FREEZE_LOCK);
        if ended.code != 0 {
            return Err(ended.code);
        }
        let frozen = self.composition.live().number;
        self.composition = ended.composition;
        let live = self.composition.live().number;
        self.live[..11].copy_from_slice(&layer_root(live));
        self.live_len = 11;
        if self.stack_len < MAX_LINES {
            self.stack[self.stack_len] = live;
            self.stack_len += 1;
        }
        self.set_ranks();
        Ok((frozen, live))
    }

    /// A freeze that never reached the worker: the lock goes.
    pub fn freeze_abort(&mut self) {
        self.work.unlock(FREEZE_LOCK);
    }

    pub(crate) fn live_path(&self) -> &[u8] {
        &self.live[..self.live_len]
    }

    // ------------------------------------------------------------------ the start

    /// The start before the loop: reads COMPOSITION (or makes the first one), empties `work/`.
    /// The state after it is Starting (the index is to be built), NoStore, Damaged or Failed.
    pub fn prepare(&mut self) {
        self.state = match self.read_volume() {
            Ok(()) => State::Starting,
            Err(state) => state,
        };
    }

    fn read_volume(&mut self) -> Result<(), State> {
        let failed = |s: Status| match s {
            Status::Unknown(d::NOT_READY) => State::NoStore,
            other => State::Failed(match other {
                Status::Unknown(d::NO_SPACE) => l::NO_SPACE,
                _ => l::IO,
            }),
        };
        let mut text = [0u8; MAX_TEXT];
        let got = match self.read_file(COMPOSITION, &mut text) {
            Ok(len) => Some(len),
            Err(Status::Unknown(d::NO_ENTRY)) => None,
            Err(other) => return Err(failed(other)),
        };
        match got {
            None => {
                self.first_start().map_err(failed)?;
                self.composition = Composition::first();
            }
            Some(len) => match Composition::parse(&text[..len]) {
                Ok(c) => self.composition = c,
                // A file that does not parse is no composition.
                Err(_) => return Err(State::Damaged),
            },
        }
        let number = self.composition.live().number;
        self.live[..11].copy_from_slice(&layer_root(number));
        self.live_len = 11;
        self.make_stack();
        self.squash_resume();
        for i in 0..self.stack_len {
            let root = layer_root(self.stack[i]);
            match self.volume.stat(&root) {
                Ok(s) if s.kind == d::KIND_DIRECTORY => {}
                Ok(_) | Err(Status::Unknown(d::NO_ENTRY)) => return Err(State::Damaged),
                Err(e) => return Err(failed(e)),
            }
        }
        // Every layer that is not live and not the target of a SQUASH is read only for descriptions:
        // the frozen, deferred and removing ones (a table of at most 16 paths in the data file
        // service).
        for i in 0..self.composition.layers().len() {
            let l = self.composition.layers()[i];
            if matches!(
                l.state,
                LayerState::Frozen | LayerState::Deferred | LayerState::Removing
            ) {
                self.volume
                    .read_only(&layer_root(l.number))
                    .map_err(failed)?;
            }
        }
        // The directories of layers no row names, and `work/`, are emptied
        // by the first steps of the build (`clear_work_step`)
        if cfg!(feature = "break-layerd-unnamed-at-start") {
            self.remove_empty_unnamed().map_err(failed)?;
        }
        // `work/` is emptied by the first steps of the build (`clear_work_step`).
        if cfg!(feature = "break-layerd-work-at-start") {
            return self.clear_work().map_err(failed);
        }
        self.work_pending = true;
        Ok(())
    }

    /// The stack the build reads: the frozen layers, bottom first, and the live one. Deferred
    /// layers are no part of the merged view, and every layer of the stack must be on the volume.
    pub(crate) fn make_stack(&mut self) {
        self.stack_len = 0;
        for l in self.composition.layers() {
            if matches!(l.state, LayerState::Frozen | LayerState::Live) {
                self.stack[self.stack_len] = l.number;
                self.stack_len += 1;
            }
        }
        // The deliberate break `break-layerd-build-order`: the layers are read top first.
        if cfg!(feature = "break-layerd-build-order") {
            self.stack[..self.stack_len].reverse();
        }
        self.build_at = 0;
        self.set_ranks();
    }

    /// The order of the layers of the names: the stack, and the layer of a SQUASH over the layer it
    /// stands on (its moves put names in it, over the layers of the range).
    pub(crate) fn set_ranks(&mut self) {
        let mut order = [0u8; MAX_LINES];
        let mut n = 0;
        // At most one layer is the target of a SQUASH (`Composition::parse`).
        let layers = self.composition.layers();
        let target = layers.iter().find(|t| t.state == LayerState::Squash);
        for l in layers {
            if matches!(l.state, LayerState::Frozen | LayerState::Live) {
                order[n] = l.number;
                n += 1;
                if let Some(t) = target.filter(|t| t.parent == Some(l.number))
                    && n < MAX_LINES
                {
                    order[n] = t.number;
                    n += 1;
                }
            }
        }
        if cfg!(feature = "break-layerd-build-order") {
            order[..n].reverse();
        }
        self.index.set_ranks(&order[..n]);
    }

    /// The manifest of a sealed layer did not match: the root is raised (a write of COMPOSITION the
    /// worker makes) before the build goes on. True while that is not done.
    pub fn raising(&self) -> bool {
        self.raising
    }

    /// Whether the loop has nothing to do until the worker tells it something (a load with no
    /// chunk yet, the raise of the root).
    pub fn build_waits(&self) -> bool {
        self.raising || self.scan.waits()
    }

    /// The raise of the root is written: the build starts again over the new stack, with a new
    /// empty live layer over the last layer that matched.
    pub fn restart_build(&mut self) {
        self.raising = false;
        self.volume.load_cancel();
        let number = self.composition.live().number;
        self.live[..11].copy_from_slice(&layer_root(number));
        self.live_len = 11;
        self.make_stack();
        self.layer_decided = false;
        self.loading = false;
        self.chain_below = None;
        self.clearing = Some(0);
        // A new build: what the old one left at the thread is not its answer.
        self.volume.new_owner(BUILD_PLACE);
    }

    pub(crate) fn read_file(&mut self, path: &[u8], out: &mut [u8]) -> R<usize> {
        let h = self.volume.open(path, d::READ, 0)?;
        let mut len = 0;
        let result = loop {
            if len == out.len() {
                break Err(st(d::TOO_BIG));
            }
            match self.volume.read(h, &mut out[len..]) {
                Ok(0) => break Ok(len),
                Ok(k) => len += k,
                Err(e) => break Err(e),
            }
        };
        let closed = self.volume.close(h);
        result.and_then(|len| closed.map(|()| len))
    }

    /// The first start on a volume: `/.layers` (0700, user 0), `00` (0755), `work` (0700) and the
    /// COMPOSITION file made under a temporary name, synced and renamed.
    fn first_start(&mut self) -> R<()> {
        for (path, mode) in [
            (LAYERS_DIR, 0o700),
            (&b"/.layers/00"[..], 0o755),
            (WORK_DIR, 0o700),
        ] {
            match self.volume.mkdir(path, mode) {
                Ok(()) | Err(Status::Unknown(d::EXISTS)) => {}
                Err(e) => return Err(e),
            }
        }
        let mut text = [0u8; MAX_TEXT];
        let len = Composition::first().render(&mut text);
        let h = self
            .volume
            .open(COMPOSITION_TMP, d::WRITE | d::CREATE | d::TRUNCATE, 0o600)?;
        let written = (|| {
            let mut at = 0;
            while at < len {
                let k = self.volume.write(h, &text[at..len])?;
                if k == 0 {
                    return Err(st(d::NO_SPACE));
                }
                at += k;
            }
            self.volume.fsync(h)
        })();
        let closed = self.volume.close(h);
        written.and(closed)?;
        self.volume.rename(COMPOSITION_TMP, COMPOSITION)
    }

    /// A directory of a layer that COMPOSITION does not name is what a FREEZE left when it was cut
    /// before its commit: it is removed when it is empty, and a line is printed when it is not (a
    /// directory of the volume that holds files is never deleted without a row of COMPOSITION).
    #[cfg_attr(not(feature = "break-layerd-unnamed-at-start"), allow(dead_code))]
    fn remove_empty_unnamed(&mut self) -> R<()> {
        // One listing of `/.layers`: the directories with a two-digit name that no row names.
        let mut unnamed = [false; 100];
        let h = self.volume.open(LAYERS_DIR, d::READ | d::DIRECTORY, 0)?;
        let composition = self.composition;
        let listed = loop {
            let more = self.volume.read_dir(h, &mut |_, kind, name| {
                if let [a @ b'0'..=b'9', b @ b'0'..=b'9'] = name
                    && kind == d::KIND_DIRECTORY
                {
                    let n = (a - b'0') * 10 + (b - b'0');
                    if composition.layer(n).is_none() {
                        unnamed[usize::from(n)] = true;
                    }
                }
            });
            match more {
                Ok(true) => {}
                Ok(false) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        let _ = self.volume.close(h);
        listed?;
        for n in 0..100u8 {
            if !unnamed[usize::from(n)] {
                continue;
            }
            match self.volume.rmdir(&layer_root(n)) {
                Ok(()) => self.unnamed_removed += 1,
                Err(Status::Unknown(d::NOT_EMPTY)) => self.unnamed_kept += 1,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// A step that empties `work/` (what an interrupted change left, which no name refers to). The
    /// data service answers WALKING to the changes while it walks its volume after a stop that was
    /// not clean: the step then gives the status back, and the loop asks again at its next notice,
    /// so that the loop is free for the clients and the heartbeat in the meantime. Names removed
    /// are not removed again: the next try lists what is left.
    fn clear_work_step(&mut self) {
        self.volume.walk_waits(false);
        let done = self.work_step();
        match done {
            Ok(true) => {
                self.work_pending = false;
                self.work_walking = false;
                self.work_done = true;
            }
            Ok(false) => self.work_walking = false,
            Err(Status::Unknown(d::WALKING)) => self.work_walking = true,
            Err(Status::Unknown(d::NOT_READY)) => self.state = State::NoStore,
            Err(Status::Unknown(d::NO_SPACE)) => self.state = State::Failed(l::NO_SPACE),
            Err(_) => self.state = State::Failed(l::IO),
        }
    }

    /// One phase of the emptying: true when `work/` is empty. A phase that fails leaves the state
    /// where it was, so that asking again repeats it.
    fn work_step(&mut self) -> R<bool> {
        let aside: &[u8] = b"/.layers/q.keep";
        match self.wipe.phase {
            WorkPhase::Unnamed => {
                let mut unnamed = [false; 100];
                let h = self.volume.open(LAYERS_DIR, d::READ | d::DIRECTORY, 0)?;
                let composition = self.composition;
                let listed = loop {
                    let more = self.volume.read_dir(h, &mut |_, kind, name| {
                        if let [a @ b'0'..=b'9', b @ b'0'..=b'9'] = name
                            && kind == d::KIND_DIRECTORY
                        {
                            let n = (a - b'0') * 10 + (b - b'0');
                            if composition.layer(n).is_none() {
                                unnamed[usize::from(n)] = true;
                            }
                        }
                    });
                    match more {
                        Ok(true) => {}
                        Ok(false) => break Ok(()),
                        Err(e) => break Err(e),
                    }
                };
                let _ = self.volume.close(h);
                listed?;
                self.wipe.unnamed = unnamed;
                self.wipe.next = 0;
                self.wipe.phase = WorkPhase::UnnamedRm;
            }
            WorkPhase::UnnamedRm => {
                // The numbers no row names are the ones to remove: the others cost no step.
                while self.wipe.next < 100 && !self.wipe.unnamed[usize::from(self.wipe.next)] {
                    self.wipe.next += 1;
                }
                if self.wipe.next >= 100 {
                    self.wipe.phase = WorkPhase::Stat;
                } else {
                    match self.volume.rmdir(&layer_root(self.wipe.next)) {
                        Ok(()) => self.unnamed_removed += 1,
                        Err(Status::Unknown(d::NOT_EMPTY)) => self.unnamed_kept += 1,
                        Err(e) => return Err(e),
                    }
                    self.wipe.next += 1;
                }
            }
            WorkPhase::Stat => match self.volume.stat(WORK_DIR) {
                Ok(_) => self.wipe.phase = WorkPhase::Aside,
                Err(Status::Unknown(d::NO_ENTRY)) => {
                    self.volume.mkdir(WORK_DIR, 0o700)?;
                    return Ok(true);
                }
                Err(e) => return Err(e),
            },
            WorkPhase::Aside => {
                if let Some(t) = self.composition.squash_target() {
                    let q = crate::squash::q_path(t.number);
                    match self.volume.rename(&q, aside) {
                        Ok(()) => self.wipe.kept = true,
                        Err(Status::Unknown(d::NO_ENTRY)) => {}
                        Err(e) => return Err(e),
                    }
                }
                self.wipe.path[..WORK_DIR.len()].copy_from_slice(WORK_DIR);
                self.wipe.len = WORK_DIR.len();
                self.wipe.phase = WorkPhase::Open;
            }
            WorkPhase::Open => {
                self.wipe.handle = self.volume.open(
                    &self.wipe.path[..self.wipe.len],
                    d::READ | d::DIRECTORY,
                    0,
                )?;
                self.wipe.phase = WorkPhase::List;
            }
            WorkPhase::List => {
                let mut names = [[0u8; NAME_MAX]; BATCH];
                let mut lens = [0usize; BATCH];
                let mut kinds = [0u32; BATCH];
                let mut count = 0;
                let more = self
                    .volume
                    .read_dir(self.wipe.handle, &mut |_, kind, name| {
                        if name == b"." || name == b".." || count == BATCH || name.len() > NAME_MAX
                        {
                            return;
                        }
                        names[count][..name.len()].copy_from_slice(name);
                        lens[count] = name.len();
                        kinds[count] = kind;
                        count += 1;
                    });
                let _ = self.volume.close(self.wipe.handle);
                more?;
                self.wipe.names = names;
                self.wipe.lens = lens;
                self.wipe.kinds = kinds;
                self.wipe.count = count;
                self.wipe.at = 0;
                self.wipe.phase = if count > 0 {
                    WorkPhase::Next
                } else if self.wipe.len == WORK_DIR.len() {
                    WorkPhase::Restore
                } else {
                    WorkPhase::Rmdir
                };
            }
            WorkPhase::Next => {
                let (len, i) = (self.wipe.len, self.wipe.at);
                let end = len + 1 + self.wipe.lens[i];
                if end > PATH_MAX {
                    return Err(st(d::NAME_TOO_LONG));
                }
                self.wipe.path[len] = b'/';
                let name = self.wipe.names[i];
                self.wipe.path[len + 1..end].copy_from_slice(&name[..self.wipe.lens[i]]);
                if self.wipe.kinds[i] == d::KIND_DIRECTORY {
                    self.wipe.len = end;
                    self.wipe.phase = WorkPhase::Open;
                } else {
                    self.volume.unlink(&self.wipe.path[..end])?;
                    self.cleared += 1;
                    self.wipe.at += 1;
                    if self.wipe.at == self.wipe.count {
                        self.wipe.phase = WorkPhase::Open;
                    }
                }
            }
            WorkPhase::Rmdir => {
                self.volume.rmdir(&self.wipe.path[..self.wipe.len])?;
                self.cleared += 1;
                while self.wipe.path[self.wipe.len - 1] != b'/' {
                    self.wipe.len -= 1;
                }
                self.wipe.len -= 1;
                self.wipe.phase = WorkPhase::Open;
            }
            WorkPhase::Restore => {
                if self.wipe.kept {
                    let t = self.composition.squash_target();
                    if let Some(t) = t {
                        self.volume
                            .rename(aside, &crate::squash::q_path(t.number))?;
                    }
                    self.wipe.kept = false;
                }
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// A step of the loop's own calls met WALKING: the change that was begun is not made, the step
    /// is made again when the notice comes (`maintenance`).
    pub fn walk_held(&mut self) {
        self.walk_hold = true;
    }

    /// The data file service told the end of its walk: the held changes go on.
    pub fn walk_ended(&mut self) {
        self.walk_ends = self.walk_ends.wrapping_add(1);
        self.walk_wait = false;
        self.walk_hold = false;
    }

    /// An order of the change thread came back WALKING: the loop holds the step until the end of the
    /// walk is told, unless it was told since the order was posted (`seen` is `walk_ends` then):
    /// the step is made again at once. Whether the hold was set.
    pub fn hold_for_walk(&mut self, posts: bool, seen: u32) -> bool {
        if posts && seen != self.walk_ends && !cfg!(feature = "break-layerd-walk-end-lost") {
            return false;
        }
        self.walk_hold = true;
        self.walk_wait = posts;
        true
    }

    /// The reaper has work it can do now (not while the data service walks its volume).
    pub fn reap_runnable(&self) -> bool {
        // The break `break-layerd-walk-end-lost`: the reaper waits for an end of the walk that is
        // gone, whatever the timing of the walk and of the threads: it never runs.
        !cfg!(feature = "break-layerd-walk-end-lost")
            && self.reaping()
            && !self.walk_hold
            && !self.reap_waits
    }

    /// Whether the last step of the emptying of `work/` came back WALKING: the step is asked for
    /// again at the next notice and not at once.
    pub fn work_paused(&self) -> bool {
        self.work_pending && self.work_walking
    }

    /// The emptying of `work/` ended: the number of names it removed, once.
    pub fn take_work_done(&mut self) -> Option<u32> {
        core::mem::take(&mut self.work_done).then_some(self.cleared)
    }

    /// Empties `work/` in one call (the break `break-layerd-work-at-start`): it holds what an
    /// interrupted change left, which no name refers to.
    #[cfg_attr(not(feature = "break-layerd-work-at-start"), allow(dead_code))]
    fn clear_work(&mut self) -> R<()> {
        match self.volume.stat(WORK_DIR) {
            Ok(_) => {}
            Err(Status::Unknown(d::NO_ENTRY)) => {
                return self.volume.mkdir(WORK_DIR, 0o700);
            }
            Err(e) => return Err(e),
        }
        // The list of the moves of a SQUASH that was cut is the one thing in `work/` that is not
        // left over: it steps out of the directory while the rest is removed.
        let keep = self
            .composition
            .squash_target()
            .map(|t| crate::squash::q_path(t.number));
        let aside: &[u8] = b"/.layers/q.keep";
        let kept = match keep {
            Some(q) => match self.volume.rename(&q, aside) {
                Ok(()) => true,
                Err(Status::Unknown(d::NO_ENTRY)) => false,
                Err(e) => return Err(e),
            },
            None => false,
        };
        let cleared = self.remove_inside(WORK_DIR);
        if kept && let Some(q) = keep {
            self.volume.rename(aside, &q)?;
        }
        cleared
    }

    /// Removes everything below `root`, depth first with no recursion: the path of the directory
    /// being emptied is one buffer, a directory that is found is entered, and an empty one is
    /// removed and left. The depth is the longest path the volume holds (`PATH_MAX`), and a name is
    /// as long as the volume allows.
    pub(crate) fn remove_inside(&mut self, root: &[u8]) -> R<()> {
        let mut path = [0u8; PATH_MAX];
        let mut len = root.len();
        path[..len].copy_from_slice(root);
        loop {
            // The names of one batch of the directory, then their removal; a listing that finds
            // the directory empty ends it.
            let mut names = [[0u8; NAME_MAX]; BATCH];
            let mut lens = [0usize; BATCH];
            let mut kinds = [0u32; BATCH];
            let mut count = 0;
            let h = self.volume.open(&path[..len], d::READ | d::DIRECTORY, 0)?;
            let more = self.volume.read_dir(h, &mut |_, kind, name| {
                if name == b"." || name == b".." || count == BATCH || name.len() > NAME_MAX {
                    return;
                }
                names[count][..name.len()].copy_from_slice(name);
                lens[count] = name.len();
                kinds[count] = kind;
                count += 1;
            });
            let _ = self.volume.close(h);
            more?;
            if count == 0 {
                if len == root.len() {
                    return Ok(());
                }
                self.volume.rmdir(&path[..len])?;
                if root == WORK_DIR {
                    self.cleared += 1;
                }
                while path[len - 1] != b'/' {
                    len -= 1;
                }
                len -= 1;
                continue;
            }
            for i in 0..count {
                let at = len + 1 + lens[i];
                if at > PATH_MAX {
                    return Err(st(d::NAME_TOO_LONG));
                }
                path[len] = b'/';
                path[len + 1..at].copy_from_slice(&names[i][..lens[i]]);
                if kinds[i] == d::KIND_DIRECTORY {
                    len = at;
                    break;
                }
                self.volume.unlink(&path[..at])?;
                if root == WORK_DIR {
                    self.cleared += 1;
                }
            }
        }
    }

    /// One step of the build of the index; true when it is done. A failure ends the build and
    /// leaves the state `Failed`.
    pub fn build_step(&mut self) -> bool {
        if self.state != State::Starting {
            return true;
        }
        self.scan.part = 20;
        if self.work_pending {
            self.clear_work_step();
            // `break-layerd-build-over-work`: the build goes on beside the emptying of `work/`.
            if !cfg!(feature = "break-layerd-build-over-work") {
                return false;
            }
        }
        if let Some(from) = self.clearing {
            self.scan.part = 21;
            self.clearing = self.index.clear_step(from);
            if self.clearing.is_none() {
                self.scan.reset();
            }
            return false;
        }
        if self.raising {
            return false;
        }
        let layer = self.stack[self.build_at.min(self.stack_len.saturating_sub(1))];
        let root = layer_root(layer);
        // A sealed frozen layer is read from its MANIFEST when the volume has a loader (`feed`).
        if !self.layer_decided {
            self.scan.part = 22;
            self.layer_decided = true;
            let sealed = self
                .composition
                .layer(layer)
                .filter(|l| l.state == LayerState::Frozen)
                .and_then(|l| l.root);
            if self.build_at == 0 || sealed.is_none() {
                self.chain_below = None;
            }
            if let Some(sealed) = sealed {
                // The chain id of the layer is worked out again from the roots below it; one that
                // is not COMPOSITION's raises the root as a root that does not match.
                // One hash in a step: the chain id of the layer below was worked out in the step
                // before it.
                let parent = self.composition.layer(layer).and_then(|l| l.parent);
                let below = match parent {
                    None => None,
                    Some(_) => self.chain_below,
                };
                let want = if parent.is_some() && below.is_none() {
                    None
                } else {
                    Some(crate::manifest::chain(below.as_ref(), &sealed))
                };
                self.chain_below = want;
                let kept = self.composition.layer(layer).and_then(|l| l.chain);
                if want.is_some() && kept != want {
                    self.hash.raise = Some(layer);
                    self.raising = true;
                    return false;
                }
                match self.volume.load_begin(layer, &sealed) {
                    Ok(true) => {
                        self.loading = true;
                        self.manifest_layers += 1;
                    }
                    Ok(false) => {}
                    Err(Status::Unknown(d::NOT_READY)) => {
                        self.state = State::NoStore;
                        return true;
                    }
                    Err(_) => {
                        self.state = State::Failed(l::IO);
                        return true;
                    }
                }
            }
            return false;
        }
        self.post_on(BUILD_PLACE);
        let mut stepped = if self.loading {
            self.scan.load_step(self.index, &mut self.volume, layer)
        } else {
            self.scan.step(self.index, &mut self.volume, &root, layer)
        };
        // The deliberate break: the whole layer in one step.
        while cfg!(feature = "break-layerd-one-step") && stepped == Ok(Progress::More) {
            stepped = if self.loading {
                self.scan.load_step(self.index, &mut self.volume, layer)
            } else {
                self.scan.step(self.index, &mut self.volume, &root, layer)
            };
        }
        self.post_off();
        match stepped {
            // The answer of a read the step posted is not there: the step asks again when the
            // data thread has answered (`take_waiting`).
            Err(Failure::Volume(s)) if crate::volume::is_wait(&s) => {
                self.waits();
                false
            }
            Ok(Progress::More) => false,
            // The next layer of the stack, from the bottom up.
            Ok(Progress::Done) if self.build_at + 1 < self.stack_len => {
                self.build_at += 1;
                self.scan.next_layer();
                self.layer_decided = false;
                self.loading = false;
                false
            }
            Ok(Progress::Done) => {
                self.partial = self.scan.skipped_names + self.scan.skipped_marks != 0;
                self.state = State::Ready;
                true
            }
            Err(Failure::Reseed) => {
                // Both buckets of a name are full: the build starts again under another seed, a
                // few times at most.
                self.reseeds += 1;
                self.scan.patient = self.reseeds < RESEEDS;
                self.index
                    .set_seed(next_seed(self.index.seed(), u64::from(self.reseeds)));
                self.clearing = Some(0);
                self.volume.new_owner(BUILD_PLACE);
                self.build_at = 0;
                self.layer_decided = false;
                self.loading = false;
                self.volume.load_cancel();
                false
            }
            Err(Failure::Mismatch) => {
                // The layer does not match its manifest: the root is raised to the layer below it
                // (the worker writes COMPOSITION), and the build starts again.
                self.volume.load_cancel();
                self.hash.raise = Some(layer);
                self.raising = true;
                false
            }
            Err(Failure::Restart) => {
                // The MANIFEST of a layer changed between the two reads of it: the index is
                // cleared and built again, a few times at most.
                self.volume.load_cancel();
                self.restarts += 1;
                if self.restarts > RESEEDS {
                    self.state = State::Failed(l::IO);
                    return true;
                }
                self.clearing = Some(0);
                self.volume.new_owner(BUILD_PLACE);
                self.build_at = 0;
                self.layer_decided = false;
                self.loading = false;
                false
            }
            Err(Failure::NoSpace) => {
                self.state = State::Failed(l::NO_SPACE);
                true
            }
            Err(Failure::Volume(s)) => {
                self.state = match s {
                    Status::Unknown(d::NOT_READY) => State::NoStore,
                    _ => State::Failed(l::IO),
                };
                true
            }
        }
    }

    /// The names and the marks the build left out for the buckets.
    pub fn left_out(&self) -> (u32, u32) {
        (self.scan.skipped_names, self.scan.skipped_marks)
    }

    /// The directories the build left out for a path past the volume's limit.
    pub fn skipped(&self) -> u32 {
        self.scan.skipped
    }

    pub fn build_steps(&self) -> u32 {
        self.scan.steps
    }

    /// What the last step of the build did (`Scan::part`), for the detail of its line.
    pub fn build_part(&self) -> u8 {
        self.scan.part
    }

    // ------------------------------------------------------------------ proto_layer

    /// The code a request of the names answers while the service cannot serve: STARTING until the
    /// index is built and the RAM file service has accepted GUARD (`guard_lower`), so that no name is
    /// served while a write can still pass the layers.
    pub(crate) fn gate(&self) -> Result<(), Status> {
        self.gate_names()
    }

    /// Whether the index is being built: the names answer BUILDING (the start, or the rebuild after
    /// a ROLLBACK), and a program may wait for the event READY.
    pub fn building(&self) -> bool {
        match self.state {
            State::Starting => true,
            State::Ready => !self.guard_sent,
            _ => false,
        }
    }

    /// The gate of the operations of `proto_layer` (LIST, FREEZE, the check): STARTING while the
    /// index is built (`starting::ops_code`).
    pub(crate) fn gate_op(&self) -> Result<(), Status> {
        match self.gate_names() {
            Err(Status::Unknown(code)) => Err(st(crate::starting::ops_code(code))),
            other => other,
        }
    }

    fn gate_names(&self) -> Result<(), Status> {
        match self.state {
            State::Ready if self.guard_sent => Ok(()),
            State::Ready => Err(st(crate::starting::building())),
            State::Starting => Err(st(crate::starting::building())),
            State::NoStore => Err(st(l::NO_STORE)),
            State::Damaged => Err(st(l::DAMAGED)),
            State::Failed(code) => Err(st(code)),
        }
    }

    /// The reply of STATUS after its status: `orders` is the orders in the queue and what the first
    /// waits for (`queue::waits`).
    pub fn status(&self, w: &mut Writer, progress: u64, orders: (u8, u8)) -> R<()> {
        let flags = match self.state {
            State::Starting => l::STATUS_STARTING,
            State::NoStore => l::STATUS_NO_STORE,
            State::Ready if !self.guard_sent => l::STATUS_STARTING,
            State::Ready if self.partial => l::STATUS_PARTIAL,
            State::Ready => 0,
            State::Damaged => return Err(st(l::DAMAGED)),
            State::Failed(code) => return Err(st(code)),
        };
        let flags = flags
            | if self.has_unsealed() {
                l::STATUS_UNSEALED
            } else {
                0
            }
            | if self.hash.degraded {
                l::STATUS_DEGRADED
            } else {
                0
            };
        let (job, queued) = self.job_summary();
        let (added, deleted) = self.index.counts();
        let stat = l::Stat {
            live: u32::from(self.composition.live().number),
            frozen: self
                .composition
                .layers()
                .iter()
                .filter(|x| x.state == LayerState::Frozen)
                .count() as u32,
            deferred: self
                .composition
                .layers()
                .iter()
                .filter(|x| x.state == LayerState::Deferred)
                .count() as u32,
            flags,
            generation: 1,
            added,
            changed: 0,
            deleted,
            names: self.index.names(),
            bytes: 0,
            job,
            queued,
            done: if job == l::JOB_NONE { 0 } else { progress },
            total: if job == l::JOB_NONE { 0 } else { progress },
            orders: orders.0,
            waits: orders.1,
        };
        w.u32(0)?;
        stat.write(w)
    }

    /// The entry `at` of LIST: the lower set first, then the layers as COMPOSITION lists them.
    fn list_entry(&self, at: usize) -> Option<l::Entry<'_>> {
        let zero = [0u8; l::DIGEST_LEN];
        if at == 0 {
            return Some(l::Entry {
                number: l::NO_NUMBER,
                kind: l::KIND_PACKAGES,
                flags: l::ENTRY_SEALED,
                parent: l::NO_NUMBER,
                composition: 0,
                root: zero,
                chain: zero,
                lower: zero,
                bytes: 0,
                time: 0,
                note: b"",
            });
        }
        let layer = self.composition.layers().get(at - 1)?;
        let live = layer.state == LayerState::Live;
        let mut flags = 0;
        if layer.sealed {
            flags |= l::ENTRY_SEALED;
        }
        match layer.state {
            LayerState::Deferred => flags |= l::ENTRY_DEFERRED,
            LayerState::Removing => flags |= l::ENTRY_REMOVING,
            LayerState::Squash => flags |= l::ENTRY_SQUASH,
            LayerState::Live | LayerState::Frozen => {}
        }
        if layer.damaged {
            flags |= l::ENTRY_DAMAGED;
        }
        Some(l::Entry {
            number: u32::from(layer.number),
            kind: if live { l::KIND_LIVE } else { l::KIND_FROZEN },
            flags,
            parent: layer.parent.map_or(l::NO_NUMBER, u32::from),
            composition: 0,
            root: layer.root.unwrap_or(zero),
            chain: layer.chain.unwrap_or(zero),
            lower: zero,
            bytes: layer.bytes,
            time: layer.time,
            note: layer.note.as_bytes(),
        })
    }

    /// The reply of LIST: the lower set and the layers, `LIST_MAX` entries a page, from `first`.
    pub fn list(&self, first: u32, w: &mut Writer) -> R<()> {
        self.gate_op()?;
        let total = 1 + self.composition.layers().len();
        let from = (first as usize).min(total);
        let count = (total - from).min(l::LIST_MAX as usize);
        let next = if from + count < total {
            (from + count) as u32
        } else {
            0
        };
        w.u32(0)?;
        l::write_list_head(count as u32, next, w)?;
        for at in from..from + count {
            if let Some(e) = self.list_entry(at) {
                e.write(w)?;
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------ the names

    /// The walk ended at a file of a frozen layer: an OPEN for writing copies it up first, as it
    /// copies a file of the lower set.
    pub(crate) fn frozen_file(&self, outcome: Outcome) -> bool {
        match outcome {
            Outcome::Upper(id) if id != 0 => self
                .index
                .entry(id)
                .is_some_and(|e| e.kind == Kind::File && e.layer != self.composition.live().number),
            _ => false,
        }
    }

    /// Whether an OPEN for writing of the walked name goes through the copy up: a name of the lower
    /// set or a file of a frozen layer.
    pub fn needs_copy(&self, walked: &Walked) -> bool {
        walked.is_lower() || self.frozen_file(walked.outcome)
    }

    /// The path of the entry `id` on the volume. A symbolic link is the file
    /// `.wh..wh.lnk.<name>` in the directory of the name.
    pub(crate) fn vpath(&self, id: u32, out: &mut [u8; 512]) -> R<usize> {
        let root = self.root_of(id);
        let n = Scan::volume_path(self.index, &root, id, out)
            .ok_or_else(|| st(proto_fs::NAME_TOO_LONG))?;
        if self.index.entry(id).is_none_or(|e| e.kind != Kind::Link) {
            return Ok(n);
        }
        let at = out[..n].iter().rposition(|&b| b == b'/').unwrap_or(0) + 1;
        let prefix = crate::scan::LINK_PREFIX;
        if n + prefix.len() > out.len() {
            return Err(st(proto_fs::NAME_TOO_LONG));
        }
        out.copy_within(at..n, at + prefix.len());
        out[at..at + prefix.len()].copy_from_slice(prefix);
        Ok(n + prefix.len())
    }

    /// The directory of the layer the entry `id` lies in (`/.layers/NN`): the live layer's for the
    /// root and for an entry the index no longer holds.
    pub(crate) fn root_of(&self, id: u32) -> [u8; 11] {
        match self.index.entry(id) {
            Some(e) if id != 0 => layer_root(e.layer),
            _ => layer_root(self.composition.live().number),
        }
    }

    /// The volume path of the entry `id` a walk reached: the live layer's path and the plain path
    /// of the walk, which names the chain of the entry exactly (each component was matched by its
    /// name), where the way up the index costs 70 ticks for each level, 17,000 for the deepest
    /// path.
    fn vpath_of(&self, walked: &Walked, id: u32, out: &mut [u8; 512]) -> R<usize> {
        let root = self.root_of(id);
        let live = &root[..];
        let plain = walked.path();
        let plain = match plain.strip_suffix(b"/") {
            Some(rest) if !rest.is_empty() => rest,
            _ => plain,
        };
        let end = live.len() + plain.len();
        // A link's file has another name, and a path with a `..` does not name the chain.
        let dotted = walked.dotted;
        let link = self.index.entry(id).is_some_and(|e| e.kind == Kind::Link);
        if id == 0 || dotted || link || plain.first() != Some(&b'/') || end > out.len() {
            return self.vpath(id, out);
        }
        out[..live.len()].copy_from_slice(live);
        out[live.len()..end].copy_from_slice(plain);
        Ok(end)
    }

    /// A seal or a check holds the lock of the freezes.
    pub fn sealing(&self) -> bool {
        self.work.busy()
    }

    /// Whether a request can be walked in steps: the service answers (not STARTING or damaged).
    pub fn walkable(&self) -> bool {
        self.state == State::Ready
    }

    /// One step of a long walk: `lookup::STEP` components of `pw`; the result when the walk is done.
    pub fn prewalk_step(&self, who: &Vouched, pw: &mut Prewalk) -> Option<Walked> {
        // The first step makes the path plain (about 13,000 ticks for a path of 253 components).
        if !pw.planned {
            (pw.len, pw.dotted) = normalize_dots(&pw.raw[..pw.raw_len], &mut pw.path);
            pw.planned = true;
            return None;
        }
        let mut walk = Walk::resume(&pw.path[..pw.len], pw.pos, pw.cur, pw.hidden);
        if !pw.follow {
            walk = walk.no_follow();
        }
        let step = walk.advance(self.index, who.identity(pw.real), crate::lookup::STEP);
        (pw.pos, pw.cur, pw.hidden) = walk.state();
        let trailing = walk.trailing_slash();
        match step {
            crate::lookup::Step::More => None,
            crate::lookup::Step::Done(outcome) => Some(Walked {
                outcome,
                trailing,
                path: pw.path,
                len: pw.len,
                dotted: pw.dotted,
                hidden: walk.hidden(),
            }),
        }
    }

    /// Whether a STAT or an ACCESS of `path` ends in a call to the data file service: the name is
    /// one of the layer (a link, a name of the lower set, an absent one and a refused one are
    /// answered from the index and the RAM file service). The walk is the one of the request
    /// itself, a few components of the index.
    pub fn asks_data(&self, c: &Client<'_>, path: &[u8], real: bool, follow: bool) -> bool {
        matches!(self.walk(c, path, real, follow).outcome, Outcome::Upper(_))
    }

    /// The walk of `path` after it is made plain (`lookup::normalize`), with the real identifiers
    /// when `real` (ACCESS with `ACCESS_REAL`) and the effective ones otherwise.
    pub(crate) fn walk(&self, c: &Client<'_>, path: &[u8], real: bool, follow: bool) -> Walked {
        let mut plain = [0u8; 512];
        let (len, dotted) = normalize_dots(path, &mut plain);
        let walk = if follow {
            Walk::new(&plain[..len])
        } else {
            Walk::new(&plain[..len]).no_follow()
        };
        let trailing = walk.trailing_slash();
        let mut walk = walk;
        let outcome = loop {
            if let crate::lookup::Step::Done(o) =
                walk.advance(self.index, c.who.identity(real), crate::lookup::STEP)
            {
                break o;
            }
        };
        Walked {
            outcome,
            trailing,
            path: plain,
            len,
            dotted,
            hidden: walk.hidden(),
        }
    }

    /// A failure of a walk, as a status.
    pub(crate) fn refusal(outcome: Outcome) -> Status {
        st(match outcome {
            Outcome::Absent => proto_fs::NO_ENTRY,
            Outcome::NotDir => proto_fs::NOT_DIRECTORY,
            Outcome::Denied => proto_fs::ACCESS_DENIED,
            Outcome::NameTooLong => proto_fs::NAME_TOO_LONG,
            _ => proto_fs::INVALID_ARGUMENT,
        })
    }

    pub(crate) fn redirect(path: &[u8], target: u32, w: &mut Writer) -> R<()> {
        Redirect {
            target,
            index: 0,
            links: 0,
            path,
        }
        .write(w)
    }

    fn redirect_for(outcome: Outcome, path: &[u8], w: &mut Writer) -> Option<R<()>> {
        match outcome {
            Outcome::Lower | Outcome::PassThrough { data: false } => {
                Some(Self::redirect(path, proto_fs::REDIRECT_RAM, w))
            }
            Outcome::PassThrough { data: true } => {
                Some(Self::redirect(path, proto_fs::REDIRECT_DATA, w))
            }
            _ => None,
        }
    }

    /// OPEN (`names::read_open` has checked the request).
    pub fn open(
        &mut self,
        c: &Client<'_>,
        flags: u32,
        path: &[u8],
        w: &mut Writer,
    ) -> R<Done<V::Pass>> {
        self.open_walked(c, flags, None, false, path, w)
    }

    /// OPEN of a path the walk of which was made in steps (`prewalk_step`), or of `path` when None.
    /// With `stepwise` the open of a file of the layer ends in `Done::Continue`: its calls to the
    /// data file service go on with `open_continue`, one in each step (a copy of the state is a
    /// copy of 530 bytes, 1,600 ticks under -icount, so the request that does all the calls in
    /// its own step does not make it).
    pub fn open_walked(
        &mut self,
        c: &Client<'_>,
        flags: u32,
        walked: Option<Walked>,
        stepwise: bool,
        path: &[u8],
        w: &mut Writer,
    ) -> R<Done<V::Pass>> {
        self.gate()?;
        let creates = flags & proto_fs::CREATE != 0;
        let excl = flags & proto_fs::EXCLUSIVE != 0;
        // A name that is made (CREATE and EXCLUSIVE) is not followed at its end.
        let follow = flags & proto_fs::NO_FOLLOW == 0 && !(creates && excl);
        let walked = walked.unwrap_or_else(|| self.walk(c, path, false, follow));
        let (outcome, trailing) = (walked.outcome, walked.trailing);
        if let Outcome::Link { id, start, end } = outcome {
            return self
                .link_redirect(&walked, id, start, end, w)
                .map(|()| Done::Written);
        }
        // The names the root passes through are the services' own, writes included. A name that
        // the layer of the user does not hold is made in the layer when it is not there (in the
        // lower set too), and a name of the lower set that is opened for writing is copied up
        // first (the answer is COPYING, `copy`).
        let writes = n::open_writes(flags);
        let makes = creates && matches!(outcome, Outcome::Lower | Outcome::Absent);
        if (makes || writes && (outcome == Outcome::Lower || self.frozen_file(outcome)))
            && let Some(done) = self.create_and_open(c, flags, &walked, w)?
        {
            return Ok(done);
        }
        if let Some(done) = Self::redirect_for(outcome, walked.path(), w) {
            return done.map(|()| Done::Written);
        }
        let Outcome::Upper(id) = outcome else {
            return Err(Self::refusal(outcome));
        };
        // A create of a name of the layer opens it, and with EXCLUSIVE it is there.
        if creates && excl {
            return Err(st(proto_fs::ALREADY_EXISTS));
        }
        let entry_kind = self.index.entry(id).map(|e| e.kind);
        if entry_kind == Some(Kind::Link) {
            return Err(st(proto_fs::LOOP));
        }
        let is_dir = id == 0 || entry_kind == Some(Kind::Dir);
        if is_dir {
            if writes {
                return Err(st(proto_fs::IS_DIRECTORY));
            }
            let attr = self
                .index
                .attr(id)
                .ok_or_else(|| st(proto_fs::NOT_DIRECTORY))?;
            if !permits(c.who.identity(false), &attr, READ) {
                return Err(st(proto_fs::ACCESS_DENIED));
            }
            // Every limit of the descriptions, of the session, of the process and of the service,
            // is the service's own table: ENFILE.
            let handle = self
                .table
                .make(c.owner, c.who.pid, id, walked.hidden)
                .map_err(|_: Refused| st(proto_fs::TOO_MANY_FILES_IN_SYSTEM))?;
            OpenAnswer::Directory { handle }.write(w)?;
            return Ok(Done::Written);
        }
        if flags & proto_fs::DIRECTORY_ONLY != 0 || trailing {
            return Err(st(proto_fs::NOT_DIRECTORY));
        }
        self.freeze_refuses(flags)?;
        let mut vp = [0u8; 512];
        let len = self.vpath_of(&walked, id, &mut vp)?;
        if stepwise {
            return Ok(Done::Continue(OpenCont {
                vp,
                len,
                phase: OpenPhase::Stat,
                handle: 0,
                flags,
                counted: false,
            }));
        }
        let path = &vp[..len];
        self.open_rights(c, path, flags)
            .map_err(|e| self.moving(e))?;
        let handle = self
            .volume
            .open(path, Self::wire_flags(flags), 0)
            .map_err(open_from_volume)
            .map_err(|e| self.moving(e))?;
        self.open_pass(handle, w)
    }

    /// The flags of the data file service for the flags of an OPEN of a file of the layer: the
    /// access asked, and for a write the cut and the append.
    pub(crate) fn wire_flags(flags: u32) -> u32 {
        let writes = n::open_writes(flags);
        // The open is for the program that gets the pass: it takes from the places of programs.
        let mut wire = d::FOR_PROGRAM;
        if flags & 3 != proto_fs::WRITE_ONLY {
            wire |= d::READ;
        }
        // The description keeps it, F_GETFL and a later F_SETFL included: every write through
        // the pass is synced before it is answered.
        if flags & proto_fs::SYNC != 0 && !cfg!(feature = "break-layerd-sync") {
            wire |= d::SYNC;
        }
        if writes {
            wire |= d::WRITE;
            if flags & proto_fs::TRUNCATE != 0 {
                wire |= d::TRUNCATE;
            }
            if flags & proto_fs::APPEND != 0 {
                wire |= d::APPEND;
            }
        }
        wire
    }

    /// The right to read and to write (as `flags` ask) the file at `path` on the volume.
    pub(crate) fn open_rights(&mut self, c: &Client<'_>, path: &[u8], flags: u32) -> R<()> {
        let stat = self.volume.stat(path).map_err(from_volume)?;
        let mut bits = 0;
        if flags & 3 != proto_fs::WRITE_ONLY {
            bits |= READ;
        }
        if n::open_writes(flags) {
            bits |= WRITE;
        }
        if permits(c.who.identity(false), &attr_of(&stat), bits) {
            Ok(())
        } else {
            Err(st(proto_fs::ACCESS_DENIED))
        }
    }

    /// The pass of the description `handle`, which closes whatever the pass came to.
    pub(crate) fn open_pass(&mut self, handle: u32, w: &mut Writer) -> R<Done<V::Pass>> {
        let pass = self.volume.export(handle);
        // The answer of a posted EXPORT is not there: the description stays open for the next try.
        if pass.as_ref().is_err_and(crate::volume::is_wait) {
            return Err(crate::volume::wait());
        }
        let _ = self.volume.close(handle);
        let pass = pass.map_err(from_volume)?;
        OpenAnswer::Pass.write(w)?;
        Ok(Done::Pass(pass))
    }

    /// The next call of the OPEN of a file of the layer: the rights, then the description, then
    /// the pass (and the close of the description, whatever the pass came to).
    pub fn open_continue(
        &mut self,
        c: &Client<'_>,
        mut cont: OpenCont,
        w: &mut Writer,
    ) -> R<Done<V::Pass>> {
        let place = self.post_place;
        self.post_on(place);
        let stepped = self.open_phase(c, &mut cont, w);
        self.post_off();
        // The OPEN for writing that ends here (its pass is given, or it failed) no longer counts.
        if cont.counted
            && !matches!(&stepped, Ok(None))
            && !matches!(&stepped, Err(e) if crate::volume::is_wait(e))
        {
            debug_assert!(
                self.open_writers > 0,
                "a release of an open for writing that was not counted"
            );
            self.open_writers -= 1;
        }
        match stepped {
            // The answer of the read this step posted is not there: the step stays in its phase
            // and asks again when the data thread has answered.
            Err(e) if crate::volume::is_wait(&e) => {
                self.waits();
                Ok(Done::Continue(cont))
            }
            Err(e) => Err(e),
            Ok(Some(done)) => Ok(done),
            Ok(None) => Ok(Done::Continue(cont)),
        }
    }

    /// The call of the phase `cont` is in: None when the phase is done and the next one follows.
    fn open_phase(
        &mut self,
        c: &Client<'_>,
        cont: &mut OpenCont,
        w: &mut Writer,
    ) -> R<Option<Done<V::Pass>>> {
        let path = &cont.vp[..cont.len];
        match cont.phase {
            OpenPhase::Stat => {
                self.open_rights(c, path, cont.flags)
                    .map_err(|e| self.moving(e))?;
                cont.phase = OpenPhase::Open;
                // From here the description may be opened at any time: a FREEZE waits for it.
                if n::open_writes(cont.flags) {
                    cont.counted = true;
                    self.open_writers += 1;
                }
                Ok(None)
            }
            OpenPhase::Open => {
                self.freeze_refuses(cont.flags)?;
                // WALKING is answered as it is (`open_from_volume`): the data service did nothing, so
                // no description is open and none needs a close; the client asks again.
                cont.handle = self
                    .volume
                    .open(path, Self::wire_flags(cont.flags), 0)
                    .map_err(open_from_volume)
                    .map_err(|e| self.moving(e))?;
                cont.phase = OpenPhase::Export;
                Ok(None)
            }
            OpenPhase::Export => self.open_pass(cont.handle, w).map(Some),
        }
    }

    /// The status of a call about a file of a frozen layer: while a SQUASH moves names, a file that is
    /// gone from the layer the index named has moved, and the client asks again (the index says
    /// the new layer by then).
    pub(crate) fn moving(&self, e: Status) -> Status {
        if self.squash.active && e == st(proto_fs::NO_ENTRY) {
            return st(crate::starting::code(crate::starting::Cause::Lock));
        }
        e
    }

    /// An OPEN given up between its calls (its client went): the description it holds closes.
    pub fn open_abandon(&mut self, cont: OpenCont) {
        if cont.counted {
            debug_assert!(
                self.open_writers > 0,
                "a release of an open for writing that was not counted"
            );
            self.open_writers -= 1;
        }
        if cont.phase == OpenPhase::Export {
            let place = self.post_place;
            self.post_on(place);
            let closed = self.volume.close(cont.handle);
            self.post_off();
            // The place of the job is busy (an order of it is at the thread): the close waits in the
            // list, `JOBS` entries at most, and the answers of the data thread post it.
            if closed.is_err_and(|e| crate::volume::is_wait(&e))
                && self.pending_count < self.pending_closes.len()
            {
                self.pending_closes[self.pending_count] = cont.handle;
                self.pending_count += 1;
            }
        }
    }

    /// The closes that wait for a place (`open_abandon`) go out in the spare places. True while
    /// some are left.
    pub fn drain_closes(&mut self) -> bool {
        let mut kept = 0;
        for i in 0..self.pending_count {
            let handle = self.pending_closes[i];
            let spare = crate::orders::SPARE[i % crate::orders::SPARE.len()];
            self.post_on(spare);
            let closed = self.volume.close(handle);
            self.post_off();
            if closed.is_err_and(|e| crate::volume::is_wait(&e)) {
                self.pending_closes[kept] = handle;
                kept += 1;
            }
        }
        self.pending_count = kept;
        kept != 0
    }

    /// The closes that wait for a place.
    pub fn pending_closes(&self) -> usize {
        self.pending_count
    }

    /// STAT of `path` on the volume for a job: an order of the data thread when the service posts.
    /// The status is the step's own `wait()` while the answer is not there (the step asks again).
    fn stat_posted(&mut self, path: &[u8]) -> R<proto_data::Stat> {
        let posts = self.in_job || cfg!(feature = "test-wait");
        let place = self.post_place;
        if posts {
            self.post_on(place);
        }
        let stat = self.volume.stat(path);
        if posts {
            self.post_off();
        }
        stat.map_err(from_volume).map_err(|e| self.moving(e))
    }

    /// STAT: the node information of a name of the layer. A name of the lower set, and the names
    /// the root passes through, are a redirect: the RAM file service answers with the rights of the
    /// caller's own session and follows the links as the flags say.
    pub fn stat(&mut self, c: &Client<'_>, flags: u32, path: &[u8], w: &mut Writer) -> R<()> {
        loop {
            match self.stat_walked(c, flags, None, path, w) {
                // The one-call form asks again, as the job that owns the step does.
                Err(e) if cfg!(feature = "test-wait") && crate::volume::is_wait(&e) => {}
                done => return done,
            }
        }
    }

    /// STAT of a path the walk of which was made in steps, or of `path` when None.
    pub fn stat_walked(
        &mut self,
        c: &Client<'_>,
        flags: u32,
        walked: Option<Walked>,
        path: &[u8],
        w: &mut Writer,
    ) -> R<()> {
        match self.stat_begin(c, flags, walked, path, w)? {
            Begun::Answered => Ok(()),
            Begun::Ask(cont) => self.stat_finish(c, &cont, w),
        }
    }

    /// The part of STAT before the call to the data file service: the answer when the index and
    /// the lower set have it, or what the call needs (`StatCont`). A job makes it in the step that
    /// ends the walk and the call in the next step, so no step holds both.
    pub fn stat_begin(
        &mut self,
        c: &Client<'_>,
        flags: u32,
        walked: Option<Walked>,
        path: &[u8],
        w: &mut Writer,
    ) -> R<Begun> {
        self.gate()?;
        let walked =
            walked.unwrap_or_else(|| self.walk(c, path, false, flags & n::STAT_NO_FOLLOW == 0));
        if let Outcome::Link { id, start, end } = walked.outcome {
            return self
                .link_redirect(&walked, id, start, end, w)
                .map(|()| Begun::Answered);
        }
        if let Some(done) = Self::redirect_for(walked.outcome, walked.path(), w) {
            return done.map(|()| Begun::Answered);
        }
        let Outcome::Upper(id) = walked.outcome else {
            return Err(Self::refusal(walked.outcome));
        };
        let mut cont = StatCont {
            vp: [0u8; 512],
            len: 0,
            is_link: self.index.entry(id).is_some_and(|e| e.kind == Kind::Link),
            trailing: walked.trailing,
            access: None,
        };
        cont.len = self.vpath_of(&walked, id, &mut cont.vp)?;
        Ok(Begun::Ask(cont))
    }

    /// The call of a STAT or an ACCESS and what follows it: `wait()` while the answer of the posted
    /// call is not there (the job asks again with the same `cont`).
    pub fn stat_finish(&mut self, c: &Client<'_>, cont: &StatCont, w: &mut Writer) -> R<()> {
        let stat = self.stat_posted(&cont.vp[..cont.len])?;
        if let Some((bits, flags)) = cont.access {
            posix_perm::access(
                c.who.ids,
                c.who.groups(),
                &attr_of(&stat),
                bits & (READ | WRITE | EXEC),
                flags & d::ACCESS_REAL != 0,
            )
            .map_err(|_| st(proto_fs::ACCESS_DENIED))?;
            return w.u32(0);
        }
        if cont.trailing && (stat.kind != d::KIND_DIRECTORY || cont.is_link) {
            return Err(st(proto_fs::NOT_DIRECTORY));
        }
        let mut info = node_from(&stat)?;
        if cont.is_link {
            info.kind = 5;
            info.permissions = 0o777;
        }
        n::write_info(&info, w)
    }

    /// ACCESS: whether the bits are allowed; a name of the lower set is the RAM file service's.
    pub fn access(
        &mut self,
        c: &Client<'_>,
        bits: u32,
        flags: u32,
        path: &[u8],
        w: &mut Writer,
    ) -> R<()> {
        loop {
            match self.access_walked(c, (bits, flags), None, path, w) {
                Err(e) if cfg!(feature = "test-wait") && crate::volume::is_wait(&e) => {}
                done => return done,
            }
        }
    }

    /// ACCESS of a path the walk of which was made in steps (with the identifiers the bits are
    /// checked with), or of `path` when None.
    pub fn access_walked(
        &mut self,
        c: &Client<'_>,
        (bits, flags): (u32, u32),
        walked: Option<Walked>,
        path: &[u8],
        w: &mut Writer,
    ) -> R<()> {
        match self.access_begin(c, (bits, flags), walked, path, w)? {
            Begun::Answered => Ok(()),
            Begun::Ask(cont) => self.stat_finish(c, &cont, w),
        }
    }

    /// `stat_begin` for ACCESS.
    pub fn access_begin(
        &mut self,
        c: &Client<'_>,
        (bits, flags): (u32, u32),
        walked: Option<Walked>,
        path: &[u8],
        w: &mut Writer,
    ) -> R<Begun> {
        self.gate()?;
        // The path is walked with the identifiers the bits are checked with.
        let walked =
            walked.unwrap_or_else(|| self.walk(c, path, flags & d::ACCESS_REAL != 0, true));
        if let Outcome::Link { id, start, end } = walked.outcome {
            return self
                .link_redirect(&walked, id, start, end, w)
                .map(|()| Begun::Answered);
        }
        if let Some(done) = Self::redirect_for(walked.outcome, walked.path(), w) {
            return done.map(|()| Begun::Answered);
        }
        let Outcome::Upper(id) = walked.outcome else {
            return Err(Self::refusal(walked.outcome));
        };
        let mut cont = StatCont {
            vp: [0u8; 512],
            len: 0,
            is_link: false,
            trailing: false,
            access: Some((bits, flags)),
        };
        cont.len = self.vpath_of(&walked, id, &mut cont.vp)?;
        Ok(Begun::Ask(cont))
    }

    /// READLINK: the text of a link of the layer of the user; a name of the layer that is no link
    /// is INVALID_ARGUMENT, and a lower name is the RAM file service's.
    pub fn readlink(&mut self, c: &Client<'_>, path: &[u8], w: &mut Writer) -> R<()> {
        self.readlink_walked(c, None, path, w)
    }

    /// READLINK of a path the walk of which was made in steps, or of `path` when None.
    pub fn readlink_walked(
        &mut self,
        c: &Client<'_>,
        walked: Option<Walked>,
        path: &[u8],
        w: &mut Writer,
    ) -> R<()> {
        self.gate()?;
        let walked = walked.unwrap_or_else(|| self.walk(c, path, false, false));
        if let Outcome::Link { id, start, end } = walked.outcome {
            return self.link_redirect(&walked, id, start, end, w);
        }
        if let Some(done) = Self::redirect_for(walked.outcome, walked.path(), w) {
            return done;
        }
        match walked.outcome {
            Outcome::Upper(id) if self.index.entry(id).is_some_and(|e| e.kind == Kind::Link) => {
                let mut text = [0u8; 512];
                let len = self.link_text(id, &mut text)?;
                w.u32(0)?;
                w.bytes(&text[..len])
            }
            Outcome::Upper(_) => Err(st(proto_fs::INVALID_ARGUMENT)),
            other => Err(Self::refusal(other)),
        }
    }

    fn lost(l: Lost) -> Status {
        st(match l {
            Lost::Bad => proto_fs::BAD_FD,
            Lost::Stale => proto_fs::STALE,
        })
    }

    pub fn fstat(&mut self, owner: u64, handle: u32, w: &mut Writer) -> R<()> {
        loop {
            match self.fstat_step(owner, handle, w) {
                Err(e) if cfg!(feature = "test-wait") && crate::volume::is_wait(&e) => {}
                done => return done,
            }
        }
    }

    /// One step of FSTAT: `wait()` while the answer of the posted STAT is not there.
    pub fn fstat_step(&mut self, owner: u64, handle: u32, w: &mut Writer) -> R<()> {
        self.gate()?;
        let dir = self.table.get(owner, handle).map_err(Self::lost)?.dir;
        if dir == crate::descriptions::GONE {
            return Err(st(proto_fs::NO_ENTRY));
        }
        let mut vp = [0u8; 512];
        let len = self.vpath(dir, &mut vp)?;
        let stat = self.stat_posted(&vp[..len])?;
        n::write_info(&node_from(&stat)?, w)
    }

    /// Whether an FSTAT of the description `handle` ends in a call to the data file service: the
    /// description is the caller's and its directory is still there.
    pub fn fstat_asks_data(&mut self, owner: u64, handle: u32) -> bool {
        self.table
            .get(owner, handle)
            .is_ok_and(|d| d.dir != crate::descriptions::GONE)
    }

    /// READ_DIR: the reply is returned whole, with its length.
    /// READ_DIR: the reply is written to the end of `out`, and its length is the answer.
    pub fn read_dir_into(&mut self, owner: u64, handle: u32, out: &mut Writer) -> R<usize> {
        self.gate()?;
        let Core {
            table,
            index,
            lower,
            resolving,
            ..
        } = self;
        let mine = table.opening_held(owner);
        let desc = table.get(owner, handle).map_err(Self::lost)?;
        let mut reply = DirReply::new()?;
        if desc.dir == crate::descriptions::GONE {
            let len = reply.len();
            reply.finish_into(false, 0, out)?;
            return Ok(len);
        }
        let listed = listing::read_dir(
            index,
            lower,
            desc.dir,
            desc.hidden,
            &mut desc.position,
            &mut desc.lower,
            &mut desc.opening,
            resolving,
            mine,
            &mut desc.replayed,
            &mut reply,
        )?;
        // What the replies have given out, which SEEK_DIR may go back to and not past.
        desc.given = desc.given.max(desc.position);
        settle(index, desc);
        let len = reply.len();
        reply.finish_into(listed.more, listed.cursor, out)?;
        Ok(len)
    }

    /// `read_dir_into` with the reply as an array (for the tests).
    #[cfg(test)]
    pub fn read_dir(&mut self, owner: u64, handle: u32) -> R<([u8; abi::MESSAGE_MAX], usize)> {
        let mut w = Writer::new();
        let len = self.read_dir_into(owner, handle, &mut w)?;
        let mut bytes = [0u8; abi::MESSAGE_MAX];
        bytes[..len].copy_from_slice(w.as_bytes());
        Ok((bytes, len))
    }

    pub fn rewind(&mut self, owner: u64, handle: u32) -> R<()> {
        self.gate()?;
        let Core {
            table,
            index,
            lower,
            resolving,
            ..
        } = self;
        let desc = table.get(owner, handle).map_err(Self::lost)?;
        listing::rewind(
            lower,
            &mut desc.position,
            &mut desc.lower,
            &mut desc.opening,
            resolving,
            &mut desc.replayed,
        )?;
        // Back at the start: the cursors given so far are no more, so the hold goes with them.
        desc.given = crate::descriptions::Position::default();
        if let Some(key) = desc.walk.take() {
            index.walk_leave(key);
        }
        Ok(())
    }

    pub fn seek_dir(&mut self, owner: u64, handle: u32, cursor: u64) -> R<()> {
        self.gate()?;
        let Core {
            table,
            index,
            lower,
            resolving,
            ..
        } = self;
        let desc = table.get(owner, handle).map_err(Self::lost)?;
        listing::seek(
            lower,
            &mut desc.position,
            desc.given,
            &mut desc.lower,
            &mut desc.opening,
            resolving,
            &mut desc.replayed,
            cursor,
        )?;
        settle(index, desc);
        Ok(())
    }

    /// `owner` lets go of a description; the lower directory it kept closes with the last holder.
    pub fn close(&mut self, owner: u64, handle: u32) -> R<()> {
        let freed = self.table.close(owner, handle).map_err(Self::lost)?;
        if let Some(d) = freed {
            if let Some(key) = d.walk {
                self.index.walk_leave(key);
            }
            self.give_back(d.lower, d.opening);
        }
        Ok(())
    }

    /// CLONE and CLONE_MORE: the session `to` holds a share of each description of `handles` that
    /// the session `from` holds. A description is one for the holders, its position shared, as
    /// POSIX shares an open file description across a fork. All or none.
    pub fn share(&mut self, from: u64, handles: &[u32], to: u64) -> R<()> {
        self.table.share(from, handles, to).map_err(|e| match e {
            ShareError::Lost(lost) => Self::lost(lost),
            ShareError::Full => st(proto_fs::TOO_MANY_FILES_IN_SYSTEM),
        })
    }

    /// The session `owner` went: what it held closes.
    pub fn gone(&mut self, owner: u64) {
        while let Some(d) = self.table.take_owned(owner) {
            if let Some(key) = d.walk {
                self.index.walk_leave(key);
            }
            self.give_back(d.lower, d.opening);
        }
    }

    /// The lower directory of a description that went closes; one that was being opened frees its
    /// place among the listings that resolve.
    pub(crate) fn give_back(&mut self, dir: Option<L::Dir>, opening: bool) {
        if let Some(dir) = dir {
            self.lower.close_dir(dir);
            if opening {
                self.resolving -= 1;
            }
        }
    }

    /// The number of the live layer, for the lines of the program.
    pub fn live_number(&self) -> u8 {
        self.composition.live().number
    }

    pub fn has_live(&self) -> bool {
        self.composition
            .layers()
            .iter()
            .any(|x| x.state == LayerState::Live)
    }
}
