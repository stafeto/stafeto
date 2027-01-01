// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Version 24 of the bounded RAM file service. Numbers are little endian.
//! Ordinary sessions first Bind with a genuine Process identity capability,
//! then FinishBinding until OK. Admission, Vouch, validation and commit are separate steps.
//! Init grants the named RAM diagnostic client an explicit boot profile.
//! Init grants the layer client (`LAYER_CLIENTS`) the session label `LAYERS`: LayerStart and
//! LayerStep attach and detach package files as layers of the tree (see `layers`).
//! BindPending admits a real Loader identity and a genuine unclaimed clone;
//! an unsuitable empty endpoint may be replaced when descriptors are optional.
//! With require_fds=0 the offered endpoint may be omitted: only LoaderOf is sent.
//! The returned fresh session holds a paid preparation; FinishBinding commits
//! its captured references under the same authentic Pending image and generation.
//! A paid RetainedLoader refresh distinguishes Loading from Handoff. Handoff
//! preserves the exact successful target's fd/CWD capture and permits only
//! Close, cancellation, FinishBinding and genuine Bind of that target identity.
//! File effects resume after the exact PID/index/image/root binds with loader=None.
//! Such Bind supersedes a queued retained-loader refresh; its candidate keeps
//! the old capability and capture for rollback on an invalid identity.
//!
//! ResolveStart retains raw bytes and the authenticated session's base inode.
//! Its body is base slot u32, generation u64, real_ids u32, follow_final u32,
//! then 1..=511 pathname bytes. Absolute paths use root. Names have 255 bytes.
//! The reply carries a generation-tagged job u64. ResolveStep, body job u64,
//! handles one component, up to eight dentry comparisons or one link expansion.
//! RESOLVING asks for another step. OK leaves a proof for the final operation.
//! ResolveSecond adds base slot/generation, follow_final and another path under
//! one job charge. Both paths retain their bases until ResolveCancel(job u64).
//! Loader executable proofs use a fresh genuine Pending session from BindPending.
//! A cold named loader root answers BindPending with canonical AUTHENTICATING
//! and all actual incoming Channels in their original order (one identity, or
//! offered session then identity). The caller retries with those returned handles
//! on the same root; FinishBinding begins after the new Pending capability exists.
//! Subsequent operations use that unforgeable session and recheck its generation.
//! Traversal, metadata or credential changes invalidate proofs; STALE_PROOF
//! requires another ResolveStep before retrying the final operation.
//!
//! OpenStart first carries client hold slot u32 and nonwrapping generation u64.
//! Live duplicate keys require exact original arguments and return the same job.
//! OpenQuery/OpenCancel address this key before a Start reply supplies its job ID.
//! Retired keys are terminal and can never repeat a file effect.
//! OpenStart captures base slot u32/generation u64, flags/mode/umask u32 and
//! raw pathname bytes under one paid job. ResolveStep produces an exact existing
//! edge or missing final edge. OpenPrepare(job u64) prepays creation and hidden
//! descriptor resources in separate steps; RESOLVING continues preparation.
//! OpenCommit(job u64) commits the file effect once and returns the hidden fd
//! packed u32 plus its description generation u64. Replays return the exact held result.
//! OpenFinish(client key) publishes its exact descriptor and releases the paid job.
//! Query active phases0..4 reply status0/phase/jobID (16 bytes). Finished phase5
//! replies status0/5/jobID0/fd/reserved0/description generation (32 bytes).
//! A finished Open leaves a receipt at its key place; a receipt the same place
//! replaces, or a descriptor closed since, returns terminal OPEN_RETIRED.
//! Commit/Finish/FinishedQuery pack fd bits0..10, description slot bits11..23 and
//! OPEN_RANDOM bit31. All other bits are zero. Numeric operations use the bare fd;
//! recovery retains the full description token and captured device type.
//! ResolveCancel releases the job and hidden descriptor; committed file effects
//! remain observable. Ordinary descriptor APIs and Clone exclude the hidden fd.
//!
//! REDIRECT: a walk that reaches the name another service owns (`DATA_MOUNT` below the root, when
//! init gives the service `mount=data`) stops there, however it got there: a symbolic link, `..`,
//! or a path that names it from the start. Callers route a path under `/data` themselves first,
//! only to save the round trip. The reply of a ResolveStep (the walk of an OpenStart job too) is
//! then the status REDIRECT and a `Redirect`: target u32, index u32 (0 the first path of the job,
//! 1 the second), links u32 (the links the walk had expanded), then the absolute path to continue
//! with, 1..=511 bytes with no NUL. The job is over and made no description, so an OPEN gets no
//! fd. The target says where the path goes on: 0 route by the path, 1 the RAM file service, 2 the
//! data service. A caller follows redirects as links of its own walk: the sum of the links and the
//! redirects of one call stays within `LINKS_MAX`, or the answer is ELOOP. A Change job that
//! meets one finishes with the result REDIRECT and no bytes: a client that does not follow, or
//! cannot, takes REDIRECT as "not here" (EXDEV) and may ask the walk again with a ResolveStart for
//! the redirect itself. A client of proto_fs 21 gets BAD_VERSION from a service of 22 (series 0.7
//! is one break), and the RAM file service of 22 refuses it the same way.
//!
//! Version 23 adds the names of the layered root, the methods 70 to 85 of the layer service
//! (`names`), which the RAM file service does not serve (UNKNOWN_METHOD), the statuses COPYING
//! and STALE and the answer of OPEN that carries a pass of a description. A client of 22 gets
//! BAD_VERSION from a service of 23, as the series is one break.
//!
//! Version 24 (series 0.8) adds the lock command SetFlock (5) and the wait mode Flock (3): the
//! whole-file lock of flock(2). The open description owns it, in a space of its own that the
//! locks of F_SETLK and F_OFD_SETLK never meet; its region fields are zero. A client of 23 gets
//! BAD_VERSION from a service of 24, as the series is one break.
//!
//! OPEN: flags u32, proof u64. Reply: status, fd u32, optional RANDOM_DEVICE u32.
//! LOOKUP/INFO_PATH: proof u64. Reply: status then metadata/NodeInfo.
//! READ_DIR: index u32, proof u64. Reply: status, kind u32, name bytes.
//! OPEN_EXEC through a bound Pending session takes the original proof u64.
//! Its prepaid image resources return RESOLVING before a separate SetId effect.
//! Success replies with one SEND|TRANSFER image channel and status0 (4 bytes).
//! Replays of that exact proof return the same retained image without another SetId.
//! ResolveCancel retires the source's private recovery copy; external caps retain
//! the inode pin, fd0/root description charge and exact loader identity.
//! Completed ProofCancel retains terminal OPEN_RETIRED metadata for the old attempt.
//! Image labels carry opaque places/generations; ReadAt/ReadInto/InfoFd use fd0.
//! IMAGE_ABORT_REQUIRED is terminal after an uncertain SetId outcome.
//! Other final path operations consume their proofs. Cancellation is idempotent.
//! READ/WRITE: fd u32, count u32 or bytes. Reply: status, count u32, read bytes.
//! READ_AT/WRITE_AT add an offset u64; they preserve the description's position.
//! SEEK: fd u32, offset u32. SEEK_FROM adds signed offset i64 and origin u32.
//! STAT: fd u32, reply size u32. INFO_FD returns NodeInfo without ABI padding.
//! READ_DIR_FD advances the shared description and returns kind/inode/name.
//! CLOSE: fd u32, reply status and zero u32.
//! CLONE: count u32, descriptor numbers u32; a genuine child session shares
//! descriptions and retains the creator's authority until its own authentic Bind.
//! VerifySession only verifies the authenticated caller's own genuine clone.
//! AUTHENTICATING guarantees no file effect; FinishBinding completes a staged
//! retained-identity refresh, then the caller retries its exact original request.
//! Handle-free calls return no handles at this barrier. VerifySession returns
//! exactly its received Channel with SEND|TRANSFER rights, preserving its
//! captured fd/CWD snapshot; retry transfers that returned handle, never the
//! consumed old outgoing handle. FinishBinding's terminal result is journaled
//! until the next Bind or refresh, including completion by maintenance.
//! Raw LoaderRoot Resolve requests are refused; executable proofs require the
//! genuine fresh BindPending session described above.
//! READ_INTO on an image session: fd0, offset/count, destination memory capability.
//! READ_FD_INTO and READ_AT_FD_INTO serve the ordinary session: fd u32, count u32 (READ) or fd u32,
//! offset u64, count u32 (READ_AT), then the place u64 in the memory object, one handle with
//! MAP_READ, MAP_WRITE and TRANSFER. They read at most `READ_PORTION` bytes in one step of the
//! service, so a read of that size is atomic against writes. Reply: status, count u32.

#![cfg_attr(not(test), no_std)]

mod change;
pub use change::{
    ACCESS_EFFECTIVE, BASE_ABSOLUTE, BASE_CWD, Base, ChangeDone, ChangeOp, ChangePhase,
    ChangeReply, ChangeSecond, ChangeStart, ID_UNCHANGED, LINK_FOLLOW, MODE_MASK, NOFOLLOW,
    PATH_FOLLOW_LAST, PATH_REQUIRE_DIR, RESULT_MAX, STATVFS_BYTES, TIME_NOW, TIME_OMIT,
    UNLINK_REMOVEDIR, change_start_reply, read_key_body, write_key_body, write_start_reply,
};
mod data;
pub use data::{
    DataDescription, DataKind, DataOutcome, DataPhase, DataResult, DataStart, FEED_MAX,
    data_progress_reply, data_read_reply, data_start_reply, terminal_failure,
};
mod directory;
pub use directory::{DirectoryEntry, directory_walk};
mod info;
mod time;
pub use info::NodeInfo;
pub use time::Timestamp;

mod locks;
pub use locks::{LockBlocker, LockCommand, LockKind, LockReply, LockStart};

mod wait;
pub use wait::{
    WAIT_KEY_BODY_BYTES, WAIT_KEY_PLACES, WAIT_REPLY_BYTES, WAIT_START_BODY_BYTES, WaitKey,
    WaitMode, WaitPhase, WaitReply, WaitStart, read_wait_key, write_wait_key,
};

mod fifo;
pub use fifo::{FifoAck, FifoGrant};

pub mod names;

mod layers;
pub use layers::{IMAGE_LAYER_FIRST, LAYER_NUMBER_MAX, LayerOp, LayerReply, LayerStart, LayerStep};

mod close;
pub use close::{CLOSE_KEY_FIRST, CLOSE_KEY_PLACES, CloseEvent, CloseKey};

use abi::MESSAGE_MAX;
use proto_wire::{HEADER_LEN, Header, Status};

/// Explicit startup mode for standalone deterministic RAM probes.
pub const RAM_TIME_LEGACY: &[u8] = b"time-legacy";
/// Explicit startup mode requiring the shared Clock realtime page.
pub const RAM_TIME_CLOCKED: &[u8] = b"time-clocked";
pub const VERSION: u16 = 24;
/// Original descriptor custody keys and sixteen independent Control keys.
pub const JOB_KEY_PLACES: usize = 48;
pub const MAX_PATH: usize = 511;
pub const MAX_READ: usize = MESSAGE_MAX - 8;
pub const MAX_WRITE: usize = MESSAGE_MAX - HEADER_LEN - 4;
/// The bytes of one READ_INTO at most: the copy one request of an image
/// session makes in the service's step.
pub const READ_INTO_MAX: usize = 12 * 1024;
/// The bytes of one READ_FD_INTO or READ_AT_FD_INTO at most: the portion of a read of an ordinary
/// session through a memory object, one step of the service. A read of this many bytes or fewer is
/// one step, hence atomic against the writes of other processes (XSH 2.9.7). The copy of the step
/// is that of READ_INTO, whose longest step stays under 0.9 B (18,369 ticks) at 12 KiB; a larger
/// portion would pass it, the copy being most of the step.
pub const READ_PORTION: usize = READ_INTO_MAX;

/// The bit of `SnapshotReply::flags` that says the file of the description cannot change.
pub const SNAPSHOT_IMMUTABLE: u32 = 1;

/// The reply of SNAPSHOT_FD after its status: the flags, the length of the file and the key of
/// its node. The key of a description that is not immutable is zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotReply {
    pub flags: u32,
    pub length: u64,
    pub key: u64,
}

impl SnapshotReply {
    pub fn immutable(self) -> bool {
        self.flags & SNAPSHOT_IMMUTABLE != 0
    }

    /// The body of the reply, status first.
    pub fn write(self, w: &mut proto_wire::Writer) -> Result<(), Status> {
        w.u32(0)?;
        w.u32(self.flags)?;
        w.u64(self.length)?;
        w.u64(self.key)
    }

    /// Reads the body after the status; an unknown flag bit or a key of a mutable file
    /// is a malformed reply.
    pub fn read(mut r: proto_wire::Reader<'_>) -> Result<Self, Status> {
        let value = Self {
            flags: r.u32()?,
            length: r.u64()?,
            key: r.u64()?,
        };
        r.finish()?;
        if value.flags & !SNAPSHOT_IMMUTABLE != 0 || (!value.immutable() && value.key != 0) {
            return Err(Status::BadSize);
        }
        Ok(value)
    }
}

/// The names of the walks the RAM file service gives away: the name below the root that the data
/// service owns. The POSIX layer's `/data` is this name with a slash before it.
pub const DATA_MOUNT: &[u8] = b"data";
/// The argument init gives the RAM file service in an image whose table has the data service, after
/// the time mode: `mount=data`. With no such argument the service redirects nothing.
pub const RAM_MOUNT_ARG: &[u8] = b"mount=data";
/// The argument init gives the RAM file service in an image whose table has the layer service: a
/// POSIX session cannot write a name outside the pass-through names of the layered root
/// (`names::PASS_THROUGH`), so that a description of a lower directory writes nothing past the
/// layers. The sessions of the boot profile are not refused.
pub const RAM_LAYERED_ARG: &[u8] = b"layered";
/// The links one walk may expand, and with a client that follows redirects, the sum of the links
/// and the redirects of one call (POSIX {SYMLOOP_MAX} at its minimum is 8; this is the service's).
pub const LINKS_MAX: u32 = 32;

/// Where a redirect says the path goes on.
pub const REDIRECT_BY_PATH: u32 = 0;
pub const REDIRECT_RAM: u32 = 1;
pub const REDIRECT_DATA: u32 = 2;

/// The body of the answer REDIRECT, after its status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Redirect<'a> {
    pub target: u32,
    pub index: u32,
    pub links: u32,
    pub path: &'a [u8],
}

impl<'a> Redirect<'a> {
    fn valid(&self) -> bool {
        self.target <= REDIRECT_DATA
            && self.index <= 1
            && self.links <= LINKS_MAX
            && !self.path.is_empty()
            && self.path.len() <= MAX_PATH
            && self.path[0] == b'/'
            && !self.path.contains(&0)
    }

    /// The reply: the status REDIRECT, then the fields and the path.
    pub fn write(&self, w: &mut proto_wire::Writer) -> Result<(), Status> {
        if !self.valid() {
            return Err(Status::BadSize);
        }
        w.u32(REDIRECT)?;
        w.u32(self.target)?;
        w.u32(self.index)?;
        w.u32(self.links)?;
        w.bytes(self.path)
    }

    /// Reads a whole reply of any ResolveStep: None when its status is not REDIRECT, the redirect
    /// (or the malformed reply) when it is. The status alone says it: a path of one byte makes a
    /// reply no longer than 13, so no length tells a redirect from another answer.
    pub fn read_reply(bytes: &'a [u8]) -> Option<Result<Self, Status>> {
        let mut r = proto_wire::Reader::new(bytes);
        if r.u32().ok()? != REDIRECT {
            return None;
        }
        Some((|| {
            let value = Self {
                target: r.u32()?,
                index: r.u32()?,
                links: r.u32()?,
                path: r.bytes(r.left())?,
            };
            if value.valid() {
                Ok(value)
            } else {
                Err(Status::BadSize)
            }
        })())
    }
}

pub const READ_ONLY: u32 = 0;
pub const WRITE_ONLY: u32 = 1;
pub const READ_WRITE: u32 = 2;
/// Require a directory atomically when establishing the open description.
pub const DIRECTORY_ONLY: u32 = 4;
/// The caller asked for O_CREAT, O_TRUNC or O_APPEND: the null device takes
/// them (it has no contents to create, cut or follow), any other file
/// answers INVALID_ARGUMENT.
pub const CHANGES: u32 = 8;
/// Distinct mutable-open flags; the legacy CHANGES profile remains separate.
pub const CREATE: u32 = 16;
pub const EXCLUSIVE: u32 = 32;
pub const TRUNCATE: u32 = 64;
pub const APPEND: u32 = 128;
pub const NO_FOLLOW: u32 = 256;
/// O_SYNC or O_DSYNC, in an OPEN of the layer service: every write of the description the open
/// makes is on the medium when it returns.
pub const SYNC: u32 = 512;
/// The third word of the reply to an OPEN of a random device.
pub const RANDOM_DEVICE: u32 = 1;
/// Commit, Finish and FinishedQuery encode a captured Random description in fd bit31.
/// Bits0..10 hold the session's number 3..1074; bits11..23 hold its shared description
/// slot0..8191.
pub const OPEN_RANDOM: u32 = 1 << 31;
/// The places of one session, 1 072: a place is held by every number the service has not
/// yet been told is gone, and the layer frees a table entry before the service has the
/// physical release. The terms, each bounded by a constant of the layer that
/// `lib/posix-fs` ties to this sum with a build-time assertion:
/// - 1 024 numbers, the entries of the layer's table (`posix_fs::OPEN_MAX`); an open that is
///   pending and a close that has not finished hold an entry, so they are inside it;
/// - 16 closes whose entry is empty and whose physical release is not yet answered, one
///   for each close slot of a process (`posix_fd::JOBS_MAX`, `closings`, kept until
///   `finish_close_release`);
/// - 16 opens abandoned after publication, whose entry is closed and whose number is
///   released by recovery, one for each open record of a process (`posix_fd::JOBS_MAX`,
///   `residents`, `abandon_open_with_recovery`);
/// - 16 descriptions the layer pins for shared mappings after their numbers close
///   (`posix_fd::MAP_PINS`).
///
/// The numbers of a session are 3 to `3 + SESSION_PLACES - 1`.
pub const SESSION_PLACES: usize = 1072;
/// The first number of a session.
pub const SESSION_FIRST: u32 = 3;
/// Whether `fd` is a number a session can hold.
pub const fn is_session_number(fd: u32) -> bool {
    fd >= SESSION_FIRST && fd < SESSION_FIRST + SESSION_PLACES as u32
}
/// The open descriptions the service holds at most, which its sessions share.
pub const DESCRIPTIONS: usize = 8192;
/// The most descriptions or numbers one Clone, CloneExact or CloneMore carries.
pub const CLONE_PORTION: usize = 32;
/// A success word retains the exact shared description slot.
pub const OPEN_DESCRIPTION_SHIFT: u32 = 11;
pub const OPEN_DESCRIPTION_MASK: u32 = 0x1FFF << OPEN_DESCRIPTION_SHIFT;
pub const OPEN_FD_MASK: u32 = 0x7FF;
pub const OPEN_RESULT_MASK: u32 = OPEN_RANDOM | OPEN_DESCRIPTION_MASK | OPEN_FD_MASK;
/// A named FIFO crosses an exec as one word: its number and description slot of the
/// file service, and above them the slot of its named ticket of the pipe service.
pub const FIFO_TICKET_SHIFT: u32 = 24;
pub const FIFO_TICKET_MASK: u32 = 127;
pub const FIFO_PACKED_MASK: u32 =
    OPEN_FD_MASK | OPEN_DESCRIPTION_MASK | (FIFO_TICKET_MASK << FIFO_TICKET_SHIFT);
const _: () = {
    assert!(SESSION_FIRST as usize + SESSION_PLACES - 1 <= OPEN_FD_MASK as usize);
    assert!(DESCRIPTIONS - 1 <= (OPEN_DESCRIPTION_MASK >> OPEN_DESCRIPTION_SHIFT) as usize);
};

pub const NO_ENTRY: u32 = 300;
pub const BAD_FD: u32 = 301;
pub const IS_DIRECTORY: u32 = 302;
pub const NO_SPACE: u32 = 303;
pub const INVALID_ARGUMENT: u32 = 304;
pub const OFFSET_OVERFLOW: u32 = 305;
pub const NO_DATA: u32 = 306;
pub const TOO_MANY_OPEN_FILES: u32 = 307;
pub const ACCESS_DENIED: u32 = 308;
pub const NOT_DIRECTORY: u32 = 309;
/// EPERM: missing genuine Pending Loader authority or a cleanup-only session.
pub const PERMISSION: u32 = 310;
pub const NAME_TOO_LONG: u32 = 311;
pub const LOOP: u32 = 312;
pub const STALE_PROOF: u32 = 313;
pub const RESOLVING: u32 = 314;
/// The path jobs, binding preparations and unpublished creations one session holds at once: the
/// seventeenth start is refused with TOO_MANY_OPEN_FILES.
pub const SESSION_PREPARATIONS: usize = 16;
/// The original request made no file effect. FinishBinding completes the
/// retained authority refresh before the caller retries the original request.
pub const AUTHENTICATING: u32 = 315;
pub const ALREADY_EXISTS: u32 = 316;
pub const READ_ONLY_FILESYSTEM: u32 = 317;
pub const TEXT_BUSY: u32 = 318;
/// The former operation may have completed; a fresh pathname retry is forbidden.
pub const OPEN_RETIRED: u32 = 319;
/// The implementation regular-file capacity was reached (EFBIG).
pub const FILE_TOO_LARGE: u32 = 320;
/// A SetId outcome requires a genuine loader abort before another execution attempt.
pub const IMAGE_ABORT_REQUIRED: u32 = 321;
/// EMLINK: a link count would pass its limit.
pub const TOO_MANY_LINKS: u32 = 322;
/// ENOTEMPTY: the directory still has entries.
pub const NOT_EMPTY: u32 = 323;
/// EBUSY: the root, or a name the service does not own.
pub const BUSY: u32 = 324;
/// This exact final request made no effect while its paid record awaits Clock.
pub const TIME_DEFERRED: u32 = 325;
/// EXDEV: a rename or link between two filesystems.
pub const CROSS_DEVICE: u32 = 326;
/// EOPNOTSUPP: the operation has no meaning for this object.
pub const NOT_SUPPORTED: u32 = 327;
/// The table of paid jobs (the share of the root or the service) is full.
/// The request made no effect and raised no mark; the same key can be
/// sent again after a pause.
pub const JOBS_FULL: u32 = 328;
/// ENOLCK: the prepaid lock records cannot admit this change.
pub const NO_LOCKS: u32 = 329;
/// EAGAIN: a nonblocking lock conflicts with another owner.
pub const LOCK_CONFLICT: u32 = 330;
/// Internal retry: a concurrent close cancelled unpublished preparation.
pub const LOCK_CANCELLED: u32 = 331;
/// EDEADLK: a proven PID wait cycle contains this candidate.
pub const LOCK_DEADLOCK: u32 = 332;
/// The authenticated process soft FSIZE refused a write (EFBIG and SIGXFSZ).
pub const FILE_SIZE_LIMIT: u32 = 333;
/// ENFILE: the service's table of open descriptions, or the share of the client's root,
/// is full. TOO_MANY_OPEN_FILES (EMFILE) is the session's own numbers.
pub const TOO_MANY_FILES_IN_SYSTEM: u32 = 334;
/// A layer's path is already taken by a name of the system, of another layer or of a
/// user. The reply carries the number of the entry of the layer's table.
pub const CONFLICT: u32 = 335;
/// The package file or its table of paths breaks a rule of the layer (order, parent,
/// file number, hard link modes). The reply carries the number of the entry.
pub const BAD_LAYER: u32 = 336;
/// An entry of the layer has a set-ID, set-GID or sticky bit, or an owner other than 0:0.
/// The reply carries the number of the entry.
pub const BAD_MODE: u32 = 337;
/// The walk reached the name another service owns (`DATA_MOUNT`): the reply carries a `Redirect`.
pub const REDIRECT: u32 = 338;
/// The layer service is copying the file up into the live layer (or another request began the copy
/// and it is not done): the reply carries a ticket u64, which WAIT names, and the request is sent
/// again when WAIT is answered (`names`).
pub const COPYING: u32 = 339;
/// A handle of the layer service is of an earlier instance of it: the description is gone with that
/// instance (`names`).
pub const STALE: u32 = 340;
/// Existing local hold slots give independent idempotency domains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenKey {
    pub slot: u32,
    pub generation: u64,
}
impl OpenKey {
    pub fn validate(self) -> Result<usize, u32> {
        if self.slot as usize >= JOB_KEY_PLACES || self.generation == 0 {
            return Err(INVALID_ARGUMENT);
        }
        Ok(self.slot as usize)
    }
}
pub const BOOT_PROFILE: u64 = 1 << 61;

/// The label of the one session that attaches and detaches layers
/// (`LAYER_CLIENTS` in the table of init). Init's labels count up from small
/// numbers and never reach bit 60.
pub const LAYERS: u64 = 1 << 60;

/// Whether `label` is that of the layer session: bit 60, and none of the
/// marks above it.
pub const fn is_layers(label: u64) -> bool {
    label & (OWN | LOADERS | BOOT_PROFILE) == 0 && label & LAYERS != 0
}

/// Init issues this profile only to the clients of its list
/// (`BOOT_PROFILE_CLIENTS` in the table of init): the diagnostic client of
/// the RAM service and the network service.
pub const fn is_boot_profile(label: u64) -> bool {
    label & (OWN | LOADERS) == 0 && label & BOOT_PROFILE != 0
}

/// The mark init adds to the boot profile of the layer service alone (`LAYER_SERVICE`): only that
/// session may send GUARD. Bit 59, below the marks above it.
pub const GUARDER: u64 = 1 << 59;

/// Whether `label` is the boot profile of the layer service, the one session that may send GUARD.
pub const fn may_guard(label: u64) -> bool {
    is_boot_profile(label) && label & GUARDER != 0
}

/// The mark of the label of the session of the loaders: bit 62 with bit
/// 63 clear, which init gives only to the process service's session with
/// the RAM file service.
pub const LOADERS: u64 = 1 << 62;

/// Whether `label` is that of the session of the loaders.
pub const fn is_loaders(label: u64) -> bool {
    label & (1 << 63) == 0 && label & LOADERS != 0
}

/// Genuine issued sessions carry OWN; image sessions also carry IMAGE_SESSION.
/// The remaining bits identify an opaque place and its nonwrapping generation.
pub const OWN: u64 = 1 << 63;
pub const IMAGE_SESSION: u64 = 1 << 62;
pub const fn is_image(label: u64) -> bool {
    label & (OWN | IMAGE_SESSION) == OWN | IMAGE_SESSION
}

/// Origins for the signed 64-bit SEEK_FROM request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum SeekFrom {
    Start = 0,
    Current = 1,
    End = 2,
    Data = 3,
    Hole = 4,
}

impl SeekFrom {
    pub fn from_number(number: u32) -> Option<Self> {
        match number {
            0 => Some(Self::Start),
            1 => Some(Self::Current),
            2 => Some(Self::End),
            3 => Some(Self::Data),
            4 => Some(Self::Hole),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metadata {
    pub kind: u32,
    pub size: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Open = 1,
    Read = 2,
    Write = 3,
    Seek = 4,
    Stat = 5,
    Close = 6,
    /// Entry `index` of a directory by path, counted from the head of its list:
    /// the first 258 only (INVALID_ARGUMENT beyond). Layers list by `ReadDirFd`.
    ReadDir = 7,
    Lookup = 8,
    SeekFrom = 9,
    InfoFd = 10,
    InfoPath = 11,
    /// The next name of the directory description `fd`. A long list is walked a
    /// portion at a time: RESOLVING says the walk goes on in the next call.
    ReadDirFd = 12,
    ReadAt = 13,
    OpenExec = 14,
    Clone = 15,
    WriteAt = 16,
    ReadInto = 17,
    /// VerifySession: body require_fds u32 (0 or 1), one offered channel.
    /// Only this authenticated caller's true unclaimed clone is accepted.
    VerifySession = 18,
    /// Process identity capability, no body. A session retains the vouched principal.
    Bind = 19,
    /// Trusted loader root: require_fds u32, target Files and LoaderOf identity capabilities.
    BindPending = 20,
    /// base slot u32/generation u64, real_ids u32/follow_final u32, raw pathname bytes.
    ResolveStart = 21,
    /// Resolve job u64. One component and at most eight dentry comparisons.
    ResolveStep = 22,
    /// Resolve job u64. Releases its charge and retained bases.
    ResolveCancel = 23,
    /// Add a second captured base/path to the same paid preparation.
    ResolveSecond = 24,
    /// On a prepared genuine session: no body, no handles. RESOLVING requests another step.
    FinishBinding = 25,
    /// Captured base, mutable-open flags, mode, umask and raw path; reply job u64.
    OpenStart = 26,
    /// Paid job u64. Prepay creation and a hidden description before file effects.
    OpenPrepare = 27,
    /// Paid job u64. Commit once; reply packed fd/slot/type u32 and description generation u64.
    OpenCommit = 28,
    /// Client key slot u32/generation u64. Publish the exact committed descriptor once.
    OpenFinish = 29,
    /// Client key slot u32/generation u64. Release exact ownership; effects persist.
    OpenCancel = 30,
    /// Client key slot u32/generation u64. Find the original paid operation.
    OpenQuery = 31,
    /// Published fd u32. Read-only status/packed token/generation/access flags (20 bytes).
    CaptureDescription = 32,
    /// Packed fd/slot u32 and generation u64. Reply status and Closed0/AlreadyGone1.
    CloseExact = 33,
    /// Count u32 and exact packed fd/slot u32 + generation u64 entries. Maximum `CLONE_PORTION`.
    /// The reply carries the birth word CloneMore names.
    CloneExact = 34,
    DataStart = 35,
    DataFeed = 36,
    DataStep = 37,
    DataCommit = 38,
    DataQuery = 39,
    DataCancel = 40,
    DataAck = 41,
    DataReadResult = 42,
    /// Number 43 stays reserved for CloneExec.
    ChangeStart = 44,
    ChangeSecond = 45,
    ChangeStep = 46,
    ChangeQuery = 47,
    ChangeRelease = 48,
    /// Exact close key and description; detach the last local alias and retain its outcome.
    CloseEvent = 49,
    LockStart = 50,
    /// The birth u32 a Clone or CloneExact answered with, a count u32 of 1 to
    /// `CLONE_PORTION` and the numbers, each with the packed slot and generation of
    /// CloneExact. The calling session adds the descriptions to the birth of its child
    /// that sent nothing yet; a number the birth holds is passed over. The whole list is
    /// checked before the birth changes. Reply: status.
    CloneMore = 52,
    /// The layer session begins an attach or a detach: `LayerStart` has the operation in its
    /// body (see `layers`), so a future operation is a new value of it and needs no number.
    LayerStart = 51,
    /// The next portion of the running layer operation.
    LayerStep = 53,
    WaitStart = 54,
    WaitQuery = 55,
    WaitCancel = 56,
    WaitRelease = 57,
    /// Exactly one notification channel, without a retained reply capability.
    WaitArm = 58,
    /// Exact packed fd/slot and generation on an authentic Pending loader session.
    OpenExecFd = 59,
    /// Exact finished hidden FIFO, early pipe ticket and one witness on first admission.
    OpenFifoGrant = 60,
    /// Exact OpenKey and pipe ticket transfer pending-grant custody to the client.
    OpenFifoAck = 61,
    /// Published fd u32. The file service tells the process service, through its
    /// notary session, that the caller may map the file's shared memory: for
    /// reading when the description is open for reading, and for writing when
    /// it is open for writing and not for appending. Reply: status.
    ShareGrant = 62,
    /// No body. The file service takes the jobs for the files of XSI shared
    /// memory segments from the pipe service (one call of BROKER_JOBS gives one
    /// job: the removal of a file takes a step of the service) and runs them: a new owner, group and mode of the file
    /// `/dev/shm/.sysvN`, or its removal. Reply: status, more u32 (1 when jobs
    /// are left, to be asked again). Any session may ask: it carries no
    /// authority, the jobs come from the pipe service alone.
    IpcJobs = 63,
    /// Numbers 64 to 66 are the step kinds of the service's notification, maintenance and
    /// departed sessions. fd u32, count u32, place u64 and one memory handle: READ of at most
    /// `READ_PORTION` bytes into the object from the page-aligned place, the position of the
    /// description moving as READ does. Reply: status, count u32.
    ReadFdInto = 67,
    /// fd u32, offset u64, count u32, place u64 and one memory handle: READ_AT of at most
    /// `READ_PORTION` bytes into the object, the position of the description staying.
    ReadAtFdInto = 68,
    /// fd u32. Whether the open description of an ordinary session is immutable: its file can
    /// change through no description (only the files of the boot image and of package layers,
    /// and the fixed motd, which every write and truncation refuses). Reply: status, flags u32
    /// (`SNAPSHOT_IMMUTABLE`), length u64, key u64 (the place and generation of the node, equal
    /// for the descriptions of one file and different after a layer takes the place again). A
    /// client may keep a copy of the bytes of an immutable file for as long as it holds the
    /// description. No handles; one step of the service, O(1) in the description.
    SnapshotFd = 69,
    /// No body, no handles; only the boot profile of the layer service (`may_guard`). The write
    /// guard of a layered root goes on: from now a session of a POSIX process cannot write a name
    /// outside the pass-through names (`names::PASS_THROUGH`, READ_ONLY_FILESYSTEM). The switch is
    /// one way: a repeat changes nothing and nothing switches it off. PERMISSION for any other
    /// session and for a service that is not layered (no `layered` argument from init). The layer
    /// service sends it after its READY (the root is then decided by its names) and not at all when
    /// the data volume is missing (the root then writes to memory). The number lies past the
    /// methods 70 to 85 of the layer service, which this service does not serve.
    Guard = 86,
    /// EXPORT: fd u32. The description of `fd` as a pass for SCM_RIGHTS: the reply carries one
    /// channel handle (TRANSFER alone) whose label has the mark `PASS`, and the service holds one
    /// reference of the description for it (the descriptor is no longer needed to keep it open).
    /// The caller sends the pass to the process that receives the description. The reference of
    /// an unspent pass is given up when its last copy goes (CLIENT_GONE of its label); the last
    /// reference of a description closes it with the effects of any close (the locks of its
    /// owner, `flock` among them, go). At most `PASSES_MAX` unspent passes in the service and
    /// `PASSES_PER_ROOT` for a process tree: TOO_MANY_OPEN_FILES past them. BAD_FD for a number
    /// the session does not hold published. One step, O(`PASSES_MAX`).
    Export = 87,
    /// ADOPT: no body, one handle: a pass of this service. The description of the pass becomes a
    /// number of the calling session (the lowest free place), and the reference of the pass
    /// becomes the session's. The reply has the form of CAPTURE_DESCRIPTION (status, the number
    /// with the description slot and the random mark, the generation u64, the flags u32 of the
    /// description). An ADOPT the service refuses (no free place, TOO_MANY_OPEN_FILES; a handle that
    /// is no pass of this service, BAD_FD) gives the pass back in the reply with the status as the
    /// first word of the body, unspent. One step, O(`PASSES_MAX`).
    Adopt = 88,
}

impl Method {
    pub const fn header(self) -> Header {
        Header::new(self as u16, VERSION)
    }

    pub fn from_number(n: u16) -> Option<Self> {
        match n {
            1 => Some(Self::Open),
            2 => Some(Self::Read),
            3 => Some(Self::Write),
            4 => Some(Self::Seek),
            5 => Some(Self::Stat),
            6 => Some(Self::Close),
            7 => Some(Self::ReadDir),
            8 => Some(Self::Lookup),
            9 => Some(Self::SeekFrom),
            10 => Some(Self::InfoFd),
            11 => Some(Self::InfoPath),
            12 => Some(Self::ReadDirFd),
            13 => Some(Self::ReadAt),
            14 => Some(Self::OpenExec),
            15 => Some(Self::Clone),
            16 => Some(Self::WriteAt),
            17 => Some(Self::ReadInto),
            18 => Some(Self::VerifySession),
            19 => Some(Self::Bind),
            20 => Some(Self::BindPending),
            21 => Some(Self::ResolveStart),
            22 => Some(Self::ResolveStep),
            23 => Some(Self::ResolveCancel),
            24 => Some(Self::ResolveSecond),
            25 => Some(Self::FinishBinding),
            26 => Some(Self::OpenStart),
            27 => Some(Self::OpenPrepare),
            28 => Some(Self::OpenCommit),
            29 => Some(Self::OpenFinish),
            30 => Some(Self::OpenCancel),
            31 => Some(Self::OpenQuery),
            32 => Some(Self::CaptureDescription),
            33 => Some(Self::CloseExact),
            34 => Some(Self::CloneExact),
            35 => Some(Self::DataStart),
            36 => Some(Self::DataFeed),
            37 => Some(Self::DataStep),
            38 => Some(Self::DataCommit),
            39 => Some(Self::DataQuery),
            40 => Some(Self::DataCancel),
            41 => Some(Self::DataAck),
            42 => Some(Self::DataReadResult),
            44 => Some(Self::ChangeStart),
            45 => Some(Self::ChangeSecond),
            46 => Some(Self::ChangeStep),
            47 => Some(Self::ChangeQuery),
            48 => Some(Self::ChangeRelease),
            49 => Some(Self::CloseEvent),
            50 => Some(Self::LockStart),
            51 => Some(Self::LayerStart),
            52 => Some(Self::CloneMore),
            53 => Some(Self::LayerStep),
            54 => Some(Self::WaitStart),
            55 => Some(Self::WaitQuery),
            56 => Some(Self::WaitCancel),
            57 => Some(Self::WaitRelease),
            58 => Some(Self::WaitArm),
            59 => Some(Self::OpenExecFd),
            60 => Some(Self::OpenFifoGrant),
            61 => Some(Self::OpenFifoAck),
            62 => Some(Self::ShareGrant),
            63 => Some(Self::IpcJobs),
            67 => Some(Self::ReadFdInto),
            68 => Some(Self::ReadAtFdInto),
            69 => Some(Self::SnapshotFd),
            86 => Some(Self::Guard),
            87 => Some(Self::Export),
            88 => Some(Self::Adopt),
            _ => None,
        }
    }
}

pub const METHODS: &[u16] = &[
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 44, 45, 46, 47, 48, 49, 50, 51,
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 67, 68, 69, 86, 87, 88,
];

/// The mark of the labels of passes (EXPORT), with `OWN`: bit 61, which the generation of an issued
/// label (`generation < 1 << 52`) never reaches. A pass is no session: its label is `PASS`, a count
/// in bits 9 to 60 and the place of the pass in the table in bits 0 to 8.
pub const PASS: u64 = OWN | 1 << 61;
/// The unspent passes of the service at most.
pub const PASSES_MAX: usize = 32;
/// The unspent passes of one process tree at most.
pub const PASSES_PER_ROOT: usize = 8;

/// Whether `label` is a pass made by EXPORT.
pub const fn is_pass(label: u64) -> bool {
    label & (OWN | IMAGE_SESSION | 1 << 61) == PASS
}

pub fn valid_path(path: &[u8]) -> Result<&str, Status> {
    if path.is_empty() || path.len() > MAX_PATH || path[0] != b'/' || path.contains(&0) {
        return Err(Status::BadSize);
    }
    core::str::from_utf8(path).map_err(|_| Status::BadSize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_reject_empty_relative_nul_and_bad_utf8() {
        for path in [b"".as_slice(), b"tmp/a", b"/a\0b", b"/\xff"] {
            assert_eq!(valid_path(path), Err(Status::BadSize));
        }
        assert_eq!(valid_path(b"/tmp/a"), Ok("/tmp/a"));
        assert_eq!(valid_path(b"/"), Ok("/"));
    }

    #[test]
    fn paths_take_511_bytes_and_a_request_with_them_fits_a_message() {
        // PATH_MAX is 512 with the terminator.
        assert_eq!(MAX_PATH + 1, 512);
        let mut path = [b'a'; MAX_PATH + 1];
        path[0] = b'/';
        assert_eq!(valid_path(&path[..MAX_PATH]).map(str::len), Ok(MAX_PATH));
        assert_eq!(valid_path(&path), Err(Status::BadSize));
        const { assert!(HEADER_LEN + 4 + MAX_PATH <= MESSAGE_MAX) };
    }

    /// The result word holds the session's numbers 3 and 1074, the descriptions 0 and 8191
    /// and OPEN_RANDOM, each in its own bits.
    #[test]
    fn the_result_word_packs_the_edges_of_its_fields() {
        assert_eq!(OPEN_FD_MASK & OPEN_DESCRIPTION_MASK, 0);
        assert_eq!(OPEN_RANDOM & (OPEN_FD_MASK | OPEN_DESCRIPTION_MASK), 0);
        for fd in [3, 4, 67, 1074] {
            assert!(is_session_number(fd));
            for slot in [0u32, 1, 127, 128, 8191] {
                for random in [0, OPEN_RANDOM] {
                    let word = fd | (slot << OPEN_DESCRIPTION_SHIFT) | random;
                    assert_eq!(word & !OPEN_RESULT_MASK, 0);
                    assert_eq!(word & OPEN_FD_MASK, fd);
                    assert_eq!(
                        (word & OPEN_DESCRIPTION_MASK) >> OPEN_DESCRIPTION_SHIFT,
                        slot
                    );
                    assert_eq!(word & OPEN_RANDOM, random);
                }
            }
        }
        assert!(!is_session_number(2));
        assert!(!is_session_number(1075));
        assert_eq!(1074, 3 + SESSION_PLACES as u32 - 1);
        assert_eq!(
            (OPEN_DESCRIPTION_MASK >> OPEN_DESCRIPTION_SHIFT) as usize,
            DESCRIPTIONS - 1
        );
    }

    /// The portion of a read through an object is more than one message, whole pages, within
    /// the copy of READ_INTO whose step the probes bound; the methods that carry it are
    /// listed and keep clear of the step kinds 64 to 66 of the service's statistics.
    #[test]
    fn the_read_portion_and_its_methods() {
        const { assert!(READ_PORTION > MAX_READ) };
        const { assert!(READ_PORTION <= READ_INTO_MAX) };
        const { assert!(READ_PORTION.is_multiple_of(4096)) };
        assert_eq!(Method::from_number(67), Some(Method::ReadFdInto));
        assert_eq!(Method::from_number(68), Some(Method::ReadAtFdInto));
        assert!(METHODS.contains(&67) && METHODS.contains(&68));
        for number in 64..=66 {
            assert_eq!(Method::from_number(number), None);
        }
    }

    /// GUARD has a number of its own, past the layer service's methods 70 to 85 (the two numberings
    /// share a channel type in the tables of the probes).
    #[test]
    fn only_the_boot_profile_of_the_layer_service_may_guard() {
        assert!(may_guard(BOOT_PROFILE | GUARDER | 3));
        assert!(!may_guard(BOOT_PROFILE | 3));
        assert!(!may_guard(GUARDER | 3));
        assert!(!may_guard(OWN | BOOT_PROFILE | GUARDER));
        assert!(!is_layers(BOOT_PROFILE | GUARDER | 3) && !is_layers(GUARDER));
    }

    #[test]
    fn export_and_adopt_are_listed_and_a_pass_label_is_no_session() {
        assert_eq!(Method::from_number(87), Some(Method::Export));
        assert_eq!(Method::from_number(88), Some(Method::Adopt));
        assert!(METHODS.contains(&87) && METHODS.contains(&88));
        assert_eq!(Method::from_number(89), None);
        assert!(is_pass(PASS | 5 << 9 | 7));
        // An issued session or image label never has the mark.
        assert!(!is_pass(OWN | (((1 << 52) - 1) << 9) | 311));
        assert!(!is_pass(OWN | IMAGE_SESSION | (((1 << 52) - 1) << 9) | 311));
        assert!(!is_pass(1 << 61 | 3) && !is_pass(3));
    }

    #[test]
    fn guard_is_listed_apart_from_the_names_of_the_layer_service() {
        assert_eq!(Method::from_number(86), Some(Method::Guard));
        assert!(METHODS.contains(&86));
        for number in 70..=85 {
            assert_eq!(Method::from_number(number), None, "{number}");
            assert!(!METHODS.contains(&number));
        }
    }

    #[test]
    fn snapshot_fd_is_listed_and_its_reply_round_trips() {
        assert_eq!(Method::from_number(69), Some(Method::SnapshotFd));
        assert!(METHODS.contains(&69));
        let reply = SnapshotReply {
            flags: SNAPSHOT_IMMUTABLE,
            length: 1 << 40,
            key: 0x0000_0003_0000_0007,
        };
        let mut w = proto_wire::Writer::new();
        reply.write(&mut w).unwrap();
        let mut r = proto_wire::Reader::new(w.as_bytes());
        assert_eq!(r.u32(), Ok(0));
        assert_eq!(SnapshotReply::read(r), Ok(reply));
        let bad = SnapshotReply {
            flags: 2,
            length: 0,
            key: 0,
        };
        let mut w = proto_wire::Writer::new();
        bad.write(&mut w).unwrap();
        let mut r = proto_wire::Reader::new(w.as_bytes());
        let _ = r.u32();
        assert!(SnapshotReply::read(r).is_err());
        let loose = SnapshotReply {
            flags: 0,
            length: 3,
            key: 9,
        };
        let mut w = proto_wire::Writer::new();
        loose.write(&mut w).unwrap();
        let mut r = proto_wire::Reader::new(w.as_bytes());
        let _ = r.u32();
        assert!(SnapshotReply::read(r).is_err());
    }

    #[test]
    fn every_method_number_round_trips_and_is_listed() {
        for number in 0..=70u16 {
            let method = Method::from_number(number);
            assert_eq!(method.is_some(), METHODS.contains(&number), "{number}");
            if let Some(method) = method {
                assert_eq!(method as u16, number);
            }
        }
    }

    /// Only init's mark names the loaders; the service's own labels have
    /// bit 63, and an image session's carries its entry.
    /// The layer label is bit 60; the marks above it exclude it.
    #[test]
    fn the_layer_label_is_bit_60_and_alone() {
        assert!(is_layers(LAYERS));
        assert!(is_layers(LAYERS | 5));
        assert!(!is_layers(5));
        assert!(!is_layers(LAYERS | BOOT_PROFILE));
        assert!(!is_layers(LAYERS | LOADERS));
        assert!(!is_layers(LAYERS | OWN));
    }

    #[test]
    fn labels_of_the_loaders_and_of_image_sessions() {
        assert!(is_loaders(LOADERS | 7));
        assert!(!is_loaders(7));
        assert!(!is_loaders(OWN | LOADERS | 7), "an image session");
        assert!(is_image(OWN | IMAGE_SESSION | 12));
        assert!(!is_image(OWN | 12));
        assert!(!is_image(LOADERS | 12));
    }

    #[test]
    fn a_redirect_reply_round_trips_for_any_path_length() {
        for path in [&b"/"[..], b"/bin", b"/data/a/b", &[b'/'; MAX_PATH][..]] {
            let redirect = Redirect {
                target: REDIRECT_DATA,
                index: 1,
                links: 3,
                path,
            };
            let mut w = proto_wire::Writer::new();
            redirect.write(&mut w).unwrap();
            assert_eq!(Redirect::read_reply(w.as_bytes()), Some(Ok(redirect)));
        }
        // Another answer is no redirect, whatever its length.
        let mut w = proto_wire::Writer::new();
        w.u32(0).unwrap();
        w.u32(0).unwrap();
        assert_eq!(Redirect::read_reply(w.as_bytes()), None);
        assert_eq!(Redirect::read_reply(&[1, 2]), None);
    }

    #[test]
    fn a_malformed_redirect_is_refused_both_ways() {
        let good = Redirect {
            target: REDIRECT_BY_PATH,
            index: 0,
            links: 0,
            path: b"/data",
        };
        for bad in [
            Redirect {
                path: b"data",
                ..good
            },
            Redirect { path: b"", ..good },
            Redirect {
                path: b"/a\0b",
                ..good
            },
            Redirect { target: 3, ..good },
            Redirect { index: 2, ..good },
            Redirect {
                links: LINKS_MAX + 1,
                ..good
            },
            Redirect {
                path: &[b'/'; MAX_PATH + 1],
                ..good
            },
        ] {
            let mut w = proto_wire::Writer::new();
            assert_eq!(bad.write(&mut w), Err(Status::BadSize), "{bad:?}");
        }
        // The same fields on the wire.
        let mut w = proto_wire::Writer::new();
        for word in [REDIRECT, 0, 0, 0] {
            w.u32(word).unwrap();
        }
        w.bytes(b"/a\0b").unwrap();
        assert_eq!(
            Redirect::read_reply(w.as_bytes()),
            Some(Err(Status::BadSize))
        );
        // A reply that stops inside the fields.
        let mut w = proto_wire::Writer::new();
        w.u32(REDIRECT).unwrap();
        w.u32(0).unwrap();
        assert!(matches!(Redirect::read_reply(w.as_bytes()), Some(Err(_))));
    }
}
