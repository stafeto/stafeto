// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The data file service at `/data` (`proto_data`, services/datafs): the process's session with it
//! and the paths and descriptions of the volume it serves.
//!
//! * A path belongs to `/data` by its absolute form (the current directory, the dots and the
//!   slashes applied first, as for `/proc`): `/data` and everything below it, never `/datax`
//!   (`posix_fs::data::volume_path`). The service gets the path below `/data`, absolute from the
//!   root of the volume, with no dots. `..` is resolved by the dots rule of the layer with no
//!   question to the service, so `a/ghost/..` names `a` and does not fail for the missing `ghost`;
//!   `/data/..` is `/`, a path of the RAM file service.
//! * The session comes when it is first needed: TakeRoot asks the process service for the root of
//!   the service, SESSION with a copy of the process's identity session gives a session that is
//!   bound to the process. A path under `/data` never goes to the RAM file service: while the
//!   process service has no root (UNREGISTERED: the service has not registered it yet at boot, or
//!   it is marked broken) the layer asks again every millisecond for a second, then answers EIO. An
//!   image that has no data service (ABSENT: its table lists none) gets EIO at once for a path under
//!   `/data`, with no wait; its files are never below `/data` (xtask refuses them). A session that arrived in the slot
//!   Data (a fork, a spawn or an exec) is unbound or has lapsed: the first call that needs an
//!   identity answers NOT_BOUND, and the layer sends BIND with a copy of the identity session and
//!   asks once more. What a description holds is read without a binding.
//! * A call the service answers WouldBlock (every job in use) is repeated every millisecond for a
//!   second, then EIO. A service that went (PEER_CLOSED) drops the session, the description of the
//!   current directory and the listings: the descriptions of the old instance answer EIO (the
//!   service says STALE to the handles of an earlier instance), `close` of one succeeds with no
//!   call, and the next path call takes a session of the new instance and opens the current
//!   directory again from its string.
//! * Waits. The retries sleep with a timed wait (`pause`, clock_nanosleep: a thread of any level
//!   lets the service's worker run, and a signal ends it with EINTR). The session is taken under a
//!   lock (`TAKE`) that blocks its waiters; the lock is held for one round trip at a time, never
//!   across a sleep. A holder is in a critical section of the layer, so a signal handler cannot run
//!   on its thread while it holds the lock: a handler that calls `open` finds the lock free or held
//!   by another thread and never waits for itself. The listings have their own short lock, held
//!   for memory work alone.
//! * The current directory under `/data` holds a description of the directory opened for search
//!   only, so that the service refuses to rename or remove it (EBUSY) and the string of the layer
//!   stays true. A forked child shares it; an exec or a spawn opens it again at the first path call.
//! * Writes. `open` takes O_CREAT, O_EXCL, O_TRUNC, O_APPEND and O_SYNC (`posix_fs::data::open_plan`:
//!   an open for reading with O_TRUNC is an open for writing of its own that truncates and closes,
//!   then the reading open), the creation mode has the umask applied here. A `write`, `pwrite`,
//!   `read` or `pread` of up to one message (1,012 bytes written, 1,016 read) is one request, atomic
//!   against the other calls on the file. A larger call, and a `readv` or `writev` of more than one
//!   message in all, goes in parts of a cell of the process's window (`datawin`: 64 KiB each) under a
//!   lease the first part takes, so the whole call is atomic against the other calls on the file and
//!   the end of an O_APPEND file is taken once for it; with no free cell the parts go in messages
//!   (about 1,000 bytes) under the same lease. The result is the sum of the parts: a failure after
//!   some of them is that sum (the next call meets the error again: ENOSPC, EFBIG), and the error of
//!   the first alone when none went (the limit of the file size gives SIGXFSZ then). A lease that
//!   lapsed (the call stopped between parts for more than a second while others wait) ends the call
//!   short, with the bytes of the parts before it. `rename` takes two
//!   names of the volume (EXDEV across the mount), `link` of a file is EMLINK (a name of the volume
//!   has one), `symlink`, `mkfifo`, `mknod` and `unlink` of a directory are EPERM, and
//!   record locks are ENOLCK. A program is never run from the volume (EACCES).
//! * Limits. At most 64 descriptions a session holds (EMFILE), a clone refused for its tree's clones
//!   or the table (EAGAIN), at most 2,048 metadata pairs a volume and 1,024 directories (ENOSPC for
//!   MKDIR, the creation of a file and a RENAME into another directory; removal, writes, truncation
//!   and changes of mode and times are never refused by these caps), no inline data (a file takes
//!   4 KiB at least), and a reserve of 64 blocks that refuses writes, creation, rename and changes
//!   of attributes to users other than root (ENOSPC), never removal.

use crate::constants::*;

/// A line that says why a call of the data volume failed, in a layer built with the feature
/// `trace` (the measurement build of libc.so): the step and the status or error behind an errno.
#[cfg(feature = "trace")]
macro_rules! why {
    ($($arg:tt)*) => {
        rt::println!("posix-abi: data: {}", format_args!($($arg)*))
    };
}
#[cfg(not(feature = "trace"))]
macro_rules! why {
    // Checked and then dropped: the variables the lines name stay in use.
    ($($arg:tt)*) => {
        if false {
            let _ = format_args!($($arg)*);
        }
    };
}
use crate::datawin;
use core::ffi::c_int;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
pub use posix_fs::data::RawIov;
use posix_fs::data::{self as pure, errno_of};
use posix_fs::written::{
    Change, CloseReply, Mark, Written, close_reply, close_result, may_stay_open,
};
use posix_fs::{DataTarget, FsError, Target};
use proto_data as p;
use proto_wire::{HEADER_LEN, Reader, Status, Writer};
use rt::abi::{Error, MESSAGE_MAX, Rights};
use rt::handle::{Channel, Handle};

// The flags the volume's rules (posix-fs) name are the layer's.
const _: () = {
    use posix_fs::data::oflag as o;
    assert!(o::ACCMODE == O_ACCMODE && o::WRONLY == O_WRONLY && o::RDWR == O_RDWR);
    assert!(o::CREAT == O_CREAT && o::EXCL == O_EXCL && o::TRUNC == O_TRUNC);
    assert!(o::APPEND == O_APPEND && o::DIRECTORY == O_DIRECTORY && o::SYNC == O_SYNC);
};

/// A path of the volume with the slash of its end noted: what the service takes.
pub struct Vol {
    bytes: [u8; crate::names::MAX_PATH + 1],
    len: usize,
    /// The path named a directory with a slash at its end.
    pub trailing_slash: bool,
}

impl Vol {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    // Keep the directory requirement in the same request as the mutation.
    fn change_path(&self) -> &[u8] {
        &self.bytes[..self.len + usize::from(self.trailing_slash)]
    }

    fn from(volume: &[u8], trailing_slash: bool) -> Option<Vol> {
        let mut out = Vol {
            bytes: [0; crate::names::MAX_PATH + 1],
            len: volume.len(),
            trailing_slash,
        };
        out.bytes.get_mut(..volume.len())?.copy_from_slice(volume);
        *out.bytes.get_mut(volume.len())? = b'/';
        (volume.len() <= p::MAX_PATH).then_some(out)
    }
}

// ---------------------------------------------------------------- the session

/// The session with the data file service, 0 for none.
static SESSION: AtomicU64 = AtomicU64::new(0);
/// Whether the service is known to have bound the session to an identity: SESSION answers a bound
/// one, BIND binds it. A CLONE of an unbound session counts for the unnamed (#1837), so the layer
/// binds before it clones.
static BOUND: AtomicBool = AtomicBool::new(false);

/// The process's session with the data file service, which the start gives in the slot Data.
///
/// # Safety
/// Startup, on the only thread.
pub unsafe fn init(session: Option<Handle<Channel>>) {
    SESSION.store(session.map_or(0, |s| s.into_raw().0), Ordering::Release);
    posix_fs::set_data_release(close_description);
    // The image's current directory has no description of its own yet.
    CWD_HANDLE.store(NONE, Ordering::Release);
    CWD_CHECKED.store(false, Ordering::Release);
}

/// A forked child: `session`, the clone the parent made (or none), takes the place of the parent's
/// value, which names nothing of the child's. The description of the current directory is the same
/// number in the clone.
///
/// # Safety
/// The child's only thread, before anything else of the layer runs.
pub unsafe fn after_fork(session: Option<Handle<Channel>>) {
    SESSION.store(session.map_or(0, |s| s.into_raw().0), Ordering::Release);
    BOUND.store(false, Ordering::Release);
    // The child's session is the clone: the parent's failed close is not its own, and it holds no
    // place of the parent's opens.
    CLOSE_FAILED.store(false, Ordering::Release);
    TAKEN.store(0, Ordering::Relaxed);
    ASKING.store(0, Ordering::Relaxed);
    DEBTS
        .iter()
        .for_each(|debt| debt.store(0, Ordering::Relaxed));
    if SESSION.load(Ordering::Acquire) == 0 {
        CWD_HANDLE.store(NONE, Ordering::Release);
        CWD_CHECKED.store(false, Ordering::Release);
    }
    LISTINGS.forget_all();
    // The child asks for a window of its own.
    datawin::after_fork();
}

/// The session with the data file service, if the process has one: for the requests that need no
/// session of their own (the clones a child gets, the exec's move).
pub fn session() -> Option<rt::abi::Handle> {
    match SESSION.load(Ordering::Acquire) {
        0 => None,
        raw => Some(rt::abi::Handle(raw)),
    }
}

/// Why a try to take the session did not end it.
pub(crate) enum Attempt {
    /// Not yet: the process service has no root (UNREGISTERED) or the service is busy.
    Retry,
    /// The root is of an instance that ended: init starts a new one, which registers its own root
    /// with the process service, replacing this one. Waited for in the window of `Busy`, as the
    /// layer client does.
    Gone,
    /// The table of init has no data service (ABSENT): none will come.
    Absent,
    /// The service has no volume now (NOT_READY): a disk may come later.
    NoVolume,
    /// The errno of the failure.
    Failed(i32),
}

/// The root of the service from the process service (TakeRoot).
pub(crate) fn take_root() -> Result<Handle<Channel>, Attempt> {
    let mut request = Writer::new();
    proto_process::take_root(proto_process::ROOT_DATA, &mut request)
        .map_err(|_| Attempt::Failed(EIO))?;
    let mut reply = crate::process::send_again(&request).map_err(|error| {
        why!("TakeRoot not sent: {error:?}");
        Attempt::Failed(EIO)
    })?;
    let mut buffer = [0; MESSAGE_MAX];
    match Reader::new(reply.bytes(&mut buffer)).u32() {
        Ok(0) => reply.handles.take::<Channel>(0).map_err(|error| {
            why!("TakeRoot gave no root handle: {error:?}");
            Attempt::Failed(EIO)
        }),
        Ok(proto_process::UNREGISTERED) => {
            why!("TakeRoot: UNREGISTERED, no root yet");
            Err(Attempt::Retry)
        }
        Ok(proto_process::ABSENT) => {
            why!("TakeRoot: ABSENT, no data service in this image");
            Err(Attempt::Absent)
        }
        other => {
            why!("TakeRoot refused: {other:?}");
            Err(Attempt::Failed(EIO))
        }
    }
}

/// A copy of the identity session for a request of the service to carry (it moves with the call).
pub(crate) fn identity_copy() -> Result<rt::handle::Handle<rt::handle::Any>, i32> {
    let Some(identity) = crate::process::identity() else {
        why!("no identity session in the start data of this process");
        return Err(EIO);
    };
    // DUPLICATE as well: the service copies the handle it keeps for each Vouch (the kernel copies
    // only a handle that has the right).
    rt::sys::handle_duplicate(
        identity,
        Rights::NOTIFY | Rights::TRANSFER | Rights::DUPLICATE,
    )
    .map(Handle::erase)
    .map_err(|error| {
        why!("copy of the identity session refused: {error:?}");
        EIO
    })
}

/// A session from the root: SESSION with a copy of the identity session, which the service vouches
/// for before it answers. One try.
pub(crate) fn take_session(root: &Handle<Channel>) -> Result<Handle<Channel>, Attempt> {
    let request = p::Method::Session.header().bytes();
    let copy = identity_copy().map_err(Attempt::Failed)?;
    let mut reply = match rt::sys::send_handles(root, &request, [copy]) {
        Ok(reply) => reply,
        Err(refused) if refused.error == Error::Interrupted => return Err(Attempt::Retry),
        Err(refused) if refused.error == Error::PeerClosed => return Err(Attempt::Gone),
        Err(refused) => {
            why!("SESSION not sent to the root: {:?}", refused.error);
            return Err(Attempt::Failed(EIO));
        }
    };
    let mut buffer = [0; MESSAGE_MAX];
    match Reader::new(reply.bytes(&mut buffer)).u32() {
        Ok(0) => reply.handles.take::<Channel>(0).map_err(|error| {
            why!("SESSION gave no session handle: {error:?}");
            Attempt::Failed(EIO)
        }),
        Ok(status) if status == busy_code() => Err(Attempt::Retry),
        Ok(p::NOT_READY) => Err(Attempt::NoVolume),
        Ok(status) => {
            why!("SESSION refused with status {status}");
            Err(Attempt::Failed(errno_of(status)))
        }
        Err(_) => Err(Attempt::Failed(EIO)),
    }
}

/// The lock of the taking of the session: its waiters block (a futex), and its holder is in a
/// critical section for one round trip.
static TAKE: posix_sync::LayerLock = posix_sync::LayerLock::new();

/// When the root of the service was first found dead (CLOCK_MONOTONIC nanoseconds, 0 for never,
/// or for a session taken since): the window for a new root runs from there for every call of
/// the process, so that a service that init marked broken (the process service still gives its
/// last, dead root) costs the first call the whole window and the later ones nothing.
static GONE_SINCE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// `GONE_SINCE`, set to now by the first call that finds the root dead.
fn gone_since() -> u64 {
    let seen = GONE_SINCE.load(Ordering::Acquire);
    let start = posix_fs::session::gone_start(seen, crate::threads::sleep::now_ns());
    if seen != 0 {
        return start;
    }
    match GONE_SINCE.compare_exchange(0, start, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => start,
        Err(earlier) => earlier,
    }
}

/// The session of the process: the one it has, or one taken now. The taker holds `TAKE`, so the
/// others block until the session is there; a try that must wait (no root yet, a busy service)
/// ends, lets the lock go and sleeps outside it, for a second at most (then EIO). The raw handle
/// stays valid while the process runs: a session that died is parked and never closed, so that a thread
/// that read it before never sends to another channel under its number.
///
/// `firm` is for the call of an operation that has no EINTR in POSIX (`p::has_eintr`): its waits go
/// to their end at any handler, and the window of 6.2 s bounds them (then EIO).
pub(crate) fn ensure(firm: bool) -> Result<rt::abi::Handle, i32> {
    obtain(firm).map_err(|missing| match missing {
        Missing::Errno(errno) => errno,
        Missing::NoService | Missing::NoVolume => EIO,
    })
}

/// Why `obtain` has no session.
enum Missing {
    /// The image has no data service.
    NoService,
    /// The service has no volume now.
    NoVolume,
    /// Any other failure.
    Errno(i32),
}

impl From<i32> for Missing {
    fn from(errno: i32) -> Missing {
        Missing::Errno(errno)
    }
}

/// `ensure` that says why there is no session.
fn obtain(firm: bool) -> Result<rt::abi::Handle, Missing> {
    let mut tries = 0;
    let mut gone: Option<Busy> = None;
    loop {
        if let Some(session) = session() {
            return Ok(session);
        }
        if NEVER.load(Ordering::Acquire) {
            return Err(Missing::NoService);
        }
        let attempt = {
            let _held = TAKE.lock();
            if let Some(session) = session() {
                return Ok(session);
            }
            match take_root().and_then(|root| take_session(&root)) {
                Ok(session) => {
                    let raw = session.into_raw();
                    BOUND.store(true, Ordering::Release);
                    SESSION.store(raw.0, Ordering::Release);
                    GONE_SINCE.store(0, Ordering::Release);
                    return Ok(raw);
                }
                Err(attempt) => attempt,
            }
        };
        match attempt {
            Attempt::Retry if tries < BUSY_TRIES => {
                tries += 1;
                pause_for(1_000_000, firm)?;
            }
            Attempt::Retry => {
                why!("no session after a second of tries");
                return Err(Missing::Errno(EIO));
            }
            Attempt::Gone
                if gone
                    .get_or_insert_with(|| Busy::since(gone_since()).firm(firm))
                    .wait()? => {}
            Attempt::Gone => {
                why!("no root of the data service after the window");
                return Err(Missing::Errno(EIO));
            }
            Attempt::Absent => {
                // An image with no data service: a path under `/data` is EIO at once, now and
                // for the rest of the process, with no second of waiting.
                NEVER.store(true, Ordering::Release);
                return Err(Missing::NoService);
            }
            Attempt::NoVolume => return Err(Missing::NoVolume),
            Attempt::Failed(errno) => return Err(Missing::Errno(errno)),
        }
    }
}

/// Whether there is a data volume: a session with its service is taken now when there is none
/// yet, and only an image with no such service, or a service with no volume, says no. A service
/// that cannot be reached now leaves the volume where it is. The wait goes on at any handler.
#[cfg_attr(not(feature = "procfs"), allow(dead_code))]
pub(crate) fn present() -> bool {
    matches!(obtain(true), Ok(_) | Err(Missing::Errno(_)))
}

/// Whether `session` is a session of a service that ended, and the request (`class` says its
/// class) changes: the one case where the question is worth a system call. The kernel marks a channel
/// closed when its last handle with RECEIVE goes (the service's own end: its exit), the same state
/// that makes the next send on any session of it fail with PEER_CLOSED, so a closed session is dead
/// before the request leaves and nothing of the request was carried out. A request that only reads
/// asks nothing: it goes, and a dead session answers PEER_CLOSED once, after which it is sent to the
/// new instance. A service that ends after the question stays ambiguous: the send meets it.
pub(crate) fn stale_for_change(
    session: rt::abi::Handle,
    class: impl FnOnce() -> proto_wire::Replay,
) -> bool {
    if class().may_resend() {
        return false;
    }
    STALE_LOOKS.fetch_add(1, Ordering::Relaxed);
    rt::sys::channel_info(&Handle::<Channel>::borrowed(session)).is_ok_and(|info| info.closed)
}

/// The questions about a session that a changing request put to the kernel before it was sent
/// (`stale_for_change`): the probes read the count to see that a request that carries a
/// description puts none.
static STALE_LOOKS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// `STALE_LOOKS` now.
pub fn stale_looks() -> u32 {
    STALE_LOOKS.load(Ordering::Relaxed)
}

/// The table of init has no data service (the process service answered ABSENT): the paths under
/// `/data` are EIO with no further question.
static NEVER: AtomicBool = AtomicBool::new(false);

/// The session died with its instance: a later call takes a session of the new one.
pub(crate) fn forget(raw: rt::abi::Handle) {
    // The handle is parked, never closed (see `ensure`).
    if SESSION
        .compare_exchange(raw.0, 0, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        // What the old instance held is gone with it: the description of the current directory
        // (the next path call opens it again from the string) and the listings.
        CWD_HANDLE.store(NONE, Ordering::Release);
        CWD_CHECKED.store(false, Ordering::Release);
        BOUND.store(false, Ordering::Release);
        // A close that failed was a call on the session that is gone.
        CLOSE_FAILED.store(false, Ordering::Release);
        LISTINGS.forget_all();
    }
}

// ---------------------------------------------------------------- the calls

/// The calls repeated for a service that is busy or builds its index (STARTING): for a window of
/// 6.2 s in all (the window of the measurement below), with a pause that begins at a millisecond and
/// doubles up to 32 ms, so that a process that waits for a place in a table (the copies up) does not
/// keep a slow CPU busy with its own calls: a pause of a fixed millisecond, in a thread of the level
/// of the worker of the service, left the worker no time on one CPU. The longest other wait the
/// service asks for is a compaction of its arena of names that a new name waits for (STARTING for
/// every such change until it ends): a step moves at most 48 blocks, and each step is a few
/// microseconds of a CPU under the 50 microseconds in 10 ms of the loop's budget, so the arena of
/// 256 KiB takes under a second at the worst (names of one byte) and about 0.3 s with names of 100
/// bytes.
///
/// The window is max(5 s, 2 times the longest time from the READY of the data service to that of the
/// layer service) rounded up, 6.2 s: the measurement of the design report
/// `2026-11-28-layered-fs-c4-aws-2.md` (t4g.small, 8,192 names, three boots) gives 3,068 ms at most.
const BUSY_WINDOW_NS: u64 = 6_200_000_000;
/// The longest pause between two calls to a busy service.
const PAUSE_MAX_NS: u64 = 32_000_000;

/// The wait of one call that is asked again while the service is busy: the end of the window and the
/// pause now.
pub(crate) struct Busy {
    start: u64,
    delay: u64,
    /// The pauses go to their end at any handler (`pause_for`).
    firm: bool,
}

impl Busy {
    pub(crate) fn new() -> Busy {
        Busy::since(crate::threads::sleep::now_ns())
    }

    /// The window that began at `start` (CLOCK_MONOTONIC nanoseconds): a window that is over
    /// already ends at the first `wait`.
    pub(crate) fn since(start: u64) -> Busy {
        Busy {
            start,
            delay: 1_000_000,
            firm: false,
        }
    }

    /// The window begins again now: the call waited for something with no window of its own (a
    /// copy up, the build of the index, a walk of the volume) and what it waited for is over.
    pub(crate) fn restart(&mut self) {
        self.start = crate::threads::sleep::now_ns();
        self.delay = 1_000_000;
    }

    /// The window leaves out `ns` of the time that passed: the call was held back before it sent.
    pub(crate) fn held(&mut self, ns: u64) {
        self.start += ns;
    }

    /// The same wait with `firm` set: for an operation that has no EINTR in POSIX.
    pub(crate) fn firm(mut self, firm: bool) -> Busy {
        self.firm = firm;
        self
    }

    /// Pauses before the next call: `Ok(false)` once the window is over, else sleeps the pause (no
    /// point of cancellation, as `data` does) and doubles it.
    pub(crate) fn wait(&mut self) -> Result<bool, i32> {
        let left = posix_fs::session::window_left(
            self.start,
            crate::threads::sleep::now_ns(),
            BUSY_WINDOW_NS,
        );
        if left == 0 {
            return Ok(false);
        }
        let pause = self.delay.min(left);
        pause_for(pause as i64, self.firm)?;
        self.delay = (self.delay * 2).min(PAUSE_MAX_NS);
        Ok(true)
    }
}

/// The status of a reply for a request the service has no job for (WouldBlock).
/// The pause between two asks of a call the service answers WALKING, for a service that has no
/// wait for the end of a walk (series 0.8), and the least time between a notification and a
/// WALKING answer to the request that follows it.
const WALKING_PAUSE_NS: i64 = 20_000_000;

/// The answers WALKING this process has had from the data file service.
static DATA_WALKING_ANSWERS: AtomicU32 = AtomicU32::new(0);

/// How many times the data file service answered WALKING to this process.
pub fn walking_answers() -> u32 {
    DATA_WALKING_ANSWERS.load(Ordering::Relaxed)
}

/// The data file service as the target of WAIT.
const WAIT_TARGET: crate::layer::WaitTarget = crate::layer::WaitTarget {
    ensure,
    bind,
    forget,
    build: p::wait,
};

/// The wait of a request that was answered WALKING (`kind`: the service that said it): WAIT for the end
/// of the walk, which the service answers with a notification (a signal ends the wait where POSIX
/// allows EINTR), then the request goes again. After a notification the request that is answered
/// WALKING again within 20 ms waits out the rest of them (`last` is the time the last wait ended),
/// and a service with no such WAIT (series 0.8: ENOSYS) is asked every 20 ms as before. The break
/// `break-posix-walking-no-wait` always paces.
pub(crate) fn walk_wait(
    last: &mut Option<u64>,
    interruptible: bool,
    kind: usize,
) -> Result<(), i32> {
    let now = crate::threads::sleep::now_ns();
    let guard = posix_fs::layer::walk_guard(last.map(|t| now.saturating_sub(t)));
    if guard > 0 {
        pause_for(guard as i64, !interruptible)?;
    }
    if cfg!(feature = "break-posix-walking-no-wait") {
        pause_for(WALKING_PAUSE_NS, !interruptible)?;
        return Ok(());
    }
    let waited = if kind == crate::layer::KIND_WALK_DATA {
        crate::layer::wait_on(&WAIT_TARGET, p::WALK_TICKET, interruptible, kind)
    } else {
        crate::layer::wait_walk_layer(interruptible)
    };
    match waited {
        Ok(()) => {
            *last = Some(crate::threads::sleep::now_ns());
            Ok(())
        }
        Err(ENOSYS) => {
            *last = None;
            pause_for(WALKING_PAUSE_NS, !interruptible)
        }
        Err(e) => Err(e),
    }
}

pub(crate) fn busy_code() -> u32 {
    Status::Kernel(Error::WouldBlock).code()
}

/// The calls repeated for a busy service, a millisecond apart: one second.
const BUSY_TRIES: u32 = 1000;

/// Waits a millisecond with a timed sleep that is no point of cancellation (`sleep::pause`): the
/// calls of the volume hold a cell, a lease, a hold of the description or the sending of WINDOW
/// while they wait, and a deferred cancellation must not leave by `pthread_exit` from here. The
/// thread leaves the processor whatever its level (the worker of the service runs), and a signal
/// that is caught ends the wait with EINTR.
fn pause() -> Result<(), i32> {
    pause_for(1_000_000, false)
}

/// A pause of `ns` nanoseconds that follows the restart rule of the long operations
/// (`long::OuterRestart`): a handler that has SA_RESTART leaves the pause on to its end, and a
/// handler without it ends it with EINTR (a request of cancellation is no point here). With
/// `firm` (the operation has no EINTR in POSIX) the pause goes to its end at any handler.
pub(crate) fn pause_for(ns: i64, firm: bool) -> Result<(), i32> {
    let block = crate::threads::own_block();
    let _outer = crate::long::OuterRestart::enter(&block.flags);
    let end = crate::threads::sleep::now_ns().saturating_add(ns.max(0) as u64);
    let mut left = ns;
    loop {
        match crate::threads::sleep::pause(left) {
            Err(EINTR) if !cfg!(feature = "break-restart-eintr") => {
                if (!firm || cfg!(feature = "break-restart-no-firm"))
                    && crate::long::ending(&block.flags, false)
                {
                    return Err(EINTR);
                }
                let now = crate::threads::sleep::now_ns();
                if now >= end {
                    return Ok(());
                }
                left = (end - now) as i64;
            }
            other => return other,
        }
    }
}

/// A reply: its bytes after the status (in `bytes`, `len` of them) and the handle it brought.
pub struct Answer {
    bytes: [u8; MESSAGE_MAX],
    len: usize,
}

impl Answer {
    fn reader(&self) -> Reader<'_> {
        Reader::new(&self.bytes[..self.len])
    }
}

/// BIND with a copy of the identity session: INVALID for a session that is bound already (a thread
/// of the process was first) counts as done.
pub(crate) fn bind(session: rt::abi::Handle) -> Result<(), i32> {
    let request = p::Method::Bind.header().bytes();
    let channel = Handle::<Channel>::borrowed(session);
    let mut tries = 0;
    loop {
        let copy = identity_copy()?;
        let reply = match rt::sys::send_handles(&channel, &request, [copy]) {
            Ok(reply) => reply,
            Err(refused) if refused.error == Error::Interrupted => continue,
            Err(_) => return Err(EIO),
        };
        let mut buffer = [0; MESSAGE_MAX];
        match Reader::new(reply.bytes(&mut buffer)).u32() {
            Ok(0 | p::INVALID) => {
                BOUND.store(true, Ordering::Release);
                return Ok(());
            }
            Ok(status) if status == busy_code() && tries < BUSY_TRIES => {
                tries += 1;
                pause()?;
            }
            Ok(status) => return Err(errno_of(status)),
            Err(_) => return Err(EIO),
        }
    }
}

/// One request to the session, and its reply: NOT_BOUND binds and asks once more, a busy service is
/// asked again for a second, a service that went drops the session (EIO).
fn call(request: &[u8]) -> Result<Answer, i32> {
    call_with(request, true)
}

/// `call`; with `take` false a process with no session fails with EIO at once and takes none (the
/// close of a description needs none).
fn call_with(request: &[u8], take: bool) -> Result<Answer, i32> {
    call_status(request, take).map_err(|failed| failed.errno)
}

/// Why a call failed: the errno, and the status of the reply that gave it (0 for a failure of the
/// layer's own).
struct Failed {
    errno: i32,
    status: u32,
}

/// The marker in `Failed::status` of a part that a fork inside a handler cut short: the send was
/// interrupted and the call now runs in the child (no such status comes from a service).
const FORKED_MARK: u32 = u32::MAX;

impl Failed {
    const fn local(errno: i32) -> Failed {
        Failed { errno, status: 0 }
    }
}

/// `call_with`, with the status of a failed reply kept (a part needs NO_WINDOW).
fn call_status(request: &[u8], take: bool) -> Result<Answer, Failed> {
    call_held(request, take, false, None, None)
}

/// Ends the deferral of `call_held` and clears the record's mark of a part sent: no lease of an
/// answer is waiting to be recorded.
fn release_held(
    held: &mut Option<(
        &mut Option<rt::upcall::DeferredEntry>,
        Option<&datawin::Live>,
    )>,
) {
    if let Some((held, live)) = held.as_mut() {
        if let Some(live) = live {
            live.unsent();
        }
        **held = None;
    }
}

/// What `request` changes, and the handle, the word after the header.
fn change_of(request: &[u8]) -> Option<(Change, u32, bool)> {
    use p::Method as M;
    let word = |at: usize| Some(u32::from_le_bytes(*request.get(at..)?.first_chunk()?));
    let method = u16::from_le_bytes(*request.first_chunk()?);
    // The flags of a part: after the handle, the count and, at a position, the offset.
    let part = |at: usize| match word(HEADER_LEN + at) {
        Some(flags) if flags & p::MORE != 0 => (Change::Part, true),
        _ => (Change::End, true),
    };
    // Whether the request is a part of a large write, whose answer has flags.
    let (change, parted) = if method == M::Fsync.number() {
        (Change::Sync, false)
    } else if method == M::Truncate.number() {
        (Change::Truncate, false)
    } else if method == M::Write.number() || method == M::Pwrite.number() {
        (Change::End, false)
    } else if method == M::WriteFrom.number() {
        part(12)
    } else if method == M::PwriteFrom.number() {
        part(20)
    } else {
        return None;
    };
    Some((change, word(HEADER_LEN)?, parted))
}

/// The mark of `request` while it is under way (`posix_fs::written::Mark`), and whether it is a
/// part of a large write.
fn mark_of(request: &[u8]) -> Option<(Mark<'static>, bool)> {
    let (change, handle, parted) = change_of(request)?;
    if ((cfg!(feature = "break-posix-truncate-synced") && change == Change::Truncate)
        || (cfg!(feature = "break-posix-part-synced") && change == Change::Part))
        && WRITTEN.synchronous(handle)
    {
        return None;
    }
    Some((Mark::before(&WRITTEN, change, handle), parted))
}

/// Whether the answer of a part (the count, then the flags) says that its lease had lapsed.
fn lapsed(answer: &Answer) -> bool {
    answer
        .bytes
        .get(4..)
        .and_then(|rest| rest.first_chunk())
        .is_some_and(|flags| u32::from_le_bytes(*flags) & p::LAPSED != 0)
}

/// `call_status` for a part of a large call. With `held`, the entries of signal handlers are
/// deferred from the send to the answer and stay deferred in `held` after an answer that
/// succeeded: a handler that jumps out then runs only once the caller has recorded the lease of
/// the answer and dropped `held` (a signal that came while the layer waited for the reply would
/// otherwise run its handler on the return from the send, before the lease is recorded, and the
/// jump would leave the lease to run out on its timer). A send that a signal interrupts drops
/// the deferral first, so that the handler runs, and goes on with a new one.
#[inline(never)]
fn call_held(
    request: &[u8],
    take: bool,
    firm: bool,
    mut held: Option<(
        &mut Option<rt::upcall::DeferredEntry>,
        Option<&datawin::Live>,
    )>,
    number: Option<&Number>,
) -> Result<Answer, Failed> {
    let mut bound = false;
    let mut reborn = false;
    let mut tries = 0;
    let mut last_walk_wait: Option<u64> = None;
    let mut mark = mark_of(request);
    let closing = request.starts_with(&p::Method::Close.number().to_le_bytes());
    // An operation with no EINTR in POSIX waits for a service to its end at any handler, and so
    // does a request the caller says is `firm`.
    let firm = firm || !p::has_eintr(request);
    let mut sweep = posix_fs::session::Sweep::new(take, p::carries_description(request));
    loop {
        let session = if take {
            ensure(firm).map_err(Failed::local)?
        } else {
            session().ok_or(Failed::local(EIO))?
        };
        let channel = Handle::<Channel>::borrowed(session);
        // A request that changes is not sent on a session that is dead already: nothing of it
        // was carried out, so the call takes a session of the new instance and sends. The look is
        // made on every pass (after BUSY, NOT_BOUND), as a pass has waited since the last one. A
        // request that carries a description of this session is no such request: the new instance
        // answers STALE (EIO) for it, and the wait for its root would only delay that answer.
        if sweep.due() && stale_for_change(session, || p::replay_of(request)) {
            forget(session);
            continue;
        }
        if let Some((held, live)) = held.as_mut()
            && !(number.is_some() && cfg!(feature = "break-posix-open-unheld"))
        {
            // `transfer` never runs with an outer deferral held (`rt::fs::send_on_with` guards its
            // own use with `!entries_deferred()`), so the deferral is always granted here.
            **held = Some(rt::upcall::defer_entries().expect("data part entry deferral"));
            if let Some(live) = live {
                live.sending();
            }
        }
        // A handler that ran before this pass forked: the number is the parent's, and the
        // child's open begins again.
        if number.is_some_and(|number| !number.held()) {
            release_held(&mut held);
            return Err(Failed::local(EIO));
        }
        #[cfg(feature = "probe-place-hook")]
        let sent = if probe_interrupts() {
            Err(Error::Interrupted)
        } else {
            rt::sys::send(&channel, request)
        };
        #[cfg(not(feature = "probe-place-hook"))]
        let sent = rt::sys::send(&channel, request);
        let reply = match sent {
            Ok(reply) => reply,
            Err(Error::Interrupted) => {
                // The kernel took the request back: no lease came of it.
                release_held(&mut held);
                if held
                    .as_ref()
                    .is_some_and(|(_, live)| live.is_some_and(datawin::Live::forked))
                {
                    // A handler that ran now forked: the lease and the cell are the parent's.
                    return Err(Failed {
                        errno: EIO,
                        status: FORKED_MARK,
                    });
                }
                // A close lets the handler in here, or parks for a stop.
                if !crate::close_record::again() {
                    return Err(Failed::local(EINTR));
                }
                continue;
            }
            Err(Error::PeerClosed) => {
                // The service may have carried out the open of a number: its handlers stay held
                // until the caller has its answer.
                let retried = take && !reborn && p::replay_of(request).may_resend();
                if number.is_none() || retried {
                    release_held(&mut held);
                }
                why!("the session closed: the service went");
                forget(session);
                // A request that only reads goes on at once with a session of the new instance (a
                // call on a description of the old one is told STALE there, EIO). A request that
                // changes is not sent again: the old instance may have carried it out before it
                // went, and a second execution would answer EEXIST or ENOENT for the first one's
                // work, or change twice. The call fails with EIO and the next one takes a session
                // of the new instance.
                if take && !reborn {
                    if !p::replay_of(request).may_resend() && !cfg!(feature = "break-resend-all") {
                        why!("the service went with a changing request: not sent again, EIO");
                        return Err(Failed::local(EIO));
                    }
                    reborn = true;
                    continue;
                }
                return Err(Failed::local(EIO));
            }
            Err(error) => {
                if number.is_none() {
                    release_held(&mut held);
                }
                why!("request not sent to the session: {error:?}");
                return Err(Failed::local(EIO));
            }
        };
        let mut buffer = [0; MESSAGE_MAX];
        let bytes = reply.bytes(&mut buffer);
        let mut r = Reader::new(bytes);
        let Ok(status) = r.u32() else {
            if let Some((_, Some(live))) = held.as_ref() {
                live.unsent();
            }
            return Err(Failed::local(EIO));
        };
        if status == 0 {
            let mut answer = Answer {
                bytes: [0; MESSAGE_MAX],
                len: bytes.len() - 4,
            };
            answer.bytes[..bytes.len() - 4].copy_from_slice(&bytes[4..]);
            if let Some((mark, parted)) = &mut mark {
                mark.answered(*parted && lapsed(&answer));
            }
            return Ok(answer);
        }
        // A final answer to the open of a number keeps its handlers held until the caller has
        // looked: a fork in one would start a failed open again.
        if number.is_none() {
            release_held(&mut held);
        }
        why!("call answered with status {status}");
        if status == p::NOT_BOUND && !bound {
            release_held(&mut held);
            bound = true;
            bind(session).map_err(Failed::local)?;
            continue;
        }
        // A program cannot call `close` again, so a CLOSE waits for the busy service with no
        // count; SIGKILL and the end of the session release it. A close inside a critical section
        // (`truncate` of a path, the current directory at an exec) holds signals back, drops the
        // answer and keeps the count.
        if status == busy_code() && (tries < BUSY_TRIES || (closing && !posix_sync::critical())) {
            tries = tries.saturating_add(1);
            release_held(&mut held);
            pause_for(1_000_000, firm).map_err(Failed::local)?;
            continue;
        }
        // The service walks its volume after a stop that was not clean, and holds back the calls
        // that change the tree: the call waits for the end of the walk with no limit of time. A
        // signal ends the wait where the call may fail with EINTR.
        if status == p::WALKING {
            DATA_WALKING_ANSWERS.fetch_add(1, Ordering::Relaxed);
            release_held(&mut held);
            walk_wait(&mut last_walk_wait, !firm, crate::layer::KIND_WALK_DATA)
                .map_err(Failed::local)?;
            continue;
        }
        // The limit of the process's file size: the layer sends SIGXFSZ for it once the locks are
        // let go (`finish_file_size` of the call that asked).
        if status == p::FILE_SIZE_LIMIT {
            return Err(Failed::local(crate::FILE_SIZE_REFUSAL));
        }
        if status == p::STALE
            && let Some((mark, _)) = &mut mark
        {
            mark.stale();
        }
        return Err(Failed {
            errno: errno_of(status),
            status,
        });
    }
}

/// Builds a request with `build` and calls it.
fn ask(build: impl FnOnce(&mut Writer) -> Result<(), Status>) -> Result<Answer, i32> {
    let mut w = Writer::new();
    build(&mut w).map_err(|_| EIO)?;
    call(w.as_bytes())
}

/// `ask` for an OPEN whose answer a number waits for: signal handlers are held off from the send
/// and stay held in `entry`, for the caller to drop once the number is published, so that no
/// handler forks or jumps between the service's work and the descriptor. A send that a signal
/// interrupts runs its handler first.
fn ask_open(
    entry: &mut Option<rt::upcall::DeferredEntry>,
    number: Option<&Number>,
    build: impl FnOnce(&mut Writer) -> Result<(), Status>,
) -> Result<Answer, i32> {
    let mut w = Writer::new();
    build(&mut w).map_err(|_| EIO)?;
    let held = number.map(|_| (entry, None));
    call_held(w.as_bytes(), true, false, held, number).map_err(|failed| failed.errno)
}

// ---------------------------------------------------------------- paths

/// The path of `path` of the layer as a path of the volume, when it is under `/data` and the
/// service serves it: `path` against the current directory (`AT_FDCWD` or an absolute path), or
/// against the directory `dirfd` when that is a description of the service (WHERE gives where it
/// is). None for any other path, in a table with no service too.
pub fn route(dirfd: c_int, path: &[u8]) -> Result<Option<Vol>, i32> {
    if path.is_empty() || path.len() > crate::names::MAX_PATH {
        return Ok(None);
    }
    let mut absolute = [0u8; crate::names::MAX_PATH + 1];
    let length = if path[0] == b'/' || dirfd == crate::names::AT_FDCWD {
        let resolved =
            crate::shared::with_files(|files| files.resolve(path).map_err(crate::error))?;
        posix_path::simplify(resolved.as_bytes(), &mut absolute)
    } else {
        let Some(handle) = directory_handle(dirfd) else {
            return Ok(None);
        };
        let base = where_is(handle)?;
        let mut joined = [0u8; crate::names::MAX_PATH + 1];
        let mut at = 0;
        for part in [pure::MOUNT, base.bytes(), b"/", path] {
            let end = at + part.len();
            joined
                .get_mut(at..end)
                .ok_or(ENAMETOOLONG)?
                .copy_from_slice(part);
            at = end;
        }
        posix_path::simplify(&joined[..at], &mut absolute)
    };
    let absolute = &absolute[..length];
    let Some(volume) = pure::volume_path(absolute) else {
        return Ok(None);
    };
    ensure_cwd()?;
    Ok(Vol::from(volume, path.last() == Some(&b'/')))
}

/// The handle of the description of the service that `fd` names, when it is a directory of it.
fn directory_handle(fd: c_int) -> Option<u32> {
    let fd = u32::try_from(fd).ok()?;
    match crate::shared::with_fd(fd, |files| files.target(fd).map_err(crate::error)) {
        Ok(Target::Data(d)) if d.directory => Some(d.handle),
        _ => None,
    }
}

/// The canonical path of the description `handle` below `/data` (WHERE), as a Vol.
fn where_is(handle: u32) -> Result<Vol, i32> {
    let answer = ask(|w| p::handle_call(p::Method::Where, handle, w))?;
    let mut r = answer.reader();
    let path = r.bytes(r.left()).map_err(|_| EIO)?;
    Vol::from(path, false).ok_or(EIO)
}

/// The path `/data/...` of the description `target` (a descriptor of the service), for `fchdir` and
/// `realpath` of a descriptor.
pub fn descriptor_path(
    target: DataTarget,
    out: &mut [u8; crate::names::MAX_PATH + 1],
) -> Result<usize, i32> {
    let volume = where_is(target.handle)?;
    join(volume.bytes(), out)
}

/// `/data` and the path `volume` below it into `out`: the length.
fn join(volume: &[u8], out: &mut [u8; crate::names::MAX_PATH + 1]) -> Result<usize, i32> {
    let rest = if volume == b"/" { &[][..] } else { volume };
    let mut at = 0;
    for part in [pure::MOUNT, rest] {
        let end = at + part.len();
        out.get_mut(at..end)
            .ok_or(ENAMETOOLONG)?
            .copy_from_slice(part);
        at = end;
    }
    Ok(at)
}

/// stat of a path of the volume: `follow` makes no difference (the volume has no links).
pub fn stat(vol: &Vol) -> Result<proto_fs::NodeInfo, i32> {
    let answer = ask(|w| p::path_call(p::Method::Stat, vol.bytes(), w))?;
    let stat = p::Stat::from_bytes(&answer.bytes[..answer.len]).map_err(|_| EIO)?;
    if vol.trailing_slash && stat.kind != p::KIND_DIRECTORY {
        return Err(ENOTDIR);
    }
    Ok(pure::node_info(&stat))
}

/// access of a path of the volume: `bits` as `R_OK`, `W_OK` and `X_OK` (0 for `F_OK`), with the
/// real identifiers unless `effective`. The service's answer is the answer, except that a regular
/// file is never executable here (a program is not run from the volume): X_OK on one is EACCES.
pub fn access(vol: &Vol, bits: c_int, effective: bool) -> Result<(), i32> {
    let flags = if effective { 0 } else { p::ACCESS_REAL };
    ask(|w| p::access(vol.change_path(), bits as u32 & 7, flags, w))?;
    if bits & 1 != 0 && stat(vol)?.kind != 1 {
        return Err(EACCES);
    }
    Ok(())
}

/// statvfs of the volume: relibc's eleven words.
pub fn statvfs() -> Result<[u64; 11], i32> {
    let answer = ask(p::statfs)?;
    let mut r = answer.reader();
    let blocks = r.u64().map_err(|_| EIO)?;
    let free = r.u64().map_err(|_| EIO)?;
    let avail = r.u64().map_err(|_| EIO)?;
    let block = u64::from(r.u32().map_err(|_| EIO)?);
    const ST_NOSUID: u64 = 2;
    Ok([
        block,
        block,
        blocks,
        free,
        avail,
        blocks,
        free,
        avail,
        2,
        ST_NOSUID,
        p::NAME_MAX as u64,
    ])
}

/// The canonical path of the volume's `vol` below `/data` (realpath): the path must exist and be
/// searchable (STAT answers), and the answer is the path the layer made.
pub fn realpath(vol: &Vol, out: &mut [u8; crate::names::MAX_PATH + 1]) -> Result<usize, i32> {
    stat(vol)?;
    join(vol.bytes(), out)
}

// ---------------------------------------------------------------- the current directory

const NONE: u32 = u32::MAX;
/// The description of the current directory under `/data` (opened for search only), `NONE` for
/// none.
static CWD_HANDLE: AtomicU32 = AtomicU32::new(NONE);
/// The current directory of the image was looked at: when it is under `/data` its description is
/// open.
static CWD_CHECKED: AtomicBool = AtomicBool::new(false);

/// The canonical path `/data/...` of the directory `vol` names, which the caller may search (an
/// OPEN for search only, closed again): ENOTDIR for a file. The current directory is not changed.
pub fn directory(vol: &Vol, out: &mut [u8; crate::names::MAX_PATH + 1]) -> Result<usize, i32> {
    let handle = open_search(vol.bytes())?;
    let _ = close_description(handle);
    join(vol.bytes(), out)
}

/// The current directory became `absolute` (the layer's string is set): under `/data` its
/// description is opened for search only (the service then refuses to rename or remove the
/// directory), anywhere else the description of the one before is closed.
pub fn sync_cwd(absolute: &[u8]) -> Result<(), i32> {
    let Some(volume) = pure::volume_path(absolute) else {
        left();
        return Ok(());
    };
    let handle = open_search(volume)?;
    let old = CWD_HANDLE.swap(handle, Ordering::AcqRel);
    CWD_CHECKED.store(true, Ordering::Release);
    if old != NONE {
        let _ = close_description(old);
    }
    Ok(())
}

/// The current directory left `/data` (a chdir elsewhere): its description closes.
pub fn left() {
    let old = CWD_HANDLE.swap(NONE, Ordering::AcqRel);
    CWD_CHECKED.store(true, Ordering::Release);
    if old != NONE {
        let _ = close_description(old);
    }
}

/// The description of the current directory, if one is open: a forked child carries it.
pub fn cwd_handle() -> Option<u32> {
    match CWD_HANDLE.load(Ordering::Acquire) {
        NONE => None,
        handle => Some(handle),
    }
}

/// The image has not looked at its current directory yet (a new image after exec or spawn): when it
/// is under `/data` the description is opened now.
fn ensure_cwd() -> Result<(), i32> {
    if CWD_CHECKED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    let cwd = crate::shared::with_files(|files| {
        let mut copy = [0u8; crate::names::MAX_PATH + 1];
        let cwd = files.cwd();
        copy[..cwd.len()].copy_from_slice(cwd);
        Ok((copy, cwd.len()))
    })?;
    let Some(volume) = pure::volume_path(&cwd.0[..cwd.1]) else {
        return Ok(());
    };
    match open_search(volume) {
        Ok(handle) => CWD_HANDLE.store(handle, Ordering::Release),
        // The service could not be asked (it is gone or not back yet): the next path call tries
        // again. Any other answer (the directory is gone) stands: relative paths fail there.
        Err(EIO) => CWD_CHECKED.store(false, Ordering::Release),
        Err(_) => {}
    }
    Ok(())
}

/// A CLOSE of a description failed while the session was there.
static CLOSE_FAILED: AtomicBool = AtomicBool::new(false);

// ---------------------------------------------------------------- descriptions

/// OPEN of a directory with no access bits: the service holds its path and no place of the volume.
fn open_search(path: &[u8]) -> Result<u32, i32> {
    let answer = ask(|w| p::open(path, p::DIRECTORY, 0, w))?;
    answer.reader().u32().map_err(|_| EIO)
}

/// The requests of an OPEN: the path, the protocol's flags and mode. The answer is the handle and
/// whether it names a directory. A directory opened for reading with no O_DIRECTORY gets
/// IS_DIRECTORY from the service for a file open: the layer asks again for a listing.
fn open_raw(
    vol: &Vol,
    flags: u32,
    mode: u32,
    entry: &mut Option<rt::upcall::DeferredEntry>,
    number: Option<&Number>,
) -> Result<(u32, bool), i32> {
    let first = ask_open(entry, number, |w| p::open(vol.bytes(), flags, mode, w));
    let (answer, listing) = match first {
        Ok(answer) => (answer, flags & p::DIRECTORY != 0),
        Err(EISDIR) if flags & (p::WRITE | p::DIRECTORY) == 0 => (
            // Nothing was opened: the handlers run before the next request.
            {
                *entry = None;
                ask_open(entry, number, |w| {
                    p::open(vol.bytes(), flags | p::DIRECTORY, mode, w)
                })?
            },
            true,
        ),
        Err(errno) => return Err(errno),
    };
    let mut r = answer.reader();
    let handle = r.u32().map_err(|_| EIO)?;
    let kind = r.u32().map_err(|_| EIO)?;
    Ok((handle, listing || kind == p::KIND_DIRECTORY))
}

/// open of a path of the volume: `flags` are the layer's, the mode and the creation mask are the
/// caller's (`posix_fs::data::open_plan` translates them). The descriptor is the lowest free one.
#[inline(never)]
pub fn open(vol: &Vol, flags: c_int, mode: u32, umask: u32) -> Result<c_int, i32> {
    // The flags the file service takes, and no others.
    let known = O_ACCMODE
        | O_DIRECTORY
        | O_CLOEXEC
        | O_CLOFORK
        | O_CHANGES
        | O_NOCTTY
        | O_NONBLOCK
        | O_CREAT
        | O_EXCL
        | O_TRUNC
        | O_APPEND
        | O_NOFOLLOW
        | O_SYNC
        | O_SEARCH;
    if flags & !known != 0 {
        return Err(EINVAL);
    }
    // The number comes before the service is asked (#1873). A `fork` inside a handler leaves the
    // child's open with no number: it starts once from the beginning.
    for _ in 0..2 {
        let number = if cfg!(feature = "break-posix-number-late") {
            None
        } else {
            Some(Number::take()?)
        };
        // Dropped before the number: the handlers held for the open run once it is published.
        let mut entry = None;
        let target = match open_description(vol, flags, mode, umask, &mut entry, number.as_ref()) {
            Ok(target) => target,
            // A hold that stands says the request may have been carried out (`layer::call_held`).
            Err(_) if entry.is_none() && number.as_ref().is_some_and(|number| !number.held()) => {
                continue;
            }
            Err(errno) => return Err(errno),
        };
        // The service has done the open's work and the handlers are held still.
        #[cfg(feature = "probe-place-hook")]
        probe_open_answered();
        match &number {
            None => return insert_description(target, flags),
            Some(number) => {
                if let Ok(fd) = publish(number, target, flags) {
                    return Ok(fd);
                }
                // The number went: the description closes with no handler held off. What the open
                // made or cut stays, and is not made or cut again.
                drop(entry.take());
                let _ = close_description(target.handle);
                if flags & (O_CREAT | O_TRUNC) != 0 {
                    return Err(EIO);
                }
            }
        }
    }
    Err(EIO)
}

/// The description of the service that `open` asks for.
fn open_description(
    vol: &Vol,
    flags: c_int,
    mode: u32,
    umask: u32,
    entry: &mut Option<rt::upcall::DeferredEntry>,
    number: Option<&Number>,
) -> Result<DataTarget, i32> {
    // O_SEARCH (and O_PATH): a directory is opened to be searched alone, a description with no
    // access bits on which only the path calls and `fchdir` act (the service refuses READDIR on
    // it); a file named so is opened for reading as any other.
    if flags & O_SEARCH != 0
        && flags & (O_CREAT | O_TRUNC | O_ACCMODE) == 0
        && let Ok(handle) = open_search(vol.bytes())
    {
        return Ok(DataTarget {
            handle,
            directory: true,
        });
    }
    let plan = pure::open_plan(flags, mode, umask)?;
    // A name that ends in a slash is a directory's: no file is made, cut or opened for writing
    // under it. The service gets the name without the slash and cuts what it finds, so nothing
    // that could change a file is asked of it (stafeto#1964). `stat` answers ENOTDIR for a file
    // and ENOENT for no name.
    if vol.trailing_slash && (flags & (O_CREAT | O_TRUNC) != 0 || flags & O_ACCMODE != 0) {
        stat(vol)?;
        return Err(EISDIR);
    }
    let (handle, directory) = open_raw(vol, plan.flags, plan.mode, entry, number)?;
    if vol.trailing_slash && !directory {
        // The number takes the description and closes it when it is given back, after the hold.
        let recorded = number.is_some_and(|number| {
            crate::shared::with_files(|files| {
                files
                    .set_place(number.0, Some(handle))
                    .map_err(crate::error)
            })
            .is_ok()
        });
        if !recorded {
            *entry = None;
            let _ = close_description(handle);
        }
        return Err(ENOTDIR);
    }
    Ok(DataTarget { handle, directory })
}

/// The numbers this process has taken for opens under way, so that a jump or the end of a thread
/// looks at the table only when there is one.
static TAKEN: AtomicU32 = AtomicU32::new(0);

/// The threads whose EMPTY has no answer recorded yet: an `exec` that finds one sends DROP_EMPTY.
static ASKING: AtomicU32 = AtomicU32::new(0);

/// The places to close that a jump or the end of a thread left: a handle with the top word 1, 0
/// for a free word. The next open closes them.
static DEBTS: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];

fn owe(place: u32) {
    if cfg!(feature = "break-posix-place-unowed") {
        return;
    }
    let word = 1 << 32 | u64::from(place);
    let kept = DEBTS.iter().any(|debt| {
        debt.compare_exchange(0, word, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    });
    if !kept {
        // The place stays in the session, which the next image must not get.
        CLOSE_FAILED.store(true, Ordering::Release);
    }
}

/// Closes the places that a jump or the end of a thread left: at the next open, `close` or `exec`.
#[inline(never)]
pub(crate) fn pay_debts() {
    for debt in &DEBTS {
        let word = debt.load(Ordering::Acquire);
        if word != 0 {
            // Cleared after the CLOSE: a jump in between leaves the debt for the next open.
            let _ = close_description(word as u32);
            let _ = debt.compare_exchange(word, 0, Ordering::AcqRel, Ordering::Relaxed);
        }
    }
}

/// The mark a taken number carries: the frame of its open.
fn mark_of_frame(frame: entries::Frame) -> u64 {
    (u64::from(frame.z) << 63) | frame.sp
}

fn frame_of_mark(mark: u64) -> entries::Frame {
    entries::Frame {
        z: (mark >> 63) as u8,
        sp: mark & !(1 << 63),
    }
}

fn this_owner() -> Result<posix_fs::open::OwnerToken, i32> {
    posix_fs::open::OwnerToken::new(datawin::owner()).map_err(|_| EIO)
}

/// A descriptor number taken before the service is asked, given back unless it was published.
pub(crate) struct Number(posix_fs::open::TakenNumber);

impl Number {
    /// EMFILE with a full table, before anything is opened, made or cut.
    #[inline(never)]
    pub(crate) fn take() -> Result<Number, i32> {
        pay_debts();
        let owner = this_owner()?;
        let mark = mark_of_frame(crate::change::frame());
        // Counted before it is taken: a jump in between finds a number to give back.
        TAKEN.fetch_add(1, Ordering::Relaxed);
        crate::shared::growing(|files| {
            files
                .take_number(owner, mark)
                .map_err(crate::shared::page_error)
        })
        .map(Number)
        .inspect_err(|_| {
            TAKEN.fetch_sub(1, Ordering::Relaxed);
        })
    }
}

impl Number {
    /// Whether the number is still this open's (a child of a `fork` inside a handler has none).
    pub(crate) fn held(&self) -> bool {
        crate::shared::with_files(|files| Ok(files.holds_number(self.0))).unwrap_or(false)
    }

    /// The empty place the open has.
    pub(crate) fn place(&self) -> Option<u32> {
        crate::shared::with_files(|files| Ok(files.place_of(self.0))).unwrap_or(None)
    }

    /// Closes the place, if the open has one: the number stays taken.
    #[inline(never)]
    pub(crate) fn drop_place(&self) {
        // The place is closed while the number still has it: a jump out of a handler in between
        // owes it again, and the second CLOSE of it changes nothing.
        if let Some(place) = self.place() {
            let _ = close_description(place);
            let _ = crate::shared::with_files(|files| {
                Ok(files.set_place(self.0, None).unwrap_or(None))
            });
        }
    }

    /// The number became a descriptor: it is counted as taken no more, here and not at its end, which
    /// a jump out of a handler may keep from running.
    fn published(&self) {
        let _ = TAKEN.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1));
    }

    /// The file is open in the place: the number becomes its descriptor. `Err` when the number
    /// was given up, with the place the caller closes. The file is of the root's device (`fstat` of it says so, as `stat` of its
    /// path): the mark is there before the descriptor is.
    pub(crate) fn opened(&self, flags: c_int) -> Result<c_int, Option<u32>> {
        let handle = self.place().ok_or(None)?;
        posix_fs::layer::mark_data(handle);
        let target = DataTarget {
            handle,
            directory: false,
        };
        publish(self, target, flags).map_err(|()| Some(handle))
    }

    /// The number becomes the descriptor of `target`, which is no description of this session.
    pub(crate) fn publish(&self, target: Target, flags: c_int) -> Result<c_int, i32> {
        let flags_of = crate::descriptor_flags(flags);
        crate::shared::with_files(|files| {
            files
                .publish_number(self.0, target, flags_of)
                .map_err(crate::error)
        })
        .map(|fd| {
            self.published();
            fd as c_int
        })
    }

    /// The place the open has no use for goes to the debts, closed at a later open or `close`.
    pub(crate) fn owe_place(&self) {
        let old =
            crate::shared::with_files(|files| Ok(files.set_place(self.0, None).unwrap_or(None)));
        if let Ok(Some(place)) = old {
            owe(place);
        }
    }
}

impl Drop for Number {
    #[inline(never)]
    fn drop(&mut self) {
        self.drop_place();
        // A published number is counted already, and one that went (a jump, a `fork`) by whoever
        // took it.
        if self.held() {
            let _ = crate::shared::with_files(|files| Ok(files.drop_number(self.0)));
            self.published();
        }
    }
}

/// EMPTY: an empty place in the session with the data file service, recorded at `number`. Signal
/// handlers are held off from the send until it is recorded, so that a jump out of one finds it.
#[inline(never)]
pub(crate) fn empty_place(number: &Number) -> Result<(), i32> {
    ASKING.fetch_add(1, Ordering::AcqRel);
    let mut held = None;
    let mut orphan = None;
    let taken = call_held(
        &p::Method::Empty.header().bytes(),
        true,
        false,
        Some((&mut held, None)),
        None,
    )
    .map_err(|failed| failed.errno)
    .and_then(|answer| answer.reader().u32().map_err(|_| EIO))
    .map(|place| {
        let recorded = crate::shared::with_files(|files| {
            files.set_place(number.0, Some(place)).map_err(crate::error)
        });
        if recorded.is_err() {
            // The number went (an `exec` of another thread): the place is closed once the
            // handlers are let in.
            orphan = Some(place);
        }
    });
    // A child of a `fork` counts from zero: it takes nothing from the count.
    let _ = ASKING.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |n| n.checked_sub(1));
    // The handlers that waited run here: the place is recorded.
    drop(held);
    if let Some(place) = orphan {
        let _ = close_description(place);
    }
    #[cfg(feature = "probe-place-hook")]
    probe_place_recorded();
    taken
}

/// The probe of `cargo xtask layer-posix write`: a function the program sets, called once an
/// `empty_place` has recorded its place, with the handlers let in.
#[cfg(feature = "probe-place-hook")]
static PLACE_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Sets or takes away the function `PLACE_HOOK` calls.
#[cfg(feature = "probe-place-hook")]
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_probe_place_hook(hook: Option<extern "C" fn()>) {
    PLACE_HOOK.store(hook.map_or(0, |hook| hook as usize), Ordering::Release);
}

/// The same for an `open` of `/data` or of the root that the service answered, before the
/// number is published.
#[cfg(feature = "probe-place-hook")]
static ANSWERED_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Sets or takes away the function `ANSWERED_HOOK` calls.
#[cfg(feature = "probe-place-hook")]
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_probe_answered_hook(hook: Option<extern "C" fn()>) {
    ANSWERED_HOOK.store(hook.map_or(0, |hook| hook as usize), Ordering::Release);
}

#[cfg(feature = "probe-place-hook")]
pub(crate) fn probe_open_answered() {
    let hook = ANSWERED_HOOK.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: a value other than 0 was stored from a function of this type.
        let hook = unsafe { core::mem::transmute::<usize, extern "C" fn()>(hook) };
        hook();
    }
}

/// The same between the number a `close` takes and the CLOSE it sends.
#[cfg(feature = "probe-place-hook")]
static CLOSING_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "probe-place-hook")]
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_probe_closing_hook(hook: Option<extern "C" fn()>) {
    CLOSING_HOOK.store(hook.map_or(0, |hook| hook as usize), Ordering::Release);
}

#[cfg(feature = "probe-place-hook")]
pub(crate) fn probe_closing() {
    let hook = CLOSING_HOOK.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: a value other than 0 was stored from a function of this type.
        let hook = unsafe { core::mem::transmute::<usize, extern "C" fn()>(hook) };
        hook();
    }
}

/// The same at the step where a `close` marks the record it sends.
#[cfg(feature = "probe-place-hook")]
static MARKING_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "probe-place-hook")]
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_probe_marking_hook(hook: Option<extern "C" fn()>) {
    MARKING_HOOK.store(hook.map_or(0, |hook| hook as usize), Ordering::Release);
}

#[cfg(feature = "probe-place-hook")]
pub(crate) fn probe_marking() {
    let hook = MARKING_HOOK.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: a value other than 0 was stored from a function of this type.
        let hook = unsafe { core::mem::transmute::<usize, extern "C" fn()>(hook) };
        hook();
    }
}

/// Requests of the data service still to be answered as a signal that takes one back answers
/// them: not sent, Interrupted.
#[cfg(feature = "probe-place-hook")]
static INTERRUPTS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "probe-place-hook")]
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_probe_interrupt_data() {
    INTERRUPTS.store(1, Ordering::Release);
}

#[cfg(feature = "probe-place-hook")]
fn probe_interrupts() -> bool {
    INTERRUPTS.swap(0, Ordering::AcqRel) != 0
}

#[cfg(feature = "probe-place-hook")]
fn probe_place_recorded() {
    let hook = PLACE_HOOK.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: a value other than 0 was stored from a function of this type.
        let hook = unsafe { core::mem::transmute::<usize, extern "C" fn()>(hook) };
        hook();
    }
}

/// CLOSE of a place of the data file session that no number has.
pub(crate) fn close_place(place: u32) {
    let _ = close_description(place);
}

/// Binds the session again: its binding lapsed.
pub(crate) fn bind_again() -> Result<(), i32> {
    BOUND.store(false, Ordering::Release);
    bind(ensure(false)?)
}

/// Gives back the numbers of the calling thread that `left` answers for.
fn drop_numbers(left: impl Fn(entries::Frame) -> bool) {
    if TAKEN.load(Ordering::Relaxed) == 0 {
        return;
    }
    let Ok(owner) = this_owner() else {
        return;
    };
    let _ = crate::shared::with_files(|files| {
        let freed = files.drop_numbers_left(owner, |mark| left(frame_of_mark(mark)), owe);
        let _ = TAKEN.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            Some(n.saturating_sub(freed as u32))
        });
        Ok(())
    });
}

/// Puts the description `handle` of an open at the number it took. `Err` when the number was
/// given up meanwhile: a `fork` inside a handler, whose child holds no number of the open.
fn publish(number: &Number, target: DataTarget, flags: c_int) -> Result<c_int, ()> {
    WRITTEN.opened(target.handle, flags & O_SYNC != 0);
    // A file the open emptied has a change with no sync.
    if flags & O_TRUNC != 0 && !cfg!(feature = "break-posix-adopt-unmarked") {
        WRITTEN.wrote(target.handle);
    }
    let flags_of = crate::descriptor_flags(flags);
    crate::shared::with_files(|files| {
        files
            .publish_number(number.0, Target::Data(target), flags_of)
            .map_err(crate::error)
    })
    .map(|fd| {
        number.published();
        fd as c_int
    })
    .map_err(|_| ())
}

/// The lowest free descriptor for the description `target`, with the close-on-exec and
/// close-on-fork bits of `flags`; the description closes when no descriptor can be made.
fn insert_description(target: DataTarget, flags: c_int) -> Result<c_int, i32> {
    WRITTEN.opened(target.handle, flags & O_SYNC != 0);
    if flags & O_TRUNC != 0 {
        WRITTEN.wrote(target.handle);
    }
    let flags_of = crate::descriptor_flags(flags);
    let inserted = crate::shared::growing(|files| {
        files
            .insert(Target::Data(target), flags_of)
            .map_err(crate::shared::page_error)
    });
    match inserted {
        Ok(fd) => Ok(fd as c_int),
        Err(errno) => {
            let _ = close_description(target.handle);
            Err(errno)
        }
    }
}

/// The descriptions with writes that no sync followed.
static WRITTEN: Written = Written::new();

/// CLOSE of the description `handle`: the last descriptor of it in this process went, and the
/// description is closed in every case. The error is the one `close` reports (stafeto#1861): the
/// service's answer to the last sync, or EIO when nothing says what became of a write with no sync
/// after it (`posix_fs::written`).
pub fn close_description(handle: u32) -> Result<(), FsError> {
    let dirty = WRITTEN.closed(handle);
    LISTINGS.forget(handle);
    posix_fs::layer::unmark_data(handle);
    // A process with no session (the old one died with its instance) holds nothing the service
    // knows: no call is made and no session is taken for the close.
    let mut w = Writer::new();
    let built = p::handle_call(p::Method::Close, handle, &mut w).is_ok();
    let reply = if !built || session().is_none() {
        CloseReply::Unknown
    } else {
        match call_status(w.as_bytes(), false) {
            Ok(_) => CloseReply::Done,
            // Someone else sent it (`close_record`): nothing of it stays here.
            Err(_) if crate::close_record::sent_elsewhere() => CloseReply::Done,
            Err(failed) => {
                // The description may stay in the session: an exec must not hand the session to
                // an image that could read it by guessing the handle (`session_for_exec`).
                if may_stay_open(failed.status) || cfg!(feature = "break-posix-close-handed") {
                    CLOSE_FAILED.store(true, Ordering::Release);
                }
                close_reply(failed.status, failed.errno)
            }
        }
    };
    if cfg!(feature = "break-posix-close-dropped") {
        return Ok(());
    }
    close_result(reply, dirty)
}

/// read of the description at its position: the bytes, 0 at the end of the file. A read of more
/// than one message (`MAX_READ`) goes in parts of a cell (`transfer`), the whole call atomic against
/// the other calls on the file; a shorter one is one READ. A call that comes back short because
/// its lease lapsed goes on without the lease (the rest is another call), so the result is short
/// only at the end of the file or on an error, as for any read of a regular file.
pub fn read(handle: u32, out: &mut [u8]) -> Result<usize, i32> {
    read_filling(handle, None, out)
}

/// pread at `offset`, the position of the description untouched; in parts as `read`.
pub fn pread(handle: u32, offset: u64, out: &mut [u8]) -> Result<usize, i32> {
    if let Some(read) = crate::filecache::volume::pread(handle, offset, out) {
        return read;
    }
    read_filling(handle, Some(offset), out)
}

/// A read into `out` at `offset` (or at the position): one READ when it fits a message, else
/// parts; a part sequence that lapsed is finished by further calls.
fn read_filling(handle: u32, offset: Option<u64>, out: &mut [u8]) -> Result<usize, i32> {
    let mut done = 0;
    loop {
        let rest = &mut out[done..];
        let at = offset.map(|o| o.saturating_add(done as u64));
        let step = if pure::fits_one_message(rest.len(), p::MAX_READ) {
            let count = rest.len() as u32;
            let answer = match at {
                None => ask(|w| p::read(handle, count, w)),
                Some(at) => ask(|w| p::pread(handle, count, at, w)),
            };
            answer.and_then(|answer| copy_bytes(&answer, rest).map(|n| (n, false)))
        } else {
            transfer(handle, at, &mut Reading(Dst::One(rest)))
        };
        match step {
            Ok((n, lapsed)) => {
                done += n;
                if !lapsed || n == 0 || done == out.len() {
                    return Ok(done);
                }
            }
            Err(_) if done > 0 => return Ok(done),
            Err(errno) => return Err(errno),
        }
    }
}

/// The vector checked once before a call moves bytes: no buffer with a length above 0 lacks a
/// base (EFAULT), and the sum of the lengths is at most SSIZE_MAX (EINVAL). The sum.
fn check_iov(iov: &[pure::RawIov]) -> Result<usize, i32> {
    let mut total = 0usize;
    for part in iov {
        if part.base.is_null() && part.len > 0 {
            return Err(EFAULT);
        }
        total = total
            .checked_add(part.len)
            .filter(|sum| *sum <= isize::MAX as usize)
            .ok_or(EINVAL)?;
    }
    Ok(total)
}

/// readv at the position of the description (`offset` None) or at `offset` (preadv): the bytes
/// read into the buffers in order, as one call atomic as `read`; a call whose lease lapsed goes on
/// without the lease as `read` does, so it is short only at the end of the file or on an error.
/// The C library's `readv` of a file reaches it through `posix_abi::readv_data`.
///
/// # Safety
/// Each buffer with a length above 0 has a base writable for that length.
pub unsafe fn readv(handle: u32, offset: Option<u64>, iov: &[pure::RawIov]) -> Result<usize, i32> {
    let total = check_iov(iov)?;
    if pure::fits_one_message(total, p::MAX_READ) {
        let mut bytes = [0u8; p::MAX_READ];
        let n = match offset {
            None => read(handle, &mut bytes[..total])?,
            Some(at) => pread(handle, at, &mut bytes[..total])?,
        };
        // SAFETY: the caller's promise.
        return Ok(unsafe { pure::scatter_raw(iov, 0, &bytes[..n]) });
    }
    let mut done = 0;
    loop {
        let at = offset.map(|o| o.saturating_add(done as u64));
        match transfer(handle, at, &mut Reading(Dst::Raw(iov, done))) {
            Ok((n, lapsed)) => {
                done += n;
                if !lapsed || n == 0 || done == total {
                    return Ok(done);
                }
            }
            Err(_) if done > 0 => return Ok(done),
            Err(errno) => return Err(errno),
        }
    }
}

/// The bytes after the count of a read reply.
fn copy_bytes(answer: &Answer, out: &mut [u8]) -> Result<usize, i32> {
    let mut r = answer.reader();
    let count = r.u32().map_err(|_| EIO)? as usize;
    let bytes = r.bytes(count).map_err(|_| EIO)?;
    let n = bytes.len().min(out.len());
    out[..n].copy_from_slice(&bytes[..n]);
    Ok(n)
}

/// lseek: the new position. A directory takes a position the listing counts (SEEK_SET with the
/// number of entries given before, 0 for `rewinddir`, or SEEK_CUR 0 to read it).
pub fn seek(target: DataTarget, offset: i64, whence: i32) -> Result<u64, i32> {
    if target.directory {
        let handle = target.handle;
        return match (whence, offset) {
            (0, at) if at >= 0 => {
                position_listing(handle, at.cast_unsigned())?;
                Ok(at.cast_unsigned())
            }
            (1, 0) => Ok(LISTINGS
                .with(|slots| slot_of(slots, handle).map(|l| l.index()))
                .unwrap_or(0)),
            _ => Err(EINVAL),
        };
    }
    let whence = match whence {
        0 => p::SEEK_SET,
        1 => p::SEEK_CUR,
        2 => p::SEEK_END,
        _ => return Err(EINVAL),
    };
    let answer = ask(|w| p::seek(target.handle, offset, whence, w))?;
    answer.reader().u64().map_err(|_| EIO)
}

/// fstat of the description.
pub fn fstat(handle: u32) -> Result<proto_fs::NodeInfo, i32> {
    let answer = ask(|w| p::handle_call(p::Method::Fstat, handle, w))?;
    let stat = p::Stat::from_bytes(&answer.bytes[..answer.len]).map_err(|_| EIO)?;
    Ok(pure::node_info(&stat))
}

// ---------------------------------------------------------------- writes

/// write to the description at its position: the bytes written. A write of up to one message is
/// one WRITE; a larger one goes in parts of a cell (`transfer`), the whole call atomic against the
/// other calls on the file, and the end of an O_APPEND file taken once for it. A part the service
/// took short ends the write; a failure after some parts is their sum (the next call meets it
/// again: ENOSPC, EFBIG), and the error of the first alone when none went (FILE_SIZE_REFUSAL is
/// the layer's mark for SIGXFSZ).
pub fn write(handle: u32, bytes: &[u8]) -> Result<usize, i32> {
    if !pure::fits_one_message(bytes.len(), pure::WRITE_MAX) {
        return transfer(handle, None, &mut Writing(Src::One(bytes))).map(|(n, _)| n);
    }
    let mut split = pure::Splitter::new(bytes.len(), pure::WRITE_MAX);
    while let Some(n) = split.next_len() {
        let at = split.at();
        let sent = ask(|w| p::write(handle, &bytes[at..at + n], w))
            .and_then(|answer| answer.reader().u32().map_err(|_| EIO));
        match sent {
            Ok(wrote) => {
                if !split.took(n, wrote as usize) {
                    break;
                }
            }
            Err(errno) => return split.failed(errno),
        }
    }
    Ok(split.written())
}

/// pwrite at `offset`, the position of the description untouched, in parts as `write`.
pub fn pwrite(handle: u32, offset: u64, bytes: &[u8]) -> Result<usize, i32> {
    if !pure::fits_one_message(bytes.len(), pure::PWRITE_MAX) {
        return transfer(handle, Some(offset), &mut Writing(Src::One(bytes))).map(|(n, _)| n);
    }
    let mut split = pure::Splitter::new(bytes.len(), pure::PWRITE_MAX);
    while let Some(n) = split.next_len() {
        let at = split.at();
        let sent = ask(|w| p::pwrite(handle, offset + at as u64, &bytes[at..at + n], w))
            .and_then(|answer| answer.reader().u32().map_err(|_| EIO));
        match sent {
            Ok(wrote) => {
                if !split.took(n, wrote as usize) {
                    break;
                }
            }
            Err(errno) => return split.failed(errno),
        }
    }
    Ok(split.written())
}

/// writev at the position of the description (`offset` None) or at `offset` (pwritev): all the
/// buffers as one call, atomic as `write`. The C library's `writev` of a file reaches it through
/// `posix_abi::writev_data`.
///
/// # Safety
/// Each buffer with a length above 0 has a base readable for that length.
pub unsafe fn writev(handle: u32, offset: Option<u64>, iov: &[pure::RawIov]) -> Result<usize, i32> {
    let total = check_iov(iov)?;
    let one = match offset {
        None => pure::WRITE_MAX,
        Some(_) => pure::PWRITE_MAX,
    };
    if !pure::fits_one_message(total, one) {
        return transfer(handle, offset, &mut Writing(Src::Raw(iov))).map(|(n, _)| n);
    }
    let mut bytes = [0u8; pure::WRITE_MAX];
    // SAFETY: the caller's promise.
    let n = unsafe { pure::gather_raw(iov, 0, &mut bytes[..total]) };
    match offset {
        None => write(handle, &bytes[..n]),
        Some(at) => pwrite(handle, at, &bytes[..n]),
    }
}

// ---------------------------------------------------------------- parts

/// The bytes of a write: one buffer or a vector.
enum Src<'a> {
    One(&'a [u8]),
    Raw(&'a [pure::RawIov]),
}

/// The buffers of a read: one, or a vector of which the first `usize` bytes are done.
enum Dst<'a> {
    One(&'a mut [u8]),
    Raw(&'a [pure::RawIov], usize),
    Arena {
        address: usize,
        len: usize,
        generation: u32,
    },
}

/// # Safety
/// `address` covers `len` bytes exclusively pinned for this fill until
/// return. A forked child has no such mapping; never carry a borrow over IPC.
pub(crate) unsafe fn read_cache(handle: u32, address: usize, len: usize) -> Result<usize, i32> {
    let generation = datawin::generation();
    if pure::fits_one_message(len, p::MAX_READ) {
        let answer = ask(|w| p::pread(handle, len as u32, 0, w))?;
        if generation != datawin::generation() {
            return Err(EIO);
        }
        // SAFETY: the pin is still in the image that started this fill.
        return copy_bytes(&answer, unsafe {
            core::slice::from_raw_parts_mut(address as *mut u8, len)
        });
    }
    transfer(
        handle,
        Some(0),
        &mut Reading(Dst::Arena {
            address,
            len,
            generation,
        }),
    )
    .map(|(done, _)| done)
}

/// The side of a call that moves bytes between the program's buffers and the parts: a write
/// copies out of its buffers into a cell or a message, a read copies out of a cell or a reply
/// into them.
trait Side {
    /// Whether this is a write.
    const WRITE: bool;
    /// The bytes of the call.
    fn total(&self) -> usize;
    /// A write: the `n` bytes from `at` into the cell, before the part that carries them.
    fn to_cell(&self, cell: &mut datawin::Cell, at: usize, n: usize);
    /// A write: the `n` bytes from `at` into `out` for the message of an `INLINE` part.
    fn to_message(&self, at: usize, out: &mut [u8]) -> usize;
    /// A read: the bytes of a part from `at`, which the service filled in the cell.
    fn store_from_cell(&mut self, cell: &datawin::Cell, at: usize, n: usize);
    /// A read: the bytes of an `INLINE` part from `at`.
    fn store_from_message(&mut self, at: usize, bytes: &[u8]);
}

struct Writing<'a>(Src<'a>);
struct Reading<'a>(Dst<'a>);

impl Side for Writing<'_> {
    const WRITE: bool = true;

    fn total(&self) -> usize {
        match &self.0 {
            Src::One(bytes) => bytes.len(),
            Src::Raw(iov) => iov
                .iter()
                .fold(0, |sum, v| usize::saturating_add(sum, v.len)),
        }
    }

    fn to_cell(&self, cell: &mut datawin::Cell, at: usize, n: usize) {
        let out = cell.bytes_mut(n);
        crate::inflight::point(crate::inflight::AT_CELL);
        self.to_message(at, out);
    }

    fn to_message(&self, at: usize, out: &mut [u8]) -> usize {
        match &self.0 {
            Src::One(bytes) => {
                out.copy_from_slice(&bytes[at..at + out.len()]);
                out.len()
            }
            // SAFETY: `check_iov` passed and the caller of `writev` promised the buffers.
            Src::Raw(iov) => unsafe { pure::gather_raw(iov, at, out) },
        }
    }

    fn store_from_cell(&mut self, _cell: &datawin::Cell, _at: usize, _n: usize) {}

    fn store_from_message(&mut self, _at: usize, _bytes: &[u8]) {}
}

impl Side for Reading<'_> {
    const WRITE: bool = false;

    fn total(&self) -> usize {
        match &self.0 {
            Dst::One(out) => out.len(),
            Dst::Arena { len, .. } => *len,
            Dst::Raw(iov, done) => {
                iov.iter()
                    .fold(0, |sum, v| usize::saturating_add(sum, v.len))
                    - done
            }
        }
    }

    fn to_cell(&self, _cell: &mut datawin::Cell, _at: usize, _n: usize) {}

    fn to_message(&self, _at: usize, _out: &mut [u8]) -> usize {
        0
    }

    fn store_from_cell(&mut self, cell: &datawin::Cell, at: usize, n: usize) {
        let bytes = cell.view(n);
        crate::inflight::point(crate::inflight::AT_CELL);
        self.store_from_message(at, bytes);
    }

    fn store_from_message(&mut self, at: usize, bytes: &[u8]) {
        match &mut self.0 {
            Dst::One(out) => out[at..at + bytes.len()].copy_from_slice(bytes),
            Dst::Arena {
                address,
                len,
                generation,
            } => {
                if *generation == datawin::generation() {
                    // SAFETY: only read_cache constructs this destination.
                    let out = unsafe { core::slice::from_raw_parts_mut(*address as *mut u8, *len) };
                    out[at..at + bytes.len()].copy_from_slice(bytes);
                }
            }
            Dst::Raw(iov, done) => {
                // SAFETY: `check_iov` passed and the caller of `readv` promised the buffers.
                unsafe { pure::scatter_raw(iov, *done + at, bytes) };
            }
        }
    }
}

/// WINDOW: the window's object goes to the service for the session. One try, with the retries for
/// a busy service that every call has. A service that went (PEER_CLOSED) drops the session.
fn send_window(session: rt::abi::Handle) -> datawin::Sent {
    let mut w = Writer::new();
    if p::window(&mut w).is_err() {
        datawin::note_send(1 << 32 | 1);
        return datawin::Sent::Failed;
    }
    let channel = Handle::<Channel>::borrowed(session);
    let object = datawin::object();
    let rights = Rights::MAP_READ | Rights::MAP_WRITE | Rights::TRANSFER;
    let mut tries = 0;
    loop {
        // A refusal consumes the outgoing handle: each send owns a fresh copy.
        let Ok(copy) = rt::sys::handle_duplicate(&object, rights) else {
            datawin::note_send(1 << 32 | 2);
            return datawin::Sent::Failed;
        };
        let reply = match rt::sys::send_handles(&channel, w.as_bytes(), [copy.erase()]) {
            Ok(reply) => reply,
            Err(refused) if refused.error == Error::Interrupted => continue,
            Err(refused) => {
                if refused.error == Error::PeerClosed {
                    forget(session);
                    datawin::note_send(1 << 32 | 4);
                } else {
                    datawin::note_send(1 << 32 | 3);
                }
                return datawin::Sent::Failed;
            }
        };
        let mut buffer = [0; MESSAGE_MAX];
        match Reader::new(reply.bytes(&mut buffer)).u32() {
            Ok(0) => return datawin::Sent::Accepted,
            Ok(status) if status == p::WALKING || (status == busy_code() && tries < BUSY_TRIES) => {
                tries += 1;
                if pause().is_err() {
                    datawin::note_send(1 << 32 | 5);
                    return datawin::Sent::Failed;
                }
            }
            Ok(p::INVALID) => {
                datawin::note_send(u64::from(p::INVALID));
                return datawin::Sent::Refused;
            }
            Ok(status) => {
                datawin::note_send(u64::from(status));
                return datawin::Sent::Failed;
            }
            Err(_) => {
                datawin::note_send(1 << 32 | 6);
                return datawin::Sent::Failed;
            }
        }
    }
}

/// The window is registered with the service for `session`: sent now unless another thread did
/// it, or is at it for too long. Whether it is.
fn register(session: rt::abi::Handle) -> bool {
    match datawin::claim(session.0) {
        datawin::Claim::Registered => true,
        datawin::Claim::Unavailable => false,
        datawin::Claim::Mine => {
            let sent = send_window(session);
            datawin::done(session.0, sent);
            sent == datawin::Sent::Accepted
        }
    }
}

/// A free cell for the call whose record is `live`, of the session `session`, with the window made
/// and registered for it on the way. None for a call inside a signal handler, a window that is
/// refused or not made, a registration that failed, and when every cell stays taken for
/// `CELL_WAIT_NS`: the call then goes by messages.
fn acquire_cell(session: rt::abi::Handle, live: &datawin::Live) -> Option<datawin::Cell> {
    if datawin::in_handler() {
        datawin::why(datawin::Why::Handler);
        return None;
    }
    let Some(base) = datawin::base_waiting() else {
        datawin::why(datawin::Why::NoBase);
        return None;
    };
    if datawin::registered() != session.0 && !register(session) {
        return None;
    }
    if datawin::waiters() == 0
        && let Some(cell) = datawin::take(base, live)
    {
        return Some(cell);
    }
    let _waiting = datawin::Waiting::enter();
    // Both cells are held by the calls of other threads, which end in a few jobs: wait for one of
    // the window and go by messages only when the wait runs out.
    let end = crate::threads::sleep::now_ns().saturating_add(CELL_WAIT_NS);
    while crate::threads::sleep::now_ns() < end {
        if pause_for(CELL_PAUSE_NS, true).is_err() || !datawin::ready() {
            datawin::why(datawin::Why::CellWaitBroken);
            return None;
        }
        if let Some(cell) = datawin::take(base, live) {
            return Some(cell);
        }
    }
    datawin::why(datawin::Why::CellTimeout);
    None
}

/// How long a call waits for a cell of its window when both are held, and the pause between looks.
const CELL_WAIT_NS: u64 = 2_000_000_000;
const CELL_PAUSE_NS: i64 = 250_000;

/// RELEASE of a lease: one send, which is a blocking round trip (the layer waits for the service's
/// answer, which the service gives at once: it does no volume work for it). The call that held the
/// lease broke off. A RELEASE that could not be sent is counted (`probe_releases_dropped`): the
/// lease then runs out on its timer.
fn release_lease(session: u64, lease: u32) {
    if session == 0 || lease == 0 {
        return;
    }
    let mut w = Writer::new();
    if p::release(lease, &mut w).is_err() {
        datawin::count_release_dropped();
        return;
    }
    let channel = Handle::<Channel>::borrowed(rt::abi::Handle(session));
    if rt::sys::send(&channel, w.as_bytes()).is_err() {
        datawin::count_release_dropped();
    }
}

/// A jump out of a handler to the frame `target` (posix_abi::shared::jump_mark): the calls of
/// parts of this thread that it leaves give their cells back and their leases up.
pub fn abandon_frames(target: entries::Frame) {
    crate::inflight::abandon(target);
    datawin::abandon(target, release_lease);
    drop_numbers(|frame| entries::nested(frame, target));
}

/// The calling thread ends (`relibc::exit_thread`): its calls of parts give their cells back and
/// their leases up.
pub fn abandon_thread() {
    crate::inflight::abandon_thread();
    datawin::abandon_thread(release_lease);
    drop_numbers(|_| true);
}

/// A call of more than one message on the description `handle`, in parts: at `offset` or at the
/// position of the description. A cell if one is free, else messages; the lease the first part
/// takes keeps the other calls on the file out until the last part (the call is one atomic
/// step). The bytes done: the sum of the parts, a short count for an end of file, a limit or a
/// lapsed lease, and an error only when no part went. With the bytes goes whether the call
/// ended because its lease lapsed.
#[inline(never)]
fn transfer<S: Side>(handle: u32, offset: Option<u64>, side: &mut S) -> Result<(usize, bool), i32> {
    let session = ensure(false)?;
    let positional = offset.is_some();
    // The record comes before the cell, so that the cell drops first; a call with no record (no
    // slot free) takes no cell.
    let mut live = datawin::Live::enter(crate::change::frame());
    let mut cell = live.as_ref().and_then(|live| acquire_cell(session, live));
    if live.is_none() {
        datawin::why(datawin::Why::NoRecord);
    }
    if cell.is_none() {
        datawin::why(datawin::Why::Calls);
    }
    let mut parts = pure::Parts::new(
        side.total(),
        pure::part_max(cell.is_some(), S::WRITE, positional),
    );
    let method = match (S::WRITE, positional) {
        (false, false) => p::Method::ReadInto,
        (false, true) => p::Method::PreadInto,
        (true, false) => p::Method::WriteFrom,
        (true, true) => p::Method::PwriteFrom,
    };
    let mut scratch = [0u8; p::INLINE_WRITE];
    let mut retried = false;
    let mut local_fault = false;
    // Where the error that ends the call came from.
    let mut from = pure::ErrorFrom::Layer;
    let outcome = loop {
        // A child of a fork inside a handler that returns into this call: the cell and the record
        // are the parent's. Nothing of them is touched, and the rest goes by messages.
        if live.as_ref().is_some_and(datawin::Live::forked) {
            datawin::why(datawin::Why::Forked);
            cell = None;
            live = None;
            parts.set_max(pure::part_max(false, S::WRITE, positional));
        }
        let Some(plan) = parts.next_part() else {
            break Ok(());
        };
        let part = p::Part {
            handle,
            count: plan.len as u32,
            offset: offset.map_or(0, |at| at.saturating_add(plan.at as u64)),
            cell: cell.as_ref().map_or(p::INLINE, datawin::Cell::index),
            flags: plan.flags(),
            lease: plan.lease,
        };
        let mut w = Writer::new();
        let built = match (S::WRITE, cell.as_mut()) {
            (true, Some(cell)) => {
                side.to_cell(cell, plan.at, plan.len);
                build_part(method, &part, &[], &mut w)
            }
            (true, None) => {
                let n = side.to_message(plan.at, &mut scratch[..plan.len]);
                build_part(method, &part, &scratch[..n], &mut w)
            }
            (false, _) => build_part(method, &part, &[], &mut w),
        };
        if built.is_err() {
            break Err(EIO);
        }
        let mut held = None;
        let answer = match call_held(
            w.as_bytes(),
            true,
            false,
            Some((&mut held, live.as_ref())),
            None,
        ) {
            Ok(answer) => answer,
            Err(failed) if failed.status == p::NO_WINDOW && cell.is_some() => {
                // The service has no window for this session (it restarted): register again and
                // send the part once more, then give the cell up and go by messages.
                if let Some(current) = session_now() {
                    datawin::forget_registration(current.0);
                    if !retried {
                        retried = true;
                        datawin::count_retry();
                        if register(current) {
                            continue;
                        }
                    }
                }
                // The cell goes back through its record.
                datawin::why(datawin::Why::NoWindowGiveUp);
                cell = None;
                parts.set_max(pure::part_max(false, S::WRITE, positional));
                continue;
            }
            Err(failed) if failed.status == FORKED_MARK => {
                // The child of a fork: the lease belongs to the parent's call. The loop top
                // drops the cell and the record.
                parts.forget_lease();
                continue;
            }
            Err(failed) => {
                // A queue that stayed full is the layer's own failure: no part ran.
                from = pure::ErrorFrom::of(failed.status, busy_code());
                break Err(failed.errno);
            }
        };
        let inline_read = !S::WRITE && cell.is_none();
        let Ok(reply) = p::read_part_reply(answer.reader(), inline_read) else {
            // The answer carries no lease that could be recorded; the deferral ends with
            // this pass of the loop, before the RELEASE below goes out.
            if let Some(live) = &live {
                live.unsent();
            }
            local_fault = true;
            break Err(EIO);
        };
        let step = parts.took(
            &plan,
            pure::PartAnswer {
                count: reply.count,
                flags: reply.flags,
                lease: reply.lease,
            },
        );
        if step == pure::Step::Bad {
            // The lease the service may hold (`parts.lease()`) goes on record for a jump, and
            // the deferral ends with this pass of the loop, before the RELEASE below goes out.
            if let Some(live) = &live {
                live.set_lease(session_now().map_or(0, |s| s.0), parts.lease());
            }
            local_fault = true;
            break Err(EIO);
        }
        if let Some(live) = &live {
            live.set_lease(session_now().map_or(0, |s| s.0), parts.lease());
        }
        // A handler that was held back since the send runs here, with the lease on record.
        drop(held);
        if reply.count > 0 && live.as_ref().is_some_and(datawin::Live::forked) {
            // A fork inside a handler since the reply: the cell is not the child's to read.
            break Err(EIO);
        }
        if reply.count > 0 {
            match &cell {
                Some(cell) if !S::WRITE => {
                    side.store_from_cell(cell, plan.at, reply.count as usize)
                }
                None if !S::WRITE => side.store_from_message(plan.at, reply.bytes),
                _ => {}
            }
        }
        if reply.flags & p::LAPSED == 0 {
            if cell.is_some() {
                datawin::count_cell_part();
            } else {
                datawin::count_inline_part();
            }
        }
        if step == pure::Step::Done {
            break Ok(());
        }
    };
    let mut lease = parts.live_lease();
    let mut give_back = |live: Option<&datawin::Live>| {
        if let Some(lease) = lease.take() {
            release_lease(session_now().map_or(0, |s| s.0), lease);
            if let Some(live) = live {
                live.set_lease(0, 0);
            }
        }
    };
    if local_fault {
        // The reply broke the protocol: a lease the service may still hold goes back.
        give_back(live.as_ref());
    }
    if parts.lapsed() {
        datawin::count_lapsed();
    }
    datawin::count_unleased(parts.unleased());
    match outcome {
        Ok(()) => parts.finish().map(|n| (n, parts.lapsed())),
        Err(errno) => {
            let sync = || {
                // The lease of the call would hold its own FSYNC back.
                give_back(live.as_ref());
                drop(cell.take());
                drop(live.take());
                sync_written(handle)
            };
            parts.failed(errno, from, sync).map(|n| (n, false))
        }
    }
}

/// FSYNC of the parts of a write with O_SYNC that ended short, which no signal interrupts: the
/// count the call returns is of bytes on the disk. A service that went answers STALE or nothing.
fn sync_written(handle: u32) -> bool {
    let mut w = Writer::new();
    p::handle_call(p::Method::Fsync, handle, &mut w).is_ok()
        && call_held(w.as_bytes(), true, true, None, None).is_ok()
}

/// The session of the process now, if it has one.
fn session_now() -> Option<rt::abi::Handle> {
    session()
}

/// The request of one part: the header and fields, and for an `INLINE` write its bytes.
fn build_part(
    method: p::Method,
    part: &p::Part,
    bytes: &[u8],
    w: &mut Writer,
) -> Result<(), Status> {
    match method {
        p::Method::ReadInto => p::read_into(part, w),
        p::Method::PreadInto => p::pread_into(part, w),
        p::Method::WriteFrom => p::write_from(part, bytes, w),
        _ => p::pwrite_from(part, bytes, w),
    }
}

/// ftruncate of the description: the file is `size` bytes, grown with zeros.
pub fn truncate(handle: u32, size: u64) -> Result<(), i32> {
    ask(|w| p::truncate(handle, size, w)).map(drop)
}

/// fsync and fdatasync: the bytes, the size, the name and the times of the file are durable when
/// it returns. A directory has nothing to do (its operations are durable when they answer).
pub fn fsync(target: DataTarget) -> Result<(), i32> {
    if target.directory {
        return Ok(());
    }
    ask(|w| p::handle_call(p::Method::Fsync, target.handle, w)).map(drop)
}

/// The data descriptor `fd` names, if it names one.
pub fn data_target(fd: c_int) -> Option<DataTarget> {
    let fd = u32::try_from(fd).ok()?;
    match crate::shared::with_fd(fd, |files| files.target(fd).map_err(crate::error)) {
        Ok(Target::Data(d)) => Some(d),
        _ => None,
    }
}

/// The status flags of the platform: O_APPEND and the layer's durability bit (O_DSYNC and
/// O_SYNC), as relibc has them.
const NATIVE_APPEND: c_int = 0o2000;
const NATIVE_SYNC: c_int = 0o4010000;

/// F_GETFL (`set` None) and F_SETFL of a descriptor of the volume: None for any other descriptor.
/// F_GETFL says the access mode of the description and O_APPEND and O_SYNC when it has them;
/// F_SETFL changes those two (the service keeps them in the description, which a duplicate and a
/// child share) and takes the rest for what it is, a flag that means nothing for a regular file.
pub fn status_flags(fd: c_int, set: Option<c_int>) -> Result<Option<c_int>, i32> {
    let Some(target) = data_target(fd) else {
        return Ok(None);
    };
    match set {
        None => {
            let answer = ask(|w| p::handle_call(p::Method::GetFlags, target.handle, w))?;
            let flags = answer.reader().u32().map_err(|_| EIO)?;
            let mut out = match (flags & p::READ != 0, flags & p::WRITE != 0) {
                (true, true) => 2,
                (false, true) => 1,
                _ => 0,
            };
            if flags & p::APPEND != 0 {
                out |= NATIVE_APPEND;
            }
            if flags & p::SYNC != 0 {
                out |= NATIVE_SYNC;
            }
            Ok(Some(out))
        }
        Some(argument) => {
            let mut bits = 0;
            if argument & NATIVE_APPEND != 0 {
                bits |= p::APPEND;
            }
            if argument & NATIVE_SYNC != 0 {
                bits |= p::SYNC;
            }
            ask(|w| p::set_flags(target.handle, bits, w))?;
            if !cfg!(feature = "break-posix-setfl-unmarked") {
                WRITTEN.set_synchronous(target.handle, bits & p::SYNC != 0);
            }
            Ok(Some(0))
        }
    }
}

/// A name that is the root of the volume cannot be made, removed or moved.
fn is_root(vol: &Vol) -> bool {
    vol.bytes() == b"/"
}

/// mkdir: the mode with the creation mask applied.
pub fn mkdir(vol: &Vol, mode: u32, umask: u32) -> Result<(), i32> {
    if is_root(vol) {
        return Err(EEXIST);
    }
    let mode = mode & p::MODE_MASK & !(umask & 0o777);
    ask(|w| p::mkdir(vol.bytes(), mode, w)).map(drop)
}

/// POSIX unlink reports EPERM for a directory. The volume uses IS_DIRECTORY internally.
pub fn unlink(vol: &Vol, directory: bool) -> Result<(), i32> {
    if is_root(vol) {
        return Err(if directory { EBUSY } else { EPERM });
    }
    let method = if directory {
        p::Method::Rmdir
    } else {
        p::Method::Unlink
    };
    match ask(|w| p::path_call(method, vol.change_path(), w)) {
        Err(EISDIR) if !directory => Err(EPERM),
        answer => answer.map(drop),
    }
}

/// rename inside the volume.
pub fn rename(from: &Vol, to: &Vol) -> Result<(), i32> {
    if is_root(from) || is_root(to) {
        return Err(EBUSY);
    }
    let (first, second) = (from.change_path(), to.change_path());
    let slashes = (from.trailing_slash, to.trailing_slash);
    let second = match pure::rename_slashes(first.len(), second.len(), slashes, 2 * p::MAX_PATH) {
        Some(true) => second,
        Some(false) => to.bytes(),
        None => return Err(ENAMETOOLONG),
    };
    ask(|w| p::rename(first, second, w)).map(drop)
}

/// What a `rename` or `link` of two paths needs: the routes of both (None for a path elsewhere).
/// EXDEV when only one is the volume's.
pub fn pair(
    old_dirfd: c_int,
    old: &[u8],
    new_dirfd: c_int,
    new: &[u8],
) -> Result<Option<(Vol, Vol)>, i32> {
    let first = route(old_dirfd, old)?;
    let second = route(new_dirfd, new)?;
    match (first, second) {
        (None, None) => Ok(None),
        (Some(a), Some(b)) => Ok(Some((a, b))),
        (a, b) => {
            debug_assert!(pure::route_of(a.is_some(), b.is_some()) == pure::Route::Across);
            Err(EXDEV)
        }
    }
}

/// link of two names of the volume: it has one name for a file (EMLINK, the first name's file must
/// be there) and none for a directory (EPERM).
pub fn link(old: &Vol) -> Result<(), i32> {
    let info = stat(old)?;
    Err(pure::link_errno(info.kind == 1))
}

/// chmod, chown and utimensat of a path of the volume, or with AT_EMPTY_PATH of the description
/// `dirfd` names: `args` are the layer's (`names::metadata`). Ok(false) when the target is not the
/// volume's.
pub fn change(
    op: proto_fs::ChangeOp,
    dirfd: c_int,
    path: &[u8],
    args: [u64; 4],
) -> Result<bool, i32> {
    use proto_fs::ChangeOp as C;
    if path.is_empty() {
        let Some(target) = data_target(dirfd) else {
            return Ok(false);
        };
        let h = target.handle;
        match op {
            C::Chmod => ask(|w| p::fchmod(h, args[0] as u32, w))?,
            C::Chown => ask(|w| p::fchown(h, args[0] as u32, args[1] as u32, w))?,
            C::Times => ask(|w| {
                p::futimens(
                    h,
                    pure::time_spec(args[0], args[1]),
                    pure::time_spec(args[2], args[3]),
                    w,
                )
            })?,
            _ => return Err(EINVAL),
        };
        return Ok(true);
    }
    let Some(vol) = route(dirfd, path)? else {
        return Ok(false);
    };
    // With its slash, if it came with one: the service answers for what is there.
    let at = vol.change_path();
    match op {
        C::Chmod => ask(|w| p::chmod(at, args[0] as u32, w))?,
        C::Chown => ask(|w| p::chown(at, args[0] as u32, args[1] as u32, w))?,
        C::Times => ask(|w| {
            p::utimens(
                at,
                pure::time_spec(args[0], args[1]),
                pure::time_spec(args[2], args[3]),
                w,
            )
        })?,
        _ => return Err(EINVAL),
    };
    Ok(true)
}

// ---------------------------------------------------------------- passes (SCM_RIGHTS)

/// EXPORT of the description `handle`: a pass for it (a channel that can only be handed on) to
/// send in an SCM_RIGHTS message; the service holds one reference for it until it is adopted.
pub fn export(handle: u32) -> Result<Handle<Channel>, i32> {
    let mut w = Writer::new();
    p::handle_call(p::Method::Export, handle, &mut w).map_err(|_| EIO)?;
    let session = ensure(false)?;
    let channel = Handle::<Channel>::borrowed(session);
    let mut tries = 0;
    loop {
        let mut reply = match rt::sys::send(&channel, w.as_bytes()) {
            Ok(reply) => reply,
            Err(Error::Interrupted) => continue,
            Err(Error::PeerClosed) => {
                forget(session);
                return Err(EIO);
            }
            Err(_) => return Err(EIO),
        };
        let mut buffer = [0; MESSAGE_MAX];
        let status = Reader::new(reply.bytes(&mut buffer))
            .u32()
            .map_err(|_| EIO)?;
        match status {
            0 => return reply.handles.take::<Channel>(0).map_err(|_| EIO),
            s if s == p::WALKING || (s == busy_code() && tries < BUSY_TRIES) => {
                tries += 1;
                pause()?;
            }
            _ => return Err(errno_of(status)),
        }
    }
}

/// ADOPT of a pass of the data file service received in an SCM_RIGHTS message: the description
/// becomes a descriptor of this process (the lowest free one), with its rights as they were. The
/// pass is spent, or closes with the error.
#[inline(never)]
pub fn adopt(pass: Handle<Channel>, cloexec: bool, clofork: bool) -> Result<c_int, i32> {
    let mut w = Writer::new();
    p::adopt(&mut w).map_err(|_| EIO)?;
    let session = ensure(false)?;
    // A child's clone is bound by its first call that needs an identity, and ADOPT is none: a
    // session of nobody would take the description out of the share of the unnamed, which all
    // such sessions have together (#1847).
    if !BOUND.load(Ordering::Acquire) {
        // A BIND that fails leaves the description to the share of the unnamed; the ADOPT says
        // what is wrong with the service.
        let _ = bind(session);
    }
    let channel = Handle::<Channel>::borrowed(session);
    let mut pass = pass;
    let mut tries = 0;
    let answer = loop {
        let mut reply = match rt::sys::send_handles(&channel, w.as_bytes(), [pass.erase()]) {
            Ok(reply) => reply,
            Err(refused) => {
                if refused.error == Error::PeerClosed {
                    forget(session);
                }
                return Err(EIO);
            }
        };
        let mut buffer = [0; MESSAGE_MAX];
        let bytes = reply.bytes(&mut buffer);
        let mut r = Reader::new(bytes);
        let status = r.u32().map_err(|_| EIO)?;
        if status == 0 {
            let handle = r.u32().map_err(|_| EIO)?;
            let kind = r.u32().map_err(|_| EIO)?;
            break (handle, kind);
        }
        // A refusal for a limit the caller can lift gives the pass back in the reply.
        let back = reply.handles.take::<Channel>(0);
        match back {
            Ok(back) if status == p::WALKING || (status == busy_code() && tries < BUSY_TRIES) => {
                tries += 1;
                pass = back;
                pause()?;
            }
            _ => return Err(errno_of(status)),
        }
    };
    let target = DataTarget {
        handle: answer.0,
        directory: answer.1 == p::KIND_DIRECTORY,
    };
    let flags = crate::descriptor_flags(
        if cloexec { O_CLOEXEC } else { 0 } | if clofork { O_CLOFORK } else { 0 },
    );
    let inserted = crate::shared::growing(|files| {
        files
            .insert(Target::Data(target), flags)
            .map_err(crate::shared::page_error)
    });
    match inserted {
        Ok(fd) => Ok(fd as c_int),
        Err(errno) => {
            let _ = close_description(answer.0);
            Err(errno)
        }
    }
}

// ---------------------------------------------------------------- listings

/// The listings of the directory descriptions that have been read: one buffer for each (a batch of
/// the service and where the next entry is), by the handle of the description.
struct Listings {
    lock: posix_sync::LayerLock,
    slots: core::cell::UnsafeCell<[Option<(u32, pure::Listing)>; LISTING_SLOTS]>,
}

// SAFETY: every access takes `lock`.
unsafe impl Sync for Listings {}

/// The directories one process reads at once (the service holds 16 listings at most).
const LISTING_SLOTS: usize = 16;

static LISTINGS: Listings = Listings {
    lock: posix_sync::LayerLock::raising(),
    slots: core::cell::UnsafeCell::new([const { None }; LISTING_SLOTS]),
};

impl Listings {
    /// Runs `run` on the slots under the lock, which blocks its waiters and is held for memory work
    /// alone (no call to the service inside), in a critical section: a signal handler never runs
    /// on the holder's thread.
    fn with<R>(
        &self,
        run: impl FnOnce(&mut [Option<(u32, pure::Listing)>; LISTING_SLOTS]) -> R,
    ) -> R {
        let _held = self.lock.lock();
        // SAFETY: the lock is held.
        run(unsafe { &mut *self.slots.get() })
    }

    fn forget(&self, handle: u32) {
        self.with(|slots| {
            for slot in slots.iter_mut() {
                if slot.as_ref().is_some_and(|(h, _)| *h == handle) {
                    *slot = None;
                }
            }
        });
    }

    fn forget_all(&self) {
        self.with(|slots| slots.iter_mut().for_each(|slot| *slot = None));
    }
}

/// The records of the directory `handle` in Linux's dirent64 layout from `position` (the number of
/// entries read before, as `telldir` counts them), as many as `out` holds: the bytes, 0 at the end.
/// The position of the stream is the listing's own: a position other than where it stands starts
/// the listing again (REWIND) and reads on to it. The first entry that does not fit is put back.
pub fn entries(handle: u32, out: &mut [u8], position: Option<u64>) -> Result<usize, i32> {
    let standing = LISTINGS.with(|slots| slot_of(slots, handle).map(|l| l.index()));
    position_listing(handle, position.or(standing).unwrap_or(0))?;
    posix_change::dirent::fill(
        out,
        |name| {
            let before = LISTINGS
                .with(|slots| slot_of(slots, handle).map(|l| l.index()))
                .unwrap_or(0);
            let Some(entry) = next_entry(handle)? else {
                return Ok(None);
            };
            name[..entry.name().len()].copy_from_slice(entry.name());
            // `..` of the root of the volume is the directory the volume is mounted in: the number
            // `stat("/data/..")` gives, which is the RAM file service's (XSH readdir(): d_ino is
            // the file serial number st_ino has).
            let inode = if before == 1 && entry.name() == b".." {
                parent_of_root(handle).unwrap_or(entry.ino)
            } else {
                entry.ino
            };
            Ok(Some(posix_change::dirent::Item {
                inode,
                kind: entry.d_type(),
                name_len: entry.name().len(),
                before: before.cast_signed(),
                after: before.cast_signed() + 1,
            }))
        },
        |_| {
            LISTINGS.with(|slots| {
                if let Some(l) = slot_of(slots, handle) {
                    l.put_back();
                }
            });
            Ok(())
        },
    )
}

/// The file serial number of the parent of the volume's root (the RAM file service's `/`), when
/// `handle` is the root of the volume.
fn parent_of_root(handle: u32) -> Option<u64> {
    if where_is(handle).ok()?.bytes() != b"/" {
        return None;
    }
    crate::shared::resolved(b"/", |transport, path| {
        transport.stat_information(path).map_err(crate::error)
    })
    .ok()
    .map(|info| info.inode)
}

/// The listing of `handle` stands at entry `want`: as it is when it stands there already, or
/// started over (REWIND) and read on to the entry.
fn position_listing(handle: u32, want: u64) -> Result<(), i32> {
    let standing = LISTINGS.with(|slots| slot_of(slots, handle).map(|l| l.index()));
    if standing == Some(want) {
        return Ok(());
    }
    if standing.is_some() || want != 0 {
        ask(|w| p::handle_call(p::Method::Rewind, handle, w))?;
    }
    LISTINGS.with(|slots| {
        for slot in slots.iter_mut() {
            if slot.as_ref().is_some_and(|(h, _)| *h == handle) {
                *slot = None;
            }
        }
    });
    ensure_slot(handle);
    for _ in 0..want {
        if next_entry(handle)?.is_none() {
            break;
        }
    }
    Ok(())
}

fn slot_of(
    slots: &mut [Option<(u32, pure::Listing)>; LISTING_SLOTS],
    handle: u32,
) -> Option<&mut pure::Listing> {
    slots
        .iter_mut()
        .flatten()
        .find(|(h, _)| *h == handle)
        .map(|(_, l)| l)
}

fn ensure_slot(handle: u32) {
    LISTINGS.with(|slots| {
        if slot_of(slots, handle).is_none()
            && let Some(free) = slots.iter_mut().find(|s| s.is_none())
        {
            *free = Some((handle, pure::Listing::new()));
        }
    });
}

/// The next entry of the listing of `handle`: from its buffer, or from the next batch.
fn next_entry(handle: u32) -> Result<Option<pure::Entry>, i32> {
    loop {
        let (entry, needs) = LISTINGS.with(|slots| match slot_of(slots, handle) {
            Some(l) => (l.take(), l.needs_batch()),
            None => (None, true),
        });
        if entry.is_some() {
            return Ok(entry);
        }
        if !needs {
            return Ok(None);
        }
        let answer = ask(|w| p::handle_call(p::Method::Readdir, handle, w))?;
        let loaded = LISTINGS.with(|slots| {
            if slot_of(slots, handle).is_none()
                && let Some(free) = slots.iter_mut().find(|s| s.is_none())
            {
                *free = Some((handle, pure::Listing::new()));
            }
            slot_of(slots, handle).map(|l| l.load(&answer.bytes[..answer.len]))
        });
        match loaded {
            Some(Ok(())) => {}
            Some(Err(errno)) => return Err(errno),
            None => return Err(EMFILE),
        }
    }
}

// ---------------------------------------------------------------- fork, spawn, exec

/// A clone of the session for a child (CLONE) holding the descriptions in `handles`, and the
/// current directory's when `with_cwd`: None when the process has no session or there is nothing to
/// carry (the child takes a session when it first uses `/data`). A refusal is EAGAIN or ENFILE as
/// the code says.
pub fn clone_for_child(
    held: impl IntoIterator<Item = pure::Held>,
    with_cwd: bool,
) -> Result<Option<Handle<Channel>>, i32> {
    if session().is_none() {
        return Ok(None);
    }
    let cwd = if with_cwd { cwd_handle() } else { None };
    let plan = pure::clone_plan(held, cwd);
    if !plan.needed() {
        return Ok(None);
    }
    let session = session().ok_or(EIO)?;
    if !BOUND.load(Ordering::Acquire) {
        // A BIND that fails leaves the clone to the share of the unnamed; the CLONE says what
        // is wrong with the service.
        let _ = bind(session);
    }
    let channel = Handle::<Channel>::borrowed(session);
    let mut messages = plan.messages();
    let first = messages.next().ok_or(EIO)?;
    let mut w = Writer::new();
    p::clone(first, &mut w).map_err(|_| EIO)?;
    let (child, birth) = send_clone(&channel, w.as_bytes())?;
    let child = child.ok_or(EIO)?;
    // The rest of the descriptions join the clone before the child sends anything.
    for more in messages {
        let mut w = Writer::new();
        p::clone_more(birth, more, &mut w).map_err(|_| EIO)?;
        if let Err(errno) = send_clone(&channel, w.as_bytes()) {
            drop(child);
            return Err(errno);
        }
    }
    Ok(Some(child))
}

/// One CLONE or CLONE_MORE: for CLONE the new session and its birth number, for CLONE_MORE the
/// no session.
fn send_clone(
    channel: &Handle<Channel>,
    request: &[u8],
) -> Result<(Option<Handle<Channel>>, u32), i32> {
    let mut tries = 0;
    loop {
        let mut reply = match rt::sys::send(channel, request) {
            Ok(reply) => reply,
            Err(Error::Interrupted) => continue,
            Err(_) => return Err(EIO),
        };
        let mut buffer = [0; MESSAGE_MAX];
        let mut r = Reader::new(reply.bytes(&mut buffer));
        let status = r.u32().map_err(|_| EIO)?;
        match status {
            0 => {
                let birth = r.u32().unwrap_or(0);
                if reply.handles.is_empty() {
                    return Ok((None, birth));
                }
                let session = reply.handles.take::<Channel>(0).map_err(|_| EIO)?;
                return Ok((Some(session), birth));
            }
            s if s == p::WALKING || (s == busy_code() && tries < BUSY_TRIES) => {
                tries += 1;
                pause()?;
            }
            // The service has no place left for the clone (the tree's clones, descriptions or the
            // table): a limit of the moment.
            p::TABLE_FULL | p::TOO_MANY_OPEN => return Err(EAGAIN),
            _ => return Err(errno_of(status)),
        }
    }
}

/// A clone of the session for a forked child: it holds the descriptions of the descriptors without
/// FD_CLOFORK and the current directory's. None when there is nothing to carry.
pub fn clone_for_fork() -> Result<Option<Handle<Channel>>, i32> {
    if session().is_none() {
        return Ok(None);
    }
    // Another thread may close a description between the collection and the CLONE: the service
    // says BAD_HANDLE (EBADF), and the descriptions are collected again, three times at most.
    let mut tries = 0;
    loop {
        let mut held = [pure::Held {
            handle: 0,
            clofork: true,
        }; pure::PLAN_MAX];
        let mut count = 0;
        crate::shared::with_files(|files| {
            for (_, target, flags) in files.descriptors() {
                if let Target::Data(d) = target
                    && count < held.len()
                    && !flags.close_on_fork
                    && !held[..count].iter().any(|h| h.handle == d.handle)
                {
                    held[count] = pure::Held {
                        handle: d.handle,
                        clofork: false,
                    };
                    count += 1;
                }
            }
            Ok(())
        })?;
        match clone_for_child(held[..count].iter().copied(), true) {
            Err(EBADF) if tries < 3 => tries += 1,
            other => return other,
        }
    }
}

/// The session as the new image of an exec gets it (None when there is none): the description of
/// the current directory closes first, and the new image opens it again at its first path call.
pub fn session_for_exec() -> Option<rt::abi::Handle> {
    let raw = session()?;
    let old = CWD_HANDLE.swap(NONE, Ordering::AcqRel);
    CWD_CHECKED.store(false, Ordering::Release);
    if old != NONE {
        // The other threads are stopped: the close keeps the count of a busy service.
        posix_sync::enter();
        let _ = close_description(old);
        posix_sync::leave();
    }
    // The places of the opens under way are none of the new image: they close, and an EMPTY whose
    // answer no thread recorded may have made one more, which DROP_EMPTY closes. A failure of
    // either counts as a failed close.
    posix_sync::enter();
    pay_debts();
    while !cfg!(feature = "break-posix-exec-places")
        && let Ok(Some(place)) = crate::shared::with_files(|files| Ok(files.take_held_place()))
    {
        let _ = close_description(place);
    }
    if ASKING.swap(0, Ordering::AcqRel) != 0
        && call_status(&p::Method::DropEmpty.header().bytes(), false).is_err()
    {
        CLOSE_FAILED.store(true, Ordering::Release);
    }
    posix_sync::leave();
    // A close that failed left a description in the session with no descriptor: the new image
    // takes a session of its own.
    if CLOSE_FAILED.swap(false, Ordering::AcqRel) {
        return None;
    }
    Some(raw)
}
