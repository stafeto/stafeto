// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The layer service (`proto_fs::names`, services/layerd): the process's session with it and the
//! paths and descriptions of the layered root it decides. The feature `layer` is on in an image
//! whose init table has the service; a build without it has no code of this module (`layer_off.rs`).
//!
//! * A path belongs to the layered root by its absolute form (the current directory, the dots and
//!   the slashes applied first, as for `/data`): every path but the pass-through names of the root
//!   (`/data`, `/proc`, `/dev`, `/tmp`, `/run` and what lies below them), which their own services
//!   answer (`posix_fs::layer::belongs`). A relative path against a directory descriptor joins the
//!   absolute path of the descriptor: the path of a description of the layer service is kept here
//!   (the service has no WHERE), that of a directory of the file service comes from its PATH query.
//!   A path against a descriptor of any other service is not this layer's.
//! * The session comes when it is first needed: TakeRoot asks the process service for the root of
//!   the service, SESSION with a copy of the process's identity session gives a session that is
//!   bound to the process. While the service has no root yet (UNREGISTERED) the layer asks again every
//!   millisecond for five seconds, and while it says STARTING (a full table, a lock, a compaction) for 6.2 s
//!   (`BUSY_WINDOW_NS`, with a pause that doubles from a millisecond to 32 ms), then answers EIO. While
//!   it builds its index it says BUILDING and the call waits for the event READY with WAIT, which a
//!   signal ends and which has no window (`wait_event`). A root the
//!   table of init does not have (ABSENT: an image with no layer service) is remembered at the
//!   first path with no wait, and no path of the process goes to the service after it. A service
//!   with no data volume answers SESSION with NO_STORE and is treated the same way: the paths of
//!   the root go to the file service, which then writes to memory. A
//!   session that arrived in the slot Layer (a fork, a spawn or an exec) is unbound or has lapsed:
//!   the first call that needs an identity answers AUTHENTICATING, and the layer sends BIND with a
//!   copy of the identity session and asks once more.
//! * What OPEN answers. REDIRECT to the file service: the path is opened there with the process's
//!   own session (`open_image`), so the rights of the process's identity are checked against the
//!   lower attributes, and the description is marked so that its `fstat` reports the layered
//!   device. REDIRECT to the data file service: the path goes to `posix_abi::data`. A file of a
//!   layer of the user: NEED_PLACE, an empty place in the session with the data file service
//!   (`data::empty_place`), and OPEN_PLACE with it. A directory description of the service (a directory that has a name in a
//!   layer of the user, its listing merged): a `Target::Layer` with the path kept here. A directory
//!   of the lower set alone is a REDIRECT, and the file service lists it.
//! * `stat`, `lstat`, `fstatat`, `access`, `readlink`, `chdir` and `realpath` of a path of the
//!   root ask the service (STAT, ACCESS, READLINK); a REDIRECT sends the path to the file service's
//!   own call, and the `st_dev` of every answer is the root's one number. A program is never run
//!   from a layer of the user (EACCES, as for `/data`): the path of an exec or a spawn is asked
//!   with STAT first, so that a name the layers delete is ENOENT.
//! * Changes. `unlink`, `rmdir`, `mkdir`, `symlink`, `rename`, `link`, `chmod`, `chown` and
//!   `utimensat` of a path of the root are CHANGE requests to the service (`change`); an open that
//!   creates sends its mode (the creation mask applied) in the flags. A file opened for writing is a
//!   writable description of the data file service in the program's own session, so the writes are
//!   the data file service's. A cut of a file of the lower set makes an empty file as it opens, after
//!   a check that it is no program (COPYING); every other write of a name of the lower set copies it
//!   up first: the service
//!   answers COPYING with a ticket, the layer sends WAIT with a notification (`wait_copy`: it waits in
//!   `receive` on its own channel for as long as the file is big, and a signal ends the wait as it
//!   ends a long operation: EINTR unless the handler has SA_RESTART, and the copy goes on either way)
//!   and then sends the same request again. A copy that fails is ENOSPC, EROFS (a program is never
//!   copied) or EIO; a `rename` waits on after a signal handler. A `rename` of a file or a link of the lower set takes the
//!   same way: the copy first, then the move with a mark on the old name.
//!   The directory part of a path of a change is canonical: a link of a layer of the user in it is a
//!   redirect that routes by the path (followed here), and a link of the lower set is answered with a
//!   redirect to the RAM file service for the path: the directory part is made canonical here
//!   (`canonical_leaf`) and the change is asked again. A path a link led out of the root goes on at the service that owns it.
//! * Redirects that route by the path. The service answers a link of a layer of the user with one, and
//!   the RAM file service of a layered image answers every link and every `..` of the walk of a
//!   POSIX session with one: the path they carry is routed again, from the start (`run`), and the
//!   redirects and links of one call are at most `LINKS_MAX` (ELOOP past it). The path of an
//!   `exec` is made canonical first (`check_exec`), because the loader does not follow a redirect.
//! * Listings. A directory description of the service lists through batches of READ_DIR kept here
//!   (`posix_fs::layer::Listing`); a reply with `more` and no entry is read over and the call asks
//!   again. The position of the stream (`telldir`) counts the entries given, and a position other
//!   than where the stream stands starts it again (REWIND) and reads on to it.
//! * Fork, spawn and exec. A forked child gets a CLONE of the session that shares the descriptions
//!   of the descriptors without FD_CLOFORK (a description is one, as POSIX says: its position is
//!   shared by the processes), and binds it at its first call. A spawned child gets one for the
//!   descriptions its descriptors name. An exec moves the session to the new image, which binds it
//!   again. The path a description stands for does not cross an exec: a relative path against such
//!   a descriptor, and `fchdir` of it, are EOPNOTSUPP in the new image.
//! * Waits. The retries sleep with a timed wait (`threads::sleep::pause`); the session is taken
//!   under a lock held for one round trip at a time, never across a sleep.

// The loop of a path (`run`) carries the next path in its error: a path is 512 bytes on the stack
// of the one call, and the layer has no heap to box it in.
#![allow(clippy::result_large_err)]

use crate::constants::*;
use crate::data::Busy;
use core::cell::UnsafeCell;
use core::ffi::c_int;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use posix_fs::layer as pure;
use posix_fs::layer::errno_of;
use posix_fs::{LayerTarget, Target};
use proto_fs::names::{self as n, NameMethod};
use proto_wire::{Reader, Writer};
use rt::abi::{Error, MESSAGE_MAX};
use rt::handle::{Channel, Handle};

/// A line that says why a call of the layer service failed, in a layer built with the feature
/// `trace`: the step and the status or error behind an errno.
#[cfg(feature = "trace")]
macro_rules! why {
    ($($arg:tt)*) => {
        rt::println!("posix-abi: layer: {}", format_args!($($arg)*))
    };
}
#[cfg(not(feature = "trace"))]
macro_rules! why {
    ($($arg:tt)*) => {
        if false {
            let _ = format_args!($($arg)*);
        }
    };
}

// The flags the rules of the layer service (posix-fs) name are the layer's.
const _: () = {
    use posix_fs::layer::oflag as o;
    assert!(o::ACCMODE == O_ACCMODE && o::CREAT == O_CREAT && o::EXCL == O_EXCL);
    assert!(o::TRUNC == O_TRUNC && o::APPEND == O_APPEND && o::DIRECTORY == O_DIRECTORY);
    assert!(o::NOFOLLOW == O_NOFOLLOW);
};

const WIDE: usize = crate::names::MAX_PATH + 1;

/// An absolute path of the layered root made plain, with the slash of its end noted: what the
/// service gets.
pub struct Abs {
    bytes: [u8; WIDE],
    len: usize,
    /// The path named a directory with a slash at its end.
    pub trailing_slash: bool,
    /// The scope of the call (`route` opens it): the handlers that run from the first look at the
    /// path to the end of the call are the call's, in every wait between (`long::OuterRestart`).
    scope: Option<crate::long::OuterRestart>,
}

impl Clone for Abs {
    /// A copy of the path with no scope of its own: the scope belongs to the original.
    fn clone(&self) -> Abs {
        Abs {
            bytes: self.bytes,
            len: self.len,
            trailing_slash: self.trailing_slash,
            scope: None,
        }
    }
}

impl Abs {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    fn from(path: &[u8], trailing_slash: bool) -> Option<Abs> {
        if path.is_empty() || path.len() > proto_fs::MAX_PATH {
            return None;
        }
        let mut out = Abs {
            bytes: [0; WIDE],
            len: path.len(),
            trailing_slash,
            scope: None,
        };
        out.bytes[..path.len()].copy_from_slice(path);
        Some(out)
    }

    /// The path of a redirect for the file service: the slash of the end comes back when the
    /// program's path had one, so that the service refuses a file there (ENOTDIR).
    fn redirected(path: &[u8], trailing_slash: bool) -> Option<Abs> {
        let slash = trailing_slash && path.last() != Some(&b'/') && path.len() < proto_fs::MAX_PATH;
        let mut out = Abs::from(path, trailing_slash)?;
        if slash {
            out.bytes[out.len] = b'/';
            out.len += 1;
        }
        Some(out)
    }
}

// ---------------------------------------------------------------- the session

/// The session with the layer service, 0 for none.
static SESSION: AtomicU64 = AtomicU64::new(0);

/// The process's session with the layer service, which the start gives in the slot Layer.
///
/// # Safety
/// Startup, on the only thread.
pub unsafe fn init(session: Option<Handle<Channel>>) {
    SESSION.store(session.map_or(0, |s| s.into_raw().0), Ordering::Release);
    posix_fs::set_layer_release(close_description);
}

/// A forked child: `session`, the clone the parent made (or none), takes the place of the
/// parent's value, which names nothing of the child's.
///
/// # Safety
/// The child's only thread, before anything else of the layer runs.
pub unsafe fn after_fork(session: Option<Handle<Channel>>) {
    SESSION.store(session.map_or(0, |s| s.into_raw().0), Ordering::Release);
    BOUND.store(false, Ordering::Release);
    CLOSE_FAILED.store(false, Ordering::Release);
    // The turns are of the parent's threads.
    TURNS.with(|turns| *turns = posix_fs::turns::Turns::new());
    // The description of a directory is the parent's too, and its position is shared: what the
    // parent had read ahead into its buffer is the parent's.
    DIRS.with(|cells| {
        for dir in cells.iter_mut().flatten() {
            dir.listing.restart();
        }
    });
}

/// The session with the layer service, if the process has one: for the requests that need no
/// session of their own (the clones a child gets, the exec's move).
pub fn session() -> Option<rt::abi::Handle> {
    match SESSION.load(Ordering::Acquire) {
        0 => None,
        raw => Some(rt::abi::Handle(raw)),
    }
}

/// The mark of a build with the layer client: the symbol a program of the layered image has (a
/// static program in its own symbols, a dynamic one in `libc.so`, which exports it), so that
/// `cargo xtask` checks every POSIX binary of the image with `llvm-nm` and finds none built without
/// the feature. `route` reads it, which keeps the object that defines it in every program that
/// asks the layer for a path.
#[unsafe(no_mangle)]
#[used]
#[allow(non_upper_case_globals)]
pub static stafeto_layer_client: u8 = 1;

/// The image or the machine has no layer service (the process service answered ABSENT, or the service
/// answered NO_STORE): no path of this process goes to the service again. A root that is only late
/// (UNREGISTERED) does not set it. A program built
/// with the layer in an image without `layerd` learns it at its first path, with no wait.
static NEVER: AtomicBool = AtomicBool::new(false);

/// Why a try to take the session did not end it.
pub(crate) enum Attempt {
    /// The process service has no root (UNREGISTERED) yet.
    NoRoot,
    /// The table of init has no layer service (ABSENT): none will come.
    Absent,
    /// Not yet: the service is busy or starting.
    Retry,
    /// The errno of the failure.
    Failed(i32),
}

/// The root of the service from the process service (TakeRoot).
pub(crate) fn take_root() -> Result<Handle<Channel>, Attempt> {
    TAKEN[0].fetch_add(1, Ordering::Relaxed);
    let mut request = Writer::new();
    proto_process::take_root(proto_process::ROOT_LAYER, &mut request)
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
            Err(Attempt::NoRoot)
        }
        Ok(proto_process::ABSENT) => {
            why!("TakeRoot: ABSENT, no layer service in this image");
            Err(Attempt::Absent)
        }
        other => {
            why!("TakeRoot refused: {other:?}");
            Err(Attempt::Failed(EIO))
        }
    }
}

/// Whether a status asks the caller to ask again: the service has no job free, or it builds its
/// index.
pub(crate) fn is_busy(status: u32) -> bool {
    if status == pure::STARTING {
        STARTING_ANSWERS.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    // A call that cannot wait for the event (the close of a description with no session of its own
    // to wait on) takes BUILDING for a paced retry inside the window.
    if status == pure::BUILDING {
        BUILDING_ANSWERS.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    status == crate::data::busy_code()
}

/// The answers WALKING this process has had from the layer service (the probe of the walk reads it).
static WALKING_ANSWERS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// How many times the layer service answered WALKING to this process.
pub fn walking_answers() -> u32 {
    WALKING_ANSWERS.load(Ordering::Relaxed)
}

/// The answers BUILDING this process has had from the layer service.
static BUILDING_ANSWERS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// How many calls this process sent again for a limit of the RAM file service (`names::limit_retries`).
pub fn limit_retries() -> u32 {
    crate::names::limit_retries()
}

/// How many times the layer service answered BUILDING to this process.
pub fn building_answers() -> u32 {
    BUILDING_ANSWERS.load(Ordering::Relaxed)
}

/// The answers STARTING this process has had from the layer service (the measurement of the
/// start reads it).
static STARTING_ANSWERS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The calls this process made to take its place with the layer service: TakeRoot, SESSION and BIND
/// (the measurement of the first path of a process counts them, so its label is checked).
static TAKEN: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];

/// The calls of TakeRoot, SESSION and BIND this process has made.
pub fn taken() -> (u32, u32, u32) {
    (
        TAKEN[0].load(Ordering::Relaxed),
        TAKEN[1].load(Ordering::Relaxed),
        TAKEN[2].load(Ordering::Relaxed),
    )
}

/// How many times the layer service answered STARTING to this process.
pub fn starting_answers() -> u32 {
    STARTING_ANSWERS.load(Ordering::Relaxed)
}

/// A session from the root: SESSION with a copy of the identity session, which the service vouches
/// for before it answers. One try.
pub(crate) fn take_session(root: &Handle<Channel>) -> Result<Handle<Channel>, Attempt> {
    TAKEN[1].fetch_add(1, Ordering::Relaxed);
    let request = NameMethod::Session.header().bytes();
    let copy = crate::data::identity_copy().map_err(Attempt::Failed)?;
    let mut reply = match rt::sys::send_handles(root, &request, [copy]) {
        Ok(reply) => reply,
        Err(refused) if refused.error == Error::Interrupted => return Err(Attempt::Retry),
        // The root is of an instance that ended: init starts a new one, which registers its own root
        // with the process service, replacing this one.
        Err(refused) if refused.error == Error::PeerClosed => return Err(Attempt::Retry),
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
        Ok(status) if is_busy(status) => Err(Attempt::Retry),
        // The service has no data volume: the root is the file service's alone, writes included.
        Ok(pure::NO_STORE) => {
            why!("SESSION: NO_STORE, the root has no layers in this image");
            Err(Attempt::Absent)
        }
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

/// The process has taken a session once. The first path of a process takes one in `route` (an image
/// with no layer service answers ABSENT there); after that a session that died is taken again by the
/// call that needs it, which waits under the rules of its operation (`ensure`).
static HAD_SESSION: AtomicBool = AtomicBool::new(false);
/// Whether the service is known to have bound the session to an identity: SESSION answers a bound
/// one, BIND binds it. A CLONE of an unbound session counts for the unnamed (#1837), so the layer
/// binds before it clones.
static BOUND: AtomicBool = AtomicBool::new(false);

/// The same for a process service that has no root of the layer service yet (UNREGISTERED): the
/// service registers its root before it builds its index. A root that does not come in five
/// seconds fails the call with EIO and nothing more: the service may be late or restarting, and a
/// process that took it for absent would write past the layers for the rest of its life. Only
/// ABSENT and NO_STORE (an image or a machine that has no layers) end the use of the service.
const NO_ROOT_TRIES: u32 = 5000;

/// Waits a millisecond with a timed sleep that is no point of cancellation, as `data` does.
fn pause(firm: bool) -> Result<(), i32> {
    crate::data::pause_for(1_000_000, firm)
}

/// The session of the process: the one it has, or one taken now. `firm`: the waits go to their
/// end at any handler (the operation has no EINTR in POSIX), the window bounds them.
pub(crate) fn ensure(firm: bool) -> Result<rt::abi::Handle, i32> {
    take(firm).map_err(|failed| match failed {
        Taking::Absent => EIO,
        Taking::Errno(errno) => errno,
    })
}

/// Why the session could not be taken.
enum Taking {
    /// The image has no layer service: no path goes to it any more (`NEVER` is set).
    Absent,
    Errno(i32),
}

/// The session, taken now when the process has none: the body of `ensure`, which tells ABSENT
/// apart from the failures (`route` learns it before the first call).
#[inline(never)]
fn take(firm: bool) -> Result<rt::abi::Handle, Taking> {
    let mut busy = Busy::new().firm(firm);
    let mut no_root = 0;
    loop {
        if let Some(session) = session() {
            return Ok(session);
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
                    HAD_SESSION.store(true, Ordering::Release);
                    return Ok(raw);
                }
                Err(attempt) => attempt,
            }
        };
        match attempt {
            Attempt::Retry if busy.wait().map_err(Taking::Errno)? => {}
            Attempt::NoRoot if no_root < NO_ROOT_TRIES => {
                no_root += 1;
                pause(firm).map_err(Taking::Errno)?;
            }
            Attempt::Absent => {
                NEVER.store(true, Ordering::Release);
                return Err(Taking::Absent);
            }
            Attempt::NoRoot => {
                why!("no root of the layer service after the tries");
                return Err(Taking::Errno(EIO));
            }
            Attempt::Retry => {
                why!("no session after the tries");
                return Err(Taking::Errno(EIO));
            }
            Attempt::Failed(errno) => return Err(Taking::Errno(errno)),
        }
    }
}

/// The sessions of this process that died with their instances. A description of the service
/// records the count when it is made (`Dir::born`), and a description of an earlier session answers
/// EIO here at once (`current`), whatever epoch the service's handle carries: the epoch of the new
/// instance (which answers STALE) is the second line.
static REBIRTHS: AtomicU32 = AtomicU32::new(0);

/// The session died with its instance: a later call takes a session of the new one. The handle is
/// parked, never closed, so that a thread that read it before never sends to another channel under
/// its number.
fn forget(raw: rt::abi::Handle) {
    if SESSION
        .compare_exchange(raw.0, 0, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        REBIRTHS.fetch_add(1, Ordering::AcqRel);
        BOUND.store(false, Ordering::Release);
        CLOSE_FAILED.store(false, Ordering::Release);
        DIRS.with(|cells| {
            for dir in cells.iter_mut().flatten() {
                dir.listing.restart();
            }
        });
    }
}

// ---------------------------------------------------------------- the calls

/// A reply whole, its status word first.
pub struct Raw {
    bytes: [u8; MESSAGE_MAX],
    len: usize,
}

impl Raw {
    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// What a call brought: the reply.
struct Got {
    raw: Raw,
}

/// BIND with a copy of the identity session: INVALID_ARGUMENT for a session that is bound already
/// (a thread of the process was first) counts as done.
pub(crate) fn bind(session: rt::abi::Handle) -> Result<(), i32> {
    TAKEN[2].fetch_add(1, Ordering::Relaxed);
    let request = NameMethod::Bind.header().bytes();
    let channel = Handle::<Channel>::borrowed(session);
    let mut busy = Busy::new();
    loop {
        let copy = crate::data::identity_copy()?;
        let reply = match rt::sys::send_handles(&channel, &request, [copy]) {
            Ok(reply) => reply,
            Err(refused) if refused.error == Error::Interrupted => continue,
            Err(_) => return Err(EIO),
        };
        let mut buffer = [0; MESSAGE_MAX];
        match Reader::new(reply.bytes(&mut buffer)).u32() {
            Ok(0 | proto_fs::INVALID_ARGUMENT) => {
                BOUND.store(true, Ordering::Release);
                return Ok(());
            }
            Ok(status) if is_busy(status) && busy.wait()? => {}
            Ok(status) => return Err(errno_of(status)),
            Err(_) => return Err(EIO),
        }
    }
}

// ---------------------------------------------------------------- the turns of the threads

/// The threads of the program that have waited long for a place among the jobs of the service
/// (`posix_fs::turns`), under its lock, and their number, which a request looks at first.
struct TurnTable {
    lock: posix_sync::LayerLock,
    turns: core::cell::UnsafeCell<posix_fs::turns::Turns>,
    count: AtomicU32,
}

// SAFETY: `turns` is used under `lock` alone.
unsafe impl Sync for TurnTable {}

static TURNS: TurnTable = TurnTable {
    lock: posix_sync::LayerLock::raising(),
    turns: core::cell::UnsafeCell::new(posix_fs::turns::Turns::new()),
    count: AtomicU32::new(0),
};

impl TurnTable {
    fn with<R>(&self, f: impl FnOnce(&mut posix_fs::turns::Turns) -> R) -> R {
        let _held = self.lock.lock();
        // SAFETY: the lock is held, and `f` does not take it again.
        let turns = unsafe { &mut *self.turns.get() };
        let result = f(turns);
        self.count.store(turns.len() as u32, Ordering::Release);
        result
    }
}

/// The place of one call in the order of its program's threads; it leaves the table when it goes.
struct Turn {
    /// The first refusal of the call for lack of a place, in ms.
    since: Option<u64>,
    /// The time the call has been held back, in ms.
    held: u64,
}

/// The thread, the level it runs at now (a mutex it holds may lend it one) and the time in ms.
fn turn_of() -> (u64, u8, u64) {
    let block = crate::threads::own_block();
    (
        core::ptr::from_ref(block) as u64,
        posix_thread::effective_level(block),
        crate::threads::sleep::now_ns() / 1_000_000,
    )
}

impl Turn {
    /// A thread that left a call by `siglongjmp` out of a handler, or an ended thread whose block
    /// this one took, may have left an entry: it goes before the call begins.
    fn new() -> Turn {
        let turn = Turn {
            since: None,
            held: 0,
        };
        turn.forget_own();
        turn
    }

    /// The entry of this thread leaves the table.
    fn forget_own(&self) {
        if TURNS.count.load(Ordering::Acquire) != 0 {
            let key = turn_of().0;
            TURNS.with(|turns| turns.leave(key));
        }
    }

    /// Waits while a thread of the program that has waited longer, or a higher one, is to send its
    /// request first, up to `posix_fs::turns::HOLD_MS` in all for the call; how long this wait was,
    /// in ns. A request that takes no job of the service does not wait. `firm`: at any handler.
    fn wait(&mut self, request: &[u8], firm: bool) -> Result<u64, i32> {
        if TURNS.count.load(Ordering::Acquire) == 0 || !pure::takes_job(request) {
            return Ok(0);
        }
        let start = turn_of().2;
        let mut waited = 0;
        while TURNS.count.load(Ordering::Acquire) != 0 {
            let (key, level, now) = turn_of();
            waited = now - start;
            if TURNS.with(|turns| turns.may_send(key, level, now, self.held + waited, self.since)) {
                break;
            }
            crate::data::pause_for(1_000_000, firm)?;
        }
        self.held += waited;
        Ok(waited * 1_000_000)
    }

    /// The service answered that it has no place for the request now.
    fn refused(&mut self) {
        let (key, level, now) = turn_of();
        let since = *self.since.get_or_insert(now);
        if now - since >= posix_fs::turns::AGED_MS {
            TURNS.with(|turns| turns.refused(key, level, since, now));
        }
    }

    /// The call waits for a place no more.
    fn leave(&mut self) {
        self.since = None;
        self.forget_own();
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.forget_own();
    }
}

/// One request to the session, and its reply: AUTHENTICATING binds and asks once more, a busy or
/// starting service is asked again, a service that went drops the session (EIO, once the resends of a
/// request that only reads, each to the next instance, have spent their window of 6.2 s from the
/// first close: `proto_wire::Replay`, `posix_fs::session::resend_after_closed`). A reply of status
/// 0 or REDIRECT comes back whole; any other status is its errno.
fn call(request: &[u8]) -> Result<Got, i32> {
    call_with(request, true)
}

/// `call`; with `take` false a process with no session fails with EIO at once and takes none (the
/// close of a description needs none).
fn call_with(request: &[u8], take: bool) -> Result<Got, i32> {
    call_full(request, take, true)
}

/// `call_with` that says whether the wait for a copy up may end with EINTR (a signal handler
/// without SA_RESTART, a cancelled thread): a `rename` waits on, since `mv` and the editors that
/// rename a file do not ask again.
fn call_full(request: &[u8], take: bool, interruptible: bool) -> Result<Got, i32> {
    call_held(request, take, interruptible, None)
}

/// `call_full`; with `held`, an OPEN_PLACE whose answer a number waits for: signal handlers are
/// held off from the send and stay held after an answer, for the caller to drop once the number is
/// published. A send that a signal interrupts runs its handler first, and so does every wait.
#[inline(never)]
fn call_held(
    request: &[u8],
    take: bool,
    interruptible: bool,
    mut held: Option<(&mut Option<rt::upcall::DeferredEntry>, &crate::data::Number)>,
) -> Result<Got, i32> {
    let mut bound = false;
    // The time of the first close of a session of this call (the service went): a request that only
    // reads is sent to each new instance until `RESEND_WINDOW_NS` have passed since then.
    let mut first_closed: Option<u64> = None;
    // The session that was open when the call began (0 for none): its death does not count against the
    // call, the deaths of the sessions the call took after it do (`FRESH_DEATHS_MAX`).
    let at_start = if take {
        session().map_or(0, |raw| raw.0)
    } else {
        0
    };
    let mut fresh_deaths = 0u32;
    // When the last wait for the end of a walk ended (the guard against a loop, `walk_wait`).
    let mut last_walk_wait: Option<u64> = None;
    // An operation that has no EINTR in POSIX waits for the service to its end, whatever handler
    // runs: the window bounds the waits of the root and of STARTING, and the watch of init over
    // the build bounds the wait for READY.
    let firm = !n::has_eintr(request);
    let interruptible = interruptible && !firm;
    let mut busy = Busy::new().firm(firm);
    let mut sweep = posix_fs::session::Sweep::new(take, false);
    let mut turn = Turn::new();
    loop {
        // The turn comes first: a session looked at before a long hold may be dead at the send.
        // The window of the retries and of the resends does not count the hold.
        let held_ns = turn.wait(request, firm || !interruptible)?;
        if held_ns != 0 {
            busy.held(held_ns);
            first_closed = first_closed.map(|first| first + held_ns);
        }
        let session = if take {
            ensure(firm)?
        } else {
            session().ok_or(EIO)?
        };
        let channel = Handle::<Channel>::borrowed(session);
        // A request that changes is not sent on a session that is dead already: nothing of it
        // was carried out, so the call takes a session of the new instance and sends. The look is
        // made on every pass (after BUSY, COPYING, AUTHENTICATING), as a pass has waited since
        // the last one. Every request of this session names paths: none carries a description.
        if sweep.due() && crate::data::stale_for_change(session, || n::replay_of(request)) {
            forget(session);
            continue;
        }
        if let Some((entry, number)) = held.as_mut() {
            if !cfg!(feature = "break-posix-open-unheld") {
                **entry = Some(rt::upcall::defer_entries().map_err(|_| EIO)?);
            }
            // A handler that ran before this pass forked: the number is the parent's, and the
            // child's open begins again. Nothing of it was sent: the hold goes here, and its absence
            // tells the caller that the open may start once more.
            if !number.held() {
                **entry = None;
                return Err(EIO);
            }
        }
        let reply = match rt::sys::send(&channel, request) {
            Ok(reply) => reply,
            Err(Error::Interrupted) => {
                release(&mut held);
                // A close lets the handler in here, or parks for a stop.
                if !crate::close_record::again() {
                    return Err(EINTR);
                }
                continue;
            }
            Err(Error::PeerClosed) => {
                // The service may have carried out the open of a number: its handlers stay held
                // until the caller has its answer.
                if n::replay_of(request).may_resend() {
                    release(&mut held);
                }
                why!("the session closed: the service went");
                forget(session);
                // A request that only reads goes on with a session of the new instance, and again
                // with the one after it when that one ends too (a service that restarts in a row:
                // init's pauses grow 100, 200, 400, 800 ms), until `RESEND_WINDOW_NS` have passed
                // since the first close of this call; the session of the next instance is waited
                // for in `ensure`, and a signal ends the pause before the resend. A call on a
                // description of the old instance is told STALE there, EIO. A request that
                // changes is not sent again: the old instance may have carried it out before it
                // went, and a second execution would answer EEXIST or ENOENT for the first one's
                // work, or change twice. The call fails with EIO and the next one takes a session
                // of the new instance.
                if !take {
                    return Err(EIO);
                }
                if !n::replay_of(request).may_resend() && !cfg!(feature = "break-resend-all") {
                    why!("the service went with a changing request: not sent again, EIO");
                    return Err(EIO);
                }
                if posix_fs::session::session_is_fresh(at_start, session.0) {
                    fresh_deaths += 1;
                }
                let Some(first) = posix_fs::session::resend_after_closed(
                    first_closed,
                    crate::threads::sleep::now_ns(),
                    fresh_deaths,
                ) else {
                    why!(
                        "the session closed again past the limit of the resends ({fresh_deaths} fresh deaths): EIO"
                    );
                    return Err(EIO);
                };
                first_closed = Some(first);
                if let Some(errno) = posix_fs::session::resend_pause_ends_call(
                    crate::data::pause_for(1_000_000, firm),
                ) {
                    why!("a signal ended the pause before the request was sent again");
                    return Err(errno);
                }
                continue;
            }
            Err(error) => {
                why!("request not sent to the session: {error:?}");
                return Err(EIO);
            }
        };
        let mut raw = Raw {
            bytes: [0; MESSAGE_MAX],
            len: 0,
        };
        let bytes = reply.bytes(&mut raw.bytes);
        raw.len = bytes.len();
        let Ok(status) = Reader::new(raw.bytes()).u32() else {
            return Err(EIO);
        };
        if status == 0 || status == proto_fs::REDIRECT {
            return Ok(Got { raw });
        }
        // The handlers stay held for a final answer, until the caller has looked: a fork in one
        // would start a failed open again. A status that is tried again did nothing, and lets
        // them run before its wait.
        why!("call answered with status {status}");
        // A place is what STARTING and the busy status refuse; any other answer ends the wait.
        let refused = status == pure::STARTING || status == crate::data::busy_code();
        if refused {
            turn.refused();
        } else {
            turn.leave();
        }
        // The file is copied up: the wait is the copy's, and the same request goes again.
        if status == proto_fs::COPYING && take {
            match pure::copying_ticket(raw.bytes()) {
                Some(Ok(ticket)) => {
                    release(&mut held);
                    wait_copy(ticket, interruptible)?;
                    // The wait has no window: the one of STARTING begins again.
                    if pure::wait_outside_window(status) {
                        busy.restart();
                    }
                    continue;
                }
                _ => return Err(EIO),
            }
        }
        // The service builds its index: the wait is for the event READY, which a signal ends and
        // which has no window (the heartbeat of init watches that the service lives), and the same
        // request goes again. The window of 6.2 s is for the other causes of STARTING.
        if take
            && pure::again(status, crate::data::busy_code()) == pure::Again::ForReady
            && !cfg!(feature = "break-posix-build-window")
        {
            BUILDING_ANSWERS.fetch_add(1, Ordering::Relaxed);
            release(&mut held);
            wait_event(n::READY_TICKET, interruptible, true)?;
            if pure::wait_outside_window(status) {
                busy.restart();
            }
            continue;
        }
        if status == proto_fs::AUTHENTICATING && !bound {
            bound = true;
            release(&mut held);
            bind(session)?;
            continue;
        }
        // The data file service walks its volume and nothing was done: the call waits for the end of
        // the walk with WAIT (one request for the wait, the service tells it), with no window; a
        // signal ends the wait where the call may fail with EINTR, and a service that has no such
        // wait is asked every 20 ms. (`break-posix-walking-no-retry` gives the status to the
        // caller: EAGAIN.)
        if pure::again(status, crate::data::busy_code()) == pure::Again::Walking {
            WALKING_ANSWERS.fetch_add(1, Ordering::Relaxed);
            if !cfg!(feature = "break-posix-walking-no-retry") {
                release(&mut held);
                crate::data::walk_wait(&mut last_walk_wait, interruptible, KIND_WALK_LAYER)?;
                if pure::wait_outside_window(status) {
                    busy.restart();
                }
                continue;
            }
        }
        if is_busy(status) {
            release(&mut held);
            if busy.wait()? {
                continue;
            }
        }
        return Err(errno_of(status));
    }
}

/// How the waits that were held by the service ended, by the kind of wait (0 a copy, 1 the event
/// READY) and by the last wake before the answer: 0 the notification of the service, 1 the timer of
/// the recheck. A lost notification is hidden by the recheck (the waiter finds the end by itself), so
/// the probes read these counts: every wait that the service held ends by its notification.
static WAIT_ENDS: [[AtomicU32; 2]; 4] = [const { [const { AtomicU32::new(0) }; 2] }; 4];

/// The ticket, the deadline of the timer and the time the waiter took its expiry (ms of the clock of
/// the system) of the first `TIMER_RING` copy waits that ended by the timer of the recheck, for the
/// probe that judges them against the service's telling.
const TIMER_RING: usize = 8;
static TIMER_ENDS: [[AtomicU64; 3]; TIMER_RING] =
    [const { [const { AtomicU64::new(0) }; 3] }; TIMER_RING];
static TIMER_COUNT: AtomicU32 = AtomicU32::new(0);

/// The held waits whose timer woke the thread with the service's telling already pending: the
/// thread ran late, and nothing was lost. They count as ended by the notification.
static TOLD_LATE: AtomicU32 = AtomicU32::new(0);

/// How many held waits found the telling pending behind the timer of the recheck.
pub fn told_late() -> u32 {
    TOLD_LATE.load(Ordering::Relaxed)
}

/// The ticket, the deadline and the time of the expiry's receipt in milliseconds of the `index`th
/// copy wait that ended by the timer.
pub fn timer_end(index: usize) -> Option<(u64, u64, u64)> {
    (index < TIMER_RING && index < TIMER_COUNT.load(Ordering::Acquire) as usize).then(|| {
        (
            TIMER_ENDS[index][0].load(Ordering::Relaxed),
            TIMER_ENDS[index][1].load(Ordering::Relaxed),
            TIMER_ENDS[index][2].load(Ordering::Relaxed),
        )
    })
}

/// The waits of the kind `event` (false a copy, true READY) that the service held and that ended by
/// its notification, and those that ended by the timer of the recheck.
pub fn wait_ends(event: bool) -> (u32, u32) {
    wait_ends_of(usize::from(event))
}

/// The waits for the end of a walk (of the layer service, or of the data file service) that the
/// service held and that ended by its notification, and those that ended by the timer.
pub fn walk_wait_ends() -> (u32, u32) {
    let (a, b) = (wait_ends_of(2), wait_ends_of(3));
    (a.0 + b.0, a.1 + b.1)
}

fn wait_ends_of(index: usize) -> (u32, u32) {
    let kind = &WAIT_ENDS[index];
    (
        kind[0].load(Ordering::Relaxed),
        kind[1].load(Ordering::Relaxed),
    )
}

/// The waits of a held notification that came to the point of asking again later (`waits`) and the
/// timers of the recheck that were set there (`armed`). The two are equal unless the break
/// `break-posix-wait-no-recheck` leaves the timer out, so a probe that asserts the equality catches
/// that break whatever the timing of a restart.
static RECHECK_WAITS: AtomicU32 = AtomicU32::new(0);
static RECHECK_ARMED: AtomicU32 = AtomicU32::new(0);

/// The counts of `RECHECK_WAITS` and `RECHECK_ARMED`.
pub fn recheck_counts() -> (u32, u32) {
    (
        RECHECK_WAITS.load(Ordering::Relaxed),
        RECHECK_ARMED.load(Ordering::Relaxed),
    )
}

/// How long a thread waits for the notification of the service before it asks again: the service
/// may have ended with the thread's copy of its channel, and no notification would ever come.
const WAIT_RECHECK_NS: u64 = 250_000_000;

/// WAIT for the copy `ticket` names. The service answers WAIT at once, as the kernel gives no end to
/// the wait of a thread for the reply of a request a service has taken (a signal would stay pending
/// until the reply): 0 when the copy is over, the failure of the copy, or COPYING while it goes on.
/// The first WAIT brings a copy of the thread's own channel labelled with the ticket and bit 62 (NOTIFY), which
/// the service keeps and notifies when the copy ends; the thread waits in `receive` on its channel,
/// as a long operation does (`long`), and a signal that ends the receive ends the call with EINTR
/// unless every handler that ran had SA_RESTART (a thread cancelled in a point of cancellation ends
/// it too): the copy goes on in the service and the next request for the file finds it. After the
/// notification, and after a handler, WAIT is asked again: the answer is the outcome, and a
/// handler's own wait may have taken the notification.
fn wait_copy(ticket: u64, interruptible: bool) -> Result<(), i32> {
    wait_event(ticket, interruptible, false)
}

/// The service a WAIT goes to, and what the kinds of it differ in: the session, the BIND, the end of the
/// session, the request and the plan for its answer. The layer service and the data file service
/// have the same wait for the end of a walk.
pub(crate) struct WaitTarget {
    pub ensure: fn(bool) -> Result<rt::abi::Handle, i32>,
    pub bind: fn(rt::abi::Handle) -> Result<(), i32>,
    pub forget: fn(rt::abi::Handle),
    pub build: fn(u64, &mut Writer) -> Result<(), proto_wire::Status>,
}

const LAYER_TARGET: WaitTarget = WaitTarget {
    ensure,
    bind,
    forget,
    build: n::write_wait,
};

/// The kinds of wait: a copy, the event READY, the end of a walk of the layer service, the end of a
/// walk of the data file service.
pub(crate) const KIND_WALK_LAYER: usize = 2;
pub(crate) const KIND_WALK_DATA: usize = 3;

/// The wait for the end of a walk of the layer service: 0 and the caller sends its request again.
pub(crate) fn wait_walk_layer(interruptible: bool) -> Result<(), i32> {
    wait_on(
        &LAYER_TARGET,
        n::WALK_TICKET,
        interruptible,
        KIND_WALK_LAYER,
    )
}

/// The wait of `wait_copy`, for a copy (`event` false) or for the event READY of the service
/// (`event` true: the ticket is `n::READY_TICKET`, BUILDING is the answer that holds the
/// notification, and a STARTING answer, a table with no place for the waiter, is paused on and asked
/// again with no window, since the build ends in its own time).
fn wait_event(ticket: u64, interruptible: bool, event: bool) -> Result<(), i32> {
    wait_on(&LAYER_TARGET, ticket, interruptible, usize::from(event))
}

/// `wait_event` for any of the kinds and the service (`WaitTarget`).
pub(crate) fn wait_on(
    target: &WaitTarget,
    ticket: u64,
    interruptible: bool,
    kind: usize,
) -> Result<(), i32> {
    let block = crate::threads::own_block();
    let _outer = crate::long::OuterRestart::enter(&block.flags);
    let channel =
        Handle::<Channel>::borrowed(rt::abi::Handle(block.channel.load(Ordering::Relaxed)));
    let level = block.base_level.load(Ordering::Relaxed) as u8;
    let wait = pure::wait_label(ticket);
    let mut bound = false;
    // The pause before a WAIT is asked again of a service with no place, growing to 16 ms: the
    // answer to WAIT is the service's own and has no end of its own, the copy being as long as it is.
    let mut pause_ns = 1_000_000i64;
    // The service holds a notification of this thread for the ticket.
    let mut armed = false;
    // The last wake of a held wait: the notification (0) or the timer of the recheck (1).
    let mut last_wake: Option<usize> = None;
    // The deadline of the last timer wake and the time the waiter took it (`timer_end`).
    let mut timer_armed_ms = 0u64;
    let mut timer_fired_ms = 0u64;
    let mut handled = block.handled.load(Ordering::SeqCst);
    loop {
        let session = (target.ensure)(!interruptible)?;
        let service = Handle::<Channel>::borrowed(session);
        let mut w = Writer::new();
        (target.build)(ticket, &mut w).map_err(|_| EIO)?;
        let sent = if armed {
            rt::sys::send(&service, w.as_bytes())
        } else {
            let Ok(labelled) = rt::sys::handle_label(
                &channel,
                rt::abi::Rights::NOTIFY | rt::abi::Rights::TRANSFER,
                wait,
                level,
            ) else {
                return Err(EIO);
            };
            rt::sys::send_handles(&service, w.as_bytes(), [labelled.erase()])
                .map_err(|refused| refused.error)
        };
        let reply = match sent {
            Ok(reply) => reply,
            // The kernel ends only a send that no service has taken: it goes again unless a
            // handler that ends the call ran.
            Err(Error::Interrupted) => {
                if interruptible && crate::long::ending(&block.flags, true) {
                    return Err(EINTR);
                }
                continue;
            }
            Err(Error::PeerClosed) => {
                why!("the session closed during a WAIT: the service went");
                (target.forget)(session);
                // The tickets of the new instance start again and could match another copy, so the
                // request that said COPYING goes again (the caller sends it) with no WAIT.
                return Ok(());
            }
            Err(error) => {
                why!("WAIT not sent to the session: {error:?}");
                return Err(EIO);
            }
        };
        let mut buffer = [0; MESSAGE_MAX];
        let Ok(status) = Reader::new(reply.bytes(&mut buffer)).u32() else {
            return Err(EIO);
        };
        let plan = match kind {
            0 => pure::waited(status, crate::data::busy_code()),
            1 => pure::waited_ready(status, crate::data::busy_code()),
            KIND_WALK_LAYER => pure::waited_walk(status, crate::data::busy_code(), pure::WALKING),
            _ => pure::waited_walk(status, crate::data::busy_code(), proto_data::WALKING),
        };
        match plan {
            pure::Waited::Over => {
                if let Some(how) = last_wake {
                    WAIT_ENDS[kind][how].fetch_add(1, Ordering::Relaxed);
                    if how == 1 && kind == 0 {
                        let at = TIMER_COUNT.load(Ordering::Relaxed) as usize;
                        if at < TIMER_RING {
                            TIMER_ENDS[at][0].store(ticket, Ordering::Relaxed);
                            TIMER_ENDS[at][1].store(timer_armed_ms, Ordering::Relaxed);
                            TIMER_ENDS[at][2].store(timer_fired_ms, Ordering::Relaxed);
                            TIMER_COUNT.store(at as u32 + 1, Ordering::Release);
                        }
                    }
                }
                return Ok(());
            }
            pure::Waited::Going => armed = true,
            pure::Waited::Bind if !bound => {
                bound = true;
                (target.bind)(session)?;
                continue;
            }
            pure::Waited::Bind => return Err(EIO),
            pure::Waited::Pause => {
                crate::threads::sleep::pause(pause_ns)?;
                pause_ns = (pause_ns * 2).min(16_000_000);
                continue;
            }
            pure::Waited::Failed(errno) => return Err(errno),
        }
        // The copy goes on: wait for the service's notification. An entry that came before the
        // receive ends the wait here, one that comes from here on stays pending and makes the
        // receive return.
        'notified: loop {
            let guard = rt::upcall::defer_entries().map_err(|_| EIO)?;
            if interruptible && crate::long::ending(&block.flags, true) {
                drop(guard);
                return Err(EINTR);
            }
            // A handler ran meanwhile: it may have taken the notification, so the service is asked.
            if block.handled.load(Ordering::SeqCst) != handled {
                handled = block.handled.load(Ordering::SeqCst);
                drop(guard);
                break 'notified;
            }
            // The service that holds the notification may end while the thread waits (its copy of the
            // channel goes with it and nothing is ever told): the thread asks again every 250 ms,
            // and the ask finds the session dead (the request goes on to the next instance) or the
            // service still at its work.
            posix_sync::wait_timer(block);
            let timer = Handle::<rt::handle::Timer>::borrowed(rt::abi::Handle(
                block.timer.load(Ordering::Relaxed),
            ));
            RECHECK_WAITS.fetch_add(1, Ordering::Relaxed);
            let deadline = crate::threads::sleep::now_ns().saturating_add(WAIT_RECHECK_NS);
            if !cfg!(feature = "break-posix-wait-no-recheck") {
                let _ = rt::sys::timer_set(&timer, deadline);
                RECHECK_ARMED.fetch_add(1, Ordering::Relaxed);
            }
            let mut got = crate::fast::receive(&channel);
            let _ = rt::sys::timer_cancel(&timer);
            behind_timer(&channel, ticket, &mut got);
            drop(guard);
            match got {
                Ok(rt::sys::Received::Notification {
                    source: rt::abi::Source::Timer,
                    ..
                }) => {
                    last_wake = Some(1);
                    timer_armed_ms = deadline / 1_000_000;
                    timer_fired_ms = rt::time::ticks_to_ns(rt::time::now()) / 1_000_000;
                    break 'notified;
                }
                Ok(rt::sys::Received::Notification {
                    source: rt::abi::Source::Session,
                    label,
                    bits,
                    ..
                }) if pure::waits_for(label, ticket) && bits & 1 != 0 => {
                    // The service told once and dropped its copy: the next WAIT brings a new one.
                    armed = false;
                    last_wake = Some(0);
                    break 'notified;
                }
                Ok(rt::sys::Received::Notification {
                    source: rt::abi::Source::Unlabeled,
                    bits,
                    ..
                }) if interruptible
                    && bits & posix_sync::bit::CANCEL != 0
                    && crate::threads::cancel::requested() =>
                {
                    return Err(EINTR);
                }
                Ok(_) => {}
                Err(Error::Interrupted) => {
                    if interruptible && crate::long::ending(&block.flags, true) {
                        return Err(EINTR);
                    }
                    // Every handler that ran had SA_RESTART: wait on.
                }
                Err(_) => return Err(EIO),
            }
        }
    }
}

/// The timer may be taken ahead of a telling that is pending too (a thread that ran late): what else
/// is pending takes the place of the timer in `got`, so that only a timer with nothing behind it
/// counts as the end of the wait. Apart from `wait_on`, whose frame stands on the stack of every
/// start of a program.
#[inline(never)]
fn behind_timer(
    channel: &Handle<Channel>,
    ticket: u64,
    got: &mut Result<rt::sys::Received, Error>,
) {
    use rt::abi::Source;
    use rt::sys::Received::Notification;
    if !matches!(
        got,
        Ok(Notification {
            source: Source::Timer,
            ..
        })
    ) {
        return;
    }
    let Ok(next @ Notification { .. }) = crate::fast::try_receive(channel) else {
        return;
    };
    if matches!(next, Notification { source: Source::Session, label, bits, .. }
        if pure::waits_for(label, ticket) && bits & 1 != 0)
    {
        TOLD_LATE.fetch_add(1, Ordering::Relaxed);
    }
    *got = Ok(next);
}

/// Lets the handlers run that `call_held` holds off.
fn release(held: &mut Option<(&mut Option<rt::upcall::DeferredEntry>, &crate::data::Number)>) {
    if let Some((entry, _)) = held.as_mut() {
        **entry = None;
    }
}

fn write_failed<T>(_: T) -> i32 {
    ENAMETOOLONG
}

// ---------------------------------------------------------------- paths

/// The absolute path of `dirfd` when a relative path against it belongs to the layered root: a
/// description of the service (its kept path), or a directory of the file service (its PATH
/// query). None for a descriptor of any other service. EOPNOTSUPP for a description of the layer
/// service that crossed an exec (its path is not known).
fn base_path(dirfd: c_int) -> Result<Option<pure::DirPath>, i32> {
    let fd = u32::try_from(dirfd).map_err(|_| EBADF)?;
    let target = crate::shared::with_fd(fd, |files| files.target(fd).map_err(crate::error))?;
    match target {
        Target::Layer(layer) => match DIRS.path_of(layer.handle) {
            Some(path) => Ok(Some(path)),
            None => Err(EOPNOTSUPP),
        },
        Target::Ram(ram) if ram.kind() == Ok(posix_fs::FileKind::Directory) => {
            let mut out = [0u8; WIDE];
            let len = crate::names::descriptor_path(target, &mut out)?;
            // The path is joined first and then tested (`route`): a `..` out of a directory below a
            // pass-through name reaches the layered root.
            Ok(pure::DirPath::new(&out[..len]))
        }
        _ => Ok(None),
    }
}

/// The path of `path` of the layer as a path of the layered root, when it belongs there: `path`
/// against the current directory (`AT_FDCWD` or an absolute path), or against the directory
/// `dirfd` when that is a description of the service or a directory of the file service outside
/// the pass-through names. None for any other path, in a build with no layer service too.
pub fn route(dirfd: c_int, path: &[u8]) -> Result<Option<Abs>, i32> {
    core::hint::black_box(&stafeto_layer_client);
    // The outermost scope of the call opens before anything of it can wait: a handler without
    // SA_RESTART that runs in the walk of the path, in the wait for a session or between two waits
    // of the call that follows ends the call with EINTR at its next wait. The scope goes with the
    // path to the caller (`Abs`) and ends when the caller is done with it.
    let scope = crate::long::OuterRestart::enter(&crate::threads::own_block().flags);
    let Some(mut abs) = belonging(dirfd, path)? else {
        return Ok(None);
    };
    #[cfg(feature = "probe-signal-in-route")]
    if SIGNAL_IN_ROUTE.swap(false, Ordering::AcqRel) {
        // The probe `layer-posix building`: a handler runs inside the call, outside any wait.
        let _ = crate::signals::raise(crate::constants::SIGUSR1);
    }
    // The first path of a process takes its session now, so that an image with no layer service
    // (ABSENT) sends the path on to the file service at once, with no wait and no failed call.
    // The buffers of the walk above are gone by now: the main stack of a program is 64 KiB.
    if session().is_none() && !HAD_SESSION.load(Ordering::Acquire) {
        match take(false) {
            Ok(_) => {}
            Err(Taking::Absent) => return Ok(None),
            Err(Taking::Errno(errno)) => return Err(errno),
        }
    }
    abs.scope = Some(scope);
    Ok(Some(abs))
}

/// The probe of a handler that runs inside a call of the layer, between its waits (`probe-signal-in-route`):
/// the next `route` that finds a path of the layer raises SIGUSR1 in its own thread.
#[cfg(feature = "probe-signal-in-route")]
static SIGNAL_IN_ROUTE: AtomicBool = AtomicBool::new(false);

/// Arms the probe `probe-signal-in-route`.
#[cfg(feature = "probe-signal-in-route")]
pub fn arm_signal_in_route() {
    SIGNAL_IN_ROUTE.store(true, Ordering::Release);
}

/// The path as a path of the layered root, when it belongs there (`route` before the session).
#[inline(never)]
fn belonging(dirfd: c_int, path: &[u8]) -> Result<Option<Abs>, i32> {
    // The break: no path goes to the layer service, and the file service answers them all as it
    // would in an image with no layers (`cargo xtask layer-posix breaks`).
    if cfg!(feature = "break-layer-route") || NEVER.load(Ordering::Acquire) {
        return Ok(None);
    }
    if path.is_empty() || path.len() > crate::names::MAX_PATH {
        return Ok(None);
    }
    let mut absolute = [0u8; WIDE];
    let length = if path[0] == b'/' || dirfd == crate::names::AT_FDCWD {
        let resolved =
            crate::shared::with_files(|files| files.resolve(path).map_err(crate::error))?;
        posix_path::simplify(resolved.as_bytes(), &mut absolute)
    } else {
        let Some(base) = base_path(dirfd)? else {
            return Ok(None);
        };
        let mut joined = [0u8; WIDE];
        let at = pure::join(base.bytes(), path, &mut joined).ok_or(ENAMETOOLONG)?;
        posix_path::simplify(&joined[..at], &mut absolute)
    };
    let absolute = &absolute[..length];
    if !pure::belongs(absolute) {
        return Ok(None);
    }
    let abs = Abs::from(absolute, path.last() == Some(&b'/')).ok_or(ENAMETOOLONG)?;
    Ok(Some(abs))
}

/// The path the layer kept for the description `dirfd` names, when it is a directory description of
/// the layer service (its attributes are changed by a request for that path). None for any other
/// descriptor; EOPNOTSUPP for a description that crossed an exec (its path is not known).
pub fn described(dirfd: c_int) -> Result<Option<Abs>, i32> {
    let Ok(fd) = u32::try_from(dirfd) else {
        return Ok(None);
    };
    let target = crate::shared::with_fd(fd, |files| files.target(fd).map_err(crate::error))?;
    let Target::Layer(layer) = target else {
        return Ok(None);
    };
    let path = DIRS.path_of(layer.handle).ok_or(EOPNOTSUPP)?;
    Ok(Some(Abs::from(path.bytes(), false).ok_or(ENAMETOOLONG)?))
}

/// The canonical path of the description `target` (a path kept at its open).
pub fn descriptor_path(target: LayerTarget, out: &mut [u8; WIDE]) -> Result<usize, i32> {
    let path = DIRS.path_of(target.handle).ok_or(EOPNOTSUPP)?;
    let bytes = path.bytes();
    out[..bytes.len()].copy_from_slice(bytes);
    Ok(bytes.len())
}

/// What a request with a path answered. The two forms live on the caller's stack for one call (the
/// layer has no heap to box them in), so the difference in size costs nothing a box would save.
#[allow(clippy::large_enum_variant)]
enum Answered {
    /// The service decided: the reply, with the handle it carried.
    Done(Got),
    /// The name lies in the lower set (or belongs to a pass-through service): the call goes on
    /// there, with this path.
    Redirect { target: u32, path: Abs },
}

/// Whether a redirect's path is a node below `/proc`, which a link led to: this layer makes
/// those nodes (`procfs`), whatever service the redirect names.
#[cfg(feature = "procfs")]
fn in_proc(path: &Abs) -> bool {
    crate::procfs::is_under(path.bytes()) && !cfg!(feature = "break-layer-proc-link")
}

/// Why an attempt on a path did not end the call. The layer has no heap to box the path in, and the
/// value lives for one step of a loop.
#[allow(clippy::large_enum_variant)]
enum Next {
    /// The errno of the failure.
    Errno(i32),
    /// The path goes on as this one, after the links the redirect says it had expanded: a link of
    /// a layer of the user.
    Again(Abs, u32),
    /// A call to the RAM file service ended its walk in a redirect that routes by the path (a
    /// link of the lower set, or a `..`): the redirect is asked for.
    Ram,
}

impl From<i32> for Next {
    fn from(errno: i32) -> Next {
        Next::Errno(errno)
    }
}

/// The failure of a call to the RAM file service as the next move of the loop.
fn ram(errno: i32) -> Next {
    if errno == crate::EREDIRECT {
        Next::Ram
    } else {
        Next::Errno(errno)
    }
}

/// The path a redirect that routes by the path names, as the paths of the layer are: simple.
fn rerouted(path: &[u8], trailing_slash: bool) -> Result<Abs, i32> {
    if path.is_empty() || path.len() > proto_fs::MAX_PATH {
        return Err(EIO);
    }
    let mut plain = [0u8; WIDE];
    let len = posix_path::simplify(path, &mut plain);
    Abs::from(&plain[..len], trailing_slash || path.last() == Some(&b'/')).ok_or(ENAMETOOLONG)
}

/// Runs `attempt` on `abs`, and again on the path a redirect that routes by the path gives (from
/// the layer service for a link of a layer of the user, from the RAM file service for a link of the
/// lower set or a `..`), until the call ends. A redirect counts as the links it expanded and one more;
/// the sum is at most `LINKS_MAX` (ELOOP past it). `follow` says whether the call follows a link at
/// the end of its path, as the RAM file service's walk did.
fn run<T>(
    abs: &Abs,
    follow: bool,
    mut attempt: impl FnMut(&Abs) -> Result<T, Next>,
) -> Result<T, i32> {
    let mut at = abs.clone();
    let mut used = 0u32;
    loop {
        let (path, links) = match attempt(&at) {
            Ok(done) => return Ok(done),
            Err(Next::Errno(errno)) => return Err(errno),
            Err(Next::Again(path, links)) => (path, links),
            Err(Next::Ram) => {
                let mut found = [0u8; proto_fs::MAX_PATH];
                let asked = crate::shared::with_files(|files| Ok(files.transport()))?
                    .files()
                    .redirect_of(None, at.bytes(), follow, &mut found)
                    .map_err(|status| match status {
                        proto_wire::Status::Kernel(Error::Interrupted) => EINTR,
                        _ => EIO,
                    })?;
                match asked {
                    Some(redirect)
                        if redirect.index == 0
                            && redirect.target == proto_fs::REDIRECT_BY_PATH
                            && redirect.length > 0 =>
                    {
                        let path = rerouted(&found[..redirect.length], at.trailing_slash)?;
                        (path, redirect.links)
                    }
                    _ => return Err(EIO),
                }
            }
        };
        used = used.saturating_add(links.max(1));
        if used > proto_fs::LINKS_MAX {
            return Err(ELOOP);
        }
        at = path;
    }
}

/// Where a path that is not the layered root's goes: the data file service for a name below
/// `/data`, the RAM file service for the others.
fn elsewhere(path: &Abs) -> u32 {
    let first = path.bytes().strip_prefix(b"/").unwrap_or(path.bytes());
    if first.split(|&b| b == b'/').next() == Some(&b"data"[..]) {
        proto_fs::REDIRECT_DATA
    } else {
        proto_fs::REDIRECT_RAM
    }
}

/// Asks the service about `abs` (the request `build` writes): a path that is no longer the root's
/// (a link of the layer led out of it) is a redirect to the service that owns it; a reply that
/// routes by the path is the next move of the loop.
fn ask(
    abs: &Abs,
    build: impl FnOnce(&Abs, &mut Writer) -> Result<(), i32>,
) -> Result<Answered, Next> {
    ask_held(abs, build, None)
}

/// `ask`, with the handlers held off as `call_held` holds them.
fn ask_held(
    abs: &Abs,
    build: impl FnOnce(&Abs, &mut Writer) -> Result<(), i32>,
    held: Option<(&mut Option<rt::upcall::DeferredEntry>, &crate::data::Number)>,
) -> Result<Answered, Next> {
    if !pure::belongs(abs.bytes()) {
        return Ok(Answered::Redirect {
            target: elsewhere(abs),
            path: abs.clone(),
        });
    }
    let mut w = Writer::new();
    build(abs, &mut w)?;
    let got = call_held(w.as_bytes(), true, true, held)?;
    match proto_fs::Redirect::read_reply(got.raw.bytes()) {
        None => Ok(Answered::Done(got)),
        Some(Ok(redirect)) if redirect.index == 0 => {
            if redirect.target == proto_fs::REDIRECT_BY_PATH {
                let path = rerouted(redirect.path, abs.trailing_slash)?;
                return Err(Next::Again(path, redirect.links));
            }
            let path = Abs::redirected(redirect.path, abs.trailing_slash).ok_or(EIO)?;
            Ok(Answered::Redirect {
                target: redirect.target,
                path,
            })
        }
        Some(_) => Err(Next::Errno(EIO)),
    }
}

/// The data file service's volume path of a redirect to it.
fn volume_of(path: &Abs) -> Result<crate::data::Vol, i32> {
    crate::data::route(crate::names::AT_FDCWD, path.bytes())?.ok_or(EIO)
}

/// The record of `stat` from the reply of the layer service. A frame of its own: the path to a
/// redirect stays within the stack of `posix_spawn` (`cargo xtask start-stack`).
#[inline(never)]
fn stat_reply(reply: &[u8], trailing_slash: bool) -> Result<proto_fs::NodeInfo, i32> {
    let info = n::read_info(reply).map_err(|_| EIO)?;
    if trailing_slash && info.kind != 1 {
        return Err(ENOTDIR);
    }
    Ok(pure::stamp(info))
}

/// stat of a path of the root. A name of a layer of the user is answered by the service with the
/// attributes the data file service keeps; a lower name by the file service, the links followed
/// as `follow` says. The device is the root's.
pub fn stat(abs: &Abs, follow: bool) -> Result<proto_fs::NodeInfo, i32> {
    run(abs, follow, |at| {
        let flags = if follow { 0 } else { n::STAT_NO_FOLLOW };
        match ask(at, |a, w| {
            n::write_stat(flags, a.bytes(), w).map_err(write_failed)
        })? {
            Answered::Done(got) => Ok(stat_reply(got.raw.bytes(), at.trailing_slash)?),
            Answered::Redirect { target, path } => {
                let flags = if follow {
                    0
                } else {
                    crate::names::AT_SYMLINK_NOFOLLOW
                };
                let info = match target {
                    #[cfg(feature = "procfs")]
                    _ if in_proc(&path) => crate::procfs::stat(path.bytes())?,
                    proto_fs::REDIRECT_RAM => {
                        crate::names::fstatat_ram(crate::names::AT_FDCWD, path.bytes(), flags)
                            .map_err(ram)?
                    }
                    proto_fs::REDIRECT_DATA => crate::data::stat(&volume_of(&path)?)?,
                    _ => return Err(EIO.into()),
                };
                // A link that led out of the root ends at a name of the service that owns it.
                Ok(if pure::belongs(path.bytes()) {
                    pure::stamp(info)
                } else {
                    info
                })
            }
        }
    })
}

/// access of a path of the root: `bits` as `R_OK`, `W_OK` and `X_OK` (0 for `F_OK`), with the real
/// identifiers unless `effective`.
pub fn access(abs: &Abs, bits: c_int, effective: bool) -> Result<(), i32> {
    run(abs, true, |at| {
        let flags = if effective {
            0
        } else {
            proto_data::ACCESS_REAL
        };
        match ask(at, |a, w| {
            n::write_access(bits as u32 & 7, flags, a.bytes(), w).map_err(write_failed)
        })? {
            Answered::Done(_) => {
                // A regular file of a layer of the user is never executable here: no program runs
                // from a layer of the user.
                if bits & 1 != 0 && stat(at, true)?.kind != 1 {
                    return Err(EACCES.into());
                }
                Ok(())
            }
            Answered::Redirect { target, path } => match target {
                #[cfg(feature = "procfs")]
                _ if in_proc(&path) => Ok(crate::procfs::access(path.bytes(), bits, effective)?),
                proto_fs::REDIRECT_RAM => crate::names::faccessat_ram(
                    crate::names::AT_FDCWD,
                    path.bytes(),
                    bits,
                    if effective {
                        crate::names::AT_EACCESS
                    } else {
                        0
                    },
                )
                .map_err(ram),
                proto_fs::REDIRECT_DATA => {
                    Ok(crate::data::access(&volume_of(&path)?, bits, effective)?)
                }
                _ => Err(EIO.into()),
            },
        }
    })
}

/// readlink of a path of the root: the text of a link of a layer of the user, EINVAL for a name of
/// a layer that is no link, and a lower name is the file service's.
pub fn readlink(abs: &Abs, out: &mut [u8]) -> Result<usize, i32> {
    run(abs, false, |at| {
        match ask(at, |a, w| {
            n::write_readlink(a.bytes(), w).map_err(write_failed)
        })? {
            Answered::Done(got) => {
                let mut reader = Reader::new(got.raw.bytes());
                reader.u32().map_err(|_| EIO)?;
                let text = reader.bytes(reader.left()).map_err(|_| EIO)?;
                let length = text.len().min(out.len());
                out[..length].copy_from_slice(&text[..length]);
                Ok(length)
            }
            Answered::Redirect { target, path } => match target {
                #[cfg(feature = "procfs")]
                _ if in_proc(&path) => Ok(crate::procfs::readlink(path.bytes())?),
                proto_fs::REDIRECT_RAM => {
                    crate::names::readlinkat_ram(crate::names::AT_FDCWD, path.bytes(), out)
                        .map_err(ram)
                }
                proto_fs::REDIRECT_DATA => {
                    Err(crate::data::stat(&volume_of(&path)?).and(Err(EINVAL))?)
                }
                _ => Err(EIO.into()),
            },
        }
    })
}

/// The canonical path of a directory of the root the caller may search, with the links resolved: a
/// link of a layer of the user by the service, a link of the lower set by the file service. ENOTDIR
/// for a file, ENOENT for a name the layers delete.
pub fn directory(abs: &Abs, out: &mut [u8; WIDE]) -> Result<usize, i32> {
    run(abs, true, |at| {
        match ask(at, |a, w| {
            n::write_stat(0, a.bytes(), w).map_err(write_failed)
        })? {
            Answered::Done(got) => {
                let info = n::read_info(got.raw.bytes()).map_err(|_| EIO)?;
                if info.kind != 1 {
                    return Err(ENOTDIR.into());
                }
                access(at, 1, true)?;
                Ok(plain(at, out)?)
            }
            Answered::Redirect { target, path } => match target {
                #[cfg(feature = "procfs")]
                _ if in_proc(&path) => {
                    if crate::procfs::stat(path.bytes())?.kind != 1 {
                        return Err(ENOTDIR.into());
                    }
                    Ok(crate::procfs::realpath(path.bytes(), out)?)
                }
                proto_fs::REDIRECT_RAM => {
                    crate::names::directory_path_ram(path.bytes(), out).map_err(ram)
                }
                proto_fs::REDIRECT_DATA => Ok(crate::data::directory(&volume_of(&path)?, out)?),
                _ => Err(EIO.into()),
            },
        }
    })
}

/// The canonical path of a path of the root (realpath): the path must exist and be searchable. A
/// directory of the layer of the user is the path itself; a path through links of any layer is the
/// path they lead to.
pub fn realpath(abs: &Abs, out: &mut [u8; WIDE]) -> Result<usize, i32> {
    run(abs, true, |at| {
        match ask(at, |a, w| {
            n::write_stat(0, a.bytes(), w).map_err(write_failed)
        })? {
            Answered::Done(got) => {
                let info = n::read_info(got.raw.bytes()).map_err(|_| EIO)?;
                if at.trailing_slash && info.kind != 1 {
                    return Err(ENOTDIR.into());
                }
                Ok(plain(at, out)?)
            }
            Answered::Redirect { target, path } => match target {
                #[cfg(feature = "procfs")]
                _ if in_proc(&path) => Ok(crate::procfs::realpath(path.bytes(), out)?),
                proto_fs::REDIRECT_RAM => {
                    crate::names::realpath_ram(path.bytes(), out).map_err(ram)
                }
                proto_fs::REDIRECT_DATA => Ok(crate::data::realpath(&volume_of(&path)?, out)?),
                _ => Err(EIO.into()),
            },
        }
    })
}

/// The path without its slash at the end, in `out`.
fn plain(abs: &Abs, out: &mut [u8; WIDE]) -> Result<usize, i32> {
    let path = pure::DirPath::new(abs.bytes()).ok_or(ENAMETOOLONG)?;
    let bytes = path.bytes();
    out[..bytes.len()].copy_from_slice(bytes);
    Ok(bytes.len())
}

/// Whether the program at `abs` may be run: a name of the lower set is the loader's to open (the
/// path it opens has no link: the loader's session does not follow a redirect that routes by the
/// path); a name of a layer of the user is never run (EACCES, as for `/data`); a name the layers
/// delete or never had is ENOENT, and a directory of the path that is closed is EACCES.
pub fn check_exec(abs: &Abs) -> Result<Abs, i32> {
    match runnable(abs)? {
        Runnable::Lower(canonical) => Ok(canonical),
        Runnable::Layer => Err(EACCES),
    }
}

/// What the layers say of a program at a path. The path lives on the stack of the one call.
#[allow(clippy::large_enum_variant)]
pub enum Runnable {
    /// A name of the lower set: the loader opens this canonical path.
    Lower(Abs),
    /// A name of a layer of the user: no program runs from there, but a script that starts with
    /// `#!` does, through its interpreter (`crate::script`).
    Layer,
}

/// `check_exec` that says whether a name lies in a layer of the user or in the lower set, and refuses neither.
pub fn runnable(abs: &Abs) -> Result<Runnable, i32> {
    run(abs, true, |at| {
        match ask(at, |a, w| {
            n::write_stat(0, a.bytes(), w).map_err(write_failed)
        })? {
            Answered::Done(_) => Ok(Runnable::Layer),
            // No file of `/proc` is a program.
            #[cfg(feature = "procfs")]
            Answered::Redirect { path, .. } if in_proc(&path) => {
                crate::procfs::stat(path.bytes())?;
                Err(EACCES.into())
            }
            Answered::Redirect {
                target: proto_fs::REDIRECT_RAM,
                path,
            } => {
                let mut canonical = [0u8; WIDE];
                let len = crate::names::realpath_ram(path.bytes(), &mut canonical).map_err(ram)?;
                Abs::from(&canonical[..len], false)
                    .map(Runnable::Lower)
                    .ok_or(Next::Errno(ENAMETOOLONG))
            }
            Answered::Redirect { .. } => Err(EACCES.into()),
        }
    })
}

/// Whether the caller (the effective identifiers) may execute the regular file of a layer of the
/// user at `abs` as a script: the service answers ACCESS for the execute bit, and the name must be a
/// regular file (a directory has search, which is no run).
pub fn may_run_script(abs: &Abs) -> Result<(), i32> {
    run(abs, true, |at| {
        match ask(at, |a, w| {
            n::write_access(1, 0, a.bytes(), w).map_err(write_failed)
        })? {
            Answered::Done(_) if stat(at, true)?.kind == 2 => Ok(()),
            _ => Err(EACCES.into()),
        }
    })
}

// ---------------------------------------------------------------- changes

/// What a change of a path of the root came to. The path lives on the stack of the one call.
#[allow(clippy::large_enum_variant)]
pub enum Changed {
    Done,
    /// A link led the path out of the layered root: the call goes on at the service that owns
    /// this path (the caller runs it again with it).
    Elsewhere(Abs),
}

/// The path `abs` made canonical in its directory part: the parent directory resolved by
/// `directory` (every link, of the layers and of the lower set), the name last, not followed. The
/// path of the root itself stays.
fn canonical_leaf(abs: &Abs) -> Result<Abs, i32> {
    let bytes = abs.bytes();
    let trimmed = if bytes.len() > 1 && bytes.ends_with(b"/") {
        &bytes[..bytes.len() - 1]
    } else {
        bytes
    };
    let at = trimmed.iter().rposition(|&b| b == b'/').unwrap_or(0);
    if at == 0 {
        return Ok(abs.clone());
    }
    let parent = Abs::from(&trimmed[..at], false).ok_or(ENAMETOOLONG)?;
    let mut dir = [0u8; WIDE];
    let len = directory(&parent, &mut dir)?;
    let leaf = &trimmed[at + 1..];
    if len + 1 + leaf.len() > proto_fs::MAX_PATH {
        return Err(ENAMETOOLONG);
    }
    let mut joined = [0u8; WIDE];
    joined[..len].copy_from_slice(&dir[..len]);
    let mut total = len;
    if len > 1 || dir[0] != b'/' {
        joined[total] = b'/';
        total += 1;
    }
    joined[total..total + leaf.len()].copy_from_slice(leaf);
    total += leaf.len();
    if abs.trailing_slash && total < proto_fs::MAX_PATH {
        joined[total] = b'/';
        total += 1;
    }
    Abs::from(&joined[..total], abs.trailing_slash).ok_or(ENAMETOOLONG)
}

/// One CHANGE for the paths `first` and `second` (the text of a symbolic link rides in `text`): the
/// redirects of the service, which says which path (`index`) they are for, are followed here. A
/// path that a link of a layer led out of the root ends the call with `Elsewhere` (for the first
/// path; a rename that leaves the root is EXDEV).
fn change(
    op: n::ChangeOp,
    a: u64,
    b: u64,
    first: &Abs,
    second: Option<&Abs>,
    text: Option<&[u8]>,
) -> Result<Changed, i32> {
    let mut paths = [first.clone(), second.unwrap_or(first).clone()];
    let mut used = 0u32;
    loop {
        if !pure::belongs(paths[0].bytes()) {
            return Ok(Changed::Elsewhere(paths[0].clone()));
        }
        if second.is_some() && !pure::belongs(paths[1].bytes()) {
            return Err(EXDEV);
        }
        let mut w = Writer::new();
        n::Change {
            op,
            a,
            b,
            first: paths[0].bytes(),
            second: match (text, second) {
                (Some(text), _) => text,
                (None, Some(_)) => paths[1].bytes(),
                (None, None) => b"",
            },
        }
        .write(&mut w)
        .map_err(write_failed)?;
        let got = call_full(w.as_bytes(), true, op != n::ChangeOp::Rename)?;
        let redirect = match proto_fs::Redirect::read_reply(got.raw.bytes()) {
            None => return Ok(Changed::Done),
            Some(Ok(redirect)) => redirect,
            Some(Err(_)) => return Err(EIO),
        };
        let which = redirect.index as usize;
        if which > 1 || (which == 1 && second.is_none()) {
            return Err(EIO);
        }
        paths[which] = match redirect.target {
            // A link of a layer of the user in the directory part.
            proto_fs::REDIRECT_BY_PATH => {
                used = used.saturating_add(redirect.links.max(1));
                rerouted(redirect.path, paths[which].trailing_slash)?
            }
            // A link of the lower set in the directory part: the directory is resolved here.
            proto_fs::REDIRECT_RAM => {
                used = used.saturating_add(1);
                let canonical = canonical_leaf(&paths[which])?;
                if canonical.bytes() == paths[which].bytes() {
                    return Err(ELOOP);
                }
                canonical
            }
            _ => return Err(EIO),
        };
        if used > proto_fs::LINKS_MAX {
            return Err(ELOOP);
        }
    }
}

/// `unlink` (`directory` false) and `rmdir` of a path of the root.
pub fn unlink(abs: &Abs, directory: bool) -> Result<Changed, i32> {
    let op = if directory {
        n::ChangeOp::Rmdir
    } else {
        n::ChangeOp::Unlink
    };
    match change(op, 0, 0, abs, None, None) {
        Err(EISDIR) if !directory => Err(EPERM),
        result => result,
    }
}

/// `mkdir` of a path of the root with the mode the creation mask has been applied to.
pub fn mkdir(abs: &Abs, mode: u32) -> Result<Changed, i32> {
    change(
        n::ChangeOp::Mkdir,
        u64::from(mode & 0o7777),
        0,
        abs,
        None,
        None,
    )
}

/// `symlink`: the link `abs` with the text `target`.
pub fn symlink(target: &[u8], abs: &Abs) -> Result<Changed, i32> {
    change(n::ChangeOp::Symlink, 0, 0, abs, None, Some(target))
}

/// `rename` of a path of the root to another one. A file or a link of the lower set is copied up
/// and then moved. A lower program is never copied: the rename answers EROFS, so `mv` fails and
/// leaves the program alone (an EXDEV would make `mv` copy the program and unlink it, which hides a
/// program that runs and leaves a copy that does not). A directory of the lower set and a name that
/// a link leads out of the root are EXDEV. The wait for the copy goes on after a signal handler:
/// `rename` does not end with EINTR.
pub fn rename(from: &Abs, to: &Abs) -> Result<(), i32> {
    match change(n::ChangeOp::Rename, 0, 0, from, Some(to), None)? {
        Changed::Done => Ok(()),
        Changed::Elsewhere(_) => Err(EXDEV),
    }
}

/// `link` of paths of the root: the volume of the layers has no links (EMLINK).
pub fn link(from: &Abs, to: &Abs) -> Result<(), i32> {
    match change(n::ChangeOp::Link, 0, 0, from, Some(to), None)? {
        Changed::Done => Ok(()),
        Changed::Elsewhere(_) => Err(EXDEV),
    }
}

/// `chmod`, `chown` and `utimensat` of a path of the root (a name of the lower set is EROFS until
/// the copy up): `args` are the layer's (`names::metadata`). The links of the path are resolved
/// here (the last one too, unless `follow` is false: `lchown`, `AT_SYMLINK_NOFOLLOW`).
pub fn attributes(
    op: proto_fs::ChangeOp,
    abs: &Abs,
    follow: bool,
    args: [u64; 4],
) -> Result<Changed, i32> {
    let (op, a, b) = match op {
        proto_fs::ChangeOp::Chmod => (n::ChangeOp::Chmod, args[0], 0),
        proto_fs::ChangeOp::Chown => (n::ChangeOp::Chown, args[0], args[1]),
        proto_fs::ChangeOp::Times => (
            n::ChangeOp::Utimens,
            posix_fs::data::time_spec(args[0], args[1]).word() as u64,
            posix_fs::data::time_spec(args[2], args[3]).word() as u64,
        ),
        _ => return Err(EINVAL),
    };
    // The last name is looked through when the call follows links: the path of its target.
    let target = if follow {
        let mut resolved = [0u8; WIDE];
        let len = realpath(abs, &mut resolved)?;
        Abs::from(&resolved[..len], false).ok_or(ENAMETOOLONG)?
    } else {
        abs.clone()
    };
    change(op, a, b, &target, None, None)
}

// ---------------------------------------------------------------- descriptions

/// What an OPEN_PLACE of one path came to.
#[allow(clippy::large_enum_variant)]
enum Opened {
    Fd(c_int),
    /// The name is another service's, and the number taken for it is given back.
    Redirect {
        target: u32,
        path: Abs,
    },
}

/// The open of one path of the root, `wire` as the service reads the flags and `flags` as the
/// caller gave them. The descriptor's number is taken before the service is asked (#1873), and a
/// file of the upper layer opens into an empty place at the data file service, which the service
/// asks for (`OpenAnswer::NeedPlace`). A frame of its own: a redirect to the RAM file service
/// stays within the stack of `posix_spawn` (`cargo xtask start-stack`).
#[inline(never)]
fn open_here(at: &Abs, wire: u32, flags: c_int) -> Result<Opened, Next> {
    // A `fork` inside a handler leaves the child's open with no number: it starts once more.
    'anew: for _ in 0..if cfg!(feature = "break-posix-open-forked") {
        1
    } else {
        2
    } {
        let number = crate::data::Number::take()?;
        let (mut gone, mut lapsed) = (false, false);
        loop {
            let place = number.place();
            // The handlers held for the open run when this goes: after the number is published,
            // and before the number itself is given back.
            let mut entry = None;
            let answered = ask_held(
                at,
                |a, w| n::write_open_place(place, wire, a.bytes(), w).map_err(write_failed),
                Some((&mut entry, &number)),
            );
            let got = match answered {
                // A hold that stands says the request may have been carried out: a file that was
                // made or cut is not made or cut again.
                Err(_) if entry.is_none() && !number.held() => continue 'anew,
                Err(next) => return Err(next),
                Ok(Answered::Done(got)) => got,
                Ok(Answered::Redirect { target, path }) => {
                    return Ok(Opened::Redirect { target, path });
                }
            };
            let answer = n::OpenAnswer::read(got.raw.bytes()).map_err(|_| EIO)?;
            if matches!(
                answer,
                n::OpenAnswer::NeedPlace | n::OpenAnswer::Lapsed | n::OpenAnswer::Gone
            ) {
                // Nothing was done: the handlers run before the next request.
                drop(entry.take());
            }
            match answer {
                n::OpenAnswer::NeedPlace if place.is_none() => crate::data::empty_place(&number)?,
                n::OpenAnswer::Placed => {
                    // The service has done the open's work and the handlers are held still.
                    #[cfg(feature = "probe-place-hook")]
                    crate::data::probe_open_answered();
                    match number.opened(flags) {
                        Ok(fd) => return Ok(Opened::Fd(fd)),
                        Err(left) => {
                            // The place went (an `exec` of another thread that failed): a file
                            // that was made or cut is not made or cut again.
                            drop(entry.take());
                            if let Some(place) = left {
                                crate::data::close_place(place);
                            }
                            if flags & (O_CREAT | O_TRUNC) != 0 {
                                return Err(EIO.into());
                            }
                            continue 'anew;
                        }
                    }
                }
                // The session of the place lost its identity between EMPTY and OPEN_INTO: after a
                // `setuid` the data service asks for it again, and the process service may give no
                // answer (no room for the copy of the identity session). BIND again, once.
                n::OpenAnswer::Lapsed if !lapsed && !cfg!(feature = "break-posix-lapsed-final") => {
                    lapsed = true;
                    crate::data::bind_again()?;
                }
                n::OpenAnswer::Gone => {
                    if !number.held() {
                        continue 'anew;
                    }
                    if core::mem::replace(&mut gone, true) {
                        return Err(EIO.into());
                    }
                    number.drop_place();
                    crate::data::empty_place(&number)?;
                }
                n::OpenAnswer::Directory { handle } => {
                    // No CLOSE is made while the handlers are held off: it would be sent for
                    // ever with a signal pending.
                    number.owe_place();
                    if !DIRS.insert(handle, pure::DirPath::new(at.bytes())) {
                        drop(entry.take());
                        close_description(handle);
                        return Err(EMFILE.into());
                    }
                    let target = Target::Layer(LayerTarget { handle });
                    let published = number.publish(target, flags);
                    drop(entry.take());
                    crate::data::pay_debts();
                    return match published {
                        Ok(fd) => Ok(Opened::Fd(fd)),
                        Err(errno) => {
                            close_description(handle);
                            Err(errno.into())
                        }
                    };
                }
                _ => return Err(EIO.into()),
            }
            if !number.held() {
                continue 'anew;
            }
        }
    }
    Err(EIO.into())
}

/// open of a path of the root: `flags` are the layer's, the mode and the creation mask are the
/// caller's. The descriptor is the lowest free one.
pub fn open(abs: &Abs, flags: c_int, mode: u32, umask: u32) -> Result<c_int, i32> {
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
    let mut wire = pure::open_flags(flags & !(O_SYNC | O_SEARCH))?;
    // The mode of a file the service creates goes with the flags, the creation mask applied.
    if flags & O_CREAT != 0 {
        wire = n::with_permissions(wire, mode & !umask & 0o7777);
    }
    // O_SYNC goes to the layer service, which opens the file of the layer with it.
    if flags & O_SYNC != 0 {
        wire |= proto_fs::SYNC;
    }
    let follow = flags & O_NOFOLLOW == 0 && flags & (O_CREAT | O_EXCL) != O_CREAT | O_EXCL;
    run(abs, follow, |at| match open_here(at, wire, flags)? {
        Opened::Fd(fd) => Ok(fd),
        Opened::Redirect { target, path } => match target {
            #[cfg(feature = "procfs")]
            _ if in_proc(&path) => Ok(crate::procfs::open(path.bytes(), flags)?),
            proto_fs::REDIRECT_RAM => {
                let fd = crate::open_image(path.bytes(), flags & !(O_SYNC | O_SEARCH), mode, umask)
                    .map_err(ram)?;
                if pure::belongs(path.bytes()) {
                    mark(fd);
                }
                Ok(fd)
            }
            // A name the layered root passes through to the data file service.
            proto_fs::REDIRECT_DATA => {
                Ok(crate::data::open(&volume_of(&path)?, flags, mode, umask)?)
            }
            _ => Err(EIO.into()),
        },
    })
}

/// The description of the file service that `fd` names is the layered root's: its `fstat` reports
/// the root's device.
fn mark(fd: c_int) {
    let Ok(fd) = u32::try_from(fd) else {
        return;
    };
    if let Ok(Target::Ram(ram) | Target::Random(ram)) =
        crate::shared::with_fd(fd, |files| files.target(fd).map_err(crate::error))
    {
        pure::mark_ram(ram.fd(), ram.generation());
    }
}

/// A new image's descriptors `fds` came with the mark of the layered root (the word of
/// `Names::File`): the descriptions they name are marked, with the generation they have here.
pub fn mark_inherited(fds: &[u32]) {
    for &fd in fds {
        mark(fd as c_int);
    }
}

/// A CLOSE of a description failed while the session was there.
static CLOSE_FAILED: AtomicBool = AtomicBool::new(false);

/// CLOSE of the description `handle`: the last descriptor of it went. The answer matters to no one:
/// a service that went has closed what the session held.
pub fn close_description(handle: u32) {
    DIRS.remove(handle);
    let mut w = Writer::new();
    if n::write_handle(NameMethod::Close, handle, &mut w).is_ok()
        && session().is_some()
        && call_with(w.as_bytes(), false).is_err()
        && !crate::close_record::sent_elsewhere()
    {
        // The description stays in the session: an exec must not hand the session to an image that
        // could read it by guessing the handle (`session_for_exec`).
        CLOSE_FAILED.store(true, Ordering::Release);
    }
}

/// fstat of the description: the attributes of its directory, the device the root's.
pub fn fstat(handle: u32) -> Result<proto_fs::NodeInfo, i32> {
    DIRS.current(handle)?;
    let mut w = Writer::new();
    n::write_handle(NameMethod::Fstat, handle, &mut w).map_err(write_failed)?;
    let got = call(w.as_bytes())?;
    Ok(pure::stamp(n::read_info(got.raw.bytes()).map_err(|_| EIO)?))
}

/// lseek of a description (every one is a directory): a position the listing counts (SEEK_SET with
/// the number of entries given before, 0 for `rewinddir`, or SEEK_CUR 0 to read it).
pub fn seek(target: LayerTarget, offset: i64, whence: i32) -> Result<u64, i32> {
    DIRS.current(target.handle)?;
    match (whence, offset) {
        // An explicit seek (`rewinddir`, `seekdir`) asks the service even when the layer's count
        // stands where it is told to go: the position is the description's, which another holder
        // of it may have moved.
        (0, at) if at >= 0 => {
            position_listing(target.handle, at.cast_unsigned(), true)?;
            Ok(at.cast_unsigned())
        }
        (1, 0) => Ok(DIRS.index_of(target.handle).unwrap_or(0)),
        _ => Err(EINVAL),
    }
}

/// The layer's table of the descriptions of the service: the path each stands for and the listing
/// of each that has been read.
struct Dir {
    handle: u32,
    /// `REBIRTHS` when the description was made.
    born: u32,
    path: Option<pure::DirPath>,
    listing: pure::Listing,
}

struct Dirs {
    lock: posix_sync::LayerLock,
    cells: UnsafeCell<[Option<Dir>; DIR_SLOTS]>,
}

// SAFETY: every access takes `lock`.
unsafe impl Sync for Dirs {}

/// The descriptions one process keeps at once (the service holds 16 for a session).
const DIR_SLOTS: usize = 24;

static DIRS: Dirs = Dirs {
    lock: posix_sync::LayerLock::raising(),
    cells: UnsafeCell::new([const { None }; DIR_SLOTS]),
};

impl Dirs {
    /// Runs `run` on the cells under the lock, which blocks its waiters and is held for memory
    /// work alone (no call to the service inside), in a critical section: a signal handler never
    /// runs on the holder's thread.
    fn with<R>(&self, run: impl FnOnce(&mut [Option<Dir>; DIR_SLOTS]) -> R) -> R {
        let _held = self.lock.lock();
        // SAFETY: the lock is held.
        run(unsafe { &mut *self.cells.get() })
    }

    /// Notes the description `handle` with its path; false when no cell is free.
    fn insert(&self, handle: u32, path: Option<pure::DirPath>) -> bool {
        self.with(|cells| {
            if let Some(old) = cells.iter_mut().flatten().find(|d| d.handle == handle) {
                old.path = path;
                old.born = REBIRTHS.load(Ordering::Acquire);
                old.listing.restart();
                return true;
            }
            match cells.iter_mut().find(|c| c.is_none()) {
                Some(free) => {
                    *free = Some(Dir {
                        handle,
                        born: REBIRTHS.load(Ordering::Acquire),
                        path,
                        listing: pure::Listing::new(),
                    });
                    true
                }
                None => false,
            }
        })
    }

    fn remove(&self, handle: u32) {
        self.with(|cells| {
            for cell in cells.iter_mut() {
                if cell.as_ref().is_some_and(|d| d.handle == handle) {
                    *cell = None;
                }
            }
        });
    }

    /// EIO for a description made under a session that has died since; a description the table does
    /// not know (it came through an exec) is the service's to judge.
    fn current(&self, handle: u32) -> Result<(), i32> {
        self.with(
            |cells| match cells.iter().flatten().find(|d| d.handle == handle) {
                Some(d) if d.born != REBIRTHS.load(Ordering::Acquire) => Err(EIO),
                _ => Ok(()),
            },
        )
    }

    fn path_of(&self, handle: u32) -> Option<pure::DirPath> {
        self.with(|cells| {
            cells
                .iter()
                .flatten()
                .find(|d| d.handle == handle)
                .and_then(|d| d.path)
        })
    }

    fn index_of(&self, handle: u32) -> Option<u64> {
        self.with(|cells| {
            cells
                .iter()
                .flatten()
                .find(|d| d.handle == handle)
                .map(|d| d.listing.index())
        })
    }

    /// The listing of `handle`, made when a description came from an exec (it has no path).
    fn listing<R>(&self, handle: u32, run: impl FnOnce(&mut pure::Listing) -> R) -> Option<R> {
        self.with(|cells| {
            if !cells.iter().flatten().any(|d| d.handle == handle)
                && let Some(free) = cells.iter_mut().find(|c| c.is_none())
            {
                *free = Some(Dir {
                    handle,
                    born: REBIRTHS.load(Ordering::Acquire),
                    path: None,
                    listing: pure::Listing::new(),
                });
            }
            cells
                .iter_mut()
                .flatten()
                .find(|d| d.handle == handle)
                .map(|d| run(&mut d.listing))
        })
    }
}

/// The records of the directory `handle` in Linux's dirent64 layout from `position` (the number of
/// entries read before, as `telldir` counts them), as many as `out` holds: the bytes, 0 at the end.
/// The position of the stream is the listing's own: a position other than where it stands starts
/// the listing again (REWIND) and reads on to it. The first entry that does not fit is put back.
pub fn entries(handle: u32, out: &mut [u8], position: Option<u64>) -> Result<usize, i32> {
    DIRS.current(handle)?;
    let standing = DIRS.index_of(handle);
    position_listing(handle, position.or(standing).unwrap_or(0), false)?;
    posix_change::dirent::fill(
        out,
        |name| {
            let before = DIRS.index_of(handle).unwrap_or(0);
            let Some(entry) = next_entry(handle)? else {
                return Ok(None);
            };
            name[..entry.name().len()].copy_from_slice(entry.name());
            Ok(Some(posix_change::dirent::Item {
                inode: entry.ino,
                kind: entry.d_type(),
                name_len: entry.name().len(),
                before: before.cast_signed(),
                after: before.cast_signed() + 1,
            }))
        },
        |_| {
            DIRS.listing(handle, pure::Listing::put_back);
            Ok(())
        },
    )
}

/// The listing of `handle` stands at entry `want`: as it is when it stands there already (unless
/// `force`), or started over (REWIND) and read on to the entry.
fn position_listing(handle: u32, want: u64, force: bool) -> Result<(), i32> {
    let standing = DIRS.index_of(handle);
    if !force && (standing == Some(want) || (standing.is_none() && want == 0)) {
        return Ok(());
    }
    let mut w = Writer::new();
    n::write_handle(NameMethod::Rewind, handle, &mut w).map_err(write_failed)?;
    call(w.as_bytes())?;
    DIRS.listing(handle, pure::Listing::restart);
    for _ in 0..want {
        if next_entry(handle)?.is_none() {
            break;
        }
    }
    Ok(())
}

/// The next entry of the listing of `handle`: from its buffer, or from the next reply. A reply with
/// `more` and no entry is read over by asking again.
fn next_entry(handle: u32) -> Result<Option<pure::Entry>, i32> {
    loop {
        let (entry, needs) = DIRS
            .listing(handle, |l| (l.take(), l.needs_batch()))
            .ok_or(ENFILE)?;
        if entry.is_some() {
            return Ok(entry);
        }
        if !needs {
            return Ok(None);
        }
        let mut w = Writer::new();
        n::write_handle(NameMethod::ReadDir, handle, &mut w).map_err(write_failed)?;
        let got = call(w.as_bytes())?;
        DIRS.listing(handle, |l| l.load(got.raw.bytes()))
            .ok_or(ENFILE)??;
    }
}

// ---------------------------------------------------------------- fork, spawn, exec

/// A clone of the session for a child (CLONE) that shares the descriptions in `held`: None when the
/// process has no session or there is nothing to carry (the child takes a session when it first
/// uses the layered root). A refusal is EAGAIN or ENFILE as the code says.
pub fn clone_for_child(
    held: impl IntoIterator<Item = pure::Held>,
) -> Result<Option<Handle<Channel>>, i32> {
    // The break: a child gets no session, so the descriptions it inherits answer nothing.
    if session().is_none() || cfg!(feature = "break-layer-clone") {
        return Ok(None);
    }
    let plan = pure::clone_plan(held);
    if !plan.needed() {
        return Ok(None);
    }
    let mut w = Writer::new();
    n::write_clone(plan.handles(), &mut w).map_err(write_failed)?;
    let session = session().ok_or(EIO)?;
    if !BOUND.load(Ordering::Acquire) {
        // A BIND that fails leaves the clone to the share of the unnamed; the CLONE says what
        // is wrong with the service.
        let _ = bind(session);
    }
    let channel = Handle::<Channel>::borrowed(session);
    let mut busy = Busy::new();
    loop {
        let mut reply = match rt::sys::send(&channel, w.as_bytes()) {
            Ok(reply) => reply,
            Err(Error::Interrupted) => continue,
            Err(_) => return Err(EIO),
        };
        let mut buffer = [0; MESSAGE_MAX];
        let bytes = reply.bytes(&mut buffer);
        let status = Reader::new(bytes).u32().map_err(|_| EIO)?;
        match status {
            0 => {
                n::read_clone_reply(bytes).map_err(|_| EIO)?;
                let session = reply.handles.take::<Channel>(0).map_err(|_| EIO)?;
                return Ok(Some(session));
            }
            s if is_busy(s) && busy.wait()? => {}
            // The service has no place left for the clone (the sessions of the process or of the
            // service): a limit of the moment.
            proto_fs::TOO_MANY_FILES_IN_SYSTEM | proto_fs::TOO_MANY_OPEN_FILES => {
                return Err(EAGAIN);
            }
            other => return Err(errno_of(other)),
        }
    }
}

/// A clone of the session for a forked child: it shares the descriptions of the descriptors
/// without FD_CLOFORK. None when there is nothing to carry.
pub fn clone_for_fork() -> Result<Option<Handle<Channel>>, i32> {
    if session().is_none() {
        return Ok(None);
    }
    // Another thread may close a description between the collection and the CLONE: the service
    // says BAD_FD (EBADF), and the descriptions are collected again, three times at most.
    let mut tries = 0;
    loop {
        let mut held = [pure::Held {
            handle: 0,
            clofork: true,
        }; pure::PLAN_MAX + 1];
        let mut count = 0;
        crate::shared::with_files(|files| {
            for (_, target, flags) in files.descriptors() {
                if let Target::Layer(l) = target
                    && count < held.len()
                    && !flags.close_on_fork
                    && !held[..count].iter().any(|h| h.handle == l.handle)
                {
                    held[count] = pure::Held {
                        handle: l.handle,
                        clofork: false,
                    };
                    count += 1;
                }
            }
            Ok(())
        })?;
        match clone_for_child(held[..count].iter().copied()) {
            Err(EBADF) if tries < 3 => tries += 1,
            other => return other,
        }
    }
}

/// The session as the new image of an exec gets it (None when there is none): a close that failed
/// left a description in the session with no descriptor, so the new image takes a session of its
/// own.
pub fn session_for_exec() -> Option<rt::abi::Handle> {
    let raw = session()?;
    if CLOSE_FAILED.swap(false, Ordering::AcqRel) {
        return None;
    }
    Some(raw)
}
