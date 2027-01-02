// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The POSIX system layer in Rust: files, descriptors, the process's
//! pages, threads, waits, cancellation, signals, clocks and credentials,
//! which relibc's platform (posix-platform's `stafeto_*`) calls. Its
//! functions give a value or an errno (`Result<_, i32>`) and keep no errno
//! of their own; the C side is relibc's.

#![no_std]

pub mod allocation;
pub mod altstack;
pub mod change;
pub mod clock;
mod close_driver;
mod close_record;
pub mod cpu;
pub mod cpus;
#[cfg(feature = "data")]
pub mod datawin;
mod drain_driver;
mod drain_hooks;
mod filebuf;
pub mod filecache;
mod inflight;
#[cfg(feature = "close-probe")]
pub use close_driver::{Probe as CloseProbe, probe_hook as probe_close_hook};
pub use fork::probe_fail_copy as probe_fork_fail_copy;
pub use inflight::{probe_records as probe_read_records, probe_set_hook as probe_read_hook};
pub mod constants;
pub mod coredump;
mod fifo_io;
pub mod fork;
pub mod gpio;
pub mod handlers;
pub mod loader_probe;
mod lock_call;
#[cfg(any(feature = "wfc", feature = "wfd"))]
mod plain_lock;
#[cfg(feature = "change-probe")]
pub use lock_call::arm_late_reply as probe_late_reply;
#[cfg(feature = "lock-probe")]
pub use lock_call::probe_hook as probe_lock_hook;
#[cfg(feature = "change-probe")]
pub use lock_call::take_late_reply as probe_take_late_reply;
mod lock_wait;
#[cfg(feature = "wait-probe")]
pub use lock_wait::{Probe as WaitProbe, probe_hook as probe_wait_hook};
/// Whether this process knows it holds no record lock (the probes of closes).
#[cfg(feature = "lock-probe")]
pub fn record_locks_none() -> bool {
    shared::with_files(|files| Ok(files.knows_no_record_lock())).unwrap_or(false)
}
#[cfg(feature = "data")]
pub mod data;
#[cfg(not(feature = "data"))]
#[path = "data_off.rs"]
pub mod data;
pub mod display;
pub mod epoll;
pub mod fast;
pub mod fast_events;
pub mod fast_tickets;
pub mod fastnet;
pub mod ipc;
#[cfg(feature = "layer")]
pub mod layer;
#[cfg(not(feature = "layer"))]
#[path = "layer_off.rs"]
pub mod layer;
pub mod lock_fields;
pub mod long;
mod long_end;
pub mod memfd;
pub mod metadata;
pub mod mmap;
pub mod names;
pub mod net;
mod netbuf;
mod open_driver;
pub mod owners;
pub mod packages;
pub mod pipes;
pub mod process;
#[cfg(feature = "procfs")]
pub mod procfs;
pub mod ram_pass;
pub mod random;
pub mod relibc;
pub mod resources;
pub mod sched;
pub mod script;
pub mod shared;
pub mod shares;
pub mod signalfd;
pub mod signals;
pub mod sockets;
pub mod synchronization;
pub mod terminal;
pub mod threads;
pub mod timerfd;
pub mod timers;
pub mod tls;
pub mod tracing;
pub mod wait;
#[cfg(feature = "wfc")]
pub mod wfc;
#[cfg(feature = "wfd")]
pub mod wfd;
#[cfg(feature = "window")]
pub mod window;

use constants::*;
use core::ffi::{c_char, c_int};

/// Execute an advisory lock command with copied caller fields.
///
/// # Safety
/// `pointer` names readable flock fields and writable fields for a successful GET.
pub unsafe fn file_lock(fd: c_int, command: c_int, pointer: *mut u8) -> Result<c_int, c_int> {
    let waiting = matches!(command, 7 | 38);
    let point = waiting.then(threads::cancel::Point::begin);
    let result = (|| {
        let fd = u32::try_from(fd).map_err(|_| constants::EBADF)?;
        let target = shared::with_fd(fd, |files| files.target(fd).map_err(error))?;
        // The data volume and a directory of the layer service keep no record locks: ENOLCK (XSH
        // fcntl()).
        if matches!(
            target,
            posix_fs::Target::Data(_) | posix_fs::Target::Layer(_)
        ) {
            return Err(constants::ENOLCK);
        }
        // SAFETY: the calling platform supplies flock fields for this invocation.
        let input = unsafe { lock_fields::Input::read(command, pointer) }?;
        if waiting && input.kind != proto_fs::LockKind::Unlock {
            lock_wait::operation(
                fd,
                lock_wait::Input {
                    mode: if input.command.ofd() {
                        proto_fs::WaitMode::Ofd
                    } else {
                        proto_fs::WaitMode::Pid
                    },
                    kind: input.kind,
                    whence: input.whence,
                    start: input.start,
                    length: input.length,
                    pid: input.pid,
                },
            )?;
            return Ok(0);
        }
        let outcome = lock_call::operation(fd, input);
        // SAFETY: successful GET writes fields only in the same active invocation.
        unsafe { input.finish(pointer, outcome) }
    })();
    if let Some(point) = point {
        if result.is_ok() {
            point.end();
        } else {
            point.finish();
        }
    }
    result
}
use core::sync::atomic::{AtomicU8, Ordering};
use posix_fs::{DescriptorFlags, FsError, SeekFrom};
use posix_request::{MAX_PATH, MESSAGE_MAX, Reply, Request};
use rt::handle::{Channel, Handle};

const _: () = {
    assert!(core::mem::size_of::<usize>() == 8);
    assert!(core::mem::size_of::<core::ffi::c_long>() == 8);
    assert!(core::mem::size_of::<c_int>() == 4);
};

static CEILING: AtomicU8 = AtomicU8::new(0);

/// A main thread that starts below the top of its levels, as every ordinary
/// program a parent starts does, has a ceiling above the one its start level
/// gave: the highest level up to one above `top` that the kernel lets the
/// process use.
pub(crate) fn raise_ceiling(top: u8) {
    let Ok(known) = ceiling() else {
        return;
    };
    let highest = top.saturating_add(1).min(rt::abi::PRIORITY_LEVELS - 1);
    // The kernel looks at the ceiling first: any other refusal (no memory for the channel) says
    // that the level is allowed.
    let usable = |&level: &u8| {
        !matches!(
            rt::sys::channel_create(level),
            Err(rt::abi::Error::AccessDenied)
        )
    };
    if let Some(level) = (known.saturating_add(1)..=highest).rev().find(usable) {
        CEILING.store(level, Ordering::Relaxed);
        configure_locks(level);
    }
}

/// Tells the locks of the layer where their holders run. At the level of the
/// ordinary programs, the ceiling of a user other than 0, every thread stands
/// there already, so a section makes no call of the kernel to rise and fall.
pub(crate) fn configure_locks(ceiling: u8) {
    let raise_to = if ceiling == levels::ORDINARY {
        0
    } else {
        ceiling
    };
    posix_sync::configure(raise_to, crate::signals::deliver_deferred);
}

/// The ceiling of the process of a child of fork: the parent's word came with
/// the memory, and the child's process may have a lower ceiling, as that of a
/// program that gave up root does. A ceiling the kernel refuses is set anew.
pub(crate) fn ceiling_after_fork(main_level: u8) {
    let Ok(known) = ceiling() else {
        return;
    };
    if matches!(
        rt::sys::channel_create(known),
        Err(rt::abi::Error::AccessDenied)
    ) {
        configure_locks(set_ceiling(main_level));
        crate::sched::cut_top();
    }
}

/// The process's ceiling (spec 6.6): one level above the top of its levels,
/// as init's POSIX record gives it (audit 3, decision 1.5), set at startup
/// (`set_ceiling`, and `raise_ceiling` for a main thread that starts below
/// its top). The locks of the layer raise their holders
/// there, and the exit channels of pthreads post at it.
fn ceiling() -> Result<u8, rt::abi::Error> {
    match CEILING.load(Ordering::Relaxed) {
        0 => Err(rt::abi::Error::BadState),
        known => Ok(known),
    }
}

/// The ceiling one above `main_level`; when the process may not use it
/// (a record whose ceiling is main's level), main's level, which the
/// caller says. One `channel_create` checks it.
fn set_ceiling(main_level: u8) -> u8 {
    let above = main_level
        .saturating_add(1)
        .min(rt::abi::PRIORITY_LEVELS - 1);
    let level = match rt::sys::channel_create(above) {
        Ok(_) => above,
        Err(_) => main_level,
    };
    CEILING.store(level, Ordering::Relaxed);
    level
}

/// The process's ceiling, for the guest probes.
#[cfg(feature = "thread-probe")]
pub fn probe_ceiling() -> u8 {
    ceiling().expect("the ceiling")
}

/// The notifications waiting on the calling thread's channel, for the guest
/// probes: none stay there after a poll, select or epoll_wait.
#[cfg(feature = "thread-probe")]
/// Makes a notice of another session pending on this thread's channel, for the probes of the
/// waits (the labelled copy it notifies through is kept, so that no CLIENT_GONE of it follows).
pub fn probe_post() -> bool {
    use core::sync::atomic::{AtomicU64, Ordering};
    static COPY: AtomicU64 = AtomicU64::new(0);
    let channel = rt::handle::Handle::<rt::handle::Channel>::borrowed(rt::abi::Handle(
        threads::own_block().channel.load(Ordering::Relaxed),
    ));
    let mut raw = COPY.load(Ordering::Acquire);
    if raw == 0 {
        // One level above the waits of the thread when the ceiling allows, so that the notice
        // comes out before the timer's; the same level (first in, first out) otherwise.
        let base = (threads::own_block().base_level.load(Ordering::Relaxed) as u8).max(1);
        let Ok(copy) = rt::sys::handle_label(&channel, rt::abi::Rights::NOTIFY, 0x5eed, base + 1)
            .or_else(|_| rt::sys::handle_label(&channel, rt::abi::Rights::NOTIFY, 0x5eed, base))
        else {
            return false;
        };
        raw = copy.into_raw().0;
        COPY.store(raw, Ordering::Release);
    }
    let copy = rt::handle::Handle::<rt::handle::Channel>::borrowed(rt::abi::Handle(raw));
    rt::sys::notify(&copy, 1).is_ok()
}

#[cfg(feature = "thread-probe")]
/// Whether the calling thread has its own timer (`block.timer` is not 0), which every timed wait of
/// the layer needs.
pub fn probe_has_timer() -> bool {
    threads::own_block()
        .timer
        .load(core::sync::atomic::Ordering::Relaxed)
        != 0
}

#[cfg(feature = "thread-probe")]
/// Replaces the calling thread's timer the way a handler may, through a change of its base level
/// (the next wait with a deadline makes the timer again, `posix_sync::wait_timer`); true when the
/// number of the timer changed.
pub fn probe_replace_timer() -> bool {
    use core::sync::atomic::Ordering;
    let block = threads::own_block();
    let before = block.timer.load(Ordering::Relaxed);
    let base = block.base_level.load(Ordering::Relaxed) as u8;
    let other = if base > 1 { base - 1 } else { base + 1 };
    if threads::set_level(other).is_err() {
        return false;
    }
    posix_sync::wait_timer(block);
    block.timer.load(Ordering::Relaxed) != before
}

pub fn probe_queued() -> u64 {
    let channel = rt::handle::Handle::<rt::handle::Channel>::borrowed(rt::abi::Handle(
        threads::own_block()
            .channel
            .load(core::sync::atomic::Ordering::Relaxed),
    ));
    rt::sys::channel_info(&channel)
        .expect("channel_info")
        .queued
}

/// The code of a walk of the RAM file service that ended at a name another service owns
/// (`FsError::Redirect`), a value no errno has. It lives between the service's answer and
/// `names::follow_path`, which takes the redirect and turns what is left into EXDEV before the
/// call returns; no call hands it to its caller.
pub const EREDIRECT: c_int = 0x4000_0001;

/// The errno of a file error.
pub fn error(error: FsError) -> c_int {
    match error {
        FsError::NoEntry => ENOENT,
        FsError::AlreadyExists => EEXIST,
        FsError::Loop => ELOOP,
        FsError::ReadOnlyFilesystem => EROFS,
        FsError::TextBusy => ETXTBSY,
        FsError::OperationNotPermitted => EPERM,
        FsError::PermissionDenied => EACCES,
        FsError::BadFileDescriptor => EBADF,
        FsError::IsDirectory => EISDIR,
        FsError::NotDirectory => ENOTDIR,
        FsError::NoSpace => ENOSPC,
        FsError::FileTooLarge => EFBIG,
        FsError::FileSizeLimit => FILE_SIZE_REFUSAL,
        FsError::TooManyOpenFiles => EMFILE,
        // A call that can allocate a number asks for the page first
        // (`shared::page_error`) and goes again when the page is wanted; a
        // call that does not is told EMFILE.
        FsError::NeedPage(_) => EMFILE,
        FsError::NotSeekable => ESPIPE,
        FsError::OffsetOverflow => EOVERFLOW,
        FsError::NoData => ENXIO,
        FsError::NameTooLong => ENAMETOOLONG,
        FsError::InvalidArgument => EINVAL,
        FsError::UnsupportedEncoding => EILSEQ,
        FsError::Interrupted => EINTR,
        FsError::Again => EAGAIN,
        FsError::Broken => EPIPE,
        FsError::TooManyInSystem => ENFILE,
        FsError::TooManyLinks => EMLINK,
        FsError::NotEmpty => ENOTEMPTY,
        FsError::Busy => EBUSY,
        FsError::CrossDevice => EXDEV,
        FsError::Redirect => EREDIRECT,
        FsError::NotSupported => EOPNOTSUPP,
        FsError::Io => EIO,
    }
}

fn fd(fd: c_int) -> Result<u32, c_int> {
    u32::try_from(fd).map_err(|_| EBADF)
}

fn descriptor_flags(flags: c_int) -> DescriptorFlags {
    DescriptorFlags {
        close_on_exec: flags & O_CLOEXEC != 0,
        close_on_fork: flags & O_CLOFORK != 0,
    }
}

/// The bytes of the C string at `pointer`, at most `PATHNAME_MAX` (4095) of them. A pathname over
/// the 511 bytes the services take is brought down by `names::follow_path` (`posix_path::shorten`).
///
/// # Safety
/// `pointer` is null or a readable, terminated C string.
pub unsafe fn path<'a>(pointer: *const c_char) -> Result<&'a [u8], c_int> {
    // SAFETY: the caller's promise.
    unsafe { c_string(pointer, posix_path::PATHNAME_MAX) }
}

/// The bytes of the C string at `pointer`, at most `MAX_PATH` of them: the name of an object of
/// IPC (a semaphore, a message queue, a memory object), which the layer keeps in 511 bytes.
///
/// # Safety
/// `pointer` is null or a readable, terminated C string.
pub unsafe fn short_path<'a>(pointer: *const c_char) -> Result<&'a [u8], c_int> {
    // SAFETY: the caller's promise.
    unsafe { c_string(pointer, MAX_PATH) }
}

unsafe fn c_string<'a>(pointer: *const c_char, most: usize) -> Result<&'a [u8], c_int> {
    if pointer.is_null() {
        return Err(EFAULT);
    }
    for length in 0..=most {
        // SAFETY: the caller supplies a readable, terminated C string.
        if unsafe { *pointer.add(length) } == 0 {
            // SAFETY: these bytes were readable and precede the terminator.
            return Ok(unsafe { core::slice::from_raw_parts(pointer.cast(), length) });
        }
    }
    Err(ENAMETOOLONG)
}

/// Opens `name` with mode zero and a zero creation mask.
pub fn open(name: &[u8], flags: c_int) -> Result<c_int, c_int> {
    open_policy(name, flags, 0, 0)
}

/// Opens a path under its captured creation mode and process mask.
pub fn open_policy(name: &[u8], flags: c_int, mode: u32, umask: u32) -> Result<c_int, c_int> {
    let point = threads::cancel::Point::begin();
    let result = open_policy_inner(name, flags, mode, umask);
    // Successful publication returns its descriptor to the caller. Failed
    // opens finish cancellation only after their exact paid cleanup survives.
    if result.is_ok() {
        point.end();
    } else {
        point.finish();
    }
    result
}

fn open_policy_inner(name: &[u8], flags: c_int, mode: u32, umask: u32) -> Result<c_int, c_int> {
    // A link of the RAM file service onto /data ends the walk of the service in a redirect: the
    // open then runs against the path it names (names::follow_path).
    let follows = flags & O_NOFOLLOW == 0 && flags & (O_CREAT | O_EXCL) != O_CREAT | O_EXCL;
    names::follow_path(names::AT_FDCWD, name, follows, |_, name| {
        open_policy_once(name, flags, mode, umask)
    })
}

fn open_policy_once(name: &[u8], flags: c_int, mode: u32, umask: u32) -> Result<c_int, c_int> {
    // The files under /proc are made when they are opened (procfs).
    #[cfg(feature = "procfs")]
    if let Some(path) = procfs::absolute(name).filter(procfs::Absolute::is_under) {
        return procfs::open(path.bytes(), flags);
    }
    // The files under /data are the data file service's (data).
    if let Some(vol) = data::route(names::AT_FDCWD, name)? {
        return data::open(&vol, flags, mode, umask);
    }
    // The other paths are the layered root's, where the image has the layer service (layer).
    if let Some(abs) = layer::route(names::AT_FDCWD, name)? {
        return layer::open(&abs, flags, mode, umask);
    }
    // The RAM file service takes every write as done at its return: the bit is the volume's.
    open_image(name, flags & !(O_SYNC | O_SEARCH), mode, umask)
}

/// Opens a path of the image's file service.
pub(crate) fn open_image(name: &[u8], flags: c_int, mode: u32, umask: u32) -> Result<c_int, c_int> {
    if flags
        & !(O_ACCMODE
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
            | O_NOFOLLOW)
        != 0
        || flags & O_ACCMODE == O_ACCMODE
    {
        return Err(EINVAL);
    }
    shared::number(Request::Open {
        path: name,
        flags: flags as u32,
        mode,
        umask,
    })
    .map(|fd| fd as c_int)
}

/// openat: a relative path starts at the directory the descriptor `dirfd`
/// names; an absolute path, `AT_FDCWD` and the rest are `open_policy`. EBADF
/// for a closed number, ENOTDIR for a descriptor of another service and,
/// from the file service, for one that is no directory, EACCES for a
/// directory the caller cannot search.
pub fn openat_policy(
    dirfd: c_int,
    name: &[u8],
    flags: c_int,
    mode: u32,
    umask: u32,
) -> Result<c_int, c_int> {
    if dirfd == names::AT_FDCWD || name.first() == Some(&b'/') {
        return open_policy(name, flags, mode, umask);
    }
    // A `..` that comes out of a directory of a process of /proc is an absolute path.
    #[cfg(feature = "procfs")]
    if let Some(path) = procfs::leaving(dirfd, name) {
        return open_policy(path.as_bytes(), flags, mode, umask);
    }
    let given = flags;
    let flags = flags & !(O_SYNC | O_SEARCH);
    let point = threads::cancel::Point::begin();
    let follows = flags & O_NOFOLLOW == 0 && flags & (O_CREAT | O_EXCL) != O_CREAT | O_EXCL;
    let result = (|| {
        if name.is_empty() {
            return Err(ENOENT);
        }
        // The routes of the other services are inside the funnel, so that a pathname of more than
        // 511 bytes is brought down for them too.
        names::follow_path(dirfd, name, follows, |at, name| {
            // The path of a redirect is absolute and starts at the root.
            if at == names::AT_FDCWD {
                return open_policy_once(name, given, mode, umask);
            }
            // A name against a directory of /proc: the files of /proc are made when they are
            // opened (procfs).
            #[cfg(feature = "procfs")]
            if let Some(path) = procfs::relative(at, name) {
                return procfs::open(path.bytes(), given);
            }
            // A name against a directory of /data (data).
            if let Some(vol) = data::route(at, name)? {
                return data::open(&vol, given, mode, umask);
            }
            // A name against a directory of the layered root (layer).
            if let Some(abs) = layer::route(at, name)? {
                return layer::open(&abs, given, mode, umask);
            }
            let proto_fs::Base::Fd { fd, generation } = names::descriptor_base(at)? else {
                return Err(EBADF);
            };
            // More than the services take: the funnel brings it down and asks again.
            if name.len() > MAX_PATH {
                return Err(ENAMETOOLONG);
            }
            shared::open_from(Some((fd, generation)), name, flags, mode, umask)
                .map(|fd| fd as c_int)
        })
    })();
    if result.is_ok() {
        point.end();
    } else {
        point.finish();
    }
    result
}

pub fn close(number: c_int) -> Result<(), c_int> {
    if fastnet::above_table(number) {
        return fastnet::close_cold(number);
    }
    data::pay_debts();
    close_driver::close(fd(number)?)
}

/// Reads into `buffer`: a point of cancellation.
pub fn read(number: c_int, buffer: &mut [u8]) -> Result<usize, c_int> {
    if fastnet::above_table(number) {
        return fastnet::read_cold(number, buffer);
    }
    let point = threads::cancel::Point::begin();
    // A large read of a stream socket goes through the shared buffer.
    let result = match net::read_large(number, buffer) {
        Some(result) => result,
        None => read_inner(number, buffer),
    };
    if result.is_ok_and(|n| n > 0) {
        point.end();
    } else {
        point.finish();
    }
    result
}

// Keep cancellation outside frames holding transport resources and buffers.
fn read_inner(number: c_int, buffer: &mut [u8]) -> Result<usize, c_int> {
    let mut message = [0; MESSAGE_MAX];
    let fd = fd(number)?;
    // A read of a file of more than one message goes through the buffer of the large reads.
    if buffer.len() > posix_request::MAX_READ
        && let Some(result) = read_file_large(fd, buffer)
    {
        return result;
    }
    // A read of a file of the data volume of more than one message goes in parts of a cell.
    if buffer.len() > posix_request::MAX_READ
        && let Some(result) = read_data_large(fd, buffer)
    {
        return result;
    }
    let count = buffer.len().min(posix_request::MAX_READ);
    match shared::dispatch(
        Request::Read {
            fd,
            count: count as u32,
        },
        &mut message,
    )? {
        Reply::Bytes(bytes) => {
            if bytes.len() > count {
                return Err(EIO);
            }
            buffer[..bytes.len()].copy_from_slice(bytes);
            Ok(bytes.len())
        }
        Reply::Input { uart, extent } => {
            if extent as usize > count {
                return Err(EIO);
            }
            console_read(uart, &mut buffer[..extent as usize])
        }
        _ => Err(EIO),
    }
}

/// A read of the file `fd` of the RAM service for more than one message, in one step of the
/// service (READ_FD_INTO): up to `proto_fs::READ_PORTION` bytes, the count. None for any other
/// descriptor, and when no cell of the buffer is to be had; the read then goes by messages.
#[inline(never)]
fn read_file_large(fd: u32, buffer: &mut [u8]) -> Option<Result<usize, c_int>> {
    // Only a file of the RAM service is held for it; the kind is looked at under the lock of the
    // files without a hold, so that the other descriptors are held once, by their own reads.
    let seen = shared::with_fd(fd, |files| files.target(fd).map_err(error));
    // A memfd of more than one message goes through windows of its parts at once (a smaller read
    // is answered in `shared::read_reply`); the lookup is the one this read makes anyway.
    if let Ok(posix_fs::Target::Pipe(id)) = seen
        && proto_pipe::memfd::is_memfd(id)
    {
        return Some(shared::held(fd, |transport, target| match target {
            posix_fs::Target::Pipe(id) if proto_pipe::memfd::is_memfd(id) => {
                memfd::read(transport, id, buffer, None)
            }
            _ => Err(EBADF),
        }));
    }
    if !seen.is_ok_and(|target| matches!(target, posix_fs::Target::Ram(_))) {
        return None;
    }
    let result =
        shared::held(fd, |transport, target| match target {
            posix_fs::Target::Ram(file) => Ok(filebuf::read(&transport, file.fd(), None, buffer)
                .map(|result| result.map_err(error))),
            _ => Ok(None),
        });
    match result {
        Ok(read) => read,
        Err(errno) => Some(Err(errno)),
    }
}

/// The counters of the parts of the large calls on `/data` (for the probes): parts through a cell,
/// parts by messages, calls cut short by a lapsed lease, parts run with no lease, parts sent
/// again after NO_WINDOW.
#[cfg(feature = "data")]
pub use datawin::{
    probe_ban_window as probe_data_ban_window, probe_cell_parts as probe_data_cell_parts,
    probe_free_cells as probe_data_free_cells, probe_inline_parts as probe_data_inline_parts,
    probe_lapsed as probe_data_lapsed, probe_last_send as probe_data_last_send,
    probe_leases_unrecorded as probe_data_leases_unrecorded,
    probe_live_calls as probe_data_live_calls,
    probe_releases_dropped as probe_data_releases_dropped, probe_unleased as probe_data_unleased,
    probe_why as probe_data_why, probe_window_mappings as probe_data_window_mappings,
    probe_window_ready as probe_data_window_ready,
    probe_window_retries as probe_data_window_retries,
};

/// A read of the file `fd` of the data volume for more than one message, in parts (`data::read`):
/// all the bytes asked unless the file ends. None for any other descriptor and for a directory.
#[inline(never)]
fn read_data_large(fd: u32, buffer: &mut [u8]) -> Option<Result<usize, c_int>> {
    // The kind is looked at under the lock of the files without a hold, so that the other
    // descriptors are held once, by their own reads.
    let data = shared::with_fd(fd, |files| files.target(fd).map_err(error))
        .is_ok_and(|target| matches!(target, posix_fs::Target::Data(d) if !d.directory));
    if !data {
        return None;
    }
    let result = shared::held(fd, |_, target| match target {
        posix_fs::Target::Data(d) if !d.directory => Ok(Some(data::read(d.handle, buffer))),
        _ => Ok(None),
    });
    match result {
        Ok(read) => read,
        Err(errno) => Some(Err(errno)),
    }
}

/// How many reads went through a cell of the buffer of the large reads (for the probes).
pub fn probe_file_reads() -> u64 {
    filebuf::probe_through()
}

/// The same for `pread` of the description `fd` of the RAM service at `offset`: the platform's
/// call, inside the hold of the descriptor, with the transport `held` gave it.
pub fn pread_file_large(
    transport: &posix_fs::Transport,
    fd: u32,
    offset: u64,
    out: &mut [u8],
) -> Option<Result<usize, FsError>> {
    if out.len() <= posix_request::MAX_READ {
        return None;
    }
    filebuf::read(transport, fd, Some(offset), out)
}

/// The console's branch of `read`, in its own frame: its buffers stay off
/// the stack of reads of files, which go on under the lock of the files.
#[inline(never)]
fn console_read(uart: Option<u64>, buffer: &mut [u8]) -> Result<usize, i32> {
    let extent = buffer.len();
    let input = rt::fs::Input::from_uart(uart.map(rt::abi::Handle));
    let uart = Handle::<Channel>::borrowed(uart.map(rt::abi::Handle).ok_or(EBADF)?);
    let mut bytes = [0; posix_request::MAX_READ];
    threads::cancel::console_wait();
    // A thread the layer did not attach has no channel of its
    // own: a plain read waits for input.
    // SAFETY: the block, when there is one, is this thread's.
    let attached = unsafe { posix_thread::block().as_ref() }
        .is_some_and(|b| b.channel.load(Ordering::Relaxed) != 0);
    if !attached {
        let length = input
            .read(&mut bytes[..extent])
            .map_err(|status| error(status.into()))?;
        buffer[..length].copy_from_slice(&bytes[..length]);
        return Ok(length);
    }
    // A read in two steps waits on the thread's own channel: a
    // signal or a request of cancellation ends it at once.
    let mut start = proto_wire::Writer::new();
    proto_uart::ReadRequest { max: extent as u32 }
        .write_start(&mut start)
        .map_err(|_| EINVAL)?;
    let mut raw = [0; posix_request::MAX_READ];
    let got = long::run_single(
        &uart,
        start.as_bytes(),
        |cancel, key, w| {
            let method = if cancel {
                proto_uart::Method::ReadCancel
            } else {
                proto_uart::Method::ReadTake
            };
            proto_uart::ReadKey { key }.write(method, w)
        },
        &mut raw[..extent],
    )?;
    let length = input.deliver(&raw[..got], &mut bytes[..extent]);
    buffer[..length].copy_from_slice(&bytes[..length]);
    Ok(length)
}

// Internal result only: never published as errno. Conversion runs after custody guards.
const FILE_SIZE_REFUSAL: i32 = 0x10000;

/// Publish the process-limit refusal after all fd/cleanup locks were released.
pub fn finish_file_size<T>(result: Result<T, i32>) -> Result<T, i32> {
    if result
        .as_ref()
        .is_err_and(|error| *error == FILE_SIZE_REFUSAL)
    {
        let _ = signals::raise(SIGXFSZ);
        Err(EFBIG)
    } else {
        result
    }
}

/// Writes `bytes`: to a file or the console at most the transport's
/// extent, to a pipe all of them unless a signal or O_NONBLOCK stops it
/// (pipes::write). EPIPE comes after SIGPIPE went to the calling thread,
/// and its handler ran ([write]). A point of cancellation.
pub fn write(number: c_int, bytes: &[u8]) -> Result<usize, c_int> {
    if fastnet::above_table(number) {
        return fastnet::write_cold(number, bytes);
    }
    let point = threads::cancel::Point::begin();
    let result = fd(number)
        .and_then(|fd| shared::number(Request::Write { fd, bytes }))
        .map(|n| n as usize);
    let result = finish_file_size(result);
    if result == Err(EPIPE) {
        let _ = signals::raise(SIGPIPE);
    }
    if result.is_ok_and(|n| n > 0) {
        point.end();
    } else {
        point.finish();
    }
    result
}

/// writev of a file of the data volume, the whole vector as one call of the layer (`data::writev`):
/// None when `number` names no such file (the caller goes its own way). The call is a point of
/// cancellation, runs in the hold of the descriptor as `write` does, and a limit on the size of a
/// file gives SIGXFSZ with EFBIG when no byte went.
///
/// # Safety
/// Each buffer with a length above 0 has a base readable for that length.
pub unsafe fn writev_data(number: c_int, iov: &[data::RawIov]) -> Option<Result<usize, c_int>> {
    data::data_target(number).filter(|d| !d.directory)?;
    let fd = fd(number).ok()?;
    let point = threads::cancel::Point::begin();
    let held = shared::held(fd, |_, target| match target {
        // SAFETY: the caller's promise.
        posix_fs::Target::Data(d) if !d.directory => {
            Ok(Some(unsafe { data::writev(d.handle, None, iov) }))
        }
        _ => Ok(None),
    });
    let result = match held {
        Ok(Some(result)) => result,
        Ok(None) => {
            // The descriptor changed its kind since it was looked at: the caller goes its way.
            point.finish();
            return None;
        }
        Err(errno) => Err(errno),
    };
    let result = finish_file_size(result);
    if result.is_ok_and(|n| n > 0) {
        point.end();
    } else {
        point.finish();
    }
    Some(result)
}

/// readv of a file of the data volume, as `writev_data` for a read: the bytes read into the
/// buffers in order, atomic against the other calls on the file.
///
/// # Safety
/// Each buffer with a length above 0 has a base writable for that length.
pub unsafe fn readv_data(number: c_int, iov: &[data::RawIov]) -> Option<Result<usize, c_int>> {
    data::data_target(number).filter(|d| !d.directory)?;
    let fd = fd(number).ok()?;
    let point = threads::cancel::Point::begin();
    let held = shared::held(fd, |_, target| match target {
        // SAFETY: the caller's promise.
        posix_fs::Target::Data(d) if !d.directory => {
            Ok(Some(unsafe { data::readv(d.handle, None, iov) }))
        }
        _ => Ok(None),
    });
    let result = match held {
        Ok(Some(result)) => result,
        Ok(None) => {
            // The descriptor changed its kind since it was looked at: the caller goes its way.
            point.finish();
            return None;
        }
        Err(errno) => Err(errno),
    };
    if result.is_ok_and(|n| n > 0) {
        point.end();
    } else {
        point.finish();
    }
    Some(result)
}

pub fn lseek(number: c_int, offset: i64, origin: c_int) -> Result<i64, c_int> {
    if fastnet::above_table(number) {
        return fastnet::lseek_cold(number);
    }
    let fd = fd(number)?;
    let origin = match origin {
        SEEK_SET => SeekFrom::Start,
        SEEK_CUR => SeekFrom::Current,
        SEEK_END => SeekFrom::End,
        SEEK_DATA => SeekFrom::Data,
        SEEK_HOLE => SeekFrom::Hole,
        _ => return Err(EINVAL),
    };
    shared::number(Request::Seek { fd, offset, origin }).map(|offset| offset as i64)
}

/// pipe2 ([P24-PIPE]): a new pipe of the pipe service, its read end and
/// its write end at the two lowest free descriptors, with O_NONBLOCK on
/// both descriptions and FD_CLOEXEC and FD_CLOFORK as `flags` say;
/// EINVAL for another flag, ENOSYS for a process without a session with
/// the pipe service, ENFILE and EMFILE past the service's limits or the
/// table's.
pub fn pipe2(flags: c_int) -> Result<[c_int; 2], c_int> {
    if flags & !(O_NONBLOCK | O_CLOEXEC | O_CLOFORK) != 0 {
        return Err(EINVAL);
    }
    let transport = shared::with_files(|files| {
        files.pipes().ok_or(ENOSYS)?;
        Ok(files.transport())
    })?;
    let (read, write) = pipes::create(transport, flags & O_NONBLOCK != 0)?;
    let inserted = shared::growing(|files| {
        files
            .insert_pipe(read, write, descriptor_flags(flags))
            .map_err(shared::page_error)
    });
    match inserted {
        Ok((read, write)) => Ok([read as c_int, write as c_int]),
        Err(errno) => {
            let _ = transport.release(Some(posix_fs::Target::Pipe(read)));
            let _ = transport.release(Some(posix_fs::Target::Pipe(write)));
            Err(errno)
        }
    }
}

/// eventfd: a new eventfd of the pipe service with the counter `initial` (reads and writes of 8
/// bytes, EFD_SEMAPHORE as `semaphore`), at the lowest free descriptor, with O_NONBLOCK on the
/// description and FD_CLOEXEC and FD_CLOFORK as `flags` say; EINVAL for another flag, ENOSYS for a
/// process without a session with the pipe service, ENFILE and EMFILE past the service's limits or
/// the table's.
pub fn eventfd(initial: u32, semaphore: bool, flags: c_int) -> Result<c_int, c_int> {
    if flags & !(O_NONBLOCK | O_CLOEXEC | O_CLOFORK) != 0 {
        return Err(EINVAL);
    }
    let transport = shared::with_files(|files| {
        files.pipes().ok_or(ENOSYS)?;
        Ok(files.transport())
    })?;
    let id = transport
        .event_create(initial, semaphore, flags & O_NONBLOCK != 0)
        .map_err(error)?;
    let inserted = shared::growing(|files| {
        files
            .insert(posix_fs::Target::Pipe(id), descriptor_flags(flags))
            .map(|fd| fd as c_int)
            .map_err(shared::page_error)
    });
    if inserted.is_err() {
        let _ = transport.release(Some(posix_fs::Target::Pipe(id)));
    }
    inserted
}

/// F_GETFL (`set` None) or F_SETFL of `number` when it names a pipe: its
/// flags, or 0 once set; None for a descriptor of another kind.
pub fn pipe_status_flags(number: c_int, set: Option<c_int>) -> Result<Option<c_int>, c_int> {
    shared::held(fd(number)?, |transport, target| match target {
        posix_fs::Target::Pipe(end) => match set {
            None => pipes::status_flags(transport, end).map(Some),
            Some(flags) => pipes::set_status_flags(transport, end, flags).map(|()| Some(0)),
        },
        posix_fs::Target::Fifo(target) => match set {
            None => pipes::status_flags_endpoint(transport, target.endpoint()).map(Some),
            Some(flags) => pipes::set_status_flags_endpoint(transport, target.endpoint(), flags)
                .map(|()| Some(0)),
        },
        posix_fs::Target::Tty(id) => match set {
            None => terminal::description(transport, id, proto_tty::Method::GetFlags, None)
                .map(|flags| Some(flags as c_int)),
            Some(flags) => terminal::description(
                transport,
                id,
                proto_tty::Method::SetFlags,
                Some(flags as u32),
            )
            .map(|_| Some(0)),
        },
        posix_fs::Target::Ram(_) | posix_fs::Target::Random(_) if set.is_none() => {
            let flags = transport.ram_open_flags(target).map_err(error)?;
            let append = if flags & proto_fs::APPEND != 0 {
                O_APPEND
            } else {
                0
            };
            Ok(Some((flags & 3) as c_int | append))
        }
        posix_fs::Target::Net(net) => net::status_flags(net.description, set).map(Some),
        posix_fs::Target::Timerfd(id) => timerfd::status_flags(id, set).map(Some),
        posix_fs::Target::Signalfd(id) => signalfd::status_flags(id, set).map(Some),
        #[cfg(feature = "window")]
        posix_fs::Target::Windows => window::status_flags(set).map(Some),
        // A file or directory of /proc, and a directory of the layer service, is read only.
        posix_fs::Target::Proc(_) | posix_fs::Target::Layer(_) => Ok(Some(0)),
        _ => Ok(None),
    })
}

pub fn dup(number: c_int) -> Result<c_int, c_int> {
    if fastnet::above_table(number) {
        return fastnet::dup_cold(number);
    }
    shared::number(Request::Dup { fd: fd(number)? }).map(|fd| fd as c_int)
}

pub fn dup2(source: c_int, target: c_int) -> Result<c_int, c_int> {
    if fastnet::above_table(source) || fastnet::above_table(target) {
        return fastnet::dup2_cold(source, target);
    }
    shared::number(Request::Dup2 {
        source: fd(source)?,
        target: fd(target)?,
    })
    .map(|fd| fd as c_int)
}

/// Replace a descriptor and capture its close flags in the same table transition.
pub fn dup3(source: c_int, target: c_int, flags: c_int) -> Result<c_int, c_int> {
    if fastnet::above_table(source) || fastnet::above_table(target) {
        return fastnet::dup2_cold(source, target);
    }
    shared::number(Request::Dup3 {
        source: fd(source)?,
        target: fd(target)?,
        flags: flags as u32,
    })
    .map(|fd| fd as c_int)
}

pub fn chdir(name: &[u8]) -> Result<(), c_int> {
    shared::unit(Request::Chdir { path: name })
}

/// The working directory into `buffer`, NUL-terminated: its length.
pub fn getcwd(buffer: &mut [u8]) -> Result<usize, c_int> {
    if buffer.is_empty() {
        return Err(EINVAL);
    }
    let mut message = [0; MESSAGE_MAX];
    let Reply::Bytes(path) = shared::dispatch(Request::Cwd, &mut message)? else {
        return Err(EIO);
    };
    if buffer.len() <= path.len() {
        return Err(ERANGE);
    }
    buffer[..path.len()].copy_from_slice(path);
    buffer[path.len()] = 0;
    Ok(path.len())
}

/// Ends the process with `status`; its threads and resources go with it.
pub fn exit(status: c_int) -> ! {
    fastnet::last_pass();
    rt::sys::process_exit((status & 255) as u64)
}

#[cfg(feature = "fifo-probe")]
pub fn fifo_waiting() -> bool {
    shared::with_files(|files| {
        Ok(files.open_tokens().any(|token| {
            files.open_snapshot(token).is_ok_and(|snapshot| {
                snapshot.recovery.is_some_and(|recovery| {
                    recovery.fifo_stage == 3 && recovery.fifo_ticket_generation != 0
                })
            })
        }))
    })
    .unwrap_or(false)
}

/// flock(2) on a file of the RAM file service: `operation` is LOCK_SH (1), LOCK_EX (2) or
/// LOCK_UN (8), with LOCK_NB (4) to refuse at once (EWOULDBLOCK, equal to EAGAIN). The lock
/// belongs to the open description and lives in a space that fcntl locks never meet. Files of
/// other services, terminals, pipes and sockets take no flock: ENOLCK.
pub fn file_flock(fd: c_int, operation: c_int) -> Result<c_int, c_int> {
    const LOCK_SH: c_int = 1;
    const LOCK_EX: c_int = 2;
    const LOCK_NB: c_int = 4;
    const LOCK_UN: c_int = 8;
    // The operation is checked before the descriptor, as Linux does.
    let kind = match operation & !LOCK_NB {
        LOCK_SH => proto_fs::LockKind::Read,
        LOCK_EX => proto_fs::LockKind::Write,
        LOCK_UN => proto_fs::LockKind::Unlock,
        _ => return Err(constants::EINVAL),
    };
    let fd = u32::try_from(fd).map_err(|_| constants::EBADF)?;
    let target = shared::with_fd(fd, |files| files.target(fd).map_err(error))?;
    if !matches!(target, posix_fs::Target::Ram(_)) {
        return Err(constants::ENOLCK);
    }
    let input = lock_fields::Input {
        command: proto_fs::LockCommand::SetFlock,
        kind,
        whence: 0,
        start: 0,
        length: 0,
        pid: 0,
    };
    // A request that may wait tries once as a nonblocking one: the lock that is free is taken in
    // one step of the service, and only a refusal goes to the wait.
    if operation & LOCK_NB == 0 && kind != proto_fs::LockKind::Unlock {
        let outcome = lock_call::operation(fd, input);
        // SAFETY: the command sets and never reads back, so no caller address is written.
        match unsafe { input.finish(core::ptr::null_mut(), outcome) } {
            Err(constants::EAGAIN) => {}
            done => return done,
        }
        lock_wait::operation(
            fd,
            lock_wait::Input {
                mode: proto_fs::WaitMode::Flock,
                kind,
                whence: 0,
                start: 0,
                length: 0,
                pid: 0,
            },
        )?;
        return Ok(0);
    }
    let outcome = lock_call::operation(fd, input);
    // SAFETY: the command sets and never reads back, so no caller address is written.
    unsafe { input.finish(core::ptr::null_mut(), outcome) }
}
