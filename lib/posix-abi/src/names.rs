// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The operations on names and metadata that start at a path: unlink, mkdir,
//! rename, link, symlink, readlink, chmod, chown, access and utimens, each as
//! one Change job (`crate::change`). This layer checks what it can without
//! the service (an empty path, the length of a path, the flags, the base of a
//! relative path, the virtual names of the terminal) and sends the rest.
//!
//! A relative path against the current directory goes as the string of that
//! directory, a slash and the raw bytes of the path: the service resolves
//! `..` and the links. A relative path against a descriptor goes with the
//! descriptor and the generation of its description.

use crate::change::{Request, run};
use crate::constants::*;
use core::ffi::c_int;
use posix_change::{Named, Refusal, mode_allows, virtual_refusal};
use posix_fs::layer::{PathCall, limit_retry};
use posix_fs::{FsError, Target, Transport};
use proto_fs::{Base, ChangeOp, RESULT_MAX};

pub const AT_FDCWD: c_int = -100;
pub const AT_SYMLINK_NOFOLLOW: c_int = 0x100;
pub const AT_REMOVEDIR: c_int = 0x200;
pub const AT_EACCESS: c_int = 0x200;
pub const AT_SYMLINK_FOLLOW: c_int = 0x400;
pub const AT_EMPTY_PATH: c_int = 0x1000;
/// The values of tv_nsec that stand for "now" and "leave it".
pub const UTIME_NOW: i64 = proto_fs::TIME_NOW as i64;
pub const UTIME_OMIT: i64 = proto_fs::TIME_OMIT as i64;

pub const MAX_PATH: usize = proto_fs::MAX_PATH;

/// A path ready for a request: where it starts and its bytes.
struct Placed {
    base: Base,
    bytes: [u8; MAX_PATH + 1],
    length: usize,
    trailing_slash: bool,
}

impl Placed {
    fn path(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
    /// The base for the node information the checks of the layer ask.
    fn start_fd(&self) -> Option<(u32, u64)> {
        match self.base {
            Base::Fd { fd, generation } => Some((fd, generation)),
            _ => None,
        }
    }
}

fn error(error: FsError) -> c_int {
    crate::error(error)
}

/// The base of a path that starts at the descriptor `dirfd`: a descriptor of
/// the file service. EBADF for a number that is closed, ENOTDIR for a
/// descriptor of another service (a pipe, a terminal, the console), which is
/// no directory.
pub(crate) fn descriptor_base(dirfd: c_int) -> Result<Base, c_int> {
    let fd = u32::try_from(dirfd).map_err(|_| EBADF)?;
    crate::shared::with_fd(fd, |files| match files.target(fd).map_err(error)? {
        target if target.ram_target().is_some() => {
            let target = target.ram_target().ok_or(ENOTDIR)?;
            Ok(Base::Fd {
                fd: target.fd(),
                generation: target.generation(),
            })
        }
        _ => Err(ENOTDIR),
    })
}

/// A path for a request. An empty path is ENOENT and never reaches the
/// service. An absolute path takes no base; a relative one starts at the
/// current directory (`AT_FDCWD`) or at `dirfd`. A path too long against the
/// current directory is ENAMETOOLONG.
fn place(dirfd: c_int, path: &[u8]) -> Result<Placed, c_int> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    if path.len() > MAX_PATH {
        return Err(ENAMETOOLONG);
    }
    let mut placed = Placed {
        base: Base::Absolute,
        bytes: [0; MAX_PATH + 1],
        length: 0,
        trailing_slash: path.last() == Some(&b'/'),
    };
    if path[0] == b'/' || dirfd == AT_FDCWD {
        placed.length = crate::shared::with_files(|files| {
            let resolved = files.resolve(path).map_err(error)?;
            let bytes = resolved.as_bytes();
            placed.bytes[..bytes.len()].copy_from_slice(bytes);
            Ok(bytes.len())
        })?;
        return Ok(placed);
    }
    placed.base = descriptor_base(dirfd)?;
    placed.bytes[..path.len()].copy_from_slice(path);
    placed.length = path.len();
    Ok(placed)
}

/// Whether the path names a virtual node of the terminal service. A path
/// with a slash in the end makes the answer ENOTDIR when `directory_error`.
fn virtual_leaf(
    transport: Transport,
    placed: &Placed,
    directory_error: bool,
) -> Result<Option<(u32, u32)>, c_int> {
    transport
        .terminal_leaf(
            placed.start_fd(),
            placed.path(),
            directory_error && placed.trailing_slash,
        )
        .map_err(error)
}

/// The errno of a refusal of the layer.
fn refused(refusal: Refusal) -> c_int {
    match refusal {
        Refusal::Exists => EEXIST,
        Refusal::Busy => EBUSY,
        Refusal::NotDirectory => ENOTDIR,
        Refusal::NotLink => EINVAL,
        Refusal::CrossDevice => EXDEV,
        Refusal::ReadOnly => EROFS,
        // The caller checks the metadata; no refusal of its own.
        Refusal::ByMetadata => EACCES,
    }
}

/// Checks the virtual names of the paths against the table of the layer
/// before any request. `first` and `second` are the placed paths.
fn check_virtual(
    op: Named,
    first: &Placed,
    second: Option<&Placed>,
    directory_error: bool,
) -> Result<(), c_int> {
    let transport = crate::shared::with_files(|files| Ok(files.transport()))?;
    let one = virtual_leaf(transport, first, directory_error)?.is_some();
    let two = match second {
        Some(second) => virtual_leaf(transport, second, false)?.is_some(),
        None => false,
    };
    match virtual_refusal(op, one, two) {
        Some(Refusal::ByMetadata) | None => Ok(()),
        Some(refusal) => Err(refused(refusal)),
    }
}

fn request<'a>(op: ChangeOp, placed: &'a Placed) -> Request<'a> {
    Request {
        op,
        flags: 0,
        base: placed.base,
        args: [0; 4],
        path: placed.path(),
        second: None,
    }
}

fn run_unit(request: &Request<'_>) -> Result<(), c_int> {
    run(request, &mut [0; RESULT_MAX]).map(|_| ())
}

/// Turns the internal code of a redirect that nobody followed into EXDEV, the answer of a call
/// that leaves the RAM file service for another file system.
fn leave<T>(result: Result<T, c_int>) -> Result<T, c_int> {
    match result {
        Err(crate::EREDIRECT) => Err(EXDEV),
        result => result,
    }
}

/// Runs the call `attempt` against the path (`dirfd`, `path`) and, when the RAM file service ends
/// its walk at the name another service owns (the call fails with `EREDIRECT`), against the path
/// that redirect names. The redirect is asked for after the failure, by a lookup of its own
/// (`Files::redirect_of`): the path comes back as the value of that call, so nothing is kept
/// between the two, and a signal handler that makes a call of its own in between disturbs
/// nothing. `follow` says whether the call follows a link at the end of its path, as its walk did.
///
/// A redirect counts at least once: the links the walks expanded and the extra redirects of one
/// call are at most `LINKS_MAX` (ELOOP past it). The walk that ends the call is not in the count:
/// it may expand `LINKS_MAX` links of its own, so the call may pass 32 and 32.
///
/// The dots of the new path go first, as for every path of the layer, so a path that leaves
/// `/data` by `..` is a path of the RAM file service. The only exit turns a redirect nobody
/// followed into EXDEV (`leave`): the code never reaches the caller.
fn follow_short<T>(
    dirfd: c_int,
    path: &[u8],
    follow: bool,
    mut attempt: impl FnMut(c_int, &[u8]) -> Result<T, c_int>,
) -> Result<T, c_int> {
    // The common case keeps no buffer of its own: only a redirect needs one.
    match attempt(dirfd, path) {
        Err(crate::EREDIRECT) => leave(follow_redirects(dirfd, path, follow, EIO, &mut attempt)),
        result => result,
    }
}

/// `follow_short` for a pathname of up to `PATHNAME_MAX` bytes: when the call ends in ENAMETOOLONG
/// the directory part of the pathname is resolved piece by piece to a canonical path of at most
/// `MAX_PATH` bytes (`follow_long`) and the call is made once more with it. A pathname the services
/// take costs one comparison on a result that is an error already.
pub(crate) fn follow_path<T>(
    dirfd: c_int,
    path: &[u8],
    follow: bool,
    attempt: impl FnMut(c_int, &[u8]) -> Result<T, c_int>,
) -> Result<T, c_int> {
    follow_path_as(dirfd, path, follow, false, attempt)
}

/// `follow_path` for a call that checks the search permission of the directories with the real IDs
/// (`access`): the walk of a long pathname checks them with the real IDs too when `real`.
pub(crate) fn follow_path_as<T>(
    dirfd: c_int,
    path: &[u8],
    follow: bool,
    real: bool,
    mut attempt: impl FnMut(c_int, &[u8]) -> Result<T, c_int>,
) -> Result<T, c_int> {
    match follow_short(dirfd, path, follow, &mut attempt) {
        Err(ENAMETOOLONG) if !cfg!(feature = "break-long-walk") => {
            follow_long(dirfd, path, follow, real, &mut attempt)
        }
        result => result,
    }
}

/// The path of the long pathname that the services take (see `posix_path::shorten`), and the call
/// on it. The pieces are asked by `directory_piece`, which is `follow_short`, so the walk never
/// enters itself and holds no lock between two pieces.
#[cold]
#[inline(never)]
fn follow_long<T>(
    dirfd: c_int,
    path: &[u8],
    follow: bool,
    real: bool,
    attempt: &mut impl FnMut(c_int, &[u8]) -> Result<T, c_int>,
) -> Result<T, c_int> {
    let mut short = [0u8; MAX_PATH + 1];
    let (length, at) = shorten_at(dirfd, path, &mut short, real)?;
    follow_short(at, &short[..length], follow, attempt)
}

/// The path that the services take for the pathname `path` against `dirfd` (`AT_FDCWD` for the
/// current directory): its length in `short` and the descriptor to use it with, `dirfd` for a
/// relative result (nothing of the pathname needed a walk) and `AT_FDCWD` for an absolute one.
/// For a descriptor the walk starts from the open directory itself: the first piece is asked of the
/// service relative to the descriptor.
#[cold]
#[inline(never)]
pub(crate) fn shorten_at(
    dirfd: c_int,
    path: &[u8],
    short: &mut [u8; MAX_PATH + 1],
    real: bool,
) -> Result<(usize, c_int), c_int> {
    let mut cwd = [0u8; MAX_PATH + 1];
    let start = if path.first() == Some(&b'/') {
        posix_path::Start::Directory(b"/")
    } else if dirfd == AT_FDCWD {
        let length = crate::shared::with_files(|files| {
            let cwd_now = files.cwd();
            cwd[..cwd_now.len()].copy_from_slice(cwd_now);
            Ok(cwd_now.len())
        })?;
        posix_path::Start::Directory(&cwd[..length])
    } else {
        // A closed number or a descriptor that is no directory of a file service is the answer of
        // the first request, as for a short path.
        posix_path::Start::Descriptor
    };
    let made = posix_path::shorten(
        start,
        path,
        &mut |text, out| directory_piece(dirfd, text, out, real),
        short,
    )?;
    Ok((made.length, if made.absolute { AT_FDCWD } else { dirfd }))
}

/// `shorten_at` against the current directory of the caller, for a path that starts there.
#[cold]
#[inline(never)]
pub(crate) fn shorten_path(
    dirfd: c_int,
    path: &[u8],
    short: &mut [u8; MAX_PATH + 1],
) -> Result<usize, c_int> {
    shorten_at(dirfd, path, short, false).map(|(length, _)| length)
}

/// `posix_path::shorten` against the services; `start` is the canonical directory a relative
/// pathname starts at.
#[cold]
#[inline(never)]
pub(crate) fn shorten_from(
    start: &[u8],
    path: &[u8],
    short: &mut [u8; MAX_PATH + 1],
) -> Result<usize, c_int> {
    posix_path::shorten(
        posix_path::Start::Directory(start),
        path,
        &mut |text, out| directory_piece(AT_FDCWD, text, out, false),
        short,
    )
    .map(|made| made.length)
}

/// The canonical path of a directory of /proc for the walk of a long pathname: the directories are
/// made by the layer and have no links, so the simplified path is the canonical one. None for a
/// path that is no part of /proc. `walked` says that the parts before the last are canonical, so
/// that /proc itself counts; else it does for a path that came from below it alone.
#[cfg(feature = "procfs")]
fn proc_directory(
    dirfd: c_int,
    path: &[u8],
    walked: bool,
    out: &mut [u8; MAX_PATH + 1],
) -> Option<Result<usize, c_int>> {
    let absolute = if path.first() == Some(&b'/') || dirfd == AT_FDCWD {
        crate::procfs::absolute(path)
    } else {
        crate::procfs::relative(dirfd, path)
    };
    let abs = absolute.filter(|a| a.is_under() || a.is_back_at_proc() || walked && a.is_proc())?;
    if abs.is_under() {
        match crate::procfs::stat(abs.bytes()) {
            Ok(info) if info.kind == 1 => {}
            Ok(_) => return Some(Err(ENOTDIR)),
            Err(error) => return Some(Err(error)),
        }
    }
    let bytes = abs.bytes();
    let length = if bytes.len() > 1 && bytes.ends_with(b"/") {
        bytes.len() - 1
    } else {
        bytes.len()
    };
    out[..length].copy_from_slice(&bytes[..length]);
    Some(Ok(length))
}

/// The canonical path of the directory `text` (an absolute canonical path with a piece added, or
/// the first piece, relative to `dirfd`), as the services answer it. With `real` the directories
/// of the text are also checked for search permission with the real IDs.
fn directory_piece(
    dirfd: c_int,
    text: &[u8],
    out: &mut [u8; MAX_PATH + 1],
    real: bool,
) -> Result<usize, c_int> {
    let at = if text.first() == Some(&b'/') {
        AT_FDCWD
    } else {
        dirfd
    };
    #[cfg(feature = "procfs")]
    if let Some(found) = proc_directory(at, text, true, out) {
        return found;
    }
    let length = follow_short(at, text, true, |at, text| {
        directory_path_once_at(at, text, out)
    })?;
    if real && !cfg!(feature = "break-long-real") {
        follow_short(at, text, true, |at, text| faccessat_once(at, text, 1, 0))?;
    }
    Ok(length)
}

/// The errno of a lookup of a redirect that failed: a signal ended it (EINTR), anything else is
/// an error of the service (EIO).
fn lookup_failure(status: proto_wire::Status) -> c_int {
    match status {
        proto_wire::Status::Kernel(rt::abi::Error::Interrupted) => EINTR,
        _ => EIO,
    }
}

#[inline(never)]
fn follow_redirects<T>(
    dirfd: c_int,
    path: &[u8],
    follow: bool,
    unresolved: c_int,
    attempt: &mut impl FnMut(c_int, &[u8]) -> Result<T, c_int>,
) -> Result<T, c_int> {
    let mut next = [0u8; MAX_PATH + 1];
    let mut length = 0;
    let mut used = 0u32;
    let mut redirected = false;
    // A lookup that finds no redirect where the call met one: the tree changed in between.
    let mut stale = false;
    loop {
        // Here the call has just failed with EREDIRECT on this path.
        let (at, now) = if redirected {
            (AT_FDCWD, &next[..length])
        } else {
            (dirfd, path)
        };
        let placed = place(at, now)?;
        let mut found = [0u8; MAX_PATH];
        let asked = crate::shared::with_files(|files| Ok(files.transport()))?
            .files()
            .redirect_of(placed.start_fd(), placed.path(), follow, &mut found)
            .map_err(lookup_failure)?;
        match asked {
            None => {
                // The call goes again on the same path once, and counts as a link.
                if core::mem::replace(&mut stale, true) {
                    return Err(unresolved);
                }
                used += 1;
            }
            Some(redirect) => {
                // A call with one path has the redirect of its first; the targets other than the
                // route by path are for the layers of the file system (step C3 routes them).
                if redirect.index != 0
                    || redirect.target != proto_fs::REDIRECT_BY_PATH
                    || redirect.length == 0
                {
                    return Err(EIO);
                }
                stale = false;
                // The link that caused the redirect is already in the count.
                used = used.saturating_add(redirect.links.max(1));
                if used > proto_fs::LINKS_MAX {
                    return Err(ELOOP);
                }
                let text = &found[..redirect.length];
                // A path below /proc goes as written: a `..` after a link in it goes up from
                // where the link leads (`Files::resolve` applies those of the directories of
                // processes).
                length = if text.starts_with(b"/proc/") {
                    next[..text.len()].copy_from_slice(text);
                    next[text.len()] = 0;
                    text.len()
                } else {
                    posix_path::simplify(text, &mut next)
                };
                redirected = true;
            }
        }
        if used > proto_fs::LINKS_MAX {
            return Err(ELOOP);
        }
        let (at, now) = if redirected {
            (AT_FDCWD, &next[..length])
        } else {
            (dirfd, path)
        };
        match attempt(at, now) {
            Err(crate::EREDIRECT) => {}
            result => return result,
        }
    }
}

pub fn unlinkat(dirfd: c_int, path: &[u8], flags: c_int) -> Result<(), c_int> {
    follow_path(dirfd, path, false, |dirfd, path| {
        unlinkat_once(dirfd, path, flags)
    })
}

pub fn mkdirat(dirfd: c_int, path: &[u8], mode: u32, umask: u32) -> Result<(), c_int> {
    follow_path(dirfd, path, false, |dirfd, path| {
        mkdirat_once(dirfd, path, mode, umask)
    })
}

pub fn mkfifoat(dirfd: c_int, path: &[u8], mode: u32, umask: u32) -> Result<(), c_int> {
    follow_path(dirfd, path, false, |dirfd, path| {
        mkfifoat_once(dirfd, path, mode, umask)
    })
}

pub fn mksockat(dirfd: c_int, path: &[u8], mode: u32, umask: u32) -> Result<(), c_int> {
    follow_path(dirfd, path, false, |dirfd, path| {
        mksockat_once(dirfd, path, mode, umask)
    })
}

/// The start of a path against a directory of a process of `/proc` that comes out of the nodes
/// under `/proc` (`procfs::leaving`): the absolute path, which `left` holds. Any other pair goes
/// as it is.
macro_rules! out_of_proc {
    ($dirfd:ident, $path:ident) => {
        #[cfg(feature = "procfs")]
        let left = crate::procfs::leaving($dirfd, $path);
        #[cfg(feature = "procfs")]
        let ($dirfd, $path) = match &left {
            Some(absolute) => (AT_FDCWD, absolute.as_bytes()),
            None => ($dirfd, $path),
        };
    };
}

/// The node under `/proc` that `path` names against `dirfd`.
#[cfg(feature = "procfs")]
fn proc_path(dirfd: c_int, path: &[u8]) -> Option<crate::procfs::Absolute> {
    if path.first() == Some(&b'/') || dirfd == AT_FDCWD {
        crate::procfs::absolute(path).filter(crate::procfs::Absolute::is_under)
    } else {
        crate::procfs::relative(dirfd, path)
    }
}

pub fn faccessat(dirfd: c_int, path: &[u8], mode: c_int, flags: c_int) -> Result<(), c_int> {
    out_of_proc!(dirfd, path);
    follow_path_as(dirfd, path, true, flags & AT_EACCESS == 0, |dirfd, path| {
        faccessat_once(dirfd, path, mode, flags)
    })
}

pub fn symlinkat(target: &[u8], new_dirfd: c_int, linkpath: &[u8]) -> Result<(), c_int> {
    // A long target makes no walk of the path of the link.
    if target.len() > MAX_PATH {
        return Err(ENAMETOOLONG);
    }
    follow_path(new_dirfd, linkpath, false, |dirfd, path| {
        symlinkat_once(target, dirfd, path)
    })
}

pub fn readlinkat(dirfd: c_int, path: &[u8], out: &mut [u8]) -> Result<usize, c_int> {
    out_of_proc!(dirfd, path);
    follow_path(dirfd, path, false, |dirfd, path| {
        readlinkat_once(dirfd, path, out)
    })
}

pub fn directory_path(path: &[u8], out: &mut [u8; MAX_PATH + 1]) -> Result<usize, c_int> {
    follow_path(AT_FDCWD, path, true, |_, path| {
        directory_path_once(path, out)
    })
}

pub fn realpath(path: &[u8], out: &mut [u8; MAX_PATH + 1]) -> Result<usize, c_int> {
    follow_path(AT_FDCWD, path, true, |_, path| realpath_once(path, out))
}

pub fn statvfs(path: &[u8]) -> Result<Statvfs, c_int> {
    follow_path(AT_FDCWD, path, true, |_, path| statvfs_once(path))
}

fn metadata(
    op: ChangeOp,
    named: Named,
    dirfd: c_int,
    path: &[u8],
    at_flags: c_int,
    args: [u64; 4],
) -> Result<(), c_int> {
    if path.is_empty() {
        return metadata_once(op, named, dirfd, path, at_flags, args);
    }
    follow_path(
        dirfd,
        path,
        at_flags & AT_SYMLINK_NOFOLLOW == 0,
        |dirfd, path| metadata_once(op, named, dirfd, path, at_flags, args),
    )
}

/// fstatat: the node information of a path, or with no path (or an empty
/// one and AT_EMPTY_PATH) of the descriptor itself. The last link is not
/// followed with AT_SYMLINK_NOFOLLOW, unless the path ends with a slash.
pub fn fstatat(
    dirfd: c_int,
    path: Option<&[u8]>,
    flags: c_int,
) -> Result<proto_fs::NodeInfo, c_int> {
    match path.filter(|path| !path.is_empty()) {
        Some(path) => {
            out_of_proc!(dirfd, path);
            let follow = flags & AT_SYMLINK_NOFOLLOW == 0 || path.last() == Some(&b'/');
            follow_path(dirfd, path, follow, |dirfd, path| {
                fstatat_once(dirfd, Some(path), flags)
            })
        }
        None => {
            // A descriptor of the network stack answers for itself; the check of the flags is
            // the same as below.
            if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) == 0 && crate::fastnet::is_fast(dirfd)
            {
                return crate::fastnet::stat(dirfd);
            }
            fstatat_once(dirfd, path, flags)
        }
    }
}

/// unlink and rmdir: `flags` is 0 or AT_REMOVEDIR.
fn unlinkat_once(dirfd: c_int, path: &[u8], flags: c_int) -> Result<(), c_int> {
    if flags & !AT_REMOVEDIR != 0 {
        return Err(EINVAL);
    }
    // A directory named by a dot leaf is refused before routing can simplify the path into the
    // name of a directory (`..` of a directory of /proc would be /proc itself).
    if flags & AT_REMOVEDIR != 0 {
        match path.rsplit(|&b| b == b'/').find(|part| !part.is_empty()) {
            Some(b".") => return Err(EINVAL),
            Some(b"..") => return Err(ENOTEMPTY),
            _ => {}
        }
    }
    if let Some(vol) = crate::data::route(dirfd, path)? {
        return crate::data::unlink(&vol, flags & AT_REMOVEDIR != 0);
    }
    if let Some(abs) = crate::layer::route(dirfd, path)? {
        return match crate::layer::unlink(&abs, flags & AT_REMOVEDIR != 0)? {
            crate::layer::Changed::Done => Ok(()),
            // A link led the path out of the layered root: the call goes on at its owner.
            crate::layer::Changed::Elsewhere(abs) => unlinkat_once(AT_FDCWD, abs.bytes(), flags),
        };
    }
    let placed = place(dirfd, path)?;
    let remove_directory = flags & AT_REMOVEDIR != 0;
    check_virtual(
        if remove_directory {
            Named::Rmdir
        } else {
            Named::Unlink
        },
        &placed,
        None,
        true,
    )?;
    let mut unlink = request(ChangeOp::Unlink, &placed);
    unlink.flags = if remove_directory {
        proto_fs::UNLINK_REMOVEDIR
    } else {
        0
    };
    run_unit(&unlink)
}

/// mkdir: the mode with the creation mask of the process.
fn mkdirat_once(dirfd: c_int, path: &[u8], mode: u32, umask: u32) -> Result<(), c_int> {
    if let Some(vol) = crate::data::route(dirfd, path)? {
        return crate::data::mkdir(&vol, mode, umask);
    }
    if let Some(abs) = crate::layer::route(dirfd, path)? {
        return match crate::layer::mkdir(&abs, mode & !umask)? {
            crate::layer::Changed::Done => Ok(()),
            crate::layer::Changed::Elsewhere(abs) => {
                mkdirat_once(AT_FDCWD, abs.bytes(), mode, umask)
            }
        };
    }
    let placed = place(dirfd, path)?;
    // A name of the terminal exists even with a slash after it.
    check_virtual(Named::Mkdir, &placed, None, false)?;
    let mut mkdir = request(ChangeOp::Mkdir, &placed);
    mkdir.args = [u64::from(mode & 0o7777), u64::from(umask & 0o777), 0, 0];
    run_unit(&mkdir)
}

/// Create a FIFO inode; its ring is allocated only by a later open.
fn mkfifoat_once(dirfd: c_int, path: &[u8], mode: u32, umask: u32) -> Result<(), c_int> {
    // The volume keeps files and directories alone, and so do the layers of the user.
    if crate::data::route(dirfd, path)?.is_some() || crate::layer::route(dirfd, path)?.is_some() {
        return Err(EPERM);
    }
    let placed = place(dirfd, path)?;
    check_virtual(Named::Mkdir, &placed, None, false)?;
    let mut create = request(ChangeOp::Mkfifo, &placed);
    create.args = [u64::from(mode & 0o7777), u64::from(umask & 0o777), 0, 0];
    run_unit(&create)
}

/// Create the node of kind socket that a bound socket of the pipe service
/// names; EEXIST for a name in use.
fn mksockat_once(dirfd: c_int, path: &[u8], mode: u32, umask: u32) -> Result<(), c_int> {
    if crate::data::route(dirfd, path)?.is_some() || crate::layer::route(dirfd, path)?.is_some() {
        return Err(EPERM);
    }
    let placed = place(dirfd, path)?;
    check_virtual(Named::Mkdir, &placed, None, false)?;
    let mut create = request(ChangeOp::Mksock, &placed);
    create.args = [u64::from(mode & 0o7777), u64::from(umask & 0o777), 0, 0];
    run_unit(&create)
}

/// access and faccessat: the real IDs, the effective with AT_EACCESS.
fn faccessat_once(dirfd: c_int, path: &[u8], mode: c_int, flags: c_int) -> Result<(), c_int> {
    if flags & !AT_EACCESS != 0 || !(0..=7).contains(&mode) {
        return Err(EINVAL);
    }
    let effective = flags & AT_EACCESS != 0;
    #[cfg(feature = "procfs")]
    if !cfg!(feature = "break-proc-access")
        && let Some(path) = proc_path(dirfd, path)
    {
        return crate::procfs::access(path.bytes(), mode, effective);
    }
    if let Some(vol) = crate::data::route(dirfd, path)? {
        return crate::data::access(&vol, mode, effective);
    }
    if let Some(abs) = crate::layer::route(dirfd, path)? {
        return crate::layer::access(&abs, mode, effective);
    }
    faccessat_ram(dirfd, path, mode, flags)
}

/// The calls sent again for a limit of the path jobs of a session of the RAM file service.
static LIMIT_RETRIES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// How many calls this process sent again for that limit (the probes read it).
pub fn limit_retries() -> u32 {
    LIMIT_RETRIES.load(core::sync::atomic::Ordering::Relaxed)
}

/// A call of a path to the RAM file service, sent again while the service refuses it for the limit of
/// the path jobs of the session (16 at once, `proto_fs::SESSION_PREPARATIONS`): the rule is
/// `posix_fs::layer::limit_retry` (a stat, an access and a readlink hold no description, so the
/// refusal is the moment's limit; an open keeps EMFILE). Every path call of these three to the file
/// service passes here, whether the path is plain or the layered root redirected it. The jobs that
/// fill the table are those of the program's own threads and end, so the wait has no window (Linux
/// blocks too), with pauses that double to 32 ms; a signal does not end it (stat has no EINTR). With
/// no refusal the cost is one call of the closure and one match: no clock is read.
fn ram_limit<T>(call: PathCall, mut f: impl FnMut() -> Result<T, c_int>) -> Result<T, c_int> {
    let mut pause_ns = 1_000_000i64;
    loop {
        match f() {
            Err(errno) if limit_retry(call, errno) && !cfg!(feature = "break-stat-limit-retry") => {
                LIMIT_RETRIES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                let _ = crate::threads::sleep::pause(pause_ns);
                pause_ns = (pause_ns * 2).min(32_000_000);
            }
            other => return other,
        }
    }
}

/// access of a path of the file service: the part of `faccessat_once` after the routes of the
/// other services (the layer service sends the paths of its lower set here).
pub(crate) fn faccessat_ram(
    dirfd: c_int,
    path: &[u8],
    mode: c_int,
    flags: c_int,
) -> Result<(), c_int> {
    ram_limit(PathCall::Access, || {
        faccessat_ram_once(dirfd, path, mode, flags)
    })
}

fn faccessat_ram_once(dirfd: c_int, path: &[u8], mode: c_int, flags: c_int) -> Result<(), c_int> {
    let effective = flags & AT_EACCESS != 0;
    let placed = place(dirfd, path)?;
    let transport = crate::shared::with_files(|files| Ok(files.transport()))?;
    if let Some((kind, number)) = virtual_leaf(transport, &placed, true)? {
        // A name the terminal service keeps: the answer is its metadata.
        let info = transport
            .terminal_leaf_information(kind, number)
            .map_err(error)?;
        let (uid, gid) = if effective {
            (crate::process::geteuid(), crate::process::getegid())
        } else {
            (crate::process::getuid(), crate::process::getgid())
        };
        return if mode_allows(
            info.permissions,
            info.kind == 1,
            info.uid,
            info.gid,
            uid,
            gid,
            mode as u32,
        ) {
            Ok(())
        } else {
            Err(EACCES)
        };
    }
    let mut access = request(ChangeOp::Access, &placed);
    access.flags = if effective {
        proto_fs::ACCESS_EFFECTIVE
    } else {
        0
    };
    access.args = [mode as u64, 0, 0, 0];
    run_unit(&access)
}

/// rename: `renameat2` without flags.
pub fn renameat(old_dirfd: c_int, old: &[u8], new_dirfd: c_int, new: &[u8]) -> Result<(), c_int> {
    match renameat_once(old_dirfd, old, new_dirfd, new) {
        Err(ENAMETOOLONG) => renameat_long(old_dirfd, old, new_dirfd, new),
        result => result,
    }
}

/// `renameat` with both names brought down to the path the services take: one request with both
/// whole paths, so the effect is as atomic as for short names.
#[cold]
#[inline(never)]
fn renameat_long(old_dirfd: c_int, old: &[u8], new_dirfd: c_int, new: &[u8]) -> Result<(), c_int> {
    let (mut first, mut second) = ([0u8; MAX_PATH + 1], [0u8; MAX_PATH + 1]);
    let (first_length, first_at) = shorten_at(old_dirfd, old, &mut first, false)?;
    let (second_length, second_at) = shorten_at(new_dirfd, new, &mut second, false)?;
    renameat_once(
        first_at,
        &first[..first_length],
        second_at,
        &second[..second_length],
    )
}

fn renameat_once(old_dirfd: c_int, old: &[u8], new_dirfd: c_int, new: &[u8]) -> Result<(), c_int> {
    for path in [old, new] {
        if path.is_empty() {
            return Err(ENOENT);
        }
        // Reject dot leaves before routing can simplify or redirect them.
        let leaf = path.rsplit(|&b| b == b'/').find(|part| !part.is_empty());
        if matches!(leaf, Some(b"." | b"..")) {
            return Err(EINVAL);
        }
    }
    // A name the routes cannot read: the pair would look like two file systems (EXDEV).
    if old.len() > MAX_PATH || new.len() > MAX_PATH {
        return Err(ENAMETOOLONG);
    }
    // Both names on the volume, or neither (EXDEV across the mount).
    if let Some((from, to)) = crate::data::pair(old_dirfd, old, new_dirfd, new)? {
        return crate::data::rename(&from, &to);
    }
    // Both names of the layered root, or neither: a name of the root and one of another service
    // are EXDEV.
    match (
        crate::layer::route(old_dirfd, old)?,
        crate::layer::route(new_dirfd, new)?,
    ) {
        (Some(from), Some(to)) => return crate::layer::rename(&from, &to),
        (Some(_), None) | (None, Some(_)) => return Err(EXDEV),
        (None, None) => {}
    }
    let first = place(old_dirfd, old)?;
    let second = place(new_dirfd, new)?;
    check_virtual(Named::Rename, &first, Some(&second), true)?;
    let mut rename = request(ChangeOp::Rename, &first);
    rename.second = Some((second.base, second.path()));
    leave(run_unit(&rename))
}

/// link and linkat: the new name is a link to the old name itself unless
/// AT_SYMLINK_FOLLOW says to follow a symbolic link at the old name.
pub fn linkat(
    old_dirfd: c_int,
    old: &[u8],
    new_dirfd: c_int,
    new: &[u8],
    flags: c_int,
) -> Result<(), c_int> {
    match linkat_once(old_dirfd, old, new_dirfd, new, flags) {
        Err(ENAMETOOLONG) => linkat_long(old_dirfd, old, new_dirfd, new, flags),
        result => result,
    }
}

/// `linkat` with both names brought down to the path the services take.
#[cold]
#[inline(never)]
fn linkat_long(
    old_dirfd: c_int,
    old: &[u8],
    new_dirfd: c_int,
    new: &[u8],
    flags: c_int,
) -> Result<(), c_int> {
    let (mut first, mut second) = ([0u8; MAX_PATH + 1], [0u8; MAX_PATH + 1]);
    let (first_length, first_at) = shorten_at(old_dirfd, old, &mut first, false)?;
    let (second_length, second_at) = shorten_at(new_dirfd, new, &mut second, false)?;
    linkat_once(
        first_at,
        &first[..first_length],
        second_at,
        &second[..second_length],
        flags,
    )
}

fn linkat_once(
    old_dirfd: c_int,
    old: &[u8],
    new_dirfd: c_int,
    new: &[u8],
    flags: c_int,
) -> Result<(), c_int> {
    if flags & !AT_SYMLINK_FOLLOW != 0 {
        return Err(EINVAL);
    }
    if old.len() > MAX_PATH || new.len() > MAX_PATH {
        return Err(ENAMETOOLONG);
    }
    let mut attempt = |at, path: &[u8]| link_pair(at, path, new_dirfd, new, flags);
    match attempt(old_dirfd, old) {
        // Retry only the source. A persistent redirect with no source
        // redirect belongs to the destination, which stays EXDEV.
        Err(crate::EREDIRECT) if flags & AT_SYMLINK_FOLLOW != 0 => {
            leave(follow_redirects(old_dirfd, old, true, EXDEV, &mut attempt))
        }
        result => leave(result),
    }
}

fn link_pair(
    old_dirfd: c_int,
    old: &[u8],
    new_dirfd: c_int,
    new: &[u8],
    flags: c_int,
) -> Result<(), c_int> {
    if let Some((from, _)) = crate::data::pair(old_dirfd, old, new_dirfd, new)? {
        return crate::data::link(&from);
    }
    match (
        crate::layer::route(old_dirfd, old)?,
        crate::layer::route(new_dirfd, new)?,
    ) {
        (Some(from), Some(to)) => return crate::layer::link(&from, &to),
        (Some(_), None) | (None, Some(_)) => return Err(EXDEV),
        (None, None) => {}
    }
    let first = place(old_dirfd, old)?;
    let second = place(new_dirfd, new)?;
    check_virtual(Named::Link, &first, Some(&second), true)?;
    let mut link = request(ChangeOp::Link, &first);
    link.flags = if flags & AT_SYMLINK_FOLLOW != 0 {
        proto_fs::LINK_FOLLOW
    } else {
        0
    };
    link.second = Some((second.base, second.path()));
    run_unit(&link)
}

/// symlink: `target` is stored as it is, up to 511 bytes, empty too.
fn symlinkat_once(target: &[u8], new_dirfd: c_int, linkpath: &[u8]) -> Result<(), c_int> {
    if target.len() > MAX_PATH {
        return Err(ENAMETOOLONG);
    }
    // The volume has no symbolic links.
    if crate::data::route(new_dirfd, linkpath)?.is_some() {
        return Err(EPERM);
    }
    if let Some(abs) = crate::layer::route(new_dirfd, linkpath)? {
        return match crate::layer::symlink(target, &abs)? {
            crate::layer::Changed::Done => Ok(()),
            crate::layer::Changed::Elsewhere(abs) => symlinkat_once(target, AT_FDCWD, abs.bytes()),
        };
    }
    let placed = place(new_dirfd, linkpath)?;
    check_virtual(Named::Symlink, &placed, None, false)?;
    let mut symlink = request(ChangeOp::Symlink, &placed);
    symlink.second = Some((Base::Absolute, target));
    run_unit(&symlink)
}

/// readlink: the contents of the link, cut to the size of `out`, without a
/// NUL. EINVAL for a buffer of no bytes and for a node that is no link.
fn readlinkat_once(dirfd: c_int, path: &[u8], out: &mut [u8]) -> Result<usize, c_int> {
    if out.is_empty() {
        return Err(EINVAL);
    }
    #[cfg(feature = "procfs")]
    if !cfg!(feature = "break-proc-access")
        && let Some(path) = proc_path(dirfd, path)
    {
        return crate::procfs::readlink(path.bytes());
    }
    // The volume has no links: a path that exists is no link.
    if let Some(vol) = crate::data::route(dirfd, path)? {
        return crate::data::stat(&vol).and(Err(EINVAL));
    }
    if let Some(abs) = crate::layer::route(dirfd, path)? {
        return crate::layer::readlink(&abs, out);
    }
    readlinkat_ram(dirfd, path, out)
}

/// readlink of a path of the file service (the part of `readlinkat_once` after the routes of the
/// other services).
pub(crate) fn readlinkat_ram(dirfd: c_int, path: &[u8], out: &mut [u8]) -> Result<usize, c_int> {
    ram_limit(PathCall::Readlink, || readlinkat_ram_once(dirfd, path, out))
}

fn readlinkat_ram_once(dirfd: c_int, path: &[u8], out: &mut [u8]) -> Result<usize, c_int> {
    let placed = place(dirfd, path)?;
    // A name of the terminal exists and is no link.
    check_virtual(Named::ReadLink, &placed, None, false)?;
    let mut read = request(ChangeOp::ReadLink, &placed);
    read.args = [out.len().min(RESULT_MAX) as u64, 0, 0, 0];
    let mut buffer = [0; RESULT_MAX];
    let outcome = run(&read, &mut buffer)?;
    let length = outcome.length.min(out.len());
    out[..length].copy_from_slice(&buffer[..length]);
    Ok(length)
}

/// What a metadata call names: a path, or with AT_EMPTY_PATH the object of a
/// descriptor. A descriptor of another service answers here: a pipe has no
/// such metadata (EINVAL), the terminal keeps its own (EROFS).
fn metadata_target(dirfd: c_int, path: &[u8], at_flags: c_int) -> Result<(Placed, bool), c_int> {
    if at_flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(EINVAL);
    }
    if !path.is_empty() {
        return Ok((place(dirfd, path)?, false));
    }
    if at_flags & AT_EMPTY_PATH == 0 {
        return Err(ENOENT);
    }
    let mut placed = Placed {
        base: Base::Absolute,
        bytes: [0; MAX_PATH + 1],
        length: 0,
        trailing_slash: false,
    };
    if dirfd == AT_FDCWD {
        // The current directory itself.
        placed.length = crate::shared::with_files(|files| {
            let cwd = files.cwd();
            placed.bytes[..cwd.len()].copy_from_slice(cwd);
            Ok(cwd.len())
        })?;
        return Ok((placed, true));
    }
    let fd = u32::try_from(dirfd).map_err(|_| EBADF)?;
    let target = crate::shared::with_fd(fd, |files| files.target(fd).map_err(error))?;
    match target {
        target if target.ram_target().is_some() => {
            let target = target.ram_target().ok_or(ENOTDIR)?;
            // A description the layered root opened is of a lower name: its attributes are not
            // the program's to change (EROFS). The RAM file service guards the paths; a
            // description has no path there, so the layer refuses it here.
            if !cfg!(feature = "break-layer-fd-guard")
                && posix_fs::layer::is_marked_ram(target.fd(), target.generation())
            {
                return Err(EROFS);
            }
            placed.base = Base::Fd {
                fd: target.fd(),
                generation: target.generation(),
            };
        }
        // The mode and the owner of a memfd are fixed (a departure from Linux, which changes them).
        Target::Pipe(id) if crate::memfd::is_memfd(id) => return Err(EPERM),
        Target::Pipe(_) => return Err(EINVAL),
        Target::Net(_) => return Err(ENOTDIR),
        _ => return Err(EROFS),
    }
    Ok((placed, true))
}

fn metadata_once(
    op: ChangeOp,
    named: Named,
    dirfd: c_int,
    path: &[u8],
    at_flags: c_int,
    args: [u64; 4],
) -> Result<(), c_int> {
    if at_flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(EINVAL);
    }
    // /proc is read only: a node of it that exists takes no change.
    #[cfg(feature = "procfs")]
    if !cfg!(feature = "break-proc-access")
        && !path.is_empty()
        && let Some(path) = proc_path(dirfd, path)
    {
        crate::procfs::stat(path.bytes())?;
        return Err(EROFS);
    }
    if (!path.is_empty() || at_flags & AT_EMPTY_PATH != 0)
        && crate::data::change(op, dirfd, path, args)?
    {
        return Ok(());
    }
    // A directory description of the layer service: its attributes are those of the path it kept.
    if path.is_empty()
        && at_flags & AT_EMPTY_PATH != 0
        && let Some(abs) = crate::layer::described(dirfd)?
    {
        return match crate::layer::attributes(op, &abs, true, args)? {
            crate::layer::Changed::Done => Ok(()),
            crate::layer::Changed::Elsewhere(abs) => metadata_once(
                op,
                named,
                AT_FDCWD,
                abs.bytes(),
                at_flags & !AT_EMPTY_PATH,
                args,
            ),
        };
    }
    if !path.is_empty()
        && let Some(abs) = crate::layer::route(dirfd, path)?
    {
        return match crate::layer::attributes(op, &abs, at_flags & AT_SYMLINK_NOFOLLOW == 0, args)?
        {
            crate::layer::Changed::Done => Ok(()),
            crate::layer::Changed::Elsewhere(abs) => {
                metadata_once(op, named, AT_FDCWD, abs.bytes(), at_flags, args)
            }
        };
    }
    let (placed, itself) = metadata_target(dirfd, path, at_flags)?;
    if !itself {
        check_virtual(named, &placed, None, true)?;
    }
    let mut change = request(op, &placed);
    change.flags = if at_flags & AT_SYMLINK_NOFOLLOW != 0 {
        proto_fs::NOFOLLOW
    } else {
        0
    };
    change.args = args;
    run_unit(&change)
}

/// chmod, fchmod (AT_EMPTY_PATH) and fchmodat.
pub fn fchmodat(dirfd: c_int, path: &[u8], mode: u32, flags: c_int) -> Result<(), c_int> {
    metadata(
        ChangeOp::Chmod,
        Named::Chmod,
        dirfd,
        path,
        flags,
        [u64::from(mode & 0o7777), 0, 0, 0],
    )
}

/// chown, lchown, fchown and fchownat: an ID of `u32::MAX` keeps the field.
pub fn fchownat(dirfd: c_int, path: &[u8], uid: u32, gid: u32, flags: c_int) -> Result<(), c_int> {
    metadata(
        ChangeOp::Chown,
        Named::Chown,
        dirfd,
        path,
        flags,
        [u64::from(uid), u64::from(gid), 0, 0],
    )
}

/// One time of utimensat: the seconds and the nanoseconds or a mark.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Time {
    pub seconds: i64,
    pub nanos: i64,
}

fn time_args(time: Time) -> Result<(u64, u64), c_int> {
    match time.nanos {
        UTIME_NOW | UTIME_OMIT => Ok((0, time.nanos as u64)),
        0..=999_999_999 => Ok((time.seconds as u64, time.nanos as u64)),
        _ => Err(EINVAL),
    }
}

/// utimensat and futimens (AT_EMPTY_PATH): no times is now for both.
pub fn utimensat(
    dirfd: c_int,
    path: &[u8],
    times: Option<[Time; 2]>,
    flags: c_int,
) -> Result<(), c_int> {
    let now = Time {
        seconds: 0,
        nanos: UTIME_NOW,
    };
    let [access, modify] = times.unwrap_or([now, now]);
    let (access_seconds, access_nanos) = time_args(access)?;
    let (modify_seconds, modify_nanos) = time_args(modify)?;
    metadata(
        ChangeOp::Times,
        Named::Times,
        dirfd,
        path,
        flags,
        [access_seconds, access_nanos, modify_seconds, modify_nanos],
    )
}

/// fstatat: the node information of a path, or with no path (or an empty
/// one and AT_EMPTY_PATH) of the descriptor itself. The last link is not
/// followed with AT_SYMLINK_NOFOLLOW, unless the path ends with a slash, which
/// names the directory the link leads to. Other flags are EINVAL, an empty
/// path without AT_EMPTY_PATH is ENOENT, a relative path against a descriptor
/// of another service is ENOTDIR.
fn fstatat_once(
    dirfd: c_int,
    path: Option<&[u8]>,
    flags: c_int,
) -> Result<proto_fs::NodeInfo, c_int> {
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(EINVAL);
    }
    let nonempty = path.filter(|path| !path.is_empty());
    if let Some(path) = nonempty {
        #[cfg(feature = "procfs")]
        if let Some(path) = proc_path(dirfd, path) {
            return crate::procfs::stat(path.bytes());
        }
        if let Some(vol) = crate::data::route(dirfd, path)? {
            return crate::data::stat(&vol);
        }
        if let Some(abs) = crate::layer::route(dirfd, path)? {
            return crate::layer::stat(&abs, flags & AT_SYMLINK_NOFOLLOW == 0);
        }
        return fstatat_ram(dirfd, path, flags);
    }
    if path.is_some() && flags & AT_EMPTY_PATH == 0 {
        return Err(ENOENT);
    }
    if dirfd == AT_FDCWD {
        // The current directory itself.
        return fstatat(dirfd, Some(b"."), flags & !AT_EMPTY_PATH);
    }
    if crate::fastnet::is_fast(dirfd) {
        return crate::fastnet::stat(dirfd);
    }
    let fd = u32::try_from(dirfd).map_err(|_| EBADF)?;
    crate::shared::held(fd, |transport, target| {
        crate::shared::descriptor_information(transport, target)
    })
}

/// The node information of a path of the file service: the part of `fstatat_once` after the routes
/// of the other services (the layer service sends the paths of its lower set here).
pub(crate) fn fstatat_ram(
    dirfd: c_int,
    path: &[u8],
    flags: c_int,
) -> Result<proto_fs::NodeInfo, c_int> {
    ram_limit(PathCall::Stat, || fstatat_ram_once(dirfd, path, flags))
}

fn fstatat_ram_once(dirfd: c_int, path: &[u8], flags: c_int) -> Result<proto_fs::NodeInfo, c_int> {
    let placed = place(dirfd, path)?;
    let transport = crate::shared::with_files(|files| Ok(files.transport()))?;
    if let Some((kind, number)) = transport
        .terminal_leaf(placed.start_fd(), placed.path(), placed.trailing_slash)
        .map_err(error)?
    {
        return transport
            .terminal_leaf_information(kind, number)
            .map_err(error);
    }
    let follow = flags & AT_SYMLINK_NOFOLLOW == 0 || placed.trailing_slash;
    let info = transport
        .files()
        .node_information_from(placed.start_fd(), placed.path(), follow)
        .map_err(|status| error(FsError::from(status)))?;
    if placed.trailing_slash && info.kind != 1 {
        return Err(ENOTDIR);
    }
    Ok(info)
}

/// The canonical path of the directory `path` names, against the current
/// directory: the service resolves the links, `.` and `..`, and checks that
/// the caller may search it. The path of a name of the terminal is ENOTDIR.
fn directory_path_once(path: &[u8], out: &mut [u8; MAX_PATH + 1]) -> Result<usize, c_int> {
    directory_path_once_at(AT_FDCWD, path, out)
}

/// `directory_path_once` for a path that starts at the directory of `dirfd`.
fn directory_path_once_at(
    dirfd: c_int,
    path: &[u8],
    out: &mut [u8; MAX_PATH + 1],
) -> Result<usize, c_int> {
    // The directories of /proc are made by the layer: no file service has them (`chdir`,
    // `fchdir`'s path and the file actions of a spawn come here).
    #[cfg(feature = "procfs")]
    if let Some(answer) = proc_directory(dirfd, path, false, out) {
        return answer;
    }
    if let Some(vol) = crate::data::route(dirfd, path)? {
        return crate::data::directory(&vol, out);
    }
    if let Some(abs) = crate::layer::route(dirfd, path)? {
        return crate::layer::directory(&abs, out);
    }
    directory_path_ram_at(dirfd, path, out)
}

/// The canonical path of a directory of the file service (the part of `directory_path_once` after
/// the routes of the other services).
#[cfg_attr(not(feature = "layer"), allow(dead_code))]
pub(crate) fn directory_path_ram(
    path: &[u8],
    out: &mut [u8; MAX_PATH + 1],
) -> Result<usize, c_int> {
    directory_path_ram_at(AT_FDCWD, path, out)
}

fn directory_path_ram_at(
    dirfd: c_int,
    path: &[u8],
    out: &mut [u8; MAX_PATH + 1],
) -> Result<usize, c_int> {
    let placed = place(dirfd, path)?;
    let transport = crate::shared::with_files(|files| Ok(files.transport()))?;
    if virtual_leaf(transport, &placed, false)?.is_some() {
        return Err(ENOTDIR);
    }
    path_query(
        &placed,
        proto_fs::PATH_REQUIRE_DIR | proto_fs::PATH_FOLLOW_LAST,
        out,
    )
}

/// The canonical path of the object of `target` (a directory of the file
/// service), or the errno: ENOTDIR for any other descriptor, EACCES without
/// the right to search the directory. The service names it by its path from
/// the root, without links, `.` and `..`.
pub fn descriptor_path(target: Target, out: &mut [u8; MAX_PATH + 1]) -> Result<usize, c_int> {
    if let Target::Data(data) = target {
        return crate::data::descriptor_path(data, out);
    }
    if let Target::Layer(layer) = target {
        return crate::layer::descriptor_path(layer, out);
    }
    // A directory of a process of `/proc`, which no service has.
    #[cfg(feature = "procfs")]
    if let Target::Proc(id) = target
        && !cfg!(feature = "break-proc-fchdir")
    {
        return crate::procfs::directory_path(id, out);
    }
    let base = match target {
        target if target.ram_target().is_some() => {
            let target = target.ram_target().ok_or(ENOTDIR)?;
            Base::Fd {
                fd: target.fd(),
                generation: target.generation(),
            }
        }
        _ => return Err(ENOTDIR),
    };
    let placed = Placed {
        base,
        bytes: [0; MAX_PATH + 1],
        length: 0,
        trailing_slash: false,
    };
    path_query(
        &placed,
        proto_fs::PATH_REQUIRE_DIR | proto_fs::PATH_FOLLOW_LAST,
        out,
    )
}

fn path_query(placed: &Placed, flags: u32, out: &mut [u8; MAX_PATH + 1]) -> Result<usize, c_int> {
    let mut query = request(ChangeOp::Path, placed);
    query.flags = flags;
    let mut buffer = [0; RESULT_MAX];
    let outcome = run(&query, &mut buffer)?;
    if outcome.length == 0 || outcome.length > MAX_PATH {
        return Err(EIO);
    }
    out[..outcome.length].copy_from_slice(&buffer[..outcome.length]);
    Ok(outcome.length)
}

/// fchdir: the current directory becomes the directory `fd` names.
pub fn fchdir(fd: c_int) -> Result<(), c_int> {
    let fd = u32::try_from(fd).map_err(|_| EBADF)?;
    crate::shared::held(fd, |_, target| {
        let mut canonical = [0; MAX_PATH + 1];
        let length = descriptor_path(target, &mut canonical)?;
        crate::shared::with_files(|files| files.set_cwd(&canonical[..length]).map_err(error))?;
        crate::data::sync_cwd(&canonical[..length])
    })
}

/// realpath: the canonical path of `path` against the current directory,
/// the last link followed, `.` and `..` gone: its length, and the bytes in
/// `out`. ENOENT for an empty path and for a name that does not exist,
/// ENOTDIR for a part that is no directory, ELOOP, EACCES. A name of the
/// terminal service is its directory's path and its name.
fn realpath_once(path: &[u8], out: &mut [u8; MAX_PATH + 1]) -> Result<usize, c_int> {
    #[cfg(feature = "procfs")]
    if !cfg!(feature = "break-proc-access")
        && let Some(path) = proc_path(AT_FDCWD, path)
    {
        return crate::procfs::realpath(path.bytes(), out);
    }
    if let Some(vol) = crate::data::route(AT_FDCWD, path)? {
        return crate::data::realpath(&vol, out);
    }
    if let Some(abs) = crate::layer::route(AT_FDCWD, path)? {
        return crate::layer::realpath(&abs, out);
    }
    realpath_ram(path, out)
}

/// The canonical path of a path of the file service (the part of `realpath_once` after the routes
/// of the other services).
pub(crate) fn realpath_ram(path: &[u8], out: &mut [u8; MAX_PATH + 1]) -> Result<usize, c_int> {
    let placed = place(AT_FDCWD, path)?;
    let transport = crate::shared::with_files(|files| Ok(files.transport()))?;
    // A slash after a name of the terminal makes ENOTDIR.
    if virtual_leaf(transport, &placed, true)?.is_none() {
        return path_query(&placed, proto_fs::PATH_FOLLOW_LAST, out);
    }
    let bytes = placed.path();
    let end = bytes
        .iter()
        .rposition(|&byte| byte != b'/')
        .map_or(0, |last| last + 1);
    let split = bytes[..end]
        .iter()
        .rposition(|&byte| byte == b'/')
        .unwrap_or(0);
    let leaf = &bytes[split + 1..end];
    let directory = Placed {
        base: Base::Absolute,
        bytes: {
            let mut copy = [0; MAX_PATH + 1];
            let head = &bytes[..split.max(1)];
            copy[..head.len()].copy_from_slice(head);
            copy
        },
        length: split.max(1),
        trailing_slash: false,
    };
    let length = path_query(
        &directory,
        proto_fs::PATH_REQUIRE_DIR | proto_fs::PATH_FOLLOW_LAST,
        out,
    )?;
    let slash = usize::from(out[length - 1] != b'/');
    if length + slash + leaf.len() > MAX_PATH {
        return Err(ENAMETOOLONG);
    }
    if slash == 1 {
        out[length] = b'/';
    }
    out[length + slash..length + slash + leaf.len()].copy_from_slice(leaf);
    Ok(length + slash + leaf.len())
}

/// The fields of statvfs in the order of relibc's struct: f_bsize, f_frsize,
/// f_blocks, f_bfree, f_bavail, f_files, f_ffree, f_favail, f_fsid, f_flag,
/// f_namemax.
pub type Statvfs = [u64; 11];

/// What a descriptor or a name of another service reports: no blocks, no
/// files. Both block units remain the system's 4096-byte page size.
const NO_FILESYSTEM: Statvfs = [4096, 4096, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn statvfs_words(request: &Request<'_>) -> Result<Statvfs, c_int> {
    let mut buffer = [0; RESULT_MAX];
    let outcome = run(request, &mut buffer)?;
    if outcome.length != proto_fs::STATVFS_BYTES {
        return Err(EIO);
    }
    let mut words = [0; 11];
    for (i, word) in words.iter_mut().enumerate() {
        let bytes: [u8; 8] = buffer[i * 8..i * 8 + 8].try_into().map_err(|_| EIO)?;
        *word = u64::from_le_bytes(bytes);
    }
    Ok(words)
}

/// statvfs: the file system of `path`. The right to search the directories
/// above it is all it needs: a file of mode 0 answers.
fn statvfs_once(path: &[u8]) -> Result<Statvfs, c_int> {
    #[cfg(feature = "procfs")]
    if let Some(found) = statvfs_proc(path) {
        return found;
    }
    if let Some(vol) = crate::data::route(AT_FDCWD, path)? {
        crate::data::stat(&vol)?;
        return crate::data::statvfs();
    }
    // A path of the layered root exists when the layer service says so; its changes go to the
    // layer of the user on the data volume, so the room is the volume's.
    if let Some(abs) = crate::layer::route(AT_FDCWD, path)? {
        // A link may lead out of the root (`/var/run` to `/run`): the system of the name the path
        // comes to answers.
        let mut canonical = [0; MAX_PATH + 1];
        let length = crate::layer::realpath(&abs, &mut canonical)?;
        let found = &canonical[..length];
        if posix_fs::layer::belongs(found) {
            return statvfs_layered();
        }
        #[cfg(feature = "procfs")]
        if let Some(answer) = statvfs_proc(found) {
            return answer;
        }
        return match crate::data::route(AT_FDCWD, found)? {
            Some(_) => crate::data::statvfs(),
            None => statvfs_ram(found),
        };
    }
    statvfs_ram(path)
}

/// /proc is no file system of the file service: it has no blocks. None for a path outside it.
#[cfg(feature = "procfs")]
fn statvfs_proc(path: &[u8]) -> Option<Result<Statvfs, c_int>> {
    let path = crate::procfs::absolute(path)?;
    if path.is_proc() {
        return Some(Ok(NO_FILESYSTEM));
    }
    path.is_under()
        .then(|| crate::procfs::stat(path.bytes()).map(|_| NO_FILESYSTEM))
}

/// The file system of the layered root: the figures of the data volume, which holds what is
/// written. A set-ID program of the root runs, so it has no flag.
fn statvfs_layered() -> Result<Statvfs, c_int> {
    // The deliberate break: the figures of the file service, which holds the lower set alone.
    if cfg!(feature = "break-layer-statvfs") {
        return statvfs_ram(b"/");
    }
    match crate::data::statvfs() {
        Ok(mut words) => {
            words[9] = 0;
            Ok(words)
        }
        // With no volume the layer service sends every name to the file service in memory.
        Err(_) if !crate::data::present() => statvfs_ram(b"/"),
        Err(errno) => Err(errno),
    }
}

/// The file system of a path of the file service.
fn statvfs_ram(path: &[u8]) -> Result<Statvfs, c_int> {
    let placed = place(AT_FDCWD, path)?;
    let transport = crate::shared::with_files(|files| Ok(files.transport()))?;
    if virtual_leaf(transport, &placed, true)?.is_some() {
        return Ok(NO_FILESYSTEM);
    }
    statvfs_words(&request(ChangeOp::StatVfs, &placed))
}

/// fstatvfs: the file system of the file `fd` names.
pub fn fstatvfs(fd: c_int) -> Result<Statvfs, c_int> {
    let fd = u32::try_from(fd).map_err(|_| EBADF)?;
    let target = crate::shared::with_fd(fd, |files| files.target(fd).map_err(error))?;
    let base = match target {
        // A file of the lower set that the layered root opened.
        Target::Ram(ram) if posix_fs::layer::is_marked_ram(ram.fd(), ram.generation()) => {
            return statvfs_layered();
        }
        target if target.ram_target().is_some() => {
            let target = target.ram_target().ok_or(ENOTDIR)?;
            Base::Fd {
                fd: target.fd(),
                generation: target.generation(),
            }
        }
        Target::Data(_) => return crate::data::statvfs(),
        Target::Layer(_) => return statvfs_layered(),
        _ => return Ok(NO_FILESYSTEM),
    };
    let placed = Placed {
        base,
        bytes: [0; MAX_PATH + 1],
        length: 0,
        trailing_slash: false,
    };
    statvfs_words(&request(ChangeOp::StatVfs, &placed))
}
