// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Files, directories and the process's identity for relibc's stafeto
//! platform: relibc's numbers and structures (its headers for Linux
//! AArch64: struct stat of asm-generic, dirent64, struct termios, struct
//! utsname, struct rlimit) on the layer's files (posix-fs).

use super::sockets::IoVec;
use super::{call, value};
use core::ffi::{c_char, c_int, c_ulong, c_void};
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicU32, Ordering};
use posix_abi::constants::{EBADF, EFAULT, EINVAL, ENOSYS, ESPIPE};
use posix_fs::{DescriptorFlags, FileKind, NodeInfo, SeekFrom, Target, Transport};

/// relibc's struct stat on AArch64 Linux (asm-generic/stat.h).
#[repr(C)]
pub struct LinuxStat {
    dev: u64,
    ino: u64,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    rdev: u64,
    pad1: u64,
    size: i64,
    blksize: i32,
    pad2: i32,
    blocks: i64,
    atime: [i64; 2],
    mtime: [i64; 2],
    ctime: [i64; 2],
    unused: [u32; 2],
}
const _: () = {
    assert!(size_of::<LinuxStat>() == 128);
    assert!(offset_of!(LinuxStat, mode) == 16);
    assert!(offset_of!(LinuxStat, nlink) == 20);
    assert!(offset_of!(LinuxStat, size) == 48);
    assert!(offset_of!(LinuxStat, blksize) == 56);
    assert!(offset_of!(LinuxStat, blocks) == 64);
    assert!(offset_of!(LinuxStat, atime) == 72);
    assert!(offset_of!(LinuxStat, ctime) == 104);
};

/// The file type bits of st_mode.
const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;
const S_IFCHR: u32 = 0o020_000;
const S_IFLNK: u32 = 0o120_000;
const S_IFIFO: u32 = 0o010_000;
const S_IFSOCK: u32 = 0o140_000;
/// Linux's dirent64 d_type.
const DT_FIFO: u8 = 1;
const DT_CHR: u8 = 2;
const DT_DIR: u8 = 4;
const DT_LNK: u8 = 10;
const DT_SOCK: u8 = 12;
const DT_REG: u8 = 8;

fn time(time: posix_fs::Timestamp) -> [i64; 2] {
    [time.seconds, i64::from(time.nanos)]
}

fn linux_stat(info: &NodeInfo) -> LinuxStat {
    let kind = match info.kind {
        1 => S_IFDIR,
        2 => S_IFREG,
        5 => S_IFLNK,
        posix_fs::FIFO => S_IFIFO,
        posix_fs::SOCKET => S_IFSOCK,
        posix_fs::ANON => 0,
        _ => S_IFCHR,
    };
    LinuxStat {
        dev: info.device,
        ino: info.inode,
        mode: kind | (info.permissions & 0o7777),
        nlink: info.links as u32,
        uid: info.uid,
        gid: info.gid,
        rdev: info.special_device,
        pad1: 0,
        size: info.size as i64,
        blksize: info.block_size as i32,
        pad2: 0,
        blocks: info.blocks as i64,
        atime: time(info.access_time),
        mtime: time(info.modify_time),
        ctime: time(info.change_time),
        unused: [0; 2],
    }
}

fn number(fd: c_int) -> Result<u32, c_int> {
    u32::try_from(fd).map_err(|_| EBADF)
}

/// The bytes of a C string, without its NUL.
///
/// # Safety
/// `path` is a live C string.
unsafe fn bytes<'a>(path: *const c_char) -> &'a [u8] {
    // SAFETY: the caller's promise.
    unsafe { core::ffi::CStr::from_ptr(path) }.to_bytes()
}

/// fstat (`path` null or empty with AT_EMPTY_PATH), stat, lstat
/// (AT_SYMLINK_NOFOLLOW) and fstatat of a path against a descriptor in
/// relibc's struct stat.
///
/// # Safety
/// `path` is null or a live C string; `out` is writable for a LinuxStat.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_fstatat(
    fd: c_int,
    path: *const c_char,
    out: *mut LinuxStat,
    flags: c_int,
) -> c_int {
    if out.is_null() {
        return -EFAULT;
    }
    // SAFETY: the caller's promise.
    let path = (!path.is_null()).then(|| unsafe { bytes(path) });
    let info = call(|| posix_abi::names::fstatat(fd, path, flags));
    match info {
        Ok(info) => {
            // SAFETY: the caller's promise.
            unsafe { out.write(linux_stat(&info)) };
            0
        }
        Err(errno) => -errno,
    }
}

/// Whether `fd` names a file or a directory of `/data`, from the table of
/// this process: no service is asked, so the answer waits for no lease. 0 for
/// any other number.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_fd_data(fd: c_int) -> c_int {
    let data = u32::try_from(fd).ok().and_then(|fd| {
        posix_abi::shared::with_fd(fd, |files| {
            Ok(matches!(files.target(fd), Ok(posix_fs::Target::Data(_))))
        })
        .ok()
    });
    // Deliberate breakage `break-fd-data-unknown`: no file is known.
    c_int::from(data == Some(true) && !cfg!(feature = "break-fd-data-unknown"))
}

/// The PID of the directory of a process `number` names, if it is one.
#[cfg(feature = "procfs")]
fn proc_directory(number: u32) -> Option<posix_abi::procfs::Dir> {
    posix_abi::shared::held(number, |_, target| match target {
        Target::Proc(id) => Ok(posix_abi::procfs::directory_of(id)),
        _ => Ok(None),
    })
    .ok()
    .flatten()
}

/// The records of a directory of the data volume from `position` (None: where the listing stands).
fn data_entries(
    data: posix_fs::DataTarget,
    out: &mut [u8],
    position: Option<u64>,
) -> Result<usize, c_int> {
    if !data.directory {
        return Err(posix_abi::error(posix_fs::FsError::NotDirectory));
    }
    posix_abi::data::entries(data.handle, out, position)
}

fn entries(files: Transport, fd: Target, out: &mut [u8], position: u64) -> Result<usize, c_int> {
    let error = posix_abi::error;
    if files.fstat(fd).map_err(error)?.kind != FileKind::Directory {
        return Err(posix_abi::error(posix_fs::FsError::NotDirectory));
    }
    let position = i64::try_from(position).map_err(|_| EINVAL)?;
    files.lseek(fd, position, SeekFrom::Start).map_err(error)?;
    posix_change::dirent::fill(
        out,
        |name| {
            let before = files.lseek(fd, 0, SeekFrom::Current).map_err(error)?;
            let Some(entry) = files.readdir(fd, name).map_err(error)? else {
                return Ok(None);
            };
            let after = files.lseek(fd, 0, SeekFrom::Current).map_err(error)?;
            let kind = match entry.kind {
                FileKind::Directory => DT_DIR,
                FileKind::Regular => DT_REG,
                FileKind::Character => DT_CHR,
                FileKind::Fifo => DT_FIFO,
                FileKind::Socket => DT_SOCK,
                FileKind::Symlink => DT_LNK,
            };
            Ok(Some(posix_change::dirent::Item {
                inode: entry.inode,
                kind,
                name_len: entry.name_len,
                before,
                after,
            }))
        },
        |offset| {
            // The next call takes this entry again.
            files
                .lseek(fd, offset, SeekFrom::Start)
                .map(|_| ())
                .map_err(error)
        },
    )
}

/// Linux dirent64 records of directory `fd` from `position` (the d_off of
/// the last record relibc took, a position of the descriptor): how many
/// bytes, 0 at the end.
///
/// # Safety
/// `buf` is writable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_getdents(
    fd: c_int,
    buf: *mut u8,
    len: usize,
    position: u64,
) -> isize {
    // SAFETY: the caller's promise.
    let out = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    let result = number(fd).and_then(|number| {
        // The directory of a process under /proc is a description of the
        // layer (procfs).
        #[cfg(feature = "procfs")]
        if let Some(dir) = proc_directory(number) {
            return posix_abi::procfs::entries(out, position, Some(dir));
        }
        // The directory /proc lists the live processes (procfs).
        #[cfg(feature = "procfs")]
        if let Ok(info) = posix_abi::names::fstatat(fd, None, 0) {
            // The directory of the CPUs lists the ones that are up.
            if posix_abi::cpus::is_directory(&info) {
                return posix_abi::cpus::entries(out, position);
            }
            if posix_abi::procfs::is_directory(&info) {
                return posix_abi::procfs::entries(out, position, None);
            }
        }
        posix_abi::shared::held(number, |transport, target| {
            // A directory of the data volume lists through its own batches.
            if let Target::Data(data) = target {
                return data_entries(data, out, Some(position));
            }
            // So does a directory of the layer service (a merged directory of the layered root).
            if let Target::Layer(layer) = target {
                return posix_abi::layer::entries(layer.handle, out, Some(position));
            }
            entries(transport, target, out, position)
        })
    });
    match result {
        Ok(used) => used as isize,
        Err(errno) => -(errno as isize),
    }
}

/// What a read or a write at an offset goes to: the descriptor of a number,
/// or the pin of a shared mapping, which has no number.
#[derive(Clone, Copy)]
pub(crate) enum Place {
    Fd(c_int),
    Pin(posix_fs::PinRef),
}

/// What pread and pwrite run on: a file of the RAM service, or a memfd.
enum AtTarget {
    Ram(posix_fs::RamTarget),
    Memfd(u32),
}

/// pread and pwrite: at `offset`, the description's own offset as it
/// was (READ_AT and WRITE_AT of the service), outside the lock.
fn at_offset(
    place: Place,
    offset: i64,
    run: impl FnOnce(Transport, AtTarget, u64) -> Result<usize, c_int>,
) -> isize {
    let body = |transport, target| {
        // A memfd has an offset to give: through a window of its parts.
        let at = if let Target::Pipe(id) = target
            && posix_abi::memfd::is_memfd(id)
        {
            AtTarget::Memfd(id)
        } else if let Target::Ram(fd) = target {
            AtTarget::Ram(fd)
        } else {
            // The console has no offset: ESPIPE.
            return Err(ESPIPE);
        };
        let offset = u64::try_from(offset).map_err(|_| EINVAL)?;
        run(transport, at, offset)
    };
    let result = match place {
        Place::Fd(fd) => number(fd).and_then(|fd| posix_abi::shared::held(fd, body)),
        Place::Pin(pin) => posix_abi::shared::held_pin(pin, body),
    };
    match posix_abi::finish_file_size(result) {
        Ok(count) => count as isize,
        Err(errno) => -(errno as isize),
    }
}

/// Whether the descriptor is a file of the file service or of the data volume (a read of it
/// returns all that is asked unless the file ends).
pub(crate) fn is_file(fd: c_int) -> bool {
    number(fd)
        .and_then(|number| {
            posix_abi::shared::held(number, |_, target| {
                Ok(matches!(target, Target::Ram(_) | Target::Data(_)))
            })
        })
        .unwrap_or(false)
}

/// # Safety
/// `buf` is writable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_pread(fd: c_int, buf: *mut u8, len: usize, offset: i64) -> isize {
    if posix_abi::fastnet::is_fast(fd) {
        return -(posix_abi::fastnet::unsupported(fd) as isize);
    }
    // SAFETY: the caller's promise.
    unsafe { read_at(Place::Fd(fd), buf, len, offset, true) }
}

/// pread of a file of the data volume: None for any other descriptor. All that is asked comes
/// unless the file ends, in steps of the service's largest read.
///
/// # Safety
/// `buf` is writable for `len` bytes.
unsafe fn data_pread(fd: c_int, buf: *mut u8, len: usize, offset: i64) -> Option<isize> {
    // The kind of the descriptor is looked at without a hold; the call runs in the hold.
    let data = posix_abi::data::data_target(fd)?;
    if data.directory {
        return Some(-(posix_abi::constants::EISDIR as isize));
    }
    let number = number(fd).ok()?;
    let Ok(start) = u64::try_from(offset) else {
        return Some(-(EINVAL as isize));
    };
    // SAFETY: the caller's promise.
    let out = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    let held = posix_abi::shared::held(number, |_, target| match target {
        Target::Data(data) if !data.directory => {
            let mut done = 0;
            while done < out.len() {
                match posix_abi::data::pread(data.handle, start + done as u64, &mut out[done..]) {
                    Ok(0) => break,
                    Ok(n) => done += n,
                    Err(errno) if done == 0 => return Err(errno),
                    Err(_) => break,
                }
            }
            Ok(Some(done))
        }
        _ => Ok(None),
    });
    match held {
        Ok(Some(done)) => Some(done as isize),
        Ok(None) => None,
        Err(errno) => Some(-(errno as isize)),
    }
}

/// Whether a read of a file that asked for `size` bytes and got `got` stopped at a full portion
/// or message before the end of the file: more is read after it.
pub(crate) fn full_portion(got: isize, size: usize) -> bool {
    size > posix_request::MAX_READ
        && got < size as isize
        && (got == posix_request::MAX_READ as isize || got == proto_fs::READ_PORTION as isize)
}

/// `buffered` lets the read go through the buffer of the large reads; the fill of a mapping
/// does not, so that a mapping never makes the buffer (its cost is for the reads of programs).
///
/// # Safety
/// `buf` is writable for `len` bytes.
pub(crate) unsafe fn read_at(
    place: Place,
    buf: *mut u8,
    len: usize,
    offset: i64,
    buffered: bool,
) -> isize {
    // A file of the data volume reads at the offset in the service's own steps (the fill of a
    // private mapping reads through here too).
    if let Place::Fd(fd) = place
        && let Some(result) = unsafe { data_pread(fd, buf, len, offset) }
    {
        return result;
    }
    // SAFETY: the caller's promise.
    let out = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    // A read of more than one message goes in portions of up to READ_PORTION bytes, one step of
    // the service each (through the buffer of the large reads), or by messages of MAX_READ
    // bytes when it has no cell; a longer read gets the rest after a full portion or message,
    // up to the end of the file.
    let mut done = 0;
    loop {
        let size = out.len() - done;
        let at = offset.saturating_add(done as i64);
        let rest = &mut out[done..];
        let got = at_offset(place, at, |files, target, at| {
            let target = match target {
                AtTarget::Ram(target) => target,
                AtTarget::Memfd(id) => return posix_abi::memfd::read(files, id, rest, Some(at)),
            };
            // A file that cannot change reads from the process's copy of it; the fill of a
            // mapping takes a copy that is there and makes none.
            let read = (|| {
                if let Some(read) = posix_abi::filecache::pread(&files, target, at, rest, buffered)
                {
                    return read;
                }
                posix_abi::filecache::note_service_read();
                let fd = target.fd();
                if buffered && let Some(read) = posix_abi::pread_file_large(&files, fd, at, rest) {
                    return read;
                }
                files.read_at(fd, at, rest)
            })();
            read.map_err(posix_abi::error)
        });
        if full_portion(got, size) {
            done += got as usize;
            continue;
        }
        return if got < 0 && done > 0 {
            done as isize
        } else if got < 0 {
            got
        } else {
            done as isize + got
        };
    }
}

/// # Safety
/// `buf` is readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_pwrite(
    fd: c_int,
    buf: *const u8,
    len: usize,
    offset: i64,
) -> isize {
    if posix_abi::fastnet::is_fast(fd) {
        return -(posix_abi::fastnet::unsupported(fd) as isize);
    }
    // A file of the data volume writes at the offset in the service's own steps.
    // SAFETY: the caller's promise.
    if let Some(result) = unsafe { data_pwrite(fd, buf, len, offset) } {
        return match posix_abi::finish_file_size(result) {
            Ok(count) => count,
            Err(errno) => -(errno as isize),
        };
    }
    // SAFETY: the caller's promise.
    unsafe { write_at(Place::Fd(fd), buf, len, offset) }
}

/// pwrite of a descriptor of the data volume: None for any other. The bytes written; after some
/// messages a failure is their sum, and the first alone is the error.
///
/// # Safety
/// `buf` is readable for `len` bytes.
unsafe fn data_pwrite(
    fd: c_int,
    buf: *const u8,
    len: usize,
    offset: i64,
) -> Option<Result<isize, c_int>> {
    // The kind of the descriptor is looked at without a hold; the call runs in the hold.
    posix_abi::data::data_target(fd)?;
    let number = number(fd).ok()?;
    let Ok(start) = u64::try_from(offset) else {
        return Some(Err(EINVAL));
    };
    // SAFETY: the caller's promise.
    let bytes = if len == 0 {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(buf, len) }
    };
    let held = posix_abi::shared::held(number, |_, target| match target {
        Target::Data(data) => Ok(Some(posix_abi::data::pwrite(data.handle, start, bytes))),
        _ => Ok(None),
    });
    match held {
        Ok(Some(result)) => Some(result.map(|n| n as isize)),
        Ok(None) => None,
        Err(errno) => Some(Err(errno)),
    }
}

const _: () = assert!(size_of::<IoVec>() == size_of::<posix_abi::data::RawIov>());

/// writev of a file of the data volume as one call of the layer (`posix_abi::writev_data`), which
/// relibc's writev asks first: the bytes written, a negated errno, or `isize::MIN` for any other
/// descriptor (relibc then writes the parts its own way). A short count is a lapsed lease; the
/// limit of the file size gives SIGXFSZ with EFBIG when no byte went.
///
/// # Safety
/// `iov` is `iovcnt` readable struct iovec whose parts are readable; relibc checked the count (1 to
/// IOV_MAX) and the sum of the lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_writev_data(fd: c_int, iov: *const IoVec, iovcnt: c_int) -> isize {
    if iov.is_null() || iovcnt < 1 {
        return isize::MIN;
    }
    // SAFETY: the caller's promise; IoVec and RawIov have one layout.
    let parts = unsafe {
        core::slice::from_raw_parts(iov.cast::<posix_abi::data::RawIov>(), iovcnt as usize)
    };
    // SAFETY: the caller's promise.
    let Some(result) = call(|| Ok(unsafe { posix_abi::writev_data(fd, parts) }))
        .ok()
        .flatten()
    else {
        return isize::MIN;
    };
    value(result.map(|n| n as i64)) as isize
}

/// readv of a file of the data volume as one call of the layer (`posix_abi::readv_data`), which
/// relibc's readv asks first: the bytes read into the parts in order (0 at the end of the file), a
/// negated errno, or `isize::MIN` for any other descriptor.
///
/// # Safety
/// `iov` is `iovcnt` readable struct iovec whose parts are writable; relibc checked the count (1 to
/// IOV_MAX) and the sum of the lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_readv_data(fd: c_int, iov: *const IoVec, iovcnt: c_int) -> isize {
    if iov.is_null() || iovcnt < 1 {
        return isize::MIN;
    }
    // SAFETY: the caller's promise; IoVec and RawIov have one layout.
    let parts = unsafe {
        core::slice::from_raw_parts(iov.cast::<posix_abi::data::RawIov>(), iovcnt as usize)
    };
    // SAFETY: the caller's promise.
    let Some(result) = call(|| Ok(unsafe { posix_abi::readv_data(fd, parts) }))
        .ok()
        .flatten()
    else {
        return isize::MIN;
    };
    value(result.map(|n| n as i64)) as isize
}

/// # Safety
/// `buf` is readable for `len` bytes.
pub(crate) unsafe fn write_at(place: Place, buf: *const u8, len: usize, offset: i64) -> isize {
    // SAFETY: the caller's promise.
    let bytes = unsafe { core::slice::from_raw_parts(buf, len) };
    // One message of the service holds MAX_WRITE less 8 bytes; the rest of a
    // longer write goes after it (a failure after a part is its count).
    let extent = proto_fs::MAX_WRITE - 8;
    let mut done = 0;
    loop {
        let rest = &bytes[done..];
        let at = offset.saturating_add(done as i64);
        let got = at_offset(place, at, |files, target, at| match target {
            AtTarget::Ram(target) => files
                .write_at(target.fd(), at, rest)
                .map_err(posix_abi::error),
            AtTarget::Memfd(id) => posix_abi::memfd::write(files, id, rest, Some(at)),
        });
        if got == extent as isize && rest.len() > extent {
            done += extent;
            continue;
        }
        return if got < 0 && done > 0 {
            done as isize
        } else if got < 0 {
            got
        } else {
            done as isize + got
        };
    }
}

/// # Safety
/// `buf` is writable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_getcwd(buf: *mut u8, len: usize) -> c_int {
    if len == 0 {
        return -EINVAL;
    }
    if buf.is_null() {
        return -EFAULT;
    }
    // SAFETY: the caller's promise.
    let buffer = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    value(call(|| posix_abi::getcwd(buffer)).map(|_| 0)) as c_int
}

/// # Safety
/// `path` is a live C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_chdir(path: *const c_char) -> c_int {
    // SAFETY: the caller's promise.
    let name = match unsafe { posix_abi::path(path) } {
        Ok(name) => name,
        Err(errno) => return -errno,
    };
    value(call(|| posix_abi::chdir(name)).map(|()| 0)) as c_int
}

#[unsafe(no_mangle)]
pub extern "C" fn stafeto_dup(fd: c_int) -> c_int {
    value(call(|| posix_abi::dup(fd)).map(i64::from)) as c_int
}

#[unsafe(no_mangle)]
pub extern "C" fn stafeto_dup2(fd: c_int, target: c_int) -> c_int {
    value(call(|| posix_abi::dup2(fd, target)).map(i64::from)) as c_int
}

/// relibc's fcntl commands (Linux's).
const F_DUPFD: c_int = 0;
const F_GETFD: c_int = 1;
const F_SETFD: c_int = 2;
const F_GETFL: c_int = 3;
const F_SETFL: c_int = 4;
/// The owner of a socket's signals (relibc's values, Linux's).
const F_SETOWN: c_int = 8;
const F_GETOWN: c_int = 9;
const O_NONBLOCK: c_int = 0o4000;
/// The status flags F_SETFL cannot take yet (Linux's O_APPEND, O_NONBLOCK)
/// but on a pipe, whose O_NONBLOCK it sets.
const UNSUPPORTED_STATUS: u64 = 0o2000 | 0o4000;
const F_DUPFD_CLOEXEC: c_int = 1030;
/// relibc's F_DUPFD_CLOFORK of stafeto (POSIX 2024; Linux has none).
const F_DUPFD_CLOFORK: c_int = 1100;
/// The layer's own command for relibc: F_DUPFD with close-on-exec and close-on-fork both set in
/// the step that makes the copy, so no `fork` or spawn of another thread sees it without them.
const F_DUPFD_PRIVATE: c_int = 1101;
/// relibc's FD_CLOEXEC (its fcntl.h): Linux's and musl's 1.
const FD_CLOEXEC: c_int = 1;
/// relibc's FD_CLOFORK of stafeto (POSIX 2024; Linux has none).
const FD_CLOFORK: c_int = 0x100_0000;
/// Access modes for F_GETFL.
const O_RDONLY: c_int = 0;
const O_WRONLY: c_int = 1;
const O_RDWR: c_int = 2;

/// flock(2): `operation` is LOCK_SH (1), LOCK_EX (2) or LOCK_UN (8), with LOCK_NB (4). The lock
/// belongs to the open description of a file of the RAM file service; ENOLCK elsewhere.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_flock(fd: c_int, operation: c_int) -> c_int {
    value(call(|| posix_abi::file_flock(fd, operation)).map(i64::from)) as c_int
}

/// fcntl: F_DUPFD, F_DUPFD_CLOEXEC and F_DUPFD_CLOFORK (the lowest free
/// number from the argument), F_GETFD and F_SETFD (close-on-exec and
/// close-on-fork), F_GETFL (the access
/// mode by the descriptor's kind: the console's input reads, its output
/// writes, a file of the service reads and writes as the service allows,
/// an end of a pipe reads or writes with its O_NONBLOCK),
/// F_SETFL with no flag to change (0; O_APPEND and O_NONBLOCK are
/// EINVAL) and O_NONBLOCK of a pipe's end (O_APPEND ignored there); EINVAL
/// for the rest.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_fcntl(fd: c_int, command: c_int, argument: u64) -> c_int {
    if posix_abi::fastnet::is_fast(fd) {
        return posix_abi::fastnet::fcntl(fd, command, argument).unwrap_or_else(|errno| -errno);
    }
    if matches!(command, 5 | 6 | 7 | 36 | 37 | 38) {
        return call(|| {
            // SAFETY: relibc passes the flock address for these commands.
            unsafe { posix_abi::file_lock(fd, command, argument as *mut u8) }
        })
        .unwrap_or_else(|errno| -errno);
    }
    // The status flags of a file of the data volume are its description's, in the service.
    if command == F_GETFL || command == F_SETFL {
        let set = (command == F_SETFL).then_some(argument as c_int);
        match call(|| posix_abi::data::status_flags(fd, set)) {
            Ok(Some(flags)) => return flags,
            Ok(None) => {}
            Err(errno) => return -errno,
        }
    }
    // A pipe's status flags are its description's, in the pipe service:
    // the request goes outside the lock of the files.
    if command == F_GETFL || command == F_SETFL {
        let set = (command == F_SETFL).then_some(argument as c_int);
        match call(|| posix_abi::pipe_status_flags(fd, set)) {
            Ok(Some(flags)) => return flags,
            Ok(None) => {}
            Err(errno) => return -errno,
        }
    }
    // The seals of a memfd (the pipe service keeps them).
    if command == posix_abi::memfd::F_ADD_SEALS || command == posix_abi::memfd::F_GET_SEALS {
        return call(|| posix_abi::memfd::seals(fd, command, argument)).unwrap_or_else(|e| -e);
    }
    // The owner of a socket's signals, kept and never signalled
    // (posix_abi::owners).
    if command == F_SETOWN || command == F_GETOWN {
        let change = if command == F_SETOWN {
            posix_abi::owners::Change::SetOwner(argument as c_int)
        } else {
            posix_abi::owners::Change::GetOwner
        };
        return call(|| posix_abi::owners::change(fd, change, EINVAL))
            .unwrap_or_else(|errno| -errno);
    }
    // A copy at the lowest free number from the argument may need a page of
    // the table of descriptors: the call grows the table and asks again.
    if matches!(
        command,
        F_DUPFD | F_DUPFD_CLOEXEC | F_DUPFD_CLOFORK | F_DUPFD_PRIVATE
    ) {
        let made = call(|| {
            let minimum = u32::try_from(argument).map_err(|_| EINVAL)?;
            let flags = DescriptorFlags {
                close_on_exec: matches!(command, F_DUPFD_CLOEXEC | F_DUPFD_PRIVATE),
                close_on_fork: matches!(command, F_DUPFD_CLOFORK | F_DUPFD_PRIVATE),
            };
            number(fd).and_then(|fd| {
                posix_abi::shared::growing_in(&[fd], |files| {
                    files
                        .dup_from(fd, minimum, flags)
                        .map(|new| new as c_int)
                        .map_err(posix_abi::shared::page_error)
                })
            })
        });
        return made.unwrap_or_else(|errno| -errno);
    }
    let result = call(|| {
        number(fd).and_then(|fd| {
            posix_abi::shared::with_fd(fd, |files| {
                let error = posix_abi::error;
                match command {
                    F_GETFD => {
                        let flags = files.descriptor_flags(fd).map_err(error)?;
                        let exec = if flags.close_on_exec { FD_CLOEXEC } else { 0 };
                        let fork = if flags.close_on_fork { FD_CLOFORK } else { 0 };
                        Ok(exec | fork)
                    }
                    F_SETFD => {
                        let mut flags = files.descriptor_flags(fd).map_err(error)?;
                        flags.close_on_exec = argument as c_int & FD_CLOEXEC != 0;
                        flags.close_on_fork = argument as c_int & FD_CLOFORK != 0;
                        files.set_descriptor_flags(fd, flags).map_err(error)?;
                        Ok(0)
                    }
                    F_GETFL => {
                        files.descriptor_flags(fd).map_err(error)?;
                        Ok(if files.console_input(fd).map_err(error)? {
                            O_RDONLY
                        } else if files.console_route(fd).map_err(error)?.is_some() {
                            O_WRONLY
                        } else {
                            O_RDWR
                        })
                    }
                    F_SETFL => {
                        files.descriptor_flags(fd).map_err(error)?;
                        if argument & UNSUPPORTED_STATUS != 0 {
                            return Err(EINVAL);
                        }
                        Ok(0)
                    }
                    _ => Err(EINVAL),
                }
            })
        })
    });
    result.unwrap_or_else(|errno| -errno)
}

/// relibc's struct termios (Linux): four flag words, the line, 32 control
/// characters, two speeds.
#[repr(C)]
struct Termios {
    iflag: u32,
    oflag: u32,
    cflag: u32,
    lflag: u32,
    line: u8,
    cc: [u8; 32],
    ispeed: u32,
    ospeed: u32,
}
const _: () = {
    assert!(size_of::<Termios>() == 60);
    assert!(offset_of!(Termios, line) == 16);
    assert!(offset_of!(Termios, cc) == 17);
    assert!(offset_of!(Termios, ispeed) == 52);
    assert!(offset_of!(Termios, ospeed) == 56);
    // The service's settings are this less the line, which no POSIX
    // interface names (proto_tty asserts the numbers of the flags and the
    // control characters, and relibc asserts them on its side).
    assert!(proto_tty::NCCS == 32 && proto_tty::TERMIOS_LEN == 56);
};

impl Termios {
    fn of(t: &proto_tty::Termios) -> Termios {
        Termios {
            iflag: t.iflag,
            oflag: t.oflag,
            cflag: t.cflag,
            lflag: t.lflag,
            line: 0,
            cc: t.cc,
            ispeed: t.ispeed,
            ospeed: t.ospeed,
        }
    }

    fn settings(&self) -> proto_tty::Termios {
        proto_tty::Termios {
            iflag: self.iflag,
            oflag: self.oflag,
            cflag: self.cflag,
            lflag: self.lflag,
            cc: self.cc,
            ispeed: self.ispeed,
            ospeed: self.ospeed,
        }
    }
}

/// The ioctl requests of Linux that relibc's termios functions send
/// (sys/ioctl.h): TCSETS + 1 and + 2 are the waiting and the flushing
/// forms.
const TCGETS: c_ulong = 0x5401;
const TCSETS: c_ulong = 0x5402;
const TCSETSW: c_ulong = 0x5403;
const TCSETSF: c_ulong = 0x5404;
const TCSBRK: c_ulong = 0x5409;
const TCXONC: c_ulong = 0x540A;
const TCFLSH: c_ulong = 0x540B;
const FIONBIO: c_ulong = 0x5421;
const FIOASYNC: c_ulong = 0x5452;
/// FIONREAD and SIOCINQ.
const FIONREAD: c_ulong = 0x541B;
const TIOCSCTTY: c_ulong = 0x540E;
const TIOCNOTTY: c_ulong = 0x5422;
const TIOCGWINSZ: c_ulong = 0x5413;
const TIOCSWINSZ: c_ulong = 0x5414;
const TIOCGPTN: c_ulong = 0x80045430;
const TIOCSPTLCK: c_ulong = 0x40045431;
const TIOCGPGRP: c_ulong = 0x540F;
const TIOCSPGRP: c_ulong = 0x5410;
const TIOCGSID: c_ulong = 0x5429;
const _: () = assert!(TCSETSW - TCSETS == proto_tty::DRAIN as c_ulong);
const _: () = assert!(TCSETSF - TCSETS == proto_tty::FLUSH as c_ulong);
const ENOTTY: c_int = 25;

/// An ioctl on terminal `terminal` of the terminal service: tcgetattr and
/// tcsetattr (TCGETS, TCSETS, TCSETSW, TCSETSF), tcflush (TCFLSH, the
/// queue in `argument`), tcflow (TCXONC, the action there), tcdrain
/// (TCSBRK with an argument) and tcsendbreak (TCSBRK with 0: the
/// console has no line to hold at zero, so it takes none and succeeds).
/// The service checks the queue and the action (EINVAL).
fn terminal_ioctl(
    transport: Transport,
    terminal: u32,
    request: c_ulong,
    argument: *mut c_void,
) -> Result<c_int, c_int> {
    use posix_abi::terminal;
    let word = argument as usize;
    match request {
        TCSETS | TCSETSW | TCSETSF => {
            if argument.is_null() {
                return Err(EFAULT);
            }
            // SAFETY: the caller's promise: readable for a struct termios.
            let settings = unsafe { argument.cast::<Termios>().read() }.settings();
            terminal::set_attr(transport, terminal, (request - TCSETS) as u32, settings)?;
            Ok(0)
        }
        TIOCGWINSZ => {
            if argument.is_null() {
                return Err(EFAULT);
            }
            let size = terminal::get_winsize(transport, terminal)?;
            // SAFETY: the caller supplies a writable Linux winsize (8 bytes).
            unsafe { argument.cast::<proto_tty::Winsize>().write(size) };
            Ok(0)
        }
        TIOCSWINSZ => {
            if argument.is_null() {
                return Err(EFAULT);
            }
            // SAFETY: the caller supplies a readable Linux winsize (8 bytes).
            let size = unsafe { argument.cast::<proto_tty::Winsize>().read() };
            terminal::set_winsize(transport, terminal, size)?;
            Ok(0)
        }
        TCFLSH => {
            let queue = u32::try_from(word).map_err(|_| EINVAL)?;
            terminal::control(transport, terminal, proto_tty::Method::FlushQueues, queue)?;
            Ok(0)
        }
        TCXONC => {
            let action = u32::try_from(word).map_err(|_| EINVAL)?;
            terminal::control(transport, terminal, proto_tty::Method::Flow, action)?;
            Ok(0)
        }
        TCSBRK if word != 0 => terminal::drain(transport, terminal).map(|()| 0),
        TCSBRK => Ok(0),
        // The controlling terminal (5f, T3): tcsetpgrp, tcgetpgrp,
        // tcgetsid, TIOCSCTTY.
        TIOCSPGRP => {
            if argument.is_null() {
                return Err(EFAULT);
            }
            // SAFETY: the caller's promise: readable for a pid_t.
            let group = unsafe { argument.cast::<i32>().read() };
            let group = u32::try_from(group).map_err(|_| EINVAL)?;
            let method = proto_tty::Method::SetPgrp;
            terminal::job(transport, terminal, method, Some(group)).map(|_| 0)
        }
        TIOCGPGRP | TIOCGSID => {
            if argument.is_null() {
                return Err(EFAULT);
            }
            let method = if request == TIOCGPGRP {
                proto_tty::Method::GetPgrp
            } else {
                proto_tty::Method::GetSid
            };
            let number = terminal::job(transport, terminal, method, None)?;
            // SAFETY: the caller's promise: writable for a pid_t.
            unsafe { argument.cast::<i32>().write(number as i32) };
            Ok(0)
        }
        TIOCGPTN => {
            if argument.is_null() {
                return Err(EFAULT);
            }
            let value =
                terminal::description(transport, terminal, proto_tty::Method::Number, None)?;
            // SAFETY: the caller supplies writable storage for the number.
            unsafe { argument.cast::<u32>().write(value) };
            Ok(0)
        }
        TIOCSPTLCK => {
            if argument.is_null() {
                return Err(EFAULT);
            }
            // SAFETY: the caller supplies readable storage for the lock flag.
            let value = unsafe { argument.cast::<i32>().read() };
            if !matches!(value, 0 | 1) {
                return Err(EINVAL);
            }
            terminal::description(
                transport,
                terminal,
                proto_tty::Method::Lock,
                Some(value as u32),
            )
            .map(|_| 0)
        }
        TIOCNOTTY => terminal::job(transport, terminal, proto_tty::Method::Detach, None).map(|_| 0),
        TIOCSCTTY => {
            terminal::job(transport, terminal, proto_tty::Method::Acquire, None).map(|_| 0)
        }
        _ => Err(ENOTTY),
    }
}

/// The exact TCGETS path, shared by libc's narrow getter and generic ioctl.
/// It deliberately does not reference the generic terminal command driver.
fn get_termios_fd(fd: c_int, argument: *mut c_void) -> Result<c_int, c_int> {
    number(fd).and_then(|fd| {
        posix_abi::shared::held(fd, |transport, target| {
            if let Some(terminal) = transport.terminal_number(target) {
                if argument.is_null() {
                    return Err(EFAULT);
                }
                let settings = posix_abi::terminal::get_attr(transport, terminal)?;
                // SAFETY: both C entry points require writable termios storage.
                unsafe { argument.cast::<Termios>().write(Termios::of(&settings)) };
                return Ok(0);
            }
            if !matches!(target, Target::Input | Target::Output | Target::Error) {
                return Err(ENOTTY);
            }
            if argument.is_null() {
                return Err(EFAULT);
            }
            // SAFETY: the entry point's caller promises writable termios storage.
            unsafe {
                argument
                    .cast::<Termios>()
                    .write(Termios::of(&proto_tty::Termios::opened()))
            };
            Ok(0)
        })
    })
}

/// Read terminal settings without rooting unrelated generic ioctl commands.
/// # Safety
/// `argument` is writable and aligned for relibc's struct termios on success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_tcgetattr(fd: c_int, argument: *mut c_void) -> c_int {
    get_termios_fd(fd, argument).unwrap_or_else(|errno| -errno)
}

/// ioctl: the terminal requests of a descriptor that is a terminal
/// (`terminal_ioctl`); ENOTTY for a descriptor of any other kind. A
/// process with no session with the terminal service (its console is the
/// driver's) answers TCGETS for its console with the settings of the
/// opened terminal and ENOSYS for setting them.
///
/// # Safety
/// `argument` is what `request` says: writable for a struct termios for
/// TCGETS, readable for one for TCSETS, TCSETSW and TCSETSF, the integer
/// itself for the rest.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_ioctl(
    fd: c_int,
    request: c_ulong,
    argument: *mut c_void,
) -> c_int {
    if posix_abi::fastnet::is_fast(fd) {
        // SAFETY: the caller's promise about `argument` for `request`.
        return unsafe { posix_abi::fastnet::ioctl(fd, request, argument.cast()) }
            .unwrap_or_else(|errno| -errno);
    }
    if request == TCGETS {
        return get_termios_fd(fd, argument).unwrap_or_else(|errno| -errno);
    }
    // FIONBIO sets O_NONBLOCK of a socket of the network service.
    if request == FIONBIO && posix_abi::net::is_net(fd) {
        if argument.is_null() {
            return -EFAULT;
        }
        // SAFETY: FIONBIO's argument is a readable int.
        let on = unsafe { argument.cast::<c_int>().read() } != 0;
        return posix_abi::net::nonblocking(fd, on).map_or_else(|errno| -errno, |()| 0);
    }
    // FIONBIO of any other descriptor: O_NONBLOCK of its description, as
    // F_SETFL sets it (nginx makes the channels of its workers so).
    if request == FIONBIO {
        if argument.is_null() {
            return -EFAULT;
        }
        // SAFETY: FIONBIO's argument is a readable int.
        let on = unsafe { argument.cast::<c_int>().read() } != 0;
        let flags = stafeto_fcntl(fd, F_GETFL, 0);
        if flags < 0 {
            return flags;
        }
        let flags = if on {
            flags | O_NONBLOCK
        } else {
            flags & !O_NONBLOCK
        };
        let set = stafeto_fcntl(fd, F_SETFL, flags as u64);
        return set.min(0);
    }
    // FIOASYNC of a socket: the flag is kept, and no SIGIO is ever sent.
    if request == FIOASYNC {
        if argument.is_null() {
            return -EFAULT;
        }
        // SAFETY: FIOASYNC's argument is a readable int.
        let on = unsafe { argument.cast::<c_int>().read() };
        if !(0..=1).contains(&on) {
            return -EINVAL;
        }
        let change = posix_abi::owners::Change::Asynchronous(on == 1);
        return call(|| posix_abi::owners::change(fd, change, ENOTTY))
            .unwrap_or_else(|errno| -errno);
    }
    // FIONREAD (SIOCINQ) of a socket of the network service: the bytes ready to read.
    if request == FIONREAD && posix_abi::net::is_net(fd) {
        if argument.is_null() {
            return -EFAULT;
        }
        return match posix_abi::net::readable(fd) {
            Ok(bytes) => {
                // SAFETY: FIONREAD's argument is a writable int.
                unsafe { argument.cast::<c_int>().write(bytes as c_int) };
                0
            }
            Err(errno) => -errno,
        };
    }
    // relibc tcdrain uses precisely this command. Its cancellation point
    // surrounds the descriptor hold, so cleanup runs after release.
    if request == TCSBRK && !argument.is_null() {
        return number(fd)
            .and_then(posix_abi::terminal::drain_fd)
            .map_or_else(|errno| -errno, |()| 0);
    }
    let result = number(fd).and_then(|fd| {
        posix_abi::shared::held(fd, |transport, target| {
            if let Some(terminal) = transport.terminal_number(target) {
                return terminal_ioctl(transport, terminal, request, argument);
            }
            let console = matches!(
                target,
                posix_fs::Target::Input | posix_fs::Target::Output | posix_fs::Target::Error
            );
            match (request, console) {
                (TCSETS | TCSETSW | TCSETSF, true) => Err(ENOSYS),
                _ => Err(ENOTTY),
            }
        })
    });
    result.unwrap_or_else(|errno| -errno)
}

/// Validate a PTY master and set the slave owner and mode through Grant.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_grantpt(fd: c_int) -> c_int {
    call(|| {
        posix_abi::shared::held(number(fd)?, |transport, target| {
            let Target::Tty(id) = target else {
                return Err(EINVAL);
            };
            posix_abi::terminal::description(transport, id, proto_tty::Method::Grant, None)
                .map(|_| 0)
        })
    })
    .unwrap_or_else(|errno| -errno)
}

/// ttyname_r: the name of the terminal `fd` is, NUL-terminated, into the
/// `len` bytes at `buf`: its length without the NUL; ENOTTY for another
/// kind of descriptor, ERANGE when the name and its NUL do not fit.
///
/// # Safety
/// `buf` is writable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_ttyname(fd: c_int, buf: *mut u8, len: usize) -> isize {
    let mut name = [0u8; 20];
    let result = number(fd).and_then(|fd| {
        posix_abi::shared::held(fd, |transport, target| {
            let id = transport.terminal_number(target).ok_or(ENOTTY)?;
            let info = posix_abi::terminal::stat(transport, id)?;
            let text = if info.side != 0 {
                b"/dev/ptmx".as_slice()
            } else if info.terminal == 0 {
                b"/dev/console".as_slice()
            } else {
                b"/dev/pts/".as_slice()
            };
            name[..text.len()].copy_from_slice(text);
            if info.side == 0 && info.terminal != 0 {
                if info.terminal > 9 {
                    return Err(ENOTTY);
                }
                name[text.len()] = b'0' + (info.terminal - 1) as u8;
                Ok(text.len() + 1)
            } else {
                Ok(text.len())
            }
        })
    });
    match result {
        Err(errno) => -(errno as isize),
        Ok(n) if buf.is_null() || len <= n => -(posix_abi::constants::ERANGE as isize),
        Ok(n) => {
            // SAFETY: the caller provides writable storage and the name fits.
            let out = unsafe { core::slice::from_raw_parts_mut(buf, n + 1) };
            out[..n].copy_from_slice(&name[..n]);
            out[n] = 0;
            n as isize
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn stafeto_getuid() -> u32 {
    posix_abi::process::getuid()
}

#[unsafe(no_mangle)]
pub extern "C" fn stafeto_geteuid() -> u32 {
    posix_abi::process::geteuid()
}

#[unsafe(no_mangle)]
pub extern "C" fn stafeto_getgid() -> u32 {
    posix_abi::process::getgid()
}

#[unsafe(no_mangle)]
pub extern "C" fn stafeto_getegid() -> u32 {
    posix_abi::process::getegid()
}

/// setresuid as relibc's setuid (r = e, s kept) and seteuid (only e) call
/// it; other forms are ENOSYS until the process service has them.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_setresuid(real: u32, effective: u32, saved: u32) -> c_int {
    let keep = u32::MAX;
    let status = match (real, saved) {
        (r, s) if r == keep && s == keep => {
            value(call(|| posix_abi::process::seteuid(effective)).map(|()| 0))
        }
        (r, s) if r == effective && s == keep => {
            value(call(|| posix_abi::process::setuid(effective)).map(|()| 0))
        }
        _ => return -ENOSYS,
    };
    status as c_int
}

/// setresgid as relibc's setgid and setegid call it.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_setresgid(real: u32, effective: u32, saved: u32) -> c_int {
    let keep = u32::MAX;
    let status = match (real, saved) {
        (r, s) if r == keep && s == keep => {
            value(call(|| posix_abi::process::setegid(effective)).map(|()| 0))
        }
        (r, s) if r == effective && s == keep => {
            value(call(|| posix_abi::process::setgid(effective)).map(|()| 0))
        }
        _ => return -ENOSYS,
    };
    status as c_int
}

static UMASK: AtomicU32 = AtomicU32::new(0o022);

/// The process's umask, which a child spawned from a file inherits.
pub(crate) fn umask() -> u32 {
    UMASK.load(Ordering::Relaxed)
}

/// Captures the creation mask for subsequent Open and spawn operations.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_umask(mask: u32) -> u32 {
    UMASK.swap(mask & 0o777, Ordering::Relaxed)
}

/// relibc's struct rlimit and the limits it names.
#[repr(C)]
pub struct Rlimit {
    current: u64,
    maximum: u64,
}
/// # Safety
/// `out` is writable for one rlimit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_getrlimit(resource: c_int, out: *mut Rlimit) -> c_int {
    value(call(|| {
        if out.is_null() {
            return Err(EFAULT);
        }
        let limit = posix_abi::resources::get(resource)?;
        unsafe {
            out.write(Rlimit {
                current: limit.soft,
                maximum: limit.hard,
            });
        }
        Ok(0)
    })) as c_int
}
/// # Safety
/// `input` is readable for one rlimit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_setrlimit(resource: c_int, input: *const Rlimit) -> c_int {
    value(call(|| {
        let Some(limit) = (unsafe { input.as_ref() }) else {
            return Err(EFAULT);
        };
        posix_abi::resources::set(
            resource,
            proto_process::Limit {
                soft: limit.current,
                hard: limit.maximum,
            },
        )
        .map(|()| 0)
    })) as c_int
}
/// # Safety
/// `out` holds `size` writable gid_t values when size is positive.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_getgroups(size: c_int, out: *mut u32) -> c_int {
    value(call(|| {
        if size < 0 {
            return Err(EINVAL);
        }
        let groups = posix_abi::resources::groups()?;
        if size == 0 {
            return Ok(groups.count as i64);
        }
        if groups.count != 0 {
            if out.is_null() {
                return Err(EFAULT);
            }
            let output = unsafe { core::slice::from_raw_parts_mut(out, size as usize) };
            groups.copy_into(output).ok_or(EINVAL)?;
        }
        Ok(groups.count as i64)
    })) as c_int
}

/// setgroups: the process service keeps the list (EPERM for a caller that
/// is not the superuser, EINVAL above 32 groups).
///
/// # Safety
/// `list` holds `size` readable gid_t values when size is positive.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_setgroups(size: usize, list: *const u32) -> c_int {
    value(call(|| {
        let most = if cfg!(feature = "break-setgroups-16") {
            16
        } else {
            proto_process::SUPPLEMENTARY_MAX
        };
        if size > most {
            return Err(EINVAL);
        }
        if size != 0 && list.is_null() {
            return Err(EFAULT);
        }
        let list = if size == 0 {
            &[][..]
        } else {
            unsafe { core::slice::from_raw_parts(list, size) }
        };
        posix_abi::resources::set_groups(list).map(|()| 0)
    })) as c_int
}

/// relibc's struct utsname: six fields of 65 bytes.
const UTS: usize = 65;

/// The release field of `uname`: the system's version, from the workspace
/// manifest at build time.
const RELEASE: &str = env!("CARGO_PKG_VERSION");
const _: () = assert!(RELEASE.len() < UTS);

/// The version field of `uname`: the commit of a release build
/// (`cargo xtask dist` sets STAFETO_COMMIT), `dev` in other builds.
const BUILD: &str = match option_env!("STAFETO_COMMIT") {
    Some(commit) => commit,
    None => "dev",
};

/// What stands before the build name in every program that holds `uname`: xtask finds it in a
/// finished image and reads the name after it (`build_name_of` in xtask/src/main.rs, which writes
/// the same bytes).
const BUILD_MARK: &str = "stafeto-build=";
const _: () = assert!(BUILD_MARK.len() + BUILD.len() < UTS);

/// `BUILD_MARK`, then `BUILD`, then zeroes.
static MARKED_BUILD: [u8; UTS] = {
    let mut out = [0; UTS];
    let mut i = 0;
    while i < BUILD_MARK.len() + BUILD.len() {
        out[i] = if i < BUILD_MARK.len() {
            BUILD_MARK.as_bytes()[i]
        } else {
            BUILD.as_bytes()[i - BUILD_MARK.len()]
        };
        i += 1;
    }
    out
};

/// # Safety
/// `out` is writable for a struct utsname.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_uname(out: *mut [[u8; UTS]; 6]) -> c_int {
    let mut fields = [[0u8; UTS]; 6];
    // Read through the marked bytes, so that the mark stays in the program that holds them.
    let marked = core::hint::black_box(&MARKED_BUILD);
    for (field, text) in fields.iter_mut().zip([
        &b"stafeto"[..],
        b"stafeto",
        RELEASE.as_bytes(),
        &marked[BUILD_MARK.len()..BUILD_MARK.len() + BUILD.len()],
        b"aarch64",
        b"",
    ]) {
        field[..text.len()].copy_from_slice(text);
    }
    // SAFETY: the caller's promise.
    unsafe { out.write(fields) };
    0
}

/// # Safety
/// `time` is a readable timespec.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_clock_settime(
    clock: c_int,
    time: *const posix_types::Timespec,
) -> c_int {
    // SAFETY: the caller's promise.
    let Some(time) = (unsafe { time.as_ref() }).copied() else {
        return -EFAULT;
    };
    value(call(|| posix_abi::clock::settime(clock, time)).map(|()| 0)) as c_int
}

/// clock_adjtime: TIME_OK or TIME_ERROR, or a negated errno.
///
/// # Safety
/// `tx` is a `struct timex` the caller may write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_clock_adjtime(
    clock: c_int,
    tx: *mut posix_time::timex::Timex,
) -> c_int {
    // SAFETY: the caller's promise.
    let Some(tx) = (unsafe { tx.as_mut() }) else {
        return -EFAULT;
    };
    value(call(|| posix_abi::clock::adjtimex(clock, tx)).map(i64::from)) as c_int
}

/// ftruncate: `length` bytes. EINVAL for a negative length and for a
/// descriptor that is no file of the service; the service answers EBADF
/// for a description opened without write, EISDIR, EFBIG.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_ftruncate(fd: c_int, length: i64) -> c_int {
    let result = call(|| {
        posix_abi::shared::held(number(fd)?, |transport, target| {
            let length = u64::try_from(length).map_err(|_| EINVAL)?;
            if let Target::Data(data) = target {
                // The service says EBADF for a description opened without write: EINVAL here too.
                return posix_abi::data::truncate(data.handle, length)
                    .map_err(|errno| if errno == EBADF { EINVAL } else { errno });
            }
            if let Target::Pipe(id) = target
                && posix_abi::memfd::is_memfd(id)
            {
                return posix_abi::memfd::truncate(transport, id, length);
            }
            let Target::Ram(target) = target else {
                return Err(EINVAL);
            };
            // A descriptor that is open but not for writing is EINVAL (the
            // file service says EBADF; a closed number was refused above).
            posix_abi::change::truncate(target, length)
                .map_err(|errno| if errno == EBADF { EINVAL } else { errno })
        })
    });
    value(posix_abi::finish_file_size(result).map(|()| 0)) as c_int
}

/// # Safety
/// `path` is a readable terminated C string, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_truncate(path: *const c_char, length: i64) -> c_int {
    value(call(|| {
        let path = unsafe { posix_abi::path(path) }?;
        posix_abi::resources::truncate_path(path, length, umask()).map(|()| 0)
    })) as c_int
}

/// posix_getdents: the records of directory `fd` from its offset, in the
/// layout of dirent64 that posix_dent has, and the offset moves past them.
/// How many bytes, 0 at the end; EINVAL when the buffer holds no entry.
///
/// # Safety
/// `buf` is writable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stafeto_posix_getdents(fd: c_int, buf: *mut u8, len: usize) -> isize {
    // SAFETY: the caller's promise.
    let out = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    let result = number(fd).and_then(|fd| {
        posix_abi::shared::held(fd, |transport, target| {
            #[cfg(feature = "procfs")]
            if let Target::Proc(id) = target {
                let dir = posix_abi::procfs::directory_of(id)
                    .ok_or(posix_abi::error(posix_fs::FsError::NotDirectory))?;
                let position = posix_abi::procfs::directory_offset(id, None)?;
                let (used, next) = posix_abi::procfs::entries_from(out, position, Some(dir))?;
                posix_abi::procfs::directory_offset(id, Some(next))?;
                return Ok(used);
            }
            if let Target::Data(data) = target {
                return data_entries(data, out, None);
            }
            if let Target::Layer(layer) = target {
                return posix_abi::layer::entries(layer.handle, out, None);
            }
            let position = transport
                .lseek(target, 0, SeekFrom::Current)
                .map_err(posix_abi::error)?;
            entries(transport, target, out, position.cast_unsigned())
        })
    });
    match result {
        Ok(used) => used as isize,
        Err(errno) => -(errno as isize),
    }
}

/// dup3: `target` named by `fd` with the flags O_CLOEXEC and O_CLOFORK.
/// EINVAL for equal descriptors.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_dup3(fd: c_int, target: c_int, flags: c_int) -> c_int {
    if fd == target {
        return -EINVAL;
    }
    value(call(|| posix_abi::dup3(fd, target, flags)).map(i64::from)) as c_int
}

/// Synchronize an exact live RAM file or directory, including readonly opens.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_fsync(fd: c_int) -> c_int {
    call(|| posix_abi::synchronization::synchronize(fd)).map_or_else(|errno| -errno, |()| 0)
}

/// RAM data and metadata share the same completed-write boundary.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_fdatasync(fd: c_int) -> c_int {
    call(|| posix_abi::synchronization::synchronize(fd)).map_or_else(|errno| -errno, |()| 0)
}

/// Successful platform completion remains observable beneath libc's void sync.
#[unsafe(no_mangle)]
pub extern "C" fn stafeto_sync() -> c_int {
    call(posix_abi::synchronization::sync).map_or_else(|errno| -errno, |()| 0)
}
