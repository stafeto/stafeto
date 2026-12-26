// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `gdbstub -- PROGRAM ARGS`: a child of the stub becomes the program, as the
//! account `doas` was called from, and stands before its first instruction
//! (`Method::StopAtImage`).
//!
//! The child is made before the stub maps anything of a session.

use crate::program::complain;
use core::ffi::{CStr, c_char, c_int};
use gdbstub::elf;
use gdbstub::output::Pipe;
use libc_ffi as c;
use proto_process::Method;
use proto_wire::{Reader, Writer};
use rt::abi::MESSAGE_MAX;
use rt::sys;

/// relibc's `struct passwd`.
#[repr(C)]
struct Passwd {
    name: *const c_char,
    passwd: *const c_char,
    uid: u32,
    gid: u32,
    gecos: *const c_char,
    dir: *const c_char,
    shell: *const c_char,
}

unsafe extern "C" {
    fn fork() -> c_int;
    fn execv(path: *const c_char, argv: *const *mut c_char) -> c_int;
    fn pipe(ends: *mut c_int) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn setpgid(pid: c_int, group: c_int) -> c_int;
    fn setuid(uid: u32) -> c_int;
    fn setgid(gid: u32) -> c_int;
    fn initgroups(user: *const c_char, group: u32) -> c_int;
    fn getpwnam(name: *const c_char) -> *const Passwd;
    fn getenv(name: *const c_char) -> *const c_char;
    fn setenv(name: *const c_char, value: *const c_char, overwrite: c_int) -> c_int;
    fn _exit(status: c_int) -> !;
}

const WUNTRACED: c_int = 2;
const EINTR: c_int = 4;
/// The descriptors the child closes above the standard three.
const DESCRIPTORS: c_int = 1024;
const PATH_MAX: usize = 4096;

/// A program that stands before its first instruction.
pub struct Started {
    pub pid: i32,
    /// Where its first instruction is.
    pub entry: u64,
    /// The reading end of the pipe it writes its output to.
    pub output: c_int,
}

struct Path([u8; PATH_MAX]);

impl Path {
    fn as_ptr(&self) -> *const c_char {
        self.0.as_ptr().cast()
    }

    /// `directory/name` with a NUL, `name` alone for no directory.
    fn join(directory: &[u8], name: &[u8]) -> Option<Self> {
        let mut path = [0; PATH_MAX];
        let mut at = 0;
        let slash: &[u8] = if directory.is_empty() { b"" } else { b"/" };
        for part in [directory, slash, name] {
            path.get_mut(at..at + part.len())?.copy_from_slice(part);
            at += part.len();
        }
        (at < PATH_MAX).then_some(Self(path))
    }
}

/// The mode of the file at `path`, if there is one.
fn mode(path: &Path) -> Option<u32> {
    let mut stat = c::Stat::new();
    // SAFETY: the path ends with a NUL, the structure is relibc's.
    (unsafe { c::stat(path.as_ptr(), &mut stat) } == 0).then(|| stat.mode())
}

/// The file `name` names: as it stands with a slash in it, else the first of
/// that name in `PATH`.
fn find(name: &CStr) -> Result<(Path, u32), &'static str> {
    const NO: &str = "no such program";
    let name = name.to_bytes();
    if name.contains(&b'/') {
        let path = Path::join(b"", name).ok_or(NO)?;
        let mode = mode(&path).ok_or(NO)?;
        return Ok((path, mode));
    }
    // SAFETY: the name ends with a NUL.
    let list = unsafe { getenv(c"PATH".as_ptr()) };
    let list = if list.is_null() {
        &b"/bin:/usr/bin"[..]
    } else {
        // SAFETY: getenv gives a string that lives while nobody sets it.
        unsafe { CStr::from_ptr(list) }.to_bytes()
    };
    list.split(|&b| b == b':')
        .filter(|directory| !directory.is_empty())
        .filter_map(|directory| Path::join(directory, name))
        .find_map(|path| mode(&path).map(|mode| (path, mode)))
        .ok_or(NO)
}

fn entry_of(path: &Path) -> Result<u64, &'static str> {
    // SAFETY: the path ends with a NUL.
    let fd = unsafe { c::open(path.as_ptr(), c::O_RDONLY) };
    if fd < 0 {
        return Err("the program cannot be read");
    }
    let mut header = [0; elf::HEADER];
    // SAFETY: the header is writable for its length.
    let read = unsafe { c::read(fd, header.as_mut_ptr(), header.len()) };
    // SAFETY: the descriptor is this function's own.
    unsafe { c::close(fd) };
    elf::entry(&header[..usize::try_from(read).unwrap_or(0)])
}

/// The account the program runs as: the one `doas` was called from.
fn account() -> Result<&'static Passwd, &'static str> {
    // SAFETY: the name ends with a NUL.
    let name = unsafe { getenv(c"DOAS_USER".as_ptr()) };
    if name.is_null() {
        return Err(
            "no account to start the program as: call gdbstub through doas, or give --root",
        );
    }
    // SAFETY: getenv gives a string; getpwnam a record that lives until the
    // next call, and there is none.
    unsafe { getpwnam(name).as_ref() }.ok_or("the account doas was called from is unknown")
}

/// The child takes the account for good.
fn become_account(account: &Passwd) -> bool {
    // SAFETY: the strings of the record end with a NUL.
    unsafe {
        initgroups(account.name, account.gid) == 0
            && setgid(account.gid) == 0
            && setuid(account.uid) == 0
            && (account.uid == 0 || setuid(0) != 0)
            && setenv(c"HOME".as_ptr(), account.dir, 1) == 0
            && setenv(c"USER".as_ptr(), account.name, 1) == 0
            && setenv(c"LOGNAME".as_ptr(), account.name, 1) == 0
            && setenv(c"SHELL".as_ptr(), account.shell, 1) == 0
    }
}

/// Asks the process service to stop the next image before it runs.
fn stop_at_image() -> bool {
    let mut w = Writer::new();
    if Method::StopAtImage.header().write(&mut w).is_err() {
        return false;
    }
    let session = posix_abi::process::client().session();
    let Ok(reply) = sys::send(session, w.as_bytes()) else {
        return false;
    };
    let mut buffer = [0; MESSAGE_MAX];
    Reader::new(reply.bytes(&mut buffer)).u32() == Ok(0)
}

/// Copies what waits in the pipe at `fd` to standard error: what the child
/// said, when there is no debugger to take it.
pub fn show(fd: c_int) {
    let mut pipe = Pipe::new(fd);
    let mut piece = [0; 256];
    while let Some(n @ 1..) = pipe.take(&mut piece) {
        crate::program::write(2, &piece[..n]);
    }
}

/// The child: its own group, the line of the debugger out of its reach, the
/// account, and the program, which writes to the pipe at `output`.
fn child(path: &Path, argv: *const *mut c_char, account: Option<&Passwd>, output: c_int) -> ! {
    // SAFETY: calls on the child's own descriptors and group.
    let ready = unsafe {
        let null = c::open(c"/dev/null".as_ptr(), c::O_RDONLY);
        // Standard output carries the protocol, and standard error runs
        // beside it: the program writes to the pipe, whose bytes the stub
        // puts into the protocol.
        let ready = setpgid(0, 0) == 0
            && null >= 0
            && c::dup2(null, 0) == 0
            && c::dup2(output, 1) == 1
            && c::dup2(output, 2) == 2;
        for fd in 3..DESCRIPTORS {
            c::close(fd);
        }
        ready
    };
    if !ready {
        complain("the program's descriptors cannot be set up");
    } else if !account.is_none_or(become_account) {
        complain("the account cannot be taken");
    } else if !stop_at_image() {
        complain("this system cannot stop a program at its start");
    } else {
        // SAFETY: the path and the words end with a NUL, the list with a
        // null pointer.
        unsafe { execv(path.as_ptr(), argv) };
        complain("the program cannot be run");
    }
    // SAFETY: the child ends without the parent's exit handlers.
    unsafe { _exit(127) }
}

/// Starts the program of `argv`, a list that ends with a null pointer, as the
/// account of `doas`, or as the stub with `root`.
///
/// # Safety
/// `argv` holds NUL-terminated strings, the first of them the program.
pub unsafe fn start(argv: *const *mut c_char, root: bool) -> Result<Started, &'static str> {
    // SAFETY: the caller's promise.
    let name = unsafe { CStr::from_ptr(*argv) };
    let (path, mode) = find(name)?;
    // S_ISUID, S_ISGID.
    if mode & 0o6000 != 0 {
        return Err("a set-ID program is not started under the debugger");
    }
    let entry = entry_of(&path)?;
    let account = if root { None } else { Some(account()?) };
    let mut ends = [-1; 2];
    // SAFETY: two writable descriptors.
    if unsafe { pipe(ends.as_mut_ptr()) } != 0 {
        return Err("no pipe for the program's output");
    }
    let [output, input] = ends;
    // SAFETY: the process has one thread.
    let pid = unsafe { fork() };
    if pid == 0 {
        child(&path, argv, account, input);
    }
    // SAFETY: the descriptors are this function's own.
    unsafe { c::close(input) };
    if pid < 0 {
        // SAFETY: as above.
        unsafe { c::close(output) };
        return Err("no process for the program");
    }
    let mut status = 0;
    loop {
        // SAFETY: the status is writable.
        let waited = unsafe { waitpid(pid, &mut status, WUNTRACED) };
        if waited == pid {
            break;
        }
        if waited < 0 && c::errno() != EINTR {
            show(output);
            return Err("the program is lost");
        }
    }
    // WIFSTOPPED.
    if status & 0xFF != 0x7F {
        show(output);
        return Err("the program did not start");
    }
    Ok(Started { pid, entry, output })
}
