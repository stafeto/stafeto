// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Scripts of the RAM root and user layers. After the loader refuses a lower file with ENOEXEC
//! or the layered root refuses a user file with EACCES, this layer checks the right
//! to execute the file, and runs the interpreter with the arguments the line gives, then the path
//! of the script, then the program's own arguments (the Linux rule, one optional argument).
//!
//! The interpreter's path goes where every program's does: through `layer::check_exec`, so an
//! interpreter that the layers delete is ENOENT, one that lies in a layer of the user is EACCES (an
//! interpreter that is itself a script is ENOEXEC from the loader: one level only), and a lower one
//! is opened by the loader at its canonical path. The loader takes `libc.so` and the other
//! libraries of a dynamic program from the lower set alone, whatever the layers hold.

use crate::constants::{EACCES, ENOEXEC, O_CLOEXEC, O_NONBLOCK, O_RDONLY};
use crate::names::{AT_EACCESS, AT_EMPTY_PATH, AT_FDCWD, faccessat, fstatat};

pub use posix_fs::script::{HEAD, Line, parse};

/// The head of a script and its parsed line.
pub struct Script {
    head: [u8; HEAD],
    length: usize,
    line: Line,
}

impl Script {
    pub fn interpreter(&self) -> &[u8] {
        self.line.interpreter(&self.head[..self.length])
    }

    pub fn argument(&self) -> Option<&[u8]> {
        self.line.argument(&self.head[..self.length])
    }
}

/// The script at `abs` (a name of a layer of the user), when the caller may execute it and it starts
/// with `#!`. EACCES for a file the caller may not execute and for an ELF file (no program runs
/// from a layer of the user); ENOEXEC for any other file with the execute bit that is no script
/// (a shell's fallback then runs it), and for a line that has no interpreter or a cut one; the
/// errno of the layer, the open and the read otherwise (EINTR and EIO stay what they are).
pub fn read(abs: &crate::layer::Abs) -> Result<Script, i32> {
    crate::layer::may_run_script(abs)?;
    read_path(abs.bytes(), true)
}

/// The loader has already tried the ELF path. Only a regular executable can
/// reach the interpreter. Never give a set-ID file a second execution path.
pub fn read_lower(path: &[u8]) -> Result<Script, i32> {
    faccessat(AT_FDCWD, path, 1, AT_EACCESS)?;
    read_path(path, false)
}

fn read_path(path: &[u8], layered: bool) -> Result<Script, i32> {
    let fd = crate::open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK)?;
    let result = read_head(fd, layered);
    let _ = crate::close(fd);
    result
}

fn read_head(fd: i32, layered: bool) -> Result<Script, i32> {
    let info = fstatat(fd, None, AT_EMPTY_PATH)?;
    if info.kind != 2 || info.permissions & 0o111 == 0 {
        return Err(EACCES);
    }
    // A script of a layer runs with the identity of the caller, whatever its set-ID bits say (the
    // Linux rule); the loader has refused a set-ID file of the RAM root, which stays refused.
    if !layered && info.permissions & 0o6000 != 0 {
        return Err(ENOEXEC);
    }
    let mut head = [0u8; HEAD];
    let mut length = 0;
    while length < HEAD {
        let n = crate::read(fd, &mut head[length..])?;
        length += n;
        if n == 0 || head[..length].contains(&b'\n') {
            break;
        }
    }
    if layered && head[..length].starts_with(b"\x7fELF") {
        return Err(EACCES);
    }
    let line = parse(&head[..length]).ok_or(ENOEXEC)?;
    Ok(Script { head, length, line })
}
