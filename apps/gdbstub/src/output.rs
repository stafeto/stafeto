// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The pipe a started program writes its standard output and error to. The
//! main thread alone reads it, so that all a program has written is either in
//! the pipe or with the debugger when a stop is told.

use crate::line::EINTR;
use core::ffi::{c_int, c_short};
use libc_ffi as c;

const POLLIN: c_short = 1;

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: c_short,
    revents: c_short,
}

unsafe extern "C" {
    fn poll(entries: *mut PollFd, count: u64, milliseconds: c_int) -> c_int;
}

/// Waits `milliseconds`, or for ever for -1, until a read of `fd` does not
/// wait: there are bytes, or every writer has gone. None when the wait
/// failed.
pub fn readable(fd: c_int, milliseconds: c_int) -> Option<bool> {
    let mut entry = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: one entry, writable.
        let ready = unsafe { poll(&mut entry, 1, milliseconds) };
        if ready >= 0 {
            return Some(ready > 0);
        }
        if c::errno() != EINTR {
            return None;
        }
    }
}

/// The reading end.
pub struct Pipe {
    fd: c_int,
    over: bool,
}

impl Pipe {
    pub fn new(fd: c_int) -> Self {
        Self { fd, over: false }
    }

    /// Takes what waits, without waiting. None once no writer is left and all
    /// was read, or after an error.
    pub fn take(&mut self, into: &mut [u8]) -> Option<usize> {
        if self.over {
            return None;
        }
        match readable(self.fd, 0) {
            Some(false) => return Some(0),
            Some(true) => {}
            None => {
                self.over = true;
                return None;
            }
        }
        // SAFETY: the buffer is writable for its length.
        let n = unsafe { c::read(self.fd, into.as_mut_ptr(), into.len()) };
        match usize::try_from(n) {
            Ok(n @ 1..) => Some(n),
            Err(_) if c::errno() == EINTR => Some(0),
            _ => {
                self.over = true;
                None
            }
        }
    }
}
