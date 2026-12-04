// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The eventfds of the pipe service: a description of a kind of its own, numbered
//! `EVENT_END | slot`, that holds a counter of 64 bits. The layer names it like a pipe end
//! (`Target::Pipe`), so read, write, close, dup, fork, exec, fcntl, poll and SCM_RIGHTS take the
//! paths of the pipes; the one call it has of its own is EVENTFD_CREATE.
//!
//! - EVENTFD_CREATE: body the initial value u32, the flags u32 (`NONBLOCK`, `SEMAPHORE`). Reply:
//!   status, the description u32.
//! - READ (READ_START, READ_TAKE) of at least 8 bytes: the counter as 8 bytes, little endian (the
//!   counter is reset, or lowered by 1 for a semaphore); a counter of 0 waits, or is AGAIN for a
//!   description with NONBLOCK. A buffer of fewer bytes is INVALID.
//! - WRITE (WRITE_START, WRITE_TAKE) of at least 8 bytes: the first 8 bytes as a number that is
//!   added to the counter; INVALID for fewer bytes and for `u64::MAX`; a sum past `MAX_COUNT`
//!   waits, or is AGAIN for a description with NONBLOCK. READY with 8.
//! - GET_FLAGS: `RDWR` with `NONBLOCK`. SET_FLAGS: `NONBLOCK`. STAT: the slot and 0 bytes.

/// An eventfd's description number: `EVENT_END | slot`.
pub const EVENT_END: u32 = 1 << 29;
/// The eventfds of the service.
pub const EVENTFDS: usize = 128;
/// The live eventfds one root (the processes of one program and its children) has at most.
pub const EVENTFDS_PER_ROOT: usize = 32;
/// The greatest value the counter holds: a write that would pass it waits.
pub const MAX_COUNT: u64 = u64::MAX - 1;
/// The bytes of a read or a write.
pub const WIDTH: usize = 8;
/// Flag of EVENTFD_CREATE: reads lower the counter by 1 and give 1 (EFD_SEMAPHORE).
pub const SEMAPHORE: u32 = 2;

const _: () = assert!(EVENT_END & (crate::NAMED_END | crate::sock::SOCK_END) == 0);
// The numbers of the pass (`sock::PASS` and above) have bits 28 to 31 set: a number is tested
// against `PASS` before any of its bits.
const _: () =
    assert!(EVENT_END < crate::sock::PASS && EVENT_END | (EVENTFDS as u32) < crate::sock::PASS);
