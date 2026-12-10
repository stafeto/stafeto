// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The memfds of the pipe service: a description of a kind of its own, numbered
//! `MEMFD_END | slot`, that stands for an anonymous file of up to `PARTS_MAX` parts. A part is a
//! memory object of the kernel (whole pages) that the process which grew the file made and gave
//! the service (MEMFD_GROW); the sum of the parts is the capacity, and the size of the file is
//! never above it. The layer names a memfd like a pipe end (`Target::Pipe`), so close, dup, fork,
//! exec, fcntl, poll and SCM_RIGHTS take the paths of the pipes; a memfd is always ready.
//!
//! - MEMFD_CREATE: body the flags u32 (`ALLOW_SEALING`, `NOEXEC_SEAL`), then the name (at most
//!   `NAME_MAX` bytes). Reply: status, the description u32.
//! - MEMFD_TRUNCATE: the end, the new size u64. Reply: status, `done` u32, the capacity u64 and
//!   the size the file had u64. `done` is 1 when the size is set; 0 when the size is above the
//!   capacity and the caller makes a part for it (MEMFD_GROW). SEALED for `SEAL_SHRINK` or
//!   `SEAL_GROW` in the way, NO_SPACE past `SIZE_MAX`. A shortening is allowed under a write seal:
//!   the caller zeroes the bytes that left the file with a `MAP_MODE_ZERO` map of them.
//! - MEMFD_GROW: the end, the capacity the caller saw u64, the new size u64, and one handle: the
//!   part, a memory object with MAP_READ, MAP_WRITE, DUPLICATE and TRANSFER whose first byte is
//!   byte `capacity` of the file. The service holds the one reference to the part and nothing maps
//!   it (INVALID otherwise: a grower that kept a copy of the handle could write the part after a
//!   seal). Reply: status. STALE when the capacity changed meanwhile (the caller asks again),
//!   NO_SPACE past `PARTS_MAX` parts of the file, `SIZE_MAX`, `PARTS_PER_ROOT` parts of the
//!   growing root or the parts of the service.
//! - MEMFD_MAP: the end, the offset u64, the length u64, the mode u32 (`MAP_MODE_READ`,
//!   `MAP_MODE_WRITE`, `MAP_MODE_WRITE_IF`), the first part u32. Reply: status, the size u64, the
//!   count u32 (at most `MAP_PARTS`), the next part u32 (`NO_MORE` when the range is given
//!   whole), the writable u32 (1 when the handles may map for writing), then for each part its
//!   start u64 and its bytes u64, and as many handles (MAP_READ, DUPLICATE, TRANSFER, with
//!   MAP_WRITE when writable). SEALED when a write mapping is asked for (`MAP_MODE_WRITE`) and
//!   `SEAL_WRITE` or `SEAL_FUTURE_WRITE` is set; `MAP_MODE_WRITE_IF` gives read-only handles
//!   then. `MAP_MODE_ZERO` gives write handles whatever the seals say, for a range that lies
//!   at or past the page that holds the size of the file (the bytes a shortening cut off, whole
//!   pages): SEALED for any other.
//! - MEMFD_SEALS: the end, the operation u32 (`SEALS_GET`, `SEALS_ADD`), the seals u32. Reply:
//!   status, the seals u32. SEALED (EPERM) for an add with `SEAL_SEAL` set, INVALID for a bit that
//!   is no seal.
//! - MEMFD_RW: the end, the operation u32 (`RW_READ`, `RW_WRITE`, `RW_SEEK`), the length u64, the
//!   position i64 and the mode u32. The service keeps the offset of the open file description (the
//!   holders of one description share it) and does the arithmetic of one call in one step; the
//!   bytes move in the caller, through mappings of the parts. For `RW_READ` and `RW_WRITE` the
//!   mode is `RW_AT` (the position is the place, the offset stays: pread, pwrite) or 0 (the
//!   place is the offset, which moves past the bytes). A read gives the bytes between the place
//!   and the end of the file, at most the length; a write gives the length and sets the size to
//!   the end of the write when that is above it. A write needs the capacity: when its end is above
//!   it the reply has `done` 0 and nothing changes, the caller grows the file (MEMFD_TRUNCATE and
//!   MEMFD_GROW) and asks again. For `RW_SEEK` the mode is the whence (`WHENCE_SET`, `WHENCE_CUR`,
//!   `WHENCE_END`, `WHENCE_DATA`, `WHENCE_HOLE`) and the position the distance. Reply: status, the
//!   place u64 (for a seek the new offset), the count u64, the size u64, the capacity u64 and
//!   `done` u32. SEALED for a write with `SEAL_WRITE` or `SEAL_FUTURE_WRITE` set, or with
//!   `SEAL_GROW` set and the end above the size, INVALID for a negative place or offset, NO_SPACE
//!   for an end past `SIZE_MAX`, NO_DATA for `WHENCE_DATA` or `WHENCE_HOLE` at or past the end.
//! - GET_FLAGS: `RDWR` with `NONBLOCK`. SET_FLAGS: `NONBLOCK`. STAT: the slot and the size.

/// A memfd's description number: `MEMFD_END | slot`.
pub const MEMFD_END: u32 = 1 << 28;
/// The memfds of the service.
pub const MEMFDS: usize = 64;
/// The live memfds one root (the processes of one program and its children) has at most.
pub const MEMFDS_PER_ROOT: usize = 24;
/// The parts of all the memfds of the service.
pub const PARTS: usize = 128;
/// The parts of one memfd at most.
pub const PARTS_MAX: usize = 8;
/// The parts that the grows of one root made hold at most, from the grow to the close of the
/// handle of the part: the other roots keep room in the table of parts.
pub const PARTS_PER_ROOT: usize = 64;
/// The greatest size a memfd has: 256 MiB.
pub const SIZE_MAX: u64 = 256 << 20;
/// The bytes of a name the service keeps.
pub const NAME_KEPT: usize = 32;
/// The bytes of a name `memfd_create` takes at most (`NAME_MAX` less the prefix of Linux).
pub const NAME_MAX: usize = 249;
/// The parts one MEMFD_MAP answer brings at most.
pub const MAP_PARTS: usize = 4;
/// MEMFD_MAP: no part is left after the ones of the answer.
pub const NO_MORE: u32 = u32::MAX;
/// MEMFD_MAP mode: the handles map for reading only.
pub const MAP_MODE_READ: u32 = 0;
/// MEMFD_MAP mode: the handles map for writing; SEALED when a seal forbids it.
pub const MAP_MODE_WRITE: u32 = 1;
/// MEMFD_MAP mode: the handles map for writing when no seal forbids it.
pub const MAP_MODE_WRITE_IF: u32 = 2;
/// MEMFD_MAP mode: the handles map for writing whatever the seals say, for a range past the size
/// of the file (the zeroing of the bytes a shortening cut off).
pub const MAP_MODE_ZERO: u32 = 3;

/// Flag of MEMFD_CREATE: seals may be added (`MFD_ALLOW_SEALING`).
pub const ALLOW_SEALING: u32 = 1;
/// Flag of MEMFD_CREATE: the file starts with `SEAL_EXEC` (`MFD_NOEXEC_SEAL`, which allows sealing).
pub const NOEXEC_SEAL: u32 = 2;

pub const SEAL_SEAL: u32 = 1;
pub const SEAL_SHRINK: u32 = 2;
pub const SEAL_GROW: u32 = 4;
pub const SEAL_WRITE: u32 = 8;
pub const SEAL_FUTURE_WRITE: u32 = 0x10;
pub const SEAL_EXEC: u32 = 0x20;
/// Every seal there is.
pub const SEALS_ALL: u32 = 0x3f;

/// MEMFD_RW operation: read.
pub const RW_READ: u32 = 0;
/// MEMFD_RW operation: write.
pub const RW_WRITE: u32 = 1;
/// MEMFD_RW operation: seek.
pub const RW_SEEK: u32 = 2;
/// MEMFD_RW mode of a read or write: at the position given, the offset stays.
pub const RW_AT: u32 = 1;
/// MEMFD_RW whence: the distance from the start.
pub const WHENCE_SET: u32 = 0;
/// MEMFD_RW whence: from the offset.
pub const WHENCE_CUR: u32 = 1;
/// MEMFD_RW whence: from the end of the file.
pub const WHENCE_END: u32 = 2;
/// MEMFD_RW whence: the next data at or after the position.
pub const WHENCE_DATA: u32 = 3;
/// MEMFD_RW whence: the next hole at or after the position.
pub const WHENCE_HOLE: u32 = 4;

/// MEMFD_SEALS: the seals as they are.
pub const SEALS_GET: u32 = 0;
/// MEMFD_SEALS: add the seals of the word.
pub const SEALS_ADD: u32 = 1;

/// The size does not fit: past `SIZE_MAX`, the parts of the file or the service are all used (ENOSPC).
pub const NO_SPACE: u32 = 724;
/// No data or hole at the place of a seek (ENXIO).
pub const NO_DATA: u32 = 727;
/// A seal forbids it (EPERM).
pub const SEALED: u32 = 725;
/// MEMFD_GROW: the capacity is not the one the caller saw; ask again.
pub const STALE: u32 = 726;

/// Whether `id` is a memfd: below `sock::PASS` (the numbers of passes have bits 28 to 31 set, and
/// are told from the others before any bit is read) with bit 28 and no bit of another kind.
pub const fn is_memfd(id: u32) -> bool {
    id < crate::sock::PASS
        && id & MEMFD_END != 0
        && id & (crate::NAMED_END | crate::sock::SOCK_END | crate::event::EVENT_END) == 0
}

const _: () =
    assert!(MEMFD_END & (crate::NAMED_END | crate::sock::SOCK_END | crate::event::EVENT_END) == 0);
const _: () = assert!(MEMFD_END | (MEMFDS as u32) < crate::sock::PASS);
const _: () = assert!(MEMFDS <= 64 && PARTS <= 128 && PARTS_MAX <= 8);
const _: () = assert!(SIZE_MAX.is_multiple_of(4096) && SIZE_MAX < u32::MAX as u64);
