// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `memfd_create` and what a memfd does apart from the descriptors of the pipes (proto_pipe::memfd):
//! the file is kept by the pipe service as up to eight parts, each a memory object the process
//! that grew the file made and paid for. `ftruncate` and `posix_fallocate` grow it by a part
//! (the quota of the caller pays), `mmap` shows the parts one after the other, the seals are
//! `fcntl`'s F_ADD_SEALS and F_GET_SEALS.

use crate::constants::*;
use crate::mmap::{self, MAP_PRIVATE, MAP_SHARED, PROT_EXEC, PROT_READ, PROT_WRITE};
use core::ffi::c_int;
use posix_fs::{Target, Transport};
use proto_pipe::memfd::{
    ALLOW_SEALING, MAP_MODE_READ, MAP_MODE_WRITE, MAP_MODE_WRITE_IF, MAP_PARTS, NAME_KEPT, NO_MORE,
    NOEXEC_SEAL, PARTS_MAX, SEALS_ADD, SEALS_GET, SIZE_MAX,
};
use proto_pipe::{Endpoint, Method};
use proto_wire::{Reader, Status, Writer};
use rt::abi::{MESSAGE_MAX, Rights};
use rt::handle::{Handle, Incoming, Memory, Outgoing};

const PAGE: usize = 4096;

/// relibc's `MFD_*` (Linux's values).
pub const MFD_CLOEXEC: c_int = 1;
pub const MFD_ALLOW_SEALING: c_int = 2;
pub const MFD_HUGETLB: c_int = 4;
pub const MFD_NOEXEC_SEAL: c_int = 8;
pub const MFD_EXEC: c_int = 0x10;
/// relibc's `F_ADD_SEALS` and `F_GET_SEALS`.
pub const F_ADD_SEALS: c_int = 1033;
pub const F_GET_SEALS: c_int = 1034;

pub use proto_pipe::memfd::{NAME_MAX, is_memfd};

/// What the service answers a grow whose capacity is no longer the caller's.
const STALE: i32 = 0x7001;

/// Whether the descriptor `number` names a memfd: its number in the pipe service, None for a
/// descriptor of any other kind.
pub fn of(number: c_int) -> Result<Option<u32>, c_int> {
    let number = u32::try_from(number).map_err(|_| EBADF)?;
    crate::shared::held(number, |_, target| {
        Ok(match target {
            Target::Pipe(id) if proto_pipe::memfd::is_memfd(id) => Some(id),
            _ => None,
        })
    })
}

/// The answer of the service: its bytes after the status, and the handles it brought.
struct Answer {
    bytes: [u8; MESSAGE_MAX],
    len: usize,
    handles: Incoming,
}

impl Answer {
    fn reader(&self) -> Reader<'_> {
        Reader::new(&self.bytes[..self.len])
    }
}

/// One request to the pipe service. The handle of a grow goes as a copy, so that a send that an
/// interrupt took (the service never saw it) can go again.
#[inline(never)]
fn rpc(transport: Transport, request: &[u8], part: Option<&Handle<Memory>>) -> Result<Answer, i32> {
    let pipes = transport.pipes().map_err(crate::error)?;
    let reply = loop {
        let mut handles = Outgoing::new();
        if let Some(part) = part {
            let copy = rt::sys::handle_duplicate(
                part,
                Rights::MAP_READ | Rights::MAP_WRITE | Rights::DUPLICATE | Rights::TRANSFER,
            )
            .map_err(|_| ENOMEM)?;
            let _ = handles.push(copy.erase());
        }
        match rt::sys::send_handles(&pipes, request, handles) {
            Err(refused) if refused.error == rt::abi::Error::Interrupted => continue,
            other => break other.map_err(|_| EIO)?,
        }
    };
    let mut bytes = [0; MESSAGE_MAX];
    let got = reply.bytes(&mut bytes).len();
    let mut r = Reader::new(&bytes[..got]);
    match Status::from_code(r.u32().map_err(|_| EIO)?) {
        Status::Ok => {
            let left = r.left();
            bytes.copy_within(got - left..got, 0);
            Ok(Answer {
                bytes,
                len: left,
                handles: reply.handles,
            })
        }
        status => Err(refusal(status).unwrap_or(EIO)),
    }
}

/// The errno of a refusal of the service for a memfd call.
pub(crate) fn refusal(status: Status) -> Option<i32> {
    Some(match status.code() {
        proto_pipe::memfd::NO_SPACE => ENOSPC,
        proto_pipe::memfd::SEALED => EPERM,
        proto_pipe::memfd::STALE => STALE,
        _ => return None,
    })
}

fn transport() -> Result<Transport, i32> {
    crate::shared::with_files(|files| {
        files.pipes().ok_or(ENOSYS)?;
        Ok(files.transport())
    })
}

fn head(method: Method, id: u32, w: &mut Writer) -> Result<(), i32> {
    method.header().write(w).map_err(|_| EIO)?;
    Endpoint::anonymous(id).write(w).map_err(|_| EIO)
}

/// `memfd_create`: a new file of size 0 at the lowest free descriptor. `name` is at most
/// `NAME_MAX` bytes (EINVAL past them), `flags` are MFD_CLOEXEC, MFD_ALLOW_SEALING,
/// MFD_NOEXEC_SEAL and MFD_EXEC (EINVAL for MFD_HUGETLB, any other bit, and both of the last two).
pub fn create(name: &[u8], flags: c_int) -> Result<c_int, c_int> {
    if name.len() > NAME_MAX
        || flags & !(MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL | MFD_EXEC) != 0
        || flags & MFD_NOEXEC_SEAL != 0 && flags & MFD_EXEC != 0
    {
        return Err(EINVAL);
    }
    let transport = transport()?;
    let service = if flags & MFD_NOEXEC_SEAL != 0 {
        NOEXEC_SEAL
    } else if flags & MFD_ALLOW_SEALING != 0 {
        ALLOW_SEALING
    } else {
        0
    };
    let kept = &name[..name.len().min(NAME_KEPT)];
    let mut w = Writer::new();
    Method::MemfdCreate
        .header()
        .write(&mut w)
        .map_err(|_| EIO)?;
    w.u32(service).map_err(|_| EIO)?;
    w.bytes(kept).map_err(|_| EIO)?;
    let answer = rpc(transport, w.as_bytes(), None)?;
    let id = answer.reader().u32().map_err(|_| EIO)?;
    let ours = if flags & MFD_CLOEXEC != 0 {
        O_CLOEXEC
    } else {
        0
    };
    let inserted = crate::shared::growing(|files| {
        files
            .insert(Target::Pipe(id), crate::descriptor_flags(ours))
            .map(|fd| fd as c_int)
            .map_err(crate::shared::page_error)
    });
    if inserted.is_err() {
        let _ = transport.release(Some(Target::Pipe(id)));
    }
    inserted
}

/// `ftruncate` and the growth of `posix_fallocate`: the size of the file becomes `length`. A size
/// the parts hold is set at once; a larger one first takes a part of the grower's own (a memory
/// object of the missing pages, which the quota of the caller pays for: ENOSPC when it cannot) and
/// gives it to the service. EPERM when a seal forbids the change, ENOSPC past eight parts or
/// 256 MiB.
pub fn truncate(transport: Transport, id: u32, length: u64) -> Result<(), i32> {
    if length > SIZE_MAX {
        return Err(ENOSPC);
    }
    // The capacity moves when two threads grow the file at once: ask again.
    for _ in 0..4 {
        let mut w = Writer::new();
        head(Method::MemfdTruncate, id, &mut w)?;
        w.u64(length).map_err(|_| EIO)?;
        let answer = rpc(transport, w.as_bytes(), None)?;
        let mut r = answer.reader();
        let done = r.u32().map_err(|_| EIO)?;
        let capacity = r.u64().map_err(|_| EIO)?;
        if done == 1 {
            return Ok(());
        }
        let missing = length.div_ceil(PAGE as u64) * PAGE as u64 - capacity;
        let part = rt::sys::mem_create(missing).map_err(|_| ENOSPC)?;
        let mut w = Writer::new();
        head(Method::MemfdGrow, id, &mut w)?;
        w.u64(capacity).map_err(|_| EIO)?;
        w.u64(length).map_err(|_| EIO)?;
        match rpc(transport, w.as_bytes(), Some(&part)) {
            Err(STALE) => continue,
            other => return other.map(drop),
        }
    }
    Err(EAGAIN)
}

/// `fcntl` F_ADD_SEALS (`argument` the seals) or F_GET_SEALS of the descriptor `number`: the
/// seals (0 for an add that went through). EINVAL for a descriptor that is no memfd, EPERM when
/// the file allows no more seals.
pub fn seals(number: c_int, command: c_int, argument: u64) -> Result<c_int, c_int> {
    let number = u32::try_from(number).map_err(|_| EBADF)?;
    crate::shared::held(number, |transport, target| {
        let Target::Pipe(id) = target else {
            return Err(EINVAL);
        };
        if !proto_pipe::memfd::is_memfd(id) {
            return Err(EINVAL);
        }
        let (op, bits) = if command == F_ADD_SEALS {
            (
                SEALS_ADD,
                u32::try_from(argument & 0xffff_ffff).map_err(|_| EINVAL)?,
            )
        } else {
            (SEALS_GET, 0)
        };
        let mut w = Writer::new();
        head(Method::MemfdSeals, id, &mut w)?;
        w.u32(op).and_then(|()| w.u32(bits)).map_err(|_| EIO)?;
        let answer = rpc(transport, w.as_bytes(), None)?;
        let now = answer.reader().u32().map_err(|_| EIO)?;
        Ok(if command == F_ADD_SEALS {
            0
        } else {
            now as c_int
        })
    })
}

/// The parts of a range the service gave: the pieces to map, whether they may be written and
/// the pages the file has there.
struct Fetched {
    pieces: [mmap::PartMap; PARTS_MAX],
    count: usize,
    writable: bool,
}

/// MEMFD_MAP until the service has given every part of `[offset, offset + bytes)`.
fn fetch(
    transport: Transport,
    id: u32,
    offset: u64,
    bytes: u64,
    mode: u32,
) -> Result<Fetched, i32> {
    let mut out = Fetched {
        pieces: [const {
            mmap::PartMap {
                handle: None,
                at: 0,
                pages: 0,
                offset: 0,
            }
        }; PARTS_MAX],
        count: 0,
        writable: false,
    };
    let mut from = 0;
    loop {
        let mut w = Writer::new();
        head(Method::MemfdMap, id, &mut w)?;
        w.u64(offset)
            .and_then(|()| w.u64(bytes))
            .and_then(|()| w.u32(mode))
            .and_then(|()| w.u32(from))
            .map_err(|_| EIO)?;
        let mut answer = rpc(transport, w.as_bytes(), None)?;
        let mut r = answer.reader();
        let (_size, count, next, writable) = (
            r.u64().map_err(|_| EIO)?,
            r.u32().map_err(|_| EIO)? as usize,
            r.u32().map_err(|_| EIO)?,
            r.u32().map_err(|_| EIO)?,
        );
        out.writable = writable == 1;
        if count > MAP_PARTS || answer.handles.len() != count || out.count + count > PARTS_MAX {
            return Err(EIO);
        }
        let mut spans = [(0u64, 0u64); MAP_PARTS];
        for span in spans.iter_mut().take(count) {
            *span = (r.u64().map_err(|_| EIO)?, r.u64().map_err(|_| EIO)?);
        }
        for (k, &(start, length)) in spans.iter().enumerate().take(count) {
            let handle = answer.handles.take::<Memory>(k).map_err(|_| EIO)?;
            // The part meets the range: from its start or the range's, to its end or the range's.
            let low = start.max(offset);
            let high = (start + length).min(offset + bytes);
            if high <= low {
                return Err(EIO);
            }
            out.pieces[out.count] = mmap::PartMap {
                handle: Some(handle),
                at: ((low - offset) / PAGE as u64) as usize,
                pages: ((high - low) / PAGE as u64) as usize,
                offset: ((low - start) / PAGE as u64) as usize,
            };
            out.count += 1;
        }
        if next == NO_MORE {
            return Ok(out);
        }
        from = next;
    }
}

/// `mmap` of the memfd `id`: a shared mapping shows the parts of the file (writable when `prot`
/// asks, and no seal forbids), a private one that is not written shows them for reading and one
/// that is written gets a copy of the range. The range past the pages the file has is a mapping
/// with no access, and a reference to it is SIGBUS; it does not follow a later growth of the
/// file. EPERM for a write mapping of a file with `F_SEAL_WRITE` or `F_SEAL_FUTURE_WRITE`.
pub fn map(
    transport: Transport,
    id: u32,
    addr: usize,
    len: usize,
    prot: c_int,
    flags: c_int,
    offset: u64,
) -> Result<usize, c_int> {
    if len == 0 {
        return Err(EINVAL);
    }
    let kind = flags & (MAP_SHARED | MAP_PRIVATE);
    if kind == 0 || kind == (MAP_SHARED | MAP_PRIVATE) {
        return Err(EINVAL);
    }
    let shared = kind == MAP_SHARED;
    let fixed = flags & mmap::MAP_FIXED != 0;
    let pages = len.div_ceil(PAGE);
    let bytes = (pages * PAGE) as u64;
    offset.checked_add(bytes).ok_or(EOVERFLOW)?;
    let writes = prot & PROT_WRITE != 0;
    if prot & PROT_EXEC != 0 {
        // As for the other shared mappings; a private one that is written is a copy.
        return Err(ENOTSUP);
    }
    if !shared && writes {
        return private_copy(transport, id, addr, len, prot, flags, offset, bytes);
    }
    // A shared mapping that is not written still may be given write access later (`mprotect`),
    // unless a seal forbids it; a private one that is not written never.
    let mode = match (shared, writes) {
        (true, true) => MAP_MODE_WRITE,
        (true, false) => MAP_MODE_WRITE_IF,
        (false, _) => MAP_MODE_READ,
    };
    let mut fetched = fetch(transport, id, offset, bytes, mode)?;
    let covered = fetched.pieces[..fetched.count]
        .iter()
        .map(|p| p.at + p.pages)
        .max()
        .unwrap_or(0);
    let base = mmap::memory_parts(
        addr,
        pages,
        prot,
        fixed,
        fetched.writable,
        covered,
        &mut fetched.pieces[..fetched.count],
    )?;
    if covered < pages {
        mmap::mark_past_end(base + covered * PAGE, base + pages * PAGE, prot);
    }
    Ok(base)
}

/// A private mapping that is written: an object of the caller's own with the range copied in.
#[allow(clippy::too_many_arguments)]
fn private_copy(
    transport: Transport,
    id: u32,
    addr: usize,
    len: usize,
    prot: c_int,
    flags: c_int,
    offset: u64,
    bytes: u64,
) -> Result<usize, c_int> {
    let mut fetched = fetch(transport, id, offset, bytes, MAP_MODE_READ)?;
    // Written first, then given its access.
    let copy = mmap::mmap(
        addr,
        len,
        PROT_READ | PROT_WRITE,
        (flags & !MAP_SHARED) | mmap::MAP_ANONYMOUS | MAP_PRIVATE,
        None,
    )?;
    let covered = fetched.pieces[..fetched.count]
        .iter()
        .map(|p| p.at + p.pages)
        .max()
        .unwrap_or(0);
    if covered > 0 {
        let shown = match mmap::memory_parts(
            0,
            covered,
            PROT_READ,
            false,
            false,
            covered,
            &mut fetched.pieces[..fetched.count],
        ) {
            Ok(shown) => shown,
            Err(errno) => {
                let _ = mmap::munmap(copy, len);
                return Err(errno);
            }
        };
        // SAFETY: both ranges are mapped, `covered` pages long at least, and are two mappings.
        unsafe {
            core::ptr::copy_nonoverlapping(shown as *const u8, copy as *mut u8, covered * PAGE)
        };
        let _ = mmap::munmap(shown, covered * PAGE);
    }
    if prot != (PROT_READ | PROT_WRITE)
        && let Err(errno) = mmap::mprotect(copy, len, prot)
    {
        let _ = mmap::munmap(copy, len);
        return Err(errno);
    }
    Ok(copy)
}
