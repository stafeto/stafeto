// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `memfd_create` and what a memfd does apart from the descriptors of the pipes (proto_pipe::memfd):
//! the file is kept by the pipe service as up to eight parts, each a memory object the process
//! that grew the file made and paid for. `ftruncate` and `posix_fallocate` grow it by a part
//! (the quota of the caller pays), `mmap` shows the parts one after the other, the seals are
//! `fcntl`'s F_ADD_SEALS and F_GET_SEALS. `read`, `write`, `pread`, `pwrite` and `lseek` ask the
//! service for the place and the count of the call (MEMFD_RW: the offset is the open file
//! description's, so the service keeps it) and move the bytes through a window of the parts that
//! the layer maps for the call; `mremap` of a mapping of a memfd maps the parts of the new range
//! (the layer remembers which file a mapping shows).

use crate::constants::*;
use crate::mmap::{self, MAP_PRIVATE, MAP_SHARED, PROT_EXEC, PROT_READ, PROT_WRITE};
use core::ffi::c_int;
use posix_fs::{Target, Transport};
use proto_pipe::memfd::{
    ALLOW_SEALING, MAP_MODE_READ, MAP_MODE_WRITE, MAP_MODE_WRITE_IF, MAP_MODE_ZERO, MAP_PARTS,
    NAME_KEPT, NO_MORE,
    NOEXEC_SEAL, PARTS_MAX, RW_AT, RW_READ, RW_SEEK, RW_WRITE, SEALS_ADD, SEALS_GET, SIZE_MAX,
};
use proto_pipe::{Endpoint, Method};
use proto_wire::{Reader, Status, Writer};
use rt::abi::MESSAGE_MAX;
use rt::handle::{Incoming, Memory, Outgoing};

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

/// Runs `f` on the memfd the descriptor `number` names, which the call holds while it runs (a
/// close in another thread waits). None for a descriptor of any other kind, with nothing done.
pub fn with_memfd<R>(
    number: c_int,
    f: impl FnOnce(Transport, u32) -> Result<R, i32>,
) -> Option<Result<R, i32>> {
    let fd = u32::try_from(number).ok()?;
    // The kind is looked at under the lock of the files without a hold; the call holds the
    // descriptor once it is a memfd.
    let seen = crate::shared::with_fd(fd, |files| files.target(fd).map_err(crate::error)).ok()?;
    if !matches!(seen, Target::Pipe(id) if proto_pipe::memfd::is_memfd(id)) {
        return None;
    }
    let result = crate::shared::held(fd, |transport, target| match target {
        Target::Pipe(id) if proto_pipe::memfd::is_memfd(id) => f(transport, id).map(Some),
        _ => Ok(None),
    });
    match result {
        Ok(Some(value)) => Some(Ok(value)),
        // The descriptor changed its kind since it was looked at: the caller goes its way.
        Ok(None) => None,
        Err(errno) => Some(Err(errno)),
    }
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

/// One request to the pipe service. A grow (`part` the bytes of the part) sends the memory
/// object itself, the one handle there is: the service checks that it holds the only reference,
/// so the caller keeps no way to write the part later. A send that an interrupt took (the
/// service never saw it) took the handle too, and the part is made again.
#[inline(never)]
fn rpc(transport: Transport, request: &[u8], part: Option<u64>) -> Result<Answer, i32> {
    let pipes = transport.pipes().map_err(crate::error)?;
    let reply = loop {
        let mut handles = Outgoing::new();
        if let Some(bytes) = part {
            let object = rt::sys::mem_create(bytes).map_err(|_| ENOSPC)?;
            let _ = handles.push(object.erase());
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
        proto_pipe::memfd::NO_DATA => ENXIO,
        proto_pipe::INVALID => EINVAL,
        proto_pipe::BAD_FD => EBADF,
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
/// gives it to the service. A shortening zeroes the bytes that leave the file (also under a write
/// seal). EPERM when a seal forbids the change (`F_SEAL_SHRINK`, `F_SEAL_GROW`), ENOSPC past
/// eight parts or 256 MiB.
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
        let was = r.u64().map_err(|_| EIO)?;
        if done == 1 {
            // The bytes that left the file read as zeros when the file grows again within its
            // parts: they are zeroed now, through a map the service gives for the cut range
            // whatever the seals say. A file that grew back over the range meanwhile refuses it
            // (EPERM): its bytes are the file's again.
            if was > length && !cfg!(feature = "break-memfd-no-zero") {
                match zero(transport, id, length, was) {
                    Err(EPERM) => {}
                    other => other?,
                }
            }
            return Ok(());
        }
        let missing = length.div_ceil(PAGE as u64) * PAGE as u64 - capacity;
        let mut w = Writer::new();
        head(Method::MemfdGrow, id, &mut w)?;
        w.u64(capacity).map_err(|_| EIO)?;
        w.u64(length).map_err(|_| EIO)?;
        match rpc(transport, w.as_bytes(), Some(missing)) {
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
    let base = show(transport, id, addr, fixed, false, pages, prot, mode, offset)?;
    // The layer remembers which file the pages show (`remap`).
    mmap::heap_memfd(|maps| {
        maps.record(Tag {
            address: base,
            pages,
            id,
            mode,
            offset,
        })
    });
    Ok(base)
}

/// The pages `[offset, offset + pages * PAGE)` of the file `id` as a mapping with `prot`: at
/// `addr` when `fixed` (and then, with `free`, only where nothing is mapped), else anywhere. The
/// pages past the capacity of the file are a mapping with no access that a reference to is
/// SIGBUS.
#[allow(clippy::too_many_arguments)]
fn show(
    transport: Transport,
    id: u32,
    addr: usize,
    fixed: bool,
    free: bool,
    pages: usize,
    prot: c_int,
    mode: u32,
    offset: u64,
) -> Result<usize, c_int> {
    let mut fetched = fetch(transport, id, offset, (pages * PAGE) as u64, mode)?;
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
        free,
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

/// The mappings of memfds a process has made: where each is, which file and which bytes of it it
/// shows. `mremap` finds the file here (the mapping alone does not name it). An entry goes when
/// a call releases a page of its range (`munmap`, a mapping over it).
pub(crate) struct Maps {
    tags: [Option<Tag>; MAPS_MAX],
}

/// The mappings of memfds the table holds (a mapping past them has no `mremap`).
const MAPS_MAX: usize = 32;

#[derive(Clone, Copy)]
pub(crate) struct Tag {
    address: usize,
    pages: usize,
    id: u32,
    /// The mode of the MEMFD_MAP that made the mapping.
    mode: u32,
    /// The byte of the file the first page shows.
    offset: u64,
}

impl Maps {
    pub(crate) const fn new() -> Maps {
        Maps {
            tags: [None; MAPS_MAX],
        }
    }

    /// The entries that meet `[address, address + pages * PAGE)` go.
    pub(crate) fn forget(&mut self, address: usize, pages: usize) {
        let end = address.saturating_add(pages * PAGE);
        for tag in self.tags.iter_mut() {
            if let Some(t) = tag
                && t.address < end
                && address < t.address + t.pages * PAGE
            {
                *tag = None;
            }
        }
    }

    fn record(&mut self, tag: Tag) {
        self.forget(tag.address, tag.pages);
        if let Some(place) = self.tags.iter_mut().find(|t| t.is_none()) {
            *place = Some(tag);
        }
    }

    /// The entry whose range holds `[address, address + pages * PAGE)`.
    fn find(&self, address: usize, pages: usize) -> Option<Tag> {
        self.tags
            .iter()
            .flatten()
            .copied()
            .find(|t| t.address <= address && address + pages * PAGE <= t.address + t.pages * PAGE)
    }
}

/// The pages a window of the bytes of a call shows at once: 256 KiB.
const WINDOW_PAGES: usize = 64;

/// The answer of MEMFD_RW.
struct Place {
    place: u64,
    count: u64,
    capacity: u64,
    done: bool,
}

/// One MEMFD_RW: the arithmetic of a read, a write or a seek on the file `id`.
fn place(
    transport: Transport,
    id: u32,
    operation: u32,
    length: u64,
    position: i64,
    mode: u32,
) -> Result<Place, i32> {
    let mut w = Writer::new();
    head(Method::MemfdRw, id, &mut w)?;
    w.u32(operation)
        .and_then(|()| w.u64(length))
        .and_then(|()| w.u64(position as u64))
        .and_then(|()| w.u32(mode))
        .map_err(|_| EIO)?;
    let answer = rpc(transport, w.as_bytes(), None)?;
    let mut r = answer.reader();
    let place = r.u64().map_err(|_| EIO)?;
    let count = r.u64().map_err(|_| EIO)?;
    let _size = r.u64().map_err(|_| EIO)?;
    let capacity = r.u64().map_err(|_| EIO)?;
    let done = r.u32().map_err(|_| EIO)? == 1;
    Ok(Place {
        place,
        count,
        capacity,
        done,
    })
}

/// Runs `f(pointer, bytes, done)` over the bytes `[place, place + count)` of the file, a window of
/// at most `WINDOW_PAGES` pages of its parts at a time, each mapped for the step alone (for
/// writing when `write`): `pointer` is the first byte of the step, `bytes` its length and `done`
/// the bytes of the earlier steps.
fn through(
    transport: Transport,
    id: u32,
    place: u64,
    count: u64,
    mode: u32,
    mut f: impl FnMut(*mut u8, usize, usize),
) -> Result<(), i32> {
    let prot = if mode == MAP_MODE_READ {
        PROT_READ
    } else {
        PROT_READ | PROT_WRITE
    };
    let mut done = 0u64;
    while done < count {
        let at = place + done;
        let first = at & !(PAGE as u64 - 1);
        let lead = (at - first) as usize;
        let bytes = (count - done).min((WINDOW_PAGES * PAGE - lead) as u64) as usize;
        let pages = (lead + bytes).div_ceil(PAGE);
        let mut fetched = fetch(transport, id, first, (pages * PAGE) as u64, mode)?;
        let covered = fetched.pieces[..fetched.count]
            .iter()
            .map(|p| p.at + p.pages)
            .max()
            .unwrap_or(0);
        if covered < pages {
            // The size of the file is within its parts: a range without a part is a bug.
            return Err(EIO);
        }
        let base = mmap::memory_parts(
            0,
            pages,
            prot,
            false,
            false,
            fetched.writable,
            covered,
            &mut fetched.pieces[..fetched.count],
        )?;
        f((base + lead) as *mut u8, bytes, done as usize);
        let _ = mmap::munmap(base, pages * PAGE);
        done += bytes as u64;
    }
    Ok(())
}

/// The bytes `[from, to)` of the file are zero.
fn zero(transport: Transport, id: u32, from: u64, to: u64) -> Result<(), i32> {
    through(transport, id, from, to - from, MAP_MODE_ZERO, |pointer, bytes, _| {
        // SAFETY: `through` mapped `bytes` writable bytes from `pointer` for this call.
        unsafe { core::ptr::write_bytes(pointer, 0, bytes) }
    })
}

/// `read` (`at` None: at the offset of the description, which moves) or `pread` (`at` the
/// offset) on the memfd `id`: the bytes read, 0 at the end of the file.
pub fn read(transport: Transport, id: u32, out: &mut [u8], at: Option<u64>) -> Result<usize, i32> {
    #[cfg(feature = "break-memfd-layer-offset")]
    if at.is_none() {
        let from = local::get(id);
        let n = read(transport, id, out, Some(from))?;
        local::set(id, from + n as u64);
        return Ok(n);
    }
    let (position, mode) = match at {
        Some(at) => (i64::try_from(at).map_err(|_| EINVAL)?, RW_AT),
        None => (0, 0),
    };
    let got = place(transport, id, RW_READ, out.len() as u64, position, mode)?;
    let base = out.as_mut_ptr();
    through(
        transport,
        id,
        got.place,
        got.count,
        MAP_MODE_READ,
        |pointer, bytes, done| {
            // SAFETY: `through` mapped `bytes` readable bytes from `pointer`, and `done + bytes` is
            // within the `count` bytes of `out` that the service gave.
            unsafe { core::ptr::copy_nonoverlapping(pointer, base.add(done), bytes) }
        },
    )?;
    Ok(got.count as usize)
}

/// `write` (`at` None) or `pwrite` on the memfd `id`: all the bytes. A write past the capacity of
/// the file first grows it by a part of the caller's own (the quota of the caller pays).
pub fn write(transport: Transport, id: u32, bytes: &[u8], at: Option<u64>) -> Result<usize, i32> {
    #[cfg(feature = "break-memfd-layer-offset")]
    if at.is_none() {
        let from = local::get(id);
        let n = write(transport, id, bytes, Some(from))?;
        local::set(id, from + n as u64);
        return Ok(n);
    }
    let (position, mode) = match at {
        Some(at) => (i64::try_from(at).map_err(|_| EINVAL)?, RW_AT),
        None => (0, 0),
    };
    // The capacity moves when two writers grow the file at once: ask again.
    for _ in 0..4 {
        let got = place(transport, id, RW_WRITE, bytes.len() as u64, position, mode)?;
        if !got.done {
            let end = got.place + bytes.len() as u64;
            let missing = end.div_ceil(PAGE as u64) * PAGE as u64 - got.capacity;
            let mut w = Writer::new();
            head(Method::MemfdGrow, id, &mut w)?;
            w.u64(got.capacity)
                .and_then(|()| w.u64(end))
                .map_err(|_| EIO)?;
            match rpc(transport, w.as_bytes(), Some(missing)) {
                Err(STALE) | Ok(_) => continue,
                Err(errno) => return Err(errno),
            }
        }
        let source = bytes.as_ptr();
        through(
            transport,
            id,
            got.place,
            got.count,
            MAP_MODE_WRITE,
            |pointer, count, done| {
                // SAFETY: `through` mapped `count` writable bytes from `pointer`, and `done + count`
                // is within `bytes`.
                unsafe { core::ptr::copy_nonoverlapping(source.add(done), pointer, count) }
            },
        )?;
        return Ok(got.count as usize);
    }
    Err(EAGAIN)
}

/// `lseek` on the memfd `id`: the new offset of the description. `whence` is SEEK_SET to
/// SEEK_HOLE (0 to 4); ENXIO for SEEK_DATA and SEEK_HOLE at or past the end.
pub fn seek(transport: Transport, id: u32, offset: i64, whence: c_int) -> Result<i64, i32> {
    let whence = u32::try_from(whence).map_err(|_| EINVAL)?;
    if cfg!(feature = "break-memfd-layer-offset") {
        return seek_locally(transport, id, offset, whence);
    }
    let got = place(transport, id, RW_SEEK, 0, offset, whence)?;
    i64::try_from(got.place).map_err(|_| EOVERFLOW)
}

/// `lseek` of `break-memfd-layer-offset`: the offset is the process's own.
#[cfg(feature = "break-memfd-layer-offset")]
fn seek_locally(transport: Transport, id: u32, offset: i64, whence: u32) -> Result<i64, i32> {
    let base = match whence {
        1 => local::get(id) as i64,
        2 => place(transport, id, RW_SEEK, 0, 0, 2)?.place as i64,
        _ => 0,
    };
    let target = u64::try_from(base + offset).map_err(|_| EINVAL)?;
    local::set(id, target);
    Ok(target as i64)
}

#[cfg(not(feature = "break-memfd-layer-offset"))]
fn seek_locally(_: Transport, _: u32, _: i64, _: u32) -> Result<i64, i32> {
    Err(ENOSYS)
}

/// The offsets a process keeps for itself under `break-memfd-layer-offset`.
#[cfg(feature = "break-memfd-layer-offset")]
mod local {
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    static IDS: [AtomicU32; 16] = [const { AtomicU32::new(0) }; 16];
    static OFFSETS: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];

    fn slot(id: u32) -> usize {
        for (k, held) in IDS.iter().enumerate() {
            if held.load(Ordering::SeqCst) == id {
                return k;
            }
        }
        for (k, held) in IDS.iter().enumerate() {
            if held
                .compare_exchange(0, id, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                OFFSETS[k].store(0, Ordering::SeqCst);
                return k;
            }
        }
        0
    }

    pub fn get(id: u32) -> u64 {
        OFFSETS[slot(id)].load(Ordering::SeqCst)
    }

    pub fn set(id: u32, offset: u64) {
        OFFSETS[slot(id)].store(offset, Ordering::SeqCst);
    }
}

/// relibc's `MREMAP_*`.
pub const MREMAP_MAYMOVE: c_int = 1;
pub const MREMAP_FIXED: c_int = 2;
pub const MREMAP_DONTUNMAP: c_int = 4;

/// `mremap` of a mapping `mmap` made of a memfd (the layer remembers it): the range
/// `[old, old + old_len)` becomes `new_len` bytes long, shorter by unmapping the end, longer by
/// the pages of the file that follow (at the same place when nothing is mapped after the range,
/// else, with `MREMAP_MAYMOVE`, at a new place and the old pages unmapped). ENOSYS for any other
/// mapping and for `MREMAP_FIXED` and `MREMAP_DONTUNMAP`, ENOMEM for a growth that has no room
/// without `MREMAP_MAYMOVE` and for a growth of a file this process holds no descriptor of (the
/// parts that follow come from the service, which names the file to its holders).
pub fn remap(old: usize, old_len: usize, new_len: usize, flags: c_int) -> Result<usize, c_int> {
    if flags & !(MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP) != 0 {
        return Err(EINVAL);
    }
    if !old.is_multiple_of(PAGE) || old_len == 0 || new_len == 0 {
        return Err(EINVAL);
    }
    if flags & (MREMAP_FIXED | MREMAP_DONTUNMAP) != 0 {
        return Err(ENOSYS);
    }
    let old_pages = old_len.div_ceil(PAGE);
    let new_pages = new_len.div_ceil(PAGE);
    old.checked_add(old_pages * PAGE).ok_or(EINVAL)?;
    let tag = mmap::heap_memfd(|maps| maps.find(old, old_pages)).ok_or(ENOSYS)?;
    let start = tag.offset + (old - tag.address) as u64;
    let now = |address, pages, offset| Tag {
        address,
        pages,
        offset,
        ..tag
    };
    if new_pages == old_pages {
        return Ok(old);
    }
    if new_pages < old_pages {
        mmap::munmap(old + new_pages * PAGE, (old_pages - new_pages) * PAGE)?;
        mmap::heap_memfd(|maps| maps.record(now(old, new_pages, start)));
        return Ok(old);
    }
    start.checked_add((new_pages * PAGE) as u64).ok_or(ENOMEM)?;
    // The file is named to its holders: one descriptor of it asks for the parts.
    let number = crate::shared::with_files(|files| {
        files
            .descriptors()
            .find(|(_, target, _)| *target == Target::Pipe(tag.id))
            .map(|(number, _, _)| number)
            .ok_or(ENOMEM)
    })?;
    crate::shared::held(number, |transport, _| {
        let prot = mmap::prot_at(old).ok_or(ENOMEM)?;
        if cfg!(feature = "break-memfd-remap-copy") {
            // Anonymous memory with a copy of the pages: nothing of the file follows.
            let moved = mmap::mmap(
                0,
                new_pages * PAGE,
                PROT_READ | PROT_WRITE,
                mmap::MAP_PRIVATE | mmap::MAP_ANONYMOUS,
                None,
            )?;
            // SAFETY: both ranges are mapped, `old_pages` pages long at least, and are two
            // mappings.
            unsafe {
                core::ptr::copy_nonoverlapping(old as *const u8, moved as *mut u8, old_pages * PAGE)
            };
            mmap::munmap(old, old_pages * PAGE)?;
            return Ok(moved);
        }
        let tail = old + old_pages * PAGE;
        let added = new_pages - old_pages;
        let in_place = show(
            transport,
            tag.id,
            tail,
            true,
            true,
            added,
            prot,
            tag.mode,
            start + (old_pages * PAGE) as u64,
        );
        match in_place {
            Ok(_) => {
                mmap::heap_memfd(|maps| maps.record(now(old, new_pages, start)));
                Ok(old)
            }
            Err(ENOMEM) if flags & MREMAP_MAYMOVE != 0 => {
                let moved = show(
                    transport, tag.id, 0, false, false, new_pages, prot, tag.mode, start,
                )?;
                mmap::munmap(old, old_pages * PAGE)?;
                mmap::heap_memfd(|maps| maps.record(now(moved, new_pages, start)));
                Ok(moved)
            }
            Err(errno) => Err(errno),
        }
    })
}
