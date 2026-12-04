// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls of the memfds (proto_pipe::memfd) in the program of the service: the five methods,
//! and the handles of the parts, which the library of the service (`pipe::memfd`) numbers by slot
//! and the program keeps.

use super::*;
use pipe::memfd::Part;
use proto_pipe::memfd::{MAP_PARTS, NAME_KEPT, NO_SPACE, PARTS};
use rt::abi::Access;

/// The bytes of a page.
const PAGE: u64 = 4096;

/// Where the service maps one page of a part to zero the tail of a shortened file: an address of
/// its own, past that of the page of the generations.
const ZERO_ADDRESS: usize = 0x0F10_0000;

impl PipeService {
    /// MEMFD_CREATE: the flags and the name.
    pub(super) fn memfd_create(
        &mut self,
        s: &mut Session<Client, 0>,
        r: &mut Request<'_>,
    ) -> Answer {
        let mut body = r.body();
        let Ok(flags) = body.u32() else {
            return Answer::Status(Status::BadSize);
        };
        let left = body.left();
        if left > NAME_KEPT || !r.handles.is_empty() {
            return Answer::Status(Status::BadSize);
        }
        let Ok(name) = body.bytes(left) else {
            return Answer::Status(Status::BadSize);
        };
        if body.finish().is_err() {
            return Answer::Status(Status::BadSize);
        }
        if s.data.held.count() + self.named.reservations(s.label()) + 1 > HELD_MAX {
            return status(proto_pipe::MFILE);
        }
        match self
            .pipes
            .memfd_create(&mut s.data.held, s.data.root, flags, name)
        {
            Ok(id) => words(r, &[id]),
            Err(code) => status(code),
        }
    }

    /// MEMFD_TRUNCATE: the end and the size. Reply: whether the size is set, the capacity and the
    /// size the file had.
    pub(super) fn memfd_truncate(
        &mut self,
        s: &mut Session<Client, 0>,
        r: &mut Request<'_>,
    ) -> Answer {
        let mut body = r.body();
        let (end, size) = match (Endpoint::parse(&mut body), body.u64()) {
            (Ok(end), Ok(size)) if body.finish().is_ok() && r.handles.is_empty() => (end, size),
            _ => return Answer::Status(Status::BadSize),
        };
        match self.pipes.memfd_truncate(&s.data.held, end, size) {
            Ok((done, capacity, was)) => {
                // The bytes of the page that holds the new end, from the end on, are no bytes of
                // the file now and a seal may keep the holders from writing them: the service
                // zeroes them itself.
                if done && was > size && !size.is_multiple_of(PAGE) {
                    self.zero_tail(end, size);
                }
                let w = r.reply();
                if w.u32(0).is_err()
                    || w.u32(u32::from(done)).is_err()
                    || w.u64(capacity).is_err()
                    || w.u64(was).is_err()
                {
                    return Answer::Status(Status::BadSize);
                }
                Answer::Reply(Outgoing::new())
            }
            Err(code) => status(code),
        }
    }

    /// Zeroes `[size, round_up(size))` of the memfd `end` (at most 4,095 bytes): the page that
    /// holds `size` is mapped read-write at `ZERO_ADDRESS` for the time it takes, which spends no
    /// place of the table of mappings for good.
    fn zero_tail(&self, end: Endpoint, size: u64) {
        let Some((slot, at)) = self.pipes.memfd_locate(end, size) else {
            return;
        };
        let Some(part) = self.parts[slot].as_ref() else {
            return;
        };
        let from = (at % PAGE) as usize;
        if sys::mem_map(
            &self.process,
            part,
            at - at % PAGE,
            PAGE,
            ZERO_ADDRESS,
            Access::ReadWrite,
        )
        .is_err()
        {
            return;
        }
        // SAFETY: the page is this service's own mapping at ZERO_ADDRESS, mapped read-write
        // just now, and `from` is below its length.
        unsafe {
            core::ptr::write_bytes((ZERO_ADDRESS + from) as *mut u8, 0, PAGE as usize - from);
            let _ = sys::mem_unmap(&self.process, ZERO_ADDRESS, PAGE);
        }
    }

    /// MEMFD_GROW: a part, which the service keeps.
    pub(super) fn memfd_grow(&mut self, s: &mut Session<Client, 0>, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let (end, seen, size) = match (Endpoint::parse(&mut body), body.u64(), body.u64()) {
            (Ok(end), Ok(seen), Ok(size)) if body.finish().is_ok() => (end, seen, size),
            _ => return Answer::Status(Status::BadSize),
        };
        // One memory object that may be mapped for reading and writing, copied and moved on.
        let wanted = Rights::MAP_READ
            .union(Rights::MAP_WRITE)
            .union(Rights::DUPLICATE)
            .union(Rights::TRANSFER);
        if r.handles.len() != 1
            || !matches!(r.handles.info(0), Some((ObjectKind::Memory, rights)) if rights.contains(wanted))
        {
            return Answer::Status(Status::BadSize);
        }
        let memory = match r.handles.take::<Memory>(0) {
            Ok(memory) => memory,
            Err(e) => return Answer::Status(Status::Kernel(e)),
        };
        let Ok(info) = sys::memory_info(&memory) else {
            return Answer::Status(Status::BadSize);
        };
        match self.pipes.memfd_grow(
            &s.data.held,
            end,
            s.data.root,
            seen,
            size,
            Part {
                bytes: info.size,
                refs: info.refs,
                mappings: info.mappings,
            },
        ) {
            Ok(slot) => {
                self.parts[slot] = Some(memory);
                Answer::Status(Status::Ok)
            }
            // The handle closes with `memory`.
            Err(code) => status(code),
        }
    }

    /// MEMFD_MAP: the parts of a range, as handles.
    pub(super) fn memfd_map(&mut self, s: &mut Session<Client, 0>, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let parsed = (
            Endpoint::parse(&mut body),
            body.u64(),
            body.u64(),
            body.u32(),
            body.u32(),
        );
        let (end, offset, length, mode, from) = match parsed {
            (Ok(end), Ok(offset), Ok(length), Ok(mode), Ok(from))
                if body.finish().is_ok() && r.handles.is_empty() =>
            {
                (end, offset, length, mode, from)
            }
            _ => return Answer::Status(Status::BadSize),
        };
        let out = match self
            .pipes
            .memfd_map(&s.data.held, end, offset, length, mode, from)
        {
            Ok(out) => out,
            Err(code) => return status(code),
        };
        let rights = Rights::MAP_READ
            .union(Rights::DUPLICATE)
            .union(Rights::TRANSFER);
        let rights = if out.writable {
            rights.union(Rights::MAP_WRITE)
        } else {
            rights
        };
        let mut handles = Outgoing::new();
        for &(slot, _, _) in &out.parts[..out.count] {
            let Some(part) = self.parts[usize::from(slot)].as_ref() else {
                return status(proto_pipe::BAD_FD);
            };
            let Ok(copy) = sys::handle_duplicate(part, rights) else {
                return Answer::Status(Status::Kernel(Error::NoMemory));
            };
            if handles.push(copy.erase()).is_err() {
                return Answer::Status(Status::BadSize);
            }
        }
        let w = r.reply();
        if w.u32(0).is_err()
            || w.u64(out.size).is_err()
            || w.u32(out.count as u32).is_err()
            || w.u32(out.next).is_err()
            || w.u32(u32::from(out.writable)).is_err()
        {
            return Answer::Status(Status::BadSize);
        }
        for &(_, start, bytes) in &out.parts[..out.count] {
            if w.u64(start).is_err() || w.u64(bytes).is_err() {
                return Answer::Status(Status::BadSize);
            }
        }
        Answer::Reply(handles)
    }

    /// MEMFD_RW: the arithmetic of a read, a write or a seek (the bytes move in the caller).
    pub(super) fn memfd_rw(&mut self, s: &mut Session<Client, 0>, r: &mut Request<'_>) -> Answer {
        let mut body = r.body();
        let parsed = (
            Endpoint::parse(&mut body),
            body.u32(),
            body.u64(),
            body.u64(),
            body.u32(),
        );
        let (end, operation, length, position, mode) = match parsed {
            (Ok(end), Ok(operation), Ok(length), Ok(position), Ok(mode))
                if body.finish().is_ok() && r.handles.is_empty() =>
            {
                (end, operation, length, position as i64, mode)
            }
            _ => return Answer::Status(Status::BadSize),
        };
        match self
            .pipes
            .memfd_rw(&s.data.held, end, operation, length, position, mode)
        {
            Ok(out) => {
                let w = r.reply();
                if w.u32(0).is_err()
                    || w.u64(out.place).is_err()
                    || w.u64(out.count).is_err()
                    || w.u64(out.size).is_err()
                    || w.u64(out.capacity).is_err()
                    || w.u32(u32::from(out.done)).is_err()
                {
                    return Answer::Status(Status::BadSize);
                }
                Answer::Reply(Outgoing::new())
            }
            Err(code) => status(code),
        }
    }

    /// MEMFD_SEALS: the seals, or with more of them.
    pub(super) fn memfd_seals(
        &mut self,
        s: &mut Session<Client, 0>,
        r: &mut Request<'_>,
    ) -> Answer {
        let mut body = r.body();
        let (end, op, seals) = match (Endpoint::parse(&mut body), body.u32(), body.u32()) {
            (Ok(end), Ok(op), Ok(seals)) if body.finish().is_ok() && r.handles.is_empty() => {
                (end, op, seals)
            }
            _ => return Answer::Status(Status::BadSize),
        };
        match self.pipes.memfd_seals(&s.data.held, end, op, seals) {
            Ok(now) => words(r, &[now]),
            Err(code) => status(code),
        }
    }
}

const _: () = assert!(MAP_PARTS == 4 && PARTS == 128 && NO_SPACE == 724);
