// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The memfds of the pipe service (proto_pipe::memfd): a table of MEMFDS descriptions, each an
//! anonymous file of up to PARTS_MAX parts, and the table of the PARTS parts of all of them. A
//! part is a memory object the grower made; the service holds its handle (the program of the
//! service keeps the handles by part slot, as it keeps those of the passes) and pays for it with
//! a line of this table alone. Every operation is O(PARTS_MAX) or O(MEMFDS) (the count of the
//! live ones of a root at a create).

use crate::event::QUEUE_BASE as EVENT_QUEUE_BASE;
use crate::{BAD_FD, End, Held, INVALID, MFILE, NFILE, NONBLOCK, Pipes};
use proto_pipe::Endpoint;
use proto_pipe::RDWR;
use proto_pipe::event::EVENTFDS;
use proto_pipe::memfd::{
    ALLOW_SEALING, MAP_MODE_READ, MAP_MODE_WRITE, MAP_MODE_WRITE_IF, MAP_MODE_ZERO, MAP_PARTS,
    MEMFD_END, MEMFDS, MEMFDS_PER_ROOT, NAME_KEPT, NO_DATA, NO_MORE, NO_SPACE, NOEXEC_SEAL, PARTS,
    PARTS_MAX, PARTS_PER_ROOT, RW_AT, RW_READ, RW_SEEK, RW_WRITE, SEAL_EXEC, SEAL_FUTURE_WRITE,
    SEAL_GROW, SEAL_SEAL, SEAL_SHRINK, SEAL_WRITE, SEALED, SEALS_ADD, SEALS_ALL, SEALS_GET,
    SIZE_MAX, STALE, WHENCE_CUR, WHENCE_DATA, WHENCE_END, WHENCE_HOLE, WHENCE_SET,
};
use proto_wire::watch;

/// The bytes of a page: the unit of the parts.
pub const PAGE: u64 = 4096;

/// A memfd: the sessions that hold it, its size, its seals and its parts, and who made it.
#[derive(Clone, Copy)]
pub(super) struct Memfd {
    live: bool,
    nonblock: bool,
    pub(super) refs: u16,
    seals: u8,
    parts: u8,
    name_len: u8,
    size: u32,
    capacity: u32,
    root: u64,
    /// The offset of the open file description, which every session that holds it shares.
    offset: u64,
    /// The part slots, in the order of the file.
    slots: [u8; PARTS_MAX],
    name: [u8; NAME_KEPT],
}

impl Memfd {
    const FREE: Memfd = Memfd {
        live: false,
        nonblock: false,
        refs: 0,
        seals: 0,
        parts: 0,
        name_len: 0,
        size: 0,
        capacity: 0,
        root: 0,
        offset: 0,
        slots: [0; PARTS_MAX],
        name: [0; NAME_KEPT],
    };
}

/// The memfds, their parts and the work left after sessions went.
pub struct Memfds {
    pub(super) m: [Memfd; MEMFDS],
    /// The bytes of each part slot.
    bytes: [u32; PARTS],
    /// The part slots in use, and those whose handle the program of the service closes (they are
    /// in use until it did).
    used: u128,
    closing: u128,
    /// The root whose grow made each part, and the group of the parts that the last close of a
    /// memfd freed together (the handles of a group close in one step).
    part_root: [u64; PARTS],
    part_group: [u32; PARTS],
    group: u32,
    pub(super) dropping: [u16; MEMFDS],
    pub(super) dirty: u64,
    /// The one list every watch of a memfd waits at when it asks for nothing a memfd gives (it is
    /// never woken): a memfd is always ready for reading and writing.
    sink: End,
}

/// The number of the queue of the watches of the memfds, after those of the eventfds.
pub const QUEUE: u32 = EVENT_QUEUE_BASE + EVENTFDS as u32;

/// The part a grow brings, as the kernel says of its object: the bytes, the references that keep it
/// and its mappings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    pub bytes: u64,
    pub refs: u64,
    pub mappings: u64,
}

/// What MEMFD_RW answers: the place the bytes of the call start at (the new offset for a seek),
/// their count, the size and the capacity of the file, and whether the call was done (a write
/// whose end is above the capacity is not: the caller grows the file first).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RwOut {
    pub place: u64,
    pub count: u64,
    pub size: u64,
    pub capacity: u64,
    pub done: bool,
}

/// What MEMFD_MAP answers: the size, and up to MAP_PARTS parts as (slot, start, bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapOut {
    pub size: u64,
    pub count: usize,
    pub next: u32,
    /// The handles may map for writing.
    pub writable: bool,
    pub parts: [(u8, u64, u64); MAP_PARTS],
}

impl Memfds {
    pub const fn new() -> Self {
        Self {
            m: [Memfd::FREE; MEMFDS],
            bytes: [0; PARTS],
            used: 0,
            closing: 0,
            part_root: [0; PARTS],
            part_group: [0; PARTS],
            group: 0,
            dropping: [0; MEMFDS],
            dirty: 0,
            sink: End::NONE,
        }
    }

    /// Whether `step` has work, or a handle of a part is to be closed.
    pub fn due(&self) -> bool {
        self.dirty != 0 || self.closing != 0
    }

    /// The list the waits of a watch of a memfd are in.
    pub(super) fn queue(&mut self) -> &mut End {
        &mut self.sink
    }

    /// The parts in use.
    pub fn parts_used(&self) -> usize {
        self.used.count_ones() as usize
    }

    /// The memfds in use.
    pub fn live(&self) -> usize {
        self.m.iter().filter(|m| m.live).count()
    }
}

impl Default for Memfds {
    fn default() -> Self {
        Self::new()
    }
}

fn round_up(bytes: u64) -> u64 {
    bytes.div_ceil(PAGE) * PAGE
}

/// The first byte a `MAP_MODE_ZERO` grant may start at for a file of `size` bytes: the first page
/// with no byte of the file. (`break-memfd-zero-floor` starts the grant at the page that holds
/// the end.)
fn zero_floor(size: u64) -> u64 {
    if cfg!(feature = "break-memfd-zero-floor") {
        size / PAGE * PAGE
    } else {
        round_up(size)
    }
}

impl Pipes {
    /// The slot of the memfd `endpoint`, which `held` holds.
    pub(super) fn memfd_slot(&self, held: &Held, endpoint: Endpoint) -> Result<usize, u32> {
        if !endpoint.is_memfd() || !held.holds(endpoint.id) {
            return Err(BAD_FD);
        }
        let slot = endpoint.slot();
        if !self.memfds.m[slot].live {
            return Err(BAD_FD);
        }
        Ok(slot)
    }

    /// MEMFD_CREATE: a new memfd of the session `held` whose chain of clones has the root `root`,
    /// of size 0: MFILE past HELD_MAX descriptions held, NFILE past MEMFDS_PER_ROOT live ones of
    /// the root or with all of them in use, INVALID for a flag that is none of the two.
    pub fn memfd_create(
        &mut self,
        held: &mut Held,
        root: u64,
        flags: u32,
        name: &[u8],
    ) -> Result<u32, u32> {
        if flags & !(ALLOW_SEALING | NOEXEC_SEAL) != 0 {
            return Err(INVALID);
        }
        if held.count() + 1 > crate::HELD_MAX {
            return Err(MFILE);
        }
        let live = self.memfds.m.iter().filter(|m| m.live);
        if live.filter(|m| m.root == root).count() >= MEMFDS_PER_ROOT {
            return Err(NFILE);
        }
        let slot = self.memfds.m.iter().position(|m| !m.live).ok_or(NFILE)?;
        let kept = name.len().min(NAME_KEPT);
        let mut m = Memfd {
            live: true,
            refs: 1,
            root,
            name_len: kept as u8,
            // Without MFD_ALLOW_SEALING the file is sealed against more seals; MFD_NOEXEC_SEAL
            // allows them and starts with the seal against execution.
            seals: if flags & NOEXEC_SEAL != 0 {
                SEAL_EXEC as u8
            } else if flags & ALLOW_SEALING != 0 {
                0
            } else {
                SEAL_SEAL as u8
            },
            ..Memfd::FREE
        };
        m.name[..kept].copy_from_slice(&name[..kept]);
        self.memfds.m[slot] = m;
        self.memfds.dropping[slot] = 0;
        let id = MEMFD_END | slot as u32;
        held.add(id as usize);
        Ok(id)
    }

    /// MEMFD_TRUNCATE: the size becomes `size`. `Ok((true, capacity, was))` when it is set (`was`
    /// the size before: the bytes from `size` to `was` left the file, and the caller zeroes them,
    /// so that a later growth within the parts shows zeros); `Ok((false, capacity, was))` when it
    /// is above the capacity and a part must come first (`memfd_grow`), with nothing changed.
    /// SEALED when `SEAL_SHRINK` or `SEAL_GROW` forbids the change (a write seal does not),
    /// NO_SPACE past SIZE_MAX.
    pub fn memfd_truncate(
        &mut self,
        held: &Held,
        endpoint: Endpoint,
        size: u64,
    ) -> Result<(bool, u64, u64), u32> {
        let slot = self.memfd_slot(held, endpoint)?;
        let m = &mut self.memfds.m[slot];
        let current = u64::from(m.size);
        let seals = u32::from(m.seals);
        if size < current && seals & SEAL_SHRINK != 0 || size > current && seals & SEAL_GROW != 0 {
            return Err(SEALED);
        }
        if size > SIZE_MAX {
            return Err(NO_SPACE);
        }
        let capacity = u64::from(m.capacity);
        if size > capacity {
            return Ok((false, capacity, current));
        }
        m.size = size as u32;
        Ok((true, capacity, current))
    }

    /// MEMFD_RW: one step of a read, a write or a seek on the description `endpoint` (the bytes
    /// move in the caller). `at` is the place of a read or write that leaves the offset alone
    /// (pread, pwrite), `length` the bytes asked, `position` and `whence` the seek. See
    /// proto_pipe::memfd for the answers and refusals.
    pub fn memfd_rw(
        &mut self,
        held: &Held,
        endpoint: Endpoint,
        operation: u32,
        length: u64,
        position: i64,
        mode: u32,
    ) -> Result<RwOut, u32> {
        let slot = self.memfd_slot(held, endpoint)?;
        let m = &mut self.memfds.m[slot];
        let size = u64::from(m.size);
        let capacity = u64::from(m.capacity);
        let seals = u32::from(m.seals);
        let out = |place, count, done| RwOut {
            place,
            count,
            size,
            capacity,
            done,
        };
        match operation {
            RW_READ | RW_WRITE => {
                if mode & !RW_AT != 0 {
                    return Err(INVALID);
                }
                let at = mode & RW_AT != 0;
                let place = if at {
                    u64::try_from(position).map_err(|_| INVALID)?
                } else {
                    m.offset
                };
                if operation == RW_READ {
                    let count = length.min(size.saturating_sub(place));
                    if !at {
                        m.offset = place + count;
                    }
                    return Ok(out(place, count, true));
                }
                if seals & (SEAL_WRITE | SEAL_FUTURE_WRITE) != 0 {
                    return Err(SEALED);
                }
                if length == 0 {
                    return Ok(out(place, 0, true));
                }
                let end = place.checked_add(length).ok_or(NO_SPACE)?;
                if end > SIZE_MAX {
                    return Err(NO_SPACE);
                }
                if end > size && seals & SEAL_GROW != 0 {
                    return Err(SEALED);
                }
                if end > capacity {
                    return Ok(out(place, 0, false));
                }
                if end > size {
                    m.size = end as u32;
                }
                if !at {
                    m.offset = end;
                }
                Ok(RwOut {
                    size: u64::from(m.size),
                    ..out(place, length, true)
                })
            }
            RW_SEEK => {
                let base = match mode {
                    WHENCE_SET | WHENCE_DATA | WHENCE_HOLE => 0,
                    WHENCE_CUR => i128::from(m.offset),
                    WHENCE_END => i128::from(size),
                    _ => return Err(INVALID),
                };
                let target = base + i128::from(position);
                let target = u64::try_from(target).map_err(|_| INVALID)?;
                if matches!(mode, WHENCE_DATA | WHENCE_HOLE) {
                    // A file has no holes: its data runs to the end, where the one hole starts.
                    if target >= size {
                        return Err(NO_DATA);
                    }
                    let found = if mode == WHENCE_DATA { target } else { size };
                    m.offset = found;
                    return Ok(out(found, 0, true));
                }
                m.offset = target;
                Ok(out(target, 0, true))
            }
            _ => Err(INVALID),
        }
    }

    /// MEMFD_GROW: the part of `part_bytes` bytes (the caller checked it with the kernel) joins
    /// the file, whose capacity the caller saw as `seen`, and the size becomes `size`. The part
    /// slot, whose handle the program of the service keeps. STALE when the capacity changed,
    /// INVALID for a size the capacity already holds or a part that is no whole pages or too
    /// short, NO_SPACE past PARTS_MAX parts of the file, SIZE_MAX or the parts of the service,
    /// SEALED when `SEAL_GROW` is set.
    pub fn memfd_grow(
        &mut self,
        held: &Held,
        endpoint: Endpoint,
        root: u64,
        seen: u64,
        size: u64,
        part: Part,
    ) -> Result<usize, u32> {
        let part_bytes = part.bytes;
        // The service holds the one reference and nothing maps the object: a grower that kept a
        // copy of the handle (or a mapping) could write the part after a seal.
        if part.refs != 1 || part.mappings != 0 {
            return Err(INVALID);
        }
        let slot = self.memfd_slot(held, endpoint)?;
        let m = &self.memfds.m[slot];
        if u32::from(m.seals) & SEAL_GROW != 0 {
            return Err(SEALED);
        }
        let capacity = u64::from(m.capacity);
        if capacity != seen {
            return Err(STALE);
        }
        if size <= capacity || part_bytes == 0 || !part_bytes.is_multiple_of(PAGE) {
            return Err(INVALID);
        }
        // The part carries the new end of the file.
        if capacity + part_bytes < round_up(size) {
            return Err(INVALID);
        }
        if usize::from(m.parts) >= PARTS_MAX || capacity + part_bytes > SIZE_MAX {
            return Err(NO_SPACE);
        }
        let free = !self.memfds.used & (u128::MAX >> (128 - PARTS));
        let mut mine = 0;
        let mut used = self.memfds.used;
        while used != 0 {
            let k = used.trailing_zeros() as usize;
            used &= used - 1;
            mine += usize::from(self.memfds.part_root[k] == root);
        }
        if free == 0 || mine >= PARTS_PER_ROOT {
            return Err(NO_SPACE);
        }
        let part = free.trailing_zeros() as usize;
        self.memfds.used |= 1 << part;
        self.memfds.part_root[part] = root;
        self.memfds.bytes[part] = part_bytes as u32;
        let m = &mut self.memfds.m[slot];
        m.slots[usize::from(m.parts)] = part as u8;
        m.parts += 1;
        m.capacity += part_bytes as u32;
        m.size = size as u32;
        Ok(part)
    }

    /// MEMFD_MAP: the parts that hold `[offset, offset + length)`, from the part `from` of the
    /// file on, at most MAP_PARTS of them; the range beyond the capacity has none. SEALED when
    /// `mode` is `MAP_MODE_WRITE` and `SEAL_WRITE` or `SEAL_FUTURE_WRITE` is set; with
    /// `MAP_MODE_WRITE_IF` the answer is not `writable` then.
    pub fn memfd_map(
        &self,
        held: &Held,
        endpoint: Endpoint,
        offset: u64,
        length: u64,
        mode: u32,
        from: u32,
    ) -> Result<MapOut, u32> {
        let slot = self.memfd_slot(held, endpoint)?;
        let m = &self.memfds.m[slot];
        let forbidden = u32::from(m.seals) & (SEAL_WRITE | SEAL_FUTURE_WRITE) != 0;
        let writable = match mode {
            MAP_MODE_READ => false,
            MAP_MODE_WRITE if forbidden => return Err(SEALED),
            MAP_MODE_WRITE => true,
            MAP_MODE_WRITE_IF => !forbidden,
            // The pages a shortening cut off hold no byte of the file: the caller zeroes them
            // whatever the seals say. The page that holds the new end keeps bytes of the file and
            // is no part of the grant (the service zeroes its tail itself, in MEMFD_TRUNCATE).
            MAP_MODE_ZERO if offset < zero_floor(u64::from(m.size)) => return Err(SEALED),
            MAP_MODE_ZERO => true,
            _ => return Err(INVALID),
        };
        let end = offset.checked_add(length).ok_or(INVALID)?;
        let mut out = MapOut {
            size: u64::from(m.size),
            count: 0,
            next: NO_MORE,
            writable,
            parts: [(0, 0, 0); MAP_PARTS],
        };
        let mut start = 0u64;
        for k in 0..usize::from(m.parts) {
            let part = m.slots[k];
            let bytes = u64::from(self.memfds.bytes[usize::from(part)]);
            let after = start + bytes;
            if k as u32 >= from && start < end && after > offset {
                if out.count == MAP_PARTS {
                    out.next = k as u32;
                    break;
                }
                out.parts[out.count] = (part, start, bytes);
                out.count += 1;
            }
            start = after;
        }
        Ok(out)
    }

    /// The part slot that holds byte `byte` of the memfd `endpoint` and the byte's place in the
    /// part: None past the capacity.
    pub fn memfd_locate(&self, endpoint: Endpoint, byte: u64) -> Option<(usize, u64)> {
        let m = self.memfds.m.get(endpoint.slot())?;
        let mut start = 0u64;
        for k in 0..usize::from(m.parts) {
            let part = usize::from(m.slots[k]);
            let after = start + u64::from(self.memfds.bytes[part]);
            if byte < after {
                return Some((part, byte - start));
            }
            start = after;
        }
        None
    }

    /// MEMFD_SEALS: the seals as they are (`SEALS_GET`), or with `seals` added (`SEALS_ADD`).
    /// SEALED when `SEAL_SEAL` is set, INVALID for a bit that is no seal.
    pub fn memfd_seals(
        &mut self,
        held: &Held,
        endpoint: Endpoint,
        op: u32,
        seals: u32,
    ) -> Result<u32, u32> {
        let slot = self.memfd_slot(held, endpoint)?;
        let m = &mut self.memfds.m[slot];
        match op {
            SEALS_GET => Ok(u32::from(m.seals)),
            SEALS_ADD => {
                if seals & !SEALS_ALL != 0 {
                    return Err(INVALID);
                }
                if u32::from(m.seals) & SEAL_SEAL != 0 {
                    return Err(SEALED);
                }
                m.seals |= seals as u8;
                Ok(u32::from(m.seals))
            }
            _ => Err(INVALID),
        }
    }

    pub(super) fn memfd_flags(&self, held: &Held, endpoint: Endpoint) -> Result<u32, u32> {
        let slot = self.memfd_slot(held, endpoint)?;
        Ok(RDWR
            | if self.memfds.m[slot].nonblock {
                NONBLOCK
            } else {
                0
            })
    }

    pub(super) fn memfd_set_flags(
        &mut self,
        held: &Held,
        endpoint: Endpoint,
        flags: u32,
    ) -> Result<(), u32> {
        let slot = self.memfd_slot(held, endpoint)?;
        if flags & !NONBLOCK != 0 {
            return Err(INVALID);
        }
        self.memfds.m[slot].nonblock = flags & NONBLOCK != 0;
        Ok(())
    }

    /// STAT: the slot and the size.
    pub(super) fn memfd_stat(&self, held: &Held, endpoint: Endpoint) -> Result<(u32, u32), u32> {
        let slot = self.memfd_slot(held, endpoint)?;
        Ok((slot as u32, self.memfds.m[slot].size))
    }

    /// The name the file was made with, cut to NAME_KEPT bytes.
    pub fn memfd_name(&self, slot: usize) -> &[u8] {
        let m = &self.memfds.m[slot];
        &m.name[..usize::from(m.name_len)]
    }

    pub(super) fn memfd_close(&mut self, held: &mut Held, endpoint: Endpoint) -> Result<(), u32> {
        let slot = self.memfd_slot(held, endpoint)?;
        held.remove(endpoint.id as usize);
        self.memfd_unref(slot, 1);
        Ok(())
    }

    /// `count` references of the memfd `slot` go; its last frees it, and its parts wait for the
    /// program of the service to close their handles (`part_closing`).
    pub(super) fn memfd_unref(&mut self, slot: usize, count: u16) {
        let m = &mut self.memfds.m[slot];
        debug_assert!(m.refs >= count, "the references of a memfd");
        m.refs = m.refs.saturating_sub(count);
        if m.refs == 0 && m.live {
            self.memfds.group = self.memfds.group.wrapping_add(1);
            for &part in &m.slots[..usize::from(m.parts)] {
                self.memfds.closing |= 1 << part;
                self.memfds.part_group[usize::from(part)] = self.memfds.group;
            }
            *m = Memfd::FREE;
        }
    }

    /// One step of what sessions that went left: the references of a memfd.
    pub(super) fn memfd_step(&mut self) {
        let slot = self.memfds.dirty.trailing_zeros() as usize;
        self.memfds.dirty &= !(1 << slot);
        let count = core::mem::take(&mut self.memfds.dropping[slot]);
        self.memfd_unref(slot, count);
    }

    pub(super) fn memfd_readiness(&self) -> u32 {
        watch::READ | watch::WRITE
    }

    /// The part slots of one memfd whose handles are to be closed, if some wait, as a mask (at
    /// most PARTS_MAX of them): they are free after the call (the caller closes the handles).
    pub fn part_closing(&mut self) -> Option<u128> {
        if self.memfds.closing == 0 {
            return None;
        }
        let first = self.memfds.closing.trailing_zeros() as usize;
        let group = self.memfds.part_group[first];
        let mut mask = 0;
        let mut left = self.memfds.closing;
        while left != 0 {
            let k = left.trailing_zeros() as usize;
            left &= left - 1;
            if self.memfds.part_group[k] == group {
                mask |= 1u128 << k;
            }
        }
        let mut each = mask;
        while each != 0 {
            let k = each.trailing_zeros() as usize;
            each &= each - 1;
            self.part_free(k);
        }
        Some(mask)
    }

    /// The handle of the part slot `slot` is out of the service's hands (closed, or the grow that
    /// brought it failed afterwards): the slot is free.
    pub fn part_free(&mut self, slot: usize) {
        self.memfds.used &= !(1 << slot);
        self.memfds.closing &= !(1 << slot);
        self.memfds.bytes[slot] = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Wakes;
    use proto_pipe::memfd::SEAL_SHRINK;

    fn pipes() -> Box<Pipes> {
        Box::new(Pipes::new())
    }

    fn make(p: &mut Pipes, held: &mut Held, flags: u32) -> Endpoint {
        Endpoint::anonymous(p.memfd_create(held, 1, flags, b"test").unwrap())
    }

    /// A part the kernel says nothing else holds.
    fn part(bytes: u64) -> Part {
        Part {
            bytes,
            refs: 1,
            mappings: 0,
        }
    }

    /// Grows the file to `size` by one part of whole pages.
    fn grow(p: &mut Pipes, held: &Held, e: Endpoint, size: u64) -> Result<usize, u32> {
        let (done, capacity, _) = p.memfd_truncate(held, e, size)?;
        assert!(!done);
        p.memfd_grow(held, e, 1, capacity, size, part(round_up(size) - capacity))
    }

    #[test]
    fn a_new_file_has_no_size_and_the_seal_of_the_flags() {
        let mut p = pipes();
        let mut held = Held::default();
        let plain = make(&mut p, &mut held, 0);
        assert_eq!(p.memfd_stat(&held, plain), Ok((plain.slot() as u32, 0)));
        assert_eq!(p.memfd_seals(&held, plain, SEALS_GET, 0), Ok(SEAL_SEAL));
        assert_eq!(
            p.memfd_seals(&held, plain, SEALS_ADD, SEAL_WRITE),
            Err(SEALED)
        );
        let sealing = make(&mut p, &mut held, ALLOW_SEALING);
        assert_eq!(p.memfd_seals(&held, sealing, SEALS_GET, 0), Ok(0));
        let noexec = make(&mut p, &mut held, NOEXEC_SEAL);
        assert_eq!(p.memfd_seals(&held, noexec, SEALS_GET, 0), Ok(SEAL_EXEC));
        assert_eq!(p.memfd_create(&mut held, 1, 4, b""), Err(INVALID));
        assert_eq!(p.memfd_name(plain.slot()), b"test");
        // A name past the bytes kept is cut.
        let long = Endpoint::anonymous(p.memfd_create(&mut held, 1, 0, &[b'x'; 100]).unwrap());
        assert_eq!(p.memfd_name(long.slot()).len(), NAME_KEPT);
    }

    #[test]
    fn the_file_grows_by_parts_and_the_ninth_is_no_space() {
        let mut p = pipes();
        let mut held = Held::default();
        let e = make(&mut p, &mut held, 0);
        for k in 1..=PARTS_MAX as u64 {
            grow(&mut p, &held, e, k * PAGE).unwrap();
            assert_eq!(p.memfd_stat(&held, e).unwrap().1 as u64, k * PAGE);
        }
        assert_eq!(p.memfds.m[e.slot()].parts as usize, PARTS_MAX);
        let (done, capacity, _) = p.memfd_truncate(&held, e, 9 * PAGE).unwrap();
        assert!(!done);
        assert_eq!(
            p.memfd_grow(&held, e, 1, capacity, 9 * PAGE, part(PAGE)),
            Err(NO_SPACE)
        );
        // A size within the capacity needs no part, and a size past the greatest is no space.
        assert_eq!(
            p.memfd_truncate(&held, e, 100),
            Ok((true, 8 * PAGE, 8 * PAGE))
        );
        assert_eq!(p.memfd_stat(&held, e), Ok((e.slot() as u32, 100)));
        assert_eq!(p.memfd_truncate(&held, e, SIZE_MAX + 1), Err(NO_SPACE));
    }

    #[test]
    fn a_grow_checks_what_the_caller_saw_and_the_part() {
        let mut p = pipes();
        let mut held = Held::default();
        let e = make(&mut p, &mut held, 0);
        grow(&mut p, &held, e, 5000).unwrap();
        assert_eq!(p.memfds.m[e.slot()].capacity, 8192);
        // The capacity moved since the caller looked.
        assert_eq!(p.memfd_grow(&held, e, 1, 0, 20000, part(16384)), Err(STALE));
        // A part too short for the size, one that is no whole pages, one of no bytes.
        assert_eq!(
            p.memfd_grow(&held, e, 1, 8192, 20000, part(4096)),
            Err(INVALID)
        );
        assert_eq!(
            p.memfd_grow(&held, e, 1, 8192, 20000, part(12001)),
            Err(INVALID)
        );
        assert_eq!(
            p.memfd_grow(&held, e, 1, 8192, 20000, part(0)),
            Err(INVALID)
        );
        // A size the capacity holds.
        assert_eq!(
            p.memfd_grow(&held, e, 1, 8192, 8000, part(4096)),
            Err(INVALID)
        );
        // The file may not pass its greatest size.
        assert_eq!(
            p.memfd_grow(&held, e, 1, 8192, SIZE_MAX, part(SIZE_MAX)),
            Err(NO_SPACE)
        );
        assert!(p.memfd_grow(&held, e, 1, 8192, 20000, part(12288)).is_ok());
    }

    #[test]
    fn the_size_is_the_files_for_every_session_that_holds_it() {
        let mut p = pipes();
        let mut a = Held::default();
        let e = make(&mut p, &mut a, 0);
        let b = p.clone_endpoints(&a, &[e]).unwrap();
        grow(&mut p, &a, e, 1 << 20).unwrap();
        assert_eq!(p.memfd_stat(&b, e), Ok((e.slot() as u32, 1 << 20)));
        // A session of another root that was handed the number sees the same file.
        assert_eq!(p.memfds.m[e.slot()].refs, 2);
    }

    #[test]
    fn a_shorter_file_keeps_its_parts_and_a_map_past_the_new_end_still_has_them() {
        let mut p = pipes();
        let mut held = Held::default();
        let e = make(&mut p, &mut held, 0);
        grow(&mut p, &held, e, 3 * PAGE).unwrap();
        assert_eq!(
            p.memfd_truncate(&held, e, PAGE),
            Ok((true, 3 * PAGE, 3 * PAGE))
        );
        let out = p
            .memfd_map(&held, e, 0, 3 * PAGE, MAP_MODE_READ, 0)
            .unwrap();
        assert_eq!((out.size, out.count, out.next), (PAGE, 1, NO_MORE));
        assert_eq!(out.parts[0].1, 0);
        assert_eq!(out.parts[0].2, 3 * PAGE);
        // A range wholly past the capacity has no part.
        let past = p
            .memfd_map(&held, e, 3 * PAGE, PAGE, MAP_MODE_READ, 0)
            .unwrap();
        assert_eq!((past.count, past.next), (0, NO_MORE));
    }

    #[test]
    fn a_map_names_the_parts_of_the_range_four_at_a_time() {
        let mut p = pipes();
        let mut held = Held::default();
        let e = make(&mut p, &mut held, 0);
        for k in 1..=6u64 {
            grow(&mut p, &held, e, k * PAGE).unwrap();
        }
        let first = p
            .memfd_map(&held, e, 0, 6 * PAGE, MAP_MODE_WRITE, 0)
            .unwrap();
        assert_eq!((first.count, first.next), (MAP_PARTS, 4));
        let second = p
            .memfd_map(&held, e, 0, 6 * PAGE, MAP_MODE_WRITE, first.next)
            .unwrap();
        assert_eq!((second.count, second.next), (2, NO_MORE));
        assert_eq!(second.parts[0].1, 4 * PAGE);
        // Only the parts the range meets.
        let mid = p
            .memfd_map(&held, e, 2 * PAGE, PAGE, MAP_MODE_READ, 0)
            .unwrap();
        assert_eq!(mid.count, 1);
        assert_eq!(mid.parts[0].1, 2 * PAGE);
    }

    #[test]
    fn each_seal_acts_alone_and_the_seal_of_seals_ends_them() {
        let mut p = pipes();
        let mut held = Held::default();
        let e = make(&mut p, &mut held, ALLOW_SEALING);
        grow(&mut p, &held, e, 2 * PAGE).unwrap();
        // Shrink.
        p.memfd_seals(&held, e, SEALS_ADD, SEAL_SHRINK).unwrap();
        assert_eq!(p.memfd_truncate(&held, e, PAGE), Err(SEALED));
        assert_eq!(
            p.memfd_truncate(&held, e, 2 * PAGE),
            Ok((true, 2 * PAGE, 2 * PAGE))
        );
        assert!(grow(&mut p, &held, e, 3 * PAGE).is_ok());
        // Grow.
        p.memfd_seals(&held, e, SEALS_ADD, SEAL_GROW).unwrap();
        assert_eq!(p.memfd_truncate(&held, e, 9 * PAGE), Err(SEALED));
        assert_eq!(
            p.memfd_grow(&held, e, 1, 3 * PAGE, 9 * PAGE, part(6 * PAGE)),
            Err(SEALED)
        );
        // Write: a write map is refused, a read map is not.
        assert!(
            p.memfd_map(&held, e, 0, PAGE, MAP_MODE_WRITE, 0)
                .unwrap()
                .writable
        );
        p.memfd_seals(&held, e, SEALS_ADD, SEAL_WRITE).unwrap();
        assert_eq!(
            p.memfd_map(&held, e, 0, PAGE, MAP_MODE_WRITE, 0),
            Err(SEALED)
        );
        assert!(p.memfd_map(&held, e, 0, PAGE, MAP_MODE_READ, 0).is_ok());
        // A map that writes if it may is given read-only handles.
        let soft = p
            .memfd_map(&held, e, 0, PAGE, MAP_MODE_WRITE_IF, 0)
            .unwrap();
        assert!(!soft.writable && soft.count == 1);
        assert_eq!(p.memfd_map(&held, e, 0, PAGE, 4, 0), Err(INVALID));
        // The future write seal acts alone.
        let f = make(&mut p, &mut held, ALLOW_SEALING);
        grow(&mut p, &held, f, PAGE).unwrap();
        p.memfd_seals(&held, f, SEALS_ADD, SEAL_FUTURE_WRITE)
            .unwrap();
        assert_eq!(
            p.memfd_map(&held, f, 0, PAGE, MAP_MODE_WRITE, 0),
            Err(SEALED)
        );
        // A bit that is no seal, and the seal against seals.
        assert_eq!(p.memfd_seals(&held, f, SEALS_ADD, 0x40), Err(INVALID));
        p.memfd_seals(&held, f, SEALS_ADD, SEAL_SEAL).unwrap();
        assert_eq!(p.memfd_seals(&held, f, SEALS_ADD, SEAL_EXEC), Err(SEALED));
        assert_eq!(
            p.memfd_seals(&held, f, SEALS_GET, 0),
            Ok(SEAL_FUTURE_WRITE | SEAL_SEAL)
        );
    }

    #[test]
    fn the_last_close_frees_the_file_and_its_parts_wait_for_their_handles() {
        let mut p = pipes();
        let mut held = Held::default();
        let e = make(&mut p, &mut held, 0);
        grow(&mut p, &held, e, PAGE).unwrap();
        grow(&mut p, &held, e, 3 * PAGE).unwrap();
        assert_eq!(p.memfds.parts_used(), 2);
        let other = p.clone_endpoints(&held, &[e]).unwrap();
        p.close_endpoint(&mut held, e, &mut Wakes::default())
            .unwrap();
        // The other session still holds it.
        assert!(p.memfds.m[e.slot()].live);
        assert!(p.part_closing().is_none());
        let mut other = other;
        p.close_endpoint(&mut other, e, &mut Wakes::default())
            .unwrap();
        assert!(!p.memfds.m[e.slot()].live);
        // The parts are in use until their handles are closed, both in one step.
        assert_eq!(p.memfds.parts_used(), 2);
        assert_eq!(p.part_closing().map(u128::count_ones), Some(2));
        assert!(p.part_closing().is_none());
        assert_eq!(p.memfds.parts_used(), 0);
        assert_eq!(p.memfd_stat(&held, e), Err(BAD_FD));
    }

    /// The memfd of the root `root` grown to `parts` parts, one page each.
    fn grown(p: &mut Pipes, held: &mut Held, root: u64, parts: u64) -> Endpoint {
        let e = Endpoint::anonymous(p.memfd_create(held, root, 0, b"").unwrap());
        for k in 1..=parts {
            let (_, capacity, _) = p.memfd_truncate(held, e, k * PAGE).unwrap();
            p.memfd_grow(held, e, root, capacity, k * PAGE, part(PAGE))
                .unwrap();
        }
        e
    }

    #[test]
    fn a_root_stops_at_its_share_of_the_parts_and_the_others_still_grow() {
        let mut p = pipes();
        let mut held = Held::default();
        let mut files = Vec::new();
        for _ in 0..PARTS_PER_ROOT / PARTS_MAX {
            files.push(grown(&mut p, &mut held, 5, PARTS_MAX as u64));
        }
        // The root has 64 parts: no more, though the service has 64 places left.
        let more = Endpoint::anonymous(p.memfd_create(&mut held, 5, 0, b"").unwrap());
        let (_, capacity, _) = p.memfd_truncate(&held, more, PAGE).unwrap();
        assert_eq!(
            p.memfd_grow(&held, more, 5, capacity, PAGE, part(PAGE)),
            Err(NO_SPACE)
        );
        // Another root grows at the same time.
        let mut other = Held::default();
        let e = grown(&mut p, &mut other, 6, PARTS_MAX as u64);
        assert!(p.memfds.m[e.slot()].live);
        // The count comes back when the handles of a memfd's parts are closed, not before.
        p.close_endpoint(&mut held, files.pop().unwrap(), &mut Wakes::default())
            .unwrap();
        assert_eq!(
            p.memfd_grow(&held, more, 5, capacity, PAGE, part(PAGE)),
            Err(NO_SPACE)
        );
        assert_eq!(
            p.part_closing().map(u128::count_ones),
            Some(PARTS_MAX as u32)
        );
        assert!(
            p.memfd_grow(&held, more, 5, capacity, PAGE, part(PAGE))
                .is_ok()
        );
    }

    #[test]
    fn the_parts_of_the_service_are_all_in_use_for_two_roots_and_a_third_is_refused() {
        let mut p = pipes();
        let mut held = Held::default();
        for root in [1, 2] {
            for _ in 0..PARTS_PER_ROOT / PARTS_MAX {
                grown(&mut p, &mut held, root, PARTS_MAX as u64);
            }
            held = Held::default();
        }
        assert_eq!(p.memfds.parts_used(), PARTS);
        let e = Endpoint::anonymous(p.memfd_create(&mut held, 3, 0, b"").unwrap());
        let (_, capacity, _) = p.memfd_truncate(&held, e, PAGE).unwrap();
        assert_eq!(
            p.memfd_grow(&held, e, 3, capacity, PAGE, part(PAGE)),
            Err(NO_SPACE)
        );
    }

    #[test]
    fn a_grow_whose_part_has_another_reference_or_a_mapping_is_refused() {
        let mut p = pipes();
        let mut held = Held::default();
        let e = make(&mut p, &mut held, 0);
        let (_, capacity, _) = p.memfd_truncate(&held, e, PAGE).unwrap();
        for held_part in [
            Part {
                refs: 2,
                ..part(PAGE)
            },
            Part {
                mappings: 1,
                ..part(PAGE)
            },
            Part {
                refs: 0,
                ..part(PAGE)
            },
        ] {
            assert_eq!(
                p.memfd_grow(&held, e, 1, capacity, PAGE, held_part),
                Err(INVALID)
            );
        }
        assert_eq!(p.memfds.parts_used(), 0);
        assert!(
            p.memfd_grow(&held, e, 1, capacity, PAGE, part(PAGE))
                .is_ok()
        );
    }

    #[test]
    fn the_handles_of_a_file_of_eight_parts_close_in_one_step() {
        let mut p = pipes();
        let mut held = Held::default();
        let a = grown(&mut p, &mut held, 1, PARTS_MAX as u64);
        let b = grown(&mut p, &mut held, 1, 3);
        p.close_endpoint(&mut held, a, &mut Wakes::default())
            .unwrap();
        p.close_endpoint(&mut held, b, &mut Wakes::default())
            .unwrap();
        // One memfd's parts per step, the group of the first to go first.
        assert_eq!(
            p.part_closing().map(u128::count_ones),
            Some(PARTS_MAX as u32)
        );
        assert_eq!(p.part_closing().map(u128::count_ones), Some(3));
        assert!(p.part_closing().is_none());
        assert_eq!(p.memfds.parts_used(), 0);
    }

    #[test]
    fn the_limits_of_the_root_and_of_the_service_hold() {
        let mut p = pipes();
        let mut held = Held::default();
        let mut mine = Vec::new();
        for _ in 0..MEMFDS_PER_ROOT {
            let id = p.memfd_create(&mut held, 7, 0, b"").unwrap();
            mine.push(id);
            // The session holds at most HELD_MAX descriptions: let the old ones go.
            if held.count() == crate::HELD_MAX - 1 {
                for id in mine.drain(..) {
                    p.close_endpoint(&mut held, Endpoint::anonymous(id), &mut Wakes::default())
                        .unwrap();
                }
            }
        }
        let mut held = Held::default();
        // A session at the share of its root is refused where another root is not.
        let mut per_root = pipes();
        let mut sessions: Vec<Held> = Vec::new();
        for _ in 0..MEMFDS_PER_ROOT {
            let mut h = Held::default();
            per_root.memfd_create(&mut h, 7, 0, b"").unwrap();
            sessions.push(h);
        }
        assert_eq!(per_root.memfd_create(&mut held, 7, 0, b""), Err(NFILE));
        assert!(per_root.memfd_create(&mut held, 8, 0, b"").is_ok());
        // Every memfd of the service in use.
        let mut all = pipes();
        let mut roots: Vec<Held> = Vec::new();
        for k in 0..MEMFDS as u64 {
            let mut h = Held::default();
            all.memfd_create(&mut h, 100 + k / 20, 0, b"").unwrap();
            roots.push(h);
        }
        assert_eq!(all.memfd_create(&mut held, 999, 0, b""), Err(NFILE));
    }

    #[test]
    fn a_memfd_is_always_ready_and_waits_nowhere() {
        let mut p = pipes();
        let mut held = Held::default();
        let e = make(&mut p, &mut held, 0);
        let (queue, ready) = p.watch_endpoint(&held, e).unwrap();
        assert_eq!(queue, QUEUE);
        assert_eq!(ready, watch::READ | watch::WRITE);
        assert_eq!(p.queue_readiness(QUEUE), watch::READ | watch::WRITE);
        assert_eq!(p.queue_end(e), Ok(QUEUE));
    }

    #[test]
    fn a_memfd_goes_in_a_message_and_its_size_is_the_files_for_the_receiver() {
        use crate::sockets::Cred;
        use proto_pipe::sock::{Addr, DONTWAIT, STREAM, UNIX};
        let mut p = pipes();
        let mut sender = Held::default();
        let (a, b) = p
            .sock_pair(&mut sender, 1, 1, UNIX, STREAM, 0, Cred::NONE)
            .unwrap();
        let (a, b) = (Endpoint::anonymous(a), Endpoint::anonymous(b));
        let e = make(&mut p, &mut sender, ALLOW_SEALING);
        grow(&mut p, &sender, e, 3 * PAGE).unwrap();
        let mut w = Wakes::default();
        assert_eq!(
            p.sock_send(&sender, 1, a, DONTWAIT, &[e.id], &Addr::NONE, b"x", &mut w),
            Ok(Some(1))
        );
        assert_eq!(p.in_flight(), 1);
        // The sender lets go before the receiver takes it: the message holds the file.
        p.close_endpoint(&mut sender, e, &mut w).unwrap();
        assert!(p.memfds.m[e.slot()].live);
        assert!(p.part_closing().is_none());
        // The receiver is another session (the socket's peer end moved with a clone).
        let mut receiver = p.clone_endpoints(&sender, &[a, b]).unwrap();
        let mut out = [0; 1];
        let got = p
            .sock_recv(&mut receiver, b, 0, &mut out, 1, &mut w)
            .unwrap()
            .unwrap();
        assert_eq!((got.nfds, got.fds[0]), (1, e.id));
        assert!(receiver.holds(e.id));
        assert_eq!(
            p.memfd_stat(&receiver, e),
            Ok((e.slot() as u32, 3 * PAGE as u32))
        );
        // The receiver grows it and the sender's number, were it still held, would see the same.
        grow(&mut p, &receiver, e, 4 * PAGE).unwrap();
        assert_eq!(p.memfds.m[e.slot()].size as u64, 4 * PAGE);
        assert_eq!(p.in_flight(), 0);
        // A socket that goes with the message unread lets the file and its part go.
        let f = make(&mut p, &mut receiver, 0);
        grow(&mut p, &receiver, f, PAGE).unwrap();
        p.sock_send(
            &receiver,
            1,
            a,
            DONTWAIT,
            &[f.id],
            &Addr::NONE,
            b"y",
            &mut w,
        )
        .unwrap();
        p.close_endpoint(&mut receiver, f, &mut w).unwrap();
        for end in [a, b] {
            p.sock_close(&mut receiver, end, &mut w).unwrap();
            p.sock_close(&mut sender, end, &mut w).unwrap();
        }
        // The program of the service closes the handles of the parts one in a step.
        for _ in 0..100 {
            p.step(&mut w);
        }
        assert!(!p.memfds.m[f.slot()].live);
        assert_eq!(p.in_flight(), 0);
        assert!(p.part_closing().is_some());
    }

    #[test]
    fn memfds_in_flight_count_for_the_root_that_sends_them() {
        use crate::sockets::{Cred, INFLIGHT_PER_ROOT};
        use proto_pipe::sock::{Addr, DONTWAIT, STREAM, UNIX};
        let mut p = pipes();
        let mut held = Held::default();
        let (a, b) = p
            .sock_pair(&mut held, 1, 1, UNIX, STREAM, 0, Cred::NONE)
            .unwrap();
        let (a, _b) = (Endpoint::anonymous(a), Endpoint::anonymous(b));
        let e = make(&mut p, &mut held, 0);
        let mut w = Wakes::default();
        // The share of the root is spent on messages of one memfd each, at most four to a message.
        let mut sent = 0;
        let refused = loop {
            let ids = [e.id; 4];
            match p.sock_send(&held, 1, a, DONTWAIT, &ids, &Addr::NONE, b"x", &mut w) {
                Ok(Some(_)) => sent += 4,
                other => break other,
            }
            assert!(sent <= INFLIGHT_PER_ROOT + 4);
        };
        assert_eq!(refused, Err(proto_pipe::sock::TOO_MANY_REFS));
        assert!(sent <= INFLIGHT_PER_ROOT);
        // Another root still sends.
        assert_eq!(
            p.sock_send(&held, 2, a, DONTWAIT, &[e.id], &Addr::NONE, b"x", &mut w),
            Ok(Some(1))
        );
    }

    #[test]
    fn a_shortening_reports_the_old_size_and_a_write_seal_leaves_it_to_the_zeroing() {
        let mut p = pipes();
        let mut held = Held::default();
        let e = make(&mut p, &mut held, ALLOW_SEALING);
        grow(&mut p, &held, e, 3 * PAGE).unwrap();
        assert_eq!(
            p.memfd_truncate(&held, e, 10),
            Ok((true, 3 * PAGE, 3 * PAGE))
        );
        // A growth within the parts reports the size it had.
        assert_eq!(p.memfd_truncate(&held, e, PAGE), Ok((true, 3 * PAGE, 10)));
        // A write seal does not stop a shortening; the pages cut off map for zeroing, the page
        // that holds the new end and the rest of the file do not.
        p.memfd_seals(&held, e, SEALS_ADD, SEAL_FUTURE_WRITE | SEAL_WRITE)
            .unwrap();
        assert_eq!(
            p.memfd_truncate(&held, e, PAGE - 20),
            Ok((true, 3 * PAGE, PAGE))
        );
        assert_eq!(
            p.memfd_map(&held, e, 0, PAGE, MAP_MODE_WRITE, 0),
            Err(SEALED)
        );
        // The page that holds the new end keeps bytes of the file: no grant starts there, nor
        // before it (the break `break-memfd-zero-floor` grants it).
        assert_eq!(
            p.memfd_map(&held, e, 0, 2 * PAGE, MAP_MODE_ZERO, 0),
            Err(SEALED)
        );
        assert_eq!(
            p.memfd_map(&held, e, PAGE - 20, PAGE, MAP_MODE_ZERO, 0),
            Err(SEALED)
        );
        // The pages after it hold none, and are granted.
        let cut = p
            .memfd_map(&held, e, PAGE, 2 * PAGE, MAP_MODE_ZERO, 0)
            .unwrap();
        assert!(cut.writable && cut.count == 1);
        // The tail of the page of the end is the service's to zero: where it is.
        assert_eq!(
            p.memfd_locate(e, PAGE - 20),
            Some((cut.parts[0].0 as usize, PAGE - 20))
        );
        assert_eq!(p.memfd_locate(e, 3 * PAGE), None);
        // A file that grew over the range keeps its content: the grant moves with the size.
        assert_eq!(
            p.memfd_truncate(&held, e, 2 * PAGE),
            Ok((true, 3 * PAGE, PAGE - 20))
        );
        assert_eq!(
            p.memfd_map(&held, e, PAGE, PAGE, MAP_MODE_ZERO, 0),
            Err(SEALED)
        );
        assert!(
            p.memfd_map(&held, e, 2 * PAGE, PAGE, MAP_MODE_ZERO, 0)
                .is_ok()
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn rw(
        p: &mut Pipes,
        held: &Held,
        e: Endpoint,
        op: u32,
        len: u64,
        pos: i64,
        mode: u32,
    ) -> Result<RwOut, u32> {
        p.memfd_rw(held, e, op, len, pos, mode)
    }

    #[test]
    fn the_offset_is_the_files_and_a_read_stops_at_the_end() {
        let mut p = pipes();
        let mut a = Held::default();
        let e = make(&mut p, &mut a, 0);
        grow(&mut p, &a, e, 100).unwrap();
        // A second session holds the description: the offset is shared.
        let mut b = Held::default();
        b.add(e.id as usize);
        p.memfds.m[e.slot()].refs += 1;
        let first = rw(&mut p, &a, e, RW_READ, 60, 0, 0).unwrap();
        assert_eq!((first.place, first.count), (0, 60));
        let second = rw(&mut p, &b, e, RW_READ, 60, 0, 0).unwrap();
        assert_eq!((second.place, second.count), (60, 40));
        let third = rw(&mut p, &a, e, RW_READ, 60, 0, 0).unwrap();
        assert_eq!((third.place, third.count), (100, 0));
        // A read at a position leaves the offset alone.
        let at = rw(&mut p, &a, e, RW_READ, 10, 95, RW_AT).unwrap();
        assert_eq!((at.place, at.count), (95, 5));
        assert_eq!(rw(&mut p, &a, e, RW_READ, 1, -1, RW_AT), Err(INVALID));
        assert_eq!(rw(&mut p, &a, e, RW_READ, 1, 0, 0).unwrap().place, 100);
    }

    #[test]
    fn a_write_grows_the_size_within_the_capacity_and_asks_for_a_part_past_it() {
        let mut p = pipes();
        let mut held = Held::default();
        let e = make(&mut p, &mut held, ALLOW_SEALING);
        grow(&mut p, &held, e, PAGE).unwrap();
        let w = rw(&mut p, &held, e, RW_WRITE, 10, 0, 0).unwrap();
        assert_eq!((w.place, w.count, w.size, w.done), (0, 10, PAGE, true));
        // Past the capacity nothing changes and the caller is told to grow.
        let more = rw(&mut p, &held, e, RW_WRITE, 2 * PAGE, 0, 0).unwrap();
        assert!(!more.done);
        assert_eq!((more.place, more.capacity), (10, PAGE));
        assert_eq!(
            rw(&mut p, &held, e, RW_SEEK, 0, 0, WHENCE_CUR)
                .unwrap()
                .place,
            10
        );
        // A write at a position beyond the size of a file whose parts reach it sets the size.
        assert_eq!(p.memfd_truncate(&held, e, 5), Ok((true, PAGE, PAGE)));
        let at = rw(&mut p, &held, e, RW_WRITE, 3, 100, RW_AT).unwrap();
        assert_eq!((at.place, at.count, at.size), (100, 3, 103));
        assert_eq!(
            rw(&mut p, &held, e, RW_SEEK, 0, 0, WHENCE_CUR)
                .unwrap()
                .place,
            10
        );
        assert_eq!(
            rw(&mut p, &held, e, RW_WRITE, SIZE_MAX, 1, RW_AT),
            Err(NO_SPACE)
        );
        // The seals: a write seal stops every write, a grow seal one past the size.
        p.memfd_seals(&held, e, SEALS_ADD, SEAL_GROW).unwrap();
        assert_eq!(rw(&mut p, &held, e, RW_WRITE, 1, 103, RW_AT), Err(SEALED));
        assert_eq!(
            rw(&mut p, &held, e, RW_WRITE, 1, 102, RW_AT).unwrap().count,
            1
        );
        p.memfd_seals(&held, e, SEALS_ADD, SEAL_WRITE).unwrap();
        assert_eq!(rw(&mut p, &held, e, RW_WRITE, 1, 0, RW_AT), Err(SEALED));
        assert_eq!(rw(&mut p, &held, e, RW_READ, 1, 0, RW_AT).unwrap().count, 1);
    }

    #[test]
    fn a_seek_follows_the_whence_and_a_file_has_no_holes() {
        let mut p = pipes();
        let mut held = Held::default();
        let e = make(&mut p, &mut held, 0);
        grow(&mut p, &held, e, 100).unwrap();
        let seek = |p: &mut Pipes, pos: i64, whence: u32| rw(p, &held, e, RW_SEEK, 0, pos, whence);
        assert_eq!(seek(&mut p, 30, WHENCE_SET).unwrap().place, 30);
        assert_eq!(seek(&mut p, 5, WHENCE_CUR).unwrap().place, 35);
        assert_eq!(seek(&mut p, -10, WHENCE_END).unwrap().place, 90);
        assert_eq!(seek(&mut p, 500, WHENCE_SET).unwrap().place, 500);
        assert_eq!(seek(&mut p, -1, WHENCE_SET), Err(INVALID));
        assert_eq!(seek(&mut p, -501, WHENCE_CUR), Err(INVALID));
        assert_eq!(seek(&mut p, 40, WHENCE_DATA).unwrap().place, 40);
        assert_eq!(seek(&mut p, 40, WHENCE_HOLE).unwrap().place, 100);
        assert_eq!(seek(&mut p, 100, WHENCE_DATA), Err(NO_DATA));
        assert_eq!(seek(&mut p, 0, 9), Err(INVALID));
    }

    #[test]
    fn a_pass_number_is_no_memfd_and_a_memfd_number_is_no_pass() {
        use proto_pipe::sock::PASS;
        assert!(!proto_pipe::memfd::is_memfd(PASS));
        assert!(!proto_pipe::memfd::is_memfd(PASS + 5));
        assert!(proto_pipe::memfd::is_memfd(MEMFD_END | 3));
        let held = Held::default();
        assert!(!held.holds(PASS | MEMFD_END));
        assert!(!Endpoint::anonymous(PASS).is_memfd());
    }
}
