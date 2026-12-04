// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Bounded inode lists backed by pages paid by the exact creating root.

use super::{Kind, Lock, OFFSET_MAX, Owner, Range};
use crate::storage::{self, LockPage, Pin, Root, Storage, Token};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    NoLocks,
    Busy,
    Cancelled,
    Conflict(Lock),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Get(Kind),
    Set(Option<Kind>),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub inode: Token,
    pub owner: Owner,
    pub root: u16,
    pub range: Range,
    pub command: Command,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Response {
    Blocker(Option<Lock>),
    Changed,
}

pub const PER_INODE: usize = 64;
const SLOTS: usize = 64;
const BYTES: usize = 40;
const NONE: u32 = u32::MAX;
const NO_PAGE: u16 = u16::MAX;

#[derive(Clone, Copy)]
struct Head {
    generation: u64,
    first: u32,
    count: u8,
    revision: u64,
}
impl Head {
    const EMPTY: Self = Self {
        generation: 0,
        first: NONE,
        count: 0,
        revision: 0,
    };
}
struct Page {
    paid: Option<LockPage>,
    free: u64,
    previous: u16,
    next: u16,
}
impl Page {
    const EMPTY: Self = Self {
        paid: None,
        free: 0,
        previous: NO_PAGE,
        next: NO_PAGE,
    };
}
#[cfg(test)]
#[derive(Clone, Copy)]
struct Entry {
    lock: Lock,
    id: u32,
}
// The place of an old record and its link; a request reads the body once while it walks.
#[derive(Clone, Copy)]
struct Old {
    id: u32,
    next: u32,
}
const OWNER_BITS: u64 = (1 << 40) - 1;
// Unchanged records stay as they are in the pages. A patch index selects a replacement body;
// payer identifies its exact original root.
#[derive(Clone, Copy)]
struct Work {
    id: u32,
    original: u8,
    payer: u8,
    patch: u8,
}
impl Work {
    #[inline(always)]
    fn lock<'a>(&self, patches: &'a [Lock]) -> &'a Lock {
        &patches[self.patch as usize]
    }
    #[inline(always)]
    fn root(&self, table: &SimpleLocks, old: &[Old], root: Root) -> Root {
        if self.payer == u8::MAX {
            root
        } else {
            table.page(old[self.payer as usize].id).root()
        }
    }
}
// Only the written prefix contains values. Unused capacity is never read,
// initialized or copied. No published storage points into this dispatch scratch.
struct Buffer<T: Copy, const N: usize> {
    values: [core::mem::MaybeUninit<T>; N],
    len: usize,
}
impl<T: Copy, const N: usize> Buffer<T, N> {
    fn new() -> Self {
        Self {
            values: [core::mem::MaybeUninit::uninit(); N],
            len: 0,
        }
    }
    #[inline(always)]
    fn push(&mut self, entry: T) {
        assert!(self.len < N);
        self.values[self.len].write(entry);
        self.len += 1;
    }
}
impl<T: Copy, const N: usize> core::ops::Deref for Buffer<T, N> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        // SAFETY: push initializes each prefix element before increasing len.
        unsafe { core::slice::from_raw_parts(self.values.as_ptr().cast::<T>(), self.len) }
    }
}
impl<T: Copy, const N: usize> core::ops::DerefMut for Buffer<T, N> {
    fn deref_mut(&mut self) -> &mut [T] {
        // SAFETY: the initialized prefix belongs exclusively to this Buffer.
        unsafe { core::slice::from_raw_parts_mut(self.values.as_mut_ptr().cast::<T>(), self.len) }
    }
}

/// At most 64 blockers, independent of other files and expenditure roots.
pub struct Conflicts {
    values: [Option<Lock>; PER_INODE],
    count: usize,
}
impl Conflicts {
    pub fn iter(&self) -> impl Iterator<Item = Lock> + '_ {
        self.values[..self.count].iter().copied().flatten()
    }
    pub fn len(&self) -> usize {
        self.count
    }
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

#[derive(Default)]
pub struct SweepCursor {
    pub inode: usize,
    remaining: usize,
    /// The locks of the inode under the cursor already examined (they are kept) and the
    /// revision the list had then: a list changed by anyone else is examined again from its
    /// first lock.
    examined: usize,
    revision: u64,
    /// The times the inode under the cursor changed under the sweep and the examination began
    /// again: after `SWEEP_RESTARTS` the sweep goes on to the next inode and the next circle
    /// returns, so that traffic on one inode cannot hold the circle.
    restarts: usize,
}
impl SweepCursor {
    /// A new death owes a complete circle from the current physical position, and a list the
    /// sweep has half examined owes its first locks again: a death leaves the list as it was.
    pub fn restart(&mut self) {
        self.remaining = storage::NODES;
        self.examined = 0;
        self.restarts = 0;
    }
    /// Moves the cursor to the next inode: the place inside the inode ends. Tells whether the
    /// circle of the table wrapped.
    fn advance(&mut self) -> bool {
        self.examined = 0;
        self.restarts = 0;
        self.remaining -= 1;
        self.inode += 1;
        if self.inode == storage::NODES {
            self.inode = 0;
            return true;
        }
        false
    }
    /// Periodic polling never replenishes an unfinished circle.
    pub fn poll(&mut self) {
        if !self.pending() {
            self.restart();
        }
    }
    pub fn pending(&self) -> bool {
        self.remaining != 0
    }
    pub fn stop(&mut self) {
        self.remaining = 0;
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryDetails {
    pub blocker: Option<Lock>,
    pub owns_overlap: bool,
}
pub struct Sweep {
    pub visited: usize,
    pub removed: usize,
    /// The locks of the inodes the turn examined (an inode with none costs a few instructions).
    pub locks: usize,
    pub wrapped: bool,
}

/// Distinct owners that hold at least one lock record at the same time.
const OWNERS: usize = 2048;
/// The locks of one inode that a turn of the sweep examines.
pub const SWEEP_PIECE: usize = 16;
/// The times a list that others keep changing is examined again before the sweep leaves it for
/// the next circle.
pub const SWEEP_RESTARTS: usize = 2;

#[derive(Clone, Copy)]
struct Holder {
    owner: Option<Owner>,
    records: u32,
}
impl Holder {
    const EMPTY: Self = Self {
        owner: None,
        records: 0,
    };
}

/// Lock records per owner across all inodes: an open-addressed table with
/// backward-shift deletion, so lookups never see tombstones.
struct Holders {
    slots: [Holder; OWNERS],
    used: usize,
    /// The times the count of an owner was lowered: each is one probe of the table.
    #[cfg(test)]
    lowered: usize,
}
impl Holders {
    fn home(owner: Owner) -> usize {
        let key = match owner {
            Owner::Process(pid) => u64::from(pid),
            Owner::Description { slot, generation } => {
                generation.rotate_left(17) ^ u64::from(slot) ^ (1 << 63)
            }
            Owner::Flock { slot, generation } => {
                generation.rotate_left(29) ^ u64::from(slot) ^ (1 << 62)
            }
        };
        (key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 40) as usize % OWNERS
    }
    fn find(&self, owner: Owner) -> Option<usize> {
        let mut at = Self::home(owner);
        for _ in 0..OWNERS {
            match self.slots[at].owner {
                None => return None,
                Some(found) if found == owner => return Some(at),
                Some(_) => at = (at + 1) % OWNERS,
            }
        }
        None
    }
    fn holds(&self, owner: Owner) -> bool {
        self.find(owner).is_some()
    }
    /// A new owner needs a free slot.
    fn admits(&self, owner: Owner) -> bool {
        self.used < OWNERS || self.holds(owner)
    }
    /// Returns true when the owner goes from no records to some.
    fn add(&mut self, owner: Owner, records: u32) -> bool {
        if let Some(at) = self.find(owner) {
            self.slots[at].records += records;
            return false;
        }
        let mut at = Self::home(owner);
        while self.slots[at].owner.is_some() {
            at = (at + 1) % OWNERS;
        }
        self.slots[at] = Holder {
            owner: Some(owner),
            records,
        };
        self.used += 1;
        true
    }
    fn sub(&mut self, owner: Owner, records: u32) {
        #[cfg(test)]
        {
            self.lowered += 1;
        }
        let at = self.find(owner).expect("counted owner");
        self.slots[at].records -= records;
        if self.slots[at].records != 0 {
            return;
        }
        let mut hole = at;
        let mut next = at;
        loop {
            next = (next + 1) % OWNERS;
            let Some(moved) = self.slots[next].owner else {
                break;
            };
            let home = Self::home(moved);
            // The entry may fill the hole only when its home is not inside the
            // cyclic interval (hole, next].
            let inside = if hole <= next {
                hole < home && home <= next
            } else {
                hole < home || home <= next
            };
            if !inside {
                self.slots[hole] = self.slots[next];
                hole = next;
            }
        }
        self.slots[hole] = Holder::EMPTY;
        self.used -= 1;
    }
}

pub struct SimpleLocks {
    heads: [Head; storage::NODES],
    pages: [Page; storage::PAGES],
    available: [u16; storage::ROOTS],
    holders: Holders,
    started: Option<Owner>,
    total: usize,
}
impl SimpleLocks {
    pub const fn new() -> Self {
        Self {
            heads: [Head::EMPTY; storage::NODES],
            pages: [const { Page::EMPTY }; storage::PAGES],
            available: [NO_PAGE; storage::ROOTS],
            holders: Holders {
                slots: [Holder::EMPTY; OWNERS],
                used: 0,
                #[cfg(test)]
                lowered: 0,
            },
            started: None,
            total: 0,
        }
    }
    /// Initialize permanent storage without putting the table on a guest stack.
    ///
    /// # Safety
    /// `destination` owns aligned writable uninitialized storage for Self.
    pub unsafe fn initialize_at(destination: *mut Self) {
        // SAFETY: all destinations belong to the exclusive caller allocation.
        unsafe {
            core::ptr::addr_of_mut!((*destination).total).write(0);
            core::ptr::addr_of_mut!((*destination).started).write(None);
            core::ptr::addr_of_mut!((*destination).holders.used).write(0);
            #[cfg(test)]
            core::ptr::addr_of_mut!((*destination).holders.lowered).write(0);
            let slots = core::ptr::addr_of_mut!((*destination).holders.slots).cast::<Holder>();
            for i in 0..OWNERS {
                slots.add(i).write(Holder::EMPTY);
            }
            let heads = core::ptr::addr_of_mut!((*destination).heads).cast::<Head>();
            for i in 0..storage::NODES {
                heads.add(i).write(Head::EMPTY);
            }
            let pages = core::ptr::addr_of_mut!((*destination).pages).cast::<Page>();
            for i in 0..storage::PAGES {
                pages.add(i).write(Page::EMPTY);
            }
            let available = core::ptr::addr_of_mut!((*destination).available).cast::<u16>();
            for i in 0..storage::ROOTS {
                available.add(i).write(NO_PAGE);
            }
        }
    }
    /// The lock pages the table holds as live: (physical page, payer index).
    #[cfg(test)]
    pub(crate) fn live_pages(&self) -> std::vec::Vec<(u16, u16)> {
        self.pages
            .iter()
            .filter_map(|page| page.paid.as_ref())
            .map(|paid| (paid.physical(), paid.payer()))
            .collect()
    }
    /// The records held in the whole table.
    pub fn total(&self) -> usize {
        self.total
    }
    pub fn has_locks(&self) -> bool {
        self.total != 0
    }
    /// Whether `owner` holds at least one lock record on any inode. O(1).
    pub fn holds(&self, owner: Owner) -> bool {
        self.holders.holds(owner)
    }
    /// The owner whose lock count went from zero to one since the last call.
    pub fn take_started(&mut self) -> Option<Owner> {
        self.started.take()
    }
    pub fn count(&self, inode: Token) -> usize {
        self.heads
            .get(inode.slot as usize)
            .filter(|head| head.generation == inode.generation)
            .map_or(0, |head| head.count as usize)
    }
    #[cfg(test)]
    #[inline(always)]
    fn entries(
        &self,
        storage: &Storage<'_>,
        inode: Token,
        out: &mut Buffer<Entry, PER_INODE>,
    ) -> Result<(), Error> {
        storage.node(inode).map_err(|_| Error::Invalid)?;
        let head = self.heads[inode.slot as usize];
        if head.count != 0 && head.generation != inode.generation {
            return Err(Error::Invalid);
        }
        let mut id = head.first;
        for _ in 0..head.count {
            let (lock, next) = self.read(storage, id);
            out.push(Entry { lock, id });
            id = next;
        }
        assert_eq!(id, NONE);
        Ok(())
    }
    pub fn conflicts(
        &self,
        storage: &Storage<'_>,
        request: Request,
        mut live: impl FnMut(Owner) -> bool,
    ) -> Result<Conflicts, Error> {
        let kind = match request.command {
            Command::Get(kind) | Command::Set(Some(kind)) => kind,
            Command::Set(None) => {
                return Ok(Conflicts {
                    values: [None; PER_INODE],
                    count: 0,
                });
            }
        };
        let wanted = Lock {
            owner: request.owner,
            kind,
            range: request.range,
        };
        storage.node(request.inode).map_err(|_| Error::Invalid)?;
        let head = self.heads[request.inode.slot as usize];
        if head.count != 0 && head.generation != request.inode.generation {
            return Err(Error::Invalid);
        }
        let mut out = Conflicts {
            values: [None; PER_INODE],
            count: 0,
        };
        let mut id = head.first;
        for _ in 0..head.count {
            let (lock, next) = self.read(storage, id);
            id = next;
            if live(lock.owner) && lock.conflicts(wanted) {
                out.values[out.count] = Some(lock);
                out.count += 1;
            }
        }
        assert_eq!(id, NONE);
        Ok(out)
    }
    pub fn query(
        &self,
        storage: &Storage<'_>,
        request: Request,
        live: impl FnMut(Owner) -> bool,
    ) -> Result<Option<Lock>, Error> {
        self.query_details(storage, request, live)
            .map(|details| details.blocker)
    }
    pub fn query_details(
        &self,
        storage: &Storage<'_>,
        request: Request,
        mut live: impl FnMut(Owner) -> bool,
    ) -> Result<QueryDetails, Error> {
        let kind = match request.command {
            Command::Get(kind) | Command::Set(Some(kind)) => kind,
            Command::Set(None) => {
                return Ok(QueryDetails {
                    blocker: None,
                    owns_overlap: false,
                });
            }
        };
        storage.node(request.inode).map_err(|_| Error::Invalid)?;
        let head = self.heads[request.inode.slot as usize];
        if head.count != 0 && head.generation != request.inode.generation {
            return Err(Error::Invalid);
        }
        let wanted = Lock {
            owner: request.owner,
            kind,
            range: request.range,
        };
        let mut blocker: Option<Lock> = None;
        let mut owns_overlap = false;
        let mut id = head.first;
        for _ in 0..head.count {
            let (lock, next) = self.read(storage, id);
            id = next;
            if live(lock.owner) {
                owns_overlap |= lock.owner == request.owner && lock.range.overlaps(request.range);
                if lock.conflicts(wanted)
                    && blocker.is_none_or(|old| lock.range.first() < old.range.first())
                {
                    blocker = Some(lock);
                }
            }
        }
        assert_eq!(id, NONE);
        Ok(QueryDetails {
            blocker,
            owns_overlap,
        })
    }
    /// Preflight every new slot before changing any published record.
    pub fn set(
        &mut self,
        storage: &mut Storage<'_>,
        root: Root,
        request: Request,
        mut live: impl FnMut(Owner) -> bool,
    ) -> Result<(), Error> {
        let Command::Set(kind) = request.command else {
            return Err(Error::Invalid);
        };
        storage.node(request.inode).map_err(|_| Error::Invalid)?;
        let head = self.heads[request.inode.slot as usize];
        if head.count != 0 && head.generation != request.inode.generation {
            return Err(Error::Invalid);
        }
        // An unlock of the whole file drops every record of the requester and needs no
        // fragments, no slot to reuse and no new record: it reads the list once and frees.
        if kind.is_none() && request.range.first() == 0 && request.range.last() == OFFSET_MAX {
            self.unlock_all(storage, request, live);
            return Ok(());
        }
        let count = head.count as usize;
        let mut old: Buffer<Old, PER_INODE> = Buffer::new();
        let mut work: Buffer<Work, { PER_INODE + 2 }> = Buffer::new();
        let mut patches: Buffer<Lock, { PER_INODE + 2 }> = Buffer::new();
        // Work references never move after append. Only these entries can need
        // a reused or newly paid slot; unchanged records require neither scan.
        let mut unallocated: Buffer<u8, { PER_INODE + 2 }> = Buffer::new();
        let mut len = 0;
        let mut retained = 0u64;
        // Owners whose records are dropped as dead.
        let mut dead: Buffer<Owner, PER_INODE> = Buffer::new();
        let mut added = kind.map(|kind| Lock {
            owner: request.owner,
            kind,
            range: request.range,
        });
        let (from, to) = (request.range.first(), request.range.last());
        // The owner of the record seen last: equal neighbours cost one decode and one
        // liveness question. No stored key equals the first value.
        let mut key = (u64::MAX, u64::MAX);
        let (mut alive, mut own) = (false, false);
        // The leading work entries that are the old records at their old places.
        let mut intact = 0usize;
        let mut id = head.first;
        for index in 0..count {
            let words = self.words(storage, id);
            let entry_id = id;
            id = words[4] as u32;
            old.push(Old {
                id: entry_id,
                next: id,
            });
            if (words[2], words[3] & OWNER_BITS) != key {
                key = (words[2], words[3] & OWNER_BITS);
                let owner = Self::owner_of(&words);
                alive = live(owner);
                own = owner == request.owner;
            }
            let original = index as u8;
            if !alive {
                if dead.len < SWEEP_PIECE {
                    dead.push(Self::owner_of(&words));
                } else {
                    // The rest of the dead records are left to the sweep: a request frees
                    // at most `SWEEP_PIECE` of them, so that its step stays bounded. They
                    // block nobody and stay in place.
                    work.push(Work {
                        id: entry_id,
                        original,
                        payer: original,
                        patch: u8::MAX,
                    });
                    retained |= 1u64 << original;
                    intact += usize::from(intact == len && original as usize == len);
                    len += 1;
                }
                continue;
            }
            let (first, last) = (words[0], words[1]);
            let kind_of = if (words[3] >> 40) & 255 != 0 {
                Kind::Write
            } else {
                Kind::Read
            };
            let overlaps = first <= to && from <= last;
            if !own {
                if overlaps
                    && let Some(kind) = kind
                    && (kind_of == Kind::Write || kind == Kind::Write)
                    && Self::meets(&words, request.owner)
                {
                    return Err(Error::Conflict(Lock {
                        owner: Self::owner_of(&words),
                        kind: kind_of,
                        range: Range { first, last },
                    }));
                }
                work.push(Work {
                    id: entry_id,
                    original,
                    payer: original,
                    patch: u8::MAX,
                });
                retained |= 1u64 << original;
                intact += usize::from(intact == len && original as usize == len);
                len += 1;
                continue;
            }
            // A region already covered by this owner's identical kind is a
            // semantic no-op, irrespective of its position in the inode list.
            if kind == Some(kind_of) && first <= from && last >= to {
                return Ok(());
            }
            if !overlaps {
                if let Some(lock) = added.as_mut()
                    && kind_of == lock.kind
                    && let Some(range) = lock.range.merge(Range { first, last })
                {
                    lock.range = range;
                    continue;
                }
                work.push(Work {
                    id: entry_id,
                    original,
                    payer: original,
                    patch: u8::MAX,
                });
                retained |= 1u64 << original;
                intact += usize::from(intact == len && original as usize == len);
                len += 1;
                continue;
            }
            // Fully replaced regions have no fragments. Only the two interval
            // boundaries can need remainder bodies, regardless of list size.
            if from <= first && to >= last {
                continue;
            }
            let entry_lock = Lock {
                owner: request.owner,
                kind: kind_of,
                range: Range { first, last },
            };
            for (edge, lock) in entry_lock
                .remainder(request.owner, request.range)
                .into_iter()
                .flatten()
                .enumerate()
            {
                if let Some(added) = added.as_mut()
                    && lock.kind == added.kind
                    && let Some(range) = added.range.merge(lock.range)
                {
                    added.range = range;
                    continue;
                }
                let patch = patches.len() as u8;
                patches.push(lock);
                if edge != 0 {
                    unallocated.push(len as u8);
                } else {
                    retained |= 1u64 << original;
                }
                work.push(Work {
                    id: if edge == 0 { entry_id } else { NONE },
                    original: if edge == 0 { original } else { u8::MAX },
                    payer: original,
                    patch,
                });
                len += 1;
            }
        }
        assert_eq!(id, NONE);
        // Each owner's intervals are disjoint and same-kind touching regions
        // already coalesced. Removing the requested interval leaves at most one
        // touching boundary on each side; merging it cannot expose a previously
        // skipped neighbor. The single pass therefore needs no restart/scan.
        if let Some(added) = added {
            let patch = patches.len() as u8;
            patches.push(added);
            unallocated.push(len as u8);
            work.push(Work {
                id: NONE,
                original: u8::MAX,
                payer: u8::MAX,
                patch,
            });
            len += 1;
        }
        if len > PER_INODE {
            return Err(Error::NoLocks);
        }
        // Reuse unpublished old slots belonging to the same payer before
        // asking the page pool for capacity. Their bytes change only at commit.
        let all_old = if count == PER_INODE {
            u64::MAX
        } else {
            (1u64 << count) - 1
        };
        for &index in &unallocated[..] {
            let entry = &mut work[index as usize];
            if retained != all_old
                && let Some((index, previous)) =
                    old[..count].iter().enumerate().find(|(index, previous)| {
                        retained & (1u64 << index) == 0
                            && self.page(previous.id).root() == entry.root(self, &old, root)
                    })
            {
                entry.id = previous.id;
                entry.original = index as u8;
                retained |= 1u64 << index;
            }
        }
        // Only the requester's records change besides the dead ones dropped,
        // so the list length gives the requester's net change.
        let net = (len + dead.len()) as i64 - count as i64;
        if net > 0 && !self.holders.admits(request.owner) {
            return Err(Error::NoLocks);
        }
        let first_pin = count == 0 && len != 0;
        if first_pin {
            storage
                .pin(request.inode, Pin::Lock)
                .map_err(|_| Error::NoLocks)?;
        }
        let mut reserved: Buffer<u32, PER_INODE> = Buffer::new();
        for &index in &unallocated[..] {
            let entry = &mut work[index as usize];
            if entry.id != NONE {
                continue;
            }
            match self.allocate(storage, entry.root(self, &old, root)) {
                Ok(id) => {
                    entry.id = id;
                    reserved.push(id);
                }
                Err(error) => {
                    for &id in &reserved[..] {
                        self.free(storage, id);
                    }
                    if first_pin {
                        storage
                            .unpin(request.inode, Pin::Lock)
                            .expect("rollback inode pin");
                    }
                    return Err(error);
                }
            }
        }
        let mut changed = count != len || !reserved.is_empty();
        if retained != all_old {
            for (index, entry) in old[..count].iter().enumerate() {
                if retained & (1u64 << index) == 0 {
                    changed = true;
                    self.free(storage, entry.id);
                }
            }
        }
        // Only the link of the last intact record can change before the first edit.
        for i in intact.saturating_sub(1)..len {
            let next = work
                .get(i + 1)
                .filter(|_| i + 1 < len)
                .map_or(NONE, |entry| entry.id);
            let entry = work[i];
            let unchanged = entry.patch == u8::MAX;
            if !unchanged {
                self.write(storage, entry.id, *entry.lock(&patches), next);
                changed = true;
            } else if old[entry.original as usize].next != next {
                self.write_next(storage, entry.id, next);
                changed = true;
            }
        }
        changed |= self.heads[request.inode.slot as usize].first
            != if len == 0 { NONE } else { work[0].id };
        for &owner in &dead[..] {
            self.holders.sub(owner, 1);
        }
        if net > 0 {
            if self.holders.add(request.owner, net as u32) {
                self.started = Some(request.owner);
            }
        } else if net < 0 {
            self.holders.sub(request.owner, (-net) as u32);
        }
        self.total = self.total - count + len;
        self.heads[request.inode.slot as usize] = Head {
            generation: request.inode.generation,
            first: if len == 0 { NONE } else { work[0].id },
            count: len as u8,
            revision: self.heads[request.inode.slot as usize]
                .revision
                .checked_add(u64::from(changed))
                .expect("lock revision exhausted"),
        };
        if count != 0 && len == 0 {
            storage
                .unpin(request.inode, Pin::Lock)
                .expect("last inode lock");
        }
        Ok(())
    }
    pub fn revision(&self, inode: Token) -> u64 {
        let head = self.heads[inode.slot as usize];
        if head.generation == inode.generation {
            head.revision
        } else {
            0
        }
    }
    pub fn close(
        &mut self,
        storage: &mut Storage<'_>,
        inode: Token,
        owner: Owner,
    ) -> Result<bool, Error> {
        self.close_owners(storage, inode, Some(owner), None)
    }
    pub fn close_owners(
        &mut self,
        storage: &mut Storage<'_>,
        inode: Token,
        first: Option<Owner>,
        second: Option<Owner>,
    ) -> Result<bool, Error> {
        if first.is_none() && second.is_none() {
            return Ok(false);
        }
        // A final close of the description ends its flock with its OFD locks.
        let flock = match second {
            Some(Owner::Description { slot, generation }) => {
                Some(Owner::Flock { slot, generation })
            }
            _ => None,
        };
        self.remove(storage, inode, |owner| {
            Some(owner) == first || Some(owner) == second || Some(owner) == flock
        })
    }
    fn remove(
        &mut self,
        storage: &mut Storage<'_>,
        inode: Token,
        remove: impl FnMut(Owner) -> bool,
    ) -> Result<bool, Error> {
        self.remove_window(storage, inode, 0..PER_INODE, remove)
    }
    /// Removes the locks of the inode whose owner `remove` selects, among those at the places
    /// of `window` in the list; the others stay without being asked about. The list is read
    /// once: `remove` is asked once for a run of records of one owner, and the owner's count
    /// of records in the table is lowered once for the run.
    fn remove_window(
        &mut self,
        storage: &mut Storage<'_>,
        inode: Token,
        window: core::ops::Range<usize>,
        mut remove: impl FnMut(Owner) -> bool,
    ) -> Result<bool, Error> {
        storage.node(inode).map_err(|_| Error::Invalid)?;
        let head = self.heads[inode.slot as usize];
        if head.count != 0 && head.generation != inode.generation {
            return Err(Error::Invalid);
        }
        let count = head.count as usize;
        let mut kept: Buffer<Old, PER_INODE> = Buffer::new();
        let mut len = 0;
        // The owner of the record seen last and the answer for it; no stored key equals the
        // first value. `run` is the owner of the records freed since the count was lowered.
        let mut key = (u64::MAX, u64::MAX);
        let mut drop_owner = false;
        let mut run: Option<(Owner, u32)> = None;
        let mut id = head.first;
        for place in 0..count {
            let words = self.words(storage, id);
            let entry = Old {
                id,
                next: words[4] as u32,
            };
            id = entry.next;
            if window.contains(&place) {
                if (words[2], words[3] & OWNER_BITS) != key {
                    key = (words[2], words[3] & OWNER_BITS);
                    drop_owner = remove(Self::owner_of(&words));
                }
                if drop_owner {
                    let owner = Self::owner_of(&words);
                    match &mut run {
                        Some((held, records)) if *held == owner => *records += 1,
                        _ => {
                            if let Some((held, records)) = run.replace((owner, 1)) {
                                self.holders.sub(held, records);
                            }
                        }
                    }
                    self.free(storage, entry.id);
                    continue;
                }
            }
            kept.push(entry);
            len += 1;
        }
        assert_eq!(id, NONE);
        if let Some((held, records)) = run {
            self.holders.sub(held, records);
        }
        Ok(self.finish_removal(storage, inode, count, &kept[..len]))
    }
    /// The unlock of the whole file by the requester: one pass over the list. A record of the
    /// requester goes, a record of a dead owner goes while the request has freed fewer than
    /// `SWEEP_PIECE` of them (the others stay for the sweep), and every other record stays. The
    /// counts of the owners in the table are lowered once for each run of freed records.
    fn unlock_all(
        &mut self,
        storage: &mut Storage<'_>,
        request: Request,
        mut live: impl FnMut(Owner) -> bool,
    ) {
        let inode = request.inode;
        let head = self.heads[inode.slot as usize];
        let count = head.count as usize;
        let mut kept: Buffer<Old, PER_INODE> = Buffer::new();
        let mut len = 0;
        let mut dead = 0;
        let mut key = (u64::MAX, u64::MAX);
        let (mut alive, mut own) = (false, false);
        let mut run: Option<(Owner, u32)> = None;
        let mut id = head.first;
        for _ in 0..count {
            let words = self.words(storage, id);
            let entry = Old {
                id,
                next: words[4] as u32,
            };
            id = entry.next;
            if (words[2], words[3] & OWNER_BITS) != key {
                key = (words[2], words[3] & OWNER_BITS);
                let owner = Self::owner_of(&words);
                alive = live(owner);
                own = owner == request.owner;
            }
            let freed = if !alive {
                // The rest of the dead records are left to the sweep.
                dead < SWEEP_PIECE && {
                    dead += 1;
                    true
                }
            } else {
                own
            };
            if freed {
                let owner = Self::owner_of(&words);
                match &mut run {
                    Some((held, records)) if *held == owner => *records += 1,
                    _ => {
                        if let Some((held, records)) = run.replace((owner, 1)) {
                            self.holders.sub(held, records);
                        }
                    }
                }
                self.free(storage, entry.id);
            } else {
                kept.push(entry);
                len += 1;
            }
        }
        assert_eq!(id, NONE);
        if let Some((held, records)) = run {
            self.holders.sub(held, records);
        }
        self.finish_removal(storage, inode, count, &kept[..len]);
    }
    /// The list of `inode` is `kept` (the records of its `count` that stay, in order) once the
    /// others are freed: links, head, total and the pin of the inode. Tells whether any record
    /// went.
    fn finish_removal(
        &mut self,
        storage: &mut Storage<'_>,
        inode: Token,
        count: usize,
        kept: &[Old],
    ) -> bool {
        let len = kept.len();
        for i in 0..len {
            let next = if i + 1 < len { kept[i + 1].id } else { NONE };
            if kept[i].next != next {
                self.write_next(storage, kept[i].id, next);
            }
        }
        self.total = self.total - count + len;
        self.heads[inode.slot as usize] = Head {
            generation: inode.generation,
            first: if len == 0 { NONE } else { kept[0].id },
            count: len as u8,
            revision: self.heads[inode.slot as usize]
                .revision
                .checked_add(u64::from(count != len))
                .expect("lock revision exhausted"),
        };
        if count != 0 && len == 0 {
            storage.unpin(inode, Pin::Lock).expect("last inode lock");
        }
        count != len
    }
    /// Each turn visits a caller-bounded number of inode lists.
    pub fn sweep(
        &mut self,
        storage: &mut Storage<'_>,
        cursor: &mut SweepCursor,
        max_inodes: usize,
        mut live: impl FnMut(Owner) -> bool,
    ) -> Sweep {
        let mut result = Sweep {
            visited: 0,
            removed: 0,
            locks: 0,
            wrapped: false,
        };
        for _ in 0..max_inodes.min(cursor.remaining) {
            let slot = cursor.inode;
            let head = self.heads[slot];
            if head.count != 0 {
                result.locks += head.count as usize;
                let token = Token {
                    slot: slot as u16,
                    generation: head.generation,
                };
                self.remove(storage, token, |owner| !live(owner))
                    .expect("pinned sweep inode");
                result.removed += head.count as usize - self.heads[slot].count as usize;
            }
            result.visited += 1;
            result.wrapped |= cursor.advance();
        }
        result
    }
    /// Examines the inode under the cursor, at most `limit` locks of it, and moves the cursor
    /// on only when the whole list has been examined: a list of 64 locks takes several turns,
    /// so that no turn costs more than `limit` locks and the removals among them.
    fn sweep_piece(
        &mut self,
        storage: &mut Storage<'_>,
        cursor: &mut SweepCursor,
        limit: usize,
        mut live: impl FnMut(Owner) -> bool,
    ) -> Sweep {
        let slot = cursor.inode;
        let head = self.heads[slot];
        if head.count as usize <= limit {
            cursor.examined = 0;
            return self.sweep(storage, cursor, 1, live);
        }
        if cursor.examined >= head.count as usize
            || (cursor.examined != 0 && cursor.revision != head.revision)
        {
            // Another request changed the list under the sweep: the examination begins again,
            // and begins again only a bounded number of times.
            cursor.examined = 0;
            cursor.restarts += 1;
            if cursor.restarts > SWEEP_RESTARTS {
                return Sweep {
                    visited: 1,
                    removed: 0,
                    locks: 0,
                    wrapped: cursor.advance(),
                };
            }
        }
        let from = cursor.examined;
        let to = (from + limit).min(head.count as usize);
        let token = Token {
            slot: slot as u16,
            generation: head.generation,
        };
        self.remove_window(storage, token, from..to, |owner| !live(owner))
            .expect("pinned sweep inode");
        let after = self.heads[slot];
        let removed = head.count as usize - after.count as usize;
        let mut result = Sweep {
            visited: 0,
            removed,
            locks: to - from,
            wrapped: false,
        };
        if to >= head.count as usize {
            result.visited = 1;
            result.wrapped = cursor.advance();
        } else {
            cursor.examined = to - removed;
            cursor.revision = after.revision;
        }
        result
    }
    /// One maintenance turn of the circle: it passes up to `max_empty`
    /// inodes without locks, which cost a few instructions each, and ends
    /// after the first inode that holds locks. A turn per inode would spend
    /// a whole round of maintenance on each empty one and keep the service
    /// busy for most of the period that restarts the circle.
    pub fn sweep_run(
        &mut self,
        storage: &mut Storage<'_>,
        cursor: &mut SweepCursor,
        max_empty: usize,
        mut live: impl FnMut(Owner) -> bool,
    ) -> Sweep {
        let mut total = Sweep {
            visited: 0,
            removed: 0,
            locks: 0,
            wrapped: false,
        };
        // A place with no node holds no lock and is passed by a few instructions, without a
        // call; it counts as an inode without locks, so a turn is as long as it was before the
        // layers (the maintenance step stays under B).
        let mut spent = 0;
        while cursor.pending() {
            let held = self.heads[cursor.inode].count != 0;
            let free = storage.state.nodes[cursor.inode].kind == 0 && !held;
            if free {
                // A place with no node holds no lock: it is passed without a call.
                total.wrapped |= cursor.advance();
                total.visited += 1;
                spent += 1;
                if spent >= max_empty {
                    break;
                }
                continue;
            }
            let step = self.sweep_piece(storage, cursor, SWEEP_PIECE, &mut live);
            total.visited += step.visited;
            total.removed += step.removed;
            total.locks += step.locks;
            total.wrapped |= step.wrapped;
            spent += 1;
            if held || spent >= max_empty {
                break;
            }
        }
        total
    }
    #[inline(always)]
    fn page(&self, id: u32) -> &LockPage {
        self.pages[id as usize / SLOTS]
            .paid
            .as_ref()
            .expect("allocated lock slot")
    }
    fn unlink_available(&mut self, physical: u16) {
        let page = &self.pages[physical as usize];
        let payer = page.paid.as_ref().unwrap().payer() as usize;
        let (previous, next) = (page.previous, page.next);
        if previous == NO_PAGE {
            self.available[payer] = next;
        } else {
            self.pages[previous as usize].next = next;
        }
        if next != NO_PAGE {
            self.pages[next as usize].previous = previous;
        }
        self.pages[physical as usize].previous = NO_PAGE;
        self.pages[physical as usize].next = NO_PAGE;
    }
    fn link_available(&mut self, physical: u16) {
        let payer = self.pages[physical as usize].paid.as_ref().unwrap().payer() as usize;
        let next = self.available[payer];
        self.pages[physical as usize].next = next;
        self.pages[physical as usize].previous = NO_PAGE;
        if next != NO_PAGE {
            self.pages[next as usize].previous = physical;
        }
        self.available[payer] = physical;
    }
    fn allocate(&mut self, storage: &mut Storage<'_>, root: Root) -> Result<u32, Error> {
        let anchor = storage.lock_anchor(root).map_err(|_| Error::NoLocks)?;
        let payer = anchor.index() as usize;
        let mut physical = self.available[payer];
        storage
            .release_lock_anchor(anchor)
            .expect("temporary lookup anchor");
        if physical == NO_PAGE {
            let paid = storage
                .allocate_lock_page(root)
                .map_err(|_| Error::NoLocks)?;
            physical = paid.physical();
            self.pages[physical as usize] = Page {
                paid: Some(paid),
                free: u64::MAX,
                previous: NO_PAGE,
                next: NO_PAGE,
            };
            self.link_available(physical);
        }
        let page = &mut self.pages[physical as usize];
        let slot = page.free.trailing_zeros();
        assert!(slot < SLOTS as u32);
        page.free &= !(1u64 << slot);
        if page.free == 0 {
            self.unlink_available(physical);
        }
        Ok(u32::from(physical) * SLOTS as u32 + slot)
    }
    fn free(&mut self, storage: &mut Storage<'_>, id: u32) {
        let physical = (id as usize / SLOTS) as u16;
        let bit = 1u64 << (id as usize % SLOTS);
        let page = &mut self.pages[physical as usize];
        let was_full = page.free == 0;
        assert_eq!(page.free & bit, 0);
        page.free |= bit;
        if page.free != u64::MAX {
            if was_full {
                self.link_available(physical);
            }
            return;
        }
        // The page is empty. A page that was full is on no list of available pages.
        if !was_full {
            self.unlink_available(physical);
        }
        // The emptied page waits on the parking stack for the maintenance to release: the
        // step does not give back the charge or the anchor.
        let page = &mut self.pages[physical as usize];
        let paid = page.paid.take().unwrap();
        // The page is on no list now; no full-page metadata copy is needed for its now-free
        // slot: `paid` is cleared, the rest is reset.
        page.free = 0;
        page.previous = NO_PAGE;
        page.next = NO_PAGE;
        storage.park_lock_page(paid);
    }
    #[inline(always)]
    fn words(&self, storage: &Storage<'_>, id: u32) -> [u64; 5] {
        storage.lock_page_words(self.page(id), id as usize % SLOTS * BYTES)
    }
    /// Whether the stored record is in the space of `owner`, read from the tag of the record.
    #[inline(always)]
    fn meets(words: &[u64; 5], owner: Owner) -> bool {
        ((words[3] >> 32) & 255 == 3) == matches!(owner, Owner::Flock { .. })
    }
    #[inline(always)]
    fn owner_of(words: &[u64; 5]) -> Owner {
        match (words[3] >> 32) & 255 {
            1 => Owner::Process(words[3] as u32),
            2 => Owner::Description {
                slot: words[3] as u16,
                generation: words[2],
            },
            3 => Owner::Flock {
                slot: words[3] as u16,
                generation: words[2],
            },
            _ => panic!("invalid stored lock owner"),
        }
    }
    #[inline(always)]
    fn read(&self, storage: &Storage<'_>, id: u32) -> (Lock, u32) {
        let words = self.words(storage, id);
        (
            Lock {
                owner: Self::owner_of(&words),
                kind: if (words[3] >> 40) & 255 == 0 {
                    Kind::Read
                } else {
                    Kind::Write
                },
                range: Range {
                    first: words[0],
                    last: words[1],
                },
            },
            words[4] as u32,
        )
    }
    fn write_next(&self, storage: &mut Storage<'_>, id: u32, next: u32) {
        storage.lock_page_write(
            self.page(id),
            id as usize % SLOTS * BYTES + 32,
            &next.to_le_bytes(),
        );
    }
    fn write(&self, storage: &mut Storage<'_>, id: u32, lock: Lock, next: u32) {
        let mut bytes = [0u8; BYTES];
        bytes[..8].copy_from_slice(&lock.range.first().to_le_bytes());
        bytes[8..16].copy_from_slice(&lock.range.last().to_le_bytes());
        match lock.owner {
            Owner::Process(pid) => {
                bytes[28] = 1;
                bytes[24..28].copy_from_slice(&pid.to_le_bytes());
            }
            Owner::Description { slot, generation } | Owner::Flock { slot, generation } => {
                bytes[28] = if matches!(lock.owner, Owner::Flock { .. }) {
                    3
                } else {
                    2
                };
                bytes[16..24].copy_from_slice(&generation.to_le_bytes());
                bytes[24..28].copy_from_slice(&u32::from(slot).to_le_bytes());
            }
        }
        bytes[29] = u8::from(lock.kind == Kind::Write);
        bytes[32..36].copy_from_slice(&next.to_le_bytes());
        storage.lock_page_write(self.page(id), id as usize % SLOTS * BYTES, &bytes);
    }
}
impl Default for SimpleLocks {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{boxed::Box, vec::Vec};

    fn fresh() -> Box<SimpleLocks> {
        let mut table = Box::<SimpleLocks>::new_uninit();
        // SAFETY: this Box exclusively owns aligned uninitialized table storage.
        unsafe {
            SimpleLocks::initialize_at(table.as_mut_ptr());
            table.assume_init()
        }
    }
    fn inode(ram: &mut crate::Ram<'_>, name: &[u8]) -> Token {
        let reservation = ram
            .storage
            .reserve(
                storage::BOOT_ROOT,
                storage::ROOT,
                name,
                (crate::REG, 0o600, 0, 0),
            )
            .unwrap();
        ram.storage.commit(reservation).unwrap()
    }
    // A file created and paid by `root`.
    fn inode_of(ram: &mut crate::Ram<'_>, root: Root, name: &[u8]) -> Token {
        let reservation = ram
            .storage
            .reserve(root, storage::ROOT, name, (crate::REG, 0o600, 0, 0))
            .unwrap();
        ram.storage.commit(reservation).unwrap()
    }
    fn request(inode: Token, owner: Owner, first: i64, length: i64, kind: Option<Kind>) -> Request {
        Request {
            inode,
            owner,
            root: 0,
            range: Range::relative(0, first, length).unwrap(),
            command: Command::Set(kind),
        }
    }
    fn payer(id: u64) -> Root {
        Root { id, generation: 7 }
    }

    fn list_of(table: &SimpleLocks, ram: &crate::Ram<'_>, file: Token) -> Vec<(Lock, u32)> {
        let mut out = Buffer::new();
        table.entries(&ram.storage, file, &mut out).unwrap();
        out.iter().map(|entry| (entry.lock, entry.id)).collect()
    }
    fn owner_of(n: u32) -> Owner {
        if n.is_multiple_of(2) {
            Owner::Process(256 + n)
        } else {
            Owner::Description {
                slot: n as u16,
                generation: 9,
            }
        }
    }
    // The model keeps the intervals of each owner and kind as plain pairs.
    #[derive(Clone, Default)]
    struct Model(Vec<(Owner, bool, u64, u64)>);
    impl Model {
        fn set(
            &mut self,
            live: &dyn Fn(Owner) -> bool,
            owner: Owner,
            first: u64,
            last: u64,
            kind: Option<bool>,
        ) -> Result<(), ()> {
            if let Some(write) = kind {
                for &(o, w, f, l) in &self.0 {
                    if o != owner && live(o) && f <= last && first <= l && (w || write) {
                        return Err(());
                    }
                }
            }
            let mut next = Vec::new();
            for &(o, w, f, l) in &self.0 {
                if o == owner && f <= last && first <= l {
                    if f < first {
                        next.push((o, w, f, first - 1));
                    }
                    if last < l {
                        next.push((o, w, last + 1, l));
                    }
                } else {
                    next.push((o, w, f, l));
                }
            }
            if let Some(write) = kind {
                next.push((owner, write, first, last));
            }
            let mut merged: Vec<(Owner, bool, u64, u64)> = Vec::new();
            for kind in [false, true] {
                let mut mine: Vec<_> = next
                    .iter()
                    .filter(|record| record.1 == kind && live(record.0))
                    .copied()
                    .collect();
                mine.sort_by_key(|record| (format!("{:?}", record.0), record.2));
                for record in mine {
                    match merged.last_mut() {
                        Some(top)
                            if top.0 == record.0 && top.1 == kind && record.2 <= top.3 + 1 =>
                        {
                            top.3 = top.3.max(record.3)
                        }
                        _ => merged.push(record),
                    }
                }
            }
            self.0 = merged;
            Ok(())
        }
        fn shape(&self) -> Vec<(String, bool, u64, u64)> {
            let mut shape: Vec<_> = self
                .0
                .iter()
                .map(|r| (format!("{:?}", r.0), r.1, r.2, r.3))
                .collect();
            shape.sort();
            shape
        }
    }
    fn shape_of(
        table: &SimpleLocks,
        ram: &crate::Ram<'_>,
        file: Token,
        live: &dyn Fn(Owner) -> bool,
    ) -> Vec<(String, bool, u64, u64)> {
        let mut shape: Vec<_> = list_of(table, ram, file)
            .iter()
            .filter(|(lock, _)| live(lock.owner))
            .map(|(lock, _)| {
                (
                    format!("{:?}", lock.owner),
                    lock.kind == Kind::Write,
                    lock.range.first(),
                    lock.range.last(),
                )
            })
            .collect();
        shape.sort();
        shape
    }
    fn lcg(state: &mut u64) -> u64 {
        *state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *state >> 33
    }
    // Returns how many requests were applied, refused by a conflict and refused for room.
    fn against_the_model(
        seed: u64,
        owners: u32,
        span: u64,
        longest: u64,
        dead_from: Option<u32>,
    ) -> [usize; 3] {
        let mut tally = [0; 3];
        let mut ram = crate::Ram::default();
        let file = inode(&mut ram, b"model");
        let mut table = fresh();
        let mut model = Model::default();
        let mut state = seed;
        let live = move |owner: Owner| {
            dead_from.is_none_or(|from| (0..owners).all(|n| owner_of(n) != owner || n < from))
        };
        for step in 0..4000 {
            let owner = owner_of((lcg(&mut state) % u64::from(owners)) as u32);
            let first = lcg(&mut state) % span;
            let last = first + lcg(&mut state) % longest;
            let kind = match lcg(&mut state) % 5 {
                0 => None,
                1 | 2 => Some(Kind::Read),
                _ => Some(Kind::Write),
            };
            if !live(owner) {
                continue;
            }
            let before = list_of(&table, &ram, file);
            let mut next = model.clone();
            let expected = next.set(&live, owner, first, last, kind.map(|k| k == Kind::Write));
            let request = Request {
                inode: file,
                owner,
                root: 0,
                range: Range::relative(0, first as i64, (last - first + 1) as i64).unwrap(),
                command: Command::Set(kind),
            };
            let result = table.set(&mut ram.storage, payer(1), request, live);
            match (expected, &result) {
                (Ok(()), Ok(())) => {
                    if shape_of(&table, &ram, file, &live) != next.shape() {
                        panic!(
                            "step {step}: the lists differ after {kind:?} {first}..={last} of {owner:?}"
                        );
                    }
                    model = next;
                    tally[0] += 1;
                }
                (Ok(()), Err(Error::NoLocks)) => {
                    assert!(next.0.len() > PER_INODE, "step {step}: spurious NoLocks");
                    tally[2] += 1;
                    assert_eq!(list_of(&table, &ram, file), before, "step {step}");
                }
                (Err(()), Err(Error::Conflict(_))) => {
                    tally[1] += 1;
                    assert_eq!(list_of(&table, &ram, file), before, "step {step}");
                }
                other => panic!("step {step}: {other:?}"),
            }
            assert_eq!(table.count(file), list_of(&table, &ram, file).len());
        }
        tally
    }

    #[test]
    fn a_long_run_of_requests_matches_a_model_of_the_records() {
        for [applied, refused, full] in [
            against_the_model(1, 4, 48, 10, None),
            against_the_model(2, 2, 40, 6, None),
        ] {
            assert!(applied > 500 && refused > 100, "{applied} {refused} {full}");
        }
    }

    #[test]
    fn a_crowded_inode_matches_the_model_to_its_limit() {
        // Short regions spread wide fill the inode to its 64 records and past them.
        let [applied, _, full] = against_the_model(3, 8, 400, 2, None);
        assert!(applied > 200 && full > 20, "{applied} {full}");
    }

    #[test]
    fn records_of_dead_owners_block_nobody_and_never_show() {
        let [applied, refused, _] = against_the_model(4, 6, 60, 8, Some(4));
        assert!(applied > 300 && refused > 50, "{applied} {refused}");
    }

    #[test]
    fn an_edit_at_the_first_middle_and_last_place_of_a_full_list_keeps_the_others_in_place() {
        let owner = Owner::Process(256);
        let other = Owner::Description {
            slot: 3,
            generation: 1,
        };
        let always = |_: Owner| true;
        for place in [0i64, 1, 31, 62, 63] {
            let mut ram = crate::Ram::default();
            let file = inode(&mut ram, b"places");
            let mut table = fresh();
            for i in 0..63i64 {
                let kind = Some(Kind::Write);
                table
                    .set(
                        &mut ram.storage,
                        payer(1),
                        request(file, owner, 4 * i, 3, kind),
                        always,
                    )
                    .unwrap();
            }
            let before = list_of(&table, &ram, file);
            // One more record of the owner, after the last and next to nothing.
            table
                .set(
                    &mut ram.storage,
                    payer(1),
                    request(file, owner, 4 * 63, 3, Some(Kind::Write)),
                    always,
                )
                .unwrap();
            let after = list_of(&table, &ram, file);
            assert_eq!(after.len(), 64);
            assert_eq!(&after[..63], &before[..]);
            // Another owner asks for the region at `place`: refused, nothing moves.
            let clash = Request {
                owner: other,
                ..request(file, other, 4 * place, 3, Some(Kind::Read))
            };
            assert_eq!(
                table.set(&mut ram.storage, payer(2), clash, always),
                Err(Error::Conflict(after[place as usize].0))
            );
            assert_eq!(list_of(&table, &ram, file), after);
            // The owner cuts the middle of the record at `place`: it splits and the
            // records around it stay in their places (one needs room, so free one first).
            let free = request(file, owner, 4 * ((place + 1) % 64), 3, None);
            table.set(&mut ram.storage, payer(1), free, always).unwrap();
            let cut = request(file, owner, 4 * place + 1, 1, None);
            table.set(&mut ram.storage, payer(1), cut, always).unwrap();
            let split = list_of(&table, &ram, file);
            assert_eq!(split.len(), 64);
            let kept = |list: &[(Lock, u32)]| {
                let mut ids: Vec<u32> = list.iter().map(|(_, id)| *id).collect();
                ids.sort();
                ids
            };
            let around = kept(&after);
            assert!(kept(&split).iter().filter(|id| around.contains(id)).count() >= 62);
        }
    }

    #[test]
    fn a_run_of_one_owner_costs_one_liveness_question_and_alternating_owners_one_each() {
        let mut ram = crate::Ram::default();
        let run = inode(&mut ram, b"run");
        let alternate = inode(&mut ram, b"alternate");
        let mut table = fresh();
        let (a, b) = (Owner::Process(256), Owner::Process(257));
        for i in 0..32i64 {
            for (file, owner) in [(run, a), (alternate, if i % 2 == 0 { a } else { b })] {
                table
                    .set(
                        &mut ram.storage,
                        payer(1),
                        request(file, owner, 4 * i, 3, Some(Kind::Write)),
                        |_| true,
                    )
                    .unwrap();
            }
        }
        for (file, owner, questions) in [(run, a, 1), (alternate, a, 32)] {
            let mut asked = 0;
            let next = request(file, owner, 4 * 32, 3, Some(Kind::Write));
            table
                .set(&mut ram.storage, payer(1), next, |_| {
                    asked += 1;
                    true
                })
                .unwrap();
            assert_eq!(asked, questions);
        }
    }

    #[test]
    fn death_mid_sweep_revisits_earlier_inodes_and_releases_every_paid_pin() {
        let mut ram = crate::Ram::default();
        let a = inode(&mut ram, b"sweep-a");
        let b = inode(&mut ram, b"sweep-b");
        let [low, high] = if a.slot < b.slot { [a, b] } else { [b, a] };
        let mut table = fresh();
        let owner = Owner::Process(256);
        for file in [low, high] {
            table
                .set(
                    &mut ram.storage,
                    payer(1),
                    request(file, owner, 0, 1, Some(Kind::Write)),
                    |_| true,
                )
                .unwrap();
        }
        let mut cursor = SweepCursor::default();
        cursor.restart();
        let passed = table.sweep(&mut ram.storage, &mut cursor, low.slot as usize + 1, |_| {
            true
        });
        assert_eq!(passed.removed, 0);
        assert_eq!(cursor.inode, low.slot as usize + 1);
        // The owner dies after its lower inode was already visited.
        cursor.restart();
        let mut visited = 0;
        let mut removed = 0;
        while cursor.pending() {
            let result = table.sweep(&mut ram.storage, &mut cursor, 1, |_| false);
            assert_eq!(result.visited, 1);
            visited += result.visited;
            removed += result.removed;
            assert!(visited <= storage::NODES);
        }
        assert_eq!(visited, storage::NODES);
        assert_eq!(removed, 2);
        for file in [low, high] {
            assert_eq!(table.count(file), 0);
            assert_eq!(
                ram.storage.node(file).unwrap().pins,
                [0; storage::PIN_KINDS]
            );
        }
        assert_eq!(ram.storage.usage(payer(1)), storage::Usage::default());
    }

    #[test]
    fn a_circle_of_runs_passes_empty_inodes_in_bulk_and_ends_after_each_held_one() {
        let mut ram = crate::Ram::default();
        let a = inode(&mut ram, b"run-a");
        let b = inode(&mut ram, b"run-b");
        let mut table = fresh();
        let owner = Owner::Process(256);
        for file in [a, b] {
            table
                .set(
                    &mut ram.storage,
                    payer(1),
                    request(file, owner, 0, 1, Some(Kind::Write)),
                    |_| true,
                )
                .unwrap();
        }
        let mut cursor = SweepCursor::default();
        cursor.restart();
        let (mut turns, mut visited, mut removed) = (0, 0, 0);
        while cursor.pending() {
            let before = cursor.inode;
            let held: std::vec::Vec<usize> = [a, b]
                .into_iter()
                .filter(|file| table.count(*file) != 0)
                .map(|file| usize::from(file.slot))
                .collect();
            let result = table.sweep_run(&mut ram.storage, &mut cursor, 64, |_| false);
            assert!(result.visited >= 1 && result.visited <= 64);
            // A turn that met a held inode ends on it: it is the last the
            // turn visited.
            let last = (before + result.visited - 1) % storage::NODES;
            let met: std::vec::Vec<usize> = (0..result.visited)
                .map(|k| (before + k) % storage::NODES)
                .filter(|inode| held.contains(inode))
                .collect();
            assert!(
                met.is_empty() || met == [last],
                "turn from {before} visited {}, met {met:?}",
                result.visited
            );
            turns += 1;
            visited += result.visited;
            removed += result.removed;
            assert!(turns <= storage::NODES);
        }
        assert_eq!(visited, storage::NODES);
        assert_eq!(removed, 2);
        // Two held inodes and the empty ones in runs of at most 64.
        assert!(turns <= 2 + storage::NODES / 64 + 2, "{turns}");
        assert_eq!(table.count(a) + table.count(b), 0);
    }

    fn fill(ram: &mut crate::Ram<'_>, table: &mut SimpleLocks, file: Token) {
        for i in 0..PER_INODE as u32 {
            table
                .set(
                    &mut ram.storage,
                    payer(1),
                    request(
                        file,
                        Owner::Process(256 + i),
                        i64::from(i) * 3,
                        1,
                        Some(Kind::Read),
                    ),
                    |_| true,
                )
                .unwrap();
        }
        assert_eq!(table.count(file), PER_INODE);
    }

    #[test]
    fn a_full_inode_is_swept_in_pieces_and_every_dead_lock_goes() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let file = inode(&mut ram, b"pieces");
        let mut table = fresh();
        fill(&mut ram, &mut table, file);
        let mut cursor = SweepCursor::default();
        cursor.restart();
        let (mut turns_on_file, mut removed) = (0, 0);
        let mut turns = 0;
        while cursor.pending() {
            let on_file = cursor.inode == usize::from(file.slot);
            let result = table.sweep_run(
                &mut ram.storage,
                &mut cursor,
                64,
                |owner| matches!(owner, Owner::Process(pid) if pid % 2 == 0),
            );
            assert!(result.locks <= SWEEP_PIECE, "{}", result.locks);
            if on_file && result.locks != 0 {
                turns_on_file += 1;
            }
            removed += result.removed;
            turns += 1;
            assert!(turns < 4 * storage::NODES);
        }
        // The removed locks shorten the list, so the four pieces of 64 may take only three.
        assert!((3..=PER_INODE / SWEEP_PIECE).contains(&turns_on_file));
        assert_eq!(removed, PER_INODE / 2);
        assert_eq!(table.count(file), PER_INODE / 2);
    }

    #[test]
    fn a_list_changed_between_pieces_is_examined_again_from_its_first_lock() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let file = inode(&mut ram, b"changed");
        let mut table = fresh();
        fill(&mut ram, &mut table, file);
        let mut cursor = SweepCursor::default();
        cursor.restart();
        while cursor.inode != usize::from(file.slot) {
            table.sweep_run(&mut ram.storage, &mut cursor, 64, |_| true);
        }
        // One piece finds everybody alive; then another request takes the first lock away.
        let first = table.sweep_run(&mut ram.storage, &mut cursor, 64, |_| true);
        assert_eq!((first.locks, first.removed), (SWEEP_PIECE, 0));
        table
            .close(&mut ram.storage, file, Owner::Process(256))
            .unwrap();
        // Now all are dead: no lock may stay behind a piece that was skipped.
        let mut turns = 0;
        while table.count(file) != 0 {
            table.sweep_run(&mut ram.storage, &mut cursor, 64, |_| false);
            turns += 1;
            assert!(turns <= PER_INODE, "{} locks left", table.count(file));
        }
    }

    fn at_inode(
        table: &mut SimpleLocks,
        ram: &mut crate::Ram<'_>,
        cursor: &mut SweepCursor,
        file: Token,
    ) {
        while cursor.inode != usize::from(file.slot) {
            table.sweep_run(&mut ram.storage, cursor, 64, |_| true);
        }
    }

    #[test]
    fn a_death_in_the_middle_of_an_inode_owes_its_first_locks_again() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let file = inode(&mut ram, b"death");
        let mut table = fresh();
        fill(&mut ram, &mut table, file);
        let mut cursor = SweepCursor::default();
        cursor.restart();
        at_inode(&mut table, &mut ram, &mut cursor, file);
        // One piece while everybody lives; then every owner dies, which changes no list.
        let first = table.sweep_run(&mut ram.storage, &mut cursor, 64, |_| true);
        assert_eq!((first.locks, first.removed), (SWEEP_PIECE, 0));
        cursor.restart();
        let mut turns = 0;
        while cursor.pending() {
            table.sweep_run(&mut ram.storage, &mut cursor, 64, |_| false);
            turns += 1;
            assert!(turns < 4 * storage::NODES);
        }
        assert_eq!(table.count(file), 0);
    }

    #[test]
    fn the_place_inside_an_inode_ends_where_the_cursor_moves_on() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let mut table = fresh();
        let free = (0..storage::NODES - 1)
            .find(|slot| ram.storage.state.nodes[*slot].kind == 0)
            .unwrap();
        let mut cursor = SweepCursor::default();
        cursor.restart();
        cursor.inode = free;
        cursor.examined = 7;
        cursor.revision = 3;
        cursor.restarts = 1;
        // A place with no node is passed with one step of the run.
        let turn = table.sweep_run(&mut ram.storage, &mut cursor, 1, |_| true);
        assert_eq!((turn.visited, cursor.inode), (1, free + 1));
        assert_eq!((cursor.examined, cursor.restarts), (0, 0));
    }

    #[test]
    fn traffic_on_one_inode_cannot_hold_the_circle() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let file = inode(&mut ram, b"busy");
        let mut table = fresh();
        for i in 0..PER_INODE as u32 - 2 {
            table
                .set(
                    &mut ram.storage,
                    payer(1),
                    request(
                        file,
                        Owner::Process(256 + i),
                        i64::from(i) * 3,
                        1,
                        Some(Kind::Read),
                    ),
                    |_| true,
                )
                .unwrap();
        }
        let mut cursor = SweepCursor::default();
        cursor.restart();
        at_inode(&mut table, &mut ram, &mut cursor, file);
        let stranger = Owner::Process(9_999);
        let mut turns = 0;
        while cursor.inode == usize::from(file.slot) {
            // A piece of the sweep; then another request changes the list.
            table.sweep_run(&mut ram.storage, &mut cursor, 64, |_| true);
            table
                .set(
                    &mut ram.storage,
                    payer(1),
                    request(file, stranger, 1_000, 1, Some(Kind::Read)),
                    |_| true,
                )
                .unwrap();
            table.close(&mut ram.storage, file, stranger).unwrap();
            turns += 1;
            assert!(turns <= 4 * (SWEEP_RESTARTS + 1), "the circle is held");
        }
    }

    // The shape of the fragmented-pages probe: the owner holds 64 records on one inode, each
    // alone on its own paid page. Each round
    // adds a target record first (it opens a page, the previous page being full), then fills the
    // page with 63 records of another owner on another inode; the fillers go at the end.
    fn fragment(
        ram: &mut crate::Ram<'_>,
        table: &mut SimpleLocks,
        target: Token,
        owner: Owner,
    ) -> usize {
        let mut fillers = Vec::new();
        for page in 0..PER_INODE as u32 {
            table
                .set(
                    &mut ram.storage,
                    payer(1),
                    request(target, owner, 2 * i64::from(page), 1, Some(Kind::Write)),
                    |_| true,
                )
                .unwrap();
            let file = inode(ram, std::format!("filler{page}").as_bytes());
            let filler = Owner::Process(1_000 + page);
            for i in 0..(SLOTS - 1) as i64 {
                table
                    .set(
                        &mut ram.storage,
                        payer(1),
                        request(file, filler, 2 * i, 1, Some(Kind::Write)),
                        |_| true,
                    )
                    .unwrap();
            }
            fillers.push((file, filler));
        }
        for (file, filler) in fillers {
            table.close(&mut ram.storage, file, filler).unwrap();
        }
        assert_eq!(table.count(target), PER_INODE);
        // One paid page for each of the 64 records.
        let pages = ram.storage.usage(payer(1)).pages as usize;
        assert_eq!(pages, PER_INODE);
        pages
    }

    // Turns of the maintenance until the parked pages are gone; the count of turns.
    fn turns(ram: &mut crate::Ram<'_>) -> usize {
        let mut turns = 0;
        while ram.storage.release_parked_turn() {
            turns += 1;
            assert!(turns < 512);
        }
        turns
    }

    #[test]
    fn one_unlock_of_the_whole_file_parks_the_pages_of_64_live_records_and_the_turns_release_them()
    {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let target = inode(&mut ram, b"target");
        let mut table = fresh();
        let owner = Owner::Process(900);
        let open = ram.storage.open_accounts();
        let held = fragment(&mut ram, &mut table, target, owner);
        let free_before = ram.storage.available().pages;
        // The owner is alive: the request is no sweep of dead records, and its piece limit
        // does not apply.
        table
            .set(
                &mut ram.storage,
                payer(1),
                Request {
                    range: Range::relative(0, 0, 0).unwrap(),
                    ..request(target, owner, 0, 0, None)
                },
                |_| true,
            )
            .unwrap();
        assert_eq!(table.count(target), 0);
        // The call released no page: 64 wait on the stack, still paid by their account. The
        // client sees them free at once and owes nothing for them.
        assert_eq!(ram.storage.parked_backlog(), held);
        assert_eq!(ram.storage.usage(payer(1)).pages, 0);
        assert_eq!(ram.storage.available().pages - free_before, held as u16);
        assert_eq!(ram.storage.assert_pages_exact(&table.live_pages()), held);
        // Four turns of 16 release them; then nothing is charged and no account is open.
        assert_eq!(turns(&mut ram), held / storage::PARK_TURN);
        assert_eq!(ram.storage.parked_backlog(), 0);
        assert_eq!(ram.storage.assert_pages_exact(&table.live_pages()), 0);
        assert_eq!(ram.storage.open_accounts(), open);
        assert_eq!(ram.storage.available().pages - free_before, held as u16);
    }

    // A host measurement of the two requests, to run by hand in release mode:
    // cargo test -p ramfs --release --lib measure_release_shapes -- --ignored --nocapture
    #[test]
    #[ignore]
    fn measure_release_shapes() {
        use std::time::Instant;
        let (mut unlock, mut close, mut close_flat) = (Vec::new(), Vec::new(), Vec::new());
        let rounds = 600;
        for _ in 0..rounds {
            for shape in 0..3 {
                let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
                let target = inode(&mut ram, b"target");
                let mut table = fresh();
                let owner = Owner::Process(900);
                if shape == 2 {
                    // 63 records of one owner on one inode, all in one page.
                    for i in 0..63 {
                        table
                            .set(
                                &mut ram.storage,
                                payer(1),
                                request(target, owner, 2 * i, 1, Some(Kind::Write)),
                                |_| true,
                            )
                            .unwrap();
                    }
                } else {
                    fragment(&mut ram, &mut table, target, owner);
                }
                let begin = Instant::now();
                if shape == 0 {
                    table
                        .set(
                            &mut ram.storage,
                            payer(1),
                            Request {
                                range: Range::relative(0, 0, 0).unwrap(),
                                ..request(target, owner, 0, 0, None)
                            },
                            |_| true,
                        )
                        .unwrap();
                    unlock.push(begin.elapsed().as_nanos());
                } else {
                    table.close(&mut ram.storage, target, owner).unwrap();
                    if shape == 1 {
                        close.push(begin.elapsed().as_nanos());
                    } else {
                        close_flat.push(begin.elapsed().as_nanos());
                    }
                }
            }
        }
        // The mean of the faster 70 percent of the rounds.
        let trim = |mut v: Vec<u128>| {
            v.sort();
            let keep = v.len() * 7 / 10;
            v[..keep].iter().sum::<u128>() / keep as u128
        };
        let (unlock, close, close_flat) = (trim(unlock), trim(close), trim(close_flat));
        std::println!(
            "trimmed mean of {rounds}: unlock of 64 pages {} ns, close of 64 pages {} ns, close of 63 records on one page {} ns",
            unlock,
            close,
            close_flat
        );
    }

    // The unlock of the whole file has a pass of its own; a range that stops one short of the
    // end of the file takes the general path. Both must leave the same lists, counts, revisions
    // and paid pages after any run of requests, dead owners included.
    #[test]
    fn the_unlock_of_the_whole_file_matches_the_general_path() {
        let mut state = 0xc0ffee_u64;
        let mut ram = [
            crate::Ram::new(proto_fs::Timestamp::ZERO),
            crate::Ram::new(proto_fs::Timestamp::ZERO),
        ];
        let mut table = [fresh(), fresh()];
        let files: Vec<Vec<Token>> = ram
            .iter_mut()
            .map(|ram| {
                (0..3)
                    .map(|i| inode(ram, std::format!("f{i}").as_bytes()))
                    .collect()
            })
            .collect();
        for step in 0..4_000 {
            let file = (lcg(&mut state) % 3) as usize;
            let owner = owner_of((lcg(&mut state) % 8) as u32);
            let first = 2 * (lcg(&mut state) % 70) as i64;
            let roll = lcg(&mut state) % 100;
            let dead_owner = if lcg(&mut state).is_multiple_of(3) {
                Some(owner_of((lcg(&mut state) % 8) as u32))
            } else {
                None
            };
            let results: Vec<_> = (0..2)
                .map(|n| {
                    let live = |o: Owner| Some(o) != dead_owner;
                    let (length, kind) = match roll {
                        0..=59 => (1, Some(Kind::Write)),
                        60..=79 => (1, None),
                        // The whole file, by the pass of its own (n == 0) or by the general
                        // path (n == 1: the range ends one short of the end).
                        _ if n == 0 => (0, None),
                        _ => (i64::MAX - 1 - first, None),
                    };
                    let at = if roll >= 80 { 0 } else { first };
                    let length = if roll >= 80 && n == 1 {
                        i64::MAX - 1
                    } else {
                        length
                    };
                    table[n].set(
                        &mut ram[n].storage,
                        payer(1),
                        request(files[n][file], owner, at, length, kind),
                        live,
                    )
                })
                .collect();
            assert_eq!(results[0], results[1], "step {step}");
            for (first, second) in files[0].iter().zip(&files[1]) {
                assert_eq!(
                    list_of(&table[0], &ram[0], *first),
                    list_of(&table[1], &ram[1], *second),
                    "step {step}"
                );
                assert_eq!(
                    table[0].revision(*first),
                    table[1].revision(*second),
                    "step {step}"
                );
            }
            assert_eq!(table[0].total(), table[1].total());
            assert_eq!(
                ram[0].storage.usage(payer(1)),
                ram[1].storage.usage(payer(1))
            );
            for n in 0..2 {
                ram[n].storage.assert_pages_exact(&table[n].live_pages());
            }
        }
    }

    // The records of one owner in a run cost one probe of the table of holders, whatever the
    // run's length: the close of 64 records of one owner takes one, of two owners that
    // alternate in the list (both closed) one for each run, and the unlock of the whole file
    // one for the owner's records.
    #[test]
    fn the_holders_are_lowered_once_for_each_run_of_one_owner() {
        let build = |owners: &[Owner]| {
            let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
            let file = inode(&mut ram, b"runs");
            let mut table = fresh();
            for i in 0..PER_INODE {
                table
                    .set(
                        &mut ram.storage,
                        payer(1),
                        request(
                            file,
                            owners[i % owners.len()],
                            2 * i as i64,
                            1,
                            Some(Kind::Write),
                        ),
                        |_| true,
                    )
                    .unwrap();
            }
            (ram, table, file)
        };
        let (a, b) = (Owner::Process(900), Owner::Process(901));
        // 64 records of one owner: one probe.
        let (mut ram, mut table, file) = build(&[a]);
        let before = table.holders.lowered;
        table.close(&mut ram.storage, file, a).unwrap();
        assert_eq!(table.count(file), 0);
        assert_eq!(table.holders.lowered - before, 1);
        assert!(!table.holds(a));
        // Two owners that alternate, both closed: 64 runs, 64 probes.
        let (mut ram, mut table, file) = build(&[a, b]);
        let before = table.holders.lowered;
        table
            .close_owners(&mut ram.storage, file, Some(a), Some(b))
            .unwrap();
        assert_eq!(table.holders.lowered - before, PER_INODE);
        // One of them closed: its 32 records are one run of the removed records.
        let (mut ram, mut table, file) = build(&[a, b]);
        let before = table.holders.lowered;
        table.close(&mut ram.storage, file, a).unwrap();
        assert_eq!(table.count(file), PER_INODE / 2);
        assert_eq!(table.holders.lowered - before, 1);
        assert!(table.holds(b) && !table.holds(a));
        // The unlock of the whole file by one of two alternating owners: one probe.
        let (mut ram, mut table, file) = build(&[a, b]);
        let before = table.holders.lowered;
        table
            .set(
                &mut ram.storage,
                payer(1),
                Request {
                    range: Range::relative(0, 0, 0).unwrap(),
                    ..request(file, a, 0, 0, None)
                },
                |_| true,
            )
            .unwrap();
        assert_eq!(table.count(file), PER_INODE / 2);
        assert_eq!(table.holders.lowered - before, 1);
    }

    // One inode: 40 records of a dead process, 10 of the requester (a description) and 10 of a
    // live foreign process. The unlock of the whole file, by the pass of its own and by the
    // general path (the range ends one short of the end of the file), frees the requester's
    // records and 16 dead ones in the first call, 16 in the second and the last 8 in the third,
    // and both leave the same lists, revisions, totals, usage and page books after each call.
    #[test]
    fn the_unlock_of_the_whole_file_frees_dead_records_in_pieces_by_both_paths() {
        let dead = Owner::Process(900);
        let foreign = Owner::Process(901);
        let requester = Owner::Description {
            slot: 7,
            generation: 3,
        };
        let mut ram = [
            crate::Ram::new(proto_fs::Timestamp::ZERO),
            crate::Ram::new(proto_fs::Timestamp::ZERO),
        ];
        let mut table = [fresh(), fresh()];
        let file: Vec<Token> = ram.iter_mut().map(|ram| inode(ram, b"pieces")).collect();
        for n in 0..2 {
            for i in 0..60i64 {
                let owner = match i % 6 {
                    0..=3 => dead,
                    4 => requester,
                    _ => foreign,
                };
                table[n]
                    .set(
                        &mut ram[n].storage,
                        payer(1),
                        request(file[n], owner, 2 * i, 1, Some(Kind::Write)),
                        |_| true,
                    )
                    .unwrap();
            }
            assert_eq!(table[n].count(file[n]), 60);
        }
        let owners_in = |table: &SimpleLocks, ram: &crate::Ram<'_>, file: Token, who: Owner| {
            list_of(table, ram, file)
                .iter()
                .filter(|(lock, _)| lock.owner == who)
                .count()
        };
        let unlock = |table: &mut SimpleLocks, ram: &mut crate::Ram<'_>, file: Token, n: usize| {
            let range = if n == 0 {
                Range::relative(0, 0, 0).unwrap()
            } else {
                Range::relative(0, 0, i64::MAX - 1).unwrap()
            };
            table
                .set(
                    &mut ram.storage,
                    payer(1),
                    Request {
                        range,
                        ..request(file, requester, 0, 0, None)
                    },
                    |owner| owner != dead,
                )
                .unwrap();
        };
        // (dead records left, records of the requester left, records of the foreign process)
        for (dead_left, revision_moves) in [(24, true), (8, true), (0, true), (0, false)] {
            let before: Vec<u64> = (0..2).map(|n| table[n].revision(file[n])).collect();
            for n in 0..2 {
                unlock(&mut table[n], &mut ram[n], file[n], n);
            }
            for n in 0..2 {
                assert_eq!(owners_in(&table[n], &ram[n], file[n], dead), dead_left);
                assert_eq!(owners_in(&table[n], &ram[n], file[n], requester), 0);
                assert_eq!(owners_in(&table[n], &ram[n], file[n], foreign), 10);
                assert_eq!(
                    table[n].revision(file[n]) != before[n],
                    revision_moves,
                    "the revision after the call with {dead_left} dead records left"
                );
            }
            assert_eq!(
                list_of(&table[0], &ram[0], file[0]),
                list_of(&table[1], &ram[1], file[1])
            );
            assert_eq!(table[0].revision(file[0]), table[1].revision(file[1]));
            assert_eq!(table[0].total(), table[1].total());
            assert_eq!(
                ram[0].storage.usage(payer(1)),
                ram[1].storage.usage(payer(1))
            );
            for n in 0..2 {
                ram[n].storage.assert_pages_exact(&table[n].live_pages());
            }
        }
        assert_eq!(table[0].count(file[0]), 10);
        assert_eq!(table[0].total(), 10);
    }

    #[test]
    fn an_unlock_that_leaves_the_last_record_out_leaves_its_page() {
        // The count of the test above follows the range: the range that leaves the last
        // record out leaves its page.
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let target = inode(&mut ram, b"target");
        let mut table = fresh();
        let owner = Owner::Process(900);
        fragment(&mut ram, &mut table, target, owner);
        table
            .set(
                &mut ram.storage,
                payer(1),
                request(target, owner, 0, 2 * (PER_INODE as i64 - 1), None),
                |_| true,
            )
            .unwrap();
        assert_eq!(table.count(target), 1);
        assert_eq!(ram.storage.parked_backlog(), PER_INODE - 1);
        assert_eq!(ram.storage.usage(payer(1)).pages as usize, 1);
    }

    #[test]
    fn one_close_of_the_description_parks_the_pages_of_64_live_records_and_the_turns_release_them()
    {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let target = inode(&mut ram, b"target");
        let mut table = fresh();
        let owner = Owner::Description {
            slot: 5,
            generation: 3,
        };
        let open = ram.storage.open_accounts();
        let held = fragment(&mut ram, &mut table, target, owner);
        let free_before = ram.storage.available().pages;
        assert!(table.close(&mut ram.storage, target, owner).unwrap());
        assert_eq!(table.count(target), 0);
        assert_eq!(ram.storage.parked_backlog(), held);
        assert_eq!(ram.storage.usage(payer(1)).pages, 0);
        assert_eq!(ram.storage.available().pages - free_before, held as u16);
        assert_eq!(ram.storage.assert_pages_exact(&table.live_pages()), held);
        assert_eq!(turns(&mut ram), held / storage::PARK_TURN);
        assert_eq!(ram.storage.assert_pages_exact(&table.live_pages()), 0);
        assert_eq!(ram.storage.open_accounts(), open);
    }

    #[test]
    fn a_hundred_and_ninety_two_emptied_pages_all_wait_and_twelve_turns_release_them() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let mut table = fresh();
        let files: Vec<_> = (0..3)
            .map(|i| inode(&mut ram, std::format!("t{i}").as_bytes()))
            .collect();
        let owners: Vec<_> = (0..3).map(|i| Owner::Process(900 + i)).collect();
        // One inode for the filler of each of the 192 pages (two roots pay for the inodes).
        let fillers: Vec<_> = (0..3 * PER_INODE)
            .map(|page| {
                inode_of(
                    &mut ram,
                    payer(5 + page as u64 % 2),
                    std::format!("f{page}").as_bytes(),
                )
            })
            .collect();
        for (t, (file, owner)) in files.iter().zip(&owners).enumerate() {
            for page in 0..PER_INODE {
                let at = t * PER_INODE + page;
                table
                    .set(
                        &mut ram.storage,
                        payer(1),
                        request(*file, *owner, 2 * page as i64, 1, Some(Kind::Write)),
                        |_| true,
                    )
                    .unwrap();
                let holder = Owner::Process(2_000 + at as u32);
                for i in 0..(SLOTS - 1) as i64 {
                    table
                        .set(
                            &mut ram.storage,
                            payer(1),
                            request(fillers[at], holder, 2 * i, 1, Some(Kind::Write)),
                            |_| true,
                        )
                        .unwrap();
                }
            }
        }
        for (at, filler) in fillers.iter().enumerate() {
            let holder = Owner::Process(2_000 + at as u32);
            table.close(&mut ram.storage, *filler, holder).unwrap();
        }
        assert_eq!(ram.storage.usage(payer(1)).pages as usize, 3 * PER_INODE);
        for (file, owner) in files.iter().zip(&owners) {
            table.close(&mut ram.storage, *file, *owner).unwrap();
        }
        // 192 pages were emptied: the calls released none, all wait on the stack.
        assert_eq!(ram.storage.parked_backlog(), 3 * PER_INODE);
        assert_eq!(
            ram.storage.assert_pages_exact(&table.live_pages()),
            3 * PER_INODE
        );
        assert_eq!(turns(&mut ram), 3 * PER_INODE / storage::PARK_TURN);
        assert_eq!(ram.storage.assert_pages_exact(&table.live_pages()), 0);
    }

    // A parked page keeps its account open and its payer charged until a turn releases it,
    // however the clients of the account come and go: the account of a payer with nothing else
    // left is open exactly as long as a page of it is parked.
    #[test]
    fn a_parked_page_keeps_its_payer_open_until_the_turn_and_no_charge_stays() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let file = inode(&mut ram, b"one");
        let mut table = fresh();
        let owner = Owner::Process(900);
        let open = ram.storage.open_accounts();
        table
            .set(
                &mut ram.storage,
                payer(1),
                request(file, owner, 0, 1, Some(Kind::Write)),
                |_| true,
            )
            .unwrap();
        assert_eq!(ram.storage.open_accounts(), open + 1);
        table.close(&mut ram.storage, file, owner).unwrap();
        assert_eq!(ram.storage.parked_backlog(), 1);
        assert_eq!(ram.storage.usage(payer(1)), storage::Usage::default());
        assert_eq!(ram.storage.open_accounts(), open + 1);
        assert_eq!(ram.storage.assert_pages_exact(&table.live_pages()), 1);
        assert!(ram.storage.release_parked_turn());
        assert_eq!(ram.storage.open_accounts(), open);
        assert!(!ram.storage.release_parked_turn());
        assert_eq!(ram.storage.assert_pages_exact(&table.live_pages()), 0);
        // The same payer asks for a page again: the page comes from the pool.
        table
            .set(
                &mut ram.storage,
                payer(1),
                request(file, owner, 0, 1, Some(Kind::Write)),
                |_| true,
            )
            .unwrap();
        assert_eq!(ram.storage.usage(payer(1)).pages, 1);
        assert_eq!(ram.storage.assert_pages_exact(&table.live_pages()), 1);
    }

    // A parked page keeps its payer's place in the table of accounts until the turn: with the
    // table full a new root is refused for that window, and the turn gives its place back.
    #[test]
    fn a_full_table_of_accounts_gives_a_new_root_the_place_of_a_parked_payer_after_the_turn() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let file = inode(&mut ram, b"one");
        let mut table = fresh();
        let owner = Owner::Process(900);
        table
            .set(
                &mut ram.storage,
                payer(1),
                request(file, owner, 0, 1, Some(Kind::Write)),
                |_| true,
            )
            .unwrap();
        table.close(&mut ram.storage, file, owner).unwrap();
        assert_eq!(ram.storage.parked_backlog(), 1);
        // Fill the table: each anchor holds the account of its key open.
        let mut anchors = Vec::new();
        loop {
            match ram
                .storage
                .lock_anchor(payer(10_000 + anchors.len() as u64))
            {
                Ok(anchor) => anchors.push(anchor),
                Err(code) => {
                    assert_eq!(code, proto_fs::NO_SPACE);
                    break;
                }
            }
        }
        assert_eq!(ram.storage.open_accounts(), storage::ROOTS);
        // The window: the parked page holds the place.
        assert_eq!(
            ram.storage.lock_anchor(payer(99_999)).unwrap_err(),
            proto_fs::NO_SPACE
        );
        assert!(ram.storage.release_parked_turn());
        let fresh_key = ram.storage.lock_anchor(payer(99_999)).unwrap();
        ram.storage.release_lock_anchor(fresh_key).unwrap();
        for anchor in anchors {
            ram.storage.release_lock_anchor(anchor).unwrap();
        }
    }

    #[test]
    fn with_the_free_list_empty_a_write_takes_the_parked_page() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let file = inode(&mut ram, b"one");
        let mut table = fresh();
        let owner = Owner::Process(900);
        table
            .set(
                &mut ram.storage,
                payer(1),
                request(file, owner, 0, 1, Some(Kind::Write)),
                |_| true,
            )
            .unwrap();
        table.close(&mut ram.storage, file, owner).unwrap();
        assert_eq!(ram.storage.parked_backlog(), 1);
        // Two files of the roots 2 and 3 take every page of the pool but the parked one.
        let page = std::vec![7u8; storage::PAGE];
        let big = [
            inode_of(&mut ram, payer(2), b"big-a"),
            inode_of(&mut ram, payer(3), b"big-b"),
            inode_of(&mut ram, payer(4), b"big-c"),
        ];
        let mut written = 0;
        'fill: for (n, file) in big.iter().enumerate() {
            for p in 0..storage::FILE_PAGES {
                if ram.storage.available().pages == 1 {
                    break 'fill;
                }
                ram.storage
                    .write(*file, payer(2 + n as u64), p * storage::PAGE, &page)
                    .unwrap();
                written += 1;
            }
        }
        assert_eq!(written, storage::PAGES - 1);
        // The free list is empty and one page is parked: the write succeeds.
        let last = big[2];
        assert_eq!(
            ram.storage
                .write(last, payer(4), 2047 * storage::PAGE, &page)
                .unwrap(),
            storage::PAGE
        );
        assert_eq!(ram.storage.parked_backlog(), 0);
        assert_eq!(ram.storage.available().pages, 0);
        assert_eq!(
            ram.storage.assert_pages_exact(&table.live_pages()),
            storage::PAGES
        );
        // The pool is full: one more page is refused, as it is without a stack.
        assert!(
            ram.storage
                .write(last, payer(4), 2046 * storage::PAGE, &page)
                .is_err()
        );
    }

    // The books stay exact through any run of lock requests, closes, file writes, truncations
    // and turns of the maintenance: after every operation each page is in one place and each
    // account is charged for what it holds.
    #[test]
    fn the_page_books_stay_exact_through_a_random_run() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let mut table = fresh();
        let inodes: Vec<_> = (0..3)
            .map(|i| inode(&mut ram, std::format!("lock{i}").as_bytes()))
            .collect();
        let data = [
            inode_of(&mut ram, payer(3), b"data-a"),
            inode_of(&mut ram, payer(4), b"data-b"),
        ];
        let page = std::vec![1u8; storage::PAGE];
        let mut state = 0x5eed_u64;
        let mut parked_seen = 0;
        for step in 0..3_000 {
            let roll = lcg(&mut state) % 100;
            let file = inodes[(lcg(&mut state) % 3) as usize];
            let owner = owner_of((lcg(&mut state) % 6) as u32);
            let root = payer(1 + lcg(&mut state) % 2);
            let first = 2 * (lcg(&mut state) % 40) as i64;
            let dead = lcg(&mut state).is_multiple_of(5);
            let live = |o: Owner| !(dead && o == owner_of(1));
            match roll {
                0..=44 => {
                    let _ = table.set(
                        &mut ram.storage,
                        root,
                        request(file, owner, first, 1, Some(Kind::Write)),
                        live,
                    );
                }
                45..=64 => {
                    let _ = table.set(
                        &mut ram.storage,
                        root,
                        request(file, owner, first, 1 + (lcg(&mut state) % 30) as i64, None),
                        live,
                    );
                }
                65..=74 => {
                    let _ = table.close(&mut ram.storage, file, owner);
                }
                75..=79 => {
                    let _ = table.set(
                        &mut ram.storage,
                        root,
                        Request {
                            range: Range::relative(0, 0, 0).unwrap(),
                            ..request(file, owner, 0, 0, None)
                        },
                        live,
                    );
                }
                80..=89 => {
                    let n = (lcg(&mut state) % 2) as usize;
                    let at = (lcg(&mut state) % 40) as usize * storage::PAGE;
                    let _ = ram.storage.write(data[n], payer(3 + n as u64), at, &page);
                }
                90..=91 => {
                    // Everything the clients hold goes: whole pages empty.
                    for &file in &inodes {
                        for n in 0..6 {
                            let _ = table.close(&mut ram.storage, file, owner_of(n));
                        }
                    }
                }
                92..=93 => {
                    let n = (lcg(&mut state) % 2) as usize;
                    let _ = ram
                        .storage
                        .truncate_zero(data[n], proto_fs::Timestamp::ZERO);
                }
                94..=96 => {
                    ram.storage.release_parked_turn();
                }
                _ => {
                    ram.storage.reclaim_step();
                }
            }
            parked_seen = parked_seen.max(ram.storage.parked_backlog());
            let charged = ram.storage.assert_pages_exact(&table.live_pages());
            assert!(charged <= storage::PAGES, "step {step}");
        }
        assert!(parked_seen > 0, "the run never parked a page");
        // The turns drain every queue: nothing is parked and the charge is the pages held.
        while ram.storage.reclaim_step() {}
        turns(&mut ram);
        assert_eq!(ram.storage.parked_backlog(), 0);
        let charged = ram.storage.assert_pages_exact(&table.live_pages());
        assert_eq!(charged, table.live_pages().len() + file_pages(&ram));
    }
    fn file_pages(ram: &crate::Ram<'_>) -> usize {
        [(3, 0), (4, 1)]
            .iter()
            .map(|&(id, _)| ram.storage.usage(payer(id)).pages as usize)
            .sum()
    }

    #[test]
    fn a_request_frees_at_most_one_piece_of_dead_records_and_the_sweep_takes_the_rest() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let file = inode(&mut ram, b"dead-set");
        let mut table = fresh();
        fill(&mut ram, &mut table, file);
        let stranger = Owner::Process(9_999);
        table
            .set(
                &mut ram.storage,
                payer(1),
                request(file, stranger, 1_000, 1, Some(Kind::Write)),
                |owner| owner == stranger,
            )
            .unwrap();
        // 64 records were dead: 16 went, 48 stay beside the new one.
        assert_eq!(table.count(file), PER_INODE - SWEEP_PIECE + 1);
        // The dead records block nobody and the sweep takes them.
        let mut cursor = SweepCursor::default();
        cursor.restart();
        let mut turns = 0;
        while cursor.pending() {
            table.sweep_run(&mut ram.storage, &mut cursor, 64, |owner| owner == stranger);
            turns += 1;
            assert!(turns < 4 * storage::NODES);
        }
        assert_eq!(table.count(file), 1);
    }

    #[test]
    fn the_piece_of_the_sweep_is_a_part_of_an_inode() {
        const { assert!(SWEEP_RESTARTS >= 1 && SWEEP_RESTARTS < 8) };
        const {
            assert!(
                SWEEP_PIECE > 0 && SWEEP_PIECE < PER_INODE && PER_INODE.is_multiple_of(SWEEP_PIECE)
            )
        };
        assert_eq!((SWEEP_PIECE, SWEEP_RESTARTS), (16, 2));
    }

    #[test]
    fn periodic_poll_preserves_debt_but_a_new_death_restarts_one_circle() {
        let mut ram = crate::Ram::default();
        let mut table = fresh();
        let mut cursor = SweepCursor::default();
        assert_eq!(
            table
                .sweep(&mut ram.storage, &mut cursor, 1, |_| true)
                .visited,
            0
        );
        cursor.poll();
        table.sweep(&mut ram.storage, &mut cursor, 3, |_| true);
        let position = cursor.inode;
        assert_eq!(cursor.remaining, storage::NODES - 3);
        cursor.poll();
        assert_eq!(cursor.remaining, storage::NODES - 3);
        cursor.restart();
        assert_eq!(cursor.remaining, storage::NODES);
        assert_eq!(cursor.inode, position);
        cursor.stop();
        assert!(!cursor.pending());
        cursor.poll();
        assert_eq!(cursor.remaining, storage::NODES);
    }

    #[test]
    fn query_details_requires_live_same_owner_overlap_and_retains_foreign_blocker() {
        let mut ram = crate::Ram::default();
        let file = inode(&mut ram, b"query-holder");
        let mut table = fresh();
        for (pid, first) in [(256, 0), (257, 3)] {
            table
                .set(
                    &mut ram.storage,
                    payer(1),
                    request(file, Owner::Process(pid), first, 2, Some(Kind::Read)),
                    |_| true,
                )
                .unwrap();
        }
        let asked = request(file, Owner::Process(256), 1, 4, Some(Kind::Write));
        let details = table.query_details(&ram.storage, asked, |_| true).unwrap();
        assert!(details.owns_overlap);
        assert_eq!(details.blocker.unwrap().owner, Owner::Process(257));
        assert!(
            !table
                .query_details(&ram.storage, asked, |owner| owner != Owner::Process(256))
                .unwrap()
                .owns_overlap
        );
        let disjoint = request(file, Owner::Process(256), 10, 1, Some(Kind::Write));
        assert!(
            !table
                .query_details(&ram.storage, disjoint, |_| true)
                .unwrap()
                .owns_overlap
        );
    }

    #[test]
    fn coalescing_both_boundaries_is_independent_of_inode_list_order() {
        for positions in [[0, 20], [20, 0]] {
            let mut ram = crate::Ram::default();
            let file = inode(&mut ram, b"coalesce-order");
            let mut table = fresh();
            for first in positions {
                table
                    .set(
                        &mut ram.storage,
                        payer(1),
                        request(file, Owner::Process(257), first, 10, Some(Kind::Write)),
                        |_| true,
                    )
                    .unwrap();
            }
            table
                .set(
                    &mut ram.storage,
                    payer(2),
                    request(file, Owner::Process(258), 100, 1, Some(Kind::Read)),
                    |_| true,
                )
                .unwrap();
            table
                .set(
                    &mut ram.storage,
                    payer(3),
                    request(file, Owner::Process(257), 10, 10, Some(Kind::Write)),
                    |_| true,
                )
                .unwrap();
            assert_eq!(table.count(file), 2);
            let blocker = table
                .query(
                    &ram.storage,
                    request(file, Owner::Process(259), 15, 1, Some(Kind::Write)),
                    |_| true,
                )
                .unwrap()
                .unwrap();
            assert_eq!(blocker.range, Range::relative(0, 0, 30).unwrap());
            assert_eq!(ram.storage.usage(payer(1)), storage::Usage::default());
            assert_eq!(ram.storage.usage(payer(2)).pages, 1);
            assert_eq!(ram.storage.usage(payer(3)).pages, 1);
        }
    }

    #[test]
    fn identical_set_and_missing_unlock_preserve_dependency_revision() {
        let mut ram = crate::Ram::default();
        let file = inode(&mut ram, b"revision");
        let mut table = fresh();
        let lock = request(file, Owner::Process(257), 0, 10, Some(Kind::Write));
        table
            .set(&mut ram.storage, payer(1), lock, |_| true)
            .unwrap();
        table
            .set(
                &mut ram.storage,
                payer(1),
                request(file, lock.owner, 20, 2, Some(Kind::Read)),
                |_| true,
            )
            .unwrap();
        table
            .set(
                &mut ram.storage,
                payer(2),
                request(file, Owner::Process(258), 40, 2, Some(Kind::Write)),
                |_| true,
            )
            .unwrap();
        let revision = table.revision(file);
        table
            .set(&mut ram.storage, payer(1), lock, |_| true)
            .unwrap();
        assert_eq!(table.revision(file), revision);
        table
            .set(
                &mut ram.storage,
                payer(1),
                request(file, lock.owner, 20, 2, Some(Kind::Read)),
                |_| true,
            )
            .unwrap();
        assert_eq!(table.revision(file), revision);

        table
            .set(
                &mut ram.storage,
                payer(1),
                request(file, lock.owner, 100, 1, None),
                |_| true,
            )
            .unwrap();
        assert_eq!(table.revision(file), revision);
        table
            .set(
                &mut ram.storage,
                payer(1),
                request(file, lock.owner, 2, 2, Some(Kind::Read)),
                |_| true,
            )
            .unwrap();
        assert!(table.revision(file) > revision);
    }

    #[test]
    fn splits_merge_conflicts_and_exact_owner_close() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let file = inode(&mut ram, b"range");
        let mut table = fresh();
        let owner = Owner::Process(256);
        table
            .set(
                &mut ram.storage,
                payer(1),
                request(file, owner, 0, 100, Some(Kind::Write)),
                |_| true,
            )
            .unwrap();
        table
            .set(
                &mut ram.storage,
                payer(1),
                request(file, owner, 20, 20, None),
                |_| true,
            )
            .unwrap();
        assert_eq!(table.count(file), 2);
        let stranger = request(file, Owner::Process(512), 30, 1, Some(Kind::Write));
        assert_eq!(table.query(&ram.storage, stranger, |_| true), Ok(None));
        let held = request(file, Owner::Process(512), 0, 1, Some(Kind::Write));
        assert_eq!(
            table
                .query(&ram.storage, held, |_| true)
                .unwrap()
                .unwrap()
                .owner,
            owner
        );
        table
            .set(
                &mut ram.storage,
                payer(1),
                request(file, owner, 20, 20, Some(Kind::Write)),
                |_| true,
            )
            .unwrap();
        assert_eq!(table.count(file), 1);
        assert!(
            !table
                .close(&mut ram.storage, file, Owner::Process(257))
                .unwrap()
        );
        assert!(table.close(&mut ram.storage, file, owner).unwrap());
        assert_eq!(table.count(file), 0);
        assert_eq!(ram.storage.usage(payer(1)), storage::Usage::default());
    }

    #[test]
    fn inode_limit_is_atomic_and_dead_owners_do_not_block() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let file = inode(&mut ram, b"capacity");
        let mut table = fresh();
        for i in 0..64 {
            table
                .set(
                    &mut ram.storage,
                    payer(1),
                    request(
                        file,
                        Owner::Process(256 + i),
                        i64::from(i) * 3,
                        1,
                        Some(Kind::Read),
                    ),
                    |_| true,
                )
                .unwrap();
        }
        let used = ram.storage.usage(payer(1));
        assert_eq!(
            table.set(
                &mut ram.storage,
                payer(1),
                request(file, Owner::Process(999), 200, 1, Some(Kind::Read)),
                |_| true
            ),
            Err(Error::NoLocks)
        );
        assert_eq!(table.count(file), 64);
        assert_eq!(ram.storage.usage(payer(1)), used);
        let wanted = request(
            file,
            Owner::Description {
                slot: 1,
                generation: 55,
            },
            0,
            1,
            Some(Kind::Write),
        );
        assert_eq!(
            table.query(&ram.storage, wanted, |owner| owner != Owner::Process(256)),
            Ok(None)
        );
        table
            .set(&mut ram.storage, payer(2), wanted, |owner| {
                owner != Owner::Process(256)
            })
            .unwrap();
        assert_eq!(table.count(file), 64);
        let mut cursor = SweepCursor::default();
        cursor.restart();
        let result = table.sweep(&mut ram.storage, &mut cursor, storage::NODES, |owner| {
            matches!(owner, Owner::Description { .. })
        });
        assert_eq!(result.removed, 63);
        assert_eq!(table.count(file), 1);
        assert_eq!(ram.storage.usage(payer(1)), storage::Usage::default());
        table.close(&mut ram.storage, file, wanted.owner).unwrap();
        assert_eq!(ram.storage.usage(payer(2)), storage::Usage::default());
    }

    #[test]
    fn nine_payers_and_more_than_256_records_share_real_paid_pages() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let files: Vec<_> = (0..5)
            .map(|i| inode(&mut ram, std::format!("file{i}").as_bytes()))
            .collect();
        let mut table = fresh();
        for i in 0..300 {
            let file = files[i / 60];
            let root = payer((i % 9 + 1) as u64);
            table
                .set(
                    &mut ram.storage,
                    root,
                    request(
                        file,
                        Owner::Process(256 + i as u32),
                        (i % 60) as i64 * 3,
                        1,
                        Some(Kind::Read),
                    ),
                    |_| true,
                )
                .unwrap();
        }
        assert_eq!(
            files.iter().map(|&file| table.count(file)).sum::<usize>(),
            300
        );
        for id in 1..=9 {
            assert_eq!(ram.storage.usage(payer(id)).pages, 1);
        }
        let mut cursor = SweepCursor::default();
        cursor.restart();
        table.sweep(&mut ram.storage, &mut cursor, storage::NODES, |_| false);
        for id in 1..=9 {
            assert_eq!(ram.storage.usage(payer(id)), storage::Usage::default());
        }
    }

    #[test]
    fn page_quota_failure_rolls_back_new_inode_pin_and_preserves_old_locks() {
        let mut ram = crate::Ram::new(proto_fs::Timestamp::ZERO);
        let file = inode(&mut ram, b"full");
        let other = inode(&mut ram, b"other");
        let mut table = fresh();
        for i in 0..64 {
            table
                .set(
                    &mut ram.storage,
                    payer(1),
                    request(
                        file,
                        Owner::Process(256 + i),
                        i64::from(i) * 3,
                        1,
                        Some(Kind::Write),
                    ),
                    |_| true,
                )
                .unwrap();
        }
        let pages: Vec<_> = (1..storage::PAGE_SHARE)
            .map(|_| ram.storage.allocate_lock_page(payer(1)).unwrap())
            .collect();
        let before = ram.storage.node(other).unwrap().pins;
        let query = request(other, Owner::Process(999), 0, 1, Some(Kind::Write));
        assert_eq!(
            table.set(&mut ram.storage, payer(1), query, |_| true),
            Err(Error::NoLocks)
        );
        assert_eq!(ram.storage.node(other).unwrap().pins, before);
        assert_eq!(table.count(file), 64);
        assert!(
            table
                .query(
                    &ram.storage,
                    request(file, Owner::Process(999), 0, 1, Some(Kind::Write)),
                    |_| true
                )
                .unwrap()
                .is_some()
        );
        for page in pages {
            ram.storage.release_lock_page(page);
        }
        let mut cursor = SweepCursor::default();
        cursor.restart();
        table.sweep(&mut ram.storage, &mut cursor, storage::NODES, |_| false);
        assert_eq!(ram.storage.usage(payer(1)), storage::Usage::default());
    }

    #[test]
    fn holders_table_matches_a_reference_through_collisions_and_deletions() {
        extern crate std;
        let mut table = std::boxed::Box::new(Holders {
            slots: [Holder::EMPTY; OWNERS],
            used: 0,
            lowered: 0,
        });
        let mut reference = std::collections::BTreeMap::<u32, u32>::new();
        let mut state = 0x1234_5678_9abc_def0u64;
        let owner = |n: u32| {
            if n.is_multiple_of(5) {
                Owner::Description {
                    slot: (n / 5) as u16,
                    generation: u64::from(n),
                }
            } else {
                Owner::Process(n)
            }
        };
        for step in 0..200_000u32 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            // About 1500 distinct owners keep the table dense and clustered.
            let n = ((state >> 33) % 1500) as u32;
            let have = reference.get(&n).copied().unwrap_or(0);
            if (state >> 20) & 3 != 0 && table.admits(owner(n)) {
                let started = table.add(owner(n), 1);
                assert_eq!(started, have == 0, "step {step}");
                *reference.entry(n).or_insert(0) += 1;
            } else if have != 0 {
                table.sub(owner(n), 1);
                if have == 1 {
                    reference.remove(&n);
                } else {
                    reference.insert(n, have - 1);
                }
            }
            assert_eq!(table.used, reference.len());
            if step % 997 == 0 {
                for n in 0..1500 {
                    assert_eq!(table.holds(owner(n)), reference.contains_key(&n));
                }
            }
        }
    }
    fn whole(file: Token, owner: Owner, kind: Option<Kind>) -> Request {
        request(file, owner, 0, 0, kind)
    }

    #[test]
    fn flock_conflicts_with_flock_of_another_description_only() {
        let always = |_: Owner| true;
        let mut ram = crate::Ram::default();
        let file = inode(&mut ram, b"flock");
        let mut table = fresh();
        let (one, two) = (
            Owner::Flock {
                slot: 3,
                generation: 1,
            },
            Owner::Flock {
                slot: 4,
                generation: 1,
            },
        );
        let same_description = Owner::Description {
            slot: 3,
            generation: 1,
        };
        let by_process = Owner::Process(256);
        let mut set = |table: &mut SimpleLocks, owner, kind| {
            table.set(&mut ram.storage, payer(1), whole(file, owner, kind), always)
        };
        // LOCK_EX against LOCK_SH and LOCK_EX of another description.
        assert_eq!(set(&mut table, one, Some(Kind::Write)), Ok(()));
        assert!(matches!(
            set(&mut table, two, Some(Kind::Read)),
            Err(Error::Conflict(lock)) if lock.owner == one
        ));
        assert!(matches!(
            set(&mut table, two, Some(Kind::Write)),
            Err(Error::Conflict(_))
        ));
        // The locks of fcntl never meet it, in either direction.
        assert_eq!(set(&mut table, by_process, Some(Kind::Write)), Ok(()));
        assert_eq!(set(&mut table, by_process, None), Ok(()));
        assert_eq!(set(&mut table, same_description, Some(Kind::Write)), Ok(()));
        assert_eq!(set(&mut table, same_description, None), Ok(()));
        // An unlock by the owner lets the other description in.
        assert_eq!(set(&mut table, one, None), Ok(()));
        assert_eq!(set(&mut table, two, Some(Kind::Read)), Ok(()));
        assert_eq!(set(&mut table, one, Some(Kind::Read)), Ok(()));
        assert!(matches!(
            set(&mut table, one, Some(Kind::Write)),
            Err(Error::Conflict(lock)) if lock.owner == two
        ));
    }

    #[test]
    fn a_change_from_shared_to_exclusive_with_no_rival_is_one_step() {
        let always = |_: Owner| true;
        let mut ram = crate::Ram::default();
        let file = inode(&mut ram, b"convert");
        let mut table = fresh();
        let owner = Owner::Flock {
            slot: 7,
            generation: 2,
        };
        let rival = Owner::Flock {
            slot: 8,
            generation: 2,
        };
        let mut set = |table: &mut SimpleLocks, owner, kind| {
            table.set(&mut ram.storage, payer(1), whole(file, owner, kind), always)
        };
        assert_eq!(set(&mut table, owner, Some(Kind::Read)), Ok(()));
        assert_eq!(set(&mut table, owner, Some(Kind::Write)), Ok(()));
        assert_eq!(set(&mut table, owner, Some(Kind::Read)), Ok(()));
        // With a rival the change is refused and the shared lock stays.
        assert_eq!(set(&mut table, rival, Some(Kind::Read)), Ok(()));
        assert!(matches!(
            set(&mut table, owner, Some(Kind::Write)),
            Err(Error::Conflict(_))
        ));
        let list = list_of(&table, &ram, file);
        assert_eq!(list.len(), 2);
        assert!(
            list.iter()
                .all(|(lock, _)| lock.kind == Kind::Read
                    && matches!(lock.owner, Owner::Flock { .. }))
        );
    }

    #[test]
    fn the_last_reference_of_the_description_releases_its_flock_and_ofd_locks() {
        let always = |_: Owner| true;
        let mut ram = crate::Ram::default();
        let file = inode(&mut ram, b"release");
        let mut table = fresh();
        let flock = Owner::Flock {
            slot: 3,
            generation: 1,
        };
        let ofd = Owner::Description {
            slot: 3,
            generation: 1,
        };
        let other = Owner::Flock {
            slot: 4,
            generation: 1,
        };
        let process = Owner::Process(256);
        for (owner, first, length) in [(flock, 0, 0), (ofd, 10, 5), (process, 0, 1)] {
            let lock = request(file, owner, first, length, Some(Kind::Write));
            table.set(&mut ram.storage, payer(1), lock, always).unwrap();
        }
        // The close of a duplicate takes the locks of the process and no flock.
        table
            .close_owners(&mut ram.storage, file, Some(process), None)
            .unwrap();
        assert_eq!(list_of(&table, &ram, file).len(), 2);
        assert!(table.holds(flock) && table.holds(ofd));
        // The other description cannot lock until the last reference goes.
        let rival = whole(file, other, Some(Kind::Read));
        assert!(matches!(
            table.set(&mut ram.storage, payer(1), rival, always),
            Err(Error::Conflict(_))
        ));
        table
            .close_owners(&mut ram.storage, file, Some(process), Some(ofd))
            .unwrap();
        assert!(list_of(&table, &ram, file).is_empty());
        assert!(!table.holds(flock) && !table.holds(ofd));
        assert_eq!(table.set(&mut ram.storage, payer(1), rival, always), Ok(()));
    }
}
