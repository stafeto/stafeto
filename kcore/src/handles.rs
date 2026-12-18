// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Handle tables (spec 5.1, 5.2). Lookup is O(1); the generation in every
//! handle catches stale ones, and an entry freed at the last generation is
//! retired, so a table never hands out the same value twice. Rights only
//! shrink when copied. A table grows by chunks up to a limit fixed at
//! creation; a directory, an object of its own, says where the chunks lie.
//! The table goes a few entries at a time (`release_step`), a chunk in
//! several steps, the directory last.

use crate::must::Must;
use abi::{Error, Handle, Rights};
use core::ptr::NonNull;

pub const CHUNK: usize = 64;
pub const MAX_CHUNKS: usize = 256;
/// The largest limit a table accepts. The handle format allows 2^16 entries;
/// subproject 1 needs far fewer.
pub const MAX_HANDLES: u32 = (CHUNK * MAX_CHUNKS) as u32;
const NO_ENTRY: u32 = u32::MAX;

const _: () = ::core::assert!(MAX_HANDLES <= 1 << Handle::INDEX_BITS);

struct Entry<T> {
    object: Option<T>,
    rights: Rights,
    generation: u64,
    next_free: u32,
}

/// Storage for CHUNK entries.
pub struct Chunk<T> {
    entries: [Entry<T>; CHUNK],
}

/// The panic of a table whose directory or chunk is missing for an entry
/// that is in use.
#[cold]
#[inline(never)]
fn no_chunk() -> ! {
    crate::must::fail("a handle table has an initialised chunk for each entry in use")
}

/// Where the chunks of a table lie, in the order of their entries.
pub struct Directory<T> {
    chunks: [Option<NonNull<Chunk<T>>>; MAX_CHUNKS],
}

// SAFETY: a directory belongs to one table, which owns the chunks and the
// objects in them.
unsafe impl<T: Send> Send for Directory<T> {}

/// Memory for chunks and directories.
///
/// # Safety
/// `alloc_chunk` returns memory valid for reads and writes of
/// `size_of::<Chunk<T>>()` bytes, aligned to `align_of::<Chunk<T>>()`, that
/// nothing else uses until the table hands it back through `free_chunk`;
/// `alloc_directory` the same for a `Directory<T>` and `free_directory`.
pub unsafe trait ChunkSource<T> {
    /// Uninitialised memory for one chunk.
    fn alloc_chunk(&mut self) -> Option<NonNull<Chunk<T>>>;

    /// Takes back a chunk's memory.
    ///
    /// # Safety
    /// `chunk` came from `alloc_chunk` of this source and its entries were dropped.
    unsafe fn free_chunk(&mut self, chunk: NonNull<Chunk<T>>);

    /// Uninitialised memory for one directory.
    fn alloc_directory(&mut self) -> Option<NonNull<Directory<T>>>;

    /// Takes back a directory's memory.
    ///
    /// # Safety
    /// `directory` came from `alloc_directory` of this source, and the
    /// table no longer uses it.
    unsafe fn free_directory(&mut self, directory: NonNull<Directory<T>>);
}

/// A process's handles. The owner calls `release_step` until it returns
/// true before dropping it.
///
/// Every entry below `used` is live, free (on the free list) or retired
/// (freed at the last generation and never handed out again); retired
/// entries still count toward the limit. While a stepwise release is under
/// way the table takes nothing new, and only `len` still counts. During
/// the release the chunk `chunk_count - 1` lies above `used`: no handle
/// reaches it, its entries from `released` on are still live, and only
/// `release_step` goes there.
pub struct HandleTable<T> {
    /// Present from the first chunk until the release ends.
    directory: Option<NonNull<Directory<T>>>,
    chunk_count: usize,
    /// Entries initialised so far; each index below this is valid.
    used: u32,
    limit: u32,
    free_head: u32,
    live: u32,
    free_count: u32,
    retired: u32,
    /// Generation of fresh entries, for tests that start near the end; the
    /// kernel's tables start at 1.
    #[cfg(test)]
    first_generation: u64,
    /// A stepwise release is under way.
    closing: bool,
    /// Entries of the last chunk that a stepwise release already took.
    released: usize,
}

// SAFETY: the table owns its chunks and the objects in them.
unsafe impl<T: Send> Send for HandleTable<T> {}

impl<T> HandleTable<T> {
    /// An empty table for at most `limit` entries; `InvalidArgs` above MAX_HANDLES.
    pub fn new(limit: u32) -> Result<Self, Error> {
        if limit > MAX_HANDLES {
            return Err(Error::InvalidArgs);
        }
        Ok(Self {
            directory: None,
            chunk_count: 0,
            used: 0,
            limit,
            free_head: NO_ENTRY,
            live: 0,
            free_count: 0,
            retired: 0,
            #[cfg(test)]
            first_generation: 1,
            closing: false,
            released: 0,
        })
    }

    /// A table whose fresh entries start at `generation`, so tests reach
    /// retirement in a few steps.
    #[cfg(test)]
    fn with_first_generation(limit: u32, generation: u64) -> Self {
        let mut t = Self::new(limit).expect("a valid limit");
        t.first_generation = generation;
        t
    }

    pub fn len(&self) -> u32 {
        self.live
    }

    pub fn is_empty(&self) -> bool {
        self.live == 0
    }

    /// Entries retired at the last generation.
    pub fn retired(&self) -> u32 {
        self.retired
    }

    /// The most entries the table holds, retired ones included: what `new`
    /// took, for the table's whole life.
    pub fn limit(&self) -> u32 {
        self.limit
    }

    /// How many inserts succeed before `LimitReached`, whatever the chunk
    /// source can give; lets a transfer check the receiver first, or a
    /// syscall check the caller's own table before it allocates anything
    /// for the call (spec 11). 0 while the table is being released.
    pub fn room(&self) -> u32 {
        if self.closing {
            return 0;
        }
        self.free_count + (self.limit - self.used)
    }

    /// The directory's slot for chunk `c`.
    fn chunk_slot(&mut self, c: usize) -> &mut Option<NonNull<Chunk<T>>> {
        let directory = self.directory.must("a directory");
        // SAFETY: the directory is initialised and owned by the table, and
        // `&mut self` makes the access exclusive.
        unsafe { &mut (*directory.as_ptr()).chunks[c] }
    }

    fn chunk(&self, index: u32) -> NonNull<Chunk<T>> {
        // One way out for a missing directory, a chunk past it and a chunk
        // that was never made: this runs in every lookup of every call, and
        // each way of its own would stand in all its inlined copies.
        let found = self.directory.and_then(|directory| {
            // SAFETY: the directory is initialised and owned by the table.
            unsafe {
                (*directory.as_ptr())
                    .chunks
                    .get(index as usize / CHUNK)
                    .copied()
            }
        });
        match found.flatten() {
            Some(chunk) => chunk,
            None => no_chunk(),
        }
    }

    fn entry(&self, index: u32) -> &Entry<T> {
        let chunk = self.chunk(index);
        // SAFETY: every chunk below chunk_count is initialised and owned by the table.
        unsafe { &(*chunk.as_ptr()).entries[index as usize % CHUNK] }
    }

    fn entry_mut(&mut self, index: u32) -> &mut Entry<T> {
        let chunk = self.chunk(index);
        // SAFETY: as in `entry`, and `&mut self` makes the access exclusive.
        unsafe { &mut (*chunk.as_ptr()).entries[index as usize % CHUNK] }
    }

    /// A new chunk at the end, and the directory first if there is none;
    /// NoMemory when the source has no memory for either. A directory
    /// that came without a chunk stays until the release.
    fn grow(&mut self, src: &mut impl ChunkSource<T>) -> Result<(), Error> {
        if self.directory.is_none() {
            let directory = src.alloc_directory().ok_or(Error::NoMemory)?;
            // SAFETY: fresh memory for one directory, written whole before use.
            unsafe {
                (&raw mut (*directory.as_ptr()).chunks).write([None; MAX_CHUNKS]);
            }
            self.directory = Some(directory);
        }
        let chunk = src.alloc_chunk().ok_or(Error::NoMemory)?;
        #[cfg(test)]
        let generation = self.first_generation;
        #[cfg(not(test))]
        let generation = 1;
        // SAFETY: fresh memory for one chunk; every entry is written before use.
        unsafe {
            let entries = (&raw mut (*chunk.as_ptr()).entries).cast::<Entry<T>>();
            for i in 0..CHUNK {
                entries.add(i).write(Entry {
                    object: None,
                    rights: Rights::NONE,
                    generation,
                    next_free: NO_ENTRY,
                });
            }
        }
        *self.chunk_slot(self.chunk_count) = Some(chunk);
        self.chunk_count += 1;
        Ok(())
    }

    /// Makes room for the `n` inserts of a transfer, n at most CHUNK (spec
    /// 6.1): LIMIT_REACHED when the table has room for fewer, and NO_MEMORY
    /// when they need a chunk, or the directory with it, that `src` does
    /// not give; no entry changes then, and a directory that came without
    /// its chunk stays (`grow`). After Ok the next `n` inserts cannot fail.
    /// It adds at most one chunk (spec 5.1).
    pub fn reserve(&mut self, src: &mut impl ChunkSource<T>, n: u32) -> Result<(), Error> {
        assert!(n as usize <= CHUNK, "a transfer of more than a chunk");
        if self.room() < n {
            return Err(Error::LimitReached);
        }
        let fresh = n.saturating_sub(self.free_count);
        if (self.used + fresh) as usize > self.chunk_count * CHUNK {
            self.grow(src)?;
        }
        Ok(())
    }

    pub fn insert(
        &mut self,
        src: &mut impl ChunkSource<T>,
        object: T,
        rights: Rights,
    ) -> Result<Handle, Error> {
        if self.closing {
            return Err(Error::LimitReached);
        }
        let index = if self.free_head != NO_ENTRY {
            let i = self.free_head;
            self.free_head = self.entry(i).next_free;
            self.free_count -= 1;
            i
        } else {
            if self.used >= self.limit {
                return Err(Error::LimitReached);
            }
            if self.used as usize == self.chunk_count * CHUNK {
                self.grow(src)?;
            }
            self.used += 1;
            self.used - 1
        };
        let entry = self.entry_mut(index);
        entry.object = Some(object);
        entry.rights = rights;
        let generation = entry.generation;
        self.live += 1;
        Ok(Handle::new(index, generation))
    }

    /// The object and the rights of a live handle: one look at its entry.
    pub fn get(&self, h: Handle) -> Result<(&T, Rights), Error> {
        let i = h.index();
        if i >= self.used {
            return Err(Error::BadHandle);
        }
        let e = self.entry(i);
        match &e.object {
            Some(object) if e.generation == h.generation() => Ok((object, e.rights)),
            _ => Err(Error::BadHandle),
        }
    }

    /// What `kind` makes of the object, checked in the order of the system
    /// calls (spec 11): a live handle (else BadHandle), an object `kind`
    /// accepts (else WrongType), then at least `required` (else AccessDenied).
    pub fn get_as<U>(
        &self,
        h: Handle,
        required: Rights,
        kind: impl FnOnce(&T) -> Option<U>,
    ) -> Result<U, Error> {
        let (object, rights) = self.get(h)?;
        let typed = kind(object).ok_or(Error::WrongType)?;
        #[cfg(all(kani, feature = "break-kani-transfer"))]
        if required == Rights::TRANSFER {
            return Ok(typed);
        }
        if rights.contains(required) {
            Ok(typed)
        } else {
            Err(Error::AccessDenied)
        }
    }

    /// Takes the object out. The entry moves to the next generation, or
    /// retires when this was its last one.
    pub fn remove(&mut self, h: Handle) -> Result<(T, Rights), Error> {
        let i = h.index();
        if i >= self.used {
            return Err(Error::BadHandle);
        }
        let free_head = self.free_head;
        let e = self.entry_mut(i);
        if e.generation != h.generation() {
            return Err(Error::BadHandle);
        }
        let object = e.object.take().ok_or(Error::BadHandle)?;
        let rights = e.rights;
        let retire = e.generation == Handle::MAX_GENERATION;
        if !retire {
            e.generation += 1;
            e.next_free = free_head;
        }
        self.live -= 1;
        if retire {
            self.retired += 1;
        } else {
            self.free_head = i;
            self.free_count += 1;
        }
        Ok((object, rights))
    }

    /// A new handle to the same object with a subset of the rights; the
    /// original must carry DUPLICATE. For tests: the kernel copies
    /// through `get_as` and `insert`.
    #[cfg(any(test, kani))]
    pub fn duplicate(
        &mut self,
        src: &mut impl ChunkSource<T>,
        h: Handle,
        rights: Rights,
    ) -> Result<Handle, Error>
    where
        T: Clone,
    {
        let (object, have) = self.get(h)?;
        if !have.contains(Rights::DUPLICATE) || !have.contains(rights) {
            return Err(Error::AccessDenied);
        }
        let copy = object.clone();
        self.insert(src, copy, rights)
    }

    /// Drops every object and gives every chunk back; the table is empty afterwards.
    #[cfg(test)]
    pub fn release(&mut self, src: &mut impl ChunkSource<T>) {
        self.release_with(src, |object, _| drop(object));
    }

    /// Hands every object to `f` with the rights of its handle, once each,
    /// and gives every chunk back; the table is empty afterwards. Objects
    /// that need more than a drop when their handle goes, such as counted
    /// references, leave this way.
    #[cfg(test)]
    pub fn release_with(&mut self, src: &mut impl ChunkSource<T>, mut f: impl FnMut(T, Rights)) {
        while !self.release_step(src, CHUNK, &mut f) {}
    }

    /// One step of a release: up to `n` entries of the last chunk, from
    /// where the previous step stopped, their live objects handed to `f`
    /// with the rights of their handles; with the last entries of the
    /// chunk, the chunk goes back, and with the last chunk, or when there
    /// is none, the directory. `n` is at least 1, and a step takes at
    /// most CHUNK entries whatever `n` is. True when the table holds no
    /// memory any more: it is then empty and fresh, with its limit. From
    /// the first step until then the table takes nothing new, handles
    /// into the chunk being released and into chunks that went are bad,
    /// and `len` counts the objects left.
    pub fn release_step(
        &mut self,
        src: &mut impl ChunkSource<T>,
        n: usize,
        mut f: impl FnMut(T, Rights),
    ) -> bool {
        assert!(n > 0, "a release step of no entries");
        if let Some(c) = self.chunk_count.checked_sub(1) {
            self.closing = true;
            self.free_head = NO_ENTRY;
            // From the first part of a chunk on, no handle reaches it.
            self.used = self.used.min((c * CHUNK) as u32);
            let chunk = (*self.chunk_slot(c)).must("an initialised chunk");
            let from = self.released;
            let to = from + n.min(CHUNK - from);
            // SAFETY: the chunk's entries are initialised; each object is
            // taken out once, from the cursor on, and the cursor moves past
            // it before the chunk can be looked at again.
            unsafe {
                let entries = (&raw mut (*chunk.as_ptr()).entries).cast::<Entry<T>>();
                for i in from..to {
                    let entry = &mut *entries.add(i);
                    if let Some(object) = entry.object.take() {
                        self.live -= 1;
                        f(object, entry.rights);
                    }
                }
            }
            self.released = to;
            if to < CHUNK {
                return false;
            }
            self.released = 0;
            *self.chunk_slot(c) = None;
            self.chunk_count = c;
            // SAFETY: every object is out, so each entry drops once before
            // its memory goes back.
            unsafe {
                let entries = (&raw mut (*chunk.as_ptr()).entries).cast::<Entry<T>>();
                for i in 0..CHUNK {
                    entries.add(i).drop_in_place();
                }
                src.free_chunk(chunk);
            }
            if c > 0 {
                return false;
            }
        }
        if let Some(directory) = self.directory.take() {
            // SAFETY: no chunk is left, and the directory goes with the table.
            unsafe { src.free_directory(directory) };
        }
        self.used = 0;
        self.free_head = NO_ENTRY;
        self.live = 0;
        self.free_count = 0;
        self.retired = 0;
        self.closing = false;
        true
    }
}

impl<T> Drop for HandleTable<T> {
    fn drop(&mut self) {
        // A failed host test unwinds through its tables; a second panic here
        // would abort the whole test run.
        #[cfg(test)]
        if std::thread::panicking() {
            return;
        }
        // Only a check: the work is `release_step`'s, which needs the chunk
        // source. The kernel builds without debug assertions, so the check
        // is a plain assert.
        assert!(
            self.directory.is_none(),
            "handle table dropped without release"
        );
    }
}

#[cfg(kani)]
mod proofs {
    extern crate alloc;

    use super::*;
    use alloc::boxed::Box;
    use core::mem::MaybeUninit;

    struct Storage;

    // SAFETY: each allocation is a fresh aligned box reclaimed after release.
    unsafe impl ChunkSource<u8> for Storage {
        fn alloc_chunk(&mut self) -> Option<NonNull<Chunk<u8>>> {
            NonNull::new(Box::into_raw(Box::<Chunk<u8>>::new_uninit()).cast())
        }

        unsafe fn free_chunk(&mut self, chunk: NonNull<Chunk<u8>>) {
            // SAFETY: alloc_chunk handed out this box.
            drop(unsafe { Box::from_raw(chunk.cast::<MaybeUninit<Chunk<u8>>>().as_ptr()) });
        }

        fn alloc_directory(&mut self) -> Option<NonNull<Directory<u8>>> {
            NonNull::new(Box::into_raw(Box::<Directory<u8>>::new_uninit()).cast())
        }

        unsafe fn free_directory(&mut self, dir: NonNull<Directory<u8>>) {
            // SAFETY: alloc_directory handed out this box.
            drop(unsafe { Box::from_raw(dir.cast::<MaybeUninit<Directory<u8>>>().as_ptr()) });
        }
    }

    #[kani::proof]
    #[kani::unwind(65)]
    fn stale_after_reuse() {
        let mut src = Storage;
        let mut table = HandleTable::new(2).unwrap();
        let first = table.insert(&mut src, 1, Rights::SEND).unwrap();
        let other = table.insert(&mut src, 2, Rights::SEND).unwrap();

        // Start immediately before removal at any live generation.
        let generation = kani::any();
        kani::assume((1..=Handle::MAX_GENERATION).contains(&generation));
        table.entry_mut(first.index()).generation = generation;
        let old = Handle::new(first.index(), generation);
        assert!(table.remove(old) == Ok((1, Rights::SEND)));
        let replacement = table.insert(&mut src, 3, Rights::SEND);
        if generation == Handle::MAX_GENERATION {
            assert!(replacement == Err(Error::LimitReached));
            assert!(table.retired() == 1);
        } else {
            let new = replacement.unwrap();
            assert!(new.index() == old.index());
            assert!(table.get(new) == Ok((&3, Rights::SEND)));
        }
        ::core::assert!(table.get(old) == Err(Error::BadHandle));
        ::core::assert!(table.get_as(old, Rights::SEND, |v| Some(*v)) == Err(Error::BadHandle));
        assert!(table.get(other) == Ok((&2, Rights::SEND)));
        assert!(table.release_step(&mut src, CHUNK, |_, _| {}));
    }

    #[kani::proof]
    #[kani::unwind(65)]
    fn message_move() {
        let mut src = Storage;
        let mut sender = HandleTable::new(1).unwrap();
        let mut receiver = HandleTable::new(1).unwrap();
        let rights = Rights(kani::any());
        let h = sender.insert(&mut src, 7, rights).unwrap();
        let permitted = sender.get_as(h, Rights::TRANSFER, |_| Some(())).is_ok();
        ::core::assert!(permitted == (rights.0 & Rights::TRANSFER.0 != 0));
        if permitted {
            receiver.reserve(&mut src, 1).unwrap();
            let (object, moved) = sender.remove(h).unwrap();
            let received = receiver.insert(&mut src, object, moved).unwrap();
            ::core::assert!(receiver.get(received) == Ok((&7, rights)));
            ::core::assert!(sender.get(h) == Err(Error::BadHandle));
        } else {
            ::core::assert!(receiver.is_empty() && sender.get(h) == Ok((&7, rights)));
        }
        assert!(sender.release_step(&mut src, CHUNK, |_, _| {}));
        assert!(receiver.release_step(&mut src, CHUNK, |_, _| {}));
    }

    #[kani::proof]
    #[kani::unwind(65)]
    fn copy_rights() {
        let have = Rights(kani::any());
        let want = Rights(kani::any());
        let mut table = HandleTable::new(2).unwrap();
        let mut src = Storage;
        let h = table.insert(&mut src, 7, have).unwrap();
        let allowed = have.0 & Rights::DUPLICATE.0 != 0 && want.0 & !have.0 == 0;
        let access = table.get_as(h, Rights::DUPLICATE | want, |v| Some(*v));
        assert!(access.is_ok() == allowed);
        let copy = table.duplicate(&mut src, h, want);
        if allowed {
            let (_, rights) = table.get(copy.unwrap()).unwrap();
            assert!(rights == want && rights.0 & !have.0 == 0);
        } else {
            assert!(copy == Err(Error::AccessDenied));
            assert!(table.len() == 1);
        }
        assert!(table.get(h).unwrap().1 == have);
        assert!(table.release_step(&mut src, CHUNK, |_, _| {}));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::HashSet;
    use std::mem::MaybeUninit;
    use std::rc::Rc;

    /// Chunks and directories in boxes: at most `left` chunks, any number
    /// of directories.
    #[derive(Default)]
    struct Boxes {
        left: usize,
        freed: usize,
        /// Directories handed out and not back yet.
        directories: usize,
        /// What came back, in order: 'c' for a chunk, 'd' for a directory.
        back: String,
    }

    // SAFETY: each chunk and directory is a fresh Box, freed only in
    // `free_chunk` and `free_directory`.
    unsafe impl<T> ChunkSource<T> for Boxes {
        fn alloc_chunk(&mut self) -> Option<NonNull<Chunk<T>>> {
            if self.left == 0 {
                return None;
            }
            self.left -= 1;
            let b: Box<MaybeUninit<Chunk<T>>> = Box::new_uninit();
            NonNull::new(Box::into_raw(b)).map(NonNull::cast)
        }

        unsafe fn free_chunk(&mut self, chunk: NonNull<Chunk<T>>) {
            self.freed += 1;
            self.back.push('c');
            // SAFETY: the chunk came from alloc_chunk; its entries were dropped.
            drop(unsafe { Box::from_raw(chunk.as_ptr().cast::<MaybeUninit<Chunk<T>>>()) });
        }

        fn alloc_directory(&mut self) -> Option<NonNull<Directory<T>>> {
            self.directories += 1;
            let b: Box<MaybeUninit<Directory<T>>> = Box::new_uninit();
            NonNull::new(Box::into_raw(b)).map(NonNull::cast)
        }

        unsafe fn free_directory(&mut self, directory: NonNull<Directory<T>>) {
            self.directories -= 1;
            self.back.push('d');
            // SAFETY: the directory came from alloc_directory.
            drop(unsafe { Box::from_raw(directory.as_ptr().cast::<MaybeUninit<Directory<T>>>()) });
        }
    }

    fn boxes(n: usize) -> Boxes {
        Boxes {
            left: n,
            ..Boxes::default()
        }
    }

    fn table<T>(limit: u32) -> HandleTable<T> {
        HandleTable::new(limit).unwrap_or_else(|e| panic!("new({limit}): {e:?}"))
    }

    const RW: Rights = Rights(Rights::SEND.0 | Rights::RECEIVE.0 | Rights::DUPLICATE.0);
    const LAST: u64 = Handle::MAX_GENERATION;

    #[test]
    fn inserted_object_is_found_with_its_rights() {
        let mut src = boxes(1);
        let mut t = table(100);
        let h = t.insert(&mut src, 42, RW).unwrap();
        assert_eq!(t.get(h), Ok((&42, RW)));
        assert_eq!(t.len(), 1);
        t.release(&mut src);
    }

    #[test]
    #[should_panic(expected = "handle table dropped without release")]
    fn a_table_dropped_without_release_stops() {
        let mut src = boxes(1);
        let mut t = table(10);
        t.insert(&mut src, 1, RW).unwrap();
        drop(t);
    }

    #[test]
    fn handles_are_never_zero() {
        let mut src = boxes(1);
        let mut t = table(10);
        for i in 0..10 {
            assert_ne!(t.insert(&mut src, i, RW).unwrap(), Handle::INVALID);
        }
        t.release(&mut src);
    }

    #[test]
    fn limit_above_max_handles_is_rejected() {
        assert!(matches!(
            HandleTable::<u32>::new(MAX_HANDLES + 1),
            Err(Error::InvalidArgs)
        ));
        assert!(HandleTable::<u32>::new(MAX_HANDLES).is_ok());
    }

    #[test]
    fn removed_handle_goes_stale() {
        let mut src = boxes(1);
        let mut t = table(10);
        let h = t.insert(&mut src, 1, RW).unwrap();
        assert_eq!(t.remove(h), Ok((1, RW)));
        assert_eq!(t.get(h), Err(Error::BadHandle));
        assert_eq!(t.remove(h), Err(Error::BadHandle));
        t.release(&mut src);
    }

    #[test]
    fn stale_handle_is_bad_for_every_operation() {
        let mut src = boxes(1);
        let mut t = table(10);
        let h = t.insert(&mut src, 1, RW).unwrap();
        t.remove(h).unwrap();
        t.insert(&mut src, 2, RW).unwrap();
        assert_eq!(t.get(h), Err(Error::BadHandle));
        assert_eq!(
            t.duplicate(&mut src, h, Rights::NONE),
            Err(Error::BadHandle)
        );
        assert_eq!(t.remove(h), Err(Error::BadHandle));
        assert_eq!(t.len(), 1);
        t.release(&mut src);
    }

    #[test]
    fn len_and_room_follow_insert_and_remove() {
        let mut src = boxes(1);
        let mut t = table(5);
        assert_eq!((t.len(), t.room()), (0, 5));
        let a = t.insert(&mut src, 1, RW).unwrap();
        let b = t.insert(&mut src, 2, RW).unwrap();
        t.insert(&mut src, 3, RW).unwrap();
        assert_eq!((t.len(), t.room()), (3, 2));
        t.remove(a).unwrap();
        t.remove(b).unwrap();
        assert_eq!((t.len(), t.room()), (1, 4));
        for i in 0..4 {
            t.insert(&mut src, i, RW).unwrap();
        }
        assert_eq!((t.len(), t.room()), (5, 0));
        assert_eq!(t.insert(&mut src, 9, RW), Err(Error::LimitReached));
        t.release(&mut src);
        assert_eq!((t.len(), t.room()), (0, 5));
    }

    #[test]
    fn freed_index_is_reused_with_a_new_generation() {
        let mut src = boxes(1);
        let mut t = table(10);
        let a = t.insert(&mut src, 1, RW).unwrap();
        t.remove(a).unwrap();
        let b = t.insert(&mut src, 2, RW).unwrap();
        assert_eq!(a.index(), b.index());
        assert_ne!(a.generation(), b.generation());
        assert_eq!(t.get(a), Err(Error::BadHandle));
        t.release(&mut src);
    }

    #[test]
    fn stale_handle_never_opens_a_new_object() {
        let mut src = boxes(1);
        let mut t = table(1);
        let first = t.insert(&mut src, 0, RW).unwrap();
        t.remove(first).unwrap();
        let mut seen = HashSet::from([first]);
        for i in 1..=100_000 {
            let h = t.insert(&mut src, i, RW).unwrap();
            assert_ne!(h, Handle::INVALID);
            assert!(seen.insert(h), "handle {h:?} issued twice");
            assert_eq!(t.get(first), Err(Error::BadHandle));
            t.remove(h).unwrap();
        }
        t.release(&mut src);
    }

    #[test]
    fn stale_handle_stays_bad_among_other_free_entries() {
        // A service holds 10 handles and has 20 free entries; it closes one
        // but keeps its value, and a client then hands it a handle 256 times.
        let mut src = boxes(1);
        let mut t = table(100);
        let all: Vec<Handle> = (0..30)
            .map(|i| t.insert(&mut src, i, RW).unwrap())
            .collect();
        for h in &all[10..] {
            t.remove(*h).unwrap();
        }
        let kept = all[9];
        t.remove(kept).unwrap();
        for i in 0..256 {
            let h = t.insert(&mut src, 1000 + i, RW).unwrap();
            assert_eq!(h.index(), kept.index());
            assert_eq!(t.get(kept), Err(Error::BadHandle));
            t.remove(h).unwrap();
        }
        t.release(&mut src);
    }

    #[test]
    fn generation_crosses_32_bits() {
        let mut src = boxes(1);
        let mut t = HandleTable::with_first_generation(1, u64::from(u32::MAX));
        let old = t.insert(&mut src, 1, RW).unwrap();
        assert_eq!(old.generation(), u64::from(u32::MAX));
        t.remove(old).unwrap();
        let new = t.insert(&mut src, 2, RW).unwrap();
        assert_eq!(new.generation(), 1 << 32);
        assert_eq!(t.get(old), Err(Error::BadHandle));
        assert_eq!(t.get(new), Ok((&2, RW)));
        t.release(&mut src);
    }

    #[test]
    fn entry_retires_after_its_last_generation() {
        let mut src = boxes(1);
        let mut t = HandleTable::with_first_generation(1, LAST - 2);
        let mut issued = Vec::new();
        for i in 0..3 {
            let h = t.insert(&mut src, i, RW).unwrap();
            issued.push(h);
            t.remove(h).unwrap();
        }
        let generations: Vec<u64> = issued.iter().map(|h| h.generation()).collect();
        assert_eq!(generations, [LAST - 2, LAST - 1, LAST]);
        assert_eq!(t.insert(&mut src, 9, RW), Err(Error::LimitReached));
        assert_eq!((t.len(), t.retired(), t.room()), (0, 1, 0));
        for h in issued {
            assert_eq!(t.get(h), Err(Error::BadHandle));
            assert_eq!(t.remove(h), Err(Error::BadHandle));
        }
        assert_eq!(t.get(Handle::new(0, 1)), Err(Error::BadHandle));
        assert_eq!(t.get(Handle::new(0, 0)), Err(Error::BadHandle));
        t.release(&mut src);
    }

    #[test]
    fn retired_entry_is_skipped_for_a_new_one() {
        let mut src = boxes(1);
        let mut t = HandleTable::with_first_generation(2, LAST);
        let old = t.insert(&mut src, 1, RW).unwrap();
        assert_eq!((old.index(), old.generation()), (0, LAST));
        t.remove(old).unwrap();
        let new = t.insert(&mut src, 2, RW).unwrap();
        assert_eq!(new.index(), 1);
        assert_eq!(t.get(old), Err(Error::BadHandle));
        assert_eq!(t.get(Handle::new(0, 1)), Err(Error::BadHandle));
        assert_eq!(t.remove(old), Err(Error::BadHandle));
        t.release(&mut src);
    }

    #[test]
    fn retired_entries_count_toward_the_limit() {
        let mut src = boxes(1);
        let mut t = HandleTable::with_first_generation(3, LAST);
        let a = t.insert(&mut src, 1, RW).unwrap();
        t.remove(a).unwrap();
        assert_eq!((t.retired(), t.room()), (1, 2));
        let b = t.insert(&mut src, 2, RW).unwrap();
        let c = t.insert(&mut src, 3, RW).unwrap();
        assert_eq!(t.insert(&mut src, 4, RW), Err(Error::LimitReached));
        assert_eq!(t.get(b), Ok((&2, RW)));
        assert_eq!(t.get(c), Ok((&3, RW)));
        assert_eq!(t.len(), 2);
        t.release(&mut src);
        assert_eq!((t.retired(), t.room()), (0, 3));
    }

    #[test]
    fn limit_is_what_the_table_was_made_with() {
        let mut src = boxes(1);
        let mut t = HandleTable::with_first_generation(3, LAST);
        assert_eq!(t.limit(), 3);
        let a = t.insert(&mut src, 1, RW).unwrap();
        t.remove(a).unwrap();
        // A retired entry takes room, and the limit stays.
        assert_eq!((t.len(), t.retired(), t.room(), t.limit()), (0, 1, 2, 3));
        t.release(&mut src);
        assert_eq!(t.limit(), 3);
    }

    /// Random inserts, duplicates and removes against a model: every value
    /// the table hands out is new, every closed one stays bad, and the
    /// counters agree with the entries. Returns how many entries retired.
    fn check_against_the_model(first_generation: u64, steps: usize) -> u32 {
        const LIMIT: u32 = 4;
        let mut src = boxes(1);
        let mut t = HandleTable::with_first_generation(LIMIT, first_generation);
        let mut issued: HashSet<Handle> = HashSet::new();
        let mut live: Vec<(Handle, u32)> = Vec::new();
        let mut closed: Vec<Handle> = Vec::new();
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for step in 0..steps as u32 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let (room, retired) = (t.room(), t.retired());
            match x % 4 {
                0 | 1 => {
                    let got = t.insert(&mut src, step, RW);
                    if room == 0 {
                        assert_eq!(got, Err(Error::LimitReached));
                    } else {
                        let h = got.unwrap();
                        assert!(h != Handle::INVALID && issued.insert(h), "{h:?} reissued");
                        live.push((h, step));
                    }
                }
                2 if !live.is_empty() => {
                    let (h, v) = live.swap_remove((x >> 8) as usize % live.len());
                    assert_eq!(t.remove(h), Ok((v, RW)));
                    assert_eq!(t.get(h), Err(Error::BadHandle));
                    closed.push(h);
                    let retired_now = t.retired() - retired;
                    assert!(retired_now <= 1);
                    assert_eq!(t.room(), room + 1 - retired_now);
                }
                3 if !live.is_empty() => {
                    let (h, v) = live[(x >> 8) as usize % live.len()];
                    let got = t.duplicate(&mut src, h, RW);
                    if room == 0 {
                        assert_eq!(got, Err(Error::LimitReached));
                    } else {
                        let d = got.unwrap();
                        assert!(d != Handle::INVALID && issued.insert(d), "{d:?} reissued");
                        live.push((d, v));
                    }
                }
                _ => {}
            }
            if let Some(&old) = closed.get((x >> 16) as usize % closed.len().max(1)) {
                assert_eq!(t.get(old), Err(Error::BadHandle));
            }
            // Any value at all, and one with an index inside the table: an
            // entry the model holds, or BadHandle, never a panic.
            let near = Handle::new((x >> 40) as u32 % (LIMIT + 1), x & Handle::MAX_GENERATION);
            for probe in [Handle(x), near] {
                match t.get(probe) {
                    Ok((v, _)) => assert!(live.contains(&(probe, *v)), "{probe:?} opens {v}"),
                    Err(e) => assert_eq!(e, Error::BadHandle),
                }
            }
            assert_eq!(t.len() as usize, live.len());
            assert_eq!(t.len() + t.retired + t.free_count, t.used);
        }
        for h in closed {
            assert_eq!(t.get(h), Err(Error::BadHandle));
            assert_eq!(
                t.duplicate(&mut src, h, Rights::NONE),
                Err(Error::BadHandle)
            );
            assert_eq!(t.remove(h), Err(Error::BadHandle));
        }
        for (h, v) in live {
            assert_eq!(t.get(h), Ok((&v, RW)));
        }
        let retired = t.retired();
        t.release(&mut src);
        retired
    }

    #[test]
    fn handle_values_are_never_repeated() {
        assert_eq!(check_against_the_model(1, 10_000), 0);
    }

    #[test]
    fn handle_values_are_never_repeated_near_the_last_generation() {
        // Each entry retires after 8 frees; 2000 steps retire all four.
        assert_eq!(check_against_the_model(LAST - 7, 2_000), 4);
    }

    /// Every sequence of 12 inserts, removes and duplicates on a table of 3
    /// entries that retire after 3 generations.
    #[test]
    fn every_short_sequence_keeps_the_invariants() {
        const STEPS: u32 = 12;
        for code in 0..3u32.pow(STEPS) {
            let mut src = boxes(1);
            let mut t = HandleTable::with_first_generation(3, LAST - 2);
            let mut issued: Vec<Handle> = Vec::new();
            let mut live: Vec<Handle> = Vec::new();
            let mut closed: Vec<Handle> = Vec::new();
            let mut c = code;
            for _ in 0..STEPS {
                let room = t.room();
                let op = c % 3;
                c /= 3;
                let got = match op {
                    0 => Some(t.insert(&mut src, 0, RW)),
                    1 if !live.is_empty() => {
                        let h = live.remove(0);
                        assert_eq!(t.remove(h), Ok((0, RW)));
                        closed.push(h);
                        None
                    }
                    2 if !live.is_empty() => Some(t.duplicate(&mut src, live[live.len() - 1], RW)),
                    _ => None,
                };
                if let Some(got) = got {
                    if room == 0 {
                        assert_eq!(got, Err(Error::LimitReached));
                    } else {
                        let h = got.unwrap();
                        assert!(h != Handle::INVALID && !issued.contains(&h));
                        issued.push(h);
                        live.push(h);
                    }
                }
                for h in &closed {
                    assert_eq!(t.get(*h), Err(Error::BadHandle));
                }
                assert_eq!(t.len() + t.retired + t.free_count, t.used);
            }
            t.release(&mut src);
        }
    }

    #[test]
    fn limit_is_enforced() {
        let mut src = boxes(1);
        let mut t = table(2);
        t.insert(&mut src, 1, RW).unwrap();
        t.insert(&mut src, 2, RW).unwrap();
        assert_eq!(t.insert(&mut src, 3, RW), Err(Error::LimitReached));
        t.release(&mut src);
    }

    #[test]
    fn table_grows_by_chunks() {
        let mut src = boxes(4);
        let mut t = table(1000);
        let hs: Vec<Handle> = (0..200)
            .map(|i| t.insert(&mut src, i, RW).unwrap())
            .collect();
        for (i, h) in hs.iter().enumerate() {
            assert_eq!(t.get(*h).unwrap().0, &i);
        }
        assert_eq!(src.left, 0);
        t.release(&mut src);
        assert_eq!(src.freed, 4);
    }

    #[test]
    fn duplicate_keeps_a_subset_of_rights() {
        let mut src = boxes(1);
        let mut t = table(10);
        let h = t.insert(&mut src, 5, RW).unwrap();
        let d = t.duplicate(&mut src, h, Rights::SEND).unwrap();
        assert_eq!(t.get(d), Ok((&5, Rights::SEND)));
        t.release(&mut src);
    }

    #[test]
    fn duplicate_needs_the_duplicate_right_and_no_new_rights() {
        let mut src = boxes(1);
        let mut t = table(10);
        let h = t.insert(&mut src, 5, RW).unwrap();
        assert_eq!(
            t.duplicate(&mut src, h, RW | Rights::MANAGE),
            Err(Error::AccessDenied)
        );
        let no_dup = t.insert(&mut src, 6, Rights::SEND).unwrap();
        assert_eq!(
            t.duplicate(&mut src, no_dup, Rights::SEND),
            Err(Error::AccessDenied)
        );
        t.release(&mut src);
    }

    #[test]
    fn get_as_checks_the_handle_then_the_type_then_the_rights() {
        let even = |v: &u32| v.is_multiple_of(2).then_some(*v);
        let mut src = boxes(1);
        let mut t = table(10);
        let h = t.insert(&mut src, 4, Rights::SEND).unwrap();
        let odd = t.insert(&mut src, 5, Rights::NONE).unwrap();
        assert_eq!(t.get_as(h, Rights::SEND, even), Ok(4));
        assert_eq!(t.get_as(h, Rights::RECEIVE, even), Err(Error::AccessDenied));
        // A wrong type comes before missing rights, a bad handle before both.
        assert_eq!(t.get_as(odd, Rights::RECEIVE, even), Err(Error::WrongType));
        t.remove(h).unwrap();
        assert_eq!(t.get_as(h, Rights::RECEIVE, even), Err(Error::BadHandle));
        assert_eq!(
            t.get_as(Handle::INVALID, Rights::NONE, even),
            Err(Error::BadHandle)
        );
        t.release(&mut src);
    }

    #[test]
    fn release_with_hands_every_object_out_once() {
        let mut src = boxes(2);
        let mut t = table(100);
        let hs: Vec<Handle> = (0..70)
            .map(|i| t.insert(&mut src, i, RW).unwrap())
            .collect();
        for h in &hs[10..20] {
            t.remove(*h).unwrap();
        }
        let mut out = Vec::new();
        t.release_with(&mut src, |v, _| out.push(v));
        out.sort();
        let want: Vec<u32> = (0..10).chain(20..70).collect();
        assert_eq!(out, want);
        assert_eq!(src.freed, 2);
        assert_eq!((t.len(), t.room()), (0, 100));
        t.release_with(&mut src, |_, _| panic!("an empty table has no objects"));
    }

    #[test]
    fn release_hands_out_the_rights_of_each_handle() {
        let mut src = boxes(1);
        let mut t = table(10);
        let rights = [Rights::RECEIVE, Rights::NONE, RW];
        for (i, r) in rights.iter().enumerate() {
            t.insert(&mut src, i as u32, *r).unwrap();
        }
        let mut out = Vec::new();
        assert!(t.release_step(&mut src, CHUNK, |v, r| out.push((v, r))));
        out.sort_by_key(|&(v, _)| v);
        assert_eq!(out, vec![(0, Rights::RECEIVE), (1, Rights::NONE), (2, RW)]);
    }

    #[test]
    fn release_step_frees_one_chunk() {
        let mut src = boxes(4);
        let mut t = table(1000);
        let hs: Vec<Handle> = (0..200)
            .map(|i| t.insert(&mut src, i, RW).unwrap())
            .collect();
        t.remove(hs[199]).unwrap();
        // The last chunk goes first: entries 192-198 are live in it.
        let mut out = Vec::new();
        assert!(!t.release_step(&mut src, CHUNK, |v, _| out.push(v)));
        assert_eq!(out, (192..199).collect::<Vec<u32>>());
        assert_eq!((src.freed, src.back.as_str(), t.len()), (1, "c", 192));
        // Handles into the chunk that went are bad, the others still hold.
        assert_eq!(t.get(hs[192]), Err(Error::BadHandle));
        assert_eq!(t.get(hs[191]), Ok((&191, RW)));
        // The table takes nothing new meanwhile.
        assert_eq!(t.room(), 0);
        assert_eq!(t.insert(&mut src, 9, RW), Err(Error::LimitReached));
        out.clear();
        assert!(!t.release_step(&mut src, CHUNK, |v, _| out.push(v)));
        assert_eq!(out, (128..192).collect::<Vec<u32>>());
        let mut steps = 2;
        while !t.release_step(&mut src, CHUNK, |v, _| out.push(v)) {
            steps += 1;
        }
        assert_eq!((steps + 1, out.len()), (4, 192));
        assert_eq!((src.freed, src.directories), (4, 0));
        // Released, the table is fresh.
        assert_eq!((t.len(), t.room()), (0, 1000));
        src.left = 1;
        assert_eq!(t.insert(&mut src, 7, RW).map(|h| h.index()), Ok(0));
        t.release(&mut src);
    }

    #[test]
    fn release_step_takes_part_of_a_chunk() {
        let mut src = boxes(4);
        let mut t = table(1000);
        let hs: Vec<Handle> = (0..100)
            .map(|i| t.insert(&mut src, i, RW).unwrap())
            .collect();
        t.remove(hs[70]).unwrap();
        // The last chunk, entries 64-99, in parts of 16 entries.
        let mut out = Vec::new();
        assert!(!t.release_step(&mut src, 16, |v, _| out.push(v)));
        assert_eq!(out, (64..70).chain(71..80).collect::<Vec<u32>>());
        assert_eq!((src.freed, t.len()), (0, 84));
        // The whole chunk is out of reach from its first part.
        assert_eq!(t.get(hs[64]), Err(Error::BadHandle));
        assert_eq!(t.get(hs[90]), Err(Error::BadHandle));
        assert_eq!(t.get(hs[63]), Ok((&63, RW)));
        assert_eq!(t.insert(&mut src, 9, RW), Err(Error::LimitReached));
        out.clear();
        // The next two parts take entries 80-95 and 96-111.
        assert!(!t.release_step(&mut src, 16, |v, _| out.push(v)));
        assert_eq!(src.freed, 0);
        assert!(!t.release_step(&mut src, 16, |v, _| out.push(v)));
        assert_eq!(out, (80..100).collect::<Vec<u32>>());
        // The fourth part, entries 112-127, is the last of the chunk.
        assert_eq!(src.freed, 0);
        assert!(!t.release_step(&mut src, 16, |v, _| out.push(v)));
        assert_eq!((src.freed, t.len()), (1, 64));
        // The first chunk starts again at its first entry.
        out.clear();
        assert!(!t.release_step(&mut src, 32, |v, _| out.push(v)));
        assert_eq!(out, (0..32).collect::<Vec<u32>>());
        assert_eq!((src.freed, src.directories), (1, 1));
        // Its last part takes the chunk and the directory with it.
        assert!(t.release_step(&mut src, 32, |v, _| out.push(v)));
        assert_eq!((src.freed, src.directories, t.len()), (2, 0, 0));
        assert_eq!(t.room(), 1000);
    }

    #[test]
    fn a_step_of_any_size_ends_with_the_chunk() {
        let mut src = boxes(2);
        let mut t = table(1000);
        for i in 0..100 {
            t.insert(&mut src, i, RW).unwrap();
        }
        let mut out = Vec::new();
        assert!(!t.release_step(&mut src, 10, |v, _| out.push(v)));
        // The cursor stands at 10 of the chunk; the sum with the largest
        // step must not wrap around it.
        assert!(!t.release_step(&mut src, usize::MAX, |v, _| out.push(v)));
        assert_eq!((src.freed, t.len()), (1, 64));
        assert_eq!(out, (64..100).collect::<Vec<u32>>());
        assert!(t.release_step(&mut src, usize::MAX, |v, _| out.push(v)));
        assert_eq!((src.freed, t.len()), (2, 0));
    }

    #[test]
    fn directory_goes_last() {
        let mut src = boxes(3);
        let mut t = table(1000);
        for i in 0..150 {
            t.insert(&mut src, i, RW).unwrap();
        }
        assert_eq!(src.directories, 1);
        while !t.release_step(&mut src, CHUNK, |_, _| {}) {
            assert_eq!(src.directories, 1, "the directory went before a chunk");
        }
        assert_eq!(src.back, "cccd");
        assert!(t.release_step(&mut src, CHUNK, |_, _| panic!(
            "an empty table has no objects"
        )));
        assert_eq!(src.back, "cccd");
        // A directory that came without a chunk goes in one step.
        let mut empty = boxes(0);
        assert_eq!(t.insert(&mut empty, 1, RW), Err(Error::NoMemory));
        assert_eq!(empty.directories, 1);
        assert!(t.release_step(&mut empty, CHUNK, |_, _| {}));
        assert_eq!((empty.back.as_str(), empty.directories), ("d", 0));
    }

    #[test]
    fn forged_or_out_of_range_handles_are_bad() {
        let mut src = boxes(1);
        let mut t = table(10);
        let h = t.insert(&mut src, 5, RW).unwrap();
        assert_eq!(t.get(Handle::INVALID), Err(Error::BadHandle));
        assert_eq!(t.get(Handle::new(h.index() + 1, 1)), Err(Error::BadHandle));
        assert_eq!(
            t.get(Handle::new(Handle::MAX_INDEX, 1)),
            Err(Error::BadHandle)
        );
        assert_eq!(t.get(Handle(u64::MAX)), Err(Error::BadHandle));
        assert_eq!(
            t.get(Handle::new(h.index(), h.generation() + 1)),
            Err(Error::BadHandle)
        );
        t.release(&mut src);
    }

    #[test]
    fn forged_handle_to_a_free_entry_is_bad() {
        let mut src = boxes(1);
        let mut t = table(10);
        let a = t.insert(&mut src, 1, RW).unwrap();
        t.remove(a).unwrap();
        let forged = Handle::new(a.index(), a.generation() + 1);
        assert_eq!(t.get(forged), Err(Error::BadHandle));
        assert_eq!(t.remove(forged), Err(Error::BadHandle));
        t.release(&mut src);
    }

    #[test]
    fn release_drops_objects_and_returns_chunks() {
        let count = Rc::new(Cell::new(0));
        struct Counted(Rc<Cell<usize>>);
        impl Drop for Counted {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }
        let mut src = boxes(2);
        let mut t = table(100);
        for _ in 0..70 {
            t.insert(&mut src, Counted(count.clone()), RW)
                .unwrap_or_else(|_| panic!("insert"));
        }
        t.release(&mut src);
        assert_eq!(count.get(), 70);
        assert_eq!(src.freed, 2);
        assert!(t.is_empty());
    }

    #[test]
    fn running_out_of_chunk_memory_is_reported() {
        let mut src = boxes(0);
        let mut t: HandleTable<u32> = table(10);
        assert_eq!(t.insert(&mut src, 1, RW), Err(Error::NoMemory));
        // The directory came, and goes with the release.
        t.release(&mut src);
        assert_eq!(src.directories, 0);
    }

    #[test]
    fn insert_works_again_after_no_memory() {
        let mut src = boxes(1);
        let mut t = table(100);
        for i in 0..CHUNK as u32 {
            t.insert(&mut src, i, RW).unwrap();
        }
        assert_eq!(t.insert(&mut src, 64, RW), Err(Error::NoMemory));
        assert_eq!((t.len(), t.room()), (64, 36));
        src.left = 1;
        let h = t.insert(&mut src, 64, RW).unwrap();
        assert_eq!(h.index(), 64);
        assert_eq!(t.get(h), Ok((&64, RW)));
        t.release(&mut src);
    }

    /// Spec 6.1: a transfer goes in whole or not at all. A table without
    /// room for all of it refuses with LIMIT_REACHED, one whose inserts
    /// need a chunk the quota does not give with NO_MEMORY, and each stays
    /// as it was; once `reserve` passed, every insert goes in, whatever the
    /// source has left.
    #[test]
    fn transfer_is_all_or_nothing() {
        let mut src = boxes(1);
        let mut t = table(66);
        let hs: Vec<Handle> = (0..63)
            .map(|i| t.insert(&mut src, i, RW).unwrap())
            .collect();
        assert_eq!(t.reserve(&mut src, 4), Err(Error::LimitReached));
        assert_eq!((t.len(), t.room()), (63, 3));
        t.remove(hs[0]).unwrap();
        t.remove(hs[1]).unwrap();
        // Two free entries and the last of the chunk: the fourth insert
        // needs a new chunk, and the source has none.
        assert_eq!(t.reserve(&mut src, 4), Err(Error::NoMemory));
        assert_eq!((t.len(), t.room()), (61, 5));
        src.left = 1;
        assert_eq!(t.reserve(&mut src, 4), Ok(()));
        assert_eq!(src.left, 0);
        for i in 0..4 {
            assert!(t.insert(&mut src, 100 + i, RW).is_ok(), "insert {i}");
        }
        assert_eq!(t.len(), 65);
        t.release(&mut src);
    }

    /// Counting the steps: four inserts across the end of a chunk take one
    /// new chunk in `reserve` and none afterwards; the first transfer into
    /// an empty table takes the directory and one chunk; a transfer that
    /// fits in free entries takes nothing (spec 5.1).
    #[test]
    fn reserve_adds_at_most_one_chunk() {
        let mut src = boxes(3);
        let mut t = table(1000);
        assert_eq!(t.reserve(&mut src, 4), Ok(()));
        assert_eq!((src.left, src.directories), (2, 1));
        for i in 0..62 {
            t.insert(&mut src, i, RW).unwrap();
        }
        assert_eq!(src.left, 2);
        assert_eq!(t.reserve(&mut src, 4), Ok(()));
        assert_eq!(src.left, 1);
        let hs: Vec<Handle> = (0..4).map(|i| t.insert(&mut src, i, RW).unwrap()).collect();
        assert_eq!((src.left, t.len()), (1, 66));
        for h in hs {
            t.remove(h).unwrap();
        }
        assert_eq!(t.reserve(&mut src, 4), Ok(()));
        assert_eq!(src.left, 1);
        t.release(&mut src);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "dropped without release")]
    fn table_dropped_without_release_panics() {
        let mut src = boxes(1);
        let mut t = table(10);
        t.insert(&mut src, 1, RW).unwrap();
        drop(t);
    }
}
