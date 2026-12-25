// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The mappings of a process (spec 7.4, 7.7): up to MAX_MAPPINGS ranges of
//! whole pages of its address space, each showing pages of one memory
//! object, in a table of 4 KiB. A mapping holds a counted reference to its
//! object, `T`, and the rights of the handle it was made through; a long
//! call that works on it marks it busy, and the other calls on it get
//! BAD_STATE until the mark goes. `mem_protect` and `mem_unmap` take a
//! range of whole pages inside one mapping (`split` cuts the mapping at the
//! ends of the range). Every operation walks the table once: O(1) with the
//! constant MAX_MAPPINGS.

use crate::PAGE_SHIFT;
use crate::must::Must;
use abi::{Error, Rights};

/// Mappings of one process, at most.
pub const MAX_MAPPINGS: usize = abi::MAX_MAPPINGS as usize;

/// One mapping: `pages` pages from `start` show the pages of `object`
/// from page `offset` on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapping<T> {
    /// The first address, a whole page in the lower half.
    pub start: u64,
    /// The memory object, whose reference the mapping holds.
    pub object: T,
    pub pages: u32,
    /// The first page of the object it shows.
    pub offset: u32,
    /// MAP_READ, MAP_WRITE and MAP_EXEC of the handle it was made through:
    /// how far `mem_protect` may take it (spec 5.2).
    pub rights: Rights,
    /// 1 while a long call works on it. A byte, as `protecting`: with no
    /// bool in the entry the empty place of the table is marked in `object`,
    /// and a walk tests a place with one load and one branch.
    busy: u8,
    /// What the pages of a lazy object get when a touch gives them frames
    /// (abi::Access, spec 7.4): the access of the mapping, which mem_protect
    /// changes. An eager object's pages carry their access in the tables.
    access: u8,
    /// The busy call is a mem_protect: a touch of a lazy page in the mapping
    /// takes its frame with the access the call gave it (`set_protecting`).
    protecting: u8,
    /// The access the mapping had when the busy mem_protect began, which an
    /// abandoned call puts back (`restore_access`).
    before: u8,
}

impl<T> Mapping<T> {
    /// A mapping no call works on.
    pub fn new(start: u64, pages: u32, offset: u32, object: T, rights: Rights) -> Mapping<T> {
        Mapping {
            start,
            object,
            pages,
            offset,
            rights,
            busy: 0,
            access: abi::Access::ReadWrite as u8,
            protecting: 0,
            before: abi::Access::ReadWrite as u8,
        }
    }

    /// The same mapping with the access its lazy pages get.
    pub fn with_access(mut self, access: abi::Access) -> Mapping<T> {
        self.access = access as u8;
        self
    }

    /// What the pages of a lazy object get when they take their frames.
    pub fn access(&self) -> abi::Access {
        abi::Access::from_raw(u64::from(self.access)).must("a stored access is one of the four")
    }

    /// The first address past it.
    pub fn end(&self) -> u64 {
        self.start + (u64::from(self.pages) << PAGE_SHIFT)
    }

    /// Whether a long call works on it.
    pub fn is_busy(&self) -> bool {
        self.busy != 0
    }

    /// Whether the long call that works on it is a mem_protect.
    pub fn is_protecting(&self) -> bool {
        self.busy != 0 && self.protecting != 0
    }

    /// Whether it shares a page with `pages` pages from `start`.
    fn overlaps(&self, start: u64, pages: u64) -> bool {
        start < self.end() && self.start < start + (pages << PAGE_SHIFT)
    }
}

/// The mapping table of a process: MAX_MAPPINGS entries, 4 KiB, one paid
/// page recorded in the process page log (spec 7.8).
#[derive(Debug)]
pub struct Maps<T> {
    entries: [Option<Mapping<T>>; MAX_MAPPINGS],
}

impl<T: Copy> Maps<T> {
    pub const fn new() -> Maps<T> {
        Maps {
            entries: [const { None }; MAX_MAPPINGS],
        }
    }

    /// Mappings in the table.
    pub fn len(&self) -> usize {
        self.entries.iter().flatten().count()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.iter().all(Option::is_none)
    }

    /// The mappings in the table, busy or not, in no particular order.
    pub fn iter(&self) -> impl Iterator<Item = &Mapping<T>> {
        self.entries.iter().flatten()
    }

    /// INVALID_ARGS when `pages` pages from `start` share a page with a
    /// mapping, busy or not (spec 7.4, 11).
    pub fn check_free(&self, start: u64, pages: u64) -> Result<(), Error> {
        if self
            .entries
            .iter()
            .flatten()
            .any(|m| m.overlaps(start, pages))
        {
            Err(Error::InvalidArgs)
        } else {
            Ok(())
        }
    }

    /// Whether a mapping, busy or not, holds the page of `va`, a page
    /// boundary: `check_free` for one page, with one compare a place and four
    /// places a turn. thread_create asks it for a buffer under `OBJ`, and
    /// the walk of a full table is the longest part of its section.
    pub fn holds_page(&self, va: u64) -> bool {
        const { ::core::assert!(MAX_MAPPINGS.is_multiple_of(4)) };
        let holds = |m: &Option<Mapping<T>>| {
            m.as_ref()
                .is_some_and(|m| va.wrapping_sub(m.start) < u64::from(m.pages) << crate::PAGE_SHIFT)
        };
        let (turns, _) = self.entries.as_chunks::<4>();
        turns.iter().any(|[a, b, c, d]| {
            holds(a)
                || holds(b)
                || holds(c)
                // The break: the walk leaves the fourth place of each turn out.
                || !cfg!(feature = "break-maps-page-turn") && holds(d)
        })
    }

    /// Puts `mapping` in the table and returns its index; LIMIT_REACHED
    /// when MAX_MAPPINGS are there. The caller checked its range
    /// (`check_free`): a mapping over another stops the kernel.
    pub fn insert(&mut self, mapping: Mapping<T>) -> Result<usize, Error> {
        assert!(
            self.check_free(mapping.start, mapping.pages.into()).is_ok(),
            "a mapping over another"
        );
        self.insert_free(mapping)
    }

    /// `insert` for a range that the caller checked and that nothing has
    /// changed since (the kernel's mem_map checks under one section and
    /// inserts under the next, which it enters only if the table is as it
    /// was): the scan of the whole table is not made twice.
    pub fn insert_free(&mut self, mapping: Mapping<T>) -> Result<usize, Error> {
        debug_assert!(self.check_free(mapping.start, mapping.pages.into()).is_ok());
        let index = self
            .entries
            .iter()
            .position(Option::is_none)
            .ok_or(Error::LimitReached)?;
        self.entries[index] = Some(mapping);
        Ok(index)
    }

    /// The first mapping of a table `new` just made: place 0, with no look
    /// at the other places (there is no other mapping to share a page with,
    /// and the table has room). A table that holds a mapping stops the
    /// kernel.
    pub fn insert_first(&mut self, mapping: Mapping<T>) -> usize {
        assert!(self.entries[0].is_none(), "a table that is not fresh");
        self.entries[0] = Some(mapping);
        0
    }

    /// `check_free` and `insert_free` in one pass over the table: INVALID_ARGS
    /// when `mapping` shares a page with another, else its index, with
    /// LIMIT_REACHED when MAX_MAPPINGS are there (the order of spec 11).
    pub fn insert_checked(&mut self, mapping: Mapping<T>) -> Result<usize, Error> {
        let mut free = None;
        for (i, e) in self.entries.iter().enumerate() {
            match e {
                Some(m) if m.overlaps(mapping.start, mapping.pages.into()) => {
                    return Err(Error::InvalidArgs);
                }
                Some(_) => {}
                None => {
                    free.get_or_insert(i);
                }
            }
        }
        let index = free.ok_or(Error::LimitReached)?;
        self.entries[index] = Some(mapping);
        Ok(index)
    }

    /// The index of the mapping of exactly `pages` pages from `start`;
    /// INVALID_ARGS when no mapping is that range: a part of one, more than
    /// one, or none (spec 7.4).
    pub fn find(&self, start: u64, pages: u64) -> Result<usize, Error> {
        self.entries
            .iter()
            .position(|m| m.is_some_and(|m| m.start == start && u64::from(m.pages) == pages))
            .ok_or(Error::InvalidArgs)
    }

    /// The index of the mapping that holds all of `pages` pages from
    /// `start`; INVALID_ARGS when none does: the range reaches past a
    /// mapping, covers more than one, or is free (spec 7.4).
    pub fn find_inside(&self, start: u64, pages: u64) -> Result<usize, Error> {
        let end = pages
            .checked_mul(1 << PAGE_SHIFT)
            .and_then(|len| start.checked_add(len))
            .ok_or(Error::InvalidArgs)?;
        self.entries
            .iter()
            .position(|m| m.is_some_and(|m| m.start <= start && end <= m.end()))
            .ok_or(Error::InvalidArgs)
    }

    /// As `find`, and BAD_STATE when a long call works on the mapping
    /// (spec 7.7).
    pub fn find_idle(&self, start: u64, pages: u64) -> Result<usize, Error> {
        let index = self.find(start, pages)?;
        if self.get(index).busy != 0 {
            return Err(Error::BadState);
        }
        Ok(index)
    }

    /// The mapping at `index`, which is in the table.
    pub fn get(&self, index: usize) -> &Mapping<T> {
        self.entries[index].as_ref().must("a mapping at the index")
    }

    /// Gives the pages of the mapping at `index` that take their frames
    /// later the access `access` (mem_protect).
    pub fn set_access(&mut self, index: usize, access: abi::Access) {
        self.entries[index]
            .as_mut()
            .must("a mapping at the index")
            .access = access as u8;
    }

    /// The index of the mapping that holds the page at `va`, if any.
    pub fn holding(&self, va: u64) -> Option<usize> {
        self.entries.iter().position(|m| {
            m.as_ref()
                .is_some_and(|m| va.wrapping_sub(m.start) < u64::from(m.pages) << crate::PAGE_SHIFT)
        })
    }

    /// Whether the mapping at `index`, if one is there, holds `va`: O(1),
    /// for an index that an earlier section found.
    pub fn holds_at(&self, index: usize, va: u64) -> bool {
        self.entries.get(index).is_some_and(|m| {
            m.as_ref()
                .is_some_and(|m| va.wrapping_sub(m.start) < u64::from(m.pages) << crate::PAGE_SHIFT)
        })
    }

    /// Marks the mapping at `index` busy while a long call works on it, or
    /// idle once the call ended.
    pub fn set_busy(&mut self, index: usize, busy: bool) {
        let m = self.entries[index].as_mut().must("a mapping at the index");
        m.busy = u8::from(busy);
        if !busy {
            m.protecting = 0;
        }
    }

    /// Marks the busy mapping at `index` as one a mem_protect to `access`
    /// works on: the entry shows `access` from now on, and keeps the access
    /// it had for `restore_access`.
    pub fn set_protecting(&mut self, index: usize, access: abi::Access) {
        let m = self.entries[index].as_mut().must("a mapping at the index");
        m.before = m.access;
        m.access = access as u8;
        m.protecting = 1;
    }

    /// Gives the mapping at `index` the access it had when `set_protecting`
    /// marked it, for a mem_protect that stops for good.
    pub fn restore_access(&mut self, index: usize) {
        let m = self.entries[index].as_mut().must("a mapping at the index");
        m.access = m.before;
    }

    /// Cuts the mapping at `index` so that exactly `pages` pages from
    /// `start` are an entry of their own (spec 7.4): the pages before the
    /// range stay an idle entry, the pages after it become another, and the
    /// entry at `index` shows the range, marked busy, ready for a long
    /// call. The edges keep the rights and the object, with the offsets of
    /// their pages. Returns the number of entries added (0 to 2, one for
    /// each edge that is not empty): the caller takes a reference to the
    /// object for each of them.
    ///
    /// INVALID_ARGS when the range is empty or reaches outside the mapping,
    /// BAD_STATE when a long call works on the mapping, LIMIT_REACHED when
    /// fewer than that many places are free; nothing changes then. The
    /// table is walked once.
    pub fn split(&mut self, index: usize, start: u64, pages: u64) -> Result<u32, Error> {
        let m = *self.entries[index].as_ref().must("a mapping at the index");
        let end = start
            .checked_add(pages << PAGE_SHIFT)
            .filter(|_| pages != 0 && pages <= u64::from(m.pages))
            .ok_or(Error::InvalidArgs)?;
        if start < m.start || end > m.end() {
            return Err(Error::InvalidArgs);
        }
        if m.busy != 0 {
            return Err(Error::BadState);
        }
        let before = ((start - m.start) >> PAGE_SHIFT) as u32;
        let after = ((m.end() - end) >> PAGE_SHIFT) as u32;
        let edges = u32::from(before != 0) + u32::from(after != 0);
        let mut free = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.is_none())
            .map(|(i, _)| i);
        let places = [free.next(), free.next()];
        if places.iter().flatten().count() < edges as usize {
            return Err(Error::LimitReached);
        }
        let mut places = places.into_iter().flatten();
        let middle = Mapping {
            start,
            pages: pages as u32,
            offset: m.offset + before,
            busy: 1,
            ..m
        };
        if before != 0 {
            let at = places.next().must("a place for the left edge");
            self.entries[at] = Some(Mapping { pages: before, ..m });
        }
        if after != 0 {
            let at = places.next().must("a place for the right edge");
            self.entries[at] = Some(Mapping {
                start: end,
                pages: after,
                offset: middle.offset + middle.pages,
                ..m
            });
        }
        self.entries[index] = Some(middle);
        Ok(edges)
    }

    /// A `mem_map` that stopped midway (spec 7.7): the mapping at `index`
    /// keeps its first `pages` pages, the ones mapped, and is idle; with
    /// none it leaves the table, and its object comes back for its
    /// reference to go.
    pub fn shrink_to(&mut self, index: usize, pages: u32) -> Option<T> {
        let m = self.entries[index].as_mut().must("a mapping at the index");
        assert!(pages <= m.pages, "a mapping shrinks past its end");
        if pages == 0 {
            return Some(self.remove(index).object);
        }
        m.pages = pages;
        m.busy = 0;
        None
    }

    /// A `mem_unmap` that stopped midway (spec 7.7): the mapping at `index`
    /// loses its first `pages` pages, the ones unmapped, and is idle; with
    /// none left it leaves the table, and its object comes back for its
    /// reference to go.
    pub fn drop_prefix(&mut self, index: usize, pages: u32) -> Option<T> {
        let m = self.entries[index].as_mut().must("a mapping at the index");
        assert!(pages <= m.pages, "a mapping loses more than it has");
        if pages == m.pages {
            return Some(self.remove(index).object);
        }
        m.start += u64::from(pages) << PAGE_SHIFT;
        m.offset += pages;
        m.pages -= pages;
        m.busy = 0;
        None
    }

    /// Takes the mapping at `index` out of the table.
    pub fn remove(&mut self, index: usize) -> Mapping<T> {
        self.entries[index].take().must("a mapping at the index")
    }

    /// Takes up to `n` mappings out of the table, busy or not, and hands
    /// each to `f`: a portion of the teardown of the process (spec 7.7).
    /// True when the table is empty afterwards.
    pub fn drain(&mut self, n: usize, f: impl FnMut(Mapping<T>)) -> bool {
        self.entries
            .iter_mut()
            .filter_map(Option::take)
            .take(n)
            .for_each(f);
        self.is_empty()
    }
}

impl<T: Copy> Default for Maps<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ptr::NonNull;

    const PAGE: u64 = 1 << PAGE_SHIFT;
    const RW: Rights = Rights(Rights::MAP_READ.0 | Rights::MAP_WRITE.0);

    fn mapping(start: u64, pages: u32, object: u32) -> Mapping<u32> {
        Mapping::new(start, pages, 0, object, RW)
    }

    #[test]
    fn mapping_table_fits_one_page() {
        assert_eq!(core::mem::size_of::<Mapping<NonNull<u8>>>(), 32);
        assert_eq!(core::mem::size_of::<Maps<NonNull<u8>>>(), 4096);
        // A type of object with a niche, as the pointer of the kernel: the
        // mark of an empty place takes no room of its own.
        assert_eq!(core::mem::size_of::<Maps<core::num::NonZeroU32>>(), 4096);
    }

    /// `holds_page` against a model that looks at every page of every
    /// mapping: tables empty, with holes and full, the pages before, first,
    /// last and just after each mapping, and the lowest and highest
    /// addresses.
    #[test]
    fn holds_page_matches_the_mappings() {
        const TOP: u64 = (1 << 48) - PAGE;
        let mut maps = Maps::new();
        let mut model: Vec<(usize, u64, u64)> = Vec::new();
        let check = |maps: &Maps<u32>, model: &[(usize, u64, u64)]| {
            let mut pages = vec![0, PAGE, TOP - PAGE, TOP, TOP + PAGE, u64::MAX - PAGE + 1];
            for &(_, start, len) in model {
                let end = start + len * PAGE;
                pages.extend([start.wrapping_sub(PAGE), start, end - PAGE, end]);
            }
            for va in pages {
                let held = model
                    .iter()
                    .any(|&(_, start, len)| (0..len).any(|i| start + i * PAGE == va));
                assert_eq!(maps.holds_page(va), held, "page {va:#x}");
            }
        };
        check(&maps, &model);
        for i in 0..MAX_MAPPINGS as u64 {
            // Mappings of 1 to 3 pages with a free page after each, one at
            // address 0 and one at the top of the lower half.
            let len = 1 + i % 3;
            let start = if i == 127 {
                TOP - (len - 1) * PAGE
            } else {
                i * 4 * PAGE
            };
            let at = maps.insert(mapping(start, len as u32, 1)).unwrap();
            model.push((at, start, len));
            check(&maps, &model);
        }
        // Holes, the fourth place of a turn among them.
        for at in (0..MAX_MAPPINGS).step_by(3) {
            maps.remove(at);
            model.retain(|&(i, ..)| i != at);
            check(&maps, &model);
        }
    }

    #[test]
    fn insert_first_takes_place_0_of_a_fresh_table() {
        let mut maps = Maps::new();
        assert_eq!(maps.insert_first(mapping(0, 1, 1)), 0);
        assert_eq!(maps.len(), 1);
        assert_eq!(maps.insert_checked(mapping(PAGE, 1, 1)), Ok(1));
    }

    #[test]
    #[should_panic(expected = "a table that is not fresh")]
    fn insert_first_stops_on_a_table_that_holds_a_mapping() {
        let mut maps = Maps::new();
        maps.insert_first(mapping(0, 1, 1));
        maps.insert_first(mapping(PAGE, 1, 1));
    }

    #[test]
    fn insert_checked_refuses_an_overlap_before_a_full_table() {
        let mut maps = Maps::new();
        for i in 0..MAX_MAPPINGS as u64 {
            let at = i * 2 * PAGE;
            assert_eq!(maps.insert_checked(mapping(at, 1, 1)), Ok(i as usize));
        }
        // The table is full: a range that is free finds no place, and one
        // that overlaps is INVALID_ARGS first (spec 11).
        let beyond = MAX_MAPPINGS as u64 * 2 * PAGE;
        assert_eq!(
            maps.insert_checked(mapping(beyond, 1, 1)),
            Err(Error::LimitReached)
        );
        assert_eq!(
            maps.insert_checked(mapping(0, 1, 1)),
            Err(Error::InvalidArgs)
        );
        // A place that opened is the first one taken.
        maps.remove(5);
        assert_eq!(maps.insert_checked(mapping(beyond, 1, 1)), Ok(5));
    }

    #[test]
    fn overlap_is_refused() {
        let mut maps = Maps::new();
        maps.insert(mapping(0x10 * PAGE, 4, 1)).unwrap();
        // Pages 0x10-0x13 are taken: each range that shares one of them
        // fails, the last page included.
        for (start, pages) in [
            (0x10, 4),
            (0x13, 1),
            (0x0C, 5),
            (0x0F, 2),
            (0x12, 10),
            (0x00, 0x100),
            (0x11, 1),
        ] {
            assert_eq!(
                maps.check_free(start * PAGE, pages),
                Err(Error::InvalidArgs),
                "{start:#x}, {pages}"
            );
        }
        for (start, pages) in [(0x0C, 4), (0x14, 1), (0x00, 0x10), (0x14, 0x100)] {
            assert_eq!(maps.check_free(start * PAGE, pages), Ok(()), "{start:#x}");
        }
        maps.insert(mapping(0x14 * PAGE, 1, 2)).unwrap();
        assert_eq!(maps.len(), 2);
        // A busy mapping takes its range as well.
        let i = maps.find(0x14 * PAGE, 1).unwrap();
        maps.set_busy(i, true);
        assert_eq!(maps.check_free(0x14 * PAGE, 1), Err(Error::InvalidArgs));
    }

    #[test]
    #[should_panic(expected = "a mapping over another")]
    fn a_mapping_over_another_stops() {
        let mut maps = Maps::new();
        maps.insert(mapping(0x10 * PAGE, 4, 1)).unwrap();
        let _ = maps.insert(mapping(0x13 * PAGE, 4, 2));
    }

    #[test]
    fn lookup_takes_whole_mappings_only() {
        let mut maps = Maps::new();
        let a = maps.insert(mapping(0x10 * PAGE, 4, 1)).unwrap();
        let b = maps.insert(mapping(0x14 * PAGE, 2, 2)).unwrap();
        assert_eq!(maps.find(0x10 * PAGE, 4), Ok(a));
        assert_eq!(maps.find(0x14 * PAGE, 2), Ok(b));
        assert_eq!(maps.get(b).object, 2);
        // A part, more than one, two together, a neighbour, nothing.
        for (start, pages) in [
            (0x10, 3),
            (0x11, 3),
            (0x10, 5),
            (0x10, 6),
            (0x0F, 4),
            (0x14, 1),
            (0x20, 1),
        ] {
            assert_eq!(
                maps.find(start * PAGE, pages),
                Err(Error::InvalidArgs),
                "{start:#x}, {pages}"
            );
        }
        let removed = maps.remove(a);
        assert_eq!((removed.object, removed.pages), (1, 4));
        assert_eq!(maps.find(0x10 * PAGE, 4), Err(Error::InvalidArgs));
    }

    #[test]
    fn limit_is_128() {
        let mut maps = Maps::new();
        for i in 0..MAX_MAPPINGS as u64 {
            maps.insert(mapping(i * PAGE, 1, i as u32)).unwrap();
        }
        assert_eq!(maps.len(), 128);
        let next = mapping(128 * PAGE, 1, 128);
        assert_eq!(maps.check_free(128 * PAGE, 1), Ok(()));
        assert_eq!(maps.insert(next), Err(Error::LimitReached));
        let i = maps.find(7 * PAGE, 1).unwrap();
        maps.remove(i);
        assert_eq!(maps.iter().count(), 127);
        assert!(maps.iter().all(|m| m.object != 7));
        assert_eq!(maps.insert(next), Ok(i));
        let mut drained = 0;
        assert!(!maps.drain(120, |_| drained += 1));
        assert_eq!((drained, maps.len()), (120, 8));
        assert!(maps.drain(120, |_| drained += 1));
        assert_eq!((drained, maps.is_empty()), (128, true));
    }

    #[test]
    fn lookup_inside_takes_a_range_of_one_mapping() {
        let mut maps = Maps::new();
        let a = maps.insert(mapping(0x10 * PAGE, 4, 1)).unwrap();
        let b = maps.insert(mapping(0x14 * PAGE, 2, 2)).unwrap();
        for (start, pages, want) in [
            (0x10, 4, a),
            (0x11, 2, a),
            (0x13, 1, a),
            (0x14, 2, b),
            (0x15, 1, b),
        ] {
            assert_eq!(
                maps.find_inside(start * PAGE, pages),
                Ok(want),
                "{start:#x}"
            );
        }
        // Across two mappings, past the end, before the start, free, wrapped.
        for (start, pages) in [
            (0x13, 2),
            (0x10, 6),
            (0x0F, 2),
            (0x16, 1),
            (0x20, 1),
            (0x10, u64::MAX),
        ] {
            assert_eq!(
                maps.find_inside(start * PAGE, pages),
                Err(Error::InvalidArgs),
                "{start:#x}, {pages}"
            );
        }
    }

    #[test]
    fn holding_finds_the_mapping_of_a_page_and_access_follows_a_cut() {
        let mut maps = Maps::new();
        let i = maps
            .insert(Mapping::new(0x10 * PAGE, 8, 3, 1, RW).with_access(abi::Access::Read))
            .unwrap();
        assert_eq!(maps.holding(0x10 * PAGE), Some(i));
        assert_eq!(maps.holding(0x18 * PAGE - 1), Some(i));
        assert_eq!(maps.holding(0x18 * PAGE), None);
        assert_eq!(maps.holding(0x0F * PAGE), None);
        assert_eq!(maps.get(i).access(), abi::Access::Read);
        maps.set_access(i, abi::Access::None);
        assert_eq!(maps.get(i).access(), abi::Access::None);
        // The edges of a cut keep what the cut mapping had.
        maps.set_access(i, abi::Access::ReadWrite);
        maps.split(i, 0x12 * PAGE, 2).unwrap();
        assert!(maps.iter().all(|m| m.access() == abi::Access::ReadWrite));
    }

    #[test]
    fn a_protect_that_stops_gives_the_entry_its_access_back() {
        let mut maps = Maps::new();
        let i = maps
            .insert(Mapping::new(0x10 * PAGE, 8, 0, 1, RW).with_access(abi::Access::Read))
            .unwrap();
        maps.set_busy(i, true);
        maps.set_protecting(i, abi::Access::None);
        assert!(maps.get(i).is_protecting());
        assert_eq!(maps.get(i).access(), abi::Access::None);
        maps.restore_access(i);
        maps.set_busy(i, false);
        assert_eq!(maps.get(i).access(), abi::Access::Read);
        assert!(!maps.get(i).is_protecting());
    }

    #[test]
    fn busy_mapping_refuses_other_calls() {
        let mut maps = Maps::new();
        let i = maps.insert(mapping(0x10 * PAGE, 4, 1)).unwrap();
        assert_eq!(maps.find_idle(0x10 * PAGE, 4), Ok(i));
        maps.set_busy(i, true);
        assert!(maps.get(i).is_busy());
        assert_eq!(maps.find_idle(0x10 * PAGE, 4), Err(Error::BadState));
        // A range that is no mapping stays INVALID_ARGS: the lookup first.
        assert_eq!(maps.find_idle(0x10 * PAGE, 3), Err(Error::InvalidArgs));
        assert_eq!(maps.find(0x10 * PAGE, 4), Ok(i));
        maps.set_busy(i, false);
        assert_eq!(maps.find_idle(0x10 * PAGE, 4), Ok(i));
    }

    #[test]
    fn shrinking_keeps_the_mapped_prefix() {
        let mut maps = Maps::new();
        let i = maps
            .insert(Mapping::new(0x10 * PAGE, 10, 3, 1, RW))
            .unwrap();
        maps.set_busy(i, true);
        assert_eq!(maps.shrink_to(i, 4), None);
        let m = *maps.get(i);
        assert_eq!(
            (m.start, m.pages, m.offset, m.is_busy()),
            (0x10 * PAGE, 4, 3, false)
        );
        assert_eq!(maps.find_idle(0x10 * PAGE, 4), Ok(i));
        assert_eq!(maps.check_free(0x14 * PAGE, 6), Ok(()));
        maps.set_busy(i, true);
        assert_eq!(maps.shrink_to(i, 0), Some(1));
        assert!(maps.is_empty());
    }

    #[test]
    fn dropping_a_prefix_moves_the_start() {
        let mut maps = Maps::new();
        let i = maps
            .insert(Mapping::new(0x10 * PAGE, 10, 3, 1, RW))
            .unwrap();
        maps.set_busy(i, true);
        assert_eq!(maps.drop_prefix(i, 4), None);
        let m = *maps.get(i);
        assert_eq!(
            (m.start, m.pages, m.offset, m.is_busy()),
            (0x14 * PAGE, 6, 7, false)
        );
        assert_eq!(maps.find_idle(0x14 * PAGE, 6), Ok(i));
        assert_eq!(maps.check_free(0x10 * PAGE, 4), Ok(()));
        maps.set_busy(i, true);
        assert_eq!(maps.drop_prefix(i, 6), Some(1));
        assert!(maps.is_empty());
    }

    #[test]
    fn splitting_cuts_a_mapping_in_three() {
        let mut maps = Maps::new();
        let i = maps
            .insert(Mapping::new(0x10 * PAGE, 10, 3, 1, RW))
            .unwrap();
        // Pages 4 to 6 of the mapping.
        assert_eq!(maps.split(i, 0x14 * PAGE, 3), Ok(2));
        let m = *maps.get(i);
        assert_eq!(
            (m.start, m.pages, m.offset, m.is_busy(), m.object, m.rights),
            (0x14 * PAGE, 3, 7, true, 1, RW)
        );
        let left = maps.find_idle(0x10 * PAGE, 4).unwrap();
        let right = maps.find_idle(0x17 * PAGE, 3).unwrap();
        assert_eq!((maps.get(left).offset, maps.get(right).offset), (3, 10));
        for e in [left, right] {
            assert_eq!((maps.get(e).object, maps.get(e).rights), (1, RW));
        }
        assert_eq!(maps.len(), 3);
        // The pieces cover the old range and nothing else.
        assert_eq!(maps.check_free(0x0F * PAGE, 1), Ok(()));
        assert_eq!(maps.check_free(0x1A * PAGE, 1), Ok(()));
        assert_eq!(maps.check_free(0x10 * PAGE, 10), Err(Error::InvalidArgs));
        // The middle is busy: a second call over it, whole or in part.
        assert_eq!(maps.find_idle(0x14 * PAGE, 3), Err(Error::BadState));
        assert_eq!(maps.split(i, 0x14 * PAGE, 3), Err(Error::BadState));
        assert_eq!(maps.len(), 3);
    }

    #[test]
    fn splitting_at_an_edge_adds_one_entry_and_the_whole_adds_none() {
        let mut maps = Maps::new();
        let i = maps
            .insert(Mapping::new(0x10 * PAGE, 10, 3, 1, RW))
            .unwrap();
        assert_eq!(maps.split(i, 0x10 * PAGE, 4), Ok(1));
        assert_eq!(maps.len(), 2);
        let rest = maps.find_idle(0x14 * PAGE, 6).unwrap();
        assert_eq!(maps.get(rest).offset, 7);
        assert_eq!(maps.get(i).offset, 3);
        assert!(maps.get(i).is_busy());
        // The last pages.
        assert_eq!(maps.split(rest, 0x18 * PAGE, 2), Ok(1));
        let end = maps.find(0x18 * PAGE, 2).unwrap();
        assert_eq!((maps.get(end).offset, maps.get(end).is_busy()), (11, true));
        let mid = maps.find_idle(0x14 * PAGE, 4).unwrap();
        assert_eq!(maps.get(mid).offset, 7);
        // The whole of an entry.
        let one = maps.insert(mapping(0x30 * PAGE, 5, 2)).unwrap();
        assert_eq!(maps.split(one, 0x30 * PAGE, 5), Ok(0));
        assert!(maps.get(one).is_busy());
        assert_eq!(maps.len(), 4);
    }

    #[test]
    fn splitting_needs_a_place_for_each_edge() {
        let mut maps = Maps::new();
        let i = maps.insert(mapping(0x1000 * PAGE, 10, 1)).unwrap();
        for k in 0..MAX_MAPPINGS as u64 - 2 {
            maps.insert(mapping(k * PAGE, 1, 2)).unwrap();
        }
        assert_eq!(maps.len(), 127);
        let before: Vec<_> = maps.iter().copied().collect();
        // One place is free: the middle needs two, nothing changes.
        assert_eq!(maps.split(i, 0x1003 * PAGE, 4), Err(Error::LimitReached));
        assert_eq!(maps.iter().copied().collect::<Vec<_>>(), before);
        assert!(!maps.get(i).is_busy());
        // An edge or the whole fits.
        assert_eq!(maps.split(i, 0x1000 * PAGE, 4), Ok(1));
        assert_eq!(maps.len(), 128);
        // The table is full: the whole of an entry still goes.
        let other = maps.find(0, 1).unwrap();
        assert_eq!(maps.split(other, 0, 1), Ok(0));
        let rest = maps.find_idle(0x1004 * PAGE, 6).unwrap();
        assert_eq!(maps.split(rest, 0x1005 * PAGE, 1), Err(Error::LimitReached));
        assert_eq!(maps.split(rest, 0x1004 * PAGE, 6), Ok(0));
    }

    #[test]
    fn splitting_refuses_a_range_outside_the_mapping() {
        let mut maps = Maps::new();
        let i = maps.insert(mapping(0x10 * PAGE, 4, 1)).unwrap();
        for (start, pages) in [
            (0x10, 0),
            (0x0F, 2),
            (0x13, 2),
            (0x10, 5),
            (0x14, 1),
            (0x20, 1),
            (0x10, u64::MAX >> PAGE_SHIFT),
        ] {
            assert_eq!(
                maps.split(i, start * PAGE, pages),
                Err(Error::InvalidArgs),
                "{start:#x}, {pages}"
            );
        }
        assert_eq!(maps.len(), 1);
        assert!(!maps.get(i).is_busy());
        // After an interrupted call the middle loses its done prefix as
        // any entry does.
        assert_eq!(maps.split(i, 0x11 * PAGE, 2), Ok(2));
        let mid = maps.find(0x11 * PAGE, 2).unwrap();
        assert_eq!(maps.drop_prefix(mid, 1), None);
        assert_eq!(maps.get(mid).start, 0x12 * PAGE);
        assert!(!maps.get(mid).is_busy());
        assert_eq!(maps.len(), 3);
    }
}
