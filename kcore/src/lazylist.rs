// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The frames of a lazy memory object (spec 7.3, kernel decision lazy,
//! 2026-12-21): the tree of nodes of `PageList`, with the same depth and
//! the same node counts, whose pages take their frames one at a time, in
//! any order, when a program first touches them or `mem_commit` names them.
//! A word of a node that is 0 is a page with no frame, and a leaf that is 0
//! is ENTRIES such pages. Nodes come from the frame allocator when the
//! first page below them takes its frame; the creator paid for all of them
//! at once (`pagelist::nodes`). Finding page i reads at most two words, and
//! a step of the release scans at most SCAN_STEP words.

use crate::PAGE_SIZE;
use crate::frames::PhysMem;
use crate::pagelist::{ENTRIES, FRAMES_PER_SECTION, ListMemory, MAX_PAGES, depth};

/// Words a step of the release reads at most, an empty leaf counting one.
pub const SCAN_STEP: usize = 64;

/// Frames a `place` takes at most: the page, and the root and a leaf.
pub const PLACE_FRAMES: usize = 3;

/// The frames of a lazy object of a fixed number of pages. It is neither
/// Clone nor Copy: one object owns its frames. A list dropped with frames
/// left stops the kernel: they go back only through `release_collect`.
#[derive(Debug)]
pub struct LazyList {
    /// The frame of the only page at depth 0, the top node otherwise; 0
    /// while the list holds no frame there.
    root: u64,
    pages: usize,
    /// Pages that have their frame.
    present: usize,
    /// The release scans pages from here: the first page it has not read.
    cursor: usize,
    /// The release began: nothing places or reads the list any more.
    going: bool,
}

impl LazyList {
    /// A list of `pages` pages, 1 to MAX_PAGES, none of which has a frame.
    pub const fn new(pages: usize) -> LazyList {
        ::core::assert!(
            pages > 0 && pages <= MAX_PAGES,
            "a lazy list of no page or past its bound"
        );
        LazyList {
            root: 0,
            pages,
            present: 0,
            cursor: 0,
            going: false,
        }
    }

    /// The pages of the list.
    pub fn pages(&self) -> usize {
        self.pages
    }

    /// The pages that have their frame.
    pub fn present(&self) -> usize {
        self.present
    }

    /// The frame of page `i`, 0 when it has none: at most two reads.
    pub fn frame(&self, mem: &impl PhysMem, i: usize) -> u64 {
        assert!(!self.going, "a lazy list is read after its release began");
        assert!(i < self.pages, "a page past the end of the list");
        match depth(self.pages) {
            0 => self.root,
            1 => {
                if self.root == 0 {
                    0
                } else {
                    mem.read(self.root + 8 * i as u64)
                }
            }
            _ => {
                if self.root == 0 {
                    return 0;
                }
                let leaf = mem.read(self.root + 8 * (i / ENTRIES) as u64);
                if leaf == 0 {
                    0
                } else {
                    mem.read(leaf + 8 * (i % ENTRIES) as u64)
                }
            }
        }
    }

    /// The frames `place` of page `i` takes: 0 when the page has its frame,
    /// else the page and the nodes that are not there yet, at most
    /// PLACE_FRAMES.
    pub fn needs(&self, mem: &impl PhysMem, i: usize) -> usize {
        assert!(i < self.pages, "a page past the end of the list");
        if self.frame(mem, i) != 0 {
            return 0;
        }
        match depth(self.pages) {
            0 => 1,
            1 => 1 + usize::from(self.root == 0),
            _ => {
                if self.root == 0 {
                    3
                } else if mem.read(self.root + 8 * (i / ENTRIES) as u64) == 0 {
                    2
                } else {
                    1
                }
            }
        }
    }

    /// Gives page `i` its frame, which comes first from `mem`, after the
    /// nodes it needs (`needs` of them in all, zeroed as `alloc_frame`
    /// promises), and returns it. The page must have none yet.
    pub fn place(&mut self, mem: &mut impl ListMemory, i: usize) -> u64 {
        assert!(!self.going, "a lazy list places after its release began");
        assert!(self.frame(mem, i) == 0, "a page that has its frame");
        let page;
        match depth(self.pages) {
            0 => {
                page = mem.alloc_frame();
                self.root = page;
            }
            1 => {
                if self.root == 0 {
                    self.root = mem.alloc_frame();
                }
                page = mem.alloc_frame();
                mem.write(self.root + 8 * i as u64, page);
            }
            _ => {
                if self.root == 0 {
                    self.root = mem.alloc_frame();
                }
                let slot = self.root + 8 * (i / ENTRIES) as u64;
                let mut leaf = mem.read(slot);
                if leaf == 0 {
                    leaf = mem.alloc_frame();
                    mem.write(slot, leaf);
                }
                page = mem.alloc_frame();
                mem.write(leaf + 8 * (i % ENTRIES) as u64, page);
            }
        }
        self.present += 1;
        page
    }

    /// The pages `first` to `first + n - 1` that have a frame, as bits into
    /// `out`: bit k % 64 of word k / 64 for page `first + k`. Returns how
    /// many have one. A leaf is read once for the run.
    pub fn present_bits(
        &self,
        mem: &impl PhysMem,
        first: usize,
        n: usize,
        out: &mut [u64],
    ) -> usize {
        assert!(!self.going, "a lazy list is read after its release began");
        assert!(first + n <= self.pages, "a page past the end of the list");
        assert!(out.len() * 64 >= n, "room for a bit of each page");
        for w in out.iter_mut() {
            *w = 0;
        }
        let deep = depth(self.pages);
        let mut leaf = (usize::MAX, 0);
        let mut count = 0;
        for k in 0..n {
            let i = first + k;
            let frame = match deep {
                0 => self.root,
                1 => {
                    if self.root == 0 {
                        0
                    } else {
                        mem.read(self.root + 8 * i as u64)
                    }
                }
                _ => {
                    if self.root == 0 {
                        0
                    } else {
                        if leaf.0 != i / ENTRIES {
                            leaf = (i / ENTRIES, mem.read(self.root + 8 * (i / ENTRIES) as u64));
                        }
                        if leaf.1 == 0 {
                            0
                        } else {
                            mem.read(leaf.1 + 8 * (i % ENTRIES) as u64)
                        }
                    }
                }
            };
            if frame != 0 {
                out[k / 64] |= 1 << (k % 64);
                count += 1;
            }
        }
        count
    }

    /// One step of the release (spec 7.7): writes the addresses of up to
    /// `out.len()` frames into `out`, pages first and a leaf behind its
    /// pages, the root last, scanning at most SCAN_STEP words. Returns how
    /// many it wrote; the list holds no frame once `released` says so. The
    /// frames are still the list's: the caller gives them back after this
    /// returns, and every word of a node is read here, while its frame is
    /// still held. `out` has room for 2 frames at least.
    pub fn release_collect(&mut self, mem: &impl PhysMem, out: &mut [u64]) -> usize {
        assert!(out.len() >= 2, "room for a page and its leaf");
        self.going = true;
        let deep = depth(self.pages);
        let mut n = 0;
        let mut scanned = 0;
        while n + 2 <= out.len() && scanned < SCAN_STEP {
            if self.cursor >= self.pages {
                if deep > 0 && self.root != 0 {
                    out[n] = self.root;
                    self.root = 0;
                    n += 1;
                }
                break;
            }
            let i = self.cursor;
            match deep {
                0 => {
                    if self.root != 0 {
                        out[n] = self.root;
                        self.root = 0;
                        n += 1;
                    }
                    self.cursor = self.pages;
                }
                1 => {
                    if self.root != 0 {
                        let frame = mem.read(self.root + 8 * i as u64);
                        if frame != 0 {
                            out[n] = frame;
                            n += 1;
                        }
                    }
                    self.cursor += 1;
                    scanned += 1;
                }
                _ => {
                    let slot = if self.root == 0 {
                        0
                    } else {
                        mem.read(self.root + 8 * (i / ENTRIES) as u64)
                    };
                    if slot == 0 {
                        // An empty leaf: all its pages at once.
                        self.cursor = (i / ENTRIES + 1) * ENTRIES;
                        scanned += 1;
                        continue;
                    }
                    let frame = mem.read(slot + 8 * (i % ENTRIES) as u64);
                    if frame != 0 {
                        out[n] = frame;
                        n += 1;
                    }
                    self.cursor += 1;
                    scanned += 1;
                    if self.cursor.is_multiple_of(ENTRIES) || self.cursor >= self.pages {
                        // Its last page is read: the leaf goes behind them.
                        out[n] = slot;
                        n += 1;
                    }
                }
            }
        }
        self.cursor = self.cursor.min(self.pages);
        let last = self.cursor >= self.pages;
        if last && deep == 0 {
            self.root = 0;
        }
        n
    }

    /// Whether the list holds no frame any more: the last of them was
    /// written by `release_collect`.
    pub fn released(&self) -> bool {
        self.going && self.cursor >= self.pages && self.root == 0
    }

    /// `release_collect` and the gift of its frames to `mem`, up to
    /// FRAMES_PER_SECTION a step. True once the list holds no frame.
    pub fn release_step(&mut self, mem: &mut impl ListMemory) -> bool {
        let mut out = [0; FRAMES_PER_SECTION];
        let n = self.release_collect(mem, &mut out);
        for &pa in &out[..n] {
            mem.free_frame(pa);
        }
        self.released()
    }
}

impl Drop for LazyList {
    fn drop(&mut self) {
        // Only a check, as for PageList: the frames go back through
        // `release_step`. A host test that failed midway reports its own
        // panic.
        #[cfg(test)]
        if std::thread::panicking() {
            return;
        }
        assert!(self.root == 0, "a lazy list dropped with its frames");
    }
}

// The word of a node is the physical address of a frame, which is aligned
// to a page, so 0 cannot be one.
const _: () = ::core::assert!(PAGE_SIZE.is_power_of_two());

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    /// Frames handed out in order from BASE, with the words of the nodes in
    /// a map; a frame nobody writes to is a page.
    struct Mem {
        next: u64,
        words: HashMap<u64, u64>,
        live: HashSet<u64>,
    }

    const BASE: u64 = 0x4000_0000;

    impl Mem {
        fn new() -> Mem {
            Mem {
                next: BASE,
                words: HashMap::new(),
                live: HashSet::new(),
            }
        }
    }

    // SAFETY: the words are the test's own map.
    unsafe impl PhysMem for Mem {
        fn read(&self, pa: u64) -> u64 {
            *self.words.get(&pa).unwrap_or(&0)
        }
        fn write(&mut self, pa: u64, value: u64) {
            self.words.insert(pa, value);
        }
    }

    // SAFETY: frames are distinct and owned by the test, and come zeroed:
    // no word is written before the list writes it.
    unsafe impl ListMemory for Mem {
        fn alloc_frame(&mut self) -> u64 {
            let pa = self.next;
            self.next += PAGE_SIZE;
            self.live.insert(pa);
            pa
        }
        fn free_frame(&mut self, pa: u64) {
            assert!(self.live.remove(&pa), "frame {pa:#x} freed twice");
            // A node's words go with its frame.
            for k in 0..ENTRIES as u64 {
                self.words.remove(&(pa + 8 * k));
            }
        }
    }

    fn drain(list: &mut LazyList, mem: &mut Mem) -> usize {
        let mut steps = 0;
        while !list.release_step(mem) {
            steps += 1;
            assert!(steps < 10_000, "the release goes on for ever");
        }
        steps + 1
    }

    #[test]
    fn a_new_list_has_no_frame_and_costs_nothing_to_release() {
        for pages in [1, 2, ENTRIES, ENTRIES + 1, MAX_PAGES] {
            let mut mem = Mem::new();
            let mut list = LazyList::new(pages);
            assert_eq!(list.present(), 0);
            assert_eq!(list.frame(&mem, 0), 0);
            assert_eq!(list.frame(&mem, pages - 1), 0);
            drain(&mut list, &mut mem);
            assert!(mem.live.is_empty(), "{pages}");
            assert!(list.released());
        }
    }

    #[test]
    fn a_page_takes_its_frame_and_the_nodes_above_it() {
        let mut mem = Mem::new();
        let mut list = LazyList::new(3 * ENTRIES);
        // Root, leaf and page.
        assert_eq!(list.needs(&mem, ENTRIES + 5), 3);
        let page = list.place(&mut mem, ENTRIES + 5);
        assert_eq!(mem.live.len(), 3);
        assert_eq!(list.frame(&mem, ENTRIES + 5), page);
        assert_eq!(list.frame(&mem, ENTRIES + 6), 0);
        assert_eq!(list.frame(&mem, 5), 0);
        // The same leaf: the page alone.
        assert_eq!(list.needs(&mem, ENTRIES + 6), 1);
        // Another leaf: the leaf and the page.
        assert_eq!(list.needs(&mem, 7), 2);
        assert_eq!(list.needs(&mem, ENTRIES + 5), 0);
        list.place(&mut mem, ENTRIES + 6);
        list.place(&mut mem, 7);
        assert_eq!(list.present(), 3);
        assert_eq!(mem.live.len(), 6);
        drain(&mut list, &mut mem);
        assert!(mem.live.is_empty());
    }

    #[test]
    fn needs_for_each_depth() {
        let mut mem = Mem::new();
        let mut one = LazyList::new(1);
        assert_eq!(one.needs(&mem, 0), 1);
        one.place(&mut mem, 0);
        assert_eq!(one.needs(&mem, 0), 0);
        assert_eq!(mem.live.len(), 1);
        drain(&mut one, &mut mem);
        assert!(mem.live.is_empty());
        let mut flat = LazyList::new(10);
        assert_eq!(flat.needs(&mem, 9), 2);
        flat.place(&mut mem, 9);
        assert_eq!(flat.needs(&mem, 0), 1);
        flat.place(&mut mem, 0);
        assert_eq!(mem.live.len(), 3);
        drain(&mut flat, &mut mem);
        assert!(mem.live.is_empty());
    }

    #[test]
    fn present_bits_name_the_pages_that_have_frames() {
        let mut mem = Mem::new();
        let mut list = LazyList::new(2 * ENTRIES);
        for i in [0, 3, 63, 64, ENTRIES - 1, ENTRIES, ENTRIES + 70] {
            list.place(&mut mem, i);
        }
        let mut out = [0u64; 9];
        let count = list.present_bits(&mem, 0, 9 * 64, &mut out);
        assert_eq!(count, 6);
        assert_eq!(out[0], 1 | 1 << 3 | 1 << 63);
        assert_eq!((out[1], out[7], out[8]), (1, 1 << 63, 1));
        let count = list.present_bits(&mem, ENTRIES - 1, 72, &mut out[..2]);
        assert_eq!(count, 3);
        assert_eq!((out[0], out[1]), (1 | 1 << 1, 1 << 7));
        let count = list.present_bits(&mem, ENTRIES + 69, 2, &mut out[..1]);
        assert_eq!((count, out[0]), (1, 2));
        drain(&mut list, &mut mem);
    }

    #[test]
    fn the_release_gives_back_every_frame_in_bounded_steps() {
        let pages = MAX_PAGES;
        let mut mem = Mem::new();
        let mut list = LazyList::new(pages);
        let mut placed = 0;
        for i in (0..pages).step_by(997) {
            list.place(&mut mem, i);
            placed += 1;
        }
        assert_eq!(list.present(), placed);
        let before = mem.live.len();
        assert!(before > placed);
        let mut steps = 0;
        loop {
            // A step scans at most SCAN_STEP words and frees at most
            // FRAMES_PER_SECTION frames.
            let mut out = [0; FRAMES_PER_SECTION];
            let n = list.release_collect(&mem, &mut out);
            assert!(n <= FRAMES_PER_SECTION);
            for &pa in &out[..n] {
                mem.free_frame(pa);
            }
            steps += 1;
            if list.released() {
                break;
            }
            assert!(steps < 100_000);
        }
        assert!(mem.live.is_empty());
    }

    #[test]
    fn a_full_leaf_releases_pages_then_its_leaf() {
        let mut mem = Mem::new();
        let mut list = LazyList::new(ENTRIES);
        for i in 0..ENTRIES {
            list.place(&mut mem, i);
        }
        assert_eq!(list.present(), ENTRIES);
        assert_eq!(mem.live.len(), ENTRIES + 1);
        drain(&mut list, &mut mem);
        assert!(mem.live.is_empty());
    }

    #[test]
    #[should_panic(expected = "a page that has its frame")]
    fn a_page_is_placed_once() {
        let mut mem = Mem::new();
        let mut list = LazyList::new(4);
        list.place(&mut mem, 1);
        list.place(&mut mem, 1);
    }

    #[test]
    #[should_panic(expected = "a lazy list dropped with its frames")]
    fn a_list_dropped_with_frames_stops_the_kernel() {
        let mut mem = Mem::new();
        let mut list = LazyList::new(4);
        list.place(&mut mem, 1);
        // Not `panicking`: the drop itself panics.
        drop(list);
    }
}
