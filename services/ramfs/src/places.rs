// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Genuine session labels retain an exact place until their final CLIENT_GONE.
//! Interior cells are accessed only by the single RAM service thread.

use core::cell::Cell;
use proto_fs::{IMAGE_SESSION, OWN};

pub const COUNT: usize = 320;
/// The bits of a session label that name its slot (labels of `issue`).
pub const SLOT_BITS: u32 = 9;
/// The places one tree of processes holds at most: the sessions of its chains of clones and the
/// images of its programs (#718). The most honest work measured in one tree is 256 (`cargo xtask
/// process-steps`, 248 children alive); the other figures are 40 (`posix-procs`), 17
/// (`posix-files`) and 13 (a shell's dialog, BusyBox's tests). The process service has 256
/// records.
pub const TREE_MOST: usize = 272;
/// The places the clones of ordinary clients leave free, for the sessions init gives out, the
/// loader's (a set-ID start holds a handful at once) and the superuser's own client of init. One
/// tree at its share leaves the other trees `COUNT - 1 - RESERVE - TREE_MOST` = 15.
pub const RESERVE: usize = 32;
const _: () = assert!(TREE_MOST + RESERVE < COUNT - 1);
/// The tree of the sessions that came from no session of a client: they share one bound.
const ORPHANS: u64 = u64::MAX;
const NONE: u16 = u16::MAX;
pub struct Places {
    labels: [Cell<u64>; COUNT],
    next: [Cell<u16>; COUNT],
    /// Departures of the label of each place that have not finished: one label can
    /// have a departure of its session and one of its birth at once, and the place
    /// goes back to the free list only after the last of them.
    holds: [Cell<u8>; COUNT],
    /// The label at the root of the chain of clones of each place.
    trees: [Cell<u64>; COUNT],
    /// The process of each place whose session or image the loader bound, zero for the others.
    pids: [Cell<u32>; COUNT],
    head: Cell<u16>,
    used: Cell<u16>,
}
impl Places {
    pub const fn new() -> Self {
        let mut next = [const { Cell::new(NONE) }; COUNT];
        let mut i = 1;
        while i + 1 < COUNT {
            next[i] = Cell::new((i + 1) as u16);
            i += 1;
        }
        Self {
            labels: [const { Cell::new(0) }; COUNT],
            next,
            holds: [const { Cell::new(0) }; COUNT],
            trees: [const { Cell::new(0) }; COUNT],
            pids: [const { Cell::new(0) }; COUNT],
            head: Cell::new(1),
            used: Cell::new(0),
        }
    }
    fn allocate(&self, label: impl FnOnce(u16) -> u64) -> Option<u64> {
        let slot = self.head.get();
        if slot == NONE {
            return None;
        }
        self.head.set(self.next[slot as usize].get());
        let label = label(slot);
        self.labels[slot as usize].set(label);
        self.trees[slot as usize].set(if label & OWN == 0 { label } else { ORPHANS });
        self.pids[slot as usize].set(0);
        self.used.set(self.used.get() + 1);
        Some(label)
    }
    pub fn used(&self) -> usize {
        usize::from(self.used.get())
    }
    /// The place that holds `label`, which takes none.
    fn find(&self, label: u64) -> Option<usize> {
        if label & OWN != 0 {
            let slot = (label & 511) as usize;
            (slot != 0 && slot < COUNT && self.labels[slot].get() == label).then_some(slot)
        } else if label != 0 {
            self.labels.iter().position(|s| s.get() == label)
        } else {
            None
        }
    }
    /// The root of the chain of clones `label` belongs to: a session init gave out is the
    /// root of its own.
    pub fn tree_of(&self, label: u64) -> u64 {
        if label & OWN == 0 {
            return label;
        }
        self.find(label)
            .map_or(ORPHANS, |slot| self.trees[slot].get())
    }
    /// The places the tree `tree` holds. The walk reads each place once.
    pub fn held_by(&self, tree: u64) -> usize {
        self.labels
            .iter()
            .zip(&self.trees)
            .filter(|(label, root)| label.get() != 0 && root.get() == tree)
            .count()
    }
    /// Whether the session `label` may have a clone more. `trusted` is a session init gave
    /// out that acts for the superuser: it takes any free place. Another one stops at the
    /// share of its tree and leaves the reserve.
    pub fn room_for_clone(&self, label: u64, trusted: bool) -> bool {
        // One place of the table is never given.
        let free = COUNT - 1 - self.used();
        // Deliberate break: every client takes any free place.
        if trusted || cfg!(feature = "break-ramfs-places-share") {
            return free != 0;
        }
        free > RESERVE && self.held_by(self.tree_of(label)) < TREE_MOST
    }
    /// A place for the clone of the session `from`, in its tree.
    pub fn issue_clone(&self, generation: u64, from: u64) -> Option<u64> {
        let tree = self.tree_of(from);
        let label = self.issue(generation)?;
        self.trees[(label & 511) as usize].set(tree);
        Some(label)
    }
    /// The loader bound the session `label` for the process `pid` with the channel of the
    /// session `from` in its hand: the session joins the tree of `from`, and so do the
    /// images of the process.
    pub fn join(&self, label: u64, from: u64, pid: u32) {
        let Some(slot) = self.find(label) else {
            return;
        };
        let tree = self.tree_of(from);
        self.trees[slot].set(tree);
        self.pids[slot].set(pid);
        for i in 0..COUNT {
            let image = self.labels[i].get();
            if image & (OWN | IMAGE_SESSION) == OWN | IMAGE_SESSION && self.pids[i].get() == pid {
                self.trees[i].set(tree);
            }
        }
    }
    /// The image `label` of the process `pid` counts in the tree of the process's session.
    pub fn image_of(&self, label: u64, pid: u32) {
        let Some(slot) = self.find(label) else {
            return;
        };
        let tree = (0..COUNT)
            .find(|&i| {
                self.labels[i].get() != 0
                    && self.pids[i].get() == pid
                    && self.trees[i].get() != ORPHANS
            })
            .map_or(ORPHANS, |i| self.trees[i].get());
        self.trees[slot].set(tree);
        self.pids[slot].set(pid);
    }
    /// Inspect a previously observed issued label after its Place was retired.
    #[cfg(feature = "lifetime-probe")]
    pub fn probe_place(label: u64) -> Option<usize> {
        let slot = (label & 511) as usize;
        (label & OWN != 0 && slot != 0 && slot < COUNT).then_some(slot)
    }
    pub fn issue(&self, generation: u64) -> Option<u64> {
        if generation >= 1 << 52 {
            return None;
        }
        self.allocate(|slot| OWN | generation << 9 | u64::from(slot))
    }
    pub fn issue_image(&self, generation: u64) -> Option<u64> {
        if generation >= 1 << 52 {
            return None;
        }
        self.allocate(|slot| OWN | IMAGE_SESSION | generation << 9 | u64::from(slot))
    }
    pub fn place(&self, label: u64) -> usize {
        if label & OWN != 0 {
            let slot = (label & 511) as usize;
            return if slot != 0 && slot < COUNT && self.labels[slot].get() == label {
                slot
            } else {
                COUNT
            };
        }
        // Named init principals are admitted once; ordinary issued clients use
        // the exact slot above, including while their descriptors are births.
        if let Some(slot) = self
            .labels
            .iter()
            .position(|s| s.get() == label && label != 0)
        {
            return slot;
        }
        let slot = self.head.get();
        if label == 0 || self.allocate(|_| label).is_none() {
            COUNT
        } else {
            slot as usize
        }
    }
    /// A departure of `label` begins: its place stays until `finish` has been called for
    /// every departure that began.
    pub fn hold(&self, label: u64) {
        let slot = self.place(label);
        if slot < COUNT {
            self.holds[slot].set(self.holds[slot].get() + 1);
        }
    }
    /// A departure of `label` ended; the last one frees the place.
    pub fn finish(&self, label: u64) {
        let slot = self.place(label);
        if slot < COUNT {
            self.holds[slot].set(self.holds[slot].get().saturating_sub(1));
        }
        self.release(label);
    }
    pub fn release(&self, label: u64) {
        let slot = if label & OWN != 0 {
            (label & 511) as usize
        } else {
            self.labels
                .iter()
                .position(|s| s.get() == label && label != 0)
                .unwrap_or(COUNT)
        };
        if slot == 0 || slot >= COUNT || self.labels[slot].get() != label {
            return;
        }
        // A departure of this label is still under way and needs the place.
        if self.holds[slot].get() != 0 {
            return;
        }
        self.labels[slot].set(0);
        self.used.set(
            self.used
                .get()
                .checked_sub(1)
                .expect("exact occupied place"),
        );
        self.next[slot].set(self.head.get());
        self.head.set(slot as u16);
    }
}
impl Default for Places {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paid_label_count_survives_lookup_stale_release_and_numeric_reuse() {
        let places = Places::new();
        assert_eq!(places.used(), 0);
        let named = places.place(17);
        assert_eq!(places.used(), 1);
        assert_eq!(places.place(17), named);
        assert_eq!(places.used(), 1);
        let issued = places.issue(41).unwrap();
        let slot = places.place(issued);
        assert_eq!(places.used(), 2);
        places.release(issued + (1 << SLOT_BITS));
        assert_eq!(places.used(), 2);
        places.release(issued);
        assert_eq!(places.used(), 1);
        places.release(issued);
        assert_eq!(places.used(), 1);
        let fresh = places.issue(42).unwrap();
        assert_eq!(places.place(fresh), slot);
        assert_eq!(places.used(), 2);
        places.release(issued);
        assert_eq!(places.used(), 2);
        places.release(fresh);
        places.release(17);
        assert_eq!(places.used(), 0);
    }
    #[test]
    fn a_place_stays_until_the_last_departure_of_its_label_ends() {
        let places = Places::new();
        let label = places.issue(7).unwrap();
        places.hold(label);
        places.hold(label);
        // The first departure to end frees nothing.
        places.finish(label);
        places.release(label);
        assert_eq!(places.used(), 1);
        // So the next label cannot take the place and meet the late departure.
        let other = places.issue(8).unwrap();
        assert_ne!(other & 511, label & 511);
        places.finish(label);
        assert_eq!(places.used(), 1);
        assert_eq!(places.place(label), COUNT);
        let reused = places.issue(9).unwrap();
        assert_eq!(reused & 511, label & 511);
    }
    #[test]
    fn every_admitted_session_has_a_distinct_place_and_exhaustion_does_not_evict() {
        let places = Places::new();
        let named = places.place(17);
        let mut labels = [0; COUNT - 2];
        for (generation, label) in labels.iter_mut().enumerate() {
            *label = places.issue(generation as u64).unwrap();
            assert_ne!(places.place(*label), named);
            assert_eq!(places.place(*label), (*label & 511) as usize);
        }
        assert_eq!(places.issue(319), None);
        assert_eq!(places.place(18), COUNT);
        assert_eq!(places.place(17), named);
        for label in labels {
            assert!(places.place(label) < COUNT);
        }
    }
    #[test]
    fn reused_place_requires_its_full_generation_and_old_cleanup_cannot_free_it() {
        let places = Places::new();
        let old = places.issue(0).unwrap();
        places.release(old);
        let new = places.issue(1).unwrap();
        assert_eq!(old & 511, new & 511);
        assert_eq!(places.place(old), COUNT);
        assert!(places.place(new) < COUNT);
        places.release(old);
        assert!(places.place(new) < COUNT);
        // The generation stays clear of the mark of a pass label (bit 61 of `generation << 9`).
        assert_eq!(places.issue(1 << 52), None);
        assert_eq!(places.issue(1 << 53), None);
        places.release(new);
        assert_eq!(places.place(new), COUNT);
        let image = places.issue_image(2).unwrap();
        assert_ne!(places.place(image), 0);
        assert!(places.place(image) < COUNT);
        places.release(image);
        let new_image = places.issue_image(3).unwrap();
        assert_eq!(image & 511, new_image & 511);
        assert_eq!(places.place(image), COUNT);
        places.release(image);
        assert!(places.place(new_image) < COUNT);
        assert_eq!(places.issue_image(1 << 53), None);
    }
    const ROOT: u64 = 17;

    /// Makes clones in a chain from `from` while the table has room: the labels made.
    fn chain(places: &Places, from: u64, generation: &mut u64) -> Vec<u64> {
        let mut made = Vec::new();
        let mut last = from;
        while places.room_for_clone(last, false) {
            *generation += 1;
            last = places.issue_clone(*generation, last).unwrap();
            made.push(last);
        }
        made
    }

    #[test]
    fn a_chain_of_clones_stops_at_the_share_of_its_tree_and_leaves_the_others_room() {
        let places = Places::new();
        let mut generation = 0;
        places.place(ROOT);
        let made = chain(&places, ROOT, &mut generation);
        // The root's own session is one of the tree's places.
        assert_eq!(made.len(), TREE_MOST - 1);
        assert_eq!(places.held_by(ROOT), TREE_MOST);
        assert_eq!(places.tree_of(*made.last().unwrap()), ROOT);
        // A clone of any link of the chain is refused, another tree's is not.
        assert!(!places.room_for_clone(made[0], false));
        let other = places.place(18);
        assert!(other < COUNT && places.room_for_clone(18, false));
        // The superuser's client of init still gets one.
        assert!(places.room_for_clone(ROOT, true));
    }

    #[test]
    fn ordinary_clones_leave_the_reserve_to_init_and_the_loader() {
        let places = Places::new();
        let mut generation = 0;
        for root in [ROOT, 18] {
            places.place(root);
            chain(&places, root, &mut generation);
        }
        assert_eq!(places.used(), COUNT - 1 - RESERVE);
        for label in [ROOT, 18, 19] {
            assert!(!places.room_for_clone(label, false));
        }
        // A session init gives out, the loader's sessions and images, and the clones of the
        // superuser's client of init take what is left.
        assert!(places.place(19) < COUNT);
        assert!(places.issue(1_000).is_some());
        assert!(places.issue_image(1_001).is_some());
        let mut taken = 3;
        while places.room_for_clone(ROOT, true) {
            generation += 1;
            places.issue_clone(generation, ROOT).unwrap();
            taken += 1;
        }
        assert_eq!(taken, RESERVE);
        assert_eq!(places.used(), COUNT - 1);
        assert_eq!(places.issue(2_000), None);
    }

    #[test]
    fn places_of_a_tree_come_back_as_its_sessions_end() {
        let places = Places::new();
        let mut generation = 0;
        places.place(ROOT);
        let made = chain(&places, ROOT, &mut generation);
        // A holder that ends or is killed closes its sessions in any order.
        for &label in made.iter().step_by(2) {
            places.release(label);
        }
        for &label in made.iter().skip(1).step_by(2) {
            places.hold(label);
            places.release(label);
            places.finish(label);
        }
        assert_eq!(places.used(), 1);
        assert_eq!(chain(&places, ROOT, &mut generation).len(), made.len());
    }

    #[test]
    fn a_session_the_loader_binds_joins_the_tree_of_the_one_it_was_given() {
        let places = Places::new();
        places.place(ROOT);
        let birth = places.issue_clone(1, ROOT).unwrap();
        // The loader's session for the process 7 and the image of its program.
        let image = places.issue_image(2).unwrap();
        places.image_of(image, 7);
        assert_eq!(places.held_by(ROOT), 2);
        let bound = places.issue(3).unwrap();
        places.join(bound, birth, 7);
        assert_eq!(places.tree_of(bound), ROOT);
        assert_eq!(places.tree_of(image), ROOT, "the image follows its process");
        // An image opened after the session counts at once.
        let later = places.issue_image(4).unwrap();
        places.image_of(later, 7);
        assert_eq!(places.held_by(ROOT), 5);
        places.release(birth);
        // A clone of the bound session is of the same tree.
        let child = places.issue_clone(5, bound).unwrap();
        assert_eq!(places.tree_of(child), ROOT);
    }

    #[test]
    fn sessions_given_no_session_of_a_client_share_one_tree() {
        let places = Places::new();
        let mut generation = 100;
        let lone = places.issue(1).unwrap();
        places.join(lone, places.issue(2).unwrap(), 7);
        let other = places.issue(3).unwrap();
        places.join(other, places.issue(4).unwrap(), 8);
        assert_eq!(places.tree_of(lone), places.tree_of(other));
        chain(&places, lone, &mut generation);
        assert!(!places.room_for_clone(other, false));
    }
}
