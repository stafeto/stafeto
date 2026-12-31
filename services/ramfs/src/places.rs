// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Genuine session labels retain an exact place until their final CLIENT_GONE.
//! Interior cells are accessed only by the single RAM service thread.

use core::cell::Cell;
use proto_fs::{IMAGE_SESSION, OWN};

pub const COUNT: usize = 320;
/// The bits of a session label that name its slot (labels of `issue`).
pub const SLOT_BITS: u32 = 9;
/// The places the sessions and images of one user other than 0 take at most, by the real
/// user ID that the process service vouched for (#718).
pub const USER_MOST: usize = 192;
/// The places the users other than 0 leave free: user 0, init's sessions and the loader's
/// preparations take them.
pub const RESERVE: usize = 32;
const _: () = assert!(USER_MOST + RESERVE < COUNT - 1);
/// The user of a place whose identity no one has vouched for yet. Such places share one
/// bound, as one user's do.
pub const NO_USER: u32 = u32::MAX;
const NONE: u16 = u16::MAX;
pub struct Places {
    labels: [Cell<u64>; COUNT],
    next: [Cell<u16>; COUNT],
    /// Departures of the label of each place that have not finished: one label can
    /// have a departure of its session and one of its birth at once, and the place
    /// goes back to the free list only after the last of them.
    holds: [Cell<u8>; COUNT],
    /// The user each place counts for.
    users: [Cell<u32>; COUNT],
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
            users: [const { Cell::new(NO_USER) }; COUNT],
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
        self.users[slot as usize].set(NO_USER);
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
    /// The places that count for `user`. The walk reads each place once.
    pub fn held_by(&self, user: u32) -> usize {
        self.labels
            .iter()
            .zip(&self.users)
            .filter(|(label, of)| label.get() != 0 && of.get() == user)
            .count()
    }
    /// The places free: one place of the table is never given.
    fn free(&self) -> usize {
        COUNT - 1 - self.used()
    }
    /// Whether `user` may take one of `free` places.
    fn share(&self, user: u32, free: usize) -> bool {
        // Deliberate break: every user takes any free place.
        if user == 0 || cfg!(feature = "break-ramfs-places-share") {
            return free != 0;
        }
        free > RESERVE && self.held_by(user) < USER_MOST
    }
    /// Whether one place more may be issued for `user`.
    pub fn room_for(&self, user: u32) -> bool {
        self.share(user, self.free())
    }
    /// The place `label` holds counts for `user` from now on.
    pub fn charge(&self, label: u64, user: u32) {
        if let Some(slot) = self.find(label) {
            self.users[slot].set(user);
        }
    }
    /// The loader's new session `label`, whose user is known after its place was issued,
    /// passes the check of `room_for`: false when `user` has no room for it.
    pub fn admit(&self, label: u64, user: u32) -> bool {
        let Some(slot) = self.find(label) else {
            return false;
        };
        self.users[slot].set(NO_USER);
        // Deliberate break: the loader's bind takes a place without the check.
        let admitted =
            cfg!(feature = "break-ramfs-places-bind") || self.share(user, self.free() + 1);
        if admitted {
            self.users[slot].set(user);
        }
        admitted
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

    /// Issues places for `user` while the table has room: the labels made.
    fn fill(places: &Places, user: u32, generation: &mut u64) -> Vec<u64> {
        let mut made = Vec::new();
        while places.room_for(user) {
            *generation += 1;
            let label = places.issue(*generation).unwrap();
            places.charge(label, user);
            made.push(label);
        }
        made
    }

    #[test]
    fn a_user_stops_at_its_share_and_leaves_the_others_room() {
        let places = Places::new();
        let mut generation = 0;
        assert_eq!(fill(&places, 1000, &mut generation).len(), USER_MOST);
        assert!(!places.room_for(1000));
        assert!(places.room_for(1001));
        assert!(places.room_for(0));
    }

    #[test]
    fn users_other_than_0_leave_the_reserve_to_user_0() {
        let places = Places::new();
        let mut generation = 0;
        for user in [1000, 1001] {
            fill(&places, user, &mut generation);
        }
        assert_eq!(places.used(), COUNT - 1 - RESERVE);
        for user in [1000, 1001, 1002, NO_USER] {
            assert!(!places.room_for(user));
        }
        assert_eq!(fill(&places, 0, &mut generation).len(), RESERVE);
        assert_eq!(places.issue(2_000), None);
    }

    #[test]
    fn user_0_takes_any_free_place() {
        let places = Places::new();
        let mut generation = 0;
        assert_eq!(fill(&places, 0, &mut generation).len(), COUNT - 1);
    }

    #[test]
    fn the_places_of_a_user_come_back_as_its_sessions_end() {
        let places = Places::new();
        let mut generation = 0;
        let made = fill(&places, 1000, &mut generation);
        for &label in made.iter().step_by(2) {
            places.release(label);
        }
        for &label in made.iter().skip(1).step_by(2) {
            places.hold(label);
            places.release(label);
            places.finish(label);
        }
        assert_eq!(places.used(), 0);
        assert_eq!(fill(&places, 1000, &mut generation).len(), made.len());
    }

    #[test]
    fn a_session_the_loader_binds_passes_the_check_of_a_new_place() {
        let places = Places::new();
        let mut generation = 0;
        fill(&places, 1000, &mut generation);
        let bound = places.issue(1_000).unwrap();
        assert_eq!(places.held_by(NO_USER), 1);
        assert!(!places.admit(bound, 1000));
        assert_eq!(places.held_by(1000), USER_MOST);
        assert!(places.admit(bound, 1001));
        assert_eq!(places.held_by(1001), 1);
        assert!(places.admit(bound, 0));
        assert!(!places.admit(bound + (1 << SLOT_BITS), 1001));
    }

    #[test]
    fn a_bound_session_takes_the_last_place_above_the_reserve_and_no_further() {
        let places = Places::new();
        let mut generation = 0;
        fill(&places, 1000, &mut generation);
        let room = COUNT - 1 - RESERVE - places.used();
        for _ in 0..room - 1 {
            generation += 1;
            let label = places.issue(generation).unwrap();
            places.charge(label, 1001);
        }
        let last = places.issue(2_000).unwrap();
        assert!(places.admit(last, 1002));
        let over = places.issue(2_001).unwrap();
        assert!(!places.admit(over, 1002));
        assert!(places.admit(over, 0));
    }

    #[test]
    fn a_change_of_user_moves_the_places_and_a_new_label_has_no_user() {
        let places = Places::new();
        let label = places.issue(1).unwrap();
        places.charge(label, 0);
        places.charge(label, 1000);
        assert_eq!(places.held_by(1000), 1);
        places.release(label);
        let next = places.issue(2).unwrap();
        assert_eq!(next & 511, label & 511);
        assert_eq!(places.held_by(1000), 0);
        assert_eq!(places.held_by(NO_USER), 1);
        places.charge(label, 1000);
        assert_eq!(places.held_by(1000), 0);
    }
}
