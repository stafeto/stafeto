// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The hash jobs of the worker thread (the layered file system, step C5 part B): the table of their
//! places, the order they run in, and how the thread shares its turns between them and the copies
//! up. The thread does one unit of work in a turn: a FREEZE commit goes first (the worker takes it
//! before anything), then units of copies; a hash job gets every fourth turn while copies wait and
//! every turn when none wait; among the hash jobs a seal goes ahead of a check, and each kind in
//! the order the jobs came. A full table is BUSY. A client that goes away cancels its check; a
//! seal after the commit of its layer always runs to its end.

use proto_layer::JOBS_MAX;

/// The places of the table.
pub const PLACES: usize = JOBS_MAX as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The seal of a frozen layer: MANIFEST, INODES and the root.
    Seal,
    /// The check of a sealed layer against its MANIFEST.
    Check,
    /// The removal of the files of a layer that goes (JOB_REMOVE).
    Remove,
    /// The merge of the MANIFESTs of the layers of a SQUASH into the list of its moves.
    Merge,
    /// The files `N.MANIFEST` and `N.INODES` of the layer a SQUASH made.
    Join,
}

/// The table is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Busy;

/// What the loop knows of a job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meta {
    pub kind: Kind,
    pub layer: u8,
    /// The order the jobs came in.
    pub seq: u64,
    /// The label of the session whose check this is (a seal and a check nobody asked for have
    /// none).
    pub owner: Option<u64>,
    /// The worker has taken the job.
    pub started: bool,
    /// The worker is told to stop: it ends the job at its next turn.
    pub cancelled: bool,
}

/// The loop's table of the jobs: a place for each, `PLACES` in all.
pub struct Table {
    slots: [Option<Meta>; PLACES],
    seq: u64,
}

impl Table {
    pub const fn new() -> Table {
        Table {
            slots: [None; PLACES],
            seq: 0,
        }
    }

    /// A place for a job; `Busy` when every place is taken.
    pub fn add(&mut self, kind: Kind, layer: u8, owner: Option<u64>) -> Result<usize, Busy> {
        let place = self.slots.iter().position(Option::is_none).ok_or(Busy)?;
        self.seq += 1;
        self.slots[place] = Some(Meta {
            kind,
            layer,
            seq: self.seq,
            owner,
            started: false,
            cancelled: false,
        });
        Ok(place)
    }

    pub fn get(&self, place: usize) -> Option<&Meta> {
        self.slots.get(place)?.as_ref()
    }

    pub fn get_mut(&mut self, place: usize) -> Option<&mut Meta> {
        self.slots.get_mut(place)?.as_mut()
    }

    pub fn free(&mut self, place: usize) {
        if let Some(s) = self.slots.get_mut(place) {
            *s = None;
        }
    }

    /// The jobs in the table.
    pub fn count(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    /// Whether a job of `kind` for `layer` is in the table.
    pub fn holds(&self, kind: Kind, layer: u8) -> bool {
        self.slots
            .iter()
            .flatten()
            .any(|m| m.kind == kind && m.layer == layer)
    }

    /// Whether a job of `kind` is in the table.
    pub fn holds_kind(&self, kind: Kind) -> bool {
        self.slots.iter().flatten().any(|m| m.kind == kind)
    }

    /// The place of the job in the table that the worker takes next, among the ones it has not
    /// taken.
    pub fn next_waiting(&self) -> Option<usize> {
        let order: [Option<(Kind, u64)>; PLACES] = core::array::from_fn(|i| {
            self.slots[i]
                .as_ref()
                .filter(|m| !m.started)
                .map(|m| (m.kind, m.seq))
        });
        pick(&order)
    }

    /// The session `owner` went away: each check it asked for is cancelled. The places of the
    /// checks the worker has not taken are free at once (the first of the pair), the others are
    /// told to stop (false) and their place is freed when the worker ends them. A seal is never
    /// cancelled.
    pub fn depart(&mut self, owner: u64, mut each: impl FnMut(usize, bool)) {
        for place in 0..PLACES {
            let Some(m) = self.slots[place] else {
                continue;
            };
            if m.kind != Kind::Check || m.owner != Some(owner) {
                continue;
            }
            if m.started {
                if let Some(m) = self.slots[place].as_mut() {
                    m.cancelled = true;
                }
                each(place, false);
            } else {
                self.slots[place] = None;
                each(place, true);
            }
        }
    }
}

impl Default for Table {
    fn default() -> Self {
        Table::new()
    }
}

/// The job to run next among the ones waiting: the first seal in the order they came, else the
/// first removal, else the first check.
pub fn pick(waiting: &[Option<(Kind, u64)>]) -> Option<usize> {
    let first = |kind: Kind| {
        waiting
            .iter()
            .enumerate()
            .filter_map(|(i, w)| w.filter(|&(k, _)| k == kind).map(|(_, seq)| (i, seq)))
            .min_by_key(|&(_, seq)| seq)
            .map(|(i, _)| i)
    };
    first(Kind::Seal)
        .or_else(|| first(Kind::Merge))
        .or_else(|| first(Kind::Join))
        .or_else(|| first(Kind::Remove))
        .or_else(|| first(Kind::Check))
}

/// What a turn of the copy thread is: a write of COMPOSITION goes first, then a unit of a copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn {
    Commit,
    Copy,
    /// Nothing waits.
    Idle,
}

/// The next turn of the copy thread. The hash jobs are the other thread's and have no place here:
/// a write of COMPOSITION that is ordered while the hasher has spent its budget waits for nothing
/// but the unit of copy the thread is in.
pub fn copy_turn(commit: bool, copies: bool) -> Turn {
    if commit {
        Turn::Commit
    } else if copies {
        Turn::Copy
    } else {
        Turn::Idle
    }
}

/// What a turn of the hasher is: the load of a layer at the start goes first (the loop waits for
/// it), then a unit of a hash job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashTurn {
    Load,
    Job,
    Idle,
}

pub fn hash_turn(load: bool, job: bool) -> HashTurn {
    if load {
        HashTurn::Load
    } else if job {
        HashTurn::Job
    } else {
        HashTurn::Idle
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_commit_goes_before_a_copy_and_waits_for_no_hash_job() {
        assert_eq!(copy_turn(true, true), Turn::Commit);
        assert_eq!(copy_turn(true, false), Turn::Commit);
        assert_eq!(copy_turn(false, true), Turn::Copy);
        assert_eq!(copy_turn(false, false), Turn::Idle);
        // The load of a layer goes before a hash job, and the hasher's queue has no say in the
        // copy thread's turn: a commit is ordered while a job of the hasher runs and the hasher
        // has spent its budget, and the copy thread's next turn is the commit.
        assert_eq!(hash_turn(true, true), HashTurn::Load);
        assert_eq!(hash_turn(false, true), HashTurn::Job);
        assert_eq!(hash_turn(false, false), HashTurn::Idle);
        let hasher_busy = hash_turn(false, true);
        assert_eq!(hasher_busy, HashTurn::Job);
        assert_eq!(copy_turn(true, true), Turn::Commit);
    }

    #[test]
    fn a_seal_goes_ahead_of_a_check_and_each_in_the_order_it_came() {
        let mut table = Table::new();
        let c1 = table.add(Kind::Check, 1, Some(7)).unwrap();
        let s1 = table.add(Kind::Seal, 2, None).unwrap();
        let c2 = table.add(Kind::Check, 3, None).unwrap();
        let s2 = table.add(Kind::Seal, 4, None).unwrap();
        assert_eq!(table.next_waiting(), Some(s1));
        table.get_mut(s1).unwrap().started = true;
        assert_eq!(table.next_waiting(), Some(s2));
        table.get_mut(s2).unwrap().started = true;
        assert_eq!(table.next_waiting(), Some(c1));
        table.get_mut(c1).unwrap().started = true;
        assert_eq!(table.next_waiting(), Some(c2));
    }

    #[test]
    fn the_ninth_job_is_busy_and_a_freed_place_is_taken_again() {
        let mut table = Table::new();
        for n in 0..8 {
            assert_eq!(table.add(Kind::Check, n, None), Ok(usize::from(n)));
        }
        assert_eq!(table.add(Kind::Seal, 9, None), Err(Busy));
        table.free(3);
        assert_eq!(table.add(Kind::Seal, 9, None), Ok(3));
        assert!(table.holds(Kind::Seal, 9));
        assert!(!table.holds(Kind::Seal, 3));
    }

    #[test]
    fn a_client_that_goes_cancels_its_check_and_never_a_seal() {
        let mut table = Table::new();
        let waiting = table.add(Kind::Check, 1, Some(7)).unwrap();
        let running = table.add(Kind::Check, 2, Some(7)).unwrap();
        let other = table.add(Kind::Check, 3, Some(8)).unwrap();
        let seal = table.add(Kind::Seal, 4, Some(7)).unwrap();
        table.get_mut(running).unwrap().started = true;
        table.get_mut(seal).unwrap().started = true;
        let mut seen = std::vec::Vec::new();
        table.depart(7, |place, freed| seen.push((place, freed)));
        assert_eq!(seen, [(waiting, true), (running, false)]);
        // The waiting check is gone, the running one is told to stop, the others stay.
        assert!(table.get(waiting).is_none());
        assert!(table.get(running).unwrap().cancelled);
        assert!(!table.get(other).unwrap().cancelled);
        assert!(!table.get(seal).unwrap().cancelled);
    }
}
