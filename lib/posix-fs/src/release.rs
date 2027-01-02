// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The releases under way: a description whose number or hold went, and whose service has not
//! answered the CLOSE yet (#1953). The record is written under the lock that takes the number and
//! goes with the answer. One thread sends a record at a time: its owner. A record with no owner
//! waits for the next call of any thread, and an exec sends every record of the threads it
//! stopped. A CLOSE that the kernel gave back as interrupted was not taken by the service, so it
//! may be sent again; an answered one may not, since its number may name another description.

use super::Target;
use entries::{Frame, nested};
use posix_fd::OwnerToken;

/// The places of the records: as many as the close records of the table.
pub const RELEASES: usize = posix_fd::JOBS_MAX;

#[derive(Clone, Copy, Debug)]
struct Record {
    target: Target,
    owner: Option<OwnerToken>,
    /// The frame of the call that sends it: a jump above it leaves the call.
    frame: Frame,
    generation: u64,
}

/// A record by its place and generation, as one word that is never 0.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReleaseToken(u64);
impl ReleaseToken {
    const SLOT: u64 = 0xff;
    pub fn raw(self) -> u64 {
        self.0
    }
    pub fn from_raw(raw: u64) -> Option<Self> {
        (raw != 0).then_some(Self(raw))
    }
    fn new(slot: usize, generation: u64) -> Self {
        Self(generation << 8 | (slot as u64 + 1))
    }
    fn slot(self) -> usize {
        ((self.0 & Self::SLOT) as usize).wrapping_sub(1)
    }
    fn generation(self) -> u64 {
        self.0 >> 8
    }
}

#[derive(Debug)]
pub struct Releases {
    records: [Option<Record>; RELEASES],
    generation: u64,
}

impl Default for Releases {
    fn default() -> Self {
        Self::new()
    }
}

impl Releases {
    pub const fn new() -> Self {
        Self {
            records: [None; RELEASES],
            generation: 0,
        }
    }

    /// Whether a record can begin. The caller asks before it takes a number or a hold, under the
    /// same lock: none is taken that could not be recorded.
    pub fn free(&self) -> bool {
        self.records.iter().any(Option::is_none)
    }

    /// The places with a record.
    pub fn taken(&self) -> usize {
        self.records.iter().flatten().count()
    }

    pub fn begin(
        &mut self,
        target: Target,
        owner: OwnerToken,
        frame: Frame,
    ) -> Option<ReleaseToken> {
        let slot = self.records.iter().position(Option::is_none)?;
        self.generation += 1;
        self.records[slot] = Some(Record {
            target,
            owner: Some(owner),
            frame,
            generation: self.generation,
        });
        Some(ReleaseToken::new(slot, self.generation))
    }

    fn record(&self, token: ReleaseToken) -> Option<&Record> {
        self.records
            .get(token.slot())?
            .as_ref()
            .filter(|record| record.generation == token.generation())
    }

    /// Whether the record is still there and `owner`'s to send.
    pub fn live(&self, token: ReleaseToken, owner: OwnerToken) -> bool {
        self.record(token)
            .is_some_and(|record| record.owner == Some(owner))
    }

    /// The answer came: the record goes, if it is still `owner`'s. False when someone else sent
    /// it, or it went with a fork.
    pub fn finish(&mut self, token: ReleaseToken, owner: OwnerToken) -> bool {
        let live = self.live(token, owner);
        if live {
            self.records[token.slot()] = None;
        }
        live
    }

    fn orphan_where(&mut self, mut left: impl FnMut(Frame) -> bool, owner: OwnerToken) -> usize {
        let mut count = 0;
        for record in self.records.iter_mut().flatten() {
            if record.owner == Some(owner) && left(record.frame) {
                record.owner = None;
                count += 1;
            }
        }
        count
    }

    /// The thread `owner` ended: its records have no owner. How many.
    pub fn orphan(&mut self, owner: OwnerToken) -> usize {
        self.orphan_where(|_| true, owner)
    }

    /// `owner` jumps to the frame `target`: the records of the calls it leaves have no owner.
    pub fn jump(&mut self, owner: OwnerToken, target: Frame) -> usize {
        self.orphan_where(|frame| nested(frame, target), owner)
    }

    fn take_where(
        &mut self,
        wanted: Option<OwnerToken>,
        owner: OwnerToken,
        frame: Frame,
    ) -> Option<(ReleaseToken, Target)> {
        let (slot, record) = self
            .records
            .iter_mut()
            .enumerate()
            .find_map(|(slot, record)| {
                let record = record.as_mut()?;
                (record.owner == wanted).then_some((slot, record))
            })?;
        record.owner = Some(owner);
        record.frame = frame;
        Some((ReleaseToken::new(slot, record.generation), record.target))
    }

    /// A record with no owner becomes `owner`'s, to send from `frame`.
    pub fn claim(&mut self, owner: OwnerToken, frame: Frame) -> Option<(ReleaseToken, Target)> {
        self.take_where(None, owner, frame)
    }

    /// A record of `owner` itself, of a call that a handler of it interrupted, or of the thread
    /// as it ends: no send of it is under way, and it goes from `frame`.
    pub fn own(&mut self, owner: OwnerToken, frame: Frame) -> Option<(ReleaseToken, Target)> {
        self.take_where(Some(owner), owner, frame)
    }

    /// Takes any record out, whatever its owner: for an exec or a fork, whose other threads
    /// are stopped outside every send. The flag says that it had no owner.
    pub fn take_any(&mut self) -> Option<(Target, bool)> {
        self.records
            .iter_mut()
            .find_map(Option::take)
            .map(|record| (record.target, record.owner.is_none()))
    }

    /// The child of a fork: the parent sends its records.
    pub fn clear(&mut self) {
        self.records = [None; RELEASES];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(value: u64) -> OwnerToken {
        OwnerToken::new(value).unwrap()
    }
    const DEEP: Frame = Frame::main(0x1000);
    const OUTER: Frame = Frame::main(0x2000);

    #[test]
    fn a_record_is_sent_once() {
        let mut releases = Releases::new();
        let token = releases.begin(Target::Pipe(7), owner(1), DEEP).unwrap();
        assert!(releases.live(token, owner(1)));
        assert_eq!(releases.take_any(), Some((Target::Pipe(7), false)));
        assert!(!releases.live(token, owner(1)));
        // The place is used again: the old token names nothing.
        let next = releases.begin(Target::Pipe(8), owner(1), DEEP).unwrap();
        assert!(!releases.finish(token, owner(1)));
        assert!(releases.finish(next, owner(1)));
        assert!(!releases.finish(next, owner(1)));
    }

    #[test]
    fn a_full_table_says_so_before_anything_is_taken() {
        let mut releases = Releases::new();
        for place in 0..RELEASES {
            assert!(releases.free());
            releases
                .begin(Target::Pipe(place as u32), owner(1), DEEP)
                .unwrap();
        }
        assert!(!releases.free());
        assert_eq!(releases.begin(Target::Pipe(99), owner(2), DEEP), None);
        releases.clear();
        assert!(releases.free());
    }

    #[test]
    fn a_jump_leaves_the_records_of_the_calls_it_leaves_to_any_thread() {
        let mut releases = Releases::new();
        let deep = releases.begin(Target::Pipe(1), owner(1), DEEP).unwrap();
        let other = releases.begin(Target::Pipe(2), owner(2), DEEP).unwrap();
        assert_eq!(releases.jump(owner(1), Frame::main(0x800)), 0);
        assert_eq!(releases.claim(owner(3), OUTER), None);
        assert_eq!(releases.jump(owner(1), OUTER), 1);
        assert!(!releases.live(deep, owner(1)));
        let (token, target) = releases.claim(owner(3), OUTER).unwrap();
        assert_eq!((token, target), (deep, Target::Pipe(1)));
        assert_eq!(releases.claim(owner(4), OUTER), None);
        assert!(releases.live(other, owner(2)));
        assert_eq!(releases.orphan(owner(2)), 1);
        assert_eq!(releases.own(owner(3), DEEP), Some((deep, Target::Pipe(1))));
    }

    #[test]
    fn a_stopper_finds_a_place_among_the_records_of_stopped_threads() {
        let mut releases = Releases::new();
        for place in 0..RELEASES {
            releases
                .begin(Target::Pipe(place as u32), owner(place as u64 + 1), DEEP)
                .unwrap();
        }
        // Each record has an owner that cannot run: none to claim, none of its own.
        assert_eq!(releases.claim(owner(99), OUTER), None);
        assert_eq!(releases.own(owner(99), OUTER), None);
        assert_eq!(releases.take_any(), Some((Target::Pipe(0), false)));
        assert!(releases.free());
        assert_eq!(releases.orphan(owner(2)), 1);
        assert_eq!(releases.take_any(), Some((Target::Pipe(1), true)));
    }
}
