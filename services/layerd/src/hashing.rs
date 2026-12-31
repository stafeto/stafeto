// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the loop decides about the hash jobs (the layered file system, step C5 part B): which
//! frozen layer is sealed next, how a result of the worker turns into a COMPOSITION to write, the
//! run of a CHECK for a client or for the service itself, and the lines the service prints. The
//! worker does the hashing (`seal`, `check`); the loop never hashes.
//!
//! A seal ends with a root and the bytes of the layer; the loop then writes a COMPOSITION in which
//! the layer is sealed, under the lock of the changes, one write at a time through the worker (the
//! one commit place). The chain id comes from the chain of the parent layer, which is sealed
//! before: the seals go in the order of the composition. The thread that writes the COMPOSITION
//! works the chain id out (`commit::run`), since it is a SHA-256 of 143 bytes in software.

use crate::commit::{Ended, Kind as Write, Order};
use crate::composition::{Layer, State as LayerState};
use crate::manifest::PATH_MAX;
use crate::names::{Core, State};
use crate::turns::{Busy, Kind, Table};
use crate::volume::{Lower, Volume};
use proto_layer as l;

/// The place of the commits that are not a FREEZE in the lock of the changes.
pub const COMMIT_LOCK: u8 = crate::jobs::JOBS as u8 + 2;

/// How often the check of the service gives way to a seal at one layer. A check that gave way
/// begins its layer again at its first file, so FREEZEs that come closer together than the check of
/// a layer takes would leave that layer unchecked for ever. Past this count the check ends its
/// layer, and the seal waits for the rest of it: at most the check of one layer (about 10 s for the
/// layer of the measurement of #846, in proportion to the size of the layer).
pub const SEAL_YIELDS_MAX: u8 = 3;

/// A job for the worker: the place in the table of the loop, the kind, the layer and, for a check,
/// the root the MANIFEST must have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobOrder {
    pub place: usize,
    pub kind: Kind,
    pub layer: u8,
    pub root: [u8; 32],
    pub seq: u64,
    /// For a check: the roots of the layers from the bottom of the main stack to this one (the last
    /// is `root`), and the chain id COMPOSITION holds for the layer; the worker works the chain id
    /// out again from the roots.
    pub roots: [[u8; 32]; l::LAYERS_MAX],
    pub roots_n: u8,
    pub chain: Option<[u8; 32]>,
    /// For a merge: the layers of the range, bottom first.
    pub layers: [u8; l::LAYERS_MAX],
    pub layers_n: u8,
}

/// What a job ended with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobResult {
    Sealed {
        root: [u8; 32],
        bytes: u64,
    },
    Clean {
        files: u64,
    },
    /// The files of a removed layer are gone (the count of the names removed).
    Removed {
        files: u64,
    },
    /// The list of the moves of a SQUASH is whole in `work/qtmp` (the lines it holds).
    Merged {
        lines: u64,
    },
    /// The files of the layer a SQUASH made are in place.
    Joined {
        root: [u8; 32],
        bytes: u64,
        lines: u64,
    },
    /// A difference: the path is in `JobEnded::path`.
    Bad,
    /// The job failed with this code of `proto_layer`.
    Failed(u32),
    /// The job was stopped before its end.
    Cancelled,
}

#[derive(Clone, Copy)]
pub struct JobEnded {
    pub place: usize,
    pub kind: Kind,
    pub layer: u8,
    /// The order number of the job the place held (a place may be used again).
    pub seq: u64,
    pub result: JobResult,
    pub path: [u8; PATH_MAX],
    pub path_len: usize,
}

/// A line the service prints about a job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// A seal failed with this code: the layer stays unsealed.
    SealFailed(u8, u32),
    Sealed(u8),
    /// A check found a difference in the layer.
    Damaged(u8),
    Clean(u8, u64),
    CheckFailed(u8, u32),
    /// The manifest of the layer does not match: the root is raised to the new live layer.
    Raised(u8, u8),
    /// The layer was removed (its files and its line).
    Removed(u8),
    /// The removal of a layer failed with this code: it stays `removing` in this instance.
    RemoveFailed(u8, u32),
    /// A SQUASH ended: the layer it made, or the code of its failure.
    Squashed(Result<u8, u32>),
    /// The check of the service gave way to the cause named (an order or a seal) at the layer.
    CheckGaveWay(&'static str, u8),
    /// A line of the pile the probe puts in the queue (`probe-line-pile`).
    #[cfg(feature = "probe-line-pile")]
    Piled(u8),
}

/// The run of a CHECK: the layers it goes through one after the other, and how far it is.
pub struct CheckRun {
    /// The session that asked (None for the check the service queues itself).
    pub owner: Option<u64>,
    layers: [u8; l::LAYERS_MAX],
    count: usize,
    next: usize,
    /// The job of the layer being checked.
    place: Option<usize>,
    pub checked: u32,
    pub files: u64,
    /// The layer and the path of the first difference.
    pub bad: Option<(u8, usize, [u8; PATH_MAX])>,
    pub failed: Option<u32>,
    pub finished: bool,
}

/// What a finished CHECK gives the client.
pub struct CheckDone {
    pub checked: u32,
    pub files: u64,
    pub bad: Option<(u8, usize, [u8; PATH_MAX])>,
    pub failed: Option<u32>,
}

const RESULTS: usize = l::LAYERS_MAX + 1;
const EVENTS: usize = 16;

pub struct Hashing {
    pub jobs: Table,
    /// The seals that ended and wait for their COMPOSITION: the layer, the root and the bytes.
    results: [Option<(u8, [u8; 32], u64)>; RESULTS],
    /// The flags `damaged` to write: the layer and the new value.
    flags: [Option<(u8, bool)>; RESULTS],
    /// The layers whose seal failed in this instance (a bit for each number).
    no_retry: u128,
    /// The code of the failed seal of each layer (a number of the layer is the index).
    seal_codes: [u32; 100],
    /// The list `q<N>` of the SQUASH that ended, taken away by the next removal job.
    pub q_gone: Option<u8>,
    /// The layers whose seal a REMOVE asks to stop (the loop tells the hasher).
    pub seal_cancel: u128,
    /// A commit of the loop is at the worker.
    pub committing: bool,
    in_flight: Option<Write>,
    /// The write in flight came back WALKING from the data service and is sent again: the changes
    /// answer WALKING meanwhile, the reads go on (`Core::write_walking`).
    pub walking_write: bool,
    /// The walk of the data service holds a write of COMPOSITION from the first answer WALKING until a
    /// write ends otherwise (`walking_write` goes down in between, each time the write is sent
    /// again): what the programs that wait for the end of the walk look at.
    pub walk_on: bool,
    /// When the write that came back WALKING is sent again (ticks of the loop's clock).
    pub walk_write_at: u64,
    pub check: Option<CheckRun>,
    /// The layer at which the check of the service last gave way to a seal, and how often in a row
    /// (`SEAL_YIELDS_MAX`).
    seal_yields: (u8, u8),
    /// The root was raised at the start (STATUS_DEGRADED).
    pub degraded: bool,
    /// The layer whose manifest did not match, to raise the root over.
    pub raise: Option<u8>,
    events: [Option<Event>; EVENTS],
    /// The code of a write of the flag `damaged` that failed, told to the check that asked for it.
    flag_error: Option<u32>,
    /// The end of the block of file numbers a change job asked for (`Write::Ino`), and the code of
    /// the write when it failed (told to the change that asks again).
    pub ino_wanted: Option<u64>,
    /// Changes run: the write of the counter waits for a step with none (its calls to the data file
    /// service would meet the steps of the changes).
    pub ino_hold: bool,
    pub ino_error: Option<u32>,
    /// The layers whose files are gone and whose line waits to be dropped (`Write::Dropped`).
    dropped: [Option<u8>; RESULTS],
    /// The layers whose removal failed in this instance (a bit for each number).
    pub(crate) remove_failed: u128,
}

impl Hashing {
    pub const fn new() -> Hashing {
        Hashing {
            jobs: Table::new(),
            results: [None; RESULTS],
            flags: [None; RESULTS],
            no_retry: 0,
            seal_codes: [0; 100],
            q_gone: None,
            seal_cancel: 0,
            committing: false,
            in_flight: None,
            walking_write: false,
            walk_on: false,
            walk_write_at: 0,
            check: None,
            seal_yields: (0, 0),
            degraded: false,
            raise: None,
            events: [None; EVENTS],
            flag_error: None,
            ino_wanted: None,
            ino_hold: false,
            ino_error: None,
            dropped: [None; RESULTS],
            remove_failed: 0,
        }
    }

    pub(crate) fn event(&mut self, e: Event) {
        if let Some(slot) = self.events.iter_mut().find(|s| s.is_none()) {
            *slot = Some(e);
        }
    }

    /// The next line to print.
    pub fn pop_event(&mut self) -> Option<Event> {
        let at = self.events.iter().position(Option::is_some)?;
        let e = self.events[at].take();
        self.events.copy_within(at + 1.., at);
        self.events[EVENTS - 1] = None;
        e
    }

    /// Whether a line waits for its step.
    pub fn has_event(&self) -> bool {
        self.events.iter().any(Option::is_some)
    }

    /// Fills the queue of lines behind the first one that waits, so that the
    /// probe of the steps sees what a pile of lines costs.
    #[cfg(feature = "probe-line-pile")]
    pub fn pile_events(&mut self) {
        let mut n = 0;
        for slot in self.events.iter_mut().filter(|s| s.is_none()) {
            n += 1;
            *slot = Some(Event::Piled(n));
        }
    }

    pub fn push_event(&mut self, e: Event) {
        self.event(e);
    }

    /// Whether the seal of `layer` ended and its COMPOSITION is not written yet.
    pub fn seal_pending(&self, layer: u8) -> bool {
        self.results.iter().flatten().any(|r| r.0 == layer)
    }

    /// Whether the seal of `layer` failed in this instance.
    pub fn seal_failed(&self, layer: u8) -> bool {
        self.no_retry >> layer & 1 != 0
    }
}

/// What a wait for the seal of a layer finds (`sealwait`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealState {
    /// The layer is sealed: its record.
    Ready(l::Sealed),
    /// Frozen, and its seal is queued or runs.
    Wait,
    /// The seal failed in this instance (or a layer below it will not be sealed): the code.
    Failed(u32),
    /// No such layer (removed before its seal).
    NotFound,
    /// The live layer.
    NotFrozen,
}

/// Whether a check of all the layers that the service queues itself may go now. `base` is when it
/// was due (the READY for the first, the last check and a day for the next ones, all in
/// nanoseconds); it waits for a quiet moment (no request for `quiet`) and goes at once when it is
/// `late` past due.
pub fn check_may_go(now: u64, base: u64, last_request: u64, quiet: u64, late: u64) -> bool {
    now >= base && (now.saturating_sub(last_request) >= quiet || now.saturating_sub(base) >= late)
}

impl Default for Hashing {
    fn default() -> Self {
        Hashing::new()
    }
}

impl CheckRun {
    fn new(owner: Option<u64>, layers: &[u8]) -> CheckRun {
        let mut run = CheckRun {
            owner,
            layers: [0; l::LAYERS_MAX],
            count: layers.len(),
            next: 0,
            place: None,
            checked: 0,
            files: 0,
            bad: None,
            failed: None,
            finished: layers.is_empty(),
        };
        run.layers[..layers.len()].copy_from_slice(layers);
        run
    }
}

impl<V: Volume, L: Lower> Core<'_, V, L> {
    pub(crate) fn serving(&self) -> bool {
        self.state == State::Ready
    }

    /// The layer a seal can start for: frozen, unsealed, with no job and no result waiting and no
    /// failure in this instance, and with a parent that is sealed or on its way.
    fn seal_candidate(&self) -> Option<u8> {
        let c = &self.composition;
        c.layers().iter().find_map(|x| {
            let n = x.number;
            let wanted = matches!(x.state, LayerState::Frozen | LayerState::Deferred)
                && !x.sealed
                && !self.hash.jobs.holds(Kind::Seal, n)
                && !self.hash.seal_pending(n)
                && !self.hash.seal_failed(n);
            let parent_ok = x.parent.is_none_or(|p| {
                c.layer(p).is_some_and(|q| {
                    q.sealed || self.hash.jobs.holds(Kind::Seal, p) || self.hash.seal_pending(p)
                })
            });
            (wanted && parent_ok).then_some(n)
        })
    }

    /// A seal to queue: the next unsealed frozen layer, in the order of the composition. The place
    /// is taken in the table; the order goes to the worker.
    pub fn seal_wanted(&mut self) -> Option<JobOrder> {
        if !self.serving() {
            return None;
        }
        let layer = self.seal_candidate()?;
        let place = self.hash.jobs.add(Kind::Seal, layer, None).ok()?;
        let seq = self.hash.jobs.get(place)?.seq;
        Some(JobOrder {
            place,
            kind: Kind::Seal,
            layer,
            root: [0; 32],
            seq,
            roots: [[0; 32]; l::LAYERS_MAX],
            roots_n: 0,
            chain: None,
            layers: [0; l::LAYERS_MAX],
            layers_n: 0,
        })
    }

    /// A removal to queue: the next layer in the state `removing` that has no job, no failure in
    /// this instance and no write of its line waiting. The place is taken in the table; the order
    /// goes to the hasher.
    pub fn remove_wanted(&mut self) -> Option<JobOrder> {
        if !self.serving() {
            return None;
        }
        // A layer goes after the layers that stand on it: a line is written only after its
        // children's lines are gone, so that every COMPOSITION on the volume parses (a parent line
        // comes first).
        let layers = self.composition.layers();
        let layer = layers.iter().find_map(|x| {
            (x.state == LayerState::Removing
                && !layers.iter().any(|y| y.parent == Some(x.number))
                && !self.hash.jobs.holds(Kind::Remove, x.number)
                && self.hash.remove_failed >> x.number & 1 == 0
                && !self.hash.dropped.contains(&Some(x.number)))
            .then_some(x.number)
        })?;
        let place = self.hash.jobs.add(Kind::Remove, layer, None).ok()?;
        let seq = self.hash.jobs.get(place)?.seq;
        let mut layers = [0; l::LAYERS_MAX];
        let mut layers_n = 0;
        if let Some(n) = self.hash.q_gone.take() {
            layers[0] = n;
            layers_n = 1;
        }
        Some(JobOrder {
            place,
            kind: Kind::Remove,
            layer,
            root: [0; 32],
            seq,
            roots: [[0; 32]; l::LAYERS_MAX],
            roots_n: 0,
            chain: None,
            layers,
            layers_n,
        })
    }

    /// The layer is not sealed again by this instance (its seal was stopped).
    pub fn no_retry_layer_of(&mut self, layer: u8) {
        self.hash.no_retry |= 1u128 << layer;
    }

    /// The worker ended a job.
    pub fn job_ended(&mut self, e: &JobEnded) {
        let mine = self
            .hash
            .jobs
            .get(e.place)
            .is_some_and(|m| m.kind == e.kind);
        if !mine {
            return;
        }
        self.hash.jobs.free(e.place);
        match (e.kind, e.result) {
            (Kind::Seal, JobResult::Sealed { root, bytes }) => {
                if let Some(slot) = self.hash.results.iter_mut().find(|s| s.is_none()) {
                    *slot = Some((e.layer, root, bytes));
                }
            }
            (Kind::Seal, JobResult::Failed(code)) => {
                self.hash.no_retry |= 1u128 << e.layer;
                if let Some(slot) = self.hash.seal_codes.get_mut(usize::from(e.layer)) {
                    *slot = code;
                }
                self.hash.event(Event::SealFailed(e.layer, code));
            }
            (Kind::Seal, _) => {
                self.hash.no_retry |= 1u128 << e.layer;
            }
            (Kind::Check, _) => self.check_ended(e),
            (Kind::Remove, JobResult::Removed { .. }) => {
                if let Some(slot) = self.hash.dropped.iter_mut().find(|s| s.is_none()) {
                    *slot = Some(e.layer);
                }
            }
            (Kind::Remove, JobResult::Failed(code)) => {
                self.hash.remove_failed |= 1u128 << e.layer;
                self.hash.event(Event::RemoveFailed(e.layer, code));
            }
            (Kind::Remove, _) => {
                self.hash.remove_failed |= 1u128 << e.layer;
            }
            (Kind::Merge | Kind::Join, result) => self.squash_job_ended(e.kind, result),
        }
    }

    /// Whether the chain id of `layer` can be worked out: it has no parent, or its parent has one.
    fn chain_ready(&self, layer: &Layer) -> bool {
        layer.parent.is_none_or(|p| {
            self.composition
                .layer(p)
                .is_some_and(|parent| parent.chain.is_some())
        })
    }

    /// What the seal of the layer `n` is now.
    pub fn seal_state(&self, n: u8) -> SealState {
        let Some(x) = self.composition.layer(n) else {
            return SealState::NotFound;
        };
        match x.state {
            LayerState::Live => return SealState::NotFrozen,
            LayerState::Removing => return SealState::NotFound,
            _ => {}
        }
        if x.sealed
            && let Some((root, chain)) = x.root.zip(x.chain)
        {
            return SealState::Ready(l::Sealed {
                number: u32::from(n),
                root,
                chain,
            });
        }
        if self.seal_hopeless(n) {
            let code = self
                .hash
                .seal_codes
                .get(usize::from(n))
                .copied()
                .unwrap_or(0);
            return SealState::Failed(if code == 0 { l::IO } else { code });
        }
        SealState::Wait
    }

    /// `seal_state` of the layer a selector names.
    pub fn seal_state_of(&self, selector: &l::Selector) -> SealState {
        match self.layer_named(selector) {
            Some(n) => self.seal_state(n),
            None => SealState::NotFound,
        }
    }

    /// Whether a frozen layer between the two a SQUASH names is in its seal: the order waits for it.
    pub fn seal_pending_in(&self, from: &l::Selector, to: &l::Selector) -> bool {
        if cfg!(feature = "break-layerd-rollback-unsealed") {
            return false;
        }
        let (Some(a), Some(b)) = (self.layer_named(from), self.layer_named(to)) else {
            return false;
        };
        let (low, high) = (a.min(b), a.max(b));
        self.composition.layers().iter().any(|x| {
            (low..=high).contains(&x.number) && matches!(self.seal_state(x.number), SealState::Wait)
        })
    }

    /// Whether the layer a selector names is frozen and in its seal (queued or running): an order that
    /// names it waits in the queue for the seal, and is refused only when no seal will come.
    pub fn seal_pending_for(&self, selector: &l::Selector) -> bool {
        !cfg!(feature = "break-layerd-rollback-unsealed")
            && matches!(self.seal_state_of(selector), SealState::Wait)
    }

    /// The `Frozen` record of a freeze that ended with the layers `frozen` and `live`: the layer's
    /// root and chain id when it is sealed, zero when it is not (FREEZE answers at the commit).
    pub fn freeze_record(&self, (frozen, live): (u8, u8)) -> l::Frozen {
        let layer = self.composition.layer(frozen);
        let (root, chain) = layer
            .and_then(|x| x.root.zip(x.chain))
            .unwrap_or(([0; l::DIGEST_LEN], [0; l::DIGEST_LEN]));
        l::Frozen {
            sealed: l::Sealed {
                number: u32::from(frozen),
                root,
                chain,
            },
            live: u32::from(live),
        }
    }

    /// The layer will not be sealed in this instance: its seal failed, or a layer below it that
    /// has to be sealed first will not be.
    pub fn seal_hopeless(&self, n: u8) -> bool {
        let Some(x) = self.composition.layer(n) else {
            return false;
        };
        if x.sealed {
            return false;
        }
        if self.hash.seal_failed(n) {
            return true;
        }
        match x.parent {
            Some(p) => {
                self.composition.layer(p).is_some_and(|q| !q.sealed)
                    && !self.hash.jobs.holds(Kind::Seal, p)
                    && !self.hash.seal_pending(p)
                    && (self.hash.seal_failed(p) || self.seal_hopeless(p))
            }
            None => false,
        }
    }

    /// The next write of COMPOSITION the loop wants, with the lock of the changes taken: the raise
    /// of the root, a seal, a flag. None while a commit is at the worker, the lock is held, or
    /// nothing is to be written. The order goes to the worker's commit place, and `write_done` ends
    /// it.
    pub fn write_wanted(&mut self) -> Option<Order> {
        let kind = self.write_kind()?;
        Some(Order {
            composition: self.composition,
            kind,
        })
    }

    /// `write_wanted` without the copy of the composition, which the caller gives the worker from
    /// `Core::composition` (`worker::publish_commit`).
    pub fn write_kind(&mut self) -> Option<Write> {
        if self.hash.committing {
            return None;
        }
        let kind = self.next_write()?;
        if !self.work.lock(COMMIT_LOCK) {
            return None;
        }
        self.hash.committing = true;
        self.hash.in_flight = Some(kind);
        Some(kind)
    }

    fn next_write(&mut self) -> Option<Write> {
        if let Some(layer) = self.hash.raise {
            return Some(Write::Raise { layer });
        }
        if !self.serving() {
            return None;
        }
        if let Some(limit) = self.hash.ino_wanted
            && !self.hash.ino_hold
        {
            return Some(Write::Ino { limit });
        }
        if let Some(layer) = self.hash.dropped.iter().flatten().next() {
            return Some(Write::Dropped { layer: *layer });
        }
        if let Some(w) = self.squash_write() {
            return Some(w);
        }
        for i in 0..self.hash.results.len() {
            let Some((layer, root, bytes)) = self.hash.results[i] else {
                continue;
            };
            let Some(x) = self.composition.layer(layer).copied() else {
                self.hash.results[i] = None;
                continue;
            };
            // A layer whose parent is not sealed waits: it cannot have its chain id yet.
            if !self.chain_ready(&x) {
                continue;
            }
            return Some(Write::Seal { layer, root, bytes });
        }
        self.hash
            .flags
            .iter()
            .flatten()
            .next()
            .map(|&(layer, damaged)| Write::Damaged { layer, damaged })
    }

    /// The worker ended the commit: the composition it wrote is the loop's now, and the lock goes.
    /// What was written, or the code of the failure.
    pub fn write_done(&mut self, ended: &Ended) -> Result<Write, u32> {
        self.work.unlock(COMMIT_LOCK);
        self.hash.committing = false;
        self.hash.walking_write = false;
        self.hash.walk_on = false;
        let kind = self.hash.in_flight.take();
        let Some(kind) = kind else {
            return Err(l::INVALID);
        };
        if ended.code != 0 {
            // A seal that could not be written stays unsealed in this instance.
            if let Write::Seal { layer, .. } = kind {
                self.hash.no_retry |= 1u128 << layer;
                self.hash.event(Event::SealFailed(layer, ended.code));
                for r in self.hash.results.iter_mut() {
                    if r.is_some_and(|x| x.0 == layer) {
                        *r = None;
                    }
                }
            }
            if let Write::Damaged { layer, .. } = kind {
                self.hash.flag_error = Some(ended.code);
                for f in self.hash.flags.iter_mut() {
                    if f.is_some_and(|x| x.0 == layer) {
                        *f = None;
                    }
                }
            }
            if let Write::Ino { .. } = kind {
                self.hash.ino_wanted = None;
                self.hash.ino_error = Some(ended.code);
            }
            if matches!(kind, Write::SquashBegin { .. } | Write::SquashEnd { .. }) {
                self.squash_written(&kind, ended.code);
            }
            if let Write::Dropped { layer } = kind {
                // The line stays `removing`: a start goes on with it.
                self.hash.remove_failed |= 1u128 << layer;
                for r in self.hash.dropped.iter_mut() {
                    if *r == Some(layer) {
                        *r = None;
                    }
                }
            }
            if let Write::Raise { .. } = kind {
                self.hash.raise = None;
                self.raising = false;
                self.state = State::Failed(ended.code);
            }
            return Err(ended.code);
        }
        self.composition = ended.composition;
        match kind {
            Write::Seal { layer, .. } => {
                for r in self.hash.results.iter_mut() {
                    if r.is_some_and(|x| x.0 == layer) {
                        *r = None;
                    }
                }
                self.hash.event(Event::Sealed(layer));
            }
            Write::Damaged { layer, .. } => {
                for f in self.hash.flags.iter_mut() {
                    if f.is_some_and(|x| x.0 == layer) {
                        *f = None;
                    }
                }
            }
            Write::Ino { limit } => {
                self.hash.ino_wanted = None;
                self.writes.ino_limit = limit;
            }
            Write::SquashBegin { .. } | Write::SquashEnd { .. } => {
                self.squash_written(&kind, 0);
            }
            Write::Dropped { layer } => {
                for r in self.hash.dropped.iter_mut() {
                    if *r == Some(layer) {
                        *r = None;
                    }
                }
                // A seal that failed for lack of room is tried again: a removal made some.
                self.hash.no_retry = 0;
                self.hash.event(Event::Removed(layer));
            }
            Write::Raise { layer } => {
                self.hash.raise = None;
                self.hash.degraded = true;
                let live = self.composition.live().number;
                self.hash.event(Event::Raised(layer, live));
                // The build starts again over the new stack.
                self.restart_build();
            }
            _ => {}
        }
        Ok(kind)
    }

    /// Queues the flag `damaged` of a layer when a check says it differs from what the composition
    /// has.
    fn flag(&mut self, layer: u8, damaged: bool) {
        let now = self.composition.layer(layer).is_some_and(|x| x.damaged);
        if now == damaged {
            return;
        }
        let slots = &mut self.hash.flags;
        if let Some(slot) = slots.iter_mut().flatten().find(|s| s.0 == layer) {
            slot.1 = damaged;
        } else if let Some(slot) = slots.iter_mut().find(|s| s.is_none()) {
            *slot = Some((layer, damaged));
        }
    }

    // ------------------------------------------------------------------ CHECK

    /// A CHECK for `selector` (a layer by number, by chain id, or all), for the session `owner` or
    /// for the service (None). A check the service queued itself gives way to one a session asks
    /// for. The layers are the sealed frozen ones; the code of the refusal otherwise.
    pub fn check_begin(&mut self, selector: &l::Selector, owner: Option<u64>) -> Result<(), u32> {
        if !self.serving() {
            return Err(l::STARTING);
        }
        // The layers of a SQUASH change under a check.
        if self.squash.phase != crate::ops::SqPhase::Idle {
            return Err(l::BUSY);
        }
        if self.hash.check.as_ref().is_some_and(|r| r.owner.is_some()) {
            return Err(l::BUSY);
        }
        // A full table (eight jobs wait or run) is BUSY for a session's check.
        if owner.is_some() && self.jobs_busy().is_err() {
            return Err(l::BUSY);
        }
        let mut layers = [0u8; l::LAYERS_MAX];
        let mut count = 0;
        match selector {
            l::Selector::All => {
                // The check of the service that gave way goes on at the layer it had not finished
                // (the layers before it were checked); a layer that is gone starts it from the first.
                let resume = if owner.is_none() {
                    self.check_resume.take()
                } else {
                    self.check_resume = None;
                    None
                };
                let mut started = resume.is_none();
                for x in self.composition.layers() {
                    if x.state == LayerState::Frozen && x.sealed && count < layers.len() {
                        if Some(x.number) == resume {
                            started = true;
                        }
                        if started {
                            layers[count] = x.number;
                            count += 1;
                        }
                    }
                }
                if count == 0 && resume.is_some() {
                    for x in self.composition.layers() {
                        if x.state == LayerState::Frozen && x.sealed && count < layers.len() {
                            layers[count] = x.number;
                            count += 1;
                        }
                    }
                }
            }
            l::Selector::Live => return Err(l::NOT_FROZEN),
            sel => {
                let found = self.composition.layers().iter().find(|x| match sel {
                    l::Selector::Number(n) => u32::from(x.number) == *n,
                    l::Selector::Chain(id) => x.chain.as_ref() == Some(id),
                    _ => false,
                });
                let Some(x) = found else {
                    return Err(l::NOT_FOUND);
                };
                if x.state == LayerState::Live {
                    return Err(l::NOT_FROZEN);
                }
                if !x.sealed {
                    return Err(l::UNSEALED);
                }
                layers[0] = x.number;
                count = 1;
            }
        }
        // The run that replaces the service's own cancels the job of that one.
        if let Some(old) = self.hash.check.take()
            && let Some(place) = old.place
            && let Some(m) = self.hash.jobs.get_mut(place)
        {
            m.cancelled = true;
        }
        self.hash.check = Some(CheckRun::new(owner, &layers[..count]));
        Ok(())
    }

    /// Whether a check is in work: a run of a session or of the service, or a job of a check at the
    /// hasher (a stopped run may leave its job there until the hasher lets it go).
    pub fn check_in_work(&self) -> bool {
        self.hash.check.is_some() || self.hash.jobs.holds_kind(Kind::Check)
    }

    /// The service's own check of all the layers gives way to a queued order of an operator: its job
    /// at the hasher is marked cancelled (the loop tells the hasher, as it does for the check of a
    /// session that replaces it), the run ends, and the layer it had not finished is kept for the next
    /// one. A check a session asked for does not give way. The layer the check stopped at, None when
    /// there was no check of the service to stop.
    pub fn check_yield(&mut self) -> Option<u8> {
        if cfg!(feature = "break-layerd-own-check-holds") {
            return None;
        }
        let run = self.hash.check.as_ref()?;
        if run.owner.is_some() || run.finished {
            return None;
        }
        let layer = run
            .layers
            .get(run.next)
            .copied()
            .filter(|_| run.next < run.count);
        let place = run.place;
        self.hash.check = None;
        if let Some(place) = place
            && let Some(m) = self.hash.jobs.get_mut(place)
        {
            m.cancelled = true;
        }
        self.check_resume = layer;
        layer
    }

    /// The service's own check gives way to the queued order at the head, as `check_yield` answers.
    /// A FREEZE needs no check stopped and stops none: a program that writes queues FREEZE after
    /// FREEZE, and a check that began its layer again for each would never end it. The seal of the
    /// layer the FREEZE makes has its own counted way ahead (`check_yield_to_seal`).
    /// (`break-layerd-freeze-stops-check`: a queued FREEZE stops it as the other orders do.)
    pub fn check_yield_to_order(&mut self, order: &crate::queue::Order) -> Option<u8> {
        if matches!(order, crate::queue::Order::Freeze { .. })
            && !cfg!(feature = "break-layerd-freeze-stops-check")
        {
            return None;
        }
        self.check_yield()
    }

    /// The service's own check gives way to a seal that waits behind it: the seals go ahead of the
    /// checks in the order of the hasher (`turns::pick`), and a check job the hasher has taken keeps
    /// its turn to the end of its layer. A client waits for the seal after a FREEZE (SEALED). The
    /// layer the check stopped at, as `check_yield` answers; None past `SEAL_YIELDS_MAX` at one
    /// layer (`break-layerd-check-yields-for-ever` has no count).
    pub fn check_yield_to_seal(&mut self) -> Option<u8> {
        if cfg!(feature = "break-layerd-seal-behind-check")
            || !self.hash.jobs.holds_kind(Kind::Seal)
        {
            return None;
        }
        let run = self.hash.check.as_ref()?;
        if run.owner.is_some() || !self.hash.jobs.get(run.place?)?.started {
            return None;
        }
        let layer = *run.layers[..run.count].get(run.next)?;
        let (at, times) = self.hash.seal_yields;
        let times = if at == layer { times } else { 0 };
        if times >= SEAL_YIELDS_MAX && !cfg!(feature = "break-layerd-check-yields-for-ever") {
            return None;
        }
        let gave = self.check_yield()?;
        self.hash.seal_yields = (gave, times.saturating_add(1));
        Some(gave)
    }

    /// The place of a job of the service's own check that the hasher has not been seen to take while
    /// a seal waits: the hasher may have looked at the table before the seal came, and would take the
    /// check. The loop takes the order back (`check_unqueued`).
    pub fn check_ordered_behind_seal(&self) -> Option<usize> {
        if cfg!(feature = "break-layerd-seal-behind-check")
            || !self.hash.jobs.holds_kind(Kind::Seal)
        {
            return None;
        }
        let run = self.hash.check.as_ref()?;
        let place = run.place?;
        (run.owner.is_none() && !self.hash.jobs.get(place)?.started).then_some(place)
    }

    /// The loop took the order of the check's job in `place` back from the hasher: the run stays,
    /// and the job is queued again after the seals (`check_wanted`).
    pub fn check_unqueued(&mut self, place: usize) {
        if let Some(run) = self.hash.check.as_mut()
            && run.place == Some(place)
        {
            run.place = None;
            self.hash.jobs.free(place);
        }
    }

    /// The start of a CHECK a session asked for. Its key comes first: a CHECK the session gets no
    /// key for (BUSY) leaves the check of the service as it is. The code of a refusal of the check
    /// comes with the key, which goes back. (`break-layerd-check-before-key` starts the check
    /// first.)
    pub fn check_for_session(
        &mut self,
        selector: &l::Selector,
        label: u64,
        key: impl FnOnce() -> Result<u64, u32>,
    ) -> Result<u64, (u32, Option<u64>)> {
        if cfg!(feature = "break-layerd-check-before-key") {
            self.check_begin(selector, Some(label))
                .map_err(|code| (code, None))?;
            return key().map_err(|code| (code, None));
        }
        let key = key().map_err(|code| (code, None))?;
        self.check_begin(selector, Some(label))
            .map_err(|code| (code, Some(key)))?;
        Ok(key)
    }

    /// The next layer of the run to queue, when the one before it has ended.
    pub fn check_wanted(&mut self) -> Option<JobOrder> {
        if !self.serving() {
            return None;
        }
        let run = self.hash.check.as_mut()?;
        if run.finished || run.place.is_some() || run.next >= run.count {
            return None;
        }
        let layer = run.layers[run.next];
        let owner = run.owner;
        // The check of the service is not queued while a seal is in the table: it would stand behind
        // it anyway, and a hasher that looked before the seal came could take it.
        if owner.is_none() && self.hash.jobs.holds_kind(Kind::Seal) {
            return None;
        }
        let root = self.composition.layer(layer)?.root?;
        let Ok(place) = self.hash.jobs.add(Kind::Check, layer, owner) else {
            return None;
        };
        if let Some(run) = self.hash.check.as_mut() {
            run.place = Some(place);
        }
        let seq = self.hash.jobs.get(place)?.seq;
        // The roots from the bottom of the main stack up to the layer.
        let mut roots = [[0u8; 32]; l::LAYERS_MAX];
        let mut n = 0;
        let mut at = Some(layer);
        while let Some(k) = at {
            let x = self.composition.layer(k)?;
            if n == roots.len() {
                break;
            }
            roots[n] = x.root?;
            n += 1;
            at = x.parent;
        }
        roots[..n].reverse();
        let chain = self.composition.layer(layer)?.chain;
        Some(JobOrder {
            place,
            kind: Kind::Check,
            layer,
            root,
            seq,
            roots,
            roots_n: n as u8,
            chain,
            layers: [0; l::LAYERS_MAX],
            layers_n: 0,
        })
    }

    fn check_ended(&mut self, e: &JobEnded) {
        let Some(run) = self.hash.check.as_mut() else {
            return;
        };
        if run.place != Some(e.place) {
            return;
        }
        run.place = None;
        // A layer the check ended counts its yields anew.
        if e.result != JobResult::Cancelled && self.hash.seal_yields.0 == e.layer {
            self.hash.seal_yields.1 = 0;
        }
        match e.result {
            JobResult::Clean { files } => {
                run.checked += 1;
                run.files += files;
                run.next += 1;
                self.hash.event(Event::Clean(e.layer, files));
                self.flag(e.layer, false);
            }
            JobResult::Bad => {
                run.checked += 1;
                run.next += 1;
                if run.bad.is_none() {
                    run.bad = Some((e.layer, e.path_len, e.path));
                }
                self.hash.event(Event::Damaged(e.layer));
                self.flag(e.layer, true);
            }
            JobResult::Failed(code) => {
                run.failed = Some(code);
                run.finished = true;
                self.hash.event(Event::CheckFailed(e.layer, code));
            }
            // A check that was cancelled is gone.
            _ => {
                run.finished = true;
            }
        }
        if let Some(run) = self.hash.check.as_mut()
            && run.next >= run.count
        {
            run.finished = true;
        }
    }

    /// The finished run of the session `owner` (its result, taken once).
    pub fn check_take(&mut self, owner: u64) -> Option<CheckDone> {
        // The reply waits for the flags `damaged` the check found to be written: a LIST after it
        // shows them.
        if self.flags_pending() {
            return None;
        }
        let run = self.hash.check.as_ref()?;
        if run.owner != Some(owner) || !run.finished {
            return None;
        }
        let run = self.hash.check.take()?;
        Some(CheckDone {
            checked: run.checked,
            files: run.files,
            bad: run.bad,
            // A flag that could not be written is told with the code of the write.
            failed: run.failed.or(self.hash.flag_error.take()),
        })
    }

    /// Whether a flag `damaged` waits to be written or is being written.
    pub fn flags_pending(&self) -> bool {
        self.hash.flags.iter().any(Option::is_some)
            || matches!(self.hash.in_flight, Some(Write::Damaged { .. }))
    }

    /// The finished run the service queued itself goes away.
    pub fn check_reap(&mut self) {
        if self
            .hash
            .check
            .as_ref()
            .is_some_and(|r| r.owner.is_none() && r.finished)
        {
            self.hash.check = None;
        }
    }

    /// Whether the session `owner` has a check under way.
    pub fn check_of(&self, owner: u64) -> bool {
        self.hash
            .check
            .as_ref()
            .is_some_and(|r| r.owner == Some(owner))
    }

    /// The session `owner` went away: its check stops. The places of the jobs the worker has taken
    /// are given to `each`, which tells the worker to stop them.
    pub fn check_depart(&mut self, owner: u64, each: impl FnMut(usize, bool)) {
        if self
            .hash
            .check
            .as_ref()
            .is_some_and(|r| r.owner == Some(owner))
        {
            self.hash.check = None;
        }
        self.hash.jobs.depart(owner, each);
    }

    /// The jobs for STATUS: the kind that runs (a seal first), the jobs that wait.
    pub fn job_summary(&self) -> (u32, u32) {
        let code = |k: Kind| match k {
            Kind::Seal => l::JOB_SEAL,
            Kind::Check => l::JOB_CHECK,
            Kind::Remove => l::JOB_REMOVE,
            Kind::Merge | Kind::Join => l::JOB_SQUASH,
        };
        // The order jobs show in: a seal, a SQUASH, a removal, a check.
        let rank = |job: u32| match job {
            l::JOB_SEAL => 0,
            l::JOB_SQUASH => 1,
            l::JOB_REMOVE => 2,
            _ => 3,
        };
        let mut running = l::JOB_NONE;
        let mut waiting = l::JOB_NONE;
        let mut queued = 0;
        for place in 0..crate::turns::PLACES {
            let Some(m) = self.hash.jobs.get(place) else {
                continue;
            };
            let job = code(m.kind);
            if m.started {
                if running == l::JOB_NONE || rank(job) < rank(running) {
                    running = job;
                }
            } else {
                queued += 1;
                if waiting == l::JOB_NONE || rank(job) < rank(waiting) {
                    waiting = job;
                }
            }
        }
        // A job that waits shows as the running job while none runs (the worker takes it next).
        if running == l::JOB_NONE && queued > 0 {
            running = waiting;
            queued -= 1;
        }
        // A SQUASH that is between its jobs, and layers that go while their lines stay, show too.
        if self.squash.phase != crate::ops::SqPhase::Idle
            && (running == l::JOB_NONE || rank(running) > rank(l::JOB_SQUASH))
        {
            running = l::JOB_SQUASH;
        }
        // A seal that ended and waits for its commit of COMPOSITION is a seal in progress: the
        // layer stays unsealed until the worker writes it.
        if running == l::JOB_NONE && self.hash.results.iter().any(|r| r.is_some()) {
            running = l::JOB_SEAL;
        }
        if running == l::JOB_NONE
            && self
                .composition
                .layers()
                .iter()
                .any(|x| x.state == LayerState::Removing)
        {
            running = l::JOB_REMOVE;
        }
        (running, queued)
    }

    /// The code a request of a check answers while the service cannot serve.
    pub fn gate_for_hash(&self) -> Result<(), proto_wire::Status> {
        self.gate_op()
    }

    /// An order of the loop's own write that did not reach the worker: the lock goes.
    /// The write in flight, to be sent again after it came back WALKING.
    pub fn write_in_flight(&self) -> Option<Write> {
        self.hash.in_flight
    }

    pub fn write_abandoned(&mut self) {
        self.work.unlock(COMMIT_LOCK);
        self.hash.committing = false;
        self.hash.walking_write = false;
        self.hash.walk_on = false;
        self.hash.in_flight = None;
    }

    /// Whether any frozen layer is unsealed (STATUS_UNSEALED).
    pub fn has_unsealed(&self) -> bool {
        self.composition
            .layers()
            .iter()
            .any(|x| matches!(x.state, LayerState::Frozen | LayerState::Deferred) && !x.sealed)
    }

    /// Marks the worker's taking of a job.
    pub fn job_started(&mut self, place: usize) {
        if let Some(m) = self.hash.jobs.get_mut(place) {
            m.started = true;
        }
    }

    pub fn jobs_busy(&self) -> Result<(), Busy> {
        if self.hash.jobs.count() >= crate::turns::PLACES {
            Err(Busy)
        } else {
            Ok(())
        }
    }
}
