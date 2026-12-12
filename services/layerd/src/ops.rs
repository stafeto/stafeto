// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the loop decides about ROLLBACK and REMOVE (the layered file system, step C5 part C). A
//! layer is named by a selector, its number or its chain id. A ROLLBACK is one write of COMPOSITION
//! at the copy thread (`commit::Kind::Rollback`) and then the index is built again in place, in
//! steps, with a new epoch of the descriptions of directories (the clients of the old ones get
//! STALE and answer EIO); the lock of the changes stays with the rollback until the build is
//! READY. A REMOVE is one write that marks the layers `removing`; their files go as jobs of the
//! hasher (`remove`), and a second write drops each line.

use crate::commit::{Ended, Kind as Write};
use crate::composition::{Removal, SquashError, State as LayerState};
use crate::hashing::{JobOrder, JobResult};
use crate::names::{Core, FREEZE_LOCK, State};
use crate::squash::{Mover, Special, move_step, special};
use crate::turns::Kind as JobKind;
use crate::volume::{Lower, Volume};
use proto_layer as l;

impl<V: Volume, L: Lower> Core<'_, V, L> {
    /// The number of the layer a selector names (the live layer included).
    pub fn layer_named(&self, selector: &l::Selector) -> Option<u8> {
        self.composition
            .layers()
            .iter()
            .find(|x| match selector {
                l::Selector::Number(n) => u32::from(x.number) == *n,
                l::Selector::Chain(id) => x.chain.as_ref() == Some(id),
                _ => false,
            })
            .map(|x| x.number)
    }

    /// The checks every operation that changes the composition makes: the service is ready, and
    /// no check, seal result or removal in the table waits on a layer it would change.
    fn op_gate(&self) -> Result<(), u32> {
        if let Err(proto_wire::Status::Unknown(code)) = self.gate_op() {
            return Err(code);
        }
        if self.state != State::Ready {
            return Err(l::STARTING);
        }
        if self.hash.committing
            || self.squash.phase != SqPhase::Idle
            || self.hash.check.is_some()
            || self.hash.jobs.holds_kind(crate::turns::Kind::Check)
            || self.composition.squash_target().is_some()
            || self
                .composition
                .layers()
                .iter()
                .any(|x| x.state == LayerState::Removing)
        {
            return Err(l::BUSY);
        }
        Ok(())
    }

    /// The decision of ROLLBACK, under the lock of the changes: the order for the copy thread, or
    /// the code of the refusal. The lock stays with the rollback until `rebuilt`.
    pub fn rollback_start(&mut self, selector: &l::Selector) -> Result<Write, u32> {
        self.op_gate()?;
        // An OPEN for writing that may still open its description ends first.
        if self.open_writers > 0 {
            return Err(l::BUSY);
        }
        let target = self.layer_named(selector).ok_or(l::NOT_FOUND)?;
        match self.composition.layer(target).map(|x| x.state) {
            Some(LayerState::Frozen | LayerState::Deferred) => {}
            Some(LayerState::Live) => return Err(l::NOT_FROZEN),
            _ => return Err(l::BAD_RANGE),
        }
        if self.copies.in_work() > 0 || self.work.busy() {
            return Err(l::BUSY);
        }
        // The target and its ancestors must be layers that can stand in the main stack, and the
        // composition must have room for the live layer the rollback keeps.
        if !self.work.lock(FREEZE_LOCK) {
            return Err(l::BUSY);
        }
        Ok(Write::Rollback { target })
    }

    /// The copy thread ended the rollback's write: the composition it wrote is the loop's, the
    /// descriptions of directories close and the index is built again over the new stack. The
    /// number of the new live layer, or the code of the failure (the lock goes then).
    pub fn rollback_done(&mut self, ended: &Ended) -> Result<u8, u32> {
        if ended.code != 0 {
            self.work.unlock(FREEZE_LOCK);
            return Err(ended.code);
        }
        self.composition = ended.composition;
        // The descriptions of directories of the old index are closed; a handle of the old epoch is
        // STALE from now on.
        while let Some(d) = self.table.take_any() {
            if let Some(key) = d.walk {
                self.index.walk_leave(key);
            }
            self.give_back(d.lower, d.opening);
        }
        self.table.next_epoch();
        self.state = State::Starting;
        self.partial = false;
        self.reseeds = 0;
        self.restarts = 0;
        self.manifest_layers = 0;
        self.restart_build();
        Ok(self.composition.live().number)
    }

    /// Who holds the lock of the changes plus one (0 for none).
    pub fn holder(&self) -> u8 {
        self.work.holder()
    }

    /// The build over the new stack is READY: the lock of the changes goes.
    pub fn rebuilt(&mut self) {
        self.work.unlock(FREEZE_LOCK);
    }

    /// The layers a REMOVE of the layer `selector` names takes with it.
    pub fn remove_start(&mut self, selector: &l::Selector) -> Result<(Write, u32), u32> {
        self.op_gate()?;
        if self.open_writers > 0 {
            return Err(l::BUSY);
        }
        let target = self.layer_named(selector).ok_or(l::NOT_FOUND)?;
        let mask = self.composition.removal(target).map_err(|e| match e {
            Removal::Missing => l::NOT_FOUND,
            Removal::Live => l::NOT_FROZEN,
            Removal::Main => l::BAD_RANGE,
        })?;
        // A layer whose seal is queued or running has the seal stopped (the loop tells the hasher),
        // and one whose seal waits for its write is left to end it: the client asks again.
        let mut busy = false;
        for n in 0..100u8 {
            if mask >> n & 1 == 0 {
                continue;
            }
            if self.hash.jobs.holds(crate::turns::Kind::Seal, n) {
                self.hash.seal_cancel |= 1u128 << n;
                busy = true;
            }
            if self.hash.seal_pending(n) {
                busy = true;
            }
        }
        if busy {
            return Err(l::BUSY);
        }
        let count = mask.count_ones();
        Ok((Write::Remove { mask }, count))
    }

    /// The first write of a REMOVE ended: the composition is the loop's, and the removals follow
    /// as jobs (`remove_wanted`).
    pub fn remove_done(&mut self, ended: &Ended) -> Result<(), u32> {
        if ended.code != 0 {
            return Err(ended.code);
        }
        self.composition = ended.composition;
        self.hash.remove_failed = 0;
        Ok(())
    }

    // ------------------------------------------------------------------ SQUASH

    /// The decision of SQUASH: the layers of the range and the refusal, if any. The merge is
    /// queued by `squash_wanted`.
    pub fn squash_start(
        &mut self,
        from: &l::Selector,
        to: &l::Selector,
        owner: Option<u64>,
    ) -> Result<(), u32> {
        self.op_gate()?;
        if self.squash.phase != SqPhase::Idle || self.open_writers > 0 {
            return Err(l::BUSY);
        }
        let from = self.layer_named(from).ok_or(l::NOT_FOUND)?;
        let to = self.layer_named(to).ok_or(l::NOT_FOUND)?;
        for n in [from, to] {
            if self.composition.layer(n).map(|x| x.state) == Some(LayerState::Live) {
                return Err(l::NOT_FROZEN);
            }
        }
        let mask = self
            .composition
            .squash_range(from, to)
            .map_err(|e| match e {
                SquashError::BadRange => l::BAD_RANGE,
                SquashError::Unsealed => l::UNSEALED,
                SquashError::Damaged => l::DAMAGED,
            })?;
        if self.composition.layers().len() >= crate::composition::MAX_LINES {
            return Err(l::TOO_MANY);
        }
        // The layers of the range, bottom first: the parents from the last one down.
        let mut layers = [0u8; l::LAYERS_MAX];
        let mut count = 0;
        let mut at = Some(to);
        while let Some(n) = at {
            if count == layers.len() {
                return Err(l::BAD_RANGE);
            }
            layers[count] = n;
            count += 1;
            at = if n == from {
                None
            } else {
                self.composition.layer(n).and_then(|x| x.parent)
            };
        }
        layers[..count].reverse();
        let run = &mut self.squash;
        run.phase = SqPhase::Merge;
        run.owner = owner;
        run.from = from;
        run.to = to;
        run.mask = mask;
        run.layers = layers;
        run.count = count;
        run.job = None;
        run.result = None;
        run.active = false;
        Ok(())
    }

    /// The job of the SQUASH the hasher is to run: the merge, then the join; the place is taken in
    /// the table.
    pub fn squash_wanted(&mut self) -> Option<JobOrder> {
        let (kind, layer) = match self.squash.phase {
            SqPhase::Merge => (JobKind::Merge, self.squash.to),
            SqPhase::Join => (JobKind::Join, self.squash.n),
            _ => return None,
        };
        if self.squash.job.is_some() || !self.serving() {
            return None;
        }
        let place = self.hash.jobs.add(kind, layer, self.squash.owner).ok()?;
        self.squash.job = Some(place);
        let seq = self.hash.jobs.get(place)?.seq;
        let mut order = JobOrder {
            place,
            kind,
            layer,
            root: [0; 32],
            seq,
            roots: [[0; 32]; l::LAYERS_MAX],
            roots_n: 0,
            chain: None,
            layers: [0; l::LAYERS_MAX],
            layers_n: 0,
        };
        if kind == JobKind::Merge {
            order.layers = self.squash.layers;
            order.layers_n = self.squash.count as u8;
        }
        Some(order)
    }

    /// A job of the SQUASH ended.
    pub(crate) fn squash_job_ended(&mut self, kind: JobKind, result: JobResult) {
        self.squash.job = None;
        match (kind, result) {
            (JobKind::Merge, JobResult::Merged { lines }) => {
                self.squash.lines = lines;
                self.squash.phase = SqPhase::Begin;
            }
            (JobKind::Join, JobResult::Joined { root, bytes, .. }) => {
                self.squash.root = root;
                self.squash.bytes = bytes;
                self.squash.phase = SqPhase::End;
            }
            (JobKind::Merge, JobResult::Failed(code)) => self.squash_over(Err(code), false),
            (JobKind::Merge, _) => self.squash_over(Err(l::IO), false),
            // A failure after the first write leaves the layer `squash`: a start goes on with it.
            (_, JobResult::Failed(code)) => self.squash_over(Err(code), true),
            _ => self.squash_over(Err(l::IO), true),
        }
    }

    /// The SQUASH ended in this instance, with its result; `stuck` leaves the layer of the SQUASH
    /// in COMPOSITION (a start goes on with it) and nothing else may change until then.
    pub fn squash_over(&mut self, result: Result<(), u32>, stuck: bool) {
        let n = self.squash.n;
        self.hash
            .push_event(crate::hashing::Event::Squashed(result.map(|()| n)));
        self.squash.result = Some(result);
        self.squash.active = false;
        if self.squash.locked {
            self.squash.locked = false;
            self.work.unlock(SQUASH_LOCK);
        }
        if let Some(h) = self.squash.handle.take() {
            let _ = self.volume.close(h);
        }
        self.squash.phase = if stuck { SqPhase::Stuck } else { SqPhase::Idle };
    }

    /// The write the SQUASH asks for next: its first commit or its second.
    pub(crate) fn squash_write(&self) -> Option<Write> {
        match self.squash.phase {
            SqPhase::Begin => Some(Write::SquashBegin {
                to: self.squash.to,
                from: self.squash.from,
            }),
            SqPhase::End => Some(Write::SquashEnd {
                mask: self.squash.mask,
                root: self.squash.root,
                bytes: self.squash.bytes,
            }),
            _ => None,
        }
    }

    /// A write of the SQUASH ended (called from `write_done`).
    pub(crate) fn squash_written(&mut self, kind: &Write, code: u32) {
        match (kind, code) {
            (Write::SquashBegin { .. }, 0) => {
                let n = self.composition.squash_target().map_or(0, |t| t.number);
                let run = &mut self.squash;
                run.n = n;
                run.phase = SqPhase::Moving;
                run.active = true;
                run.handle = None;
                run.sub = 0;
                run.mover.reset();
                run.mid = false;
                run.ro_sent = false;
                run.stage = SqStage::Next;
                self.set_ranks();
            }
            (Write::SquashBegin { .. }, code) => self.squash_over(Err(code), false),
            (Write::SquashEnd { .. }, 0) => {
                let n = self.squash.n;
                self.squash_over(Ok(()), false);
                self.hash.q_gone = Some(n);
                self.hash.remove_failed = 0;
                // The layers of the range are gone from the stack: the new layer stands in their
                // place.
                self.make_stack();
            }
            (Write::SquashEnd { .. }, code) => self.squash_over(Err(code), true),
            _ => {}
        }
    }

    /// The start found a layer in the state `squash`: the moves go on from the list the first run
    /// made, and the range is the layers from the one the note names to the one the layer stands on.
    pub(crate) fn squash_resume(&mut self) {
        let Some(t) = self.composition.squash_target().copied() else {
            return;
        };
        let (Some(to), Some(&from)) = (t.parent, t.note.as_bytes().first()) else {
            return;
        };
        let Ok(mask) = self.composition.squash_range(from, to) else {
            // The range of the line does not hold (a line that was edited): the moves do not go on,
            // and the loop says so once.
            self.squash.resume_refused = true;
            return;
        };
        let run = &mut self.squash;
        run.phase = SqPhase::Moving;
        run.owner = None;
        run.from = from;
        run.to = to;
        run.n = t.number;
        run.mask = mask;
        run.active = true;
        run.handle = None;
        run.sub = 0;
        run.mover.reset();
        run.mid = true;
        run.ro_sent = false;
        run.stage = SqStage::Next;
        run.job = None;
        run.result = None;
        run.lines = 0;
    }

    /// Whether names of the frozen layers are moving under the programs: an open that finds its
    /// file gone from the layer the index named asks again.
    pub fn squash_active(&self) -> bool {
        self.squash.active
    }

    /// One step of the moves: at most one call to the data file service. `More` while there is
    /// more to do, `Wait` while the lock of the changes or a copy of the name is in the way.
    pub fn squash_step(&mut self) -> SquashStep {
        if self.squash.phase != SqPhase::Moving || self.state != State::Ready {
            return SquashStep::Idle;
        }
        let n = self.squash.n;
        self.squash.phase_seen = 0;
        if !self.squash.ro_sent {
            self.squash.ro_sent = true;
            // The layer is read only for descriptions from the first move on.
            return match self.volume.read_only(&crate::names::layer_root(n)) {
                Ok(()) => SquashStep::More,
                Err(e) => self.squash_failure(e),
            };
        }
        self.squash.phase_seen = 1;
        let Some(h) = self.squash.handle else {
            return match self
                .volume
                .open(&crate::squash::q_path(n), proto_data::READ, 0)
            {
                Ok(h) => {
                    self.squash.handle = Some(h);
                    SquashStep::More
                }
                Err(e) => self.squash_failure(e),
            };
        };
        match self.squash.stage {
            SqStage::Call => return self.squash_call(),
            SqStage::Index => {
                let c = self.squash.cur;
                let path = self.squash.pend_path;
                self.squash_index(c.layer, n, &path[..c.len]);
                self.squash.mover.advance(c.used);
                self.squash.stage = SqStage::Next;
                if self.squash.locked {
                    self.squash.locked = false;
                    self.work.unlock(SQUASH_LOCK);
                }
                let half = (self.squash.lines / 2).max(1);
                if !self.squash.mid
                    && self.squash.mover.lines >= half
                    && crate::cut::armed(crate::cut::SQUASH_MID)
                {
                    self.squash.mid = true;
                    self.volume.cut(crate::cut::SQUASH_MID);
                }
                return SquashStep::More;
            }
            SqStage::Next => {}
        }
        self.squash.phase_seen = 2;
        match self.squash.mover.settle() {
            crate::squash::Settle::Done => {}
            crate::squash::Settle::Again => return SquashStep::More,
            crate::squash::Settle::Bad => {
                return self.squash_failure(proto_wire::Status::BadSize);
            }
        }
        self.squash.phase_seen = 3;
        match self.squash.mover.peek() {
            Ok(None) => {
                self.squash.phase_seen = 4;
                let n_read = {
                    let space = self.squash.mover.space();
                    self.volume.read(h, space)
                };
                match n_read {
                    Ok(k) => {
                        self.squash.mover.filled(k);
                        SquashStep::More
                    }
                    Err(e) => self.squash_failure(e),
                }
            }
            Err(true) => {
                // The end of a pass: the list is closed, and read again for the marks.
                self.squash.handle = None;
                let closed = self.volume.close(h);
                if let Err(e) = closed {
                    return self.squash_failure(e);
                }
                if self.squash.mover.marks {
                    self.squash.phase = SqPhase::Join;
                    return SquashStep::Moved;
                }
                self.squash.mover.second_pass();
                SquashStep::More
            }
            Err(false) => self.squash_failure(proto_wire::Status::BadSize),
            Ok(Some((e, used))) => {
                self.squash.phase_seen = 5;
                // The line is kept for the steps that follow, which borrow the core.
                let len = e.line.path.len();
                let cur = SqCur {
                    layer: e.layer,
                    ino: e.ino,
                    uid: e.line.uid,
                    gid: e.line.gid,
                    mode: e.line.mode,
                    len,
                    used,
                };
                self.squash.pend_path[..len].copy_from_slice(e.line.path);
                self.squash.cur = cur;
                self.squash.stage = SqStage::Call;
                SquashStep::More
            }
        }
    }

    /// The call of the move of the line kept by the step before: the lock of the changes for this
    /// step alone, one call to the data file service.
    fn squash_call(&mut self) -> SquashStep {
        let n = self.squash.n;
        let c = self.squash.cur;
        let path = self.squash.pend_path;
        let path = &path[..c.len];
        // The changes of names take turns with the moves, a step each; a name that is being copied
        // up waits for the end of its copy.
        if !self.work.lock(SQUASH_LOCK) {
            return SquashStep::Wait;
        }
        if matches!(special(path), Special::Plain) && self.copies.find(path).is_some() {
            self.work.unlock(SQUASH_LOCK);
            return SquashStep::Wait;
        }
        let line = crate::manifest::Line {
            sum: None,
            size: 0,
            mode: c.mode,
            uid: c.uid,
            gid: c.gid,
            path,
        };
        let entry = crate::squash::Entry {
            layer: c.layer,
            ino: c.ino,
            line,
        };
        let lowest = self.squash.layers[0];
        let into = crate::squash::into_layer(n, lowest);
        self.squash.phase_seen = 6;
        let done = move_step(&mut self.volume, into, &entry, &mut self.squash.sub);
        // The lock stays through the next step when the name has moved: until the index says the new
        // layer, a change of the name (a copy up from the old layer) would find it gone.
        if done != Ok(true) {
            self.work.unlock(SQUASH_LOCK);
        } else {
            self.squash.locked = true;
        }
        match done {
            Ok(false) => SquashStep::More,
            Ok(true) => {
                // The entry in the index follows in the next step: the parse of the line, the call
                // and the index are each a step of their own (together they are over one).
                self.squash.sub = 0;
                self.squash.stage = SqStage::Index;
                SquashStep::More
            }
            Err(e) => self.squash_failure(e),
        }
    }

    /// The path of the name that has moved and waits for its step of the index (tests).
    #[cfg(test)]
    pub(crate) fn squash_pending(&self) -> Option<Vec<u8>> {
        (self.squash.stage == SqStage::Index && self.squash.locked)
            .then(|| self.squash.pend_path[..self.squash.cur.len].to_vec())
    }

    pub(crate) fn squash_failure(&mut self, e: proto_wire::Status) -> SquashStep {
        // The data service walks its volume: the move is made again at the next notice.
        if e == proto_wire::Status::Unknown(proto_data::WALKING)
            && !cfg!(feature = "break-layerd-move-walk-failed")
        {
            self.walk_hold = true;
            return SquashStep::Wait;
        }
        self.squash.failure = Some(e);
        let code = crate::commit::code_of(e);
        self.squash_over(Err(code), true);
        SquashStep::Failed(code)
    }

    /// The index entry of the name of the line, when it lies in the layer the line came from, lies
    /// in the new layer now.
    fn squash_index(&mut self, from: u8, n: u8, path: &[u8]) {
        let (dir, name) = match special(path) {
            Special::Opaque(_) => return,
            Special::Mark(dir, name) => (dir, name),
            Special::Plain => {
                let slash = path.iter().rposition(|&c| c == b'/').unwrap_or(0);
                let (dir, name) = (&path[..slash], &path[slash + 1..]);
                // The file that holds a link: the entry is the link's.
                (dir, name.strip_prefix(b".wh..wh.lnk.").unwrap_or(name))
            }
        };
        let mut id = 0u32;
        for part in dir.split(|&c| c == b'/').filter(|p| !p.is_empty()) {
            match self.index.lookup(id, part) {
                Some((next, _)) => id = next,
                None => return,
            }
        }
        if let Some((entry, e)) = self.index.lookup(id, name)
            && e.layer == from
        {
            self.index.set_layer(entry, n);
        }
    }
}

/// The place of the moves of a SQUASH in the lock of the changes.
pub const SQUASH_LOCK: u8 = crate::hashing::COMMIT_LOCK + 1;

/// Where a SQUASH stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqPhase {
    Idle,
    /// The merge is to run or runs.
    Merge,
    /// The list is made: the first write of COMPOSITION is wanted.
    Begin,
    /// The names move into the new layer.
    Moving,
    /// The files of the new layer are to be written or are.
    Join,
    /// The files are in place: the second write of COMPOSITION is wanted.
    End,
    /// Something failed after the first write: a start goes on with the layer that stays `squash`.
    Stuck,
}

/// The state of a SQUASH.
pub struct SquashRun {
    pub phase: SqPhase,
    /// The session that waits for the result (None for none).
    pub owner: Option<u64>,
    pub from: u8,
    pub to: u8,
    pub n: u8,
    pub mask: u128,
    pub layers: [u8; l::LAYERS_MAX],
    pub count: usize,
    /// The job of the SQUASH in the table of the hash jobs.
    pub job: Option<usize>,
    pub lines: u64,
    pub root: [u8; 32],
    pub bytes: u64,
    /// The list of the moves is open, and where the line being moved stands (`move_step`).
    handle: Option<u32>,
    sub: u8,
    mover: Mover,
    mid: bool,
    ro_sent: bool,
    /// Names move under the programs.
    pub active: bool,
    /// How the SQUASH ended in this instance.
    pub result: Option<Result<(), u32>>,
    /// The status of the call that failed the moves.
    pub failure: Option<proto_wire::Status>,
    /// Where the last step of the moves got to (for the line of the steps).
    pub phase_seen: u8,
    /// The stage of the line the moves hold, and the line.
    stage: SqStage,
    /// The lock of the changes is held from the call of a move to the step of the index.
    locked: bool,
    /// A start found a `squash` line whose range does not hold.
    pub resume_refused: bool,
    cur: SqCur,
    pend_path: [u8; 512],
}

/// What the next step of the moves does with the line it holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SqStage {
    /// Read the next line of the list.
    Next,
    /// Make the call of its move.
    Call,
    /// Enter the new layer in the index.
    Index,
}

/// The line of the list the moves hold between their steps (its path is `pend_path`).
#[derive(Clone, Copy)]
struct SqCur {
    layer: u8,
    ino: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    len: usize,
    /// The bytes of the list the line takes.
    used: usize,
}

impl SquashRun {
    /// The lines the moves have made so far (of the pass they are in).
    pub fn moved_lines(&self) -> u64 {
        self.mover.lines
    }

    pub const fn new() -> SquashRun {
        SquashRun {
            phase: SqPhase::Idle,
            owner: None,
            from: 0,
            to: 0,
            n: 0,
            mask: 0,
            layers: [0; l::LAYERS_MAX],
            count: 0,
            job: None,
            lines: 0,
            root: [0; 32],
            bytes: 0,
            handle: None,
            sub: 0,
            mover: Mover::new(),
            mid: false,
            ro_sent: false,
            active: false,
            result: None,
            failure: None,
            phase_seen: 0,
            stage: SqStage::Next,
            locked: false,
            resume_refused: false,
            cur: SqCur {
                layer: 0,
                ino: 0,
                uid: 0,
                gid: 0,
                mode: 0,
                len: 0,
                used: 0,
            },
            pend_path: [0; 512],
        }
    }
}

impl Default for SquashRun {
    fn default() -> Self {
        SquashRun::new()
    }
}

/// What a step of the moves did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SquashStep {
    /// No SQUASH moves.
    Idle,
    More,
    /// The lock of the changes or the copy of a name is in the way: ask again later.
    Wait,
    /// Every name has moved: the join is next.
    Moved,
    Failed(u32),
}
