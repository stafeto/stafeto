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
use crate::composition::{Removal, State as LayerState};
use crate::names::{Core, FREEZE_LOCK, State};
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
        if let Err(proto_wire::Status::Unknown(code)) = self.gate() {
            return Err(code);
        }
        if self.state != State::Ready {
            return Err(l::STARTING);
        }
        if self.hash.committing
            || self.hash.check.is_some()
            || self.hash.jobs.holds_kind(crate::turns::Kind::Check)
            || self.composition.squash_target().is_some()
            || self.composition.layers().iter().any(|x| x.state == LayerState::Removing)
        {
            return Err(l::BUSY);
        }
        Ok(())
    }

    /// The decision of ROLLBACK, under the lock of the changes: the order for the copy thread, or
    /// the code of the refusal. The lock stays with the rollback until `rebuilt`.
    pub fn rollback_start(&mut self, selector: &l::Selector) -> Result<Write, u32> {
        self.op_gate()?;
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

    /// The build over the new stack is READY: the lock of the changes goes.
    pub fn rebuilt(&mut self) {
        self.work.unlock(FREEZE_LOCK);
    }

    /// The layers a REMOVE of the layer `selector` names takes with it.
    pub fn remove_start(&mut self, selector: &l::Selector) -> Result<(Write, u32), u32> {
        self.op_gate()?;
        let target = self.layer_named(selector).ok_or(l::NOT_FOUND)?;
        let mask = self.composition.removal(target).map_err(|e| match e {
            Removal::Missing => l::NOT_FOUND,
            Removal::Live => l::NOT_FROZEN,
            Removal::Main => l::BAD_RANGE,
        })?;
        // A layer whose seal is queued, running or waiting for its write is not taken: its seal
        // ends first (the client asks again).
        for n in 0..100u8 {
            if mask >> n & 1 != 0
                && (self.hash.jobs.holds(crate::turns::Kind::Seal, n) || self.hash.seal_pending(n))
            {
                return Err(l::BUSY);
            }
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
}
