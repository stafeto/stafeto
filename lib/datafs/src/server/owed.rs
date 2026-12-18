// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the worker owes around a job, and when it owes nothing (issue #968).
//!
//! The choice of the next job (`leases_sweep`, `tails_start`, `pick`) and the work after a job
//! matter only when a lease is held, a node may hold a tail, or a walk owns the chains of a job. In
//! none of those states no job is held back and `pick` runs the oldest by its ticket, so the worker
//! takes it at once (`selection_trivial`) and builds no table of the queue.

use super::*;

impl Server {
    /// Whether a node holds a tail or may hold one. A write sets `tail_hint`; the hint stays up
    /// until a scan finds every node free of a tail, so that it never says false while one may be.
    pub fn tails_may_be(&mut self) -> bool {
        if !self.tail_hint {
            return false;
        }
        if self
            .nodes
            .iter()
            .any(|n| n.used && n.tail != tail::Tail::None)
        {
            return true;
        }
        self.tail_hint = false;
        false
    }

    /// Whether a lease is held or may be: a lease taken sets `lease_hint`, which stays up until a
    /// scan finds none held.
    pub fn leases_may_be(&mut self) -> bool {
        if !self.lease_hint {
            return false;
        }
        if self.leases.iter().any(|l| l.used) {
            return true;
        }
        self.lease_hint = false;
        false
    }

    /// Whether the queue needs no choice beyond the order of the tickets: no lease is held, no node may hold a
    /// tail and no job owns the chains of a walk in steps, so that `leases_sweep`, `tails_start` and
    /// `pick` would change nothing and `pick` runs the oldest job and parks none. The worker then skips them. The break
    /// `break-datafs-short-pick` says true always.
    pub fn selection_trivial(&mut self) -> bool {
        if cfg!(feature = "break-datafs-short-pick") {
            return true;
        }
        self.deep.job.is_none() && !self.leases_may_be() && !self.tails_may_be()
    }
}

#[cfg(test)]
impl Server {
    /// A job owns the chains of a walk in steps, for the tests.
    pub(crate) fn test_own_chains(&mut self, job: Option<usize>) {
        self.deep.job = job;
    }
}
