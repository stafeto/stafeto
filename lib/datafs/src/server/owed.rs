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
        self.deep.job.is_none() && !self.leases_may_be() && !self.tails_may_be() && !self.growing()
    }
}

/// Whether the request leaves the volume, the roots of the sessions and the walks as they are: a
/// read, a seek, a stat. After such a job the worker has no walk to begin, and the window of the
/// allocator is as it was. (A read that flushes the tail of a node runs only while a node may hold
/// one, which `work_owed` sees.)
pub fn quiet_request(request: &[u8]) -> bool {
    let mut r = Reader::new(request);
    let Ok(header) = Header::read(&mut r) else {
        return false;
    };
    matches!(
        Method::from_number(header.method),
        Some(
            Method::Read
                | Method::ReadInto
                | Method::Pread
                | Method::PreadInto
                | Method::Seek
                | Method::Stat
                | Method::Fstat
                | Method::Access
                | Method::Where
                | Method::GetFlags
        )
    )
}

impl Server {
    /// A job ran; `quiet` when it was a request `quiet_request` accepts. Any other job may have
    /// changed what the work after a job looks at.
    pub fn note_job(&mut self, quiet: bool) {
        if !quiet {
            self.work_hint = true;
        }
    }

    /// Whether the worker has work to do after a job (a step of a copy of a tail, of the walk beside
    /// the changes, the walk a client waits for, the conversion): something that needs it is on, or a
    /// job that may have changed the volume ran since the worker found nothing. The break
    /// `break-datafs-work-skip` says false always.
    pub fn work_owed<D: Device>(&mut self, fs: &Fs<'_, D>) -> bool {
        if cfg!(feature = "break-datafs-work-skip") {
            return false;
        }
        self.work_hint
            || self.walking
            || self.walk_owed
            || self.conversion.is_some()
            || self.tails_may_be()
            || fs.walk_info().active
    }

    /// The worker looked for work after a job and found none to run: it looks again after a job
    /// that may have changed the volume.
    pub fn work_settled(&mut self) {
        self.work_hint = false;
    }

    /// Whether the leases need the worker after a job: the gap of a lease starts at the answer
    /// (`leases_stamp`), and the numbers held go to the request thread (`lease_numbers`) when they
    /// changed. The break `break-datafs-work-skip` says false always.
    pub fn leases_owed(&mut self) -> bool {
        if cfg!(feature = "break-datafs-work-skip") {
            return false;
        }
        self.lease_unpub || self.leases_may_be()
    }
}

#[cfg(test)]
impl Server {
    /// A job owns the chains of a walk in steps, for the tests.
    pub(crate) fn test_own_chains(&mut self, job: Option<usize>) {
        self.deep.job = job;
    }

    /// The table a lookup of `path` would read its entries from, and how deep, for the tests.
    pub(crate) fn test_slot(&self, path: &[u8]) -> Option<(usize, usize)> {
        self.deep_slot(path)
    }
}
