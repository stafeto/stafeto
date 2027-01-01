// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The tail of a rewrite, copied in steps (issue #626).
//!
//! A write in the middle of a file leaves the bytes past the last one written to the next seek,
//! read, sync or close of the file's shared handle: littlefs copies them from the old list to the
//! new one in one call (`lfs_file_flush`), about a second per MiB on QEMU and bounded only by
//! `FILE_MAX`. The service takes that copy out of the jobs of clients and runs it as its own work
//! in steps of `TAIL_SLICE_BLOCKS` blocks, one step after each job of the worker (and in the idle
//! time), so that a job of another file waits for at most one step.
//!
//! A node is in one of three states (`Tail`). `None`: nothing is known to be left. `Maybe`: a
//! write ran since the last check, so the handle may hold a tail. `Running`: the tail is being
//! copied; the jobs that would flush the node (`Wants::flushes`: a read, a truncation, a sync, the
//! close of the last description, an open with truncation, and a write that does not go on where
//! the last one stopped) wait for it as they wait for a lease, and jobs of other files run
//! between the steps. A write that goes on where the last one stopped needs no flush and runs at
//! once, so a file rewritten in many small calls is not copied after each (the copy begins when a
//! job that flushes arrives, or when the lease of a rewriting call lapses: nobody goes on after a
//! lapse). A job that is not known to flush (the unlink or rename of an open file) finds the rest
//! of the copy done in its own job, as before, and the files stay correct in every case: littlefs
//! finishes a half done flush in whatever call comes next (`lfs_file_flush_step`).
//!
//! The bound for `docs/data.md`. One step runs after every job of the worker and when the queue is
//! empty, so a job of another file with k jobs ahead of it waits for k steps as well as the k jobs
//! (`W` counts each job as `T_job + T_slice`, `T_slice` being the copy of `TAIL_SLICE_BLOCKS`
//! blocks). The steps take turns across the nodes that have a tail, so several tails give no more
//! than one step after a job and do not starve the other files, and the jobs of other files cannot
//! starve a tail, which gets its step after every one of them. A job that waits for a node waits for
//! the steps of every tail that runs, its own included: `ceil(blocks of all the tails / 16)` steps,
//! with a job of another file between two. When the service stops, `stop_pick` runs the jobs no copy
//! holds back first and the steps of the copies after them, for as long as the stop has time.

use super::*;

/// The blocks one step copies: the bytes of a part of a full cell (`proto_data::CELL_BYTES`), so
/// that a step costs about what a part costs.
pub const TAIL_SLICE_BLOCKS: u32 = (p::CELL_BYTES / BLOCK) as u32;

/// What a `Candidate` has as its request for the end of a session or of a pass, which has no message.
pub const GONE_REQUEST: &[u8] = &[0xff];

/// What the handle of a node is known to hold.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Tail {
    None,
    Maybe,
    Running,
}

impl Server {
    /// A write ran on node `ni`: its handle may hold a tail.
    pub(super) fn tail_maybe(&mut self, ni: usize) {
        self.tail_hint = true;
        if self.nodes[ni].tail == Tail::None {
            self.nodes[ni].tail = Tail::Maybe;
        }
    }

    /// The handle of node `ni` has been flushed whole (a sync, a truncation, a close).
    pub(super) fn tail_done(&mut self, ni: usize) {
        self.nodes[ni].tail = Tail::None;
        self.nodes[ni].tail_err = None;
    }

    /// Starts the copy for node `ni` when its handle holds a tail.
    pub(super) fn tail_begin<D: Device>(&mut self, fs: &mut Fs<'_, D>, ni: usize) {
        let n = &mut self.nodes[ni];
        if !n.used || n.broken || n.tail != Tail::Maybe {
            return;
        }
        n.tail = match fs.tail(File(n.slot)) {
            Ok(left) if left > 0 => Tail::Running,
            _ => Tail::None,
        };
    }

    /// `tail_begin` for a node no lease is held on (the lease of a rewriting call has lapsed).
    pub(super) fn tail_begin_unleased<D: Device>(&mut self, fs: &mut Fs<'_, D>, ni: usize) {
        if !self
            .leases
            .iter()
            .any(|l| l.used && usize::from(l.node) == ni)
        {
            self.tail_begin(fs, ni);
        }
    }

    /// Before the worker chooses a job: the copy begins for the node of every queued job that
    /// would flush it, when no lease is held on the node.
    pub fn tails_start<D: Device>(&mut self, fs: &mut Fs<'_, D>, jobs: &[Candidate<'_>]) {
        if cfg!(feature = "break-datafs-tail-whole") {
            return;
        }
        for j in jobs.iter().take(CANDIDATES_MAX) {
            if j.request == GONE_REQUEST {
                for di in 0..DESCRIPTIONS {
                    if let Some(ni) = self.gone_closes(j.owner, di) {
                        self.tail_begin_unleased(fs, ni);
                    }
                }
                continue;
            }
            for (ni, continues) in self.flush_of(j.owner, j.request).into_iter().flatten() {
                if !continues {
                    self.tail_begin_unleased(fs, ni);
                }
            }
        }
    }

    /// The file that ends with description `di` when the session or the pass `label` goes, if it still has a name.
    fn gone_closes(&self, label: u64, di: usize) -> Option<usize> {
        let holds = self
            .sessions
            .iter()
            .any(|s| s.used && s.label == label && s.held.has(di))
            || self
                .passes
                .iter()
                .any(|p| p.used && p.label == label && usize::from(p.description) == di);
        if !holds {
            return None;
        }
        let d = &self.descriptions[di];
        let ni = usize::from(d.object);
        // The descriptions of the file that this session alone holds: a program may have opened it more than once.
        let own = self.sessions.iter().find(|s| s.used && s.label == label);
        let ends = own.map_or(1, |s| {
            self.descriptions
                .iter()
                .enumerate()
                .filter(|(i, o)| {
                    s.held.has(*i)
                        && o.used
                        && o.kind == Kind::File
                        && o.refs <= 1
                        && usize::from(o.object) == ni
                })
                .count()
        });
        let ends = if cfg!(feature = "break-datafs-gone-one-open") {
            1
        } else {
            ends
        };
        (d.used
            && d.kind == Kind::File
            && d.refs <= 1
            && usize::from(self.nodes[ni].refs) <= ends
            && !self.nodes[ni].orphan)
            .then_some(ni)
    }

    /// Whether the end of the session or the pass `label` waits for a copy that runs: a program that ends with a
    /// large file rewritten and not synced holds nobody back for the time of the copy (stafeto#1685).
    pub(super) fn gone_waits(&self, label: u64) -> bool {
        !cfg!(feature = "break-datafs-gone-whole")
            && (0..DESCRIPTIONS).any(|di| {
                self.gone_closes(label, di)
                    .is_some_and(|ni| self.nodes[ni].tail == Tail::Running)
            })
    }

    /// Whether a copy is running.
    pub fn tail_running(&self) -> bool {
        self.nodes.iter().any(|n| n.used && n.tail == Tail::Running)
    }

    /// One step of the copy of one node that has one, the one after the last that ran. Whether a
    /// step ran. A step that ends the copy leaves the node in `None`; a step that fails does too and keeps its
    /// error on the node, which the next job that flushes it answers (the close included).
    pub fn tail_step<D: Device>(&mut self, fs: &mut Fs<'_, D>) -> bool {
        let count = self.nodes.len();
        let first = usize::from(!self.tail_whole || cfg!(feature = "break-datafs-stop-in-turn"));
        for k in first..first + count {
            let ni = (self.tail_after + k) % count;
            if !self.nodes[ni].used || self.nodes[ni].tail != Tail::Running {
                continue;
            }
            self.tail_after = ni;
            if self.lapse.count != 0 && self.lapse.ran == 0 {
                self.lapse.steps += 1;
            }
            let file = File(self.nodes[ni].slot);
            #[cfg(test)]
            {
                self.tail_steps += 1;
            }
            let n = &mut self.nodes[ni];
            match fs.flush_step(file, TAIL_SLICE_BLOCKS) {
                Ok(true) => {}
                Ok(false) => n.tail = Tail::None,
                // The error stays on the node for the jobs that waited for the copy (a read, a
                // write, a sync, a truncation, the close), and the position of the file is no
                // longer the one the node knew.
                Err(e) => {
                    n.tail = Tail::None;
                    n.tail_err = Some(e);
                    n.at = None;
                    if !cfg!(feature = "break-generation-tail") {
                        self.invalidate(ni);
                    }
                }
            }
            return true;
        }
        false
    }

    /// The next job while the service stops. The jobs that no copy of a tail holds back run first, so that the
    /// small files are safe before a large one is copied. When none is left the copies go on, a step at a time,
    /// until a job is free or `more` says that the time is out.
    pub fn stop_pick<D: Device>(
        &mut self,
        fs: &mut Fs<'_, D>,
        jobs: &[Candidate<'_>],
        more: impl Fn() -> bool,
    ) -> Pick {
        self.tail_whole = true;
        self.tails_start(fs, jobs);
        if cfg!(feature = "break-datafs-stop-tails-first") {
            while self.tail_step(fs) {}
        }
        let mut choice = self.pick(jobs);
        while choice.run.is_none() && !jobs.is_empty() && more() && self.tail_step(fs) {
            choice = self.pick(jobs);
        }
        choice
    }
}
