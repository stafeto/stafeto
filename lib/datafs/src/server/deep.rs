// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Paths too deep to walk inside one step of the worker (issue #749).
//!
//! The cold walk of a path reads about two blocks for each component, and a job that names a path
//! 240 deep would read 480 blocks before it did anything else, which is more than one step of the
//! worker may read (`reads::READS_CEILING`). A job with a path of more than `DEEP_COMPS` components
//! is walked in steps first: each step is one call of `prewalk` in the worker's loop, runs under a
//! budget of reads (`reads::WALK_STEP_READS`), and leaves its progress in a chain of the volume
//! (`chain`) and in a table of the entries it passed. The worker puts the job at the end of the
//! queue after each step, so that the jobs that came meanwhile run between the steps. When every
//! path of the job is walked the job runs as a job of a short path does: its walks begin at the
//! deepest directory the chain knows and find the rest of the entries in the table.
//!
//! A lookup does not write the entries above the directory it begins at, so it reads a table only
//! where the walk of that table made them: for the job that owns the chains while it is the job in
//! hand, under a path that was walked, no deeper than the walk came (`deep_slot`, stafeto#1892). A
//! change of the mode, the owner or the access time of a directory cuts the chains there
//! (`write_changed`), so that no later job takes the record from before the change.
//!
//! One job at a time owns the chains (`Deep::job`): the jobs with a deep path that come while it
//! walks wait in the queue (`Server::pick`), so the steps of two walks never undo each other.

use super::*;
use crate::chain::{components, without_last};
use crate::reads::{DEEP_COMPS, TURN_READS, WALK_STEP_READS};

/// The state of the walks in steps.
pub(super) struct Deep {
    /// The job that owns the chains, from its first step to its answer.
    pub job: Option<usize>,
    /// The directory each path of the job is walked to (the path without its last two components,
    /// so that the entry of the parent is walked by the job itself), and how many there are.
    pub targets: [PathBuf; 2],
    pub n: usize,
    /// The paths whose walk is over (it reached the target, or failed: the job then fails the same
    /// way, cheaply, from what the walk entered).
    pub done: [bool; 2],
    /// How deep the walk made for this job filled the table of each path. None for a path that has
    /// had no walk: a short one of a job that has a deep one, or a walk that is not over.
    pub reach: [Option<usize>; 2],
    /// How many walks of the job were made again.
    pub again: u8,
    /// Whether the job that runs is the one that owns the chains.
    pub in_hand: bool,
    /// The entries of the walk of each path, filled by the steps and kept for the job.
    pub walks: [PathWalk; 2],
}

impl Deep {
    pub const fn new() -> Deep {
        Deep {
            job: None,
            targets: [PathBuf::EMPTY; 2],
            n: 0,
            done: [false; 2],
            reach: [None; 2],
            again: 0,
            in_hand: false,
            walks: [PathWalk::EMPTY, PathWalk::EMPTY],
        }
    }
}

/// How many walks of a job are made again at the most after a cut of their chains.
const WALKS_AGAIN: u8 = 3;

/// What a call of `prewalk` decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prewalk {
    /// The job runs now (it has no deep path, or every walk is over).
    Run,
    /// A step of a walk was made: the job goes to the end of the queue.
    More,
}

/// The canonical paths a request names, at most two.
pub(super) struct JobPaths {
    pub n: usize,
    pub paths: [[u8; MAX_PATH]; 2],
    pub lens: [usize; 2],
}

impl JobPaths {
    const EMPTY: JobPaths = JobPaths {
        n: 0,
        paths: [[0; MAX_PATH]; 2],
        lens: [0; 2],
    };

    fn push(&mut self, raw: &[u8]) {
        if self.n < 2
            && let Ok(len) = canonical(raw, &mut self.paths[self.n])
        {
            self.lens[self.n] = len;
            self.n += 1;
        }
    }

    pub fn get(&self, i: usize) -> &[u8] {
        &self.paths[i][..self.lens[i]]
    }
}

/// Whether the path has a parent below the root, which the walk in steps looks for before the job
/// runs: its lookup then begins at the parent (`Fs::path_attrs_chain`).
fn walked(path: &[u8]) -> bool {
    if cfg!(feature = "break-datafs-walk-deep-only") {
        return components(path) > DEEP_COMPS;
    }
    components(without_last(path, 1)) > 0
}

impl Server {
    /// The paths the job of `owner` with `request` walks: the names of a request that has them, the
    /// path of the description of one that works on a description (the server walks it by path).
    pub(super) fn job_paths(&self, owner: u64, request: &[u8]) -> JobPaths {
        let mut jp = JobPaths::EMPTY;
        let mut r = Reader::new(request);
        let Ok(header) = Header::read(&mut r) else {
            return jp;
        };
        if header.version != p::VERSION {
            return jp;
        }
        let Some(method) = Method::from_number(header.method) else {
            return jp;
        };
        let by_description = |this: &Server, r: &mut Reader<'_>| {
            let si = this
                .sessions
                .iter()
                .position(|s| s.used && s.label == owner)?;
            let di = this.find(si, r.u32().ok()?).ok()?;
            this.path_of(di).ok()
        };
        match method {
            Method::Open => {
                if let Ok((_, _, raw)) = p::read_open(r) {
                    jp.push(raw);
                }
            }
            Method::OpenInto => {
                if let Ok(into) = p::read_open_into(r) {
                    jp.push(into.path);
                    if !into.name.is_empty() {
                        jp.push(into.name);
                    }
                }
            }
            Method::OpenNumbered => {
                if let Ok((_, _, _, raw)) = p::read_open_numbered(r) {
                    jp.push(raw);
                }
            }
            Method::Mkdir | Method::Chmod => {
                if let Ok((_, raw)) = p::read_mode_path(r) {
                    jp.push(raw);
                }
            }
            Method::MkdirNumbered => {
                if let Ok((_, _, raw)) = p::read_mkdir_numbered(r) {
                    jp.push(raw);
                }
            }
            Method::Chown => {
                if let Ok((_, _, raw)) = p::read_chown(r) {
                    jp.push(raw);
                }
            }
            Method::Utimens => {
                if let Ok((_, _, raw)) = p::read_utimens(r) {
                    jp.push(raw);
                }
            }
            Method::Access => {
                if let Ok((_, _, raw)) = p::read_access(r) {
                    jp.push(raw);
                }
            }
            Method::Stat | Method::Unlink | Method::Rmdir => {
                if let Ok(raw) = r.bytes(r.left()) {
                    jp.push(raw);
                }
            }
            Method::Rename => {
                if let Ok((from, to)) = p::read_rename(r) {
                    jp.push(from);
                    jp.push(to);
                }
            }
            Method::Fstat | Method::Fchmod | Method::Fchown | Method::Futimens => {
                let mut r = r;
                if let Some(path) = by_description(self, &mut r) {
                    jp.push(path.get());
                }
            }
            _ => {}
        }
        jp
    }

    /// Whether the job waits while another owns the chains of the walks in steps: it names a path
    /// that is walked.
    pub fn is_deep(&self, owner: u64, request: &[u8]) -> bool {
        let jp = self.job_paths(owner, request);
        (0..jp.n).any(|i| walked(jp.get(i)))
    }

    /// The step of a walk the job `job` needs before it runs, if any. Called by the worker before
    /// each run of a job: `More` after a step (the job goes to the end of the queue), `Run` when
    /// the job may run. A walk that ends in an error is over too: the job runs and fails with the
    /// same error from what the walk entered.
    pub fn prewalk<D: Device>(
        &mut self,
        fs: &mut Fs<'_, D>,
        owner: u64,
        request: &[u8],
        job: usize,
    ) -> Prewalk {
        self.deep.in_hand = false;
        let jp = self.job_paths(owner, request);
        // Every path is walked in steps, a short one too: a look through one directory can be
        // hundreds of reads, and a short path can name several wide ones (stafeto#1894).
        if !(0..jp.n).any(|i| walked(jp.get(i))) {
            return Prewalk::Run;
        }
        match self.deep.job {
            None => {
                self.deep.job = Some(job);
                self.deep.n = jp.n;
                self.deep.done = [false; 2];
                self.deep.again = 0;
                self.deep.reach = [None; 2];
                for i in 0..jp.n {
                    let target = without_last(jp.get(i), 1);
                    self.deep.targets[i].set(target);
                    // A path with nothing above its parent's entry needs no walk.
                    self.deep.done[i] = !walked(jp.get(i));
                }
            }
            Some(owner_job) if owner_job == job => self.walk_again(fs),
            // The queue parks the jobs of a deep path while another owns the chains, so this does
            // not happen; if it does, the job runs and walks cold.
            Some(_) => return Prewalk::Run,
        }
        let budget = if cfg!(feature = "break-datafs-step-uncapped") {
            u32::MAX
        } else {
            WALK_STEP_READS
        };
        // The paths of a job share the budget of the step.
        let mut left = budget;
        let mut used = 0;
        for i in 0..self.deep.n {
            if self.deep.done[i] {
                continue;
            }
            let target = self.deep.targets[i];
            let walk = &mut self.deep.walks[i];
            let w = fs.walk_chain(
                i,
                target.get(),
                ATTR_TYPE,
                left,
                &mut walk.entries,
                &mut walk.bytes,
                WALK_EACH,
            );
            if w.status.is_err() && fs.budget_spent() {
                break;
            }
            // The walk reached its target or failed: it is over.
            self.deep.done[i] = true;
            // A walk that failed filled the entries it counted and no more.
            self.deep.reach[i] = Some(if w.status.is_ok() {
                components(target.get())
            } else {
                w.count.saturating_sub(1)
            });
            used += fs.walk_used();
            left = left.saturating_sub(fs.walk_used());
            // A deep path has its call of `prewalk` to itself; short ones share one, so that a
            // rename of two short paths does not go back to the queue between them.
            if left == 0 || components(jp.get(i)) > DEEP_COMPS {
                break;
            }
        }
        // A walk that read much ends its turn: the job, which may read as much again, runs at the
        // next, after the jobs that came meanwhile.
        let rest = used <= TURN_READS || cfg!(feature = "break-datafs-walk-turn-kept");
        if rest && (0..self.deep.n).all(|i| self.deep.done[i]) {
            self.deep.in_hand = true;
            Prewalk::Run
        } else {
            Prewalk::More
        }
    }

    /// A walk that ended at its target is made once more when the chain no longer reaches it: a
    /// change of the mode of a directory or of its name, or a pair that moved, cut it between the
    /// turns, and the job would walk everything below the cut in its own turn. `WALKS_AGAIN` times
    /// at the most for a job. A walk whose target is a file never gets past its last directory
    /// and is made again as often, to the same end.
    fn walk_again<D: Device>(&mut self, fs: &mut Fs<'_, D>) {
        for i in 0..self.deep.n {
            let comps = components(self.deep.targets[i].get());
            if self.deep.done[i]
                && self.deep.reach[i] == Some(comps)
                && comps > 0
                // A chain that reached its target knows the root and each component.
                && fs.chain_depth(i) <= comps
                && self.deep.again < WALKS_AGAIN
                && !cfg!(feature = "break-datafs-walk-cut-kept")
            {
                self.deep.again += 1;
                self.deep.done[i] = false;
            }
        }
    }

    /// How many walks of the last job with the chains were made again.
    #[cfg(test)]
    pub(crate) fn test_walks_again(&self) -> u8 {
        self.deep.again
    }

    /// The job `job` was answered: it gives the chains up.
    pub fn prewalk_end(&mut self, job: usize) {
        self.deep.in_hand = false;
        if self.deep.job == Some(job) {
            self.deep.job = None;
            self.deep.n = 0;
            self.deep.done = [false; 2];
            self.deep.reach = [None; 2];
        }
    }

    /// The job that owns the chains, for the queue.
    pub fn deep_owner(&self) -> Option<usize> {
        self.deep.job
    }

    /// The table the walk for `path` filled, and the depth its entries reach: a walk made for the
    /// job in hand, under whose directory `path` is. The lookup may begin at the deepest directory
    /// the chains know, up to that depth.
    pub(super) fn deep_slot(&self, path: &[u8]) -> Option<(usize, usize)> {
        if !self.deep.in_hand {
            return None;
        }
        (0..self.deep.n).find_map(|i| {
            let target = self.deep.targets[i].get();
            let unwalked = cfg!(feature = "break-datafs-slot-unwalked") && self.deep.done[i];
            let reach = self.deep.reach[i].or_else(|| unwalked.then(|| components(target)))?;
            within(path, target).then_some((i, reach))
        })
    }
}
