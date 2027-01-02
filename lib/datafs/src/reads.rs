// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The ceiling of the device reads of one step of the worker (issue #749).
//!
//! The worker is one queue in arrival order, so a client waits behind the longest step ahead of its
//! own. A step is bounded by the device reads it makes, which count the same on every machine: 256
//! reads are about 85 ms at 0.33 ms a read on an EBS gp3 volume. `READS_PER_STEP` is the row of each
//! method; no row is above `READS_CEILING` and a row never goes up. A method over the ceiling is cut
//! into resumable steps whose cursor lives in the job, and its row is the measured worst after the
//! cut.

use proto_data::Method;

/// The most device reads a step of the worker may make.
pub const READS_CEILING: u32 = 256;

/// The reads a step of each method may make, in the order of `Method::ALL`. A method that walks a
/// path has the budget of a step of the walk (`WALK_STEP_READS`: the walk of a deep path is cut into
/// steps, the job runs when the walk is done and finds its directories by the chain); the others are
/// the longest step measured on the worst shapes (`tests_reads`: a path 240 deep, a directory of
/// 1,024 entries, 2,048 pairs, a volume of 1,023 MiB, a file of 8 MiB) and by the steps build of the
/// layered root (`layer-steps`), up to a multiple of 8. The methods that read or write a portion of a
/// file cost the walk of its block index and the portion (a part of 64 KiB is 16 blocks); the methods
/// that only look at tables of the service (the sessions, the handles, the passes) read no block and
/// have 8. STATFS has 8 as well: it never walks the volume (`Fs::free_blocks`), the walk that fills the
/// window is its own step (`VOLUME_WALK_STEP_READS`, `Fs::walk_step`).
/// No row is above `READS_CEILING`, and a row never goes up.
///
/// The rows are for directories of a few metadata pairs, which the probes have. A look through a
/// directory cannot be cut, so a wide one passes them: 1,023 names of 255 bytes are about 684
/// reads when each was changed once, and removals can make them up to about 2,046 (stafeto#1963). A walk step then reads `WALK_STEP_READS` and one look at the most, and the step that
/// carries a job out reads its look at the parent of each path, two or three looks of one directory
/// for a call that creates or removes a name (`docs/data.md`).
pub const READS_PER_STEP: [(Method, u32); proto_data::METHOD_COUNT] = [
    (Method::Open, WALK_STEP_READS),
    (Method::Close, 8),
    (Method::Read, 8),
    (Method::Write, 16),
    (Method::Seek, 8),
    (Method::Fsync, 72),
    (Method::Truncate, 16),
    (Method::Stat, WALK_STEP_READS),
    (Method::Fstat, WALK_STEP_READS),
    (Method::Mkdir, WALK_STEP_READS),
    (Method::Unlink, WALK_STEP_READS),
    (Method::Rmdir, WALK_STEP_READS),
    (Method::Rename, WALK_STEP_READS),
    (Method::Readdir, 8),
    (Method::Rewind, 8),
    (Method::Statfs, 8),
    (Method::Pread, 8),
    (Method::Pwrite, 16),
    (Method::Clone, 8),
    (Method::CloneMore, 8),
    (Method::Export, 8),
    (Method::Adopt, 8),
    (Method::GetFlags, 8),
    (Method::SetFlags, 8),
    (Method::Bind, 8),
    (Method::Chmod, WALK_STEP_READS),
    (Method::Chown, WALK_STEP_READS),
    (Method::Fchmod, WALK_STEP_READS),
    (Method::Fchown, WALK_STEP_READS),
    (Method::Utimens, WALK_STEP_READS),
    (Method::Futimens, WALK_STEP_READS),
    (Method::Access, WALK_STEP_READS),
    (Method::Where, 8),
    (Method::Session, 8),
    (Method::VerifySession, 8),
    (Method::Window, 8),
    (Method::ReadInto, 8),
    (Method::PreadInto, 48),
    (Method::WriteFrom, 16),
    (Method::PwriteFrom, 24),
    (Method::Release, 8),
    (Method::OpenNumbered, WALK_STEP_READS),
    (Method::MkdirNumbered, WALK_STEP_READS),
    (Method::ReaddirAttr, 8),
    (Method::Writers, 8),
    (Method::ReadOnly, 8),
    (Method::ReadWrite, 8),
    (Method::Wait, 8),
    (Method::Generation, 8),
    (Method::Stats, 0),
    (Method::Lend, 0),
    (Method::Empty, 0),
    (Method::OpenInto, WALK_STEP_READS),
    (Method::DropEmpty, 8),
];

/// The device reads one step of the walk of the volume may make (`Fs::walk_step`): the ceiling.
pub const VOLUME_WALK_STEP_READS: u32 = READS_CEILING;

/// The reads a step of the copy of a tail may make (`TAIL_SLICE_BLOCKS` blocks, `Server::tail_step`):
/// the longest measured (74 on the host, `tests_reads`), up to a multiple of 8.
pub const TAIL_STEP_READS: u32 = 80;

/// The row of `method`.
pub fn reads_per_step(method: Method) -> u32 {
    READS_PER_STEP[method as usize - 1].1
}

/// A path of more components than this has a call of `Server::prewalk` to itself: a cold walk reads
/// two blocks for each component, and the walks of one job (a rename makes two paths) add up. Every path with
/// a directory above its parent's entry is walked in steps, whatever its length.
pub const DEEP_COMPS: usize = 32;

/// A turn of the worker that read more blocks than this in a walk ends with the walk: the job runs
/// at its next turn (`Server::prewalk`).
pub const TURN_READS: u32 = 64;

/// The device reads after which a step of a walk in steps begins no other directory
/// (`Fs::walk_chain`). A step looks through one directory at the least, so a directory of more
/// blocks than this is the whole of its step and the budget is passed by that look at the most.
pub const WALK_STEP_READS: u32 = 192;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_has_every_method_once_in_order_and_no_row_above_the_ceiling() {
        for (i, (method, rows)) in READS_PER_STEP.iter().enumerate() {
            assert_eq!(*method, Method::ALL[i]);
            assert!(*rows <= READS_CEILING, "{method:?}");
            assert_eq!(reads_per_step(*method), *rows);
        }
        const { assert!(WALK_STEP_READS <= READS_CEILING) };
    }

    #[test]
    fn a_step_of_a_walk_and_the_walks_of_a_job_fit_the_ceiling() {
        // Two paths of DEEP_COMPS components at two reads each, and the call of the job itself.
        const { assert!(2 * 2 * DEEP_COMPS as u32 + 100 <= READS_CEILING) };
    }
}
