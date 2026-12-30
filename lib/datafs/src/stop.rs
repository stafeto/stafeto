// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The drain decision of the stop of the data file service. After the stop notice the service takes
//! no new request, and its worker runs the jobs already queued. Init gives the service 3 s from each
//! heartbeat, up to 90 s from the start of the stop; the service sends them while the disk answers, and
//! the drain ends well inside the whole of it so that the volume can still be unmounted.

/// How long the worker runs queued jobs and copies tails after the stop notice. The limit is tested
/// between jobs and between the steps of a copy. If init kills the service, or it ends for a silent disk,
/// the volume is as after a power cut: what was synced is whole, and the acknowledged writes to files not
/// written out by then are lost.
pub const DRAIN_NS: u64 = 75_000_000_000;

/// The silence of the disk after which a stop is given up: the service ends, and init goes on. It is above the
/// 10 s one call of the disk may take: a FLUSH of all that a long copy wrote is one call.
pub const SILENT_NS: u64 = 11_000_000_000;

/// Whether the disk has been silent for too long at `now`: no call and no job completed since `progress`
/// or the notice at `noticed`. All in nanoseconds of one counter.
pub const fn silent(now: u64, noticed: u64, progress: u64) -> bool {
    let from = if progress > noticed {
        progress
    } else {
        noticed
    };
    now.saturating_sub(from) > SILENT_NS
}

/// What the worker does next while the service stops.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Drain {
    /// Run the oldest queued job.
    Run,
    /// The queue is empty: put the volume away.
    Done,
    /// Jobs are left and the time is out: put the volume away and leave them.
    GiveUp,
}

/// The step after `elapsed_ns` since the stop notice with `queued` jobs waiting.
pub const fn drain(queued: usize, elapsed_ns: u64) -> Drain {
    if queued == 0 {
        Drain::Done
    } else if elapsed_ns >= DRAIN_NS {
        Drain::GiveUp
    } else {
        Drain::Run
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_queue_is_done_at_any_time() {
        assert_eq!(drain(0, 0), Drain::Done);
        assert_eq!(drain(0, DRAIN_NS * 10), Drain::Done);
    }

    #[test]
    fn queued_jobs_run_until_the_time_is_out() {
        assert_eq!(drain(3, 0), Drain::Run);
        assert_eq!(drain(1, DRAIN_NS - 1), Drain::Run);
        assert_eq!(drain(1, DRAIN_NS), Drain::GiveUp);
        assert_eq!(drain(12, DRAIN_NS + 1), Drain::GiveUp);
    }

    #[test]
    fn a_silent_disk_ends_the_stop_and_a_busy_one_does_not() {
        const S: u64 = 1_000_000_000;
        assert!(!silent(21 * S, 10 * S, 0));
        assert!(silent(21 * S + 1, 10 * S, 0));
        assert!(!silent(60 * S, 10 * S, 50 * S));
        assert!(silent(62 * S, 10 * S, 50 * S));
    }
}
