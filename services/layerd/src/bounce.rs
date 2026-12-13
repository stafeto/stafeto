// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The loop's side of a write of COMPOSITION that comes back WALKING from the worker (#904, #907).
//!
//! The data file service walks its volume after a stop that was not clean and answers WALKING to
//! the first call that changes it. The worker does not wait: its write comes back with the code
//! WALKING, and then
//!
//! - the write stays ordered (the lock of the changes stays held, the kind stays in flight) and
//!   `walking_write` is set;
//! - the jobs that read go on (`jobs_held`), the changes answer WALKING (`changes_answer_walking`), and
//!   a change job that waits for the lock and has done nothing answers WALKING too
//!   (`ChangeJob::answers_walking_on_bounce`);
//! - the write is sent again at the next notice at or after `after` ticks from the bounce
//!   (`retry`), and the mark clears when it is sent (it comes back again if the walk goes on) and
//!   when the write is done.

use crate::commit::Kind as Write;
use crate::names::Core;
use crate::volume::{Lower, Volume};
use proto_layer as l;

impl<V: Volume, L: Lower> Core<'_, V, L> {
    /// The worker returned a write with `code` at `now`: true when it came back WALKING and is kept
    /// for a new try `after` ticks from now (`break-layerd-bounce-ignored` takes it for a failure).
    pub fn commit_returned(&mut self, code: u32, now: u64, after: u64) -> bool {
        if code != l::WALKING
            || !self.hash.committing
            || cfg!(feature = "break-layerd-bounce-ignored")
        {
            return false;
        }
        self.hash.walking_write = true;
        self.hash.walk_on = true;
        self.hash.walk_write_at = now.saturating_add(after);
        true
    }

    /// The write that came back and is due to be sent again at `now`: the kind to order, and the
    /// time of the next try moves `after` ticks on (the caller says `bounce_sent` when the worker
    /// took the order).
    pub fn bounce_due(&mut self, now: u64, after: u64) -> Option<Write> {
        if !self.hash.walking_write || now < self.hash.walk_write_at {
            return None;
        }
        self.hash.walk_write_at = now.saturating_add(after);
        self.write_in_flight()
    }

    /// The worker took the order that was sent again: the mark clears (it is set again if the
    /// write comes back WALKING once more).
    pub fn bounce_sent(&mut self) {
        self.hash.walking_write = false;
    }

    /// The requests that change the volume answer WALKING while a write waits for the walk.
    pub fn changes_answer_walking(&self) -> bool {
        self.hash.walking_write && !cfg!(feature = "break-layerd-gates-open")
    }

    /// The jobs wait for a write in flight, except one that waits for the walk: the reads go on.
    pub fn jobs_held(&self) -> bool {
        self.hash.committing && !self.hash.walking_write
    }
}
