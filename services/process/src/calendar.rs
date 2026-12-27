// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! CLOCK_REALTIME for the timers of the processes: the clock service's page, mapped for
//! reading, and a watch that tells of each publication. Both are asked for once, before the
//! first request: a later call of the clock service could wait on it while it waits on this
//! service (VOUCH).

use posix_clock::page;
use proto_clock::page::{Anchor, SIZE};
use rt::abi::Access;
use rt::handle::{Channel, Handle, Process};
use rt::sys;

pub(crate) const BASE: usize = 0x44_0000_0000;

#[derive(Default)]
pub struct Calendar {
    /// The session the watch belongs to; the page is mapped when it is here.
    client: Option<posix_clock::Client>,
}

impl Calendar {
    /// Maps the page and leaves `notice` with the clock service. On a failure (a table that
    /// gives the service no clock) there is no calendar.
    pub fn open(
        &mut self,
        own: &Handle<Process>,
        parent: &Handle<Channel>,
        notice: &Handle<Channel>,
    ) {
        let Ok(client) = posix_clock::Client::connect(parent) else {
            return;
        };
        let Ok(memory) = client.page() else {
            return;
        };
        if sys::mem_map(own, &memory, 0, SIZE as u64, BASE, Access::Read).is_err() {
            return;
        }
        // SAFETY: mapped just above, for the service's life.
        if !unsafe { page::understood(BASE) } || client.watch(notice).is_err() {
            return;
        }
        self.client = Some(client);
    }

    /// The anchor of the calendar and the monotonic nanoseconds it was read at.
    pub fn read(&self) -> Option<(Anchor, u64)> {
        // SAFETY: a calendar with a session has the page mapped.
        self.client.as_ref().map(|_| unsafe { page::read(BASE) })
    }
}
