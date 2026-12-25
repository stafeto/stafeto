// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use core::sync::atomic::{AtomicU64, Ordering};
use proto_fs::Timestamp;
use proto_wire::Status;
use ramfs::time_source::{Calendar, Mode};
use rt::handle::{Channel, Handle, Memory, Process};
use rt::{abi::Access, sys};

/// Separate from boot-image, data and temporary READ_INTO mappings.
const ADDRESS: usize = 0x5c_0000_0000;

pub struct TimeSource {
    memory: Option<Handle<Memory>>,
    calendar: Calendar,
    /// The last time `now` gave, in nanoseconds.
    last: core::cell::Cell<i128>,
}

impl TimeSource {
    pub fn attach(
        mode: Mode,
        parent: &Handle<Channel>,
        process: &Handle<Process>,
    ) -> Result<Self, Status> {
        let memory = match mode {
            Mode::Legacy => None,
            Mode::Clocked => {
                let memory = posix_clock::Client::connect(parent)?.page()?;
                sys::mem_map(
                    process,
                    &memory,
                    0,
                    proto_clock::page::SIZE as u64,
                    ADDRESS,
                    Access::Read,
                )
                .map_err(Status::Kernel)?;
                // SAFETY: mapped just above, for the service's life.
                if !unsafe { posix_clock::page::understood(ADDRESS) } {
                    return Err(Status::BadVersion);
                }
                Some(memory)
            }
        };
        Ok(Self {
            memory,
            calendar: Calendar::default(),
            last: core::cell::Cell::new(i128::MIN),
        })
    }

    pub fn read_once(&self) -> Result<Option<Timestamp>, Status> {
        let now = rt::time::ticks_to_ns(rt::time::now());
        if self.memory.is_none() {
            return Ok(Some(Timestamp::legacy_ns(now)));
        }
        self.calendar.read_once(Self::load, now)
    }

    fn load(offset: usize, ordering: Ordering) -> u64 {
        // SAFETY: attach validated the page and made this read-only mapping.
        // The six offsets are aligned within it; TimeSource owns its Memory.
        unsafe { &*((ADDRESS + offset) as *const AtomicU64) }.load(ordering)
    }

    /// One page snapshot per dispatch. An unstable or invalid snapshot uses
    /// the last validated anchor, preserving the calendar epoch without yields.
    pub fn now(&self) -> Timestamp {
        let now = rt::time::ticks_to_ns(rt::time::now());
        let read = if self.memory.is_none() {
            Timestamp::legacy_ns(now)
        } else {
            self.calendar
                .now(Self::load, now)
                .expect("clocked startup validates an anchor before Ready")
        };
        // Each answer is later than the one before by at least a nanosecond,
        // so the change time of a node grows with every change (the table of
        // images names a file by it, spec 2, 3.12.2).
        let wanted = read
            .value()
            .unwrap_or(0)
            .max(self.last.get().saturating_add(1));
        self.last.set(wanted);
        Timestamp::from_ns(wanted).unwrap_or(read)
    }

    /// Each unstable startup attempt yields before reading again; Ready follows
    /// one complete snapshot. The mapped page remains owned across the yield.
    pub fn initial(&self) -> Result<Timestamp, Status> {
        loop {
            if let Some(timestamp) = self.read_once()? {
                return Ok(timestamp);
            }
            sys::yield_now().map_err(Status::Kernel)?;
        }
    }
}

impl ramfs::change::Clock for TimeSource {
    fn read_once(&self) -> Result<Option<Timestamp>, Status> {
        TimeSource::read_once(self)
    }
}
