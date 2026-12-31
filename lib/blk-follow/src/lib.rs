// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Following the disk service that init started again (stafeto#1683), for its clients `datafs`
//! and `pkgd` (stafeto#1688). The host tests are in `lib/datafs` (`tests_follow`).
//!
//! A request of the disk that gets no answer because its service ended is sent again to the new
//! instance, on a new connection, and the volume stays mounted. That holds only for the same disk:
//! the new instance has to show the size, the name of the device and the partition table the volume
//! was opened on, and nothing is written before it did. A request is sent again `REPEATS` times at
//! most, and the request and its connections have `LIMIT_NS` in all; when a try made after that
//! finds no new instance, and on another disk, the device is lost for good.

#![no_std]

/// The most times one request is sent again.
pub const REPEATS: u32 = 2;
/// The most time one request and its connections take.
pub const LIMIT_NS: u64 = 15_000_000_000;
/// The bytes of the table that are compared: the header of the GPT and the first entries.
pub const TABLE_BYTES: usize = 1024;
/// The bytes of the name of a device.
pub const NAME_BYTES: usize = 20;

/// What shows that a disk is the one the volume lies on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub sectors: u64,
    pub block: u32,
    pub flags: u32,
    /// The name of the device, all zero when it gives none.
    pub name: [u8; NAME_BYTES],
    /// Sectors 1 and 2.
    pub table: [u8; TABLE_BYTES],
}

impl Identity {
    /// Whether `new` is this disk. A disk that had no name is known by the rest alone.
    pub fn accepts(&self, new: &Identity) -> bool {
        if cfg!(feature = "break-follow-any-disk") {
            return true;
        }
        let named = self.name != [0; NAME_BYTES];
        self.sectors == new.sectors
            && self.block == new.block
            && self.flags == new.flags
            && self.table == new.table
            && (!named || self.name == new.name)
    }
}

/// How one send of a request failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The service ended with the request unanswered.
    Gone,
    /// The service answered with an error.
    Failed,
}

/// How a connection to the new instance failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Connect {
    /// The instance connected to had ended: another try may find the new one.
    Gone,
    /// No instance comes, or it refuses.
    Refused,
}

/// Why the device is lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lost {
    Repeats,
    Time,
    Refused,
    OtherDisk,
}

impl Lost {
    pub const fn text(self) -> &'static str {
        match self {
            Lost::Repeats => "its service ends at each try of one request",
            Lost::Time => "its service did not come back in time",
            Lost::Refused => "no new instance of its service answers",
            Lost::OtherDisk => "the new instance of its service serves another disk",
        }
    }
}

/// How a request ended, when it did not succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Failed,
    Lost(Lost),
}

/// The connection to the disk service.
pub trait Link {
    fn now_ns(&self) -> u64;
    /// A connection to the service's present instance, and what its disk shows.
    fn connect(&mut self) -> Result<Identity, Connect>;
    /// A short sleep before the next try.
    fn pause(&mut self);
    /// The instance `connect` reached shows the disk that is known: what the caller does with it
    /// before the request goes again. Nothing is done with an instance that is refused.
    fn accepted(&mut self) {}
}

/// `send` on `link` until it is answered. `known` is the disk the volume was opened on; without
/// it (the volume is being opened) a service that ended is not followed.
pub fn request<L: Link>(
    link: &mut L,
    known: Option<&Identity>,
    mut send: impl FnMut(&mut L) -> Result<(), Fault>,
) -> Result<(), End> {
    let mut repeats = 0;
    let mut until = None;
    loop {
        match send(link) {
            Ok(()) => return Ok(()),
            Err(Fault::Failed) => return Err(End::Failed),
            Err(Fault::Gone) => {}
        }
        let Some(known) = known.filter(|_| !cfg!(feature = "break-follow-none")) else {
            return Err(End::Lost(Lost::Refused));
        };
        if repeats == REPEATS && !cfg!(feature = "break-follow-unbounded") {
            return Err(End::Lost(Lost::Repeats));
        }
        repeats += 1;
        let until = *until.get_or_insert_with(|| link.now_ns() + LIMIT_NS);
        loop {
            // A try that began in time and found the old instance is no proof: this thread may have
            // been off the CPU since.
            let began = link.now_ns();
            if cfg!(feature = "break-follow-starved-lost") && began >= until {
                return Err(End::Lost(Lost::Time));
            }
            match link.connect() {
                Ok(new) if known.accepts(&new) => {
                    link.accepted();
                    break;
                }
                Ok(_) => return Err(End::Lost(Lost::OtherDisk)),
                Err(Connect::Refused) => return Err(End::Lost(Lost::Refused)),
                Err(Connect::Gone) if began >= until => return Err(End::Lost(Lost::Time)),
                Err(Connect::Gone) => link.pause(),
            }
        }
        if cfg!(feature = "break-follow-no-repeat") {
            return Err(End::Failed);
        }
    }
}
