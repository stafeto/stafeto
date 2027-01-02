// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! What belongs to the driver service: the library decides, and the service does it.
//!
//! - It names the [`Client`] of every session, with the user as the process service names it.
//!   Sessions of services, the compositor among them, get user keys of their own.
//! - It builds the tables ([`crate::table`]), its own one read only, and reports a change with
//!   [`crate::Driver::table_changed`].
//! - It calls [`crate::Driver::step`] on each interrupt and message, on its periodic tick while
//!   a job runs, and at the time of [`crate::Step::Sleep`].
//! - After [`crate::Driver::released`] it erases the table, runs a barrier and unpins.
//! - It asks init for the reset of the block ([`Init`]). The library keeps the same count of
//!   six a minute as init and holds the jobs back before init would refuse.
//! - On [`crate::Step::Dead`] it ends, and init quiesces the device.
//! - It hands out the overflow memory of the binner in the job; a job that uses it up is lost.

/// A program as the service knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Client {
    /// The page number of the program's table.
    pub table_pfn: u32,
    /// The compositor goes first in the queue and shortens the limits of the others.
    pub compositor: bool,
    /// The key of the user that faults are counted for.
    pub user: u32,
}

/// The one thing init does for the service.
pub trait Init {
    /// The reset of the whole block through the power manager (`DEVICE_RESET`). Called only
    /// after the GPU's requests to the memory bus have ended.
    #[allow(clippy::result_unit_err)]
    fn device_reset(&mut self) -> Result<(), ()>;
}
