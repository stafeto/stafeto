// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What init decides (spec 13.4), apart from the calls it makes: its table
//! of services and the checks of it, the order it starts them in, the
//! labels it gives, the pause before a restart and the mark of a broken
//! service, the watchdog, the quota an instance needs, and the jobs of
//! its worker thread with the worker's level. The program only calls
//! these functions; everything here builds for the host too, where
//! `cargo test -p init` exercises it.

#![cfg_attr(not(test), no_std)]

pub mod allowance;
pub mod bootdata;
pub mod budgets;
#[cfg(feature = "cost")]
pub mod cost;
pub mod device;
pub mod die;
pub mod ethernet;
pub mod feed;
pub mod framebuffer;
pub mod holders;
pub mod identity;
pub mod labels;
pub mod mirror;
pub mod overrun;
pub mod quota;
pub mod resolve;
pub mod restart;
pub mod safe;
pub mod shutdown;
pub mod silent;
pub mod ssh_key;
pub mod stamps;
pub mod status;
pub mod table;
pub mod waits;
pub mod watch;
pub mod work;

/// The size of a page (spec 7.3).
pub const PAGE: u64 = bootimg::PAGE_SIZE;
