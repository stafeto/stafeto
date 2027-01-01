// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The layer service of stafeto (the layered file system, step C3 part A): the names of the
//! layered root, read only. This library holds what the service decides, apart from the calls to
//! the data file service and to the RAM file service (`Volume` and `Lower`): the format of the
//! COMPOSITION file (`composition`), the index of the names of the live layer (`index`) and its
//! construction from the volume in steps (`scan`), the walk of a path (`lookup`), the merged
//! listing of a directory (`listing`), the identity of a client (`identity`), the descriptions the
//! service keeps (`descriptions`), the answers to the requests (`names`) and the changes of names
//! (`change`). Part B of the stack of layers adds the sealing of a frozen layer: the fs-verity digest
//! (`verity`), the MANIFEST and the chain id (`manifest`), the canonical walk of a layer (`walk`), the
//! seal and the check (`seal`, `check`), the start from a MANIFEST (`feed`, `Scan::load_step`), the
//! writes of COMPOSITION (`commit`), and what the loop decides about the hash jobs and how the worker
//! shares its turns (`hashing`, `turns`). The program
//! (`main.rs`) is for stafeto alone.

#![cfg_attr(not(test), no_std)]

pub mod bounce;
pub mod buildwatch;
pub mod calls;
pub mod change;
pub mod changejob;
pub mod check;
pub mod commit;
pub mod composition;
pub mod copy;
pub mod cut;
pub mod descriptions;
pub mod feed;
pub mod freeze;
pub mod gaveup;
pub mod handles;
pub mod hashing;
pub mod identity;
pub mod index;
pub mod jobs;
pub mod lent;
pub mod listing;
pub mod lookup;
pub mod manifest;
pub mod names;
pub mod ops;
pub mod orders;
pub mod posted;
#[cfg(any(feature = "probe-die-first-request", feature = "probe-poison"))]
pub mod probedie;
#[cfg(any(test, feature = "probe-waits"))]
pub mod probewaits;
pub mod queue;
pub mod reaper;
pub mod remove;
pub mod scan;
pub mod seal;
pub mod sealwait;
pub mod sessions;
pub mod squash;
pub mod stamps;
pub mod starting;
pub mod turns;
pub mod verity;
pub mod volume;
pub mod walk;

#[cfg(test)]
mod change_tests;
#[cfg(test)]
mod testkit;
#[cfg(test)]
mod tests;
