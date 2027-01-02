// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the POSIX process service decides apart from the calls it makes:
//! the table of its records (`records`), the table of images (`images`), the queue of the spawns that
//! wait (`queue`), the waits that wait (`waits`) and the rules of
//! signals (`signals`), the steps of the walks over the records
//! (`walk`), the controlling terminals of the sessions (`terminals`) and the timers
//! of the processes (`timers`). The program creates the
//! processes and keeps their handles; everything here builds for the host
//! too, where `cargo test -p posix-process-service` exercises it.

#![cfg_attr(not(test), no_std)]

pub mod budget;
#[cfg(any(feature = "debug", test))]
pub mod debug;
#[cfg(feature = "image-probe")]
pub mod image_probe;
pub mod images;
pub mod listing;
pub mod loaders;
pub mod orders;
pub mod placing;
pub mod queue;
pub mod queued;
pub mod reaping;
pub mod records;
pub mod rejoin;
pub mod roots;
pub mod shares;
pub mod signals;
pub mod stopping;
pub mod terminals;
pub mod timers;
pub mod waits;
pub mod walk;
