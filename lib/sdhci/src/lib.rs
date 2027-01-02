// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A driver of an SD card behind a standard SD host controller as a library. The owner of the
//! controller maps its registers and two DMA objects (one page for the descriptor table and the
//! short data blocks, and the cells) and gives the driver a `Platform` (the registers, a clock,
//! the barriers, the cache maintenance and the console) and the two `Region`s.
//!
//! The driver is one state machine that `Sd::poll` advances: it starts the host and the card,
//! runs one request at a time (read, write, flush) and recovers after errors. Every wait ends by
//! the clock of the platform; `Sd::wake` says when the next step is due.
//!
//! What the driver keeps of the state the firmware left: the power of the card and the voltage
//! of the lines. It never resets the whole controller, which would clear both. It has no command
//! that erases, locks or reprograms a card, and its write command takes a `WriteBlocks` of
//! `sd-window` alone, so it writes inside the partition of this system only.
//!
//! The numbers are those of the SD Host Controller Simplified Specification 4.20 and the
//! Physical Layer Simplified Specification 9.10; the section numbers are named beside them. No
//! code of another system is part of this library.

#![cfg_attr(not(test), no_std)]

pub mod card;
mod engine;
#[cfg(target_os = "none")]
pub mod mmio;
pub mod regs;

#[cfg(any(test, feature = "model"))]
pub mod model;

// The tests of the writes; a build that only reads has tests of its own (`card/driver.rs`).
#[cfg(all(test, not(feature = "read-only")))]
mod tests;

pub use card::{
    CELL, CELLS, CELLS_BYTES, Completion, Config, Event, Failure, Info, Kind, Outcome, Reject, Sd,
};
pub use engine::{Platform, Region, SCRATCH_AT, TABLE_BYTES, Wake};
pub use sd_window::{ReadBlocks, WriteBlocks};
