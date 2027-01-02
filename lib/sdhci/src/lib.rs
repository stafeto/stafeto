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
//!
//! The controller is driven by an engine private to the crate (`engine`), and what may be sent
//! is said by the module over it: `card` for an SD memory card, `sdio` for an SDIO card. An
//! owner of one has no way to the engine, so a `card::Sd` sends the commands of a memory card
//! alone, and with it the promise of `WriteBlocks` holds.
//!
//! The pinned stable compiler does not check the error code of a `compile_fail` test: any
//! error passes it. Each one therefore stands beside a twin that compiles and differs from it in
//! the private name alone.
//!
//! The engine is a private module:
//!
//! ```
//! use sdhci::regs as _;
//! ```
//!
//! ```compile_fail,E0603
//! use sdhci::engine as _;
//! ```
//!
//! Its types are not given out at the root of the crate either:
//!
//! ```
//! use sdhci::Sd as _;
//! ```
//!
//! ```compile_fail,E0432
//! use sdhci::Engine as _;
//! ```
//!
//! ```
//! use sdhci::Wake as _;
//! ```
//!
//! ```compile_fail,E0432
//! use sdhci::Cmd as _;
//! ```
//!
//! A driver does not give its engine out:
//!
//! ```
//! fn part<P: sdhci::Platform>(sd: &sdhci::card::Sd<P>) {
//!     let _ = &sd.info();
//! }
//! ```
//!
//! ```compile_fail,E0616
//! fn part<P: sdhci::Platform>(sd: &sdhci::card::Sd<P>) {
//!     let _ = &sd.engine;
//! }
//! ```

#![cfg_attr(not(test), no_std)]

pub mod card;
mod engine;
#[cfg(target_os = "none")]
pub mod mmio;
pub mod regs;
pub mod sdio;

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
