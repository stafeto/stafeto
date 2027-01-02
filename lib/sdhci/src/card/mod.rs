// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! An SD memory card behind the controller: the driver of its requests (`Sd`) and the pure
//! readers of what the card says about itself.

mod driver;
mod registers;

#[cfg(feature = "diagnose")]
pub(crate) use driver::Mode;
pub(crate) use driver::READING_COMMANDS;
pub use driver::{
    CELL, CELLS, CELLS_BYTES, Completion, Config, Event, Failure, Info, Kind, Outcome, REQUEST_NS,
    Reject, START_NS, Sd, TRIES, TRY_NS,
};
pub use registers::*;
