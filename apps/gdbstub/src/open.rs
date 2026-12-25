// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The session on a program, with its copy object.

use gdbstub::kernel::Calls;
use rt::handle::{Channel, Handle};

/// Opens the debug session on the program `pid`, whose notices come to
/// `channel`.
pub fn open(_pid: u32, _channel: &Handle<Channel>) -> Result<Calls, &'static str> {
    Err("this system opens no debug session")
}
