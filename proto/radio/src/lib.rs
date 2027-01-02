// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The protocol of the power service of the radio chip (services/radio-power, stafeto#1928),
//! proto_wire.
//!
//! | Method | Session | Request | Reply |
//! |---|---|---|---|
//! | RAISE (1) | of a driver of one half | the header alone | status, once that half answers |
//!
//! Which line a session may raise is a mark init puts into its label by the name of the client's
//! record: [`BT_MARK`] for `bthci`, [`WLAN_MARK`] for `wlan`; a session without a mark gets
//! [`NOT_ALLOWED`]. The line stays up while the session lives and goes down when its last handle
//! is gone, so a client resets its half by closing the session and asking init for a new one. A
//! line has one holder: a new session that comes before the end of the old one is heard gets
//! [`BUSY`] and asks again.

#![no_std]

use proto_wire::Status;

pub const VERSION: u16 = 1;

/// The name of the service in init's tables.
pub const NAME: &str = "radio-power";

/// The one method.
pub const RAISE: u16 = 1;

/// The methods of the build for the probe alone (feature `probe` of the service). WORDS gives
/// the [`WORDS_COUNT`] words the service reaches (mux 0x108, mux 0x10c, pulls 0x114, pulls
/// 0x118, data, directions), then for `WL_ON` and `BT_ON` the time of the last rise and of the
/// last fall in ns. START lets the service take the words over: until then it writes nothing.
pub const WORDS: u16 = 2;
pub const START: u16 = 3;
pub const WORDS_COUNT: usize = 6;

/// The marks of the labels of the sessions.
pub const BT_MARK: u64 = 1 << 52;
pub const WLAN_MARK: u64 = 1 << 51;

/// Another session holds the line.
pub const BUSY: u32 = 1501;
/// A pin of the half holds what the service does not know: the half stays off.
pub const PINS: u32 = 1502;
/// The session has no line.
pub const NOT_ALLOWED: u32 = 1503;

pub fn code(code: u32) -> Status {
    Status::from_code(code)
}
