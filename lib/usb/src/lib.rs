// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What a USB host reads from a device: the standard descriptors (USB 2.0,
//! chapter 9), the hub descriptor and port status (USB 2.0, chapter 11),
//! and the boot reports of a keyboard and a mouse (HID 1.11, appendix B)
//! with the key numbers of the input protocol.
//!
//! Every byte comes from a device nobody trusts. The functions take the bytes
//! that arrived, whatever length the device claimed, keep their results in
//! fixed room, allocate nothing and panic on no input. An [`Error`] concerns
//! the device that gave the bytes and no other.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod descriptor;
pub mod hid;
pub mod hub;
pub mod keys;

#[cfg(test)]
mod tests;

/// The speed of a device, as its port told it (USB 2.0, 5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Speed {
    Low,
    Full,
    High,
}

/// Why the bytes of a device are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Fewer bytes than the structure has, received or claimed by its length.
    Short,
    /// The descriptor type is another one.
    Type,
    /// A descriptor length below 2: the walk cannot go on.
    Length,
    /// A field holds a value the specification excludes.
    Field,
}

/// The 16-bit number at `at`, low byte first (USB 2.0, 8.1).
fn word(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
}
