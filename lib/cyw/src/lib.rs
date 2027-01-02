// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The protocol of the CYW43455, the Wi-Fi chip of a Raspberry Pi 5, over SDIO (stafeto#1925),
//! as much of it as needs no card and no register window. The chip is not trusted: it reads
//! frames from the air, so every length is checked against a limit and against the bytes that
//! are there, and no input panics. Register numbers, layouts and the order of the fields are
//! facts of the sources named in `NOTICE`.
//!
//! - [`erom`] reads the list of the cores of the chip and the size of its memory.
//! - [`sdpcm`] holds the header of a frame and the layout of a frame of several.
//! - [`command`] holds the commands of the driver, each with its name and length.
//! - [`up`] gives the firmware its table of countries and the country, and only then starts the
//!   radio.
//! - [`event`] reads the events of the firmware.
//! - [`load`] puts the firmware into the chip and starts it; [`nvram`] gives the board's settings
//!   the form it reads, and [`slot`] holds the place of both files in the image.
//! - [`scan`] keeps the networks a scan found.
//! - [`talk`] sends the commands to the running firmware and takes what it answers.
//! - [`link`] holds the sequence, the credit, the deadlines and the fault of one run of the chip.
//!
//! What a station in the air can choose (the bytes and the size of a data frame, of a scan
//! result or of an authentication frame) is dropped when it is wrong and never counts as a
//! fault: only the layout of the frames, which the chip makes itself, and a wait that does not
//! end do.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod command;
pub mod erom;
pub mod event;
pub mod link;
pub mod load;
pub mod nvram;
pub mod scan;
pub mod sdpcm;
pub mod slot;
pub mod talk;
pub mod up;

/// The little-endian word at `at`, or zero past the end. The caller has checked the length.
fn le16(bytes: &[u8], at: usize) -> u16 {
    bytes
        .get(at..at + 2)
        .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]))
}

fn le32(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn be16(bytes: &[u8], at: usize) -> u16 {
    le16(bytes, at).swap_bytes()
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    le32(bytes, at).swap_bytes()
}
