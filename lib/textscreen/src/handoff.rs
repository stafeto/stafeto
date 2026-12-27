// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What init tells the program that gets the window over a frame buffer: the bytes init appends
//! to its arguments. The window itself comes in the start data under the name `fb`.

use core::fmt;

use crate::{Format, Layout};

/// The bytes of a `Handoff` among the arguments.
pub const HANDOFF_LEN: usize = 24;

/// Why there is no frame buffer to use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The device tree does not parse.
    Tree,
    /// No node `/chosen/framebuffer*`.
    Absent,
    /// The node's `status` is something else than `okay`.
    Disabled,
    /// A property is missing or has another length than one cell or one string.
    Property,
    Format,
    /// The sides or the stride are out of range.
    Shape,
    /// `reg` is missing, or shorter than the picture.
    Size,
    /// The start is no whole page, or the range ends above 4 GiB.
    Address,
    /// The range meets the memory of the tree.
    InMemory,
    /// The range meets a device another window of init's table holds.
    InDevice,
    /// The range meets memory the tree reserves (`memreserve`, `/reserved-memory`), or the
    /// reservations do not parse.
    Reserved,
}

/// The causes in the order of their codes, from 1.
const REFUSALS: [Refusal; 11] = [
    Refusal::Tree,
    Refusal::Absent,
    Refusal::Disabled,
    Refusal::Property,
    Refusal::Format,
    Refusal::Shape,
    Refusal::Size,
    Refusal::Address,
    Refusal::InMemory,
    Refusal::InDevice,
    Refusal::Reserved,
];

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Refusal::Tree => "no device tree",
            Refusal::Absent => "no node /chosen/framebuffer",
            Refusal::Disabled => "the node is disabled",
            Refusal::Property => "a property is missing or broken",
            Refusal::Format => "the format is not one the console draws",
            Refusal::Shape => "the sides or the stride are out of range",
            Refusal::Size => "reg does not hold the picture",
            Refusal::Address => "the address does not fit a window",
            Refusal::InMemory => "the range lies in memory",
            Refusal::InDevice => "the range lies in a device",
            Refusal::Reserved => "the range lies in reserved memory",
        })
    }
}

/// A frame buffer a program may draw into, or why there is none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handoff {
    Buffer {
        /// The physical address, for the lines a program prints.
        base: u64,
        layout: Layout,
    },
    None(Refusal),
}

const FORMATS: [Format; 5] = [
    Format::R5g6b5,
    Format::X8r8g8b8,
    Format::A8r8g8b8,
    Format::X8b8g8r8,
    Format::A8b8g8r8,
];

impl Handoff {
    pub fn to_bytes(self) -> [u8; HANDOFF_LEN] {
        let mut out = [0; HANDOFF_LEN];
        match self {
            Handoff::Buffer { base, layout } => {
                out[..8].copy_from_slice(&base.to_le_bytes());
                out[8..12].copy_from_slice(&layout.width().to_le_bytes());
                out[12..16].copy_from_slice(&layout.height().to_le_bytes());
                out[16..20].copy_from_slice(&layout.stride().to_le_bytes());
                out[20] = FORMATS
                    .iter()
                    .position(|&f| f == layout.format())
                    .unwrap_or(0) as u8;
            }
            Handoff::None(why) => {
                out[21] = 1 + REFUSALS.iter().position(|&r| r == why).unwrap_or(0) as u8;
            }
        }
        out
    }

    /// `None` for bytes `to_bytes` does not write.
    pub fn from_bytes(bytes: &[u8]) -> Option<Handoff> {
        let bytes: &[u8; HANDOFF_LEN] = bytes.try_into().ok()?;
        if bytes[21] != 0 {
            return REFUSALS
                .get(usize::from(bytes[21]) - 1)
                .map(|&why| Handoff::None(why));
        }
        let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap_or_default());
        let format = *FORMATS.get(usize::from(bytes[20]))?;
        Some(Handoff::Buffer {
            base: u64::from_le_bytes(bytes[..8].try_into().ok()?),
            layout: Layout::new(word(8), word(12), word(16), format)?,
        })
    }
}
