// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The low latency queue of sending (LLQ, #759, kernel decision llq, 2026-12-18): the
//! descriptors of a frame and its header go to the device in lines of 128 or 256 bytes, written
//! to a window of BAR 2 that the owner maps write-combined (`abi::WINDOW_WRITE_COMBINE`), and
//! the device reads the body of the frame from the host's memory. The numbers are definitions of
//! `ena_admin_defs.h` and `ena_eth_io_defs.h` (`NOTICE`); the logic is this library's own.
//!
//! What the driver chooses: the header inline in the first line of a frame, the first line
//! holding `BEFORE` descriptors (a meta descriptor and the first descriptor of the frame) and
//! then the header, the rest of the descriptors in the lines after it, `entry / 16` to a line,
//! and a doorbell after at most `burst` lines when the device limits the burst.

use crate::admin as adm;

/// The descriptors in the first line before the header: the meta descriptor of the frame and its
/// first descriptor.
pub const BEFORE: usize = 2;
/// The bytes of a descriptor of sending.
pub const DESC: usize = 16;
/// The lines a queue holds (`io::DEPTH`).
pub const LINES: u16 = crate::io::DEPTH;

/// The settings of the queue that the driver chose and the device accepted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// The bytes of a line: 128 or 256.
    pub entry: u16,
    /// The lines the device takes between two doorbells, 0 when the device sets no limit.
    pub burst: u16,
    /// Whether the device wants every frame to carry its meta descriptor (`DISABLE_META_CACHING`).
    pub meta_every_frame: bool,
}

impl Config {
    /// The bytes of header a first line holds after its descriptors.
    pub const fn header_max(&self) -> usize {
        self.entry as usize - BEFORE * DESC
    }

    /// The descriptors in a line after the first.
    pub const fn per_line(&self) -> usize {
        self.entry as usize / DESC
    }

    /// The lines a frame of `descs` descriptors, the meta descriptor among them, takes.
    pub const fn lines_for(&self, descs: usize) -> usize {
        if descs <= BEFORE {
            1
        } else {
            1 + (descs - BEFORE).div_ceil(self.per_line())
        }
    }
}

/// What the device said when the queue was made, with the choice: where the lines of the queue
/// lie in BAR 2 (`llq_descriptors_offset` of the answer of CREATE_SQ).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Info {
    pub config: Config,
    pub offset: u32,
}

/// What `GET_FEATURE` of LLQ lists (`ena_admin_feature_llq_desc`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caps {
    pub max_queues: u32,
    pub max_depth: u32,
    pub header_location: u16,
    pub entry_sizes: u16,
    pub descs_before: u16,
    pub stride: u16,
    pub accel_flags: u16,
    pub burst_bytes: u16,
}

impl Caps {
    /// The configuration the driver wants out of `self`, or None when the device lacks a setting
    /// the driver needs: the header inline, two descriptors before it, several descriptors to a
    /// line, a line of 128 bytes (or 256), and a queue as deep as the pair's.
    pub fn choose(&self) -> Option<Config> {
        if self.max_queues == 0
            || self.max_depth < u32::from(LINES)
            || self.header_location & adm::LLQ_INLINE_HEADER == 0
            || self.descs_before & adm::LLQ_BEFORE_2 == 0
            || self.stride & adm::LLQ_MULTIPLE_DESCS == 0
        {
            return None;
        }
        let entry = if self.entry_sizes & adm::LLQ_ENTRY_128 != 0 {
            128
        } else if self.entry_sizes & adm::LLQ_ENTRY_256 != 0 {
            256
        } else {
            return None;
        };
        let limited = self.accel_flags & 1 << adm::LLQ_LIMIT_TX_BURST != 0;
        Some(Config {
            entry,
            burst: if limited {
                (self.burst_bytes / entry).max(1)
            } else {
                0
            },
            meta_every_frame: self.accel_flags & 1 << adm::LLQ_DISABLE_META_CACHING != 0,
        })
    }

    /// The flags of acceleration the driver enables: those the device lists.
    pub fn enabled_flags(&self) -> u16 {
        self.accel_flags & (1 << adm::LLQ_DISABLE_META_CACHING | 1 << adm::LLQ_LIMIT_TX_BURST)
    }
}

/// The window of BAR 2 the lines are written to: write-combined memory with side effects on
/// reading none that the owner may rely on, so this type has no way to read it, and no copy
/// routine: a line goes in 64-bit stores in ascending order, which the processor merges into
/// one write of the line to the device.
#[derive(Clone, Copy, Debug)]
pub struct Window {
    va: usize,
    len: usize,
}

impl Window {
    /// The window of `len` bytes at `va`.
    ///
    /// # Safety
    ///
    /// `va` is the start of `len` bytes of memory the owner mapped writable (write-combined on a
    /// real device, plain memory in a test), valid for as long as the window is used, and
    /// 8-byte aligned.
    pub const unsafe fn new(va: usize, len: usize) -> Window {
        Window { va, len }
    }

    /// The bytes of the window.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the window has no bytes.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Writes `words` from byte `offset` on, in ascending order, one 64-bit store each. False,
    /// and nothing written, for a range outside the window or an offset off a word.
    pub fn write_words(&self, offset: usize, words: &[u64]) -> bool {
        let end = offset.checked_add(8 * words.len());
        if !offset.is_multiple_of(8) || end.is_none_or(|end| end > self.len) {
            return false;
        }
        for (i, &word) in words.iter().enumerate() {
            // SAFETY: the range lies in the window (`new`), and the offset is a multiple of 8
            // from an address that is.
            unsafe { core::ptr::write_volatile((self.va + offset + 8 * i) as *mut u64, word) };
        }
        true
    }
}
