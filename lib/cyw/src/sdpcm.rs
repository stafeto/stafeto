// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! SDPCM, the frames of the chip on function 2. A frame begins with its length and the
//! complement of it, then eight bytes: the sequence, the channel, a hint of the next length,
//! the offset of the data, the flow mask and the window of the sender. A frame of several
//! (glom) is told by a list of lengths in a frame of its own.

use crate::le16;

/// The bytes of the header.
pub const HEADER: usize = 12;
/// The largest frame, the size of a cell of the transfer.
pub const CELL: usize = 32 << 10;
/// The largest data frame that is taken: above it a frame is dropped.
pub const DATA_MAX: usize = 2048;
/// The largest number of frames in a frame of several.
pub const SUBFRAMES: usize = 32;
/// The block of a transfer of function 2, to which a frame of several is rounded.
pub const BLOCK: usize = 512;

pub const CONTROL: u8 = 0;
pub const EVENT: u8 = 1;
pub const DATA: u8 = 2;
pub const GLOM: u8 = 3;

/// The layout of a frame is wrong. The chip makes the layout itself, so this counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// Fewer bytes than the header or than the length says.
    Short,
    /// The complement of the length does not fit.
    Check,
    /// A length below the header or above the cell.
    Length,
    /// A data offset below the header or past the length.
    Offset,
    /// A channel that has no place here.
    Channel,
    /// A window more than 64 frames ahead.
    Window,
    /// A list of lengths that is no list: empty or odd, or a slot too short.
    List,
    /// A list of more than [`SUBFRAMES`] frames.
    Parts,
    /// The slots of a list do not fit in a cell.
    Sum,
    /// A frame inside a frame of several does not fit its slot, or the whole does not fit the
    /// list.
    Subframe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub len: usize,
    pub sequence: u8,
    pub channel: u8,
    /// The frame holds the list of lengths of a frame of several.
    pub list: bool,
    /// The hint of the length of the next frame, zero when there is none or it is too large.
    pub next: usize,
    pub offset: usize,
    pub flow: u8,
    pub window: u8,
}

/// The header of the first bytes of a frame. `None`: there is nothing more to read.
pub fn parse(bytes: &[u8]) -> Result<Option<Header>, Layout> {
    let head: &[u8; HEADER] = bytes
        .get(..HEADER)
        .and_then(|h| h.try_into().ok())
        .ok_or(Layout::Short)?;
    let (len, check) = (le16(head, 0), le16(head, 2));
    if len == 0 && check == 0 {
        return Ok(None);
    }
    if len != !check {
        return Err(Layout::Check);
    }
    let len = usize::from(len);
    if !(HEADER..=CELL).contains(&len) {
        return Err(Layout::Length);
    }
    let offset = usize::from(head[7]);
    if offset < HEADER || offset > len {
        return Err(Layout::Offset);
    }
    let next = usize::from(head[6]) << 4;
    Ok(Some(Header {
        len,
        sequence: head[4],
        channel: head[5] & 0xf,
        list: head[5] & 0x80 != 0,
        next: if next > DATA_MAX { 0 } else { next },
        offset,
        flow: head[8],
        window: head[9],
    }))
}

/// Writes the header of a frame of `len` bytes that is sent: its data follows the header.
/// `len` is between [`HEADER`] and [`CELL`].
pub fn write(head: &mut [u8; HEADER], len: usize, sequence: u8, channel: u8) {
    let len = len as u16;
    head[..2].copy_from_slice(&len.to_le_bytes());
    head[2..4].copy_from_slice(&(!len).to_le_bytes());
    head[4..].copy_from_slice(&[sequence, channel, 0, HEADER as u8, 0, 0, 0, 0]);
}

/// The slots of a frame of several, as its list tells them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct List {
    slots: [u16; SUBFRAMES],
    count: usize,
    sum: usize,
}

impl List {
    /// The bytes of the transfer that brings the frame.
    pub fn transfer(&self) -> usize {
        self.sum.next_multiple_of(BLOCK)
    }

    pub fn parse(data: &[u8]) -> Result<List, Layout> {
        let count = data.len() / 2;
        if !data.len().is_multiple_of(2) || count == 0 {
            return Err(Layout::List);
        }
        if count > SUBFRAMES {
            return Err(Layout::Parts);
        }
        let mut list = List {
            slots: [0; SUBFRAMES],
            count,
            sum: 0,
        };
        for (i, slot) in list.slots[..count].iter_mut().enumerate() {
            *slot = le16(data, 2 * i);
            // The first slot also holds the header of the whole.
            if usize::from(*slot) < if i == 0 { 2 * HEADER } else { HEADER } {
                return Err(Layout::List);
            }
            list.sum += usize::from(*slot);
        }
        if !cfg!(feature = "break-glom-sum") && list.sum > CELL {
            return Err(Layout::Sum);
        }
        Ok(list)
    }

    /// The header of the whole and its frames, every one checked before the first is given out.
    pub fn split<'a>(&self, bytes: &'a [u8]) -> Result<(Header, Subframes<'a>), Layout> {
        let whole = parse(bytes)?.ok_or(Layout::Subframe)?;
        if whole.channel != GLOM || whole.list {
            return Err(Layout::Channel);
        }
        if whole.len.next_multiple_of(BLOCK) != self.transfer() || bytes.len() < whole.len {
            return Err(Layout::Subframe);
        }
        let frames = Subframes {
            bytes: &bytes[..whole.len],
            list: *self,
            start: whole.offset,
            end: 0,
            index: 0,
        };
        let mut check = frames;
        while check.index < self.count {
            check.read()?;
        }
        Ok((whole, frames))
    }
}

/// The frames of a frame of several: the channel and the data of each.
#[derive(Clone, Copy, Debug)]
pub struct Subframes<'a> {
    bytes: &'a [u8],
    list: List,
    start: usize,
    end: usize,
    index: usize,
}

impl<'a> Subframes<'a> {
    /// Reads the frame of the next slot.
    fn read(&mut self) -> Result<(u8, &'a [u8]), Layout> {
        let bytes: &'a [u8] = self.bytes;
        self.end += usize::from(self.list.slots[self.index]);
        let place = bytes
            .get(self.start..self.end.min(bytes.len()))
            .ok_or(Layout::Subframe)?;
        let sub = parse(place)?.ok_or(Layout::Subframe)?;
        if sub.len > place.len() {
            return Err(Layout::Subframe);
        }
        // Nothing nested, and no answer to a command inside.
        if (sub.channel != DATA && sub.channel != EVENT) || sub.list {
            return Err(Layout::Channel);
        }
        self.start = self.end;
        self.index += 1;
        Ok((sub.channel, &place[sub.offset..sub.len]))
    }
}

impl<'a> Iterator for Subframes<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.index == self.list.count {
            return None;
        }
        self.read().ok()
    }
}
