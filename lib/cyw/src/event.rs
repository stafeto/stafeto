// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The data frames and the events of the firmware. Both begin with four bytes: the version of
//! the protocol, the priority, the interface and the words between the header and the
//! Ethernet frame. An event is an Ethernet frame of type 0x886c with the vendor's mark. It is
//! taken from the event channel alone: a station in the air can send a data frame of that
//! type, and it must not pass for the firmware.

use crate::command::EVENT_MASK;
use crate::{be16, be32};

pub const ETHERTYPE_EVENT: u16 = 0x886c;
const VENDOR: [u8; 3] = [0, 0x10, 0x18];
const SUBTYPE_EVENT: u16 = 1;
/// The bytes of an event before its data.
pub const HEADER: usize = 72;
/// The most data of an event.
pub const DATA_MAX: usize = 8 << 10;

pub const SET_SSID: u32 = 0;
pub const AUTH: u32 = 3;
pub const DEAUTH: u32 = 5;
pub const DEAUTH_IND: u32 = 6;
pub const ASSOC: u32 = 7;
pub const REASSOC: u32 = 9;
pub const DISASSOC: u32 = 11;
pub const DISASSOC_IND: u32 = 12;
pub const LINK: u32 = 16;
pub const MIC_ERROR: u32 = 17;
pub const COUNTRY_CHANGED: u32 = 47;
pub const INTERFACE: u32 = 54;
pub const SCAN_RESULT: u32 = 69;
pub const AUTH_REQUEST: u32 = 187;
pub const AUTH_FRAME: u32 = 188;
pub const FRAME_SENT: u32 = 189;
pub const FRAME_OFF_CHANNEL: u32 = 190;

/// The events the driver asks for. Every other code is dropped.
pub const WANTED: [u32; 17] = [
    SET_SSID,
    AUTH,
    DEAUTH,
    DEAUTH_IND,
    ASSOC,
    REASSOC,
    DISASSOC,
    DISASSOC_IND,
    LINK,
    MIC_ERROR,
    COUNTRY_CHANGED,
    INTERFACE,
    SCAN_RESULT,
    AUTH_REQUEST,
    AUTH_FRAME,
    FRAME_SENT,
    FRAME_OFF_CHANNEL,
];

/// The mask of [`WANTED`], the value of the variable `event_msgs`.
pub const fn mask() -> [u8; EVENT_MASK] {
    let mut mask = [0; EVENT_MASK];
    let mut i = 0;
    while i < WANTED.len() {
        mask[WANTED[i] as usize / 8] |= 1 << (WANTED[i] % 8);
        i += 1;
    }
    mask
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    /// The four bytes before the Ethernet frame are of another version or reach past it.
    Prefix,
    /// An Ethernet frame too short for what it says it is.
    Short,
    /// Not the vendor's event.
    Vendor,
    /// The event tells more data than the frame holds, or more than [`DATA_MAX`].
    Length,
}

/// An Ethernet frame and the interface it belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub interface: u8,
    pub ethernet: &'a [u8],
}

/// Takes off the four bytes and the words before the Ethernet frame.
pub fn frame(payload: &[u8]) -> Result<Frame<'_>, Bad> {
    let &[flags, _, interface, words, ..] = payload else {
        return Err(Bad::Prefix);
    };
    let ethernet = payload
        .get(4 + 4 * usize::from(words)..)
        .ok_or(Bad::Prefix)?;
    if flags >> 4 != 2 {
        return Err(Bad::Prefix);
    }
    if ethernet.len() < 14 {
        return Err(Bad::Short);
    }
    Ok(Frame {
        interface: interface & 0xf,
        ethernet,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event<'a> {
    pub code: u32,
    pub status: u32,
    pub reason: u32,
    pub flags: u16,
    pub auth_type: u32,
    pub interface: u8,
    pub bss: u8,
    /// The station or access point the event is about.
    pub address: [u8; 6],
    pub data: &'a [u8],
}

/// Reads an event from an Ethernet frame of the event channel.
pub fn parse(ethernet: &[u8]) -> Result<Event<'_>, Bad> {
    if ethernet.len() < HEADER {
        return Err(Bad::Short);
    }
    if be16(ethernet, 12) != ETHERTYPE_EVENT
        || ethernet[19..22] != VENDOR
        || be16(ethernet, 22) != SUBTYPE_EVENT
    {
        return Err(Bad::Vendor);
    }
    let told = be32(ethernet, 44) as usize;
    let held = ethernet.len() - HEADER;
    let len = if cfg!(feature = "break-event-len") {
        told.min(held)
    } else {
        told
    };
    if len > DATA_MAX || len > held {
        return Err(Bad::Length);
    }
    let mut address = [0; 6];
    address.copy_from_slice(&ethernet[48..54]);
    Ok(Event {
        flags: be16(ethernet, 26),
        code: be32(ethernet, 28),
        status: be32(ethernet, 32),
        reason: be32(ethernet, 36),
        auth_type: be32(ethernet, 40),
        interface: ethernet[70],
        bss: ethernet[71],
        address,
        data: &ethernet[HEADER..HEADER + len],
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// An event frame with `data`, behind the four bytes of the protocol.
    pub(crate) fn made(code: u32, status: u32, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x20, 0, 0, 0];
        frame.extend([0; 12]);
        frame.extend(ETHERTYPE_EVENT.to_be_bytes());
        frame.extend([0x80, 0x01, 0, 0, 0, 0, 0x10, 0x18, 0, 1]);
        frame.extend([0, 2, 0, 0]);
        frame.extend(code.to_be_bytes());
        frame.extend(status.to_be_bytes());
        frame.extend([0; 8]);
        frame.extend((data.len() as u32).to_be_bytes());
        frame.extend([2, 0, 0, 0, 0, 1]);
        frame.extend([0; 18]);
        frame.extend(data);
        frame
    }

    #[test]
    fn an_event_gives_its_fields_and_data() {
        let bytes = made(SCAN_RESULT, 8, &[1, 2, 3]);
        let frame = frame(&bytes).unwrap();
        let event = parse(frame.ethernet).unwrap();
        assert_eq!((event.code, event.status), (SCAN_RESULT, 8));
        assert_eq!(event.address, [2, 0, 0, 0, 0, 1]);
        assert_eq!(event.data, [1, 2, 3]);
    }

    #[test]
    fn an_event_holds_the_data_it_tells() {
        let bytes = made(LINK, 0, &[0; 8]);
        let cut = &bytes[4..bytes.len() - 1];
        assert_eq!(
            parse(cut),
            Err(Bad::Length),
            "an event that tells more data than the frame holds was taken"
        );
        let long = made(LINK, 0, &[0; DATA_MAX + 1]);
        assert_eq!(parse(&long[4..]), Err(Bad::Length));
    }

    #[test]
    fn a_wrong_prefix_or_mark_is_refused() {
        assert_eq!(frame(&[0x20, 0, 0]), Err(Bad::Prefix));
        assert_eq!(frame(&[0x20, 0, 0, 9, 1, 2]), Err(Bad::Prefix));
        let mut bytes = made(LINK, 0, &[]);
        bytes[0] = 0x10;
        assert_eq!(frame(&bytes), Err(Bad::Prefix));
        bytes[4 + 19] = 1;
        assert_eq!(parse(&bytes[4..]), Err(Bad::Vendor));
        assert_eq!(parse(&bytes[4..40]), Err(Bad::Short));
    }

    #[test]
    fn the_mask_has_the_wanted_events_alone() {
        let mask = mask();
        for code in 0..8 * EVENT_MASK as u32 {
            let set = mask[code as usize / 8] & 1 << (code % 8) != 0;
            assert_eq!(set, WANTED.contains(&code), "{code}");
        }
    }
}
