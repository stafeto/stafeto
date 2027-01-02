// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The commands of the driver. The set is closed: every command has its name here and the
//! length of its value, so no caller can name a variable of the firmware on its own.

use crate::le32;

/// The bytes of the header of a command and of its answer.
pub const HEADER: usize = 16;
/// The most addresses of a multicast list.
pub const MULTICAST: usize = 32;
/// The bytes of the event mask.
pub const EVENT_MASK: usize = 24;
/// The most bytes of the table of countries one command carries.
pub const PIECE: usize = 1400;
/// The largest buffer of a command: the longest name, the header of a piece of the table of
/// countries and the piece.
pub const BUFFER: usize = 16 + LOAD_HEADER + PIECE;

const GET_VARIABLE: u32 = 262;
const SET_VARIABLE: u32 = 263;
/// The header of a piece of the table: flags, type, length and a sum the firmware does not read.
const LOAD_HEADER: usize = 12;
/// The version of the host's download, in the top of the flags, and the marks of the first and
/// the last piece.
const LOAD_VERSION: u16 = 1 << 12;
const LOAD_BEGIN: u16 = 0x2;
const LOAD_END: u16 = 0x4;
const LOAD_COUNTRIES: u16 = 2;
/// The bytes of the request of a scan in its two forms, without a channel.
const SCAN_V0: usize = 72;
const SCAN_V2: usize = 80;
const SCAN_START: u16 = 1;
const SCAN_PASSIVE: u8 = 1;
const ANY_NETWORK: u8 = 2;

const FLAG_ERROR: u32 = 1;
const FLAG_SET: u32 = 2;

/// A variable of the firmware the driver reads or writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variable {
    /// The version of the firmware, a text.
    Version,
    /// The address of the station.
    Address,
    EventMask,
    Country,
    /// The answers of the firmware to ARP and to neighbour solicitations.
    ArpOffload,
    ArpAnswers,
    NdAnswers,
    AllMulticast,
    /// A count and that many addresses.
    MulticastList,
    /// What the load of the table of countries ended with, zero for a table that was taken.
    CountriesStatus,
    /// The form of the request of a scan. A firmware that knows none refuses the read.
    ScanVersion,
}

impl Variable {
    pub const ALL: [Variable; 11] = [
        Variable::Version,
        Variable::Address,
        Variable::EventMask,
        Variable::Country,
        Variable::ArpOffload,
        Variable::ArpAnswers,
        Variable::NdAnswers,
        Variable::AllMulticast,
        Variable::MulticastList,
        Variable::CountriesStatus,
        Variable::ScanVersion,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Variable::Version => "ver",
            Variable::Address => "cur_etheraddr",
            Variable::EventMask => "event_msgs",
            Variable::Country => "country",
            Variable::ArpOffload => "arp_ol",
            Variable::ArpAnswers => "arpoe",
            Variable::NdAnswers => "ndoe",
            Variable::AllMulticast => "allmulti",
            Variable::MulticastList => "mcast_list",
            Variable::CountriesStatus => "clmload_status",
            Variable::ScanVersion => "scan_ver",
        }
    }

    /// The most bytes of the value an answer gives, none for a variable that is only written.
    pub const fn answer(self) -> Option<usize> {
        match self {
            Variable::Version => Some(128),
            Variable::Address => Some(6),
            Variable::Country => Some(12),
            Variable::CountriesStatus => Some(4),
            Variable::ScanVersion => Some(6),
            _ => None,
        }
    }

    /// Whether `value` may be written.
    pub fn takes(self, value: &[u8]) -> bool {
        let len = value.len();
        match self {
            Variable::Version
            | Variable::Address
            | Variable::CountriesStatus
            | Variable::ScanVersion => false,
            Variable::EventMask => len == EVENT_MASK,
            Variable::Country => len == 12,
            Variable::ArpOffload
            | Variable::ArpAnswers
            | Variable::NdAnswers
            | Variable::AllMulticast => len == 4,
            Variable::MulticastList => {
                let count = le32(value, 0) as usize;
                len >= 4 && count <= MULTICAST && len == 4 + 6 * count
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Request<'a> {
    Up,
    Down,
    /// Scans from here on are passive: the radio asks nothing of the air.
    PassiveOnly,
    Get(Variable),
    Set(Variable, &'a [u8]),
    /// A piece of the table of countries, at most [`PIECE`] bytes, in the order of the file.
    Countries {
        piece: &'a [u8],
        first: bool,
        last: bool,
    },
    /// A passive scan of every channel for any network, or its end: the radio listens and sends
    /// nothing. `v2` is the form of [`Variable::ScanVersion`] above zero, `sync` the number the
    /// events of the scan carry.
    Scan {
        v2: bool,
        abort: bool,
        sync: u16,
    },
}

/// A command ready to be framed.
pub(crate) struct Built {
    pub code: u32,
    pub set: bool,
    pub buffer: [u8; BUFFER],
    pub len: usize,
    /// The bytes an answer may bring.
    pub answer: usize,
}

impl Request<'_> {
    pub(crate) fn build(&self) -> Option<Built> {
        let mut built = Built {
            code: 0,
            set: true,
            buffer: [0; BUFFER],
            len: 0,
            answer: 0,
        };
        let named = |built: &mut Built, variable: Variable| {
            let name = variable.name().as_bytes();
            built.buffer[..name.len()].copy_from_slice(name);
            name.len() + 1
        };
        match *self {
            // The codes of "up" and "down", each with a word the firmware does not read.
            Request::Up => (built.code, built.len) = (2, 4),
            Request::Down => (built.code, built.len) = (3, 4),
            Request::PassiveOnly => {
                (built.code, built.len) = (49, 4);
                built.buffer[0] = 1;
            }
            Request::Get(variable) => {
                let answer = variable.answer()?;
                (built.code, built.set, built.answer) = (GET_VARIABLE, false, answer);
                built.len = named(&mut built, variable).max(answer);
            }
            Request::Set(variable, value) => {
                if !(cfg!(feature = "break-var-length") || variable.takes(value)) {
                    return None;
                }
                built.code = SET_VARIABLE;
                let at = named(&mut built, variable);
                built
                    .buffer
                    .get_mut(at..at + value.len())?
                    .copy_from_slice(value);
                built.len = at + value.len();
            }
            Request::Countries { piece, first, last } => {
                if piece.is_empty() || piece.len() > PIECE {
                    return None;
                }
                built.code = SET_VARIABLE;
                let at = text(&mut built, "clmload");
                let flags = LOAD_VERSION
                    | if first { LOAD_BEGIN } else { 0 }
                    | if last { LOAD_END } else { 0 };
                let header = &mut built.buffer[at..at + LOAD_HEADER];
                header[..2].copy_from_slice(&flags.to_le_bytes());
                header[2..4].copy_from_slice(&LOAD_COUNTRIES.to_le_bytes());
                header[4..8].copy_from_slice(&(piece.len() as u32).to_le_bytes());
                let at = at + LOAD_HEADER;
                built.buffer[at..at + piece.len()].copy_from_slice(piece);
                built.len = at + piece.len();
            }
            Request::Scan { v2, abort, sync } => {
                built.code = SET_VARIABLE;
                let at = text(&mut built, "escan");
                built.len = at + scan(&mut built.buffer[at..], v2, abort, sync);
            }
        }
        Some(built)
    }
}

/// Writes `name` and its zero at the start of the buffer.
fn text(built: &mut Built, name: &str) -> usize {
    built.buffer[..name.len()].copy_from_slice(name.as_bytes());
    name.len() + 1
}

/// The request of a passive scan into `out`, which is zero, and its length. The end of a scan
/// is a start on the one channel that is none.
fn scan(out: &mut [u8], v2: bool, abort: bool, sync: u16) -> usize {
    let size = if v2 { SCAN_V2 } else { SCAN_V0 };
    let len = size + if abort { 2 } else { 0 };
    out[..4].copy_from_slice(&(if v2 { 2u32 } else { 1 }).to_le_bytes());
    out[4..6].copy_from_slice(&SCAN_START.to_le_bytes());
    out[6..8].copy_from_slice(&sync.to_le_bytes());
    // Where the name of the network begins: the second form has a version and a length first.
    let name = if v2 {
        out[8..10].copy_from_slice(&2u16.to_le_bytes());
        out[10..12].copy_from_slice(&(len as u16).to_le_bytes());
        12
    } else {
        8
    };
    // No name: a length of zero and 32 bytes of room, then every address.
    let address = name + 36;
    out[address..address + 6].fill(0xff);
    out[address + 6] = ANY_NETWORK;
    // Then the kind of the scan (a byte, or a word after a byte of room), four times of the
    // firmware's choice and the count of channels.
    let times = if v2 {
        out[address + 8] = SCAN_PASSIVE;
        address + 12
    } else {
        out[address + 7] = SCAN_PASSIVE;
        address + 8
    };
    out[times..times + 16].fill(0xff);
    if abort {
        out[times + 16] = 1;
        out[size..len].fill(0xff);
    }
    len
}

/// Writes the header and the buffer of a command into `out`, which holds them.
pub(crate) fn encode(out: &mut [u8], built: &Built, id: u16, interface: u8) {
    let flags = u32::from(id) << 16
        | u32::from(interface & 0xf) << 12
        | if built.set { FLAG_SET } else { 0 };
    out[..4].copy_from_slice(&built.code.to_le_bytes());
    out[4..8].copy_from_slice(&(built.len as u32).to_le_bytes());
    out[8..12].copy_from_slice(&flags.to_le_bytes());
    out[12..HEADER].fill(0);
    out[HEADER..HEADER + built.len].copy_from_slice(&built.buffer[..built.len]);
}

/// The identifier, the refusal of the firmware and the data of an answer.
pub(crate) fn decode(bytes: &[u8]) -> Option<(u16, Option<i32>, &[u8])> {
    let data = bytes.get(HEADER..)?;
    let flags = le32(bytes, 8);
    let refused = (flags & FLAG_ERROR != 0).then(|| le32(bytes, 12) as i32);
    Some(((flags >> 16) as u16, refused, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_variable_takes_its_own_length_alone() {
        for variable in Variable::ALL {
            for len in 0..=BUFFER {
                let mut value = vec![0; len];
                if variable == Variable::MulticastList && len >= 4 {
                    value[0] = ((len - 4) / 6) as u8;
                }
                let right = match variable {
                    Variable::Version
                    | Variable::Address
                    | Variable::CountriesStatus
                    | Variable::ScanVersion => false,
                    Variable::EventMask => len == 24,
                    Variable::Country => len == 12,
                    Variable::MulticastList => len >= 4 && (len - 4) % 6 == 0 && len <= 4 + 6 * 32,
                    _ => len == 4,
                };
                assert_eq!(
                    Request::Set(variable, &value).build().is_some(),
                    right,
                    "a value of a wrong length: {variable:?} {len}"
                );
            }
        }
    }

    #[test]
    fn a_multicast_list_tells_its_own_count() {
        let mut value = [0; 16];
        value[0] = 3;
        assert!(
            Request::Set(Variable::MulticastList, &value)
                .build()
                .is_none()
        );
        value[0] = 2;
        assert!(
            Request::Set(Variable::MulticastList, &value)
                .build()
                .is_some()
        );
    }

    #[test]
    fn a_piece_of_the_table_tells_its_place_and_length() {
        let piece = [9; 3];
        let built = Request::Countries {
            piece: &piece,
            first: true,
            last: false,
        }
        .build()
        .unwrap();
        assert_eq!((built.code, built.set, built.len), (263, true, 8 + 12 + 3));
        assert_eq!(&built.buffer[..8], b"clmload\0");
        assert_eq!(
            built.buffer[8..23],
            [2, 0x10, 2, 0, 3, 0, 0, 0, 0, 0, 0, 0, 9, 9, 9]
        );
        for len in [0, PIECE + 1] {
            let piece = vec![0; len];
            let request = Request::Countries {
                piece: &piece,
                first: false,
                last: true,
            };
            assert!(request.build().is_none(), "a piece of {len} bytes");
        }
    }

    #[test]
    fn a_scan_asks_to_listen_and_never_to_send() {
        for (v2, abort, len) in [
            (false, false, 72),
            (false, true, 74),
            (true, false, 80),
            (true, true, 82),
        ] {
            let built = Request::Scan {
                v2,
                abort,
                sync: 0x0102,
            }
            .build()
            .unwrap();
            assert_eq!(&built.buffer[..6], b"escan\0");
            let value = &built.buffer[6..built.len];
            assert_eq!(value.len(), len, "{v2} {abort}");
            assert_eq!(value[..8], [if v2 { 2 } else { 1 }, 0, 0, 0, 1, 0, 2, 1]);
            let (name, kind, times) = if v2 { (12, 56, 60) } else { (8, 51, 52) };
            assert!(value[name..name + 36].iter().all(|&b| b == 0), "a name");
            assert_eq!(
                value[name + 36..name + 43],
                [255, 255, 255, 255, 255, 255, 2]
            );
            assert_eq!(value[kind], 1, "the scan is not passive");
            assert_eq!(value[times..times + 16], [255; 16]);
            let channels = &value[times + 16..];
            if abort {
                assert_eq!(channels, [1, 0, 0, 0, 255, 255]);
            } else {
                assert_eq!(channels, [0, 0, 0, 0]);
            }
            if v2 {
                assert_eq!(value[8..12], [2, 0, len as u8, 0]);
            }
        }
    }

    #[test]
    fn a_command_holds_its_name_and_value() {
        let built = Request::Set(Variable::ArpOffload, &[0; 4]).build().unwrap();
        let mut out = [0xff; HEADER + BUFFER];
        encode(&mut out, &built, 0x1234, 1);
        assert_eq!(out[..12], [7, 1, 0, 0, 11, 0, 0, 0, 2, 0x10, 0x34, 0x12]);
        assert_eq!(&out[HEADER..HEADER + 11], b"arp_ol\0\0\0\0\0");
        let built = Request::Get(Variable::Version).build().unwrap();
        assert_eq!(
            (built.code, built.set, built.len, built.answer),
            (262, false, 128, 128)
        );
        assert!(Request::Get(Variable::EventMask).build().is_none());
    }
}
