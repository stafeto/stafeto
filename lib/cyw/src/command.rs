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
/// The largest buffer of a command: the longest name and the longest value.
pub const BUFFER: usize = 16 + 4 + 6 * MULTICAST + 60;

const GET_VARIABLE: u32 = 262;
const SET_VARIABLE: u32 = 263;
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
}

impl Variable {
    pub const ALL: [Variable; 9] = [
        Variable::Version,
        Variable::Address,
        Variable::EventMask,
        Variable::Country,
        Variable::ArpOffload,
        Variable::ArpAnswers,
        Variable::NdAnswers,
        Variable::AllMulticast,
        Variable::MulticastList,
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
        }
    }

    /// The most bytes of the value an answer gives, none for a variable that is only written.
    pub const fn answer(self) -> Option<usize> {
        match self {
            Variable::Version => Some(128),
            Variable::Address => Some(6),
            Variable::Country => Some(12),
            _ => None,
        }
    }

    /// Whether `value` may be written.
    pub fn takes(self, value: &[u8]) -> bool {
        let len = value.len();
        match self {
            Variable::Version | Variable::Address => false,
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
    Get(Variable),
    Set(Variable, &'a [u8]),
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
        }
        Some(built)
    }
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
                    Variable::Version | Variable::Address => false,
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
