// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The events and the return parameters of the commands the driver reads itself (Core
//! Specification, Vol 4, Part E, 7.4 and 7.7). A length that does not fit is an error of the
//! chip. The return parameters include the status in their first byte.

pub const COMMAND_COMPLETE: u8 = 0x0e;
pub const COMMAND_STATUS: u8 = 0x0f;
pub const HARDWARE_ERROR: u8 = 0x10;
pub const LE_META: u8 = 0x3e;

/// The length of the name of the chip.
pub const NAME: usize = 248;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    CommandComplete {
        /// The commands the chip takes now.
        credits: u8,
        opcode: u16,
        params: &'a [u8],
    },
    CommandStatus {
        status: u8,
        credits: u8,
        opcode: u16,
    },
    HardwareError {
        code: u8,
    },
    LeMeta {
        subevent: u8,
        params: &'a [u8],
    },
    Other {
        code: u8,
        params: &'a [u8],
    },
}

/// A length that does not fit what it belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bad;

pub fn parse(code: u8, params: &[u8]) -> Result<Event<'_>, Bad> {
    Ok(match (code, params) {
        (COMMAND_COMPLETE, &[credits, low, high, ref params @ ..]) => Event::CommandComplete {
            credits,
            opcode: u16::from_le_bytes([low, high]),
            params,
        },
        (COMMAND_STATUS, &[status, credits, low, high]) => Event::CommandStatus {
            status,
            credits,
            opcode: u16::from_le_bytes([low, high]),
        },
        (HARDWARE_ERROR, &[code]) => Event::HardwareError { code },
        (LE_META, &[subevent, ref params @ ..]) => Event::LeMeta { subevent, params },
        (COMMAND_COMPLETE | COMMAND_STATUS | HARDWARE_ERROR | LE_META, _) => return Err(Bad),
        _ => Event::Other { code, params },
    })
}

/// The return of Read Local Version Information.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    pub hci: u8,
    pub hci_revision: u16,
    pub lmp: u8,
    pub manufacturer: u16,
    /// Names the chip: 0x6119 is the BCM4345C0.
    pub lmp_subversion: u16,
}

impl Version {
    pub fn parse(params: &[u8]) -> Result<Version, Bad> {
        let &[_, hci, r0, r1, lmp, m0, m1, s0, s1] = params else {
            return Err(Bad);
        };
        Ok(Version {
            hci,
            hci_revision: u16::from_le_bytes([r0, r1]),
            lmp,
            manufacturer: u16::from_le_bytes([m0, m1]),
            lmp_subversion: u16::from_le_bytes([s0, s1]),
        })
    }
}

/// The name in the return of Read Local Name, up to its first zero.
pub fn local_name(params: &[u8]) -> Result<&[u8], Bad> {
    let (_, name) = params.split_first().ok_or(Bad)?;
    if name.len() != NAME {
        return Err(Bad);
    }
    Ok(name.split(|&b| b == 0).next().unwrap_or(name))
}

/// The return of LE Read Buffer Size: the length of ACL data the chip takes for LE, and how
/// many such packets. Zeros mean the buffers of the classic radio serve LE as well.
pub fn le_buffer_size(params: &[u8]) -> Result<(u16, u8), Bad> {
    let &[_, l0, l1, count] = params else {
        return Err(Bad);
    };
    Ok((u16::from_le_bytes([l0, l1]), count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_events_are_read_and_short_ones_refused() {
        assert_eq!(
            parse(0x0e, &[1, 3, 0x0c, 0]),
            Ok(Event::CommandComplete {
                credits: 1,
                opcode: 0x0c03,
                params: &[0]
            })
        );
        assert_eq!(
            parse(0x0f, &[0, 1, 3, 0x0c]),
            Ok(Event::CommandStatus {
                status: 0,
                credits: 1,
                opcode: 0x0c03
            })
        );
        assert_eq!(parse(0x10, &[7]), Ok(Event::HardwareError { code: 7 }));
        assert_eq!(
            parse(0x3e, &[2, 1]),
            Ok(Event::LeMeta {
                subevent: 2,
                params: &[1]
            })
        );
        assert_eq!(
            parse(0x13, &[]),
            Ok(Event::Other {
                code: 0x13,
                params: &[]
            })
        );
        for (code, params) in [
            (0x0e, &[1, 3][..]),
            (0x0f, &[0, 1, 3]),
            (0x0f, &[0, 1, 3, 0x0c, 0]),
            (0x10, &[]),
            (0x10, &[1, 2]),
            (0x3e, &[]),
        ] {
            assert_eq!(parse(code, params), Err(Bad), "{code:#x} {params:?}");
        }
    }

    #[test]
    fn the_return_parameters_have_their_exact_lengths() {
        let v = Version::parse(&[0, 9, 1, 2, 9, 0x31, 0x01, 0x19, 0x61]).unwrap();
        assert_eq!((v.manufacturer, v.lmp_subversion), (305, 0x6119));
        assert_eq!(v.hci_revision, 0x0201);
        assert_eq!(Version::parse(&[0; 8]), Err(Bad));
        assert_eq!(Version::parse(&[0; 10]), Err(Bad));
        let mut name = [0; 249];
        name[1..4].copy_from_slice(b"abc");
        assert_eq!(local_name(&name), Ok(&b"abc"[..]));
        assert_eq!(local_name(&[b'x'; 249]), Ok(&[b'x'; 248][..]));
        assert_eq!(local_name(&name[..248]), Err(Bad));
        assert_eq!(local_name(&[]), Err(Bad));
        assert_eq!(le_buffer_size(&[0, 0xfd, 0x03, 8]), Ok((1021, 8)));
        assert_eq!(le_buffer_size(&[0, 0xfd, 0x03]), Err(Bad));
    }
}
