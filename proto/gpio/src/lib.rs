// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The protocol of the pin service (services/gpio, stafeto#1774), proto_wire: the numbers of its
//! methods, which never change once given, and its codes. A set of pins is a word with one bit a
//! pin, bit 17 for GPIO17. Every number goes low byte first.
//!
//! | Method | Session | Request | Reply |
//! |---|---|---|---|
//! | OPEN (1) | the service's | `pins` (u32); from a process of the process service one handle, a copy of its identity | status and one handle, the session of these pins |
//! | SETUP (2) | pins | `pins`, `direction` (0 in, 1 out), `levels`, `pull` (0 none, 1 down, 2 up, 3 that of the configuration), u32 each | status |
//! | WRITE (3) | pins | `pins`, `levels` (u32 each) | status |
//! | READ (4) | pins | the header alone | status, `levels` (u32) |
//! | EXCHANGE (5) | pins | as WRITE | status, `levels` (u32) after the write |
//! | WATCH (6) | pins | `rises`, `falls` (u32 each), with or without one handle: a channel with NOTIFY and TRANSFER | status, `levels` (u32) |
//! | EVENTS (7) | pins | the header alone | status, `count`, `flags` (u32 each: bit 0 is LOST), then `count` events of 20 bytes |
//! | BAND (8) | pins | the header alone | status and one handle, the session of the band |
//!
//! A session holds the pins of its OPEN and no other: a request that names one more pin gets
//! FOREIGN and changes nothing. A pin has one session at a time. The last handle of the session
//! gone, its pins come to rest: the output off, the pull of the configuration. The session has no
//! right to be duplicated, so its holder is one process at a time, and a child has none.
//!
//! The session of the band has the same pins, answers WRITE, READ and EXCHANGE alone, and is served
//! by a thread in the band of the real-time programs: a program of init's in that band may call it
//! from there (init's `band_calls`). One is given at a time. While it lives, SETUP, WRITE and EXCHANGE
//! on the session it came from get BUSY. When its last handle goes, the pins come to rest and stay
//! with the first session, which sets them up anew; a holder of the band's session alone keeps the
//! pins too. A process of the process service gets NOT_ALLOWED: its threads are never in the band.
//!
//! WRITE changes the levels of all its pins in one write to the device. The levels of an output are
//! given before its driver is on.
//!
//! An event says which pins rose and which fell in one look of the service, their levels after it,
//! and the time of that look (the counter's nanoseconds): the edge came before that time. A pin
//! that rose and fell between two looks has both bits. A session keeps 32 events; when more come
//! the oldest goes and the next EVENTS carries LOST. The channel of WATCH gets bit 0 when an event
//! comes, and goes with the session or the next WATCH.

#![cfg_attr(not(test), no_std)]

use proto_wire::{Header, Reader, Status, Writer};

pub const VERSION: u16 = 1;

/// The name of the service in init's tables.
pub const NAME: &str = "gpio";

/// The events a session keeps, all of which one EVENTS returns.
pub const RING: usize = 32;
/// EVENTS' `flags`: events were dropped since the last EVENTS.
pub const LOST: u32 = 1;
/// The bit the channel of WATCH gets.
pub const WAKE: u64 = 1;

/// The configuration does not give the pin, or not in this direction.
pub const NOT_CONFIGURED: u32 = 1401;
/// Another session holds one of the pins.
pub const BUSY: u32 = 1402;
/// The pin is not the session's.
pub const FOREIGN: u32 = 1403;
/// A word out of its values, or no pin at all.
pub const INVALID: u32 = 1404;
/// Every session of the service is taken.
pub const FULL: u32 = 1405;
/// The interrupt of the pins does not work: levels do, edges do not.
pub const NO_EDGES: u32 = 1406;
/// The process is neither root nor in the group of the pins, or asks for the session of the band.
pub const NOT_ALLOWED: u32 = 1407;
/// The session has no such method: OPEN on a session of pins, or another on the service's.
pub const WRONG_SESSION: u32 = 1408;
/// The device does not answer as described.
pub const DEVICE: u32 = 1409;

/// The group whose processes may open pins, besides root (`gpio` in `/etc/group` of the board's
/// images).
pub const GROUP: u32 = 986;

/// The one method of the RP1's service (services/rp1), which the pin service asks before it touches
/// a register: the header alone, answered by the status and a word of the bits below.
pub mod rp1 {
    pub const VERSION: u16 = 1;
    pub const STATE: u16 = 1;
    /// The PCIe link is up and the RP1 stands where it is expected.
    pub const REACHABLE: u32 = 1 << 0;
    /// The path of the pins' interrupt stands.
    pub const PINS_INTERRUPT: u32 = 1 << 1;
}

pub const fn code(code: u32) -> Status {
    Status::Unknown(code)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Open = 1,
    Setup = 2,
    Write = 3,
    Read = 4,
    Exchange = 5,
    Watch = 6,
    Events = 7,
    Band = 8,
}

impl Method {
    pub const ALL: [Method; 8] = [
        Method::Open,
        Method::Setup,
        Method::Write,
        Method::Read,
        Method::Exchange,
        Method::Watch,
        Method::Events,
        Method::Band,
    ];

    pub const fn number(self) -> u16 {
        self as u16
    }

    pub fn from_number(number: u16) -> Option<Method> {
        Method::ALL.into_iter().find(|m| m.number() == number)
    }

    pub const fn header(self) -> Header {
        Header::new(self.number(), VERSION)
    }
}

/// The resistor of a pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pull {
    None = 0,
    Down = 1,
    Up = 2,
    /// The one the configuration names.
    Configured = 3,
}

impl Pull {
    pub const fn from_word(word: u32) -> Option<Pull> {
        match word {
            0 => Some(Pull::None),
            1 => Some(Pull::Down),
            2 => Some(Pull::Up),
            3 => Some(Pull::Configured),
            _ => None,
        }
    }
}

/// The words of SETUP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setup {
    pub pins: u32,
    pub output: bool,
    pub levels: u32,
    pub pull: Pull,
}

impl Setup {
    pub fn write(self, w: &mut Writer) -> Result<(), Status> {
        words(
            Method::Setup,
            &[self.pins, self.output.into(), self.levels, self.pull as u32],
            w,
        )
    }

    pub fn read(body: Reader<'_>) -> Result<Setup, Status> {
        let [pins, direction, levels, pull] = body_words(body)?;
        let output = match direction {
            0 => false,
            1 => true,
            _ => return Err(code(INVALID)),
        };
        let pull = Pull::from_word(pull).ok_or(code(INVALID))?;
        Ok(Setup {
            pins,
            output,
            levels,
            pull,
        })
    }
}

/// A request of `method` with `words` after its header.
pub fn words(method: Method, words: &[u32], w: &mut Writer) -> Result<(), Status> {
    method.header().write(w)?;
    words.iter().try_for_each(|&word| w.u32(word))
}

/// The `N` words after the header of a request, and nothing more.
pub fn body_words<const N: usize>(mut body: Reader<'_>) -> Result<[u32; N], Status> {
    let mut words = [0; N];
    for word in &mut words {
        *word = body.u32()?;
    }
    body.finish()?;
    Ok(words)
}

/// The levels of a reply: BAD_SIZE unless it is the status and one word.
pub fn read_levels(reply: &[u8]) -> Result<u32, Status> {
    let mut r = Reader::new(reply);
    match Status::from_code(r.u32()?) {
        Status::Ok => {}
        refused => return Err(refused),
    }
    let levels = r.u32()?;
    r.finish()?;
    Ok(levels)
}

/// The edges of one look of the service.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Event {
    /// The time of the look, in nanoseconds of the counter.
    pub time_ns: u64,
    pub rises: u32,
    pub falls: u32,
    pub levels: u32,
}

/// EVENTS' reply: status 0, the count, the flags, the events.
pub fn write_events(
    events: impl ExactSizeIterator<Item = Event>,
    lost: bool,
    w: &mut Writer,
) -> Result<(), Status> {
    w.u32(Status::Ok.code())?;
    w.u32(events.len() as u32)?;
    w.u32(if lost { LOST } else { 0 })?;
    for e in events {
        w.u64(e.time_ns)?;
        w.u32(e.rises)?;
        w.u32(e.falls)?;
        w.u32(e.levels)?;
    }
    Ok(())
}

/// The flags of a reply of EVENTS, each event given to `each`; the status of a refusal is the
/// error.
pub fn read_events(reply: &[u8], mut each: impl FnMut(Event)) -> Result<u32, Status> {
    let mut r = Reader::new(reply);
    match Status::from_code(r.u32()?) {
        Status::Ok => {}
        refused => return Err(refused),
    }
    let count = r.u32()?;
    let flags = r.u32()?;
    for _ in 0..count {
        each(Event {
            time_ns: r.u64()?,
            rises: r.u32()?,
            falls: r.u32()?,
            levels: r.u32()?,
        });
    }
    r.finish()?;
    Ok(flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_methods_and_the_codes_keep_their_numbers() {
        let numbers: Vec<_> = Method::ALL.iter().map(|m| m.number()).collect();
        assert_eq!(numbers, [1, 2, 3, 4, 5, 6, 7, 8]);
        for m in Method::ALL {
            assert_eq!(Method::from_number(m.number()), Some(m));
        }
        assert_eq!(
            (Method::from_number(0), Method::from_number(9)),
            (None, None)
        );
        let codes = [
            NOT_CONFIGURED,
            BUSY,
            FOREIGN,
            INVALID,
            FULL,
            NO_EDGES,
            NOT_ALLOWED,
            WRONG_SESSION,
            DEVICE,
        ];
        assert!(codes.iter().copied().eq(1401..=1409));
        for c in codes {
            assert_eq!(Status::from_code(c), code(c));
        }
    }

    #[test]
    fn a_setup_goes_and_comes_back() {
        let setup = Setup {
            pins: 1 << 17 | 1 << 18,
            output: true,
            levels: 1 << 18,
            pull: Pull::Configured,
        };
        let mut w = Writer::new();
        setup.write(&mut w).unwrap();
        let bytes = w.as_bytes().to_vec();
        assert_eq!(bytes.len(), 24);
        assert_eq!(Setup::read(Reader::new(&bytes[8..])), Ok(setup));
        for (at, bad) in [(12, 2), (20, 4)] {
            let mut bytes = bytes.clone();
            bytes[at] = bad;
            assert_eq!(Setup::read(Reader::new(&bytes[8..])), Err(code(INVALID)));
        }
        assert_eq!(
            Setup::read(Reader::new(&bytes[8..20])),
            Err(Status::BadSize)
        );
    }

    #[test]
    fn a_full_ring_fits_a_reply() {
        let events = [Event {
            time_ns: u64::MAX,
            rises: 1,
            falls: 2,
            levels: 3,
        }; RING];
        let mut w = Writer::new();
        write_events(events.into_iter(), true, &mut w).unwrap();
        let mut back = Vec::new();
        assert_eq!(read_events(w.as_bytes(), |e| back.push(e)), Ok(LOST));
        assert_eq!(back, events);
        assert_eq!(
            read_events(&w.as_bytes()[..40], |_| {}),
            Err(Status::BadSize)
        );
        assert_eq!(
            read_events(&code(FOREIGN).code().to_le_bytes(), |_| {}),
            Err(code(FOREIGN))
        );
    }

    #[test]
    fn levels_come_with_their_status() {
        assert_eq!(read_levels(&[0, 0, 0, 0, 5, 0, 0, 0]), Ok(5));
        assert_eq!(read_levels(&[0, 0, 0, 0]), Err(Status::BadSize));
        assert_eq!(read_levels(&BUSY.to_le_bytes()), Err(code(BUSY)));
    }
}
