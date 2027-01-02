// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! H4: one byte of type before each packet, and nothing to find the start of a packet by.
//! After a bad type, a bad length, a long silence inside a packet or a packet that takes too
//! long the stream is lost, so a [`Decoder`] stays failed until [`Decoder::reset`], which
//! goes with a reset of the chip.
//!
//! The times are the driver's to tell: it calls [`Decoder::idle`] after a read that brought
//! nothing while its RTS was up, and [`Decoder::pause`] and [`Decoder::resume`] around a
//! time in which it holds the chip by RTS. A byte read late says nothing about when it was
//! sent, so [`Decoder::push`] judges no time.

pub const COMMAND: u8 = 0x01;
pub const ACL: u8 = 0x02;
pub const EVENT: u8 = 0x04;

/// The largest data of an ACL packet the decoder holds: the buffers of the chip of the Pi 5.
pub const ACL_CAPACITY: usize = 1021;
/// A silence inside a packet that ends the stream, in ns.
pub const GAP_NS: u64 = 500_000_000;
/// The longest a packet may take from its first byte, in ns. The longest packet takes 90 ms
/// at the lowest speed of the chip.
pub const PACKET_NS: u64 = 2_000_000_000;

/// The type, the four bytes of the header of ACL, the data.
const CAPACITY: usize = 1 + 4 + ACL_CAPACITY;

/// A packet from the chip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Packet<'a> {
    Event {
        code: u8,
        params: &'a [u8],
    },
    /// The header and the data, without the byte of type.
    Acl(&'a [u8]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// A type the chip has no business sending: sound among them, and ACL data while no
    /// connection is possible. The driver logs the byte.
    Type(u8),
    /// ACL data longer than the limit.
    TooLong(u16),
    Stalled,
}

pub struct Decoder {
    buf: [u8; CAPACITY],
    len: usize,
    /// The longest ACL data taken, None while none is.
    acl_max: Option<u16>,
    /// The first and the last byte of the present packet.
    started: u64,
    last: u64,
    paused: Option<u64>,
    fault: Option<Fault>,
}

impl Default for Decoder {
    fn default() -> Decoder {
        Decoder::new()
    }
}

impl Decoder {
    /// A decoder that takes events alone: a scan makes no connection.
    pub const fn new() -> Decoder {
        Decoder {
            buf: [0; CAPACITY],
            len: 0,
            acl_max: None,
            started: 0,
            last: 0,
            paused: None,
            fault: None,
        }
    }

    /// Takes ACL data of up to `max` bytes from now on. The limit is that of the host's own
    /// buffers, the one it declares with Host Buffer Size; LE Read Buffer Size tells the
    /// other direction, what the chip takes.
    pub fn receive_acl(&mut self, max: u16) {
        self.acl_max = Some(max.min(ACL_CAPACITY as u16));
    }

    /// Back to a fresh stream, for a chip after its reset.
    pub fn reset(&mut self) {
        *self = Decoder::new();
    }

    /// Whether a packet has begun and has not ended.
    pub fn mid_packet(&self) -> bool {
        self.fault.is_none() && self.len != 0 && self.len != self.needed()
    }

    /// The driver holds the chip by RTS from `now` on: no time counts against the packet.
    pub fn pause(&mut self, now: u64) {
        self.paused.get_or_insert(now);
    }

    /// The driver reads again.
    pub fn resume(&mut self, now: u64) {
        if let Some(since) = self.paused.take() {
            self.started = self.started.saturating_add(now.saturating_sub(since));
            self.last = now;
        }
    }

    /// Judges the times after a read that brought nothing.
    pub fn idle(&mut self, now: u64) -> Result<(), Fault> {
        if let Some(fault) = self.fault {
            return Err(fault);
        }
        if self.paused.is_some() || !self.mid_packet() {
            return Ok(());
        }
        let silent = !cfg!(feature = "break-bt-gap") && now.saturating_sub(self.last) > GAP_NS;
        if silent || now.saturating_sub(self.started) > PACKET_NS {
            return Err(self.fail(Fault::Stalled));
        }
        Ok(())
    }

    /// The length of the whole packet as far as the bytes so far tell it.
    fn needed(&self) -> usize {
        match self.buf[0] {
            EVENT if self.len >= 3 => 3 + usize::from(self.buf[2]),
            EVENT => 3,
            _ if self.len >= 5 => 5 + usize::from(u16::from_le_bytes([self.buf[3], self.buf[4]])),
            _ => 5,
        }
    }

    fn fail(&mut self, fault: Fault) -> Fault {
        self.fault = Some(fault);
        fault
    }

    /// Takes the next byte of the stream; `now` is the time it was read, in ns. A packet is
    /// returned with its last byte.
    pub fn push(&mut self, byte: u8, now: u64) -> Result<Option<Packet<'_>>, Fault> {
        if let Some(fault) = self.fault {
            return Err(fault);
        }
        // The packet returned by the last call is over.
        if !self.mid_packet() {
            self.len = 0;
            self.started = now;
            if byte != EVENT && !(byte == ACL && self.acl_max.is_some()) {
                return Err(self.fail(Fault::Type(byte)));
            }
        }
        self.buf[self.len] = byte;
        self.len += 1;
        self.last = now;
        if self.buf[0] == ACL && self.len == 5 {
            let n = u16::from_le_bytes([self.buf[3], self.buf[4]]);
            let max = match self.acl_max {
                Some(max) if !cfg!(feature = "break-bt-length") => max,
                _ => ACL_CAPACITY as u16,
            };
            if n > max {
                return Err(self.fail(Fault::TooLong(n)));
            }
        }
        if self.len != self.needed() {
            return Ok(None);
        }
        Ok(Some(if self.buf[0] == EVENT {
            Packet::Event {
                code: self.buf[1],
                params: &self.buf[3..self.len],
            }
        } else {
            Packet::Acl(&self.buf[1..self.len])
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(d: &mut Decoder, bytes: &[u8]) -> Result<usize, Fault> {
        let mut packets = 0;
        for &b in bytes {
            packets += usize::from(d.push(b, 0)?.is_some());
        }
        Ok(packets)
    }

    fn with_acl() -> Decoder {
        let mut d = Decoder::new();
        d.receive_acl(ACL_CAPACITY as u16);
        d
    }

    #[test]
    fn a_stream_is_cut_into_its_packets() {
        let mut d = with_acl();
        assert_eq!(d.push(EVENT, 0), Ok(None));
        assert_eq!(d.push(0x0e, 0), Ok(None));
        assert_eq!(
            d.push(0, 0),
            Ok(Some(Packet::Event {
                code: 0x0e,
                params: &[]
            }))
        );
        assert!(!d.mid_packet());
        assert_eq!(
            feed(
                &mut d,
                &[EVENT, 0x10, 1, 5, ACL, 1, 0, 2, 0, 7, 8, EVENT, 0x10, 1]
            ),
            Ok(2)
        );
        assert_eq!(
            d.push(9, 0),
            Ok(Some(Packet::Event {
                code: 0x10,
                params: &[9]
            }))
        );
        assert_eq!(feed(&mut d, &[ACL, 1, 0, 0, 0]), Ok(1));
    }

    #[test]
    fn the_longest_packets_fit() {
        let mut d = with_acl();
        let mut event = vec![EVENT, 0x3e, 255];
        event.extend([1; 255]);
        assert_eq!(feed(&mut d, &event), Ok(1));
        let mut acl = vec![ACL, 1, 0];
        acl.extend((ACL_CAPACITY as u16).to_le_bytes());
        acl.extend([2; ACL_CAPACITY]);
        assert_eq!(feed(&mut d, &acl), Ok(1));
        // A limit above the buffer is the buffer.
        d.receive_acl(u16::MAX);
        assert_eq!(
            feed(&mut d, &[ACL, 1, 0, 0xfe, 0x03]),
            Err(Fault::TooLong(1022))
        );
    }

    #[test]
    fn data_past_the_limit_of_the_host_is_refused() {
        let mut d = Decoder::new();
        d.receive_acl(27);
        assert_eq!(feed(&mut d, &[ACL, 1, 0, 27, 0]), Ok(0));
        d.reset();
        d.receive_acl(27);
        assert_eq!(
            feed(&mut d, &[ACL, 1, 0, 28, 0]),
            Err(Fault::TooLong(28)),
            "ACL past the limit was taken"
        );
    }

    #[test]
    fn data_with_no_connection_is_a_fault() {
        let mut d = Decoder::new();
        assert_eq!(d.push(ACL, 0), Err(Fault::Type(ACL)));
        d.receive_acl(27);
        d.reset();
        assert_eq!(d.push(ACL, 0), Err(Fault::Type(ACL)));
    }

    #[test]
    fn a_lost_stream_stays_lost_until_a_reset() {
        let mut d = Decoder::new();
        for bad in [0x00, COMMAND, 0x03, 0x05, 0x07, 0x31, 0x34, 0xff] {
            d.reset();
            assert_eq!(feed(&mut d, &[bad]), Err(Fault::Type(bad)));
            assert_eq!(feed(&mut d, &[EVENT]), Err(Fault::Type(bad)));
            assert_eq!(d.idle(0), Err(Fault::Type(bad)));
        }
        d.reset();
        assert_eq!(feed(&mut d, &[EVENT, 0x10, 0]), Ok(1));
    }

    #[test]
    fn silence_inside_a_packet_ends_the_stream() {
        let mut d = Decoder::new();
        assert_eq!(d.idle(u64::MAX), Ok(()));
        d.push(EVENT, 10).unwrap();
        d.push(0x0e, 10).unwrap();
        assert_eq!(d.idle(10 + GAP_NS), Ok(()));
        assert_eq!(
            d.idle(11 + GAP_NS),
            Err(Fault::Stalled),
            "the silence was let pass"
        );
        assert_eq!(d.push(0, 11 + GAP_NS), Err(Fault::Stalled));
        d.reset();
        // Silence between packets is the chip with nothing to say.
        assert_eq!(feed(&mut d, &[EVENT, 0x10, 0]), Ok(1));
        assert_eq!(d.idle(u64::MAX), Ok(()));
    }

    /// While the driver holds the chip by RTS, neither time runs, and a byte read late is
    /// no silence of the chip.
    #[test]
    fn the_time_of_our_own_pause_does_not_count() {
        let mut d = Decoder::new();
        d.push(EVENT, 0).unwrap();
        d.pause(GAP_NS);
        assert_eq!(d.idle(10 * PACKET_NS), Ok(()));
        d.resume(10 * PACKET_NS);
        assert_eq!(d.idle(10 * PACKET_NS + GAP_NS), Ok(()));
        assert_eq!(d.push(0x10, 11 * PACKET_NS), Ok(None));
        assert_eq!(
            d.push(0, 20 * PACKET_NS),
            Ok(Some(Packet::Event {
                code: 0x10,
                params: &[]
            }))
        );
    }

    /// A byte each 499 ms is no silence, and the packet still has an end.
    #[test]
    fn a_trickle_does_not_hold_a_packet_open() {
        let mut d = Decoder::new();
        let mut now = 0;
        d.push(EVENT, now).unwrap();
        d.push(0x3e, now).unwrap();
        d.push(255, now).unwrap();
        let end = loop {
            now += GAP_NS - 1_000_000;
            if let Err(fault) = d.idle(now) {
                break fault;
            }
            d.push(0, now).unwrap();
            assert!(now < 2 * PACKET_NS, "the trickle holds the packet open");
        };
        assert_eq!(end, Fault::Stalled);
    }
}
