// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Framing of the remote serial protocol: `$payload#cs`, the escape `}`, the
//! acknowledgements `+` and `-` and the interrupt byte 0x03 between packets.
//! Bytes outside a packet that are none of these are dropped, so a log line on
//! a serial console passes by.

/// What one byte completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    None,
    /// A packet whose checksum is right: see [`Framer::payload`].
    Packet,
    Interrupt,
    Ack,
    Nak,
    /// A packet with a wrong checksum, a broken escape or more than the buffer holds.
    Bad,
}

#[derive(Clone, Copy)]
enum State {
    Idle,
    Body,
    Sum,
    SumLow(Option<u8>),
}

/// The receiving side: at most `N` bytes of a packet as they are on the wire.
pub struct Framer<const N: usize> {
    buf: [u8; N],
    len: usize,
    sum: u8,
    long: bool,
    state: State,
}

/// The value of one hex digit.
pub(crate) fn digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

impl<const N: usize> Framer<N> {
    pub const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
            sum: 0,
            long: false,
            state: State::Idle,
        }
    }

    /// The payload of the last packet, its escapes undone. Valid after
    /// [`Input::Packet`] and until the next byte.
    pub fn payload(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }

    fn start(&mut self) {
        self.len = 0;
        self.sum = 0;
        self.long = false;
        self.state = State::Body;
    }

    pub fn feed(&mut self, byte: u8) -> Input {
        match self.state {
            State::Idle => match byte {
                b'$' => self.start(),
                b'+' => return Input::Ack,
                b'-' => return Input::Nak,
                3 => return Input::Interrupt,
                _ => {}
            },
            State::Body => match byte {
                b'$' => self.start(),
                b'#' => self.state = State::Sum,
                _ => {
                    self.sum = self.sum.wrapping_add(byte);
                    match self.buf.get_mut(self.len) {
                        Some(slot) => {
                            *slot = byte;
                            self.len += 1;
                        }
                        None => self.long = true,
                    }
                }
            },
            State::Sum => self.state = State::SumLow(digit(byte)),
            State::SumLow(high) => {
                self.state = State::Idle;
                let sum = high.zip(digit(byte)).map(|(h, l)| h << 4 | l);
                return if sum == Some(self.sum) && !self.long && self.unescape() {
                    Input::Packet
                } else {
                    Input::Bad
                };
            }
        }
        Input::None
    }

    fn unescape(&mut self) -> bool {
        let mut write = 0;
        let mut escaped = false;
        for read in 0..self.len {
            let Some(&byte) = self.buf.get(read) else {
                return false;
            };
            if !escaped && byte == b'}' {
                escaped = true;
                continue;
            }
            let Some(slot) = self.buf.get_mut(write) else {
                return false;
            };
            *slot = if escaped { byte ^ 0x20 } else { byte };
            escaped = false;
            write += 1;
        }
        self.len = write;
        !escaped
    }
}

impl<const N: usize> Default for Framer<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(f: &mut Framer<32>, bytes: &[u8]) -> Vec<(Input, Vec<u8>)> {
        let mut out = Vec::new();
        for &b in bytes {
            match f.feed(b) {
                Input::None => {}
                Input::Packet => out.push((Input::Packet, f.payload().to_vec())),
                other => out.push((other, Vec::new())),
            }
        }
        out
    }

    fn framed(body: &[u8]) -> Vec<u8> {
        let sum = body.iter().fold(0u8, |s, &b| s.wrapping_add(b));
        let mut p = vec![b'$'];
        p.extend_from_slice(body);
        p.extend_from_slice(format!("#{sum:02x}").as_bytes());
        p
    }

    #[test]
    fn a_packet_with_its_checksum_is_taken() {
        let mut f = Framer::new();
        assert_eq!(
            run(&mut f, &framed(b"qC")),
            [(Input::Packet, b"qC".to_vec())]
        );
        assert_eq!(run(&mut f, b"$?#3F"), [(Input::Packet, b"?".to_vec())]);
    }

    #[test]
    fn a_wrong_or_unreadable_checksum_is_refused() {
        let mut f = Framer::new();
        assert_eq!(run(&mut f, b"$qC#00"), [(Input::Bad, vec![])]);
        assert_eq!(run(&mut f, b"$qC#zz"), [(Input::Bad, vec![])]);
        assert_eq!(run(&mut f, &framed(b"g")), [(Input::Packet, b"g".to_vec())]);
    }

    #[test]
    fn junk_acks_and_interrupts_between_packets() {
        let mut f = Framer::new();
        assert_eq!(
            run(&mut f, b"log line\r\n+-\x03"),
            [
                (Input::Ack, vec![]),
                (Input::Nak, vec![]),
                (Input::Interrupt, vec![])
            ]
        );
    }

    #[test]
    fn escapes_are_undone_after_the_checksum() {
        let mut f = Framer::new();
        // '#' as "}\x03": the interrupt byte is data inside a packet.
        assert_eq!(
            run(&mut f, &framed(b"X0,1:}\x03")),
            [(Input::Packet, b"X0,1:#".to_vec())]
        );
        // An escape with nothing behind it.
        assert_eq!(run(&mut f, &framed(b"ab}")), [(Input::Bad, vec![])]);
    }

    #[test]
    fn a_start_inside_a_packet_starts_again() {
        let mut f = Framer::new();
        let mut bytes = b"$half".to_vec();
        bytes.extend(framed(b"g"));
        assert_eq!(run(&mut f, &bytes), [(Input::Packet, b"g".to_vec())]);
    }

    #[test]
    fn a_packet_longer_than_the_buffer_is_refused_whole() {
        let mut f = Framer::new();
        assert_eq!(run(&mut f, &framed(&[b'a'; 33])), [(Input::Bad, vec![])]);
        assert_eq!(
            run(&mut f, &framed(&[b'a'; 32])),
            [(Input::Packet, vec![b'a'; 32])]
        );
    }
}
