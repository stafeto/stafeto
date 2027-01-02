// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! One command out at a time (Core Specification, Vol 4, Part E, 4.4): the chip says in each
//! Command Complete and Command Status how many commands it takes, and the driver waits for
//! the answer, and for the chip to take a command again, for [`DEADLINE_NS`] at the most.
//! The driver arms a timer from [`Commands::until`] and makes a new [`Commands`] after each
//! reset of the chip.
//!
//! Every command sent through here ends in a Command Complete: a Command Status answers one
//! with a failure alone.

use crate::event::{Bad, Event};
use crate::h4;

/// The wait for an answer and for a credit, in ns.
pub const DEADLINE_NS: u64 = 2_000_000_000;
/// The longest command as an H4 packet.
pub const PACKET: usize = 1 + 3 + 255;

/// Writes the H4 packet of a command and returns its length, None where the parameters are
/// too long.
pub fn encode(out: &mut [u8; PACKET], opcode: u16, params: &[u8]) -> Option<usize> {
    let len = u8::try_from(params.len()).ok()?;
    let [low, high] = opcode.to_le_bytes();
    out[..4].copy_from_slice(&[h4::COMMAND, low, high, len]);
    out[4..4 + params.len()].copy_from_slice(params);
    Some(4 + params.len())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// A command is out already.
    Busy,
    /// The chip takes none now.
    NoCredit,
    TooLong,
}

/// The answer to the command that was out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer<'a> {
    pub opcode: u16,
    pub status: u8,
    /// The return parameters with the status first; empty for a Command Status.
    pub params: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// An answer to a command that is not out.
    Unasked(u16),
    /// A Command Complete without a status, or a Command Status that says success.
    Bad,
}

impl From<Bad> for Fault {
    fn from(_: Bad) -> Fault {
        Fault::Bad
    }
}

pub struct Commands {
    credits: u8,
    out: Option<u16>,
    /// The end of the wait, while there is one: for the answer or for a credit.
    until: Option<u64>,
}

impl Default for Commands {
    fn default() -> Commands {
        Commands::new()
    }
}

impl Commands {
    /// A chip after its reset takes one command.
    pub const fn new() -> Commands {
        Commands {
            credits: 1,
            out: None,
            until: None,
        }
    }

    pub fn send(
        &mut self,
        opcode: u16,
        params: &[u8],
        now: u64,
        packet: &mut [u8; PACKET],
    ) -> Result<usize, Refused> {
        if self.out.is_some() {
            return Err(Refused::Busy);
        }
        if self.credits == 0 {
            return Err(Refused::NoCredit);
        }
        let len = encode(packet, opcode, params).ok_or(Refused::TooLong)?;
        self.credits -= 1;
        self.out = Some(opcode);
        self.until = Some(now.saturating_add(DEADLINE_NS));
        Ok(len)
    }

    /// Takes an event: the answer to the command that was out, or nothing for an event that
    /// answers none (the opcode 0 brings credits alone).
    pub fn event<'a>(&mut self, event: &Event<'a>, now: u64) -> Result<Option<Answer<'a>>, Fault> {
        let (credits, opcode, status, params) = match *event {
            Event::CommandComplete {
                credits,
                opcode,
                params,
            } => (credits, opcode, params.first().copied(), params),
            Event::CommandStatus {
                status,
                credits,
                opcode,
            } => {
                let failure = (status != 0 || cfg!(feature = "break-bt-status")).then_some(status);
                (credits, opcode, failure, &[][..])
            }
            _ => return Ok(None),
        };
        self.credits = credits;
        let answer = if opcode == 0 {
            None
        } else if self.out != Some(opcode) {
            return Err(Fault::Unasked(opcode));
        } else {
            let status = status.ok_or(Fault::Bad)?;
            self.out = None;
            self.until = None;
            Some(Answer {
                opcode,
                status,
                params,
            })
        };
        if self.out.is_none() {
            // The wait for a credit starts once and no later event puts it off.
            self.until = match self.credits {
                0 if !cfg!(feature = "break-bt-credit-wait") => {
                    self.until.or(Some(now.saturating_add(DEADLINE_NS)))
                }
                _ => None,
            };
        }
        Ok(answer)
    }

    /// The end of the present wait, for the timer of the driver.
    pub fn until(&self) -> Option<u64> {
        self.until
    }

    /// Whether the chip has let the deadline pass: the driver resets it then.
    pub fn overdue(&self, now: u64) -> bool {
        !cfg!(feature = "break-bt-deadline") && self.until.is_some_and(|until| now >= until)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn complete(credits: u8, opcode: u16, params: &[u8]) -> Event<'_> {
        Event::CommandComplete {
            credits,
            opcode,
            params,
        }
    }

    #[test]
    fn a_command_waits_for_its_answer() {
        let mut c = Commands::new();
        let mut p = [0; PACKET];
        assert_eq!(c.send(0x200c, &[1, 0], 5, &mut p), Ok(6));
        assert_eq!(p[..6], [1, 0x0c, 0x20, 2, 1, 0]);
        assert_eq!(c.send(0x0c03, &[], 5, &mut p), Err(Refused::Busy));
        assert!(!c.overdue(5 + DEADLINE_NS - 1));
        assert!(c.overdue(5 + DEADLINE_NS), "the wait has no end");
        // A credit alone is no answer and puts the deadline off by nothing.
        assert_eq!(c.event(&complete(1, 0, &[]), 100), Ok(None));
        assert_eq!(c.until(), Some(5 + DEADLINE_NS));
        assert_eq!(
            c.event(&complete(1, 0x200c, &[0x0c]), 100),
            Ok(Some(Answer {
                opcode: 0x200c,
                status: 0x0c,
                params: &[0x0c]
            }))
        );
        assert_eq!(c.until(), None);
    }

    #[test]
    fn a_chip_with_no_credit_has_a_deadline() {
        let mut c = Commands::new();
        let mut p = [0; PACKET];
        c.send(0x0c03, &[], 0, &mut p).unwrap();
        c.event(&complete(0, 0x0c03, &[0]), 10).unwrap().unwrap();
        assert_eq!(c.send(0x0c03, &[], 10, &mut p), Err(Refused::NoCredit));
        assert_eq!(c.event(&complete(0, 0, &[]), 500), Ok(None));
        assert_eq!(
            c.until(),
            Some(10 + DEADLINE_NS),
            "no end of the wait for a credit"
        );
        assert_eq!(c.event(&complete(1, 0, &[]), 600), Ok(None));
        assert_eq!(c.until(), None);
        assert!(c.send(0x0c03, &[], 700, &mut p).is_ok());
    }

    #[test]
    fn a_status_answers_and_a_stranger_is_a_fault() {
        let mut c = Commands::new();
        let mut p = [0; PACKET];
        assert_eq!(
            c.event(&complete(1, 0x0c03, &[0]), 0),
            Err(Fault::Unasked(0x0c03))
        );
        c.send(0x0406, &[], 0, &mut p).unwrap();
        assert_eq!(
            c.event(&complete(1, 0x0c03, &[0]), 0),
            Err(Fault::Unasked(0x0c03))
        );
        assert_eq!(c.event(&complete(1, 0x0406, &[]), 0), Err(Fault::Bad));
        let status = |status| Event::CommandStatus {
            status,
            credits: 1,
            opcode: 0x0406,
        };
        assert_eq!(
            c.event(&status(0), 0),
            Err(Fault::Bad),
            "a status passed for the end of a command"
        );
        assert_eq!(c.event(&status(1), 0).unwrap().unwrap().status, 1);
        assert_eq!(c.send(0, &[0; 256], 0, &mut p), Err(Refused::TooLong));
    }
}
