// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! One run of the chip: the sequence and the credit of the frames that are sent, the one
//! command that is out, the frame of several that is announced, and the fault.
//!
//! Every wait has one deadline, set when the wait begins: no byte and no frame moves it. A
//! fault stays until [`Link::reset`], which the driver calls when it has started the chip
//! again. Until then nothing is sent and nothing is taken.
//!
//! The driver reads the first bytes of a frame, asks [`Link::peek`] for its length, reads the
//! whole into its own memory and gives it to [`Link::receive`]. After a list of lengths the
//! next transfer is the frame of several, of [`Link::superframe`] bytes.
//!
//! One credit of the window stays for a command. Data that waits [`CREDIT_NS`] for the rest of
//! the window is no fault, since a jammed channel or a lost access point shut it:
//! [`Link::starved`] tells the driver, which drops what waits and sends a command on the credit
//! left. A command that is not answered, or a window shut for commands too, ends the run.

use crate::command::{self, Request};
use crate::event::{self, Event, Frame};
use crate::sdpcm::{self, HEADER, Layout, List, Subframes};

/// How long the answer to a command may take.
pub const ANSWER_NS: u64 = 2_500_000_000;
/// How long data waits for the window before [`Link::starved`] tells the driver to drop it,
/// and how long a command may wait for a window that is shut for commands too.
pub const CREDIT_NS: u64 = 2_000_000_000;
/// How long the frame of several may take after its list.
pub const SUPERFRAME_NS: u64 = 500_000_000;
/// The wrong layouts within [`VIOLATION_NS`] that end a run.
pub const VIOLATIONS: usize = 16;
pub const VIOLATION_NS: u64 = 60_000_000_000;
/// The authentication frames of the air that are taken in a second.
pub const AUTH_FRAMES: u32 = 32;

/// The number of the first frame and the window before the chip told one: one frame may go.
/// The chip counts from these numbers too, so a frame it sends before it took ours tells a
/// window of 0.
const FIRST_SEQUENCE: u8 = 255;
const FIRST_WINDOW: u8 = 0;
/// The farthest a window may be ahead, and what is taken for one that is farther.
const WINDOW: u8 = 64;
const CUT_WINDOW: u8 = 2;

/// The chip must be started again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The answer to a command did not come.
    Answer,
    /// The window stayed shut for a command too.
    Credit,
    /// The frame of several did not come.
    Superframe,
    /// Too many frames of a wrong layout.
    Layout,
}

/// Why a frame was not taken. Only [`Why::Layout`] counts towards a fault, but for
/// [`Layout::Parts`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    Layout(Layout),
    /// A data frame past [`sdpcm::DATA_MAX`], which a station in the air may well send.
    Long,
    Bad(event::Bad),
    /// An event that was not asked for, or an event's type on the data channel.
    Unwanted,
    /// More authentication frames than [`AUTH_FRAMES`] in a second.
    Rate,
    /// An answer to no command that is out.
    Stale,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    /// There is nothing to read.
    Nothing,
    /// Read this many bytes, the header included.
    Read(usize),
    Dropped(Why),
}

#[derive(Debug)]
pub enum Received<'a> {
    /// The frame held the window and nothing else.
    Nothing,
    /// The answer to the command that is out: the data, cut to what was asked for, or the
    /// status with which the firmware refused it.
    Answer(Result<&'a [u8], i32>),
    Event(Event<'a>),
    Data(Frame<'a>),
    /// A list was taken: the next transfer is the frame of several.
    List,
    /// Each part goes to [`Link::deliver`].
    Several(Subframes<'a>),
    /// The frame was not taken. After [`Layout::Parts`] the frame of several is still in the
    /// chip, and the driver aborts function 2 before it reads again: read without its list,
    /// that frame counts as a wrong layout.
    Dropped(Why),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Fault(Fault),
    /// Another command is out.
    Busy,
    /// The window is shut.
    Credit,
    /// The firmware holds frames of this priority back.
    Flow,
    /// A value of a wrong length, or a variable that is not read.
    Request,
    /// The frame is longer than the chip or the place takes.
    Length,
}

#[derive(Clone, Copy, Debug)]
struct Out {
    id: u16,
    answer: usize,
    until: u64,
}

#[derive(Debug)]
pub struct Link {
    fault: Option<Fault>,
    sequence: u8,
    window: u8,
    flow: u8,
    id: u16,
    out: Option<Out>,
    list: Option<(List, u64)>,
    /// The end of the wait of data, and of a command, for the window.
    data_wait: Option<u64>,
    command_wait: Option<u64>,
    /// The access point of the running authentication by SAE.
    sae: Option<[u8; 6]>,
    violations: [u64; VIOLATIONS],
    violation_count: usize,
    second: u64,
    auth_frames: u32,
    wrong_windows: u32,
}

impl Default for Link {
    fn default() -> Self {
        Self::new()
    }
}

impl Link {
    pub const fn new() -> Link {
        Link {
            fault: None,
            sequence: FIRST_SEQUENCE,
            window: FIRST_WINDOW,
            flow: 0,
            id: 0,
            out: None,
            list: None,
            data_wait: None,
            command_wait: None,
            sae: None,
            violations: [0; VIOLATIONS],
            violation_count: 0,
            second: 0,
            auth_frames: 0,
            wrong_windows: 0,
        }
    }

    /// The chip was started again. The numbers of the commands go on, so that a late answer
    /// fits no new command.
    pub fn reset(&mut self) {
        let id = self.id;
        *self = Link::new();
        self.id = id;
    }

    pub fn fault(&self) -> Option<Fault> {
        self.fault
    }

    /// The next moment at which a wait ends.
    pub fn until(&self) -> Option<u64> {
        [
            self.out.map(|out| out.until),
            self.list.map(|(_, until)| until),
            self.data_wait,
            self.command_wait,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// The bytes of the transfer of an announced frame of several.
    pub fn superframe(&self) -> Option<usize> {
        self.list.map(|(list, _)| list.transfer())
    }

    /// Ends the run if a wait is over, and tells the fault of the run.
    pub fn check(&mut self, now: u64) -> Result<(), Fault> {
        if self.fault.is_none() {
            let over = |until: Option<u64>| until.is_some_and(|at| now >= at);
            if over(self.out.map(|out| out.until)) {
                self.fault = Some(Fault::Answer);
            } else if over(self.list.map(|(_, until)| until)) {
                self.fault = Some(Fault::Superframe);
            } else if over(self.command_wait)
                || cfg!(feature = "break-data-faults") && over(self.data_wait)
            {
                self.fault = Some(Fault::Credit);
            }
        }
        let result = self.fault.map_or(Ok(()), Err);
        // The fault told once and then gone, with the wait that ended in it.
        if cfg!(feature = "break-sticky") && result.is_err() {
            (self.fault, self.out, self.list, self.command_wait) = (None, None, None, None);
        }
        result
    }

    /// Whether data has waited too long for the window. True once for one wait: the driver
    /// drops what waits and sends a command, whose answer brings the window.
    pub fn starved(&mut self, now: u64) -> bool {
        let over = self.data_wait.is_some_and(|at| now >= at);
        if over {
            self.data_wait = None;
        }
        over
    }

    /// The driver has no data waiting any more.
    pub fn cancel_data(&mut self) {
        self.data_wait = None;
    }

    /// An authentication by SAE with `access_point` begins: its authentication frames are
    /// taken until [`Link::sae_end`]. The address of a frame of the air can be forged, so the
    /// frames are still judged by SAE itself.
    pub fn sae_start(&mut self, access_point: [u8; 6]) {
        self.sae = Some(access_point);
    }

    pub fn sae_end(&mut self) {
        self.sae = None;
    }

    fn violation(&mut self, layout: Layout, now: u64) -> Why {
        let at = self.violation_count % VIOLATIONS;
        self.violations[at] = now;
        self.violation_count += 1;
        let oldest = self.violations[self.violation_count % VIOLATIONS];
        if self.violation_count >= VIOLATIONS && now.saturating_sub(oldest) <= VIOLATION_NS {
            self.fault = Some(Fault::Layout);
        }
        Why::Layout(layout)
    }

    /// The length of the frame that begins with `head`.
    pub fn peek(&mut self, head: &[u8], now: u64) -> Result<Next, Fault> {
        self.check(now)?;
        Ok(match sdpcm::parse(head) {
            Ok(None) => Next::Nothing,
            Ok(Some(header)) => Next::Read(header.len),
            Err(layout) => Next::Dropped(self.violation(layout, now)),
        })
    }

    /// The frames whose window was behind or far ahead of the sequence.
    pub fn wrong_windows(&self) -> u32 {
        self.wrong_windows
    }

    /// The window the chip gives. One behind or far ahead of the sequence leaves the frame as
    /// it is: it is counted, and two frames may go.
    fn window(&mut self, mut window: u8, flow: u8) {
        if !cfg!(feature = "break-credit") && window.wrapping_sub(self.sequence) > WINDOW {
            self.wrong_windows = self.wrong_windows.saturating_add(1);
            window = self.sequence.wrapping_add(CUT_WINDOW);
        }
        self.window = window;
        self.flow = flow;
        if self.credits() > 0 {
            self.command_wait = None;
        }
        if self.credits() > 1 {
            self.data_wait = None;
        }
    }

    /// The frames that may still be sent.
    fn credits(&self) -> u8 {
        let left = self.window.wrapping_sub(self.sequence);
        if left & 0x80 != 0 { 0 } else { left }
    }

    /// Takes a whole frame, which the driver has copied to its own memory.
    pub fn receive<'a>(&mut self, bytes: &'a [u8], now: u64) -> Result<Received<'a>, Fault> {
        self.check(now)?;
        if let Some((list, _)) = self.list.take() {
            return Ok(match list.split(bytes) {
                Ok((whole, frames)) => {
                    self.window(whole.window, whole.flow);
                    Received::Several(frames)
                }
                Err(layout) => Received::Dropped(self.violation(layout, now)),
            });
        }
        let header = match sdpcm::parse(bytes) {
            Ok(None) => return Ok(Received::Nothing),
            Ok(Some(header)) if header.len <= bytes.len() => header,
            Ok(Some(_)) => {
                return Ok(Received::Dropped(self.violation(Layout::Short, now)));
            }
            Err(layout) => return Ok(Received::Dropped(self.violation(layout, now))),
        };
        self.window(header.window, header.flow);
        let data = &bytes[header.offset..header.len];
        if data.is_empty() {
            return Ok(Received::Nothing);
        }
        Ok(match header.channel {
            sdpcm::CONTROL => self.answer(data),
            sdpcm::GLOM if header.list => match List::parse(data) {
                Ok(list) => {
                    self.list = Some((list, now.saturating_add(SUPERFRAME_NS)));
                    Received::List
                }
                // A burst of the air may make the firmware join more frames than are taken:
                // the list is dropped and counts for nothing.
                Err(Layout::Parts) => Received::Dropped(Why::Layout(Layout::Parts)),
                Err(layout) => Received::Dropped(self.violation(layout, now)),
            },
            sdpcm::EVENT | sdpcm::DATA => self.deliver((header.channel, data), now),
            _ => Received::Dropped(self.violation(Layout::Channel, now)),
        })
    }

    /// Takes the data of one frame of the event or data channel.
    pub fn deliver<'a>(&mut self, (channel, data): (u8, &'a [u8]), now: u64) -> Received<'a> {
        let frame = match event::frame(data) {
            Ok(frame) => frame,
            Err(bad) => return Received::Dropped(Why::Bad(bad)),
        };
        if channel != sdpcm::EVENT {
            if frame.ethernet.len() > sdpcm::DATA_MAX {
                if cfg!(feature = "break-long-frame") {
                    return Received::Dropped(self.violation(Layout::Length, now));
                }
                return Received::Dropped(Why::Long);
            }
            if !cfg!(feature = "break-event-data")
                && crate::be16(frame.ethernet, 12) == event::ETHERTYPE_EVENT
            {
                return Received::Dropped(Why::Unwanted);
            }
            if !(cfg!(feature = "break-event-data") && event::parse(frame.ethernet).is_ok()) {
                return Received::Data(frame);
            }
        }
        let event = match event::parse(frame.ethernet) {
            Ok(event) => event,
            Err(bad) => return Received::Dropped(Why::Bad(bad)),
        };
        // The station is the one interface.
        if !event::WANTED.contains(&event.code) || event.interface != 0 || frame.interface != 0 {
            return Received::Dropped(Why::Unwanted);
        }
        if event.code == event::AUTH_FRAME {
            if !cfg!(feature = "break-auth-any") && self.sae != Some(event.address) {
                return Received::Dropped(Why::Unwanted);
            }
            let second = now / 1_000_000_000;
            if second != self.second {
                (self.second, self.auth_frames) = (second, 0);
            }
            if self.auth_frames == AUTH_FRAMES {
                return Received::Dropped(Why::Rate);
            }
            self.auth_frames += 1;
        }
        Received::Event(event)
    }

    fn answer<'a>(&mut self, data: &'a [u8]) -> Received<'a> {
        let Some((id, refused, data)) = command::decode(data) else {
            return Received::Dropped(Why::Stale);
        };
        let Some(out) = self
            .out
            .filter(|out| out.id == id || cfg!(feature = "break-stale-answer"))
        else {
            return Received::Dropped(Why::Stale);
        };
        self.out = None;
        Received::Answer(match refused {
            Some(status) => Err(status),
            None => Ok(&data[..data.len().min(out.answer)]),
        })
    }

    /// Takes a credit for a frame of `len` bytes. `reserve` credits stay for the commands.
    fn frame(
        &mut self,
        out: &mut [u8],
        len: usize,
        channel: u8,
        reserve: u8,
        now: u64,
    ) -> Result<(), Refused> {
        if len > sdpcm::CELL || out.len() < len {
            return Err(Refused::Length);
        }
        if self.credits() <= reserve {
            let wait = if channel == sdpcm::CONTROL {
                &mut self.command_wait
            } else {
                &mut self.data_wait
            };
            wait.get_or_insert(now.saturating_add(CREDIT_NS));
            return Err(Refused::Credit);
        }
        let Some(head) = out.first_chunk_mut::<HEADER>() else {
            return Err(Refused::Length);
        };
        sdpcm::write(head, len, self.sequence, channel);
        self.sequence = self.sequence.wrapping_add(1);
        // A command may take the last credit while data still waits.
        if channel == sdpcm::CONTROL {
            self.command_wait = None;
        } else {
            self.data_wait = None;
        }
        Ok(())
    }

    /// Writes the frame of a command into `out`, and returns its length.
    pub fn command(
        &mut self,
        request: Request<'_>,
        interface: u8,
        out: &mut [u8],
        now: u64,
    ) -> Result<usize, Refused> {
        self.check(now).map_err(Refused::Fault)?;
        if self.out.is_some() {
            return Err(Refused::Busy);
        }
        let built = request.build().ok_or(Refused::Request)?;
        let len = HEADER + command::HEADER + built.len;
        self.frame(out, len, sdpcm::CONTROL, 0, now)?;
        self.id = self.id.wrapping_add(1);
        command::encode(&mut out[HEADER..], &built, self.id, interface);
        self.out = Some(Out {
            id: self.id,
            answer: built.answer,
            until: now.saturating_add(ANSWER_NS),
        });
        if cfg!(feature = "break-deadline") {
            self.out = self.out.map(|o| Out {
                until: u64::MAX,
                ..o
            });
        }
        Ok(len)
    }

    /// Writes the frame of an Ethernet frame to send into `out`, and returns its length.
    pub fn data(
        &mut self,
        ethernet: &[u8],
        priority: u8,
        interface: u8,
        out: &mut [u8],
        now: u64,
    ) -> Result<usize, Refused> {
        self.check(now).map_err(Refused::Fault)?;
        if !(14..=sdpcm::DATA_MAX).contains(&ethernet.len()) {
            return Err(Refused::Length);
        }
        if self.flow & 1 << (priority & 7) != 0 {
            return Err(Refused::Flow);
        }
        let len = HEADER + 4 + ethernet.len();
        self.frame(out, len, sdpcm::DATA, 1, now)?;
        out[HEADER..HEADER + 4].copy_from_slice(&[0x20, priority & 7, interface & 0xf, 0]);
        out[HEADER + 4..len].copy_from_slice(ethernet);
        Ok(len)
    }
}

#[cfg(test)]
mod tests;
