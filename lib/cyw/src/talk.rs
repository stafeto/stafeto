// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The commands of the driver and what the running firmware answers, over the frames of
//! function 2. The frames are looked for, no interrupt is used: the core of the bus says that
//! a frame waits, and one read that finds no header ends the look. The registers and the order
//! are facts of the sources named in `NOTICE`.

use crate::command::{Request, Variable};
use crate::erom::CHIPCOMMON_BASE;
use crate::event::Event;
use crate::link::{self, Link, Next, Received, Why};
use crate::load::{Gate, REGISTERS, Target};
use crate::scan::{self, Progress, Scan};
use crate::sdpcm;
use crate::up::Commands;

/// The card with the frames of function 2, a multiple of 4 bytes each time.
pub trait Frames: Target {
    /// The next bytes of the frames the chip holds, zeros when it holds none.
    fn frame_read(&mut self, out: &mut [u8]) -> Result<(), Self::Error>;
    /// One frame to the chip.
    fn frame_write(&mut self, data: &[u8]) -> Result<(), Self::Error>;
}

/// The registers of the core of the bus and their bits.
const INT_STATUS: u32 = 0x20;
const TO_CHIP_MAILBOX: u32 = 0x40;
const TO_HOST_DATA: u32 = 0x4C;
/// The mail of the chip: its four bits, of which one says that a frame waits and one that the
/// mailbox holds a word. The chip also says there that it woke.
/// Two of the four bits of mail (0x10 and 0x20) are the flow control of data; they are cleared
/// with the rest and forgotten. A path for data must keep them.
const MAIL: u32 = 0xF0;
const FRAME_WAITS: u32 = 1 << 6;
const MAILBOX_HOLDS: u32 = 1 << 7;
const ACTIVE: u32 = 1 << 29;
/// The bit of the mailbox's word with which the firmware says that it stopped.
const HALTED: u32 = 1 << 4;
/// The answer to a word of the mailbox: it was read.
const MAILBOX_READ: u32 = 1 << 1;

const POLL_NS: u64 = 1_000_000;
/// A frame is looked for this often with nothing said, should a word of the chip be lost.
const LOOK_NS: u64 = 50_000_000;
/// The frames one look takes at the most.
const FRAMES: usize = 64;

/// The bytes a buffer for the frames of the chip needs.
pub const RECEIVE: usize = sdpcm::CELL;
/// The bytes a buffer for the frames to the chip needs.
pub const SEND: usize = 2048;

/// Why the talk stopped. No byte of a frame is here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error<E> {
    Card(E),
    /// A wait is over, or too many frames were wrong.
    Fault(link::Fault),
    /// A command could not be sent.
    Refused(link::Refused),
    /// A frame with a wrong layout: nothing of what follows it can be told apart.
    Frame(Why),
    /// The firmware says that it stopped.
    Halted,
}

impl<E> From<E> for Error<E> {
    fn from(error: E) -> Error<E> {
        Error::Card(error)
    }
}

/// What the looks at the chip do with what they find.
struct Take<'a> {
    /// Where the data of an answer goes.
    answer: &'a mut [u8],
    answered: Option<Result<usize, i32>>,
    events: &'a mut dyn FnMut(&Event<'_>, u64),
}

impl Take<'_> {
    fn take<E>(&mut self, received: Received<'_>, now: u64) -> Result<(), Error<E>> {
        match received {
            Received::Answer(result) => {
                self.answered = Some(result.map(|data| {
                    let len = data.len().min(self.answer.len());
                    self.answer[..len].copy_from_slice(&data[..len]);
                    len
                }));
            }
            Received::Event(event) => (self.events)(&event, now),
            Received::Dropped(why @ Why::Layout(_)) => return Err(Error::Frame(why)),
            _ => {}
        }
        Ok(())
    }
}

/// The talk with one running firmware.
pub struct Talk<'a, T: Frames> {
    t: &'a mut T,
    link: Link,
    /// The base of the core of the bus.
    bus: u32,
    rx: &'a mut [u8; RECEIVE],
    tx: &'a mut [u8; SEND],
    /// A frame may wait, and when the last look was.
    waits: bool,
    looked: u64,
    /// The word of the mailbox that was told last.
    told: Option<u32>,
    /// Every bit the status of the bus's core has shown.
    seen: u32,
}

impl<'a, T: Frames> Talk<'a, T> {
    /// A talk with the firmware that `load` started, whose core of the bus is at `bus`. From
    /// here on the card may write two registers of that core and frames, and nothing else of
    /// the chip.
    pub fn new(
        t: &'a mut T,
        bus: u32,
        rx: &'a mut [u8; RECEIVE],
        tx: &'a mut [u8; SEND],
    ) -> Talk<'a, T> {
        let mut registers = [0; REGISTERS];
        registers[0] = bus + INT_STATUS;
        registers[1] = bus + TO_CHIP_MAILBOX;
        // The frames go through the window of the chip's common core.
        t.open(&Gate {
            registers,
            function2: true,
            frames: Some(CHIPCOMMON_BASE),
            ..Gate::default()
        });
        Talk {
            t,
            link: Link::new(),
            bus,
            rx,
            tx,
            waits: true,
            looked: 0,
            told: None,
            seen: 0,
        }
    }

    fn word(&mut self, register: u32) -> Result<u32, Error<T::Error>> {
        let mut bytes = [0; 4];
        self.t.read(self.bus + register, &mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn set(&mut self, register: u32, value: u32) -> Result<(), Error<T::Error>> {
        Ok(self.t.write(self.bus + register, &value.to_le_bytes())?)
    }

    /// What the chip says it has for the host: its word is read and cleared.
    fn mail(&mut self) -> Result<(), Error<T::Error>> {
        let raw = self.word(INT_STATUS)?;
        self.seen |= raw;
        let status = raw & (MAIL | ACTIVE);
        if status == 0 {
            return Ok(());
        }
        self.set(INT_STATUS, status)?;
        if status & MAILBOX_HOLDS != 0 {
            let data = self.word(TO_HOST_DATA)?;
            self.set(TO_CHIP_MAILBOX, MAILBOX_READ)?;
            if self.told != Some(data) {
                self.told = Some(data);
                self.t
                    .say(format_args!("wlan: the mailbox says {data:#010x}"));
            }
            if data & HALTED != 0 {
                return Err(Error::Halted);
            }
        }
        self.waits |= status & FRAME_WAITS != 0;
        Ok(())
    }

    /// Reads the frames that wait, until a read finds none.
    fn look(&mut self, take: &mut Take<'_>) -> Result<(), Error<T::Error>> {
        self.mail()?;
        let now = self.t.now_ns();
        if !self.waits
            && (now.saturating_sub(self.looked) < LOOK_NS || cfg!(feature = "break-cyw-word-alone"))
        {
            return Ok(());
        }
        self.looked = now;
        for _ in 0..FRAMES {
            let now = self.t.now_ns();
            let len = match self.link.superframe() {
                Some(len) => len,
                None => {
                    self.t.frame_read(&mut self.rx[..sdpcm::HEADER])?;
                    match self
                        .link
                        .peek(&self.rx[..sdpcm::HEADER], now)
                        .map_err(Error::Fault)?
                    {
                        Next::Nothing => {
                            self.waits = false;
                            return Ok(());
                        }
                        Next::Dropped(why) => return Err(Error::Frame(why)),
                        Next::Read(len) => {
                            // The header is at most a cell, and so is the rest of it.
                            let all = sdpcm::HEADER + (len - sdpcm::HEADER).next_multiple_of(4);
                            if all > sdpcm::HEADER {
                                self.t.frame_read(&mut self.rx[sdpcm::HEADER..all])?;
                            }
                            len
                        }
                    }
                }
            };
            if self.link.superframe().is_some() {
                self.t.frame_read(&mut self.rx[..len])?;
            }
            match self
                .link
                .receive(&self.rx[..len], now)
                .map_err(Error::Fault)?
            {
                Received::Several(frames) => {
                    for frame in frames {
                        let received = self.link.deliver(frame, now);
                        take.take(received, now)?;
                    }
                }
                received => take.take(received, now)?,
            }
        }
        Ok(())
    }

    /// The frames whose window was out of range.
    pub fn wrong_windows(&self) -> u32 {
        self.link.wrong_windows()
    }

    /// Tells the status of the bus's core after a failure, as it reads and as it has shown:
    /// 0x100 and 0x200 say that a write or a read of frames is out of step.
    fn tell_status(&mut self) {
        match self.word(INT_STATUS) {
            Ok(now) => {
                let seen = self.seen | now;
                self.t.say(format_args!(
                    "wlan: the status of the bus's core reads {now:#010x}, has shown {seen:#010x}"
                ));
            }
            Err(_) => {
                let seen = self.seen;
                self.t.say(format_args!(
                    "wlan: the status of the bus's core is not read, has shown {seen:#010x}"
                ));
            }
        }
    }

    /// Sends `request` and waits for its answer, with the events that come before it given to
    /// `events`.
    pub fn command_with(
        &mut self,
        request: Request<'_>,
        answer: &mut [u8],
        events: &mut dyn FnMut(&Event<'_>, u64),
    ) -> Result<Result<usize, i32>, Error<T::Error>> {
        let result = self.exchange(request, answer, events);
        if result.is_err() {
            self.tell_status();
        }
        result
    }

    fn exchange(
        &mut self,
        request: Request<'_>,
        answer: &mut [u8],
        events: &mut dyn FnMut(&Event<'_>, u64),
    ) -> Result<Result<usize, i32>, Error<T::Error>> {
        let now = self.t.now_ns();
        let len = self
            .link
            .command(request, 0, self.tx, now)
            .map_err(Error::Refused)?;
        let all = len.next_multiple_of(4);
        self.tx[len..all].fill(0);
        self.t.frame_write(&self.tx[..all])?;
        let mut take = Take {
            answer,
            answered: None,
            events,
        };
        loop {
            self.t.beat();
            self.look(&mut take)?;
            if let Some(answered) = take.answered {
                return Ok(answered);
            }
            let now = self.t.now_ns();
            self.link.check(now).map_err(Error::Fault)?;
            self.t.pause(POLL_NS);
        }
    }

    /// Gives what comes to `events` until it says that it has enough, or `limit` has passed.
    /// Whether it had enough.
    pub fn listen(
        &mut self,
        limit: u64,
        events: &mut dyn FnMut(&Event<'_>, u64) -> bool,
    ) -> Result<bool, Error<T::Error>> {
        let end = self.t.now_ns().saturating_add(limit);
        let mut enough = false;
        while !enough && self.t.now_ns() < end {
            self.t.beat();
            let mut note = |event: &Event<'_>, now| enough |= events(event, now);
            let mut take = Take {
                answer: &mut [],
                answered: None,
                events: &mut note,
            };
            if let Err(error) = self.look(&mut take) {
                self.tell_status();
                return Err(error);
            }
            self.t.pause(POLL_NS);
        }
        Ok(enough)
    }

    /// A passive scan of every channel into `scan`: the radio listens and sends nothing. The
    /// radio is up before it (`up`). The status with which the firmware refused it, or how the
    /// scan ended; one that does not end in its time is told to end.
    pub fn passive_scan(
        &mut self,
        scan: &mut Scan,
        v2: bool,
    ) -> Result<Result<Ended, i32>, Error<T::Error>> {
        let now = self.t.now_ns();
        let Some(sync) = scan.start(None, now) else {
            return Ok(Ok(Ended::Late));
        };
        let mut ended = None;
        let mut note = |event: &Event<'_>, now| match scan.event(event, now) {
            Progress::Done => ended = Some(Ended::Done),
            Progress::Ended(status) => ended = Some(Ended::Early(status)),
            _ => {}
        };
        if !cfg!(feature = "break-cyw-scan-awake")
            && let Err(status) = self.command(Request::PassiveOnly, &mut [])?
        {
            return Ok(Err(status));
        }
        let start = Request::Scan {
            v2,
            abort: false,
            sync,
        };
        if let Err(status) = self.command_with(start, &mut [], &mut note)? {
            return Ok(Err(status));
        }
        let end = self.t.now_ns().saturating_add(scan::DEADLINE_NS);
        while ended.is_none() && self.t.now_ns() < end {
            self.listen(POLL_NS, &mut |event, now| {
                match scan.event(event, now) {
                    Progress::Done => ended = Some(Ended::Done),
                    Progress::Ended(status) => ended = Some(Ended::Early(status)),
                    _ => {}
                }
                ended.is_some()
            })?;
        }
        if ended.is_none() && !cfg!(feature = "break-cyw-scan-left") {
            scan.abort(self.t.now_ns());
            let stop = Request::Scan {
                v2,
                abort: true,
                sync,
            };
            // A refusal changes nothing: the radio goes down next.
            let _ = self.command(stop, &mut [])?;
        }
        Ok(Ok(ended.unwrap_or(Ended::Late)))
    }
}

/// How a scan ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    Done,
    /// The firmware ended it with this status.
    Early(u32),
    /// No end came in [`scan::DEADLINE_NS`].
    Late,
}

impl<T: Frames> Commands for Talk<'_, T> {
    type Error = Error<T::Error>;

    fn command(
        &mut self,
        request: Request<'_>,
        answer: &mut [u8],
    ) -> Result<Result<usize, i32>, Self::Error> {
        self.command_with(request, answer, &mut |_, _| {})
    }
}

/// The word behind "version " in the text the firmware answers with, cut to what a version
/// is written with: the rest of the text is not told.
pub fn version_word(answer: &[u8]) -> Option<&str> {
    const MARK: &[u8] = b"version ";
    let at = answer.windows(MARK.len()).position(|w| w == MARK)? + MARK.len();
    let word = &answer[at..];
    let len = word
        .iter()
        .take(32)
        .take_while(|&&b| b.is_ascii_alphanumeric() || b"._()-".contains(&b))
        .count();
    core::str::from_utf8(&word[..len])
        .ok()
        .filter(|w| !w.is_empty())
}

/// The version word the board's own Linux reports for the firmware of `slot`. Another word is
/// worth a line and changes nothing.
pub const BOARD_VERSION: &str = "7.45.265";

/// The version of the firmware, as the first command of a talk asks it. `None` when the answer
/// holds no word of a version.
pub fn ask_version<'a, T: Frames>(
    talk: &mut Talk<'_, T>,
    answer: &'a mut [u8; 256],
) -> Result<Result<Option<&'a str>, i32>, Error<T::Error>> {
    let result = talk.command(Request::Get(Variable::Version), answer)?;
    Ok(result.map(|len| version_word(&answer[..len])))
}

#[cfg(test)]
#[path = "talk_tests.rs"]
mod tests;
