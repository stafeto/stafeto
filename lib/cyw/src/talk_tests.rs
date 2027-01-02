// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The commands against a model of a running firmware. Its answers are made up.

use super::*;
use crate::erom::CHIPCOMMON_BASE;
use crate::event::SCAN_RESULT;
use crate::{command, event, le32};
use std::collections::VecDeque;
use std::format;
use std::string::String;
use std::vec::Vec;

const BUS: u32 = 0x1800_2000;
/// The time the model takes for an answer.
const ANSWER_TAKES: u64 = 5_000_000;

#[derive(Default)]
struct Model {
    gate: Gate,
    status: u32,
    mailbox_read: u32,
    /// The bytes the chip has for the host, and an answer that is not ready before its time,
    /// with the word the chip says then.
    waiting: VecDeque<u8>,
    due: Option<(u64, Vec<u8>)>,
    /// The frames the host sent.
    sent: Vec<Vec<u8>>,
    /// The chip answers no command.
    silent: bool,
    /// The chip says nothing about its frames.
    mute_status: bool,
    /// The frame of the answer has a wrong complement.
    broken: bool,
    /// Before the answer the chip sends a frame that tells the window it began with, or one
    /// that tells a window far off.
    early: Option<u8>,
    /// The words the mailbox shows, one after another, and the word that stands there.
    mail: VecDeque<u32>,
    held: u32,
    /// The networks a scan finds, and whether its end comes.
    networks: u8,
    endless: bool,
    now: u64,
    said: Vec<String>,
}

impl Model {
    /// A frame of the control channel with the answer to the command `sent`.
    fn answer(&mut self, sent: &[u8]) {
        let body = &sent[sdpcm::HEADER..];
        let mut data = b"wl0: made up version 7.45.265 (test) FWID 01-0\n\0".to_vec();
        data.resize(le32(body, 4) as usize, 0);
        let mut reply = body[..command::HEADER].to_vec();
        reply.extend(&data);
        let len = sdpcm::HEADER + reply.len();
        let mut head = [0; sdpcm::HEADER];
        sdpcm::write(&mut head, len, 0, sdpcm::CONTROL);
        // The window: one frame past the one that was sent, and three more.
        head[9] = sent[4].wrapping_add(4);
        if self.broken {
            head[2] ^= 1;
        }
        let mut frame = [&head[..], &reply[..]].concat();
        frame.resize(len.next_multiple_of(4), 0);
        if let Some(window) = self.early {
            let mut head = [0; sdpcm::HEADER];
            sdpcm::write(&mut head, sdpcm::HEADER, 0, sdpcm::DATA);
            head[9] = window;
            self.waiting.extend(head);
            self.status |= FRAME_WAITS;
        }
        // The start of a scan has results behind its answer, and an end.
        let buffer = &body[command::HEADER..];
        if buffer.starts_with(b"escan\0") && u16::from_le_bytes([buffer[10], buffer[11]]) == 1 {
            let sync = u16::from_le_bytes([buffer[12], buffer[13]]);
            for last in 0..self.networks {
                let data = scan::tests::result(sync, last, -50, &[]);
                event_frame(
                    &mut frame,
                    &event::tests::made(SCAN_RESULT, 8, &data),
                    sent[4],
                );
            }
            if !self.endless {
                event_frame(
                    &mut frame,
                    &event::tests::made(SCAN_RESULT, 0, &[]),
                    sent[4],
                );
            }
        }
        self.due = Some((self.now + ANSWER_TAKES, frame));
    }

    /// The next word of the mailbox is shown once the one before it was taken.
    fn post(&mut self) {
        if self.status & MAILBOX_HOLDS == 0
            && let Some(word) = self.mail.pop_front()
        {
            self.held = word;
            self.status |= MAILBOX_HOLDS;
        }
    }

    /// The answer reaches the chip's side of function 2 at its time.
    fn arrive(&mut self) {
        if let Some((_, frame)) = self.due.take_if(|(at, _)| *at <= self.now) {
            self.waiting.extend(frame);
            if !self.mute_status {
                self.status |= FRAME_WAITS;
            }
        }
    }
}

impl Target for Model {
    type Error = ();

    fn read(&mut self, address: u32, out: &mut [u8]) -> Result<(), ()> {
        self.arrive();
        let word = match address - BUS {
            INT_STATUS => self.status,
            TO_HOST_DATA => self.held,
            other => panic!("a read of {other:#x}"),
        };
        out.copy_from_slice(&word.to_le_bytes());
        Ok(())
    }

    fn write(&mut self, address: u32, data: &[u8]) -> Result<(), ()> {
        assert!(
            self.gate.registers.contains(&address),
            "a register that is not open: {address:#x}"
        );
        let word = le32(data, 0);
        match address - BUS {
            INT_STATUS => self.status &= !word,
            TO_CHIP_MAILBOX => self.mailbox_read = word,
            other => panic!("a write of {other:#x}"),
        }
        Ok(())
    }

    fn register(&mut self, _function: u32, _address: u32, _value: Option<u8>) -> Result<u8, ()> {
        panic!("a register of a function");
    }

    fn open(&mut self, gate: &Gate) {
        self.gate = *gate;
    }

    fn now_ns(&mut self) -> u64 {
        self.now
    }

    fn pause(&mut self, ns: u64) {
        self.now += ns;
        self.post();
    }

    fn beat(&mut self) {}

    fn say(&mut self, line: core::fmt::Arguments<'_>) {
        self.said.push(format!("{line}"));
    }
}

impl Frames for Model {
    fn frame_read(&mut self, out: &mut [u8]) -> Result<(), ()> {
        assert_eq!(
            self.gate.frames,
            Some(CHIPCOMMON_BASE),
            "frames away from the common core"
        );
        assert!(out.len().is_multiple_of(4));
        self.arrive();
        for byte in out {
            *byte = self.waiting.pop_front().unwrap_or(0);
        }
        Ok(())
    }

    fn frame_write(&mut self, data: &[u8]) -> Result<(), ()> {
        assert!(data.len().is_multiple_of(4) && data.len() <= SEND);
        self.sent.push(data.to_vec());
        self.post();
        if !self.silent {
            self.answer(data);
        }
        Ok(())
    }
}

fn buffers() -> (Box<[u8; RECEIVE]>, Box<[u8; SEND]>) {
    (Box::new([0; RECEIVE]), Box::new([0; SEND]))
}

use std::boxed::Box;

/// Adds a frame of the event channel with `data` to `frames`.
fn event_frame(frames: &mut Vec<u8>, data: &[u8], sent: u8) {
    let len = sdpcm::HEADER + data.len();
    let mut head = [0; sdpcm::HEADER];
    sdpcm::write(&mut head, len, 0, sdpcm::EVENT);
    head[9] = sent.wrapping_add(4);
    frames.extend(head);
    frames.extend(data);
    frames.resize(frames.len().next_multiple_of(4), 0);
}

/// The version asked of `model`, as the driver asks it.
fn version(model: &mut Model) -> Result<Result<Option<String>, i32>, Error<()>> {
    let (mut rx, mut tx) = buffers();
    let mut talk = Talk::new(model, BUS, &mut rx, &mut tx);
    let mut answer = [0; 256];
    let result = ask_version(&mut talk, &mut answer)?;
    Ok(result.map(|word| word.map(String::from)))
}

#[test]
fn the_version_is_asked_with_one_command_and_its_word_alone_is_told() {
    let mut model = Model {
        mail: [0x0004_0008].into(),
        ..Model::default()
    };
    assert_eq!(version(&mut model), Ok(Ok(Some(BOARD_VERSION.into()))));
    assert_eq!(model.sent.len(), 1, "one command");
    let sent = &model.sent[0];
    // The channel of commands, the code of a read of a variable, its name.
    assert_eq!(sent[4], 255, "the number of the first frame");
    assert_eq!(sent[5], sdpcm::CONTROL);
    assert_eq!(le32(sent, sdpcm::HEADER), 262);
    assert_eq!(&sent[sdpcm::HEADER + command::HEADER..][..4], b"ver\0");
    assert_eq!(model.mailbox_read, MAILBOX_READ);
    assert_eq!(model.said, ["wlan: the mailbox says 0x00040008"]);
    assert_eq!(model.status, 0, "what the chip said is cleared");
    assert!(model.waiting.is_empty(), "the frame is read whole");
}

#[test]
fn a_frame_is_found_with_no_word_of_the_chip() {
    let mut model = Model {
        mute_status: true,
        ..Model::default()
    };
    assert_eq!(
        version(&mut model),
        Ok(Ok(Some(BOARD_VERSION.into()))),
        "a frame with no word of the chip was left"
    );
}

#[test]
fn a_silent_firmware_ends_at_the_deadline() {
    let mut model = Model {
        silent: true,
        ..Model::default()
    };
    assert_eq!(version(&mut model), Err(Error::Fault(link::Fault::Answer)));
    assert!(
        (link::ANSWER_NS..link::ANSWER_NS + 2 * LOOK_NS).contains(&model.now),
        "{}",
        model.now
    );
}

#[test]
fn a_wrong_layout_ends_the_talk() {
    let mut model = Model {
        broken: true,
        ..Model::default()
    };
    assert_eq!(
        version(&mut model),
        Err(Error::Frame(Why::Layout(sdpcm::Layout::Check)))
    );
}

#[test]
fn the_word_of_a_version_holds_nothing_else() {
    assert_eq!(version_word(b"x version 1.2.3 more"), Some("1.2.3"));
    assert_eq!(version_word(b"version 1\n2"), Some("1"));
    assert_eq!(version_word(b"version \0"), None);
    assert_eq!(version_word(b"no word here"), None);
}

#[test]
fn a_frame_before_the_command_is_taken_tells_a_window_that_fits() {
    let mut model = Model {
        early: Some(0),
        ..Model::default()
    };
    assert_eq!(version(&mut model), Ok(Ok(Some(BOARD_VERSION.into()))));
    assert!(model.said.is_empty(), "{:?}", model.said);
}

#[test]
fn a_window_far_off_does_not_end_the_talk() {
    let mut model = Model {
        early: Some(200),
        ..Model::default()
    };
    let (mut rx, mut tx) = buffers();
    let mut talk = Talk::new(&mut model, BUS, &mut rx, &mut tx);
    let mut answer = [0; 256];
    assert_eq!(
        ask_version(&mut talk, &mut answer),
        Ok(Ok(Some(BOARD_VERSION)))
    );
    assert_eq!(talk.wrong_windows(), 1);
}

#[test]
fn each_new_word_of_the_mailbox_is_told_and_a_halt_ends_at_once() {
    let mut model = Model {
        silent: true,
        mail: [8, 8, 0x0004_0008, 0x10].into(),
        status: 0x100,
        ..Model::default()
    };
    assert_eq!(version(&mut model), Err(Error::Halted));
    assert!(model.now < link::ANSWER_NS);
    assert_eq!(
        model.said,
        [
            "wlan: the mailbox says 0x00000008",
            "wlan: the mailbox says 0x00040008",
            "wlan: the mailbox says 0x00000010",
            "wlan: the status of the bus's core reads 0x00000100, has shown 0x00000180",
        ]
    );
}

/// A passive scan on `model`, and the networks it kept.
fn scanned(model: &mut Model) -> (Result<Result<Ended, i32>, Error<()>>, usize) {
    let (mut rx, mut tx) = buffers();
    let mut scan = Box::new(Scan::new());
    let mut talk = Talk::new(model, BUS, &mut rx, &mut tx);
    let result = talk.passive_scan(&mut scan, false);
    (result, scan.networks().len())
}

#[test]
fn a_passive_scan_keeps_the_networks_until_its_end() {
    let mut model = Model {
        networks: 3,
        ..Model::default()
    };
    assert_eq!(scanned(&mut model), (Ok(Ok(Ended::Done)), 3));
    assert_eq!(model.sent.len(), 2, "a scan with no word to stay passive");
    let first = &model.sent[0][sdpcm::HEADER..];
    assert_eq!((le32(first, 0), le32(first, command::HEADER)), (49, 1));
}

#[test]
fn a_scan_with_no_end_is_told_to_end() {
    let mut model = Model {
        networks: 2,
        endless: true,
        ..Model::default()
    };
    assert_eq!(scanned(&mut model), (Ok(Ok(Ended::Late)), 2));
    assert_eq!(model.sent.len(), 3, "a scan with no end was left running");
    let stop = &model.sent[2][sdpcm::HEADER + command::HEADER..];
    assert!(stop.starts_with(b"escan\0"));
    assert!(model.now >= scan::DEADLINE_NS);
}
