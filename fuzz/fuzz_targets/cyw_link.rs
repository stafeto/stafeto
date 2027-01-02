// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! One run of the Wi-Fi chip, which is not trusted: the frames, the credit, the commands, the
//! events, the scan list and the times of `lib/cyw`. The input is a list of steps: a time
//! step, what the step does, the length of its bytes in two bytes, and the bytes.
//!
//! No panic. Every wait ends in its time and no byte moves its end. A fault stays until the
//! reset. A frame is sent only inside a window the chip gave. An announced frame of several
//! fits a cell. An event comes from the event channel and holds the data it tells. A command
//! gets its own answer alone, and a variable takes its own length alone. A data frame of the
//! air never counts as a wrong layout.

#![no_main]

use cyw::command::{self, Request, Variable};
use cyw::link::{ANSWER_NS, CREDIT_NS, Link, Next, Received, SUPERFRAME_NS, Why};
use cyw::scan::{NAME, NETWORKS, Scan};
use cyw::sdpcm::{self, CELL, DATA, EVENT, HEADER, Layout};
use libfuzzer_sys::fuzz_target;

/// Small steps for most values, and long ones up to 14 s.
fn step(value: u8) -> u64 {
    match value {
        0..200 => u64::from(value) * 1_000,
        _ => u64::from(value - 199) * 250_000_000,
    }
}

/// The length a value of each variable may have, written out again.
fn takes(variable: Variable, value: &[u8]) -> bool {
    match variable {
        Variable::Version | Variable::Address => false,
        Variable::EventMask => value.len() == 24,
        Variable::Country => value.len() == 12,
        Variable::MulticastList => {
            value.len() >= 4 && {
                let count = u32::from_le_bytes([value[0], value[1], value[2], value[3]]);
                count <= 32 && value.len() == 4 + 6 * count as usize
            }
        }
        _ => value.len() == 4,
    }
}

#[derive(Default)]
struct Model {
    window: u8,
    sequence: u8,
    command: Option<(u16, u64)>,
    list: Option<u64>,
}

/// What came of one frame of the channel `channel` with the data `data`.
fn taken(
    model: &mut Model,
    scan: &mut Scan,
    channel: u8,
    data: &[u8],
    got: Received<'_>,
    now: u64,
) {
    match got {
        Received::Event(event) => {
            assert_eq!(channel, EVENT, "an event from the data channel");
            let start = 4 + 4 * usize::from(data[3]);
            let told = u32::from_be_bytes(data[start + 44..start + 48].try_into().unwrap());
            assert_eq!(event.data.len(), told as usize, "an event was cut");
            let until = scan.until();
            scan.event(&event, now);
            assert!(
                scan.until().is_none() || scan.until() == until,
                "a scan was moved"
            );
            assert!(scan.networks().len() <= NETWORKS);
            assert!(scan.networks().iter().all(|n| n.name().len() <= NAME));
        }
        Received::Data(frame) => assert!(frame.ethernet.len() <= sdpcm::DATA_MAX),
        Received::Answer(answer) => {
            let (id, _) = model.command.take().expect("an answer to no command");
            assert_eq!(
                id,
                u16::from_le_bytes([data[10], data[11]]),
                "the answer to another command was taken"
            );
            assert!(answer.map_or(0, <[u8]>::len) <= 128);
        }
        Received::Dropped(Why::Layout(layout)) => {
            assert!(
                channel != DATA || layout != Layout::Length,
                "a data frame of the air counted against the chip"
            );
        }
        _ => {}
    }
}

fuzz_target!(|input: &[u8]| {
    let mut input = input;
    let mut link = Link::new();
    let mut model = Model {
        window: 4,
        ..Model::default()
    };
    let mut scan = Scan::new();
    let mut out = [0; 4096];
    let mut frame = Vec::new();
    let mut now = 0;
    let mut fault = None;
    let mut sync_started = false;
    while let [time, what, low, high, rest @ ..] = input {
        let len = usize::from(u16::from_le_bytes([*low, *high])).min(rest.len());
        let (bytes, rest) = rest.split_at(len);
        input = rest;
        now += step(*time);
        let result = link.check(now);
        if let Some(fault) = fault {
            assert_eq!(result, Err(fault), "a fault was forgotten");
        }
        if result.is_ok() {
            assert!(
                model.command.is_none_or(|(_, at)| now < at + ANSWER_NS),
                "the wait for an answer has no end"
            );
            assert!(model.list.is_none_or(|at| now < at + SUPERFRAME_NS));
        }
        fault = result.err();
        assert!(
            link.until()
                .is_none_or(|at| at <= now + ANSWER_NS.max(CREDIT_NS))
        );
        match *what % 8 {
            // A frame as it is, and a frame whose header holds.
            kind @ (0 | 1) => {
                frame.clear();
                frame.extend_from_slice(bytes);
                if kind == 1 && frame.len() >= HEADER && frame.len() <= CELL {
                    let len = frame.len() as u16;
                    frame[..2].copy_from_slice(&len.to_le_bytes());
                    frame[2..4].copy_from_slice(&(!len).to_le_bytes());
                }
                match link.peek(&frame, now) {
                    Ok(Next::Read(len)) => assert!(len <= CELL),
                    Ok(_) => {}
                    Err(f) => {
                        fault = Some(f);
                        continue;
                    }
                }
                let announced = link.superframe();
                let got = match link.receive(&frame, now) {
                    Ok(got) => got,
                    Err(f) => {
                        fault = Some(f);
                        continue;
                    }
                };
                model.list = None;
                // A frame whose header holds gives a window, whatever comes of its data; a
                // frame of several gives one when all of it is taken.
                let parsed = sdpcm::parse(&frame).ok().flatten();
                let header = parsed.filter(|h| h.len <= frame.len());
                let window = if announced.is_some() {
                    parsed.filter(|_| matches!(got, Received::Several(_)))
                } else {
                    header
                        .filter(|_| !matches!(got, Received::Dropped(Why::Layout(Layout::Window))))
                };
                if let Some(header) = window {
                    assert!(
                        header.window.wrapping_sub(model.sequence) <= 64,
                        "a window too far ahead was taken"
                    );
                    model.window = header.window;
                }
                match got {
                    Received::List => {
                        assert!(
                            link.superframe().unwrap() <= CELL,
                            "a list larger than a cell was taken"
                        );
                        model.list = Some(now);
                    }
                    Received::Several(parts) => {
                        assert!(announced.is_some());
                        for (channel, data) in parts {
                            let got = link.deliver((channel, data), now);
                            taken(&mut model, &mut scan, channel, data, got, now);
                        }
                    }
                    got if announced.is_none() => {
                        if let Some(header) = header {
                            let data = &frame[header.offset..header.len];
                            taken(&mut model, &mut scan, header.channel, data, got, now);
                        }
                    }
                    _ => {}
                }
            }
            2 => {
                let Some((&pick, value)) = bytes.split_first() else {
                    continue;
                };
                let variable = Variable::ALL[usize::from(pick >> 2) % Variable::ALL.len()];
                let request = match pick % 4 {
                    0 => Request::Up,
                    1 => Request::Get(variable),
                    _ => Request::Set(variable, value),
                };
                match link.command(request, pick, &mut out, now) {
                    Ok(len) => {
                        if let Request::Set(variable, value) = request {
                            assert!(takes(variable, value), "a value of a wrong length");
                        }
                        assert!(model.command.is_none(), "two commands are out");
                        assert_eq!(out[4], model.sequence);
                        assert!(
                            model.window.wrapping_sub(model.sequence) != 0,
                            "sent with the window shut"
                        );
                        model.sequence = model.sequence.wrapping_add(1);
                        let id = u16::from_le_bytes([out[HEADER + 10], out[HEADER + 11]]);
                        assert!(len <= HEADER + command::HEADER + command::BUFFER);
                        model.command = Some((id, now));
                    }
                    Err(_) => {}
                }
            }
            3 => {
                if let Ok(len) = link.data(bytes, what >> 3, 0, &mut out, now) {
                    assert_eq!(out[4], model.sequence);
                    assert!(model.window.wrapping_sub(model.sequence) > 1);
                    assert_eq!(len, HEADER + 4 + bytes.len());
                    model.sequence = model.sequence.wrapping_add(1);
                }
            }
            4 => {
                link.reset();
                model = Model {
                    window: 4,
                    ..Model::default()
                };
                fault = None;
            }
            5 => {
                if !sync_started || scan.until().is_none() {
                    scan.start(now);
                    sync_started = true;
                }
            }
            _ => {}
        }
    }
});
