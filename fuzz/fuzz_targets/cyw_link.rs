// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! One run of the Wi-Fi chip, which is not trusted: the frames, the credit, the commands, the
//! events, the scan list and the times of `lib/cyw`. The input is a list of steps: a time
//! step, what the step does, the length of its bytes in two bytes, and the bytes.
//!
//! No panic. Every wait ends in its time and no byte moves its end. A fault stays until the
//! reset. A run ends for its credit only after a command waited for a window shut for it too.
//! The wanted network of a scan stays listed, and no scan starts while one is drained. An
//! authentication frame is of the chosen access point. A frame is sent only inside a window
//! the chip gave. An announced frame of several
//! fits a cell. An event comes from the event channel and holds the data it tells. A command
//! gets its own answer alone, and a variable takes its own length alone. A data frame of the
//! air never counts as a wrong layout.

#![no_main]

use cyw::command::{self, Request, Variable};
use cyw::event::{self, AUTH_FRAME, SCAN_RESULT};
use cyw::link::{ANSWER_NS, CREDIT_NS, Fault, Link, Next, Received, Refused, SUPERFRAME_NS, Why};
use cyw::scan::{DEADLINE_NS, DRAIN_NS, NAME, NETWORKS, Progress, Scan};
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

/// The name every scan looks for, and one of fakes.
const WANTED: &[u8; 4] = b"home";

/// A result event of the scan `sync`: one network with this address, name and signal.
fn found(sync: u16, address: u8, name: &[u8; 4], signal: i16) -> Vec<u8> {
    let mut bss = [0; 128];
    bss[4..8].copy_from_slice(&128u32.to_le_bytes());
    bss[8..14].copy_from_slice(&[2, 0, 0, 0, 0, address]);
    bss[18] = 4;
    bss[19..23].copy_from_slice(name);
    bss[78..80].copy_from_slice(&signal.to_le_bytes());
    bss[116..118].copy_from_slice(&128u16.to_le_bytes());
    let mut frame = vec![0; 72];
    frame[12..14].copy_from_slice(&event::ETHERTYPE_EVENT.to_be_bytes());
    frame[19..24].copy_from_slice(&[0, 0x10, 0x18, 0, 1]);
    frame[28..32].copy_from_slice(&SCAN_RESULT.to_be_bytes());
    frame[32..36].copy_from_slice(&8u32.to_be_bytes());
    frame[44..48].copy_from_slice(&140u32.to_be_bytes());
    frame.extend(140u32.to_le_bytes());
    frame.extend([0; 4]);
    frame.extend(sync.to_le_bytes());
    frame.extend(1u16.to_le_bytes());
    frame.extend(bss);
    frame
}

/// What the harness knows of the scan list.
#[derive(Default)]
struct Listed {
    sync: Option<u16>,
    wanted: bool,
    /// Until this moment no scan may start, unless the end of the running one comes.
    busy: Option<u64>,
}

impl Listed {
    fn give(&mut self, scan: &mut Scan, event: &event::Event<'_>, now: u64) {
        let before = scan.until();
        let progress = scan.event(event, now);
        let after = scan.until();
        assert!(
            after == before || after.is_none() || before.is_some_and(|at| now >= at),
            "a scan was moved"
        );
        if event.code == SCAN_RESULT && event.status != 8 {
            self.busy = None;
        }
        if progress == Progress::Network {
            let listed = scan.networks().iter().any(|n| n.name() == WANTED);
            self.wanted |= listed;
        }
        assert!(
            !self.wanted || scan.networks().iter().any(|n| n.name() == WANTED),
            "the wanted network was put out"
        );
        assert!(scan.networks().len() <= NETWORKS);
        assert!(scan.networks().iter().all(|n| n.name().len() <= NAME));
    }
}

#[derive(Default)]
struct Model {
    window: u8,
    sequence: u8,
    command: Option<(u16, u64)>,
    list: Option<u64>,
    /// Since when a command, and data, were refused for the window.
    command_waits: Option<u64>,
    data_waits: Option<u64>,
    sae: Option<[u8; 6]>,
}

/// What came of one frame of the channel `channel` with the data `data`.
fn taken(
    model: &mut Model,
    listed: &mut Listed,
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
            assert_eq!(event.interface, 0, "an event of another interface");
            if event.code == AUTH_FRAME {
                assert_eq!(
                    model.sae,
                    Some(event.address),
                    "an authentication frame of a stranger"
                );
            }
            listed.give(scan, &event, now);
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
    let mut listed = Listed::default();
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
        if result == Err(Fault::Credit) {
            assert!(
                model.command_waits.is_some_and(|at| now >= at + CREDIT_NS),
                "the run ended for the credit of data"
            );
        }
        fault = result.err();
        assert!(
            link.until()
                .is_none_or(|at| at <= now + ANSWER_NS.max(CREDIT_NS))
        );
        match *what % 12 {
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
                    let left = header.window.wrapping_sub(model.sequence);
                    if (1..=64).contains(&left) {
                        model.command_waits = None;
                    }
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
                            taken(&mut model, &mut listed, &mut scan, channel, data, got, now);
                        }
                    }
                    got if announced.is_none() => {
                        if let Some(header) = header {
                            let data = &frame[header.offset..header.len];
                            taken(
                                &mut model,
                                &mut listed,
                                &mut scan,
                                header.channel,
                                data,
                                got,
                                now,
                            );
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
                        model.command_waits = None;
                    }
                    Err(Refused::Credit) => {
                        model.command_waits.get_or_insert(now);
                    }
                    Err(_) => {}
                }
            }
            3 => match link.data(bytes, what >> 4, 0, &mut out, now) {
                Ok(len) => {
                    assert_eq!(out[4], model.sequence);
                    assert!(model.window.wrapping_sub(model.sequence) > 1);
                    assert_eq!(len, HEADER + 4 + bytes.len());
                    model.sequence = model.sequence.wrapping_add(1);
                }
                Err(Refused::Credit) => {
                    model.data_waits.get_or_insert(now);
                }
                Err(_) => {}
            },
            4 => {
                link.reset();
                model = Model {
                    window: 4,
                    ..Model::default()
                };
                fault = None;
            }
            5 => {
                if let Some(sync) = scan.start(Some(WANTED), now) {
                    assert!(
                        listed.busy.is_none_or(|at| now >= at),
                        "a scan started over one that was not drained"
                    );
                    listed = Listed {
                        sync: Some(sync),
                        wanted: false,
                        busy: Some(now + DEADLINE_NS),
                    };
                }
            }
            // A run of results: the name, the first address, the signal and how many.
            6 => {
                if let (Some(sync), &[name, address, signal, count, ..]) = (listed.sync, bytes) {
                    let name = if name & 1 == 0 { WANTED } else { b"fake" };
                    for i in 0..count % 80 {
                        let address = address.wrapping_add(i);
                        let frame = found(sync, address, name, i16::from(signal as i8));
                        let event = event::parse(&frame).unwrap();
                        listed.give(&mut scan, &event, now);
                    }
                }
            }
            7 => {
                let running = listed.busy.is_some_and(|at| now < at) && scan.until().is_some();
                scan.abort(now);
                if running {
                    listed.busy = Some(now + DRAIN_NS);
                }
            }
            8 => {
                if link.starved(now) {
                    assert!(model.data_waits.is_some_and(|at| now >= at + CREDIT_NS));
                    model.data_waits = None;
                }
            }
            9 => {
                link.cancel_data();
                model.data_waits = None;
            }
            10 => {
                let address = [2, 0, 0, 0, 0, bytes.first().copied().unwrap_or(1)];
                link.sae_start(address);
                model.sae = Some(address);
            }
            _ => {
                link.sae_end();
                model.sae = None;
            }
        }
    }
});
