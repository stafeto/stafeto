// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The byte stream of the Bluetooth chip, which is not trusted: H4, the events, the return
//! parameters, the credits and the times of `lib/bthci`, and the filter of the commands of a
//! client. The input is the limit of ACL data (two bytes; 0xffff for none taken) and pairs of
//! a time step and a byte of the stream.
//!
//! No panic. ACL data never passes the limit and no event passes 255 bytes. A silence past
//! the gap inside a packet ends the stream. A command that is out, and a chip with no credit,
//! end in a deadline. The filter of a client takes exactly the commands of the list, each
//! with its length.

#![no_main]

use bthci::command::{Commands, DEADLINE_NS, PACKET, Refused};
use bthci::event::{self, Event, Version};
use bthci::filter;
use bthci::h4::{ACL_CAPACITY, Decoder, GAP_NS, Packet};
use libfuzzer_sys::fuzz_target;

/// The commands a client may send and the length of the parameters of each, written out again.
const LIST: [(u16, usize); 9] = [
    (0x0c03, 0),
    (0x0c01, 8),
    (0x0c14, 0),
    (0x1001, 0),
    (0x2001, 8),
    (0x2002, 0),
    (0x2005, 6),
    (0x200b, 7),
    (0x200c, 2),
];

fn allowed(packet: &[u8]) -> Option<u16> {
    let &[1, low, high, len, ref params @ ..] = packet else {
        return None;
    };
    let opcode = u16::from_le_bytes([low, high]);
    if params.len() != usize::from(len) || !LIST.contains(&(opcode, params.len())) {
        return None;
    }
    if opcode == 0x200b
        && (params[5] != 1
            || u16::from_le_bytes([params[3], params[4]])
                > u16::from_le_bytes([params[1], params[2]]))
    {
        return None;
    }
    Some(opcode)
}

/// Small steps for most values, and long ones up to 5.6 s.
fn step(value: u8) -> u64 {
    match value {
        0..200 => u64::from(value) * 1_000,
        _ => u64::from(value - 199) * 100_000_000,
    }
}

fuzz_target!(|data: &[u8]| {
    assert_eq!(filter::client_command(data), allowed(data));
    let [low, high, stream @ ..] = data else {
        return;
    };
    let limit = u16::from_le_bytes([*low, *high]);
    let mut decoder = Decoder::new();
    let mut commands = Commands::new();
    let mut packet = [0; PACKET];
    let mut now = 0;
    let mut sent = None;
    let mut starved = None;
    let mut last = 0;
    for pair in stream.chunks_exact(2) {
        now += step(pair[0]);
        // A read that found nothing, just before this byte.
        let silent = decoder.mid_packet() && now - last > GAP_NS;
        let idle = decoder.idle(now);
        assert!(!silent || idle.is_err(), "the silence was let pass");
        if let Some(at) = sent.or(starved) {
            assert!(
                now < at + DEADLINE_NS || commands.overdue(now),
                "the wait has no end"
            );
        }
        if idle.is_err() || commands.overdue(now) {
            // The driver resets the chip.
            decoder.reset();
            commands = Commands::new();
            (sent, starved) = (None, None);
        }
        if limit != u16::MAX {
            decoder.receive_acl(limit);
        }
        match commands.send(filter::RESET, &[], now, &mut packet) {
            Ok(_) => sent = Some(now),
            Err(Refused::NoCredit) => assert!(commands.until().is_some()),
            Err(_) => {}
        }
        last = now;
        match decoder.push(pair[1], now) {
            Ok(Some(Packet::Acl(acl))) => {
                assert!(limit != u16::MAX);
                assert!(acl.len() - 4 <= usize::from(limit).min(ACL_CAPACITY));
            }
            Ok(Some(Packet::Event { code, params })) => {
                assert!(params.len() <= 255);
                let Ok(event) = event::parse(code, params) else {
                    continue;
                };
                if let Event::CommandComplete { params, .. } = event {
                    let _ = Version::parse(params);
                    let _ = event::le_buffer_size(params);
                    assert!(event::local_name(params).map_or(0, <[u8]>::len) <= event::NAME);
                }
                let credits = match event {
                    Event::CommandComplete { credits, .. }
                    | Event::CommandStatus { credits, .. } => Some(credits),
                    _ => None,
                };
                match commands.event(&event, now) {
                    Ok(answer) => {
                        if answer.is_some() {
                            sent = None;
                        }
                        match credits {
                            Some(0) if sent.is_none() => starved = starved.or(Some(now)),
                            Some(_) => starved = None,
                            None => {}
                        }
                    }
                    Err(_) => {
                        decoder.reset();
                        commands = Commands::new();
                        (sent, starved) = (None, None);
                    }
                }
            }
            Ok(None) => {}
            Err(_) => {
                decoder.reset();
                commands = Commands::new();
                (sent, starved) = (None, None);
            }
        }
    }
});
