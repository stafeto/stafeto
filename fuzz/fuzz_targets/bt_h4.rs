// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The byte stream of the Bluetooth chip, which is not trusted: H4, the events, the return
//! parameters and the credits of `lib/bthci`, and the filter of the commands of a client.
//! The input is the limit of ACL data (two bytes) and the stream.
//!
//! No panic. ACL data never passes the limit, no event passes 255 bytes, and no command of
//! the vendor passes the filter.

#![no_main]

use bthci::command::{Commands, PACKET};
use bthci::event::{self, Event, Version};
use bthci::filter;
use bthci::h4::{ACL_CAPACITY, Decoder, Packet};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [low, high, stream @ ..] = data else {
        return;
    };
    let limit = u16::from_le_bytes([*low, *high]);
    let mut decoder = Decoder::new();
    decoder.limit_acl(limit);
    let mut commands = Commands::new();
    let mut packet = [0; PACKET];
    for (now, &byte) in stream.iter().enumerate() {
        let now = now as u64;
        let _ = commands.send(filter::RESET, &[], now, &mut packet);
        match decoder.push(byte, now) {
            Ok(Some(Packet::Acl(acl))) => {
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
                let _ = commands.event(&event, now);
            }
            Ok(None) => {}
            Err(_) => decoder.reset(),
        }
    }
    if let Some(opcode) = filter::client_command(stream) {
        assert_ne!(opcode >> 10, filter::VENDOR_GROUP);
    }
    // The commands of a client are four bytes at the least, and random ones are seldom whole.
    if let &[low, high, ..] = stream {
        let opcode = u16::from_le_bytes([low, high]);
        assert!(!(filter::client_may(opcode) && opcode >> 10 == filter::VENDOR_GROUP));
    }
});
