// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The packets, commands and events of the crate against a controller that other people
//! wrote: Bumble, behind the TCP port that `tools/bt-bumble.py` gives in STAFETO_BT_HCI.

use bthci::command::{Commands, PACKET};
use bthci::event::{self, Event, Version};
use bthci::h4::{Decoder, Packet};
use bthci::{filter, opcode};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

const WRITE_LOCAL_NAME: u16 = opcode(0x03, 0x013);
const ADVERTISING_REPORT: u8 = 0x02;

struct Chip {
    stream: TcpStream,
    decoder: Decoder,
    commands: Commands,
    start: Instant,
    /// The parameters of the LE events, the subevent first.
    le: Vec<Vec<u8>>,
}

impl Chip {
    fn now(&self) -> u64 {
        self.start.elapsed().as_nanos() as u64
    }

    /// Reads one event and returns the answer it holds.
    fn step(&mut self) -> Option<(u8, Vec<u8>)> {
        loop {
            let mut byte = [0];
            self.stream
                .read_exact(&mut byte)
                .expect("the controller is silent");
            let now = self.now();
            let packet = self.decoder.push(byte[0], now).expect("the stream is lost");
            let Some(packet) = packet else { continue };
            let Packet::Event { code, params } = packet else {
                panic!("data with no connection");
            };
            let event = event::parse(code, params).expect("a bad event");
            if let Event::LeMeta { subevent, params } = event {
                self.le.push([&[subevent], params].concat());
            }
            let answer = self.commands.event(&event, now).expect("a stray answer");
            return answer.map(|a| (a.status, a.params.to_vec()));
        }
    }

    /// Sends one command and waits for its answer, which must be a success.
    fn run(&mut self, command: u16, params: &[u8]) -> Vec<u8> {
        let mut packet = [0; PACKET];
        let now = self.now();
        let len = self
            .commands
            .send(command, params, now, &mut packet)
            .unwrap();
        let sent = filter::client_command(&packet[..len]);
        assert_eq!(sent.is_some(), command != WRITE_LOCAL_NAME);
        self.stream.write_all(&packet[..len]).unwrap();
        loop {
            assert!(!self.commands.overdue(self.now()), "no answer in time");
            if let Some((status, params)) = self.step() {
                assert_eq!(status, 0, "command {command:#06x}");
                return params;
            }
        }
    }
}

#[test]
#[ignore = "needs a controller: tools/bt-bumble.py"]
fn reset_name_and_a_passive_scan() {
    let address = std::env::var("STAFETO_BT_HCI").expect("run through tools/bt-bumble.py");
    let stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut chip = Chip {
        stream,
        decoder: Decoder::new(),
        commands: Commands::new(),
        start: Instant::now(),
        le: Vec::new(),
    };
    chip.run(filter::RESET, &[]);
    let version = Version::parse(&chip.run(filter::READ_LOCAL_VERSION, &[])).unwrap();
    println!("controller: HCI {}", version.hci);

    // A name of 248 different bytes is the longest answer the chip gives (255 bytes).
    let name: Vec<u8> = (0..248).map(|n| b'!' + (n % 90) as u8).collect();
    chip.run(WRITE_LOCAL_NAME, &name);
    let answer = chip.run(filter::READ_LOCAL_NAME, &[]);
    assert_eq!(event::local_name(&answer), Ok(&name[..]));

    let (acl, _) = event::le_buffer_size(&chip.run(filter::LE_READ_BUFFER_SIZE, &[])).unwrap();
    chip.decoder.limit_acl(acl);
    // LE events are off after a reset: bit 61 here, and the report in the mask of LE.
    chip.run(
        filter::SET_EVENT_MASK,
        &0x2000_1fff_ffff_ffff_u64.to_le_bytes(),
    );
    chip.run(filter::LE_SET_EVENT_MASK, &0x1f_u64.to_le_bytes());
    chip.run(filter::LE_SET_RANDOM_ADDRESS, &[1, 2, 3, 4, 5, 0xc0]);
    // Passive, 30 ms of every 100 ms, the random address, every advertiser.
    chip.run(filter::LE_SET_SCAN_PARAMETERS, &[0, 160, 0, 48, 0, 1, 0]);
    chip.run(filter::LE_SET_SCAN_ENABLE, &[1, 0]);
    let wanted = b"\x0d\x09stafeto-peer";
    let found = |le: &[Vec<u8>]| {
        le.iter()
            .any(|e| e[0] == ADVERTISING_REPORT && e.windows(wanted.len()).any(|w| w == wanted))
    };
    let end = Instant::now() + Duration::from_secs(10);
    while !found(&chip.le) {
        assert!(Instant::now() < end, "the advertiser was not found");
        assert_eq!(chip.step(), None);
    }
    chip.run(filter::LE_SET_SCAN_ENABLE, &[0, 0]);
}
