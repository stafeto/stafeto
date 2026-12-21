// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! One ICMP echo through a Linux WireGuard interface in an isolated network namespace.
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use std::io::Read;
use std::net::UdpSocket;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use wg::{Key, Message, Peer, parse};

fn key() -> Key {
    let mut bytes = [0; 32];
    std::io::stdin().read_exact(&mut bytes).unwrap();
    bytes
}

fn checksum(data: &[u8]) -> [u8; 2] {
    let mut sum: u32 = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_be_bytes(*b) as u32)
        .sum();
    while sum > 65535 {
        sum = (sum >> 16) + (sum & 65535);
    }
    (!(sum as u16)).to_be_bytes()
}

fn main() {
    let mut peer = Peer::new(key(), key(), key());
    let mut rng = ChaCha20Rng::from_seed(key());
    let sock = UdpSocket::bind("127.0.0.1:51821").unwrap();
    sock.connect("127.0.0.1:51820").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0; 2048];
    if std::env::args().nth(1).as_deref() == Some("respond") {
        std::fs::write("/tmp/ready", []).unwrap();
        let len = sock.recv(&mut buf).unwrap();
        let Message::Initiation(msg) = parse(&buf[..len]).unwrap() else {
            panic!("initiation")
        };
        let (reply, mut session) = peer.respond(*msg, 17, 0, &mut rng).unwrap();
        sock.send(&reply).unwrap();
        loop {
            let len = sock.recv(&mut buf).unwrap();
            let data = session.open(1, &mut buf[..len]).unwrap();
            if data.is_empty() {
                continue;
            }
            let len = usize::from(u16::from_be_bytes([data[2], data[3]]));
            let mut ip = data[..len].to_vec();
            assert_eq!((ip[9], ip[20]), (1, 8));
            ip[12..20].rotate_left(4);
            ip[20] = 0;
            ip[22..24].fill(0);
            let sum = checksum(&ip[20..]);
            ip[22..24].copy_from_slice(&sum);
            let n = session.seal(1, &ip, &mut buf).unwrap();
            sock.send(&buf[..n]).unwrap();
            break;
        }
    } else {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let mut ts = [0; 12];
        ts[..8].copy_from_slice(&(now.as_secs() + 0x4000_0000_0000_000a).to_be_bytes());
        ts[8..].copy_from_slice(&now.subsec_nanos().to_be_bytes());
        sock.send(&peer.initiate(18, ts, 0, &mut rng).unwrap())
            .unwrap();
        let n = sock.recv(&mut buf).unwrap();
        let Message::Response(reply) = parse(&buf[..n]).unwrap() else {
            panic!("response")
        };
        let mut session = peer.finish(*reply, 1).unwrap();
        let mut ip = [
            0x45, 0, 0, 32, 0, 0, 0, 0, 64, 1, 0, 0, 192, 0, 2, 2, 192, 0, 2, 1, 8, 0, 0, 0, 1, 2,
            3, 4, 5, 6, 7, 8,
        ];
        let sum = checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&sum);
        let sum = checksum(&ip[20..]);
        ip[22..24].copy_from_slice(&sum);
        let n = session.seal(1, &ip, &mut buf).unwrap();
        sock.send(&buf[..n]).unwrap();
        let n = sock.recv(&mut buf).unwrap();
        let reply = session.open(2, &mut buf[..n]).unwrap();
        assert_eq!((reply[9], reply[20]), (1, 0));
        assert_eq!(&reply[24..32], &ip[24..]);
    }
    println!("WireGuard handshake and ICMP exchange passed");
}
