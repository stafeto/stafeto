// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A user-space WireGuard peer for the probe of the tunnel service (`cargo xtask net-wgd`).
//!
//! The peer needs no privilege and no network device. It reads the hex of each datagram of the
//! service from standard input (one per line) and writes the hex of its own datagrams to standard
//! output. The first argument is the hex of the service's public key. The peer holds the key pair
//! of the probe fixture (private key 0x01 repeated), starts the handshake, sends a UDP datagram
//! and an ICMP echo request through the tunnel and checks the replies. It prints `ok` when both
//! came back whole.
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use std::io::{BufRead, Read, Write};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use wg::{Message, Peer, parse};

const SOURCE: [u8; 4] = [192, 0, 2, 1];
const REMOTE: [u8; 4] = [203, 0, 113, 1];
const PORT: u16 = 40000;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex digit"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn checksum(parts: &[&[u8]]) -> [u8; 2] {
    let mut sum = 0u32;
    let mut odd = None;
    for byte in parts.iter().flat_map(|p| p.iter().copied()) {
        match odd.take() {
            None => odd = Some(byte),
            Some(high) => sum += u32::from(u16::from_be_bytes([high, byte])),
        }
    }
    if let Some(high) = odd {
        sum += u32::from(high) << 8;
    }
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    (!(sum as u16)).to_be_bytes()
}

fn ipv4(protocol: u8, body: &[u8]) -> Vec<u8> {
    let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, protocol, 0, 0];
    ip.extend_from_slice(&SOURCE);
    ip.extend_from_slice(&REMOTE);
    ip[2..4].copy_from_slice(&((20 + body.len()) as u16).to_be_bytes());
    let sum = checksum(&[&ip]);
    ip[10..12].copy_from_slice(&sum);
    ip.extend_from_slice(body);
    ip
}

fn udp(challenge: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&PORT.to_be_bytes());
    body.extend_from_slice(&9000u16.to_be_bytes());
    body.extend_from_slice(&((8 + challenge.len()) as u16).to_be_bytes());
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(challenge);
    let length = (body.len() as u16).to_be_bytes();
    let sum = checksum(&[&SOURCE, &REMOTE, &[0, 17], &length, &body]);
    body[6..8].copy_from_slice(&sum);
    ipv4(17, &body)
}

fn echo(challenge: &[u8]) -> Vec<u8> {
    let mut body = vec![8, 0, 0, 0, 0x04, 0xd2, 0, 42];
    body.extend_from_slice(challenge);
    let sum = checksum(&[&body]);
    body[2..4].copy_from_slice(&sum);
    ipv4(1, &body)
}

fn main() {
    let public: [u8; 32] = unhex(&std::env::args().nth(1).expect("the service's public key"))
        .try_into()
        .expect("32 bytes");
    let mut seed = [0; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .expect("entropy");
    let mut rng = ChaCha20Rng::from_seed(seed);
    let mut challenge = [0; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut challenge))
        .expect("entropy");
    let started = Instant::now();
    let now = || started.elapsed().as_secs();
    let mut peer = Peer::new([1; 32], public, [0; 32]);
    let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let mut stamp = [0; 12];
    stamp[..8].copy_from_slice(&(wall.as_secs() + 0x4000_0000_0000_000a).to_be_bytes());
    stamp[8..].copy_from_slice(&wall.subsec_nanos().to_be_bytes());
    let mut out = std::io::stdout();
    let first = peer
        .initiate(18, stamp, now(), &mut rng)
        .expect("initiation");
    writeln!(out, "{}", hex(&first)).unwrap();
    out.flush().unwrap();
    let mut session = None;
    let (mut got_udp, mut got_echo) = (false, false);
    let mut buf = [0; 2048];
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("line");
        let datagram = unhex(line.trim());
        let size = datagram.len();
        buf[..size].copy_from_slice(&datagram);
        let packet = &mut buf[..size];
        let Some(session) = session.as_mut() else {
            let Ok(Message::Response(reply)) = parse(packet) else {
                continue;
            };
            let mut opened = peer.finish(*reply, now()).expect("handshake response");
            let mut sealed = [0; 2048];
            for ip in [udp(&challenge), echo(&challenge)] {
                let n = opened.seal(now(), &ip, &mut sealed).expect("seal");
                writeln!(out, "{}", hex(&sealed[..n])).unwrap();
            }
            out.flush().unwrap();
            session = Some(opened);
            continue;
        };
        let Ok(plain) = session.open(now(), packet) else {
            continue;
        };
        if plain.len() < 28 {
            continue;
        }
        let length = usize::from(u16::from_be_bytes([plain[2], plain[3]]));
        let ip = &plain[..length];
        assert_eq!(checksum(&[&ip[..20]]), [0, 0], "reply header checksum");
        assert_eq!((&ip[12..16], &ip[16..20]), (&REMOTE[..], &SOURCE[..]));
        let body = &ip[20..];
        match ip[9] {
            17 => {
                let length = (body.len() as u16).to_be_bytes();
                assert_eq!(
                    checksum(&[&REMOTE, &SOURCE, &[0, 17], &length, body]),
                    [0, 0],
                    "reply UDP checksum"
                );
                let mut reversed = challenge;
                reversed.reverse();
                assert_eq!(&body[..4], &[0x23, 0x28, (PORT >> 8) as u8, PORT as u8]);
                assert_eq!(&body[8..], &reversed[..], "reversed datagram");
                got_udp = true;
            }
            1 => {
                assert_eq!(checksum(&[body]), [0, 0], "reply ICMP checksum");
                assert_eq!(&body[..2], &[0, 0], "echo reply");
                assert_eq!(&body[4..8], &[0x04, 0xd2, 0, 42]);
                assert_eq!(&body[8..], &challenge[..], "echo payload");
                got_echo = true;
            }
            other => panic!("unexpected protocol {other}"),
        }
        if got_udp && got_echo {
            writeln!(out, "ok").unwrap();
            out.flush().unwrap();
            return;
        }
    }
    std::process::exit(1);
}
