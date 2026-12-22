// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A user-space WireGuard peer that moves data through the tunnel service and checks it by content
//! (`cargo xtask vpn-writes`).
//!
//! Arguments: the hex of the service's public key, the UDP port of the host that is forwarded to
//! the service, and the number of KiB to send. The peer holds the key pair of the probe fixture
//! (private key 0x01 repeated) and the tunnel address 10.8.0.2. It makes the handshake over the
//! UDP port, opens a TCP connection through the tunnel to 169.0.3.100 port 7000 (an echo server
//! of the host behind the user network of QEMU), sends the KiB of a fixed byte stream, reads the
//! echo and compares every byte. It prints `ok <bytes>` when the whole stream came back whole.
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use std::io::Read;
use std::net::UdpSocket;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wg::{Message, Peer, parse};

mod support;
use support::{checksum, unhex};

const SOURCE: [u8; 4] = [10, 8, 0, 2];
const REMOTE: [u8; 4] = [169, 0, 3, 100];
const PORT: u16 = 7000;
const LOCAL_PORT: u16 = 40001;
const SEGMENT: usize = 1000;
const WINDOW: u32 = 8 * SEGMENT as u32;
const SYN: u8 = 2;
const ACK: u8 = 16;
const PSH: u8 = 8;

/// The byte of the stream at `offset`.
fn stream(offset: u32) -> u8 {
    (offset.wrapping_mul(0x9E37_79B1) >> 13) as u8 ^ (offset >> 10) as u8
}

fn packet(seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut tcp = Vec::new();
    tcp.extend_from_slice(&LOCAL_PORT.to_be_bytes());
    tcp.extend_from_slice(&PORT.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    let syn = flags & SYN != 0;
    tcp.push(if syn { 6 << 4 } else { 5 << 4 });
    tcp.push(flags);
    tcp.extend_from_slice(&65535u16.to_be_bytes());
    tcp.extend_from_slice(&[0, 0, 0, 0]);
    if syn {
        tcp.extend_from_slice(&[2, 4, 0x03, 0xe8]);
    }
    tcp.extend_from_slice(data);
    let length = (tcp.len() as u16).to_be_bytes();
    let sum = checksum(&[&SOURCE, &REMOTE, &[0, 6], &length, &tcp]);
    tcp[16..18].copy_from_slice(&sum);
    let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0];
    ip.extend_from_slice(&SOURCE);
    ip.extend_from_slice(&REMOTE);
    ip[2..4].copy_from_slice(&((20 + tcp.len()) as u16).to_be_bytes());
    let sum = checksum(&[&ip]);
    ip[10..12].copy_from_slice(&sum);
    ip.extend_from_slice(&tcp);
    ip
}

fn main() {
    let mut args = std::env::args().skip(1);
    let public: [u8; 32] = unhex(&args.next().expect("the service's public key"))
        .try_into()
        .expect("32 bytes");
    let port: u16 = args.next().expect("port").parse().expect("port");
    let total: u32 = args.next().expect("KiB").parse::<u32>().expect("KiB") * 1024;
    let socket = UdpSocket::bind("127.0.0.1:0").expect("socket");
    socket.connect(("127.0.0.1", port)).expect("connect");
    socket
        .set_read_timeout(Some(Duration::from_secs(120)))
        .expect("timeout");
    let mut seed = [0; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .expect("entropy");
    let mut rng = ChaCha20Rng::from_seed(seed);
    let started = Instant::now();
    let now = || started.elapsed().as_secs();
    let mut peer = Peer::new([1; 32], public, [0; 32]);
    let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let mut stamp = [0; 12];
    stamp[..8].copy_from_slice(&(wall.as_secs() + 0x4000_0000_0000_000a).to_be_bytes());
    stamp[8..].copy_from_slice(&wall.subsec_nanos().to_be_bytes());
    let first = peer
        .initiate(19, stamp, now(), &mut rng)
        .expect("initiation");
    socket.send(&first).expect("send");
    let mut buf = [0u8; 2048];
    let mut session = loop {
        let n = socket.recv(&mut buf).expect("no answer to the initiation");
        if let Ok(Message::Response(reply)) = parse(&mut buf[..n]) {
            break peer.finish(*reply, now()).expect("handshake response");
        }
    };
    let mut sealed = [0u8; 2048];
    let mut send = |session: &mut wg::Session, ip: &[u8], at: u64| {
        let n = session.seal(at, ip, &mut sealed).expect("seal");
        socket.send(&sealed[..n]).expect("send");
    };
    // The connection: SYN, SYN+ACK, ACK.
    const ISN: u32 = 1000;
    send(&mut session, &packet(ISN, 0, SYN, &[]), now());
    let mut una = ISN + 1; // the oldest byte not acknowledged
    let mut next = ISN + 1; // the next byte to send
    let mut rcv = 0u32; // the next byte of the server's sequence
    let mut established = false;
    let mut received = 0u32;
    let mut progress = Instant::now();
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .expect("timeout");
    let done_at = ISN + 1 + total;
    while received < total {
        if !established {
            if progress.elapsed() > Duration::from_secs(120) {
                panic!("no answer to the SYN");
            }
        } else if una < done_at || received < total {
            // Send what the window allows.
            while next < done_at && next - una < WINDOW {
                let size = ((done_at - next) as usize).min(SEGMENT);
                let data: Vec<u8> = (0..size as u32)
                    .map(|i| stream(next - ISN - 1 + i))
                    .collect();
                send(&mut session, &packet(next, rcv, ACK | PSH, &data), now());
                next += size as u32;
            }
            if progress.elapsed() > Duration::from_secs(20) {
                // Go back to the oldest byte: a segment was lost on the way.
                next = una;
                progress = Instant::now();
            }
        }
        let Ok(n) = socket.recv(&mut buf) else {
            continue;
        };
        let Ok(plain) = session.open(now(), &mut buf[..n]) else {
            continue;
        };
        if plain.len() < 40 || plain[9] != 6 || plain[12..16] != REMOTE {
            continue;
        }
        let length = usize::from(u16::from_be_bytes([plain[2], plain[3]]));
        let tcp = &plain[20..length];
        assert_eq!(
            checksum(&[
                &SOURCE,
                &REMOTE,
                &[0, 6],
                &(tcp.len() as u16).to_be_bytes(),
                tcp
            ]),
            [0, 0],
            "TCP checksum"
        );
        let seq = u32::from_be_bytes(tcp[4..8].try_into().unwrap());
        let ack = u32::from_be_bytes(tcp[8..12].try_into().unwrap());
        let flags = tcp[13];
        let data = &tcp[usize::from(tcp[12] >> 4) * 4..];
        assert_eq!(flags & 4, 0, "the server reset the connection");
        if flags & SYN != 0 && flags & ACK != 0 && !established {
            established = true;
            rcv = seq + 1;
            una = ack;
            progress = Instant::now();
            send(&mut session, &packet(next, rcv, ACK, &[]), now());
            continue;
        }
        if !established {
            continue;
        }
        if flags & ACK != 0 && ack.wrapping_sub(una) <= next.wrapping_sub(una) && ack > una {
            una = ack;
            progress = Instant::now();
        }
        if !data.is_empty() {
            if seq == rcv {
                for (i, byte) in data.iter().enumerate() {
                    assert_eq!(
                        *byte,
                        stream(received + i as u32),
                        "echoed byte {}",
                        received + i as u32
                    );
                }
                received += data.len() as u32;
                rcv += data.len() as u32;
                progress = Instant::now();
            }
            send(&mut session, &packet(next, rcv, ACK, &[]), now());
        }
    }
    println!("ok {received}");
}
