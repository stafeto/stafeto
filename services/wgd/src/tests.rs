// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use super::*;

const OWN: Ip = [10, 0, 2, 15];
const INNER: Ip = [192, 0, 2, 1];
const REMOTE: Ip = [203, 0, 113, 1];
const MAC: [u8; 6] = [2; 6];
const SRC: Endpoint = Endpoint {
    ip: REMOTE,
    mac: [4; 6],
    port: 51821,
};

fn fixture() -> ([u8; 111], Peer, ChaCha20Rng) {
    let mut f = [0; 111];
    f[..4].copy_from_slice(b"WGD1");
    f[4..36].fill(2);
    f[36..41].copy_from_slice(&[10, 0, 2, 0, 24]);
    f[41..43].copy_from_slice(&1420u16.to_be_bytes());
    let peer = Peer::new([1; 32], Responder::new([2; 32]).public(), [0; 32]);
    f[43..75].copy_from_slice(&peer.public());
    f[75..79].copy_from_slice(&INNER);
    (f, peer, ChaCha20Rng::from_seed([9; 32]))
}
fn tunnel(file: &[u8]) -> Option<Tunnel> {
    Tunnel::new(file, [3; 32], OWN, MAC, 64512)
}

#[test]
fn configuration_is_bounded() {
    let (f, _, _) = fixture();
    for n in 0..111 {
        assert!(tunnel(&f[..n]).is_none());
    }
    let mut full = [0; 43 + 9 * 68];
    full[..111].copy_from_slice(&f);
    for i in 1..9 {
        let j = 43 + i * 68;
        full[j..j + 68].copy_from_slice(&f[43..]);
        full[j + 35] = i as u8 + 1;
        assert!(tunnel(&full[..j + 68]).is_none());
        full[j..j + 32].fill(240 + i as u8);
        assert_eq!(tunnel(&full[..j + 68]).is_some(), i < 8);
    }
}
fn udp(src: Ip, dst: Ip, port: u16, to: u16) -> [u8; 29] {
    let mut p = [0; 29];
    p[0] = 0x45;
    p[3] = 29;
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&port.to_be_bytes());
    p[22..24].copy_from_slice(&to.to_be_bytes());
    p[25] = 9;
    p[28] = 91;
    nat::checksums(&mut p);
    p
}
fn outer(body: &[u8]) -> ([u8; 1514], usize) {
    let mut b = [0; 1514];
    b[42..42 + body.len()].copy_from_slice(body);
    let n = encapsulate(
        &mut b,
        SRC.mac,
        SRC.ip,
        Endpoint {
            mac: MAC,
            ip: OWN,
            port: PORT,
        },
        body.len(),
    );
    b[34..36].copy_from_slice(&SRC.port.to_be_bytes());
    nat::checksums(&mut b[14..n]);
    (b, n)
}
#[test]
fn encrypted_round_trip_and_unconfirmed_rekey() {
    let (file, mut peer, mut rng) = fixture();
    let mut t = tunnel(&file).unwrap();
    t.gateway = Some([6; 6]);
    let mut out = [0; 1514];
    let (mut frame, n) = outer(&peer.initiate(7, [1; 12], 0, &mut rng).unwrap());
    assert_eq!(t.receive(0, &mut frame[..n], &mut out), Some(134));
    let mut session = peer.finish(out[42..134].try_into().unwrap(), 0).unwrap();
    let mut data = [0; 256];
    let n = session
        .seal(0, &udp(INNER, REMOTE, 1000, 53), &mut data)
        .unwrap();
    let (mut frame, n) = outer(&data[..n]);
    let mut replay = frame;
    assert_eq!(t.receive(1, &mut frame[..n], &mut out), Some(43));
    assert!(t.receive(2, &mut replay[..n], &mut out).is_none());
    assert_eq!(&out[26..30], &OWN);
    let port = word(&out, 34);
    let (mut frame, n) = outer(&peer.initiate(8, [2; 12], 0, &mut rng).unwrap());
    // Soon after the first the service asks for a cookie and completes nothing.
    assert_ne!(t.receive(19_999_999, &mut frame[..n], &mut out), Some(134));
    assert_eq!(
        t.receive(1_200_000_000, &mut frame[..n], &mut out),
        Some(134)
    );
    let mut next = peer.finish(out[42..134].try_into().unwrap(), 0).unwrap();
    let mut reply = [0; 43];
    ethernet(&mut reply, [6; 6], MAC);
    reply[14..].copy_from_slice(&udp(REMOTE, OWN, 53, port));
    let mut second = reply;
    let n = t.receive(1_201_000_000, &mut reply, &mut out).unwrap();
    let p = session.open(0, &mut out[42..n]).unwrap();
    assert_eq!(&p[16..20], &INNER);
    assert_eq!(word(p, 22), 1000);
    let n = next.seal(0, &[], &mut data).unwrap();
    let (mut confirm, n) = outer(&data[..n]);
    t.receive(1_202_000_000, &mut confirm[..n], &mut out);
    let n = t.receive(1_203_000_000, &mut second, &mut out).unwrap();
    assert!(next.open(0, &mut out[42..n]).is_ok());
    for s in 0..=200 {
        if let Some(n) = t.tick(s * 1_000_000_000, &mut out) {
            assert!(matches!(parse(&out[42..n]), Ok(Message::Data { .. })));
        }
    }
    assert!(t.clients[0].as_ref().unwrap().slots().next().is_none());
}
#[test]
fn responder_stays_silent_when_the_library_requests_initiation() {
    let (file, mut peer, mut rng) = fixture();
    let mut t = tunnel(&file).unwrap();
    let mut out = [0; 1514];
    let init = peer.initiate(9, [1; 12], 0, &mut rng).unwrap();
    assert_eq!(
        t.handshake(Clock::from_sample(0), &init, SRC, &mut out),
        Some(92)
    );
    let mut session = peer.finish(out[..92].try_into().unwrap(), 0).unwrap();
    let mut data = [0; 128];
    let n = session.seal(0, &[], &mut data).unwrap();
    let (mut frame, n) = outer(&data[..n]);
    assert!(t.receive(0, &mut frame[..n], &mut out).is_none());
    let active = &mut t.clients[0]
        .as_mut()
        .unwrap()
        .active
        .as_mut()
        .unwrap()
        .session;
    active.seal(0, b"unanswered", &mut data).unwrap();
    assert_eq!(active.action(15), Action::Initiate);
    for s in [15, 120, 165, 179, 180] {
        assert!(t.tick(s * 1_000_000_000, &mut out).is_none());
    }
}

#[test]
fn cookie_precedes_peer_lookup() {
    let (f, _, mut rng) = fixture();
    let mut t = tunnel(&f).unwrap();
    let mut unknown = Peer::new([9; 32], t.listener.public(), [0; 32]);
    let init = unknown.initiate(27, [2; 12], 0, &mut rng).unwrap();
    let mut out = [0; 1514];
    // A quiet service answers the first without a cookie (an unknown key gets no reply); from
    // the second it is loaded and asks for a cookie before the curve work.
    for _ in 0..1 {
        assert!(
            t.handshake(Clock::from_sample(0), &init, SRC, &mut out)
                .is_none()
        );
    }
    // 15 ms later the window has rolled once and the credit has refilled to what cookies use.
    assert_eq!(
        t.handshake(Clock::from_sample(15_000_000), &init, SRC, &mut out),
        Some(64)
    );
    unknown
        .accept_cookie(out[..64].try_into().unwrap(), 0)
        .unwrap();
}
#[test]
fn nat_capacity_bans_and_expiry() {
    let mut nat = Nat::new(
        65024,
        OWN,
        Network {
            base: [198, 51, 100, 0],
            prefix: 24,
        },
        1420,
    )
    .unwrap();
    for dst in [
        OWN,
        [169, 254, 169, 254],
        [169, 254, 0, 1],
        [198, 51, 100, 255],
        [224, 0, 0, 1],
        [127, 0, 0, 1],
        [172, 31, 1, 2],
        [192, 168, 1, 2],
        [255; 4],
    ] {
        assert!(
            nat.outbound(&mut udp(INNER, dst, 1, 2), 0, INNER, 0)
                .is_none()
        );
    }
    for i in 0..512 {
        let mut p = udp(INNER, REMOTE, i + 1, 53);
        nat.outbound(&mut p, 0, INNER, 0).unwrap();
        assert_eq!(word(&p, 20), 65024 + i);
        assert!(packet(&mut p).is_some());
    }
    assert!(
        nat.outbound(&mut udp(INNER, REMOTE, 513, 53), 0, INNER, 59)
            .is_none()
    );
    assert!(
        nat.inbound(&mut udp(REMOTE, OWN, 54, 65535), 59, &[INNER])
            .is_none()
    );
    assert!(
        nat.inbound(&mut udp(REMOTE, OWN, 53, 65535), 60, &[INNER])
            .is_none()
    );
    assert!(
        nat.outbound(&mut udp(INNER, REMOTE, 513, 53), 0, INNER, 60)
            .is_some()
    );
}
#[test]
fn malformed_frames_and_wrong_sources_are_dropped() {
    let mut t = tunnel(&fixture().0).unwrap();
    let mut out = [0; 1514];
    let mut frame = [0; 43];
    ethernet(&mut frame, SRC.mac, MAC);
    frame[14..].copy_from_slice(&udp(REMOTE, OWN, 53, 64512));
    for n in 0..frame.len() {
        assert!(t.receive(0, &mut frame[..n], &mut out).is_none());
    }
    for i in [2, 6, 8, 10, 24, 26, 28] {
        let mut bad = udp(INNER, REMOTE, 1000, 53);
        bad[i] ^= 1;
        assert!(packet(&mut bad).is_none());
    }
    let mut bad = udp(INNER, REMOTE, 1000, 53);
    bad[6] = 32;
    nat::checksums(&mut bad);
    assert!(packet(&mut bad).is_none());
    assert!(
        t.nat
            .outbound(&mut udp(OWN, REMOTE, 1, 2), 0, INNER, 0)
            .is_none()
    );
}

#[test]
fn echo_identifiers_round_trip_including_zero_and_wrap() {
    let mut nat = Nat::block(65024, OWN, 24, 1420).unwrap();
    for id in 0..=u16::MAX {
        let now = u64::from(id) * 30;
        let mut p = udp(INNER, REMOTE, 0, 0);
        p[9] = 1;
        p[20] = 8;
        p[24..26].copy_from_slice(&id.to_be_bytes());
        p[26..28].copy_from_slice(&[0x55, 0xaa]);
        nat::checksums(&mut p);
        assert!(packet(&mut p).is_some());
        assert_eq!(nat.send(&mut p, 0, INNER, now), Some(29));
        assert_eq!(word(&p, 24), 65024 + id % 512);
        assert_eq!(word(&p, 26), 0x55aa);
        p[12..16].copy_from_slice(&REMOTE);
        p[16..20].copy_from_slice(&OWN);
        nat::checksums(&mut p);
        assert!(nat.reply(&mut p, &[INNER], now).is_none());
        p[20] = 0;
        nat::checksums(&mut p);
        let mut stale = p;
        assert_eq!(nat.reply(&mut p, &[INNER], now), Some((0, 29)));
        assert_eq!(word(&p, 24), id);
        assert_eq!(&p[16..20], &INNER);
        let mut expected = p;
        nat::checksums(&mut expected);
        assert_eq!(p, expected);
        assert!(nat.reply(&mut stale, &[INNER], now + 30).is_none());
    }
}

#[test]
fn every_worker_block_and_every_reverse_port() {
    for b in 0..32 {
        let first = 49152 + b * 512;
        let mut nat = Nat::block(first, OWN, 24, 1420).unwrap();
        for i in 0..512 {
            let mut p = udp(INNER, REMOTE, i + 1, 53);
            assert_eq!(nat.send(&mut p, 0, INNER, 0), Some(29));
            assert_eq!(word(&p, 20), first + i);
        }
        if b == 31 {
            for port in 0..=u16::MAX {
                let mut p = udp(REMOTE, OWN, 53, port);
                assert_eq!(nat.reply(&mut p, &[INNER], 1).is_some(), port >= first);
                if port >= first {
                    assert_eq!(word(&p, 22), port - first + 1);
                }
            }
        }
    }
}

#[test]
fn tcp_close_quarantine_and_protocol_isolation() {
    let mut nat = Nat::block(49152, OWN, 24, 1420).unwrap();
    let mut syn = [0; 40];
    syn[..24].copy_from_slice(&udp(INNER, REMOTE, 3123, 443)[..24]);
    syn[3] = 40;
    syn[9] = 6;
    syn[32] = 0x50;
    for flags in [0, 1, 4, 0x12, 0x10, 0x03] {
        syn[33] = flags;
        nat::checksums(&mut syn);
        assert!(nat.send(&mut syn, 0, INNER, 0).is_none());
    }
    syn[33] = 2;
    nat::checksums(&mut syn);
    let mut p = syn;
    nat.send(&mut p, 0, INNER, 0).unwrap();
    assert!(
        nat.reply(&mut udp(REMOTE, OWN, 443, 49152), &[INNER], 1)
            .is_none()
    );
    let mut fin = syn;
    fin[33] = 0x11;
    nat::checksums(&mut fin);
    nat.send(&mut fin, 0, INNER, 1).unwrap();
    assert!(nat.send(&mut syn, 0, INNER, 120).is_none());
    assert_eq!(nat.send(&mut syn, 0, INNER, 121), Some(40));
    assert_eq!(word(&syn, 20), 49153);
}

#[test]
fn syn_mss_and_tcp_timeout() {
    let mut t = tunnel(&fixture().0).unwrap();
    let mut p = [0; 44];
    p[..24].copy_from_slice(&udp(INNER, REMOTE, 1000, 443)[..24]);
    p[3] = 44;
    p[9] = 6;
    p[32] = 0x60;
    p[33] = 2;
    p[40..].copy_from_slice(&[2, 4, 5, 180]);
    nat::checksums(&mut p);
    t.nat
        .outbound(packet(&mut p).unwrap(), 0, INNER, 0)
        .unwrap();
    assert_eq!(word(&p, 42), 1380);
    assert!(packet(&mut p).is_some());
    p[12..16].copy_from_slice(&REMOTE);
    p[16..20].copy_from_slice(&OWN);
    p[20..22].copy_from_slice(&443u16.to_be_bytes());
    p[22..24].copy_from_slice(&64512u16.to_be_bytes());
    p[33] = 0x12;
    let mut late = p;
    assert_eq!(t.nat.inbound(&mut p, 29, &[INNER]), Some(0));
    assert!(t.nat.inbound(&mut late, 7229, &[INNER]).is_none());
}

/// The sum by 16-bit words, one at a time: the reference of `nat::sum`.
fn sum_by_pairs(bytes: &[u8]) -> u32 {
    let mut total: u32 = bytes
        .chunks(2)
        .map(|p| u32::from(p[0]) << 8 | u32::from(p.get(1).copied().unwrap_or(0)))
        .sum();
    while total > 65535 {
        total = (total & 65535) + (total >> 16);
    }
    total
}

#[test]
fn the_checksum_sum_is_the_sum_of_the_16_bit_words() {
    let mut mixed = [0; 1504];
    let mut x = 0x1234_5678u32;
    for b in &mut mixed {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
        *b = (x >> 16) as u8;
    }
    for bytes in [mixed, [0xff; 1504], [0; 1504]] {
        for start in 0..4 {
            for len in 0..=1500 {
                let part = &bytes[start..start + len];
                assert_eq!(
                    crate::nat::sum(part),
                    sum_by_pairs(part),
                    "start {start} len {len}"
                );
            }
        }
    }
}
