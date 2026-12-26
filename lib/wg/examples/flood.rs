// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The flood mode of the user-space peer (`cargo xtask wgd-flood`).
//!
//! One honest peer holds a tunnel to the service, sends UDP echo datagrams at a fixed rate and
//! tries one new handshake in the middle of every phase. Beside it the program emits handshake
//! initiations at set rates, open loop on the clock of the guest: the harness forwards the
//! guest's marker datagrams as `T <ns>` lines, and every line is paced from them. Three kinds of
//! flood (a fifth number `f` of a phase is a fourth kind, a right MAC1 with a wrong MAC2): `g` garbage of the length of an initiation (a wrong MAC1), `u` an initiation made by a
//! static key the service does not know, with a right MAC1, and `r` replays of the honest
//! peer's first initiation.
//!
//! Arguments: the service's public key in hex, the phases `g:u:r:ms[:f[:s[:t[:a]]]],...` (`f` a right MAC1 with a wrong MAC2, `s` frames with a right MAC1 from the honest address, `t` the same with a wrong MAC2, `a` frames a second in all from eight real addresses that prove themselves) (rates in datagrams
//! per second of guest time, the length of the phase in milliseconds of guest time), the rate
//! of the honest echo per second, the number of flood sources, the bytes of an echo and the
//! number of echoes in a burst.
//!
//! Lines in: `T <ns>` and `D <hex>` (a datagram of the service). Lines out: `H <hex>` (honest
//! datagram), `F <kind> <source> <hex>` (flood datagram) and `P ...` (phase events).
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use std::io::{BufRead, Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};
use wg::{Message, Peer, Session, parse};

mod support;
use support::{hex, udp, unhex};

fn entropy<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .expect("entropy");
    bytes
}

struct Honest {
    peer: Peer,
    rng: ChaCha20Rng,
    stamp: u64,
    index: u32,
}

impl Honest {
    fn initiate(&mut self, secs: u64) -> [u8; 148] {
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        self.stamp += 1;
        let mut ts = [0; 12];
        ts[..8].copy_from_slice(&(wall.as_secs() + 0x4000_0000_0000_000a).to_be_bytes());
        ts[8..].copy_from_slice(&(wall.subsec_nanos().max(self.stamp as u32)).to_be_bytes());
        self.index += 1;
        self.peer
            .initiate(self.index, ts, secs, &mut self.rng)
            .expect("initiation")
    }
}

fn percentile(sorted: &[u64], per_mille: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let at = ((sorted.len() * per_mille).div_ceil(1000)).max(1) - 1;
    sorted[at.min(sorted.len() - 1)]
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let public: [u8; 32] = unhex(&args[1]).try_into().expect("32 bytes");
    let phases: Vec<[u64; 8]> = args[2]
        .split(',')
        .map(|p| {
            let n: Vec<u64> = p.split(':').map(|v| v.parse().expect("number")).collect();
            let at = |i: usize| n.get(i).copied().unwrap_or(0);
            [n[0], n[1], n[2], n[3], at(4), at(5), at(6), at(7)]
        })
        .collect();
    let echo_rate: u64 = args[3].parse().expect("echo rate");
    let sources: u64 = args[4].parse().expect("sources");
    // The length of the echo's inner packet: the IP and UDP headers and a payload of at least 16.
    let size: usize = args.get(5).map_or(44, |s| s.parse().expect("size"));
    assert!((44..=1420).contains(&size), "a size of 44 to 1420");
    // The echoes wait until this many are due and leave back to back.
    let burst: f64 = args.get(6).map_or(1.0, |s| s.parse().expect("burst"));
    let mut rng = ChaCha20Rng::from_seed(entropy());
    let mut honest = Honest {
        peer: Peer::new([1; 32], public, [0; 32]),
        rng: ChaCha20Rng::from_seed(entropy()),
        stamp: 0,
        index: 100,
    };
    // A pool of initiations from a static key the service does not know: right MAC1.
    let mut stranger = Peer::new([3; 32], public, [0; 32]);
    let mut pool = Vec::new();
    for i in 0..256u32 {
        let mut ts = [0; 12];
        ts[..8].copy_from_slice(&(0x4000_0000_0000_0000u64 + u64::from(i)).to_be_bytes());
        pool.push(
            stranger
                .initiate(5000 + i, ts, 0, &mut rng)
                .expect("stranger initiation"),
        );
    }
    let mut out = std::io::stdout();
    let first = honest.initiate(0);
    writeln!(out, "H {}", hex(&first)).unwrap();
    out.flush().unwrap();
    let mut sessions: Vec<Session> = Vec::new();
    let mut now = 0u64;
    let mut last = 0u64;
    let mut start: Option<u64> = None;
    let mut phase = usize::MAX;
    let mut carry = [0.0f64; 8];
    // Eight real addresses that prove themselves with a cookie and then flood with the proof.
    let mut attackers: Vec<(Peer, Option<[u8; 148]>, u64)> = (0..8u8)
        .map(|i| (Peer::new([60 + i; 32], public, [0; 32]), None, 0))
        .collect();
    let mut attacker_index = 5_000u32;
    let mut echo_carry = 0.0f64;
    let mut counter = 0usize;
    let mut seq = 0u32;
    let mut sent = 0u64;
    let mut received = 0u64;
    let mut rtts: Vec<u64> = Vec::new();
    // The new handshake of the phase: when it began, the attempts, the time of the last attempt.
    let mut shake: Option<(u64, u32, u64)> = None;
    let mut shake_done = false;
    // The session of the echo: the first, then the newest one the service has promoted.
    let mut current = 0usize;
    // The number of sessions when the new handshake began: only a later one proves it.
    let mut before = 0usize;
    let mut buf = [0; 2048];
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("line");
        let (kind, rest) = line.split_once(' ').unwrap_or((line.as_str(), ""));
        if kind == "E" {
            // A reply to attacker `i`: a cookie makes its next initiation a proven one.
            let (i, hexed) = rest.split_once(' ').unwrap_or(("0", ""));
            let i: usize = i.parse().unwrap_or(0);
            let datagram = unhex(hexed.trim());
            if let Ok(Message::Cookie(cookie)) = parse(&datagram)
                && attackers[i]
                    .0
                    .accept_cookie(*cookie, now / 1_000_000_000)
                    .is_ok()
            {
                attacker_index += 1;
                let mut ts = [0; 12];
                ts[..4].copy_from_slice(&attacker_index.to_be_bytes());
                attackers[i].1 = attackers[i]
                    .0
                    .initiate(attacker_index, ts, now / 1_000_000_000, &mut rng)
                    .ok();
            }
            continue;
        }
        if kind == "D" {
            let mut datagram = unhex(rest.trim());
            let size = datagram.len();
            buf[..size].copy_from_slice(&datagram);
            match parse(&buf[..size]) {
                Ok(Message::Response(reply)) => {
                    if let Ok(session) = honest.peer.finish(*reply, now / 1_000_000_000) {
                        sessions.push(session);
                        if start.is_none() {
                            start = Some(now + 500_000_000);
                        } else if shake.is_some() && !shake_done {
                            // The first datagram through the new session promotes it.
                            let mut sealed = [0; 2048];
                            let ip = udp(b"FLD2");
                            let n = sessions
                                .last_mut()
                                .unwrap()
                                .seal(now / 1_000_000_000, &ip, &mut sealed)
                                .expect("seal");
                            writeln!(out, "H {}", hex(&sealed[..n])).unwrap();
                        }
                    }
                }
                Ok(Message::Cookie(cookie)) => {
                    if honest
                        .peer
                        .accept_cookie(*cookie, now / 1_000_000_000)
                        .is_ok()
                    {
                        let again = honest.initiate(now / 1_000_000_000);
                        writeln!(out, "H {}", hex(&again)).unwrap();
                        if let Some(s) = shake.as_mut() {
                            s.1 += 1;
                            s.2 = now;
                        }
                    }
                }
                Ok(Message::Data { .. }) => {
                    let n = size;
                    for (i, session) in sessions.iter_mut().enumerate().rev() {
                        let Ok(plain) = session.open(now / 1_000_000_000, &mut datagram[..n])
                        else {
                            continue;
                        };
                        if plain.len() >= 28 && plain[9] == 17 {
                            let body =
                                &plain[28..usize::from(u16::from_be_bytes([plain[2], plain[3]]))];
                            let mut original = body.to_vec();
                            original.reverse();
                            if original.len() >= 16 && &original[..4] == b"FLD1" {
                                let stamp = u64::from_be_bytes(original[4..12].try_into().unwrap());
                                received += 1;
                                rtts.push(now.saturating_sub(stamp));
                            }
                            if let (true, Some((began, attempts, _)), false) =
                                (i >= before, shake, shake_done)
                            {
                                shake_done = true;
                                current = i;
                                writeln!(
                                    out,
                                    "P hs {phase} ok=1 attempts={attempts} ns={}",
                                    now - began
                                )
                                .unwrap();
                            }
                        }
                        break;
                    }
                }
                _ => {}
            }
            out.flush().unwrap();
            continue;
        }
        if kind != "T" {
            continue;
        }
        now = rest.trim().parse().expect("marker");
        let dt = now.saturating_sub(last);
        last = now;
        let Some(begin) = start else { continue };
        if now < begin {
            continue;
        }
        let elapsed_ms = (now - begin) / 1_000_000;
        let mut at = 0;
        let mut index = usize::MAX;
        for (i, p) in phases.iter().enumerate() {
            if elapsed_ms < at + p[3] {
                index = i;
                break;
            }
            at += p[3];
        }
        if index != phase {
            if phase != usize::MAX {
                if let (Some((began, attempts, _)), false) = (shake, shake_done) {
                    writeln!(
                        out,
                        "P hs {phase} ok=0 attempts={attempts} ns={}",
                        now - began
                    )
                    .unwrap();
                }
                rtts.sort_unstable();
                writeln!(
                    out,
                    "P end {phase} {now} sent={sent} recv={received} rtt50={} rtt99={} rtt999={} rttmax={}",
                    percentile(&rtts, 500),
                    percentile(&rtts, 990),
                    percentile(&rtts, 999),
                    rtts.last().copied().unwrap_or(0)
                )
                .unwrap();
            }
            if index == usize::MAX {
                writeln!(out, "P done {now}").unwrap();
                out.flush().unwrap();
                return;
            }
            phase = index;
            sent = 0;
            received = 0;
            rtts.clear();
            shake = None;
            shake_done = false;
            writeln!(out, "P start {phase} {now} rates={:?}", phases[phase]).unwrap();
        }
        let phase_start_ms = at;
        // One new handshake in the middle of the phase, retried every second of guest time.
        let middle = phase_start_ms + phases[phase][3] / 2;
        if shake.is_none() && elapsed_ms >= middle {
            let initiation = honest.initiate(now / 1_000_000_000);
            writeln!(out, "H {}", hex(&initiation)).unwrap();
            before = sessions.len();
            shake = Some((now, 1, now));
        } else if let Some((began, attempts, tried)) = shake
            && !shake_done
            && now - tried >= 1_000_000_000
        {
            let initiation = honest.initiate(now / 1_000_000_000);
            writeln!(out, "H {}", hex(&initiation)).unwrap();
            shake = Some((began, attempts + 1, now));
        }
        // The honest echo.
        echo_carry += echo_rate as f64 * dt as f64 / 1e9;
        let due = echo_carry >= burst;
        while due && echo_carry >= 1.0 {
            echo_carry -= 1.0;
            let mut payload = Vec::with_capacity(size - 28);
            payload.extend_from_slice(b"FLD1");
            payload.extend_from_slice(&now.to_be_bytes());
            payload.extend_from_slice(&seq.to_be_bytes());
            payload.resize(size - 28, 0);
            seq += 1;
            let ip = udp(&payload);
            let mut sealed = [0; 2048];
            if let Some(session) = sessions.get_mut(current) {
                let n = session
                    .seal(now / 1_000_000_000, &ip, &mut sealed)
                    .expect("seal");
                writeln!(out, "H {}", hex(&sealed[..n])).unwrap();
                sent += 1;
            }
        }
        // The flood.
        for kind in [0usize, 1, 2, 4, 5, 6] {
            carry[kind] += phases[phase][kind] as f64 * dt as f64 / 1e9;
            while carry[kind] >= 1.0 {
                carry[kind] -= 1.0;
                counter += 1;
                let packet: Vec<u8> = match kind {
                    0 => {
                        let mut g = [0u8; 148];
                        rng.fill_bytes(&mut g[4..]);
                        g[0] = 1;
                        g.to_vec()
                    }
                    1 => pool[counter % pool.len()].to_vec(),
                    4 => {
                        // A right MAC1 and a MAC2 that is wrong: the service must hash it.
                        let mut f = pool[counter % pool.len()];
                        rng.fill_bytes(&mut f[132..]);
                        f.to_vec()
                    }
                    5 => pool[counter % pool.len()].to_vec(),
                    6 => {
                        let mut f = pool[counter % pool.len()];
                        rng.fill_bytes(&mut f[132..]);
                        f.to_vec()
                    }
                    _ => first.to_vec(),
                };
                writeln!(
                    out,
                    "F {kind} {} {}",
                    counter as u64 % sources.max(1),
                    hex(&packet)
                )
                .unwrap();
            }
        }
        // The eight real addresses: a first initiation each second until a cookie comes, then the
        // proven initiation at the rate of the phase.
        if phases[phase][7] > 0 {
            for (i, a) in attackers.iter_mut().enumerate() {
                match a.1 {
                    None if now.saturating_sub(a.2) >= 1_000_000_000 => {
                        attacker_index += 1;
                        let mut ts = [0; 12];
                        ts[..4].copy_from_slice(&attacker_index.to_be_bytes());
                        let m =
                            a.0.initiate(attacker_index, ts, now / 1_000_000_000, &mut rng)
                                .expect("attacker initiation");
                        a.2 = now;
                        writeln!(out, "A {i} {}", hex(&m)).unwrap();
                    }
                    Some(m) => {
                        carry[7] += phases[phase][7] as f64 * dt as f64 / 1e9 / 8.0;
                        while carry[7] >= 1.0 {
                            carry[7] -= 1.0;
                            writeln!(out, "A {i} {}", hex(&m)).unwrap();
                        }
                    }
                    None => {}
                }
            }
        }
        out.flush().unwrap();
    }
    std::process::exit(1);
}
