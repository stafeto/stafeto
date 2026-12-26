// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Measurement hooks of the flood probe (feature `flood-probe`, `cargo xtask wgd-flood`).
//!
//! Every handshake initiation is classed by the UDP source port the probe's flood peer gave it
//! (40001 garbage, 40002 right MAC1 with an unknown static key, 40003 replay, 40005 a right MAC1 with a wrong MAC2, 40006 and 40007 the same from the honest address without and with a wrong MAC2, 40008 the proven frames of eight real addresses, anything else is
//! the honest peer). The hooks sum the guest time of the whole pass over each frame, count the
//! cookie replies and the responses it produced, and keep a histogram of the age of the honest
//! echo datagrams (their stamp is the guest time of the marker the peer saw last). Once a second
//! of guest time one console line carries the sums and the histogram, and a marker datagram
//! leaves each millisecond so that the peer can pace itself by the guest's own clock.

pub const CLASSES: usize = 8;
const BIN_NS: u64 = 50_000;
const BINS: usize = 401;
const MARK_NS: u64 = 1_000_000;
const SECOND: u64 = 1_000_000_000;

/// The outcomes of a pass over an initiation: dropped or refused cheaply, refused after the
/// expensive work (more than `HEAVY_NS` of guest time), a cookie reply, a response.
const OUTCOMES: usize = 4;
const HEAVY_NS: u64 = 100_000;

#[derive(Clone, Copy, Default)]
struct Outcome {
    frames: u32,
    ns: u64,
    max: u64,
}

type Class = [Outcome; OUTCOMES];

pub struct Probe {
    classes: [Class; CLASSES],
    bins: [u32; BINS],
    delay_max: u64,
    backlog_max: u32,
    backlog_sum: u64,
    backlog_n: u64,
    marker_at: u64,
    report_at: u64,
    seconds: u32,
    ip: [u8; 4],
    mac: [u8; 6],
    gateway: [u8; 6],
}

impl Probe {
    pub fn new(ip: [u8; 4], mac: [u8; 6], gateway: [u8; 6]) -> Self {
        Self {
            classes: [Class::default(); CLASSES],
            bins: [0; BINS],
            delay_max: 0,
            backlog_max: 0,
            backlog_sum: 0,
            backlog_n: 0,
            marker_at: 0,
            report_at: SECOND,
            seconds: 0,
            ip,
            mac,
            gateway,
        }
    }

    /// The class of an initiation frame by the source port of its UDP header.
    pub fn class(frame: &[u8]) -> usize {
        match u16::from_be_bytes([frame[34], frame[35]]) {
            40001 => 0,
            40002 => 1,
            40003 => 2,
            40005 => 4,
            40006 => 5,
            40007 => 6,
            40008 => 7,
            _ => 3,
        }
    }

    /// The frames waiting in the ring when the loop takes the next one.
    pub fn backlog(&mut self, waiting: u32) {
        self.backlog_max = self.backlog_max.max(waiting);
        self.backlog_sum += u64::from(waiting);
        self.backlog_n += 1;
    }

    pub fn handshake(&mut self, class: usize, ns: u64, reply_type: Option<u8>) {
        let at = match reply_type {
            Some(3) => 2,
            Some(2) => 3,
            _ if ns >= HEAVY_NS => 1,
            _ => 0,
        };
        let o = &mut self.classes[class][at];
        o.frames += 1;
        o.ns += ns;
        o.max = o.max.max(ns);
    }

    /// An honest echo datagram that went out through the translation: `inner` starts at the
    /// IPv4 header. Its payload begins with `FLD1` and the stamp.
    pub fn data(&mut self, now: u64, inner: &[u8]) {
        if inner.len() < 40 || inner[9] != 17 || inner[28..32] != *b"FLD1" {
            return;
        }
        let stamp = u64::from_be_bytes(inner[32..40].try_into().unwrap_or([0; 8]));
        let age = now.saturating_sub(stamp);
        self.delay_max = self.delay_max.max(age);
        let bin = ((age / BIN_NS) as usize).min(BINS - 1);
        self.bins[bin] += 1;
    }

    /// The marker frame due at `now`, if any, and the line of the second, if due.
    pub fn due(&mut self, now: u64, frame: &mut [u8; 50]) -> bool {
        if now < self.marker_at {
            return false;
        }
        self.marker_at = now + MARK_NS;
        frame.fill(0);
        frame[..6].copy_from_slice(&self.gateway);
        frame[6..12].copy_from_slice(&self.mac);
        frame[12..14].copy_from_slice(&[8, 0]);
        let ip = &mut frame[14..];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&36u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&self.ip);
        ip[16..20].copy_from_slice(&[203, 0, 113, 9]);
        ip[20..22].copy_from_slice(&51820u16.to_be_bytes());
        ip[22..24].copy_from_slice(&9999u16.to_be_bytes());
        ip[24..26].copy_from_slice(&16u16.to_be_bytes());
        ip[28..36].copy_from_slice(&now.to_be_bytes());
        let fold = |parts: &[&[u8]]| {
            let mut sum = 0u32;
            for part in parts {
                for pair in part.chunks(2) {
                    sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
                }
            }
            while sum > 0xffff {
                sum = (sum >> 16) + (sum & 0xffff);
            }
            (!(sum as u16)).to_be_bytes()
        };
        let header = fold(&[&ip[..20]]);
        let udp = fold(&[&ip[12..20], &[0, 17, 0, 16], &ip[20..36]]);
        ip[10..12].copy_from_slice(&header);
        ip[26..28].copy_from_slice(&udp);
        true
    }

    /// The line of the second; `ring` is the sending ring's frames taken, frames refused and
    /// highest fill since the start.
    pub fn report(&mut self, now: u64, ring: (u32, u32, u32)) {
        if now < self.report_at {
            return;
        }
        self.report_at = now + SECOND;
        self.seconds += 1;
        let c = &self.classes;
        rt::print!("wgd-flood: t={} at={}", self.seconds, now);
        for (name, k) in ["g", "u", "r", "h", "f", "s", "t", "a"].iter().zip(c) {
            rt::print!(" {name}=");
            for (i, o) in k.iter().enumerate() {
                rt::print!(
                    "{}{}/{}/{}",
                    if i == 0 { "" } else { "," },
                    o.frames,
                    o.ns,
                    o.max
                );
            }
        }
        rt::print!(
            " bl={}/{}/{}",
            self.backlog_max,
            self.backlog_sum,
            self.backlog_n
        );
        rt::print!(" tx={}/{}/{}", ring.0, ring.1, ring.2);
        rt::print!(" dmax={} bins=", self.delay_max);
        for (i, n) in self.bins.iter().enumerate().filter(|(_, n)| **n != 0) {
            rt::print!("{i}:{n},");
        }
        rt::println!();
        self.classes = [Class::default(); CLASSES];
        self.bins = [0; BINS];
        self.delay_max = 0;
        self.backlog_max = 0;
        self.backlog_sum = 0;
        self.backlog_n = 0;
    }
}

/// The guest time of the pieces of an admission, in nanoseconds, each the mean of 100 calls on
/// a message the probe makes (`wgd-cost:` line, once at start).
pub fn bench() {
    use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
    let responder = wg::Responder::new([7; 32]);
    let public = responder.public();
    let mut rng = ChaCha20Rng::from_seed([5; 32]);
    let mut stranger = wg::Peer::new([9; 32], public, [0; 32]);
    let msg = stranger
        .initiate(1, [1; 12], 0, &mut rng)
        .unwrap_or([0; 148]);
    let mut forged = msg;
    forged[140] = 1;
    let source = [198, 51, 100, 2, 0x9c, 0x40];
    let mut jar = wg::Cookies::for_listener(&public);
    let _ = jar.reply(&msg, &source, 0, &mut rng);
    let mut old = wg::Cookies::default();
    let each = |f: &mut dyn FnMut()| {
        let began = rt::time::now();
        for _ in 0..100 {
            f();
        }
        rt::time::ticks_to_ns(rt::time::now().saturating_sub(began)) / 100
    };
    let mac1 = each(&mut || {
        core::hint::black_box(responder.mac1_valid(core::hint::black_box(&msg)));
    });
    let proof = each(&mut || {
        core::hint::black_box(jar.proven(core::hint::black_box(&forged), &source, 0));
    });
    let reply = {
        let mut rng = ChaCha20Rng::from_seed([6; 32]);
        each(&mut || {
            let _ = core::hint::black_box(jar.reply(&msg, &source, 0, &mut rng));
        })
    };
    let first = {
        let mut rng = ChaCha20Rng::from_seed([6; 32]);
        each(&mut || {
            let _ = core::hint::black_box(old.check(&public, &msg, &source, true, 0, &mut rng));
        })
    };
    rt::println!("wgd-cost: mac1={mac1} proof={proof} reply={reply} first_version_cookie={first}");
    transport_bench();
}

/// The cost of the two halves of a handshake, and of one encryption and one decryption of a
/// transport message with 64 and 1,420 bytes of packet inside: each is the least of its tries, so
/// that a try another thread cut into does not count.
fn transport_bench() {
    use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
    let mut rng = ChaCha20Rng::from_seed([8; 32]);
    let responder = wg::Responder::new([7; 32]);
    let mut a = wg::Peer::new([9; 32], responder.public(), [0; 32]);
    let mut b = wg::Peer::new([7; 32], wg::Responder::new([9; 32]).public(), [0; 32]);
    // Ten handshakes, each with a later timestamp and a later second than the one before.
    let (mut identify, mut complete) = (u64::MAX, u64::MAX);
    let mut sessions = None;
    for i in 1..=10u8 {
        let Ok(first) = a.initiate(1, [i; 12], 0, &mut rng) else {
            break;
        };
        let began = rt::time::now();
        let Ok(hint) = responder.identify(core::hint::black_box(first)) else {
            break;
        };
        let identified = rt::time::now();
        let Ok((reply, theirs)) = b.complete(hint, 2, u64::from(i) * 1_000_000_000, &mut rng)
        else {
            break;
        };
        complete = complete.min(rt::time::now().saturating_sub(identified));
        identify = identify.min(identified.saturating_sub(began));
        sessions = a.finish(reply, 1).ok().map(|ours| (ours, theirs));
    }
    rt::println!(
        "wgd-cost: identify={} complete={}",
        rt::time::ticks_to_ns(identify),
        rt::time::ticks_to_ns(complete)
    );
    let Some((mut ours, mut theirs)) = sessions else {
        rt::println!("wgd-cost: no transport session");
        return;
    };
    let packet = [0x45; 1420];
    let mut message = [0; 1452];
    for size in [64, 1420] {
        let (mut seal, mut open) = (u64::MAX, u64::MAX);
        for _ in 0..100 {
            let began = rt::time::now();
            let Ok(n) = ours.seal(10, core::hint::black_box(&packet[..size]), &mut message) else {
                break;
            };
            let sealed = rt::time::now();
            if theirs.open(10, &mut message[..n]).is_err() {
                break;
            }
            open = open.min(rt::time::now().saturating_sub(sealed));
            seal = seal.min(sealed.saturating_sub(began));
        }
        let ns = |ticks| {
            if ticks == u64::MAX {
                0
            } else {
                rt::time::ticks_to_ns(ticks)
            }
        };
        rt::println!("wgd-cost: size={size} seal={} open={}", ns(seal), ns(open));
    }
}
