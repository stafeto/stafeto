// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the targets of the switch share: the tables as the host tests of `switchlogic` set them
//! up (three consumers, a TCP group on 8080 and a UDP group on 5353 with members 0 and 1), a
//! reader of the bytes the fuzzer gives, and the steps the switch takes with an entry of a
//! consumer's ring.

#![allow(dead_code)]

use netd::ports::Proto;
use netd::switchlogic::ring::{ConsumerRing, Mem, Tx};
use netd::switchlogic::route::{self, Decision, Source, Verdict};
use netd::switchlogic::sums;
use netd::switchlogic::tables::{Flow, Flows, Own, Tables};
use netd::switchlogic::tso;
use proto_net::switch::{CELL, Layout, TSO_HEAD_MAX};

pub const OWN: Own = Own {
    ip: [10, 0, 2, 15],
    mac: [0x52, 0x54, 0, 1, 2, 3],
    prefix: 24,
};
pub const SECRET: [u8; 16] = *b"0123456789abcdef";

pub fn tag() -> u32 {
    1
}

/// The bytes the fuzzer gave, read as a script.
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
    pub fn word(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes([self.byte()?, self.byte()?]))
    }
    /// A run of at most `max` bytes behind a one-byte or two-byte length.
    pub fn bytes(&mut self, max: usize) -> Option<&'a [u8]> {
        let n = usize::from(self.word()?) % (max + 1);
        let n = n.min(self.0.len());
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }
    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }
}

/// A ring object in host memory.
pub struct Object {
    buf: Vec<u64>,
    pub layout: Layout,
}

impl Object {
    pub fn new(layout: Layout) -> Object {
        Object {
            buf: vec![0; layout.total() / 8],
            layout,
        }
    }
    pub fn mem(&self) -> Mem {
        // SAFETY: the vector outlives every use of the Mem (the object is kept by the caller).
        unsafe { Mem::new(self.buf.as_ptr() as *mut u8, self.layout.total()) }
    }
    pub fn ring(&self) -> ConsumerRing {
        ConsumerRing::new(self.mem(), self.layout).expect("the object is whole")
    }
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        let len = self.layout.total();
        // SAFETY: the vector holds `len / 8` words; the slice covers them and no ring runs
        // while the caller holds it.
        unsafe { std::slice::from_raw_parts_mut(self.buf.as_mut_ptr() as *mut u8, len) }
    }
}

/// Tables with `rigs.len()` consumers attached, groups 1 (TCP 8080) and 2 (UDP 5353).
pub fn with_tables<R>(
    objects: &[Object],
    places: usize,
    f: impl FnOnce(&mut Tables<'_>) -> R,
) -> R {
    let (mut ports, mut mem) = (vec![0u8; 131072], vec![Flow::EMPTY; places]);
    let mut t = Tables::new(OWN, &mut ports, Flows::new(&mut mem, &SECRET), tag);
    for (c, o) in objects.iter().enumerate() {
        assert!(t.attach(c as u8, 1, o.ring(), 49152 + 512 * c as u16));
    }
    if objects.len() >= 2 {
        assert!(t.hold(1, Proto::Tcp, 8080, 1) && t.hold(2, Proto::Udp, 5353, 1));
        for g in [1, 2] {
            assert!(t.join(g, 0) && t.join(g, 1));
        }
    }
    f(&mut t)
}

/// What a consumer may send, as the invariants of section 4 of the switch note put it: a frame
/// the check lets out of the consumer carries the service's MAC and address as its source.
pub fn check_sent(frame: &[u8], v: Verdict) {
    if !matches!(v, Verdict::Send | Verdict::Hairpin) {
        return;
    }
    assert!(frame.len() >= 14 && frame.len() <= proto_net::switch::FRAME_MAX);
    assert_eq!(
        frame[6..12],
        OWN.mac,
        "a frame with a foreign source MAC passed"
    );
    if frame[12..14] == [8, 0] {
        assert_ne!(frame[30..34], [169, 254, 169, 254]);
        if frame[23] == 1 {
            assert_eq!(&frame[34..36], &[8, 0]);
            assert!(u16::from_be_bytes([frame[38], frame[39]]) >= 49152);
        }
        assert_eq!(
            frame[26..30],
            OWN.ip,
            "a frame with a foreign source address passed"
        );
        assert_eq!(frame[14] & 0x0f, 5, "IPv4 options passed");
        assert_eq!(
            frame[0] & 1,
            0,
            "a multicast or broadcast IPv4 frame passed"
        );
    }
}

/// One entry taken from a ring goes the way `switch::Switch` takes it (the consumer's frame,
/// with the sum, in the loop, or of the offload). The device is the one with every offload.
pub fn take_step(t: &mut Tables<'_>, c: u8, scratch: &mut [u8; CELL]) -> bool {
    let Some(x) = t.consumers[usize::from(c)].as_mut() else {
        return false;
    };
    match x.ring.take_tx(scratch) {
        // Only `take_tx_zc` of the ENA kind gives frames of cells; `take_tx` does not.
        Tx::Empty | Tx::Cells(_) => return false,
        Tx::Refused => x.ring.refused = x.ring.refused.wrapping_add(1),
        Tx::Frame(len) => frame(t, c, &mut scratch[..len], false),
        Tx::Sum(len) => frame(t, c, &mut scratch[..len], true),
        Tx::Loop(len) => {
            let f = &scratch[..len];
            if route::check_tx_loop(t, c, f) == Verdict::Loop {
                let d = route::route_loop(t, f);
                route::deliver(t, d, f);
            }
        }
        Tx::Tso { len, mss } => {
            let head = &scratch[..len.min(TSO_HEAD_MAX)];
            match virtio_net::tso::parse(head, len, mss) {
                Err(_) => {
                    route::refuse_tx(t, c, route::Reason::Tso);
                    done(t, c);
                }
                Ok(h) => {
                    if route::check_tso(t, c, head, h.headers) != Verdict::Send {
                        done(t, c);
                    } else {
                        let mut held = tso::Send::new(head, len, mss, h);
                        let mut bufs =
                            vec![vec![0u8; virtio_net::frames::BUFFER_LEN]; held.buffers()];
                        for (i, n) in held.bufs.iter_mut().enumerate().take(bufs.len()) {
                            *n = i as u16;
                        }
                        held.nbuf = bufs.len();
                        held.begin(&mut bufs[0]);
                        let ring = &t.consumers[usize::from(c)].as_ref().unwrap().ring;
                        let mut get = |n: u16| -> &mut [u8] {
                            // SAFETY: each buffer is a vector of its own, alive for the
                            // whole loop, and the closure is called for one buffer at a time.
                            unsafe { &mut *(bufs[usize::from(n)].as_mut_slice() as *mut [u8]) }
                        };
                        while !held.chunk(ring, &mut get) {}
                        done(t, c);
                    }
                }
            }
        }
    }
    true
}

fn done(t: &mut Tables<'_>, c: u8) {
    if let Some(x) = t.consumers[usize::from(c)].as_mut() {
        x.ring.tso_done();
    }
}

fn frame(t: &mut Tables<'_>, c: u8, f: &mut [u8], sum: bool) {
    let verdict = route::check_tx(t, c, f);
    check_sent(f, verdict);
    let mut csum = None;
    if sum && matches!(verdict, Verdict::Send | Verdict::Hairpin) {
        csum = sums::prepare_tx(f);
        if csum.is_none() {
            route::refuse_tx(t, c, route::Reason::Proto);
            return;
        }
    }
    let len = if csum.is_some() {
        sums::wire_len(f)
    } else {
        f.len()
    };
    let f = &f[..len];
    if let Verdict::Hairpin = verdict {
        let d = route::route(t, f, Source::Consumer(c));
        if !matches!(d, Decision::Drop(_)) {
            route::deliver(t, d, f);
        }
    }
    if let Some(cs) = csum {
        let mut copy = f.to_vec();
        if let sums::Finish::Software(c) = sums::finish(false, Some(cs)) {
            virtio_net::frames::complete(&mut copy, c);
        }
    }
}

/// Makes a frame the checks look into: the IPv4 shape (version 4, header of 5 words, the
/// length the frame has, no fragment) and, with `own_src`, the source MAC and address of the
/// service. Random bytes meet the length and the version tests first and rarely get further;
/// the mutator picks which of the fields are fixed, so that it still reaches the rest.
pub fn shaped(frame: &mut [u8], bits: u8) {
    if frame.len() < 34 {
        return;
    }
    if bits & 1 != 0 {
        frame[12..14].copy_from_slice(&[8, 0]);
        frame[14] = 0x45;
    }
    if bits & 2 != 0 {
        let total = (frame.len() - 14) as u16;
        frame[16..18].copy_from_slice(&total.to_be_bytes());
        frame[20..22].copy_from_slice(&[0x40, 0]);
    }
    if bits & 4 != 0 {
        frame[6..12].copy_from_slice(&OWN.mac);
        frame[26..30].copy_from_slice(&OWN.ip);
    }
    if bits & 8 != 0 {
        frame[30..34].copy_from_slice(&OWN.ip);
    }
    if bits & 16 != 0 {
        frame[23] = if bits & 32 != 0 { 6 } else { 17 };
    }
    if bits & 64 != 0 && frame.len() >= 38 {
        // The ports of the groups of the tables.
        let port = if bits & 128 != 0 { 8080u16 } else { 5353 };
        frame[36..38].copy_from_slice(&port.to_be_bytes());
    }
}
