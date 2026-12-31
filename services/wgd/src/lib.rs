// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

#![no_std]
#![forbid(unsafe_code)]

use nat::{Nat, packet, word};
use rand_chacha::{
    ChaCha20Rng,
    rand_core::{RngCore, SeedableRng},
};
use wg::{Action, Cookies, Key, Message, Peer, Responder, Session, parse};
use zeroize::Zeroizing;

#[cfg(feature = "boot-peers")]
mod boot;
#[cfg(feature = "boot-peers")]
pub use boot::{Refusal, build_name, public_text};
mod admit;
pub use admit::Admit;
#[cfg(test)]
mod admit_tests;
pub mod nat;
#[cfg(test)]
mod tests;

type Ip = [u8; 4];
const MAX: usize = 8;
const PORT: u16 = 51820;
/// The least time between two completed handshakes of one configured peer.
const COMPLETION_GAP_NS: u64 = 500_000_000;

#[derive(Clone, Copy)]
pub struct Network {
    base: Ip,
    prefix: u8,
}
impl Network {
    fn contains(self, ip: Ip) -> bool {
        (u32::from_be_bytes(ip) ^ u32::from_be_bytes(self.base)).leading_zeros()
            >= u32::from(self.prefix)
    }
}

#[derive(Clone, Copy)]
struct Clock {
    ns: u64,
    seconds: u64,
}
impl Clock {
    fn from_sample(ns: u64) -> Self {
        Self {
            ns,
            seconds: ns / 1_000_000_000,
        }
    }
}

struct Slot {
    index: u32,
    session: Session,
}
#[derive(Clone, Copy)]
struct Endpoint {
    ip: Ip,
    port: u16,
    mac: [u8; 6],
}
struct Client {
    key: Key,
    peer: Peer,
    endpoint: Option<Endpoint>,
    /// When the last handshake of this peer completed.
    completed: Option<u64>,
    active: Option<Slot>,
    pending: Option<Slot>,
    previous: Option<Slot>,
}
impl Client {
    fn slots(&self) -> impl Iterator<Item = &Slot> {
        [&self.active, &self.pending, &self.previous]
            .into_iter()
            .flatten()
    }
    fn expire(&mut self, now: u64) {
        self.peer.expire(now);
        for s in [&mut self.active, &mut self.pending, &mut self.previous] {
            if s.as_ref()
                .is_some_and(|s| s.session.action(now) == Action::Expire)
            {
                *s = None;
            }
        }
    }
    fn open<'a>(
        &mut self,
        id: u32,
        now: u64,
        body: &'a mut [u8],
        from: Endpoint,
    ) -> Option<&'a [u8]> {
        let pending = self.pending.as_ref().is_some_and(|s| s.index == id);
        let selected = [&mut self.active, &mut self.pending, &mut self.previous]
            .into_iter()
            .flatten()
            .find(|s| s.index == id)?;
        let bytes = selected.session.open(now, body).ok()?;
        if pending {
            self.previous = self.active.take();
            self.active = self.pending.take();
        }
        self.endpoint = Some(from);
        Some(bytes)
    }
}

pub struct Tunnel {
    listener: Responder,
    clients: [Option<Client>; MAX],
    addresses: [Ip; MAX],
    count: usize,
    jar: Cookies,
    rng: ChaCha20Rng,
    nat: Nat,
    own: Ip,
    mac: [u8; 6],
    gateway: Option<[u8; 6]>,
    adm: admit::Admission,
}

impl Tunnel {
    /// WGD1, private key, network, prefix, big-endian MTU, then 1..8
    /// sorted records of public key, inner IPv4 and PSK.
    pub fn new(file: &[u8], seed: Key, own: Ip, mac: [u8; 6], first: u16) -> Option<Self> {
        if file.len() < 43 || &file[..4] != b"WGD1" {
            return None;
        }
        let private = Zeroizing::new(Key::try_from(&file[4..36]).ok()?);
        let vpc = Network {
            base: file[36..40].try_into().ok()?,
            prefix: file[40],
        };
        let (records, tail) = file[43..].as_chunks::<68>();
        if *private == [0; 32]
            || !(1..=32).contains(&vpc.prefix)
            || !vpc.contains(own)
            || u32::from_be_bytes(vpc.base) & (u32::MAX >> (vpc.prefix - 1) >> 1) != 0
            || !tail.is_empty()
            || !(1..=MAX).contains(&records.len())
        {
            return None;
        }
        let listener = Responder::new(*private);
        let public = listener.public();
        let mut rng = ChaCha20Rng::from_seed(seed);
        let salt = rng.next_u32();
        let mut clients: [Option<Client>; MAX] = core::array::from_fn(|_| None);
        let mut addresses = [[0; 4]; MAX];
        let mut last = [0; 32];
        for (i, row) in records.iter().enumerate() {
            let key: Key = row[..32].try_into().ok()?;
            let ip: Ip = row[32..36].try_into().ok()?;
            if key <= last
                || key == listener.public()
                || addresses[..i].contains(&ip)
                || ip == own
                || matches!(ip, [0 | 127 | 224..=255, ..] | [169, 254, ..])
            {
                return None;
            }
            addresses[i] = ip;
            clients[i] = Some(Client {
                key,
                peer: Peer::new(*private, key, row[36..].try_into().ok()?),
                endpoint: None,
                completed: None,
                active: None,
                pending: None,
                previous: None,
            });
            last = key;
        }
        Some(Self {
            listener,
            clients,
            addresses,
            count: records.len(),
            jar: Cookies::for_listener(&public),
            rng,
            nat: Nat::new(first, own, vpc, word(file, 41))?,
            own,
            mac,
            gateway: None,
            adm: admit::Admission::new(salt),
        })
    }
    fn index(&mut self) -> Option<u32> {
        (0..8).map(|_| self.rng.next_u32()).find(|&id| {
            id != 0
                && !self
                    .clients
                    .iter()
                    .flatten()
                    .flat_map(Client::slots)
                    .any(|s| s.index == id)
        })
    }
    /// The decision on one initiation, before anything is answered: length, type and MAC1
    /// first, and only then anything that counts or limits (`admit.rs`).
    fn admit(&mut self, clock: Clock, msg: &[u8; 148], from: Endpoint) -> Admit {
        #[cfg(feature = "break-count-before-mac1")]
        {
            self.adm.tick(clock.ns);
            if !self.adm.count_before_mac1() {
                return Admit::Drop;
            }
        }
        if !self.listener.mac1_valid(msg) {
            return Admit::Drop;
        }
        self.adm.tick(clock.ns);
        let source = Self::source(from);
        let known = self.is_known(from.ip);
        // Only a frame whose MAC2 verifies is charged to its address.
        if msg[132..].iter().any(|b| *b != 0) && self.jar.proven(msg, &source, clock.seconds) {
            return if self.adm.proven_pass(from.ip, clock.ns) {
                Admit::Heavy
            } else {
                Admit::Drop
            };
        }
        // The frame counts before the test, so that one frame a little over every 10 ms is load.
        self.adm.note_unproven();
        if !self.adm.loaded(clock.ns) && self.adm.quiet_pass() {
            return Admit::Heavy;
        }
        if self.adm.cookie(known) {
            Admit::Cookie
        } else {
            Admit::Drop
        }
    }
    /// Whether `ip` is the last authenticated address of a configured peer.
    fn is_known(&self, ip: Ip) -> bool {
        self.clients[..self.count]
            .iter()
            .flatten()
            .any(|c| c.endpoint.is_some_and(|e| e.ip == ip))
    }
    fn source(from: Endpoint) -> [u8; 6] {
        let mut source = [0; 6];
        source[..4].copy_from_slice(&from.ip);
        source[4..].copy_from_slice(&from.port.to_be_bytes());
        source
    }
    /// The work an admitted initiation costs: a cookie reply, or the curve operations.
    fn answer(
        &mut self,
        clock: Clock,
        msg: &[u8; 148],
        from: Endpoint,
        admit: Admit,
        out: &mut [u8],
    ) -> Option<usize> {
        match admit {
            Admit::Drop => None,
            Admit::Cookie => {
                let cookie = self
                    .jar
                    .reply(msg, &Self::source(from), clock.seconds, &mut self.rng)
                    .ok()?;
                out[..64].copy_from_slice(&cookie);
                Some(64)
            }
            Admit::Heavy => {
                let hint = self.listener.identify(*msg).ok()?;
                let i = self.clients[..self.count]
                    .binary_search_by_key(hint.claimed_key(), |c| c.as_ref().unwrap().key)
                    .ok()?;
                // The rest of the handshake runs only for a configured peer and only when the
                // credit holds its cost; a replay or a too early attempt fails before the
                // curve operations and costs no more than the first step.
                let client = self.clients[i].as_mut()?;
                // One completion for each configured peer in 500 ms, so that one peer cannot
                // use up the pool of the others.
                if client
                    .completed
                    .is_some_and(|at| clock.ns.saturating_sub(at) < COMPLETION_GAP_NS)
                    || !self.adm.can_finish()
                {
                    return None;
                }
                let id = self.index()?;
                let client = self.clients[i].as_mut()?;
                let (response, session) = client
                    .peer
                    .complete(hint, id, clock.ns, &mut self.rng)
                    .ok()?;
                self.adm.finished();
                client.completed = Some(clock.ns);
                client.pending = Some(Slot { index: id, session });
                out[..92].copy_from_slice(&response);
                Some(92)
            }
        }
    }
    fn handshake(
        &mut self,
        clock: Clock,
        msg: &[u8; 148],
        from: Endpoint,
        out: &mut [u8],
    ) -> Option<usize> {
        let admit = self.admit(clock, msg, from);
        self.answer(clock, msg, from, admit, out)
    }
    /// Call periodically even without inbound frames. The responder never starts a handshake.
    pub fn tick(&mut self, ns: u64, out: &mut [u8; 1514]) -> Option<usize> {
        let now = Clock::from_sample(ns).seconds;
        for c in self.clients.iter_mut().flatten() {
            c.expire(now);
        }
        for c in self.clients.iter_mut().flatten() {
            if let Some(slot) = &mut c.active
                && slot.session.action(now) == Action::Keepalive
            {
                let n = slot.session.seal(now, &[], &mut out[42..]).ok()?;
                return Some(encapsulate(out, self.mac, self.own, c.endpoint?, n));
            }
        }
        None
    }
    pub fn is_handshake(frame: &[u8]) -> bool {
        frame.len() >= 190
            && frame[23] == 17
            && word(frame, 36) == PORT
            && frame[42..46] == [1, 0, 0, 0]
    }
    /// The sender and the message of an initiation frame addressed to the tunnel port.
    fn initiation(&self, frame: &mut [u8]) -> Option<(Endpoint, [u8; 148])> {
        if frame.len() < 42 || frame[..6] != self.mac || frame[12..14] != [8, 0] {
            return None;
        }
        let mac = frame[6..12].try_into().ok()?;
        let p = packet(&mut frame[14..])?;
        if p[16..20] != self.own || p[9] != 17 || word(p, 22) != PORT || word(p, 20) == 0 {
            return None;
        }
        let from = Endpoint {
            ip: p[12..16].try_into().ok()?,
            port: word(p, 20),
            mac,
        };
        match parse(&p[28..]).ok()? {
            Message::Initiation(request) => Some((from, *request)),
            _ => None,
        }
    }
    /// The decision on an initiation frame, which costs no more than the length, the type and
    /// MAC1 for a frame that fails them. The caller raises its budget and priority only for
    /// `Cookie` and `Heavy`, then calls `answer_frame`.
    pub fn admit_frame(&mut self, ns: u64, frame: &mut [u8]) -> Admit {
        match self.initiation(frame) {
            Some((from, msg)) => self.admit(Clock::from_sample(ns), &msg, from),
            None => Admit::Drop,
        }
    }
    /// The work of an admitted initiation frame, as `receive` does it.
    pub fn answer_frame(
        &mut self,
        ns: u64,
        frame: &mut [u8],
        out: &mut [u8; 1514],
        admit: Admit,
    ) -> Option<usize> {
        let (from, msg) = self.initiation(frame)?;
        let n = self.answer(Clock::from_sample(ns), &msg, from, admit, &mut out[42..])?;
        Some(encapsulate(out, self.mac, self.own, from, n))
    }
    pub fn receive(&mut self, ns: u64, frame: &mut [u8], out: &mut [u8; 1514]) -> Option<usize> {
        self.inbound(ns, frame, out, true)
    }
    /// What the service does with every frame but an initiation: the caller sends initiations
    /// through `admit_frame` and `answer_frame`, at the budget they are admitted for, and a
    /// frame that `is_handshake` misses (padding, an odd length) is not answered here either.
    pub fn receive_data(
        &mut self,
        ns: u64,
        frame: &mut [u8],
        out: &mut [u8; 1514],
    ) -> Option<usize> {
        self.inbound(ns, frame, out, false)
    }
    fn inbound(
        &mut self,
        ns: u64,
        frame: &mut [u8],
        out: &mut [u8; 1514],
        initiations: bool,
    ) -> Option<usize> {
        let clock = Clock::from_sample(ns);
        if frame.len() < 42 || frame[..6] != self.mac || frame[12..14] != [8, 0] {
            return None;
        }
        let mac = frame[6..12].try_into().ok()?;
        let p = packet(&mut frame[14..])?;
        if p[16..20] != self.own {
            return None;
        }
        if p[9] == 17 && word(p, 22) == PORT {
            let from = Endpoint {
                ip: p[12..16].try_into().ok()?,
                port: word(p, 20),
                mac,
            };
            if from.port == 0 {
                return None;
            }
            let body = &mut p[28..];
            match parse(body).ok()? {
                Message::Initiation(request) => {
                    if !initiations {
                        return None;
                    }
                    let n = self.handshake(clock, request, from, &mut out[42..])?;
                    return Some(encapsulate(out, self.mac, self.own, from, n));
                }
                Message::Data { receiver, .. } => {
                    let i = self
                        .clients
                        .iter()
                        .flatten()
                        .position(|c| c.slots().any(|s| s.index == receiver))?;
                    let client = self.clients[i].as_mut()?;
                    let bytes = client.open(receiver, clock.seconds, body, from)?;
                    if bytes.len() > 1420 {
                        return None;
                    }
                    out[14..14 + bytes.len()].copy_from_slice(bytes);
                    let inner = packet(&mut out[14..14 + bytes.len()])?;
                    let gateway = self.gateway?;
                    self.nat
                        .outbound(inner, i, self.addresses[i], clock.seconds)?;
                    let n = inner.len();
                    ethernet(out, self.mac, gateway);
                    return Some(n + 14);
                }
                _ => return None,
            }
        }
        let i = self.nat.inbound(p, clock.seconds, &self.addresses)?;
        let c = self.clients[i].as_mut()?;
        let n = c
            .active
            .as_mut()?
            .session
            .seal(clock.seconds, p, &mut out[42..])
            .ok()?;
        Some(encapsulate(out, self.mac, self.own, c.endpoint?, n))
    }
    pub fn learn_gateway(&mut self, frame: &[u8], gateway: Ip) {
        if frame.len() >= 42
            && frame[12..20] == [8, 6, 0, 1, 8, 0, 6, 4]
            && matches!(word(frame, 20), 1 | 2)
            && frame[28..32] == gateway
            && frame[6..12] == frame[22..28]
            && frame[6] & 1 == 0
        {
            self.gateway = frame[6..12].try_into().ok();
        }
    }
}

fn ethernet(out: &mut [u8], src: [u8; 6], dst: [u8; 6]) {
    out[..6].copy_from_slice(&dst);
    out[6..12].copy_from_slice(&src);
    out[12..14].copy_from_slice(&[8, 0]);
}
fn encapsulate(out: &mut [u8], mac: [u8; 6], own: Ip, to: Endpoint, n: usize) -> usize {
    ethernet(out, mac, to.mac);
    let p = &mut out[14..42 + n];
    p[..28].fill(0);
    p[0] = 0x45;
    p[2..4].copy_from_slice(&((28 + n) as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&own);
    p[16..20].copy_from_slice(&to.ip);
    p[20..22].copy_from_slice(&PORT.to_be_bytes());
    p[22..24].copy_from_slice(&to.port.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + n) as u16).to_be_bytes());
    nat::checksums(p);
    n + 42
}
