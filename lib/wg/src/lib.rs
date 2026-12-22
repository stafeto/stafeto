// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! One WireGuard peer. All clocks, entropy, packet storage and I/O belong to the caller.
#![no_std]
#![forbid(unsafe_code)]

use blake2::{Blake2s256, Blake2sMac, Digest, digest::consts::U16};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, XChaCha20Poly1305, aead::AeadInPlace};
use hmac::{Mac, SimpleHmac};
use rand_core::CryptoRngCore;
use subtle::ConstantTimeEq;
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};
use zeroize::{Zeroize, Zeroizing};

mod transport;
pub use transport::{Action, Retry, Session};
#[cfg(test)]
mod tests;

pub type Key = [u8; 32];
type Secret = Zeroizing<Key>;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Format,
    Auth,
    Replay,
    RateLimited,
    Expired,
    Entropy,
    Unconfirmed,
}

fn random<const N: usize>(rng: &mut impl CryptoRngCore) -> Result<[u8; N], Error> {
    let mut out = [0; N];
    rng.try_fill_bytes(&mut out).map_err(|_| Error::Entropy)?;
    Ok(out)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Message<'a> {
    Initiation(&'a [u8; 148]),
    Response(&'a [u8; 92]),
    Cookie(&'a [u8; 64]),
    Data {
        receiver: u32,
        counter: u64,
        ciphertext: &'a [u8],
    },
}

pub fn parse(packet: &[u8]) -> Result<Message<'_>, Error> {
    let field = |i| {
        packet
            .get(i..i + 4)
            .and_then(|p| p.try_into().ok())
            .map(u32::from_le_bytes)
            .ok_or(Error::Format)
    };
    match field(0)? {
        1 => Ok(Message::Initiation(
            packet.try_into().map_err(|_| Error::Format)?,
        )),
        2 => Ok(Message::Response(
            packet.try_into().map_err(|_| Error::Format)?,
        )),
        3 => Ok(Message::Cookie(
            packet.try_into().map_err(|_| Error::Format)?,
        )),
        4 if (32..=65535).contains(&packet.len()) => Ok(Message::Data {
            receiver: field(4)?,
            counter: u64::from_le_bytes(packet[8..16].try_into().map_err(|_| Error::Format)?),
            ciphertext: &packet[16..],
        }),
        _ => Err(Error::Format),
    }
}

fn hash(a: &[u8], b: &[u8]) -> Key {
    Blake2s256::new()
        .chain_update(a)
        .chain_update(b)
        .finalize()
        .into()
}

fn mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut m = <Blake2sMac<U16> as Mac>::new_from_slice(key).expect("fixed cookie or hash");
    Mac::update(&mut m, data);
    m.finalize().into_bytes().into()
}

fn hmac(key: &[u8], a: &[u8], b: &[u8]) -> Secret {
    let mut m = <SimpleHmac<Blake2s256> as Mac>::new_from_slice(key).expect("32-byte key");
    Mac::update(&mut m, a);
    Mac::update(&mut m, b);
    Secret::new(m.finalize().into_bytes().into())
}

fn kdf<const N: usize>(key: &[u8], input: &[u8]) -> [Secret; N] {
    let temp = hmac(key, input, &[]);
    let mut prev = Secret::new([0; 32]);
    core::array::from_fn(|i| {
        prev = hmac(
            &temp[..],
            if i == 0 { &[] } else { &prev[..] },
            &[i as u8 + 1],
        );
        prev.clone()
    })
}

fn encrypt(key: &Key, counter: u64, aad: &[u8], body: &mut [u8]) -> Result<(), Error> {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    let (text, tag) = body.split_at_mut(body.len() - 16);
    tag.copy_from_slice(
        &ChaCha20Poly1305::new(key.into())
            .encrypt_in_place_detached((&nonce).into(), aad, text)
            .map_err(|_| Error::Auth)?,
    );
    Ok(())
}

fn decrypt(key: &Key, counter: u64, aad: &[u8], body: &mut [u8]) -> Result<(), Error> {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    let (text, tag) = body.split_at_mut(body.len() - 16);
    ChaCha20Poly1305::new(key.into())
        .decrypt_in_place_detached((&nonce).into(), aad, text, (&*tag).into())
        .map_err(|_| Error::Auth)
}

#[derive(Zeroize)]
struct Noise {
    chain: Secret,
    hash: Key,
}

impl Noise {
    fn start(responder: &Key, ephemeral: &Key) -> Self {
        let chain = Secret::new(hash(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s", b""));
        let h = hash(&chain[..], b"WireGuard v1 zx2c4 Jason@zx2c4.com");
        let mut state = Self {
            chain,
            hash: hash(&h, responder),
        };
        state.ephemeral(ephemeral);
        state
    }
    fn ephemeral(&mut self, key: &Key) {
        self.hash = hash(&self.hash, key);
        [self.chain] = kdf(&self.chain[..], key);
    }
    fn dh(&mut self, private: &Key, public: &Key) -> Result<Secret, Error> {
        let shared = Secret::new(x25519(*private, *public));
        self.mix_shared(&shared)
    }
    fn mix_shared(&mut self, shared: &Key) -> Result<Secret, Error> {
        if bool::from(shared.ct_eq(&[0; 32])) {
            return Err(Error::Auth);
        }
        let [next, key] = kdf(&self.chain[..], &shared[..]);
        self.chain = next;
        Ok(key)
    }
    fn psk(&mut self, psk: &Key) -> Secret {
        let [next, mix, key] = kdf(&self.chain[..], psk);
        self.chain = next;
        self.hash = hash(&self.hash, &mix[..]);
        key
    }
    fn seal(&mut self, key: &Key, body: &mut [u8]) -> Result<(), Error> {
        encrypt(key, 0, &self.hash, body)?;
        self.hash = hash(&self.hash, body);
        Ok(())
    }
    fn open(&mut self, key: &Key, body: &mut [u8]) -> Result<(), Error> {
        let h = hash(&self.hash, body);
        decrypt(key, 0, &self.hash, body)?;
        self.hash = h;
        Ok(())
    }
}

struct Pending {
    state: Noise,
    ephemeral: Secret,
    index: u32,
    when: u64,
}

/// Listener identity shared by all configured peers on a port.
pub struct Responder {
    private: Secret,
    public: Key,
    mac1: Key,
    /// The MAC1 function with its key block absorbed, cloned for each check.
    mac1_state: Blake2sMac<U16>,
}

/// Single-use continuation. The claimed identity is only a lookup hint until
/// the selected peer authenticates the timestamp.
pub struct Initiation(Zeroizing<Transcript>);

#[derive(Zeroize)]
struct Transcript {
    state: Noise,
    local: Key,
    message: [u8; 148],
}

impl Initiation {
    pub fn claimed_key(&self) -> &Key {
        self.0.message[40..72].try_into().expect("static key field")
    }
}

impl Responder {
    pub fn new(private: Key) -> Self {
        let public = x25519(private, X25519_BASEPOINT_BYTES);
        let mac1 = hash(b"mac1----", &public);
        Self {
            private: Secret::new(private),
            public,
            mac1,
            mac1_state: <Blake2sMac<U16> as Mac>::new_from_slice(&mac1).expect("32-byte key"),
        }
    }

    pub fn public(&self) -> Key {
        self.public
    }

    /// Whether the MAC1 of an initiation is right: one keyed hash over the first 116 bytes,
    /// with the key block absorbed once at construction. It touches no state, so a caller
    /// runs it before it counts, limits or queues anything.
    pub fn mac1_valid(&self, message: &[u8; 148]) -> bool {
        if word(&message[..4]) != 1 {
            return false;
        }
        let mut m = self.mac1_state.clone();
        Mac::update(&mut m, &message[..116]);
        let first: [u8; 16] = m.finalize().into_bytes().into();
        bool::from(first.ct_eq(&message[116..132]))
    }

    /// Apply the listener's cookie policy first. Recheck MAC1 here so a
    /// caller cannot accidentally skip the inexpensive filter.
    pub fn identify(&self, message: [u8; 148]) -> Result<Initiation, Error> {
        identify(&self.private, &self.public, &self.mac1, message)
    }
}

fn authenticate(mac1: &Key, msg: &[u8], kind: u32) -> Result<(), Error> {
    let n = msg.len() - 32;
    let first = mac(mac1, &msg[..n]);
    if word(&msg[..4]) != kind || !bool::from(first.ct_eq(&msg[n..n + 16])) {
        return Err(Error::Auth);
    }
    Ok(())
}

fn identify(
    private: &Key,
    local: &Key,
    mac1: &Key,
    message: [u8; 148],
) -> Result<Initiation, Error> {
    authenticate(mac1, &message, 1)?;
    let remote_e: &Key = message[8..40].try_into().map_err(|_| Error::Format)?;
    let mut transcript = Zeroizing::new(Transcript {
        state: Noise::start(local, remote_e),
        local: *local,
        message,
    });
    let Transcript { state, message, .. } = &mut *transcript;
    let key = state.dh(private, remote_e)?;
    state.open(&key, &mut message[40..88])?;
    Ok(Initiation(transcript))
}

/// One peer and its latest authenticated initiation timestamp. Times are monotonic seconds.
pub struct Peer {
    private: Secret,
    public: Key,
    incoming_mac1: Key,
    outgoing_mac1: Key,
    static_shared: Secret,
    remote: Key,
    psk: Secret,
    latest: [u8; 12],
    accepted_ns: Option<u64>,
    pending: Option<Pending>,
    sent: Option<(u32, [u8; 16])>,
    cookie: Option<(u64, Zeroizing<[u8; 16]>)>,
}

/// Cookie key shared across peers on a listening port.
#[derive(Default)]
pub struct Cookies(
    Option<(u64, Secret)>,
    Option<Keys>,
    // The keyed function of the current secret with its key block absorbed.
    Option<Blake2sMac<U16>>,
);

/// The keys of a listener that the cookie functions derive from its public key.
struct Keys {
    mac1: Key,
    cipher: Key,
}

impl Cookies {
    /// A jar that keeps the keys derived from the listener's public key, so that `proven`
    /// and `reply` hash nothing but the packet.
    pub fn for_listener(local: &Key) -> Self {
        Self(
            None,
            Some(Keys {
                mac1: hash(b"mac1----", local),
                cipher: hash(b"cookie--", local),
            }),
            None,
        )
    }

    fn secret(&mut self, now: u64, rng: &mut impl CryptoRngCore) -> Result<(), Error> {
        if self
            .0
            .as_ref()
            .is_none_or(|(born, _)| now.wrapping_sub(*born) >= 120)
        {
            self.0 = Some((now, Secret::new(random(rng)?)));
            self.2 = None;
        }
        if self.2.is_none() {
            let (_, secret) = self.0.as_ref().ok_or(Error::Entropy)?;
            self.2 = Some(
                <Blake2sMac<U16> as Mac>::new_from_slice(&secret[..])
                    .map_err(|_| Error::Entropy)?,
            );
        }
        Ok(())
    }

    /// The cookie of `source` under the current secret.
    fn cookie(&self, source: &[u8; 6]) -> Option<[u8; 16]> {
        let mut m = self.2.as_ref()?.clone();
        Mac::update(&mut m, source);
        Some(m.finalize().into_bytes().into())
    }

    /// Whether the MAC2 of an initiation is right for `source` (network-order IP and port):
    /// the sender has shown that it receives at that address. A packet whose MAC2 field is zero
    /// is not proven and costs nothing to say so. The caller has checked MAC1.
    pub fn proven(&self, packet: &[u8; 148], source: &[u8; 6], now: u64) -> bool {
        if packet[132..].iter().all(|b| *b == 0) {
            return false;
        }
        let Some((born, _)) = self.0.as_ref() else {
            return false;
        };
        if now.wrapping_sub(*born) >= 120 {
            return false;
        }
        let Some(cookie) = self.cookie(source) else {
            return false;
        };
        bool::from(mac(&cookie, &packet[..132]).ct_eq(&packet[132..]))
    }

    /// The cookie reply for an initiation whose MAC1 the caller has checked, for the keys of
    /// `for_listener`.
    pub fn reply(
        &mut self,
        packet: &[u8; 148],
        source: &[u8; 6],
        now: u64,
        rng: &mut impl CryptoRngCore,
    ) -> Result<[u8; 64], Error> {
        let cipher_key = self.1.as_ref().ok_or(Error::Auth)?.cipher;
        self.secret(now, rng)?;
        let cookie = self.cookie(source).ok_or(Error::Entropy)?;
        let mut out = [0; 64];
        out[0] = 3;
        out[4..8].copy_from_slice(&packet[4..8]);
        let nonce = random::<24>(rng)?;
        out[8..32].copy_from_slice(&nonce);
        out[32..48].copy_from_slice(&cookie);
        let cipher = XChaCha20Poly1305::new((&cipher_key).into());
        let tag = cipher
            .encrypt_in_place_detached((&nonce).into(), &packet[116..132], &mut out[32..48])
            .map_err(|_| Error::Auth)?;
        out[48..].copy_from_slice(&tag);
        Ok(out)
    }

    /// The MAC1 key kept for the listener (`for_listener`), for callers that check MAC1 here.
    pub fn mac1_key(&self) -> Option<&Key> {
        self.1.as_ref().map(|k| &k.mac1)
    }

    /// Check MAC1 before any scalar multiplication. Source is network-order IP followed by port.
    /// A returned challenge must be sent without processing the handshake.
    pub fn check(
        &mut self,
        local: &Key,
        packet: &[u8],
        source: &[u8],
        busy: bool,
        now: u64,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Option<[u8; 64]>, Error> {
        if !matches!(
            parse(packet)?,
            Message::Initiation(_) | Message::Response(_)
        ) || !matches!(source.len(), 6 | 18)
        {
            return Err(Error::Format);
        }
        let n = packet.len() - 32;
        let first = mac(&hash(b"mac1----", local), &packet[..n]);
        if !bool::from(first.ct_eq(&packet[n..n + 16])) {
            return Err(Error::Auth);
        }
        if !busy {
            return Ok(None);
        }
        if self
            .0
            .as_ref()
            .is_none_or(|(born, _)| now.wrapping_sub(*born) >= 120)
        {
            self.0 = Some((now, Secret::new(random(rng)?)));
        }
        let (_, secret) = self.0.as_ref().ok_or(Error::Entropy)?;
        let cookie = mac(&secret[..], source);
        if bool::from(mac(&cookie, &packet[..n + 16]).ct_eq(&packet[n + 16..])) {
            return Ok(None);
        }
        let mut out = [0; 64];
        out[0] = 3;
        out[4..8].copy_from_slice(&packet[4..8]);
        let nonce = random::<24>(rng)?;
        out[8..32].copy_from_slice(&nonce);
        out[32..48].copy_from_slice(&cookie);
        let cipher = XChaCha20Poly1305::new((&hash(b"cookie--", local)).into());
        let tag = cipher
            .encrypt_in_place_detached((&nonce).into(), &first, &mut out[32..48])
            .map_err(|_| Error::Auth)?;
        out[48..].copy_from_slice(&tag);
        Ok(Some(out))
    }
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("fixed field"))
}

impl Peer {
    pub fn expire(&mut self, now: u64) {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| now.wrapping_sub(p.when) >= 90)
        {
            self.pending = None;
        }
        if self
            .cookie
            .as_ref()
            .is_some_and(|(born, _)| now.wrapping_sub(*born) >= 115)
        {
            self.cookie = None;
        }
    }
    pub fn new(private: Key, remote: Key, psk: Key) -> Self {
        let public = x25519(private, X25519_BASEPOINT_BYTES);
        Self {
            private: Secret::new(private),
            public,
            incoming_mac1: hash(b"mac1----", &public),
            outgoing_mac1: hash(b"mac1----", &remote),
            static_shared: Secret::new(x25519(private, remote)),
            remote,
            psk: Secret::new(psk),
            latest: [0; 12],
            accepted_ns: None,
            pending: None,
            sent: None,
            cookie: None,
        }
    }
    pub fn public(&self) -> Key {
        self.public
    }

    fn sign(&mut self, packet: &mut [u8], now: u64) {
        let n = packet.len() - 32;
        let first = mac(&self.outgoing_mac1, &packet[..n]);
        packet[n..n + 16].copy_from_slice(&first);
        self.sent = Some((word(&packet[4..8]), first));
        if let Some((born, cookie)) = &self.cookie
            && now.wrapping_sub(*born) < 115
        {
            let second = mac(&cookie[..], &packet[..n + 16]);
            packet[n + 16..].copy_from_slice(&second);
        }
    }
    pub fn accept_cookie(&mut self, mut msg: [u8; 64], now: u64) -> Result<(), Error> {
        let (index, mac1) = self.sent.ok_or(Error::Auth)?;
        if word(&msg[..4]) != 3 || word(&msg[4..8]) != index {
            return Err(Error::Format);
        }
        let cipher = XChaCha20Poly1305::new((&hash(b"cookie--", &self.remote)).into());
        let (head, body) = msg.split_at_mut(32);
        let (cookie, tag) = body.split_at_mut(16);
        cipher
            .decrypt_in_place_detached(head[8..].into(), &mac1, cookie, (&*tag).into())
            .map_err(|_| Error::Auth)?;
        self.cookie = Some((
            now,
            Zeroizing::new(cookie.try_into().map_err(|_| Error::Format)?),
        ));
        self.sent = None;
        Ok(())
    }
    /// Supply a fresh local index and strictly increasing TAI64N for every attempt.
    pub fn initiate(
        &mut self,
        index: u32,
        timestamp: [u8; 12],
        now: u64,
        rng: &mut impl CryptoRngCore,
    ) -> Result<[u8; 148], Error> {
        let mut msg = [0; 148];
        msg[0] = 1;
        msg[4..8].copy_from_slice(&index.to_le_bytes());
        let ephemeral = Secret::new(random(rng)?);
        let public = x25519(*ephemeral, X25519_BASEPOINT_BYTES);
        msg[8..40].copy_from_slice(&public);
        let mut state = Noise::start(&self.remote, &public);
        let key = state.dh(&ephemeral, &self.remote)?;
        msg[40..72].copy_from_slice(&self.public);
        state.seal(&key, &mut msg[40..88])?;
        let key = state.mix_shared(&self.static_shared)?;
        msg[88..100].copy_from_slice(&timestamp);
        state.seal(&key, &mut msg[88..116])?;
        self.sign(&mut msg, now);
        self.pending = Some(Pending {
            state,
            ephemeral,
            index,
            when: now,
        });
        Ok(msg)
    }
    fn authenticate(&self, msg: &[u8], kind: u32) -> Result<(), Error> {
        authenticate(&self.incoming_mac1, msg, kind)
    }
    /// Test and interoperability wrapper only. Whole-second input rounds
    /// the admission interval up to one second. Services use identify and complete.
    pub fn respond(
        &mut self,
        msg: [u8; 148],
        index: u32,
        now: u64,
        rng: &mut impl CryptoRngCore,
    ) -> Result<([u8; 92], Session), Error> {
        let initiation = identify(&self.private, &self.public, &self.incoming_mac1, msg)?;
        self.complete(
            initiation,
            index,
            now.checked_mul(1_000_000_000).ok_or(Error::Expired)?,
            rng,
        )
    }

    /// Consume one lookup result. Supply ClockNow nanoseconds for the
    /// per-peer interval. Session and cookie ages remain in whole seconds.
    pub fn complete(
        &mut self,
        mut initiation: Initiation,
        index: u32,
        now_ns: u64,
        rng: &mut impl CryptoRngCore,
    ) -> Result<([u8; 92], Session), Error> {
        if !bool::from(
            self.remote.ct_eq(initiation.claimed_key()) & self.public.ct_eq(&initiation.0.local),
        ) {
            return Err(Error::Auth);
        }
        let Transcript {
            state,
            message: msg,
            ..
        } = &mut *initiation.0;
        let remote_e: Key = msg[8..40].try_into().map_err(|_| Error::Format)?;
        let key = state.mix_shared(&self.static_shared)?;
        state.open(&key, &mut msg[88..116])?;
        if msg[88..100] <= self.latest[..] {
            return Err(Error::Replay);
        }
        if self
            .accepted_ns
            .is_some_and(|last| now_ns.saturating_sub(last) < 20_000_000)
        {
            return Err(Error::RateLimited);
        }
        let now = now_ns / 1_000_000_000;
        let mut reply = [0; 92];
        reply[0] = 2;
        reply[4..8].copy_from_slice(&index.to_le_bytes());
        reply[8..12].copy_from_slice(&msg[4..8]);
        let e = Secret::new(random(rng)?);
        let public = x25519(*e, X25519_BASEPOINT_BYTES);
        reply[12..44].copy_from_slice(&public);
        state.ephemeral(&public);
        state.dh(&e, &remote_e)?;
        state.dh(&e, &self.remote)?;
        let key = state.psk(&self.psk);
        state.seal(&key, &mut reply[44..60])?;
        self.sign(&mut reply, now);
        self.latest.copy_from_slice(&msg[88..100]);
        self.accepted_ns = Some(now_ns);
        Ok((
            reply,
            Session::new(&state.chain, index, word(&msg[4..8]), false, now),
        ))
    }
    pub fn finish(&mut self, mut msg: [u8; 92], now: u64) -> Result<Session, Error> {
        self.authenticate(&msg, 2)?;
        let pending = self.pending.as_ref().ok_or(Error::Expired)?;
        if now.wrapping_sub(pending.when) >= 90 {
            self.pending = None;
            return Err(Error::Expired);
        }
        if word(&msg[8..12]) != pending.index {
            return Err(Error::Auth);
        }
        let remote_e = msg[12..44].try_into().map_err(|_| Error::Format)?;
        let mut state = Noise {
            chain: pending.state.chain.clone(),
            hash: pending.state.hash,
        };
        state.ephemeral(&remote_e);
        state.dh(&pending.ephemeral, &remote_e)?;
        state.dh(&self.private, &remote_e)?;
        let key = state.psk(&self.psk);
        state.open(&key, &mut msg[44..60])?;
        let session = Session::new(&state.chain, pending.index, word(&msg[4..8]), true, now);
        self.pending = None;
        Ok(session)
    }
}
