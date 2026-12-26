// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use super::{Error, Key, Message, Secret, decrypt, encrypt, kdf, parse};

const WINDOW: u64 = 8192 - 64;
const REJECT: u64 = u64::MAX - WINDOW - 1;

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Wait,
    Initiate,
    GiveUp,
    Expire,
    Keepalive,
}

/// Driver starts a retry series on demand, then drops it on success or GiveUp.
pub struct Retry {
    start: u64,
    next: u64,
}
impl Retry {
    pub fn new(now_ms: u64) -> Self {
        Self {
            start: now_ms,
            next: now_ms,
        }
    }
    pub fn poll(&mut self, now_ms: u64, jitter_ms: u16) -> Action {
        if now_ms.wrapping_sub(self.start) >= 90_000 {
            return Action::GiveUp;
        }
        if now_ms < self.next {
            return Action::Wait;
        }
        self.next = now_ms.saturating_add(5000 + u64::from(jitter_ms.min(333)));
        Action::Initiate
    }
}

struct Replay {
    high: u64,
    words: [u64; 128],
}
impl Replay {
    fn check(&self, n: u64) -> Result<(), Error> {
        if n <= self.high
            && (self.high - n > WINDOW
                || self.words[(n / 64) as usize % 128] & (1 << (n % 64)) != 0)
        {
            return Err(Error::Replay);
        }
        Ok(())
    }

    // Advance whole words only after authentication. The spare word keeps
    // clearing a new slot from erasing any still-admissible counter.
    fn accept(&mut self, n: u64) -> Result<(), Error> {
        self.check(n)?;
        if n > self.high {
            let end = n / 64;
            let start = (self.high / 64).max(end.saturating_sub(128));
            for i in start + 1..=end {
                self.words[i as usize % 128] = 0;
            }
            self.high = n;
        }
        let slot = &mut self.words[(n / 64) as usize % 128];
        let mask = 1 << (n % 64);
        *slot |= mask;
        Ok(())
    }
}

/// Single owner. A rekey creates a separate session with independent counters.
pub struct Session {
    send: Secret,
    receive: Secret,
    local: u32,
    remote: u32,
    born: u64,
    next: u64,
    replay: Replay,
    initiator: bool,
    confirmed: bool,
    unanswered: Option<u64>,
    reply_due: Option<u64>,
    refresh: bool,
}
impl Session {
    pub(super) fn new(chain: &Key, local: u32, remote: u32, initiator: bool, born: u64) -> Self {
        let [a, b] = kdf(chain, &[]);
        let (send, receive) = if initiator { (a, b) } else { (b, a) };
        Self {
            send,
            receive,
            local,
            remote,
            born,
            next: 0,
            replay: Replay {
                high: 0,
                words: [0; 128],
            },
            initiator,
            confirmed: initiator,
            unanswered: None,
            reply_due: None,
            refresh: false,
        }
    }
    pub fn action(&self, now: u64) -> Action {
        if !(self.born..self.born.saturating_add(180)).contains(&now) || self.next >= REJECT {
            return Action::Expire;
        }
        if self.refresh
            || self.next >= 1 << 60
            || self.unanswered.is_some_and(|t| now.saturating_sub(t) >= 15)
        {
            return Action::Initiate;
        }
        if self.reply_due.is_some_and(|t| now.saturating_sub(t) >= 10) {
            return Action::Keepalive;
        }
        Action::Wait
    }
    /// Empty plaintext sends a keepalive. The caller supplies room for the header, padding and tag.
    pub fn seal(&mut self, now: u64, packet: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        if !self.confirmed {
            return Err(Error::Unconfirmed);
        }
        if self.action(now) == Action::Expire {
            return Err(Error::Expired);
        }
        if packet.len() > 1420 {
            return Err(Error::Format);
        }
        let len = 32 + packet.len().next_multiple_of(16).min(1420);
        let out = out.get_mut(..len).ok_or(Error::Format)?;
        let n = self.next;
        self.next += 1;
        // The caller's buffer holds what it held before: every byte is written below, the
        // padding with zeros.
        out[16 + packet.len()..].fill(0);
        out[..4].copy_from_slice(&4u32.to_le_bytes());
        out[4..8].copy_from_slice(&self.remote.to_le_bytes());
        out[8..16].copy_from_slice(&n.to_le_bytes());
        out[16..16 + packet.len()].copy_from_slice(packet);
        encrypt(&self.send, n, &[], &mut out[16..])?;
        self.reply_due = None;
        if !packet.is_empty() {
            self.unanswered.get_or_insert(now);
        }
        self.refresh |= self.initiator && now.saturating_sub(self.born) >= 120;
        Ok(len)
    }
    /// Returns authenticated plaintext including padding. Validate the IP length and allowed
    /// source before forwarding. Discard the entire buffer on any error.
    pub fn open<'a>(&mut self, now: u64, msg: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let Message::Data {
            receiver, counter, ..
        } = parse(msg)?
        else {
            return Err(Error::Format);
        };
        if receiver != self.local {
            return Err(Error::Auth);
        }
        if counter >= REJECT || self.action(now) == Action::Expire {
            return Err(Error::Expired);
        }
        self.replay.check(counter)?;
        decrypt(&self.receive, counter, &[], &mut msg[16..])?;
        self.replay.accept(counter)?;
        self.confirmed = true;
        self.unanswered = None;
        if msg.len() > 32 {
            self.reply_due.get_or_insert(now);
        }
        // Linux keep_key_fresh: reject age less the keepalive and retry intervals.
        self.refresh |= self.initiator && now.saturating_sub(self.born) >= 180 - 10 - 5;
        Ok(&msg[16..msg.len() - 16])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_edges_and_multiple_wraps() {
        let mut r = Replay {
            high: 0,
            words: [0; 128],
        };
        r.accept(0).unwrap();
        r.accept(8193).unwrap();
        assert_eq!(r.accept(64), Err(Error::Replay));
        r.accept(65).unwrap();
        assert_eq!(r.accept(65), Err(Error::Replay));
        for i in 8194..32768 {
            r.accept(i).unwrap();
        }
        r.accept(REJECT - 1).unwrap();
        r.accept(REJECT - 2).unwrap();
        assert_eq!(r.accept(REJECT - 1), Err(Error::Replay));
    }

    #[test]
    fn refuse_at_counter_limit_before_writing() {
        let mut s = Session::new(&[4; 32], 1, 2, true, 0);
        let mut out = [0; 32];
        s.next = (1 << 60) - 1;
        s.seal(0, &[], &mut out).unwrap();
        assert_eq!(s.action(0), Action::Initiate);
        s.next = REJECT;
        let old = out;
        assert_eq!(s.seal(0, &[], &mut out), Err(Error::Expired));
        assert_eq!(old, out);
    }
}
