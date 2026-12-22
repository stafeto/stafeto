// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Admission of handshake initiations, in the order WireGuard intends.
//!
//! 1. Length, type and MAC1 come first and touch nothing that an honest peer shares: a frame
//!    with a wrong MAC1 is dropped before any counter, bucket or credit sees it.
//! 2. A frame with a right MAC1 and a right MAC2 has shown that its sender receives at its
//!    address. It draws on a token bucket of its own IPv4 address, then on the shared credit.
//! 3. A frame with a right MAC1 and no right MAC2 passes at once while the service is quiet
//!    and gets a cookie reply, nothing more, while it is loaded. Cookie replies draw on a
//!    bucket of the source address and on the shared credit.
//! 4. The shared credit is the shake budget in units of work: it refills at the share of the
//!    budget and holds at most one whole honest handshake, so what the steps admit never
//!    needs more CPU than the budget grants (`worst_case_fits_the_shake_budget`).
//!
//! The table of sources holds proven and unproven addresses alike. Evicting an entry only
//! gives its address a full bucket again, so an attacker who cycles the table can reset the
//! limit of its own addresses, which the shared credit still bounds, and can do nothing to the
//! bucket of an honest source, since only a packet that proves the address spends from it.

pub const WINDOW_NS: u64 = 10_000_000;

/// The cost of each step in nanoseconds of the reference core that runs one instruction in a
/// nanosecond, from the measurement of the flood probe in the emulator on one CPU
/// (`cargo xtask wgd-flood`), rounded up.
pub const COST_COOKIE: u64 = 32_000;
/// The first curve operation and the decryption of the static key (`Responder::identify`).
pub const COST_IDENTIFY: u64 = 700_000;
/// The rest of an honest handshake (three more curve operations), after the timestamp check.
pub const COST_COMPLETE: u64 = 1_850_000;
/// How many times faster than the reference core the CPU of the image is taken to be. The
/// emulator's clock is one instruction in a nanosecond; Neoverse N1 is estimated at 2.5 to 3.5
/// instructions in a nanosecond (not measured). Two is the figure the budget is sized for. On
/// the reference core itself one honest handshake overruns the budget once.
pub const SPEEDUP: u64 = 2;
/// The share of the CPU the credit refills at, in percent of real time. The shake budget is
/// larger than the share by the burst: a window spends at most the credit held plus one
/// window of refill.
pub const SHARE_PERCENT: u64 = 5;
/// The credit that only cookie replies draw on: they leave one whole honest handshake.
pub const COOKIE_ROOM: u64 = 400_000;
/// The most credit that can be held: one whole honest handshake and the room of the cookies.
pub const CREDIT_MAX: u64 = COST_IDENTIFY + COST_COMPLETE + COOKIE_ROOM;
/// MAC2 checks admitted in one window (each costs two keyed hashes).
pub const PROOFS_PER_WINDOW: u32 = 64;
/// Unproven initiations in this and the last window at which the service counts as loaded.
pub const LOADED_AT: u32 = 2;

const SETS: usize = 64;
const WAYS: usize = 4;
/// Per source address: cookie replies at 10 a second with a burst of 2, heavy passes of a
/// proven source at 20 a second with a burst of 5, in thousandths of a token.
const COOKIE_RATE: u64 = 10;
const COOKIE_BURST: u64 = 2_000;
const HEAVY_RATE: u64 = 20;
const HEAVY_BURST: u64 = 5_000;
/// MAC2 checks per source address: 50 a second with a burst of 8.
const PROOF_RATE: u64 = 50;
const PROOF_BURST: u64 = 8_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Admit {
    Drop,
    Cookie,
    Heavy,
}

#[derive(Clone, Copy)]
struct Source {
    ip: [u8; 4],
    used: bool,
    last: u64,
    cookie: u64,
    heavy: u64,
    proof: u64,
}

pub struct Admission {
    window: u64,
    proofs: u32,
    now: u32,
    before: u32,
    credit: u64,
    credit_at: u64,
    salt: u32,
    sources: [Source; SETS * WAYS],
    /// The break: counts every frame in a global window before MAC1, as the first version did.
    #[cfg(feature = "break-count-before-mac1")]
    attempts: u32,
}

impl Admission {
    pub fn new(salt: u32) -> Self {
        Self {
            window: 0,
            proofs: 0,
            now: 0,
            before: 0,
            credit: CREDIT_MAX,
            credit_at: 0,
            salt,
            sources: [Source {
                ip: [0; 4],
                used: false,
                last: 0,
                cookie: 0,
                heavy: 0,
                proof: 0,
            }; SETS * WAYS],
            #[cfg(feature = "break-count-before-mac1")]
            attempts: 0,
        }
    }

    /// Rolls the window and refills the credit to time `ns`.
    pub fn tick(&mut self, ns: u64) {
        let gone = ns.saturating_sub(self.window);
        if gone >= WINDOW_NS {
            self.before = if gone < 2 * WINDOW_NS { self.now } else { 0 };
            self.now = 0;
            self.proofs = 0;
            self.window = ns;
            #[cfg(feature = "break-count-before-mac1")]
            {
                self.attempts = 0;
            }
        }
        let passed = ns.saturating_sub(self.credit_at);
        self.credit = (self.credit + passed * SHARE_PERCENT * SPEEDUP / 100).min(CREDIT_MAX);
        self.credit_at = self.credit_at.max(ns);
    }

    /// The break: the global count before MAC1 that starves an honest initiation.
    #[cfg(feature = "break-count-before-mac1")]
    pub fn count_before_mac1(&mut self) -> bool {
        self.attempts += 1;
        self.attempts <= 32
    }

    pub fn loaded(&self) -> bool {
        self.now + self.before >= LOADED_AT
    }
    pub fn note_unproven(&mut self) {
        self.now = self.now.saturating_add(1);
    }
    /// A slot for one MAC2 check in this window.
    pub fn proof_slot(&mut self) -> bool {
        if self.proofs >= PROOFS_PER_WINDOW {
            return false;
        }
        self.proofs += 1;
        true
    }
    pub fn has(&self, cost: u64) -> bool {
        self.credit >= cost
    }
    /// A cookie reply leaves the credit of one whole honest handshake: cookies cannot starve
    /// the curve work of a proven source.
    pub fn charge_cookie(&mut self) -> bool {
        self.credit >= COST_COOKIE + COST_IDENTIFY + COST_COMPLETE && self.charge(COST_COOKIE)
    }
    pub fn charge(&mut self, cost: u64) -> bool {
        if self.credit < cost {
            return false;
        }
        self.credit -= cost;
        true
    }

    fn source(&mut self, ip: [u8; 4], ns: u64) -> &mut Source {
        let set = (u32::from_be_bytes(ip) ^ self.salt).wrapping_mul(2_654_435_761) >> 26;
        let ways = &mut self.sources[set as usize * WAYS..][..WAYS];
        let at = ways
            .iter()
            .position(|s| s.used && s.ip == ip)
            .unwrap_or_else(|| {
                // The least recently seen way, or an unused one, gives way; the newcomer
                // starts with full buckets.
                let at = (0..WAYS)
                    .min_by_key(|&i| if ways[i].used { ways[i].last + 1 } else { 0 })
                    .unwrap_or(0);
                ways[at] = Source {
                    ip,
                    used: true,
                    last: ns,
                    cookie: COOKIE_BURST,
                    heavy: HEAVY_BURST,
                    proof: PROOF_BURST,
                };
                at
            });
        let s = &mut ways[at];
        let ms = ns.saturating_sub(s.last) / 1_000_000;
        s.cookie = (s.cookie + ms * COOKIE_RATE).min(COOKIE_BURST);
        s.heavy = (s.heavy + ms * HEAVY_RATE).min(HEAVY_BURST);
        s.proof = (s.proof + ms * PROOF_RATE).min(PROOF_BURST);
        if ms > 0 {
            s.last = ns;
        }
        s
    }
    /// One MAC2 check for a frame from `ip`: a source that sends many wrong proofs uses up its
    /// own bucket before it uses the slots of the window that every source shares.
    pub fn take_proof(&mut self, ip: [u8; 4], ns: u64) -> bool {
        let s = self.source(ip, ns);
        if s.proof < 1_000 {
            return false;
        }
        s.proof -= 1_000;
        true
    }
    /// One cookie reply for `ip`.
    pub fn take_cookie(&mut self, ip: [u8; 4], ns: u64) -> bool {
        let s = self.source(ip, ns);
        if s.cookie < 1_000 {
            return false;
        }
        s.cookie -= 1_000;
        true
    }
    /// One heavy pass for the proven address `ip`.
    pub fn take_heavy(&mut self, ip: [u8; 4], ns: u64) -> bool {
        let s = self.source(ip, ns);
        if s.heavy < 1_000 {
            return false;
        }
        s.heavy -= 1_000;
        true
    }
}

#[cfg(test)]
impl Admission {
    /// The counters a frame with a wrong MAC1 must leave alone: unproven count, proofs, credit.
    pub fn counters(&self) -> (u32, u32, u64) {
        (self.now + self.before, self.proofs, self.credit)
    }
    pub fn credit(&self) -> u64 {
        self.credit
    }
    /// Refills the credit and the proof slots of the window at once, for tests that want the
    /// bucket of one source to be the only limit.
    pub fn refill_for_test(&mut self) {
        self.credit = CREDIT_MAX;
        self.proofs = 0;
    }
}
