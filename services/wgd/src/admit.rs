// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Admission of handshake initiations, in the order WireGuard intends.
//!
//! 1. Length, type and MAC1 come first. A frame that fails them is dropped before any counter,
//!    bucket or credit sees it.
//! 2. A frame with a right MAC1 and a right MAC2 has shown that its sender receives at its
//!    address. Only such a frame is charged to its address (a token bucket of that IPv4
//!    address), and only such a frame writes the table of sources.
//! 3. A frame with a right MAC1 and no right MAC2 passes at once while the service is quiet.
//!    While the service is loaded (and for a second after the last sign of load) it gets a
//!    cookie reply and nothing more. No limit of its address applies before the proof.
//! 4. The work is paid from credits that refill at fixed shares of the CPU: a pool for cookie
//!    replies, a pool for heavy passes, a pool for the first heavy pass of an address that has
//!    been quiet (and the cookies of the last address of a configured peer), and a pool of its
//!    own for the completion of a handshake whose peer is known, which no other step draws on.
//!    Frames whose address is unproven draw on the cookie pool alone, or on the heavy pool while
//!    the service is quiet. A test computes that the pools together fit the shake budget.

pub const WINDOW_NS: u64 = 10_000_000;

/// The cost of each step in work of the reference core that runs one instruction in a
/// nanosecond, from the measurement of the flood probe in the emulator on one CPU
/// (`cargo xtask wgd-flood`), rounded up.
/// They are upper bounds: with `wg` and its crates at opt-level 2 the three steps measured
/// 21,900, 512,000 and 1,513,000 instructions (18,800, 506,000 and 1,491,000 in a build without
/// strict alignment).
pub const COST_COOKIE: u64 = 32_000;
/// The first curve operation and the decryption of the static key (`Responder::identify`).
pub const COST_IDENTIFY: u64 = 700_000;
/// The rest of an honest handshake (three more curve operations), after the timestamp check.
pub const COST_COMPLETE: u64 = 1_850_000;
/// How many times faster than the reference core the CPU of the image is taken to be. The
/// emulator runs one instruction in a nanosecond; Neoverse N1 is estimated at 2.5 to 3.5
/// instructions in a nanosecond (not yet measured on the hardware). On a core slower than
/// three the work the pools admit needs more than the shake budget grants: the thread runs at
/// level 1 until the budget is replenished, and the work waits.
pub const SPEEDUP: u64 = 3;
/// The pools: the most each holds in work, and its refill in ten-thousandths of the CPU.
pub const COOKIE_MAX: u64 = 100_000;
pub const COOKIE_SHARE: u64 = 300;
pub const OPEN_MAX: u64 = 700_000;
pub const OPEN_SHARE: u64 = 250;
pub const FRESH_MAX: u64 = COST_IDENTIFY;
pub const FRESH_SHARE: u64 = 25;
pub const FINISH_MAX: u64 = COST_COMPLETE;
pub const FINISH_SHARE: u64 = 300;
/// Unproven initiations in this and the last window at which the service counts as loaded.
pub const LOADED_AT: u32 = 2;
/// How long it counts as loaded after the last sign of load.
pub const LOADED_HOLD_NS: u64 = 1_000_000_000;
/// A source that has had no heavy pass for this long is fresh.
pub const QUIET_NS: u64 = 1_000_000_000;

const SETS: usize = 64;
const WAYS: usize = 4;
/// Per proven source address: heavy passes at 20 a second with a burst of 5, in thousandths.
const HEAVY_RATE: u64 = 20;
const HEAVY_BURST: u64 = 5_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Admit {
    Drop,
    Cookie,
    Heavy,
}

/// A credit that refills in whole nanoseconds, keeping the remainder.
#[derive(Clone, Copy)]
struct Pool {
    credit: u64,
    max: u64,
    share: u64,
    rest: u64,
}

impl Pool {
    const fn new(max: u64, share: u64) -> Self {
        Self {
            credit: max,
            max,
            share,
            rest: 0,
        }
    }
    fn refill(&mut self, elapsed: u64) {
        let add = elapsed
            .saturating_mul(self.share * SPEEDUP)
            .saturating_add(self.rest);
        self.credit = (self.credit + add / 10_000).min(self.max);
        self.rest = if self.credit == self.max {
            0
        } else {
            add % 10_000
        };
    }
    fn charge(&mut self, cost: u64) -> bool {
        if self.credit < cost {
            return false;
        }
        self.credit -= cost;
        true
    }
}

#[derive(Clone, Copy)]
struct Source {
    ip: [u8; 4],
    used: bool,
    last: u64,
    last_heavy: Option<u64>,
    heavy: u64,
}

pub struct Admission {
    window: u64,
    now: u32,
    before: u32,
    loaded_until: u64,
    last: u64,
    cookies: Pool,
    open: Pool,
    fresh: Pool,
    finish: Pool,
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
            now: 0,
            before: 0,
            loaded_until: 0,
            last: 0,
            cookies: Pool::new(COOKIE_MAX, COOKIE_SHARE),
            open: Pool::new(OPEN_MAX, OPEN_SHARE),
            fresh: Pool::new(FRESH_MAX, FRESH_SHARE),
            finish: Pool::new(FINISH_MAX, FINISH_SHARE),
            salt,
            sources: [Source {
                ip: [0; 4],
                used: false,
                last: 0,
                last_heavy: None,
                heavy: 0,
            }; SETS * WAYS],
            #[cfg(feature = "break-count-before-mac1")]
            attempts: 0,
        }
    }

    /// Rolls the window and refills the pools to time `ns`.
    pub fn tick(&mut self, ns: u64) {
        let gone = ns.saturating_sub(self.window);
        if gone >= WINDOW_NS {
            self.before = if gone < 2 * WINDOW_NS { self.now } else { 0 };
            self.now = 0;
            self.window = ns;
            #[cfg(feature = "break-count-before-mac1")]
            {
                self.attempts = 0;
            }
        }
        let elapsed = ns.saturating_sub(self.last);
        if elapsed > 0 {
            self.cookies.refill(elapsed);
            self.open.refill(elapsed);
            self.fresh.refill(elapsed);
            self.finish.refill(elapsed);
            self.last = ns;
        }
    }

    /// The break: the global count before MAC1 that starves an honest initiation.
    #[cfg(feature = "break-count-before-mac1")]
    pub fn count_before_mac1(&mut self) -> bool {
        self.attempts += 1;
        self.attempts <= 32
    }

    /// Whether the service is loaded at `ns`: two unproven initiations in the last two windows
    /// set it, and it stays set for `LOADED_HOLD_NS` after the last such moment.
    pub fn loaded(&mut self, ns: u64) -> bool {
        if self.now + self.before >= LOADED_AT {
            self.loaded_until = ns + LOADED_HOLD_NS;
        }
        ns < self.loaded_until
    }
    pub fn note_unproven(&mut self) {
        self.now = self.now.saturating_add(1);
    }

    /// A heavy pass for an unproven initiation while the service is quiet.
    pub fn quiet_pass(&mut self) -> bool {
        self.open.charge(COST_IDENTIFY)
    }
    /// A cookie reply: from the pool of the last address of a configured peer when `known`
    /// and it holds the cost, else from the pool of cookies.
    pub fn cookie(&mut self, known: bool) -> bool {
        (known && self.fresh.charge(COST_COOKIE)) || self.cookies.charge(COST_COOKIE)
    }
    /// A heavy pass for an initiation whose MAC2 has verified for `ip`. The address is charged
    /// here and only here. An address that has been quiet draws on the fresh pool first.
    pub fn proven_pass(&mut self, ip: [u8; 4], ns: u64) -> bool {
        let (quiet, ok) = {
            let s = self.source(ip, ns);
            (
                s.last_heavy
                    .is_none_or(|at| ns.saturating_sub(at) >= QUIET_NS),
                s.heavy >= 1_000,
            )
        };
        if !ok {
            return false;
        }
        let paid = (quiet && self.fresh.charge(COST_IDENTIFY)) || self.open.charge(COST_IDENTIFY);
        if !paid {
            return false;
        }
        let s = self.source(ip, ns);
        s.heavy -= 1_000;
        s.last_heavy = Some(ns);
        true
    }
    /// Whether the credit of the completion holds its cost, and the charge after the fact.
    pub fn can_finish(&self) -> bool {
        self.finish.credit >= COST_COMPLETE
    }
    pub fn finished(&mut self) {
        self.finish.charge(COST_COMPLETE);
    }

    fn source(&mut self, ip: [u8; 4], ns: u64) -> &mut Source {
        let set = (u32::from_be_bytes(ip) ^ self.salt).wrapping_mul(2_654_435_761) >> 26;
        let ways = &mut self.sources[set as usize * WAYS..][..WAYS];
        let at = ways
            .iter()
            .position(|s| s.used && s.ip == ip)
            .unwrap_or_else(|| {
                // The least recently seen way, or an unused one, gives way; the newcomer
                // starts with a full bucket.
                let at = (0..WAYS)
                    .min_by_key(|&i| if ways[i].used { ways[i].last + 1 } else { 0 })
                    .unwrap_or(0);
                ways[at] = Source {
                    ip,
                    used: true,
                    last: ns,
                    last_heavy: None,
                    heavy: HEAVY_BURST,
                };
                at
            });
        let s = &mut ways[at];
        // Thousandths of a token at `HEAVY_RATE` a second. Time that buys less than a thousandth
        // stays in `last` until it does.
        let add = ns.saturating_sub(s.last).saturating_mul(HEAVY_RATE) / 1_000_000;
        if add > 0 {
            s.heavy = (s.heavy + add).min(HEAVY_BURST);
            s.last = if s.heavy == HEAVY_BURST {
                ns
            } else {
                s.last + add * 1_000_000 / HEAVY_RATE
            };
        }
        s
    }
}

#[cfg(test)]
impl Admission {
    /// What a frame with a wrong MAC1 must leave alone.
    pub fn counters(&self) -> (u32, u64, u64, u64, u64) {
        (
            self.now + self.before,
            self.cookies.credit + self.open.credit,
            self.fresh.credit,
            self.finish.credit,
            self.sources.iter().filter(|s| s.used).count() as u64,
        )
    }
    pub fn cookie_credit(&self) -> u64 {
        self.cookies.credit
    }
    pub fn open_credit(&self) -> u64 {
        self.open.credit
    }
    pub fn fresh_credit(&self) -> u64 {
        self.fresh.credit
    }
    pub fn finish_credit(&self) -> u64 {
        self.finish.credit
    }
    pub fn sources_in_use(&self) -> usize {
        self.sources.iter().filter(|s| s.used).count()
    }
    pub fn refill_for_test(&mut self) {
        self.cookies.credit = self.cookies.max;
        self.open.credit = self.open.max;
        self.fresh.credit = self.fresh.max;
        self.finish.credit = self.finish.max;
    }
    pub fn drain_for_test(&mut self) {
        for p in [
            &mut self.cookies,
            &mut self.open,
            &mut self.fresh,
            &mut self.finish,
        ] {
            p.credit = 0;
            p.rest = 0;
        }
    }
    pub fn set_open_for_test(&mut self, v: u64) {
        self.open.credit = v;
    }
    pub fn bucket_for_test(&mut self, ip: [u8; 4], ns: u64) -> u64 {
        self.source(ip, ns).heavy
    }
    pub fn empty_bucket_for_test(&mut self, ip: [u8; 4], ns: u64) {
        self.source(ip, ns).heavy = 0;
    }
}
