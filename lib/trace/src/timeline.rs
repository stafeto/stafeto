// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Single-writer streams for a deadline snapshot. The mapping fixes
//! the thread role: switch, stack zero, stack one.

use core::sync::atomic::{
    AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};

pub const SLOTS: usize = 4096;
pub const STREAMS: usize = 3;
pub const BEGIN: u8 = 19;
pub const END: u8 = 20;
pub const BUDGET: u8 = 21;
pub const HALF_RATE: u32 = 36_700;
pub const PROBE_RATE: u32 = 200;

/// Single-client HTTP/1, one request per segment. A zero-copy TX
/// supplies just the checked headers and the logical packet length.
pub fn http_key(header: &[u8], len: usize, rx: bool) -> Option<u32> {
    let ihl = usize::from(header.get(14)? & 15) * 4;
    let tcp = 14 + ihl;
    let size = usize::from(*header.get(tcp + 12)? >> 4) * 4;
    let port = tcp + if rx { 2 } else { 0 };
    if ihl < 20
        || size < 20
        || tcp + size > header.len()
        || header.get(port..port + 2)? != 8080u16.to_be_bytes()
        || u16::from_be_bytes([header[20], header[21]]) & 0x3fff != 0
        || usize::from(u16::from_be_bytes([header[16], header[17]])) + 14 > len
        || header[tcp + 13] & 7 != 0
    {
        return None;
    }
    crate::frame_key(header, rx)
}
pub const BYTES: u64 = core::mem::size_of::<Streams>().next_multiple_of(4096) as u64;
pub const AT: usize = 0x14_0000_0000;
pub const GATE: usize = AT + BYTES as usize;
pub const LIMIT: usize = 28 * 1024;
pub const TAIL_LIMIT: usize = 36 * 1024;
pub const TAIL_KERNEL: usize = 512;
pub const DELTA_ESCAPE: u64 = (1 << 21) - 1;
pub const TAIL_POINTS: [u8; 5] = [BEGIN, END, crate::P_N_RX, crate::P_N_TX_SUBMIT, BUDGET];
pub const EVENT: usize = 12;
/// TL2 appends a thread number, process serial and 16-byte record name.
pub const THREAD_ROW: usize = 24;
pub const THREAD_ROWS: usize = 64;
pub const ROLES: [&str; 5] = ["switch", "stack0", "stack1", "ena", "roots"];
pub const ADMIN: usize = STREAMS;
pub const ROOTS: usize = ADMIN + 1;

/// Two little-endian 48-bit fields: ticks since arming, then CPU/point/key.
pub fn pack([tick, data]: [u64; 2], arm: u64) -> Option<[u8; EVENT]> {
    let elapsed = tick.checked_sub(arm)?;
    if (elapsed | data) >> 48 != 0 {
        return None;
    }
    let mut pair = [0; EVENT];
    pair[..6].copy_from_slice(&elapsed.to_le_bytes()[..6]);
    pair[6..].copy_from_slice(&data.to_le_bytes()[..6]);
    Some(pair)
}

#[repr(C)]
pub struct Streams {
    pub epoch: AtomicU64,
    pub burst: AtomicU64,
    pub rings: [Ring; STREAMS],
    pub roles: [Role; ROLES.len()],
}

/// A single writer per role. A handle value is process-local, so the
/// reader joins these counter samples to the CPU's actual dispatches.
#[repr(C)]
pub struct Role {
    head: AtomicU64,
    pub ticks: [AtomicU64; 8],
}

impl Role {
    pub fn observe(&self, tick: u64, gate: &AtomicU64) {
        if tick < gate.load(Acquire) {
            let n = self.head.load(Relaxed);
            self.ticks[n as usize % self.ticks.len()].store(tick, Release);
            self.head.store(n.wrapping_add(1), Relaxed);
        }
    }
}

/// The client sends 1024 warm-up requests then leaves two seconds
/// idle. Record the first busy quarter-second on the producer's clock.
#[derive(Default)]
pub struct Prelude {
    since: u64,
    received: u64,
    done: bool,
}

impl Prelude {
    pub fn observe(&mut self, now: u64, hz: u64, rx: u64) -> bool {
        if self.done || rx == 0 {
            return false;
        }
        if now.saturating_sub(self.since) >= hz / 4 {
            self.since = now;
            self.received = 0;
        }
        self.received = self.received.saturating_add(rx);
        self.done = self.received >= 256;
        self.done
    }
}

/// Leave a second of margin before the client starts its 15 s ceiling.
pub fn deadline(burst: u64, now: u64, hz: u64) -> Option<u64> {
    if burst == 0 || now.checked_sub(burst)? >= hz {
        return None;
    }
    burst.checked_add(hz.checked_mul(12)?)
}

#[repr(C)]
pub struct Ring {
    pub head: AtomicU64,
    slots: [[AtomicU64; 2]; SLOTS],
}

impl Ring {
    pub fn point(&self, stop: &AtomicU64, tick: u64, id: u8, key: u32) {
        if tick >= stop.load(Acquire) {
            return;
        }
        let n = self.head.load(Relaxed);
        self.head.store(n.wrapping_add(1), Release);
        let slot = &self.slots[n as usize % SLOTS];
        slot[0].store(tick, Relaxed);
        slot[1].store((u64::from(id) << 32) | u64::from(key), Release);
    }

    pub fn read(&self, n: u64) -> [u64; 2] {
        let slot = &self.slots[n as usize % SLOTS];
        let packed = slot[1].load(Acquire);
        [slot[0].load(Relaxed), packed]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn request_end_matches_ack_even_across_wrap() {
        let mut h = [0u8; 54];
        h[12..14].copy_from_slice(&0x800u16.to_be_bytes());
        h[14] = 0x45;
        h[23] = 6;
        h[46] = 0x50;
        h[34..38].copy_from_slice(&[1, 2, 31, 144]);
        h[38..42].copy_from_slice(&u32::MAX.to_be_bytes());
        h[16..18].copy_from_slice(&45u16.to_be_bytes());
        let key = http_key(&h, 59, true);
        assert_eq!(key, Some(0x0102_0004));
        assert_eq!(http_key(&h, 58, true), None);
        h[34..38].copy_from_slice(&[31, 144, 1, 2]);
        h[42..46].copy_from_slice(&4u32.to_be_bytes());
        assert_eq!(http_key(&h, 59, false), key);
        h[17] = 40;
        assert_eq!(http_key(&h, 54, false), None);
        h[17] = 45;
        h[20] = 32;
        assert_eq!(http_key(&h, 59, false), None);
    }
    #[test]
    fn late_reader_cannot_move_the_deadline_into_quiet_time() {
        let mut p = Prelude::default();
        assert!(!p.observe(1000, 1000, 200));
        assert!(!p.observe(1250, 1000, 100));
        assert!(p.observe(1290, 1000, 156));
        assert!(!p.observe(19000, 1000, 500));
        assert_eq!(deadline(1290, 1590, 1000), Some(13290));
        assert_eq!(deadline(1290, 2290, 1000), None);
        assert_eq!(deadline(1290, 19000, 1000), None);
    }
}
