// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! IPC calls from the kernel's time stamps, in the order of the counter.
//!
//! The kernel stamps a thread that becomes ready with its cause (`abi::STAMP_READY`) in the ring
//! of the CPU that did it, and each thread that gets a CPU (`abi::STAMP_RUN`). A request that
//! reached a waiting receiver wakes the server (cause `WAKE_REQUEST`) on the CPU where the
//! client runs; the reply wakes the client (cause `WAKE_REPLY`) on the CPU where the server
//! runs. The client of a request is the thread that ran last on the CPU of the record. From the
//! two wakes the builder makes a call, from the first run of the server after the request to
//! the reply the serve, and the serve is a child of the call. A request that found no waiting
//! receiver has no wake and is not seen. The program rings of the packet path are in the
//! memory of their processes and are not read here.

use alloc::vec::Vec;

pub const CPUS: usize = 64;
pub const NONE: u32 = u32::MAX;
/// Open calls at most. A call that does not fit pushes out the oldest and is counted.
pub const OPEN: usize = 256;
/// A call that has no reply after this many seconds is forgotten.
pub const EXPIRE_S: u64 = 1;
/// Internal merge boundary immediately before the first surviving record.
pub const GAP: u8 = u8::MAX;
pub type Observation = (u64, u64, u8, u16, u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub t: u64,
    pub cpu: u8,
    pub point: u8,
    pub key: u32,
    /// The serial of the process that held the thread of the key when the reader read the record
    /// (0: the thread was free by then, or the point has no thread to ask for).
    pub serial: u32,
}

impl Stamp {
    /// The two words of `object_info(STAMPS)`: ticks; key, point and CPU.
    pub fn from_words(w: [u64; 2]) -> Stamp {
        Stamp {
            t: w[0],
            cpu: (w[1] >> 40) as u8,
            point: (w[1] >> 32) as u8,
            key: w[1] as u32,
            serial: 0,
        }
    }
}

/// A call seen from request to reply, in ticks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Call {
    pub observation: Option<Observation>,
    pub trace_id: [u8; 16],
    pub call_id: [u8; 8],
    pub serve_id: [u8; 8],
    pub caller: u16,
    pub callee: u16,
    /// The serials of the processes of the two threads, taken when their records were read.
    pub caller_serial: u32,
    pub callee_serial: u32,
    pub start: u64,
    pub serve_start: u64,
    pub end: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub detail: [u64; 6],
    pub sys_pairs: u64,
    pub detail_lost: u64,
    /// Requests the sampling left out.
    pub unsampled: u64,
    /// Open calls pushed out by a full table or forgotten for want of a reply.
    pub lost_open: u64,
    /// Replies of no open call (the request was left out by sampling, missed by the rings or forgotten).
    pub unmatched_replies: u64,
}

struct Open {
    observation: Option<Observation>,
    callee: u16,
    caller: u16,
    callee_serial: u32,
    caller_serial: u32,
    start: u64,
    serve_start: Option<u64>,
    seq: u64,
}

pub struct Builder {
    sys: Vec<Option<(u16, u32, u64)>>,
    dispatch: Option<(u64, u16, u32)>,
    current: [u32; CPUS],
    current_serial: [u32; CPUS],
    open: Vec<Open>,
    seed: u64,
    sample: u32,
    seq: u64,
    requests: u64,
    pub counts: Counts,
}

fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

impl Builder {
    /// `seed` is random for each boot; `sample` keeps one request in `sample`.
    pub fn new(seed: u64, sample: u32) -> Builder {
        Builder {
            sys: Vec::new(),
            dispatch: None,
            current: [NONE; CPUS],
            current_serial: [0; CPUS],
            open: Vec::with_capacity(OPEN),
            seed,
            sample: sample.max(1),
            seq: 0,
            requests: 0,
            counts: Counts::default(),
        }
    }

    pub fn open_calls(&self) -> usize {
        self.open.len()
    }

    // Only the first observation of the initial serving dispatch can
    // belong to this call. Save it with the call across a deferred reply.
    pub fn observe(&mut self, begin: u64, end: u64, lane: u8, mark: u64, slack: u64) {
        let Some((at, thread, serial)) = self.dispatch else {
            return;
        };
        if begin <= at {
            return;
        }
        self.dispatch = None;
        if begin - at > slack || serial == 0 {
            return;
        }
        if let Some(o) = self
            .open
            .iter_mut()
            .find(|o| o.serve_start == Some(at) && o.callee == thread && o.callee_serial == serial)
        {
            o.observation = Some((begin, end, lane, thread, mark));
        }
    }

    pub fn gap(&mut self) {
        self.counts.detail_lost += self.sys.iter().flatten().count() as u64;
        self.sys.clear();
        self.dispatch = None;
        self.counts.lost_open += self.open.len() as u64;
        self.open.clear();
        self.current.fill(NONE);
    }

    fn id(&self, n: u64) -> [u8; 8] {
        mix(self.seed ^ n).max(1).to_be_bytes()
    }

    fn detail(&mut self, s: &Stamp) {
        let Some(d) = abi::Detail::decode(s.point, s.key) else {
            self.counts.detail_lost += 1;
            return;
        };
        self.counts.detail[usize::from(s.point - abi::STAMP_SYS_IN)] += 1;
        if let abi::Detail::Sys {
            thread,
            number,
            entering,
        } = d
        {
            let i = usize::from(thread);
            if i >= 1024 {
                self.counts.detail_lost += 1;
                return;
            }
            if self.sys.len() <= i {
                self.sys.resize(i + 1, None);
            }
            let pending = self.sys[i].take();
            if entering {
                self.counts.detail_lost += u64::from(pending.is_some());
                self.sys[i] = Some((number, s.serial, s.t));
            } else if pending
                .is_some_and(|(n, p, t)| n == number && p != 0 && p == s.serial && t <= s.t)
            {
                self.counts.sys_pairs += 1;
            } else {
                self.counts.detail_lost += 1;
            }
        }
    }

    /// Takes the next stamp of the merged order; a finished call goes to `out`.
    pub fn feed(&mut self, s: &Stamp, out: &mut Vec<Call>) {
        let cpu = usize::from(s.cpu);
        if cpu >= CPUS {
            return;
        }
        let thread = s.key & 0xffff;
        match s.point {
            abi::STAMP_SYS_IN..=abi::STAMP_OBJ => self.detail(s),
            GAP => self.gap(),
            abi::STAMP_WFI | abi::STAMP_IRQ => self.dispatch = None,
            abi::STAMP_RUN => {
                self.dispatch = Some((s.t, thread as u16, s.serial));
                self.current[cpu] = s.key & 0xffff;
                self.current_serial[cpu] = s.serial;
                if let Some(o) = self
                    .open
                    .iter_mut()
                    .find(|o| u32::from(o.callee) == thread && o.serve_start.is_none())
                {
                    o.serve_start = Some(s.t);
                }
            }
            abi::STAMP_READY => match (s.key >> 16) as u8 {
                abi::WAKE_REQUEST => self.request(s, thread),
                abi::WAKE_REPLY => self.reply(s, thread, out),
                _ => {}
            },
            _ => {}
        }
    }

    fn request(&mut self, s: &Stamp, callee: u32) {
        let caller = self.current[usize::from(s.cpu)];
        if caller == NONE || caller == callee {
            return;
        }
        self.requests += 1;
        // The choice depends on the number of the request and the seed of the boot alone.
        if !mix(self.seed.rotate_left(17) ^ self.requests).is_multiple_of(u64::from(self.sample)) {
            self.counts.unsampled += 1;
            return;
        }
        if self.open.len() >= OPEN {
            self.open.remove(0);
            self.counts.lost_open += 1;
        }
        self.seq += 1;
        self.open.push(Open {
            observation: None,
            callee: callee as u16,
            caller: caller as u16,
            callee_serial: s.serial,
            caller_serial: self.current_serial[usize::from(s.cpu)],
            start: s.t,
            serve_start: None,
            seq: self.seq,
        });
    }

    fn reply(&mut self, s: &Stamp, client: u32, out: &mut Vec<Call>) {
        let Some(at) = self.open.iter().position(|o| u32::from(o.caller) == client) else {
            self.counts.unmatched_replies += 1;
            return;
        };
        let o = self.open.remove(at);
        if s.t < o.start {
            self.counts.lost_open += 1;
            return;
        }
        let mut trace_id = [0u8; 16];
        trace_id[..8].copy_from_slice(&mix(self.seed).max(1).to_be_bytes());
        trace_id[8..].copy_from_slice(&o.seq.to_be_bytes());
        out.push(Call {
            observation: o.observation.filter(|&(_, end, ..)| end <= s.t),
            trace_id,
            call_id: self.id(o.seq * 2),
            serve_id: self.id(o.seq * 2 + 1),
            caller: o.caller,
            callee: o.callee,
            caller_serial: o.caller_serial,
            callee_serial: o.callee_serial,
            start: o.start,
            serve_start: o.serve_start.unwrap_or(o.start).min(s.t),
            end: s.t,
        });
    }

    /// Forgets the calls older than `EXPIRE_S` seconds at `now` ticks of `hz`.
    pub fn expire(&mut self, now: u64, hz: u64) {
        let limit = hz.saturating_mul(EXPIRE_S);
        let before = self.open.len();
        self.open.retain(|o| now.saturating_sub(o.start) <= limit);
        self.counts.lost_open += (before - self.open.len()) as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready(t: u64, cpu: u8, thread: u32, cause: u8) -> Stamp {
        Stamp {
            t,
            cpu,
            point: abi::STAMP_READY,
            key: thread | u32::from(cause) << 16,
            serial: 0,
        }
    }

    fn run(t: u64, cpu: u8, thread: u32) -> Stamp {
        Stamp {
            t,
            cpu,
            point: abi::STAMP_RUN,
            key: thread,
            serial: 0,
        }
    }

    fn feed(b: &mut Builder, stamps: &[Stamp]) -> Vec<Call> {
        let mut out = Vec::new();
        for s in stamps {
            b.feed(s, &mut out);
        }
        out
    }

    #[test]
    fn detail_call_moves_cpu_and_loses_a_pair_on_reuse_or_gap() {
        let mut b = Builder::new(1, 1);
        let a = Stamp {
            t: 1,
            cpu: 0,
            serial: 7,
            key: 0xffff0001,
            point: abi::STAMP_SYS_IN,
        };
        let z = Stamp {
            t: 2,
            cpu: 1,
            point: abi::STAMP_SYS_OUT,
            ..a
        };
        feed(&mut b, &[a, z, a, Stamp { serial: 8, ..z }]);
        let mut m = crate::merge::Merger::new(2);
        let mut calls = Vec::new();
        m.push(Stamp { t: 3, ..a });
        m.gap(1);
        m.push(Stamp { t: 4, ..z });
        m.push(Stamp { t: 5, ..a });
        m.push(Stamp { t: 6, ..z });
        m.release(3, |s| b.feed(s, &mut calls));
        assert_eq!(b.counts.detail_lost, 1);
        m.release(4, |s| b.feed(s, &mut calls));
        assert_eq!(b.counts.sys_pairs, 1);
        assert_eq!(b.counts.detail_lost, 3);
        m.release(6, |s| b.feed(s, &mut calls));
        assert_eq!(b.counts.sys_pairs, 2);
    }

    #[test]
    fn buffered_request_cannot_use_a_resume_across_a_gap() {
        let mut b = Builder::new(7, 1);
        let mut m = crate::merge::Merger::new(1);
        let mut calls = Vec::new();
        m.push(run(10, 0, 5));
        m.push(ready(11, 0, 9, abi::WAKE_REQUEST));
        m.gap(0);
        m.push(run(100, 0, 9));
        m.push(ready(101, 0, 5, abi::WAKE_REPLY));
        m.release(50, |s| b.feed(s, &mut calls));
        assert_eq!(b.open_calls(), 1);
        m.release(101, |s| b.feed(s, &mut calls));
        assert!(calls.is_empty());
        assert_eq!(b.counts.lost_open, 1);
    }

    #[test]
    fn parked_request_keeps_its_initial_dispatch() {
        let mut b = Builder::new(7, 1);
        let start = |caller, callee, t: u64, b: &mut Builder| {
            let mut wake = ready(t + 1, 0, callee, abi::WAKE_REQUEST);
            wake.serial = 42;
            let mut serving = run(t + 2, 0, callee);
            serving.serial = 42;
            feed(b, &[run(t, 0, caller), wake, serving]);
        };
        start(5, 9, 10, &mut b);
        b.observe(13, 14, 0, 1, 5);
        start(6, 10, 20, &mut b);
        b.observe(16, 17, 0, 2, 5);
        b.observe(23, 24, 1, 3, 5);
        b.observe(25, 26, 0, 4, 5);
        let calls = feed(
            &mut b,
            &[
                ready(27, 0, 6, abi::WAKE_REPLY),
                ready(9000, 0, 5, abi::WAKE_REPLY),
            ],
        );
        assert_eq!(calls[0].observation, Some((23, 24, 1, 10, 3)));
        assert_eq!(calls[1].observation, Some((13, 14, 0, 9, 1)));
        start(7, 9, 10000, &mut b);
        b.observe(10100, 10101, 0, 5, 5);
        assert_eq!(
            feed(&mut b, &[ready(11000, 0, 7, abi::WAKE_REPLY)])[0].observation,
            None
        );
    }

    #[test]
    fn a_request_and_its_reply_make_a_call_with_a_serve() {
        let mut b = Builder::new(7, 1);
        let calls = feed(
            &mut b,
            &[
                run(1, 0, 5),
                ready(10, 0, 9, abi::WAKE_REQUEST),
                run(12, 1, 9),
                ready(40, 1, 5, abi::WAKE_REPLY),
            ],
        );
        assert_eq!(calls.len(), 1);
        let c = calls[0];
        assert_eq!((c.caller, c.callee), (5, 9));
        assert_eq!((c.start, c.serve_start, c.end), (10, 12, 40));
        assert_ne!(c.call_id, c.serve_id);
        assert_ne!(c.trace_id, [0; 16]);
        assert_eq!(b.open_calls(), 0);
    }

    #[test]
    fn replies_without_requests_and_unknown_callers_are_counted_or_ignored() {
        let mut b = Builder::new(7, 1);
        let calls = feed(
            &mut b,
            &[
                // No thread ran on the CPU yet: the caller is unknown.
                ready(1, 0, 9, abi::WAKE_REQUEST),
                ready(2, 1, 5, abi::WAKE_REPLY),
                ready(3, 1, 5, abi::WAKE_NOTIFY),
            ],
        );
        assert!(calls.is_empty());
        assert_eq!(b.counts.unmatched_replies, 1);
    }

    #[test]
    fn sampling_is_deterministic_and_keeps_about_one_in_n() {
        let stamps: Vec<Stamp> = (0..4000u64)
            .flat_map(|i| {
                [
                    run(i * 10, 0, 5),
                    ready(i * 10 + 1, 0, 9, abi::WAKE_REQUEST),
                    ready(i * 10 + 2, 1, 5, abi::WAKE_REPLY),
                ]
            })
            .collect();
        let (mut a, mut b) = (Builder::new(3, 10), Builder::new(3, 10));
        let (x, y) = (feed(&mut a, &stamps), feed(&mut b, &stamps));
        assert_eq!(x, y);
        assert!((250..550).contains(&x.len()), "{}", x.len());
        assert_eq!(a.counts.unsampled + x.len() as u64, 4000);
        let z = feed(&mut Builder::new(4, 10), &stamps);
        assert_ne!(x, z);
    }

    #[test]
    fn the_table_of_open_calls_is_bounded_and_old_calls_expire() {
        let mut b = Builder::new(1, 1);
        let mut out = Vec::new();
        b.feed(&run(0, 0, 1), &mut out);
        for i in 0..(OPEN as u64 + 10) {
            b.feed(
                &ready(i + 1, 0, 100 + i as u32, abi::WAKE_REQUEST),
                &mut out,
            );
        }
        assert_eq!(b.open_calls(), OPEN);
        assert_eq!(b.counts.lost_open, 10);
        b.expire(10_000_000, 1_000_000);
        assert_eq!(b.open_calls(), 0);
        assert_eq!(b.counts.lost_open, 10 + OPEN as u64);
    }

    #[test]
    fn the_ids_are_nonzero_and_unique_in_a_trace() {
        let mut b = Builder::new(0, 1);
        let mut out = Vec::new();
        for i in 0..200u64 {
            for s in [
                run(i * 10, 0, 5),
                ready(i * 10 + 1, 0, 9, abi::WAKE_REQUEST),
                ready(i * 10 + 2, 1, 5, abi::WAKE_REPLY),
            ] {
                b.feed(&s, &mut out);
            }
        }
        let mut seen = alloc::collections::BTreeSet::new();
        for c in &out {
            assert!(seen.insert(c.call_id) && seen.insert(c.serve_id));
            assert_ne!(c.call_id, [0; 8]);
            assert_ne!(c.serve_id, [0; 8]);
        }
    }
}
