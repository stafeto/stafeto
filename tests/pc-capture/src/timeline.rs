// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Deadline capture (#953). One bounded tail per source, SHA-256 over
//! the complete header and records, one stored gzip member.

use super::*;
use core::sync::atomic::{
    AtomicU64,
    Ordering::{Acquire, Release},
};
use proto_wire::serials;
use rt::handle::Memory;
use sha2::{Digest, Sha256};
use trace::timeline::*;

const COMPACT: bool = cfg!(feature = "tail-record");
const CAPACITY: usize = if COMPACT { TAIL_LIMIT } else { LIMIT };
static BUFFERS: Shared<Buffers> = Shared(UnsafeCell::new(Buffers {
    bytes: [0; CAPACITY],
    gzip: [0; pcfold::gzip_len(CAPACITY)],
}));
struct Buffers {
    bytes: [u8; CAPACITY],
    gzip: [u8; pcfold::gzip_len(CAPACITY)],
}

struct Writer<'a> {
    out: &'a mut [u8],
    pos: usize,
}

impl Writer<'_> {
    fn compact(&mut self, [tick, data]: [u64; 2], previous: u64) -> Option<()> {
        let delta = tick.checked_sub(previous)?;
        let tag = TAIL_POINTS
            .iter()
            .position(|&p| u64::from(p) == data >> 32)?;
        let bits = (tag as u64) << 21 | delta.min(DELTA_ESCAPE);
        self.out
            .get_mut(self.pos..self.pos + 3)?
            .copy_from_slice(&bits.to_le_bytes()[..3]);
        self.pos += 3;
        if delta >= DELTA_ESCAPE {
            self.out.get_mut(self.pos..self.pos + 8)?;
            self.word(delta);
        }
        self.out
            .get_mut(self.pos..self.pos + 4)?
            .copy_from_slice(&(data as u32).to_le_bytes());
        self.pos += 4;
        Some(())
    }
    fn word(&mut self, x: u64) {
        self.out[self.pos..self.pos + 8].copy_from_slice(&x.to_le_bytes());
        self.pos += 8;
    }
    fn event(&mut self, pair: [u64; 2], arm: u64, cut: u64) -> Option<()> {
        if pair[0] >= cut {
            // A watchdog can be interrupted between sampling the counter
            // and publishing its deadline. Exclude that suffix from TL4.
            return cfg!(feature = "flight").then_some(());
        }
        if pair[0] >= arm {
            self.out[self.pos..self.pos + EVENT].copy_from_slice(&pack(pair, arm)?);
            self.pos += EVENT;
        }
        Some(())
    }
}

fn directory(parent: &Handle<Channel>, rows: &mut [u8]) -> Option<()> {
    let mut first = 0;
    for _ in 0..32 {
        let request = serials::request(proto_init::SERIALS, proto_init::VERSION, first);
        let reply = sys::send(parent, &request).ok()?;
        let mut buffer = [0; abi::MESSAGE_MAX];
        let (next, entries) = serials::read_reply(reply.bytes(&mut buffer), false).ok()?;
        for entry in entries.iter().flatten() {
            for row in rows.as_chunks_mut::<THREAD_ROW>().0 {
                if entry.serial != 0 && row[4..8] == entry.serial.to_le_bytes() {
                    row[8..].copy_from_slice(&entry.name);
                }
            }
        }
        if next == serials::END {
            return Some(());
        }
        if next <= first {
            return None;
        }
        first = next;
    }
    None
}

// Roles use the same clock as RUN. Require a strict dispatch interval,
// a single CPU and agreement across samples. Never guess from thread order.
fn assign_roles(streams: &Streams, events: &[u8], rows: &mut [u8], arm: u64, cut: u64) {
    let mut owners = [None; ROLES.len()];
    for (slot, role) in streams.roles.iter().enumerate() {
        for sample in &role.ticks {
            let tick = sample.load(Acquire);
            if !(arm..cut).contains(&tick) {
                continue;
            }
            let mut running = None;
            for event in events.as_chunks::<EVENT>().0 {
                let mut bytes = [0; 8];
                bytes[..6].copy_from_slice(&event[..6]);
                let at = u64::from_le_bytes(bytes);
                if at > tick - arm {
                    break;
                }
                if at == tick - arm {
                    running = None;
                    break;
                }
                match event[10] {
                    abi::STAMP_RUN => running = Some(u16::from_le_bytes([event[6], event[7]])),
                    abi::STAMP_IRQ | abi::STAMP_SGI_GOT | abi::STAMP_WFI => running = None,
                    _ => {}
                }
            }
            if let Some(id) = running {
                if owners[slot].is_some_and(|old| old != id) {
                    return;
                }
                owners[slot] = Some(id);
            }
        }
    }
    for row in rows.as_chunks_mut::<THREAD_ROW>().0 {
        let id = u16::from_le_bytes([row[0], row[1]]);
        if !row[8..].starts_with(b"net\0")
            && !(cfg!(feature = "check") && row[8..].starts_with(b"tl-load\0"))
        {
            continue;
        }
        let mut matches = owners
            .iter()
            .enumerate()
            .filter(|(_, owner)| **owner == Some(id));
        if let Some((slot, _)) = matches.next()
            && matches.next().is_none()
        {
            row[2] = slot as u8 + 1;
        }
    }
}

fn capture(
    log: &Handle<Resource>,
    parent: &Handle<Channel>,
    rings: &Streams,
    arm: u64,
    cut: u64,
    buf: &mut [u8],
) -> Option<usize> {
    let mut batch = [[0; 2]; abi::STAMPS_BATCH];
    let cpus = (0..CPUS_MAX)
        .take_while(|&i| sys::cpu_info(i as u64).is_ok())
        .count();
    if cpus == 0 || (COMPACT && cpus != 1) {
        return None;
    }
    let sources = cpus + STREAMS;
    let keep = ((LIMIT - 80 - sources * 24 - THREAD_ROWS * THREAD_ROW) / (EVENT * sources)) as u64;
    let mut seen = [0u64; 16];
    let mut w = Writer { out: buf, pos: 0 };
    for value in [
        u64::from_le_bytes(if cfg!(feature = "flight") {
            *b"STAFETL4"
        } else if COMPACT {
            *b"STAFETL3"
        } else {
            *b"STAFETL2"
        }),
        time::frequency(),
        arm,
        cut,
        cpus as u64,
        rings.epoch.load(Acquire),
    ] {
        w.word(value);
    }
    let mut kernel_end = 0;
    for i in 0..sources {
        let keep = if !COMPACT {
            keep
        } else if i < cpus {
            TAIL_KERNEL as u64
        } else if i != cpus {
            0
        } else if cfg!(feature = "break-tail-short") {
            561
        } else {
            SLOTS as u64 - 1
        };
        let mut compact_count = 0;
        let base = w.pos;
        w.pos += 24;
        let (head, uncertain) = if i < cpus {
            let cpu = i as u64;
            let head = sys::stamps_read(log, cpu, 0, false, &mut batch).ok()?.head;
            let mut next = head.saturating_sub(keep);
            while next < head {
                let b = sys::stamps_read(log, cpu, next, false, &mut batch).ok()?;
                if b.head != head
                    || b.count == 0
                    || b.count > abi::STAMPS_BATCH as u64
                    || b.torn != 0
                    || next.checked_add(b.count)? != b.next
                    || b.next > head
                {
                    return None;
                }
                for &pair in &batch[..b.count as usize] {
                    w.event(pair, arm, cut)?;
                    if (arm..cut).contains(&pair[0])
                        && matches!(
                            (pair[1] >> 32) as u8,
                            abi::STAMP_RUN | abi::STAMP_READY | abi::STAMP_HOLDER
                        )
                    {
                        let id = pair[1] as u16 as usize;
                        *seen.get_mut(id / 64)? |= 1 << (id % 64);
                    }
                }
                next = b.next;
            }
            (head, 0)
        } else {
            let ring = &rings.rings[i - cpus];
            let head = ring.head.load(Acquire);
            let end = head.saturating_sub(1);
            let mut previous = arm;
            for n in end.saturating_sub(keep)..end {
                let pair = ring.read(n);
                if COMPACT {
                    if pair[0] >= cut {
                        return None;
                    }
                    if pair[0] >= arm {
                        w.compact(pair, previous)?;
                        previous = pair[0];
                        compact_count += 1;
                    }
                } else {
                    w.event(pair, arm, cut)?;
                }
            }
            if ring.head.load(Acquire) != head {
                return None;
            }
            (head, head.min(1))
        };
        let end = w.pos;
        if i == 0 {
            kernel_end = end;
        }
        w.pos = base;
        w.word(head);
        w.word(uncertain);
        w.word(if COMPACT && i >= cpus {
            compact_count
        } else {
            ((end - base - 24) / EVENT) as u64
        });
        w.pos = end;
        if w.pos + (sources - i - 1) * 24 + THREAD_ROWS * THREAD_ROW + 32 > CAPACITY {
            return None;
        }
    }
    let start = w.pos;
    for (index, bits) in seen.into_iter().enumerate() {
        for bit in 0..64 {
            if bits & (1 << bit) == 0 {
                continue;
            }
            if w.pos - start >= THREAD_ROWS * THREAD_ROW {
                if cfg!(feature = "flight") {
                    break;
                }
                return None;
            }
            let id = (index * 64 + bit) as u16;
            let serial = match sys::thread_process(log, id) {
                Ok(serial) => serial,
                Err(_) if cfg!(feature = "flight") => 0,
                Err(_) => return None,
            };
            w.word(u64::from(id) | (u64::from(serial) << 32));
            w.word(0);
            w.word(0);
        }
    }
    directory(parent, &mut w.out[start..w.pos])?;
    if cpus == 1 {
        let (records, rows) = w.out[..w.pos].split_at_mut(start);
        assign_roles(rings, &records[72..kernel_end], rows, arm, cut);
    }
    let hash = Sha256::digest(&w.out[..w.pos]);
    w.out[w.pos..w.pos + 32].copy_from_slice(&hash);
    Some(w.pos + 32)
}

// QEMU: another client makes timer wakes and bounded switch passes.
// Its final end carries a sentinel; the newest reservation is a guard.
fn workload(s: &Sleeper, streams: &Streams, gate: &AtomicU64) -> Option<()> {
    streams.epoch.store(1, Release);
    let ring = &streams.rings[0];
    if cfg!(feature = "flight-spinner") {
        // Hold CPU 0 below the watchdog timer slot and above the victim.
        s.sleep(300_000_000);
        let end = time::now() + time::ns_to_ticks(600_000_000);
        while time::now() < end {
            core::hint::spin_loop();
        }
        s.sleep(10_000_000_000);
        return Some(());
    }
    if cfg!(feature = "tail-probe") {
        // Use the same producer clock, burst threshold and deadline as ENA.
        let burst = time::now();
        let hz = time::frequency();
        let mut prelude = Prelude::default();
        if !prelude.observe(burst, hz, 256) {
            return None;
        }
        streams.burst.store(burst, Release);
        s.sleep(2_000_000_000);
        let cut = gate.load(Acquire);
        if cut != deadline(burst, burst, hz)? {
            return None;
        }
        let mut next = time::now();
        let mut key = 0;
        let mut slow = false;
        while time::now() < cut {
            let now = time::now();
            if now < next {
                s.sleep(time::ticks_to_ns(next - now));
                continue;
            }
            next += hz / u64::from(PROBE_RATE);
            key += 1;
            let inject = !slow && now + hz / 10 >= cut;
            let request = if inject { u32::MAX } else { key };
            streams.roles[0].observe(now, gate);
            ring.point(gate, now, BEGIN, 0);
            ring.point(gate, time::now(), trace::P_N_RX, request);
            if inject {
                slow = true;
                let until = now + hz / 500;
                while time::now() < until {
                    core::hint::spin_loop();
                }
            }
            ring.point(gate, time::now(), trace::P_N_TX_SUBMIT, request);
            ring.point(gate, time::now(), END, 1 | (1 << 15));
        }
        s.sleep(500_000_000);
        return slow.then_some(());
    }
    loop {
        s.sleep(2_000_000);
        // The workload uses the planned end even when the control
        // deliberately closes the producer gate early.
        // SAFETY: the gate mapping spans a full page.
        let cut = unsafe { &*((GATE + 8) as *const AtomicU64) }.load(Acquire);
        if cut == 0 || cut == u64::MAX {
            continue;
        }
        let now = time::now();
        streams.roles[0].observe(now, gate);
        ring.point(gate, now, BEGIN, 1);
        s.sleep(1_000_000);
        if time::now() + time::ns_to_ticks(25_000_000) >= cut {
            ring.point(gate, time::now(), END, 0x1234);
            ring.point(gate, time::now(), BEGIN, 0);
            // Keep the producer alive for the reader's post-cut lookup.
            s.sleep(500_000_000);
            ring.point(gate, time::now(), END, 0);
            return Some(());
        }
        ring.point(gate, time::now(), END, 2);
    }
}

pub(super) fn run() -> Option<()> {
    let mut start = rt::startup().ok()?;
    rt::console::set(start.take::<Resource>("console").ok()?);
    let log = start.take::<Resource>("log").ok();
    let sleeper = Sleeper::new()?;
    #[cfg(feature = "flight-spinner")]
    if proto_init::ServiceArgs::read(start.args()).ok()?.period_ns != 0 {
        let service = sys::channel_create(59).ok()?;
        let _registered = rt::service::register(&start.parent, &service).ok()?;
        loop {
            sys::send(
                &start.parent,
                &proto_init::Method::Heartbeat.header().bytes(),
            )
            .ok()?;
            sleeper.sleep(100_000_000);
        }
    }
    for (name, at, len, write) in [
        ("tl-ring", AT, BYTES, log.is_none()),
        ("tl-gate", GATE, 4096, log.is_some()),
    ] {
        let mem = start.take::<Memory>(name).ok()?;
        let access = if write {
            abi::Access::ReadWrite
        } else {
            abi::Access::Read
        };
        sys::mem_map(&start.process, &mem, 0, len, at, access).ok()?;
    }
    // SAFETY: both aligned atomic objects are mapped through process exit.
    let (streams, gate) = unsafe { (&*(AT as *const Streams), &*(GATE as *const AtomicU64)) };
    let Some(log) = log else {
        return workload(&sleeper, streams, gate);
    };
    if cfg!(feature = "flight") {
        // A designated probe reader already has KSTATS and gate authority.
        #[cfg(feature = "flight-request")]
        {
            gate.store(u64::MAX, Release);
            // SAFETY: same probe-only end marker as the deadline test.
            unsafe { &*((GATE + 8) as *const AtomicU64) }
                .store(time::now() + time::frequency(), Release);
            sleeper.sleep(150_000_000);
            let cut = time::now() + time::ns_to_ticks(50_000_000);
            sys::stamps_deadline(&log, cut).ok()?;
            gate.store(cut, Release);
        }
        let cut = loop {
            let cut = gate.load(Acquire);
            if cut != u64::MAX && cut != 0 {
                break cut;
            }
            sleeper.sleep(50_000_000);
        };
        while time::now() <= cut {
            sleeper.sleep(1_000_000);
        }
        // SAFETY: the sole capture thread owns the two static buffers.
        let work = unsafe { &mut *BUFFERS.0.get() };
        let arm = cut.saturating_sub(time::ns_to_ticks(3_000_000_000));
        let epoch = streams.epoch.load(Acquire);
        let result = capture(&log, &start.parent, streams, arm, cut, &mut work.bytes);
        sys::stamps_deadline(&log, u64::MAX).ok()?;
        gate.store(u64::MAX, Release);
        let n = result.or_else(|| {
            rt::println!("flight: unstable snapshot");
            None
        })?;
        if streams.epoch.load(Acquire) != epoch {
            return None;
        }
        if !cfg!(feature = "break-flight-empty") {
            let z = pcfold::gzip_stored(&work.bytes[..n], &mut work.gzip)?;
            emit(&sleeper, &work.gzip[..z]);
        }
        rt::println!("flight done");
        return Some(());
    }
    gate.store(u64::MAX, Release);
    while streams.epoch.load(Acquire) == 0
        || ((!cfg!(feature = "check") || cfg!(feature = "tail-probe"))
            && streams.burst.load(Acquire) == 0)
    {
        sleeper.sleep(100_000_000);
    }
    let epoch = streams.epoch.load(Acquire);
    let arm = time::now();
    let cut = if cfg!(feature = "check") && !cfg!(feature = "tail-probe") {
        arm.checked_add(time::ns_to_ticks(250_000_000))?
    } else {
        let Some(cut) = deadline(streams.burst.load(Acquire), arm, time::frequency()) else {
            rt::println!("timeline: missed pre-ceiling arming interval");
            return None;
        };
        cut
    };
    sys::stamps_deadline(&log, cut).ok()?;
    let early = if cfg!(feature = "break-timeline-tail") {
        time::ns_to_ticks(60_000_000)
    } else {
        0
    };
    gate.store(cut - early, Release);
    if cfg!(feature = "check") {
        // SAFETY: the controller owns the writable gate page.
        unsafe { &*((GATE + 8) as *const AtomicU64) }.store(cut, Release);
    }
    sleeper.sleep(time::ticks_to_ns(cut - arm) + 100_000_000);
    // SAFETY: only this thread writes either buffer.
    let work = unsafe { &mut *BUFFERS.0.get() };
    let result = (time::now() >= cut)
        .then(|| capture(&log, &start.parent, streams, arm, cut, &mut work.bytes));
    sys::stamps_deadline(&log, u64::MAX).ok()?;
    gate.store(u64::MAX, Release);
    let n = result??;
    if cfg!(feature = "check") {
        let mut batch = [[0; 2]; abi::STAMPS_BATCH];
        let before = sys::stamps_read(&log, 0, 0, false, &mut batch).ok()?.head;
        sleeper.sleep(10_000_000);
        if sys::stamps_read(&log, 0, 0, false, &mut batch).ok()?.head <= before {
            return None;
        }
    }
    if streams.epoch.load(Acquire) != epoch {
        return None;
    }
    let z = pcfold::gzip_stored(&work.bytes[..n], &mut work.gzip)?;
    for i in 0..if cfg!(feature = "check") { 1 } else { COPIES } {
        if i > 0 {
            sleeper.sleep(COPY_GAP_NS);
        }
        emit(&sleeper, &work.gzip[..z]);
    }
    rt::println!("timeline done");
    Some(())
}
