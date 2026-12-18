// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The cost of one cached page read on the host, stage by stage (`cargo test --release -p datafs
//! tests_cost -- --ignored --nocapture`). The test asserts nothing about time; it prints the mean of
//! each stage of the serve path of PREAD_INTO over a cell, the call the layer makes for a `pread` of
//! a page of an open file.

use crate::fs::{Open, Whence};
use crate::server::{CANDIDATES_MAX, Candidate, Cell, part_of};
use crate::tests_perm::{OWNER, Rig};
use crate::tests_window::{cells, head, pattern, volume};
use proto_data as p;
use proto_data::Method;
use proto_wire::Writer;
use std::hint::black_box;
use std::time::Instant;
use std::vec;

const N: u32 = 200_000;

fn mean_ns(mut f: impl FnMut()) -> f64 {
    for _ in 0..2000 {
        f();
    }
    let t = Instant::now();
    for _ in 0..N {
        f();
    }
    t.elapsed().as_nanos() as f64 / f64::from(N)
}

fn page(rig: &mut Rig, size: usize) -> u32 {
    let h = rig
        .open(OWNER, b"/d/f", p::READ | p::WRITE | p::CREATE, 0o644)
        .unwrap();
    for chunk in pattern(0, size).chunks(1000) {
        rig.write(OWNER, h, chunk).unwrap();
    }
    rig.close(OWNER, h);
    rig.open(OWNER, b"/d/f", p::READ, 0).unwrap()
}

fn run(size: usize, count: usize) {
    let mut rig = volume();
    rig.window(OWNER);
    let mut c = cells();
    let h = page(&mut rig, size);
    let part = head(h, count, 0, 0, 0);
    let mut w = Writer::new();
    p::pread_into(&part, &mut w).unwrap();
    let request = w.as_bytes().to_vec();
    // Warm: the first read loads the blocks into the data cache.
    let r = rig
        .part(OWNER, Method::PreadInto, part, &[], &mut c)
        .unwrap();
    assert_eq!(r.count as usize, count.min(size));
    let before = rig.fs.cache_stats();
    rig.part(OWNER, Method::PreadInto, part, &[], &mut c)
        .unwrap();
    let after = rig.fs.cache_stats();
    println!(
        "file {size} bytes, read {count}: per read dev_read calls {} (meta hits {}, data hits {}, device {})",
        after.calls - before.calls,
        after.meta_hits - before.meta_hits,
        after.data_hits - before.data_hits,
        after.device_reads().wrapping_sub(before.device_reads())
    );

    let encode = mean_ns(|| {
        let mut w = Writer::new();
        p::pread_into(black_box(&part), &mut w).unwrap();
        black_box(&w);
    });
    let parse = mean_ns(|| {
        black_box(part_of(black_box(&request)));
    });
    // What the worker does before a job: the sweep, the tails, the pick (one job queued).
    let cand = [Candidate {
        id: 0,
        ticket: 1,
        owner: OWNER,
        queued_at: 0,
        request: &request,
    }];
    let _ = CANDIDATES_MAX;
    let pre = mean_ns(|| {
        rig.server.set_mono(1);
        rig.server.leases_sweep(&mut rig.fs, &cand);
        rig.server.tails_start(&mut rig.fs, &cand);
        black_box(rig.server.pick(&cand));
    });
    let short = mean_ns(|| {
        black_box(rig.server.selection_trivial());
    });
    let sweep = mean_ns(|| {
        rig.server.leases_sweep(&mut rig.fs, &cand);
    });
    let tails = mean_ns(|| {
        rig.server.tails_start(&mut rig.fs, &cand);
    });
    let pick = mean_ns(|| {
        black_box(rig.server.pick(&cand));
    });
    let whole = mean_ns(|| {
        let reply = rig.server.handle_with(
            &mut rig.fs,
            OWNER,
            0,
            &request,
            Cell::Sink(&mut c[0][..count]),
        );
        black_box(reply.as_bytes());
    });
    let reply = rig.server.handle_with(
        &mut rig.fs,
        OWNER,
        0,
        &request,
        Cell::Sink(&mut c[0][..count]),
    );
    let bytes = reply.as_bytes().to_vec();
    let decode = mean_ns(|| {
        let r = p::reply(black_box(&bytes)).unwrap();
        black_box(p::read_part_reply(r, false).unwrap());
    });
    // The routing inside handle_with with the work of the file taken out: a read of 0 bytes.
    let zero = head(h, 0, 0, 0, 0);
    let mut w0 = Writer::new();
    p::pread_into(&zero, &mut w0).unwrap();
    let request0 = w0.as_bytes().to_vec();
    let none = mean_ns(|| {
        let reply = rig
            .server
            .handle_with(&mut rig.fs, OWNER, 0, &request0, Cell::Sink(&mut []));
        black_box(reply.as_bytes());
    });
    // littlefs alone: the descriptor of its own, seek to 0 and read, as `place` and `read_into` do.
    let f = rig.fs.open(b"/d/f", Open::READ).unwrap();
    let mut buf = vec![0u8; count];
    let seek_read = mean_ns(|| {
        rig.fs.seek(f, 0, Whence::Set).unwrap();
        black_box(rig.fs.read(f, &mut buf).unwrap());
    });
    let seek_only = mean_ns(|| {
        rig.fs.seek(f, 0, Whence::Set).unwrap();
    });
    // Read from the position it is at, then back with a seek that does not move the position (the
    // position after a whole read is at the end of the file: a seek to the same place).
    let read_at_end = mean_ns(|| {
        black_box(rig.fs.read(f, &mut buf).unwrap());
    });
    rig.fs.set_data_cache(false);
    let seek_read_off = mean_ns(|| {
        rig.fs.seek(f, 0, Whence::Set).unwrap();
        black_box(rig.fs.read(f, &mut buf).unwrap());
    });
    rig.fs.set_data_cache(true);
    let mut out = vec![0u8; count];
    let src = pattern(0, count);
    let copy = mean_ns(|| {
        out.copy_from_slice(black_box(&src));
        black_box(&out);
    });
    println!(
        "  encode request {encode:7.0} ns | part_of {parse:7.0} | pre-job (sweep+tails+pick) {pre:7.0} (sweep {sweep:.0}, tails {tails:.0}, pick {pick:.0}) | short path {short:.0}"
    );
    println!(
        "  handle_with total {whole:7.0} | same, read of 0 bytes {none:7.0} | decode reply {decode:7.0}"
    );
    println!(
        "  littlefs seek+read {seek_read:7.0} | seek only {seek_only:7.0} | read at end {read_at_end:7.0} | seek+read, data cache off {seek_read_off:7.0} | memcpy {copy:7.0}"
    );
}

/// The mean time of `f` when `sweep` bytes of memory are written between two calls, so that the caches
/// hold none of what `f` touched (the datafs worker runs between the nginx worker and the network
/// stack on one CPU).
fn cold_ns(sweep: usize, rounds: u32, mut f: impl FnMut()) -> f64 {
    let mut big = vec![0u8; sweep];
    let mut total = std::time::Duration::ZERO;
    for round in 0..rounds {
        let mut at = 0;
        while at < big.len() {
            big[at] = big[at].wrapping_add(round as u8 + 1);
            at += 64;
        }
        black_box(&big);
        let t = Instant::now();
        f();
        total += t.elapsed();
    }
    total.as_nanos() as f64 / f64::from(rounds)
}

#[test]
#[ignore]
fn cost_of_a_cached_page_read_when_cold() {
    let mut rig = volume();
    rig.window(OWNER);
    let mut c = cells();
    let h = page(&mut rig, 4380);
    let part = head(h, 4380, 0, 0, 0);
    let mut w = Writer::new();
    p::pread_into(&part, &mut w).unwrap();
    let request = w.as_bytes().to_vec();
    rig.part(OWNER, Method::PreadInto, part, &[], &mut c)
        .unwrap();
    let cand = [Candidate {
        id: 0,
        ticket: 1,
        owner: OWNER,
        queued_at: 0,
        request: &request,
    }];
    for (name, sweep) in [
        ("hot", 0usize),
        ("256 KiB written between", 256 << 10),
        ("16 MiB", 16 << 20),
        ("256 MiB", 256 << 20),
    ] {
        let rounds = if sweep >= 16 << 20 { 400 } else { 20_000 };
        let whole = cold_ns(sweep, rounds, || {
            let reply = rig.server.handle_with(
                &mut rig.fs,
                OWNER,
                0,
                &request,
                Cell::Sink(&mut c[0][..4380]),
            );
            black_box(reply.as_bytes());
        });
        let pre = cold_ns(sweep, rounds, || {
            rig.server.set_mono(1);
            rig.server.leases_sweep(&mut rig.fs, &cand);
            rig.server.tails_start(&mut rig.fs, &cand);
            black_box(rig.server.pick(&cand));
        });
        println!("cold {name:26}: handle_with {whole:8.0} ns, pre-job {pre:8.0} ns");
    }
}

#[test]
#[ignore]
fn cost_of_a_cached_page_read() {
    run(4380, 4380);
    run(4096, 4096);
    run(2000, 2000);
    run(65_536, 4380);
}
