// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `traced`: live OpenTelemetry export of the kernel's time stamps (#952). A POSIX program that
//! init starts in an image built with the kernel feature `stamps` and the record's `trace`
//! resource. It does nothing until `/etc/otel.conf` names a collector (`collector HOST:PORT`):
//! then it reads the rings of the kernel every 10 ms under a budget of 100 us, builds spans of
//! the IPC calls and posts them as OTLP/HTTP protobuf over a plain TCP connection. What it
//! decides is in the library (`cargo test -p traced`); this part makes the calls.

#![no_std]
#![no_main]

extern crate alloc;

mod sys;
#[cfg(feature = "snapshots")]
mod workers;

use core::ffi::{c_char, c_int};
use traced::clock::Anchored;
use traced::config::{self, Config};
use traced::live::Live;
use traced::reader::Rings;

#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

#[global_allocator]
static ALLOCATOR: sys::Malloc = sys::Malloc;

const CONFIG: &core::ffi::CStr = c"/etc/otel.conf";
/// The pause between passes, and the rings' reads of a pass for each CPU: 60 records each.
const PERIOD_MS: u64 = 10;
const BATCHES: usize = 4;
/// How often the realtime clock is read again, and the counters are told.
const ANCHOR_MS: u64 = 1000;
const REPORT_MS: u64 = 5000;

/// What the file says now, for the line the program tells once for each state.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    NoFile,
    NotText,
    Wrong(usize),
    NoCollector,
}

/// Nothing is read and nothing is sent until the file names a collector. The program looks again
/// every two seconds, so an operator who writes the file starts the export without a reboot, and
/// it says what it found once for each state.
fn wait_for_config() -> Config {
    let mut told: Option<State> = None;
    loop {
        let state = match sys::read_file(CONFIG, config::MAX_FILE) {
            None => State::NoFile,
            Some(bytes) => match core::str::from_utf8(&bytes).map(config::parse) {
                Ok(Ok(c)) if c.collector.is_some() => return c,
                Ok(Ok(_)) => State::NoCollector,
                Ok(Err(config::Error(line))) => State::Wrong(line),
                Err(_) => State::NotText,
            },
        };
        if told != Some(state) {
            told = Some(state);
            match state {
                State::NoFile => rt::println!("traced: no /etc/otel.conf, nothing is sent"),
                State::NotText => {
                    rt::println!("traced: /etc/otel.conf is not text, nothing is sent")
                }
                State::Wrong(line) => {
                    rt::println!("traced: /etc/otel.conf line {line} is wrong, nothing is sent")
                }
                State::NoCollector => {
                    rt::println!("traced: no collector in /etc/otel.conf, nothing is sent")
                }
            }
        }
        sys::pause_ms(2000);
    }
}

/// The program that reads nothing and sends nothing waits for good.
fn idle() -> ! {
    loop {
        sys::pause_ms(3_600_000);
    }
}

fn ticks_ms(ticks: u64) -> u64 {
    (u128::from(ticks) * 1000 / u128::from(rt::time::frequency().max(1))) as u64
}

fn anchor(live: &mut Live) -> Anchored {
    let before = rt::time::now();
    let unix = sys::realtime_ns();
    let after = rt::time::now();
    match unix {
        Some(ns) => live.anchor(before, ns, after),
        None => live.anchor(before, 0, after),
    }
}

/// Puts the program under its budget before it does anything else: the wait for the file, the
/// opening of the rings and every pass run under it. Without the budget (none given, or the bind
/// refused) the program would run unbudgeted at level 2, which the contract of the level forbids,
/// so it says so once and goes idle.
fn bind_budget() -> rt::Handle<rt::handle::Budget> {
    let result = match (
        posix_crt::take_serve_budget(),
        rt::sys::self_thread_shared(),
    ) {
        (Some(budget), Ok(thread)) => rt::sys::thread_bind_budget(&thread, &budget)
            .map(|_| budget)
            .map_err(|e| alloc::format!("the budget is refused: {e:?}")),
        _ => Err(alloc::string::String::from("has no budget")),
    };
    match traced::budget::decide(result.is_ok()) {
        traced::budget::Run::Go => {
            rt::println!("traced: runs under its budget");
            result.unwrap_or_else(|_| idle())
        }
        traced::budget::Run::Idle => {
            let why = result.err().unwrap_or_default();
            rt::println!("traced: {why}, nothing is read and nothing is sent");
            idle()
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn main(_: isize, _: *mut *mut c_char, _: *mut *mut c_char) -> c_int {
    let budget = bind_budget();
    let config = if cfg!(feature = "break-ignore-config") {
        // The deliberate break: the program sends to 10.0.2.2:4318, file or none.
        Config {
            collector: Some(config::Collector {
                address: [10, 0, 2, 2],
                port: 4318,
            }),
            ..Config::default()
        }
    } else {
        wait_for_config()
    };
    let Some(collector) = config.collector else {
        idle()
    };
    let Some(resource) = posix_crt::take_trace() else {
        rt::println!("traced: no kernel counters in this image, nothing is sent");
        idle()
    };
    let Some(mut rings) = sys::KernelRings::open(resource) else {
        rt::println!("traced: the kernel has no time stamps, nothing is sent");
        idle()
    };
    let mut directory = rings.directory();
    #[cfg(feature = "worker-probe")]
    if workers::probe().is_none() {
        rt::println!("traced: worker slot check failed");
        idle()
    }
    let hz = rt::time::frequency();
    let start = rt::time::now();
    let seed = start ^ sys::realtime_ns().unwrap_or(0).rotate_left(21);
    let Some(mut live) = Live::new(&config, hz, rings.cpus(), seed) else {
        idle()
    };
    let mut wire = sys::Tcp::new(collector);
    rt::println!(
        "traced: sending to {} as {}, one call in {}",
        collector.host(),
        config.service,
        config.sample
    );
    anchor(&mut live);
    #[cfg(feature = "live-ring")]
    let mut cursors = [0; 2];
    let (mut anchored_ms, mut reported_ms, mut told) = (0u64, 0u64, 0u64);
    let mut measured_ms = 0;
    #[cfg(feature = "snapshots")]
    let mut workers = workers::Workers::default();
    #[cfg(feature = "break-stale-metrics")]
    let mut stale = None;
    loop {
        let now = rt::time::now();
        let now_ms = ticks_ms(now.wrapping_sub(start));
        if now_ms - anchored_ms >= ANCHOR_MS {
            anchored_ms = now_ms;
            anchor(&mut live);
        }
        #[cfg(feature = "live-ring")]
        {
            // SAFETY: init maps the live page read-only before process startup.
            let page = unsafe { &*(trace::live::AT as *const trace::live::Page) };
            live.observe(page, &mut cursors);
            if live.passes == 0 {
                rt::println!("traced: live cursors {cursors:?}");
            }
        }
        if let Some(seconds) = config.metrics_seconds
            && now_ms - measured_ms >= u64::from(seconds) * 1000
        {
            measured_ms = now_ms;
            if let Ok(info) = rt::sys::budget_info(&budget) {
                let overruns = info.overruns;
                #[cfg(feature = "break-stale-metrics")]
                let overruns = *stale.get_or_insert(overruns);
                live.metrics(now, now_ms, overruns);
                #[cfg(feature = "snapshots")]
                {
                    // SAFETY: init checks the permanent read-only mapping before adoption.
                    let page = unsafe { &*(trace::snapshot::INIT as *const trace::snapshot::Page) };
                    live.snapshots(page, now, now_ms, &mut directory);
                    workers.visit(|slot, group, sample| {
                        live.worker(slot, group, sample, now, now_ms, &mut directory)
                    });
                }
                #[cfg(feature = "metrics-probe")]
                {
                    let until = rt::time::now() + rt::time::ns_to_ticks(1_000_000);
                    while rt::time::now() < until {
                        core::hint::spin_loop();
                    }
                }
            }
        }
        live.pass(now, now_ms, BATCHES, &mut rings, &mut directory, &mut wire);
        if now_ms - reported_ms >= REPORT_MS {
            reported_ms = now_ms;
            let total = live.spans() + live.read() + live.dropped();
            if total != told {
                told = total;
                rt::println!("{}", live.line());
            }
        }
        sys::pause_ms(PERIOD_MS);
    }
}
