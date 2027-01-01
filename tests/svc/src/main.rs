// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The test services of init's test table (spec 15.2): one program, the
//! file `svc` of the image of that table, whose role the first byte of the
//! own arguments of its record names (proto_init::ServiceArgs, and the
//! table `table-test` of services/init): `e` a service that answers ECHO,
//! LABEL, ARGS, GATE and OPEN (echo.rs), `d` a service with a window and
//! a binding (device.rs), `x` a service that faults right after its start
//! (`crash`), `s` a service that hangs on HANG (silent.rs), `k` a service
//! that keeps init's STATS from a kill (sink.rs), `l` a service of long
//! operations under the console's protocol (long.rs, rtbench 2), `m` a
//! service that never registers (`mute`), `c` the client that runs the
//! tests of init as a service manager (checker.rs), `t` a POSIX process
//! that gives the clock peer its session with the process service and
//! ends (`sender`), `b` a service with two budgets, one that runs out in
//! every period and one that never does (burner.rs, init's journal of
//! overruns), `q` a service that ignores init's stop notice and `p` the
//! stand-in of the power button's service, which asks init to stop the
//! system (stopper.rs, the table `table-shutdown`), `w` the same after the file written by `W` to
//! `/data`, which keeps its session open (the table `table-stop-handlers`), `L`, `E`, `K`, `G`, `H` and `D` the
//! services and the client of the probe `late-connect` (late.rs), `N`, `S` and `M` those of the probe
//! `never-policy` (policy.rs), `I`, `O` and `R` the services and the client of the probe
//! `watch-slow` (late.rs), `a` the client that prints the Ethernet address init gave it (the
//! table `table-mac`), `F` the client of the probe `ping-flood` (flood.rs), `V` the victim of the probe `user-flood`
//! (victim.rs), `Z` its witness. A service registers
//! its channel with init (rt::service::register) and serves it with its
//! heartbeat (rt::service::run). The program ends with the code of its
//! role, or FAILED when its start data did not come.

#![no_std]
#![no_main]

mod burner;
mod checker;
mod device;
mod echo;
mod flood;
mod late;
mod long;
mod policy;
mod silent;
mod sink;
mod stopper;
mod victim;

use abi::{Error, MESSAGE_MAX};
use proto_init::{Method, SERVICE_ARGS_FIXED, ServiceArgs};
use proto_wire::{Reader, Status};
use rt::handle::Channel;
use rt::service::{self, Config, Heartbeat, Service};
use rt::startup::Startup;
use rt::wait::Waiter;
use rt::{Handle, sys, time};

rt::entry!(main);

/// The roles, by the first byte of the own arguments.
const ECHO: u8 = b'e';
const DEVICE: u8 = b'd';
const CRASH: u8 = b'x';
const SILENT: u8 = b's';
const SINK: u8 = b'k';
const LONG: u8 = b'l';
const MUTE: u8 = b'm';
const CHECKER: u8 = b'c';
const SENDER: u8 = b't';
const BURNER: u8 = b'b';
const QUIET: u8 = b'q';
const POWER: u8 = b'p';
const POWER_DATA: u8 = b'w';
const POWER_ALONE: u8 = b'y';
const WRITER: u8 = b'W';
const LATE: u8 = b'L';
const EARLY_CONNECT: u8 = b'E';
const EARLY_WORK: u8 = b'K';
const WINDOW: u8 = b'D';
const GHOST: u8 = b'G';
const HOLD: u8 = b'H';
const IDLE: u8 = b'I';
const OVER_WINDOW: u8 = b'O';
const RUNAWAY: u8 = b'R';
const NAPPER: u8 = b'N';
const STUCK: u8 = b'S';
const MORTAL: u8 = b'M';
const ADDRESS: u8 = b'a';
const FLOOD: u8 = b'F';
const VICTIM: u8 = b'V';
const WITNESS: u8 = b'Z';

/// The code of a role that could not do its part.
const FAILED: u64 = 1;
/// The code of `mute` when init took a HEARTBEAT before its REGISTER.
const BEAT_TAKEN: u64 = 2;

/// The version of the protocol of the test services.
const VERSION: u16 = 1;

/// The methods of the test services. ECHO: the bytes of the request after
/// its header come back after the status. LABEL: the status, 4 zero bytes
/// and the label of the caller's session. ARGS: the status, 4 zero bytes
/// and the start arguments of the service. REPORT, of `device`: what its
/// REGISTER brought (device::Report). GATE, of an echo: the status once
/// OPEN came to that echo; OPEN: the status. HELLO, of `sink`: marks the
/// session; SEEN, of `sink`: the STATS it kept. HANG, of `silent`: raises
/// the service to its ceiling and spins, and never replies.
mod method {
    pub const ECHO: u16 = 1;
    pub const LABEL: u16 = 2;
    pub const ARGS: u16 = 3;
    pub const REPORT: u16 = 4;
    pub const GATE: u16 = 5;
    pub const OPEN: u16 = 6;
    pub const HELLO: u16 = 7;
    pub const SEEN: u16 = 8;
    pub const HANG: u16 = 9;
}

/// The sessions of a test service.
const SESSIONS: usize = 8;
/// The sessions of the service of long operations: the benchmark's, and
/// the clones its children (S12, a group of 32) start with.
const LONG_SESSIONS: usize = 48;

fn main(_: u64) -> u64 {
    let Ok(s) = rt::startup() else {
        return FAILED;
    };
    match s.args().get(SERVICE_ARGS_FIXED) {
        Some(&ECHO) => echo::run(s),
        Some(&DEVICE) => device::run(s),
        Some(&CRASH) => crash(),
        Some(&SILENT) => silent::run(s),
        Some(&SINK) => sink::run(s),
        Some(&LONG) => long::run(s),
        Some(&MUTE) => mute(&s),
        Some(&CHECKER) => checker::run(s),
        Some(&SENDER) => sender(s),
        Some(&BURNER) => burner::run(s),
        Some(&QUIET) => stopper::quiet(s),
        Some(&POWER) => stopper::power(s),
        Some(&POWER_DATA) => stopper::power_data(s),
        Some(&POWER_ALONE) => stopper::power_alone(s),
        Some(&WRITER) => stopper::writer(s),
        Some(&LATE) => late::late(s),
        Some(&EARLY_CONNECT) => late::early_connect(s),
        Some(&EARLY_WORK) => late::early_work(s),
        Some(&WINDOW) => late::window(s),
        Some(&FLOOD) => flood::run(s),
        Some(&VICTIM) => victim::run(s),
        Some(&WITNESS) => victim::witness(s),
        Some(&GHOST) => late::ghost(s),
        Some(&HOLD) => late::hold(s),
        Some(&IDLE) => late::idle(s),
        Some(&OVER_WINDOW) => late::slow_window(s),
        Some(&RUNAWAY) => late::runaway(s),
        Some(&NAPPER) => policy::napper(s),
        Some(&STUCK) => policy::sleeper(s, "stuck"),
        Some(&MORTAL) => policy::sleeper(s, "mortal"),
        Some(&ADDRESS) => address(s),
        _ => FAILED,
    }
}

/// The role `address`: prints the Ethernet address that init appended to its arguments after
/// the role byte (the table `table-mac`, `cargo xtask device-tree`), and ends with 0, or FAILED.
fn address(mut s: Startup) -> u64 {
    if let Ok(console) = s.take::<rt::handle::Resource>("console") {
        rt::console::set(console);
    }
    let Some(&[a, b, c, d, e, f]) = s.args().get(SERVICE_ARGS_FIXED + 1..) else {
        return FAILED;
    };
    rt::println!("mac-probe: the address is {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}");
    0
}

/// The role `sender`: a POSIX process without root, which finds the clock
/// refuses it SET and says so, then gives its session with the process
/// service, the one copy it has, to the clock peer (its method 10) and
/// ends with 0, or FAILED. The peer still holds the session when
/// the process ended (tests/posix-threads, credentials.rs).
fn sender(mut s: Startup) -> u64 {
    let Ok(session) = s.take::<Channel>("posix") else {
        return FAILED;
    };
    // A process without root may not set the clock, from its first SET on.
    if let Ok(console) = s.take::<rt::handle::Resource>("console") {
        rt::console::set(console);
    }
    if let (Ok(identity), Ok(clock)) = (
        s.take::<Channel>("posix-id"),
        posix_clock::Client::connect(&s.parent),
    ) {
        let time = posix_time::Time {
            seconds: 1_800_000_000,
            nanos: 0,
        };
        if clock.set(time, Some(&identity)) == Err(Status::from_code(proto_clock::PERMISSION)) {
            rt::println!("posix-sender: nobody may not set the clock");
        }
    }
    let Ok(peer) = service::connect(&s.parent, "clock-peer") else {
        return FAILED;
    };
    let keep = proto_wire::Header {
        version: proto_clock::VERSION,
        method: 10,
    }
    .bytes();
    let mut buffer = [0; MESSAGE_MAX];
    match sys::send_handles(&peer, &keep, [session.erase()]) {
        Ok(reply) if reply.bytes(&mut buffer) == proto_wire::reply(Status::Ok) => 0,
        _ => FAILED,
    }
}

/// The role `mute`: a service that never registers and never ends, so
/// init's watchdog from its start restarts it until it is broken (spec
/// 13.4). It sends HEARTBEAT every period of its arguments, which init
/// refuses with BAD_STATE before REGISTER; any other status ends it with
/// BEAT_TAKEN.
fn mute(s: &Startup) -> u64 {
    let period_ns = ServiceArgs::read(s.args()).map_or(0, |a| a.period_ns);
    let Ok(channel) = sys::channel_create(base(s)) else {
        return FAILED;
    };
    let Ok(waiter) = Waiter::new(&channel, 0, base(s)) else {
        return FAILED;
    };
    let beat = Method::Heartbeat.header().bytes();
    let refused = Status::Kernel(Error::BadState).code();
    let mut at = time::ticks_to_ns(time::now());
    loop {
        let got = sys::send(&s.parent, &beat).map(|reply| {
            let mut buffer = [0; MESSAGE_MAX];
            Reader::new(reply.bytes(&mut buffer)).u32()
        });
        if got != Ok(Ok(refused)) {
            return BEAT_TAKEN;
        }
        at += period_ns;
        let _ = waiter.receive_until(&channel, at);
    }
}

/// The role `crash`: a load from page 0, which nothing maps, ends the
/// program with a fault before it registers (spec 7.9).
fn crash() -> u64 {
    // SAFETY: the load is the fault the role exists for.
    unsafe {
        core::arch::asm!(
            "ldr {t}, [{a}]",
            t = out(reg) _,
            a = in(reg) 0_usize,
            options(nostack, readonly),
        )
    };
    FAILED
}

/// The base priority of the program's first thread.
fn base(s: &Startup) -> u8 {
    sys::thread_info(&s.thread).map_or(1, |info| info.base)
}

/// Serves `channel` with `service` in this thread, with the heartbeat to
/// init at the period of the service's arguments (spec 13.4); returns
/// only when the loop failed, with FAILED.
fn serve<S: Service<1>>(s: &Startup, channel: &Handle<Channel>, service: &mut S) -> u64 {
    serve_with::<S, SESSIONS>(s, channel, service)
}

/// `serve` with `N` sessions.
fn serve_with<S: Service<1>, const N: usize>(
    s: &Startup,
    channel: &Handle<Channel>,
    service: &mut S,
) -> u64 {
    let period_ns = ServiceArgs::read(s.args()).map_or(0, |a| a.period_ns);
    let heartbeat = Heartbeat {
        to: &s.parent,
        period_ns,
        priority: base(s),
    };
    let config = Config {
        issued: 0,
        heartbeat: Some(heartbeat),
    };
    let _ = service::run::<S, N, 1>(channel, service, config);
    FAILED
}
