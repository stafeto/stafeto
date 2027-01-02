// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of `radio-power` for the board (`cargo xtask pi5 --radio-board`), which
//! `cargo xtask radio-power board` runs on QEMU too. The record `bthci` drives it; the record
//! `wlan` is an agent that raises and closes its line when told. The service is built with its
//! feature `probe`: it writes nothing until START, and WORDS shows its words and the times of
//! the lines. Each step prints the words and compares them with what the step must leave; the
//! first difference ends the probe, and the end of its sessions lowers the lines.

use proto_radio::{BUSY, NAME, RAISE, START, VERSION, WORDS, WORDS_COUNT};
use proto_wire::{Header, Reader, Status, Writer};
use rt::handle::{Channel, Outgoing};
use rt::service::{Answer, Config, Heartbeat, Request, Service, Session};
use rt::{Handle, sys, time};

const AGENT_VERSION: u16 = 1;
const AGENT_RAISE: u16 = 1;
const AGENT_CLOSE: u16 = 2;

const WL: u32 = 1 << 28;
const BT: u32 = 1 << 29;
const BOTH: u32 = WL | BT;
const READY_NS: u64 = 150_000_000;
const LOW_NS: u64 = 10_000_000;
/// The time a step is given to come about.
const STEP_NS: u64 = 2_000_000_000;

/// Mux 0x108, mux 0x10c, pulls 0x114, pulls 0x118, data, directions.
type Words = [u32; WORDS_COUNT];
const DATA: usize = 4;

const BEFORE: Words = [0, 0, 0x1555_5655, 0x0aaa_a595, 0x0050_0002, 0xffff_ffff];
const STARTED: Words = [0x4444, 0, 0x1558_8655, 0x0aaa_a595, 0, 0xcfff_ffff];
/// After the first rise of `WL_ON`, and for the rest of the run.
const WIFI: Words = [
    0x1100_4444,
    0x1111,
    0x2858_8655,
    0x0aaa_a5aa,
    0,
    0xcfff_ffff,
];

struct Seen {
    words: Words,
    /// The last rise and the last fall of `WL_ON` and of `BT_ON`, in ns.
    times: [[u64; 2]; 2],
}

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

fn pause_ms(ms: u64) {
    let sleep = || {
        let channel = sys::channel_create(1)?;
        let timer = sys::timer_create(&channel, 1)?;
        sys::timer_set(&timer, now_ns() + ms * 1_000_000)?;
        sys::receive(&channel).map(drop)
    };
    if sleep().is_err() {
        rt::println!("radio-board: no sleep FAILED");
    }
}

/// The header of `method` and `word`, sent; the reply's status and the rest of it handed to
/// `read`.
fn ask<T>(
    to: &Handle<Channel>,
    method: u16,
    version: u16,
    word: Option<u32>,
    read: impl FnOnce(&mut Reader<'_>) -> Result<T, Status>,
) -> Option<(Status, Option<T>)> {
    let mut w = Writer::new();
    w.bytes(&Header::new(method, version).bytes()).ok()?;
    if let Some(word) = word {
        w.u32(word).ok()?;
    }
    let reply = sys::send(to, w.as_bytes()).ok()?;
    let mut buffer = [0; abi::MESSAGE_MAX];
    let mut r = Reader::new(reply.bytes(&mut buffer));
    let status = Status::from_code(r.u32().ok()?);
    let rest = (status == Status::Ok).then(|| read(&mut r).ok()).flatten();
    Some((status, rest))
}

fn session(parent: &Handle<Channel>, name: &str) -> Result<Handle<Channel>, &'static str> {
    let until = now_ns() + STEP_NS;
    loop {
        match rt::service::connect(parent, name) {
            Ok(s) => return Ok(s),
            Err(_) if now_ns() < until => pause_ms(20),
            Err(_) => return Err("no session"),
        }
    }
}

fn seen(observer: &Handle<Channel>) -> Result<Seen, &'static str> {
    let got = ask(observer, WORDS, VERSION, None, |r| {
        let mut words = [0; WORDS_COUNT];
        for word in &mut words {
            *word = r.u32()?;
        }
        let mut times = [[0; 2]; 2];
        for at in times.iter_mut().flatten() {
            *at = r.u64()?;
        }
        Ok(Seen { words, times })
    });
    match got {
        Some((Status::Ok, Some(seen))) => Ok(seen),
        _ => Err("no words"),
    }
}

fn print(step: &str, w: &Words) {
    rt::println!(
        "radio-board: {step}: mux08={:08x} mux0c={:08x} pull14={:08x}",
        w[0],
        w[1],
        w[2]
    );
    rt::println!(
        "radio-board: {step}: pull18={:08x} data={:08x} iodir={:08x}",
        w[3],
        w[4],
        w[5]
    );
}

/// `base` with the lines `bits` up.
fn with(base: Words, bits: u32) -> Words {
    let mut words = base;
    words[DATA] |= bits;
    words
}

/// The words compared whole, or the two lines of `Data` alone: other inputs of the bank change
/// by themselves.
fn differs(got: &Words, want: &Words, whole_data: bool) -> bool {
    (0..WORDS_COUNT).any(|i| {
        let mask = if i == DATA && !whole_data {
            BOTH
        } else {
            u32::MAX
        };
        got[i] & mask != want[i] & mask
    })
}

/// Reads the words until they are `want`, prints them and says whether they came about.
fn expect(observer: &Handle<Channel>, step: &str, want: Words) -> Result<Seen, &'static str> {
    let until = now_ns() + STEP_NS;
    loop {
        let got = seen(observer)?;
        let differs = differs(&got.words, &want, false);
        if differs && now_ns() < until {
            pause_ms(5);
            continue;
        }
        print(step, &got.words);
        if differs {
            print("wanted", &want);
            return Err("the words differ");
        }
        return Ok(got);
    }
}

/// RAISE on a session of its own: the session and the time of the answer.
fn raise(parent: &Handle<Channel>) -> Result<(Handle<Channel>, u64), &'static str> {
    let until = now_ns() + STEP_NS;
    loop {
        let s = session(parent, NAME)?;
        match ask(&s, RAISE, VERSION, None, |_| Ok(())) {
            Some((Status::Ok, _)) => return Ok((s, now_ns())),
            // The end of the session before is not heard yet.
            Some((status, _)) if status == proto_radio::code(BUSY) && now_ns() < until => {
                pause_ms(1)
            }
            _ => return Err("no line"),
        }
    }
}

fn agent_raise(agent: &Handle<Channel>) -> Result<u64, &'static str> {
    match ask(agent, AGENT_RAISE, AGENT_VERSION, None, |r| r.u64()) {
        Some((Status::Ok, Some(at))) => Ok(at),
        _ => Err("the agent got no line"),
    }
}

fn agent_close(agent: &Handle<Channel>) -> Result<(), &'static str> {
    match ask(agent, AGENT_CLOSE, AGENT_VERSION, None, |_| Ok(())) {
        Some((Status::Ok, _)) => Ok(()),
        _ => Err("the agent did not close"),
    }
}

/// The times of the rise and of the answer of `line` (0 is `WL_ON`).
fn timed(seen: &Seen, line: usize, answered: u64) -> Result<(), &'static str> {
    let [rose, fell] = seen.times[line];
    rt::println!(
        "radio-board: line {line}: low {} us, answered {} us after the rise",
        rose.saturating_sub(fell) / 1_000,
        answered.saturating_sub(rose) / 1_000
    );
    if rose.saturating_sub(fell) < LOW_NS {
        return Err("a line was not low long enough");
    }
    if answered.saturating_sub(rose) < READY_NS {
        return Err("the answer came too soon");
    }
    Ok(())
}

fn steps(parent: &Handle<Channel>, agent: &Handle<Channel>) -> Result<(), &'static str> {
    let observer = session(parent, NAME)?;

    let before = seen(&observer)?;
    print("before", &before.words);
    if differs(&before.words, &BEFORE, true) {
        print("wanted", &BEFORE);
        return Err("the board is not as read before: nothing is written");
    }
    match ask(&observer, START, VERSION, None, |_| Ok(())) {
        Some((Status::Ok, _)) => {}
        _ => return Err("no start"),
    }
    expect(&observer, "started", STARTED)?;

    let at = agent_raise(agent)?;
    let up = expect(&observer, "wlan up", with(WIFI, WL))?;
    timed(&up, 0, at)?;
    // The row of a failure with `wlan` up (`cargo xtask radio-power board`).
    if cfg!(feature = "fail-wlan-up") {
        return Err("a failure on purpose");
    }
    agent_close(agent)?;
    expect(&observer, "wlan closed", WIFI)?;

    let (bt, at) = raise(parent)?;
    let up = expect(&observer, "bthci up", with(WIFI, BT))?;
    timed(&up, 1, at)?;
    drop(bt);
    expect(&observer, "bthci closed", WIFI)?;

    agent_raise(agent)?;
    let (bt, _) = raise(parent)?;
    expect(&observer, "both up", with(WIFI, BOTH))?;
    agent_close(agent)?;
    expect(&observer, "wlan closed, bthci stays", with(WIFI, BT))?;
    // At once: the line stays low its time all the same.
    let at = agent_raise(agent)?;
    let up = expect(&observer, "wlan again", with(WIFI, BOTH))?;
    timed(&up, 0, at)?;
    drop(bt);
    expect(&observer, "bthci closed, wlan stays", with(WIFI, WL))?;
    let (bt, at) = raise(parent)?;
    let up = expect(&observer, "bthci again", with(WIFI, BOTH))?;
    timed(&up, 1, at)?;

    rt::println!("radio-board: ending the service with both lines up");
    if ask(&bt, RAISE, VERSION, Some(u32::MAX), |_| Ok(())).is_some() {
        return Err("the service did not end");
    }
    drop(bt);
    drop(observer);
    // The next instance, before it writes anything.
    let observer = session(parent, NAME)?;
    let left = seen(&observer)?;
    print("restarted, before its first write", &left.words);
    if differs(&left.words, &with(WIFI, BOTH), false) {
        print("wanted", &with(WIFI, BOTH));
        return Err("the dead instance did not leave both lines up");
    }
    match ask(&observer, START, VERSION, None, |_| Ok(())) {
        Some((Status::Ok, _)) => {}
        _ => return Err("no second start"),
    }
    expect(&observer, "at the end", WIFI)?;
    Ok(())
}

/// The driver of the probe, of the record `bthci`.
pub fn drive(parent: &Handle<Channel>) -> u64 {
    let agent = match session(parent, "wlan") {
        Ok(agent) => agent,
        Err(why) => {
            rt::println!("radio-board: FAILED: {why}");
            return 1;
        }
    };
    match steps(parent, &agent) {
        Ok(()) => {
            rt::println!("radio-board: done, 0 differences");
            0
        }
        Err(why) => {
            rt::println!("radio-board: FAILED: {why}");
            after_failure(parent, &agent);
            1
        }
    }
}

/// The sessions of the driver are gone with its steps; the agent is told to close its own, and
/// the levels show that no line is left up.
fn after_failure(parent: &Handle<Channel>, agent: &Handle<Channel>) {
    if !cfg!(feature = "break-agent-kept") && agent_close(agent).is_err() {
        rt::println!("radio-board: the agent did not close");
    }
    let until = now_ns() + STEP_NS;
    let data = loop {
        let got = session(parent, NAME).and_then(|observer| seen(&observer));
        match got {
            Ok(got) if got.words[DATA] & BOTH != 0 && now_ns() < until => pause_ms(5),
            Ok(got) => break Some(got.words[DATA]),
            Err(_) => break None,
        }
    };
    match data {
        Some(data) if data & BOTH == 0 => {
            rt::println!("radio-board: after the failure: both lines low")
        }
        Some(data) => rt::println!("radio-board: after the failure: data={data:08x}"),
        None => rt::println!("radio-board: after the failure: no words"),
    }
    rt::println!("radio-board: ended after the failure");
}

struct Agent {
    parent: core::mem::ManuallyDrop<Handle<Channel>>,
    line: Option<Handle<Channel>>,
}

impl Service<0> for Agent {
    const VERSION: u16 = AGENT_VERSION;
    const METHODS: &'static [u16] = &[AGENT_RAISE, AGENT_CLOSE];
    type Data = ();

    fn request(&mut self, _: &mut Session<(), 0>, r: &mut Request<'_>) -> Answer {
        self.line = None;
        if r.method() == AGENT_CLOSE {
            return Answer::Status(Status::Ok);
        }
        let Ok((line, at)) = raise(&self.parent) else {
            return Answer::Status(proto_radio::code(BUSY));
        };
        self.line = Some(line);
        let w = r.reply();
        match w.u32(Status::Ok.code()).and_then(|()| w.u64(at)) {
            Ok(()) => Answer::Reply(Outgoing::new()),
            Err(status) => Answer::Status(status),
        }
    }
}

/// The agent of the probe, of the record `wlan`.
pub fn agent(s: rt::startup::Startup, period_ns: u64, level: u8) -> u64 {
    let fail = |why: &str| {
        rt::println!("radio-board: the agent: {why} FAILED");
        1
    };
    let Ok(channel) = sys::channel_create(level) else {
        return fail("no channel");
    };
    let Ok(_got) = rt::service::register(&s.parent, &channel) else {
        return fail("not registered");
    };
    // The agent connects through the handle the heartbeat goes to: init's copy of it gives
    // no right to make another.
    let parent = Handle::<Channel>::borrowed(s.parent.raw());
    let mut agent = Agent { parent, line: None };
    let config = Config {
        issued: 0,
        heartbeat: Some(Heartbeat {
            to: &s.parent,
            period_ns,
            priority: level,
        }),
    };
    let end = rt::service::run::<Agent, 4, 0>(&channel, &mut agent, config);
    rt::println!("radio-board: the agent: run ended: {end:?}");
    1
}
