// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The roles of the probe of init's stop of the system (main.rs, the table
//! `table-shutdown` of services/init): `quiet` is a service that takes
//! init's stop notice and does nothing, so that init kills it at its
//! deadline, and `power` stands for the service of the power button: it
//! opens sessions with the services of the image, waits a little and sends init
//! SHUTDOWN (kind off), then serves its channel as a service that stops
//! with the default handler of rt::service.

use crate::{FAILED, VERSION, method, serve};
use proto_init::{Method, SHUTDOWN_OFF, ShutdownAsk};
use proto_wire::{Header, Reader, Status, Writer};
use rt::handle::Resource;
use rt::service::{Answer, Request, Service, Session};
use rt::startup::Startup;
use rt::wait::Waiter;
use rt::{sys, time};

/// The services `power` opens a session with before it asks: each answers
/// once it registered.
const NEIGHBOURS: [&str; 3] = ["echo", "quiet", "blk"];
/// How long `power` waits after the last session.
const SETTLE_NS: u64 = 300_000_000;

/// A service of one method that answers with status 0; with `ignore` it
/// takes init's stop notice and keeps running.
struct Quiet {
    ignore: bool,
}

impl Service<1> for Quiet {
    const VERSION: u16 = VERSION;
    const METHODS: &'static [u16] = &[method::ECHO];
    type Data = ();

    fn request(&mut self, _: &mut Session<(), 1>, _: &mut Request<'_>) -> Answer {
        Answer::Status(Status::Ok)
    }

    fn stop(&mut self) {
        if !self.ignore {
            sys::process_exit(0)
        }
    }
}

/// The role `quiet`: it registers and serves, and ignores the stop notice.
pub fn quiet(s: Startup) -> u64 {
    let Ok(channel) = sys::channel_create(crate::base(&s)) else {
        return FAILED;
    };
    if rt::service::register(&s.parent, &channel).is_err() {
        return FAILED;
    }
    serve(&s, &channel, &mut Quiet { ignore: true })
}

/// The role `power`.
pub fn power(mut s: Startup) -> u64 {
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let Ok(channel) = sys::channel_create(crate::base(&s)) else {
        return FAILED;
    };
    if rt::service::register(&s.parent, &channel).is_err() {
        return FAILED;
    }
    let (Ok(_echo), Ok(_quiet), Ok(_blk)) = (
        rt::service::connect(&s.parent, NEIGHBOURS[0]),
        rt::service::connect(&s.parent, NEIGHBOURS[1]),
        rt::service::connect(&s.parent, NEIGHBOURS[2]),
    ) else {
        return FAILED;
    };
    let Ok(waiter) = Waiter::new(&channel, 0, crate::base(&s)) else {
        return FAILED;
    };
    let _ = waiter.receive_until(&channel, time::ticks_to_ns(time::now()) + SETTLE_NS);
    ask(&s, &channel)
}

/// Asks init to stop the system and serves the channel until the stop notice.
fn ask(s: &Startup, channel: &rt::Handle<rt::handle::Channel>) -> u64 {
    let mut w = Writer::new();
    let ask = ShutdownAsk {
        kind: SHUTDOWN_OFF,
        flags: 0,
    };
    let written = Header::new(Method::Shutdown.number(), proto_init::VERSION)
        .write(&mut w)
        .and_then(|()| ask.write(&mut w));
    if written.is_err() {
        return FAILED;
    }
    let asked = sys::send(&s.parent, w.as_bytes()).map(|reply| {
        let mut buffer = [0; abi::MESSAGE_MAX];
        Reader::new(reply.bytes(&mut buffer)).u32()
    });
    if asked != Ok(Ok(Status::Ok.code())) {
        rt::println!("power: SHUTDOWN refused");
        return FAILED;
    }
    rt::println!("power: button");
    serve(s, channel, &mut Quiet { ignore: false })
}

/// How long `power_data` waits after the file is written, for the POSIX programs of the table to
/// say they are ready. Nothing the stand-in can see tells it, so the wait is long: processes
/// start slowly under TCG with edk2, and the probe fails with a clear line when one is late.
const NEIGHBOURS_NS: u64 = 8_000_000_000;
/// The size of the file `/stop/f` and the salt of its bytes.
const FILE_BYTES: usize = 20_000;
const SALT: u32 = 7;
/// The size of `/stop/big`, which is synced and then rewritten in its first bytes: its last close copies the
/// rest of it.
const BIG_BYTES: usize = 1 << 20;
/// The first bytes of `/stop/big` after the rewrite.
const HEAD: &[u8] = b"rewritten and not synced";
/// The bytes of the file written in one request.
const CHUNK: usize = 900;

/// The bytes of `/stop/f` from the offset.
fn fill(out: &mut [u8], offset: usize) {
    for (i, b) in out.iter_mut().enumerate() {
        let k = offset + i;
        *b = (k as u32)
            .wrapping_mul(31)
            .wrapping_add(SALT)
            .wrapping_add((k >> 8) as u32) as u8;
    }
}

/// A call to the data file service: the bytes of the reply after its status, and their number.
fn call(
    session: &rt::Handle<rt::handle::Channel>,
    build: impl FnOnce(&mut Writer) -> Result<(), Status>,
) -> Result<([u8; abi::MESSAGE_MAX], usize), Status> {
    let mut w = Writer::new();
    build(&mut w)?;
    let reply = sys::send(session, w.as_bytes())?;
    let mut bytes = [0; abi::MESSAGE_MAX];
    let len = reply.bytes(&mut bytes).len();
    proto_data::reply(&bytes[..len])?;
    Ok((bytes, len))
}

/// A call that changes the volume. A volume whose walk of the start still runs answers WALKING to
/// it: the call is asked again every 20 ms, for 30 s at most.
fn changing(
    s: &Startup,
    session: &rt::Handle<rt::handle::Channel>,
    build: impl Fn(&mut Writer) -> Result<(), Status>,
) -> Result<([u8; abi::MESSAGE_MAX], usize), Status> {
    let began = time::ticks_to_ns(time::now());
    loop {
        match call(session, &build) {
            Err(Status::Unknown(proto_data::WALKING)) => {
                if time::ticks_to_ns(time::now()) - began > 30_000_000_000 {
                    rt::println!("stop-writer: the walk did not end in 30 s");
                    return Err(Status::Unknown(proto_data::WALKING));
                }
                if !crate::late::sleep(s, 20_000_000) {
                    return Err(Status::Unknown(proto_data::WALKING));
                }
            }
            answer => return answer,
        }
    }
}

fn word(reply: &[u8; abi::MESSAGE_MAX], at: usize) -> u32 {
    u32::from_le_bytes(reply[4 + at..8 + at].try_into().unwrap_or([0; 4]))
}

/// The first boot: makes `/stop/f` and writes all of it, with no sync and no close, and keeps the
/// handle. The second: reads it back and says whether it is whole.
fn file(s: &Startup, session: &rt::Handle<rt::handle::Channel>) -> Result<(), &'static str> {
    use proto_data as d;
    let made = changing(s, session, |w| d::mkdir(b"/stop", 0o755, w));
    match made {
        Ok(_) | Err(Status::Unknown(d::EXISTS)) => {}
        Err(_) => return Err("mkdir"),
    }
    match call(session, |w| d::open(b"/stop/f", d::READ, 0, w)) {
        Ok((reply, _)) => {
            verify_big(session)?;
            return verify(session, word(&reply, 0));
        }
        Err(Status::Unknown(d::NO_ENTRY)) => {}
        Err(_) => return Err("open for reading"),
    }
    let (reply, _) = changing(s, session, |w| {
        d::open(b"/stop/f", d::WRITE | d::CREATE | d::TRUNCATE, 0o644, w)
    })
    .map_err(|_| "open for writing")?;
    let handle = word(&reply, 0);
    let (reply, _) = changing(s, session, |w| {
        d::open(b"/stop/big", d::WRITE | d::CREATE, 0o644, w)
    })
    .map_err(|_| "open of the large file")?;
    let big = word(&reply, 0);
    write_all(s, session, big, BIG_BYTES)?;
    changing(s, session, |w| d::handle_call(d::Method::Fsync, big, w)).map_err(|_| "fsync")?;
    write_all(s, session, handle, FILE_BYTES)?;
    changing(s, session, |w| d::pwrite(big, 0, HEAD, w)).map_err(|_| "rewrite")?;
    rt::println!("stop-writer: rewrote the start of /stop/big, no sync and no close");
    rt::println!("stop-writer: wrote /stop/f, {FILE_BYTES} bytes, no sync and no close");
    Ok(())
}

/// Writes the first `bytes` of the pattern through `handle`.
fn write_all(
    s: &Startup,
    session: &rt::Handle<rt::handle::Channel>,
    handle: u32,
    bytes: usize,
) -> Result<(), &'static str> {
    let mut at = 0;
    let mut chunk = [0u8; CHUNK];
    while at < bytes {
        let n = (bytes - at).min(CHUNK);
        fill(&mut chunk[..n], at);
        let (reply, _) = changing(s, session, |w| proto_data::write(handle, &chunk[..n], w))
            .map_err(|_| "write")?;
        if word(&reply, 0) as usize != n {
            return Err("short write");
        }
        at += n;
    }
    Ok(())
}

/// Reads `/stop/big` back: every synced byte is there, and the start is the new one or the old one, whole.
fn verify_big(session: &rt::Handle<rt::handle::Channel>) -> Result<(), &'static str> {
    use proto_data as d;
    let (reply, _) = call(session, |w| d::open(b"/stop/big", d::READ, 0, w))
        .map_err(|_| "open of the large file")?;
    let handle = word(&reply, 0);
    let (mut at, mut new) = (0, false);
    let mut expected = [0u8; d::MAX_READ];
    loop {
        let (reply, _) =
            call(session, |w| d::read(handle, d::MAX_READ as u32, w)).map_err(|_| "read")?;
        let n = word(&reply, 0) as usize;
        if n == 0 {
            break;
        }
        fill(&mut expected[..n], at);
        if at == 0 && n >= HEAD.len() && reply[8..8 + HEAD.len()] == *HEAD {
            new = true;
            expected[..HEAD.len()].copy_from_slice(HEAD);
        }
        if at + n > BIG_BYTES || reply[8..8 + n] != expected[..n] {
            rt::println!("stop-writer: /stop/big differs in the {n} bytes at {at}");
            return Err("the large file differs");
        }
        at += n;
    }
    if at != BIG_BYTES {
        rt::println!("stop-writer: /stop/big is {at} bytes of {BIG_BYTES}");
        return Err("the large file is short");
    }
    let start = if new { "new" } else { "old" };
    rt::println!("stop-writer: /stop/big whole, its start is the {start} one");
    Ok(())
}

fn verify(session: &rt::Handle<rt::handle::Channel>, handle: u32) -> Result<(), &'static str> {
    use proto_data as d;
    let mut at = 0;
    let mut expected = [0u8; d::MAX_READ];
    loop {
        let (reply, _) =
            call(session, |w| d::read(handle, d::MAX_READ as u32, w)).map_err(|_| "read")?;
        let n = word(&reply, 0) as usize;
        if n == 0 {
            break;
        }
        if at + n > FILE_BYTES {
            rt::println!("stop-writer: /stop/f is longer than it was written");
            return Err("too long");
        }
        fill(&mut expected[..n], at);
        if reply[8..8 + n] != expected[..n] {
            rt::println!("stop-writer: /stop/f differs at byte {at}");
            return Err("differs");
        }
        at += n;
    }
    if at != FILE_BYTES {
        rt::println!("stop-writer: /stop/f is {at} bytes of {FILE_BYTES}");
        return Err("short");
    }
    rt::println!("stop-writer: /stop/f whole, {at} bytes");
    Ok(())
}

/// The role `stop-writer` (`W`) of the probe of the stop handlers: registers, writes `/stop/f`
/// through its session with `datafs` (or, when the file is there from an earlier boot, reads it
/// back), and then serves the channel with the session still open. Its record is in the last wave of
/// the stop (the console's tier), so the session and the open file are there when `datafs` gets its
/// stop notice. A failure is printed and the service goes on, so that `power` still asks for the stop.
pub fn writer(mut s: Startup) -> u64 {
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let Ok(channel) = sys::channel_create(crate::base(&s)) else {
        return FAILED;
    };
    if rt::service::register(&s.parent, &channel).is_err() {
        return FAILED;
    }
    let Ok(session) = rt::service::connect(&s.parent, "datafs") else {
        rt::println!("stop-writer: no session with datafs");
        return FAILED;
    };
    if let Err(why) = file(&s, &session) {
        rt::println!("stop-writer: file failed: {why}");
    }
    // The session lives as long as the service.
    let code = serve(&s, &channel, &mut Quiet { ignore: false });
    drop(session);
    code
}

/// How long `power_alone` waits for the POSIX programs of the table to say they are ready.
const ALONE_NS: u64 = 5_000_000_000;

/// The role `power-alone` (`y`): `power` of `cargo xtask user-flood stop`, which waits and asks
/// init to stop the system.
pub fn power_alone(mut s: Startup) -> u64 {
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let Ok(channel) = sys::channel_create(crate::base(&s)) else {
        return FAILED;
    };
    if rt::service::register(&s.parent, &channel).is_err() {
        return FAILED;
    }
    let Ok(waiter) = Waiter::new(&channel, 0, crate::base(&s)) else {
        return FAILED;
    };
    let _ = waiter.receive_until(&channel, time::ticks_to_ns(time::now()) + ALONE_NS);
    ask(&s, &channel)
}

/// The role `power-data` (`w`): `power` of the probe of the stop handlers. Its session with
/// `stop-writer` answers once the file is written (or read back); then it waits for the POSIX
/// programs of the table, and asks init to stop the system.
pub fn power_data(mut s: Startup) -> u64 {
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let Ok(channel) = sys::channel_create(crate::base(&s)) else {
        return FAILED;
    };
    if rt::service::register(&s.parent, &channel).is_err() {
        return FAILED;
    }
    let Ok(writer) = rt::service::connect(&s.parent, "stop-writer") else {
        rt::println!("power: no session with stop-writer");
        return FAILED;
    };
    // The reply comes when the writer serves, after its file.
    let mut w = Writer::new();
    if Header::new(crate::method::ECHO, VERSION)
        .write(&mut w)
        .is_err()
        || sys::send(&writer, w.as_bytes()).is_err()
    {
        rt::println!("power: stop-writer did not answer");
        return FAILED;
    }
    let Ok(waiter) = Waiter::new(&channel, 0, crate::base(&s)) else {
        return FAILED;
    };
    let _ = waiter.receive_until(&channel, time::ticks_to_ns(time::now()) + NEIGHBOURS_NS);
    ask(&s, &channel)
}
