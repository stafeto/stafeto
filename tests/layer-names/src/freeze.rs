// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The `freeze` and `list` series of the probe of the layered root (C5 part A): a helper the C probe
//! of the POSIX layer starts (`/bin/layer-names freeze [note]`, `/bin/layer-names list <frozen>
//! <live>`). It speaks to the layer service through a session of its own (TakeRoot, SESSION) and
//! ends with a code the C probe reads: 0 for what was asked, 3 for BUSY or WRITERS, 1 for any other failure.
//!
//! `freeze` sends FREEZE and takes the result of the long operation (WAIT with a key, TAKE until
//! READY), checks that the layer it froze is sealed (the FREEZE of part B waits for the seal) and
//! that the number of the new live layer is another one, and prints `layer-names: freeze ok
//! frozen=NN live=MM root=<hex> chain=<hex>`. `check [<n>|all]` sends CHECK and prints `check ok
//! layers=N files=M` (exit 0) or `check bad layer=NN path=<path>` (exit 4); `status` prints the
//! flags, the job and the number of the jobs that wait of STATUS.
//! `list` pages through LIST and ends with 0 when it has the lower set first, `<frozen>` frozen
//! layers and the live layer `<live>` last.

use super::{call, say, session, take_root};
use proto_layer as l;
use proto_wire::{Writer, long};

/// How many times TAKE is asked (5 ms of the probe's time between two) before a long job counts as
/// lost: the seal of a layer of 64 MiB and 8,000 names under `-icount` takes minutes of it.
const LONG_POLLS: u32 = 200_000;
/// The code of a refusal of the service as the helper's exit code: 3 for a refusal that waits for
/// the operator or for the end of other work (BUSY, WRITERS: a file of the live layer is open for
/// writing), 1 for any other.
fn code_of(status: u32) -> i32 {
    if status == l::BUSY || status == l::WRITERS {
        3
    } else {
        1
    }
}

/// The answers STARTING the series in hand has met (the long request and its TAKEs, STATUS).
static STARTING_ANSWERS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn starting_met() {
    STARTING_ANSWERS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

/// The uptime in milliseconds, from the clock of the kernel the service lines use too.
fn up_ms() -> u64 {
    rt::time::ticks_to_ns(rt::time::now()) / 1_000_000
}

/// A series that sends a long request, told with the uptime before it and after it (the
/// measurement of the layered root, `tools/rc/layer-time`): `<series> sent at <ms> ms of uptime`,
/// then `<series> ended at <ms> ms of uptime, <n> STARTING answers`.
pub(super) fn timed(series: core::fmt::Arguments<'_>, run: impl FnOnce() -> i32) -> i32 {
    STARTING_ANSWERS.store(0, core::sync::atomic::Ordering::Relaxed);
    say(format_args!("{series} sent at {} ms of uptime", up_ms()));
    let code = run();
    say(format_args!(
        "{series} ended at {} ms of uptime, {} STARTING answers",
        up_ms(),
        STARTING_ANSWERS.load(core::sync::atomic::Ordering::Relaxed)
    ));
    code
}

fn open_session() -> Option<rt::handle::Handle<rt::handle::Channel>> {
    let root = take_root(proto_process::ROOT_LAYER)?;
    session(&root, l::Method::Session.header())
}

/// `sealed <n>`: SEALED of the layer `n` until it is sealed (at once for a sealed layer). Prints
/// `sealed ok number=N root=R chain=C`, or `sealed refused with <code>`.
pub fn sealed(number: u32) -> i32 {
    timed(format_args!("sealed {number}"), || {
        let Some(s) = open_session() else {
            say(format_args!("sealed FAILED: no session"));
            return 1;
        };
        let mut w = Writer::new();
        if l::write_select(
            l::Method::Sealed,
            &l::Selector::Number(number),
            l::ALLOW_STACK,
            &mut w,
        )
        .is_err()
        {
            return 1;
        }
        let (bytes, n) = match take_long(&s, w.as_bytes(), "sealed") {
            Ok(done) => done,
            Err(code) => return code,
        };
        match l::Sealed::read(&bytes[..n]) {
            Ok(r) if r.is_sealed() => {
                say(format_args!(
                    "sealed ok number={} root={} chain={}",
                    r.number,
                    core::str::from_utf8(&hex(&r.root)).unwrap_or("?"),
                    core::str::from_utf8(&hex(&r.chain)).unwrap_or("?"),
                ));
                0
            }
            _ => {
                say(format_args!("sealed FAILED: the record"));
                1
            }
        }
    })
}

/// `freeze <note>`: FREEZE, and the wait for the seal of the layer it made.
pub fn freeze(note: &[u8]) -> i32 {
    freeze_to(note, true)
}

/// `freeze <note>` waits for the seal; `freeze <note> reply` ends at the reply of FREEZE.
pub fn freeze_to(note: &[u8], to_seal: bool) -> i32 {
    let text = core::str::from_utf8(note).unwrap_or("?");
    timed(format_args!("freeze {text}"), || freeze_run(note, to_seal))
}

fn freeze_run(note: &[u8], to_seal: bool) -> i32 {
    let Some(s) = open_session() else {
        say(format_args!("freeze FAILED: no session"));
        return 1;
    };
    let mut w = Writer::new();
    if l::write_freeze(note, &mut w).is_err() {
        say(format_args!("freeze FAILED: the note"));
        return 1;
    }
    let (bytes, n) = match take_long(&s, w.as_bytes(), "freeze") {
        Ok(done) => done,
        Err(code) => return code,
    };
    // FREEZE answers at the commit (#839): the time of the reply is told, and the seal is waited for
    // with SEALED.
    let text = core::str::from_utf8(note).unwrap_or("?");
    say(format_args!(
        "freeze {text} replied at {} ms of uptime",
        up_ms()
    ));
    let frozen = match l::Frozen::read(&bytes[..n]) {
        Ok(f) => f,
        Err(_) => {
            say(format_args!("freeze FAILED: the record is none"));
            return 1;
        }
    };
    if !to_seal {
        return 0;
    }
    finish_freeze(&s, &bytes[..n], frozen)
}

/// The end of a FREEZE whose reply is `bytes` (the `Frozen` record at the commit): a layer already
/// sealed is told as it is, and an unsealed one is waited for with SEALED on the session `s`
/// (#839). Prints `freeze ok frozen=N live=M root=R chain=C`; 0 when it is sealed.
fn finish_freeze(
    s: &rt::handle::Handle<rt::handle::Channel>,
    bytes: &[u8],
    frozen: l::Frozen,
) -> i32 {
    if frozen.sealed.is_sealed() {
        return result(bytes);
    }
    let mut ask = Writer::new();
    if l::write_select(
        l::Method::Sealed,
        &l::Selector::Number(frozen.sealed.number),
        l::ALLOW_STACK,
        &mut ask,
    )
    .is_err()
    {
        say(format_args!("freeze FAILED: the request SEALED"));
        return 1;
    }
    let (sealed, m) = match take_long(s, ask.as_bytes(), "sealed") {
        Ok(done) => done,
        Err(code) => return code,
    };
    match l::Sealed::read(&sealed[..m]) {
        Ok(record) if record.is_sealed() => {
            say(format_args!(
                "freeze ok frozen={} live={} root={} chain={}",
                record.number,
                frozen.live,
                core::str::from_utf8(&hex(&record.root)).unwrap_or("?"),
                core::str::from_utf8(&hex(&record.chain)).unwrap_or("?"),
            ));
            0
        }
        _ => {
            say(format_args!("freeze FAILED: the record of SEALED"));
            1
        }
    }
}

fn hex(bytes: &[u8; 32]) -> [u8; 64] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, b) in bytes.iter().enumerate() {
        out[2 * i] = DIGITS[usize::from(b >> 4)];
        out[2 * i + 1] = DIGITS[usize::from(b & 15)];
    }
    out
}

fn result(bytes: &[u8]) -> i32 {
    match l::Frozen::read(bytes) {
        Ok(f) if f.sealed.is_sealed() => {
            say(format_args!(
                "freeze ok frozen={} live={} root={} chain={}",
                f.sealed.number,
                f.live,
                core::str::from_utf8(&hex(&f.sealed.root)).unwrap_or("?"),
                core::str::from_utf8(&hex(&f.sealed.chain)).unwrap_or("?"),
            ));
            0
        }
        Ok(f) => {
            say(format_args!(
                "freeze ok frozen={} live={} unsealed",
                f.sealed.number, f.live
            ));
            2
        }
        Err(_) => {
            say(format_args!("freeze FAILED: the record is none"));
            1
        }
    }
}

fn copy(bytes: &[u8]) -> ([u8; 600], usize) {
    let mut out = [0u8; 600];
    let n = bytes.len().min(out.len());
    out[..n].copy_from_slice(&bytes[..n]);
    (out, n)
}

/// The long operation `request` started: its key, or the bytes it was ready with.
fn take_long(
    s: &rt::handle::Handle<rt::handle::Channel>,
    request: &[u8],
    what: &str,
) -> Result<([u8; 600], usize), i32> {
    let Some(mut a) = call(s, request, rt::handle::Outgoing::new()) else {
        say(format_args!("{what} FAILED: no answer"));
        return Err(1);
    };
    // The service that builds its index again answers STARTING: ask again, as `status wait` does.
    for _ in 0..LONG_POLLS {
        if a.status() != l::STARTING {
            break;
        }
        starting_met();
        unsafe extern "C" {
            fn usleep(micros: u32) -> core::ffi::c_int;
        }
        // SAFETY: a plain call.
        unsafe { usleep(5_000) };
        a = match call(s, request, rt::handle::Outgoing::new()) {
            Some(a) => a,
            None => {
                say(format_args!("{what} FAILED: no answer"));
                return Err(1);
            }
        };
    }
    // A FREEZE or a ROLLBACK that finds the service busy with another order, a seal or a write of
    // COMPOSITION is taken and waits in the queue of the service (stafeto#838): the answer is WAIT,
    // and TAKE below ends with the result. No send is repeated here.
    if a.status() != 0 {
        say(format_args!("{what} refused with {}", a.status()));
        return Err(code_of(a.status()));
    }
    let key = match long::Reply::read(a.all()) {
        Ok(long::Reply::Wait(key)) => key,
        Ok(long::Reply::Ready(bytes)) => return Ok(copy(bytes)),
        _ => {
            say(format_args!("{what} FAILED: the reply is no WAIT"));
            return Err(1);
        }
    };
    take_key(s, key, what)
}

/// TAKE until the long operation `key` is READY: its record, or the code of its refusal.
fn take_key(
    s: &rt::handle::Handle<rt::handle::Channel>,
    key: u64,
    what: &str,
) -> Result<([u8; 600], usize), i32> {
    let mut take = Writer::new();
    if l::write_key(l::Method::Take, key, &mut take).is_err() {
        return Err(1);
    }
    for _ in 0..LONG_POLLS {
        let Some(a) = call(s, take.as_bytes(), rt::handle::Outgoing::new()) else {
            say(format_args!("{what} FAILED: no answer to TAKE"));
            return Err(1);
        };
        if a.status() == l::STARTING {
            starting_met();
            unsafe extern "C" {
                fn usleep(micros: u32) -> core::ffi::c_int;
            }
            // SAFETY: a plain call.
            unsafe { usleep(5_000) };
            continue;
        }
        if a.status() != 0 {
            say(format_args!("{what} refused with {}", a.status()));
            return Err(code_of(a.status()));
        }
        match long::Reply::read(a.all()) {
            Ok(long::Reply::Ready(bytes)) => return Ok(copy(bytes)),
            Ok(long::Reply::Armed) => {
                unsafe extern "C" {
                    fn usleep(micros: u32) -> core::ffi::c_int;
                }
                // SAFETY: a plain call.
                unsafe { usleep(5_000) };
            }
            _ => {
                say(format_args!("{what} FAILED: the reply to TAKE"));
                return Err(1);
            }
        }
    }
    say(format_args!("{what} FAILED: the job did not end"));
    Err(1)
}

/// `queued [note]`: a FREEZE of one session that is not taken, and a ROLLBACK to the layer it
/// freezes from a second session, sent right behind it (stafeto#838). The FREEZE is in progress
/// until its layer is sealed, so the service keeps the ROLLBACK in its queue and prints `a rollback
/// waits for its turn`. The ROLLBACK is taken to READY first, while the result of the FREEZE waits
/// for its TAKE: a finished order holds no turn, so the ROLLBACK ends. Then the FREEZE is taken.
/// Prints `queued ok frozen=NN rolled=MM`.
pub fn queued(note: &[u8]) -> i32 {
    let (Some(a), Some(b)) = (open_session(), open_session()) else {
        say(format_args!("queued FAILED: no session"));
        return 1;
    };
    let mut status = Writer::new();
    if l::write_empty(l::Method::Status, &mut status).is_err() {
        return 1;
    }
    let Some(st) = call(&a, status.as_bytes(), rt::handle::Outgoing::new()) else {
        say(format_args!("queued FAILED: no answer to STATUS"));
        return 1;
    };
    let Ok(st) = l::Stat::read(st.all()) else {
        say(format_args!("queued FAILED: STATUS"));
        return 1;
    };
    let live = st.live;
    let mut freeze = Writer::new();
    let mut rollback = Writer::new();
    if l::write_freeze(note, &mut freeze).is_err()
        || l::write_select(
            l::Method::Rollback,
            &l::Selector::Number(live),
            l::ALLOW_STACK,
            &mut rollback,
        )
        .is_err()
    {
        return 1;
    }
    let (Some(key_a), Some(key_b)) = (
        start_long(&a, freeze.as_bytes(), "queued freeze"),
        start_long(&b, rollback.as_bytes(), "queued rollback"),
    ) else {
        return 1;
    };
    let rolled = match take_key(&b, key_b, "queued rollback") {
        Ok((bytes, n)) => match l::read_live(&bytes[..n]) {
            Ok(x) => x,
            Err(_) => {
                say(format_args!("queued FAILED: the record of the rollback"));
                return 1;
            }
        },
        Err(code) => return code,
    };
    let frozen = match take_key(&a, key_a, "queued freeze") {
        Ok((bytes, n)) => match l::Frozen::read(&bytes[..n]) {
            // The FREEZE answers at the commit (the layer unsealed); the ROLLBACK to that layer waited
            // in the queue for its seal (#839).
            Ok(f) if f.sealed.number == live => f.sealed.number,
            _ => {
                say(format_args!("queued FAILED: the record of the freeze"));
                return 1;
            }
        },
        Err(code) => return code,
    };
    say(format_args!("queued ok frozen={frozen} rolled={rolled}"));
    0
}

/// `hoard`: a session freezes twice and takes neither result. Its third FREEZE, a CHECK and a
/// SEALED of a layer in its seal are BUSY, another session's FREEZE is taken, and once the results
/// are taken the first session is served again (#857). The first job of the service's own check
/// holds the hasher (`probe-slow-check`), so the SEALED meets a seal that has not ended. On a host
/// so slow that the hold is over by then, the SEALED is answered READY with the record of the sealed
/// layer: the reply itself says that the hasher went past the held check and ran the seal, and it
/// is taken, with a line. It ends when every layer is sealed, and prints `hoard ok`.
pub fn hoard() -> i32 {
    let (Some(a), Some(b)) = (open_session(), open_session()) else {
        say(format_args!("hoard FAILED: no session"));
        return 1;
    };
    let mut freeze = Writer::new();
    if l::write_freeze(b"hoard", &mut freeze).is_err() {
        return 1;
    }
    let Some(first) = stat_of(&a) else {
        say(format_args!("hoard FAILED: no STATUS"));
        return 1;
    };
    let mut keys = [0; 2];
    for (i, key) in keys.iter_mut().enumerate() {
        let Some(k) = start_long(&a, freeze.as_bytes(), "hoard freeze") else {
            return 1;
        };
        *key = k;
        // The FREEZE has its result once its layer stands in STATUS.
        if !wait_frozen(&a, first.frozen + i as u32 + 1, false) {
            say(format_args!("hoard FAILED: the freeze did not end"));
            return 1;
        }
    }
    let mut check = Writer::new();
    let mut sealed = Writer::new();
    if l::write_select(
        l::Method::Check,
        &l::Selector::All,
        l::ALLOW_STACK | l::ALLOW_ALL,
        &mut check,
    )
    .is_err()
        || l::write_select(
            l::Method::Sealed,
            &l::Selector::Number(first.live),
            l::ALLOW_STACK,
            &mut sealed,
        )
        .is_err()
    {
        return 1;
    }
    for (what, request) in [
        ("third freeze", &freeze),
        ("check", &check),
        ("sealed", &sealed),
    ] {
        let Some(answer) = call(&a, request.as_bytes(), rt::handle::Outgoing::new()) else {
            say(format_args!("hoard FAILED: no answer to the {what}"));
            return 1;
        };
        if what == "sealed"
            && answer.status() == 0
            && matches!(long::Reply::read(answer.all()), Ok(long::Reply::Ready(_)))
        {
            say(format_args!("hoard: the layer was sealed before SEALED"));
            continue;
        }
        if answer.status() != l::BUSY {
            say(format_args!(
                "hoard FAILED: the {what} was answered {}",
                answer.status()
            ));
            return 1;
        }
    }
    let Some(other) = start_long(&b, freeze.as_bytes(), "hoard other") else {
        return 1;
    };
    if take_key(&b, other, "hoard other").is_err()
        || keys.iter().any(|&k| take_key(&a, k, "hoard").is_err())
        || take_long(&a, freeze.as_bytes(), "hoard after").is_err()
    {
        return 1;
    }
    if !wait_frozen(&a, first.frozen + 4, true) {
        say(format_args!("hoard FAILED: the layers were not sealed"));
        return 1;
    }
    say(format_args!("hoard ok"));
    0
}

fn stat_of(s: &rt::handle::Handle<rt::handle::Channel>) -> Option<l::Stat> {
    let mut w = Writer::new();
    l::write_empty(l::Method::Status, &mut w).ok()?;
    let a = call(s, w.as_bytes(), rt::handle::Outgoing::new())?;
    l::Stat::read(a.all()).ok()
}

/// STATUS until `count` layers are frozen, and with `sealed` until none is unsealed, up to about
/// three minutes.
fn wait_frozen(s: &rt::handle::Handle<rt::handle::Channel>, count: u32, sealed: bool) -> bool {
    for _ in 0..36_000 {
        match stat_of(s) {
            Some(st) if st.frozen >= count && (!sealed || st.flags & l::STATUS_UNSEALED == 0) => {
                return true;
            }
            _ => {
                unsafe extern "C" {
                    fn usleep(micros: u32) -> core::ffi::c_int;
                }
                // SAFETY: a plain call.
                unsafe { usleep(5_000) };
            }
        }
    }
    false
}

/// The four sessions of `send_four`, opened before the service is held busy: a session opened
/// while the copy is in work may come after its end on a fast host, and then no order waits.
pub struct Sessions([rt::handle::Handle<rt::handle::Channel>; 4]);

pub fn open_four() -> Option<Sessions> {
    Some(Sessions([
        open_session()?,
        open_session()?,
        open_session()?,
        open_session()?,
    ]))
}

/// The four orders of `send_four`: the session and key of each.
pub struct Four([(rt::handle::Handle<rt::handle::Channel>, u64); 4]);

/// Four sessions send an order each, with no TAKE: a FREEZE with the note, a ROLLBACK to layer 98,
/// a REMOVE of layer 97 and a SQUASH of the layers 96 to 95 (none of the three exists). While the
/// caller holds the service busy (a copy up in work, which keeps the FREEZE waiting, and every
/// order behind a waiting one waits) all four wait in the queue of the service, which prints
/// `a squash waits for its turn, 4 in the queue` for the last (stafeto#838). The probe of the steps
/// measures the start of the first of them with the other three behind it.
pub fn send_four(sessions: Sessions, note: &[u8]) -> Option<Four> {
    let [a, b, c, d] = sessions.0;
    let (mut freeze, mut rollback, mut remove, mut squash) =
        (Writer::new(), Writer::new(), Writer::new(), Writer::new());
    l::write_freeze(note, &mut freeze).ok()?;
    l::write_select(
        l::Method::Rollback,
        &l::Selector::Number(98),
        l::ALLOW_STACK,
        &mut rollback,
    )
    .ok()?;
    l::write_select(
        l::Method::Remove,
        &l::Selector::Number(97),
        l::ALLOW_STACK,
        &mut remove,
    )
    .ok()?;
    l::write_squash(
        &l::Selector::Number(96),
        &l::Selector::Number(95),
        &mut squash,
    )
    .ok()?;
    let ka = start_long(&a, freeze.as_bytes(), "freeze")?;
    let kb = start_long(&b, rollback.as_bytes(), "rollback")?;
    let kc = start_long(&c, remove.as_bytes(), "remove")?;
    let kd = start_long(&d, squash.as_bytes(), "squash")?;
    Some(Four([(a, ka), (b, kb), (c, kc), (d, kd)]))
}

/// Ends the four orders: the SQUASH is cancelled (CANCELLED, nothing done), the FREEZE ends with
/// its layer sealed, and the ROLLBACK and the REMOVE end refused (no such layer). 0 when all four
/// went so.
pub fn end_four(four: Four) -> i32 {
    let [(a, ka), (b, kb), (c, kc), (d, kd)] = four.0;
    let mut cancel = Writer::new();
    if l::write_key(l::Method::Cancel, kd, &mut cancel).is_err() {
        return 1;
    }
    let Some(answer) = call(&d, cancel.as_bytes(), rt::handle::Outgoing::new()) else {
        say(format_args!("four FAILED: no answer to CANCEL"));
        return 1;
    };
    // The FREEZE answers at its commit (#839) and no longer holds the queue until its seal: when the
    // copy up ends the orders behind it are decided at once, and the SQUASH of layers that do not
    // exist was refused NOT_FOUND before this CANCEL came. Cancelled, or decided so.
    let decided = answer.status() == l::NOT_FOUND;
    if !decided && !matches!(long::Reply::read(answer.all()), Ok(long::Reply::Cancelled)) {
        say(format_args!(
            "four FAILED: the squash was not cancelled ({})",
            answer.status()
        ));
        return 1;
    }
    let frozen = take_key(&a, ka, "freeze");
    let rolled = take_key(&b, kb, "rollback");
    let removed = take_key(&c, kc, "remove");
    match (frozen, rolled, removed) {
        (Ok((bytes, n)), Err(_), Err(_)) => match l::Frozen::read(&bytes[..n]) {
            Ok(frozen) => finish_freeze(&a, &bytes[..n], frozen),
            Err(_) => result(&bytes[..n]),
        },
        _ => {
            say(format_args!(
                "four FAILED: the freeze ends and the two refusals come"
            ));
            1
        }
    }
}

/// Sends a long request and returns its key, with no TAKE.
fn start_long(
    s: &rt::handle::Handle<rt::handle::Channel>,
    request: &[u8],
    what: &str,
) -> Option<u64> {
    let a = call(s, request, rt::handle::Outgoing::new())?;
    match (a.status(), long::Reply::read(a.all())) {
        (0, Ok(long::Reply::Wait(key))) => Some(key),
        _ => {
            say(format_args!(
                "{what} FAILED: the answer is no WAIT ({})",
                a.status()
            ));
            None
        }
    }
}

/// A layer named by a number or by a chain id (64 hex digits).
fn selector(text: &[u8]) -> Option<l::Selector> {
    let text = core::str::from_utf8(text).ok()?;
    if text.len() == 64 {
        let mut id = [0u8; 32];
        for (i, pair) in text.as_bytes().chunks(2).enumerate() {
            let hex = |c: u8| match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
                _ => None,
            };
            id[i] = hex(pair[0])? << 4 | hex(pair[1])?;
        }
        Some(l::Selector::Chain(id))
    } else {
        text.parse().ok().map(l::Selector::Number)
    }
}

/// `rollback <n|chain>`: ROLLBACK to the layer, taken to READY; prints `rollback ok live=NN`.
pub fn rollback(which: &[u8]) -> i32 {
    timed(format_args!("rollback"), || rollback_run(which))
}

fn rollback_run(which: &[u8]) -> i32 {
    let (Some(s), Some(selector)) = (open_session(), selector(which)) else {
        say(format_args!("rollback FAILED: no session or selector"));
        return 1;
    };
    let mut w = Writer::new();
    if l::write_select(l::Method::Rollback, &selector, l::ALLOW_STACK, &mut w).is_err() {
        return 1;
    }
    match take_long(&s, w.as_bytes(), "rollback") {
        Ok((bytes, n)) => match l::read_live(&bytes[..n]) {
            Ok(live) => {
                say(format_args!("rollback ok live={live}"));
                0
            }
            Err(_) => {
                say(format_args!("rollback FAILED: the record is none"));
                1
            }
        },
        Err(code) => code,
    }
}

/// `remove <n|chain>`: REMOVE of a deferred layer and the ones on it; prints `remove ok count=N`.
/// The files go in the background: `status wait` waits for the end of the job.
pub fn remove(which: &[u8]) -> i32 {
    let (Some(s), Some(selector)) = (open_session(), selector(which)) else {
        say(format_args!("remove FAILED: no session or selector"));
        return 1;
    };
    let mut w = Writer::new();
    if l::write_select(l::Method::Remove, &selector, l::ALLOW_STACK, &mut w).is_err() {
        return 1;
    }
    match take_long(&s, w.as_bytes(), "remove") {
        Ok((bytes, n)) => match l::read_removed(&bytes[..n]) {
            Ok(count) => {
                say(format_args!("remove ok count={count}"));
                0
            }
            Err(_) => {
                say(format_args!("remove FAILED: the record is none"));
                1
            }
        },
        Err(code) => code,
    }
}

/// `squash <from> <to>`: SQUASH of the frozen layers from the first to the last; prints `squash ok
/// number=NN root=<hex> chain=<hex>`.
pub fn squash(from: &[u8], to: &[u8]) -> i32 {
    let (Some(s), Some(from), Some(to)) = (open_session(), selector(from), selector(to)) else {
        say(format_args!("squash FAILED: no session or selector"));
        return 1;
    };
    let mut w = Writer::new();
    if l::write_squash(&from, &to, &mut w).is_err() {
        return 1;
    }
    match take_long(&s, w.as_bytes(), "squash") {
        Ok((bytes, n)) => match l::Sealed::read(&bytes[..n]) {
            Ok(sealed) if sealed.is_sealed() => {
                say(format_args!(
                    "squash ok number={} root={} chain={}",
                    sealed.number,
                    core::str::from_utf8(&hex(&sealed.root)).unwrap_or("?"),
                    core::str::from_utf8(&hex(&sealed.chain)).unwrap_or("?"),
                ));
                0
            }
            _ => {
                say(format_args!(
                    "squash FAILED: the record is none or unsealed"
                ));
                1
            }
        },
        Err(code) => code,
    }
}

/// A CHECK of layer `which` that is started and not waited for: its session and its key. The check
/// goes on in the hasher thread while the probe asks for other things.
pub fn check_async(which: &[u8]) -> Option<(rt::handle::Handle<rt::handle::Channel>, u64)> {
    let s = open_session()?;
    let selector = selector(which)?;
    let mut w = Writer::new();
    l::write_select(
        l::Method::Check,
        &selector,
        l::ALLOW_STACK | l::ALLOW_ALL,
        &mut w,
    )
    .ok()?;
    let a = call(&s, w.as_bytes(), rt::handle::Outgoing::new())?;
    if a.status() != 0 {
        return None;
    }
    match long::Reply::read(a.all()) {
        Ok(long::Reply::Wait(key)) => Some((s, key)),
        _ => None,
    }
}

/// The end of a CHECK started with `check_async`: 0 when it found nothing.
pub fn check_wait(s: &rt::handle::Handle<rt::handle::Channel>, key: u64) -> i32 {
    let mut take = Writer::new();
    if l::write_key(l::Method::Take, key, &mut take).is_err() {
        return 1;
    }
    for _ in 0..LONG_POLLS {
        let Some(a) = call(s, take.as_bytes(), rt::handle::Outgoing::new()) else {
            return 1;
        };
        if a.status() != 0 {
            return code_of(a.status());
        }
        match long::Reply::read(a.all()) {
            Ok(long::Reply::Ready(bytes)) => {
                return match l::Checked::read(bytes) {
                    Ok(c) if c.first_bad.is_none() => 0,
                    Ok(_) => 4,
                    Err(_) => 1,
                };
            }
            Ok(long::Reply::Armed) => {
                unsafe extern "C" {
                    fn usleep(micros: u32) -> core::ffi::c_int;
                }
                // SAFETY: a plain call.
                unsafe { usleep(5_000) };
            }
            _ => return 1,
        }
    }
    1
}

/// `check [<n>|all]`.
pub fn check(which: &[u8]) -> i32 {
    timed(format_args!("check"), || check_run(which))
}

fn check_run(which: &[u8]) -> i32 {
    let Some(s) = open_session() else {
        say(format_args!("check FAILED: no session"));
        return 1;
    };
    let selector = if which == b"all" || which.is_empty() {
        l::Selector::All
    } else {
        match core::str::from_utf8(which)
            .ok()
            .and_then(|t| t.parse().ok())
        {
            Some(n) => l::Selector::Number(n),
            None => return 1,
        }
    };
    let mut w = Writer::new();
    if l::write_select(
        l::Method::Check,
        &selector,
        l::ALLOW_STACK | l::ALLOW_ALL,
        &mut w,
    )
    .is_err()
    {
        return 1;
    }
    let (bytes, n) = match take_long(&s, w.as_bytes(), "check") {
        Ok(b) => b,
        Err(code) => return code,
    };
    match l::Checked::read(&bytes[..n]) {
        Ok(c) => match c.first_bad {
            None => {
                say(format_args!(
                    "check ok layers={} files={}",
                    c.layers, c.files
                ));
                0
            }
            Some((layer, path)) => {
                say(format_args!(
                    "check bad layer={layer} path={}",
                    core::str::from_utf8(path).unwrap_or("?")
                ));
                4
            }
        },
        Err(_) => {
            say(format_args!("check FAILED: the record is none"));
            1
        }
    }
}

/// `status [wait]`: with `wait` the call is made again until no layer is unsealed (STATUS_UNSEALED
/// clear), no layer is being removed or squashed and the service is no longer starting, up to about three minutes.
pub fn status(wait: bool) -> i32 {
    if wait {
        timed(format_args!("status wait"), || status_run(true))
    } else {
        status_run(false)
    }
}

/// Waits until the layer service has built its index: it says READY to init before the build (#675),
/// and the probes that speak the names to it directly (not through the POSIX layer, whose calls wait
/// for the build themselves) start when it has said so. A STATUS that carries the flag STARTING is
/// asked again; None when the service does not answer.
pub fn wait_built() -> bool {
    let Some(s) = open_session() else {
        return false;
    };
    let mut w = Writer::new();
    if l::write_empty(l::Method::Status, &mut w).is_err() {
        return false;
    }
    for _ in 0..36_000 {
        let Some(a) = call(&s, w.as_bytes(), rt::handle::Outgoing::new()) else {
            return false;
        };
        match l::Stat::read(a.all()) {
            Ok(st) if st.flags & l::STATUS_STARTING == 0 => return true,
            Ok(_) | Err(_) if a.status() == 0 || a.status() == l::STARTING => {
                unsafe extern "C" {
                    fn usleep(micros: u32) -> core::ffi::c_int;
                }
                // SAFETY: a plain call.
                unsafe { usleep(5_000) };
            }
            _ => return false,
        }
    }
    false
}

fn status_run(wait: bool) -> i32 {
    let Some(s) = open_session() else {
        say(format_args!("status FAILED: no session"));
        return 1;
    };
    let mut w = Writer::new();
    if l::write_empty(l::Method::Status, &mut w).is_err() {
        return 1;
    }
    for _ in 0..if wait { 36_000 } else { 1 } {
        let Some(a) = call(&s, w.as_bytes(), rt::handle::Outgoing::new()) else {
            say(format_args!("status FAILED: no answer"));
            return 1;
        };
        match l::Stat::read(a.all()) {
            // Unsealed layers that no seal is running or waiting for stay unsealed for the life of
            // the instance (a seal that failed, and the layers above it): the wait ends.
            Ok(st)
                if wait
                    && st.flags & l::STATUS_STARTING == 0
                    && st.flags & l::STATUS_UNSEALED != 0
                    && st.job != l::JOB_SEAL
                    && st.queued == 0 =>
            {
                say(format_args!(
                    "status FAILED: the layers stay unsealed (job={} queued={} frozen={} live={})",
                    st.job, st.queued, st.frozen, st.live
                ));
                return 1;
            }
            Ok(st)
                if wait
                    && (st.flags & (l::STATUS_UNSEALED | l::STATUS_STARTING) != 0
                        || st.job == l::JOB_REMOVE
                        || st.job == l::JOB_SQUASH) =>
            {
                if st.flags & l::STATUS_STARTING != 0 {
                    starting_met();
                }
                unsafe extern "C" {
                    fn usleep(micros: u32) -> core::ffi::c_int;
                }
                // SAFETY: a plain call.
                unsafe { usleep(5_000) };
            }
            Ok(st) => {
                say(format_args!(
                    "status ok flags={} job={} queued={} frozen={} deferred={} live={}",
                    st.flags, st.job, st.queued, st.frozen, st.deferred, st.live
                ));
                return 0;
            }
            Err(_) if wait && a.status() == l::STARTING => {
                starting_met();
                unsafe extern "C" {
                    fn usleep(micros: u32) -> core::ffi::c_int;
                }
                // SAFETY: a plain call.
                unsafe { usleep(5_000) };
            }
            Err(_) => {
                say(format_args!("status FAILED: the reply ({})", a.status()));
                return 1;
            }
        }
    }
    say(format_args!("status FAILED: the wait for the layers ended"));
    1
}

/// `die`: one OPEN of `/.die` on a session of its own (the feature `probe-restart` of the layer
/// service ends it), with no resend on the new instance. Prints `die sent at <ms> ms of uptime` and,
/// when the session closes, `die ended at <ms> ms of uptime: the service went`; 0 for that.
pub fn die() -> i32 {
    let Some(s) = open_session() else {
        say(format_args!("die FAILED: no session"));
        return 1;
    };
    say(format_args!("die sent at {} ms of uptime", up_ms()));
    let mut w = Writer::new();
    if proto_fs::names::write_open(proto_fs::READ_ONLY, b"/.die", &mut w).is_err() {
        return 1;
    }
    if call(&s, w.as_bytes(), rt::handle::Outgoing::new()).is_none() {
        say(format_args!(
            "die ended at {} ms of uptime: the service went",
            up_ms()
        ));
        0
    } else {
        say(format_args!("die FAILED: the service answered"));
        1
    }
}

/// The number of names STATUS counts, asking again while the service starts.
pub fn names_count() -> Option<u32> {
    let s = open_session()?;
    let mut w = Writer::new();
    l::write_empty(l::Method::Status, &mut w).ok()?;
    for _ in 0..12_000 {
        let a = call(&s, w.as_bytes(), rt::handle::Outgoing::new())?;
        match l::Stat::read(a.all()) {
            Ok(st) if st.flags & l::STATUS_STARTING == 0 => return Some(st.names),
            _ => {
                unsafe extern "C" {
                    fn usleep(micros: u32) -> core::ffi::c_int;
                }
                // SAFETY: a plain call.
                unsafe { usleep(5_000) };
            }
        }
    }
    None
}

pub fn list(frozen: u32, live: u32, deferred: Option<u32>) -> i32 {
    let Some(s) = open_session() else {
        say(format_args!("list FAILED: no session"));
        return 1;
    };
    let (mut first, mut packages, mut seen_frozen, mut last_live, mut count) =
        (0u32, 0u32, 0u32, None, 0u32);
    let mut damaged = 0u32;
    let mut seen_deferred = 0u32;
    for _ in 0..40 {
        let mut w = Writer::new();
        if l::write_word(l::Method::List, first, &mut w).is_err() {
            return 1;
        }
        let Some(a) = call(&s, w.as_bytes(), rt::handle::Outgoing::new()) else {
            say(format_args!("list FAILED: no answer"));
            return 1;
        };
        let mut out = [None; l::LIST_MAX as usize];
        let Ok((n, next)) = l::read_list(a.all(), &mut out) else {
            say(format_args!("list FAILED: the reply ({})", a.status()));
            return 1;
        };
        for e in out.iter().take(n as usize).flatten() {
            count += 1;
            if e.flags & l::ENTRY_DAMAGED != 0 {
                damaged += 1;
            }
            match e.kind {
                l::KIND_PACKAGES => packages += 1,
                l::KIND_FROZEN if e.flags & l::ENTRY_DEFERRED != 0 => seen_deferred += 1,
                l::KIND_FROZEN => seen_frozen += 1,
                l::KIND_LIVE => last_live = Some(e.number),
                _ => {}
            }
        }
        if next == 0 {
            let ok = packages == 1
                && seen_frozen == frozen
                && last_live == Some(live)
                && deferred.is_none_or(|d| d == seen_deferred);
            say(format_args!(
                "list {} packages={packages} frozen={seen_frozen} deferred={seen_deferred} live={last_live:?} entries={count} damaged={damaged}",
                if ok { "ok" } else { "FAILED" }
            ));
            return if ok { 0 } else { 1 };
        }
        first = next;
    }
    1
}
