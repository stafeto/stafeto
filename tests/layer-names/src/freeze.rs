// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The `freeze` and `list` series of the probe of the layered root (C5 part A): a helper the C probe
//! of the POSIX layer starts (`/bin/layer-names freeze [note]`, `/bin/layer-names list <frozen>
//! <live>`). It speaks to the layer service through a session of its own (TakeRoot, SESSION) and
//! ends with a code the C probe reads: 0 for what was asked, 3 for BUSY, 1 for any other failure.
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
/// How many times a FREEZE or a ROLLBACK that was refused with BUSY is asked again, and the pause
/// between the asks.
const BUSY_RETRIES: u32 = 40;
const BUSY_PAUSE_US: u32 = 500_000;

/// The code of a refusal of the service as the helper's exit code.
fn code_of(status: u32) -> i32 {
    if status == l::BUSY { 3 } else { 1 }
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
fn timed(series: core::fmt::Arguments<'_>, run: impl FnOnce() -> i32) -> i32 {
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

pub fn freeze(note: &[u8]) -> i32 {
    let text = core::str::from_utf8(note).unwrap_or("?");
    timed(format_args!("freeze {text}"), || freeze_run(note))
}

fn freeze_run(note: &[u8]) -> i32 {
    let Some(s) = open_session() else {
        say(format_args!("freeze FAILED: no session"));
        return 1;
    };
    let mut w = Writer::new();
    if l::write_freeze(note, &mut w).is_err() {
        say(format_args!("freeze FAILED: the note"));
        return 1;
    }
    match take_long(&s, w.as_bytes(), "freeze") {
        Ok((bytes, n)) => result(&bytes[..n]),
        Err(code) => code,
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
    // A FREEZE or a ROLLBACK is refused with BUSY while the layer service commits something of its
    // own (the counter of numbers, the write of an earlier change): ask again after a pause, a
    // bounded number of times, and say how many times it took.
    if what == "freeze" || what == "rollback" {
        let mut retries = 0u32;
        while a.status() == l::BUSY && retries < BUSY_RETRIES {
            retries += 1;
            unsafe extern "C" {
                fn usleep(micros: u32) -> core::ffi::c_int;
            }
            // SAFETY: a plain call.
            unsafe { usleep(BUSY_PAUSE_US) };
            a = match call(s, request, rt::handle::Outgoing::new()) {
                Some(a) => a,
                None => {
                    say(format_args!("{what} FAILED: no answer"));
                    return Err(1);
                }
            };
        }
        say(format_args!("{what} BUSY retries {retries}"));
    }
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
