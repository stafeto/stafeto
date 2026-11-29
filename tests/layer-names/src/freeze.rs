// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The `freeze` and `list` series of the probe of the layered root (C5 part A): a helper the C probe
//! of the POSIX layer starts (`/bin/layer-names freeze [note]`, `/bin/layer-names list <frozen>
//! <live>`). It speaks to the layer service through a session of its own (TakeRoot, SESSION) and
//! ends with a code the C probe reads: 0 for what was asked, 3 for BUSY, 1 for any other failure.
//!
//! `freeze` sends FREEZE and takes the result of the long operation (WAIT with a key, TAKE until
//! READY), checks that the layer it froze is unsealed (root and chain zero) and that the number of
//! the new live layer is another one, and prints `layer-names: freeze ok frozen=NN live=MM`.
//! `list` pages through LIST and ends with 0 when it has the lower set first, `<frozen>` frozen
//! layers and the live layer `<live>` last.

use super::{call, say, session, take_root};
use proto_layer as l;
use proto_wire::{Writer, long};

/// The code of a refusal of the service as the helper's exit code.
fn code_of(status: u32) -> i32 {
    if status == l::BUSY { 3 } else { 1 }
}

fn open_session() -> Option<rt::handle::Handle<rt::handle::Channel>> {
    let root = take_root(proto_process::ROOT_LAYER)?;
    session(&root, l::Method::Session.header())
}

pub fn freeze(note: &[u8]) -> i32 {
    let Some(s) = open_session() else {
        say(format_args!("freeze FAILED: no session"));
        return 1;
    };
    let mut w = Writer::new();
    if l::write_freeze(note, &mut w).is_err() {
        say(format_args!("freeze FAILED: the note"));
        return 1;
    }
    let Some(a) = call(&s, w.as_bytes(), rt::handle::Outgoing::new()) else {
        say(format_args!("freeze FAILED: no answer"));
        return 1;
    };
    if a.status() != 0 {
        say(format_args!("freeze refused with {}", a.status()));
        return code_of(a.status());
    }
    let key = match long::Reply::read(a.all()) {
        Ok(long::Reply::Wait(key)) => key,
        Ok(long::Reply::Ready(bytes)) => return result(bytes),
        _ => {
            say(format_args!("freeze FAILED: the reply is no WAIT"));
            return 1;
        }
    };
    let mut take = Writer::new();
    if l::write_key(l::Method::Take, key, &mut take).is_err() {
        return 1;
    }
    for _ in 0..3000 {
        let Some(a) = call(&s, take.as_bytes(), rt::handle::Outgoing::new()) else {
            say(format_args!("freeze FAILED: no answer to TAKE"));
            return 1;
        };
        if a.status() != 0 {
            say(format_args!("freeze refused with {}", a.status()));
            return code_of(a.status());
        }
        match long::Reply::read(a.all()) {
            Ok(long::Reply::Ready(bytes)) => return result(bytes),
            Ok(long::Reply::Armed) => {
                unsafe extern "C" {
                    fn usleep(micros: u32) -> core::ffi::c_int;
                }
                // SAFETY: a plain call.
                unsafe { usleep(5_000) };
            }
            _ => {
                say(format_args!("freeze FAILED: the reply to TAKE"));
                return 1;
            }
        }
    }
    say(format_args!("freeze FAILED: the job did not end"));
    1
}

fn result(bytes: &[u8]) -> i32 {
    match l::Frozen::read(bytes) {
        Ok(f) if !f.sealed.is_sealed() => {
            say(format_args!(
                "freeze ok frozen={} live={}",
                f.sealed.number, f.live
            ));
            0
        }
        Ok(_) => {
            say(format_args!("freeze FAILED: the layer is sealed in part A"));
            1
        }
        Err(_) => {
            say(format_args!("freeze FAILED: the record is none"));
            1
        }
    }
}

pub fn list(frozen: u32, live: u32) -> i32 {
    let Some(s) = open_session() else {
        say(format_args!("list FAILED: no session"));
        return 1;
    };
    let (mut first, mut packages, mut seen_frozen, mut last_live, mut count) =
        (0u32, 0u32, 0u32, None, 0u32);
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
            match e.kind {
                l::KIND_PACKAGES => packages += 1,
                l::KIND_FROZEN => seen_frozen += 1,
                l::KIND_LIVE => last_live = Some(e.number),
                _ => {}
            }
        }
        if next == 0 {
            let ok = packages == 1 && seen_frozen == frozen && last_live == Some(live);
            say(format_args!(
                "list {} packages={packages} frozen={seen_frozen} live={last_live:?} entries={count}",
                if ok { "ok" } else { "FAILED" }
            ));
            return if ok { 0 } else { 1 };
        }
        first = next;
    }
    1
}
