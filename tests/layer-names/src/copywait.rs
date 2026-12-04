// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The `copy` series of the probe of the layer service under load (`cargo xtask layer-load`,
//! `/bin/layer-names copy <path>`): the first write open of a name of the lower set, which the
//! service answers COPYING with a ticket, and the wait for the copy. The series prints `copy <path>
//! sent at <ms> ms of uptime` before the open and `copy <path> ended at <ms> ms of uptime` when
//! the wait says the copy is made (the exit code 0), so the probe reads how long a program waited
//! for a copy up. The wait asks WAIT every millisecond.

use super::{NameMethod, call, say, session, take_root, usleep};
use proto_fs::names as n;
use proto_wire::Writer;

/// How many times WAIT is asked (a millisecond apart) before the copy counts as lost.
const POLLS: u32 = 120_000;

pub fn copy(path: &[u8]) -> i32 {
    let text = core::str::from_utf8(path).unwrap_or("?");
    super::freeze::timed(format_args!("copy {text}"), || run(path))
}

fn run(path: &[u8]) -> i32 {
    let Some(root) = take_root(proto_process::ROOT_LAYER) else {
        say(format_args!("copy FAILED: no root"));
        return 1;
    };
    let Some(names) = session(&root, NameMethod::Session.header()) else {
        say(format_args!("copy FAILED: no session"));
        return 1;
    };
    let mut w = Writer::new();
    if n::write_open(proto_fs::WRITE_ONLY, path, &mut w).is_err() {
        say(format_args!("copy FAILED: the path"));
        return 1;
    }
    let ticket = call(&names, w.as_bytes(), rt::handle::Outgoing::new())
        .and_then(|a| n::read_copying(a.all()))
        .and_then(Result::ok);
    let Some(ticket) = ticket else {
        say(format_args!("copy FAILED: the open was not COPYING"));
        return 1;
    };
    for _ in 0..POLLS {
        let mut w = Writer::new();
        if n::write_wait(ticket, &mut w).is_err() {
            return 1;
        }
        let Some(a) = call(&names, w.as_bytes(), rt::handle::Outgoing::new()) else {
            say(format_args!("copy FAILED: no answer"));
            return 1;
        };
        if a.status() != proto_fs::COPYING {
            if a.status() == 0 {
                say(format_args!("copy ok"));
                return 0;
            }
            say(format_args!(
                "copy FAILED: the copy ended with {}",
                a.status()
            ));
            return 1;
        }
        // SAFETY: a plain call of relibc.
        unsafe { usleep(1_000) };
    }
    say(format_args!("copy FAILED: the copy did not end"));
    1
}
