// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `data-die clean|unclean [<ms>]`: the data file service ends on the name `/.die-clean` (its volume
//! is put away first, the window saved, as at the stop of init) or `/.die` (as a kill leaves it), and
//! the probe times the first change the new instance accepts. The program waits `<ms>` first (a copy
//! of the shell that runs beside it is then under way in the layer service). It prints `data-die
//! <kind> sent at <ms> ms of uptime` and `data-die <kind> first write at <ms> ms of uptime, <n> ms
//! after the end, <n> WALKING answers`. The layer service meets the end of the data service at its
//! next call and ends too; init starts both again (the feature `probe-restart` of the data service).

use super::{call, say};
use crate::restart::{pause_ms, try_data};
use proto_wire::Writer;

fn up_ms() -> u64 {
    rt::time::ticks_to_ns(rt::time::now()) / 1_000_000
}

/// One MKDIR on a session of the data service: the status of the answer, or None when the session
/// is dead.
fn mkdir(data: &rt::handle::Handle<rt::handle::Channel>, path: &[u8]) -> Option<u32> {
    let mut w = Writer::new();
    proto_data::mkdir(path, 0o755, &mut w).ok()?;
    call(data, w.as_bytes(), rt::handle::Outgoing::new()).map(|a| a.status())
}

pub fn run(kind: &[u8], wait_ms: u32) -> i32 {
    let (name, target): (&str, &[u8]) = match kind {
        b"clean" => ("clean", b"/.die-clean"),
        b"unclean" => ("unclean", b"/.die"),
        _ => {
            say(format_args!("data-die FAILED: clean or unclean"));
            return 2;
        }
    };
    let Some(data) = try_data() else {
        say(format_args!("data-die FAILED: no session"));
        return 1;
    };
    if wait_ms > 0 {
        pause_ms(wait_ms);
    }
    let sent = up_ms();
    say(format_args!("data-die {name} sent at {sent} ms of uptime"));
    // A directory of its own for each end: the name has the uptime of the send.
    let mut dir_buf = [0u8; 40];
    let dir = {
        use core::fmt::Write as _;
        struct Buf<'a>(&'a mut [u8], usize);
        impl core::fmt::Write for Buf<'_> {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let n = s.len().min(self.0.len() - self.1);
                self.0[self.1..self.1 + n].copy_from_slice(&s.as_bytes()[..n]);
                self.1 += n;
                Ok(())
            }
        }
        let mut b = Buf(&mut dir_buf, 0);
        let _ = write!(b, "/dd-{name}-{sent}");
        let n = b.1;
        &dir_buf[..n]
    };
    let mut w = Writer::new();
    let _ = proto_data::open(target, proto_data::READ, 0, &mut w);
    if call(&data, w.as_bytes(), rt::handle::Outgoing::new()).is_some() {
        say(format_args!("data-die FAILED: the service answered"));
        return 1;
    }
    // A session of the new instance, then the change: WALKING until the walk of the volume ends.
    let mut walking = 0u32;
    for _ in 0..30_000 {
        let Some(session) = try_data() else {
            pause_ms(10);
            continue;
        };
        match mkdir(&session, dir) {
            Some(0) => {
                let now = up_ms();
                say(format_args!(
                    "data-die {name} first write at {now} ms of uptime, {} ms after the end, {walking} WALKING answers",
                    now - sent
                ));
                return 0;
            }
            Some(code) if code == proto_data::WALKING => {
                walking += 1;
                pause_ms(20);
            }
            Some(code) => {
                say(format_args!("data-die FAILED: status {code}"));
                return 1;
            }
            None => pause_ms(10),
        }
    }
    say(format_args!("data-die FAILED: no first write in 300 s"));
    1
}
