// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A session recorded from a real debugger against the simulated target, played
//! again: what the debugger sent goes in, and the server has to answer with the
//! same bytes. The file was written by the example `fake`: `<` marks what the
//! debugger sent and `>` what the server answered.

use gdbproto::{Server, Stop};

mod sim;

/// lldb 2103: attach, the threads, registers and memory read and written, a
/// breakpoint, continue, steps of both threads and detach.
#[test]
fn a_session_of_lldb() {
    let mut target = sim::Fake::new();
    let mut server = Server::new(Stop::Interrupted { thread: 0 });
    let mut said = Vec::new();
    let mut asked = 0;
    for line in include_str!("lldb-2103.txt").lines() {
        let (mark, bytes) = line.split_at(2);
        if mark == "< " {
            assert!(
                said.is_empty(),
                "before {line}: unrecorded replies {said:?}"
            );
            asked += 1;
            let mut link = |b: &[u8]| {
                if b.len() > 1 {
                    said.push(String::from_utf8_lossy(b).into_owned());
                }
            };
            server.input(bytes.as_bytes(), &mut target, &mut link);
            if let Some(stop) = target.pending.take() {
                server.stopped(stop, &mut target, &mut link);
            }
        } else {
            assert_eq!(mark, "> ", "{line}");
            assert!(!said.is_empty(), "no reply for {bytes}");
            assert_eq!(said.remove(0), bytes);
        }
    }
    assert!(said.is_empty());
    assert!(asked > 50);
    assert!(server.done());
}
