// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The server over TCP with a simulated target, to try a debugger on it:
//! `cargo run -p gdbproto --example fake -- 1234`, then `gdb-remote 1234` in
//! lldb. Each packet goes to stderr, the debugger's after `<` and the server's
//! after `>`.

use gdbproto::{Server, Stop};
use std::io::{Read, Write};
use std::net::TcpListener;

#[path = "../tests/sim/mod.rs"]
mod sim;

fn show(mark: char, bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    if text.len() > 1 {
        eprintln!("{mark} {text}");
    }
}

fn main() -> std::io::Result<()> {
    let port = std::env::args().nth(1).unwrap_or_else(|| "1234".into());
    let listener = TcpListener::bind(format!("127.0.0.1:{port}"))?;
    let (mut stream, _) = listener.accept()?;
    let mut target = sim::Fake::new();
    let mut server = Server::new(Stop::Interrupted { thread: 0 });
    let mut buf = [0; 4096];
    while !server.done() {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        show('<', &buf[..n]);
        let mut out = Vec::new();
        server.input(&buf[..n], &mut target, &mut |b: &[u8]| {
            show('>', b);
            out.extend_from_slice(b);
        });
        if let Some(stop) = target.pending.take() {
            server.stopped(stop, &mut target, &mut |b: &[u8]| {
                show('>', b);
                out.extend_from_slice(b);
            });
        }
        stream.write_all(&out)?;
    }
    Ok(())
}
