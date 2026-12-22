// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the session of the tunnel service with the network service (feature
//! `session-probe`, run by `cargo xtask net-wgd`): every method of the protocol outside the
//! three that `wgd` uses, a socket and a connect to the address of the metadata service among
//! them, and numbers that name no method. The network service answers NOT_ALLOWED to each.

use abi::MESSAGE_MAX;
use proto_net::sockets::{self, Request};
use proto_net::{Address, Method};
use proto_wire::{Header, Reader, Writer};
use rt::Handle;
use rt::handle::Channel;
use rt::sys;

const USED: [Method; 3] = [Method::Attach, Method::PortHold, Method::Join];
const NONE: [u16; 4] = [0, 45, 61, 64];
/// The methods of the protocol that only a probe build of the network service serves. The
/// service answers UNKNOWN_METHOD to them and to the numbers of `NONE` before any session is
/// asked for a right; every other method is answered NOT_ALLOWED.
const PROBE_ONLY: [Method; 5] = [
    Method::Hold,
    Method::PingWire,
    Method::Ping,
    Method::Crash,
    Method::BootData,
];

/// The status of the answer and the word after it, when the answer has one.
fn code(net: &Handle<Channel>, request: &[u8]) -> (Option<u32>, Option<u32>) {
    let Ok(reply) = sys::send(net, request) else {
        return (None, None);
    };
    let mut buffer = [0; MESSAGE_MAX];
    let mut r = Reader::new(reply.bytes(&mut buffer));
    (r.u32().ok(), r.u32().ok())
}

pub fn run(net: &Handle<Channel>) {
    let mut tried = 0;
    let mut open = 0;
    let mut check = |what: &dyn core::fmt::Debug, unserved: bool, request: &[u8]| {
        tried += 1;
        let (answer, word) = code(net, request);
        let closed = answer == Some(proto_net::NOT_ALLOWED)
            || (unserved && answer == Some(proto_wire::UNKNOWN_METHOD));
        if !closed {
            open += 1;
            rt::println!("wgd: session probe open: {what:?} answered {answer:?}");
        }
        word
    };
    let mut w = Writer::new();
    let socket = Request::Socket {
        family: proto_net::INET,
        kind: sockets::STREAM,
        flags: sockets::NONBLOCK,
    };
    let given = if socket.write(&mut w).is_ok() {
        check(&"Socket", false, w.as_bytes())
    } else {
        None
    };
    // The description the service gave, when it gave one, and the first numbers otherwise.
    for description in [given.unwrap_or(0), 1] {
        let mut w = Writer::new();
        let connect = Request::Connect {
            key: None,
            description,
            address: Address::v4([169, 254, 169, 254], 80),
        };
        if connect.write(&mut w).is_ok() {
            check(&"Connect to 169.254.169.254", false, w.as_bytes());
        }
    }
    for method in Method::ALL {
        if USED.contains(&method) || method == Method::Socket || method == Method::Connect {
            continue;
        }
        let mut w = Writer::new();
        if method.header().write(&mut w).is_ok() {
            check(&method, PROBE_ONLY.contains(&method), w.as_bytes());
        }
    }
    for number in NONE {
        let mut w = Writer::new();
        if Header::new(number, proto_net::VERSION)
            .write(&mut w)
            .is_ok()
        {
            check(&number, true, w.as_bytes());
        }
    }
    if open == 0 {
        rt::println!("wgd: session probe closed {tried} of {tried}");
    } else {
        rt::println!("wgd: session probe left open {open} of {tried}");
    }
}
