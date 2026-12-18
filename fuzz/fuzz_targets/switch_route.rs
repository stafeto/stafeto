// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The frames the switch routes and the frames a consumer sends: a script of operations over
//! tables that keep their flows from one frame to the next. Each operation is one byte
//! (what), a length, and the frame.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netd::switchlogic::route::{self, Decision, Source};
use proto_net::switch::Layout;

mod common;
use common::{Object, Reader, check_sent, shaped, with_tables};

fuzz_target!(|data: &[u8]| {
    let objects: Vec<Object> = (0..3)
        .map(|_| Object::new(Layout::new(256, 64).unwrap()))
        .collect();
    for o in &objects {
        // Cells of FILL, so that deliveries find room.
        let m = o.mem();
        for i in 0..64u32 {
            m.store(o.layout.fill_entry(i), i);
        }
        m.store(proto_net::switch::FILL_HEAD, 64);
    }
    with_tables(&objects, 256, |t| {
        t.poll_rings(|_, _| {});
        let mut r = Reader(data);
        let mut ops = 0;
        while let Some(op) = r.byte() {
            ops += 1;
            if ops > 64 {
                break;
            }
            let Some(frame) = r.bytes(1600) else { break };
            let mut frame = frame.to_vec();
            shaped(&mut frame, r.byte().unwrap_or(0));
            let frame = &frame[..];
            let c = (op >> 4) % 3;
            match op & 0x0f {
                0 => {
                    let d = route::route(t, frame, Source::Wire);
                    route::deliver(t, d, frame);
                }
                1 => {
                    let d = route::route(t, frame, Source::Stack);
                    route::deliver(t, d, frame);
                }
                2 => {
                    let d = route::route(t, frame, Source::Consumer(c));
                    route::deliver(t, d, frame);
                    if let Decision::Consumer { consumer, .. } = d {
                        assert!(t.consumers[usize::from(consumer)].is_some());
                    }
                }
                3 => {
                    let v = route::check_tx(t, c, frame);
                    check_sent(frame, v);
                }
                4 => {
                    let _ = route::check_tx_loop(t, c, frame);
                }
                5 => {
                    let d = route::route_loop(t, frame);
                    route::deliver(t, d, frame);
                }
                6 => {
                    let headers = usize::from(op >> 4) * 8 + 54;
                    if frame.len() >= headers.min(128) && headers <= 120 {
                        let _ = route::check_tso(t, c, frame, headers.min(frame.len()));
                    }
                }
                7 => {
                    t.now = t.now.wrapping_add(u32::from(op >> 4));
                    t.now_ms = t.now_ms.wrapping_add(u32::from(op >> 4) * 1000);
                    route::unpark(t, 4);
                    t.poll_rings(|_, _| {});
                }
                _ => {
                    let _ = netd::frames::target(frame);
                }
            }
        }
    });
});
