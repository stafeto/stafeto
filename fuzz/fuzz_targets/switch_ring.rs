// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The ring object a consumer shares with the switch, written by the consumer and so by the
//! fuzzer: the object is filled with the input, the switch polls and takes entries from it (the
//! whole path of an entry, `common::take_step`), the consumer pokes words in the object between
//! steps, and the switch delivers frames into it.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netd::switchlogic::route::{self, Source};
use proto_net::switch::{CELL, Layout};

mod common;
use common::{Object, Reader, shaped, take_step, with_tables};

fuzz_target!(|data: &[u8]| {
    let mut r = Reader(data);
    let Some(shape) = r.byte() else { return };
    let rx = 256u32 << (shape & 3);
    let tx = 64u32 << ((shape >> 2) & 3);
    let layout = Layout::new(rx, tx).unwrap();
    let mut object = Object::new(layout);
    let mem = object.mem();
    // The object starts as the input says: the consumer's whole page 0 and as much of the rest
    // as the input fills.
    let init = r.bytes(layout.total()).unwrap_or(&[]);
    object.bytes_mut()[..init.len()].copy_from_slice(init);
    let objects = [object];
    // Attaching writes the sizes into line 0, as the service does when it maps the object.
    with_tables(&objects, 64, |t| {
        let mut scratch = [0u8; CELL];
        let mut steps = 0;
        let mut delivered = Vec::new();
        while let Some(op) = r.byte() {
            steps += 1;
            if steps > 256 {
                break;
            }
            match op & 7 {
                0 | 1 => {
                    t.poll_rings(|_, _| {});
                    take_step(t, 0, &mut scratch);
                }
                2 => {
                    // The consumer writes a word of the object.
                    if let (Some(at), Some(v)) = (r.word(), r.word()) {
                        let at = (usize::from(at) * 4) % (layout.total() - 4);
                        mem.store(at & !3, u32::from(v) | u32::from(op >> 3) << 16);
                    }
                }
                3 => {
                    // The consumer writes a run of bytes (a cell).
                    if let (Some(at), Some(b)) = (r.word(), r.bytes(CELL)) {
                        let mut b = b.to_vec();
                        shaped(&mut b, op >> 3 | 0x0f);
                        let b = &b[..];
                        let at = usize::from(at) * 4
                            % (layout.total() - b.len().min(layout.total() - 1));
                        let at = at.min(layout.total() - b.len());
                        mem.write(at, b);
                    }
                }
                4 => {
                    if let Some(f) = r.bytes(1600) {
                        delivered.push(f.to_vec());
                        let d = route::route(t, f, Source::Wire);
                        route::deliver(t, d, f);
                    }
                }
                5 => {
                    if let Some(x) = t.consumers[0].as_mut() {
                        let _ = x.ring.fill_avail();
                        x.ring.publish();
                        let _ = x.ring.tx_waiting();
                        let _ = x.ring.tx_pending();
                        let _ = x.ring.consumer_idle();
                        x.ring.set_switch_idle(op & 8 != 0);
                    }
                }
                _ => {
                    if let Some(x) = t.consumers[0].as_mut() {
                        for f in delivered.drain(..).take(4) {
                            x.ring.deliver(&f, u16::from(op));
                        }
                    }
                }
            }
        }
    });
});
