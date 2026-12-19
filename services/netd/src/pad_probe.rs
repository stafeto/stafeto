// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Exercise the real port and switch ring before the Virtio probe starts.
//! A fixed delay stands in for the ENA completions absent on QEMU.

use netd::switchlogic::{
    ring::{ConsumerRing, Mem, Poll, Tx},
    zc::Table,
};
use proto_net::switch::{self as sw, Layout};
use virtio_net::port::Port;

pub fn run() {
    const L: Layout = Layout::new(256, 256).unwrap();
    static mut MEMORY: [u32; L.total() / 4] = [0; L.total() / 4];
    static PAGES: Table = Table::new();
    assert!(PAGES.push(&[4096; 128]));
    for enabled in [false, true] {
        let base = (&raw mut MEMORY).cast::<u8>();
        // SAFETY: one startup thread owns the aligned object. Both views
        // live only for this trial and use the same checked layout.
        let (mem, mut port) = unsafe {
            base.write_bytes(0, L.total());
            (Mem::new(base, L.total()), Port::new(base, L))
        };
        let mut ring = ConsumerRing::new(mem, L).unwrap();
        ring.set_zc(&PAGES);
        ring.set_max_frame(9015);
        let mut passes = 0;
        let mut empty = 0;
        let mut sent = 0;
        let mut pokes = 0;
        for _ in 0..256 {
            ring.set_switch_idle(true);
            for _ in 0..8 {
                let ptr = port.tx_span_big(5400).unwrap();
                // SAFETY: tx_span_big reserved 5400 writable bytes.
                unsafe {
                    *ptr.add(12) = 8;
                    *ptr.add(14) = 0x45;
                    *ptr.add(23) = 6;
                    *ptr.add(46) = 0x50;
                }
                port.tx_submit_big(5400);
            }
            pokes += usize::from(port.tx_flush());
            let tail = mem.load(sw::TX_TAIL);
            for pass in 0..18 {
                if pass == 16 {
                    while ring.zc_complete() {}
                }
                assert_eq!(ring.poll(), Poll::Live);
                passes += 1;
                let before = sent;
                for _ in 0..8 {
                    if enabled {
                        ring.queue_pad();
                    }
                    match ring.take_tx_zc(&mut [0; 5400]) {
                        Tx::Cells(_) | Tx::Frame(_) => sent += 1,
                        Tx::Empty => break,
                        _ => panic!("unexpected TX entry"),
                    }
                }
                empty += usize::from(sent == before);
                ring.publish();
                if pass < 16 && L.tx_run_fits(tail, 3) {
                    assert_eq!(mem.load(sw::TX_TAIL), tail);
                }
                if !ring.tx_pending() {
                    break;
                }
            }
            while ring.zc_complete() {}
            ring.publish();
            assert_eq!(mem.load(sw::TX_TAIL), mem.load(sw::TX_HEAD));
        }
        rt::println!(
            "pad: {} tx {} passes {} empty {} pokes {}",
            enabled as u8,
            sent,
            passes,
            empty,
            pokes
        );
        assert_eq!(sent, 2048);
        assert_eq!(pokes, 256);
        if enabled {
            assert_eq!(passes, 256);
        } else {
            assert!(empty > 0);
        }
    }
    rt::println!("pad: ok");
}
