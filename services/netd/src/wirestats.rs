// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The counts of the wire that STATS answers (#1274). The switch thread counts in words of its
//! own and publishes them here once a step, the ENA admin thread adds what the device dropped,
//! and any instance reads them with no lock. Totals since the start of the service, no address
//! and no port.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

/// What crossed the wire: bytes of Ethernet frames without the check sum, packets, and dropped
/// packets counted apart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
}

/// The counting of the Virtio switch.
impl Totals {
    /// A frame of the stack went out.
    pub fn sent(&mut self, bytes: usize) {
        self.tx_packets += 1;
        self.tx_bytes += bytes as u64;
    }

    /// A frame of a consumer went out.
    pub fn sent_consumer(&mut self, bytes: usize) {
        if cfg!(feature = "break-net-bytes-consumer") {
            self.tx_packets += 1;
        } else {
            self.sent(bytes);
        }
    }

    /// A frame to send went nowhere.
    pub fn refused(&mut self) {
        self.tx_dropped += 1;
    }

    /// A frame came in (a frame the device merged counts once).
    pub fn received(&mut self, bytes: usize) {
        self.rx_packets += 1;
        self.rx_bytes += bytes as u64;
    }

    /// A frame that came in went nowhere and was not counted as received.
    pub fn unreceived(&mut self) {
        self.rx_dropped += 1;
    }

    /// A frame counted as received went nowhere: it counts as dropped, and its bytes stay.
    pub fn lost(&mut self) {
        self.rx_packets -= 1;
        self.rx_dropped += 1;
    }
}

/// The published words, on a line of their own.
#[repr(align(64))]
pub struct Published {
    /// Set by a driver that counts.
    present: AtomicBool,
    start_ns: AtomicU64,
    words: [AtomicU64; 6],
    /// The packets the device itself dropped, and its last report (`device_dropped`).
    device: [AtomicU64; 2],
    reported: [AtomicU64; 2],
}

pub static WIRE: Published = Published::new();

impl Published {
    pub const fn new() -> Published {
        Published {
            present: AtomicBool::new(false),
            start_ns: AtomicU64::new(0),
            words: [const { AtomicU64::new(0) }; 6],
            device: [const { AtomicU64::new(0) }; 2],
            reported: [const { AtomicU64::new(0) }; 2],
        }
    }

    /// The start of this instance of the service.
    pub fn started(&self, ns: u64) {
        self.start_ns.store(ns, Relaxed);
    }

    /// The totals of the switch thread, its only writer.
    pub fn publish(&self, t: &Totals) {
        let words = [
            t.rx_bytes,
            t.tx_bytes,
            t.rx_packets,
            t.tx_packets,
            t.rx_dropped,
            t.tx_dropped,
        ];
        for (word, value) in self.words.iter().zip(words) {
            word.store(value, Relaxed);
        }
        self.present.store(true, Relaxed);
    }

    /// The drops the device counts itself, received and to send, since its last reset: the
    /// total here keeps growing through a reset. One writer, the admin thread.
    pub fn device_dropped(&self, now: [u64; 2]) {
        for (k, &now) in now.iter().enumerate() {
            let before = self.reported[k].load(Relaxed);
            if now == before {
                continue;
            }
            let more = now.checked_sub(before).unwrap_or(now);
            self.device[k].store(self.device[k].load(Relaxed).wrapping_add(more), Relaxed);
            self.reported[k].store(now, Relaxed);
        }
    }

    /// Whether a driver counts, the start of the instance and the totals.
    pub fn read(&self) -> (bool, u64, Totals) {
        let word = |k: usize| self.words[k].load(Relaxed);
        let totals = Totals {
            rx_bytes: word(0),
            tx_bytes: word(1),
            rx_packets: word(2),
            tx_packets: word(3),
            rx_dropped: word(4).wrapping_add(self.device[0].load(Relaxed)),
            tx_dropped: word(5).wrapping_add(self.device[1].load(Relaxed)),
        };
        (
            self.present.load(Relaxed),
            self.start_ns.load(Relaxed),
            totals,
        )
    }
}

impl Default for Published {
    fn default() -> Published {
        Published::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_present_until_a_driver_publishes() {
        let p = Published::new();
        p.started(7);
        assert_eq!(p.read(), (false, 7, Totals::default()));
        let t = Totals {
            rx_bytes: 1,
            tx_bytes: 2,
            rx_packets: 3,
            tx_packets: 4,
            rx_dropped: 5,
            tx_dropped: 6,
        };
        p.publish(&t);
        assert_eq!(p.read(), (true, 7, t));
    }

    #[test]
    fn the_switch_counts_each_frame_once() {
        let mut t = Totals::default();
        t.sent(100);
        t.sent_consumer(200);
        t.refused();
        t.received(1514);
        t.received(60);
        t.lost();
        t.unreceived();
        let expected = Totals {
            rx_bytes: 1574,
            tx_bytes: 300,
            rx_packets: 1,
            tx_packets: 2,
            rx_dropped: 2,
            tx_dropped: 1,
        };
        assert_eq!(t, expected);
    }

    #[test]
    fn the_drops_of_the_device_grow_through_a_reset() {
        let p = Published::new();
        p.publish(&Totals::default());
        p.device_dropped([10, 1]);
        p.device_dropped([15, 1]);
        // The device was reset and counts anew.
        p.device_dropped([2, 0]);
        let t = p.read().2;
        assert_eq!((t.rx_dropped, t.tx_dropped), (17, 1));
    }
}
