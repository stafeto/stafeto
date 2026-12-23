// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! When a datagram socket is writable: the queue of sending takes the longest datagram
//! (`proto_net::DATAGRAM_MAX`), by the stack's `has_room`. These are its tests: it says what
//! `enqueue` then does, whatever the ring holds.

#[cfg(test)]
mod tests {
    use smoltcp::storage::{PacketBuffer, PacketMetadata};

    const LONGEST: usize = 1472;

    fn buffer(bytes: usize) -> PacketBuffer<'static, ()> {
        PacketBuffer::new(
            vec![PacketMetadata::EMPTY; 16].leak(),
            vec![0; bytes].leak(),
        )
    }

    #[test]
    fn a_queue_with_records_free_and_no_bytes_has_no_room() {
        let mut queue = buffer(16 * 1024);
        for _ in 0..11 {
            queue.enqueue(LONGEST, ()).unwrap();
        }
        assert!(!queue.is_full() && !queue.has_room(LONGEST));
        assert!(queue.has_room(100));
    }

    #[test]
    fn has_room_says_what_enqueue_does() {
        for bytes in [4 * 1024, 16 * 1024] {
            let mut queue = buffer(bytes);
            let mut seed = 1u32;
            for _ in 0..20_000 {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                let size = match seed >> 16 & 3 {
                    0 => LONGEST,
                    1 => (seed >> 18) as usize % 64,
                    _ => (seed >> 18) as usize % (LONGEST + 1),
                };
                if seed >> 8 & 3 == 0 {
                    let _ = queue.dequeue();
                    continue;
                }
                let says = queue.has_room(size);
                assert_eq!(queue.enqueue(size, ()).is_ok(), says, "{size} of {bytes}");
            }
        }
    }
}
