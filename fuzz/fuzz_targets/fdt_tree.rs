// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The device tree reader of the kernel's boot path (`kboot`): the header, the reservation block,
//! the walk of the structure block and the boot information built from it.
//!
//! No panic and no read outside the blob. A tree that opens is walked: the depth never passes the
//! limit, every node ends once, every name and value lies inside the blob, and the reservations
//! stop at the end of the blob. The boot information of a tree that gives it stays inside its
//! tables: the seed region is in the blob, the memory the kernel may use (`usable`) lies inside
//! the memory of the tree and clear of the ranges that are not to be mapped.

#![no_main]

use kboot::bootinfo;
use kboot::fdt::{Event, Fdt, MAX_DEPTH};
use kboot::memmap::usable;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(fdt) = Fdt::new(data) else {
        let _ = kboot::fdt::total_size_from_header(data);
        return;
    };
    let range = data.as_ptr_range();
    let inside = |s: &[u8]| s.as_ptr() >= range.start && s.as_ptr_range().end <= range.end;
    let mut depth = 0usize;
    let walked = fdt.walk(|event| match event {
        Event::BeginNode { name, depth: d } => {
            depth += 1;
            assert_eq!(d, depth);
            assert!(d <= MAX_DEPTH);
            assert!(inside(name.as_bytes()));
        }
        Event::Prop { name, value } => {
            assert!(inside(name.as_bytes()) && inside(value));
        }
        Event::EndNode => depth -= 1,
    });
    if walked.is_ok() {
        assert_eq!(depth, 0, "every node ends");
    }
    let mut pairs = 0;
    for (address, size) in fdt.reservations() {
        let _ = address.checked_add(size);
        pairs += 1;
        assert!(pairs <= data.len() / 16 + 1);
    }
    let Ok(info) = bootinfo::parse(&fdt) else {
        return;
    };
    if let Some(seed) = info.seed {
        assert!(seed.size > 0 && seed.end() <= data.len() as u64);
    }
    let memory = info.memory.as_slice();
    let no_map = info.no_map.as_slice();
    if let Ok(list) = usable::<32>(memory, no_map) {
        let mut last_end = 0;
        for (i, r) in list.as_slice().iter().enumerate() {
            assert!(r.size > 0);
            assert!(i == 0 || r.base >= last_end, "in order, no overlap");
            last_end = r.end();
            // Ranges that overlap are joined, so a region may span several of them.
            let mut at = r.base;
            while at < r.end() {
                at = memory
                    .iter()
                    .filter(|m| m.base <= at && at < m.end())
                    .map(|m| m.end())
                    .max()
                    .expect("every byte of a region is memory");
            }
            assert!(
                no_map
                    .iter()
                    .all(|n| n.size == 0 || r.end() <= n.base || n.end() <= r.base)
            );
        }
    }
});
