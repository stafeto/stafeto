// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Boot reports of a keyboard or a mouse between a device and a reader (`lib/usb`): a byte
//! that picks the device, then steps (a report of any length, a read of a few changes, a new
//! reader, the end of the device). A model of the keys of its own follows the steps: a press is handed
//! out for a key that is up and down on the device, a release for a key that is down and up
//! on the device, a reader that takes everything agrees with the device, and after the end
//! nothing is down.

#![no_main]

use std::collections::BTreeSet;

use libfuzzer_sys::fuzz_target;
use usb::hid::Held;
use usb::keys::key;

fn take(
    held: &mut Held,
    now: &BTreeSet<u16>,
    muted: &BTreeSet<u16>,
    told: &mut BTreeSet<u16>,
) -> bool {
    let now: BTreeSet<u16> = now.difference(muted).copied().collect();
    let Some(change) = held.take() else {
        assert_eq!(*told, now, "the reader and the device disagree");
        return false;
    };
    if change.pressed {
        assert!(now.contains(&change.code) && told.insert(change.code));
    } else {
        assert!(!now.contains(&change.code) && told.remove(&change.code));
    }
    true
}

fuzz_target!(|data: &[u8]| {
    let Some((&kind, mut script)) = data.split_first() else {
        return;
    };
    let mouse = kind & 1 != 0;
    let mut held = Held::default();
    let mut now = BTreeSet::new();
    let mut told = BTreeSet::new();
    let mut muted: BTreeSet<u16> = BTreeSet::new();
    while let Some((&op, rest)) = script.split_first() {
        script = rest;
        match op % 4 {
            0 | 1 => {
                let n = usize::from(op >> 2).min(12).min(script.len());
                let (r, rest) = script.split_at(n);
                script = rest;
                if mouse {
                    assert_eq!(held.mouse(r).is_ok(), r.len() >= 3);
                    if r.len() >= 3 {
                        now = (0..3)
                            .filter(|b| r[0] >> b & 1 != 0)
                            .map(|b| 0x110 + b)
                            .collect();
                    }
                } else {
                    assert_eq!(held.keyboard(r).is_ok(), r.len() >= 8);
                    if r.len() >= 8 && !r[2..8].iter().any(|u| (1..=3).contains(u)) {
                        now = (0..8)
                            .filter(|b| r[0] >> b & 1 != 0)
                            .map(|b| 0xe0 + b)
                            .chain(r[2..8].iter().copied())
                            .map(|usage| u16::from(key(usage)))
                            .filter(|&code| code != 0)
                            .collect();
                    }
                }
            }
            2 => {
                for _ in 0..(op >> 2) % 8 {
                    take(&mut held, &now, &muted, &mut told);
                }
            }
            _ if op & 4 != 0 => {
                held.new_reader();
                told.clear();
                muted = now.clone();
            }
            _ => {
                held.release_all();
                now.clear();
            }
        }
        muted.retain(|code| now.contains(code));
    }
    held.release_all();
    now.clear();
    muted.clear();
    let mut changes = 0;
    while take(&mut held, &now, &muted, &mut told) {
        changes += 1;
        assert!(changes <= 320);
    }
    assert!(told.is_empty());
});
