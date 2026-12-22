// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

#![no_main]

use libfuzzer_sys::fuzz_target;
use wgd::nat::Nat;

const OWN: [u8; 4] = [10, 0, 2, 15];
const INNER: [u8; 4] = [192, 0, 2, 1];

fn checksum(bytes: &[u8]) -> u16 {
    let mut value = 0u32;
    for (i, b) in bytes.iter().enumerate() {
        value += u32::from(*b) << if i % 2 == 0 { 8 } else { 0 };
        value = (value & 65535) + (value >> 16);
    }
    !(value as u16)
}

// Recompute checksums independently so mutations reach option and state handling.
fn seal(p: &mut [u8]) {
    p[10..12].fill(0);
    let ip = checksum(&p[..20]);
    p[10..12].copy_from_slice(&ip.to_be_bytes());
    let at = match p[9] {
        1 => 22,
        6 => 36,
        _ => 26,
    };
    p[at..at + 2].fill(0);
    let mut buf = Vec::new();
    if p[9] != 1 {
        buf.extend_from_slice(&p[12..20]);
        buf.extend_from_slice(&[0, p[9]]);
        buf.extend_from_slice(&((p.len() - 20) as u16).to_be_bytes());
    }
    buf.extend_from_slice(&p[20..]);
    p[at..at + 2].copy_from_slice(&checksum(&buf).to_be_bytes());
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let mut nat = Nat::block(65024, OWN, 24, 1420).unwrap();
    let mut p = rest.to_vec();
    if mode % 4 == 3 {
        nat.send(&mut p, 0, INNER, 0);
        nat.reply(&mut p, &[INNER], 1);
        return;
    }
    let n = p.len().clamp(40, 1500);
    p.resize(n, 0);
    p[0] = 69;
    p[2..4].copy_from_slice(&(n as u16).to_be_bytes());
    p[6..8].fill(0);
    p[8] = 64;
    p[9] = [1, 6, 17][usize::from(mode % 4)];
    p[12..16].copy_from_slice(&INNER);
    if mode & 4 == 0 {
        p[16..20].copy_from_slice(&[203, 0, 113, 1]);
    }
    let remote: [u8; 4] = p[16..20].try_into().unwrap();
    if p[9] == 1 {
        p[20..22].copy_from_slice(&[8, 0]);
    } else {
        p[20] |= 1;
        p[22] |= 1;
        if p[9] == 6 {
            p[32] |= 0x50;
            p[33] = 2;
        } else {
            p[24..26].copy_from_slice(&((n - 20) as u16).to_be_bytes());
        }
    }
    seal(&mut p);
    let original = p.clone();
    if nat.send(&mut p, 0, INNER, 0).is_none() {
        return;
    }
    assert_eq!(&p[12..16], &OWN);
    assert_eq!(checksum(&p[..20]), 0);
    assert_ne!(&remote[..2], &[169, 254]);
    p[12..16].copy_from_slice(&remote);
    p[16..20].copy_from_slice(&OWN);
    if p[9] == 1 {
        p[20] = 0;
    } else {
        p[20..24].rotate_left(2);
        if p[9] == 6 {
            p[33] = 0x12;
        }
    }
    seal(&mut p);
    let age = u64::from(mode >> 3);
    let expired = p[9] != 17 && age >= 30;
    assert_eq!(
        nat.reply(&mut p, &[INNER], age),
        (!expired).then_some((0, n))
    );
    if !expired {
        assert_eq!(&p[16..20], &INNER);
        if p[9] == 1 {
            assert_eq!(p[24..26], original[24..26]);
        } else {
            assert_eq!(p[22..24], original[20..22]);
        }
        let mut verified = p.clone();
        seal(&mut verified);
        if p[9] == 17 && verified[26..28] == [0, 0] {
            verified[26..28].fill(255);
        }
        assert_eq!(p, verified);
    }
});
