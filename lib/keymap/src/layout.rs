// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The characters of the two layouts, by the key numbers of the input
//! protocol: `us`, and the Russian arrangement of the letters found on keyboards
//! sold with both. The Cyrillic letters stand here as their code points.

/// The characters of a key: alone and with Shift.
pub type Pair = (char, char);

/// The first key number of each run of [`US`] and [`RU`]: 1 to 0 with - and =,
/// Q to ], A to ` , \ to /, and the key beside the left Shift of an ISO
/// keyboard.
const RUNS: [(u16, usize); 5] = [(2, 12), (16, 12), (30, 12), (43, 11), (86, 1)];
const KEYS: usize = 48;

const fn pairs<const N: usize>(plain: [u32; N], shifted: [u32; N]) -> [Pair; N] {
    let mut out = [('\0', '\0'); N];
    let mut i = 0;
    while i < N {
        // Every value in the tables is a character (a host test reads each).
        out[i] = match (char::from_u32(plain[i]), char::from_u32(shifted[i])) {
            (Some(a), Some(b)) => (a, b),
            _ => ('\0', '\0'),
        };
        i += 1;
    }
    out
}

const fn ascii<const N: usize>(text: &[u8; N]) -> [u32; N] {
    let mut out = [0; N];
    let mut i = 0;
    while i < N {
        out[i] = text[i] as u32;
        i += 1;
    }
    out
}

pub static US: [Pair; KEYS] = pairs(
    ascii(b"1234567890-=qwertyuiop[]asdfghjkl;'`\\zxcvbnm,./<"),
    ascii(b"!@#$%^&*()_+QWERTYUIOP{}ASDFGHJKL:\"~|ZXCVBNM<>?>"),
);

/// The place of each key in the Russian arrangement, in the order of [`US`].
pub static RU: [Pair; KEYS] = pairs(
    [
        // 1 to =
        0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30, 0x2d, 0x3d,
        // Q to ]
        0x439, 0x446, 0x443, 0x43a, 0x435, 0x43d, 0x433, 0x448, 0x449, 0x437, 0x445, 0x44a,
        // A to `
        0x444, 0x44b, 0x432, 0x430, 0x43f, 0x440, 0x43e, 0x43b, 0x434, 0x436, 0x44d, 0x451,
        // \ to /
        0x5c, 0x44f, 0x447, 0x441, 0x43c, 0x438, 0x442, 0x44c, 0x431, 0x44e, 0x2e,
        // The ISO key
        0x2f,
    ],
    [
        0x21, 0x22, 0x2116, 0x3b, 0x25, 0x3a, 0x3f, 0x2a, 0x28, 0x29, 0x5f, 0x2b, 0x419, 0x426,
        0x423, 0x41a, 0x415, 0x41d, 0x413, 0x428, 0x429, 0x417, 0x425, 0x42a, 0x424, 0x42b, 0x412,
        0x410, 0x41f, 0x420, 0x41e, 0x41b, 0x414, 0x416, 0x42d, 0x401, 0x2f, 0x42f, 0x427, 0x421,
        0x41c, 0x418, 0x422, 0x42c, 0x411, 0x42e, 0x2c, 0x7c,
    ],
);

/// The place of a key in a layout.
pub fn place(code: u16) -> Option<usize> {
    let mut start = 0;
    for (first, length) in RUNS {
        if let Some(i) = code.checked_sub(first).map(usize::from)
            && i < length
        {
            return Some(start + i);
        }
        start += length;
    }
    None
}
