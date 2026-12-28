// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! From the usages of the keyboard page (HID Usage Tables 1.5, chapter 10) to
//! the key numbers of the input protocol (`proto_input`). The numbers were
//! checked against `sys/dev/evdev/input-event-codes.h` of FreeBSD
//! (BSD-2-Clause).

/// The key of a usage, 0 for a usage without one.
pub const fn key(usage: u8) -> u8 {
    TABLE[usage as usize]
}

/// The keys of the modifier byte of a boot report, bit 0 first: the usages
/// E0 to E7.
pub const MODIFIERS: [u8; 8] = [29, 42, 56, 125, 97, 54, 100, 126];

/// The keys of the usages from 04 on, sixteen to a row.
const ROWS: [(u8, &[u8]); 10] = [
    // a to p.
    (
        0x04,
        &[
            30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, 49, 24, 25,
        ],
    ),
    // q to z, 1 to 6.
    (
        0x14,
        &[16, 19, 31, 20, 22, 47, 17, 45, 21, 44, 2, 3, 4, 5, 6, 7],
    ),
    // 7 to 0, Enter, Escape, Backspace, Tab, space, - = [ ] \, the key beside
    // Enter of other layouts, ;
    (
        0x24,
        &[8, 9, 10, 11, 28, 1, 14, 15, 57, 12, 13, 26, 27, 43, 43, 39],
    ),
    // ' ` , . / Caps Lock, F1 to F10.
    (
        0x34,
        &[
            40, 41, 51, 52, 53, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68,
        ],
    ),
    // F11, F12, Print Screen to Page Down, the arrows, Num Lock.
    (
        0x44,
        &[
            87, 88, 99, 70, 119, 110, 102, 104, 111, 107, 109, 106, 105, 108, 103, 69,
        ],
    ),
    // The keypad.
    (
        0x54,
        &[
            98, 55, 74, 78, 96, 79, 80, 81, 75, 76, 77, 71, 72, 73, 82, 83,
        ],
    ),
    // The key beside the left Shift, Application, Power, keypad =, F13 to F24.
    (
        0x64,
        &[
            86, 127, 116, 117, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194,
        ],
    ),
    // Execute, Help, Menu, Select, Stop to Find, Mute, the volume.
    (
        0x74,
        &[
            0, 138, 139, 0, 128, 129, 131, 137, 133, 135, 136, 113, 115, 114,
        ],
    ),
    // Keypad comma, then International1 to 6.
    (0x85, &[121, 0, 89, 93, 124, 92, 94, 95]),
    // LANG1 to LANG5.
    (0x90, &[122, 123, 90, 91, 85]),
];

const TABLE: [u8; 256] = {
    let mut table = [0; 256];
    let mut row = 0;
    while row < ROWS.len() {
        let (first, keys) = ROWS[row];
        let mut i = 0;
        while i < keys.len() {
            table[first as usize + i] = keys[i];
            i += 1;
        }
        row += 1;
    }
    let mut i = 0;
    while i < MODIFIERS.len() {
        table[0xe0 + i] = MODIFIERS[i];
        i += 1;
    }
    table
};
