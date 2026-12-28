// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The seeds of `usb_descriptors`, `hid_reports` and `usb_session`: descriptors and boot
//! reports written from USB 2.0 and HID 1.11, a keyboard, a mouse, a combined device and a
//! hub, and scripts of plugging them.

use std::path::Path;

fn boot(number: u8, protocol: u8, address: u8) -> Vec<u8> {
    [
        &[9, 4, number, 0, 1, 3, 1, protocol, 0][..],
        &[9, 0x21, 0x11, 0x01, 0, 1, 0x22, 63, 0],
        &[7, 5, address, 3, 8, 0, 10],
    ]
    .concat()
}

/// The byte of speed and class, then a configuration of the parts.
fn configuration(head: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let total = ((9 + body.len()) as u16).to_le_bytes();
    let mut out = vec![head, 9, 2, total[0], total[1], 1, 1, 0, 0xa0, 50];
    out.extend(body);
    out
}

pub fn write(root: &Path, put: fn(&Path, &str, &str, &[u8])) {
    let hub_interface: &[u8] = &[9, 4, 0, 0, 1, 9, 0, 0, 0, 7, 5, 0x81, 3, 1, 0, 12];
    let device: &[u8] = &[
        1, 18, 1, 0, 2, 0, 0, 0, 8, 0x34, 0x12, 0x78, 0x56, 0, 1, 1, 2, 0, 1,
    ];
    for (name, bytes) in [
        ("keyboard", configuration(0, &[&boot(0, 1, 0x81)])),
        ("mouse", configuration(1, &[&boot(0, 2, 0x81)])),
        (
            "combined",
            configuration(1, &[&boot(0, 1, 0x81), &boot(1, 2, 0x82)]),
        ),
        ("hub", configuration(0x80 | 2, &[hub_interface])),
        ("device", device.to_vec()),
        (
            "hub_descriptor",
            vec![0x81, 9, 0x29, 4, 0x41, 0, 50, 100, 0, 0xff],
        ),
    ] {
        put(root, "usb_descriptors", name, &bytes);
    }
    // A report step: the operation byte holds the length, 8 or 3.
    let k = |m: u8, a: u8, b: u8| [8 << 2, m, 0, a, b, 0, 0, 0, 0];
    let read: &[u8] = &[7 << 2 | 2];
    let typing = [
        &[0][..],
        &k(2, 4, 0),
        read,
        &k(2, 4, 5),
        &k(0, 1, 1),
        read,
        &k(0, 0, 0),
        read,
        &k(2, 4, 0),
        &[7],
        read,
        &k(0, 0, 0),
        read,
        &[3],
    ]
    .concat();
    put(root, "hid_reports", "typing", &typing);
    let buttons = [
        &[1][..],
        &[3 << 2, 1, 5, 0xfb],
        read,
        &[3 << 2, 0, 0, 0],
        read,
    ]
    .concat();
    put(root, "hid_reports", "buttons", &buttons);
    // usb_session: the context size, then steps of an operation, a path, what the operation
    // reads and the time in units of 8 ms.
    let session: [&[u8]; 6] = [
        &[0],
        // A keyboard at root port 2, a report, its removal.
        &[0, 0, 0, 0, 100],
        &[2, 0, 100],
        // A hub of high speed there, a low-speed mouse behind it.
        &[0, 0, 3, 0, 150],
        &[8, 1, 1, 0, 150],
        &[0x1b, 1, 0, 1, 1, 0, 20],
    ];
    put(root, "usb_session", "plug", &session.concat());
    put(
        root,
        "usb_session",
        "faults",
        &[1, 5, 0, 2, 0, 0, 0, 0, 100, 2, 0, 100, 5, 0, 0, 200],
    );
}
