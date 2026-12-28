// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The descriptors and hub data of a USB device (`lib/usb`): a byte of speed and class, then
//! the bytes the device answered. A second reader, which shares no code with `choose`, must
//! find every chosen interface and endpoint among the bytes, with the values the host may poll.

#![no_main]

use libfuzzer_sys::fuzz_target;
use usb::Speed;
use usb::descriptor::{Function, choose, device, max_packet0, request_length};
use usb::hub::{HubStatus, PortStatus, Route, changed_ports, hub, hub_changed};

/// The descriptors of the bytes, as far as they are whole.
fn split(mut bytes: &[u8]) -> Vec<&[u8]> {
    let mut all = Vec::new();
    while bytes.len() >= 2 && bytes[0] >= 2 && usize::from(bytes[0]) <= bytes.len() {
        let (d, rest) = bytes.split_at(usize::from(bytes[0]));
        all.push(d);
        bytes = rest;
    }
    all
}

fuzz_target!(|data: &[u8]| {
    let Some((&head, bytes)) = data.split_first() else {
        return;
    };
    let speed = [Speed::Low, Speed::Full, Speed::High][usize::from(head % 3)];
    let class = if head & 0x80 != 0 { 9 } else { 0 };

    let _ = max_packet0(bytes, speed);
    let _ = device(bytes, speed);
    if let Ok(n) = request_length(bytes) {
        assert!((9..=512).contains(&n));
    }
    if let Ok(h) = hub(bytes) {
        assert!((1..=15).contains(&h.ports));
        assert!((100..=510).contains(&h.power_good_ms));
    }
    if let Ok(port) = PortStatus::read(bytes)
        && let Ok(found) = port.speed(speed)
    {
        assert!(found != Speed::High || speed == Speed::High);
    }
    let _ = HubStatus::read(bytes);
    assert_eq!(
        hub_changed(bytes),
        bytes.first().is_some_and(|b| b & 1 != 0)
    );
    let ports = head & 0x1f;
    assert!(u32::from(changed_ports(bytes, ports)) < 2 << ports.min(15));
    let mut route = Route::default();
    for &port in bytes.iter().take(64) {
        if let Some(next) = route.child(port) {
            route = next;
        }
        assert!(route.hubs <= 5 && route.string < 1 << 20);
    }

    let Ok(Some(choice)) = choose(bytes, class, speed) else {
        return;
    };
    let total = usize::from(u16::from_le_bytes([bytes[2], bytes[3]]));
    let all = split(&bytes[..total.min(bytes.len()).min(512)]);
    assert_eq!(choice.configuration, bytes[5]);
    let chosen: Vec<(Option<u8>, [u8; 3], usb::descriptor::Endpoint)> = match choice.function {
        Function::Hub(e) => vec![(None, [9, 0, 0], e)],
        Function::Hid(list) => list
            .into_iter()
            .flatten()
            .map(|i| {
                let protocol = match i.boot {
                    usb::descriptor::Boot::Keyboard => 1,
                    usb::descriptor::Boot::Mouse => 2,
                };
                (Some(i.number), [3, 1, protocol], i.endpoint)
            })
            .collect(),
    };
    assert!(!chosen.is_empty());
    assert!(class != 9 || speed != Speed::Low);
    let records = endpoints(&all);
    for (k, (number, class, e)) in chosen.iter().enumerate() {
        let limit = if speed == Speed::Low { 8 } else { 64 };
        assert!(e.address & 0x80 != 0 && e.address & 0x0f != 0 && e.address & 0x70 == 0);
        let report = match (number, class[2]) {
            (None, _) => 1,
            (_, 1) => 8,
            _ => 3,
        };
        assert!((report..=limit).contains(&e.packet));
        assert!(e.interval >= 1 && (speed != Speed::High || e.interval <= 16));
        assert!(
            chosen[..k]
                .iter()
                .all(|c| c.2.address != e.address && (number.is_none() || c.0 != *number))
        );
        assert!(
            records.iter().any(|r| {
                r.first
                    && number.is_none_or(|n| r.interface[2] == n)
                    && r.interface[5] == class[0]
                    && (number.is_none() || r.interface[6..8] == class[1..])
                    && r.endpoint[2] == e.address
                    && r.endpoint[3] & 3 == 3
                    && u16::from_le_bytes([r.endpoint[4], r.endpoint[5]]) == e.packet
                    && r.endpoint[6] == e.interval
            }),
            "a chosen endpoint the bytes do not hold: {e:?}"
        );
    }
});

/// An endpoint of an interface of alternate setting 0.
struct Record<'a> {
    interface: &'a [u8],
    endpoint: &'a [u8],
    /// No endpoint of alternate setting 0 before it has the address.
    first: bool,
}

fn endpoints<'a>(all: &[&'a [u8]]) -> Vec<Record<'a>> {
    let mut interface = None;
    let mut records: Vec<Record<'a>> = Vec::new();
    for &d in all {
        if d[1] == 4 && d.len() >= 9 {
            interface = (d[3] == 0).then_some(d);
        } else if let (5, true, Some(interface)) = (d[1], d.len() >= 7, interface) {
            let first = records.iter().all(|r| r.endpoint[2] & 0x8f != d[2] & 0x8f);
            records.push(Record {
                interface,
                endpoint: d,
                first,
            });
        }
    }
    records
}
