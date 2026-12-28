// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Descriptors written from USB 2.0, chapters 9 and 11, and HID 1.11, and
//! hostile ones.

use crate::descriptor::*;
use crate::hid::{Change, Held, Motion, Short};
use crate::hub::{self, HubStatus, PortStatus, Route};
use crate::{Error, Speed, keys};

fn device_bytes(class: u8, packet0: u8) -> Vec<u8> {
    vec![
        18, 1, 0x00, 0x02, class, 0, 0, packet0, 0x34, 0x12, 0x78, 0x56, 0, 1, 1, 2, 0, 1,
    ]
}

fn interface(number: u8, alternate: u8, class: [u8; 3]) -> Vec<u8> {
    vec![9, 4, number, alternate, 1, class[0], class[1], class[2], 0]
}

fn hid_descriptor() -> Vec<u8> {
    vec![9, 0x21, 0x11, 0x01, 0, 1, 0x22, 63, 0]
}

fn endpoint(address: u8, attributes: u8, packet: u16, interval: u8) -> Vec<u8> {
    let p = packet.to_le_bytes();
    vec![7, 5, address, attributes, p[0], p[1], interval]
}

fn configuration(parts: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = parts.concat();
    let total = ((9 + body.len()) as u16).to_le_bytes();
    let mut out = vec![9, 2, total[0], total[1], 2, 1, 0, 0xa0, 50];
    out.extend(body);
    out
}

const KEYBOARD: [u8; 3] = [3, 1, 1];
const MOUSE: [u8; 3] = [3, 1, 2];

fn boot(number: u8, class: [u8; 3], address: u8) -> Vec<u8> {
    [
        interface(number, 0, class),
        hid_descriptor(),
        endpoint(address, 3, 8, 10),
    ]
    .concat()
}

fn served(bytes: &[u8], speed: Speed) -> Vec<(u8, Boot, u8)> {
    match choose(bytes, 0, speed).unwrap() {
        Some(Choice {
            function: Function::Hid(list),
            ..
        }) => list
            .into_iter()
            .flatten()
            .map(|i| (i.number, i.boot, i.endpoint.address))
            .collect(),
        None => Vec::new(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_keyboard_and_a_mouse_give_their_interfaces() {
    let k = configuration(&[boot(0, KEYBOARD, 0x81)]);
    assert_eq!(request_length(&k).unwrap(), k.len() as u16);
    assert_eq!(
        choose(&k, 0, Speed::Low).unwrap(),
        Some(Choice {
            configuration: 1,
            function: Function::Hid([
                Some(Interface {
                    number: 0,
                    boot: Boot::Keyboard,
                    endpoint: Endpoint {
                        address: 0x81,
                        packet: 8,
                        interval: 10
                    }
                }),
                None
            ]),
        })
    );
    let m = configuration(&[boot(0, MOUSE, 0x81)]);
    assert_eq!(served(&m, Speed::Full), [(0, Boot::Mouse, 0x81)]);
}

#[test]
fn a_combined_device_gives_two_interfaces_and_no_more() {
    // A receiver: keyboard, mouse, a vendor interface and a third boot one,
    // with an alternate setting and an OUT endpoint among them.
    let c = configuration(&[
        boot(0, KEYBOARD, 0x81),
        endpoint(0x01, 3, 8, 10),
        boot(1, MOUSE, 0x82),
        [interface(1, 1, MOUSE), endpoint(0x82, 3, 64, 1)].concat(),
        [interface(2, 0, [0xff, 0, 0]), endpoint(0x83, 2, 512, 0)].concat(),
        boot(3, KEYBOARD, 0x84),
    ]);
    assert_eq!(
        served(&c, Speed::Full),
        [(0, Boot::Keyboard, 0x81), (1, Boot::Mouse, 0x82)]
    );
}

#[test]
fn a_hub_gives_its_status_change_endpoint() {
    let c = configuration(&[interface(0, 0, [9, 0, 0]), endpoint(0x81, 3, 1, 12)]);
    assert_eq!(
        choose(&c, CLASS_HUB, Speed::High)
            .unwrap()
            .map(|c| c.function),
        Some(Function::Hub(Endpoint {
            address: 0x81,
            packet: 1,
            interval: 12
        }))
    );
    // A device of another class is no hub, and a hub gives no keyboard.
    assert_eq!(choose(&c, 0, Speed::High).unwrap(), None);
    let k = configuration(&[boot(0, KEYBOARD, 0x81)]);
    assert_eq!(choose(&k, CLASS_HUB, Speed::Full).unwrap(), None);
}

#[test]
fn the_device_descriptor_gives_identity_and_the_first_packet_size() {
    let d = device_bytes(0, 8);
    assert_eq!(max_packet0(&d[..8], Speed::Low), Ok(8));
    assert_eq!(
        device(&d, Speed::Full),
        Ok(Device {
            class: 0,
            max_packet0: 8,
            vendor: 0x1234,
            product: 0x5678,
            configurations: 1
        })
    );
    assert_eq!(max_packet0(&d[..7], Speed::Low), Err(Error::Short));
    assert_eq!(max_packet0(&d, Speed::High), Err(Error::Field));
    assert_eq!(device(&device_bytes(0, 24), Speed::Full), Err(Error::Field));
    assert_eq!(device(&d[..17], Speed::Full), Err(Error::Short));
    let mut none = d.clone();
    none[17] = 0;
    assert_eq!(device(&none, Speed::Full), Err(Error::Field));
}

#[test]
fn a_descriptor_of_length_zero_ends_in_an_error() {
    for length in [0, 1] {
        let c = configuration(&[vec![length, 4, 0, 0], boot(0, KEYBOARD, 0x81)]);
        assert_eq!(choose(&c, 0, Speed::Full).unwrap_err(), Error::Length);
    }
}

#[test]
fn a_descriptor_shorter_than_its_kind_is_refused() {
    let mut short = interface(0, 0, KEYBOARD);
    short[0] = 8;
    let c = configuration(&[short[..8].to_vec()]);
    assert_eq!(choose(&c, 0, Speed::Full), Err(Error::Short));
    let c = configuration(&[interface(0, 0, KEYBOARD), vec![6, 5, 0x81, 3, 8, 0]]);
    assert_eq!(choose(&c, 0, Speed::Full), Err(Error::Short));
    let mut head = configuration(&[]);
    head[0] = 8;
    assert_eq!(request_length(&head), Err(Error::Short));
    head[0] = 9;
    head[2] = 8;
    assert_eq!(request_length(&head), Err(Error::Short));
    head[1] = 4;
    assert_eq!(request_length(&head), Err(Error::Type));
    assert_eq!(request_length(&head[..8]), Err(Error::Short));
    let mut unset = configuration(&[]);
    unset[5] = 0;
    assert_eq!(choose(&unset, 0, Speed::Full), Err(Error::Field));
}

#[test]
fn a_total_length_above_the_answer_reads_the_answer_alone() {
    let mut c = configuration(&[boot(0, KEYBOARD, 0x81)]);
    c[2] = 0xff;
    c[3] = 0xff;
    assert_eq!(request_length(&c), Ok(512));
    assert_eq!(served(&c, Speed::Full), [(0, Boot::Keyboard, 0x81)]);
    // The last descriptor crosses the edge of the answer.
    assert_eq!(served(&c[..c.len() - 1], Speed::Full), []);
}

#[test]
fn an_interface_behind_the_limit_stays_unseen() {
    let filler = vec![interface(2, 0, [0xff, 0, 0]); 56].concat();
    let c = configuration(&[filler, boot(0, KEYBOARD, 0x81)]);
    assert!(c.len() > 512);
    assert_eq!(served(&c, Speed::Full), []);
}

#[test]
fn the_second_reading_alone_decides() {
    let first = configuration(&[boot(0, KEYBOARD, 0x81), boot(1, MOUSE, 0x82)]);
    let length = usize::from(request_length(&first[..9]).unwrap());
    let second = configuration(&[boot(0, MOUSE, 0x83)]);
    let answer = &second[..second.len().min(length)];
    assert_eq!(served(answer, Speed::Full), [(0, Boot::Mouse, 0x83)]);
}

#[test]
fn two_endpoints_of_one_address_give_one_interface_at_most() {
    let c = configuration(&[boot(0, KEYBOARD, 0x81), boot(1, MOUSE, 0x81)]);
    assert_eq!(
        served(&c, Speed::Full),
        [(0, Boot::Keyboard, 0x81)],
        "an address given twice"
    );
    let twice = configuration(&[boot(0, KEYBOARD, 0x81), endpoint(0x81, 3, 8, 10)]);
    assert_eq!(served(&twice, Speed::Full), []);
    let zero = configuration(&[boot(0, KEYBOARD, 0x80)]);
    assert_eq!(served(&zero, Speed::Full), []);
}

fn with_endpoint(packet: u16, interval: u8, speed: Speed) -> usize {
    let c = configuration(&[
        interface(0, 0, KEYBOARD),
        endpoint(0x81, 3, packet, interval),
    ]);
    served(&c, speed).len()
}

#[test]
fn a_packet_smaller_than_the_boot_report_is_refused() {
    for (class, packet, taken) in [
        (KEYBOARD, 7, 0),
        (KEYBOARD, 8, 1),
        (MOUSE, 2, 0),
        (MOUSE, 3, 1),
    ] {
        let c = configuration(&[interface(0, 0, class), endpoint(0x81, 3, packet, 10)]);
        assert_eq!(
            served(&c, Speed::Full).len(),
            taken,
            "a packet of {packet} bytes"
        );
    }
}

#[test]
fn an_address_with_a_reserved_bit_is_refused() {
    for address in [0x91, 0xa1, 0xc1, 0xf1] {
        let c = configuration(&[boot(0, KEYBOARD, address)]);
        assert_eq!(served(&c, Speed::Full), [], "address {address:#x}");
    }
}

#[test]
fn a_hub_at_low_speed_is_refused() {
    let c = configuration(&[interface(0, 0, [9, 0, 0]), endpoint(0x81, 3, 1, 12)]);
    assert_eq!(choose(&c, CLASS_HUB, Speed::Low), Err(Error::Field));
}

#[test]
fn a_port_names_a_speed_its_hub_can_carry() {
    let port = |status: u16| {
        let s = status.to_le_bytes();
        PortStatus::read(&[s[0], s[1], 0, 0]).unwrap()
    };
    assert_eq!(port(0x003).speed(Speed::Full), Ok(Speed::Full));
    assert_eq!(port(0x203).speed(Speed::High), Ok(Speed::Low));
    assert_eq!(
        port(0x403).speed(Speed::Full),
        Err(Error::Field),
        "high speed behind a full-speed hub"
    );
    assert_eq!(port(0x603).speed(Speed::High), Err(Error::Field));
}

#[test]
fn the_change_of_the_hub_itself_is_told() {
    assert!(hub::hub_changed(&[0x01]), "bit 0 of the bitmap");
    assert!(!hub::hub_changed(&[0x02]) && !hub::hub_changed(&[]));
    let s = HubStatus::read(&[0x03, 0, 0xff, 0]).unwrap();
    assert!(s.power_lost() && s.over_current());
    assert_eq!(s.change, 3);
    assert_eq!(HubStatus::read(&[0; 3]), Err(Error::Short));
    let ports = |n| hub::hub(&[9, 0x29, n, 0, 0, 0, 0]).unwrap().status_bytes();
    assert_eq!((ports(7), ports(8), ports(15)), (1, 2, 2));
}

#[test]
fn a_packet_of_no_bytes_or_too_many_is_refused() {
    for (packet, speed) in [
        (0, Speed::Full),
        (65, Speed::Full),
        (9, Speed::Low),
        (0x0840, Speed::High),
    ] {
        assert_eq!(
            with_endpoint(packet, 4, speed),
            0,
            "packet of {packet} bytes at {speed:?}"
        );
    }
    assert_eq!(with_endpoint(64, 4, Speed::High), 1);
}

#[test]
fn an_interval_out_of_range_is_refused() {
    for (interval, speed) in [(0, Speed::Low), (0, Speed::High), (17, Speed::High)] {
        assert_eq!(
            with_endpoint(8, interval, speed),
            0,
            "interval {interval} at {speed:?}"
        );
    }
    assert_eq!(with_endpoint(8, 255, Speed::Full), 1);
    assert_eq!(with_endpoint(8, 16, Speed::High), 1);
}

#[test]
fn a_hub_descriptor_keeps_the_limits() {
    // Four ports, power port by port, think time 2, 50 * 2 ms.
    let d = [9, 0x29, 4, 0x41, 0, 50, 100, 0x00, 0xff];
    assert_eq!(
        hub::hub(&d),
        Ok(hub::Hub {
            ports: 4,
            port_power: true,
            think_time: 2,
            power_good_ms: 100
        })
    );
    let mut many = d;
    many[2] = 255;
    many[5] = 255;
    let h = hub::hub(&many).unwrap();
    assert_eq!((h.ports, h.power_good_ms), (15, 510), "a hub of 255 ports");
    let mut none = d;
    none[2] = 0;
    assert_eq!(hub::hub(&none), Err(Error::Field));
    assert_eq!(hub::hub(&d[..6]), Err(Error::Short));
    let mut short = d;
    short[0] = 6;
    assert_eq!(hub::hub(&short), Err(Error::Short));
    short[1] = 0x21;
    assert_eq!(hub::hub(&short), Err(Error::Type));
}

#[test]
fn a_chain_of_hubs_ends_at_five() {
    let mut route = Route::default();
    for port in 1..=5 {
        route = route.child(port).unwrap();
    }
    assert_eq!((route.string, route.hubs), (0x54321, 5));
    assert_eq!(route.child(1), None, "a sixth hub");
    assert_eq!(Route::default().child(0), None);
    assert_eq!(Route::default().child(16), None);
}

#[test]
fn a_port_tells_its_state_and_the_hub_its_changed_ports() {
    let p = PortStatus::read(&[0x03, 0x03, 0x11, 0x00]).unwrap();
    assert!(p.connected() && p.enabled() && p.powered());
    assert!(!p.in_reset() && !p.over_current());
    assert_eq!((p.speed(Speed::Full), p.change), (Ok(Speed::Low), 0x11));
    let fast = PortStatus::read(&[0x01, 0x05, 0, 0]).unwrap();
    assert_eq!(fast.speed(Speed::High), Ok(Speed::High));
    assert_eq!(PortStatus::read(&[1, 1, 0]), Err(Error::Short));
    assert_eq!(hub::changed_ports(&[0xff, 0xff], 4), 0x1e);
    assert_eq!(hub::changed_ports(&[0x02], 15), 2);
    assert_eq!(hub::changed_ports(&[0x00, 0x80], 255), 0x8000);
    assert_eq!(hub::changed_ports(&[], 4), 0);
}

fn taken(held: &mut Held) -> Vec<(u16, bool)> {
    std::iter::from_fn(|| held.take())
        .map(|Change { code, pressed }| (code, pressed))
        .collect()
}

fn keyboard(modifiers: u8, usages: &[u8]) -> [u8; 8] {
    let mut r = [modifiers, 0, 0, 0, 0, 0, 0, 0];
    r[2..2 + usages.len()].copy_from_slice(usages);
    r
}

#[test]
fn a_keyboard_report_gives_presses_and_releases() {
    let mut h = Held::default();
    h.keyboard(&keyboard(0x02, &[0x04])).unwrap();
    assert_eq!(taken(&mut h), [(42, true), (30, true)]);
    h.keyboard(&keyboard(0x02, &[0x04])).unwrap();
    assert_eq!(taken(&mut h), []);
    h.keyboard(&keyboard(0x80, &[0x05])).unwrap();
    assert_eq!(
        taken(&mut h),
        [(30, false), (42, false), (126, true), (48, true)]
    );
    h.release_all();
    assert_eq!(taken(&mut h), [(48, false), (126, false)]);
    assert!(!h.take_lost());
}

#[test]
fn a_roll_over_report_changes_nothing() {
    let mut h = Held::default();
    h.keyboard(&keyboard(0, &[0x04, 0x05])).unwrap();
    taken(&mut h);
    for usages in [
        [1; 6],
        [2; 6],
        [3; 6],
        [1, 1, 1, 1, 1, 0],
        [4, 5, 1, 0, 0, 0],
    ] {
        h.keyboard(&keyboard(0x02, &usages)).unwrap();
        assert_eq!(taken(&mut h), [], "a roll over released keys");
    }
}

#[test]
fn a_new_reader_hears_nothing_of_the_keys_already_down() {
    let mut h = Held::default();
    h.keyboard(&keyboard(0x02, &[0x04])).unwrap();
    taken(&mut h);
    h.keyboard(&keyboard(0x02, &[])).unwrap();
    h.new_reader();
    assert_eq!(taken(&mut h), [], "a key held before the reader");
    assert!(!h.take_lost());
    h.keyboard(&keyboard(0x02, &[0x05])).unwrap();
    assert_eq!(taken(&mut h), [(48, true)]);
    h.keyboard(&keyboard(0, &[])).unwrap();
    assert_eq!(taken(&mut h), [(48, false)], "a release nobody pressed");
    h.keyboard(&keyboard(0x02, &[])).unwrap();
    assert_eq!(taken(&mut h), [(42, true)]);
    assert!(!h.take_lost());
}

#[test]
fn a_short_report_is_dropped() {
    let mut h = Held::default();
    h.keyboard(&keyboard(0, &[0x04])).unwrap();
    taken(&mut h);
    assert_eq!(h.keyboard(&[0; 7]), Err(Short), "a short report was taken");
    assert_eq!(h.mouse(&[0; 2]), Err(Short));
    assert_eq!(taken(&mut h), []);
}

#[test]
fn a_mouse_report_gives_buttons_and_movement() {
    let mut h = Held::default();
    assert_eq!(
        h.mouse(&[0xfd, 0x81, 0x7f, 9]),
        Ok(Motion { x: -127, y: 127 })
    );
    assert_eq!(taken(&mut h), [(0x110, true), (0x112, true)]);
    assert_eq!(h.mouse(&[0x02, 0, 0]), Ok(Motion::default()));
    assert_eq!(
        taken(&mut h),
        [(0x110, false), (0x112, false), (0x111, true)]
    );
}

#[test]
fn a_change_nobody_took_is_marked_lost() {
    let mut h = Held::default();
    h.keyboard(&keyboard(0, &[0x04])).unwrap();
    h.keyboard(&keyboard(0, &[])).unwrap();
    assert_eq!(
        (taken(&mut h), h.take_lost()),
        (vec![], true),
        "a press nobody saw"
    );
    assert!(!h.take_lost());
    h.keyboard(&keyboard(0, &[0x04])).unwrap();
    taken(&mut h);
    h.keyboard(&keyboard(0, &[])).unwrap();
    h.keyboard(&keyboard(0, &[0x04])).unwrap();
    assert_eq!((taken(&mut h), h.take_lost()), (vec![], true));
}

/// A second record of the table: by the order of the letters on the keys and
/// of the usages in the chapter.
#[test]
fn the_key_table_agrees_with_a_second_record() {
    let rows = [("qwertyuiop", 16), ("asdfghjkl", 30), ("zxcvbnm", 44)];
    for (letters, first) in rows {
        for (i, c) in letters.bytes().enumerate() {
            assert_eq!(keys::key(0x04 + c - b'a'), first + i as u8, "{}", c as char);
        }
    }
    for digit in 0..10 {
        assert_eq!(keys::key(0x1e + digit), 2 + digit);
    }
    for f in 0..10 {
        assert_eq!(keys::key(0x3a + f), 59 + f);
    }
    assert_eq!((keys::key(0x44), keys::key(0x45)), (87, 88));
    for f in 0..12 {
        assert_eq!(keys::key(0x68 + f), 183 + f);
    }
    // Enter, Escape, Backspace, Tab, space; the arrows: right, left, down, up.
    let named = [(0x28, 28), (0x29, 1), (0x2a, 14), (0x2b, 15), (0x2c, 57)];
    for (usage, key) in named
        .into_iter()
        .chain([(0x4f, 106), (0x50, 105), (0x51, 108), (0x52, 103)])
        .chain([(0x39, 58), (0x53, 69), (0x58, 96), (0x62, 82), (0x63, 83)])
        .chain([(0xe0, 29), (0xe1, 42), (0xe2, 56), (0xe3, 125)])
        .chain([(0xe4, 97), (0xe5, 54), (0xe6, 100), (0xe7, 126)])
    {
        assert_eq!(keys::key(usage), key, "{usage:#x}");
    }
    // The first four usages name no key, and neither does the reserved space.
    for usage in [0, 1, 2, 3, 0x95, 0xdf, 0xe8, 0xff] {
        assert_eq!(keys::key(usage), 0, "{usage:#x}");
    }
}

/// Every prefix and every single changed byte of a sound configuration.
#[test]
fn no_prefix_and_no_changed_byte_panics() {
    let c = configuration(&[boot(0, KEYBOARD, 0x81), boot(1, MOUSE, 0x82)]);
    for n in 0..=c.len() {
        let _ = choose(&c[..n], 0, Speed::Full);
    }
    for at in 0..c.len() {
        for value in 0..=255 {
            let mut changed = c.clone();
            changed[at] = value;
            let _ = choose(&changed, 0, Speed::High);
            let _ = choose(&changed, CLASS_HUB, Speed::Full);
        }
    }
}
