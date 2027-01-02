// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Writes the seed corpus of every target into `fuzz/seeds/<target>/`: the frames the probes of
//! the network use (`rawframe`: ARP request and reply, SYN, ACK, FIN and RST segments), a UDP
//! datagram, an ICMP echo, a DHCP discover, offer and ack, a frame of the segmentation offload,
//! the files of `netd.conf` the host tests use; the descriptors and boot reports of USB. `cargo run --release --bin seeds` from `fuzz/`.

use rawframe::{ACK, FIN, RST, SYN, Segment, arp_reply, arp_request};
#[path = "seeds_formats.rs"]
mod formats;
#[path = "seeds_usb.rs"]
mod usb_seeds;
use std::fs;
use std::path::Path;

const OWN_MAC: [u8; 6] = [0x52, 0x54, 0, 1, 2, 3];
const OWN_IP: [u8; 4] = [10, 0, 2, 15];
const PEER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 9];
const PEER_IP: [u8; 4] = [203, 0, 113, 9];

fn ip_frame(src: ([u8; 6], [u8; 4]), dst: ([u8; 6], [u8; 4]), proto: u8, part: &[u8]) -> Vec<u8> {
    let mut f = [dst.0.as_slice(), &src.0, &[8, 0]].concat();
    let total = (20 + part.len()) as u16;
    f.extend([
        0x45,
        0,
        (total >> 8) as u8,
        total as u8,
        0,
        0,
        0x40,
        0,
        64,
        proto,
        0,
        0,
    ]);
    f.extend([src.1, dst.1].concat());
    let sum = rawframe::checksum(&f[14..34], 0);
    f[24..26].copy_from_slice(&sum.to_be_bytes());
    f.extend(part);
    f
}

fn udp(sport: u16, dport: u16, body: &[u8]) -> Vec<u8> {
    let mut p = [sport.to_be_bytes(), dport.to_be_bytes()].concat();
    p.extend(((8 + body.len()) as u16).to_be_bytes());
    p.extend([0, 0]);
    p.extend(body);
    p
}

fn dhcp(op: u8, kind: u8, with_options: bool) -> Vec<u8> {
    let mut m = vec![0u8; 240];
    m[0] = op;
    m[1] = 1;
    m[2] = 6;
    m[4..8].copy_from_slice(&[0x39, 0x03, 0xf3, 0x26]);
    if op == 2 {
        m[16..20].copy_from_slice(&OWN_IP);
    }
    m[28..34].copy_from_slice(&OWN_MAC);
    m[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    m.extend([53, 1, kind]);
    if with_options {
        m.extend([
            1, 4, 255, 255, 255, 0, 3, 4, 10, 0, 2, 2, 6, 8, 10, 0, 2, 3, 8, 8, 8, 8, 51, 4, 0, 0,
            0x0e, 0x10,
        ]);
        m.extend([54, 4, 10, 0, 2, 2]);
    }
    m.push(255);
    m
}

fn tso_frame(data: usize) -> Vec<u8> {
    let mut tcp = vec![0u8; 20 + data];
    tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[13] = ACK;
    ip_frame((OWN_MAC, OWN_IP), (PEER_MAC, PEER_IP), 6, &tcp)
}

fn put(root: &Path, target: &str, name: &str, bytes: &[u8]) {
    let dir = root.join(target);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(name), bytes).unwrap();
}

/// A script entry: the operation byte, a length, the frame (`switch_route` adds a byte of `shaped` bits after it).
fn entry(op: u8, f: &[u8]) -> Vec<u8> {
    [&[op][..], &(f.len() as u16).to_le_bytes(), f].concat()
}

/// The Bluetooth chip: a limit of ACL data and a timed stream of packets; a firmware file made up
/// by hand, never a real one.
fn bluetooth(root: &Path) {
    // Each byte of a stream after a step of time.
    let timed = |limit: u16, stream: &[u8]| -> Vec<u8> {
        let mut input = limit.to_le_bytes().to_vec();
        input.extend(stream.iter().flat_map(|&b| [1, b]));
        input
    };
    let events = [
        4, 0x0e, 4, 1, 0x03, 0x0c, 0, 4, 0x0e, 4, 0, 0x03, 0x0c, 0, 4, 0x3e, 3, 2, 1, 0,
    ];
    put(root, "bt_h4", "events", &timed(u16::MAX, &events));
    put(root, "bt_h4", "acl", &timed(27, &[2, 1, 0, 2, 0, 7, 8]));
    // A command of a client, which the filter takes.
    put(root, "bt_h4", "scan", &[1, 0x0b, 0x20, 7, 0, 160, 0, 48, 0, 1, 0]);
    let file = [
        0x4c, 0xfc, 6, 0, 0x10, 0x20, 0, 0xaa, 0xbb, 0x4e, 0xfc, 4, 0xff, 0xff, 0xff, 0xff, 0, 0,
    ];
    put(root, "bt_hcd", "made_up", &file);
}

/// The Wi-Fi chip: a made up list of cores, and steps of a run with a command and its answer,
/// an event, a list of a frame of several and a scan.
fn wifi(root: &Path) {
    let words: [u32; 12] = [
        0x0008_2901, 0x1500_4001, 0x1800_2005, 0x1810_2085, 0x0008_3e01, 0x0700_4001, 0x3,
        0x1800_3005, 0x1810_30c5, 0xf, 0, 0,
    ];
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    put(root, "cyw_erom", "cores", &bytes);
    let step = |what: u8, bytes: &[u8]| -> Vec<u8> {
        let len = (bytes.len() as u16).to_le_bytes();
        [&[1, what, len[0], len[1]][..], bytes].concat()
    };
    // The header of a frame of the chip; the target writes its length and check.
    let framed = |channel: u8, data: &[u8]| -> Vec<u8> {
        [&[0, 0, 0, 0, 0, channel, 0, 12, 0, 6, 0, 0][..], data].concat()
    };
    let mut event = vec![0x20, 0, 0, 0];
    event.extend([0; 12]);
    event.extend([0x88, 0x6c, 0x80, 1, 0, 0, 0, 0, 0x10, 0x18, 0, 1, 0, 2, 0, 0]);
    event.extend(69u32.to_be_bytes());
    event.extend([0; 12]);
    event.extend(0u32.to_be_bytes());
    event.extend([0; 24]);
    let mut answer = vec![0; 16];
    answer[10] = 1;
    answer.extend([2, 0, 0, 0, 0, 1]);
    let run = [
        step(5, &[]),
        step(2, &[5]),
        step(1, &framed(0, &answer)),
        step(1, &framed(1, &event)),
        step(3, &[0; 60]),
    ]
    .concat();
    put(root, "cyw_link", "run", &run);
    // A scan, the wanted network, fakes past the size of the list, and data past the window.
    let scan = [
        step(5, &[]),
        step(6, &[0, 1, 0xb0, 1]),
        step(6, &[1, 10, 0xec, 79]),
        step(6, &[1, 1, 0xec, 1]),
        step(7, &[]),
        step(5, &[]),
        step(3, &[0; 60]),
        step(3, &[0; 60]),
        step(3, &[0; 60]),
        step(3, &[0; 60]),
        step(8, &[]),
    ]
    .concat();
    put(root, "cyw_link", "scan", &scan);
    let list = [&framed(0x83, &[100, 0, 88, 0])[..]].concat();
    put(root, "cyw_link", "list", &step(1, &list));
}

/// The streams of the screen console: the recordings of the host tests of textscreen, each
/// after a header that picks a shape, a cut and a bound.
fn textscreen(root: &Path) {
    let dir = root.join("textscreen");
    fs::create_dir_all(&dir).unwrap();
    let recordings: [(&str, &[u8]); 3] = [
        ("vi", include_bytes!("../lib/textscreen/recordings/vi.bin")),
        ("less", include_bytes!("../lib/textscreen/recordings/less.bin")),
        ("top", include_bytes!("../lib/textscreen/recordings/top.bin")),
    ];
    for (n, (name, bytes)) in recordings.into_iter().enumerate() {
        let n = n as u8;
        let head = [n, 180, 40, n, 100, 1, 0, 8];
        fs::write(dir.join(name), [&head[..], bytes].concat()).unwrap();
    }
}

fn main() {
    let root = Path::new("seeds");
    wifi(root);
    textscreen(root);
    bluetooth(root);
    let seg = |s, d, sp, dp, flags| {
        Segment {
            src_mac: s,
            dst_mac: d,
            src_ip: if s == PEER_MAC { PEER_IP } else { OWN_IP },
            dst_ip: if s == PEER_MAC { OWN_IP } else { PEER_IP },
            src_port: sp,
            dst_port: dp,
            seq: 1000,
            ack: 0,
            flags,
        }
        .frame()
    };
    let mut wire: Vec<(&str, Vec<u8>)> = vec![
        ("arp_request", arp_request(PEER_MAC, PEER_IP, OWN_IP)),
        ("arp_reply", arp_reply(PEER_MAC, PEER_IP, OWN_MAC, OWN_IP)),
        ("syn_8080", seg(PEER_MAC, OWN_MAC, 40000, 8080, SYN)),
        ("ack_8080", seg(PEER_MAC, OWN_MAC, 40000, 8080, ACK)),
        ("fin_8080", seg(PEER_MAC, OWN_MAC, 40000, 8080, FIN | ACK)),
        ("rst_8080", seg(PEER_MAC, OWN_MAC, 40000, 8080, RST)),
        ("syn_closed", seg(PEER_MAC, OWN_MAC, 40000, 9, SYN)),
        ("out_syn", seg(OWN_MAC, PEER_MAC, 49152, 80, SYN)),
        ("out_ack", seg(OWN_MAC, PEER_MAC, 49152, 80, ACK)),
        (
            "udp_5353",
            ip_frame(
                (PEER_MAC, PEER_IP),
                (OWN_MAC, OWN_IP),
                17,
                &udp(5000, 5353, b"hello"),
            ),
        ),
        (
            "udp_dns",
            ip_frame(
                (PEER_MAC, PEER_IP),
                (OWN_MAC, OWN_IP),
                17,
                &udp(5000, 53, &[0; 20]),
            ),
        ),
        (
            "out_udp",
            ip_frame(
                (OWN_MAC, OWN_IP),
                (PEER_MAC, PEER_IP),
                17,
                &udp(49152, 53, b"query"),
            ),
        ),
        (
            "echo",
            ip_frame(
                (PEER_MAC, PEER_IP),
                (OWN_MAC, OWN_IP),
                1,
                &[8, 0, 0xf7, 0xff, 0, 1, 0, 1],
            ),
        ),
        ("tso_3000", tso_frame(3000)),
        (
            "loop_tcp",
            ip_frame(
                (OWN_MAC, [127, 0, 0, 1]),
                (OWN_MAC, [127, 0, 0, 1]),
                6,
                &seg(PEER_MAC, OWN_MAC, 49152, 8080, SYN)[34..],
            ),
        ),
    ];
    let bcast = [0xff; 6];
    for (name, kind, op, opts) in [
        ("dhcp_discover", 1, 1, false),
        ("dhcp_offer", 2, 2, true),
        ("dhcp_ack", 5, 2, true),
        ("dhcp_nak", 6, 2, false),
    ] {
        let (sport, dport) = if op == 1 { (68, 67) } else { (67, 68) };
        let body = dhcp(op, kind, opts);
        let f = ip_frame(
            (PEER_MAC, [10, 0, 2, 2]),
            (bcast, [255; 4]),
            17,
            &udp(sport, dport, &body),
        );
        put(root, "dhcp_stack", &format!("{name}_raw"), &body);
        wire.push((Box::leak(name.to_string().into_boxed_str()), f));
    }
    for (name, f) in &wire {
        // frames_rx: a shape byte (used = rest), the virtio header, the frame.
        put(
            root,
            "frames_rx",
            name,
            &[&[0x80][..], &[0; 10], &[1, 0], f].concat(),
        );
        put(root, "dhcp_stack", name, &entry(0, f));
        for (i, op) in [0u8, 1, 2, 3, 4, 5].into_iter().enumerate() {
            put(
                root,
                "switch_route",
                &format!("{name}_{i}"),
                &[entry(op, f), vec![0]].concat(),
            );
        }
    }
    let script: Vec<u8> = wire
        .iter()
        .flat_map(|(_, f)| [entry(0, f), vec![0]].concat())
        .collect();
    put(root, "switch_route", "script_wire", &script);
    let script: Vec<u8> = wire
        .iter()
        .flat_map(|(_, f)| [entry(3, f), vec![0]].concat())
        .collect();
    put(root, "switch_route", "script_tx", &script);
    let script: Vec<u8> = wire
        .iter()
        .take(12)
        .flat_map(|(_, f)| entry(0, f))
        .collect();
    put(root, "dhcp_stack", "script", &script);

    // switch_ring: shape, the initial object (empty), then entries a consumer writes: words of
    // TX and deliveries. A frame is delivered, a poll and a take follow.
    for (name, f) in wire.iter().take(4) {
        let mut s = vec![0u8, 0, 0];
        s.push(4);
        s.extend((f.len() as u16).to_le_bytes());
        s.extend(f);
        s.extend([0, 5, 6]);
        put(root, "switch_ring", name, &s);
    }

    for (name, file) in [
        (
            "static",
            &b"address 10.0.2.15/24\ngateway 10.0.2.2\ndns 10.0.2.3\n"[..],
        ),
        ("second", b"address 10.0.2.15/24\naddress1 192.168.9.2/24\n"),
        (
            "tuning",
            b"buffers 64\nswitch 3\nflows 4096\ninstances 2\ntso on\nhandover off\n",
        ),
        ("bad", b"address 300.1.1.1/40\nflows x\n"),
    ] {
        put(root, "netd_conf", name, file);
    }
    for (name, file) in [
        (
            "example",
            &b"peer xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg= 10.8.0.2\n"[..],
        ),
        (
            "full",
            b"# phone\npeer AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI= 10.8.0.2\n# laptop\npeer AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= 10.8.0.3\nidentity boot\nvpc 172.31.0.0/16\n",
        ),
        ("crlf", b"\r\n# note\r\npeer AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= 10.8.0.2\r\nidentity boot"),
        ("repeat", b"peer AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= 10.8.0.2\npeer AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= 10.8.0.3\n"),
        ("private", b"PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n"),
        ("hex", b"peer 0000000000000000000000000000000000000000000000000000000000000001 10.8.0.2\n"),
        ("script", b"#!/bin/sh\n"),
        ("tail_bits", b"peer AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQF= 10.8.0.2\n"),
    ] {
        put(root, "vpn_userdata", name, file);
    }
    println!("seeds written to {}", root.display());
    usb_seeds::write(root, put);
    formats::write_all(root);
}
