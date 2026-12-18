// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What netd decides from the bytes of a frame of the wire or of the stack: the buffer the device
//! filled (`rx_frame`, `classify`), the destination (`target`, `answered`, `route`), the sums and
//! the headers of virtio, the lines that tell a DHCP frame, the merged frame the driver cuts
//! (`cut`), and the frame of the segmentation offload (`tso`).

#![no_main]

use libfuzzer_sys::fuzz_target;
use netd::{frames, lines};
use virtio_net::cut::{Frame2, Plan};
use virtio_net::frames as vf;
use virtio_net::tso;

fuzz_target!(|data: &[u8]| {
    let Some((&shape, rest)) = data.split_first() else {
        return;
    };
    let used = if shape & 0x80 != 0 {
        rest.len()
    } else {
        usize::from(shape) * 16
    };
    let _ = frames::classify(rest, used);
    let _ = vf::parse_header(rest);
    let _ = vf::sum_checked(rest);
    let _ = vf::rx_frame(rest, used);
    let frame = rest.get(vf::HDR_LEN.min(rest.len())..).unwrap_or(&[]);

    // The decisions from the headers.
    let _ = frames::martian(frame);
    let own = [[10, 0, 2, 15], [127, 0, 0, 1]];
    let _ = frames::arp_claims(frame, &own);
    let _ = frames::route(frame, [0x52, 0x54, 0, 1, 2, 3], &own);
    let dest = frames::target(frame);
    for routed in [false, true] {
        let _ = frames::answered(dest, routed, frame);
    }
    let _ = lines::is_dhcp_client_frame(frame);
    let _ = lines::is_dhcp_server_frame(frame);
    let _ = lines::second_device_takes(frame, shape & 1 != 0);

    // The sums and the packet.
    let _ = vf::ipv4_ends(frame);
    let _ = vf::packet(frame);
    let _ = vf::is_tcp(frame);
    let _ = vf::verify_header(frame);
    let _ = vf::verify_sums(frame);
    let _ = vf::partial_place(frame);
    let _ = vf::checksum(frame);
    let mut copy = frame.to_vec();
    vf::fill_sums(&mut copy);
    let mut copy = frame.to_vec();
    let _ = vf::fill_partial(&mut copy);
    let mut copy = frame.to_vec();
    let c = vf::fill_pseudo(&mut copy);
    if let Some(c) = c {
        vf::complete(&mut copy, c);
    }
    if let Some(h) = vf::parse_header(rest) {
        let mut copy = frame.to_vec();
        let _ = vf::complete_received(&mut copy, &h);
    }
    let mut buf = vec![0u8; vf::BUFFER_LEN];
    let _ = vf::tx_prepare(&mut buf, frame.len());

    // The segmentation offload of a frame to send.
    let mss = u16::from_le_bytes([shape, rest.first().copied().unwrap_or(0)]) % 1600;
    let head = &frame[..frame.len().min(128)];
    if let Ok(h) = tso::parse(head, frame.len(), mss) {
        let mut head = head.to_vec();
        let _ = tso::last_only(&head, &h);
        tso::put_pseudo(&mut head[..h.headers], &h);
        let _ = tso::header(&h, mss);
    }

    // The merged frame the driver cuts: two pieces at a point the input picks.
    let at = usize::from(shape) * frame.len() / 256;
    let two = Frame2 {
        head: &frame[..at],
        tail: &frame[at..],
    };
    if let Some(plan) = Plan::new(&two) {
        let mut out = vec![0u8; vf::MAX_FRAME + 128];
        for k in 0..plan.segments().min(4) {
            let _ = plan.build(&two, k, &mut out);
        }
        let _ = plan.build(&two, plan.segments(), &mut out);
    }
});
