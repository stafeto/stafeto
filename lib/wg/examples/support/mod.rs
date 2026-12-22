// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Helpers of the examples that play a peer of the tunnel service: hex lines, checksums and the
//! IPv4 packets of the probes.
#![allow(dead_code)]

pub const SOURCE: [u8; 4] = [192, 0, 2, 1];
pub const REMOTE: [u8; 4] = [203, 0, 113, 1];
pub const PORT: u16 = 40000;

pub fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex digit"))
        .collect()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn checksum(parts: &[&[u8]]) -> [u8; 2] {
    let mut sum = 0u32;
    let mut odd = None;
    for byte in parts.iter().flat_map(|p| p.iter().copied()) {
        match odd.take() {
            None => odd = Some(byte),
            Some(high) => sum += u32::from(u16::from_be_bytes([high, byte])),
        }
    }
    if let Some(high) = odd {
        sum += u32::from(high) << 8;
    }
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    (!(sum as u16)).to_be_bytes()
}

pub fn ipv4(protocol: u8, body: &[u8]) -> Vec<u8> {
    let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, protocol, 0, 0];
    ip.extend_from_slice(&SOURCE);
    ip.extend_from_slice(&REMOTE);
    ip[2..4].copy_from_slice(&((20 + body.len()) as u16).to_be_bytes());
    let sum = checksum(&[&ip]);
    ip[10..12].copy_from_slice(&sum);
    ip.extend_from_slice(body);
    ip
}

pub fn udp(challenge: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&PORT.to_be_bytes());
    body.extend_from_slice(&9000u16.to_be_bytes());
    body.extend_from_slice(&((8 + challenge.len()) as u16).to_be_bytes());
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(challenge);
    let length = (body.len() as u16).to_be_bytes();
    let sum = checksum(&[&SOURCE, &REMOTE, &[0, 17], &length, &body]);
    body[6..8].copy_from_slice(&sum);
    ipv4(17, &body)
}

pub fn echo(challenge: &[u8]) -> Vec<u8> {
    let mut body = vec![8, 0, 0, 0, 0x04, 0xd2, 0, 42];
    body.extend_from_slice(challenge);
    let sum = checksum(&[&body]);
    body[2..4].copy_from_slice(&sum);
    ipv4(1, &body)
}
