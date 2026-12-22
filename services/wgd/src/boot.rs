// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Public boot data. Build the private WGD1 representation only inside wgd.

use super::{Ip, Key, MAX, Tunnel, Zeroizing};
use core::net::Ipv4Addr;

const HEADER: usize = 43;
const ROW: usize = 68;
const SIZE: usize = HEADER + MAX * ROW;

pub fn public_text(key: &Key) -> impl core::fmt::Display {
    struct Public([u8; 44]);
    impl core::fmt::Display for Public {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str(core::str::from_utf8(&self.0).map_err(|_| core::fmt::Error)?)
        }
    }
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = [b'='; 44];
    for (i, part) in key.chunks(3).enumerate() {
        let mut word = [0; 4];
        word[1..1 + part.len()].copy_from_slice(part);
        let word = u32::from_be_bytes(word);
        for j in 0..=part.len() {
            out[i * 4 + j] = ABC[((word >> (18 - 6 * j)) & 63) as usize];
        }
    }
    Public(out)
}

fn ip(s: &str) -> Option<Ip> {
    Some(s.parse::<Ipv4Addr>().ok()?.octets())
}

fn parse(data: &[u8], out: &mut [u8; SIZE]) -> Option<usize> {
    if data.len() > 16 * 1024 || !data.is_ascii() {
        return None;
    }
    let text = core::str::from_utf8(data).ok()?;
    let mut lines = text.lines();
    let header = lines.next()?.strip_prefix("VPC ")?;
    let (base, bits) = header.split_once('/')?;
    if bits.len() > 2 || bits.starts_with('0') || !bits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    out[..4].copy_from_slice(b"WGD1");
    out[36..40].copy_from_slice(&ip(base)?);
    out[40] = bits.parse().ok()?;
    out[41..43].copy_from_slice(&1420u16.to_be_bytes());
    let mut end = HEADER;
    for line in lines {
        if line.len() > 85 {
            return None;
        }
        let (key, addr) = line.strip_prefix("Peer ")?.split_once(' ')?;
        if key.len() != 64 || !key.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f')) {
            return None;
        }
        let row = out.get_mut(end..end + ROW)?;
        for (i, byte) in row[..32].iter_mut().enumerate() {
            *byte = u8::from_str_radix(&key[i * 2..i * 2 + 2], 16).ok()?;
        }
        row[32..36].copy_from_slice(&ip(addr)?);
        end += ROW;
    }
    (end > HEADER).then_some(end)
}

impl Tunnel {
    /// `private` and `seed` must come from separate seeded draws.
    pub fn from_boot(
        data: &[u8],
        private: &Zeroizing<Key>,
        seed: Key,
        own: Ip,
        mac: [u8; 6],
        first: u16,
    ) -> Option<Self> {
        let mut file = Zeroizing::new([0; SIZE]);
        let end = parse(data, &mut file)?;
        file[4..36].copy_from_slice(private.as_ref());
        Self::new(&file[..end], seed, own, mac, first)
    }

    pub fn public_key(&self) -> Key {
        self.listener.public()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{format, string::String};

    fn boot(data: &[u8], secret: u8) -> Option<Key> {
        Tunnel::from_boot(
            data,
            &Zeroizing::new([secret; 32]),
            [7; 32],
            [10, 0, 2, 15],
            [2; 6],
            64512,
        )
        .map(|t| t.public_key())
    }

    #[test]
    fn only_public_peers() {
        assert_eq!(
            format!("{}", public_text(&[255; 32])),
            "//////////////////////////////////////////8="
        );
        let mut config = String::from("VPC 10.0.0.0/16\n");
        assert!(boot(config.as_bytes(), 2).is_none());
        for n in 1..=9 {
            config.push_str(&format!("Peer {n:064x} 192.0.2.{n}\n"));
            assert_eq!(boot(config.as_bytes(), 2).is_some(), n <= MAX);
        }
        let good = format!("VPC 10.0.0.0/16\nPeer {:064x} 192.0.2.1\n", 1234);
        let first = boot(good.as_bytes(), 2).unwrap();
        assert_ne!(first, boot(good.as_bytes(), 3).unwrap());
        assert!(boot(good.as_bytes(), 0).is_none());
        for bad in [
            "PrivateKey = forbidden",
            "PresharedKey = forbidden",
            "Unknown x",
            "Peer short 192.0.2.2",
            "VPC 10.0.0.0/16",
            "\0",
            "",
        ] {
            assert!(boot(format!("{good}{bad}\n").as_bytes(), 2).is_none());
        }
        for bad in ["+1", "33", "01", "0"] {
            assert!(boot(good.replace("/16", &format!("/{bad}")).as_bytes(), 2).is_none());
        }
        assert!(boot(&[b'a'; 16385], 2).is_none());
        assert!(boot(&[0xff; 64], 2).is_none());
    }
}
