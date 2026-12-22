// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Public boot data. Build the private WGD1 representation only inside wgd.

use super::{Ip, Key, MAX, Tunnel, Zeroizing};

const HEADER: usize = 43;
const ROW: usize = 68;
const SIZE: usize = HEADER + MAX * ROW;

pub fn public_text(key: &Key) -> impl core::fmt::Display {
    struct Public([u8; vpn_userdata::KEY_TEXT]);
    impl core::fmt::Display for Public {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str(core::str::from_utf8(&self.0).map_err(|_| core::fmt::Error)?)
        }
    }
    Public(vpn_userdata::key_text(key))
}

/// The private WGD1 file of the user data `data` (`vpn_userdata`). The network the peers cannot
/// reach is the `vpc` line when there is one and the network of the lease (`own` with `prefix`)
/// otherwise. `Err` holds the error of the user data, which the caller prints.
fn parse(
    data: &[u8],
    own: Ip,
    prefix: u8,
    out: &mut [u8; SIZE],
) -> Result<usize, vpn_userdata::Error> {
    let read = vpn_userdata::parse(data)?;
    let (base, bits) = match read.vpc {
        Some(v) => (v.base, v.prefix),
        None => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            ((u32::from_be_bytes(own) & mask).to_be_bytes(), prefix)
        }
    };
    out[..4].copy_from_slice(b"WGD1");
    out[36..40].copy_from_slice(&base);
    out[40] = bits;
    out[41..43].copy_from_slice(&1420u16.to_be_bytes());
    let mut end = HEADER;
    for peer in read.peers() {
        let row = &mut out[end..end + ROW];
        row[..32].copy_from_slice(&peer.key);
        row[32..36].copy_from_slice(&peer.address);
        end += ROW;
    }
    Ok(end)
}

impl Tunnel {
    /// `private` and `seed` must come from separate seeded draws. `data` is the user data
    /// (`vpn_userdata`) and `prefix` the length of the prefix of the lease of `own`. `None` for
    /// data that is wrong; `user_data_error` gives the reason in words.
    pub fn from_boot(
        data: &[u8],
        private: &Zeroizing<Key>,
        seed: Key,
        own: Ip,
        prefix: u8,
        mac: [u8; 6],
        first: u16,
    ) -> Option<Self> {
        let mut file = Zeroizing::new([0; SIZE]);
        let end = parse(data, own, prefix, &mut file).ok()?;
        file[4..36].copy_from_slice(private.as_ref());
        Self::new(&file[..end], seed, own, mac, first)
    }

    /// The error of the user data `data`, if there is one. Its text holds no key and no address.
    pub fn user_data_error(data: &[u8]) -> Option<vpn_userdata::Error> {
        vpn_userdata::parse(data).err()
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
            24,
            [2; 6],
            64512,
        )
        .map(|t| t.public_key())
    }

    fn peer(n: u8, address: u8) -> String {
        format!("peer {} 192.0.2.{address}\n", public_text(&[n; 32]))
    }

    #[test]
    fn only_public_peers() {
        assert_eq!(
            format!("{}", public_text(&[255; 32])),
            "//////////////////////////////////////////8="
        );
        let mut config = String::new();
        assert!(boot(config.as_bytes(), 2).is_none());
        for n in 1..=9u8 {
            config.push_str(&peer(n, n));
            assert_eq!(boot(config.as_bytes(), 2).is_some(), usize::from(n) <= MAX);
        }
        let good = peer(7, 1);
        let first = boot(good.as_bytes(), 2).unwrap();
        assert_ne!(first, boot(good.as_bytes(), 3).unwrap());
        assert!(boot(good.as_bytes(), 0).is_none());
        for bad in [
            "PrivateKey = forbidden",
            "PresharedKey = forbidden",
            "Unknown x",
            "peer short 192.0.2.2",
            "\0",
        ] {
            assert!(boot(format!("{good}{bad}\n").as_bytes(), 2).is_none());
        }
        assert!(boot(&[b'a'; 16385], 2).is_none());
        assert!(boot(&[0xff; 64], 2).is_none());
    }

    #[test]
    fn the_network_is_the_lease_or_the_vpc_line() {
        // Without a vpc line the network of the lease (10.0.2.0/24) is the one the peers cannot reach.
        let inside = format!("peer {} 10.0.2.9\n", public_text(&[7; 32]));
        assert!(boot(inside.as_bytes(), 2).is_some());
        let vpc = format!("vpc 192.0.2.0/24\n{}", peer(7, 1));
        assert!(boot(vpc.as_bytes(), 2).is_none());
        let wrong = format!("vpc 10.0.0.0/16\n{}", peer(7, 1));
        assert!(boot(wrong.as_bytes(), 2).is_some());
    }
}
