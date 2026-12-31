// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Public boot data. Build the private WGD1 representation only inside wgd.

use super::{Ip, Key, MAX, Network, Responder, Tunnel, Zeroizing};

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

/// The private WGD1 file of the user data `data` (`vpn_userdata`). Its network is that of the
/// lease (`own` with `prefix`); the network of the `vpc` line, when there is one, comes back
/// beside the length. The peers can reach neither. `Err` holds the error of the user data.
fn parse(
    data: &[u8],
    own: Ip,
    prefix: u8,
    out: &mut [u8; SIZE],
) -> Result<(usize, Option<Network>), vpn_userdata::Error> {
    let read = vpn_userdata::parse(data)?;
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    let base = (u32::from_be_bytes(own) & mask).to_be_bytes();
    let line = read.vpc.map(|v| Network {
        base: v.base,
        prefix: v.prefix,
    });
    out[..4].copy_from_slice(b"WGD1");
    out[36..40].copy_from_slice(&base);
    out[40] = prefix;
    out[41..43].copy_from_slice(&1420u16.to_be_bytes());
    let mut end = HEADER;
    for peer in read.peers() {
        let row = &mut out[end..end + ROW];
        row[..32].copy_from_slice(&peer.key);
        row[32..36].copy_from_slice(&peer.address);
        end += ROW;
    }
    Ok((end, line))
}

/// Why the user data give no tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Data(vpn_userdata::Error),
    /// A peer line names the address the server itself has in its subnet.
    OwnAddress,
    /// A peer line holds the public key of the server itself.
    OwnKey,
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Data(error) => error.fmt(f),
            Self::OwnAddress => f.write_str(
                "no tunnel: a peer line has the address of this server: give that device another address, such as 10.8.0.2, and start the instance again",
            ),
            Self::OwnKey => f.write_str(
                "no tunnel: a peer line has the public key of this server: put the public key of the device there and start the instance again",
            ),
        }
    }
}

/// What stands before the build name in a program: xtask finds it in the image of a release
/// (`image_has_build_name`), as it does in the programs that hold `uname`.
const BUILD_MARK: &str = "stafeto-build=";
/// The commit of a release build (xtask sets STAFETO_COMMIT), `dev` in other builds.
const BUILD: &str = match option_env!("STAFETO_COMMIT") {
    Some(commit) => commit,
    None => "dev",
};
const MARKED: usize = BUILD_MARK.len() + BUILD.len();
/// `BUILD_MARK`, then `BUILD`, then a zero.
static MARKED_BUILD: [u8; MARKED + 1] = {
    let mut out = [0; MARKED + 1];
    let mut i = 0;
    while i < MARKED {
        out[i] = if i < BUILD_MARK.len() {
            BUILD_MARK.as_bytes()[i]
        } else {
            BUILD.as_bytes()[i - BUILD_MARK.len()]
        };
        i += 1;
    }
    out
};

/// The build of this program, read through the marked bytes so that the mark stays in it.
pub fn build_name() -> &'static str {
    let marked = core::hint::black_box(&MARKED_BUILD);
    core::str::from_utf8(&marked[BUILD_MARK.len()..MARKED]).unwrap_or("dev")
}

impl Tunnel {
    /// `private` and `seed` must come from separate seeded draws. `data` is the user data
    /// (`vpn_userdata`) and `prefix` the length of the prefix of the lease of `own`. `None` for
    /// data that is wrong; `refusal` gives the reason in words.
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
        let (end, line) = parse(data, own, prefix, &mut file).ok()?;
        file[4..36].copy_from_slice(private.as_ref());
        let mut tunnel = Self::new(&file[..end], seed, own, mac, first)?;
        if let Some(network) = line {
            tunnel.nat.close(network);
        }
        Some(tunnel)
    }

    /// Why the user data `data` give a server at `own` with the private key `private` no
    /// tunnel, if they do. The text holds no key and no address.
    pub fn refusal(data: &[u8], own: Ip, private: &Zeroizing<Key>) -> Option<Refusal> {
        let read = match vpn_userdata::parse(data) {
            Ok(read) => read,
            Err(error) => return Some(Refusal::Data(error)),
        };
        if read.peers().iter().any(|p| p.address == own) {
            return Some(Refusal::OwnAddress);
        }
        let public = Responder::new(**private).public();
        read.peers()
            .iter()
            .any(|p| p.key == public)
            .then_some(Refusal::OwnKey)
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

    /// The tunnel of a server with a public lease, 203.0.113.15/24, so that no rule for a
    /// private range closes the addresses the test asks about.
    fn public_lease(data: &str) -> Option<Tunnel> {
        Tunnel::from_boot(
            data.as_bytes(),
            &Zeroizing::new([2; 32]),
            [7; 32],
            [203, 0, 113, 15],
            24,
            [2; 6],
            64512,
        )
    }

    #[test]
    fn the_lease_and_the_vpc_line_are_both_closed() {
        let plain = public_lease(&peer(7, 1)).unwrap();
        assert!(!plain.nat.allowed([203, 0, 113, 200]));
        assert!(plain.nat.allowed([198, 51, 100, 9]));
        // A vpc line without the server's own address, and one that holds only a part of the
        // lease: the tunnel starts and the lease stays closed.
        for line in ["vpc 198.51.100.0/24", "vpc 203.0.113.0/28"] {
            let t = public_lease(&format!("{line}\n{}", peer(7, 1))).expect(line);
            assert!(!t.nat.allowed([203, 0, 113, 200]), "{line}");
            assert!(t.nat.allowed([8, 8, 8, 8]), "{line}");
        }
        let both = public_lease(&format!("vpc 198.51.100.0/24\n{}", peer(7, 1))).unwrap();
        assert!(!both.nat.allowed([198, 51, 100, 9]));
    }

    #[test]
    fn a_peer_with_the_address_of_the_server_is_refused_in_words() {
        let secret = Zeroizing::new([2; 32]);
        let data = format!("peer {} 203.0.113.15\n", public_text(&[7; 32]));
        assert!(public_lease(&data).is_none());
        let said = Tunnel::refusal(data.as_bytes(), [203, 0, 113, 15], &secret).unwrap();
        assert_eq!(said, Refusal::OwnAddress);
        let said = format!("{said}");
        assert!(said.contains("the address of this server"), "{said}");
        assert!(
            !said.contains("203.0.113.15") && !said.contains('\n'),
            "{said}"
        );
        assert_eq!(
            Tunnel::refusal(peer(7, 1).as_bytes(), [203, 0, 113, 15], &secret),
            None
        );
        // A peer's address inside a closed network is allowed: the tunnel translates it.
        let inside = format!("peer {} 203.0.113.9\n", public_text(&[7; 32]));
        assert!(public_lease(&inside).is_some());
        assert!(matches!(
            Tunnel::refusal(b"nonsense\n", [203, 0, 113, 15], &secret),
            Some(Refusal::Data(_))
        ));
    }

    #[test]
    fn a_peer_with_the_key_of_the_server_is_refused_in_words() {
        let secret = Zeroizing::new([2; 32]);
        let server = public_lease(&peer(7, 1)).unwrap().public_key();
        let data = format!("peer {} 192.0.2.1\n", public_text(&server));
        assert!(public_lease(&data).is_none());
        let said = Tunnel::refusal(data.as_bytes(), [203, 0, 113, 15], &secret).unwrap();
        assert_eq!(said, Refusal::OwnKey);
        let said = format!("{said}");
        assert!(said.contains("the public key of this server"), "{said}");
        assert!(!said.contains('\n'), "{said}");
        assert!(
            !said.contains(&format!("{}", public_text(&server))),
            "{said}"
        );
    }
}
