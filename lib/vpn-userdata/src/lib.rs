// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The user data of the VPN image. One line for each peer:
//!
//! ```text
//! # phone
//! peer xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg= 10.8.0.2
//! identity boot
//! ```
//!
//! Blank lines, lines whose first character after blanks is `#`, CRLF and a missing last newline
//! are accepted, and a comment may hold any byte. The order of the lines is free; the peers come
//! out sorted by key. At most 8 peers and 16 KiB. One error refuses the whole data: `parse` returns
//! the first one with its line number, and the text of an error holds no byte of the data, so no
//! key and no address of a peer reaches a log. No allocation, no network, one pass over the bytes
//! (the work is bounded by the size and by the 8 peers).

#![no_std]
#![forbid(unsafe_code)]

use core::fmt;
use core::net::Ipv4Addr;

pub const MAX_PEERS: usize = 8;
/// The most bytes of user data AWS takes, before base64.
pub const MAX_SIZE: usize = 16 * 1024;
/// The most bytes of a line that is not a comment.
pub const MAX_LINE: usize = 200;
/// The characters of a public key in base64.
pub const KEY_TEXT: usize = 44;

pub type Key = [u8; 32];
pub type Ip = [u8; 4];

/// A peer: its public key and its address inside the tunnel.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub key: Key,
    pub address: Ip,
}

impl fmt::Debug for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Peer { .. }")
    }
}

/// The network of the optional `vpc` line: addresses behind it stay closed to the peers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vpc {
    pub base: Ip,
    pub prefix: u8,
}

/// What the user data says.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UserData {
    peers: [Peer; MAX_PEERS],
    count: usize,
    /// `identity boot`: a new server key at every boot.
    pub identity_boot: bool,
    pub vpc: Option<Vpc>,
}

impl fmt::Debug for UserData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserData")
            .field("peers", &self.count)
            .field("identity_boot", &self.identity_boot)
            .field("vpc", &self.vpc)
            .finish()
    }
}

/// The bytes the canonical text of any `UserData` needs at most: 8 peer lines of at most 66
/// bytes, `identity boot` and a `vpc` line.
pub const CANONICAL_MAX: usize = MAX_PEERS * 66 + 14 + 24;

struct Cursor<'a> {
    out: &'a mut [u8],
    at: usize,
}

impl fmt::Write for Cursor<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.at.checked_add(s.len()).ok_or(fmt::Error)?;
        self.out
            .get_mut(self.at..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.at = end;
        Ok(())
    }
}

impl UserData {
    /// Writes the data as the one text `parse` reads back to the same set: the peers in order,
    /// `identity boot`, `vpc`. Returns the length, or None when `out` is too short
    /// (`CANONICAL_MAX` bytes always fit).
    pub fn write_canonical(&self, out: &mut [u8]) -> Option<usize> {
        use fmt::Write;
        let mut w = Cursor { out, at: 0 };
        for p in self.peers() {
            let key = key_text(&p.key);
            let key = core::str::from_utf8(&key).ok()?;
            writeln!(w, "peer {key} {}", Ipv4Addr::from(p.address)).ok()?;
        }
        if self.identity_boot {
            writeln!(w, "identity boot").ok()?;
        }
        if let Some(v) = self.vpc {
            writeln!(w, "vpc {}/{}", Ipv4Addr::from(v.base), v.prefix).ok()?;
        }
        Some(w.at)
    }

    /// The peers in ascending order of key, 1 to 8 of them.
    pub fn peers(&self) -> &[Peer] {
        &self.peers[..self.count]
    }
}

/// What is wrong with a line. `first` is the line of the earlier line that the line repeats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    TooLarge,
    NoPeers,
    Script,
    NotText,
    LineTooLong,
    PrivateKey,
    PresharedKey,
    UnknownWord,
    PeerFields,
    KeyLength,
    KeyHex,
    KeyAlphabet,
    KeyTrailingBits,
    KeyZero,
    AddressSyntax,
    AddressUnusable,
    TooManyPeers,
    DuplicateKey { first: usize },
    DuplicateAddress { first: usize },
    IdentityValue,
    IdentityRepeated { first: usize },
    VpcSyntax,
    VpcBits,
    VpcRepeated { first: usize },
}

/// The first error of the data. `line` counts from 1; 0 means the data as a whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub line: usize,
    pub problem: Problem,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            f.write_str("user data: ")?;
        } else {
            write!(f, "user data line {}: ", self.line)?;
        }
        match self.problem {
            Problem::TooLarge => f.write_str("larger than 16 KiB: remove comments or peers"),
            Problem::NoPeers => f.write_str(
                "no peer line: add one line \"peer <public key> 10.8.0.2\" and start the instance again",
            ),
            Problem::Script => f.write_str(
                "the image does not run scripts: remove this line and write peer lines only",
            ),
            Problem::NotText => {
                f.write_str("a byte that is not plain ASCII text: retype the line with plain characters")
            }
            Problem::LineTooLong => f.write_str("longer than 200 bytes: shorten the line"),
            Problem::PrivateKey => f.write_str(
                "a private key: delete the line and make a new key pair, since this key has been in a place others can read; the server makes its own key",
            ),
            Problem::PresharedKey => f.write_str(
                "a preshared key: delete the line and replace that key wherever it is used; this version has no preshared keys",
            ),
            Problem::UnknownWord => f.write_str(
                "the line starts with an unknown word: use peer, identity, vpc or # for a comment",
            ),
            Problem::PeerFields => {
                f.write_str("a peer line is \"peer <public key> <address>\": write the word, one key and one address")
            }
            Problem::KeyLength => f.write_str("the key must be 44 characters of base64"),
            Problem::KeyHex => f.write_str(
                "the key is in hexadecimal: use the 44 characters of base64 that wg pubkey prints",
            ),
            Problem::KeyAlphabet => {
                f.write_str("the key has a character outside base64: copy it again from wg pubkey")
            }
            Problem::KeyTrailingBits => f.write_str(
                "the key is not base64 of 32 bytes: copy it again from wg pubkey",
            ),
            Problem::KeyZero => f.write_str("the key is all zero: use the public key of the device"),
            Problem::AddressSyntax => f.write_str(
                "the address must be four numbers from 0 to 255 with dots, such as 10.8.0.2",
            ),
            Problem::AddressUnusable => f.write_str(
                "this address cannot belong to a peer: use an address such as 10.8.0.2",
            ),
            Problem::TooManyPeers => f.write_str("more than 8 peers"),
            Problem::DuplicateKey { first } => write!(
                f,
                "the key is the one on line {first}: remove one of the two lines"
            ),
            Problem::DuplicateAddress { first } => write!(
                f,
                "the address is the one on line {first}: give each peer its own address"
            ),
            Problem::IdentityValue => f.write_str("the line must be \"identity boot\""),
            Problem::IdentityRepeated { first } => {
                write!(f, "repeats the identity line {first}: remove one of them")
            }
            Problem::VpcSyntax => f.write_str(
                "a vpc line is \"vpc <network>/<bits>\", such as vpc 172.31.0.0/16 (bits 1 to 32)",
            ),
            Problem::VpcBits => f.write_str(
                "the network has bits set after its prefix: write the network address, such as 172.31.0.0/16",
            ),
            Problem::VpcRepeated { first } => {
                write!(f, "repeats the vpc line {first}: remove one of them")
            }
        }
    }
}

/// The 44 characters of the base64 text of a public key.
pub fn key_text(key: &Key) -> [u8; KEY_TEXT] {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = [b'='; KEY_TEXT];
    for (i, part) in key.chunks(3).enumerate() {
        let mut word = [0; 4];
        word[1..1 + part.len()].copy_from_slice(part);
        let word = u32::from_be_bytes(word);
        for j in 0..=part.len() {
            out[i * 4 + j] = ABC[((word >> (18 - 6 * j)) & 63) as usize];
        }
    }
    out
}

fn sextet(c: u8) -> Option<u8> {
    Some(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    })
}

fn key(word: &[u8]) -> Result<Key, Problem> {
    if word.len() == 64 && word.iter().all(u8::is_ascii_hexdigit) {
        return Err(Problem::KeyHex);
    }
    if word.len() != KEY_TEXT {
        return Err(Problem::KeyLength);
    }
    if word[KEY_TEXT - 1] != b'=' {
        return Err(Problem::KeyAlphabet);
    }
    let mut out = [0u8; 32];
    let mut bits = 0u32;
    let mut have = 0;
    let mut at = 0;
    for &c in &word[..KEY_TEXT - 1] {
        bits = bits << 6 | u32::from(sextet(c).ok_or(Problem::KeyAlphabet)?);
        have += 6;
        if have >= 8 {
            have -= 8;
            out[at] = (bits >> have) as u8;
            at += 1;
        }
    }
    // 43 characters carry 258 bits: the last two must be zero, so that one key has one spelling.
    if bits & ((1 << have) - 1) != 0 {
        return Err(Problem::KeyTrailingBits);
    }
    if out == [0; 32] {
        return Err(Problem::KeyZero);
    }
    Ok(out)
}

fn ip(word: &[u8]) -> Result<Ip, Problem> {
    core::str::from_utf8(word)
        .ok()
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .map(|a| a.octets())
        .ok_or(Problem::AddressSyntax)
}

fn vpc(word: &[u8]) -> Result<Vpc, Problem> {
    let slash = word
        .iter()
        .position(|&b| b == b'/')
        .ok_or(Problem::VpcSyntax)?;
    let (base, bits) = (&word[..slash], &word[slash + 1..]);
    if bits.is_empty() || bits.len() > 2 || bits[0] == b'0' || !bits.iter().all(u8::is_ascii_digit)
    {
        return Err(Problem::VpcSyntax);
    }
    let prefix = bits.iter().fold(0u8, |n, d| n * 10 + (d - b'0'));
    if !(1..=32).contains(&prefix) {
        return Err(Problem::VpcSyntax);
    }
    let base = ip(base).map_err(|_| Problem::VpcSyntax)?;
    if u32::from_be_bytes(base) & (u32::MAX >> (prefix - 1) >> 1) != 0 {
        return Err(Problem::VpcBits);
    }
    Ok(Vpc { base, prefix })
}

/// The words of a line, split at spaces and tabs.
struct Words<'a>(&'a [u8]);

impl<'a> Iterator for Words<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<&'a [u8]> {
        let blank = |b: &u8| *b == b' ' || *b == b'\t';
        let start = self.0.iter().position(|b| !blank(b))?;
        let rest = &self.0[start..];
        let end = rest.iter().position(blank).unwrap_or(rest.len());
        self.0 = &rest[end..];
        Some(&rest[..end])
    }
}

fn is_blank(line: &[u8]) -> bool {
    line.iter().all(|&b| b == b' ' || b == b'\t')
}

fn is_comment(line: &[u8]) -> bool {
    line.iter().find(|&&b| b != b' ' && b != b'\t') == Some(&b'#')
}

/// The word without what follows an `=`, for the names of the keys of a WireGuard file.
fn name_eq(word: &[u8], name: &[u8]) -> bool {
    let end = word.iter().position(|&b| b == b'=').unwrap_or(word.len());
    word[..end].eq_ignore_ascii_case(name)
}

/// Reads the user data. The first error ends the reading.
pub fn parse(data: &[u8]) -> Result<UserData, Error> {
    let at = |line, problem| Error { line, problem };
    if data.len() > MAX_SIZE {
        return Err(at(0, Problem::TooLarge));
    }
    if data.starts_with(b"#!") || data.starts_with(b"#cloud-config") {
        return Err(at(1, Problem::Script));
    }
    let mut out = UserData {
        peers: [Peer {
            key: [0; 32],
            address: [0; 4],
        }; MAX_PEERS],
        count: 0,
        identity_boot: false,
        vpc: None,
    };
    // The line of each peer in the order of `out.peers`.
    let mut lines = [0usize; MAX_PEERS];
    let (mut identity_line, mut vpc_line) = (0, 0);
    let mut rest = data;
    let mut number = 0;
    while !rest.is_empty() {
        number += 1;
        let end = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let mut line = &rest[..end];
        rest = rest.get(end + 1..).unwrap_or(&[]);
        if let Some(without) = line.strip_suffix(b"\r") {
            line = without;
        }
        if is_blank(line) || is_comment(line) {
            continue;
        }
        if line.len() > MAX_LINE {
            return Err(at(number, Problem::LineTooLong));
        }
        if !line
            .iter()
            .all(|&b| b == b'\t' || (b' '..0x7f).contains(&b))
        {
            return Err(at(number, Problem::NotText));
        }
        let mut words = Words(line);
        let first = words.next().unwrap_or(&[]);
        match first {
            b"peer" => {
                let (Some(k), Some(a), None) = (words.next(), words.next(), words.next()) else {
                    return Err(at(number, Problem::PeerFields));
                };
                let (k, a) = (
                    key(k).map_err(|p| at(number, p))?,
                    ip(a).map_err(|p| at(number, p))?,
                );
                if matches!(a, [0 | 127 | 224..=255, ..] | [169, 254, ..]) {
                    return Err(at(number, Problem::AddressUnusable));
                }
                let n = out.count;
                #[cfg(not(feature = "break-duplicate-key"))]
                if let Some(i) = (0..n).find(|&i| out.peers[i].key == k) {
                    return Err(at(number, Problem::DuplicateKey { first: lines[i] }));
                }
                if let Some(i) = (0..n).find(|&i| out.peers[i].address == a) {
                    return Err(at(number, Problem::DuplicateAddress { first: lines[i] }));
                }
                if n == MAX_PEERS {
                    return Err(at(number, Problem::TooManyPeers));
                }
                // Insert in ascending order of key.
                let place = (0..n).find(|&i| out.peers[i].key > k).unwrap_or(n);
                out.peers.copy_within(place..n, place + 1);
                lines.copy_within(place..n, place + 1);
                out.peers[place] = Peer { key: k, address: a };
                lines[place] = number;
                out.count += 1;
            }
            b"identity" => {
                if words.next() != Some(b"boot") || words.next().is_some() {
                    return Err(at(number, Problem::IdentityValue));
                }
                if identity_line != 0 {
                    return Err(at(
                        number,
                        Problem::IdentityRepeated {
                            first: identity_line,
                        },
                    ));
                }
                identity_line = number;
                out.identity_boot = true;
            }
            b"vpc" => {
                let (Some(w), None) = (words.next(), words.next()) else {
                    return Err(at(number, Problem::VpcSyntax));
                };
                let net = vpc(w).map_err(|p| at(number, p))?;
                if vpc_line != 0 {
                    return Err(at(number, Problem::VpcRepeated { first: vpc_line }));
                }
                vpc_line = number;
                out.vpc = Some(net);
            }
            w if name_eq(w, b"PrivateKey") => return Err(at(number, Problem::PrivateKey)),
            w if name_eq(w, b"PresharedKey") => return Err(at(number, Problem::PresharedKey)),
            _ => return Err(at(number, Problem::UnknownWord)),
        }
    }
    if out.count == 0 {
        return Err(at(0, Problem::NoPeers));
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
