// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A translation belongs to one switch block and one authenticated peer.
use super::{Ip, Network};
use zerocopy::FromBytes;

pub const PORTS: usize = 512;
const UDP: u8 = 17;
const TCP: u8 = 6;
const ICMP: u8 = 1;

pub(crate) fn word(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}
/// The one's complement sum of the big-endian 16-bit words of `bytes`, an odd last byte padded
/// with zero, folded into 16 bits. It adds the aligned 32-bit words of the middle as the processor
/// reads them and swaps the two bytes of the result, which gives the same sum (RFC 1071, 2). The
/// programs build with strict alignment, so a word read at any other address is four loads.
pub(crate) fn sum(bytes: &[u8]) -> u32 {
    let (head, rest) = bytes.split_at(bytes.as_ptr().align_offset(4).min(bytes.len()));
    let (body, tail) = rest.split_at(rest.len() & !3);
    // Bytes added by their place in a 16-bit word, for the ends shorter than a 32-bit word.
    let ends = |part: &[u8]| -> u64 {
        part.iter()
            .enumerate()
            .map(|(i, b)| u64::from(*b) << (8 * (i % 2)))
            .sum()
    };
    let words = match <[u32]>::ref_from_bytes(body) {
        Ok(words) => words.iter().map(|w| u64::from(u32::from_le(*w))).sum(),
        // The body starts and ends on a word, so this arm is for the compiler alone.
        Err(_) => ends(body),
    };
    let mut rest = fold(words + ends(tail));
    // After a head of odd length every later byte has the other place in its word.
    if head.len() % 2 == 1 {
        rest = rest.swap_bytes();
    }
    u32::from(fold(ends(head) + u64::from(rest)).swap_bytes())
}
fn fold(mut total: u64) -> u16 {
    while total > 65535 {
        total = (total & 65535) + (total >> 16);
    }
    total as u16
}
fn complement(mut s: u32) -> u16 {
    while s > 65535 {
        s = (s & 65535) + (s >> 16);
    }
    !(s as u16)
}
fn transport(p: &[u8]) -> u16 {
    complement(sum(&p[12..20]) + u32::from(p[9]) + (p.len() - 20) as u32 + sum(&p[20..]))
}
pub(crate) fn checksums(p: &mut [u8]) {
    p[10..12].fill(0);
    let ip = complement(sum(&p[..20]));
    p[10..12].copy_from_slice(&ip.to_be_bytes());
    if p[9] == ICMP {
        p[22..24].fill(0);
        let check = complement(sum(&p[20..]));
        p[22..24].copy_from_slice(&check.to_be_bytes());
        return;
    }
    let i = if p[9] == UDP { 26 } else { 36 };
    p[i..i + 2].fill(0);
    let value = transport(p);
    let value = if value == 0 && p[9] == UDP {
        65535
    } else {
        value
    };
    p[i..i + 2].copy_from_slice(&value.to_be_bytes());
}

pub(crate) fn packet(bytes: &mut [u8]) -> Option<&mut [u8]> {
    if bytes.len() < 28 || bytes[0] != 0x45 {
        return None;
    }
    let n = usize::from(word(bytes, 2));
    if n < 28 || word(bytes, 6) & 0xbfff != 0 || bytes[8] == 0 || complement(sum(&bytes[..20])) != 0
    {
        return None;
    }
    let p = bytes.get_mut(..n)?;
    match p[9] {
        ICMP if matches!(p[20], 0 | 8) && p[21] == 0 && complement(sum(&p[20..])) == 0 => Some(p),
        UDP if usize::from(word(p, 24)) == n - 20 && (word(p, 26) == 0 || transport(p) == 0) => {
            Some(p)
        }
        TCP if n >= 40
            && (20..=n - 20).contains(&(usize::from(p[32] >> 4) * 4))
            && transport(p) == 0 =>
        {
            Some(p)
        }
        _ => None,
    }
}

fn clamp(p: &mut [u8], mtu: u16) -> Option<()> {
    let end = 20 + usize::from(p[32] >> 4) * 4;
    let mut i = 40;
    while i < end {
        match p[i] {
            0 => break,
            1 => i += 1,
            kind => {
                let len = usize::from(*p.get(i + 1)?);
                if len < 2 || i + len > end {
                    return None;
                }
                if kind == 2 {
                    if len != 4 {
                        return None;
                    }
                    let value = word(p, i + 2).min(mtu - 40);
                    p[i + 2..i + 4].copy_from_slice(&value.to_be_bytes());
                }
                i += len;
            }
        }
    }
    Some(())
}

#[derive(Clone, Copy, PartialEq)]
struct Flow {
    peer: usize,
    source: u16,
    remote: Ip,
    port: u16,
    proto: u8,
}
#[derive(Clone, Copy)]
enum Stage {
    Datagram,
    Opening,
    Established,
    Closing,
}
#[derive(Clone, Copy)]
struct Entry {
    flow: Flow,
    stage: Stage,
    until: u64,
}
impl Entry {
    fn touch(&mut self, now: u64, flags: u8, reply: bool) {
        if matches!(self.stage, Stage::Closing) {
            return;
        }
        if self.flow.proto == TCP {
            if flags & 5 != 0 {
                self.stage = Stage::Closing;
            } else if reply && flags & 0x12 == 0x12 {
                self.stage = Stage::Established;
            }
        }
        self.until = now.saturating_add(match self.stage {
            Stage::Datagram if self.flow.proto == ICMP => 30,
            Stage::Datagram => 60,
            Stage::Opening => 30,
            Stage::Established => 7200,
            Stage::Closing => 120,
        });
    }
}

pub struct Nat {
    slots: [Option<Entry>; PORTS],
    cursor: usize,
    first: u16,
    own: Ip,
    vpc: Network,
    /// A second closed network: the `vpc` line of the user data beside the lease's subnet.
    also: Option<Network>,
    mtu: u16,
}
impl Nat {
    /// Construct a translation table for an assigned block and VPC prefix.
    pub fn block(first: u16, own: Ip, prefix: u8, mtu: u16) -> Option<Self> {
        if !(1..=32).contains(&prefix) {
            return None;
        }
        Self::new(first, own, Network { base: own, prefix }, mtu)
    }

    /// Translate a validated peer's frame. Returns the IPv4 length without padding.
    pub fn send(&mut self, bytes: &mut [u8], peer: usize, source: Ip, now: u64) -> Option<usize> {
        let p = packet(bytes)?;
        self.outbound(p, peer, source, now)?;
        Some(p.len())
    }

    /// Return the destination peer and IPv4 length on a matching reply.
    pub fn reply(
        &mut self,
        bytes: &mut [u8],
        addresses: &[Ip],
        now: u64,
    ) -> Option<(usize, usize)> {
        let p = packet(bytes)?;
        let i = self.inbound(p, now, addresses)?;
        Some((i, p.len()))
    }

    pub(crate) fn new(first: u16, own: Ip, vpc: Network, mtu: u16) -> Option<Self> {
        if first < 49152 || usize::from(first) % PORTS != 0 || !(576..=1420).contains(&mtu) {
            return None;
        }
        Some(Self {
            slots: [None; PORTS],
            cursor: 0,
            first,
            own,
            vpc,
            also: None,
            mtu,
        })
    }
    /// Closes `network` to the peers as well.
    #[cfg(feature = "boot-peers")]
    pub(crate) fn close(&mut self, network: Network) {
        self.also = Some(network);
    }
    pub(crate) fn allowed(&self, dst: Ip) -> bool {
        dst != self.own
            && !self.vpc.contains(dst)
            && !self.also.is_some_and(|n| n.contains(dst))
            && !matches!(
                dst,
                [0 | 10 | 127 | 224..=255, ..]
                    | [169, 254, ..]
                    | [172, 16..=31, ..]
                    | [192, 168, ..]
                    | [100, 64..=127, ..]
            )
    }
    /// Input has passed `packet` and peer authentication.
    pub(crate) fn outbound(
        &mut self,
        p: &mut [u8],
        peer: usize,
        source: Ip,
        now: u64,
    ) -> Option<()> {
        let remote = p[16..20].try_into().ok()?;
        if p.len() > usize::from(self.mtu)
            || p[12..16] != source
            || !self.allowed(remote)
            || p[8] <= 1
        {
            return None;
        }
        let echo = p[9] == ICMP;
        if echo && p[20] != 8 {
            return None;
        }
        let offset = if echo { 24 } else { 20 };
        let flow = Flow {
            peer,
            source: word(p, offset),
            remote,
            port: if echo { 0 } else { word(p, 22) },
            proto: p[9],
        };
        if !echo && (flow.port == 0 || flow.source == 0) {
            return None;
        }
        let flags = if p[9] == TCP { p[33] } else { 0 };
        if flags & 2 != 0 {
            clamp(p, self.mtu)?;
        }
        let existing = self
            .slots
            .iter()
            .position(|e| e.is_some_and(|e| e.until > now && e.flow == flow));
        let i = if let Some(i) = existing {
            if flags & 2 != 0 && matches!(self.slots[i]?.stage, Stage::Closing) {
                return None;
            }
            i
        } else {
            if p[9] == TCP && flags & 0x17 != 2 {
                return None;
            }
            let i = (0..PORTS)
                .map(|j| (self.cursor + j) % PORTS)
                .find(|&j| self.slots[j].is_none_or(|e| e.until <= now))?;
            self.cursor = (i + 1) % PORTS;
            self.slots[i] = Some(Entry {
                flow,
                stage: if p[9] == TCP {
                    Stage::Opening
                } else {
                    Stage::Datagram
                },
                until: 0,
            });
            i
        };
        self.slots[i].as_mut()?.touch(now, flags, false);
        p[8] -= 1;
        p[12..16].copy_from_slice(&self.own);
        p[offset..offset + 2].copy_from_slice(&(self.first + i as u16).to_be_bytes());
        checksums(p);
        Some(())
    }
    pub(crate) fn inbound(&mut self, p: &mut [u8], now: u64, addresses: &[Ip]) -> Option<usize> {
        if p.len() > usize::from(self.mtu) || p[16..20] != self.own || p[8] <= 1 {
            return None;
        }
        let echo = p[9] == ICMP;
        if echo && p[20] != 0 {
            return None;
        }
        let offset = if echo { 24 } else { 22 };
        let slot = usize::from(word(p, offset).checked_sub(self.first)?);
        let entry = self.slots.get_mut(slot)?.as_mut()?;
        let f = entry.flow;
        if now >= entry.until
            || p[9] != f.proto
            || p[12..16] != f.remote
            || (!echo && word(p, 20) != f.port)
        {
            return None;
        }
        let flags = if p[9] == TCP { p[33] } else { 0 };
        if flags & 2 != 0 {
            clamp(p, self.mtu)?;
        }
        p[16..20].copy_from_slice(addresses.get(f.peer)?);
        p[offset..offset + 2].copy_from_slice(&f.source.to_be_bytes());
        p[8] -= 1;
        checksums(p);
        entry.touch(now, flags, true);
        Some(f.peer)
    }
}
