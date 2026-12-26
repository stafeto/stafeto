// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The file `/etc/netd.conf`, read once at the start of the service.
//!
//! * The file holds at most FILE_MAX bytes and a line at most LINE_MAX.
//! * An empty line and a line whose first character that is no blank is
//!   `#` are skipped.
//! * A line is a key, one or more blanks (spaces or tabs) and a value;
//!   blanks at its end are allowed.
//! * `address A/N`: an IPv4 address in decimal with dots and a prefix
//!   length from 1 to 32. It is required when the file has `gateway` or
//!   `dns`.
//! * `gateway G`: an address inside the network of `address`.
//! * `dns D`: one address.
//! * `address1 A/N`: the address of the second network device, with the same
//!   checks as `address`, and no gateway or name server. With it the second
//!   device runs no DHCP. When `address` is given too, the two are not in
//!   one network. A file for a machine with one device may hold it: it is
//!   kept and not used.
//! * `handover 0` or `handover 1`: with `handover 1` a program of the superuser may claim the
//!   second device (owner.rs); 0 or no line refuses it.
//! * `buffers N`: how many sessions may hold a shared buffer (BUFFER) at
//!   once, 0 to `BUFFERS_MAX`; 0 turns the path of the buffers off. Without
//!   the line the limit is `BUFFERS_MAX`.
//! * `switch N`: how many consumers (0 to 8) may attach to the switch; 0 or no line turns
//!   the path off (ATTACH is refused and no table is made).
//! * `flows N`: how many flows the switch's table holds, 256 to 131072 (the table has twice
//!   as many places); 16384 without the line.
//! * `instances N`: the most stack instances the service runs, 1 to 4; it runs one for each
//!   CPU of its mask up to that number (`netd::home`).
//! * `tso 0` or `tso 1`: whether the service asks the device for the segmentation offload
//!   (the device then merges the segments it receives into frames of up to 64 KiB, and the
//!   receiving ring is 64 chains of a head and a 64 KiB tail instead of 256 buffers); 0 or no
//!   line keeps the checksum offload alone. Only the record with the tails (`NETD_VZ_TSO`, the
//!   VZ image that asks for it) can take it; elsewhere the line changes nothing.
//! * `jumbo 0` or `jumbo 1`: whether the service carries large frames (the MTU of the VPC, 9 001):
//!   the ENA device is asked for that MTU, the consumers of the switch take the interface MTU
//!   the lease says (option 26 of DHCP) up to it, and a frame for the stack of the service
//!   stays at 1 500. 0 or no line keeps 1 500 everywhere. The stack has no path MTU discovery:
//!   turn it on only where every peer of the network takes frames of the MTU (a VPC does not
//!   fragment, and a router that cuts to a smaller MTU would stall a connection). It needs
//!   `switch N` (the stack of the service alone drops a large frame); on a device that is no
//!   ENA the line changes nothing.
//! * `llq 0` or `llq 1`: whether the ENA device is given the queue of sending in the device
//!   (LLQ, #759): the headers and the descriptors of frames go to BAR 2 in lines of 128 bytes,
//!   the device reads the bodies by address. 0 or no line keeps the queue in the host's memory.
//!   It needs the window `llq` that init's table gives where BAR 2 is prefetchable (a c6g.medium
//!   has one, a t4g.small none) and a device that lists what the driver needs; otherwise the
//!   line changes nothing and `ena: llq off (...)` says why. QEMU has no LLQ.
//! * `zcpad 1` (queue validated TX padding behind pending zero-copy frames) and `pairbells 1`
//!   (one write barrier for simultaneous LLQ and RX tails): keys of experiments, off by default.
//!   Only a service built with the feature `tx-experiments` has them; any other passes over them
//!   with a line of the log that says they are no longer used.
//! * `zc 0` or `zc 1` (with `llq 1`): whether the body of a frame of a consumer is read by the device
//!   from the cell of the consumer's ring, pinned to the MSI device at ATTACH (no copy of the body);
//!   0 or no line copies the frame into a buffer of the service that the queue in the device
//!   describes.
//! * `txsum 0` or `txsum 1` (with `llq 1`): whether the device sums the segments of TCP of the
//!   consumers and of the stack (ATTACH says `offload`); 0 or no line leaves the sums to the
//!   senders.
//! * A key twice, an unknown key, a word more, a bad address: an error with
//!   the line's number, counted from 1.
//! * A key with a leading dash (`-key value`) may be unknown to the service that reads the file:
//!   it is passed over with one line of the log, and the rest of the file holds. A known key with
//!   the dash applies as without it, with the same checks. The keys that restrict the service
//!   (`address`, `address1`, `gateway`, `dns`, `buffers`, `handover`) take no dash: a mistyped one
//!   would leave the machine more open than the file says. A key that restricts and comes later
//!   joins them. A tuning key that a later release adds is written with the dash, so that an
//!   earlier release starts its network with the same file.
//!
//! A file with no `address` line (comments only) means DHCP.

/// The most a file holds, and a line.
pub const FILE_MAX: usize = 1024;
pub const LINE_MAX: usize = 128;

/// The most sessions with a shared buffer, and the limit without a line.
pub const BUFFERS_MAX: u16 = 64;
/// The consumers of the switch at most, and the flows without a `flows` line.
pub const SWITCH_MAX: u8 = 8;
pub const FLOWS_DEFAULT: u32 = 16384;
/// The stack instances at most (`switchlogic::tables::MAX_INSTANCES`).
pub const INSTANCES_MAX: u8 = 4;
pub const FLOWS_RANGE: (u32, u32) = (256, 131_072);

/// An IPv4 address with the length of its network prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub address: [u8; 4],
    pub prefix: u8,
}

/// What the file says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    pub address: Option<Cidr>,
    /// The static address of the second device (no gateway, no name
    /// server).
    pub address1: Option<Cidr>,
    pub gateway: Option<[u8; 4]>,
    pub dns: Option<[u8; 4]>,
    pub handover: Option<bool>,
    /// The line `buffers`, when the file has one (`Settings::buffers`).
    pub buffers_line: Option<u16>,
    pub switch: Option<u8>,
    pub flows_line: Option<u32>,
    pub instances_line: Option<u8>,
    pub tso_line: Option<bool>,
    pub jumbo_line: Option<bool>,
    pub llq_line: Option<bool>,
    pub zc_line: Option<bool>,
    pub zcpad: Option<bool>,
    pub pairbells: Option<bool>,
    pub txsum_line: Option<bool>,
}

impl Settings {
    /// How many sessions may hold a shared buffer at once.
    pub fn buffers(&self) -> u16 {
        self.buffers_line.unwrap_or(BUFFERS_MAX)
    }

    /// For a kind of device that has no consumers of the switch yet: takes the line `switch N`
    /// away, so that the service goes on without them, and says how many it asked for.
    pub fn drop_switch(&mut self) -> Option<u8> {
        self.switch.take().filter(|&n| n > 0)
    }

    /// The consumers of the switch; 0 is no switch.
    pub fn consumers(&self) -> u8 {
        self.switch.unwrap_or(0)
    }

    /// The most stack instances: the line's, or `INSTANCES_MAX`.
    pub fn instances(&self) -> usize {
        usize::from(self.instances_line.unwrap_or(INSTANCES_MAX))
    }

    /// Whether the service asks for the segmentation offload (`tso 1`).
    pub fn tso(&self) -> bool {
        self.tso_line.unwrap_or(false)
    }

    /// Whether the queue of sending is asked to lie in the device (`llq 1`).
    pub fn llq(&self) -> bool {
        self.llq_line.unwrap_or(false)
    }

    /// Whether the bodies of frames of consumers are read from their cells (`zc 1`).
    pub fn zc(&self) -> bool {
        self.zc_line.unwrap_or(false)
    }

    pub fn pad_without_zc(&self) -> bool {
        self.zcpad == Some(true) && !self.zc()
    }

    /// Whether the device sums the segments of TCP (`txsum 1`).
    pub fn txsum(&self) -> bool {
        self.txsum_line.unwrap_or(false)
    }

    /// Whether the service carries large frames (`jumbo 1` with a switch).
    pub fn jumbo(&self) -> bool {
        self.jumbo_line.unwrap_or(false) && self.consumers() > 0
    }

    /// The flows the table of the switch holds.
    pub fn flows(&self) -> u32 {
        self.flows_line.unwrap_or(FLOWS_DEFAULT)
    }
}

/// Why a file is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    FileTooLong,
    LineTooLong,
    NotText,
    UnknownKey,
    DashRefused,
    KeyTwice,
    NoValue,
    ExtraWord,
    BadAddress,
    BadPrefix,
    BadHandover,
    BadTso,
    BadJumbo,
    BadLlq,
    BadZc,
    BadZcPad,
    BadPairBells,
    BadTxsum,
    BadBuffers,
    BadSwitch,
    BadFlows,
    BadInstances,
    NeedsAddress,
    GatewayOutside,
    NotUnicast,
    GatewayIsAddress,
    SameNetwork,
}

impl Reason {
    pub const fn text(self) -> &'static str {
        match self {
            Reason::FileTooLong => "the file is longer than 1024 bytes",
            Reason::LineTooLong => "the line is longer than 128 bytes",
            Reason::NotText => "the line is no text",
            Reason::UnknownKey => "unknown key",
            Reason::DashRefused => "this key takes no dash",
            Reason::KeyTwice => "the key is given twice",
            Reason::NoValue => "the key has no value",
            Reason::ExtraWord => "a word more than the value",
            Reason::BadAddress => "bad address",
            Reason::BadPrefix => "bad prefix length",
            Reason::BadHandover => "handover is 0 or 1",
            Reason::BadTso => "tso is 0 or 1",
            Reason::BadJumbo => "jumbo is 0 or 1",
            Reason::BadLlq => "llq is 0 or 1",
            Reason::BadZc => "zc is 0 or 1",
            Reason::BadZcPad => "zcpad is 0 or 1",
            Reason::BadPairBells => "pairbells is 0 or 1",
            Reason::BadTxsum => "txsum is 0 or 1",
            Reason::BadBuffers => "buffers is a number from 0 to 64",
            Reason::BadSwitch => "switch is a number from 0 to 8",
            Reason::BadFlows => "flows is a number from 256 to 131072",
            Reason::BadInstances => "instances is a number from 1 to 4",
            Reason::NeedsAddress => "gateway and dns need an address line",
            Reason::GatewayOutside => "the gateway is outside the network of the address",
            Reason::NotUnicast => "not a unicast address (0.x.x.x, multicast or broadcast)",
            Reason::GatewayIsAddress => "the gateway is the interface's own address",
            Reason::SameNetwork => "address1 is in the network of address",
        }
    }
}

/// A refused file: the line (from 1; 0 for a fault of the whole file) and
/// the reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub line: usize,
    pub reason: Reason,
}

/// Why the parser passed over a line that is no fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Skipped {
    /// A key with a dash that this service does not know.
    Unknown,
    /// A key of experiments that this service is built without.
    Retired,
}

impl Skipped {
    pub const fn text(self) -> &'static str {
        match self {
            Skipped::Unknown => "unknown key, passed over",
            Skipped::Retired => "no longer used, passed over",
        }
    }
}

fn blank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn trim(mut s: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = s {
        if !blank(*first) {
            break;
        }
        s = rest;
    }
    while let [rest @ .., last] = s {
        if !blank(*last) && *last != b'\r' {
            break;
        }
        s = rest;
    }
    s
}

/// An IPv4 address in decimal with dots: four numbers of 1 to 3 digits
/// from 0 to 255, no sign and no other character.
pub fn parse_ipv4(text: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = text.split(|&b| b == b'.');
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let n = part.iter().fold(0u32, |n, &d| n * 10 + u32::from(d - b'0'));
        *slot = u8::try_from(n).ok()?;
    }
    parts.next().is_none().then_some(out)
}

fn parse_cidr(text: &[u8]) -> Result<Cidr, Reason> {
    let slash = text
        .iter()
        .position(|&b| b == b'/')
        .ok_or(Reason::BadPrefix)?;
    let address = parse_ipv4(&text[..slash]).ok_or(Reason::BadAddress)?;
    let digits = &text[slash + 1..];
    if digits.is_empty() || digits.len() > 2 || !digits.iter().all(u8::is_ascii_digit) {
        return Err(Reason::BadPrefix);
    }
    let prefix = digits.iter().fold(0u8, |n, &d| n * 10 + (d - b'0'));
    if !(1..=32).contains(&prefix) {
        return Err(Reason::BadPrefix);
    }
    Ok(Cidr { address, prefix })
}

/// Whether `b` lies in the network of `a`.
pub fn same_network(a: &Cidr, b: [u8; 4]) -> bool {
    let mask = u32::MAX << (32 - u32::from(a.prefix));
    (u32::from_be_bytes(a.address) ^ u32::from_be_bytes(b)) & mask == 0
}

/// Whether `ip` can be the address of a host: not in 0.0.0.0/8 (this
/// network, 0.0.0.0 among it), and below the multicast range 224.0.0.0/4,
/// which holds the reserved block and the broadcast address 255.255.255.255
/// above it. The stack panics on an address that fails this.
pub fn unicast(ip: [u8; 4]) -> bool {
    ip[0] != 0 && ip[0] < 224
}

fn unicast_ip(text: &[u8]) -> Result<[u8; 4], Reason> {
    let ip = parse_ipv4(text).ok_or(Reason::BadAddress)?;
    if unicast(ip) {
        Ok(ip)
    } else {
        Err(Reason::NotUnicast)
    }
}

fn set<T>(slot: &mut Option<T>, value: T) -> Result<(), Reason> {
    if slot.is_some() {
        return Err(Reason::KeyTwice);
    }
    *slot = Some(value);
    Ok(())
}

/// One line into `settings`: the key that was passed over, when one was.
fn line<'a>(
    settings: &mut Settings,
    text: &'a [u8],
    experiments: bool,
) -> Result<Option<(&'a [u8], Skipped)>, Reason> {
    if text.len() > LINE_MAX {
        return Err(Reason::LineTooLong);
    }
    if core::str::from_utf8(text).is_err() || text.contains(&0) {
        return Err(Reason::NotText);
    }
    let text = trim(text);
    if text.is_empty() || text[0] == b'#' {
        return Ok(None);
    }
    let mut words = text.split(|&b| blank(b)).filter(|w| !w.is_empty());
    let word = words.next().ok_or(Reason::NoValue)?;
    let (key, dashed) = match word.split_first() {
        Some((b'-', rest)) => (rest, true),
        _ => (word, false),
    };
    if !experiments && matches!(key, b"zcpad" | b"pairbells") {
        return Ok(Some((key, Skipped::Retired)));
    }
    let known = matches!(
        key,
        b"address"
            | b"address1"
            | b"gateway"
            | b"dns"
            | b"handover"
            | b"buffers"
            | b"switch"
            | b"flows"
            | b"instances"
            | b"tso"
            | b"jumbo"
            | b"llq"
            | b"zc"
            | b"zcpad"
            | b"pairbells"
            | b"txsum"
    );
    if !known {
        if !dashed && !cfg!(feature = "break-conf-unknown-skipped") {
            return Err(Reason::UnknownKey);
        }
        words.next().ok_or(Reason::NoValue)?;
        return Ok(Some((key, Skipped::Unknown)));
    }
    let restricts = matches!(
        key,
        b"address" | b"address1" | b"gateway" | b"dns" | b"buffers" | b"handover"
    );
    if dashed && restricts && !cfg!(feature = "break-conf-dash-restricts") {
        return Err(Reason::DashRefused);
    }
    let value = words.next().ok_or(Reason::NoValue)?;
    if words.next().is_some() {
        return Err(Reason::ExtraWord);
    }
    let set: Result<(), Reason> = match key {
        b"address" | b"address1" => {
            let cidr = parse_cidr(value)?;
            if !unicast(cidr.address) {
                return Err(Reason::NotUnicast);
            }
            if key == b"address" {
                set(&mut settings.address, cidr)
            } else {
                set(&mut settings.address1, cidr)
            }
        }
        b"gateway" => set(&mut settings.gateway, unicast_ip(value)?),
        b"dns" => set(&mut settings.dns, unicast_ip(value)?),
        b"buffers" => {
            if value.is_empty() || value.len() > 2 || !value.iter().all(u8::is_ascii_digit) {
                return Err(Reason::BadBuffers);
            }
            let n = value
                .iter()
                .fold(0u16, |n, &d| n * 10 + u16::from(d - b'0'));
            if n > BUFFERS_MAX {
                return Err(Reason::BadBuffers);
            }
            set(&mut settings.buffers_line, n)
        }
        b"switch" => {
            let n = number(value, u32::from(SWITCH_MAX)).ok_or(Reason::BadSwitch)?;
            set(&mut settings.switch, n as u8)
        }
        b"instances" => {
            let n = number(value, u32::from(INSTANCES_MAX)).ok_or(Reason::BadInstances)?;
            if n == 0 {
                return Err(Reason::BadInstances);
            }
            set(&mut settings.instances_line, n as u8)
        }
        b"tso" => match value {
            b"0" => set(&mut settings.tso_line, false),
            b"1" => set(&mut settings.tso_line, true),
            _ => Err(Reason::BadTso),
        },
        b"jumbo" => match value {
            b"0" => set(&mut settings.jumbo_line, false),
            b"1" => set(&mut settings.jumbo_line, true),
            _ => Err(Reason::BadJumbo),
        },
        b"pairbells" => match value {
            b"0" => set(&mut settings.pairbells, false),
            b"1" => set(&mut settings.pairbells, true),
            _ => Err(Reason::BadPairBells),
        },
        b"zcpad" => match value {
            b"0" => set(&mut settings.zcpad, false),
            b"1" => set(&mut settings.zcpad, true),
            _ => Err(Reason::BadZcPad),
        },
        b"zc" => match value {
            b"0" => set(&mut settings.zc_line, false),
            b"1" => set(&mut settings.zc_line, true),
            _ => Err(Reason::BadZc),
        },
        b"txsum" => match value {
            b"0" => set(&mut settings.txsum_line, false),
            b"1" => set(&mut settings.txsum_line, true),
            _ => Err(Reason::BadTxsum),
        },
        b"llq" => match value {
            b"0" => set(&mut settings.llq_line, false),
            b"1" => set(&mut settings.llq_line, true),
            _ => Err(Reason::BadLlq),
        },
        b"flows" => {
            let n = number(value, FLOWS_RANGE.1).ok_or(Reason::BadFlows)?;
            if n < FLOWS_RANGE.0 {
                return Err(Reason::BadFlows);
            }
            set(&mut settings.flows_line, n)
        }
        _ => {
            let on = match value {
                b"0" => false,
                b"1" => true,
                _ => return Err(Reason::BadHandover),
            };
            set(&mut settings.handover, on)
        }
    };
    set.map(|()| None)
}

/// A decimal number of at most `max`, with no sign.
fn number(value: &[u8], max: u32) -> Option<u32> {
    if value.is_empty() || value.len() > 6 || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n = value
        .iter()
        .fold(0u32, |n, &d| n * 10 + u32::from(d - b'0'));
    (n <= max).then_some(n)
}

/// The settings in `file`, or the first fault with its line.
pub fn parse(file: &[u8]) -> Result<Settings, Error> {
    parse_with(file, cfg!(feature = "tx-experiments"), &mut |_, _, _| {})
}

/// `parse`, with the keys of experiments known when `experiments` says so, and `skipped` called
/// with the number, the key and the reason of each line that was passed over.
pub fn parse_with(
    file: &[u8],
    experiments: bool,
    skipped: &mut dyn FnMut(usize, &str, Skipped),
) -> Result<Settings, Error> {
    if file.len() > FILE_MAX {
        return Err(Error {
            line: 0,
            reason: Reason::FileTooLong,
        });
    }
    let mut settings = Settings::default();
    for (i, text) in file.split(|&b| b == b'\n').enumerate() {
        let passed = line(&mut settings, text, experiments).map_err(|reason| Error {
            line: i + 1,
            reason,
        })?;
        if let Some((key, why)) = passed {
            skipped(i + 1, core::str::from_utf8(key).unwrap_or("?"), why);
        }
    }
    let Settings {
        address,
        gateway,
        dns,
        ..
    } = settings;
    // Two static addresses in one network would make the stack's routes
    // ambiguous: the second device is for another network.
    if let (Some(a), Some(b)) = (address, settings.address1)
        && same_network(&a, b.address)
    {
        let at = file
            .split(|&b| b == b'\n')
            .position(|l| trim(l).starts_with(b"address1"))
            .map_or(0, |n| n + 1);
        return Err(Error {
            line: at,
            reason: Reason::SameNetwork,
        });
    }
    match (address, gateway, dns) {
        (None, None, None) => {}
        (None, _, _) => {
            return Err(Error {
                line: 0,
                reason: Reason::NeedsAddress,
            });
        }
        (Some(a), Some(g), _) if g == a.address || !same_network(&a, g) => {
            // The line of the gateway, for the message.
            let at = file
                .split(|&b| b == b'\n')
                .position(|l| trim(l).starts_with(b"gateway"))
                .map_or(0, |n| n + 1);
            let reason = if g == a.address {
                Reason::GatewayIsAddress
            } else {
                Reason::GatewayOutside
            };
            return Err(Error { line: at, reason });
        }
        _ => {}
    }
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffers_takes_zero_to_sixty_four() {
        assert_eq!(parse(b"").unwrap().buffers(), 64);
        assert_eq!(parse(b"buffers 0\n").unwrap().buffers(), 0);
        assert_eq!(parse(b"buffers 4\n").unwrap().buffers(), 4);
        assert_eq!(parse(b"# c\nbuffers 64\n").unwrap().buffers(), 64);
        for bad in [
            &b"buffers 65\n"[..],
            b"buffers -1\n",
            b"buffers 100\n",
            b"buffers x\n",
        ] {
            assert_eq!(
                parse(bad),
                Err(Error {
                    line: 1,
                    reason: Reason::BadBuffers
                }),
                "{bad:?}"
            );
        }
        assert_eq!(
            parse(b"buffers 1\nbuffers 2\n"),
            Err(Error {
                line: 2,
                reason: Reason::KeyTwice
            })
        );
        assert_eq!(
            parse(b"buffers 1 2\n"),
            Err(Error {
                line: 1,
                reason: Reason::ExtraWord
            })
        );
    }

    const STATIC: &[u8] = b"address 10.0.2.15/24\ngateway 10.0.2.2\ndns 10.0.2.3\n";

    fn fault(file: &[u8]) -> (usize, Reason) {
        let e = parse(file).unwrap_err();
        (e.line, e.reason)
    }

    #[test]
    fn the_probe_file_is_a_static_address() {
        let s = parse(STATIC).unwrap();
        assert_eq!(
            s.address,
            Some(Cidr {
                address: [10, 0, 2, 15],
                prefix: 24
            })
        );
        assert_eq!(s.gateway, Some([10, 0, 2, 2]));
        assert_eq!(s.dns, Some([10, 0, 2, 3]));
        assert_eq!(s.handover, None);
    }

    #[test]
    fn comments_and_blanks_mean_dhcp() {
        assert_eq!(parse(b""), Ok(Settings::default()));
        assert_eq!(
            parse(b"# nothing here\n\n   # nor here\n"),
            Ok(Settings::default())
        );
        assert_eq!(parse(b"  \t \n"), Ok(Settings::default()));
    }

    #[test]
    fn blanks_tabs_and_a_missing_last_newline_are_fine() {
        let s = parse(b"address\t10.1.2.3/8   \r\n\tgateway  10.0.0.1").unwrap();
        assert_eq!(s.address.map(|a| a.prefix), Some(8));
        assert_eq!(s.gateway, Some([10, 0, 0, 1]));
    }

    #[test]
    fn instances_is_a_number_from_one_to_four() {
        assert_eq!(parse(b"instances 2").unwrap().instances(), 2);
        assert_eq!(Settings::default().instances(), 4);
        for bad in ["instances 0", "instances 5", "instances x", "instances -1"] {
            assert_eq!(fault(bad.as_bytes()), (1, Reason::BadInstances), "{bad}");
        }
        assert_eq!(fault(b"instances 1\ninstances 2"), (2, Reason::KeyTwice));
    }

    #[test]
    fn switch_and_flows_are_numbers_in_their_bounds() {
        let s = parse(b"switch 8\nflows 131072").unwrap();
        assert_eq!((s.consumers(), s.flows()), (8, 131_072));
        assert_eq!(
            (Settings::default().consumers(), Settings::default().flows()),
            (0, FLOWS_DEFAULT)
        );
        assert_eq!(fault(b"switch 9"), (1, Reason::BadSwitch));
        assert_eq!(fault(b"switch -1"), (1, Reason::BadSwitch));
        assert_eq!(fault(b"flows 100"), (1, Reason::BadFlows));
        assert_eq!(fault(b"flows 131073"), (1, Reason::BadFlows));
        assert_eq!(fault(b"flows 1x"), (1, Reason::BadFlows));
        assert_eq!(fault(b"switch 1\nswitch 2"), (2, Reason::KeyTwice));
    }

    #[test]
    fn tso_is_zero_or_one_and_off_without_the_line() {
        assert!(!parse(b"").unwrap().tso());
        assert!(!parse(b"switch 2\n").unwrap().tso());
        assert!(parse(b"tso 1").unwrap().tso());
        assert!(!parse(b"tso 0").unwrap().tso());
        assert_eq!(parse(b"tso 0").unwrap().tso_line, Some(false));
        assert_eq!(fault(b"tso 2"), (1, Reason::BadTso));
        assert_eq!(fault(b"tso on"), (1, Reason::BadTso));
        assert_eq!(fault(b"tso"), (1, Reason::NoValue));
        assert_eq!(fault(b"tso 1\ntso 1"), (2, Reason::KeyTwice));
        assert_eq!(fault(b"tso 1 1"), (1, Reason::ExtraWord));
    }

    /// As `parse` in a build with the keys of experiments.
    fn experiment(file: &[u8]) -> Result<Settings, Error> {
        parse_with(file, true, &mut |_, _, _| {})
    }

    fn experiment_fault(file: &[u8]) -> (usize, Reason) {
        let e = experiment(file).unwrap_err();
        (e.line, e.reason)
    }

    /// The lines passed over, with their numbers.
    fn skipped(file: &[u8], experiments: bool) -> Vec<(usize, String, Skipped)> {
        let mut all = Vec::new();
        parse_with(file, experiments, &mut |line, key, why| {
            all.push((line, key.to_string(), why))
        })
        .unwrap();
        all
    }

    #[test]
    fn a_build_without_experiments_passes_their_keys_over() {
        let file = b"switch 8\nzcpad 1\npairbells 1\n-zcpad 0\n";
        assert_eq!(
            parse_with(file, false, &mut |_, _, _| {}),
            experiment(b"switch 8\n")
        );
        assert_eq!(
            skipped(file, false),
            [
                (2, "zcpad".to_string(), Skipped::Retired),
                (3, "pairbells".to_string(), Skipped::Retired),
                (4, "zcpad".to_string(), Skipped::Retired),
            ]
        );
        assert_eq!(skipped(b"zcpad 1\npairbells 1\n", true), []);
    }

    #[test]
    fn an_unknown_key_needs_the_mark_to_be_passed_over() {
        assert_eq!(fault(b"bufers 0\n"), (1, Reason::UnknownKey));
        assert_eq!(fault(b"adress 10.0.2.15/24\n"), (1, Reason::UnknownKey));
        let file = b"switch 2\n-bufers 0\n-later a b c\n";
        assert_eq!(parse(file).unwrap().consumers(), 2);
        assert_eq!(parse(file).unwrap().buffers(), BUFFERS_MAX);
        assert_eq!(
            skipped(file, false),
            [
                (2, "bufers".to_string(), Skipped::Unknown),
                (3, "later".to_string(), Skipped::Unknown),
            ]
        );
        assert_eq!(fault(b"-bufers\n"), (1, Reason::NoValue));
    }

    #[test]
    fn a_known_key_with_the_mark_applies_with_its_checks() {
        assert!(parse(b"-tso 1\n").unwrap().tso());
        assert_eq!(parse(b"-switch 8\n").unwrap().consumers(), 8);
        assert_eq!(fault(b"-tso 2\n"), (1, Reason::BadTso));
        assert_eq!(fault(b"-tso\n"), (1, Reason::NoValue));
        assert_eq!(fault(b"tso 1\n-tso 1\n"), (2, Reason::KeyTwice));
        assert!(skipped(b"-tso 1\n", false).is_empty());
    }

    #[test]
    fn a_restriction_takes_no_mark() {
        for line in [
            &b"-address 10.0.2.15/24\n"[..],
            b"-address1 10.0.3.15/24\n",
            b"-gateway 10.0.2.2\n",
            b"-dns 10.0.2.3\n",
            b"-buffers 0\n",
            b"-handover 1\n",
        ] {
            assert_eq!(fault(line), (1, Reason::DashRefused), "{line:?}");
        }
    }

    #[test]
    fn a_kind_without_consumers_drops_the_switch_line() {
        let mut settings = parse(b"address 10.0.2.15/24\nswitch 8\njumbo 1\n").unwrap();
        assert_eq!(settings.drop_switch(), Some(8));
        assert_eq!((settings.consumers(), settings.jumbo()), (0, false));
        assert!(settings.address.is_some());
        assert_eq!(settings.drop_switch(), None);
        assert_eq!(parse(b"switch 0\n").unwrap().drop_switch(), None);
    }

    #[test]
    fn zc_and_txsum_are_zero_or_one_and_off_without_the_line() {
        assert_eq!(experiment(b"").unwrap().pairbells, None);
        assert_eq!(experiment(b"pairbells 1").unwrap().pairbells, Some(true));
        assert_eq!(experiment(b"pairbells 0").unwrap().pairbells, Some(false));
        assert_eq!(experiment_fault(b"pairbells 2"), (1, Reason::BadPairBells));
        assert_eq!(
            experiment_fault(b"pairbells 0\npairbells 1"),
            (2, Reason::KeyTwice)
        );
        assert_eq!(experiment(b"").unwrap().zcpad, None);
        assert_eq!(experiment(b"zcpad 1").unwrap().zcpad, Some(true));
        assert!(experiment(b"zcpad 1").unwrap().pad_without_zc());
        assert!(!experiment(b"zc 1\nzcpad 1").unwrap().pad_without_zc());
        assert!(!experiment(b"zcpad 0").unwrap().pad_without_zc());
        assert_eq!(experiment_fault(b"zcpad 2"), (1, Reason::BadZcPad));
        assert_eq!(experiment_fault(b"zcpad 0\nzcpad 1"), (2, Reason::KeyTwice));
        let s = parse(b"").unwrap();
        assert!(!s.zc() && !s.txsum());
        let s = parse(b"llq 1\nzc 1\ntxsum 1").unwrap();
        assert!(s.llq() && s.zc() && s.txsum());
        let s = parse(b"zc 0\ntxsum 0").unwrap();
        assert!(!s.zc() && !s.txsum());
        assert_eq!(fault(b"zc 2"), (1, Reason::BadZc));
        assert_eq!(fault(b"txsum yes"), (1, Reason::BadTxsum));
        assert_eq!(fault(b"zc 1\nzc 1"), (2, Reason::KeyTwice));
        assert_eq!(fault(b"txsum"), (1, Reason::NoValue));
    }

    #[test]
    fn llq_is_zero_or_one_and_off_without_the_line() {
        assert!(!parse(b"").unwrap().llq());
        assert!(!parse(b"llq 0").unwrap().llq());
        assert!(parse(b"llq 1").unwrap().llq());
        assert_eq!(parse(b"llq 1").unwrap().llq_line, Some(true));
        assert_eq!(fault(b"llq 2"), (1, Reason::BadLlq));
        assert_eq!(fault(b"llq"), (1, Reason::NoValue));
        assert_eq!(fault(b"llq 1\nllq 0"), (2, Reason::KeyTwice));
        assert_eq!(fault(b"llq 1 1"), (1, Reason::ExtraWord));
    }

    #[test]
    fn jumbo_is_zero_or_one_off_without_the_line_and_needs_a_switch() {
        assert!(!parse(b"").unwrap().jumbo());
        assert!(!parse(b"switch 8\n").unwrap().jumbo());
        assert!(parse(b"switch 8\njumbo 1").unwrap().jumbo());
        assert!(!parse(b"switch 8\njumbo 0").unwrap().jumbo());
        assert!(
            !parse(b"jumbo 1").unwrap().jumbo(),
            "no consumer takes a large frame"
        );
        assert_eq!(parse(b"jumbo 1").unwrap().jumbo_line, Some(true));
        assert_eq!(fault(b"jumbo 2"), (1, Reason::BadJumbo));
        assert_eq!(fault(b"jumbo on"), (1, Reason::BadJumbo));
        assert_eq!(fault(b"jumbo"), (1, Reason::NoValue));
        assert_eq!(fault(b"jumbo 1\njumbo 1"), (2, Reason::KeyTwice));
        assert_eq!(fault(b"jumbo 1 1"), (1, Reason::ExtraWord));
    }

    #[test]
    fn handover_is_zero_or_one() {
        assert_eq!(parse(b"handover 1").unwrap().handover, Some(true));
        assert_eq!(parse(b"handover 0").unwrap().handover, Some(false));
        assert_eq!(fault(b"handover 2"), (1, Reason::BadHandover));
        assert_eq!(fault(b"handover yes"), (1, Reason::BadHandover));
    }

    #[test]
    fn a_fault_names_its_line() {
        assert_eq!(
            fault(b"# c\naddress 10.0.2.15/24\nbogus 1\n"),
            (3, Reason::UnknownKey)
        );
        assert_eq!(
            fault(b"address 10.0.2.15/24\naddress 10.0.2.16/24"),
            (2, Reason::KeyTwice)
        );
        assert_eq!(fault(b"address"), (1, Reason::NoValue));
        assert_eq!(fault(b"address 10.0.2.15/24 extra"), (1, Reason::ExtraWord));
        assert_eq!(fault(b"\n\ndns 1.2.3"), (3, Reason::BadAddress));
    }

    #[test]
    fn addresses_and_prefixes_are_checked() {
        for bad in [
            "10.0.2/24",
            "10.0.2.256/24",
            "10.0.2.15.1/24",
            "a.b.c.d/24",
            "10.0.2.15/",
            "10.0.2.-1/24",
            "+1.0.0.1/8",
            "1.0.0.1 /8",
            "0010.0.0.1/8",
        ] {
            let file = format!("address {bad}");
            assert!(parse(file.as_bytes()).is_err(), "{bad}");
        }
        for bad in [
            "10.0.2.15",
            "10.0.2.15/0",
            "10.0.2.15/33",
            "10.0.2.15/024",
            "10.0.2.15/x",
        ] {
            let file = format!("address {bad}");
            assert_eq!(fault(file.as_bytes()).1, Reason::BadPrefix, "{bad}");
        }
        assert!(parse(b"address 10.0.2.15/32").is_ok());
        assert!(parse(b"address 10.0.2.15/1").is_ok());
    }

    #[test]
    fn gateway_and_dns_need_an_address() {
        assert_eq!(fault(b"gateway 10.0.2.2"), (0, Reason::NeedsAddress));
        assert_eq!(fault(b"dns 10.0.2.3"), (0, Reason::NeedsAddress));
        assert!(parse(b"address 10.0.2.15/24\ndns 8.8.8.8").is_ok());
    }

    #[test]
    fn the_gateway_lies_in_the_network() {
        assert_eq!(
            fault(b"address 10.0.2.15/24\n\ngateway 10.0.3.2"),
            (3, Reason::GatewayOutside)
        );
        assert!(parse(b"address 10.0.2.15/16\ngateway 10.0.3.2").is_ok());
        assert!(parse(b"address 10.0.2.15/32\ngateway 10.0.2.16").is_err());
        assert!(!same_network(
            &Cidr {
                address: [10, 0, 2, 15],
                prefix: 32
            },
            [10, 0, 2, 16]
        ));
    }

    #[test]
    fn addresses_the_stack_would_panic_on_are_refused() {
        for bad in [
            "224.0.0.1/24",
            "239.255.255.255/8",
            "255.255.255.255/32",
            "240.0.0.1/8",
            "0.0.0.0/8",
            "0.1.2.3/24",
        ] {
            let file = format!("address {bad}");
            assert_eq!(fault(file.as_bytes()), (1, Reason::NotUnicast), "{bad}");
        }
        assert_eq!(
            fault(b"address 10.0.2.15/24\ngateway 0.0.0.0"),
            (2, Reason::NotUnicast)
        );
        assert_eq!(
            fault(b"address 10.0.2.15/24\ndns 224.0.0.251"),
            (2, Reason::NotUnicast)
        );
        assert_eq!(
            fault(b"address 10.0.2.15/24\ndns 255.255.255.255"),
            (2, Reason::NotUnicast)
        );
        assert!(parse(b"address 127.0.0.1/8").is_ok());
        assert!(parse(b"address 223.255.255.254/24").is_ok());
    }

    #[test]
    fn address1_is_the_second_devices_and_needs_no_address() {
        let s = parse(b"address1 192.168.64.250/24\n").unwrap();
        assert_eq!(s.address, None);
        assert_eq!(
            s.address1,
            Some(Cidr {
                address: [192, 168, 64, 250],
                prefix: 24
            })
        );
        // Both, in different networks.
        assert!(parse(STATIC).is_ok());
        let both = parse(b"address 10.0.2.15/24\naddress1 10.0.3.15/24").unwrap();
        assert!(both.address.is_some() && both.address1.is_some());
        // The same checks as `address`.
        assert_eq!(fault(b"address1 224.0.0.1/24"), (1, Reason::NotUnicast));
        assert_eq!(fault(b"address1 10.0.3.15"), (1, Reason::BadPrefix));
        assert_eq!(
            fault(b"address1 10.0.3.15/24\naddress1 10.0.3.16/24"),
            (2, Reason::KeyTwice)
        );
        // A gateway or a name server alone still needs `address`.
        assert_eq!(
            fault(b"address1 10.0.3.15/24\ngateway 10.0.3.1"),
            (0, Reason::NeedsAddress)
        );
    }

    #[test]
    fn the_two_static_addresses_are_not_in_one_network() {
        assert_eq!(
            fault(b"address 10.0.2.15/24\n\naddress1 10.0.2.16/24"),
            (3, Reason::SameNetwork)
        );
        assert!(parse(b"address 10.0.2.15/16\naddress1 10.0.3.16/24").is_err());
        assert!(parse(b"address 10.0.2.15/24\naddress1 10.0.3.16/24").is_ok());
    }

    #[test]
    fn the_gateway_is_not_the_address_itself() {
        assert_eq!(
            fault(b"address 10.0.2.15/24\n\ngateway 10.0.2.15"),
            (3, Reason::GatewayIsAddress)
        );
    }

    #[test]
    fn size_limits_hold() {
        let long_line = vec![b'a'; LINE_MAX + 1];
        assert_eq!(fault(&long_line), (1, Reason::LineTooLong));
        let mut comment = b"# ".to_vec();
        comment.resize(LINE_MAX, b'x');
        assert!(parse(&comment).is_ok(), "128 bytes is allowed");
        let mut file = Vec::new();
        while file.len() <= FILE_MAX {
            file.extend_from_slice(b"# padding padding padding padding padding\n");
        }
        assert_eq!(fault(&file), (0, Reason::FileTooLong));
        let exact: Vec<u8> = b"# 0123456789\n"
            .iter()
            .cycle()
            .take(FILE_MAX)
            .copied()
            .collect();
        assert!(parse(&exact).is_ok());
    }

    #[test]
    fn bytes_that_are_no_text_are_refused() {
        assert_eq!(fault(b"address \xff"), (1, Reason::NotText));
        assert_eq!(fault(b"# a\0b"), (1, Reason::NotText));
    }
}
