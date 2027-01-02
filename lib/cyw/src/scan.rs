// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The networks a scan found. Each result event holds one network, whose bytes an access point
//! in the air chose: a result that is wrong is dropped, and the list has a fixed size in which
//! the weakest signal gives way. A network is known by its address and its name. Those of the
//! wanted name are never put out by another name; stations that forge the wanted name itself
//! can still fill the list, and a forged beacon with the address and the name of a network
//! replaces its entry, the RSN element included. The handshake is what tells them apart. A scan has one
//! deadline, which results do not move.
//!
//! The event that ends a scan is not known to carry the number of the scan, so a scan that was
//! given up is drained: no new one starts until its end came or [`DRAIN_NS`] passed.

use crate::event::{Event, SCAN_RESULT};
use crate::{le16, le32};

/// The most networks kept.
pub const NETWORKS: usize = 64;
/// The longest name of a network.
pub const NAME: usize = 32;
/// The longest element with its two bytes of identifier and length.
pub const ELEMENT: usize = 257;
/// The longest extension of the RSN element that is kept.
pub const EXTENSION: usize = 18;
/// How long a whole scan may take.
pub const DEADLINE_NS: u64 = 10_000_000_000;
/// How long the end of a scan that was given up is waited for.
pub const DRAIN_NS: u64 = 2_000_000_000;

const STATUS_SUCCESS: u32 = 0;
const STATUS_PARTIAL: u32 = 8;
const ELEMENT_RSN: u8 = 48;
const ELEMENT_EXTENSION: u8 = 244;

/// The bytes before the description of a network in a result, and of the description.
const RESULT: usize = 12;
const DESCRIPTION: usize = 128;

/// A set of channel numbers, written as numbers with a space between.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Channels([u32; 8]);

impl core::fmt::Display for Channels {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let set = (0..256).filter(|&c| self.0[c / 32] & 1 << (c % 32) != 0);
        for (number, channel) in set.enumerate() {
            let space = if number == 0 { "" } else { " " };
            write!(f, "{space}{channel}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Network {
    pub address: [u8; 6],
    name: [u8; NAME],
    name_len: u8,
    pub capability: u16,
    /// The channel and its width, as the firmware writes it.
    pub channel: u16,
    /// The strength of the signal in dBm.
    pub signal: i16,
    rsn: [u8; ELEMENT],
    rsn_len: u16,
    extension: [u8; EXTENSION],
    extension_len: u8,
}

impl Network {
    const NONE: Network = Network {
        address: [0; 6],
        name: [0; NAME],
        name_len: 0,
        capability: 0,
        channel: 0,
        signal: 0,
        rsn: [0; ELEMENT],
        rsn_len: 0,
        extension: [0; EXTENSION],
        extension_len: 0,
    };

    pub fn name(&self) -> &[u8] {
        &self.name[..usize::from(self.name_len)]
    }

    /// The RSN element, whole, or nothing.
    pub fn rsn(&self) -> &[u8] {
        &self.rsn[..usize::from(self.rsn_len)]
    }

    pub fn extension(&self) -> &[u8] {
        &self.extension[..usize::from(self.extension_len)]
    }

    /// Reads the one network of a result event's data, of the scan `sync`.
    fn parse(data: &[u8], sync: u16) -> Option<Network> {
        let len = le32(data, 0) as usize;
        if len > data.len() || len < RESULT + DESCRIPTION {
            return None;
        }
        if le16(data, 8) != sync || le16(data, 10) != 1 {
            return None;
        }
        let bss = &data[RESULT..len];
        if le32(bss, 4) as usize != bss.len() {
            return None;
        }
        let mut network = Network::NONE;
        network.address.copy_from_slice(&bss[8..14]);
        network.capability = le16(bss, 16);
        network.name_len = bss[18];
        if usize::from(network.name_len) > NAME {
            return None;
        }
        network.name.copy_from_slice(&bss[19..19 + NAME]);
        network.name[usize::from(network.name_len)..].fill(0);
        network.channel = le16(bss, 72);
        network.signal = le16(bss, 78) as i16;
        let offset = usize::from(le16(bss, 116));
        let elements = le32(bss, 120) as usize;
        if offset < DESCRIPTION - 2 {
            return None;
        }
        let mut elements = bss.get(offset..offset.checked_add(elements)?)?;
        let (mut seen_rsn, mut seen_extension) = (false, false);
        while let &[id, len, ref rest @ ..] = elements {
            let whole = elements.get(..2 + usize::from(len))?;
            elements = rest.get(usize::from(len)..)?;
            // Which of two would the handshake use: such a network is refused.
            let seen = match id {
                ELEMENT_RSN => Some(&mut seen_rsn),
                ELEMENT_EXTENSION => Some(&mut seen_extension),
                _ => None,
            };
            if seen.is_some_and(|seen| core::mem::replace(seen, true)) {
                return None;
            }
            if id == ELEMENT_RSN {
                network.rsn[..whole.len()].copy_from_slice(whole);
                network.rsn_len = whole.len() as u16;
            } else if id == ELEMENT_EXTENSION && whole.len() <= EXTENSION {
                network.extension[..whole.len()].copy_from_slice(whole);
                network.extension_len = whole.len() as u8;
            }
        }
        Some(network)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    Running(u64),
    Draining(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// A network was added or brought up to date.
    Network,
    /// A result that was wrong, of another scan, or weaker than everything in a full list.
    Dropped,
    Done,
    /// The firmware ended the scan early, with this status.
    Ended(u32),
    /// The event belongs to no running scan.
    Other,
}

#[derive(Debug)]
pub struct Scan {
    list: [Network; NETWORKS],
    count: usize,
    sync: u16,
    state: State,
    /// The results of the scan that were not kept.
    dropped: u32,
    wanted: [u8; NAME],
    wanted_len: Option<usize>,
}

impl Default for Scan {
    fn default() -> Self {
        Self::new()
    }
}

impl Scan {
    pub const fn new() -> Scan {
        Scan {
            list: [Network::NONE; NETWORKS],
            count: 0,
            sync: 0,
            state: State::Idle,
            dropped: 0,
            wanted: [0; NAME],
            wanted_len: None,
        }
    }

    /// Starts the list of a new scan, with the name of the network that is looked for, if one
    /// is. Returns the number its command carries, or nothing while a scan runs or is drained,
    /// or for a name that is too long.
    pub fn start(&mut self, wanted: Option<&[u8]>, now: u64) -> Option<u16> {
        self.drained(now);
        if self.state != State::Idle && !cfg!(feature = "break-scan-drain") {
            return None;
        }
        self.wanted_len = match wanted {
            Some(name) => {
                self.wanted.get_mut(..name.len())?.copy_from_slice(name);
                Some(name.len())
            }
            None => None,
        };
        self.count = 0;
        self.dropped = 0;
        self.sync = self.sync.wrapping_add(1);
        self.state = State::Running(now.saturating_add(DEADLINE_NS));
        Some(self.sync)
    }

    pub fn networks(&self) -> &[Network] {
        &self.list[..self.count]
    }

    /// How many results of the scan were not kept: wrong ones, ones of another scan, and ones
    /// too weak for a full list.
    pub fn dropped(&self) -> u32 {
        self.dropped
    }

    /// The channels the kept networks are on, each once, as the firmware numbers them (the
    /// middle one of a wide channel).
    pub fn channels(&self) -> Channels {
        let mut seen = [0u32; 8];
        for network in self.networks() {
            let channel = usize::from(network.channel & 0xff);
            seen[channel / 32] |= 1 << (channel % 32);
        }
        Channels(seen)
    }

    /// When the running or drained scan must be over.
    pub fn until(&self) -> Option<u64> {
        match self.state {
            State::Idle => None,
            State::Running(at) | State::Draining(at) => Some(at),
        }
    }

    /// Gives up the running scan: the driver tells the firmware to abort it.
    pub fn abort(&mut self, now: u64) {
        if let State::Running(_) = self.state {
            self.state = State::Draining(now.saturating_add(DRAIN_NS));
        }
    }

    /// Gives up a scan whose time is over, and tells whether it did: the driver then tells the
    /// firmware to abort it.
    pub fn overdue(&mut self, now: u64) -> bool {
        self.drained(now);
        let over = matches!(self.state, State::Running(at) if now >= at);
        if over {
            self.abort(now);
        }
        over
    }

    /// Ends a drain whose time is over. A running scan stays for [`Scan::overdue`] to report.
    fn drained(&mut self, now: u64) {
        if matches!(self.state, State::Draining(at) if now >= at) {
            self.state = State::Idle;
        }
    }

    pub fn event(&mut self, event: &Event<'_>, now: u64) -> Progress {
        let progress = self.taken(event, now);
        if progress == Progress::Dropped {
            self.dropped = self.dropped.saturating_add(1);
        }
        progress
    }

    fn taken(&mut self, event: &Event<'_>, now: u64) -> Progress {
        if event.code != SCAN_RESULT {
            return Progress::Other;
        }
        self.drained(now);
        match (self.state, event.status) {
            (State::Running(at), STATUS_PARTIAL) if now >= at => Progress::Other,
            (State::Idle, _) | (State::Draining(_), STATUS_PARTIAL) => Progress::Other,
            (State::Draining(_), _) => {
                self.state = State::Idle;
                Progress::Other
            }
            (State::Running(_), STATUS_PARTIAL) => {
                if cfg!(feature = "break-scan-extends") {
                    self.state = State::Running(now.saturating_add(DEADLINE_NS));
                }
                match Network::parse(event.data, self.sync) {
                    Some(network) => self.add(network),
                    None => Progress::Dropped,
                }
            }
            // An end that comes late is still the end, and the driver hears of it here alone.
            (State::Running(_), status) => {
                self.state = State::Idle;
                if status == STATUS_SUCCESS {
                    Progress::Done
                } else {
                    Progress::Ended(status)
                }
            }
        }
    }

    fn is_wanted(&self, network: &Network) -> bool {
        self.wanted_len
            .is_some_and(|len| network.name() == &self.wanted[..len])
    }

    /// The weakest of the list among those of the wanted name, or among the others.
    fn weakest(&self, wanted: bool) -> Option<(usize, i16)> {
        self.networks()
            .iter()
            .enumerate()
            .filter(|(_, n)| self.is_wanted(n) == wanted || cfg!(feature = "break-scan-evicts"))
            .min_by_key(|(_, n)| n.signal)
            .map(|(at, n)| (at, n.signal))
    }

    fn add(&mut self, network: Network) -> Progress {
        let known = self.networks().iter().position(|n| {
            n.address == network.address
                && (n.name() == network.name() || cfg!(feature = "break-scan-address"))
        });
        let place = if let Some(at) = known {
            at
        } else if self.count < NETWORKS {
            self.count += 1;
            self.count - 1
        } else {
            let wanted = self.is_wanted(&network) && !cfg!(feature = "break-scan-evicts");
            // A wanted network takes the place of any other one, however strong.
            let place = match self.weakest(false) {
                Some((at, _)) if wanted => Some(at),
                other => other
                    .filter(|_| !wanted)
                    .or_else(|| self.weakest(true).filter(|_| wanted))
                    .filter(|&(_, signal)| signal < network.signal)
                    .map(|(at, _)| at),
            };
            match place {
                Some(at) => at,
                None => return Progress::Dropped,
            }
        };
        self.list[place] = network;
        Progress::Network
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::event::{self, tests::made};

    pub(crate) fn result(sync: u16, last: u8, signal: i16, elements: &[u8]) -> Vec<u8> {
        let mut bss = vec![0; DESCRIPTION];
        let len = DESCRIPTION + elements.len();
        bss[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        bss[8..14].copy_from_slice(&[2, 0, 0, 0, 0, last]);
        bss[18] = 4;
        bss[19..23].copy_from_slice(b"test");
        bss[78..80].copy_from_slice(&signal.to_le_bytes());
        bss[116..118].copy_from_slice(&(DESCRIPTION as u16).to_le_bytes());
        bss[120..124].copy_from_slice(&(elements.len() as u32).to_le_bytes());
        bss.extend(elements);
        let mut data = ((RESULT + len) as u32).to_le_bytes().to_vec();
        data.extend([0; 4]);
        data.extend(sync.to_le_bytes());
        data.extend(1u16.to_le_bytes());
        data.extend(bss);
        data
    }

    fn give(scan: &mut Scan, status: u32, data: &[u8], now: u64) -> Progress {
        let bytes = made(SCAN_RESULT, status, data);
        scan.event(&event::parse(&bytes[4..]).unwrap(), now)
    }

    #[test]
    fn a_result_gives_its_name_and_security_elements() {
        let mut scan = Scan::new();
        let sync = scan.start(None, 0).unwrap();
        let elements = [0, 4, b't', b'e', b's', b't', 48, 2, 1, 0, 244, 1, 0x20];
        let data = result(sync, 1, -40, &elements);
        assert_eq!(give(&mut scan, 8, &data, 1), Progress::Network);
        assert_eq!(give(&mut scan, 8, &data, 2), Progress::Network);
        let [network] = scan.networks() else {
            panic!("one network");
        };
        assert_eq!(network.name(), b"test");
        assert_eq!(network.signal, -40);
        assert_eq!(network.rsn(), [48, 2, 1, 0]);
        assert_eq!(network.extension(), [244, 1, 0x20]);
        assert_eq!(give(&mut scan, 0, &[], 3), Progress::Done);
        assert_eq!(give(&mut scan, 8, &data, 4), Progress::Other);
    }

    #[test]
    fn a_wrong_result_is_dropped() {
        let mut scan = Scan::new();
        let sync = scan.start(None, 0).unwrap();
        let good = result(sync, 1, -40, &[48, 2, 1, 0]);
        // An element past the end of the elements.
        let cut = result(sync, 1, -40, &[48, 3, 1, 0]);
        assert_eq!(give(&mut scan, 8, &cut, 1), Progress::Dropped);
        let other = result(sync + 1, 1, -40, &[]);
        assert_eq!(give(&mut scan, 8, &other, 1), Progress::Dropped);
        for (at, value) in [
            (0, 0xff),
            (12 + 4, 1),
            (12 + 18, 33),
            (12 + 116, 0),
            (12 + 121, 1),
        ] {
            let mut wrong = good.clone();
            wrong[at] = value;
            assert_eq!(give(&mut scan, 8, &wrong, 1), Progress::Dropped, "{at}");
        }
        for end in 0..good.len() {
            assert_eq!(give(&mut scan, 8, &good[..end], 1), Progress::Dropped);
        }
        assert!(scan.networks().is_empty());
        // One cut element, one of another scan, five wrong bytes and every shorter length.
        assert_eq!(scan.dropped(), 7 + good.len() as u32);
        assert!(scan.start(None, 2 * DEADLINE_NS).is_none());
        scan.abort(2);
        assert!(scan.start(None, 2 * DEADLINE_NS).is_some());
        assert_eq!(scan.dropped(), 0);
    }

    #[test]
    fn the_weakest_network_gives_way() {
        let mut scan = Scan::new();
        let sync = scan.start(None, 0).unwrap();
        for i in 0..NETWORKS as u8 {
            let data = result(sync, i, -80 + i16::from(i % 4), &[]);
            assert_eq!(give(&mut scan, 8, &data, 1), Progress::Network);
        }
        let weak = result(sync, 200, -90, &[]);
        assert_eq!(give(&mut scan, 8, &weak, 1), Progress::Dropped);
        let strong = result(sync, 201, -30, &[]);
        assert_eq!(give(&mut scan, 8, &strong, 1), Progress::Network);
        assert_eq!(scan.networks().len(), NETWORKS);
        assert!(scan.networks().iter().any(|n| n.address[5] == 201));
    }

    #[test]
    fn results_do_not_move_the_end_of_a_scan() {
        let mut scan = Scan::new();
        let sync = scan.start(None, 0).unwrap();
        let data = result(sync, 1, -40, &[]);
        assert_eq!(
            give(&mut scan, 8, &data, DEADLINE_NS - 1),
            Progress::Network
        );
        assert!(scan.overdue(DEADLINE_NS), "the scan has no end");
        assert_eq!(scan.until(), Some(DEADLINE_NS + DRAIN_NS));
    }

    fn named(sync: u16, last: u8, signal: i16, name: &[u8; 4]) -> Vec<u8> {
        let mut data = result(sync, last, signal, &[]);
        data[RESULT + 19..RESULT + 23].copy_from_slice(name);
        data
    }

    #[test]
    fn the_wanted_network_stays_listed() {
        let mut scan = Scan::new();
        let sync = scan.start(Some(b"home"), 0).unwrap();
        let real = named(sync, 1, -80, b"home");
        assert_eq!(give(&mut scan, 8, &real, 1), Progress::Network);
        for i in 0..2 * NETWORKS as u8 {
            give(&mut scan, 8, &named(sync, 10 + i, -20, b"fake"), 1);
        }
        assert!(
            scan.networks().iter().any(|n| n.name() == b"home"),
            "fakes put the wanted network out"
        );
        // A beacon with its address and another name is another entry.
        give(&mut scan, 8, &named(sync, 1, -20, b"fake"), 1);
        assert!(
            scan.networks().iter().any(|n| n.name() == b"home"),
            "a forged name replaced the wanted network"
        );
        assert_eq!(scan.networks().len(), NETWORKS);
        // A second access point of the name takes a place, however weak.
        let other = named(sync, 2, -95, b"home");
        assert_eq!(give(&mut scan, 8, &other, 1), Progress::Network);
    }

    #[test]
    fn the_end_of_a_scan_given_up_ends_no_other() {
        let mut scan = Scan::new();
        scan.start(None, 0).unwrap();
        assert_eq!(scan.start(None, 1), None, "two scans run");
        scan.abort(2);
        assert_eq!(
            scan.start(None, 3),
            None,
            "the scan given up was not drained"
        );
        assert_eq!(give(&mut scan, 4, &[], 4), Progress::Other);
        assert!(scan.start(None, 5).is_some());
        // With no end of the old scan the wait runs out.
        scan.abort(6);
        assert_eq!(scan.start(None, 5 + DRAIN_NS), None);
        assert!(scan.start(None, 6 + DRAIN_NS).is_some());
        assert_eq!(scan.start(Some(&[0; NAME + 1]), 20 * DEADLINE_NS), None);
    }

    #[test]
    fn an_event_past_the_end_leaves_the_end_to_be_told() {
        let mut scan = Scan::new();
        let sync = scan.start(None, 0).unwrap();
        let data = result(sync, 1, -40, &[]);
        assert_eq!(give(&mut scan, 8, &data, DEADLINE_NS), Progress::Other);
        assert_eq!(scan.start(None, DEADLINE_NS), None);
        assert!(scan.overdue(DEADLINE_NS), "the driver was not told");
        assert!(scan.networks().is_empty());
    }

    #[test]
    fn an_end_past_the_deadline_is_told() {
        for (status, progress) in [(0, Progress::Done), (4, Progress::Ended(4))] {
            let mut scan = Scan::new();
            scan.start(None, 0).unwrap();
            assert_eq!(
                give(&mut scan, status, &[], DEADLINE_NS),
                progress,
                "the end of the scan was swallowed"
            );
            assert_eq!(scan.until(), None);
            assert!(scan.start(None, DEADLINE_NS + 1).is_some());
        }
    }

    #[test]
    fn two_security_elements_are_refused() {
        let mut scan = Scan::new();
        let sync = scan.start(None, 0).unwrap();
        for elements in [&[48, 0, 48, 0][..], &[244, 0, 244, 0]] {
            let data = result(sync, 1, -40, elements);
            assert_eq!(give(&mut scan, 8, &data, 1), Progress::Dropped);
        }
    }

    #[test]
    fn the_channels_of_the_networks_are_told_once_each() {
        let mut scan = Scan::new();
        let sync = scan.start(None, 0).unwrap();
        for (last, channel) in [(1, 0x1006u16), (2, 0xe02a), (3, 0x1006), (4, 0x1001)] {
            let mut data = result(sync, last, -50, &[]);
            data[RESULT + 72..RESULT + 74].copy_from_slice(&channel.to_le_bytes());
            let frame = made(SCAN_RESULT, STATUS_PARTIAL, &data);
            let frame = event::frame(&frame).unwrap();
            let event = event::parse(frame.ethernet).unwrap();
            assert_eq!(scan.event(&event, 0), Progress::Network);
        }
        assert_eq!(format!("{}", scan.channels()), "1 6 42");
    }
}
