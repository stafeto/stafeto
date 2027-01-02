// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The networks a scan found. Each result event holds one network, whose bytes an access point
//! in the air chose: a result that is wrong is dropped, and the list has a fixed size in which
//! the weakest signal gives way. A scan has one deadline, which results do not move.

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

const STATUS_SUCCESS: u32 = 0;
const STATUS_PARTIAL: u32 = 8;
const ELEMENT_RSN: u8 = 48;
const ELEMENT_EXTENSION: u8 = 244;

/// The bytes before the description of a network in a result, and of the description.
const RESULT: usize = 12;
const DESCRIPTION: usize = 128;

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
        while let &[id, len, ref rest @ ..] = elements {
            let whole = elements.get(..2 + usize::from(len))?;
            elements = rest.get(usize::from(len)..)?;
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
    until: Option<u64>,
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
            until: None,
        }
    }

    /// Starts the list of a new scan. Returns the number its command carries.
    pub fn start(&mut self, now: u64) -> u16 {
        self.count = 0;
        self.sync = self.sync.wrapping_add(1);
        self.until = Some(now.saturating_add(DEADLINE_NS));
        self.sync
    }

    pub fn networks(&self) -> &[Network] {
        &self.list[..self.count]
    }

    /// When the running scan must be over.
    pub fn until(&self) -> Option<u64> {
        self.until
    }

    /// Ends a scan whose time is over, and tells whether it did.
    pub fn overdue(&mut self, now: u64) -> bool {
        let over = self.until.is_some_and(|at| now >= at);
        if over {
            self.until = None;
        }
        over
    }

    pub fn event(&mut self, event: &Event<'_>, now: u64) -> Progress {
        if event.code != SCAN_RESULT || self.until.is_none() || self.overdue(now) {
            return Progress::Other;
        }
        match event.status {
            STATUS_PARTIAL => {
                if cfg!(feature = "break-scan-extends") {
                    self.until = Some(now.saturating_add(DEADLINE_NS));
                }
                match Network::parse(event.data, self.sync) {
                    Some(network) => self.add(network),
                    None => Progress::Dropped,
                }
            }
            status => {
                self.until = None;
                if status == STATUS_SUCCESS {
                    Progress::Done
                } else {
                    Progress::Ended(status)
                }
            }
        }
    }

    fn add(&mut self, network: Network) -> Progress {
        let place = if let Some(at) = self
            .networks()
            .iter()
            .position(|n| n.address == network.address)
        {
            at
        } else if self.count < NETWORKS {
            self.count += 1;
            self.count - 1
        } else {
            match self
                .list
                .iter()
                .enumerate()
                .min_by_key(|(_, n)| n.signal)
                .filter(|(_, n)| n.signal < network.signal)
            {
                Some((at, _)) => at,
                None => return Progress::Dropped,
            }
        };
        self.list[place] = network;
        Progress::Network
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{self, tests::made};

    fn result(sync: u16, last: u8, signal: i16, elements: &[u8]) -> Vec<u8> {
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
        let sync = scan.start(0);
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
        let sync = scan.start(0);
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
    }

    #[test]
    fn the_weakest_network_gives_way() {
        let mut scan = Scan::new();
        let sync = scan.start(0);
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
        let sync = scan.start(0);
        let data = result(sync, 1, -40, &[]);
        assert_eq!(
            give(&mut scan, 8, &data, DEADLINE_NS - 1),
            Progress::Network
        );
        assert!(scan.overdue(DEADLINE_NS), "the scan has no end");
        assert_eq!(scan.until(), None);
    }
}
