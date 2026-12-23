// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The closed datagram sockets whose datagrams have not all left. `send` has accepted them, and a
//! program may close or end right after it, while the stack still resolves the neighbour or the
//! device has no room. The place of such a socket stays until its transmit buffer is empty or
//! DRAIN_NS have passed, and at most DRAIN_MAX places stay at a time: one more takes the room of
//! the oldest, whose datagrams are lost, and so does a new socket that finds the table of places
//! full. So a program holds no places by sending to a silent address and closing. The port of such
//! a socket is free at once, and the socket takes no datagram.

/// The places that stay at a time, in one instance of the service.
pub const DRAIN_MAX: usize = 32;
/// How long a place stays at most: three requests of ARP one second apart, as on Linux.
pub const DRAIN_NS: u64 = 3_000_000_000;
/// The places one step frees, beside the first.
pub const DRAIN_PORTION: usize = 4;

/// The places that stay, oldest first.
pub struct Draining {
    places: [(u16, u64); DRAIN_MAX],
    len: usize,
}

impl Default for Draining {
    fn default() -> Draining {
        Draining::new()
    }
}

impl Draining {
    pub const fn new() -> Draining {
        Draining {
            places: [(0, 0); DRAIN_MAX],
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The place stays from `now`; when the table is full, the oldest leaves it and is returned
    /// for the caller to free.
    pub fn hold(&mut self, place: usize, now: u64) -> Option<usize> {
        let oldest = (self.len == DRAIN_MAX).then(|| self.remove(0));
        self.places[self.len] = (place as u16, now.saturating_add(DRAIN_NS));
        self.len += 1;
        oldest
    }

    /// The oldest place, taken out of the table.
    pub fn pop_oldest(&mut self) -> Option<usize> {
        (self.len > 0).then(|| self.remove(0))
    }

    /// The place was freed by another path.
    pub fn forget(&mut self, place: usize) {
        if let Some(k) = self.places[..self.len]
            .iter()
            .position(|&(p, _)| usize::from(p) == place)
        {
            self.remove(k);
        }
    }

    /// One place to free, taken out of the table: its datagrams have left (`sent`) or its time
    /// is over at `now`.
    pub fn over(&mut self, now: u64, mut sent: impl FnMut(usize) -> bool) -> Option<usize> {
        let k = self.places[..self.len]
            .iter()
            .position(|&(p, until)| now >= until || sent(usize::from(p)))?;
        Some(self.remove(k))
    }

    fn remove(&mut self, k: usize) -> usize {
        let place = usize::from(self.places[k].0);
        self.places.copy_within(k + 1..self.len, k);
        self.len -= 1;
        place
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::iface::{Config, Interface, SocketSet, SocketStorage};
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
    use smoltcp::socket::udp;
    use smoltcp::time::Instant;
    use smoltcp::wire::{
        ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
        EthernetRepr, HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Address,
        Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr,
    };
    use std::collections::VecDeque;

    const SELF: Ipv4Address = Ipv4Address::new(10, 0, 0, 1);
    const PEER: Ipv4Address = Ipv4Address::new(10, 0, 0, 2);
    const SELF_MAC: EthernetAddress = EthernetAddress([2, 0, 0, 0, 0, 1]);
    const PEER_MAC: EthernetAddress = EthernetAddress([2, 0, 0, 0, 0, 2]);

    /// The wire of the test: `room` false is a device whose ring of sending is full.
    struct Wire {
        rx: VecDeque<Vec<u8>>,
        tx: Vec<Vec<u8>>,
        room: bool,
    }

    struct Rx(Vec<u8>);
    struct Tx<'a>(&'a mut Vec<Vec<u8>>);

    impl RxToken for Rx {
        fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
            f(&self.0)
        }
    }

    impl TxToken for Tx<'_> {
        fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
            let mut buffer = vec![0; len];
            let r = f(&mut buffer);
            self.0.push(buffer);
            r
        }
    }

    impl Device for Wire {
        type RxToken<'a> = Rx;
        type TxToken<'a> = Tx<'a>;

        fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
            let frame = self.rx.pop_front()?;
            Some((Rx(frame), Tx(&mut self.tx)))
        }

        fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
            self.room.then_some(Tx(&mut self.tx))
        }

        fn capabilities(&self) -> DeviceCapabilities {
            let mut caps = DeviceCapabilities::default();
            caps.medium = Medium::Ethernet;
            caps.max_transmission_unit = 1514;
            caps
        }
    }

    struct Rig {
        wire: Wire,
        iface: Interface,
        sockets: SocketSet<'static>,
        handle: smoltcp::iface::SocketHandle,
    }

    fn socket() -> udp::Socket<'static> {
        let buffer = || {
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; 4].leak(),
                vec![0; 4096].leak(),
            )
        };
        udp::Socket::new(buffer(), buffer())
    }

    /// A socket with one datagram for PEER that `send` accepted.
    fn rig(data: &[u8], room: bool) -> Rig {
        let mut wire = Wire {
            rx: VecDeque::new(),
            tx: Vec::new(),
            room,
        };
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ethernet(SELF_MAC)),
            &mut wire,
            Instant::ZERO,
        );
        iface.update_ip_addrs(|a| a.push(IpCidr::new(IpAddress::Ipv4(SELF), 24)).unwrap());
        let mut socket = socket();
        socket.bind(5000).unwrap();
        socket
            .send_slice(data, IpEndpoint::new(IpAddress::Ipv4(PEER), 9))
            .unwrap();
        let mut sockets = SocketSet::new(
            Box::leak(Box::new([SocketStorage::EMPTY, SocketStorage::EMPTY])).as_mut_slice(),
        );
        let handle = sockets.add(socket);
        Rig {
            wire,
            iface,
            sockets,
            handle,
        }
    }

    impl Rig {
        fn pending(&mut self) -> bool {
            self.sockets
                .get_mut::<udp::Socket>(self.handle)
                .send_pending()
        }

        fn pass(&mut self, ms: i64) {
            let now = Instant::from_millis(ms);
            while !self.wire.rx.is_empty() {
                let _ = self
                    .iface
                    .poll_ingress_single(now, &mut self.wire, &mut self.sockets);
            }
            let _ = self
                .iface
                .poll_egress(now, &mut self.wire, &mut self.sockets);
        }

        fn arp_reply(&mut self) {
            let arp = ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Reply,
                source_hardware_addr: PEER_MAC,
                source_protocol_addr: PEER,
                target_hardware_addr: SELF_MAC,
                target_protocol_addr: SELF,
            };
            let header = EthernetRepr {
                src_addr: PEER_MAC,
                dst_addr: SELF_MAC,
                ethertype: EthernetProtocol::Arp,
            };
            let mut frame = vec![0; header.buffer_len() + arp.buffer_len()];
            let mut ethernet = EthernetFrame::new_unchecked(&mut frame[..]);
            header.emit(&mut ethernet);
            arp.emit(&mut ArpPacket::new_unchecked(ethernet.payload_mut()));
            self.wire.rx.push_back(frame);
        }

        /// The datagrams that are on the wire, by their lengths.
        fn datagrams(&self) -> Vec<usize> {
            self.wire
                .tx
                .iter()
                .filter(|f| f[12..14] == [8, 0] && f[23] == 17)
                .map(|f| f.len() - 42)
                .collect()
        }
    }

    #[test]
    fn a_datagram_for_an_unresolved_neighbour_stays_in_the_socket() {
        // The first pass sends the request of ARP alone: a socket removed now loses the
        // datagram that `send` accepted.
        let mut rig = rig(b"hello", true);
        rig.pass(0);
        assert!(rig.pending() && rig.datagrams().is_empty());
        let mut draining = Draining::new();
        assert_eq!(draining.hold(7, 0), None);
        assert_eq!(draining.over(1, |_| !rig.pending()), None);
        rig.arp_reply();
        rig.pass(2);
        assert_eq!(rig.datagrams(), [5]);
        assert_eq!(draining.over(3_000_000, |_| !rig.pending()), Some(7));
        assert!(draining.is_empty());
    }

    #[test]
    fn a_datagram_of_no_octets_and_a_full_ring_are_pending_too() {
        let mut rig = rig(b"", false);
        rig.pass(0);
        assert!(rig.pending() && rig.wire.tx.is_empty());
        rig.wire.room = true;
        rig.pass(1);
        rig.arp_reply();
        rig.pass(2);
        assert_eq!(rig.datagrams(), [0]);
        assert!(!rig.pending());
    }

    /// A datagram of UDP from PEER to the port `port`.
    fn from_peer(port: u16, data: &[u8]) -> Vec<u8> {
        let udp = UdpRepr {
            src_port: 9,
            dst_port: port,
        };
        let ip = Ipv4Repr {
            src_addr: PEER,
            dst_addr: SELF,
            next_header: IpProtocol::Udp,
            payload_len: udp.header_len() + data.len(),
            hop_limit: 64,
        };
        let header = EthernetRepr {
            src_addr: PEER_MAC,
            dst_addr: SELF_MAC,
            ethertype: EthernetProtocol::Ipv4,
        };
        let mut frame = vec![0; header.buffer_len() + ip.buffer_len() + ip.payload_len];
        let mut ethernet = EthernetFrame::new_unchecked(&mut frame[..]);
        header.emit(&mut ethernet);
        let mut packet = Ipv4Packet::new_unchecked(ethernet.payload_mut());
        ip.emit(&mut packet, &ChecksumCapabilities::default());
        udp.emit(
            &mut UdpPacket::new_unchecked(packet.payload_mut()),
            &PEER.into(),
            &SELF.into(),
            data.len(),
            |b| b.copy_from_slice(data),
            &ChecksumCapabilities::default(),
        );
        frame
    }

    #[test]
    fn a_new_socket_on_the_port_takes_what_arrives_while_the_closed_one_sends() {
        // The closed socket is first in the set, muted; the program that started again binds
        // the port in the same set at once.
        let mut rig = rig(b"old", true);
        rig.pass(0);
        rig.sockets.get_mut::<udp::Socket>(rig.handle).mute();
        let mut new = socket();
        new.bind(5000).unwrap();
        let new = rig.sockets.add(new);
        rig.wire.rx.push_back(from_peer(5000, b"in"));
        rig.pass(1);
        assert_eq!(
            rig.sockets.get_mut::<udp::Socket>(new).recv().unwrap().0,
            b"in"
        );
        assert!(!rig.sockets.get_mut::<udp::Socket>(rig.handle).can_recv());
        rig.arp_reply();
        rig.pass(2);
        assert_eq!(rig.datagrams(), [3]);
        assert!(!rig.pending());
    }

    #[test]
    fn room_for_a_new_socket_is_taken_from_the_oldest_place() {
        let mut draining = Draining::new();
        assert_eq!(draining.pop_oldest(), None);
        draining.hold(4, 0);
        draining.hold(5, 1);
        assert_eq!(draining.pop_oldest(), Some(4));
        assert_eq!(draining.pop_oldest(), Some(5));
        assert!(draining.is_empty());
    }

    #[test]
    fn a_datagram_longer_than_the_mtu_leaves_the_socket_and_is_lost() {
        // Why DATA_MAX stays within a frame (the assertion in `calls.rs`): the stack of this
        // build has no fragmentation.
        let mut rig = rig(&[0; 1500], true);
        rig.pass(0);
        rig.arp_reply();
        rig.pass(1);
        rig.pass(1001);
        assert!(!rig.pending() && rig.datagrams().is_empty());
    }

    #[test]
    fn a_silent_address_holds_a_place_no_longer_than_the_bound() {
        let mut draining = Draining::new();
        assert_eq!(draining.hold(3, 10), None);
        assert_eq!(draining.over(10 + DRAIN_NS - 1, |_| false), None);
        assert_eq!(draining.over(10 + DRAIN_NS, |_| false), Some(3));
        assert_eq!(draining.over(u64::MAX, |_| true), None);
    }

    #[test]
    fn a_full_table_gives_up_its_oldest_place() {
        let mut draining = Draining::new();
        for i in 0..DRAIN_MAX {
            assert_eq!(draining.hold(i, i as u64), None);
        }
        assert_eq!(draining.hold(100, 100), Some(0));
        assert_eq!(draining.len(), DRAIN_MAX);
        draining.forget(1);
        draining.forget(999);
        assert_eq!(draining.len(), DRAIN_MAX - 1);
        assert_eq!(draining.over(0, |p| p == 100), Some(100));
    }
}
