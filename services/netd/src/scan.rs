// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the stack does with the segments a SYN scan sends, on the host: the
//! rules `net.rs` builds on (`route`, `adopt`). A listening socket that got a
//! SYN and then an RST listens again; a SYN on the four of a connection that
//! stands changes nothing and gets no reply; an ACK no socket holds is
//! answered with an RST (what a peer sees when the key of its connection was
//! not registered); a SYN to a port nobody listens on is answered with an RST;
//! and a burst of UDP datagrams to closed ports does not keep a SYN from its
//! SYN-ACK.

use crate::reuse::{Groups, Members};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet, SocketStorage};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{
    ArpOperation, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol, EthernetRepr,
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr,
    TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, TcpTimestampRepr, UdpPacket, UdpRepr,
};
use std::collections::VecDeque;

const SERVER: Ipv4Address = Ipv4Address::new(10, 0, 0, 1);
const PEER: Ipv4Address = Ipv4Address::new(10, 0, 0, 2);
const SERVER_MAC: EthernetAddress = EthernetAddress([2, 0, 0, 0, 0, 1]);
const PEER_MAC: EthernetAddress = EthernetAddress([2, 0, 0, 0, 0, 2]);

#[derive(Default)]
struct Wire {
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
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
        Some(Tx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps
    }
}

fn tcp_frame(sport: u16, dport: u16, control: TcpControl, seq: u32, ack: Option<u32>) -> Vec<u8> {
    tcp_frame_ts(sport, dport, control, seq, ack, None)
}

/// The same, with the TCP timestamp option when `ts` is `Some((tsval, tsecr))`.
fn tcp_frame_ts(
    sport: u16,
    dport: u16,
    control: TcpControl,
    seq: u32,
    ack: Option<u32>,
    ts: Option<(u32, u32)>,
) -> Vec<u8> {
    let tcp = TcpRepr {
        src_port: sport,
        dst_port: dport,
        control,
        seq_number: TcpSeqNumber(seq as i32),
        ack_number: ack.map(|a| TcpSeqNumber(a as i32)),
        window_len: 4000,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: ts.map(|(tsval, tsecr)| TcpTimestampRepr { tsval, tsecr }),
        payload: &[],
    };
    let ip = Ipv4Repr {
        src_addr: PEER,
        dst_addr: SERVER,
        next_header: IpProtocol::Tcp,
        payload_len: tcp.buffer_len(),
        hop_limit: 64,
    };
    let eth = EthernetRepr {
        src_addr: PEER_MAC,
        dst_addr: SERVER_MAC,
        ethertype: EthernetProtocol::Ipv4,
    };
    let mut buffer = vec![0; eth.buffer_len() + ip.buffer_len() + tcp.buffer_len()];
    let caps = ChecksumCapabilities::default();
    eth.emit(&mut EthernetFrame::new_unchecked(&mut buffer[..]));
    ip.emit(
        &mut Ipv4Packet::new_unchecked(&mut buffer[eth.buffer_len()..]),
        &caps,
    );
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut buffer[eth.buffer_len() + ip.buffer_len()..]),
        &IpAddress::Ipv4(PEER),
        &IpAddress::Ipv4(SERVER),
        &caps,
    );
    buffer
}

fn udp_frame(sport: u16, dport: u16) -> Vec<u8> {
    let udp = UdpRepr {
        src_port: sport,
        dst_port: dport,
    };
    let payload = [0u8; 8];
    let ip = Ipv4Repr {
        src_addr: PEER,
        dst_addr: SERVER,
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + payload.len(),
        hop_limit: 64,
    };
    let eth = EthernetRepr {
        src_addr: PEER_MAC,
        dst_addr: SERVER_MAC,
        ethertype: EthernetProtocol::Ipv4,
    };
    let mut buffer = vec![0; eth.buffer_len() + ip.buffer_len() + udp.header_len() + payload.len()];
    let caps = ChecksumCapabilities::default();
    eth.emit(&mut EthernetFrame::new_unchecked(&mut buffer[..]));
    ip.emit(
        &mut Ipv4Packet::new_unchecked(&mut buffer[eth.buffer_len()..]),
        &caps,
    );
    udp.emit(
        &mut UdpPacket::new_unchecked(&mut buffer[eth.buffer_len() + ip.buffer_len()..]),
        &IpAddress::Ipv4(PEER),
        &IpAddress::Ipv4(SERVER),
        payload.len(),
        |p| p.copy_from_slice(&payload),
        &caps,
    );
    buffer
}

/// What a frame of the server was: a TCP segment (control, sequence, ack) or
/// something else (ICMP, ARP).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Sent {
    Tcp(TcpControl, u32, Option<u32>, u16),
    /// A TCP segment with the timestamp option.
    TcpTs(TcpControl, u32, Option<u32>, u16),
    Other,
}

fn sent(frame: &[u8]) -> Sent {
    let eth = EthernetFrame::new_checked(frame).unwrap();
    if eth.ethertype() != EthernetProtocol::Ipv4 {
        return Sent::Other;
    }
    let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
    if ip.next_header() != IpProtocol::Tcp {
        return Sent::Other;
    }
    let packet = TcpPacket::new_checked(ip.payload()).unwrap();
    let repr = TcpRepr::parse(
        &packet,
        &IpAddress::Ipv4(SERVER),
        &IpAddress::Ipv4(PEER),
        &ChecksumCapabilities::default(),
    )
    .unwrap();
    let fields = (
        repr.control,
        repr.seq_number.0 as u32,
        repr.ack_number.map(|a| a.0 as u32),
        repr.dst_port,
    );
    if repr.timestamp.is_some() {
        Sent::TcpTs(fields.0, fields.1, fields.2, fields.3)
    } else {
        Sent::Tcp(fields.0, fields.1, fields.2, fields.3)
    }
}

const LISTEN_PORT: u16 = 443;

struct Rig<'a> {
    wire: Wire,
    iface: Interface,
    sockets: SocketSet<'a>,
    queue: [SocketHandle; 2],
    now: i64,
}

fn rig() -> Rig<'static> {
    listening(LISTEN_PORT)
}

fn listening(port: u16) -> Rig<'static> {
    let storage = Box::leak(Box::new([SocketStorage::EMPTY; 4]));
    let mut wire = Wire::default();
    let mut config = Config::new(HardwareAddress::Ethernet(SERVER_MAC));
    config.random_seed = 7;
    let mut iface = Interface::new(config, &mut wire, Instant::from_millis(0));
    iface.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::Ipv4(SERVER), 24)).unwrap();
    });
    let mut sockets = SocketSet::new(&mut storage[..]);
    let mut queue = [SocketHandle::default(); 2];
    for slot in &mut queue {
        let rx = tcp::SocketBuffer::new(Box::leak(vec![0u8; 2048].into_boxed_slice()));
        let tx = tcp::SocketBuffer::new(Box::leak(vec![0u8; 2048].into_boxed_slice()));
        let mut socket = tcp::Socket::new(rx, tx);
        socket
            .listen(IpEndpoint::new(IpAddress::Ipv4(SERVER), port))
            .unwrap();
        *slot = sockets.add(socket);
    }
    let mut rig = Rig {
        wire,
        iface,
        sockets,
        queue,
        now: 0,
    };
    // The peer asks for the address of the server, which teaches the server
    // the address of the peer.
    let arp = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Request,
        source_hardware_addr: PEER_MAC,
        source_protocol_addr: PEER,
        target_hardware_addr: EthernetAddress([0; 6]),
        target_protocol_addr: SERVER,
    };
    let eth = EthernetRepr {
        src_addr: PEER_MAC,
        dst_addr: EthernetAddress::BROADCAST,
        ethertype: EthernetProtocol::Arp,
    };
    let mut frame = vec![0; eth.buffer_len() + arp.buffer_len()];
    eth.emit(&mut EthernetFrame::new_unchecked(&mut frame[..]));
    arp.emit(&mut smoltcp::wire::ArpPacket::new_unchecked(
        &mut frame[eth.buffer_len()..],
    ));
    rig.feed(frame);
    rig
}

impl Rig<'_> {
    /// One frame in, the stack run, what it sent out.
    fn feed(&mut self, frame: Vec<u8>) -> Vec<Sent> {
        self.wire.rx.push_back(frame);
        self.now += 1;
        self.iface.poll(
            Instant::from_millis(self.now),
            &mut self.wire,
            &mut self.sockets,
        );
        self.wire.tx.drain(..).map(|f| sent(&f)).collect()
    }

    fn state(&mut self, i: usize) -> tcp::State {
        self.sockets.get::<tcp::Socket>(self.queue[i]).state()
    }

    fn states(&mut self) -> [tcp::State; 2] {
        [self.state(0), self.state(1)]
    }
}

/// The peer's side of a handshake: its SYN and the ACK of the SYN-ACK. Gives
/// the reply to the SYN, and the peer's next sequence number.
fn handshake(rig: &mut Rig<'_>, sport: u16, complete: bool) -> (Sent, u32) {
    let isn = 1000;
    let out = rig.feed(tcp_frame(sport, LISTEN_PORT, TcpControl::Syn, isn, None));
    assert_eq!(out.len(), 1, "{out:?}");
    let Sent::Tcp(TcpControl::Syn, server_isn, Some(ack), _) = out[0] else {
        panic!("no SYN-ACK: {out:?}");
    };
    assert_eq!(ack, isn + 1);
    if complete {
        let out = rig.feed(tcp_frame(
            sport,
            LISTEN_PORT,
            TcpControl::None,
            isn + 1,
            Some(server_isn + 1),
        ));
        assert!(out.is_empty(), "{out:?}");
    }
    (out[0], isn + 1)
}

#[test]
fn two_workers_take_a_burst_before_any_accept() {
    struct Pool([Vec<Rig<'static>>; 2]);
    impl Pool {
        fn free(&mut self, worker: usize) -> Option<&mut Rig<'static>> {
            self.0[worker].iter_mut().find(|r| {
                r.queue
                    .iter()
                    .any(|&h| r.sockets.get::<tcp::Socket>(h).state() == tcp::State::Listen)
            })
        }
    }
    impl Members for Pool {
        fn usable(&mut self, worker: usize) -> bool {
            self.free(worker).is_some()
        }
        fn confirm(&mut self, worker: usize) -> bool {
            self.usable(worker)
        }
    }
    let mut groups = Groups::new();
    let group = groups.join([0; 4], 80, 1, 0).unwrap();
    assert_eq!(groups.join([0; 4], 80, 1, 1).unwrap(), group);
    let mut pool = Pool(std::array::from_fn(|_| {
        (0..crate::queue::wanted(511) / 2)
            .map(|_| listening(80))
            .collect()
    }));
    let mut dropped = 0;
    for sport in 10000..10064 {
        let Some(worker) = groups.pick_member(group, &mut pool) else {
            dropped += 1;
            continue;
        };
        let rig = pool.free(worker).unwrap();
        let replies = rig.feed(tcp_frame(sport, 80, TcpControl::Syn, 1000, None));
        assert!(
            matches!(replies.as_slice(), [Sent::Tcp(TcpControl::Syn, _, Some(1001), p)] if *p == sport)
        );
    }
    assert_eq!(dropped, 0);
}

fn server_next(reply: Sent) -> u32 {
    let Sent::Tcp(_, seq, _, _) = reply else {
        panic!("{reply:?}")
    };
    seq + 1
}

/// The premise of the stale key: an RST in SYN-RECEIVED sends the socket back
/// to LISTEN, and the SYN that follows is given to that same socket (the
/// first that listens), which is no longer in LISTEN when `adopt` looks.
#[test]
fn a_socket_reset_in_syn_received_listens_and_takes_the_next_syn() {
    let mut rig = rig();
    let (reply, next) = handshake(&mut rig, 40000, false);
    assert_eq!(rig.states(), [tcp::State::SynReceived, tcp::State::Listen]);
    // What the kernel of the scanner sends for a SYN-ACK it has no socket for.
    let out = rig.feed(tcp_frame(
        40000,
        LISTEN_PORT,
        TcpControl::Rst,
        next,
        Some(server_next(reply)),
    ));
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(rig.states(), [tcp::State::Listen, tcp::State::Listen]);
    handshake(&mut rig, 40001, false);
    assert_eq!(rig.states(), [tcp::State::SynReceived, tcp::State::Listen]);
}

/// A SYN on the four of a connection that stands changes nothing and gets no
/// reply: a scan cannot reset an accepted connection through the stack.
#[test]
fn a_syn_on_the_four_of_an_established_connection_is_ignored() {
    let mut rig = rig();
    handshake(&mut rig, 40000, true);
    assert_eq!(rig.states(), [tcp::State::Established, tcp::State::Listen]);
    for isn in [5000, 1000, 1001, 90000] {
        let out = rig.feed(tcp_frame(40000, LISTEN_PORT, TcpControl::Syn, isn, None));
        assert!(
            out.iter()
                .all(|s| !matches!(s, Sent::Tcp(TcpControl::Rst, ..))),
            "{out:?}"
        );
        assert_eq!(rig.states(), [tcp::State::Established, tcp::State::Listen]);
    }
}

/// The ACK that completes a handshake whose socket no frame reached (the set
/// of the service holds no socket for it) is answered with an RST: the peer's
/// next write fails with "Connection reset by peer". This is what a queue
/// socket without the key of its connection costs the peer.
#[test]
fn an_ack_no_socket_holds_is_answered_with_an_rst() {
    let mut rig = rig();
    // The set of the service: no socket at all.
    let mut none = SocketSet::new(Box::leak(Box::new([SocketStorage::EMPTY])) as &mut [_]);
    rig.wire.rx.push_back(tcp_frame(
        40002,
        LISTEN_PORT,
        TcpControl::None,
        1001,
        Some(777),
    ));
    rig.iface
        .poll(Instant::from_millis(5), &mut rig.wire, &mut none);
    let out: Vec<Sent> = rig.wire.tx.drain(..).map(|f| sent(&f)).collect();
    assert_eq!(
        out,
        vec![Sent::Tcp(TcpControl::Rst, 777, None, 40002)],
        "{out:?}"
    );
}

/// A SYN to a port nobody listens on (the set of the service has no socket
/// for it) is answered with an RST at once.
#[test]
fn a_syn_to_a_port_nobody_listens_on_is_answered_with_an_rst() {
    let mut rig = rig();
    let out = rig.feed(tcp_frame(40003, 8443, TcpControl::Syn, 1000, None));
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(matches!(out[0], Sent::Tcp(TcpControl::Rst, ..)), "{out:?}");
}

/// A burst of UDP datagrams to closed ports gets an ICMP reply each and does
/// not keep a SYN that follows from its SYN-ACK.
#[test]
fn a_udp_burst_does_not_keep_a_syn_from_its_syn_ack() {
    let mut rig = rig();
    let mut replies = 0;
    for port in 1..=300u16 {
        replies += rig.feed(udp_frame(50000, port)).len();
    }
    assert!(replies > 0);
    let (reply, _) = handshake(&mut rig, 40004, false);
    assert!(matches!(reply, Sent::Tcp(TcpControl::Syn, ..)));
}

// ----- the rules of `adopt` over the stack: SYN A, RST A, SYN B, ACK B -----

use crate::queue::{self, KeyRule};
use std::collections::HashMap;

/// The table of destinations of the service for the sockets of the queue,
/// driven by the rules of `queue.rs` after each SYN as `adopt` is: a key is a
/// remote port, `keys[m]` the key socket `m` holds.
struct Table {
    by_key: HashMap<u16, usize>,
    keys: [Option<u16>; 2],
    /// The rule: the one `net.rs` uses, or the one it used before.
    old_rule: bool,
}

/// The rule of `adopt` before the replacement of a stale key.
fn old_rule(listening: bool, has_key: bool) -> KeyRule {
    match (listening, has_key) {
        (true, _) => KeyRule::Release,
        (false, false) => KeyRule::Register,
        (false, true) => KeyRule::Keep,
    }
}

impl Table {
    fn new(old_rule: bool) -> Table {
        Table {
            by_key: HashMap::new(),
            keys: [None; 2],
            old_rule,
        }
    }

    fn adopt(&mut self, rig: &mut Rig<'_>) {
        for m in 0..2 {
            let listening = rig.state(m) == tcp::State::Listen;
            let remote = rig
                .sockets
                .get::<tcp::Socket>(rig.queue[m])
                .remote_endpoint()
                .map(|e| e.port);
            let rule = if self.old_rule {
                old_rule(listening, self.keys[m].is_some())
            } else {
                queue::adopt_rule(
                    listening,
                    self.keys[m].is_some(),
                    self.keys[m].is_some() && self.keys[m] == remote,
                )
            };
            if matches!(rule, KeyRule::Release | KeyRule::Replace)
                && let Some(k) = self.keys[m].take()
            {
                self.by_key.remove(&k);
            }
            if matches!(rule, KeyRule::Register | KeyRule::Replace)
                && let Some(port) = remote
            {
                self.keys[m] = Some(port);
                self.by_key.insert(port, m);
            }
        }
    }
}

/// The replay: a SYN from A, A's RST, a SYN from B (taken by the socket that
/// went back to LISTEN, with no step of `sync` between), and B's ACK. With the
/// rule of `adopt` B's key is registered and the ACK reaches the queue; the
/// rule before it left the old key and the ACK found no place.
fn replay(old: bool) -> (Vec<Sent>, tcp::State) {
    let mut rig = rig();
    let mut table = Table::new(old);
    let (reply, next) = handshake(&mut rig, 40000, false);
    table.adopt(&mut rig);
    rig.feed(tcp_frame(
        40000,
        LISTEN_PORT,
        TcpControl::Rst,
        next,
        Some(server_next(reply)),
    ));
    let (reply_b, next_b) = handshake(&mut rig, 40001, false);
    table.adopt(&mut rig);
    let ack = tcp_frame(
        40001,
        LISTEN_PORT,
        TcpControl::None,
        next_b,
        Some(server_next(reply_b)),
    );
    if table.by_key.contains_key(&40001) {
        let out = rig.feed(ack);
        let m = table.by_key[&40001];
        (out, rig.state(m))
    } else {
        // No key: the frame goes to the set of the service, which holds no socket.
        let mut none = SocketSet::new(Box::leak(Box::new([SocketStorage::EMPTY])) as &mut [_]);
        rig.wire.rx.push_back(ack);
        rig.iface
            .poll(Instant::from_millis(99), &mut rig.wire, &mut none);
        let out = rig.wire.tx.drain(..).map(|f| sent(&f)).collect();
        (out, rig.state(0))
    }
}

#[test]
fn the_ack_of_the_second_peer_finds_its_key_with_the_rule_of_adopt() {
    let (out, state) = replay(false);
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(state, tcp::State::Established);
}

#[test]
fn the_rule_before_the_replacement_loses_the_key_and_the_peer_is_reset() {
    let (out, _) = replay(true);
    assert!(
        matches!(out.as_slice(), [Sent::Tcp(TcpControl::Rst, ..)]),
        "{out:?}"
    );
}

/// The frames the probe builds (`rawframe`, `cargo xtask nginx-probe` step 4h)
/// are taken by the stack as a scan's segments: checksums that smoltcp
/// verifies, a SYN that gets its SYN-ACK, an RST with the sequence number
/// after the SYN that sends the socket back to LISTEN, and an ACK built from
/// the SYN-ACK that completes the handshake.
mod crafted {
    use super::*;
    use rawframe::{ACK, Frame, RST, SYN, Segment};

    fn segment(port: u16, seq: u32, ack: u32, flags: u8) -> Vec<u8> {
        Segment {
            src_mac: PEER_MAC.0,
            dst_mac: SERVER_MAC.0,
            src_ip: PEER.octets(),
            dst_ip: SERVER.octets(),
            src_port: port,
            dst_port: LISTEN_PORT,
            seq,
            ack,
            flags,
        }
        .frame()
    }

    fn syn_ack(rig: &mut Rig<'_>, port: u16, isn: u32) -> u32 {
        rig.wire.rx.push_back(segment(port, isn, 0, SYN));
        rig.now += 1;
        rig.iface.poll(
            Instant::from_millis(rig.now),
            &mut rig.wire,
            &mut rig.sockets,
        );
        let out = std::mem::take(&mut rig.wire.tx);
        assert_eq!(out.len(), 1);
        let Frame::Tcp {
            seq,
            ack,
            flags,
            dst_port,
            ..
        } = rawframe::parse(&out[0])
        else {
            panic!("not TCP")
        };
        assert_eq!((flags, ack, dst_port), (SYN | ACK, isn + 1, port));
        seq
    }

    #[test]
    fn a_crafted_syn_is_answered_and_its_rst_sends_the_socket_back_to_listen() {
        let mut rig = rig();
        syn_ack(&mut rig, 40000, 5000);
        assert!(rig.states().contains(&tcp::State::SynReceived));
        let out = rig.feed(segment(40000, 5001, 0, RST));
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(rig.states(), [tcp::State::Listen; 2]);
    }

    #[test]
    fn a_crafted_ack_completes_the_handshake_and_a_later_rst_closes_it() {
        let mut rig = rig();
        let server = syn_ack(&mut rig, 40001, 0xffff_fff0);
        let out = rig.feed(segment(40001, 0xffff_fff1, server.wrapping_add(1), ACK));
        assert!(out.is_empty(), "{out:?}");
        assert!(rig.states().contains(&tcp::State::Established));
        rig.feed(segment(40001, 0xffff_fff1, 0, RST));
        assert!(rig.states().contains(&tcp::State::Closed));
    }

    #[test]
    fn the_burst_of_the_probe_leaves_both_peers_reset_and_the_stack_listening() {
        // SYN A, RST A and SYN B before the stack looks again, then B's RST.
        let mut rig = rig();
        for f in [
            segment(41000, 100, 0, SYN),
            segment(41000, 101, 0, RST),
            segment(41001, 200, 0, SYN),
        ] {
            rig.wire.rx.push_back(f);
        }
        rig.now += 1;
        rig.iface.poll(
            Instant::from_millis(rig.now),
            &mut rig.wire,
            &mut rig.sockets,
        );
        assert!(rig.states().contains(&tcp::State::SynReceived));
        rig.feed(segment(41001, 201, 0, RST));
        assert_eq!(rig.states(), [tcp::State::Listen; 2]);
    }
}

// ----- the repeated SYN and the socket that went back to LISTEN -----

use crate::queue::{SynOnFour, replaces, syn_on_four};

/// The service in front of the stack for a frame: `route` as `net.rs` does it
/// for a SYN. A key is a remote port, `isn` the initial sequence number each
/// socket took. With `drop` a SYN on the four of a queue socket that is not
/// listening is dealt with as `queue::syn_on_four` says; without it (the code
/// before) every SYN goes to the set.
struct Route {
    drop: bool,
    syn_on_embryo: u32,
    syn_on_held: u32,
    syn_restart: u32,
    isn: [Option<u32>; 2],
}

impl Route {
    fn new(drop: bool) -> Route {
        Route {
            drop,
            syn_on_embryo: 0,
            syn_on_held: 0,
            syn_restart: 0,
            isn: [None; 2],
        }
    }

    /// `syn` is the initial sequence number when the frame is a SYN.
    fn feed(
        &mut self,
        rig: &mut Rig<'_>,
        sport: u16,
        frame: Vec<u8>,
        syn: Option<u32>,
    ) -> Vec<Sent> {
        if let (true, Some(seq)) = (self.drop, syn) {
            let holder = (0..rig.queue.len()).find(|&m| {
                let t = rig.sockets.get::<tcp::Socket>(rig.queue[m]);
                !matches!(t.state(), tcp::State::Listen | tcp::State::Closed)
                    && t.remote_endpoint().map(|e| e.port) == Some(sport)
            });
            if let Some(m) = holder {
                let half_open = rig.state(m) == tcp::State::SynReceived;
                match syn_on_four(half_open, self.isn[m] == Some(seq)) {
                    SynOnFour::Retransmit => {
                        self.syn_on_embryo += 1;
                        return Vec::new();
                    }
                    SynOnFour::Held => {
                        self.syn_on_held += 1;
                        return Vec::new();
                    }
                    SynOnFour::Restart => {
                        // `reap_member`: the socket goes, a fresh one listens.
                        self.syn_restart += 1;
                        rig.sockets.remove(rig.queue[m]);
                        rig.queue[m] = fresh_socket(rig);
                        self.isn[m] = None;
                    }
                }
            }
        }
        let out = rig.feed(frame);
        if let Some(seq) = syn {
            // `adopt`: the sockets that left LISTEN record the number.
            for m in 0..rig.queue.len() {
                if rig.state(m) != tcp::State::Listen && self.isn[m].is_none() {
                    self.isn[m] = Some(seq);
                }
            }
        }
        out
    }
}

/// How many queue sockets hold the four of the peer at `sport` outside LISTEN.
fn holders(rig: &mut Rig<'_>, sport: u16) -> usize {
    (0..rig.queue.len())
        .filter(|&m| {
            let t = rig.sockets.get::<tcp::Socket>(rig.queue[m]);
            t.state() != tcp::State::Listen && t.remote_endpoint().map(|e| e.port) == Some(sport)
        })
        .count()
}

/// The set of the premise: socket 0 took the SYN of Y and was reset back to
/// LISTEN, so socket 0 is the first that listens; socket 1 holds X half open.
/// Socket 1 takes X first because socket 0 is half open with Y at that time.
fn half_open_x(rig: &mut Rig<'_>) -> (Sent, u32) {
    let (reply_y, next_y) = handshake(rig, 40000, false);
    let (reply_x, next_x) = handshake(rig, 40001, false);
    assert_eq!(rig.states(), [tcp::State::SynReceived; 2]);
    let out = rig.feed(tcp_frame(
        40000,
        LISTEN_PORT,
        TcpControl::Rst,
        next_y,
        Some(server_next(reply_y)),
    ));
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(rig.states(), [tcp::State::Listen, tcp::State::SynReceived]);
    (reply_x, next_x)
}

fn syn_x() -> Vec<u8> {
    tcp_frame(40001, LISTEN_PORT, TcpControl::Syn, 1000, None)
}

#[test]
fn without_the_drop_a_repeated_syn_makes_a_second_socket_on_the_four() {
    let mut rig = rig();
    let mut route = Route::new(false);
    let (reply_x, next_x) = half_open_x(&mut rig);
    route.feed(&mut rig, 40001, syn_x(), Some(1000));
    assert_eq!(holders(&mut rig, 40001), 2);
    // The ACK of the first SYN-ACK is reset by the first socket of the set.
    let out = route.feed(
        &mut rig,
        40001,
        tcp_frame(
            40001,
            LISTEN_PORT,
            TcpControl::None,
            next_x,
            Some(server_next(reply_x)),
        ),
        None,
    );
    assert!(
        out.iter()
            .any(|s| matches!(s, Sent::Tcp(TcpControl::Rst, ..))),
        "{out:?}"
    );
}

#[test]
fn a_repeated_syn_during_syn_received_leaves_one_socket_and_counts_once() {
    let mut rig = rig();
    let mut route = Route::new(true);
    let (reply_x, next_x) = half_open_x(&mut rig);
    route.isn[1] = Some(1000);
    let out = route.feed(&mut rig, 40001, syn_x(), Some(1000));
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(route.syn_on_embryo, 1);
    assert_eq!(holders(&mut rig, 40001), 1);
    assert_eq!(rig.states(), [tcp::State::Listen, tcp::State::SynReceived]);
    // The handshake completes on the first socket.
    let out = route.feed(
        &mut rig,
        40001,
        tcp_frame(
            40001,
            LISTEN_PORT,
            TcpControl::None,
            next_x,
            Some(server_next(reply_x)),
        ),
        None,
    );
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(rig.states(), [tcp::State::Listen, tcp::State::Established]);
    assert_eq!(route.syn_on_embryo, 1);
}

/// The connection after an RST: a SYN with timestamps, the handshake, one
/// byte from the server that the peer does not acknowledge. Gives whether the
/// SYN-ACK carried the timestamp option and the milliseconds after which the
/// server sent that byte again (None when it did not within 70 s).
fn second_connection(rig: &mut Rig<'_>, m: usize) -> (bool, Option<i64>) {
    let isn = 9000;
    let out = rig.feed(tcp_frame_ts(
        40005,
        LISTEN_PORT,
        TcpControl::Syn,
        isn,
        None,
        Some((100, 0)),
    ));
    assert_eq!(out.len(), 1, "{out:?}");
    let (stamped, server_isn) = match out[0] {
        Sent::TcpTs(TcpControl::Syn, seq, Some(_), _) => (true, seq),
        Sent::Tcp(TcpControl::Syn, seq, Some(_), _) => (false, seq),
        other => panic!("{other:?}"),
    };
    let ts = stamped.then_some((101, 100));
    let out = rig.feed(tcp_frame_ts(
        40005,
        LISTEN_PORT,
        TcpControl::None,
        isn + 1,
        Some(server_isn + 1),
        ts,
    ));
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(rig.state(m), tcp::State::Established);
    rig.sockets
        .get_mut::<tcp::Socket>(rig.queue[m])
        .send_slice(b"x")
        .unwrap();
    // The step that sends the byte.
    rig.now += 1;
    rig.iface.poll(
        Instant::from_millis(rig.now),
        &mut rig.wire,
        &mut rig.sockets,
    );
    assert_eq!(rig.wire.tx.drain(..).count(), 1);
    let sent_at = rig.now;
    let mut again = None;
    for _ in 0..70_000 {
        rig.now += 1;
        rig.iface.poll(
            Instant::from_millis(rig.now),
            &mut rig.wire,
            &mut rig.sockets,
        );
        let n = rig.wire.tx.drain(..).count();
        if n > 0 {
            again = Some(rig.now - sent_at);
            break;
        }
    }
    (stamped, again)
}

/// The first connection of the socket: no timestamps in its SYN, an RST
/// after the SYN-ACK. 20 s pass before the second connection.
fn first_connection_reset(rig: &mut Rig<'_>, m: usize) {
    let (reply, next) = handshake(rig, 40000, false);
    assert_eq!(rig.state(m), tcp::State::SynReceived);
    rig.feed(tcp_frame(
        40000,
        LISTEN_PORT,
        TcpControl::Rst,
        next,
        Some(server_next(reply)),
    ));
    assert_eq!(rig.state(m), tcp::State::Listen);
    rig.now += 20_000;
}

/// A socket the way `Stack::tcp_add` builds it, with the choice of the
/// timestamps the service makes for its sockets in this rig.
fn fresh_socket(rig: &mut Rig<'_>) -> SocketHandle {
    let rx = tcp::SocketBuffer::new(Box::leak(vec![0u8; 2048].into_boxed_slice()));
    let tx = tcp::SocketBuffer::new(Box::leak(vec![0u8; 2048].into_boxed_slice()));
    let mut socket = tcp::Socket::new(rx, tx);
    socket.set_tsval_generator(Some(|| 1));
    socket
        .listen(IpEndpoint::new(IpAddress::Ipv4(SERVER), LISTEN_PORT))
        .unwrap();
    rig.sockets.add(socket)
}

#[test]
fn a_socket_reset_back_to_listen_is_replaced_and_the_next_connection_starts_fresh() {
    let mut rig = rig();
    // Socket 1 is out of the way: it holds a connection.
    let first = rig.queue[0];
    rig.sockets
        .get_mut::<tcp::Socket>(first)
        .set_tsval_generator(Some(|| 1));
    first_connection_reset(&mut rig, 0);
    // The rule of the rebuild: it listens again after a connection.
    let state = rig.state(0);
    assert!(replaces(
        state == tcp::State::Closed,
        state == tcp::State::Listen,
        true
    ));
    // The replacement as `rebuild_member` does it: the old socket goes, a
    // fresh one that listens takes its slot.
    rig.sockets.remove(first);
    rig.queue[0] = fresh_socket(&mut rig);
    let (stamped, again) = second_connection(&mut rig, 0);
    assert!(stamped, "the SYN-ACK of the fresh socket has no timestamp");
    let again = again.expect("no retransmission within 70 s");
    assert!((900..=1100).contains(&again), "{again} ms");
}

#[test]
fn a_socket_reset_back_to_listen_that_stays_loses_timestamps_and_waits_long_to_retransmit() {
    let mut rig = rig();
    let first = rig.queue[0];
    rig.sockets
        .get_mut::<tcp::Socket>(first)
        .set_tsval_generator(Some(|| 1));
    first_connection_reset(&mut rig, 0);
    // The premise of the replacement: the socket that stays no longer
    // negotiates timestamps (the SYN of the first connection had none).
    let (stamped, again) = second_connection(&mut rig, 0);
    assert!(!stamped);
    // The round-trip sample of the first connection spans its idle time.
    assert!(again.is_none_or(|ms| ms > 20_000), "{again:?}");
}

#[test]
fn a_syn_with_another_number_on_a_half_open_four_rebuilds_the_socket_and_is_answered() {
    let mut rig = rig();
    let mut route = Route::new(true);
    half_open_x(&mut rig);
    route.isn[1] = Some(1000);
    // The client restarted on the same four with another initial number.
    let out = route.feed(
        &mut rig,
        40001,
        tcp_frame(40001, LISTEN_PORT, TcpControl::Syn, 777_000, None),
        Some(777_000),
    );
    assert_eq!(route.syn_restart, 1);
    assert_eq!(route.syn_on_embryo, 0);
    assert!(
        matches!(out.as_slice(), [Sent::Tcp(TcpControl::Syn, _, Some(a), 40001)] if *a == 777_001),
        "{out:?}"
    );
    assert_eq!(holders(&mut rig, 40001), 1);
    assert_eq!(route.isn, [Some(777_000), None]);
}

#[test]
fn a_syn_on_the_four_of_a_connection_that_stands_is_dropped_and_counted() {
    let mut rig = rig();
    let mut route = Route::new(true);
    let (reply, next) = handshake(&mut rig, 40001, false);
    route.isn[0] = Some(1000);
    rig.feed(tcp_frame(
        40001,
        LISTEN_PORT,
        TcpControl::None,
        next,
        Some(server_next(reply)),
    ));
    assert_eq!(rig.states(), [tcp::State::Established, tcp::State::Listen]);
    for isn in [1000, 5000] {
        let out = route.feed(
            &mut rig,
            40001,
            tcp_frame(40001, LISTEN_PORT, TcpControl::Syn, isn, None),
            Some(isn),
        );
        assert!(out.is_empty(), "{out:?}");
    }
    assert_eq!(route.syn_on_held, 2);
    assert_eq!(holders(&mut rig, 40001), 1);
    assert_eq!(rig.states(), [tcp::State::Established, tcp::State::Listen]);
}
