// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The stack of the service: the smoltcp interface over the device, the
//! DHCP client (RFC 2131) or a static address, and the ICMP socket that
//! PING of the probe uses. The interface is polled one frame at a time and
//! never by the stack's own loop, which has no bound (smoltcp's `poll`
//! says so itself): `ingress` takes frames until the device has none or
//! the step's share is spent, `egress` sends until the stack has nothing or
//! the share is spent.
//!
//! smoltcp walks every socket of the set it is given in each pass, so the
//! cost of a step would grow with the number of sockets. The sockets of the
//! descriptions are therefore in sets of GROUP places, the place `i` of the
//! table in the set `i / GROUP`, and the sockets of the service itself (DHCP
//! and ICMP) in a set of their own. A received frame goes to the set of the
//! socket it is for (the table of destinations, demux.rs), and the pass of
//! sending visits a few sets of those that have work (EGRESS_GROUPS at most).

use crate::device::NetDevice;
use crate::net::Net;
use crate::split;
use netd::config::Cidr;
use netd::frames::Dest;
use netd::lines::Summary;
use netd::ring::EGRESS_GROUPS;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet, SocketStorage};
use smoltcp::socket::{dhcpv4, icmp, tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{
    DhcpOption, EthernetAddress, HardwareAddress, Icmpv4Packet, Icmpv4Repr, IpAddress, IpCidr,
    Ipv4Address, Ipv4Cidr,
};

/// The places of one set of sockets.
pub const GROUP: usize = netd::owners::SET;
/// The groups the walk over the deadlines looks at in one step.
pub const DEADLINE_CHECKS: usize = 64;
/// The sets of the descriptions' sockets, and the room for their storage.
pub const GROUPS: usize = netd::places::SOCKETS_LIMIT / GROUP;
const _: () = assert!(netd::places::SOCKETS_LIMIT.is_multiple_of(GROUP));
/// A set of groups: a bit each, in as many words as the groups need.
pub type GroupSet = netd::groups::GroupMask<{ GROUPS.div_ceil(64) }>;
const _: () = assert!(netd::places::SOCKETS_LIMIT <= netd::places::SOCKETS_MAX);
/// The sockets of the service itself: the DHCP client and the ICMP socket.
/// With BOOT_DATA: the connection that is open and the one that was just aborted.
const SERVICE_SLOTS: usize = if cfg!(feature = "boot-peers") { 4 } else { 2 };

/// A socket of a description: the set it is in and its handle there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sh {
    pub group: u16,
    pub handle: SocketHandle,
}

/// The bytes of each ICMP buffer: the echo requests that fill a frame are a
/// method of the probe.
const ICMP_BYTES: usize = if cfg!(feature = "probe") { 2048 } else { 1024 };

/// The storage of the sockets and the ICMP socket's buffers, which the
/// stack borrows; it lives in the service's `.bss`.
pub struct Storage<'a> {
    sockets: [SocketStorage<'a>; netd::places::SOCKETS_LIMIT],
    service: [SocketStorage<'a>; SERVICE_SLOTS],
    rx_meta: [icmp::PacketMetadata; 4],
    rx_data: [u8; ICMP_BYTES],
    tx_meta: [icmp::PacketMetadata; 4],
    tx_data: [u8; ICMP_BYTES],
    /// The buffers of the one TCP socket of BOOT_DATA.
    #[cfg(feature = "boot-peers")]
    meta_rx: [u8; netd::imds::ANSWER],
    #[cfg(feature = "boot-peers")]
    meta_tx: [u8; netd::imds::HEAD],
}

impl Storage<'_> {
    /// The storage as it starts, in place in zeroed memory (the empty
    /// socket is not all zeros, and a static of it would go to `.data`).
    ///
    /// # Safety
    /// `at` is valid for writes, exclusive and zeroed.
    pub unsafe fn initialize_at(at: *mut Self) {
        use core::ptr::addr_of_mut;
        // SAFETY: each field is in bounds and written once.
        unsafe {
            let sockets = addr_of_mut!((*at).sockets).cast::<SocketStorage<'_>>();
            for i in 0..netd::places::SOCKETS_LIMIT {
                sockets.add(i).write(SocketStorage::EMPTY);
            }
            let service = addr_of_mut!((*at).service).cast::<SocketStorage<'_>>();
            for i in 0..SERVICE_SLOTS {
                service.add(i).write(SocketStorage::EMPTY);
            }
            rt::bss::fill(addr_of_mut!((*at).rx_meta), icmp::PacketMetadata::EMPTY);
            rt::bss::fill(addr_of_mut!((*at).tx_meta), icmp::PacketMetadata::EMPTY);
        }
    }
}

/// Where the buffers of the ICMP socket are: they stay in the storage that the
/// stack borrows, and the socket is made again over them when a PING gives up.
struct IcmpStorage<'a> {
    rx_meta: *mut [icmp::PacketMetadata; 4],
    rx_data: *mut [u8; ICMP_BYTES],
    tx_meta: *mut [icmp::PacketMetadata; 4],
    tx_data: *mut [u8; ICMP_BYTES],
    /// The buffers are borrowed from the storage for 'a: a socket made here cannot outlive it.
    borrowed: core::marker::PhantomData<&'a mut ()>,
}

impl<'a> IcmpStorage<'a> {
    /// The ICMP socket over the buffers, bound to the identifier of PING. Called once at the start
    /// and again when a PING gives up, after the socket that held the buffers is gone.
    fn socket(&self) -> icmp::Socket<'a> {
        // SAFETY: the buffers are parts of the storage the stack borrows for 'a, and no other
        // reference to them is made after `Stack::new` (the destructuring there leaves them out);
        // the previous socket, the only holder, is dropped before a new one is made.
        let mut socket = unsafe {
            icmp::Socket::new(
                icmp::PacketBuffer::new(
                    (&mut *self.rx_meta).as_mut_slice(),
                    (&mut *self.rx_data).as_mut_slice(),
                ),
                icmp::PacketBuffer::new(
                    (&mut *self.tx_meta).as_mut_slice(),
                    (&mut *self.tx_data).as_mut_slice(),
                ),
            )
        };
        // A bind that fails would leave PING with no reply to see; the identifier is the only one
        // on a fresh socket.
        let _ = socket.bind(icmp::Endpoint::Ident(IDENT));
        socket
    }
}

/// What the connection of BOOT_DATA has to say.
#[cfg(feature = "boot-peers")]
pub struct MetaState {
    pub can_send: bool,
    pub got: usize,
    pub ended: bool,
}

/// The identifier of the echo requests of PING.
const IDENT: u16 = 0x5354;
/// The bytes of data in an echo request of PING.
#[cfg_attr(not(feature = "probe"), allow(dead_code))]
pub const ECHO_DATA: usize = 32;
/// How long a PING waits for its reply, in the guest's time.
#[cfg_attr(not(feature = "probe"), allow(dead_code))]
pub const PING_TIMEOUT_NS: u64 = 1_000_000_000;

/// What the interface has as its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    pub address: [u8; 4],
    pub prefix: u8,
    pub gateway: Option<[u8; 4]>,
    /// The first name server: what the line of the lease and CONFIG say.
    pub dns: Option<[u8; 4]>,
    /// All the name servers (three at most), for `resolv.conf`.
    pub servers: [Option<[u8; 4]>; netd::resolv::SERVERS],
}

impl Lease {
    pub fn summary(&self) -> Summary {
        Summary {
            address: self.address,
            prefix: self.prefix,
            gateway: self.gateway,
            dns: self.dns,
        }
    }
}

/// The lease as the instances share it (`netd::published`).
pub fn record_of(lease: Option<Lease>) -> Option<netd::published::Record> {
    let lease = lease?;
    Some(netd::published::Record {
        address: lease.address,
        prefix: lease.prefix,
        gateway: lease.gateway,
        servers: lease.servers,
    })
}

/// What came of the DHCP client in a step.
pub enum Event {
    Leased(Lease),
    Lost,
}

/// The PING in flight.
pub struct Ping {
    seq: u16,
    started_ns: u64,
    pub deadline_ns: u64,
}

/// How a PING ended.
pub enum PingEnd {
    /// The round-trip time in nanoseconds.
    Reply(u64),
    /// The echo requests left in the queue of the ICMP socket after the time ran out and the
    /// socket was made again: none.
    TimedOut(usize),
}

/// The options the DHCP client sends with its own: the host name (option 12), by which a router
/// lists the machine.
const HOST_NAME: &[DhcpOption<'static>] = &[DhcpOption {
    kind: 12,
    data: b"stafeto",
}];

pub struct Stack<'a> {
    pub iface: Interface,
    groups: [SocketSet<'a>; GROUPS],
    service: SocketSet<'a>,
    dhcp: Option<SocketHandle>,
    icmp: SocketHandle,
    /// The buffers of the ICMP socket, to make it again (`ping_end`).
    icmp_storage: IcmpStorage<'a>,
    /// The next deadline of each set (`poll_at`), in nanoseconds of the
    /// counter: the groups, then the service's. None while it waits for a
    /// frame or a request.
    group_at: [Option<u64>; GROUPS + 1],
    /// Where the pass of sending goes on.
    cursor: usize,
    /// The least of the deadlines of the groups (u64::MAX for none): the walk
    /// over them is made only once it has come.
    earliest: u64,
    /// The walk over the deadlines goes DEADLINE_CHECKS groups a step: where
    /// it goes on, and the least deadline seen in the sweep so far.
    sweep_cursor: usize,
    sweep_min: u64,
    /// The service's set has work: a frame for it, a PING, a new address.
    pub service_due: bool,
    /// The service's set was passed or took a frame since `take_service_ran`.
    service_ran: bool,
    pub lease: Option<Lease>,
    pub ping: Option<Ping>,
    /// The TCP socket of BOOT_DATA, in the service's set, and where its buffers are.
    #[cfg(feature = "boot-peers")]
    meta: Option<SocketHandle>,
    #[cfg(feature = "boot-peers")]
    meta_dying: Option<SocketHandle>,
    #[cfg(feature = "boot-peers")]
    meta_next: u16,
    #[cfg(feature = "boot-peers")]
    meta_rx: *mut [u8; netd::imds::ANSWER],
    #[cfg(feature = "boot-peers")]
    meta_tx: *mut [u8; netd::imds::HEAD],
    #[cfg_attr(not(feature = "probe"), allow(dead_code))]
    seq: u16,
}

/// The stack's clock: microseconds of the guest's counter.
pub fn instant(now_ns: u64) -> Instant {
    Instant::from_micros((now_ns / 1000) as i64)
}

/// 127.0.0.1/8, the interface's second address (RFC 1122, 3.2.1.3): the
/// first is the external one, which the stack takes as the source of the
/// frames it sends to a gateway.
const LOOPBACK: Ipv4Cidr = Ipv4Cidr::new(Ipv4Address::new(127, 0, 0, 1), 8);

/// The endpoint a socket listens or binds on: the wildcard address is none.
pub fn listen_endpoint(address: [u8; 4], port: u16) -> smoltcp::wire::IpListenEndpoint {
    smoltcp::wire::IpListenEndpoint {
        addr: (address != [0; 4]).then(|| IpAddress::Ipv4(ipv4(address))),
        port,
    }
}

fn ipv4(octets: [u8; 4]) -> Ipv4Address {
    Ipv4Address::from(octets)
}

impl<'a> Stack<'a> {
    pub fn new(
        storage: &'a mut Storage<'a>,
        device: &mut NetDevice,
        mac: [u8; 6],
        seed: u64,
        now_ns: u64,
        dhcp: bool,
    ) -> Stack<'a> {
        let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
        config.random_seed = seed;
        let mut iface = Interface::new(config, device, instant(now_ns));
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::Ipv4(LOOPBACK));
        });
        let icmp_storage = IcmpStorage {
            rx_meta: &raw mut storage.rx_meta,
            rx_data: &raw mut storage.rx_data,
            tx_meta: &raw mut storage.tx_meta,
            tx_data: &raw mut storage.tx_data,
            borrowed: core::marker::PhantomData,
        };
        #[cfg(feature = "boot-peers")]
        let (meta_rx, meta_tx) = (&raw mut storage.meta_rx, &raw mut storage.meta_tx);
        // The four buffers of the ICMP socket are reached through these pointers alone, from here
        // on (`IcmpStorage::socket`); the destructuring below leaves them out.
        let Storage {
            sockets, service, ..
        } = storage;
        let mut chunks = sockets.chunks_mut(GROUP);
        let groups: [SocketSet<'a>; GROUPS] = core::array::from_fn(|_| {
            SocketSet::new(chunks.next().expect("the storage of a group"))
        });
        let mut set = SocketSet::new(&mut service[..]);
        let icmp_socket = icmp_storage.socket();
        let icmp = set.add(icmp_socket);
        let dhcp = dhcp.then(|| {
            let mut socket = dhcpv4::Socket::new();
            socket.set_outgoing_options(HOST_NAME);
            set.add(socket)
        });
        Stack {
            iface,
            groups,
            service: set,
            dhcp,
            icmp,
            icmp_storage,
            group_at: [None; GROUPS + 1],
            cursor: 0,
            earliest: u64::MAX,
            sweep_cursor: 0,
            sweep_min: u64::MAX,
            service_due: true,
            service_ran: false,
            lease: None,
            ping: None,
            #[cfg(feature = "boot-peers")]
            meta: None,
            #[cfg(feature = "boot-peers")]
            meta_dying: None,
            #[cfg(feature = "boot-peers")]
            meta_next: 0,
            #[cfg(feature = "boot-peers")]
            meta_rx,
            #[cfg(feature = "boot-peers")]
            meta_tx,
            seq: 0,
        }
    }

    /// Asks the DHCP server for the interface MTU as well (option 26: the subnet mask, the router,
    /// the name servers and the MTU), for the large frames of `jumbo 1`. Before the first
    /// message of the client goes out.
    pub fn request_mtu(&mut self) {
        if let Some(handle) = self.dhcp {
            self.service
                .get_mut::<dhcpv4::Socket>(handle)
                .set_parameter_request_list(&[1, 3, 6, 26]);
        }
    }

    /// Gives the interface the address of the file `netd.conf`.
    pub fn set_static(&mut self, address: Cidr, gateway: Option<[u8; 4]>, dns: Option<[u8; 4]>) {
        let lease = Lease {
            address: address.address,
            prefix: address.prefix,
            gateway,
            dns,
            servers: [dns, None, None],
        };
        self.apply(&lease);
    }

    /// Takes the address the first instance published (the record, or none): this interface
    /// has the address and the route the first one has.
    pub fn follow(&mut self, record: Option<&netd::published::Record>) {
        match record {
            Some(r) => self.apply(&Lease {
                address: r.address,
                prefix: r.prefix,
                gateway: r.gateway,
                dns: r.servers[0],
                servers: r.servers,
            }),
            None => self.remove(),
        }
    }

    fn apply(&mut self, lease: &Lease) {
        let cidr = Ipv4Cidr::new(ipv4(lease.address), lease.prefix);
        self.iface.update_ip_addrs(|addrs| {
            addrs.clear();
            let _ = addrs.push(IpCidr::Ipv4(cidr));
            let _ = addrs.push(IpCidr::Ipv4(LOOPBACK));
        });
        let routes = self.iface.routes_mut();
        routes.remove_default_ipv4_route();
        if let Some(gateway) = lease.gateway {
            let _ = routes.add_default_ipv4_route(ipv4(gateway));
        }
        self.lease = Some(*lease);
        self.service_due = true;
    }

    fn remove(&mut self) {
        self.iface.update_ip_addrs(|addrs| {
            addrs.clear();
            let _ = addrs.push(IpCidr::Ipv4(LOOPBACK));
        });
        self.iface.routes_mut().remove_default_ipv4_route();
        self.lease = None;
    }

    /// Sends what the sets have that is due, at most EGRESS_GROUPS groups
    /// of the groups in `due` (a bit each) and the service's set, each in one
    /// pass over its few sockets. A group whose pass reached its end leaves
    /// `due`; one that the share of sending cut short stays. The groups the
    /// pass visited are added to `touched` and `passed`. Each pass also reads the deadline
    /// of its set.
    pub fn egress(
        &mut self,
        now_ns: u64,
        device: &mut NetDevice,
        due: &mut GroupSet,
        touched: &mut GroupSet,
        passed: &mut GroupSet,
    ) {
        let now = instant(now_ns);
        #[cfg(feature = "steps")]
        let entered = rt::time::now();
        // The service's set only when it has work.
        if self.service_due || self.group_at[GROUPS].is_some_and(|at| at <= now_ns) {
            self.service_due = false;
            self.service_ran = true;
            self.iface.poll_maintenance(now);
            let _ = self.iface.poll_egress(now, device, &mut self.service);
            self.group_at[GROUPS] = Self::deadline(self.iface.poll_at(now, &self.service));
        }
        // The walk over the deadlines of the groups only when one has come, and
        // DEADLINE_CHECKS groups of it in a step (the cursor goes on in the
        // next step, which the timer of the earliest deadline, now, asks for).
        if now_ns >= self.earliest {
            let end = (self.sweep_cursor + DEADLINE_CHECKS).min(GROUPS);
            for g in self.sweep_cursor..end {
                match self.group_at[g] {
                    Some(t) if t <= now_ns => {
                        due.set(g);
                        self.group_at[g] = None;
                    }
                    Some(t) => self.sweep_min = self.sweep_min.min(t),
                    None => {}
                }
            }
            if end == GROUPS {
                self.sweep_cursor = 0;
                self.earliest = core::mem::replace(&mut self.sweep_min, u64::MAX);
            } else {
                self.sweep_cursor = end;
                self.earliest = now_ns;
            }
        }
        let mut ran = 0;
        // The next group that is due from the cursor, found a word at a time,
        // so that the step costs the groups it passes and not the groups of
        // the table.
        while ran < EGRESS_GROUPS && device.tx.can_send() {
            let from = self.cursor % GROUPS;
            let Some(g) = due.next(from).or_else(|| due.next(0)) else {
                break;
            };
            // A second group is visited only while the step is within the soft share of
            // sending (`TX_SOFT`, measured images only): the step costs at most the share,
            // the group, a frame of the wire and the tail. The group stays due.
            #[cfg(feature = "steps")]
            if ran >= 1 {
                if rt::time::now().saturating_sub(entered) > netd::ring::TX_SOFT {
                    split::second_group(false);
                    break;
                }
                split::second_group(true);
            }
            self.cursor = g + 1;
            ran += 1;
            let began = split::now();
            let tx_before = split::get(&split::TX);
            let before = device.tx.sent();
            let _ = self.iface.poll_egress(now, device, &mut self.groups[g]);
            let sent = device.tx.sent() - before;
            let at = Self::deadline(self.iface.poll_at(now, &self.groups[g]));
            let spent = split::now() - began;
            split::record(
                split::GROUP,
                spent.saturating_sub(split::get(&split::TX) - tx_before),
            );
            split::add(&split::PASSES, spent);
            touched.set(g);
            passed.set(g);
            due.clear(g);
            self.group_at[g] = match at {
                // Work now: another pass when it sent something and the share
                // is not spent; a group with nothing to send waits a
                // millisecond, as the timer of the service would.
                Some(at) if at <= now_ns => {
                    if sent > 0 {
                        due.set(g);
                        Some(at)
                    } else {
                        Some(now_ns + 1_000_000)
                    }
                }
                other => other,
            };
            if let Some(t) = self.group_at[g] {
                self.earliest = self.earliest.min(t);
                self.sweep_min = self.sweep_min.min(t);
            }
        }
    }

    /// Whether the service's set was passed or took a frame since the last
    /// call: the DHCP client may have something to say.
    pub fn take_service_ran(&mut self) -> bool {
        core::mem::take(&mut self.service_ran)
    }

    /// A deadline of smoltcp, in nanoseconds of the counter.
    fn deadline(at: Option<smoltcp::time::Instant>) -> Option<u64> {
        let at = at?;
        Some((at.total_micros().max(0) as u64).saturating_mul(1000))
    }

    /// The addresses of the interface, for the route of its frames.
    pub fn addresses(&self) -> ([[u8; 4]; 2], usize) {
        let mut own = [[0; 4]; 2];
        let mut n = 0;
        for cidr in self.iface.ip_addrs() {
            if let IpCidr::Ipv4(c) = cidr
                && n < own.len()
            {
                own[n] = c.address().octets();
                n += 1;
            }
        }
        (own, n)
    }

    /// A TCP socket of the place `place` over the two buffers.
    pub fn tcp_add(&mut self, place: usize, rx: &'a mut [u8], tx: &'a mut [u8]) -> Sh {
        let group = place / GROUP;
        let handle = self.groups[group].add(tcp::Socket::new(
            tcp::SocketBuffer::new(rx),
            tcp::SocketBuffer::new(tx),
        ));
        Sh {
            group: group as u16,
            handle,
        }
    }

    /// A UDP socket of the place `place` over the buffers of the two
    /// directions.
    pub fn udp_add(
        &mut self,
        place: usize,
        rx: udp::PacketBuffer<'a>,
        tx: udp::PacketBuffer<'a>,
    ) -> Sh {
        let group = place / GROUP;
        let handle = self.groups[group].add(udp::Socket::new(rx, tx));
        Sh {
            group: group as u16,
            handle,
        }
    }

    pub fn drop_socket(&mut self, sh: Sh) {
        let _ = self.groups[usize::from(sh.group)].remove(sh.handle);
    }

    pub fn tcp(&mut self, sh: Sh) -> &mut tcp::Socket<'a> {
        self.groups[usize::from(sh.group)].get_mut::<tcp::Socket>(sh.handle)
    }

    pub fn udp(&mut self, sh: Sh) -> &mut udp::Socket<'a> {
        self.groups[usize::from(sh.group)].get_mut::<udp::Socket>(sh.handle)
    }

    /// `connect` of a TCP socket: the interface's context chooses the route.
    pub fn tcp_connect(
        &mut self,
        sh: Sh,
        remote: ([u8; 4], u16),
        local: ([u8; 4], u16),
    ) -> Result<(), tcp::ConnectError> {
        let remote = smoltcp::wire::IpEndpoint::new(IpAddress::Ipv4(ipv4(remote.0)), remote.1);
        let addr = (local.0 != [0; 4]).then(|| IpAddress::Ipv4(ipv4(local.0)));
        let local = smoltcp::wire::IpListenEndpoint {
            addr,
            port: local.1,
        };
        let socket = self.groups[usize::from(sh.group)].get_mut::<tcp::Socket>(sh.handle);
        socket.connect(self.iface.context(), remote, local)
    }

    /// The deadline of the stack's next work, in nanoseconds of the
    /// counter's scale, or None when it waits for a frame: the earliest of
    /// the sets'.
    pub fn next_deadline(&self) -> Option<u64> {
        let groups = (self.earliest != u64::MAX).then_some(self.earliest);
        [groups, self.group_at[GROUPS]].into_iter().flatten().min()
    }

    /// The change of the DHCP client since the last call, applied to the
    /// interface.
    pub fn dhcp_event(&mut self) -> Option<Event> {
        let handle = self.dhcp?;
        let socket = self.service.get_mut::<dhcpv4::Socket>(handle);
        match socket.poll()? {
            dhcpv4::Event::Configured(config) => {
                let lease = Lease {
                    address: config.address.address().octets(),
                    prefix: config.address.prefix_len(),
                    gateway: config.router.map(|r| r.octets()),
                    dns: config.dns_servers.first().map(|d| d.octets()),
                    servers: core::array::from_fn(|k| {
                        config.dns_servers.get(k).map(|d| d.octets())
                    }),
                };
                self.apply(&lease);
                Some(Event::Leased(lease))
            }
            dhcpv4::Event::Deconfigured => {
                // The client reports "no configuration" once at its start,
                // before there was any to lose.
                let had = self.lease.is_some();
                self.remove();
                had.then_some(Event::Lost)
            }
        }
    }

    /// Queues an echo request to `target`; false when the socket has no
    /// room.
    #[cfg_attr(not(feature = "probe"), allow(dead_code))]
    pub fn ping_start(&mut self, target: [u8; 4], now_ns: u64, length: usize) -> bool {
        let socket = self.service.get_mut::<icmp::Socket>(self.icmp);
        self.seq = self.seq.wrapping_add(1);
        let data = [0x5A; proto_net::PING_WIRE_DATA];
        let data = &data[..length];
        let repr = Icmpv4Repr::EchoRequest {
            ident: IDENT,
            seq_no: self.seq,
            data,
        };
        let Ok(bytes) = socket.send(repr.buffer_len(), IpAddress::Ipv4(ipv4(target))) else {
            return false;
        };
        let mut packet = Icmpv4Packet::new_unchecked(bytes);
        repr.emit(&mut packet, &smoltcp::phy::ChecksumCapabilities::default());
        self.service_due = true;
        self.ping = Some(Ping {
            seq: self.seq,
            started_ns: now_ns,
            deadline_ns: now_ns.saturating_add(PING_TIMEOUT_NS),
        });
        true
    }

    /// Makes the ICMP socket again, empty. An echo request whose neighbour
    /// never answered stays in the socket's queue, and its set asks for the
    /// neighbour again every second: smoltcp's neighbour cache sends one
    /// request a second for the whole interface, so that request, made first
    /// in each pass, takes the turn of a SYN to the loopback that waits for its
    /// own neighbour and starves it.
    #[cfg_attr(not(feature = "probe"), allow(dead_code))]
    fn icmp_again(&mut self, now_ns: u64) {
        drop(self.service.remove(self.icmp));
        let socket = self.icmp_storage.socket();
        self.icmp = self.service.add(socket);
        self.group_at[GROUPS] = Self::deadline(self.iface.poll_at(instant(now_ns), &self.service));
    }

    /// The local port of the next connection of BOOT_DATA: one of 1000 above 50 000, the next
    /// each time, so that a connection in its closing never meets a new one of the same name.
    #[cfg(feature = "boot-peers")]
    fn meta_port(&mut self) -> u16 {
        self.meta_next = (self.meta_next + 1) % 1000;
        50_000 + self.meta_next
    }

    /// A connection of BOOT_DATA to `remote`, from the interface's own address: a TCP socket in the
    /// service's set over the buffers of the storage. False when one is open, or the stack
    /// refuses.
    #[cfg(feature = "boot-peers")]
    pub fn meta_open(&mut self, remote: ([u8; 4], u16)) -> bool {
        if self.meta.is_some() {
            return false;
        }
        // SAFETY: the buffers are parts of the storage the stack borrows for 'a; only this
        // socket reaches them, and it is removed (`meta_close`) before another is made.
        let mut socket = unsafe {
            tcp::Socket::new(
                tcp::SocketBuffer::new((&mut *self.meta_rx).as_mut_slice()),
                tcp::SocketBuffer::new((&mut *self.meta_tx).as_mut_slice()),
            )
        };
        let remote = smoltcp::wire::IpEndpoint::new(IpAddress::Ipv4(ipv4(remote.0)), remote.1);
        // From the interface's own address: with none the stack finds no source for a remote
        // outside the link.
        let Some(own) = self.lease.map(|l| l.address) else {
            return false;
        };
        let local = smoltcp::wire::IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(ipv4(own))),
            port: self.meta_port(),
        };
        if socket.connect(self.iface.context(), remote, local).is_err() {
            return false;
        }
        self.meta = Some(self.service.add(socket));
        self.service_due = true;
        true
    }

    /// What the connection of BOOT_DATA has: whether it may send, the bytes that arrived
    /// (moved into `into`, the count is returned), and whether it ended.
    #[cfg(feature = "boot-peers")]
    pub fn meta_poll(&mut self, into: &mut [u8]) -> Option<MetaState> {
        let handle = self.meta?;
        let socket = self.service.get_mut::<tcp::Socket>(handle);
        let got = if socket.can_recv() {
            socket.recv_slice(into).unwrap_or(0)
        } else {
            0
        };
        let ended = matches!(
            socket.state(),
            tcp::State::Closed
                | tcp::State::TimeWait
                | tcp::State::CloseWait
                | tcp::State::Closing
                | tcp::State::LastAck
        ) && !socket.can_recv();
        Some(MetaState {
            can_send: socket.may_send() && socket.can_send(),
            got,
            ended,
        })
    }

    /// Sends the request of BOOT_DATA; true when the whole of it was queued.
    #[cfg(feature = "boot-peers")]
    pub fn meta_send(&mut self, bytes: &[u8]) -> bool {
        let Some(handle) = self.meta else {
            return false;
        };
        let socket = self.service.get_mut::<tcp::Socket>(handle);
        let queued = socket.send_slice(bytes).unwrap_or(0) == bytes.len();
        self.service_due = true;
        queued
    }

    /// Ends the connection of BOOT_DATA at once and wipes its buffers.
    #[cfg(feature = "boot-peers")]
    pub fn meta_close(&mut self) {
        if let Some(handle) = self.meta.take() {
            self.service.get_mut::<tcp::Socket>(handle).abort();
            self.service_due = true;
            // The reset goes out in the next pass of the service's set; the socket is removed
            // after it, in the step that finds it closed (`meta_reap`), and the buffers are
            // wiped here, so no byte of the text stays.
            self.meta_dying = Some(handle);
        }
        // SAFETY: the socket that held the buffers has `abort`ed and takes no more bytes.
        unsafe {
            (*self.meta_rx).fill(0);
            (*self.meta_tx).fill(0);
        }
    }

    /// Removes the aborted socket once its reset went out.
    #[cfg(feature = "boot-peers")]
    pub fn meta_reap(&mut self) {
        if let Some(handle) = self.meta_dying {
            let closed = self.service.get::<tcp::Socket>(handle).state() == tcp::State::Closed;
            if closed {
                drop(self.service.remove(handle));
                self.meta_dying = None;
            }
        }
    }

    /// How the PING in flight ended, if it did: the reply is in the socket
    /// or its time ran out.
    pub fn ping_end(&mut self, now_ns: u64) -> Option<PingEnd> {
        let socket = self.service.get_mut::<icmp::Socket>(self.icmp);
        let mut reply = None;
        while socket.can_recv() {
            let Ok((payload, _)) = socket.recv() else {
                break;
            };
            let Ok(packet) = Icmpv4Packet::new_checked(payload) else {
                continue;
            };
            let sums = smoltcp::phy::ChecksumCapabilities::default();
            if let Ok(Icmpv4Repr::EchoReply { ident, seq_no, .. }) =
                Icmpv4Repr::parse(&packet, &sums)
            {
                let wanted = self.ping.as_ref().map(|p| p.seq);
                if ident == IDENT && Some(seq_no) == wanted {
                    reply = Some(now_ns);
                }
            }
        }
        let ping = self.ping.as_ref()?;
        if let Some(at) = reply {
            let took = at.saturating_sub(ping.started_ns);
            self.ping = None;
            return Some(PingEnd::Reply(took));
        }
        if now_ns >= ping.deadline_ns {
            self.ping = None;
            self.icmp_again(now_ns);
            let queued = self.service.get::<icmp::Socket>(self.icmp).send_queue();
            return Some(PingEnd::TimedOut(queued));
        }
        None
    }
}

/// Takes the frames of the step off the device, each to the set of sockets it
/// is for: the table of destinations names the place (`Net::route`), the
/// frame goes to the set of its group, and a frame nobody owns to the set of
/// the service. The group is marked for the pass of sending. An ARP frame
/// marks every group: a socket that waited for the neighbour tries again.
pub fn ingress(stack: &mut Stack<'static>, device: &mut NetDevice, net: &mut Net, now_ns: u64) {
    let now = instant(now_ns);
    let mut first = true;
    #[cfg(feature = "steps")]
    let entered = rt::time::now();
    loop {
        let began = split::now();
        let sent = split::get(&split::TX);
        let Some(dest) = device.stage() else { break };
        // A frame of the wire that comes after the soft share of the step (`RX_SOFT`, measured
        // images only) waits for the next step, as one the stack answers does: two full frames
        // never make one step under -icount. A SYN has a lower share (`SYN_SOFT`): the reap of
        // its queue runs in `route` and adds up to four rebuilds. The frame held back is the
        // first of the next step. (A SYN of the loopback cannot wait; the loopback's frames
        // come first and each is at most `SYN_FRAME_TICKS`.)
        #[cfg(feature = "steps")]
        if !first && device.held_is_wire() {
            let limit = if matches!(dest, Dest::Tcp { syn: true, .. }) {
                netd::ring::SYN_SOFT
            } else {
                netd::ring::RX_SOFT
            };
            if rt::time::now().saturating_sub(entered) > limit {
                device.defer_held();
                break;
            }
        }
        let place = net.route(stack, dest);
        if core::mem::take(&mut net.drop_frame) {
            // A SYN to a queue with no room: no RST, the peer sends it again.
            device.discard_held();
            continue;
        }
        // A frame of the wire the stack answers with a frame of its own
        // (an echo reply, a reset, an unreachable) costs two frames and
        // takes the whole step: first in the step it ends the receiving,
        // later it waits for the next step.
        let wire = device.held_is_wire();
        let answered = device.held_is_answered(dest, place.is_some());
        if answered && !first {
            device.defer_held();
            break;
        }
        first = false;
        // The records of epoll by edge see the frames that bring bytes or a
        // new state; the marks cost only for a place somebody watches.
        let mark = place
            .filter(|&p| net.watched_by_frames(p))
            .map(|p| net.frame_mark(stack, p));
        let set = match place {
            Some(place) => {
                net.touch(place);
                &mut stack.groups[place / GROUP]
            }
            None => {
                if dest == Dest::Arp {
                    net.touch_all();
                }
                stack.service_ran = true;
                stack.service_due = true;
                &mut stack.service
            }
        };
        let _ = stack.iface.poll_ingress_single(now, device, set);
        if let Some(place) = place {
            net.adopt(stack);
            net.reset_data_after_close(stack, place);
            if let Some(before) = mark {
                let after = net.frame_mark(stack, place);
                net.arrived(place, before, after);
            }
        }
        let spent = split::now() - began;
        split::record(
            if wire {
                split::FRAME_RX_WIRE
            } else {
                split::FRAME_RX
            },
            spent.saturating_sub(split::get(&split::TX) - sent),
        );
        split::add(&split::RX_TURNS, spent);
        if answered {
            device.rx.end_rx();
        }
    }
}
