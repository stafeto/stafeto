// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The messages of a DHCP server and the other frames of the wire that reach the stack of netd:
//! the parsers of the messages (`DhcpPacket`, `DhcpRepr`) alone, then the interface with the
//! DHCP client, the ICMP socket and a TCP and a UDP socket, fed frame after frame the way the
//! service feeds its set (`stack.rs`). DNS has no parser in netd: the lease's name servers are
//! four-byte options that go to `resolv`, which the target `netd_conf` covers.

#![no_main]

use libfuzzer_sys::fuzz_target;
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{dhcpv4, icmp, tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{
    DhcpPacket, DhcpRepr, EthernetAddress, EthernetFrame, HardwareAddress, IpCidr, IpEndpoint,
    Ipv4Address, Ipv4Cidr, Ipv4Packet, TcpPacket, UdpPacket,
};

mod common;
use common::Reader;

struct Queue {
    rx: std::collections::VecDeque<Vec<u8>>,
    sent: usize,
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut usize);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        *self.0 += 1;
        let mut buf = vec![0u8; len];
        f(&mut buf)
    }
}
impl Device for Queue {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ethernet;
        c.max_transmission_unit = 1514;
        c
    }
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        let f = self.rx.pop_front()?;
        Some((Rx(f), Tx(&mut self.sent)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        (self.sent < 64).then_some(Tx(&mut self.sent))
    }
}

fuzz_target!(|data: &[u8]| {
    // The parsers alone, on the bytes as they are and as the payload of a datagram.
    if let Ok(p) = DhcpPacket::new_checked(data) {
        let _ = DhcpRepr::parse(&p);
    }
    let _ = EthernetFrame::new_checked(data).map(|f| {
        if let Ok(ip) = Ipv4Packet::new_checked(f.payload()) {
            let _ = ip.verify_checksum();
            let _ = UdpPacket::new_checked(ip.payload());
            let _ = TcpPacket::new_checked(ip.payload());
        }
    });

    let mac = EthernetAddress([0x52, 0x54, 0, 1, 2, 3]);
    let mut dev = Queue {
        rx: Default::default(),
        sent: 0,
    };
    let mut now = Instant::from_millis(1000);
    let mut config = Config::new(HardwareAddress::Ethernet(mac));
    config.random_seed = 7;
    let mut iface = Interface::new(config, &mut dev, now);
    iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::Ipv4(Ipv4Cidr::new(
            Ipv4Address::new(127, 0, 0, 1),
            8,
        )));
    });
    let mut sockets = SocketSet::new(vec![]);
    let dhcp = sockets.add(dhcpv4::Socket::new());
    let icmp_h = sockets.add(icmp::Socket::new(
        icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 4], vec![0; 512]),
        icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 4], vec![0; 512]),
    ));
    let udp_h = sockets.add(udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 1024]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 1024]),
    ));
    let tcp_h = sockets.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 2048]),
        tcp::SocketBuffer::new(vec![0; 2048]),
    ));
    let _ = sockets.get_mut::<udp::Socket>(udp_h).bind(IpEndpoint::new(
        smoltcp::wire::IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
        53,
    ));
    let _ = sockets.get_mut::<tcp::Socket>(tcp_h).listen(8080);
    let _ = icmp_h;

    let mut r = Reader(data);
    let mut n = 0;
    while let Some(f) = r.bytes(1600) {
        n += 1;
        if n > 32 {
            break;
        }
        dev.rx.push_back(f.to_vec());
        now += smoltcp::time::Duration::from_millis(250);
        let _ = iface.poll(now, &mut dev, &mut sockets);
        dev.sent = 0;
        // What the client made of the message: the lease is applied as `dhcp_event` does.
        if let Some(dhcpv4::Event::Configured(cfg)) = sockets.get_mut::<dhcpv4::Socket>(dhcp).poll()
        {
            let _ = cfg.dns_servers.first().map(|d| d.octets());
            let _ = cfg.router.map(|a| a.octets());
            iface.update_ip_addrs(|a| {
                a.clear();
                let _ = a.push(IpCidr::Ipv4(cfg.address));
            });
        }
        let _ = iface.poll_at(now, &sockets);
    }
});
