// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The text the service prints and the one fact it reads from a frame it
//! sends: whether it is a DHCP client message (the counter of the probe).

use core::fmt;

pub use proto_net::text::{Ip, Mac};

/// A locally administered address of one station from the first bytes of `secret`.
pub fn local_mac(secret: [u8; 16]) -> [u8; 6] {
    let mut mac = [0; 6];
    mac.copy_from_slice(&secret[..6]);
    mac[0] = (mac[0] & 0xfc) | 0x02;
    mac
}

/// What a lease or a static address says, as one line follows its word:
/// `10.0.2.15/24 gw 10.0.2.2 dns 10.0.2.3`; an absent field is `none`.
pub struct Summary {
    pub address: [u8; 4],
    pub prefix: u8,
    pub gateway: Option<[u8; 4]>,
    pub dns: Option<[u8; 4]>,
}

struct Field(Option<[u8; 4]>);

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(ip) => Ip(ip).fmt(f),
            None => f.write_str("none"),
        }
    }
}

impl fmt::Display for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{} gw {} dns {}",
            Ip(self.address),
            self.prefix,
            Field(self.gateway),
            Field(self.dns)
        )
    }
}

const ETHERTYPE_IPV4: [u8; 2] = [0x08, 0x00];
const ETHERNET_HEADER: usize = 14;
const UDP: u8 = 17;
const DHCP_SERVER_PORT: u16 = 67;

/// Whether `frame` is an Ethernet frame that carries an IPv4 datagram of
/// UDP to port 67, the DHCP server's (RFC 2131, 4.1): a client message.
/// The header length and the fragment offset of IPv4 are honoured.
pub fn is_dhcp_client_frame(frame: &[u8]) -> bool {
    if frame.len() < ETHERNET_HEADER + 20 || frame[12..14] != ETHERTYPE_IPV4 {
        return false;
    }
    let ip = &frame[ETHERNET_HEADER..];
    let header = usize::from(ip[0] & 0x0f) * 4;
    let fragment = u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff;
    if ip[0] >> 4 != 4 || header < 20 || ip[9] != UDP || fragment != 0 {
        return false;
    }
    match ip.get(header + 2..header + 4) {
        Some(port) => u16::from_be_bytes([port[0], port[1]]) == DHCP_SERVER_PORT,
        None => false,
    }
}

const DHCP_CLIENT_PORT: u16 = 68;

/// Whether `frame` is an Ethernet frame that carries an IPv4 datagram of
/// UDP from port 67 to port 68 (RFC 2131, 4.1): a server's message to a
/// client. The header length and the fragment offset of IPv4 are honoured.
pub fn is_dhcp_server_frame(frame: &[u8]) -> bool {
    if frame.len() < ETHERNET_HEADER + 20 || frame[12..14] != ETHERTYPE_IPV4 {
        return false;
    }
    let ip = &frame[ETHERNET_HEADER..];
    let header = usize::from(ip[0] & 0x0f) * 4;
    let fragment = u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff;
    if ip[0] >> 4 != 4 || header < 20 || ip[9] != UDP || fragment != 0 {
        return false;
    }
    match ip.get(header..header + 4) {
        Some(ports) => {
            u16::from_be_bytes([ports[0], ports[1]]) == DHCP_SERVER_PORT
                && u16::from_be_bytes([ports[2], ports[3]]) == DHCP_CLIENT_PORT
        }
        None => false,
    }
}

/// The interface MTU of a server's DHCP acknowledgement (option 26, RFC 2132 5.1): `frame` is an
/// Ethernet frame of a message from port 67 to 68 whose message type (option 53) is 5, ACK. None
/// for any other frame, an acknowledgement without the option or one whose option is no two
/// bytes. The value is as the server wrote it: the caller bounds it (RFC 2132: 68 or more).
pub fn dhcp_interface_mtu(frame: &[u8]) -> Option<u16> {
    if !is_dhcp_server_frame(frame) {
        return None;
    }
    let ip = &frame[ETHERNET_HEADER..];
    let header = usize::from(ip[0] & 0x0f) * 4;
    // The UDP header is 8 bytes, the message 236 (BOOTP) and the cookie 4.
    let options = ip.get(header + 8 + 240..)?;
    let (mut kind, mut mtu) = (None, None);
    let mut at = 0;
    while let Some(&code) = options.get(at) {
        match code {
            0 => at += 1,
            255 => break,
            _ => {
                let len = usize::from(*options.get(at + 1)?);
                let data = options.get(at + 2..at + 2 + len)?;
                match (code, data) {
                    (53, [t]) => kind = Some(*t),
                    (26, [a, b]) => mtu = Some(u16::from_be_bytes([*a, *b])),
                    _ => {}
                }
                at += 2 + len;
            }
        }
    }
    // The cookie of the options (RFC 2131, 3).
    (ip[header + 8 + 236..header + 8 + 240] == [99, 130, 83, 99] && kind == Some(5))
        .then_some(mtu)
        .flatten()
}

const ETHERTYPE_ARP: [u8; 2] = [0x08, 0x06];

/// Whether the second network device's stack takes `frame`: ARP (the server
/// asks who has the leased address, the Mac asks who has the static one),
/// and, when the device runs a DHCP client (`dhcp`), the server's messages
/// (UDP from port 67 to 68). Nothing else reaches it, so it answers no echo
/// and sends no reset or unreachable; with a static address it has no
/// DHCP socket and takes ARP alone.
pub fn second_device_takes(frame: &[u8], dhcp: bool) -> bool {
    if frame.len() >= ETHERNET_HEADER && frame[12..14] == ETHERTYPE_ARP {
        return true;
    }
    dhcp && is_dhcp_server_frame(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp_frame(ihl_words: u8, proto: u8, fragment: u16, dst_port: u16) -> Vec<u8> {
        let header = usize::from(ihl_words) * 4;
        let mut f = vec![0; ETHERNET_HEADER + header + 8];
        f[12..14].copy_from_slice(&ETHERTYPE_IPV4);
        f[14] = 0x40 | ihl_words;
        f[14 + 6..14 + 8].copy_from_slice(&fragment.to_be_bytes());
        f[14 + 9] = proto;
        f[14 + header + 2..14 + header + 4].copy_from_slice(&dst_port.to_be_bytes());
        f
    }

    #[test]
    fn a_local_address_is_unicast_and_locally_administered() {
        for byte in [0x00, 0x01, 0x02, 0x03, 0xff] {
            let mac = local_mac([byte; 16]);
            assert_eq!(mac[0] & 0x03, 0x02, "{byte:#x}");
            assert_eq!(mac[1..], [byte; 5]);
        }
    }

    #[test]
    fn a_summary_prints_its_fields() {
        let s = Summary {
            address: [10, 0, 2, 15],
            prefix: 24,
            gateway: Some([10, 0, 2, 2]),
            dns: Some([10, 0, 2, 3]),
        };
        assert_eq!(s.to_string(), "10.0.2.15/24 gw 10.0.2.2 dns 10.0.2.3");
        let bare = Summary {
            gateway: None,
            dns: None,
            ..s
        };
        assert_eq!(bare.to_string(), "10.0.2.15/24 gw none dns none");
    }

    #[test]
    fn a_mac_prints_in_hex_pairs() {
        assert_eq!(
            Mac([0x52, 0x54, 0, 0x12, 0x34, 0x56]).to_string(),
            "52:54:00:12:34:56"
        );
    }

    /// A server's message from 67 to 68 with the options `opts` after the cookie.
    fn dhcp_message(opts: &[u8]) -> Vec<u8> {
        let mut f = udp_frame(5, UDP, 0, 68);
        f[ETHERNET_HEADER + 20..ETHERNET_HEADER + 22].copy_from_slice(&67u16.to_be_bytes());
        f.extend(vec![0u8; 236]);
        f.extend([99, 130, 83, 99]);
        f.extend(opts);
        f
    }

    #[test]
    fn the_interface_mtu_of_an_acknowledgement_is_found_and_nothing_else_gives_one() {
        let ack = |extra: &[u8]| dhcp_message(&[&[53, 1, 5][..], extra, &[255]].concat());
        assert_eq!(dhcp_interface_mtu(&ack(&[26, 2, 0x23, 0x29])), Some(9001));
        // After other options, with padding, and last before the end.
        assert_eq!(
            dhcp_interface_mtu(&ack(&[0, 1, 4, 10, 0, 0, 2, 0, 26, 2, 5, 220])),
            Some(1500)
        );
        assert_eq!(dhcp_interface_mtu(&ack(&[])), None, "no option");
        assert_eq!(
            dhcp_interface_mtu(&ack(&[26, 3, 1, 2, 3])),
            None,
            "not two bytes"
        );
        assert_eq!(
            dhcp_interface_mtu(&dhcp_message(&[53, 1, 5, 26, 2, 0x23])),
            None,
            "cut short"
        );
        // An offer (type 2) is no lease yet, a frame to port 67 is a client's.
        let offer = dhcp_message(&[53, 1, 2, 26, 2, 0x23, 0x29, 255]);
        assert_eq!(dhcp_interface_mtu(&offer), None);
        let mut client = ack(&[26, 2, 0x23, 0x29]);
        let at = ETHERNET_HEADER + 20;
        client[at..at + 4].copy_from_slice(&[0, 68, 0, 67]);
        assert_eq!(dhcp_interface_mtu(&client), None);
        // A wrong cookie, and a frame that is no DHCP at all.
        let mut bad = ack(&[26, 2, 0x23, 0x29]);
        bad[ETHERNET_HEADER + 20 + 8 + 236] = 0;
        assert_eq!(dhcp_interface_mtu(&bad), None);
        assert_eq!(dhcp_interface_mtu(&udp_frame(5, UDP, 0, 53)), None);
        assert_eq!(dhcp_interface_mtu(&[]), None);
    }

    #[test]
    fn a_dhcp_client_frame_is_found() {
        assert!(is_dhcp_client_frame(&udp_frame(5, UDP, 0, 67)));
        // IPv4 options move the UDP header.
        assert!(is_dhcp_client_frame(&udp_frame(7, UDP, 0, 67)));
    }

    #[test]
    fn a_dhcp_server_frame_is_from_67_to_68() {
        let mut offer = udp_frame(5, UDP, 0, 68);
        offer[14 + 20..14 + 22].copy_from_slice(&67u16.to_be_bytes());
        assert!(is_dhcp_server_frame(&offer));
        // Options move the UDP header.
        let mut long = udp_frame(7, UDP, 0, 68);
        long[14 + 28..14 + 30].copy_from_slice(&67u16.to_be_bytes());
        assert!(is_dhcp_server_frame(&long));
        // A client message, a datagram from another port, TCP, a later
        // fragment, ARP, and a cut frame are not.
        assert!(!is_dhcp_server_frame(&udp_frame(5, UDP, 0, 67)));
        assert!(!is_dhcp_server_frame(&udp_frame(5, UDP, 0, 68)));
        let mut tcp = offer.clone();
        tcp[14 + 9] = 6;
        assert!(!is_dhcp_server_frame(&tcp));
        let mut later = offer.clone();
        later[14 + 6..14 + 8].copy_from_slice(&8u16.to_be_bytes());
        assert!(!is_dhcp_server_frame(&later));
        let mut arp = offer.clone();
        arp[12..14].copy_from_slice(&[0x08, 0x06]);
        assert!(!is_dhcp_server_frame(&arp));
        assert!(!is_dhcp_server_frame(&offer[..14 + 20 + 3]));
        assert!(!is_dhcp_server_frame(&[]));
    }

    #[test]
    fn the_second_device_takes_arp_and_the_servers_dhcp_and_nothing_else() {
        let mut offer = udp_frame(5, UDP, 0, 68);
        offer[14 + 20..14 + 22].copy_from_slice(&67u16.to_be_bytes());
        let mut arp = vec![0; 42];
        arp[12..14].copy_from_slice(&ETHERTYPE_ARP);
        // ARP either way; the server's message only with a DHCP client.
        assert!(second_device_takes(&arp, true) && second_device_takes(&arp, false));
        assert!(second_device_takes(&offer, true));
        assert!(!second_device_takes(&offer, false), "static address");
        // An echo request, a TCP SYN, a UDP datagram to another port, a
        // client message, a later fragment.
        let mut echo = udp_frame(5, 1, 0, 0);
        echo[14 + 20] = 8;
        let syn = udp_frame(5, 6, 0, 81);
        let other = udp_frame(5, UDP, 0, 5000);
        let client = udp_frame(5, UDP, 0, 67);
        let mut later = offer.clone();
        later[14 + 6..14 + 8].copy_from_slice(&8u16.to_be_bytes());
        for frame in [&echo, &syn, &other, &client, &later] {
            assert!(!second_device_takes(frame, true));
            assert!(!second_device_takes(frame, false));
        }
        assert!(!second_device_takes(&[], true));
    }

    #[test]
    fn other_frames_are_not() {
        assert!(
            !is_dhcp_client_frame(&udp_frame(5, UDP, 0, 68)),
            "a server reply"
        );
        assert!(!is_dhcp_client_frame(&udp_frame(5, 6, 0, 67)), "TCP");
        assert!(
            !is_dhcp_client_frame(&udp_frame(5, UDP, 8, 67)),
            "a later fragment"
        );
        assert!(
            !is_dhcp_client_frame(&udp_frame(4, UDP, 0, 67)),
            "a header too short"
        );
        let mut arp = udp_frame(5, UDP, 0, 67);
        arp[12..14].copy_from_slice(&[0x08, 0x06]);
        assert!(!is_dhcp_client_frame(&arp));
        assert!(!is_dhcp_client_frame(&[]));
        let cut = udp_frame(5, UDP, 0, 67);
        assert!(!is_dhcp_client_frame(&cut[..14 + 20 + 3]));
    }
}
