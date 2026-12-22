// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use proto_wire::Status;

/// Network session reserved for the native VPN record. The low 28 bits
/// identify the session and the next 32 carry the restart count.
pub const VPN_SERIAL_MAX: u64 = (1 << 28) - 1;

/// A separate read-only page: little-endian length followed by the boot file.
pub const VPN_CONFIG: &str = "wgd.conf";
pub const VPN_PAGE: usize = 4096;

/// Public peer data uses the entire mapping. ServiceArgs.own carries its length.
pub const VPN_PUBLIC: usize = 4 * VPN_PAGE;
pub const VPN_ADDRESS: usize = 0x11_0000_0000;

/// The page of the public snapshot: a state word (`VPN_PENDING`, then `VPN_READY` or
/// `VPN_FAILED`, once, never back), the length of the user data, and the data.
pub const VPN_HEADER: usize = 8;
pub const VPN_BODY_MAX: usize = VPN_PUBLIC - VPN_HEADER;
pub const VPN_PENDING: u32 = 0;
pub const VPN_READY: u32 = 1;
pub const VPN_FAILED: u32 = 2;

/// Writes the length and the data of the snapshot into `page`, and leaves the state word alone:
/// the writer stores `VPN_READY` last, with Release order, once everything else is in place.
pub fn public_fill(page: &mut [u8; VPN_PUBLIC], data: &[u8]) -> Result<(), Status> {
    if data.is_empty() || data.len() > VPN_BODY_MAX {
        return Err(Status::BadSize);
    }
    page[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
    page[VPN_HEADER..VPN_HEADER + data.len()].copy_from_slice(data);
    page[VPN_HEADER + data.len()..].fill(0);
    Ok(())
}

/// The data of a page whose state is ready: its length is checked.
pub fn public_data(page: &[u8; VPN_PUBLIC]) -> Result<&[u8], Status> {
    let n = u32::from_le_bytes(page[4..8].try_into().map_err(|_| Status::BadSize)?) as usize;
    if n == 0 || n > VPN_BODY_MAX {
        return Err(Status::BadSize);
    }
    Ok(&page[VPN_HEADER..VPN_HEADER + n])
}

#[test]
fn public_page_holds_the_data_and_its_length() {
    let mut page = [0xff; VPN_PUBLIC];
    for n in [1, 64, VPN_BODY_MAX] {
        let bytes = [0xa5; VPN_PUBLIC];
        public_fill(&mut page, &bytes[..n]).unwrap();
        assert_eq!(public_data(&page).unwrap(), &bytes[..n]);
        assert!(page[VPN_HEADER + n..].iter().all(|&v| v == 0));
    }
    assert!(public_fill(&mut page, &[0; VPN_BODY_MAX + 1]).is_err());
    assert!(public_fill(&mut page, &[]).is_err());
    page[4..8].fill(0);
    assert!(public_data(&page).is_err());
}

pub fn vpn_snapshot(page: &mut [u8; VPN_PAGE], file: &[u8]) -> Result<(), Status> {
    page.fill(0);
    if file.is_empty() || file.len() > VPN_PAGE - 4 {
        return Err(Status::BadSize);
    }
    page[..4].copy_from_slice(&(file.len() as u32).to_le_bytes());
    page[4..4 + file.len()].copy_from_slice(file);
    Ok(())
}

pub fn vpn_payload(page: &[u8; VPN_PAGE]) -> Result<&[u8], Status> {
    let n = u32::from_le_bytes(page[..4].try_into().unwrap()) as usize;
    page[4..]
        .get(..n)
        .filter(|p| !p.is_empty())
        .ok_or(Status::BadSize)
}

#[test]
fn vpn_snapshot_exposes_only_the_bounded_file() {
    let mut page = [0xff; VPN_PAGE];
    for n in [1, 64, VPN_PAGE - 4] {
        let bytes = &[0xa5; VPN_PAGE][..n];
        vpn_snapshot(&mut page, bytes).unwrap();
        assert_eq!(vpn_payload(&page).unwrap(), bytes);
        assert!(page[4 + n..].iter().all(|&b| b == 0));
    }
    for n in [0, VPN_PAGE - 3] {
        assert!(vpn_snapshot(&mut page, &[0xa5; VPN_PAGE][..n]).is_err());
        assert!(vpn_payload(&page).is_err());
    }
    page[..4].fill(0xff);
    assert!(vpn_payload(&page).is_err());
}

pub fn vpn_mark(generation: u32) -> u64 {
    (5 << 60) | (u64::from(generation) << 28)
}

pub fn vpn_generation(label: u64) -> Option<u32> {
    (label >> 60 == 5).then_some((label >> 28) as u32)
}

/// The mark of the one session that may ask the network service for the boot data (BOOT_DATA):
/// init gives it to its own worker and to no record of its table, and closes the session after
/// the answer or the deadline.
pub const BOOT_DATA_MARK: u64 = 6 << 60;

/// Whether `label` carries `BOOT_DATA_MARK`.
pub fn is_boot_data(label: u64) -> bool {
    label >> 60 == 6
}

#[test]
fn the_boot_data_mark_is_apart_from_the_tunnel_mark() {
    assert!(is_boot_data(BOOT_DATA_MARK | 77));
    assert_eq!(vpn_generation(BOOT_DATA_MARK | 77), None);
    assert!(!is_boot_data(vpn_mark(3) | 77));
    assert!(!is_boot_data(1) && !is_boot_data(1 << 63 | 1 << 60) && !is_boot_data(1 << 62));
}
