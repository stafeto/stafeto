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

/// The page of the server key, one object that init makes and keeps for the whole boot and maps
/// into every instance of `wgd` for reading and writing at `VPN_KEY_ADDRESS`. Layout, little
/// endian: a u32 state (`KEY_PENDING`, `KEY_DRAW`, `KEY_READY`, `KEY_NONE`) at offset 0, four
/// zero bytes, the key (`VPN_KEY_BYTES`) at `VPN_KEY_AT`, zero after it. The state is stored last,
/// with Release order, and read first, with Acquire order.
pub const VPN_KEY_ADDRESS: usize = 0x11_0010_0000;
pub const VPN_KEY_BYTES: usize = 32;
pub const VPN_KEY_AT: usize = 8;
/// Init has not decided yet; `wgd` does not look at the page before the snapshot is ready, and
/// init decides before it says ready.
pub const KEY_PENDING: u32 = 0;
/// The key of this boot is for the first instance of `wgd` to draw: it writes the key, then
/// `KEY_READY`. An instance that ended before it stored `KEY_READY` leaves the state at draw, and
/// the next instance draws again (no one else has seen the half written key).
pub const KEY_DRAW: u32 = 1;
/// The page holds the key of this boot: from the TPM, or drawn by the first instance. Every
/// instance of `wgd` of the boot reads this one.
pub const KEY_READY: u32 = 2;
/// There is no key and there will be none this boot (the identity failed and the user data does
/// not say `identity boot`, or there are no valid data).
pub const KEY_NONE: u32 = 3;

/// Zeroes `bytes` with stores the compiler keeps although nothing reads the bytes after them,
/// then a full barrier.
pub fn wipe(bytes: &mut [u8]) {
    for b in bytes {
        // SAFETY: a byte of the slice.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

/// The key page as init and `wgd` see it (aligned like the page it is mapped over).
#[repr(C, align(4096))]
pub struct KeyPage {
    state: core::sync::atomic::AtomicU32,
    reserved: u32,
    key: [u8; VPN_KEY_BYTES],
    rest: [u8; VPN_PAGE - VPN_KEY_AT - VPN_KEY_BYTES],
}

/// Why `KeyPage::obtain` gave no key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// There is no key this boot (`KEY_NONE`).
    NoKey,
    /// Init has not decided (`KEY_PENDING` or a state no one writes).
    NotDecided,
    /// The key is all zero: no one uses it.
    Zero,
    /// The draw of the first key failed.
    Draw,
}

impl KeyPage {
    pub const fn new() -> KeyPage {
        KeyPage {
            state: core::sync::atomic::AtomicU32::new(KEY_PENDING),
            reserved: 0,
            key: [0; VPN_KEY_BYTES],
            rest: [0; VPN_PAGE - VPN_KEY_AT - VPN_KEY_BYTES],
        }
    }

    /// The state, read with Acquire order.
    pub fn state(&self) -> u32 {
        self.state.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Init: puts the key in, before it decides; the state is untouched.
    pub fn set_key(&mut self, key: &[u8; VPN_KEY_BYTES]) {
        self.key = *key;
    }

    /// Init: zeroes the key bytes with stores the compiler keeps, and leaves the state.
    pub fn wipe_key(&mut self) {
        wipe(&mut self.key);
    }

    /// Init: the state, stored last with Release order, after the key bytes are in their final
    /// state.
    pub fn decide(&self, state: u32) {
        self.state
            .store(state, core::sync::atomic::Ordering::Release);
    }

    /// `wgd`: the key of this boot into `out`. In the state ready it is the one in the page. In
    /// the state draw `draw` fills `out` (the first instance of the boot), the key is stored in
    /// the page, and only then the state ready: an instance that ends in between leaves the
    /// state at draw and the next one draws again. A key of zeros is refused in both and never
    /// stored.
    pub fn obtain(
        &mut self,
        out: &mut [u8; VPN_KEY_BYTES],
        draw: impl FnOnce(&mut [u8; VPN_KEY_BYTES]) -> bool,
    ) -> Result<(), KeyError> {
        match self.state() {
            KEY_READY => *out = self.key,
            KEY_DRAW => {
                if !draw(out) {
                    return Err(KeyError::Draw);
                }
                if out.iter().all(|&b| b == 0) {
                    return Err(KeyError::Zero);
                }
                self.key = *out;
                self.decide(KEY_READY);
            }
            KEY_NONE => return Err(KeyError::NoKey),
            _ => return Err(KeyError::NotDecided),
        }
        if out.iter().all(|&b| b == 0) {
            out.fill(0);
            return Err(KeyError::Zero);
        }
        Ok(())
    }
}

impl Default for KeyPage {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod key_tests {
    use super::*;

    fn page(state: u32, key: u8) -> Box<KeyPage> {
        let mut p = Box::new(KeyPage::new());
        p.set_key(&[key; VPN_KEY_BYTES]);
        p.decide(state);
        p
    }

    fn no_draw(_: &mut [u8; VPN_KEY_BYTES]) -> bool {
        panic!("a key that is there is not drawn again")
    }

    #[test]
    fn a_ready_key_is_read_by_every_instance_and_never_drawn() {
        let mut p = page(KEY_READY, 7);
        for _ in 0..3 {
            let mut out = [0; VPN_KEY_BYTES];
            assert!(p.obtain(&mut out, no_draw).is_ok());
            assert_eq!(out, [7; VPN_KEY_BYTES]);
        }
    }

    #[test]
    fn the_first_instance_draws_and_the_restarted_one_reads_the_same_key() {
        let mut p = page(KEY_DRAW, 0);
        let mut first = [0; VPN_KEY_BYTES];
        assert!(
            p.obtain(&mut first, |k| {
                k.fill(9);
                true
            })
            .is_ok()
        );
        assert_eq!(p.state(), KEY_READY);
        let mut second = [0; VPN_KEY_BYTES];
        assert!(p.obtain(&mut second, no_draw).is_ok());
        assert_eq!(first, second);
    }

    #[test]
    fn an_instance_that_ends_during_the_draw_leaves_no_half_key_behind() {
        // The instance wrote bytes and ended before it stored the state ready.
        let mut p = page(KEY_DRAW, 0);
        p.set_key(&[5; VPN_KEY_BYTES]);
        let mut out = [0; VPN_KEY_BYTES];
        assert!(
            p.obtain(&mut out, |k| {
                k.fill(6);
                true
            })
            .is_ok()
        );
        assert_eq!(out, [6; VPN_KEY_BYTES]);
        // A draw that fails, or draws zeros, stores nothing and leaves the state at draw.
        let mut q = page(KEY_DRAW, 0);
        assert!(q.obtain(&mut out, |_| false) == Err(KeyError::Draw));
        assert!(
            q.obtain(&mut out, |k| {
                k.fill(0);
                true
            }) == Err(KeyError::Zero)
        );
        assert_eq!(q.state(), KEY_DRAW);
    }

    #[test]
    fn no_key_and_a_zero_key_give_nothing() {
        let mut out = [1; VPN_KEY_BYTES];
        assert!(page(KEY_NONE, 7).obtain(&mut out, no_draw) == Err(KeyError::NoKey));
        assert!(page(KEY_PENDING, 7).obtain(&mut out, no_draw) == Err(KeyError::NotDecided));
        assert!(page(77, 7).obtain(&mut out, no_draw) == Err(KeyError::NotDecided));
        assert!(page(KEY_READY, 0).obtain(&mut out, no_draw) == Err(KeyError::Zero));
        assert_eq!(
            out, [0; VPN_KEY_BYTES],
            "a refused key is not left in the output"
        );
    }

    #[test]
    fn the_page_is_one_page() {
        assert_eq!(core::mem::size_of::<KeyPage>(), VPN_PAGE);
        assert_eq!(core::mem::align_of::<KeyPage>(), VPN_PAGE);
    }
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
