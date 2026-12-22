// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The identity seed of `/chosen/stafeto,identity-seed` (stafeto-design
//! tasks/2026-12-22-vpn-keys-decision.md, section 1): 32 bytes the loader derives from the
//! TPM, which the kernel hands to init alone. It travels the way the boot seed does (`seed`):
//! the tree is built with a placeholder, because the loader's heap never frees and every blob
//! the builder makes stays in it, and the real bytes are written into the tree's room as the
//! last step.

/// The bytes of the identity seed in the tree (`kboot::bootinfo::IDENTITY_BYTES`).
pub const IDENTITY_BYTES: usize = kboot::bootinfo::IDENTITY_BYTES;

/// What goes into the tree while it is built: zeros the length of the seed. The break
/// `break-identity-in-heap` puts the seed itself in.
pub fn for_tree(seed: &[u8; IDENTITY_BYTES]) -> [u8; IDENTITY_BYTES] {
    if cfg!(feature = "break-identity-in-heap") {
        *seed
    } else {
        [0; IDENTITY_BYTES]
    }
}

/// Writes `seed` over the placeholder at `at` in `room`, the tree's room. False when the seed
/// does not fit there.
pub fn patch(room: &mut [u8], at: usize, seed: &[u8; IDENTITY_BYTES]) -> bool {
    match room.get_mut(at..at + IDENTITY_BYTES) {
        Some(dest) => {
            dest.copy_from_slice(seed);
            true
        }
        None => false,
    }
}
