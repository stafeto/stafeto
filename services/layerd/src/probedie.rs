// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `probe-poison`: the service ends every time it serves a request that names `/.poison`, so that a
//! client that sends the request again to each new instance ends them all (`cargo xtask layer-posix
//! poison`: the client stops after the third fresh instance, and init marks no service broken).
//!
//! `probe-die-first-request`: the service of the probe `cargo xtask layer-posix diechain`. At its
//! start an instance reads a counter in a probe-only file of the data volume, `/.probe/die-count`;
//! an instance whose counter is below `DEAD` adds one and ends at its first request that names
//! `.die-first`, so that a call of a running program meets `DEAD` instances in a row that end under
//! it. The file and the feature are in the images of the probe alone (the test
//! `the_probe_that_kills_instances_in_a_row_stays_out_of_shipped_images`).

use crate::volume::{R, Volume};
use proto_data as d;

/// The directory and the file of the counter, on the data volume.
pub const DIR: &[u8] = b"/.probe";
pub const COUNT_FILE: &[u8] = b"/.probe/die-count";

/// How many instances end at their first request.
pub const DEAD: u32 = 3;

/// The name a request carries that ends the instance.
pub const TRIGGER: &[u8] = b"/.die-first";

/// The counter on the volume, 0 when there is none.
pub fn read<V: Volume>(volume: &mut V) -> u32 {
    let Ok(handle) = volume.open(COUNT_FILE, d::READ, 0) else {
        return 0;
    };
    let mut byte = [0u8; 1];
    let got = volume.read(handle, &mut byte);
    let _ = volume.close(handle);
    match got {
        Ok(1) => u32::from(byte[0]),
        _ => 0,
    }
}

/// Writes the counter.
pub fn write<V: Volume>(volume: &mut V, count: u32) -> R<()> {
    let _ = volume.mkdir(DIR, 0o700);
    let handle = volume.open(COUNT_FILE, d::WRITE | d::CREATE | d::TRUNCATE, 0o600)?;
    let result = volume.write(handle, &[count as u8]).map(drop);
    let _ = volume.close(handle);
    result
}

/// The start of an instance: whether it ends at its first request that names `TRIGGER` (the
/// counter went up by one for it).
pub fn arm<V: Volume>(volume: &mut V) -> bool {
    let count = read(volume);
    count < DEAD && write(volume, count + 1).is_ok()
}

/// Whether the request body names the trigger.
pub fn names_trigger(body: &[u8]) -> bool {
    body.windows(TRIGGER.len()).any(|w| w == TRIGGER)
}

/// The name a request carries that ends the instance that serves it, every time (`probe-poison`).
pub const POISON: &[u8] = b"/.poison";

/// Whether the request body names the poison.
pub fn names_poison(body: &[u8]) -> bool {
    body.windows(POISON.len()).any(|w| w == POISON)
}
