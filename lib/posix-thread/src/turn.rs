// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Which CPU the next thread of a process gets when threads take the CPUs of
//! the process by turns.

/// The CPU after `last` in `mask`, round the mask: the lowest CPU of the mask
/// above `last`, else its lowest. None for an empty mask.
pub fn after(mask: u64, last: usize) -> Option<usize> {
    let above = match u32::try_from(last).ok().and_then(|n| n.checked_add(1)) {
        Some(n) if n < u64::BITS => mask & (u64::MAX << n),
        _ => 0,
    };
    let from = if above != 0 { above } else { mask };
    (from != 0).then(|| from.trailing_zeros() as usize)
}
