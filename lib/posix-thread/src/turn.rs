// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Which CPU the next thread of a process gets when threads take the CPUs of
//! the process by turns.
//!
//! A round starts after the home CPU (the CPU of the caller when the process
//! made its first thread by turns) and goes over the other allowed CPUs in
//! ascending order round the mask, then CPU 0, then the home CPU. CPU 0 takes
//! every shared interrupt and the first netd instance, so it comes after every
//! CPU but home; the home CPU holds the thread that makes the others, which
//! may work too, so it comes last. When the home CPU is 0 or no longer
//! allowed, the lowest allowed CPU above 0 stands in its place; a mask without
//! CPU 0 is the plain ring.

/// The CPU after `last` in the rounds of `mask` for a process at home on
/// `home`; `last` is `home` for the first thread. None for an empty mask.
pub fn after(mask: u64, home: usize, last: usize) -> Option<usize> {
    let zero = mask & 1 != 0;
    let rest = mask & !1;
    if rest == 0 {
        return zero.then_some(0);
    }
    let has = |m: u64, cpu: usize| {
        u32::try_from(cpu)
            .ok()
            .and_then(|n| m.checked_shr(n))
            .is_some_and(|b| b & 1 != 0)
    };
    let home = if has(rest, home) {
        home
    } else {
        rest.trailing_zeros() as usize
    };
    if last == 0 || !has(mask, last) {
        return Some(home);
    }
    let above = match u32::try_from(last).ok().and_then(|n| n.checked_add(1)) {
        Some(n) if n < u64::BITS => rest & (u64::MAX << n),
        _ => 0,
    };
    let next = if above != 0 { above } else { rest }.trailing_zeros() as usize;
    Some(if next == home && zero { 0 } else { next })
}
