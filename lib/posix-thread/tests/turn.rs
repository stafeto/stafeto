// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The turns of the threads over the CPUs of a process.

use posix_thread::turn::after;

/// The CPUs `n` threads get, the first after `main`.
fn turns<const N: usize>(mask: u64, main: usize) -> [usize; N] {
    let mut last = main;
    core::array::from_fn(|_| {
        last = after(mask, last).expect("a mask");
        last
    })
}

#[test]
fn as_many_threads_as_cpus_get_a_cpu_each() {
    for main in 0..4 {
        let mut got = turns::<4>(0b1111, main);
        got.sort_unstable();
        assert_eq!(got, [0, 1, 2, 3], "main on CPU {main}");
    }
    assert_eq!(turns::<3>(0b1111, 0), [1, 2, 3]);
}

#[test]
fn the_turns_stay_in_the_mask() {
    assert_eq!(turns::<4>(0b1100, 0), [2, 3, 2, 3]);
    assert_eq!(turns::<2>(0b0101, 2), [0, 2]);
    // The main thread may stand outside a mask set later.
    assert_eq!(after(0b0010, 3), Some(1));
}

#[test]
fn one_cpu_is_every_turn() {
    assert_eq!(turns::<3>(0b0001, 0), [0, 0, 0]);
    assert_eq!(after(0, 0), None);
    assert_eq!(after(1 << 63, 63), Some(63));
}
