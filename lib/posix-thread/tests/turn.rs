// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The turns of the threads over the CPUs of a process.

use posix_thread::turn::after;

/// The CPUs `n` threads get in a process at home on `home`.
fn turns<const N: usize>(mask: u64, home: usize) -> [usize; N] {
    let mut last = home;
    core::array::from_fn(|_| {
        last = after(mask, home, last).expect("a mask");
        last
    })
}

#[test]
fn cpu_0_comes_after_every_cpu_but_home() {
    assert_eq!(turns::<8>(0b1111, 0), [1, 2, 3, 0, 1, 2, 3, 0]);
    assert_eq!(turns::<8>(0b1111, 1), [2, 3, 0, 1, 2, 3, 0, 1]);
    assert_eq!(turns::<8>(0b1111, 2), [3, 1, 0, 2, 3, 1, 0, 2]);
    assert_eq!(turns::<8>(0b1111, 3), [1, 2, 0, 3, 1, 2, 0, 3]);
}

#[test]
fn two_cpus_take_turns() {
    assert_eq!(turns::<4>(0b0011, 0), [1, 0, 1, 0]);
    assert_eq!(turns::<4>(0b0011, 1), [0, 1, 0, 1]);
}

#[test]
fn every_round_uses_every_cpu_once() {
    for mask in 1u64..256 {
        let cpus = mask.count_ones() as usize;
        for home in 0..8 {
            if mask >> home & 1 == 0 {
                continue;
            }
            let mut last = home;
            for round in 0..3 {
                let mut used = 0u64;
                for place in 0..cpus {
                    last = after(mask, home, last).expect("a mask");
                    assert_eq!(used >> last & 1, 0, "{mask:#b} from {home}, round {round}");
                    used |= 1 << last;
                    // CPU 0 is taken after all the others but home.
                    if last == 0 && cpus > 2 {
                        let left = usize::from(home != 0);
                        assert_eq!(place + 1 + left, cpus, "{mask:#b} from {home}");
                    }
                }
                assert_eq!(used, mask, "{mask:#b} from {home}, round {round}");
            }
        }
    }
}

#[test]
fn the_turns_stay_in_the_mask() {
    assert_eq!(turns::<4>(0b1100, 0), [2, 3, 2, 3]);
    assert_eq!(turns::<2>(0b0101, 2), [0, 2]);
    // The home CPU may stand outside a mask set later.
    assert_eq!(turns::<6>(0b0111, 3), [1, 2, 0, 1, 2, 0]);
    assert_eq!(after(0b0010, 3, 3), Some(1));
}

#[test]
fn one_cpu_is_every_turn() {
    assert_eq!(turns::<3>(0b0001, 0), [0, 0, 0]);
    assert_eq!(after(0, 0, 0), None);
    assert_eq!(after(1 << 63, 63, 63), Some(63));
}
