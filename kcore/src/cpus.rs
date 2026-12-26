// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Which of the CPUs the device tree lists the kernel starts (spec 8, SMP).
//! The choice comes before the kernel gives each one a stack: a CPU left out
//! costs no memory.

use kboot::bootinfo::MAX_CPUS;

/// The CPUs a GICv2 can name: its distributor has 8 CPU interfaces.
pub const GICV2_CPUS: usize = 8;

/// The CPUs listed and left out, by the reason.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LeftOut {
    /// Past the count the kernel or its interrupt controller takes.
    pub past_limit: usize,
    /// An Aff0 of 16 or more on a GICv3 without the range selector: no SGI
    /// reaches such a CPU.
    pub unreachable: usize,
    /// No redistributor frame in the window the kernel maps.
    pub no_frame: usize,
}

/// The CPUs to start besides the boot one, in the tree's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chosen {
    mpidr: [u64; MAX_CPUS - 1],
    len: usize,
    pub left: LeftOut,
}

impl Chosen {
    pub const NONE: Chosen = Chosen {
        mpidr: [0; MAX_CPUS - 1],
        len: 0,
        left: LeftOut {
            past_limit: 0,
            unreachable: 0,
            no_frame: 0,
        },
    };

    pub fn as_slice(&self) -> &[u64] {
        &self.mpidr[..self.len]
    }
}

/// Whether an SGI of a GICv3 reaches the CPU of `mpidr`: ICC_SGI1R_EL1 names
/// Aff0 up to 15 without the range selector [`range_selector`].
pub fn sgi_reaches(mpidr: u64, selector: bool) -> bool {
    selector || mpidr & 0xff < 16
}

/// The range selector of SGIs works only when the distributor (GICD_TYPER.RSS,
/// bit 26) and the CPU interface (ICC_CTLR_EL1.RSS, bit 18) both have it.
pub fn range_selector(gicd_typer: u32, icc_ctlr: u64) -> bool {
    gicd_typer & 1 << 26 != 0 && icc_ctlr & 1 << 18 != 0
}

/// The CPUs to start of those in `listed`, the CPU `own` (the boot one) aside:
/// at most `limit` CPUs in all, each one that `reaches` and has a frame
/// (`has_frame`). `dropped` counts the nodes of the tree past the end of
/// `listed`.
pub fn choose(
    listed: &[u64],
    dropped: usize,
    own: u64,
    limit: usize,
    reaches: impl Fn(u64) -> bool,
    mut has_frame: impl FnMut(u64) -> bool,
) -> Chosen {
    let limit = limit.min(MAX_CPUS);
    let mut chosen = Chosen::NONE;
    for &mpidr in listed.iter().filter(|&&m| m != own) {
        if !reaches(mpidr) {
            chosen.left.unreachable += 1;
        } else if !has_frame(mpidr) {
            chosen.left.no_frame += 1;
        } else if chosen.len + 1 >= limit {
            chosen.left.past_limit += 1;
        } else {
            chosen.mpidr[chosen.len] = mpidr;
            chosen.len += 1;
        }
    }
    // The boot CPU is one of the dropped nodes when the list lacks it.
    chosen.left.past_limit += dropped.saturating_sub(usize::from(!listed.contains(&own)));
    chosen
}

/// The CPUs of the set `mask`, one bit for a CPU, from the lowest: a walk
/// takes one step for each CPU named, so a small machine pays for its own.
pub fn bits(mask: u32) -> impl Iterator<Item = usize> {
    let mut left = if cfg!(feature = "break-cpu-top-bit") {
        mask & !(1 << (MAX_CPUS - 1))
    } else {
        mask
    };
    core::iter::from_fn(move || {
        if left == 0 {
            return None;
        }
        let cpu = left.trailing_zeros() as usize;
        left &= left - 1;
        Some(cpu)
    })
}

/// Watches a count of answers that only grows, such as the pongs of the probe
/// of the SGIs: the wait is over when the count stands still for too long, however
/// long the whole takes.
pub struct Progress {
    count: usize,
    at: u64,
}

impl Progress {
    pub const fn new(now: u64) -> Self {
        Self { count: 0, at: now }
    }

    /// Whether more than `limit` ticks passed with no answer past the last one.
    pub fn stalled(&mut self, count: usize, now: u64, limit: u64) -> bool {
        if count > self.count {
            self.count = count;
            self.at = now;
        }
        now - self.at > limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(_: u64) -> bool {
        true
    }

    #[test]
    fn a_set_is_walked_from_the_lowest_to_the_highest_cpu() {
        let all: [usize; MAX_CPUS] = core::array::from_fn(|i| i);
        assert!(bits(u32::MAX >> (32 - MAX_CPUS)).eq(all));
        assert!(bits(1 << (MAX_CPUS - 1) | 0b101).eq([0, 2, MAX_CPUS - 1]));
        assert_eq!(bits(0).next(), None);
    }

    #[test]
    fn a_wait_ends_when_the_answers_stop_and_not_when_the_whole_is_long() {
        let mut p = Progress::new(100);
        for i in 1..50 {
            assert!(!p.stalled(i, 100 + 9 * i as u64, 10));
        }
        let last = 100 + 9 * 49;
        assert!(!p.stalled(49, last + 10, 10));
        assert!(p.stalled(49, last + 11, 10));
    }

    #[test]
    fn the_boot_cpu_is_aside_and_the_order_stays() {
        let c = choose(&[2, 0, 1], 0, 0, MAX_CPUS, all, all);
        assert_eq!(c.as_slice(), [2, 1]);
        assert_eq!(c.left, LeftOut::default());
    }

    #[test]
    fn the_limit_of_the_controller_leaves_the_rest_out() {
        let listed: [u64; MAX_CPUS] = core::array::from_fn(|i| i as u64);
        let c = choose(&listed, 4, 0, 2, all, all);
        assert_eq!(c.as_slice(), [1]);
        assert_eq!(c.left.past_limit, MAX_CPUS - 2 + 4);
    }

    #[test]
    fn a_boot_cpu_past_the_list_still_counts_once() {
        let listed: [u64; MAX_CPUS] = core::array::from_fn(|i| i as u64);
        let c = choose(&listed, 3, 100, MAX_CPUS, all, all);
        assert_eq!(c.as_slice().len(), MAX_CPUS - 1);
        assert_eq!(c.left.past_limit, 1 + 2);
    }

    #[test]
    fn a_cpu_no_sgi_reaches_and_one_with_no_frame_cost_nothing() {
        let c = choose(
            &[0, 1, 16, 2, 0x101],
            0,
            0,
            MAX_CPUS,
            |m| sgi_reaches(m, false),
            |m| m != 2,
        );
        assert_eq!(c.as_slice(), [1, 0x101]);
        assert_eq!((c.left.unreachable, c.left.no_frame), (1, 1));
        assert!(sgi_reaches(16, true));
    }

    #[test]
    fn the_range_selector_needs_both_ends() {
        assert!(range_selector(1 << 26, 1 << 18));
        assert!(!range_selector(1 << 26, 0));
        assert!(!range_selector(0, 1 << 18));
    }
}
