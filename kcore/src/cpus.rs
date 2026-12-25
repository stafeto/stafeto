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

#[cfg(test)]
mod tests {
    use super::*;

    fn all(_: u64) -> bool {
        true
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
