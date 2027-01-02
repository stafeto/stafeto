// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The choice of the CPU for the main thread of a new image, apart from the
//! reads of the kernel's counters that feed it: tested on the host.

/// The CPUs the service tells apart at most.
pub const MAX_CPUS: usize = 32;

/// The boot CPU: every shared interrupt line is delivered there, and the
/// first instance of the network service stands there. It is often asleep
/// while processes are made (a server boots before its first request), so it
/// counts as free in the load and the marks alike, and a process stays where
/// it was put.
pub const BOOT_CPU: usize = 0;

/// A CPU awake this much of a window, in thousandths, was full in it.
pub const FULL_LOAD: u32 = 900;

/// The windows in a row, the newest among them, in which a CPU was full
/// before it counts as held by a program that never waits.
pub const FULL_WINDOWS: u8 = 3;

/// What such a CPU weighs on top of its load and its marks. An addition
/// keeps the marks telling the CPUs apart when every CPU is held.
pub const HELD_WEIGHT: u32 = 2;

/// The count of full windows in a row after a window with `load`, from the
/// count `before` it: 0 after any window that was not full.
pub const fn full_windows(before: u8, load: u32) -> u8 {
    if load < FULL_LOAD {
        0
    } else if before < FULL_WINDOWS {
        before + 1
    } else {
        FULL_WINDOWS
    }
}

/// What the service knows of the CPUs when it places an image: whether
/// each was awake enough over the last window (`load` at or above 250 of
/// 1000), and the images put on each in this window and the one before.
pub struct Crowd<'a> {
    pub load: &'a [u32; MAX_CPUS],
    /// The full windows in a row of each CPU (`full_windows`).
    pub full: &'a [u8; MAX_CPUS],
    pub issued: [&'a [u32; MAX_CPUS]; 2],
    /// The CPU the service put the parent of the image placed on (None for a
    /// parent it never placed). The mark of the parent's own placement does
    /// not count against its children: the parent made the image and is
    /// no crowd for it. The discount is one mark of that CPU for every
    /// placement, taken whether or not the parent's own mark is still in the
    /// two windows, so the bias to the parent's CPU is one mark at most. For
    /// an exec the parent is the process itself, so an image made by fork
    /// and then exec stays on the CPU the fork gave it when nothing else is
    /// lighter. `discounted_parent` says when it is set.
    pub parent: Option<usize>,
    /// The live placed siblings of the image on each CPU (`Records::kin`).
    /// A sleeping sibling adds no load and its mark fades; this count stays
    /// while it lives.
    pub kin: [u8; MAX_CPUS],
}

impl Crowd<'_> {
    /// Whether the CPU `c` has been full for `FULL_WINDOWS` windows up to the last.
    pub fn held(&self, c: usize) -> bool {
        self.full[c] >= FULL_WINDOWS
    }

    /// How busy the CPU `c` is: one when it was awake a quarter of the
    /// last window, one for each image put on it lately but for the
    /// parent's own, and `HELD_WEIGHT` more when it has been full for
    /// `FULL_WINDOWS` windows up to the last.
    pub fn busy(&self, c: usize) -> u32 {
        let marks = self.issued[0][c] + self.issued[1][c];
        let own = u32::from(self.parent == Some(c));
        let held = if self.held(c) { HELD_WEIGHT } else { 0 };
        u32::from(self.load[c] >= 250) + marks.saturating_sub(own) + held
    }
}

/// The CPU for an image among the `cpus` of the machine, those of the
/// mask `allowed` (all when 0): the one with the fewest siblings of the
/// image, then the least busy, and among equals one that is not held by a
/// program that never waits, then the first after `last`, the
/// CPU of the last placement, so that images made one after the other go to
/// different CPUs. With more than two CPUs to choose from, `BOOT_CPU` is the
/// last among equals: it is taken when it is less busy than every other, and
/// with a sibling alive anywhere only when it has fewer siblings. When the
/// others carry marks (two servers that start in the same moment) it can
/// still be taken.
pub fn choose(cpus: usize, allowed: u64, last: usize, crowd: &Crowd<'_>) -> usize {
    let open = |c: usize| allowed == 0 || allowed >> c & 1 != 0;
    let boot_last = (0..cpus).filter(|&c| open(c)).count() > 2;
    let any_kin = crowd.kin.iter().any(|&n| n != 0);
    (1..=cpus)
        .map(|step| (last + step) % cpus)
        .filter(|&c| open(c))
        .min_by_key(|&c| {
            let boot = boot_last && c == BOOT_CPU;
            (
                crowd.kin[c],
                any_kin && boot,
                crowd.busy(c),
                crowd.held(c),
                boot,
            )
        })
        .unwrap_or(0)
}

/// Takes back the mark of a process that ended: one off `cpu` in the
/// window it was placed in, when that is one of the two in `issued`
/// (`windows[0]` stamps `issued[0]`, `windows[1]` stamps `issued[1]`).
/// An older window is gone already and leaves nothing to take.
pub fn forget(issued: &mut [[u32; MAX_CPUS]; 2], windows: [u64; 2], placed_in: u64, cpu: usize) {
    let slot = if placed_in == windows[0] {
        0
    } else if placed_in == windows[1] {
        1
    } else {
        return;
    };
    if let Some(n) = issued[slot].get_mut(cpu) {
        *n = n.saturating_sub(1);
    }
}

/// The CPU whose mark of the parent's own placement is left out of the
/// crowd: that of the record `parent` (None when the service never placed it),
/// and only when the mask `allowed` of the image leaves CPU 0 out (0 for any
/// CPU). CPU 0 is where the network service and its switch run, so a mask
/// without it marks a set of CPUs the launcher keeps for its workers (the
/// measurement images, `BENCH_PINNED_CPUS`), and there the children of one
/// parent are to spread over the set, the parent's CPU included. Everywhere
/// else the parent's mark counts like any other, which keeps its children
/// off its CPU (and off CPU 0 below the switch) when others are lighter.
pub fn discounted_parent<P>(
    records: &crate::records::Records<P>,
    allowed: u64,
    parent: usize,
) -> Option<usize> {
    if allowed != 0 && allowed >> BOOT_CPU & 1 == 0 {
        records.placed_cpu(parent)
    } else {
        None
    }
}

/// The mask of the CPUs an image may stand on: the CPUs its page names
/// within those of its record (`record`, 0 for any), and the record's when
/// the page names none of them.
pub const fn allowed_cpus(page: u64, record: u64) -> u64 {
    match page & if record == 0 { u64::MAX } else { record } {
        0 => record,
        mask => mask,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The workers of a master on CPU 1, which the services of the image
    /// share (awake a quarter of the window), put on CPUs 1 to 3 one after
    /// the other, as the master forks them; the master's own mark is in
    /// the window.
    fn workers(parent: Option<usize>) -> [usize; 3] {
        let mut load = [0; MAX_CPUS];
        load[1] = 300;
        let mut issued = [0; MAX_CPUS];
        issued[1] = 1;
        let before = [0; MAX_CPUS];
        let mut last = 1;
        let mut out = [0; 3];
        for worker in &mut out {
            let crowd = Crowd {
                load: &load,
                full: &[0; MAX_CPUS],
                issued: [&issued, &before],
                parent,
                kin: [0; MAX_CPUS],
            };
            *worker = choose(4, 0b1110, last, &crowd);
            issued[*worker] += 1;
            last = *worker;
        }
        out
    }

    #[test]
    fn three_workers_of_a_master_on_a_shared_cpu_stand_on_cpus_1_2_3() {
        let mut got = workers(Some(1));
        got.sort_unstable();
        assert_eq!(got, [1, 2, 3]);
    }

    #[test]
    fn the_mark_of_the_parent_is_the_one_that_crowds_cpu_1() {
        // Without the discount the third worker stacks on CPU 2.
        assert_eq!(workers(None), [2, 3, 2]);
    }

    #[test]
    fn the_discount_takes_one_mark_and_no_more() {
        let load = [0; MAX_CPUS];
        let mut issued = [0; MAX_CPUS];
        issued[1] = 3;
        let none = [0; MAX_CPUS];
        let crowd = Crowd {
            load: &load,
            full: &[0; MAX_CPUS],
            issued: [&issued, &none],
            parent: Some(1),
            kin: [0; MAX_CPUS],
        };
        assert_eq!(crowd.busy(1), 2);
        let crowd = Crowd {
            parent: Some(2),
            ..crowd
        };
        assert_eq!(crowd.busy(2), 0);
        assert_eq!(crowd.busy(1), 3);
    }

    #[test]
    fn the_discount_is_for_a_mask_without_cpu_0_and_the_placed_parent() {
        use crate::records::{Join, Records};
        use proto_process::Credentials;
        let mut t = Records::<u32>::new();
        let mut make = |cpu: Option<u8>| {
            let label = t.next_label().unwrap();
            let index = t.insert(label, 0, None, Credentials::ROOT, 31, Join::NewSession);
            if let Some(cpu) = cpu {
                let record = t.get_mut(index).unwrap();
                (record.cpu, record.placed) = (cpu, true);
            }
            index
        };
        let (parent, child, adopted) = (make(Some(1)), make(Some(3)), make(None));
        // The CPU of the parent, not that of the image placed.
        assert_eq!(discounted_parent(&t, 0b1110, parent), Some(1));
        assert_ne!(discounted_parent(&t, 0b1110, parent), t.placed_cpu(child));
        // A parent the service never placed: none.
        assert_eq!(discounted_parent(&t, 0b1110, adopted), None);
        // Any CPU, or a mask with CPU 0: the parent's mark counts.
        assert_eq!(discounted_parent(&t, 0, parent), None);
        assert_eq!(discounted_parent(&t, 0b0011, parent), None);
    }

    /// `$(nproc)` puts a subshell on CPU 0 in the previous window and the
    /// first loop on CPU 1 in this one; the subshell has ended when the
    /// second loop is placed.
    fn second_loop(forgotten: bool) -> usize {
        let mut load = [0; MAX_CPUS];
        load[..2].copy_from_slice(&[1000, 2]);
        let mut issued = [[0; MAX_CPUS]; 2];
        issued[1][0] = 1;
        issued[0][1] = 1;
        if forgotten {
            forget(&mut issued, [200, 100], 100, 0);
        }
        let crowd = Crowd {
            load: &load,
            full: &[0; MAX_CPUS],
            issued: [&issued[0], &issued[1]],
            parent: None,
            kin: [0; MAX_CPUS],
        };
        choose(4, 0b11, 1, &crowd)
    }

    #[test]
    fn an_ended_subshell_no_longer_crowds_its_cpu() {
        assert_eq!(second_loop(false), 1);
        assert_eq!(second_loop(true), 0);
    }

    #[test]
    fn forget_takes_the_mark_of_the_window_it_was_placed_in() {
        let mut issued = [[0; MAX_CPUS]; 2];
        issued[0][2] = 2;
        issued[1][2] = 1;
        forget(&mut issued, [200, 100], 200, 2);
        assert_eq!((issued[0][2], issued[1][2]), (1, 1));
        forget(&mut issued, [200, 100], 100, 2);
        assert_eq!((issued[0][2], issued[1][2]), (1, 0));
        forget(&mut issued, [200, 100], 100, 2);
        assert_eq!((issued[0][2], issued[1][2]), (1, 0));
    }

    #[test]
    fn forget_leaves_a_process_placed_before_the_previous_window() {
        let mut issued = [[0; MAX_CPUS]; 2];
        issued[0][1] = 1;
        issued[1][1] = 1;
        forget(&mut issued, [300, 200], 100, 1);
        assert_eq!((issued[0][1], issued[1][1]), (1, 1));
    }

    /// The network service is on CPU 0 and idle while a server boots, so CPU 0
    /// counts as free in the marks and the load alike; a process takes it only
    /// when every other CPU of its mask is busier.
    #[test]
    fn an_idle_cpu_of_the_network_service_is_taken_last() {
        let load = [0; MAX_CPUS];
        let none = [0; MAX_CPUS];
        let crowd = Crowd {
            load: &load,
            full: &[0; MAX_CPUS],
            issued: [&none, &none],
            parent: None,
            kin: [0; MAX_CPUS],
        };
        assert_eq!(choose(4, 0, 3, &crowd), 1);
        // With two CPUs, and with a mask of two, the images still take turns.
        assert_eq!(choose(2, 0, 1, &crowd), 0);
        assert_eq!(choose(4, 0b0011, 1, &crowd), 0);
        // A CPU less busy than every other is taken.
        let mut issued = [1; MAX_CPUS];
        issued[BOOT_CPU] = 0;
        let marked = Crowd {
            issued: [&issued, &none],
            ..crowd
        };
        assert_eq!(choose(4, 0, 3, &marked), 0);
    }

    /// Four images of one window take four CPUs, the boot CPU last: its place
    /// among equals is no mark.
    #[test]
    fn four_images_of_a_window_take_four_cpus() {
        let load = [0; MAX_CPUS];
        let none = [0; MAX_CPUS];
        let mut issued = [0; MAX_CPUS];
        let mut last = 3;
        let mut out = [0; 4];
        for place in &mut out {
            let crowd = Crowd {
                load: &load,
                full: &[0; MAX_CPUS],
                issued: [&issued, &none],
                parent: None,
                kin: [0; MAX_CPUS],
            };
            *place = choose(4, 0, last, &crowd);
            issued[*place] += 1;
            last = *place;
        }
        assert_eq!(out, [1, 2, 3, 0]);
    }

    #[test]
    fn the_mask_limits_the_choice() {
        let load = [0; MAX_CPUS];
        let none = [0; MAX_CPUS];
        let crowd = Crowd {
            load: &load,
            full: &[0; MAX_CPUS],
            issued: [&none, &none],
            parent: None,
            kin: [0; MAX_CPUS],
        };
        assert_eq!(choose(4, 0b0100, 0, &crowd), 2);
        assert_eq!(choose(4, 0, 3, &crowd), 1);
    }

    #[test]
    fn the_mask_of_the_page_stays_within_the_record() {
        assert_eq!(allowed_cpus(0b0110, 0b1110), 0b0110);
        assert_eq!(allowed_cpus(0b0001, 0b1110), 0b1110);
        assert_eq!(allowed_cpus(0, 0), 0);
    }

    /// The second worker of the web server at boot: the first is on CPU 1
    /// and sleeps, its mark is gone, the services keep CPUs 0, 2 and 3
    /// awake.
    fn second_worker(load_of_boot_cpu: u32) -> usize {
        let mut load = [0; MAX_CPUS];
        load[..4].copy_from_slice(&[load_of_boot_cpu, 0, 1000, 300]);
        let none = [0; MAX_CPUS];
        let mut kin = [0; MAX_CPUS];
        kin[1] = 1;
        let crowd = Crowd {
            load: &load,
            full: &[0; MAX_CPUS],
            issued: [&none, &none],
            parent: None,
            kin,
        };
        choose(4, 0, 3, &crowd)
    }

    #[test]
    fn a_sleeping_sibling_keeps_its_cpu() {
        assert_eq!(second_worker(300), 2);
        // With a sibling alive an idle CPU 0 stays behind the others.
        assert_eq!(second_worker(0), 2);
    }

    #[test]
    fn four_sleeping_children_take_four_cpus_the_boot_cpu_last() {
        let load = [0; MAX_CPUS];
        let none = [0; MAX_CPUS];
        let mut kin = [0; MAX_CPUS];
        let mut last = 0;
        let out = [(); 4].map(|()| {
            let crowd = Crowd {
                load: &load,
                full: &[0; MAX_CPUS],
                issued: [&none, &none],
                parent: None,
                kin,
            };
            last = choose(4, 0, last, &crowd);
            kin[last] += 1;
            last
        });
        assert_eq!(out, [1, 2, 3, 0]);
    }

    /// The crowd of two CPUs with a loop on CPU 0: its windows are full.
    fn beside_a_loop(load_of_cpu_1: u32, marks_of_cpu_1: u32, last: usize) -> usize {
        let mut load = [0; MAX_CPUS];
        load[..2].copy_from_slice(&[1000, load_of_cpu_1]);
        let mut full = [0; MAX_CPUS];
        full[0] = FULL_WINDOWS;
        let mut issued = [0; MAX_CPUS];
        issued[1] = marks_of_cpu_1;
        let none = [0; MAX_CPUS];
        let crowd = Crowd {
            load: &load,
            full: &full,
            issued: [&issued, &none],
            parent: None,
            kin: [0; MAX_CPUS],
        };
        choose(2, 0, last, &crowd)
    }

    /// The two placements beside a loop that a count of installs showed: a free CPU with the
    /// two marks of the program that starts the child, and a tie of one to one.
    #[test]
    fn a_held_cpu_loses_to_the_free_one() {
        assert_eq!(beside_a_loop(43, 2, 1), 1);
        assert_eq!(beside_a_loop(336, 0, 1), 1);
    }

    /// A free CPU with three marks weighs as much as the held one with none: the free one
    /// is taken, though the held one comes first after the last placement.
    #[test]
    fn a_tie_goes_to_the_cpu_that_is_not_held() {
        assert_eq!(beside_a_loop(0, 3, 1), 1);
        assert_eq!(beside_a_loop(0, 3, 0), 1);
    }

    /// With marks enough on the free CPU the held one is taken: three marks and a load
    /// of its own against one and the held weight.
    #[test]
    fn a_burst_still_spreads_to_a_held_cpu() {
        assert_eq!(beside_a_loop(1000, 3, 1), 0);
    }

    #[test]
    fn four_images_spread_over_four_held_cpus() {
        let load = [1000; MAX_CPUS];
        let full = [FULL_WINDOWS; MAX_CPUS];
        let none = [0; MAX_CPUS];
        let mut issued = [0; MAX_CPUS];
        let mut last = 3;
        let out = [(); 4].map(|()| {
            let crowd = Crowd {
                load: &load,
                full: &full,
                issued: [&issued, &none],
                parent: None,
                kin: [0; MAX_CPUS],
            };
            last = choose(4, 0, last, &crowd);
            issued[last] += 1;
            last
        });
        assert_eq!(out, [1, 2, 3, 0]);
    }

    #[test]
    fn a_loop_that_ended_is_forgotten_at_the_next_window() {
        let mut full = 0;
        for _ in 0..5 {
            full = full_windows(full, 1000);
        }
        assert_eq!(full, FULL_WINDOWS);
        assert_eq!(full_windows(full, FULL_LOAD - 1), 0);
        // Two full windows and an idle one start the count again.
        let two = full_windows(full_windows(0, FULL_LOAD), FULL_LOAD);
        assert!(two < FULL_WINDOWS);
        assert_eq!(full_windows(full_windows(two, 0), 1000), 1);
    }

    #[test]
    fn a_mask_of_one_held_cpu_takes_it() {
        let load = [1000; MAX_CPUS];
        let full = [FULL_WINDOWS; MAX_CPUS];
        let none = [0; MAX_CPUS];
        let crowd = Crowd {
            load: &load,
            full: &full,
            issued: [&none, &none],
            parent: None,
            kin: [0; MAX_CPUS],
        };
        assert_eq!(choose(4, 0b0100, 0, &crowd), 2);
    }

    /// The workers of `workers` with every CPU of their mask held.
    #[test]
    fn three_workers_of_a_master_spread_over_held_cpus() {
        let mut load = [0; MAX_CPUS];
        load[1..4].copy_from_slice(&[1000; 3]);
        let mut full = [0; MAX_CPUS];
        full[1..4].copy_from_slice(&[FULL_WINDOWS; 3]);
        let mut issued = [0; MAX_CPUS];
        issued[1] = 1;
        let none = [0; MAX_CPUS];
        let mut last = 1;
        let mut out = [(); 3].map(|()| {
            let crowd = Crowd {
                load: &load,
                full: &full,
                issued: [&issued, &none],
                parent: Some(1),
                kin: [0; MAX_CPUS],
            };
            last = choose(4, 0b1110, last, &crowd);
            issued[last] += 1;
            last
        });
        out.sort_unstable();
        assert_eq!(out, [1, 2, 3]);
    }
}
