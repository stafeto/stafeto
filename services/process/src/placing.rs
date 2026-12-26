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

/// The share of a window, in thousandths, from which a CPU counts as busy
/// (`AWAKE`): the services of an image keep a CPU awake a quarter of the
/// time.
pub const AWAKE: u32 = 250;
/// The share from which a CPU counts as taken by a thread that computes,
/// which keeps it awake nearly all of the time. It orders CPUs that are
/// equally busy and adds nothing to `Crowd::busy`.
pub const TAKEN: u32 = 750;

/// What the service knows of the CPUs when it places an image: whether
/// each was awake enough over the last window (`load` at or above 250 of
/// 1000), and the images put on each in this window and the one before.
pub struct Crowd<'a> {
    pub load: &'a [u32; MAX_CPUS],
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
}

impl Crowd<'_> {
    /// How busy the CPU `c` is: one when it was awake a quarter of the
    /// last window, and one for each image put on it lately but for the
    /// parent's own.
    pub fn busy(&self, c: usize) -> u32 {
        u32::from(self.load[c] >= AWAKE) + self.marks(c)
    }

    /// The images put on `c` lately, but for the parent's own.
    fn marks(&self, c: usize) -> u32 {
        let marks = self.issued[0][c] + self.issued[1][c];
        marks.saturating_sub(u32::from(self.parent == Some(c)))
    }

    /// The order of the CPUs, the lightest first: by `busy`; among equals
    /// the one with fewer images put on it, whose threads are still to show
    /// in the time; then one that nothing computes on (`TAKEN`), so that the
    /// mark of a spinning thread, gone after two windows, leaves it heavier
    /// than a CPU with a quarter of background load.
    fn weight(&self, c: usize) -> (u32, u32, bool) {
        (self.busy(c), self.marks(c), self.load[c] >= TAKEN)
    }
}

/// The CPU for an image among the `cpus` of the machine, those of the
/// mask `allowed` (all when 0): the lightest (`Crowd::weight`), and among
/// equals the first
/// after `last`, the CPU of the last placement, so that images made one
/// after the other go to different CPUs. With more than two CPUs to choose
/// from, `BOOT_CPU` is the last among equals: it is taken when it is less
/// busy than every other. When the others carry marks (two servers that
/// start in the same moment) it can still be taken.
pub fn choose(cpus: usize, allowed: u64, last: usize, crowd: &Crowd<'_>) -> usize {
    let open = |c: usize| allowed == 0 || allowed >> c & 1 != 0;
    let boot_last = (0..cpus).filter(|&c| open(c)).count() > 2;
    (1..=cpus)
        .map(|step| (last + step) % cpus)
        .filter(|&c| open(c))
        .min_by_key(|&c| (crowd.weight(c), boot_last && c == BOOT_CPU))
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
                issued: [&issued, &before],
                parent,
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
            issued: [&issued, &none],
            parent: Some(1),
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
            issued: [&issued[0], &issued[1]],
            parent: None,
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
            issued: [&none, &none],
            parent: None,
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
                issued: [&issued, &none],
                parent: None,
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
            issued: [&none, &none],
            parent: None,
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

    /// Three busy children made one after another on a slow machine: each
    /// fork ends a window, so the mark of a child is gone two forks later.
    /// `loads` gives the load of the four CPUs at each fork; a warm-up child
    /// stood on CPU 1. Returns the CPUs of the three.
    fn busy_children(loads: [[u32; 4]; 3]) -> [usize; 3] {
        let mut marks = [0; MAX_CPUS];
        marks[1] = 1;
        let mut last = 1;
        loads.map(|at| {
            let mut load = [0; MAX_CPUS];
            load[..4].copy_from_slice(&at);
            let now = [0; MAX_CPUS];
            let crowd = Crowd {
                load: &load,
                issued: [&now, &marks],
                parent: None,
            };
            last = choose(4, 0, last, &crowd);
            marks = [0; MAX_CPUS];
            marks[last] = 1;
            last
        })
    }

    #[test]
    fn a_spinning_child_is_heavier_than_a_quarter_of_background_load() {
        let got = busy_children([[0; 4], [0, 0, 1000, 300], [300, 1000, 1000, 300]]);
        assert_eq!(got, [2, 1, 3]);
    }
}
