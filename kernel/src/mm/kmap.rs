// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The kernel's own translation tables (spec 7.2): the image in 4 KiB pages
//! with W^X and an unmapped guard page under the boot stack, all RAM in the
//! linear map, and the devices the kernel uses.

use super::phys::{self, Frames, LinearMem};
use crate::arch::cpu::SLOT;
use crate::arch::{gic, mmu, registers, symbols};
use crate::boot::Boot;
use kboot::bootinfo::{Gic, GicVersion, MAX_CPUS, MPIDR_AFFINITY, PsciConduit, Region};
use kboot::memmap;
use kcore::PAGE_SIZE;
use kcore::cpus::{self, Chosen, GICV2_CPUS};
use kcore::frames::PhysMem;
use kcore::layout::{LINEAR_BASE, image_pa};
use kcore::paging::{Attrs, PageTable, TableMemory};

/// Tables from the frame allocator, reached through the linear map.
pub struct FrameTables<'a> {
    pub frames: &'a mut Frames,
}

// SAFETY: every table is a frame just taken from the allocator and zeroed
// here; the tree owns it until `free_table` gives it back. Tables are
// reached through the linear map.
unsafe impl TableMemory for FrameTables<'_> {
    fn alloc_table(&mut self) -> Option<u64> {
        let pa = self.frames.alloc(0)?;
        // SAFETY: the frame was just taken from the allocator.
        unsafe { phys::zero(pa, 0) };
        // The zeroes reach the table walker before a parent entry links
        // this table into a live tree ([G14]); the asm block also keeps the
        // compiler from moving the stores. The kernel tree only grows: the
        // part that goes in after it is live (the stacks of the other CPUs)
        // is followed by its own `dsb` and `isb` ([G14]).
        mmu::tables_written();
        Some(pa)
    }

    fn free_table(&mut self, pa: u64) {
        self.frames.free(pa, 0);
    }

    fn read(&self, pa: u64) -> u64 {
        // SAFETY: the trees these tables serve own every table they reach.
        unsafe { LinearMem::new() }.read(pa)
    }

    /// One 64-bit store, which the compiler may neither split nor merge:
    /// the table walker never sees half a descriptor (spec 7.2).
    fn write(&mut self, pa: u64, value: u64) {
        // SAFETY: as in `read`; the linear map holds all RAM, and the word
        // is aligned.
        unsafe { ((LINEAR_BASE + pa as usize) as *mut u64).write_volatile(value) }
    }
}

fn map(
    pt: &mut PageTable,
    mem: &mut FrameTables<'_>,
    va: usize,
    pa: u64,
    size: u64,
    attrs: Attrs,
    what: &str,
) {
    if size == 0 {
        return;
    }
    pt.map(mem, va as u64, pa, size, attrs)
        .unwrap_or_else(|e| ::core::panic!("mapping {what} at {va:#x}: {e:?}"));
}

/// A device region widened to whole pages.
fn pages(r: Region) -> (u64, u64) {
    let base = r.base / PAGE_SIZE * PAGE_SIZE;
    let end = r.end().div_ceil(PAGE_SIZE) * PAGE_SIZE;
    (base, end - base)
}

/// The order of the block of frames of one CPU's stack slot.
const SLOT_ORDER: u8 = (SLOT / PAGE_SIZE as usize).trailing_zeros() as u8;
const _: () = ::core::assert!(SLOT == (PAGE_SIZE as usize) << SLOT_ORDER);

/// The CPUs to start besides the boot one, and how many of them got a stack.
pub struct Secondaries {
    pub chosen: Chosen,
    pub stacks: usize,
}

/// The CPUs the kernel starts besides this one (`kcore::cpus::choose`), with
/// the GIC mapped by the kernel tables that are live: a GICv2 takes 8 CPUs,
/// a GICv3 only those with a redistributor frame in the window and, without
/// the range selector, an Aff0 below 16. None without a PSCI conduit.
fn choose_cpus(boot: &Boot) -> Chosen {
    let info = &boot.info;
    if info.psci == PsciConduit::None {
        return Chosen::NONE;
    }
    let own = registers::mpidr_el1() & MPIDR_AFFINITY;
    let listed = info.cpus.as_slice();
    let dropped = info.cpus.dropped();
    match info.gic {
        Some(gic) if gic.version == GicVersion::V3 => {
            let [dist, _] = gic.mapped();
            // SAFETY: the kernel tables map both blocks of the GIC (`mapped`).
            let typer = unsafe { gic::distributor_typer(LINEAR_BASE + dist.base as usize) };
            let selector = cpus::range_selector(typer, gic::boot_icc_ctlr());
            cpus::choose(
                listed,
                dropped,
                own,
                MAX_CPUS,
                |m| cpus::sgi_reaches(m, selector),
                |m| {
                    gic.redistributor_windows().any(|w| {
                        // SAFETY: as above.
                        unsafe {
                            gic::redistributor_present(LINEAR_BASE + w.base as usize, w.size, m)
                        }
                    })
                },
            )
        }
        Some(_) => cpus::choose(listed, dropped, own, GICV2_CPUS, |_| true, |_| true),
        // `gic::init` stops the boot.
        None => Chosen::NONE,
    }
}

/// The stacks of CPUs 1 and up, one for each of the `wanted` CPUs chosen: a
/// block of SLOT bytes of RAM each, mapped at the CPU's slot but for the guard
/// page below the stack. Returns how many CPUs got one; a CPU past that count
/// has no stack and is not started (smp::start).
fn map_secondary_stacks(pt: &mut PageTable, mem: &mut FrameTables<'_>, wanted: usize) -> usize {
    for cpu in 1..=wanted {
        #[cfg(feature = "cpu-stack-refused")]
        let block = (cpu != 3).then(|| mem.frames.alloc(SLOT_ORDER)).flatten();
        #[cfg(not(feature = "cpu-stack-refused"))]
        let block = mem.frames.alloc(SLOT_ORDER);
        let Some(block) = block else {
            return cpu - 1;
        };
        let slot = symbols::boot_stack().end + (cpu - 1) * SLOT;
        let guard = slot + SLOT / 2 - PAGE_SIZE as usize;
        #[cfg(not(feature = "break-cpu-guard"))]
        let holes = guard..guard + PAGE_SIZE as usize;
        // The break: the guard page is mapped.
        #[cfg(feature = "break-cpu-guard")]
        let holes = guard..guard;
        for (start, end) in [(slot, holes.start), (holes.end, slot + SLOT)] {
            map(
                pt,
                mem,
                start,
                block + (start - slot) as u64,
                (end - start) as u64,
                Attrs::KERNEL_DATA,
                "stack of another CPU",
            );
        }
    }
    wanted
}

/// Builds the kernel tables and switches TTBR1 to them. Returns the number of
/// CPUs besides the boot one that have a stack.
pub fn switch_to_kernel_tables(boot: &Boot) -> Secondaries {
    let root = {
        let mut guard = phys::FRAMES.lock();
        let mut mem = FrameTables {
            frames: guard
                .as_mut()
                .unwrap_or_else(|| kcore::fail_here!("frame allocator")),
        };
        let mut pt = PageTable::new(&mut mem).expect("no frame for the root table");
        let image = symbols::image_layout();
        let pa = |va: usize| image_pa(boot.kernel_pa, va);
        let sections = [
            (
                image.start,
                image.text_end,
                Attrs::KERNEL_TEXT,
                "kernel text",
            ),
            (
                image.text_end,
                image.rodata_end,
                Attrs::KERNEL_RODATA,
                "kernel rodata",
            ),
            (
                image.rodata_end,
                image.stack_guard,
                Attrs::KERNEL_DATA,
                "kernel data, boot tables and emergency stack",
            ),
            (
                image.stack_guard + PAGE_SIZE as usize,
                symbols::boot_stack().end,
                Attrs::KERNEL_DATA,
                "boot stack",
            ),
        ];
        for (start, end, attrs, what) in sections {
            map(
                &mut pt,
                &mut mem,
                start,
                pa(start),
                (end - start) as u64,
                attrs,
                what,
            );
        }
        let ram = memmap::usable::<32>(boot.info.memory.as_slice(), boot.info.no_map.as_slice())
            .expect("linear map regions");
        for r in ram.as_slice() {
            map(
                &mut pt,
                &mut mem,
                LINEAR_BASE + r.base as usize,
                r.base,
                r.size,
                Attrs::KERNEL_DATA,
                "RAM",
            );
        }
        let info = &boot.info;
        let gic = info.gic.iter().flat_map(Gic::blocks);
        let its = info.its.map(|its| its.regs);
        let uart16550 = info.uart_16550.map(|u| u.regs);
        for dev in info
            .uart_pl011
            .into_iter()
            .chain(uart16550)
            .chain(gic)
            .chain(its)
        {
            let (base, size) = pages(dev);
            map(
                &mut pt,
                &mut mem,
                LINEAR_BASE + base as usize,
                base,
                size,
                Attrs::DEVICE,
                "device",
            );
        }
        #[cfg(feature = "early-marks")]
        if let (Some(pa), None) = (crate::arch::marks::port(), info.uart_16550) {
            let page = pa & !(PAGE_SIZE - 1);
            // The device loop above has mapped the page when it is the PL011 of the tree.
            let mapped = info.uart_pl011.is_some_and(|u| {
                let (base, size) = pages(u);
                (base..base + size).contains(&page)
            });
            if !mapped {
                map(
                    &mut pt,
                    &mut mem,
                    LINEAR_BASE + page as usize,
                    page,
                    PAGE_SIZE,
                    Attrs::DEVICE,
                    "early mark port",
                );
            }
        }
        pt.root()
    };
    // SAFETY: the new tables map the image at the same addresses with W^X,
    // the boot stack, all RAM and the console.
    unsafe { mmu::replace_ttbr1(root, boot.kernel_pa) };
    // The stacks come after the switch: the choice reads the GIC.
    let chosen = choose_cpus(boot);
    let stacks = {
        let mut guard = phys::FRAMES.lock();
        let mut mem = FrameTables {
            frames: guard
                .as_mut()
                .unwrap_or_else(|| kcore::fail_here!("frame allocator")),
        };
        let mut pt = PageTable::from_root(root);
        map_secondary_stacks(&mut pt, &mut mem, chosen.as_slice().len())
    };
    mmu::tables_live();
    Secondaries { chosen, stacks }
}
