// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The kernel's own translation tables (spec 7.2): the image in 4 KiB pages
//! with W^X and an unmapped guard page under the boot stack, all RAM in the
//! linear map, and the devices the kernel uses.

use super::phys::{self, Frames, LinearMem};
use crate::arch::cpu::SLOT;
use crate::arch::{mmu, symbols};
use crate::boot::Boot;
use kboot::bootinfo::{Gic, MAX_CPUS, Region};
use kboot::memmap;
use kcore::PAGE_SIZE;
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
        // compiler from moving the stores. The kernel tree only grows here,
        // before it goes live through `switch_ttbr1`, so no `isb` is needed
        // for this store to be seen; a change to a tree already live would
        // need one ([G14]).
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

/// Builds the kernel tables and switches TTBR1 to them.
pub fn switch_to_kernel_tables(boot: &Boot) {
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
                image.secondary_stacks,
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
        // The slots of the stacks of CPUs 1 and up, each but for the guard
        // page below its stack (kernel.ld).
        for cpu in 1..MAX_CPUS {
            let slot = image.secondary_stacks + (cpu - 1) * SLOT;
            let guard = slot + SLOT / 2 - PAGE_SIZE as usize;
            for (start, end) in [(slot, guard), (guard + PAGE_SIZE as usize, slot + SLOT)] {
                map(
                    &mut pt,
                    &mut mem,
                    start,
                    pa(start),
                    (end - start) as u64,
                    Attrs::KERNEL_DATA,
                    "stack of another CPU",
                );
            }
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
        let gic = info.gic.as_ref().map(Gic::mapped).into_iter().flatten();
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
}
