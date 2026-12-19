// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Device windows (spec 7.3, 9): the physical range device_window_create
//! gives a memory object, rounded out to whole pages, and the check that
//! it touches no page the kernel keeps for itself: RAM, every region of
//! the GIC's node and the ITS's registers. A page shared with any of them is refused, so no window
//! reaches a register of the kernel's devices. The console's port is no
//! such device: a window over its page takes the port from the kernel
//! while it lives (spec 3.2, kcore::console::covers).

use crate::PAGE_SIZE;
use abi::{Error, MAX_MEMORY};
use kboot::bootinfo::{BootInfo, GIC_REGIONS, MEMORY_REGIONS, Region, RegionList};

/// The end of the output addresses a descriptor holds (OA[47:12], [G8]).
pub const OUTPUT_END: u64 = 1 << 48;

/// What a window may not touch: the RAM regions of the device tree
/// (MEMORY_REGIONS, at most) and the regions of the GIC's node
/// (GIC_REGIONS, at most).
pub type Forbidden = RegionList<{ MEMORY_REGIONS + GIC_REGIONS + 1 }>;

/// The range of `len` bytes from `addr` rounded out to whole pages: its
/// first page and its count of pages. INVALID_ARGS for a length of 0, a
/// range that wraps around or ends past OUTPUT_END, and more pages than a
/// memory object has (abi::MAX_MEMORY).
pub fn round_out(addr: u64, len: u64) -> Result<(u64, u64), Error> {
    #[cfg(not(all(kani, feature = "break-kani-empty")))]
    let end = addr.checked_add(len).filter(|_| len > 0);
    #[cfg(all(kani, feature = "break-kani-empty"))]
    let end = addr.checked_add(len);
    let top = end.and_then(|e| e.checked_next_multiple_of(PAGE_SIZE));
    let base = addr & !(PAGE_SIZE - 1);
    match top {
        Some(top) if top <= OUTPUT_END && top - base <= MAX_MEMORY => {
            Ok((base, (top - base) / PAGE_SIZE))
        }
        _ => Err(Error::InvalidArgs),
    }
}

/// What windows may not touch on the machine `info` describes: its RAM
/// and every region of the GIC's node, whole. The kernel drives no other
/// device (spec 3.2).
pub fn forbidden(info: &BootInfo) -> Forbidden {
    let mut list = Forbidden::new();
    let gic = info.gic.as_ref().map_or(&[][..], |g| g.regs.as_slice());
    let its = info.its.as_ref().map(|its| its.regs);
    for &r in info.memory.as_slice().iter().chain(gic).chain(&its) {
        list.push(r).expect("room for the RAM and the GIC");
    }
    list
}

/// INVALID_ARGS when the `pages` pages from `base`, a range `round_out`
/// gave, share a page with any region of `forbidden`. O(regions).
pub fn check(base: u64, pages: u64, forbidden: &[Region]) -> Result<(), Error> {
    let end = base + pages * PAGE_SIZE;
    let touches = forbidden.iter().any(|r| {
        let first = r.base & !(PAGE_SIZE - 1);
        let last = r.base.saturating_add(r.size).next_multiple_of(PAGE_SIZE);
        #[cfg(all(kani, feature = "break-kani-adjacent"))]
        if first == end {
            return r.size > 0 && base < last;
        }
        r.size > 0 && first < end && base < last
    });
    if touches {
        Err(Error::InvalidArgs)
    } else {
        Ok(())
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(2)]
    fn rounded_coverage() {
        let addr: u64 = kani::any();
        let len: u64 = kani::any();
        let end = u128::from(addr) + u128::from(len);
        let page = u128::from(PAGE_SIZE);
        let base = addr / PAGE_SIZE * PAGE_SIZE;
        let top = end.div_ceil(page) * page;
        let valid = len > 0
            && top <= u128::from(OUTPUT_END)
            && top - u128::from(base) <= u128::from(MAX_MEMORY);
        let result = round_out(addr, len);
        ::core::assert!(result.is_ok() == valid);
        if let Ok((start, pages)) = result {
            ::core::assert!(start == base && u128::from(start) + u128::from(pages) * page == top);
        }
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn forbidden_page() {
        let page = u64::from(kani::any::<u16>());
        let addr = u64::from(kani::any::<u32>());
        let size = u64::from(kani::any::<u16>());
        let base = page * PAGE_SIZE;
        let overlap = size > 0 && addr < base + PAGE_SIZE && base < addr + size;
        ::core::assert!(check(base, 1, &[Region { base: addr, size }]).is_err() == overlap);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kboot::bootinfo::parse;
    use kboot::fdt::Fdt;

    const VIRT: &[u8] = include_bytes!("../../kboot/tests/fixtures/virt.dtb");
    const VIRT_GICV3: &[u8] = include_bytes!("../../kboot/tests/fixtures/virt-gicv3.dtb");
    const A64: &[u8] = include_bytes!("../../kboot/tests/fixtures/a64-like.dtb");
    /// The tree Apple's Virtualization.framework gives a guest.
    const VZ: &[u8] = include_bytes!("../../kboot/tests/fixtures/apple-vz.dtb");

    /// What windows may not touch on the machine of the fixture `blob`.
    fn forbidden_on(blob: &[u8]) -> Forbidden {
        forbidden(&parse(&Fdt::new(blob).unwrap()).unwrap())
    }

    /// `round_out` and `check` together, as device_window_create takes a
    /// range, on the machine of the fixture `blob`.
    fn window_on(blob: &[u8], addr: u64, len: u64) -> Result<(u64, u64), Error> {
        let (base, pages) = round_out(addr, len)?;
        check(base, pages, forbidden_on(blob).as_slice())?;
        Ok((base, pages))
    }

    /// A window on QEMU `virt` (the fixture): RAM from 0x4000_0000, the GIC
    /// at 0x0800_0000 and 0x0801_0000.
    fn window(addr: u64, len: u64) -> Result<(u64, u64), Error> {
        window_on(VIRT, addr, len)
    }

    #[test]
    fn window_rounds_outward_to_pages() {
        assert_eq!(round_out(0x0901_0000, 0x1000), Ok((0x0901_0000, 1)));
        assert_eq!(round_out(0x0901_0FF0, 0x20), Ok((0x0901_0000, 2)));
        assert_eq!(round_out(0x0901_0004, 1), Ok((0x0901_0000, 1)));
        assert_eq!(round_out(0, MAX_MEMORY), Ok((0, MAX_MEMORY / PAGE_SIZE)));
        assert_eq!(round_out(0x0901_0000, 0), Err(Error::InvalidArgs));
        assert_eq!(round_out(1, MAX_MEMORY), Err(Error::InvalidArgs));
        assert_eq!(round_out(0, MAX_MEMORY + 1), Err(Error::InvalidArgs));
        assert_eq!(round_out(u64::MAX - 0x10, 0x20), Err(Error::InvalidArgs));
    }

    /// On Apple VZ (the fixture, its tree as the platform gives it) the
    /// kernel keeps its RAM and its GIC alone: the page of the console's
    /// function in ECAM and the console's BAR, which its service maps, are
    /// open to windows, and the list has no third kind of region.
    #[test]
    fn the_pci_windows_of_vz_are_open() {
        let list = forbidden_on(VZ);
        assert_eq!(list.as_slice().len(), 3);
        let window = |addr, len| window_on(VZ, addr, len);
        assert_eq!(window(0x4002_8000, 0x1000), Ok((0x4002_8000, 1)));
        assert_eq!(window(0x1_0000_0000, 0x1_0000), Ok((0x1_0000_0000, 16)));
        assert_eq!(window(0x7000_0000, 0x1000), Err(Error::InvalidArgs));
        assert_eq!(window(0x1001_0000, 0x1000), Err(Error::InvalidArgs));
    }

    #[test]
    fn window_over_ram_is_refused() {
        for (addr, len) in [
            (0x4000_0000, 0x1000),
            (0x5FFF_F000, 0x1000),
            (0x3FFF_F000, 0x2000),
            (0x3FFF_FFFF, 2),
        ] {
            assert_eq!(window(addr, len), Err(Error::InvalidArgs), "{addr:#x}");
        }
        assert_eq!(window(0x3FFF_F000, 0x1000), Ok((0x3FFF_F000, 1)));
        assert_eq!(window(0x6000_0000, 0x1000), Ok((0x6000_0000, 1)));
    }

    #[test]
    fn window_over_a_kernel_device_page_is_refused() {
        for (addr, len) in [
            (0x0800_0000, 0x1000),
            (0x0800_F000, 0x1000),
            (0x0801_0000, 0x1000),
            (0x0801_FFF0, 0x10),
            (0x0800_FFF0, 0x20),
        ] {
            assert_eq!(window(addr, len), Err(Error::InvalidArgs), "{addr:#x}");
        }
    }

    /// The PL011 of the kernel's console is open to windows (spec 3.2, 9):
    /// its page is not forbidden, and a window over it takes the port.
    #[test]
    fn the_console_page_is_open_to_windows() {
        let virt = forbidden_on(VIRT);
        assert!(virt.as_slice().iter().all(|r| r.base != 0x0900_0000));
        assert_eq!(virt.as_slice().len(), 3);
        assert_eq!(window(0x0900_0000, 0x1000), Ok((0x0900_0000, 1)));
        assert_eq!(window(0x0900_0FF0, 0x20), Ok((0x0900_0000, 2)));
        assert_eq!(window(0x08FF_FFF0, 0x20), Ok((0x08FF_F000, 2)));
    }

    #[test]
    fn window_between_devices_is_allowed() {
        assert_eq!(window(0x0903_0000, 0x1000), Ok((0x0903_0000, 1)));
        assert_eq!(window(0x08FF_F000, 0x1000), Ok((0x08FF_F000, 1)));
        assert_eq!(window(0x0900_1000, 0x1000), Ok((0x0900_1000, 1)));
        assert_eq!(window(0x0901_0FF0, 0x20), Ok((0x0901_0000, 2)));
        assert_eq!(window(0x0A00_0000, 0x4_0000), Ok((0x0A00_0000, 64)));
    }

    #[test]
    fn window_past_the_output_address_is_refused() {
        let last = OUTPUT_END - PAGE_SIZE;
        assert_eq!(window(last, PAGE_SIZE), Ok((last, 1)));
        assert_eq!(window(last, PAGE_SIZE + 1), Err(Error::InvalidArgs));
        assert_eq!(window(OUTPUT_END, 1), Err(Error::InvalidArgs));
        assert_eq!(window(u64::MAX, 1), Err(Error::InvalidArgs));
    }

    /// The A64's GIC-400 has four regions: the distributor, the CPU
    /// interface, the virtual interface control and the virtual CPU
    /// interface; the last two are refused as the first two are.
    #[test]
    fn window_over_gich_or_gicv_is_refused() {
        assert_eq!(forbidden_on(A64).as_slice().len(), 5);
        for addr in [
            0x01c8_1000,
            0x01c8_2000,
            0x01c8_4000,
            0x01c8_5000,
            0x01c8_6000,
            0x01c8_7000,
        ] {
            assert_eq!(
                window_on(A64, addr, 0x1000),
                Err(Error::InvalidArgs),
                "{addr:#x}"
            );
        }
        assert_eq!(window_on(A64, 0x01c8_8000, 0x1000), Ok((0x01c8_8000, 1)));
        assert_eq!(window_on(A64, 0x01c8_0000, 0x1000), Ok((0x01c8_0000, 1)));
    }

    /// The redistributor region of QEMU's GICv3 is refused whole, past the
    /// part the kernel maps (bootinfo::Gic::mapped).
    #[test]
    fn window_over_the_redistributors_is_refused() {
        for addr in [
            0x080A_0000,
            0x080D_F000,
            0x080E_0000,
            0x0850_0000,
            0x08FF_F000,
        ] {
            assert_eq!(
                window_on(VIRT_GICV3, addr, 0x1000),
                Err(Error::InvalidArgs),
                "{addr:#x}"
            );
        }
        assert_eq!(
            window_on(VIRT_GICV3, 0x0801_0000, 0x1000),
            Ok((0x0801_0000, 1))
        );
    }

    /// The ITS of QEMU's GICv3 is a child node of the GIC, and its registers
    /// are the kernel's: the command queue of the machine (spec 9). The frame
    /// next to it stays open.
    #[test]
    fn window_over_the_its_is_refused() {
        for addr in [0x0808_0000, 0x0808_0040, 0x0809_0040, 0x0809_F000] {
            assert_eq!(
                window_on(VIRT_GICV3, addr, 0x1000),
                Err(Error::InvalidArgs),
                "{addr:#x}"
            );
        }
        assert_eq!(
            window_on(VIRT_GICV3, 0x0807_F000, 0x1000),
            Ok((0x0807_F000, 1))
        );
    }
}
