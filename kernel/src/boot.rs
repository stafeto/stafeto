// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the kernel learns at boot: the device tree's information, the memory
//! the boot itself occupies, the RAM left for the allocator, and init from
//! the boot image.

use crate::arch::symbols;
use bootimg::{BootImage, Program};
use kboot::bootinfo::{self, BootInfo, Region, RegionList, SEED_MAX};
use kboot::fdt::{self, Fdt};
use kboot::memmap;
use kcore::layout::{LINEAR_BASE, dtb_gib_is_mapped, fits_in_one_gib};
use kcore::sync::SetOnce;

pub struct Boot {
    pub info: BootInfo,
    pub kernel_pa: u64,
    /// The kernel image in physical memory, including .bss, the boot stack
    /// and the boot page tables.
    pub kernel_image: Region,
    pub dtb: Region,
    /// RAM nothing uses yet, in whole pages, sorted.
    pub usable: RegionList<{ bootinfo::USABLE_REGIONS }>,
}

/// What `collect` found. Static: every entry from EL0 starts over at the top
/// of the kernel stack, so after the first one nothing is left of
/// `kernel_main`'s frame (spec 8.1).
static BOOT: SetOnce<Boot> = SetOnce::new();

/// Reads the device tree and works out the usable RAM, once.
pub fn collect(dtb_pa: usize, kernel_pa: usize) -> &'static Boot {
    if dtb_pa == 0 {
        panic!("no device tree in x0: boot the arm64 Image");
    }
    if !dtb_gib_is_mapped(dtb_pa as u64, kernel_pa as u64) {
        ::core::panic!(
            "device tree pointer {dtb_pa:#x} is outside the RAM the boot page tables map"
        );
    }
    let dtb = (LINEAR_BASE + dtb_pa) as *const u8;
    if !fits_in_one_gib(dtb_pa as u64, fdt::HEADER_SIZE as u64) {
        ::core::panic!("device tree header at {dtb_pa:#x} crosses a GiB boundary");
    }
    // SAFETY: head.S mapped the GiB holding the device tree; the header lies in it.
    let header = unsafe { core::slice::from_raw_parts(dtb, fdt::HEADER_SIZE) };
    let total = fdt::total_size_from_header(header)
        .unwrap_or_else(|e| ::core::panic!("device tree at {dtb_pa:#x}: {e:?}"));
    if !fits_in_one_gib(dtb_pa as u64, total as u64) {
        ::core::panic!(
            "device tree at {dtb_pa:#x} crosses a GiB boundary; only its first GiB is mapped"
        );
    }
    // SAFETY: the whole blob lies in the mapped GiB, and nothing writes to it.
    let blob = unsafe { core::slice::from_raw_parts(dtb, total) };
    let fdt =
        Fdt::new(blob).unwrap_or_else(|e| ::core::panic!("device tree at {dtb_pa:#x}: {e:?}"));
    let info = bootinfo::parse(&fdt).unwrap_or_else(|e| ::core::panic!("device tree: {e:?}"));

    let image = symbols::image();
    let kernel_image = Region {
        base: kernel_pa as u64,
        size: (image.end - image.start) as u64,
    };
    let dtb = Region {
        base: dtb_pa as u64,
        size: total as u64,
    };
    let mut taken: RegionList<{ bootinfo::BOOT_TAKEN }> = RegionList::new();
    let boot_regions = [Some(kernel_image), Some(dtb), info.initrd];
    for r in boot_regions
        .into_iter()
        .flatten()
        .chain(info.reserved.as_slice().iter().copied())
    {
        taken
            .push(r)
            .unwrap_or_else(|e| ::core::panic!("boot reservations: {e:?}"));
    }
    let usable = memmap::usable(info.memory.as_slice(), taken.as_slice())
        .unwrap_or_else(|e| ::core::panic!("memory map: {e:?}"));
    let boot = Boot {
        info,
        kernel_pa: kernel_pa as u64,
        kernel_image,
        dtb,
        usable,
    };
    BOOT.set(boot)
        .unwrap_or_else(|_| panic!("boot::collect runs once"))
}

/// Moves the boot seed, the value of `/chosen/rng-seed`, to `page`, a
/// page of memory: its u32 length in little endian (0 when the tree has no
/// seed), then up to `SEED_MAX` bytes of it; and clears the property in the
/// device tree, all of its bytes. The tree is in RAM, so only the kernel
/// can clear it after the one read (spec 13.3). O(length of the property):
/// the property lies in the tree, whose size the header bounds, and this
/// runs once, before init.
///
/// # Safety
///
/// `page` is aligned to 4 bytes, writable for `4 + SEED_MAX` bytes, and
/// nothing else uses it.
pub unsafe fn take_seed(boot: &Boot, page: *mut u8) {
    let Some(seed) = boot.info.seed else {
        return;
    };
    let at = (LINEAR_BASE + (boot.dtb.base + seed.base) as usize) as *mut u8;
    let n = (seed.size as usize).min(SEED_MAX);
    // SAFETY: `parse` took the range from the blob, which lies in the mapped
    // GiB, and it is RAM, so the linear map writes it; `page` is the
    // caller's.
    unsafe {
        page.cast::<u32>().write((n as u32).to_le());
        core::ptr::copy_nonoverlapping(at, page.add(4), n);
        #[cfg(not(feature = "break-seed-wipe"))]
        core::ptr::write_bytes(at, 0, seed.size as usize);
    }
}

/// Moves the identity seed, the value of `/chosen/stafeto,identity-seed`, to `page`, the page of
/// abi::INIT_IDENTITY (layout there), and clears the property in the device tree, all of its
/// bytes. When the tree has the seed the state is READY; when it has only the loader's failure code,
/// FAILED with the code; else the page stays zero (NONE). A tree that has both is the
/// loader's error: the seed goes and the failure code stays, FAILED is the safe reading.
/// O(IDENTITY_BYTES), once, before init. Returns the state of the page and whether the tree's
/// range reads zero afterwards.
///
/// # Safety
///
/// `page` is aligned to 4 bytes, writable for `INIT_IDENTITY_AT + INIT_IDENTITY_BYTES` bytes,
/// and nothing else uses it.
pub unsafe fn take_identity(boot: &Boot, page: *mut u8) -> (u32, bool) {
    let seed = boot.info.identity.map(|r| {
        let at = (LINEAR_BASE + (boot.dtb.base + r.base) as usize) as *mut u8;
        (at, r.size as usize)
    });
    // SAFETY: `parse` took the range from the blob, which lies in the mapped GiB, and it is
    // RAM, so the linear map writes it; `page` is the caller's.
    unsafe { take_identity_from(seed, boot.info.identity_failed, page) }
}

/// `take_identity` over the seed at `seed` (its address and size) and the loader's failure
/// code, so that a test can give it a tree of its own.
///
/// # Safety
///
/// As `take_identity`; `seed` is writable for its size.
pub unsafe fn take_identity_from(
    seed: Option<(*mut u8, usize)>,
    failed: Option<u32>,
    page: *mut u8,
) -> (u32, bool) {
    let mut state = abi::IDENTITY_NONE;
    let mut code = 0u32;
    if let Some((at, size)) = seed {
        let n = size.min(abi::INIT_IDENTITY_BYTES);
        // SAFETY: the caller's ranges.
        unsafe {
            core::ptr::copy_nonoverlapping(at, page.add(abi::INIT_IDENTITY_AT), n);
            #[cfg(not(feature = "break-identity-wipe"))]
            wipe(at, size);
        }
        state = abi::IDENTITY_READY;
    }
    if let Some(why) = failed {
        state = abi::IDENTITY_FAILED;
        code = why;
        // SAFETY: the room of the seed in the page is the caller's.
        unsafe { wipe(page.add(abi::INIT_IDENTITY_AT), abi::INIT_IDENTITY_BYTES) };
    }
    // SAFETY: the first eight bytes of the page are the caller's.
    unsafe {
        page.cast::<u32>().write(state.to_le());
        page.cast::<u32>().add(1).write(code.to_le());
    }
    // Whether the seed's range in the tree reads zero now: init's start says so on the console.
    // SAFETY: the caller's range.
    let clear =
        seed.is_none_or(|(at, size)| (0..size).all(|i| unsafe { at.add(i).read_volatile() } == 0));
    (state, clear)
}

/// Zeros `n` bytes at `at` with volatile stores, which the compiler keeps although nothing
/// reads the bytes after them.
///
/// # Safety
///
/// `at` is writable for `n` bytes.
unsafe fn wipe(at: *mut u8, n: usize) {
    for i in 0..n {
        // SAFETY: inside the range the caller owns.
        unsafe { at.add(i).write_volatile(0) };
    }
}

/// Init from the boot image (spec 3.3, 13.1), checked in full: where the
/// image lies (memmap::check_boot_image), its header and table, that it
/// is whole pages, which init maps as a memory object, then init's
/// program. The kernel reads the image through the linear map, so only
/// once its own tables map all RAM; the allocator never gets the image's
/// frames, so the bytes stay for good. A boot image that is missing,
/// damaged, cut short or not whole pages stops the boot here with a panic
/// that says what is wrong.
pub fn init_program(boot: &Boot) -> Program<'static> {
    let Some(r) = boot.info.initrd else {
        panic!("no boot image: QEMU takes it with -initrd, U-Boot's booti as its ramdisk");
    };
    memmap::check_boot_image(
        boot.info.memory.as_slice(),
        boot.info.no_map.as_slice(),
        r,
        boot.kernel_image,
        boot.dtb,
    )
    .unwrap_or_else(|e| ::core::panic!("boot image {:#x}..{:#x} {e}", r.base, r.end()));
    // SAFETY: the image lies in RAM the linear map covers, apart from the
    // kernel and the device tree, and the allocator never gets its frames,
    // so nothing writes to it.
    let bytes = unsafe {
        core::slice::from_raw_parts(
            (LINEAR_BASE + r.base as usize) as *const u8,
            r.size as usize,
        )
    };
    let image = BootImage::parse(bytes).unwrap_or_else(|e| ::core::panic!("boot image: {e}"));
    if !r.size.is_multiple_of(kcore::PAGE_SIZE) {
        panic!("boot image: not whole pages");
    }
    let init = image
        .init()
        .unwrap_or_else(|e| ::core::panic!("boot image: {e}"));
    Program::parse(init).unwrap_or_else(|e| ::core::panic!("boot image: init: {e}"))
}
