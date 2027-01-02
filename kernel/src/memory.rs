// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Memory objects (spec 4, 7.3, 7.7): pages whose frames the object owns,
//! taken and zeroed whole when it is made. The quota of the process that
//! makes it, its payer, pays at once for the pages and the nodes of their
//! list (kcore::pagelist), which make the object's own budget, and for
//! its place in the payer's pool of memory objects by the page (spec 7.5,
//! 7.8); the object holds the payer's shell, and its frames are charged
//! to its budget, which goes back to the payer whole with the place.
//! `create` makes an object with no frame, and `fill` takes up to
//! CREATE_PORTION frames a portion, so that mem_create goes in portions
//! with interrupts polled between them (spec 7.7): meanwhile the reference
//! `create` hands out, which the thread that makes the object holds
//! (thread::Long::Create), is its only one, and no handle names it. An
//! object lives while references to it are left: its handles, that one,
//! and each of its mappings (process::maps), which shows its frames to a
//! program and counts in object_info MEMORY. The last one queues it for
//! cleanup, whose portions give its frames back, up to
//! kcore::pagelist::FRAMES_PER_SECTION a portion, and then its place and its
//! budget. The object over the boot image (`create_boot`, spec 13.1) owns
//! no frame: it names the image's, which the frame allocator never gets,
//! has a budget of 0, and gives back only its place. So does a device
//! window (`create_window`, spec 9): an object over a physical range of
//! device registers, whole pages that touch no RAM and no device of the
//! kernel (kcore::window), which programs map as Device-nGnRE and never
//! execute (`attrs`, spec 7.4). A window over a page of the console's port
//! takes the port from the kernel from its making to its last portion of
//! cleanup (console::window_made, console::window_gone, spec 3.2). A
//! contiguous object (`create_contiguous`, abi::MEM_CONTIGUOUS) owns one
//! block of the frame allocator, which `create` takes whole and `fill`
//! zeroes and cleans out of the data cache a portion at a time, for a
//! device's DMA; an uncached one maps as Normal Non-cacheable everywhere
//! (abi::MEM_UNCACHED, spec 7.3, 7.4). Its cleanup gives the block back in
//! one portion. The kernel's linear map stays cacheable over the block, as
//! Linux leaves it for dma_alloc_coherent: after `fill` the kernel never
//! touches the block's frames, so prefetches through it can only bring in
//! clean lines of what `fill` cleaned [G6, G18].
//!
//! A lazy object (`create_lazy`, abi::MEM_LAZY, kernel decision lazy,
//! 2026-12-21) takes no frame when it is made but the nodes of its list,
//! which its payer pays for at once. A page takes its frame, and the payer's
//! quota pays for it (`place`), when a program touches it (the fault of
//! process::maps::lazy_fault) or `mem_commit` names it; the object's budget
//! grows by the price of the page first, so that its budget still equals
//! what the payer paid for it. A page's frame is taken, zeroed and linked
//! in one section under OBJ, one page at a time: at most 3 frames, the page
//! with the root and a leaf of its list when they are not there yet. The
//! frames stay until the object goes, in the portions of every other kind.

use crate::arch::cache;
use crate::cleanup::{self, Item};
use crate::mm::phys::{self, Frame, LinearMem};
use crate::object::{Live, Object, Refs};
use crate::process::{self, Process};
use abi::{Access, Error, MemoryInfo};
use core::ptr::NonNull;
use kboot::bootinfo::BootInfo;
use kcore::PAGE_SIZE;
use kcore::frames::PhysMem;
use kcore::lazylist::LazyList;
use kcore::must::Must;
use kcore::pagelist::{self, FRAMES_PER_SECTION, ListMemory, PageList};
use kcore::paging::Attrs;
use kcore::quota::Account;
use kcore::sync::SetOnce;
use kcore::window::{self, Forbidden};

/// Pages one portion of mem_create takes and zeroes, at most (spec 7.7): the
/// frames of one section under OBJ.
pub const CREATE_PORTION: usize = FRAMES_PER_SECTION;

/// Pages one portion of the making of a cleaned object takes, zeroes and
/// cleans (abi::MEM_CLEANED): every program may make such an object at any
/// time, and each page costs a `dc civac` of every line besides its zeros.
/// One page: beside three CPUs that write memory a portion of two pages ran
/// up to 41.4 us on the Raspberry Pi 5, past the 31 to 35 us of the longest
/// section under OBJ measured there (docs/non-preemptible-paths.md).
pub const CLEANED_PORTION: usize = if cfg!(feature = "break-cleaned-portion") {
    FRAMES_PER_SECTION
} else {
    1
};

/// A memory object (spec 7.3): pages whose frames it takes whole when it
/// is made and gives back in portions once nothing refers to it (spec
/// 7.7); its handles, its mappings, its handles in transit inside messages
/// and the long call that makes it keep it (spec 4).
pub struct Memory {
    /// Where its frames come from.
    backing: Backing,
    /// What its frames are charged to: its pages and the nodes of their
    /// list, which the payer's quota paid for at once (spec 7.5).
    budget: Account,
    /// Its handles, its mappings, its handles in transit inside messages,
    /// and the reference `create` hands out while the object is made: the
    /// references that keep it (object_info MEMORY x4).
    refs: Refs,
    /// Its mappings now (object_info MEMORY): only `retain_mapping` and
    /// `release_mapping` change it.
    mappings: u32,
    /// The touches of its pages that entered the kernel and took a descriptor
    /// (`note_fault`): the count a program that must run with none reads
    /// (object_info MEMORY_PRESENT x2).
    faults: u32,
    /// The process whose pool holds it and whose quota paid its budget; the
    /// object holds its shell until the place goes back.
    payer: NonNull<Process>,
    /// Its place in the cleanup queue once nothing refers to it.
    cleanup: Item,
}

/// Where the frames of a memory object come from.
enum Backing {
    /// Frames of its own, in a list that fills while the object is made
    /// and goes back in portions once nothing refers to it.
    Owned {
        list: PageList,
        /// Made with abi::MEM_CLEANED.
        cleaned: bool,
    },
    /// The `pages` frames from `base`, the boot image's, which stay for
    /// good (spec 13.1).
    Boot { base: u64, pages: usize },
    /// The `pages` pages of device registers from `base`: a device window
    /// (spec 9), which no frame allocator knows.
    /// With `write_combine` its pages are Normal Non-cacheable
    /// (abi::WINDOW_WRITE_COMBINE).
    Device {
        base: u64,
        pages: usize,
        write_combine: bool,
    },
    /// The block of 2^`order` frames from `base`, its own, of which the
    /// first `filled` pages are zeroed and out of the data cache; its
    /// mappings are Normal Non-cacheable when `uncached` (spec 7.3).
    Contiguous {
        base: u64,
        order: u8,
        uncached: bool,
        filled: usize,
    },
    /// Frames of its own that its pages take one at a time, in any order,
    /// once a program touches them or `mem_commit` names them (abi::MEM_LAZY).
    Lazy(LazyList),
}

// SAFETY: memory objects are reached under the kernel's rules (spec 8.1):
// the OBJ section guards their state, interrupts are masked inside the
// kernel.
unsafe impl Send for Memory {}

/// Memory objects whose places have not gone back.
static LIVE: Live = Live::new();

/// What device windows may not touch: the RAM and the kernel's devices of
/// the device tree, written once at boot (`forbid`).
static FORBIDDEN: SetOnce<Forbidden> = SetOnce::new();

/// The words of the nodes of a list, through the linear map.
struct Words;

// SAFETY: words go through the linear map, which covers all RAM, and the
// list touches only its own nodes.
unsafe impl PhysMem for Words {
    fn read(&self, pa: u64) -> u64 {
        // SAFETY: the list reads its own nodes.
        unsafe { LinearMem::new() }.read(pa)
    }

    fn write(&mut self, pa: u64, value: u64) {
        // SAFETY: the list writes its own nodes.
        unsafe { LinearMem::new() }.write(pa, value)
    }
}

/// The frames one step of a fill takes: `fill` takes them in a section
/// under OBJ, charged to the object's budget (phys::alloc), the step zeroes
/// them outside it, and the list takes them from here.
struct Taken {
    frames: [u64; FRAMES_PER_SECTION + 2],
    len: usize,
    next: usize,
}

impl Taken {
    /// The frames for the next step of `list`.
    fn for_step(list: &PageList, budget: &mut Account, portion: usize) -> Taken {
        let need = list.fill_needs(portion);
        let mut taken = Taken {
            frames: [0; FRAMES_PER_SECTION + 2],
            len: need,
            next: 0,
        };
        let _section = if need > 0 {
            Some(crate::obj::lock())
        } else {
            None
        };
        for slot in &mut taken.frames[..need] {
            let frame = phys::alloc(0, budget);
            *slot = frame
                .expect("the budget of a memory object covers its frames")
                .into_raw();
        }
        taken
    }
}

// SAFETY: `for_step` hands out distinct frames of order 0 from the
// allocator, which the step zeroes before the list sees them (`fill`); the
// list owns each from then on, and the fill gives none back.
unsafe impl ListMemory for Taken {
    fn alloc_frame(&mut self) -> u64 {
        assert!(
            self.next < self.len,
            "a step takes more frames than announced"
        );
        self.next += 1;
        self.frames[self.next - 1]
    }

    fn free_frame(&mut self, _: u64) {
        unreachable!("a fill gives no frame back");
    }
}

// SAFETY: as for `Words`.
unsafe impl PhysMem for Taken {
    fn read(&self, pa: u64) -> u64 {
        Words.read(pa)
    }

    fn write(&mut self, pa: u64, value: u64) {
        Words.write(pa, value)
    }
}

/// An object of `pages` pages, 1 to kcore::pagelist::MAX_PAGES, with no
/// frame yet, which `payer`, the process of the thread that makes it, pays
/// for (spec 7.3, 7.5): first a place in the payer's pool of memory
/// objects, whose page the payer's quota pays for when the pool grows,
/// then the budget, the pages and the nodes of their list, charged to the
/// payer's quota at once. NO_MEMORY when the quota falls short for
/// either, and nothing stays but a page of the pool. The object holds the
/// payer's shell; the caller gets the first reference.
pub fn create(payer: NonNull<Process>, pages: usize) -> Result<NonNull<Memory>, Error> {
    create_pages(payer, pages, false)
}

/// As `create`, with abi::MEM_CLEANED when `cleaned`: `fill` then cleans
/// and invalidates each page out of the data cache after it zeroed it.
pub fn create_pages(
    payer: NonNull<Process>,
    pages: usize,
    cleaned: bool,
) -> Result<NonNull<Memory>, Error> {
    let bytes = (pages + pagelist::nodes(pages)) as u64 * PAGE_SIZE;
    let memory = Memory {
        backing: Backing::Owned {
            list: PageList::new(pages),
            cleaned,
        },
        budget: Account::new(bytes),
        refs: Refs::one(),
        mappings: 0,
        faults: 0,
        payer,
        cleanup: Item::new(),
    };
    let m = process::paid_alloc(payer, memory)?;
    if let Err(e) = process::charge(payer, bytes) {
        // SAFETY: the object was just made, nothing else refers to it, and
        // its list holds no frame.
        unsafe { process::paid_free(payer, m) };
        return Err(e);
    }
    process::retain_shell(payer);
    LIVE.made();
    Ok(m)
}

/// A lazy object of `pages` pages, 1 to kcore::pagelist::MAX_PAGES, which
/// `payer`, the process of the thread that makes it, pays for as far as
/// the nodes of its list go (kcore::pagelist::nodes), at once, with its
/// place in the payer's pool of memory objects; the pages pay when they take
/// their frames (`place`, `commit_pages`). NO_MEMORY when the quota falls
/// short for either, and nothing stays but a page of the pool. The object
/// holds the payer's shell; the caller gets the first reference, and the
/// object is whole at once (`is_whole`).
pub fn create_lazy(payer: NonNull<Process>, pages: usize) -> Result<NonNull<Memory>, Error> {
    let bytes = pagelist::nodes(pages) as u64 * PAGE_SIZE;
    let memory = Memory {
        backing: Backing::Lazy(LazyList::new(pages)),
        budget: Account::new(bytes),
        refs: Refs::one(),
        mappings: 0,
        faults: 0,
        payer,
        cleanup: Item::new(),
    };
    let m = process::paid_alloc(payer, memory)?;
    if let Err(e) = process::charge(payer, bytes) {
        // SAFETY: the object was just made, nothing else refers to it, and
        // its list holds no frame.
        unsafe { process::paid_free(payer, m) };
        return Err(e);
    }
    process::retain_shell(payer);
    LIVE.made();
    Ok(m)
}

/// The pages `frames`, zeroed and in the list of a cleaned object, out of
/// the data cache to the point of coherency (spec 7.3): what a device
/// reads past the cache there from now on is zeros.
fn clean_new_pages(frames: &[u64]) {
    if cfg!(feature = "break-cleaned-no-call") {
        return;
    }
    crate::testpoint::cleaning_pages(frames);
    cache::clean_invalidate_frame_list(frames);
}

/// One portion of the making of `m` (spec 7.7): up to CREATE_PORTION of
/// its frames (CLEANED_PORTION for a cleaned object) from its budget,
/// zeroed, in the order of its pages, and the nodes they need; the pages of
/// a cleaned object then leave the data cache. True once every page has its frame. O(1).
pub fn fill(m: NonNull<Memory>) -> bool {
    // SAFETY: the caller holds the object's only reference
    // (thread::Long::Create); only the fields are borrowed.
    let (backing, budget) = unsafe { (&mut (*m.as_ptr()).backing, &mut (*m.as_ptr()).budget) };
    match backing {
        Backing::Owned { list, cleaned } => {
            let cleaned = *cleaned;
            let portion = if cleaned {
                CLEANED_PORTION
            } else {
                CREATE_PORTION
            };
            #[cfg(feature = "uc-portion-time")]
            let begun = crate::arch::timer::now();
            // The frames come in one section, the zeroing, the links of
            // the list and the cleaning go outside it.
            let mut taken = Taken::for_step(list, budget, portion);
            #[cfg(feature = "uc-portion-time")]
            let taken_at = crate::arch::timer::now();
            let early = cleaned && cfg!(feature = "break-cleaned-order");
            if early {
                clean_new_pages(&taken.frames[..taken.len]);
            }
            for &pa in &taken.frames[..taken.len] {
                // SAFETY: the frame was just handed out, and nothing else
                // reaches it.
                unsafe { phys::zero(pa, 0) };
            }
            let first = list.filled();
            let whole = list.fill(&mut taken, portion);
            if cleaned && !early {
                // The pages alone: the nodes of the list came from the same
                // frames and stay ordinary memory of the kernel.
                let mut new = [0; FRAMES_PER_SECTION];
                let count = list.filled() - first;
                list.frames(&Words, first, &mut new[..count]);
                clean_new_pages(&new[..count]);
            }
            #[cfg(feature = "uc-portion-time")]
            crate::uc_time::portion(cleaned, list.filled() - first, begun, taken_at);
            whole
        }
        Backing::Contiguous {
            base,
            order,
            filled,
            ..
        } => {
            let start = *filled;
            let end = (start + CREATE_PORTION).min(1 << *order);
            let pa = *base + start as u64 * PAGE_SIZE;
            for i in 0..(end - start) as u64 {
                // SAFETY: the frames are the object's, which nothing maps
                // until it is whole.
                unsafe { phys::zero(pa + i * PAGE_SIZE, 0) };
            }
            // Both kinds: a dirty zero line evicted after a device wrote the
            // frame would overwrite what it wrote [G18].
            cache::clean_invalidate_frames(pa, end - start);
            *filled = end;
            end == 1 << *order
        }
        Backing::Boot { .. } | Backing::Device { .. } | Backing::Lazy(_) => true,
    }
}

/// A whole object of `pages` pages that `payer` pays for, as `create` and
/// every portion of `fill` in a row make it: the frames of all its pages
/// are taken and zeroed before this returns, with interrupts masked, each
/// step in a section of its own (the caller holds none), so only the
/// kernel's loading of init at boot and the tests make one this way (spec
/// 13.3). INVALID_ARGS for 0 pages or more than
/// kcore::pagelist::MAX_PAGES, NO_MEMORY as for `create`. The caller gets
/// the only reference.
pub fn create_whole(payer: NonNull<Process>, pages: usize) -> Result<NonNull<Memory>, Error> {
    if !(1..=pagelist::MAX_PAGES).contains(&pages) {
        return Err(Error::InvalidArgs);
    }
    let m = {
        let _section = crate::obj::lock();
        create(payer, pages)?
    };
    while !fill(m) {}
    Ok(m)
}

/// The object over the boot image (spec 13.1, 13.3): the `pages` frames
/// from `base`, which the frame allocator never gets and which stay for
/// good. It takes a place in the pool of memory objects of `payer`, init,
/// whose quota pays for a page when the pool grows (NO_MEMORY when it
/// falls short); its budget is 0, and it holds the payer's shell. The
/// caller gets the first reference.
pub fn create_boot(
    payer: NonNull<Process>,
    base: u64,
    pages: usize,
) -> Result<NonNull<Memory>, Error> {
    create_over(payer, Backing::Boot { base, pages })
}

/// A contiguous object (spec 7.3, abi::MEM_CONTIGUOUS): one block of
/// 2^`order` frames, `order` up to kcore::frames::MAX_ORDER, aligned to its
/// size, whose mappings are Normal Non-cacheable when `uncached`; `payer`,
/// the process of the thread that makes it, pays for it. First a place in
/// the payer's pool of memory objects, then the budget, 2^`order` pages
/// with no node of a list, charged to the payer's quota at once
/// (NO_MEMORY), then the block, taken whole from the frame allocator and
/// charged to the budget (NO_MEMORY when no free block is big enough,
/// though its frames may be free apart; the charge goes back then, and
/// nothing stays but a page of the pool). Its frames are as the allocator
/// left them until `fill` zeroes them in portions. The object holds the
/// payer's shell; the caller gets the first reference. O(MAX_ORDER).
pub fn create_contiguous(
    payer: NonNull<Process>,
    order: u8,
    uncached: bool,
) -> Result<NonNull<Memory>, Error> {
    let bytes = PAGE_SIZE << order;
    let memory = Memory {
        backing: Backing::Contiguous {
            base: 0,
            order,
            uncached,
            filled: 0,
        },
        budget: Account::new(bytes),
        refs: Refs::one(),
        mappings: 0,
        faults: 0,
        payer,
        cleanup: Item::new(),
    };
    let m = process::paid_alloc(payer, memory)?;
    // SAFETY: the object was just made, and nothing else refers to it.
    let budget = unsafe { &mut (*m.as_ptr()).budget };
    let block = process::charge(payer, bytes)
        .and_then(|()| phys::alloc(order, budget).inspect_err(|_| process::refund(payer, bytes)));
    match block {
        Ok(frame) => {
            // SAFETY: as above; only the field is borrowed.
            if let Backing::Contiguous { base, .. } = unsafe { &mut (*m.as_ptr()).backing } {
                *base = frame.into_raw();
            }
        }
        Err(e) => {
            // SAFETY: as above; the object owns no frame.
            unsafe { process::paid_free(payer, m) };
            return Err(e);
        }
    }
    process::retain_shell(payer);
    LIVE.made();
    Ok(m)
}

/// The physical address of the block of `m`, a contiguous object the
/// caller holds (spec 7.3); None for any other object.
pub fn contiguous_base(m: NonNull<Memory>) -> Option<u64> {
    // SAFETY: the caller holds a reference to the object; only the field is
    // read.
    match unsafe { &(*m.as_ptr()).backing } {
        Backing::Contiguous { base, .. } => Some(*base),
        _ => None,
    }
}

/// What device windows may not touch on the machine `info` describes
/// (kcore::window::forbidden), once at boot, before init starts.
pub fn forbid(info: &BootInfo) {
    if FORBIDDEN.set(window::forbidden(info)).is_err() {
        panic!("memory::forbid runs once");
    }
}

/// INVALID_ARGS when the `pages` pages from `base`, a range
/// kcore::window::round_out gave, touch RAM or a device of the kernel
/// (spec 9): device_window_create checks its range against the objects
/// the kernel keeps. O(16): kcore::window::Forbidden.
pub fn check_window(base: u64, pages: u64) -> Result<(), Error> {
    let forbidden = FORBIDDEN.get().must("memory::forbid ran at boot");
    window::check(base, pages, forbidden.as_slice())
}

/// A device window (spec 9): an object over the `pages` pages of device
/// registers from `base`, a range `check_window` let through, which
/// `payer`, the process of the thread that makes it, pays a place in its
/// pool of memory objects for, as `create_boot` does (NO_MEMORY). Its
/// budget is 0, and it holds the payer's shell. One over a page of the
/// console's port takes the port from the kernel (console::window_made,
/// spec 3.2). The caller gets the first reference.
pub fn create_window(
    payer: NonNull<Process>,
    base: u64,
    pages: usize,
    write_combine: bool,
) -> Result<NonNull<Memory>, Error> {
    let m = create_over(
        payer,
        Backing::Device {
            base,
            pages,
            write_combine,
        },
    )?;
    crate::console::window_made(base, pages as u64);
    Ok(m)
}

/// An object over frames or registers it does not own, `backing`, with a
/// budget of 0, in the pool of `payer`, whose quota pays for a page when
/// the pool grows (NO_MEMORY when it falls short). It holds the payer's
/// shell; the caller gets the first reference.
fn create_over(payer: NonNull<Process>, backing: Backing) -> Result<NonNull<Memory>, Error> {
    let memory = Memory {
        backing,
        budget: Account::new(0),
        refs: Refs::one(),
        mappings: 0,
        faults: 0,
        payer,
        cleanup: Item::new(),
    };
    let m = process::paid_alloc(payer, memory)?;
    process::retain_shell(payer);
    LIVE.made();
    Ok(m)
}

/// The pages of `m`, which the caller holds: its size in pages (spec 7.3).
pub fn pages(m: NonNull<Memory>) -> usize {
    // SAFETY: the caller holds a reference to the object; only the field is
    // read.
    match unsafe { &(*m.as_ptr()).backing } {
        Backing::Owned { list, .. } => list.pages(),
        Backing::Lazy(list) => list.pages(),
        Backing::Boot { pages, .. } | Backing::Device { pages, .. } => *pages,
        Backing::Contiguous { order, .. } => 1 << *order,
    }
}

/// Whether `m`, which the caller holds, is a device window: its handle's
/// kind is abi::ObjectKind::DeviceWindow (spec 4).
pub fn is_window(m: NonNull<Memory>) -> bool {
    // SAFETY: the caller holds a reference to the object; only the field is
    // read.
    matches!(unsafe { &(*m.as_ptr()).backing }, Backing::Device { .. })
}

/// The first address of the device registers of `m`, when it is a device
/// window: the kind and the base from one look at the backing, with no list
/// walk. `m` is an object that a mapping names. The report of an SError asks
/// with no lock and no reference of its own (process::maps::windows): the
/// answer may then be stale.
pub fn window_base(m: NonNull<Memory>) -> Option<u64> {
    // SAFETY: the place of an object lies in a page of a pool, which the
    // linear map covers for good, so the read faults nowhere; only the field
    // is read. A caller with a reference reads what the object is. On the path
    // of the report another CPU may unmap and free the object meanwhile, and
    // the field may hold what stood there later.
    match unsafe { &(*m.as_ptr()).backing } {
        Backing::Device { base, .. } => Some(*base),
        _ => None,
    }
}

/// Whether `m`, which the caller holds, is over the boot image.
pub fn is_boot(m: NonNull<Memory>) -> bool {
    // SAFETY: the caller holds a reference to the object; only the field is
    // read.
    matches!(unsafe { &(*m.as_ptr()).backing }, Backing::Boot { .. })
}

/// Whether `m`, which the caller holds, is a lazy object (abi::MEM_LAZY).
pub fn is_lazy(m: NonNull<Memory>) -> bool {
    // SAFETY: the caller holds a reference to the object; only the field is
    // read.
    matches!(unsafe { &(*m.as_ptr()).backing }, Backing::Lazy(_))
}

/// The process that pays for `m`, which the caller holds: its quota pays
/// for the frames of the object, and a lazy object maps only into its
/// address space.
pub fn payer(m: NonNull<Memory>) -> NonNull<Process> {
    // SAFETY: the caller holds a reference to the object; only the field is
    // read.
    unsafe { (*m.as_ptr()).payer }
}

/// Whether `m`, which the caller holds, is a write-combined device window
/// (abi::WINDOW_WRITE_COMBINE).
pub fn is_write_combined(m: NonNull<Memory>) -> bool {
    // SAFETY: the caller holds a reference to the object; only the field is
    // read.
    let backing = unsafe { &(*m.as_ptr()).backing };
    matches!(
        backing,
        Backing::Device {
            write_combine: true,
            ..
        }
    )
}

/// Whether every page of `m`, which the caller holds, was zeroed and left
/// the data cache before a handle to it existed: an object made with
/// abi::MEM_CLEANED or a contiguous one. It says nothing of the
/// cacheability of the mappings.
pub fn is_cleaned(m: NonNull<Memory>) -> bool {
    // SAFETY: the caller holds a reference to the object; only the field is
    // read.
    let backing = unsafe { &(*m.as_ptr()).backing };
    matches!(
        backing,
        Backing::Owned { cleaned: true, .. } | Backing::Contiguous { .. }
    )
}

/// The attributes of the pages of `m`, which the caller holds, mapped with
/// `access` (spec 7.4): Device-nGnRE and never executable for a device
/// window (Normal Non-cacheable and never executable for a write-combined
/// one), Normal Non-cacheable for an uncached object, the attributes of
/// a program's pages otherwise. The object fixes the type, so no frame is
/// ever mapped with two cacheabilities at EL0 [G6, G18].
pub fn attrs(m: NonNull<Memory>, access: Access) -> Attrs {
    // SAFETY: the caller holds a reference to the object; only the field is
    // read.
    match unsafe { &(*m.as_ptr()).backing } {
        Backing::Device {
            write_combine: true,
            ..
        } if !cfg!(feature = "break-window-wc-ignored") => Attrs::user_device_wc(access),
        Backing::Device { .. } => Attrs::user_device(access),
        Backing::Contiguous { uncached: true, .. } => Attrs::user_uncached(access),
        _ => Attrs::user(access),
    }
}

/// Whether the pages of `m`, which the caller holds, are RAM that programs
/// reach through the cache: no device window and no uncached block. The
/// debugger reads and writes such pages alone, and shows copies from them.
pub fn is_plain(m: NonNull<Memory>) -> bool {
    // SAFETY: the caller holds a reference to the object; only the field is
    // read.
    !matches!(
        unsafe { &(*m.as_ptr()).backing },
        Backing::Device { .. } | Backing::Contiguous { uncached: true, .. }
    )
}

/// The frame of page `i` of `m`, a whole object that the caller holds
/// (spec 7.4): mem_map shows it at a page of a program. At most two reads
/// of the nodes of its list, through the linear map.
pub fn frame(m: NonNull<Memory>, i: usize) -> u64 {
    // SAFETY: the caller holds a reference to the object; only the field
    // is read.
    let backing = unsafe { &(*m.as_ptr()).backing };
    match backing {
        Backing::Owned { list, .. } => {
            // SAFETY: the list reads only its own nodes, which the linear
            // map covers.
            let mem = unsafe { LinearMem::new() };
            list.frame(&mem, i)
        }
        Backing::Lazy(list) => {
            // SAFETY: as above.
            let mem = unsafe { LinearMem::new() };
            list.frame(&mem, i)
        }
        Backing::Boot { base, .. }
        | Backing::Device { base, .. }
        | Backing::Contiguous { base, .. } => base + i as u64 * PAGE_SIZE,
    }
}

/// The frames of pages `first` to `first + out.len() - 1` of `m`, a whole
/// object that the caller holds, as `frame` gives each (spec 7.4); a leaf of
/// the list is read once for the run.
pub fn frames(m: NonNull<Memory>, first: usize, out: &mut [u64]) {
    // SAFETY: the caller holds a reference to the object; only the field
    // is read.
    let backing = unsafe { &(*m.as_ptr()).backing };
    match backing {
        Backing::Owned { list, .. } => {
            // SAFETY: the list reads only its own nodes, which the linear
            // map covers.
            let mem = unsafe { LinearMem::new() };
            list.frames(&mem, first, out);
        }
        Backing::Lazy(list) => {
            // SAFETY: as above.
            let mem = unsafe { LinearMem::new() };
            for (k, slot) in out.iter_mut().enumerate() {
                *slot = list.frame(&mem, first + k);
            }
        }
        Backing::Boot { base, .. }
        | Backing::Device { base, .. }
        | Backing::Contiguous { base, .. } => {
            for (k, slot) in out.iter_mut().enumerate() {
                *slot = base + (first + k) as u64 * PAGE_SIZE;
            }
        }
    }
}

/// object_info MEMORY of `m`, which the caller holds (spec 11): its size in
/// bytes, the pages whose frames it owns, every page once it is whole and
/// none over the boot image or of a device window, its mappings, and every
/// reference that keeps it: handles, mappings, handles in transit and long
/// calls.
pub fn info(m: NonNull<Memory>) -> MemoryInfo {
    // SAFETY: the caller holds a reference to the object; only the fields
    // are read.
    let (backing, mappings, refs) = unsafe {
        (
            &(*m.as_ptr()).backing,
            (*m.as_ptr()).mappings,
            (*m.as_ptr()).refs.get(),
        )
    };
    let owned = match backing {
        Backing::Owned { list, .. } => list.filled(),
        Backing::Lazy(list) => list.present(),
        Backing::Contiguous { filled, .. } => *filled,
        Backing::Boot { .. } | Backing::Device { .. } => 0,
    };
    MemoryInfo {
        size: pages(m) as u64 * PAGE_SIZE,
        pages: owned as u64,
        mappings: mappings.into(),
        refs: refs.into(),
    }
}

/// The count of references to `m`, through the raw pointer.
///
/// # Safety
/// `m` is alive, and nothing else borrows the count.
#[must_use]
unsafe fn refs<'a>(m: NonNull<Memory>) -> &'a mut Refs {
    // SAFETY: the caller's promise; only the field is borrowed.
    unsafe { &mut (*m.as_ptr()).refs }
}

/// Adds a reference to `m`: a new handle (spec 4).
pub fn retain(m: NonNull<Memory>) {
    // SAFETY: the caller holds a reference to the object; only the count is
    // touched.
    unsafe { refs(m) }.retain();
}

/// Adds the reference of a new mapping of `m` (process::maps), which the
/// caller holds: the object lives while it is mapped anywhere, and
/// object_info MEMORY counts its mappings (spec 4, 11).
pub fn retain_mapping(m: NonNull<Memory>) {
    retain(m);
    // SAFETY: the caller holds a reference to the object; only the field is
    // touched.
    unsafe { (*m.as_ptr()).mappings += 1 };
}

/// Drops the reference of a mapping of `m` that went, as `release` does.
///
/// # Safety
/// As for `release`: the mapping held the reference.
pub unsafe fn release_mapping(m: NonNull<Memory>, cause: u8) {
    // SAFETY: the mapping's reference keeps the object alive until the
    // release; only the field is touched.
    unsafe {
        (*m.as_ptr()).mappings -= 1;
        release(m, cause);
    }
}

/// Drops a reference to `m`; the last one queues the object for cleanup at
/// `cause` (spec 7.7). O(1).
///
/// # Safety
/// The reference is the caller's, and the caller does not use it
/// afterwards.
pub unsafe fn release(m: NonNull<Memory>, cause: u8) {
    // SAFETY: the caller's reference keeps the object alive until here; the
    // pool keeps it in place until its portions.
    unsafe {
        if refs(m).release() {
            let item = NonNull::new_unchecked(&raw mut (*m.as_ptr()).cleanup);
            cleanup::enqueue(item, Object::Memory(m), cause);
        }
    }
}

/// A portion of an object nobody refers to (cleanup::portion), at `level`
/// (spec 7.7): up to kcore::pagelist::FRAMES_PER_SECTION of its frames,
/// pages and then nodes, go back to the frame allocator, each refunded to
/// its budget, and with frames left the object goes back to the head of
/// `level`. Once none is left, at once over the boot image and for a
/// device window, whose frames stay, its place goes back to the payer's
/// pool, its budget to the payer's quota, and its reference to the
/// payer's shell goes, which may queue the shell at `level`; a window
/// over a page of the console's port gives the port back then, with no
/// handle and no mapping of it left (console::window_gone, spec 3.2).
/// The addresses of the frames are collected before the section, which
/// takes OBJ once: it gives them back and, with the last, ends the object.
/// O(1): at most FRAMES_PER_SECTION frames.
///
/// # Safety
/// Nothing refers to the object, and it is in no queue.
pub unsafe fn clean(m: NonNull<Memory>, level: u8) {
    let p = m.as_ptr();
    // SAFETY: the caller's promise; only the fields are borrowed.
    let (backing, budget) = unsafe { (&mut (*p).backing, &mut (*p).budget) };
    let mut batch = [0; FRAMES_PER_SECTION];
    let mut collected = 0;
    let done = match backing {
        Backing::Owned { list, .. } => {
            collected = list.release_collect(&Words, &mut batch);
            list.released()
        }
        Backing::Lazy(list) => {
            collected = list.release_collect(&Words, &mut batch);
            list.released()
        }
        Backing::Boot { .. } | Backing::Contiguous { .. } => true,
        Backing::Device { base, pages, .. } => {
            crate::console::window_gone(*base, *pages as u64);
            true
        }
    };
    let _section = crate::obj::lock();
    // SAFETY: the list collected frames of order 0 that are the object's,
    // and nothing maps them any more (nothing refers to the object).
    unsafe { phys::free_singles(&batch[..collected], budget) };
    if let Backing::Contiguous { base, order, .. } = backing {
        // SAFETY: nothing maps the block any more and its TLB entries went
        // with its mappings; it is the object's. No cache maintenance: the
        // next holder zeroes it through the cache.
        unsafe { phys::free(Frame::from_raw(*base, *order), budget) };
    }
    if !done {
        // SAFETY: the object stays alive and in place until its next
        // portion.
        unsafe {
            let item = NonNull::new_unchecked(&raw mut (*p).cleanup);
            cleanup::requeue(item, Object::Memory(m), level);
        }
        return;
    }
    // SAFETY: as above; only the fields are read.
    let (payer, paid) = unsafe { ((*p).payer, (*p).budget) };
    assert!(
        paid.used() == 0,
        "a memory object goes with frames charged to it"
    );
    // SAFETY: nothing uses the object afterwards; the payer's pool is
    // there, since the object holds the payer's shell.
    unsafe {
        process::paid_free(payer, m);
        LIVE.gone(m);
    }
    process::refund(payer, paid.limit());
    // SAFETY: the object's reference to its payer's shell goes with it.
    unsafe { process::release_shell(payer, level) };
}

/// The frame of page `i` of the lazy object `m`, which the caller holds, in
/// a section: 0 when the page has none.
pub fn lazy_frame(m: NonNull<Memory>, i: usize) -> u64 {
    crate::obj::assert_held();
    // SAFETY: the caller holds a reference to the object and a section;
    // only the field is read.
    match unsafe { &(*m.as_ptr()).backing } {
        Backing::Lazy(list) => {
            // SAFETY: the list reads only its own nodes, which the linear
            // map covers.
            let mem = unsafe { LinearMem::new() };
            list.frame(&mem, i)
        }
        _ => unreachable!("a lazy page of an object that is not lazy"),
    }
}

/// Gives page `i` of the lazy object `m`, which the caller holds, a frame
/// it has none yet, in a section under OBJ, and returns it: the page, and
/// the root and a leaf of the list when they are not there, are taken
/// (at most 3 frames, `phys::alloc` charged to the object's budget) and
/// zeroed, and the list links them. The caller has charged the page's price
/// to the payer's quota, and the budget grows by it first, so that the
/// frames find their charge. Constant: at most 3 frames, 2 reads of the
/// list and 3 writes.
pub fn place(m: NonNull<Memory>, i: usize) -> u64 {
    crate::obj::assert_held();
    let p = m.as_ptr();
    // SAFETY: the caller holds the object and a section; only the fields
    // are borrowed.
    let (backing, budget) = unsafe { (&mut (*p).backing, &mut (*p).budget) };
    let Backing::Lazy(list) = backing else {
        unreachable!("a lazy page of an object that is not lazy");
    };
    // SAFETY: the list reads only its own nodes, which the linear map covers.
    let need = list.needs(&unsafe { LinearMem::new() }, i);
    assert!(need > 0, "a page that has its frame is placed");
    budget.grow(PAGE_SIZE);
    let mut taken = Taken {
        frames: [0; FRAMES_PER_SECTION + 2],
        len: need,
        next: 0,
    };
    for slot in &mut taken.frames[..need] {
        let frame = phys::alloc(0, budget);
        *slot = frame
            .expect("the budget of a memory object covers its frames")
            .into_raw();
        // The break leaves the bytes of a page that needs no node of the list.
        if need > 1 || !cfg!(feature = "break-lazy-no-zero") {
            // SAFETY: the frame was just handed out, and nothing else reaches it.
            unsafe { phys::zero(*slot, 0) };
        }
    }
    let frame = list.place(&mut taken, i);
    // The zeros are stores to a frame that a descriptor is about to show. The
    // descriptor is written by the caller's next stores (`lazy_fault`,
    // `map_placed`), and a thread of the process on another CPU may reach the
    // page through it with no fault, before any lock release between the two
    // orders them. `dmb ishst` keeps the zeroing of the frame (`dc zva` and the
    // stores of `phys::zero`) ahead of the descriptor for every observer, so
    // that a walker that sees the descriptor sees zeros and no bytes of the
    // frame's last owner.
    // SAFETY: a barrier; it touches no memory.
    unsafe { core::arch::asm!("dmb ishst", options(nostack, preserves_flags)) };
    frame
}

/// Counts a touch of a page of `m`, which the caller holds in a section, that
/// entered the kernel and gave the page a descriptor.
pub fn note_fault(m: NonNull<Memory>) {
    crate::obj::assert_held();
    // SAFETY: the caller holds the object and a section; only the field is
    // changed.
    unsafe { (*m.as_ptr()).faults = (*m.as_ptr()).faults.wrapping_add(1) };
}

/// The touches of `m`'s pages that entered the kernel (`note_fault`).
pub fn faults(m: NonNull<Memory>) -> u32 {
    // SAFETY: the caller holds a reference to the object; only the field is
    // read.
    unsafe { (*m.as_ptr()).faults }
}

/// The portion of `mem_commit` of the lazy object `m`, which the caller
/// holds: from page `*next`, scanning at most COMMIT_SCAN pages, takes the
/// frame of the first page that has none (`place`) and stops after it; a
/// page that has its frame counts in `*skipped`, whose price the call
/// charged and gives back. `*next` moves past the pages looked at. In a
/// section under OBJ; constant: COMMIT_SCAN looks and one `place`.
pub fn commit_step(
    m: NonNull<Memory>,
    next: &mut u32,
    end: u32,
    skipped: &mut u32,
) -> Option<(usize, u64)> {
    crate::obj::assert_held();
    let mut looked = 0;
    while *next < end && looked < COMMIT_SCAN {
        let i = *next as usize;
        *next += 1;
        looked += 1;
        if lazy_frame(m, i) != 0 {
            *skipped += 1;
        } else {
            return Some((i, place(m, i)));
        }
    }
    None
}

/// Pages one portion of `mem_commit` looks at, at most.
pub const COMMIT_SCAN: u32 = 8;

/// object_info MEMORY_PRESENT of the lazy object `m`, which the caller
/// holds (abi::INFO_MEMORY_PRESENT): the pages `first` to `first + n - 1`
/// that have a frame as bits into `out`, and how many have one.
pub fn present_bits(m: NonNull<Memory>, first: usize, n: usize, out: &mut [u64]) -> usize {
    crate::obj::assert_held();
    // SAFETY: the caller holds a reference to the object; only the field is
    // read.
    match unsafe { &(*m.as_ptr()).backing } {
        Backing::Lazy(list) => {
            // SAFETY: the list reads only its own nodes, which the linear
            // map covers.
            let mem = unsafe { LinearMem::new() };
            list.present_bits(&mem, first, n, out)
        }
        _ => unreachable!("the present pages of an object that is not lazy"),
    }
}

/// Whether `m`, which the caller holds, has every frame it will have: the
/// making of it is over (`fill`). Always for an object over the boot image
/// or a device window.
pub fn is_whole(m: NonNull<Memory>) -> bool {
    // SAFETY: the caller holds a reference to the object; only the field is
    // read.
    match unsafe { &(*m.as_ptr()).backing } {
        Backing::Owned { list, .. } => list.filled() == list.pages(),
        Backing::Contiguous { order, filled, .. } => *filled == 1 << *order,
        Backing::Boot { .. } | Backing::Device { .. } | Backing::Lazy(_) => true,
    }
}

// The poison of an object that went (Live::gone) reaches its count.
const _: () = ::core::assert!(core::mem::offset_of!(Memory, refs) >= 8);

#[cfg(feature = "ktest")]
pub use test_access::{filled, in_use};

/// What the kernel tests read here (crate::ktest).
#[cfg(feature = "ktest")]
mod test_access {
    use super::*;

    /// Memory objects whose places have not gone back.
    pub fn in_use() -> usize {
        LIVE.count()
    }

    /// The pages of `m`, which the test knows alive, that have their frames.
    pub fn filled(m: NonNull<Memory>) -> usize {
        info(m).pages as usize
    }
}
