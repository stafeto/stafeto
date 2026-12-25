// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Physical memory: the frame allocator and the linear-map access it uses,
//! and the blocks of frames a holder owns (`Frame`), which the quota of a
//! process pays for (`alloc_zeroed`, `free`). At first only RAM in the GiBs
//! head.S mapped is usable; the rest joins once the kernel page tables map
//! all RAM.

use crate::boot::Boot;
use crate::obj::Guarded;
use abi::Error;
use core::ops::Range;
use kboot::bootinfo::{Region, RegionList};
use kboot::memmap;
use kcore::PAGE_SIZE;
use kcore::frames::{FrameAllocator, PhysMem};
use kcore::layout::{GIB, LINEAR_BASE};
use kcore::must::Must;
use kcore::quota::Account;

/// Physical memory through the linear map. `read` and `write` take any
/// physical address, so only code that owns the memory it names may make one.
pub struct LinearMem(());

impl LinearMem {
    /// # Safety
    /// Every address later passed to `read` or `write` is RAM the caller
    /// owns: free frames for the allocator, tables of a tree it builds, or
    /// frames it has just taken.
    pub const unsafe fn new() -> LinearMem {
        LinearMem(())
    }
}

// SAFETY: the linear map holds all RAM as normal memory, so a word written
// at `LINEAR_BASE + pa` reads back there. The allocator is given only RAM
// that nothing else uses.
unsafe impl PhysMem for LinearMem {
    fn read(&self, pa: u64) -> u64 {
        // SAFETY: callers touch only RAM that the linear map covers.
        unsafe { ((LINEAR_BASE + pa as usize) as *const u64).read() }
    }

    fn write(&mut self, pa: u64, value: u64) {
        // SAFETY: as in `read`.
        unsafe { ((LINEAR_BASE + pa as usize) as *mut u64).write(value) }
    }
}

pub type Frames = FrameAllocator<'static, LinearMem>;

/// A block of 2^order frames that its holder owns: a message buffer, or a
/// page of a memory object, whose list keeps the address `into_raw` gave
/// until `from_raw` makes it a block again (spec 6.2, 7.3, 7.8). The
/// kernel reaches it through the linear map only, never through the tables
/// of a program, and through raw pointers only: a program may write the
/// block through its own mapping. Neither Copy nor Clone: `free` takes it
/// back, and a block dropped otherwise stops the kernel.
pub struct Frame {
    pa: u64,
    order: u8,
}

/// Physical address `pa` in the linear map.
pub fn linear(pa: u64) -> *mut u8 {
    (LINEAR_BASE + pa as usize) as *mut u8
}

impl Frame {
    /// The block at `pa` of 2^`order` frames.
    ///
    /// # Safety
    /// The allocator handed the block out, and nothing else owns it: the
    /// caller took it back from `into_raw` with its order.
    pub unsafe fn from_raw(pa: u64, order: u8) -> Frame {
        Frame { pa, order }
    }

    /// The block as its physical address, for a holder that keeps its
    /// frames by their addresses (the list of pages of a memory object,
    /// kcore::pagelist): the holder owns the block from then on, and
    /// `from_raw` makes it a block again for `free`.
    pub fn into_raw(self) -> u64 {
        let pa = self.pa;
        core::mem::forget(self);
        pa
    }

    /// The physical address of the block.
    pub fn pa(&self) -> u64 {
        self.pa
    }

    /// The block's first byte in the linear map.
    fn base(&self) -> *mut u8 {
        (LINEAR_BASE + self.pa as usize) as *mut u8
    }

    /// The size of the block in bytes.
    fn len(&self) -> usize {
        (PAGE_SIZE as usize) << self.order
    }

    /// The word at byte `offset` of the block (spec 6.2): the value of a
    /// handle a message carries. Panics for an offset that is not a
    /// multiple of 8 or lies past the block.
    pub fn word(&self, offset: usize) -> u64 {
        assert!(
            offset.is_multiple_of(8) && offset < self.len(),
            "a word past a block of frames"
        );
        // SAFETY: the block is RAM the linear map covers, its holder owns
        // it (`from_raw`), and the aligned word lies in it.
        unsafe { self.base().add(offset).cast::<u64>().read() }
    }

    /// Writes `value` into the word at byte `offset` of the block (spec
    /// 6.2): the value or the info word of a handle that came. Panics as
    /// `word` does.
    pub fn set_word(&mut self, offset: usize, value: u64) {
        assert!(
            offset.is_multiple_of(8) && offset < self.len(),
            "a word past a block of frames"
        );
        // SAFETY: as in `word`.
        unsafe { self.base().add(offset).cast::<u64>().write(value) }
    }

    /// Writes `words` into the block from byte `offset` on (spec 6.2, 11):
    /// the records object_info LOG takes. Panics for a range past the
    /// block or an offset that is no word's.
    pub fn write_words(&mut self, offset: usize, words: &[u64]) {
        let end = offset.checked_add(8 * words.len());
        assert!(
            offset.is_multiple_of(8) && end.is_some_and(|end| end <= self.len()),
            "words past a block of frames"
        );
        // SAFETY: as in `word`; the aligned range lies in the block.
        unsafe {
            core::ptr::copy_nonoverlapping(
                words.as_ptr(),
                self.base().add(offset).cast::<u64>(),
                words.len(),
            )
        }
    }

    /// Copies the bytes `range` of `src` to the same offsets of this block
    /// (spec 6.2): a part of a message from its sender's buffer. Panics for
    /// a range past either block.
    pub fn copy_from(&mut self, src: &Frame, range: Range<usize>) {
        assert!(
            range.start <= range.end && range.end <= self.len().min(src.len()),
            "a copy past a block of frames"
        );
        // SAFETY: both blocks are RAM the linear map covers, their holders
        // own them (`from_raw`), and the range lies in both; two blocks
        // never overlap, since each has one holder.
        unsafe {
            core::ptr::copy_nonoverlapping(
                src.base().add(range.start),
                self.base().add(range.start),
                range.len(),
            )
        };
    }
}

impl Drop for Frame {
    /// A block goes back only through `free`: one dropped otherwise would
    /// leave the allocator and its payer's quota short (spec 7.8).
    fn drop(&mut self) {
        panic!("a frame dropped without phys::free");
    }
}

/// A block of 2^`order` zeroed frames charged to `quota` (spec 7.5, 7.8),
/// which the caller gives back with `free`. NO_MEMORY as for `alloc`.
/// Kept a symbol of its own: xtask checks in its code that zeroing calls
/// no `memset` (xtask/src/disasm.rs).
#[inline(never)]
pub fn alloc_zeroed(order: u8, quota: &mut Account) -> Result<Frame, Error> {
    let frame = alloc(order, quota)?;
    // SAFETY: the block was just handed out; no program sees it before it
    // is zeroed.
    unsafe { zero(frame.pa, order) };
    Ok(frame)
}

/// A block of 2^`order` frames charged to `quota`, as they are (spec 7.5,
/// 7.8): the caller zeroes them before a program may see them, as a
/// contiguous memory object does in portions (memory::fill), and gives the
/// block back with `free`. NO_MEMORY when the quota falls short, or, for a
/// block of more frames than one, when no free block is big enough; the
/// charge goes back then. A single frame whose charge passed always finds
/// one (spec 7.8). O(MAX_ORDER).
pub fn alloc(order: u8, quota: &mut Account) -> Result<Frame, Error> {
    let size = PAGE_SIZE << order;
    quota.charge(size)?;
    let Some(pa) = FRAMES
        .lock()
        .as_mut()
        .unwrap_or_else(|| kcore::fail_here!("frame allocator"))
        .alloc(order)
    else {
        // A block may miss while its frames are free apart; a single frame
        // may not.
        assert!(order > 0, "a charge that passed found no frame (spec 7.8)");
        quota.refund(size);
        return Err(Error::NoMemory);
    };
    // SAFETY: the allocator just handed the block out.
    Ok(unsafe { Frame::from_raw(pa, order) })
}

/// Zeroes the block of 2^`order` frames at `pa` through the linear map,
/// the one place that zeroes frames for the kernel (spec 7.3, 7.4). With
/// the MMU and the data cache on, `dc zva` zeroes a block of the size
/// DCZID_EL0 names (64 bytes on the machines we run on) in one instruction;
/// without them, or where DZP forbids it, a loop of word stores does,
/// which the compiler makes a loop of `stp` pairs: the call of `memset`
/// that `write_bytes` becomes costs three times as many instructions for a
/// frame ([G12]: `dc zva` on memory that is not Normal and cacheable
/// faults).
///
/// # Safety
/// The block is RAM the caller owns, and nothing else reaches it meanwhile.
pub unsafe fn zero(pa: u64, order: u8) {
    let start = LINEAR_BASE + pa as usize;
    // SAFETY: the caller's promise; the linear map covers all RAM.
    unsafe { zero_range(start, start + (PAGE_SIZE << order) as usize) };
}

/// Zeroes the words of `start..end`, the way `zero` does: `dc zva` where
/// the range holds whole turns of the loop (eight blocks when a block is at
/// most 512 bytes), word stores otherwise.
///
/// # Safety
/// The range is RAM the caller owns, `start` and `end` are word aligned,
/// and nothing else reaches it meanwhile.
pub unsafe fn zero_range(start: usize, end: usize) {
    #[cfg(target_os = "none")]
    if let Some(block) = zva_block() {
        let unit = if block <= 512 { 8 * block } else { block };
        if start.is_multiple_of(unit) && end.is_multiple_of(unit) {
            // SAFETY: the caller's promise, and both ends are multiples of
            // what `zero_by_blocks` needs.
            unsafe { zero_by_blocks(start, end, block) };
            return;
        }
    }
    for word in (start..end).step_by(8) {
        // SAFETY: the caller's promise.
        unsafe { (word as *mut u64).write(0) };
    }
}

/// The size in bytes of the block `dc zva` zeroes, when this CPU may use it
/// here: DCZID_EL0.DZP clear, and SCTLR_EL1.M and C set (the linear map is
/// Normal write-back memory then).
#[cfg(target_os = "none")]
#[inline(always)]
fn zva_block() -> Option<usize> {
    const DZP: u64 = 1 << 4;
    const MC: u64 = 0b101;
    let dczid: u64;
    let sctlr: u64;
    // SAFETY: reads of two system registers, with no side effects.
    unsafe {
        core::arch::asm!(
            "mrs {d}, dczid_el0",
            "mrs {s}, sctlr_el1",
            d = out(reg) dczid,
            s = out(reg) sctlr,
            options(nomem, nostack, preserves_flags),
        );
    }
    (dczid & DZP == 0 && sctlr & MC == MC).then(|| 4usize << (dczid & 0xf))
}

/// Zeroes `start..end` with `dc zva` of `block` bytes: eight to a turn of
/// the loop when a page holds as many blocks, one otherwise.
///
/// # Safety
/// As for `zero`; `start` and `end` are multiples of `block`, and
/// `end - start` of eight blocks when `block` is at most 512.
#[cfg(target_os = "none")]
#[inline(always)]
unsafe fn zero_by_blocks(start: usize, end: usize, block: usize) {
    // SAFETY: the stores of `dc zva` stay inside the blocks of the range,
    // which the caller owns.
    unsafe {
        if block <= 512 {
            core::arch::asm!(
                "2:",
                "dc zva, {p}",
                "add {p}, {p}, {b}",
                "dc zva, {p}",
                "add {p}, {p}, {b}",
                "dc zva, {p}",
                "add {p}, {p}, {b}",
                "dc zva, {p}",
                "add {p}, {p}, {b}",
                "dc zva, {p}",
                "add {p}, {p}, {b}",
                "dc zva, {p}",
                "add {p}, {p}, {b}",
                "dc zva, {p}",
                "add {p}, {p}, {b}",
                "dc zva, {p}",
                "add {p}, {p}, {b}",
                "cmp {p}, {e}",
                "b.lo 2b",
                p = inout(reg) start => _,
                b = in(reg) block,
                e = in(reg) end,
                options(nostack),
            );
        } else {
            core::arch::asm!(
                "2:",
                "dc zva, {p}",
                "add {p}, {p}, {b}",
                "cmp {p}, {e}",
                "b.lo 2b",
                p = inout(reg) start => _,
                b = in(reg) block,
                e = in(reg) end,
                options(nostack),
            );
        }
    }
}

/// Gives `frame` back to the allocator and refunds it to `quota`, which
/// paid for it (`alloc_zeroed`, spec 7.5, 7.8).
///
/// # Safety
/// No table of a program maps the frame any more, and the TLB entries of
/// such a mapping went: the allocator may hand the frame to another holder
/// at once.
pub unsafe fn free(frame: Frame, quota: &mut Account) {
    FRAMES
        .lock()
        .as_mut()
        .unwrap_or_else(|| kcore::fail_here!("frame allocator"))
        .free(frame.pa, frame.order);
    quota.refund(PAGE_SIZE << frame.order);
    core::mem::forget(frame);
}

/// Gives the single frames at `pas` back to the allocator and refunds each
/// to `quota`, which paid for them (`alloc_zeroed`, spec 7.5, 7.8), in the
/// caller's section: a step of a list of frames goes back this way, up to
/// kcore::pagelist::FRAMES_PER_SECTION in one section.
///
/// # Safety
/// As for `free`, for each frame; each is of order 0 and the caller's.
pub unsafe fn free_singles(pas: &[u64], quota: &mut Account) {
    let mut guard = FRAMES.lock();
    let frames = guard
        .as_mut()
        .unwrap_or_else(|| kcore::fail_here!("frame allocator"));
    for &pa in pas {
        frames.free(pa, 0);
        quota.refund(PAGE_SIZE);
    }
}

/// The frames of memory, which `OBJ` guards (obj.rs).
pub static FRAMES: Guarded<Option<Frames>> = Guarded::new(None);

/// The allocator's metadata, which `init` carves out of usable RAM.
static METADATA: Guarded<Region> = Guarded::new(Region { base: 0, size: 0 });

/// Starts the allocator with the usable RAM that is mapped now; returns the
/// rest, which becomes reachable with the kernel page tables.
pub fn init(boot: &Boot) -> RegionList<{ kboot::bootinfo::USABLE_REGIONS }> {
    let memory = boot.info.memory.as_slice();
    let span_base = memory.iter().map(|r| r.base).min().must("no memory") / PAGE_SIZE * PAGE_SIZE;
    let span_end = memory.iter().map(|r| r.end()).max().must("no memory");
    let meta_len = Frames::meta_bytes(span_end - span_base);
    let meta_size = (meta_len as u64).div_ceil(PAGE_SIZE) * PAGE_SIZE;

    let gib = |pa: u64| Region {
        base: pa / GIB * GIB,
        size: GIB,
    };
    let both = [gib(boot.kernel_pa), gib(boot.dtb.base)];
    let mapped: &[Region] = if both[0] == both[1] {
        &both[..1]
    } else {
        &both
    };

    let mut now: RegionList<64> = RegionList::new();
    for r in boot.usable.as_slice() {
        for w in mapped {
            if let Some(c) = memmap::clip(*r, *w) {
                now.push(c).expect("too many usable regions");
            }
        }
    }
    let host = now
        .as_slice()
        .iter()
        .position(|r| r.size >= meta_size)
        .must("no room for frame allocator metadata");
    let meta_pa = now.as_slice()[host].base;
    *METADATA.lock() = Region {
        base: meta_pa,
        size: meta_size,
    };
    // SAFETY: these pages are usable RAM in a mapped GiB, and nothing else uses them.
    let meta = unsafe {
        core::slice::from_raw_parts_mut((LINEAR_BASE + meta_pa as usize) as *mut u8, meta_len)
    };
    // SAFETY: the allocator touches only the RAM given to it below, which
    // nothing else uses.
    let mut frames = Frames::new(unsafe { LinearMem::new() }, span_base, meta);
    for (i, r) in now.as_slice().iter().enumerate() {
        let base = if i == host {
            r.base + meta_size
        } else {
            r.base
        };
        frames.add_region(base, r.end());
    }
    *FRAMES.lock() = Some(frames);
    memmap::usable(boot.usable.as_slice(), mapped).expect("memory map")
}

/// Where the allocator keeps its metadata.
#[cfg(feature = "ktest")]
pub fn metadata() -> Region {
    *METADATA.lock()
}

pub fn free_frames() -> u64 {
    FRAMES.lock().as_ref().map_or(0, |f| f.free_frames())
}

/// Hands more RAM to the allocator.
pub fn add(regions: &[Region]) {
    let mut guard = FRAMES.lock();
    let frames = guard
        .as_mut()
        .unwrap_or_else(|| kcore::fail_here!("frame allocator"));
    for r in regions {
        frames.add_region(r.base, r.end());
    }
}
