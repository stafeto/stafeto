// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Checks on the values system calls take from registers (spec 11): each
//! turns a raw register into the value a call works with, or gives the
//! error the spec names for it. The data structures of kcore take values
//! already checked here.

use crate::gic::FIRST_SPI;
use crate::handles::MAX_HANDLES;
use crate::layout::USER_END;
use crate::pagelist::MAX_PAGES;
use crate::{PAGE_SHIFT, PAGE_SIZE};
use abi::{
    Access, CLIENT_GONE, Error, HANDLES_SHIFT, MESSAGE_HANDLES, MESSAGE_MAX, NO_WAIT,
    PRIORITY_LEVELS, Policy, Rights, TRIGGER_EDGE,
};

/// A priority from a register, as `thread_create` and
/// `thread_set_priority` take it: 1-63. INVALID_ARGS for 0, 64 and up, and
/// bits set above the byte.
pub fn priority_arg(raw: u64) -> Result<u8, Error> {
    match u8::try_from(raw) {
        Ok(p) if (1..PRIORITY_LEVELS).contains(&p) => Ok(p),
        _ => Err(Error::InvalidArgs),
    }
}

/// The level `free` of `process_create` (spec 8) from its register and the
/// ceiling of the child: 0 is the ceiling itself, and any other value is a
/// priority, 1-63, that the ceiling does not lie under. INVALID_ARGS
/// otherwise.
pub fn free_arg(raw: u64, ceiling: u8) -> Result<u8, Error> {
    if raw == 0 {
        return Ok(ceiling);
    }
    match priority_arg(raw) {
        Ok(free) if free <= ceiling => Ok(free),
        _ => Err(Error::InvalidArgs),
    }
}

/// The level `free` of a child (spec 8) from its register, the child's
/// ceiling and the `free` of its creator: a child works with no budget at
/// the creator's level at most, so 0 is the ceiling or the creator's `free`,
/// whichever is lower, and a level above the creator's is ACCESS_DENIED, as a
/// ceiling above the creator's is. Otherwise as `free_arg`.
pub fn child_free(raw: u64, ceiling: u8, creator_free: u8) -> Result<u8, Error> {
    let free = free_arg(raw, ceiling)?;
    if cfg!(feature = "break-budget-child-free") {
        return Ok(free);
    }
    if raw == 0 {
        return Ok(free.min(creator_free));
    }
    under_ceilings(free, &[creator_free]).map(|()| free)
}

/// The line of `irq_bind` from a register (spec 9): a shared line, INTID
/// 32 up to `lines`, the lines of the GIC (kcore::gic::lines, at most
/// 1020), less one; the line of the console's port among them, which its
/// driver binds. INVALID_ARGS otherwise.
pub fn line_arg(raw: u64, lines: u32) -> Result<u32, Error> {
    match u32::try_from(raw) {
        Ok(line) if (FIRST_SPI..lines).contains(&line) => Ok(line),
        _ => Err(Error::InvalidArgs),
    }
}

/// The flags of `irq_bind` from a register (spec 9): true for
/// abi::TRIGGER_EDGE, false for 0 (level-triggered). INVALID_ARGS for any
/// other bit.
pub fn trigger_arg(raw: u64) -> Result<bool, Error> {
    match raw {
        0 => Ok(false),
        TRIGGER_EDGE => Ok(true),
        _ => Err(Error::InvalidArgs),
    }
}

/// The flags of `irq_bind` of an event of an MSI device (spec 9): only 0,
/// since an LPI is always edge-triggered; abi::TRIGGER_EDGE and every other
/// bit are INVALID_ARGS, so that no two values mean the same.
pub fn event_flags_arg(raw: u64) -> Result<(), Error> {
    if raw == 0 {
        Ok(())
    } else {
        Err(Error::InvalidArgs)
    }
}

/// The CPU of `irq_bind` from a register (spec 9): a number below `limit`,
/// the CPUs the kernel can start; INVALID_ARGS otherwise. Whether the CPU
/// is up is the kernel's to say.
pub fn cpu_arg(raw: u64, limit: usize) -> Result<u32, Error> {
    match u32::try_from(raw) {
        Ok(cpu) if (cpu as usize) < limit => Ok(cpu),
        _ => Err(Error::InvalidArgs),
    }
}

/// A policy from a register: INVALID_ARGS for a value abi::Policy lacks.
pub fn policy_arg(raw: u64) -> Result<Policy, Error> {
    Policy::from_raw(raw).ok_or(Error::InvalidArgs)
}

/// The policy word of `thread_set_priority`: the policy in bits 0-7 and
/// abi::POLICY_TAIL, whose bit says that the thread goes to the tail of
/// its new level. INVALID_ARGS for any other bit or policy.
pub fn policy_tail_arg(raw: u64) -> Result<(Policy, bool), Error> {
    let tail = raw & abi::POLICY_TAIL != 0;
    Ok((policy_arg(raw & !abi::POLICY_TAIL)?, tail))
}

/// The priority of a source's slot (spec 6.5) from a register: in
/// `process_create` 0 exactly when there is no exit channel, in
/// `handle_duplicate` exactly when there is no new label (`channel` false),
/// otherwise a priority. INVALID_ARGS for anything else.
pub fn notify_priority_arg(raw: u64, channel: bool) -> Result<u8, Error> {
    match (channel, raw) {
        (false, 0) => Ok(0),
        (true, _) => priority_arg(raw),
        (false, _) => Err(Error::InvalidArgs),
    }
}

/// The shares of `process_create` from x6 and x7 (spec 7.5, 11): both 0,
/// the child pays from its creator's shares, or x6 the thread numbers
/// (1 up to `threads`, the system table) and x7 the timers (1 up to
/// `timers`, the system bound) it gets of them. INVALID_ARGS for one of
/// the two alone, and for a value above its bound.
pub fn shares_arg(x6: u64, x7: u64, threads: u32, timers: u32) -> Result<(u32, u32), Error> {
    match (x6, x7) {
        (0, 0) => Ok((0, 0)),
        (n, t) if (1..=u64::from(threads)).contains(&n) && (1..=u64::from(timers)).contains(&t) => {
            Ok((n as u32, t as u32))
        }
        _ => Err(Error::InvalidArgs),
    }
}

/// The ceiling of a process of the ordinary programs (levels::ORDINARY):
/// at it or below no thread is FIFO.
pub const ORDINARY_CEILING: u8 = 2;

/// ACCESS_DENIED for FIFO under a ceiling of `ceilings` that is the level of
/// the ordinary programs or below: a thread with no quantum at that level
/// would keep its CPU from every ordinary program (spec 8).
pub fn policy_under_ceilings(policy: Policy, ceilings: &[u8]) -> Result<(), Error> {
    if policy == Policy::Fifo && ceilings.iter().any(|&c| c <= ORDINARY_CEILING) {
        return Err(Error::AccessDenied);
    }
    Ok(())
}

/// ACCESS_DENIED when `priority` is above any of `ceilings` (spec 8):
/// for `thread_create` and `thread_set_priority` the ceilings of the
/// thread's process and of the caller's, for the ceiling of a child and a
/// notification priority the caller's. A priority is authority too: a
/// handle to another process's thread does not lift the thread above the
/// caller's own ceiling.
pub fn under_ceilings(priority: u8, ceilings: &[u8]) -> Result<(), Error> {
    if ceilings.iter().all(|&c| priority <= c) {
        Ok(())
    } else {
        Err(Error::AccessDenied)
    }
}

/// The rights of a copy from a register (spec 5.2, 11): INVALID_ARGS for
/// a bit that is no right.
pub fn rights_arg(raw: u64) -> Result<Rights, Error> {
    match u32::try_from(raw) {
        Ok(bits) if Rights::ALL.contains(Rights(bits)) => Ok(Rights(bits)),
        _ => Err(Error::InvalidArgs),
    }
}

/// The bits of `notify` from a register: INVALID_ARGS with bit 63,
/// CLIENT_GONE, in any slot: only the kernel posts it, into the slot of a
/// session whose last copy went (spec 5.3), so that no client fakes the
/// end of another; no bits at all are fine.
pub fn bits_arg(raw: u64) -> Result<u64, Error> {
    if raw & CLIENT_GONE == 0 {
        Ok(raw)
    } else {
        Err(Error::InvalidArgs)
    }
}

/// The flags of `receive` (spec 6.1, 11): true when the call waits, false
/// for abi::NO_WAIT; INVALID_ARGS for any other bit.
pub fn wait_arg(raw: u64) -> Result<bool, Error> {
    match raw {
        0 => Ok(true),
        abi::NO_WAIT => Ok(false),
        _ => Err(Error::InvalidArgs),
    }
}

/// The memory quota `process_create` takes, in bytes: whole pages, at
/// least one. INVALID_ARGS otherwise.
pub fn quota_arg(raw: u64) -> Result<u64, Error> {
    if raw > 0 && raw.is_multiple_of(PAGE_SIZE) {
        Ok(raw)
    } else {
        Err(Error::InvalidArgs)
    }
}

/// The handle limit `process_create` takes: 1 to MAX_HANDLES. INVALID_ARGS
/// otherwise.
pub fn handle_limit_arg(raw: u64) -> Result<u32, Error> {
    match u32::try_from(raw) {
        Ok(limit) if (1..=MAX_HANDLES).contains(&limit) => Ok(limit),
        _ => Err(Error::InvalidArgs),
    }
}

/// A reserved register that must be 0: INVALID_ARGS otherwise. `object_info`
/// takes x2 this way, kept clear for a use the spec has not named yet, and
/// `mem_create` its flags, of which none is known (spec 7.3).
pub fn reserved_arg(raw: u64) -> Result<(), Error> {
    if raw == 0 {
        Ok(())
    } else {
        Err(Error::InvalidArgs)
    }
}

/// The length of an inline byte buffer packed into x2-x9 (spec 11), as
/// `debug_write` takes it in x1: at most abi::INLINE_MAX. INVALID_ARGS
/// otherwise.
pub fn inline_len_arg(raw: u64) -> Result<usize, Error> {
    match usize::try_from(raw) {
        Ok(len) if len <= abi::INLINE_MAX => Ok(len),
        _ => Err(Error::InvalidArgs),
    }
}

/// The description of a message (spec 6.1, 11): x1 of `send` and `reply`,
/// and of the results that carry a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Desc {
    /// Bytes of data, at most abi::MESSAGE_MAX: 0-63 in x2-x9, the rest in
    /// the message buffer.
    pub len: usize,
    /// Handles it carries, at most abi::MESSAGE_HANDLES.
    pub handles: usize,
    /// `send` only (abi::NO_WAIT): WOULD_BLOCK when no receiver waits.
    pub no_wait: bool,
}

/// The bits of the length in a description: 0-10.
const LEN_BITS: u64 = (1 << 11) - 1;
/// The bits of the count of handles: 12-14.
const HANDLE_BITS: u64 = 0b111 << HANDLES_SHIFT;

impl Desc {
    /// The description of `send` from x1: INVALID_ARGS for a length above
    /// abi::MESSAGE_MAX, more than abi::MESSAGE_HANDLES handles, and any bit
    /// but those of the length, of the handles and NO_WAIT.
    pub fn from_send(raw: u64) -> Result<Desc, Error> {
        Desc::parse(raw, NO_WAIT)
    }

    /// The description of `reply` from x1: as for `send`, and NO_WAIT is
    /// INVALID_ARGS too, since `reply` never waits.
    pub fn from_reply(raw: u64) -> Result<Desc, Error> {
        Desc::parse(raw, 0)
    }

    fn parse(raw: u64, flags: u64) -> Result<Desc, Error> {
        let len = (raw & LEN_BITS) as usize;
        let handles = ((raw & HANDLE_BITS) >> HANDLES_SHIFT) as usize;
        if raw & !(LEN_BITS | HANDLE_BITS | flags) != 0
            || len > MESSAGE_MAX
            || handles > MESSAGE_HANDLES
        {
            return Err(Error::InvalidArgs);
        }
        Ok(Desc {
            len,
            handles,
            no_wait: raw & NO_WAIT != 0,
        })
    }

    /// x1 of a result that carries the message: its length and handles,
    /// with the source 0 (abi::Source::Message) and no flag. The reply to a
    /// `send` comes back as it is; a request `receive` takes gets the
    /// level in bits 32-37 on top (`lent`, kernel `accept`).
    pub fn result(self) -> u64 {
        self.len as u64 | (self.handles as u64) << HANDLES_SHIFT
    }
}

/// The bits of x1 in which `receive` lends its receiver a level (spec 6.6):
/// the lower of `level`, the effective priority of the client at the
/// meeting or the priority of the notification's slot, and `ceiling`, the
/// ceiling of the receiver's process, which is the value the boost takes.
/// The kernel ORs it into the result; `send` and `reply` refuse these bits.
pub fn lent(level: u8, ceiling: u8) -> u64 {
    u64::from(level.min(ceiling)) << abi::LEVEL_SHIFT
}

/// The values of the handles a message carries, as the sender lists them
/// (spec 6.1): INVALID_ARGS for a value listed twice or equal to `channel`,
/// x0 of `send`, which cannot travel in its own message. The comparison
/// needs no lookup, so it comes before the handles (spec 11).
pub fn handle_values_arg(values: &[u64], channel: Option<u64>) -> Result<(), Error> {
    for (i, &v) in values.iter().enumerate() {
        if Some(v) == channel || values[..i].contains(&v) {
            return Err(Error::InvalidArgs);
        }
    }
    Ok(())
}

/// Zeroes the bytes at `len` and past it in `words`, bytes 0-63 of a
/// message as abi::inline_words packs them into x2-x9 (spec 6.1): the
/// receiver sees nothing the sender did not mean to send.
pub fn mask_tail(words: &mut [u64], len: usize) {
    for (i, w) in words.iter_mut().enumerate() {
        let kept = len.saturating_sub(8 * i);
        if kept < 8 {
            *w &= (1u64 << (8 * kept)).wrapping_sub(1);
        }
    }
}

// The largest memory object is the largest list of pages.
const _: () = ::core::assert!(MAX_PAGES as u64 * PAGE_SIZE == abi::MAX_MEMORY);

/// The access of a mapping from a register (spec 7.4): R, RW or RX
/// (abi::Access). INVALID_ARGS for any other value, write and execute
/// together among them.
pub fn access_arg(raw: u64) -> Result<Access, Error> {
    Access::from_raw(raw)
        .filter(|a| *a != Access::None)
        .ok_or(Error::InvalidArgs)
}

/// The access of `mem_protect` from a register (spec 7.4): None (0), R, RW
/// or RX. INVALID_ARGS for any other value.
pub fn protect_access_arg(raw: u64) -> Result<Access, Error> {
    Access::from_raw(raw).ok_or(Error::InvalidArgs)
}

/// The size of a memory object, x0 of `mem_create` (spec 7.3): whole
/// pages, from one page to MAX_PAGES, abi::MAX_MEMORY bytes. Returns the
/// pages; INVALID_ARGS otherwise.
pub fn memory_size_arg(raw: u64) -> Result<usize, Error> {
    let pages = raw >> PAGE_SHIFT;
    if raw.is_multiple_of(PAGE_SIZE) && (1..=MAX_PAGES as u64).contains(&pages) {
        Ok(pages as usize)
    } else {
        Err(Error::InvalidArgs)
    }
}

/// What the flags of `mem_create` ask for (spec 7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryKind {
    /// Pages whose frames lie anywhere (no flag), each zeroed and then
    /// cleaned out of the data cache before a handle exists when `cleaned`
    /// (abi::MEM_CLEANED).
    Pages { cleaned: bool },
    /// One block of the frame allocator of 2^`order` pages
    /// (abi::MEM_CONTIGUOUS), Normal Non-cacheable in every mapping when
    /// `uncached` (abi::MEM_UNCACHED).
    Contiguous { order: u8, uncached: bool },
    /// Pages whose frames come when a program first touches them
    /// (abi::MEM_LAZY, kernel decision lazy, 2026-12-21).
    Lazy,
}

/// The flags of `mem_create`, x1, for an object of `pages` pages, which
/// `memory_size_arg` let through (spec 7.3): none, abi::MEM_CONTIGUOUS
/// alone, or with abi::MEM_UNCACHED, for a power of two of pages up to
/// abi::MAX_CONTIGUOUS_PAGES, or abi::MEM_LAZY alone, or abi::MEM_CLEANED
/// alone. INVALID_ARGS for any other bit, for MEM_UNCACHED alone, for
/// MEM_LAZY or MEM_CLEANED with another flag, and for a contiguous object of
/// another size.
pub fn memory_kind_arg(flags: u64, pages: usize) -> Result<MemoryKind, Error> {
    const UNCACHED: u64 = abi::MEM_CONTIGUOUS | abi::MEM_UNCACHED;
    let uncached = match flags {
        0 => return Ok(MemoryKind::Pages { cleaned: false }),
        abi::MEM_CLEANED => return Ok(MemoryKind::Pages { cleaned: true }),
        abi::MEM_LAZY => return Ok(MemoryKind::Lazy),
        abi::MEM_CONTIGUOUS => false,
        UNCACHED => true,
        _ => return Err(Error::InvalidArgs),
    };
    if pages.is_power_of_two() && pages as u64 <= abi::MAX_CONTIGUOUS_PAGES {
        Ok(MemoryKind::Contiguous {
            order: pages.trailing_zeros() as u8,
            uncached,
        })
    } else {
        Err(Error::InvalidArgs)
    }
}

/// The range of `mem_commit` inside a lazy object of `pages` pages, from
/// the offset and the length in bytes (kernel decision lazy, 2026-12-21):
/// whole pages, the length not 0, the range inside the object. Returns the
/// first page and the count; INVALID_ARGS otherwise.
pub fn commit_range_arg(offset: u64, len: u64, pages: usize) -> Result<(usize, usize), Error> {
    let inside = offset
        .checked_add(len)
        .is_some_and(|end| end <= pages as u64 * PAGE_SIZE);
    if offset.is_multiple_of(PAGE_SIZE) && len.is_multiple_of(PAGE_SIZE) && len > 0 && inside {
        Ok((
            (offset >> PAGE_SHIFT) as usize,
            (len >> PAGE_SHIFT) as usize,
        ))
    } else {
        Err(Error::InvalidArgs)
    }
}

/// A range of a program's address space from two registers, its start and
/// its length in bytes (spec 7.4, 11): both whole pages, the length not 0,
/// and the range in the lower half. Returns its pages; INVALID_ARGS
/// otherwise.
pub fn range_arg(start: u64, len: u64) -> Result<u64, Error> {
    let inside = start
        .checked_add(len)
        .is_some_and(|end| end <= USER_END as u64);
    if start.is_multiple_of(PAGE_SIZE) && len.is_multiple_of(PAGE_SIZE) && len > 0 && inside {
        Ok(len >> PAGE_SHIFT)
    } else {
        Err(Error::InvalidArgs)
    }
}

/// Checks the start of a program's thread: `entry` is an instruction in the
/// lower half, `stack` a 16-byte-aligned stack pointer no higher than its
/// top, and `priority` a level other than 0, which goes to no thread.
pub fn check_start(entry: u64, stack: u64, priority: u8) -> Result<(), Error> {
    let entry_ok = entry < USER_END as u64 && entry.is_multiple_of(4);
    let stack_ok = stack <= USER_END as u64 && stack.is_multiple_of(16);
    let priority_ok = (1..PRIORITY_LEVELS).contains(&priority);
    if entry_ok && stack_ok && priority_ok {
        Ok(())
    } else {
        Err(Error::InvalidArgs)
    }
}

/// Checks where a thread's message buffer goes (spec 11): a whole page
/// in the lower half, other than page 0, which stays unmapped so that a
/// null pointer faults.
pub fn check_buffer(va: u64) -> Result<(), Error> {
    if va != 0 && va.is_multiple_of(PAGE_SIZE) && va < USER_END as u64 {
        Ok(())
    } else {
        Err(Error::InvalidArgs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOP: u64 = USER_END as u64;

    #[test]
    fn event_flags_and_cpu_of_irq_bind() {
        assert_eq!(event_flags_arg(0), Ok(()));
        assert_eq!(event_flags_arg(TRIGGER_EDGE), Err(Error::InvalidArgs));
        assert_eq!(event_flags_arg(2), Err(Error::InvalidArgs));
        assert_eq!(cpu_arg(0, 4), Ok(0));
        assert_eq!(cpu_arg(3, 4), Ok(3));
        assert_eq!(cpu_arg(4, 4), Err(Error::InvalidArgs));
        assert_eq!(cpu_arg(1 << 32, 4), Err(Error::InvalidArgs));
    }

    #[test]
    fn a_child_has_no_more_free_level_than_its_creator() {
        assert_eq!(child_free(0, 50, 10), Ok(10));
        assert_eq!(child_free(0, 5, 10), Ok(5));
        assert_eq!(child_free(10, 50, 10), Ok(10));
        assert_eq!(child_free(3, 50, 10), Ok(3));
        assert_eq!(child_free(11, 50, 10), Err(Error::AccessDenied));
        assert_eq!(child_free(50, 50, 10), Err(Error::AccessDenied));
        assert_eq!(child_free(51, 50, 63), Err(Error::InvalidArgs));
    }

    #[test]
    fn the_free_level_is_the_ceiling_or_a_priority_below_it() {
        assert_eq!(free_arg(0, 40), Ok(40));
        assert_eq!(free_arg(40, 40), Ok(40));
        assert_eq!(free_arg(1, 40), Ok(1));
        for raw in [41, 63, 64, 1 << 8 | 10, u64::MAX] {
            assert_eq!(free_arg(raw, 40), Err(Error::InvalidArgs), "{raw:#x}");
        }
    }

    #[test]
    fn priority_arguments() {
        assert_eq!(priority_arg(1), Ok(1));
        assert_eq!(priority_arg(63), Ok(63));
        for raw in [0, 64, 255, 1 << 8 | 10, 1 << 32 | 10, u64::MAX] {
            assert_eq!(priority_arg(raw), Err(Error::InvalidArgs), "{raw:#x}");
        }
        assert_eq!(policy_arg(0), Ok(Policy::RoundRobin));
        assert_eq!(policy_arg(1), Ok(Policy::Fifo));
        for raw in [2, 1 << 32, u64::MAX] {
            assert_eq!(policy_arg(raw), Err(Error::InvalidArgs), "{raw:#x}");
        }
        assert_eq!(policy_tail_arg(1), Ok((Policy::Fifo, false)));
        assert_eq!(policy_tail_arg(0x100), Ok((Policy::RoundRobin, true)));
        assert_eq!(policy_tail_arg(0x101), Ok((Policy::Fifo, true)));
        for raw in [2, 0x102, 0x200, 0x300, 1 << 32, u64::MAX] {
            assert_eq!(policy_tail_arg(raw), Err(Error::InvalidArgs), "{raw:#x}");
        }
    }

    #[test]
    fn no_fifo_at_the_ordinary_ceiling() {
        assert_eq!(ORDINARY_CEILING, levels::ORDINARY);
        for ceilings in [[2, 63], [63, 2], [1, 1]] {
            assert_eq!(
                policy_under_ceilings(Policy::Fifo, &ceilings),
                Err(Error::AccessDenied)
            );
            assert_eq!(policy_under_ceilings(Policy::RoundRobin, &ceilings), Ok(()));
        }
        assert_eq!(policy_under_ceilings(Policy::Fifo, &[3, 63]), Ok(()));
    }

    #[test]
    fn priority_ceilings() {
        // thread_create and thread_set_priority: the thread's process and
        // the caller's, whichever is lower.
        assert_eq!(under_ceilings(40, &[40, 63]), Ok(()));
        assert_eq!(under_ceilings(41, &[40, 63]), Err(Error::AccessDenied));
        assert_eq!(under_ceilings(41, &[63, 40]), Err(Error::AccessDenied));
        assert_eq!(under_ceilings(1, &[1, 1]), Ok(()));
        // process_create: a child's ceiling is at most its parent's.
        assert_eq!(under_ceilings(30, &[30]), Ok(()));
        assert_eq!(under_ceilings(31, &[30]), Err(Error::AccessDenied));
        // The notification priority: 0 without an exit channel, and only
        // then; with one, a priority at most the caller's ceiling.
        assert_eq!(notify_priority_arg(0, false), Ok(0));
        assert_eq!(notify_priority_arg(5, false), Err(Error::InvalidArgs));
        assert_eq!(notify_priority_arg(0, true), Err(Error::InvalidArgs));
        assert_eq!(notify_priority_arg(64, true), Err(Error::InvalidArgs));
        assert_eq!(notify_priority_arg(5, true), Ok(5));
        assert_eq!(under_ceilings(5, &[4]), Err(Error::AccessDenied));
    }

    #[test]
    fn lines_are_spis_outside_the_kernel() {
        let lines = 288;
        for good in [32, 34, 48, 287] {
            assert_eq!(line_arg(good, lines), Ok(good as u32));
        }
        for bad in [0, 27, 31, 288, 1019, 1020, 1 << 32 | 34, u64::MAX] {
            assert_eq!(line_arg(bad, lines), Err(Error::InvalidArgs), "{bad}");
        }
        assert_eq!(line_arg(1019, 1020), Ok(1019));
        assert_eq!(trigger_arg(0), Ok(false));
        assert_eq!(trigger_arg(1), Ok(true));
        for bad in [2, 3, 1 << 63] {
            assert_eq!(trigger_arg(bad), Err(Error::InvalidArgs));
        }
    }

    /// The line of the PL011 of QEMU `virt`, SPI 1 ([R25]), binds: its
    /// driver takes it (spec 9, 13.5).
    #[test]
    fn the_console_line_binds() {
        assert_eq!(line_arg(33, 288), Ok(33));
    }

    #[test]
    fn rights_arg_takes_the_known_rights_only() {
        assert_eq!(rights_arg(0), Ok(Rights::NONE));
        assert_eq!(rights_arg(Rights::ALL.0.into()), Ok(Rights::ALL));
        assert_eq!(rights_arg(0b1001), Ok(Rights::DUPLICATE | Rights::NOTIFY));
        for raw in [1 << 14, 1 << 31, 1 << 32, u64::MAX] {
            assert_eq!(rights_arg(raw), Err(Error::InvalidArgs), "{raw:#x}");
        }
    }

    #[test]
    fn bit_63_is_refused() {
        assert_eq!(CLIENT_GONE, 1 << 63);
        for raw in [CLIENT_GONE, CLIENT_GONE | 1, u64::MAX] {
            assert_eq!(bits_arg(raw), Err(Error::InvalidArgs), "{raw:#x}");
        }
        for raw in [0, 1, !CLIENT_GONE] {
            assert_eq!(bits_arg(raw), Ok(raw), "{raw:#x}");
        }
    }

    #[test]
    fn receive_waits_unless_told_not_to() {
        assert_eq!(wait_arg(0), Ok(true));
        assert_eq!(wait_arg(abi::NO_WAIT), Ok(false));
        for raw in [1, abi::NO_WAIT | 1, 1 << 17, 1 << 63, u64::MAX] {
            assert_eq!(wait_arg(raw), Err(Error::InvalidArgs), "{raw:#x}");
        }
    }

    #[test]
    fn process_create_values() {
        for quota in [PAGE_SIZE, 3 * PAGE_SIZE, 1 << 40] {
            assert_eq!(quota_arg(quota), Ok(quota));
        }
        for quota in [0, 1, PAGE_SIZE - 1, PAGE_SIZE + 8, u64::MAX] {
            assert_eq!(quota_arg(quota), Err(Error::InvalidArgs));
        }
        assert_eq!(handle_limit_arg(1), Ok(1));
        assert_eq!(handle_limit_arg(u64::from(MAX_HANDLES)), Ok(MAX_HANDLES));
        for limit in [0, u64::from(MAX_HANDLES) + 1, 1 << 32 | 16, u64::MAX] {
            assert_eq!(handle_limit_arg(limit), Err(Error::InvalidArgs));
        }
    }

    #[test]
    fn a_reserved_register_takes_only_zero() {
        assert_eq!(reserved_arg(0), Ok(()));
        for raw in [1, 1 << 32, u64::MAX] {
            assert_eq!(reserved_arg(raw), Err(Error::InvalidArgs), "{raw:#x}");
        }
    }

    #[test]
    fn an_inline_length_stops_at_inline_max() {
        assert_eq!(inline_len_arg(0), Ok(0));
        assert_eq!(inline_len_arg(abi::INLINE_MAX as u64), Ok(abi::INLINE_MAX));
        for raw in [abi::INLINE_MAX as u64 + 1, 1 << 32, u64::MAX] {
            assert_eq!(inline_len_arg(raw), Err(Error::InvalidArgs), "{raw:#x}");
        }
    }

    /// The description of `send` and `reply` (spec 6.1, 11): a length up
    /// to 1024, up to 4 handles, NO_WAIT for `send` only; any other bit,
    /// bits 24-27 of the source included, and a length or a count past its
    /// bound fail with INVALID_ARGS. The result carries the length and the
    /// handles, with the source 0.
    #[test]
    fn descriptor_bits_are_checked() {
        let desc = |len, handles, no_wait| Desc {
            len,
            handles,
            no_wait,
        };
        assert_eq!(Desc::from_send(0), Ok(desc(0, 0, false)));
        assert_eq!(Desc::from_send(1024 | 4 << 12), Ok(desc(1024, 4, false)));
        assert_eq!(Desc::from_send(64 | NO_WAIT), Ok(desc(64, 0, true)));
        assert_eq!(Desc::from_reply(1 << 12 | 7), Ok(desc(7, 1, false)));
        for raw in [
            1025,
            0x7FF,
            1 << 11,
            5 << 12,
            7 << 12,
            1 << 15,
            1 << 17,
            1 << 24,
            0xF << 24,
            1 << 32,
            0x3F << 32,
            28 << 32 | 8,
            1 << 63,
        ] {
            assert_eq!(Desc::from_send(raw), Err(Error::InvalidArgs), "{raw:#x}");
            assert_eq!(Desc::from_reply(raw), Err(Error::InvalidArgs), "{raw:#x}");
        }
        assert_eq!(Desc::from_reply(NO_WAIT), Err(Error::InvalidArgs));
        assert_eq!(desc(1024, 4, true).result(), 1024 | 4 << 12);
        assert_eq!(desc(3, 0, false).result(), 3);
    }

    /// The level `receive` lends is the lower of the client's level and the
    /// receiver's ceiling, in bits 32-37, clear of the length, the handles
    /// and the source.
    #[test]
    fn a_lent_level_is_the_lower_of_level_and_ceiling() {
        for level in [1u8, 28, 63] {
            assert_eq!(lent(level, 63), u64::from(level) << 32);
        }
        assert_eq!(lent(50, 40), 40 << 32);
        assert_eq!(lent(28, 40), 28 << 32);
        let others = LEN_BITS | HANDLE_BITS | 0xF << abi::SOURCE_SHIFT;
        for level in 0..64 {
            assert_eq!(lent(level, 63) & others, 0);
            assert_eq!(lent(level, 63) & !(abi::LEVEL_BITS << abi::LEVEL_SHIFT), 0);
        }
    }

    /// A message carries each handle once, and never the channel `send`
    /// goes through (spec 6.1); `reply` has no channel to compare with.
    #[test]
    fn handle_values_must_differ_from_each_other_and_the_channel() {
        assert_eq!(handle_values_arg(&[], Some(5)), Ok(()));
        assert_eq!(handle_values_arg(&[1, 2, 3, 4], Some(5)), Ok(()));
        assert_eq!(
            handle_values_arg(&[1, 2, 3, 1], Some(5)),
            Err(Error::InvalidArgs)
        );
        assert_eq!(handle_values_arg(&[2, 2], None), Err(Error::InvalidArgs));
        assert_eq!(handle_values_arg(&[1, 5], Some(5)), Err(Error::InvalidArgs));
        assert_eq!(handle_values_arg(&[5], None), Ok(()));
    }

    /// Bytes 0-63 go in x2-x9, and the receiver sees zeros at the length
    /// and past it (spec 6.1): whole words up to the length, the part of
    /// the last one, and nothing after.
    #[test]
    fn short_data_is_masked_past_its_length() {
        let full: [u64; 8] = core::array::from_fn(|i| 0x1111_1111_1111_1111 * (i as u64 + 1));
        for (len, want) in [
            (0, [0; 8]),
            (1, [0x11, 0, 0, 0, 0, 0, 0, 0]),
            (13, [full[0], 0x22_2222_2222, 0, 0, 0, 0, 0, 0]),
            (16, [full[0], full[1], 0, 0, 0, 0, 0, 0]),
            (63, {
                let mut w = full;
                w[7] &= (1 << 56) - 1;
                w
            }),
            (64, full),
            (1024, full),
        ] {
            let mut words = full;
            mask_tail(&mut words, len);
            assert_eq!(words, want, "length {len}");
        }
    }

    /// W^X in one mapping (spec 7.4): R, RW and RX, and nothing else, in
    /// the whole register.
    #[test]
    fn access_is_r_rw_or_rx() {
        assert_eq!(access_arg(1), Ok(Access::Read));
        assert_eq!(access_arg(3), Ok(Access::ReadWrite));
        assert_eq!(access_arg(5), Ok(Access::ReadExec));
        for raw in [0, 2, 4, 6, 7, 8, 9, 1 << 32 | 1, u64::MAX] {
            assert_eq!(access_arg(raw), Err(Error::InvalidArgs), "{raw:#x}");
        }
        // mem_protect adds None.
        assert_eq!(protect_access_arg(0), Ok(Access::None));
        assert_eq!(protect_access_arg(5), Ok(Access::ReadExec));
        for raw in [2, 4, 6, 7, 8, 1 << 32, u64::MAX] {
            assert_eq!(protect_access_arg(raw), Err(Error::InvalidArgs), "{raw:#x}");
        }
    }

    #[test]
    fn memory_size_is_whole_pages_up_to_1_gib() {
        assert_eq!(memory_size_arg(PAGE_SIZE), Ok(1));
        assert_eq!(memory_size_arg(64 << 20), Ok(16384));
        assert_eq!(memory_size_arg(1 << 30), Ok(MAX_PAGES));
        assert_eq!(MAX_PAGES, 1 << 18);
        for raw in [
            0,
            1,
            PAGE_SIZE - 1,
            PAGE_SIZE + 8,
            (1 << 30) + PAGE_SIZE,
            1 << 40,
            u64::MAX - PAGE_SIZE + 1,
            u64::MAX,
        ] {
            assert_eq!(memory_size_arg(raw), Err(Error::InvalidArgs), "{raw:#x}");
        }
    }

    #[test]
    fn contiguous_objects_are_powers_of_two_up_to_1024_pages() {
        assert_eq!(
            memory_kind_arg(0, 3),
            Ok(MemoryKind::Pages { cleaned: false })
        );
        for pages in [1, 3, 1 << 18] {
            assert_eq!(
                memory_kind_arg(8, pages),
                Ok(MemoryKind::Pages { cleaned: true })
            );
        }
        assert_eq!(memory_kind_arg(4, 3), Ok(MemoryKind::Lazy));
        assert_eq!(memory_kind_arg(4, 1 << 18), Ok(MemoryKind::Lazy));
        let contiguous = |order, uncached| Ok(MemoryKind::Contiguous { order, uncached });
        assert_eq!(memory_kind_arg(1, 1), contiguous(0, false));
        assert_eq!(memory_kind_arg(3, 16), contiguous(4, true));
        assert_eq!(memory_kind_arg(1, 1024), contiguous(10, false));
        for (flags, pages) in [
            (1, 3),
            (3, 12),
            (1, 2048),
            (2, 1),
            (5, 1),
            (9, 1),
            (10, 1),
            (11, 16),
            (12, 1),
            (16, 1),
            (6, 4),
            (7, 4),
            (1 << 63 | 1, 1),
        ] {
            assert_eq!(
                memory_kind_arg(flags, pages),
                Err(Error::InvalidArgs),
                "{flags:#x} {pages}"
            );
        }
    }

    #[test]
    fn commit_ranges_are_whole_pages_inside_the_object() {
        assert_eq!(commit_range_arg(0, PAGE_SIZE, 1), Ok((0, 1)));
        assert_eq!(
            commit_range_arg(2 * PAGE_SIZE, 3 * PAGE_SIZE, 5),
            Ok((2, 3))
        );
        for (offset, len) in [
            (0, 0),
            (1, PAGE_SIZE),
            (0, PAGE_SIZE + 1),
            (0, 6 * PAGE_SIZE),
            (5 * PAGE_SIZE, PAGE_SIZE),
            (PAGE_SIZE, u64::MAX - PAGE_SIZE + 1),
            (u64::MAX - PAGE_SIZE + 1, PAGE_SIZE),
        ] {
            assert_eq!(
                commit_range_arg(offset, len, 5),
                Err(Error::InvalidArgs),
                "{offset:#x}, {len:#x}"
            );
        }
    }

    #[test]
    fn range_stays_in_the_lower_half() {
        assert_eq!(range_arg(0, PAGE_SIZE), Ok(1));
        assert_eq!(range_arg(0x40_0000, 0x20_0000), Ok(512));
        assert_eq!(range_arg(TOP - PAGE_SIZE, PAGE_SIZE), Ok(1));
        assert_eq!(range_arg(0, TOP), Ok(TOP >> PAGE_SHIFT));
        for (start, len) in [
            (0x40_0000, 0),
            (0x40_0800, PAGE_SIZE),
            (0x40_0000, PAGE_SIZE + 8),
            (TOP, PAGE_SIZE),
            (TOP - PAGE_SIZE, 2 * PAGE_SIZE),
            (PAGE_SIZE, TOP),
            (u64::MAX - PAGE_SIZE + 1, PAGE_SIZE),
            (PAGE_SIZE, u64::MAX - PAGE_SIZE + 1),
        ] {
            assert_eq!(
                range_arg(start, len),
                Err(Error::InvalidArgs),
                "{start:#x}, {len:#x}"
            );
        }
    }

    #[test]
    fn a_plain_start_is_accepted() {
        assert_eq!(check_start(0x40_0000, 0x80_1000, 30), Ok(()));
    }

    #[test]
    fn starts_at_the_edges_are_accepted() {
        assert_eq!(check_start(TOP - 4, TOP, 1), Ok(()));
        assert_eq!(check_start(0, 0, PRIORITY_LEVELS - 1), Ok(()));
    }

    #[test]
    fn entry_outside_the_lower_half_or_misaligned_is_rejected() {
        assert_eq!(check_start(TOP, 0x80_1000, 30), Err(Error::InvalidArgs));
        assert_eq!(
            check_start(u64::MAX - 3, 0x80_1000, 30),
            Err(Error::InvalidArgs)
        );
        assert_eq!(
            check_start(0x40_0002, 0x80_1000, 30),
            Err(Error::InvalidArgs)
        );
    }

    #[test]
    fn stack_above_the_lower_half_or_misaligned_is_rejected() {
        assert_eq!(
            check_start(0x40_0000, TOP + 16, 30),
            Err(Error::InvalidArgs)
        );
        assert_eq!(
            check_start(0x40_0000, 0x80_0FF8, 30),
            Err(Error::InvalidArgs)
        );
    }

    #[test]
    fn idle_and_out_of_range_priorities_are_rejected() {
        assert_eq!(
            check_start(0x40_0000, 0x80_1000, 0),
            Err(Error::InvalidArgs)
        );
        assert_eq!(
            check_start(0x40_0000, 0x80_1000, PRIORITY_LEVELS),
            Err(Error::InvalidArgs)
        );
    }

    #[test]
    fn message_buffer_is_a_page_in_the_lower_half() {
        for va in [PAGE_SIZE, 0x100_0000, TOP - PAGE_SIZE] {
            assert_eq!(check_buffer(va), Ok(()));
        }
        for va in [0, 8, 0x100_0800, TOP, TOP + PAGE_SIZE, !(PAGE_SIZE - 1)] {
            assert_eq!(check_buffer(va), Err(Error::InvalidArgs));
        }
    }

    #[test]
    fn shares_come_in_pairs_within_their_bounds() {
        assert_eq!(shares_arg(0, 0, 1024, 8192), Ok((0, 0)));
        assert_eq!(shares_arg(1, 1, 1024, 8192), Ok((1, 1)));
        assert_eq!(shares_arg(1024, 8192, 1024, 8192), Ok((1024, 8192)));
        for (n, t) in [
            (1, 0),
            (0, 1),
            (1025, 1),
            (1, 8193),
            (u64::MAX, 1),
            (1 << 32 | 1, 1),
        ] {
            assert_eq!(shares_arg(n, t, 1024, 8192), Err(Error::InvalidArgs));
        }
    }
}
