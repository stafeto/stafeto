// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! object_info and debug_write (spec 11, 16).

use super::{Args, Values, call_maxima, caller, lookup};
use crate::memory;
use crate::mm::{pages, phys};
use crate::object::Object;
use crate::process;
use crate::thread::{self, Thread};
use crate::{channel, cleanup, irq, sched, session, timer};
use abi::{Error, KernelStats, ProcessHandles, ProcessMemory, Rights};
use core::ptr::NonNull;
use kcore::args::{inline_len_arg, reserved_arg};

/// The rights SELF_THREAD may grant: those the creator of a thread gets
/// from thread_create, so a thread gets nothing on itself that its creator
/// did not have.
const SELF_RIGHTS: Rights = abi::OWNER_RIGHTS;

/// object_info(x0 handle, x1 kind, x2 reserved and 0): each kind has a
/// function of its own, which checks x2 first (INVALID_ARGS) and then the
/// handle; an unknown kind is INVALID_ARGS.
///
/// For a process handle with any rights: PROCESS_STATE returns
/// abi::ProcessState::to_words in x1-x4, PROCESS_MEMORY the quota
/// (abi::ProcessMemory) and PROCESS_HANDLES the table (abi::ProcessHandles)
/// in x1-x3, and PROCESS_TIME in x1 the counter ticks the process's threads
/// have run.
///
/// KERNEL_STATS takes the system resource with KSTATS and returns
/// abi::KernelStats in x1-x9 (spec 16). MEMORY takes a memory object's
/// handle, a device window's too, with any rights and returns
/// abi::MemoryInfo in x1-x4 and in x5 abi::MEMORY_WRITE_COMBINE and abi::MEMORY_CLEANED or 0. THREAD_STATE takes a thread's handle and
/// returns abi::ThreadInfo in x1-x4, the ticks the thread has run in x5 (from
/// each return to EL0, the entries for interrupts and the switches left out),
/// those of them it spent in the kernel in x6 and the times the kernel took
/// it off the CPU while it was ready in x7.
/// CHANNEL takes a channel's handle, a labelled copy too, and returns
/// abi::ChannelInfo in x1-x4; IRQ an interrupt binding's and returns
/// abi::IrqInfo in x1-x9; MSI_DEVICE an MSI device's and returns
/// abi::MsiInfo in x1-x3; BUDGET a time budget's and returns
/// abi::BudgetInfo in x1-x8 (any right, none needed).
///
/// CPU takes x0 zero and in x2 a CPU that is up, and returns the counts of
/// that CPU (abi::INFO_CPU). CPU_TIMERS takes the system resource with KSTATS
/// and in x2 such a CPU, and returns its timers (abi::INFO_CPU_TIMERS). PROCESS_SHARES takes a process and returns the
/// shares of thread numbers and timer places in x1-x7 (spec 7.5). STAMPS
/// (the feature `stamps`) takes the system resource with KSTATS and returns
/// records of the time stamp ring of one CPU (abi::INFO_STAMPS); any other
/// kernel answers INVALID_ARGS.
///
/// LABEL takes a labelled copy of a channel and in x2 a handle of that
/// channel with RECEIVE, and returns the copy's label in x1, O(1):
/// ACCESS_DENIED for a copy of another channel, WRONG_TYPE for a channel
/// handle without a label (the lookup of x2 comes first).
///
/// THREAD_PLACE takes a thread's handle and in x2 the system resource with KSTATS, and returns
/// abi::ThreadPlace in x1-x8 (tasks/2026-11-20-thread-place-kernel-decision.md).
///
/// SELF_THREAD requires x0 zero and x2 a subset of MANAGE | DUPLICATE |
/// TRANSFER, the rights the creator of a thread gets from thread_create,
/// and returns a new owned handle of those rights to the actual caller. Its
/// handle-table insertion is paid by that process; failure retains no new
/// reference. THREAD_CURRENT requires x2 zero and compares the supplied
/// Thread object with the caller, returning only bool 0/1. Both preserve
/// registers outside their one-word result.
///
/// LOG takes the system resource with KSTATS, takes up to abi::LOG_BATCH
/// records of the kernel log into the start of the caller's message buffer
/// and returns abi::LogBatch in x1-x3 (spec 16.3, crate::log::take).
#[inline(never)]
pub(super) fn object_info(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    match a[1] {
        abi::INFO_PROCESS_STATE => process_state(thread, a),
        abi::INFO_PROCESS_MEMORY => process_memory(thread, a),
        abi::INFO_PROCESS_HANDLES => process_handles(thread, a),
        abi::INFO_PROCESS_TIME => process_time(thread, a),
        abi::INFO_KERNEL_STATS => kernel_stats_info(thread, a),
        abi::INFO_MEMORY => memory_info(thread, a),
        abi::INFO_THREAD_SELF => thread_self(thread, a),
        abi::INFO_THREAD_CURRENT => thread_current(thread, a),
        abi::INFO_THREAD_STATE => thread_state(thread, a),
        abi::INFO_CHANNEL => channel_info(thread, a),
        abi::INFO_IRQ => irq_info(thread, a),
        abi::INFO_MSI_DEVICE => msi_info(thread, a),
        abi::INFO_BUDGET => budget_info(thread, a),
        abi::INFO_THREAD_PLACE => thread_place(thread, a),
        abi::INFO_LABEL => label_info(thread, a),
        abi::INFO_LOG => log_info(thread, a),
        abi::INFO_CPU => cpu_info(thread, a),
        abi::INFO_PROCESS_SHARES => process_shares(thread, a),
        abi::INFO_DMA_PAGES => dma_pages(thread, a),
        abi::INFO_MEMORY_PRESENT => memory_present(thread, a),
        abi::INFO_MSI => msi_machine(thread, a),
        abi::INFO_DEBUG_EVENT => debug_event(thread, a),
        abi::INFO_DEBUG_THREAD => debug_thread(thread, a),
        abi::INFO_DEBUG_MAPPING => debug_mapping(thread, a),
        abi::INFO_CPU_TIMERS => cpu_timers(thread, a),
        #[cfg(feature = "stamps")]
        abi::INFO_STAMPS => stamps_info(thread, a),
        #[cfg(feature = "stamps")]
        abi::INFO_PROCESS_SERIAL => process_serial(thread, a),
        _ => Err(Error::InvalidArgs),
    }
}

/// DEBUG_EVENT: x2 reserved; the session's event and state.
fn debug_event(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[2])?;
    let s = lookup(thread, a[0], Rights::MANAGE, Object::debug)?;
    Ok(Values::new(&crate::debug::event(s).to_words()))
}

/// DEBUG_THREAD: the thread of the debugged process with the smallest number
/// past x2. O(1): the list of threads has at most abi::MAX_THREADS.
fn debug_thread(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let s = lookup(thread, a[0], Rights::MANAGE, Object::debug)?;
    let target = crate::debug::target(s);
    let Some((n, t)) = process::next_thread(target, a[2]) else {
        return Ok(Values::new(&[0; 6]));
    };
    let (info, ..) = thread::info(t);
    Ok(Values::new(&[
        n,
        info.state.code(),
        info.priority.into(),
        thread::cpu_of(t) as u64,
        0,
        0,
    ]))
}

/// DEBUG_MAPPING: the first mapping of the debugged process that ends past
/// x2. O(1): the table has abi::MAX_MAPPINGS entries.
fn debug_mapping(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let s = lookup(thread, a[0], Rights::MANAGE, Object::debug)?;
    let found = process::next_mapping(crate::debug::target(s), a[2]);
    let words = found.map_or([0; 6], |(start, pages, access, object)| {
        let kind = if memory::is_window(object) || memory::is_write_combined(object) {
            abi::DEBUG_DEVICE
        } else if memory::is_lazy(object) {
            abi::DEBUG_LAZY
        } else {
            abi::DEBUG_MEMORY
        };
        [start, pages, access as u64, kind, 0, 0]
    });
    Ok(Values::new(&words))
}

/// PROCESS_STATE: x2 reserved; the process's state words.
fn process_state(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[2])?;
    let p = lookup(thread, a[0], Rights::NONE, Object::process)?;
    // SAFETY: the handle holds the process.
    let state = unsafe { p.as_ref() }.state();
    Ok(Values::new(&state.to_words()))
}

/// PROCESS_MEMORY: x2 reserved; the quota of the process.
fn process_memory(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[2])?;
    let q = process::quota(lookup(thread, a[0], Rights::NONE, Object::process)?);
    let memory = ProcessMemory {
        quota: q.limit(),
        used: q.used(),
        returned: q.returned(),
    };
    Ok(Values::new(&memory.to_words()))
}

/// PROCESS_HANDLES: x2 reserved; the handle table of the process.
fn process_handles(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[2])?;
    let (live, retired, limit) =
        process::handle_counts(lookup(thread, a[0], Rights::NONE, Object::process)?);
    let handles = ProcessHandles {
        live: live.into(),
        retired: retired.into(),
        limit: limit.into(),
    };
    Ok(Values::new(&handles.to_words()))
}

/// PROCESS_TIME: x2 reserved; the ticks the process's threads have run,
/// and those of them spent in the kernel.
fn process_time(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[2])?;
    let p = lookup(thread, a[0], Rights::NONE, Object::process)?;
    let (ran, kernel) = process::cpu_time(p);
    Ok(Values::new(&[ran, kernel]))
}

/// KERNEL_STATS: x2 is 0, or 1 for the call maxima in the buffer.
fn kernel_stats_info(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    if a[2] > 1 {
        return Err(Error::InvalidArgs);
    }
    lookup(thread, a[0], Rights::KSTATS, Object::resource)?;
    if a[2] == 1 {
        if thread::buffer_page(thread).is_none() {
            return Err(Error::InvalidArgs);
        }
        thread::write_words(thread, 0, &call_maxima());
    }
    Ok(Values::new(&kernel_stats().to_words()))
}

/// MEMORY: x2 reserved; a memory object's or device window's counts.
fn memory_info(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[2])?;
    let m = lookup(thread, a[0], Rights::NONE, Object::memory)?;
    let w = memory::info(m).to_words();
    let mut kind = 0;
    if memory::is_write_combined(m) {
        kind |= abi::MEMORY_WRITE_COMBINE;
    }
    if memory::is_cleaned(m) && !cfg!(feature = "break-cleaned-info") {
        kind |= abi::MEMORY_CLEANED;
    }
    Ok(Values::new(&[w[0], w[1], w[2], w[3], kind]))
}

/// SELF_THREAD: the one kind that acts. It inserts a new owned handle of the
/// caller's own thread into the caller's table, with the rights in x2.
fn thread_self(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[0])?;
    if a[2] & !u64::from(SELF_RIGHTS.0) != 0 {
        return Err(Error::InvalidArgs);
    }
    let process = super::caller(thread);
    process::check_alive(process)?;
    process::handle_room(process)?;
    let handle = process::insert_handle(
        process,
        Object::Thread(thread),
        // Checked above: a subset of SELF_RIGHTS, so within u32.
        Rights(a[2] as u32),
    )?;
    Ok(Values::new(&[handle.0]))
}

/// THREAD_CURRENT: x2 reserved; whether the thread of the handle is the caller.
fn thread_current(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[2])?;
    let supplied = lookup(thread, a[0], Rights::NONE, Object::thread)?;
    Ok(Values::new(&[u64::from(supplied == thread)]))
}

/// THREAD_STATE: x2 reserved; a thread's state words.
fn thread_state(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[2])?;
    let t = lookup(thread, a[0], Rights::NONE, Object::thread)?;
    let (info, ran, kernel, preempts) = thread::info(t);
    let [a1, a2, a3, a4] = info.to_words();
    Ok(Values::new(&[a1, a2, a3, a4, ran, kernel, preempts]))
}

/// THREAD_PLACE: x2 is the system resource with KSTATS (looked up first, as for LABEL), x0 a thread
/// handle with any rights. Diagnostic (abi::INFO_THREAD_PLACE): the words of x4-x7 are the CPU's
/// own and read with no lock, so they agree with x2 only roughly.
fn thread_place(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    lookup(thread, a[2], Rights::KSTATS, Object::resource)?;
    let t = lookup(thread, a[0], Rights::NONE, Object::thread)?;
    Ok(Values::new(&thread::place(t).to_words()))
}

/// CHANNEL: x2 reserved; a channel's counts.
fn channel_info(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[2])?;
    let c = lookup(thread, a[0], Rights::NONE, Object::channel)?;
    Ok(Values::new(&channel::info(c).to_words()))
}

/// IRQ: x2 reserved; an interrupt binding's counts.
fn irq_info(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[2])?;
    let b = lookup(thread, a[0], Rights::NONE, Object::irq)?;
    Ok(Values::new(&irq::info(b).to_words()))
}

/// BUDGET: x2 reserved; a time budget's words (abi::BudgetInfo).
fn budget_info(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[2])?;
    let b = lookup(thread, a[0], Rights::NONE, Object::budget)?;
    Ok(Values::new(&crate::budget::info(b).to_words()))
}

/// MSI_DEVICE: x2 reserved; the DeviceID, the events and the bound events.
fn msi_info(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[2])?;
    let m = lookup(thread, a[0], Rights::NONE, Object::msi)?;
    Ok(Values::new(&crate::msi::info(m).to_words()))
}

/// MSI: x0 the system resource with DEVICE, x2 reserved; 1 when the kernel
/// delivers message interrupts, 0 when the machine has none.
fn msi_machine(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[2])?;
    lookup(thread, a[0], Rights::DEVICE, Object::resource)?;
    Ok(Values::new(&[u64::from(crate::arch::its::present())]))
}

/// DMA_PAGES: x0 an MSI device with MANAGE, x2 the number of a pin, x3 the
/// first page and x4 the count, 1 to abi::DMA_PAGES_MAX: the addresses of
/// the pages a device reads them at, one word each, go to the start of the
/// caller's message buffer, and x1 returns the count. INVALID_ARGS for a
/// number with no pin, a range past the end of the object, a count outside
/// the bounds and a caller with no message buffer (kernel decision llq,
/// 2026-12-18). No page descriptor is written and no barrier made; the lists
/// are read once for the run.
fn dma_pages(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let device = lookup(thread, a[0], Rights::MANAGE, Object::msi)?;
    if !(1..=abi::DMA_PAGES_MAX).contains(&a[4]) || thread::buffer_page(thread).is_none() {
        return Err(Error::InvalidArgs);
    }
    let object = crate::msi::pinned(device, a[2]).ok_or(Error::InvalidArgs)?;
    let end = a[3].checked_add(a[4]).ok_or(Error::InvalidArgs)?;
    if end > memory::pages(object) as u64 {
        return Err(Error::InvalidArgs);
    }
    let mut frames = [0u64; abi::DMA_PAGES_MAX as usize];
    let count = a[4] as usize;
    memory::frames(object, a[3] as usize, &mut frames[..count]);
    thread::write_words(thread, 0, &frames[..count]);
    Ok(Values::new(&[a[4]]))
}

/// MEMORY_PRESENT: x0 a lazy memory object, x3 the first page, x4 the count
/// of pages, 1 to abi::PRESENT_PAGES_MAX: one bit for each page, set when it
/// has its frame, go to the start of the caller's message buffer, and x1
/// returns how many have one. INVALID_ARGS for an object that is not lazy,
/// a range past its end, a count outside the bounds and a caller with no
/// message buffer (kernel decision lazy, 2026-12-21). No page changes; the
/// list is read once for the run, in one section, constant: at most
/// abi::PRESENT_PAGES_MAX looks.
fn memory_present(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let m = lookup(thread, a[0], Rights::NONE, Object::memory)?;
    reserved_arg(a[2])?;
    if !(1..=abi::PRESENT_PAGES_MAX).contains(&a[4])
        || thread::buffer_page(thread).is_none()
        || !memory::is_lazy(m)
    {
        return Err(Error::InvalidArgs);
    }
    let end = a[3].checked_add(a[4]).ok_or(Error::InvalidArgs)?;
    if end > memory::pages(m) as u64 {
        return Err(Error::InvalidArgs);
    }
    let mut bits = [0u64; abi::PRESENT_PAGES_MAX as usize / 64];
    let count = a[4] as usize;
    let present = memory::present_bits(m, a[3] as usize, count, &mut bits[..count.div_ceil(64)]);
    thread::write_words(thread, 0, &bits[..count.div_ceil(64)]);
    Ok(Values::new(&[present as u64, u64::from(memory::faults(m))]))
}

/// LABEL: x2 is a handle of the channel of the labelled copy in x0, with
/// RECEIVE (looked up first).
fn label_info(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let own = lookup(thread, a[2], Rights::RECEIVE, Object::channel)?;
    let s = lookup(thread, a[0], Rights::NONE, Object::session)?;
    if session::channel(s) != own {
        return Err(Error::AccessDenied);
    }
    Ok(Values::new(&[session::label(s)]))
}

/// LOG: x2 is 0 to take the records of this CPU's ring, or a cursor plus 1 to
/// peek at them; with k > 0 in the top byte of x2 (bits 56-63, SMP stage 4)
/// the peek reads the ring of the kth other CPU, INVALID_ARGS for a k past
/// the CPUs, or abi::LOG_BOOT for the boot log; with abi::LOG_PEEK_SEEN set as well, and a caller with a device
/// window, it counts as shown (the ring's `seen` cursor). A take is of the
/// CPU's own ring alone.
fn log_info(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    lookup(thread, a[0], Rights::KSTATS, Object::resource)?;
    let (k, cursor) = (
        a[2] >> abi::LOG_OTHER_SHIFT,
        a[2] & (abi::LOG_PEEK_SEEN - 1),
    );
    if k == abi::LOG_BOOT {
        // The boot log: a read of the one log of the system, which moves
        // nothing, so the mark of the console's read is refused.
        if cursor == 0 || a[2] & abi::LOG_PEEK_SEEN != 0 {
            return Err(Error::InvalidArgs);
        }
        let (batch, next) = crate::log::boot_peek(thread, cursor - 1);
        let [count, lost, left] = batch.to_words();
        return Ok(Values::new(&[count, lost, left, next + 1]));
    }
    if k != 0 {
        if cursor == 0 {
            return Err(Error::InvalidArgs);
        }
        // Only the console, a process with a device window, moves the
        // ring's `seen` cursor: any other holder of KSTATS looks.
        let advance =
            a[2] & abi::LOG_PEEK_SEEN != 0 && crate::process::has_device_window(caller(thread));
        let (batch, next) = usize::try_from(k)
            .ok()
            .and_then(|k| crate::log::peek_other(thread, k, cursor - 1, advance))
            .ok_or(Error::InvalidArgs)?;
        let [count, lost, left] = batch.to_words();
        return Ok(Values::new(&[count, lost, left, next + 1]));
    }
    if a[2] == 0 {
        Ok(Values::new(&crate::log::take(thread).to_words()))
    } else {
        let (batch, next) = crate::log::peek(thread, a[2] - 1);
        let [count, lost, left] = batch.to_words();
        Ok(Values::new(&[count, lost, left, next + 1]))
    }
}

/// STAMPS (the feature `stamps`): x2 is the CPU in the bits from
/// abi::STAMPS_CPU_SHIFT and the first record wanted below them
/// (abi::INFO_STAMPS). INVALID_ARGS for a CPU that is not up or has no ring.
#[cfg(feature = "stamps")]
fn stamps_info(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    lookup(thread, a[0], Rights::KSTATS, Object::resource)?;
    // STAMPS_DEADLINE is every bit set, so it is tested before the bit of THREAD_PROCESS.
    if a[2] == abi::STAMPS_DEADLINE {
        crate::stamps::deadline(a[3]);
        return Ok(Values::none());
    }
    if a[2] & abi::STAMPS_THREAD_PROCESS != 0 {
        return thread_process(a);
    }
    // The counters and the serial of a process go in registers.
    let in_registers =
        a[2] & (abi::STAMPS_PC | abi::STAMPS_PC_STATS | abi::STAMPS_PC_PROCESS) > abi::STAMPS_PC;
    if !in_registers && thread::buffer_page(thread).is_none() {
        return Err(Error::InvalidArgs);
    }
    let cpu = usize::try_from(a[2] >> abi::STAMPS_CPU_SHIFT).map_err(|_| Error::InvalidArgs)?;
    if a[2] & abi::STAMPS_FREEZE != 0 {
        crate::stamps::freeze();
    }
    let first = a[2] & (abi::STAMPS_FIRST_LIMIT - 1);
    if a[2] & abi::STAMPS_PC != 0 {
        return pc_info(thread, a, cpu, first);
    }
    let b = crate::stamps::read(cpu, first, |i, words| {
        thread::write_words(thread, i * abi::STAMPS_RECORD, &words)
    })
    .ok_or(Error::InvalidArgs)?;
    Ok(Values::new(&[b.count, b.next, b.head, b.torn]))
}

/// STAMPS with `STAMPS_THREAD_PROCESS`: x3 is a thread number of the system table, and the reply
/// is the serial of the process of the thread that holds the number now, 0 for a free number.
/// x2 holds no other bit. INVALID_ARGS for a number the table has no place for. O(1) under OBJ.
#[cfg(feature = "stamps")]
fn thread_process(a: &Args) -> Result<Values, Error> {
    if a[2] != abi::STAMPS_THREAD_PROCESS || a[3] >= thread::THREADS as u64 {
        return Err(Error::InvalidArgs);
    }
    // SAFETY: a taken number holds a live thread, which holds its process.
    let serial = sched::thread_on(a[3] as usize)
        .map_or(0, |t| process::serial(unsafe { t.as_ref() }.process()));
    Ok(Values::new(&[u64::from(serial)]))
}

/// PROCESS_SERIAL (the feature `stamps`): x2 reserved; the serial of the process, which its
/// handle must hold with MANAGE: the creator of a process sees it, and nobody else.
#[cfg(feature = "stamps")]
fn process_serial(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[2])?;
    let p = lookup(thread, a[0], Rights::MANAGE, Object::process)?;
    Ok(Values::new(&[u64::from(process::serial(p))]))
}

/// STAMPS with `STAMPS_PC` (the feature `stamps-pc`): the samples of the
/// program counter of CPU `cpu` from `first` on, or with `STAMPS_PC_STATS`
/// the counters of its sampler, or with `STAMPS_PC_PROCESS` the serial of the
/// process of the thread (or process) whose handle is x3.
#[cfg(feature = "stamps-pc")]
fn pc_info(thread: NonNull<Thread>, a: &Args, cpu: usize, first: u64) -> Result<Values, Error> {
    if a[2] & abi::STAMPS_PC_PROCESS != 0 {
        let process = match lookup(thread, a[3], Rights::NONE, Object::thread) {
            // SAFETY: the handle holds the thread, and the thread its process.
            Ok(t) => unsafe { t.as_ref() }.process(),
            Err(_) => lookup(thread, a[3], Rights::NONE, Object::process)?,
        };
        return Ok(Values::new(&[u64::from(
            crate::process::serial(process) as u16
        )]));
    }
    if a[2] & abi::STAMPS_PC_STATS != 0 {
        let counts = crate::stamps::pc_stats(cpu).ok_or(Error::InvalidArgs)?;
        return Ok(Values::new(&counts));
    }
    let b = crate::stamps::pc_read(cpu, first, |i, words| {
        thread::write_words(thread, i * abi::STAMPS_RECORD, &words)
    })
    .ok_or(Error::InvalidArgs)?;
    Ok(Values::new(&[b.count, b.next, b.head, b.torn]))
}

#[cfg(all(feature = "stamps", not(feature = "stamps-pc")))]
fn pc_info(_: NonNull<Thread>, _: &Args, _: usize, _: u64) -> Result<Values, Error> {
    Err(Error::InvalidArgs)
}

/// CPU: x0 and x1's reserved word are 0 and x2 is a CPU that is up; its
/// counts, read without a lock (abi::INFO_CPU): the CPUs up, the ticks
/// since it started, asleep and in entries, the caller's CPU and the CPU
/// mask of the caller's process.
fn cpu_info(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[0])?;
    let index = usize::try_from(a[2]).map_err(|_| Error::InvalidArgs)?;
    let (cpus, [since, idle, system]) = sched::cpu_time(index).ok_or(Error::InvalidArgs)?;
    Ok(Values::new(&[
        cpus as u64,
        since,
        idle,
        system,
        crate::arch::cpu::this().index() as u64,
        process::cpus(super::caller(thread)),
    ]))
}

/// CPU_TIMERS: x0 the system resource with KSTATS, x2 a CPU that is up; `abi::CpuTimers`.
fn cpu_timers(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    lookup(thread, a[0], Rights::KSTATS, Object::resource)?;
    let index = usize::try_from(a[2]).map_err(|_| Error::InvalidArgs)?;
    let timers = sched::cpu_timers(index).ok_or(Error::InvalidArgs)?;
    Ok(Values::new(&timers.to_words()))
}

/// PROCESS_SHARES: x2 reserved; the shares of thread numbers and timer
/// places of the process (spec 7.5).
fn process_shares(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    reserved_arg(a[2])?;
    let shares = process::shares(lookup(thread, a[0], Rights::NONE, Object::process)?);
    Ok(Values::new(&shares.to_words()))
}

/// What the kernel counts about itself, for KERNEL_STATS: the scheduler's
/// idle time and latencies, the cleanup queue, the frames, the pages of
/// the pools and of the page logs of their payers, and the longest portion
/// of firings of timers.
fn kernel_stats() -> KernelStats {
    let s = sched::stats();
    KernelStats {
        idle: s.idle,
        idle_latency: s.idle_latency,
        irq_latency: s.irq_latency,
        cleanup_queue: cleanup::len(),
        longest_portion: cleanup::longest(),
        free_frames: phys::free_frames(),
        pool_pages: pages::taken() as u64,
        longest_firing: timer::longest_firing(),
        entry_to_poll: sched::longest_entry_to_poll(),
    }
}

/// debug_write(x0 system resource with DEBUG, x1 length up to 64, x2-x9
/// the bytes as abi::inline_words packs them): puts the bytes into the
/// kernel log as one record, and while the kernel has the console's port
/// writes them there at once, interrupts masked (spec 3.2, 16.3); returns
/// their count in x1.
#[inline(never)]
pub(super) fn debug_write(thread: NonNull<Thread>, a: &Args) -> Result<Values, Error> {
    let len = inline_len_arg(a[1])?;
    lookup(thread, a[0], Rights::DEBUG, Object::resource)?;
    let words: &[u64; 8] = a[2..].try_into().expect("x2-x9");
    let text = &abi::inline_bytes(words)[..len];
    #[cfg(feature = "smp-measure")]
    match text {
        b"smp-measure reset" => {
            crate::smpm::reset();
            return Ok(Values::new(&[a[1]]));
        }
        b"smp-measure poll" => {
            crate::smpm::report_poll();
            return Ok(Values::new(&[a[1]]));
        }
        b"smp-measure report" => {
            crate::smpm::report();
            return Ok(Values::new(&[a[1]]));
        }
        _ => {}
    }
    #[cfg(feature = "idle-probe")]
    match text {
        b"idle-probe arm" => {
            crate::idle::arm();
            return Ok(Values::new(&[a[1]]));
        }
        b"idle-probe unwatch" => {
            crate::idle::watch(false);
            return Ok(Values::new(&[a[1]]));
        }
        b"idle-probe arm-place" => {
            crate::idle::arm_place();
            return Ok(Values::new(&[a[1]]));
        }
        b"idle-probe disarm" => {
            crate::idle::disarm();
            return Ok(Values::new(&[a[1]]));
        }
        // The break this kernel has (0 none, 1 drain, 2 bell), in x1.
        b"idle-probe which" => {
            return Ok(Values::new(&[crate::idle::which_break() as u64]));
        }
        // A command-less ask to CPU 1 to enter the kernel: how the test of the place of a thread
        // recovers the CPU a break left deaf.
        b"idle-probe kick" => {
            // `kick` asks another CPU: from CPU 1 itself it would stop a debug build.
            if crate::arch::cpu::this().index() == 1 {
                return Err(Error::InvalidArgs);
            }
            crate::cmd::kick(1);
            crate::cmd::flush_posted();
            return Ok(Values::new(&[a[1]]));
        }
        _ => {}
    }
    crate::log::text(text);
    Ok(Values::new(&[a[1]]))
}
