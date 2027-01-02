// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The stafeto kernel interface shared by the kernel and programs (spec 5,
//! 6, 8, 11, 12, 13.3): handle layout, rights, system call numbers and
//! where their arguments and results go, what `receive` returns, the
//! layout of a thread's message buffer, init's first handles, scheduling
//! policies and error codes; the time scale of the kernel and the
//! programs (`time`); and the data cache lines a maintenance covers
//! (`cache`).

#![cfg_attr(not(test), no_std)]

pub mod cache;
pub mod time;

/// A process's name for a kernel object (spec 5.1): the low 16 bits index
/// its handle table, the high 48 bits carry the entry's generation. The
/// layout belongs to the kernel; programs treat the value as opaque.
/// Generations start at 1, so no handle is zero.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Handle(pub u64);

impl Handle {
    pub const INDEX_BITS: u32 = 16;
    pub const GENERATION_BITS: u32 = u64::BITS - Self::INDEX_BITS;
    pub const MAX_INDEX: u32 = (1 << Self::INDEX_BITS) - 1;
    /// An entry freed at this generation is retired, never reused.
    pub const MAX_GENERATION: u64 = (1 << Self::GENERATION_BITS) - 1;
    pub const INVALID: Handle = Handle(0);

    pub const fn new(index: u32, generation: u64) -> Handle {
        Handle(
            ((generation & Self::MAX_GENERATION) << Self::INDEX_BITS)
                | (index & Self::MAX_INDEX) as u64,
        )
    }

    pub const fn index(self) -> u32 {
        (self.0 & Self::MAX_INDEX as u64) as u32
    }

    pub const fn generation(self) -> u64 {
        self.0 >> Self::INDEX_BITS
    }
}

/// What a handle allows (spec 5.2). A copy carries a subset, never more.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rights(pub u32);

impl Rights {
    pub const NONE: Rights = Rights(0);
    pub const DUPLICATE: Rights = Rights(1 << 0);
    pub const TRANSFER: Rights = Rights(1 << 1);
    pub const SEND: Rights = Rights(1 << 2);
    pub const NOTIFY: Rights = Rights(1 << 3);
    pub const RECEIVE: Rights = Rights(1 << 4);
    pub const MAP_READ: Rights = Rights(1 << 5);
    pub const MAP_WRITE: Rights = Rights(1 << 6);
    pub const MAP_EXEC: Rights = Rights(1 << 7);
    pub const MANAGE: Rights = Rights(1 << 8);
    pub const DEVICE: Rights = Rights(1 << 9);
    /// On the system resource: the right to write to the console of the
    /// kernel (`debug_write`). On a process: the right to open a debug
    /// session on it (`debug_attach`).
    pub const DEBUG: Rights = Rights(1 << 10);
    pub const KSTATS: Rights = Rights(1 << 11);
    /// On the system resource: the right to make time budgets (spec 8,
    /// `budget_create`). On a budget: the right to bind it to a thread.
    /// Only init's handle to the system resource has it at boot.
    pub const BUDGET: Rights = Rights(1 << 12);
    /// On the system resource: the right to reset the machine, through the
    /// watchdog (`Call::Watchdog`): the holder arms it and can stop feeding.
    /// Only init's handle to the system resource has it at boot, and init
    /// gives no copy that carries it.
    pub const WATCHDOG: Rights = Rights(1 << 13);
    /// Every right there is: `handle_duplicate` fails any other bit with
    /// INVALID_ARGS.
    pub const ALL: Rights = Rights((1 << 14) - 1);

    pub const fn union(self, other: Rights) -> Rights {
        Rights(self.0 | other.0)
    }

    pub const fn contains(self, other: Rights) -> bool {
        self.0 & other.0 == other.0
    }
}

impl core::ops::BitOr for Rights {
    type Output = Rights;
    fn bitor(self, other: Rights) -> Rights {
        self.union(other)
    }
}

/// Rights of the handle that `process_create` returns: OWNER_RIGHTS and
/// DEBUG, the right of the creator to debug what it made.
pub const PROCESS_RIGHTS: Rights = Rights(OWNER_RIGHTS.0 | Rights::DEBUG.0);

/// Rights of the handle of a debug session that `debug_attach` returns.
/// No DUPLICATE: one process closes a session.
pub const SESSION_RIGHTS: Rights = Rights(Rights::MANAGE.0 | Rights::TRANSFER.0);

/// Rights of the handle that `thread_create`,
/// `timer_create` or `irq_bind` returns, and of init's handles to its own
/// process and first thread.
pub const OWNER_RIGHTS: Rights =
    Rights(Rights::DUPLICATE.0 | Rights::TRANSFER.0 | Rights::MANAGE.0);

/// Rights of the handle that `channel_create` returns (spec 5.2): SEND for
/// requests (milestone 1.3c), NOTIFY, RECEIVE, DUPLICATE and TRANSFER.
pub const CHANNEL_RIGHTS: Rights = Rights(
    Rights::SEND.0
        | Rights::NOTIFY.0
        | Rights::RECEIVE.0
        | Rights::DUPLICATE.0
        | Rights::TRANSFER.0,
);

/// Rights of the handle that `mem_create` returns (spec 5.2, 7.3): the
/// three rights of mapping, DUPLICATE and TRANSFER. A memory object has no
/// MANAGE: nothing is done with it but mappings and transfers.
pub const MEMORY_RIGHTS: Rights = Rights(
    Rights::MAP_READ.0
        | Rights::MAP_WRITE.0
        | Rights::MAP_EXEC.0
        | Rights::DUPLICATE.0
        | Rights::TRANSFER.0,
);

/// Rights of the handle that `mem_create` with MEM_LAZY returns (spec 7.3):
/// mapping R or RW, DUPLICATE and TRANSFER; the pages never run. Another
/// process than the payer may map the object read-only alone (`fork` gives
/// the child the parent's stacks that way, to read the pages that have frames):
/// a touch there takes no frame and charges nothing, and a mapping that writes
/// or runs is INVALID_ARGS or ACCESS_DENIED.
pub const LAZY_MEMORY_RIGHTS: Rights =
    Rights(Rights::MAP_READ.0 | Rights::MAP_WRITE.0 | Rights::DUPLICATE.0 | Rights::TRANSFER.0);

/// Rights of the handle that `mem_create` with MEM_CONTIGUOUS returns
/// (spec 7.3): its pages are a device's buffers, mapped R or RW and handed
/// to a driver, and never run, so a mapping RX fails with ACCESS_DENIED.
pub const DMA_MEMORY_RIGHTS: Rights =
    Rights(Rights::MAP_READ.0 | Rights::MAP_WRITE.0 | Rights::DUPLICATE.0 | Rights::TRANSFER.0);

/// Rights of the handle that `device_window_create` returns (spec 5.2,
/// 7.4): a window maps R or RW and travels; the registers of a device are
/// never run.
pub const WINDOW_RIGHTS: Rights =
    Rights(Rights::MAP_READ.0 | Rights::MAP_WRITE.0 | Rights::DUPLICATE.0 | Rights::TRANSFER.0);

/// Rights of init's handle to the boot image (spec 13.1, 13.3): a memory
/// object that maps read-only and travels, never written or run in place.
pub const INIT_BOOT_IMAGE_RIGHTS: Rights =
    Rights(Rights::MAP_READ.0 | Rights::DUPLICATE.0 | Rights::TRANSFER.0);

/// Rights of init's handle to the system resource (spec 13.3).
pub const INIT_RESOURCE_RIGHTS: Rights = Rights(
    Rights::DEVICE.0
        | Rights::DEBUG.0
        | Rights::KSTATS.0
        | Rights::BUDGET.0
        | Rights::WATCHDOG.0
        | Rights::DUPLICATE.0
        | Rights::TRANSFER.0,
);

/// Rights of the handle that `budget_create` returns (spec 8): to bind the
/// budget to a thread, and to pass it on.
pub const BUDGET_RIGHTS: Rights =
    Rights(Rights::BUDGET.0 | Rights::DUPLICATE.0 | Rights::TRANSFER.0);

/// The most replenishments a time budget keeps pending at once
/// (`budget_create` x6), as `_POSIX_SS_REPL_MAX`.
pub const SS_REPL_MAX: u64 = 4;

/// The bounds of the period of `Call::Watchdog`.
pub const WATCHDOG_MIN_NS: u64 = 1_000_000_000;
pub const WATCHDOG_MAX_NS: u64 = 60_000_000_000;

/// The least budget, the least period and the longest period `budget_create`
/// accepts, in nanoseconds (spec 8).
pub const MIN_BUDGET_NS: u64 = 10_000;
pub const MIN_PERIOD_NS: u64 = 100_000;
/// The longest period `budget_create` accepts, a minute in nanoseconds (spec
/// 8): its ticks, and the sums with the time now, fit a word at any counter
/// the kernel knows.
pub const MAX_PERIOD_NS: u64 = 60_000_000_000;

/// Init's first handles (spec 13.3): the kernel puts them in the first
/// entries of init's table, so each has generation 1.
pub const INIT_RESOURCE: Handle = Handle::new(0, 1);
pub const INIT_PROCESS: Handle = Handle::new(1, 1);
pub const INIT_THREAD: Handle = Handle::new(2, 1);
/// The boot image as a memory object over its frames, whole pages, with
/// INIT_BOOT_IMAGE_RIGHTS.
pub const INIT_BOOT_IMAGE: Handle = Handle::new(3, 1);
/// One page of memory with the boot seed (spec 13.3): a u32 length in
/// little endian at offset 0, then that many bytes from the
/// `/chosen/rng-seed` of the device tree, at most `INIT_SEED_MAX`. The
/// handle is there on every platform, with length 0 when the tree has no
/// seed; the rest of the page is zero. The kernel clears the seed in the
/// tree and in its own memory before init runs. With INIT_SEED_RIGHTS.
pub const INIT_SEED: Handle = Handle::new(4, 1);
/// The most seed bytes in the page of INIT_SEED.
pub const INIT_SEED_MAX: usize = 64;
/// Rights of INIT_SEED: maps R or RW and travels, so that init can pass
/// the page to the entropy service and take it back to wipe.
pub const INIT_SEED_RIGHTS: Rights =
    Rights(Rights::MAP_READ.0 | Rights::MAP_WRITE.0 | Rights::DUPLICATE.0 | Rights::TRANSFER.0);

/// One page of memory with the identity seed of the server (stafeto-design
/// tasks/2026-12-22-vpn-keys-decision.md, section 1), for init. Layout, little endian: a u32
/// state at offset 0 (`IDENTITY_NONE`, `IDENTITY_READY`, `IDENTITY_FAILED`, `IDENTITY_TAKEN`),
/// a u32 code at offset 4 (why, when the state is FAILED, else 0), and at offset 8 the
/// `INIT_IDENTITY_BYTES` of the seed when the state is READY, zero otherwise; the rest of the
/// page is zero. The handle is there on every platform, in the state NONE when the loader found
/// no TPM and was not asked for one. The kernel clears the seed in the tree and keeps no copy.
/// The handle has no DUPLICATE and no TRANSFER right, so the page is never given to another
/// process by a handle; init could still map it into a child with `mem_map`, which init must
/// not do (its code never does). With INIT_IDENTITY_RIGHTS.
pub const INIT_IDENTITY: Handle = Handle::new(5, 1);
/// The bytes of the identity seed in the page of INIT_IDENTITY.
pub const INIT_IDENTITY_BYTES: usize = 32;
/// The offset of the seed in the page of INIT_IDENTITY.
pub const INIT_IDENTITY_AT: usize = 8;
/// The loader found no TPM (no `EFI_TCG2_PROTOCOL`) or was not asked for one: the VPN service
/// keeps a key for one boot and says so.
pub const IDENTITY_NONE: u32 = 0;
/// The page holds the identity seed.
pub const IDENTITY_READY: u32 = 1;
/// There is no identity and the reason is a failure, never a silent new key: the code says why
/// (the `IDENTITY_FAILED_*` constants). The VPN service starts no tunnel; the owner's way out is
/// the line `identity boot` in the user data.
pub const IDENTITY_FAILED: u32 = 2;
/// Init has read the seed and wiped the page. Init writes it as the last step, so that a wiped
/// page never reads as NONE.
pub const IDENTITY_TAKEN: u32 = 3;
/// A command of the TPM failed or answered garbage.
pub const IDENTITY_FAILED_COMMAND: u32 = 1;
/// The TPM lacks a command (`TPM_RC_COMMAND_CODE`).
pub const IDENTITY_FAILED_LACKS: u32 = 2;
/// No source of random bytes at all.
pub const IDENTITY_FAILED_NO_ENTROPY: u32 = 3;
/// The protocol could not be looked up (any error but "not found"), opened or asked.
pub const IDENTITY_FAILED_PROTOCOL: u32 = 4;
/// The protocol is there and says that no TPM is present.
pub const IDENTITY_FAILED_NO_TPM: u32 = 5;
/// The kernel: the identity properties of the tree are malformed (a seed of another length, a
/// short or doubled property).
pub const IDENTITY_FAILED_BAD_TREE: u32 = 6;
/// The kernel: the seed is all zero.
pub const IDENTITY_FAILED_ZERO_SEED: u32 = 7;
/// Rights of INIT_IDENTITY: maps R or RW and nothing else (no DUPLICATE, no TRANSFER).
pub const INIT_IDENTITY_RIGHTS: Rights = Rights(Rights::MAP_READ.0 | Rights::MAP_WRITE.0);

/// A copy of the device tree the kernel was given, for init (stafeto-design
/// tasks/2026-12-22-pi5-ethernet-design.md, 12.1): a memory object that init pays for, the tree
/// from offset 0 up to the end of its last block, which is the `totalsize` of the copy's header,
/// and zeros after it. The copy is made after the kernel wiped the boot seed (INIT_SEED) and the
/// identity seed (INIT_IDENTITY) in the tree, so it holds zeros in their places. A machine with
/// no tree, or one above INIT_DEVICE_TREE_MAX bytes, gives one page of zeros. With
/// INIT_DEVICE_TREE_RIGHTS: init reads it and closes the handle.
pub const INIT_DEVICE_TREE: Handle = Handle::new(6, 1);
/// The largest device tree the kernel copies for init, which bounds the copy at boot.
pub const INIT_DEVICE_TREE_MAX: usize = 1 << 20;
/// Rights of INIT_DEVICE_TREE: maps R and nothing else (no DUPLICATE, no TRANSFER).
pub const INIT_DEVICE_TREE_RIGHTS: Rights = Rights::MAP_READ;

/// The state and the code of the page of INIT_IDENTITY from what the tree holds (the kernel's
/// reading, held here so that the host tests reach it): `bad` the parser's flag of malformed
/// properties, `failed` the loader's failure code, `seeds` the value of every
/// `stafeto,identity-seed` property. A malformed tree, an all-zero seed and a failure code are
/// FAILED; a tree with a failure code and a seed is FAILED with that code; a tree with none of
/// them is NONE.
pub fn identity_state(bad: bool, failed: Option<u32>, seeds: &[&[u8]]) -> (u32, u32) {
    if bad || seeds.len() > 1 || seeds.iter().any(|s| s.len() != INIT_IDENTITY_BYTES) {
        return (IDENTITY_FAILED, IDENTITY_FAILED_BAD_TREE);
    }
    if let Some(code) = failed {
        return (IDENTITY_FAILED, code);
    }
    match seeds.first() {
        None => (IDENTITY_NONE, 0),
        Some(seed) if seed.iter().all(|&b| b == 0) => (IDENTITY_FAILED, IDENTITY_FAILED_ZERO_SEED),
        Some(_) => (IDENTITY_READY, 0),
    }
}

/// The first handle of a process that `process_create` made (spec 13.3):
/// entry 0 of its fresh table. The sixth argument of `process_create`, a
/// channel, moves there from milestone 1.3b on; without one the entry
/// holds a stub that goes at once, and the value is BAD_HANDLE for good.
pub const START_CHANNEL: Handle = Handle::new(0, 1);

/// Threads of one process that have not ended, at most (spec 8):
/// `thread_create` past it fails with LIMIT_REACHED. The number of each
/// also comes off the share of thread numbers of the process's payer
/// (`process_create` x6, spec 7.5), after this bound and before the table.
pub const MAX_THREADS: u32 = 128;

/// Thread numbers in the kernel table for the whole system (spec 8).
/// `MAX_THREADS` limits the live threads of one process.
pub const SYSTEM_THREADS: u32 = 1024;

/// Timers one process pays for, at most (spec 10): `timer_create` past it
/// fails with LIMIT_REACHED. Each also comes off the share of timers of the
/// payer's share payer (`process_create` x7, spec 7.5), after this bound.
pub const MAX_TIMERS: u32 = 192;

/// Timers the whole system holds, at most (spec 10): `timer_create` past it
/// fails with LIMIT_REACHED after the bound of the process and its share;
/// arming never fails. The heap of a level is then at most 13 deep. The
/// shares of timers (spec 7.5) divide it: init holds all of it.
pub const MAX_SYSTEM_TIMERS: u32 = 8192;

/// Mappings of one process, at most (spec 7.4): `mem_map` past it fails
/// with LIMIT_REACHED.
pub const MAX_MAPPINGS: u32 = 128;

/// Bytes of the largest memory object (spec 7.3): `mem_create` takes whole
/// pages from one page to this, 1 GiB.
pub const MAX_MEMORY: u64 = 1 << 30;

/// Bit 0 of the flags of `mem_create` (spec 7.3): the object is one block
/// of the frame allocator, 2^k pages for k from 0 to 10, aligned to its
/// size, for a device's DMA. x2 names a system resource with DEVICE, and
/// x2 returns the block's physical address.
pub const MEM_CONTIGUOUS: u64 = 1 << 0;

/// Bit 1 of the flags of `mem_create`, only with MEM_CONTIGUOUS (spec
/// 7.3, 7.4): every mapping of the object is Normal Non-cacheable, so a
/// device and the program see the same bytes without cache maintenance.
/// Such memory takes plain loads and stores alone: an exclusive or an atomic
/// instruction on it may fault (a synchronous abort under HVF and on a
/// Raspberry Pi 5, where `stadd` gives an SError that stops the
/// kernel), so a program places no lock and no atomic counter there.
pub const MEM_UNCACHED: u64 = 1 << 1;

/// Bit 2 of the flags of `mem_create`, alone (spec 7.3, kernel decision
/// lazy, 2026-12-21): the object takes the frame of a page, and the quota of
/// its payer pays for it, when a program first touches the page or when
/// `mem_commit` names it, and not at the making. The object pays at once
/// for the nodes of its list. Its handle carries `LAZY_MEMORY_RIGHTS`: no
/// MAP_EXEC; it maps for writing only into the address space of its payer,
/// and read-only into another one's. A touch that the quota cannot pay for faults the thread as a touch
/// of an unmapped page does.
pub const MEM_LAZY: u64 = 1 << 2;

/// Bit 3 of the flags of `mem_create`, alone (spec 7.3, kernel decision of
/// 2027-01-02): every page is zeroed, then cleaned and invalidated out of
/// the data cache to the point of coherency (`dc civac`), before a handle
/// to the object exists, so a device that reads memory past the cache sees
/// zeros. The pages lie anywhere and map as ordinary memory. The handle
/// carries `DMA_MEMORY_RIGHTS`: no MAP_EXEC.
pub const MEM_CLEANED: u64 = 1 << 3;

/// x1 of `msi_create` for a device with no events, which holds pins alone
/// (x2 is 0): it needs no `msi-map` and no ITS, and `dma_pin` takes through
/// it only an object that `object_info` MEMORY tells as MEMORY_CLEANED.
/// `object_info` MSI_DEVICE gives it back as the device's requester (kernel
/// decision of 2027-01-02).
pub const MSI_NO_REQUESTER: u64 = u64::MAX;

/// Pins of memory objects an MSI device holds at most (`dma_pin`).
pub const DMA_PINS_MAX: u64 = 16;

/// x1 of `dma_unpin` that gives back every pin of the device.
pub const DMA_UNPIN_ALL: u64 = u64::MAX;

/// Pages of one pin `object_info` DMA_PAGES names at most.
pub const DMA_PAGES_MAX: u64 = 16;

/// Bit 0 of the flags of `device_window_create` (x3, spec 9, 7.4): the
/// window's pages are mapped Normal Non-cacheable, so the writes of a
/// program may merge before they reach the device (write-combined), and
/// never run. Only a prefetchable range is fit for it: the processor may
/// read such memory ahead of a program's load, and a read of registers
/// can have effects. A window over a page of the console's port is refused
/// (INVALID_ARGS). Kernel decision llq, 2026-12-18.
pub const WINDOW_WRITE_COMBINE: u64 = 1 << 0;

/// The bit of x5 of `object_info` MEMORY that tells a device window
/// made with `WINDOW_WRITE_COMBINE` (spec 11).
pub const MEMORY_WRITE_COMBINE: u64 = 1 << 0;

/// The bit of x5 of `object_info` MEMORY that tells an object cleaned at
/// its creation: one made with `MEM_CLEANED` or `MEM_CONTIGUOUS` (spec 11).
/// It says nothing of the cacheability of the mappings or of atomics on
/// them: a contiguous uncached object has it too.
pub const MEMORY_CLEANED: u64 = 1 << 1;

/// Pages of the largest MEM_CONTIGUOUS object: 1 024, 4 MiB, the largest
/// block of the frame allocator.
pub const MAX_CONTIGUOUS_PAGES: u64 = 1 << 10;

/// What a mapping lets a program do with its pages (spec 7.4): nothing,
/// read, read and write, or read and execute. A register holds the sum of
/// the bits R = 1, W = 2 and X = 4; write and execute together (W^X) and
/// every other value are refused with INVALID_ARGS. None (0) is for
/// mem_protect alone: the pages stay in the mapping and EL0 faults on any
/// access; mem_map refuses it.
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    None = 0,
    Read = 1,
    ReadWrite = 3,
    ReadExec = 5,
}

impl Access {
    /// The access a register holds; None for any other value.
    pub const fn from_raw(raw: u64) -> Option<Access> {
        match raw {
            0 => Some(Access::None),
            1 => Some(Access::Read),
            3 => Some(Access::ReadWrite),
            5 => Some(Access::ReadExec),
            _ => None,
        }
    }

    /// The value for a register.
    pub const fn raw(self) -> u64 {
        self as u64
    }

    /// The rights of a memory object's handle a mapping with this access
    /// needs (spec 5.2): MAP_READ, with MAP_WRITE for W and MAP_EXEC for X.
    pub const fn rights(self) -> Rights {
        match self {
            Access::None => Rights::NONE,
            Access::Read => Rights::MAP_READ,
            Access::ReadWrite => Rights::MAP_READ.union(Rights::MAP_WRITE),
            Access::ReadExec => Rights::MAP_READ.union(Rights::MAP_EXEC),
        }
    }
}

/// Top of the stack of init's first thread (spec 13.3). The kernel maps the
/// stack the boot image asks for right under it, with an unmapped guard
/// page below; init's program lies under that guard page.
pub const INIT_STACK_TOP: u64 = 0x1_0000_0000;
/// The message buffer of init's first thread: one page above the stack,
/// with an unmapped page between them.
pub const INIT_MSGBUF: u64 = INIT_STACK_TOP + 0x1000;

/// System calls (spec 11). The number goes in the immediate of `svc #n`.
/// Arguments go in x0-x9. On success x0 is 0 and the call's values are in
/// x1 and up; on an error x0 holds the error code and nothing else
/// changes (`reply_receive` is the exception: its x1 says which half
/// failed). Registers from x10 up, SP_EL0, the flags, TPIDR_EL0 and the FP
/// and SIMD registers stay as they were, but for x10 and x11 of a
/// `receive` that took something (`Notification`). Unknown numbers, 0 included, and
/// reserved values of arguments fail with INVALID_ARGS; a narrow argument
/// with bits set above its width is such a value.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    HandleClose = 1,
    HandleDuplicate = 2,
    CreateChannel = 3,
    Send = 4,
    Receive = 5,
    Reply = 6,
    Notify = 7,
    MemCreate = 8,
    MemMap = 9,
    MemUnmap = 10,
    MemProtect = 11,
    ProcessCreate = 12,
    ProcessKill = 13,
    ProcessExit = 14,
    ThreadCreate = 15,
    ThreadStart = 16,
    ThreadExit = 17,
    ThreadSetPriority = 18,
    Yield = 19,
    DeviceWindowCreate = 20,
    IrqBind = 21,
    IrqAck = 22,
    ClockNow = 23,
    TimerCreate = 24,
    TimerSet = 25,
    TimerCancel = 26,
    ObjectInfo = 27,
    DebugWrite = 28,
    // 29 went with console_poll (the Virtio console of the VZ build moved
    // into a service); a retired number is never given again and fails
    // with INVALID_ARGS as an unknown one does (spec 11).
    /// Interrupt the current send or receive of x0, a thread with MANAGE:
    /// wakes it with Interrupted. BadState if it waits in neither; a wait
    /// for the reply to an accepted request is not taken back, and the
    /// reply comes once (spec 6.1).
    ThreadInterrupt = 30,
    /// Register the current thread's upcall entry (zero disables it). The
    /// entry starts masked with no pending request. BadState inside a
    /// handler and, for the rest of the thread, after a handler was left by
    /// a long jump (the depth stays above zero). Allowed under a deferral,
    /// whose count it keeps.
    ThreadUpcallBind = 31,
    /// Current upcall control: x0 is an `UpcallControl`. Deferral preserves
    /// the mask and interrupts enabled IPC waits while delaying dispatcher
    /// execution. x1 returns the previous mask; TAKE returns PC in x2,
    /// PSTATE in x3 and SP in x4; QUERY returns more (see `UpcallControl`).
    ThreadUpcallControl = 32,
    /// Request an upcall through a MANAGE thread handle. An enabled
    /// request ends a send or receive as ThreadInterrupt does; a wait for
    /// the reply to an accepted request is not taken back, and the entry
    /// comes after the reply.
    ThreadUpcallRequest = 33,
    /// Restore the current EL0 context from its reserved message-buffer area.
    ThreadUpcallReturn = 34,
    // 35 went with request_identity: the process service names its
    // clients by the labels of the sessions it gives (spec 11).
    /// x0 process with MANAGE, x1 action (0 suspend, 1 continue), x2 level.
    /// Level 0 uses the caller priority; 1-63 stays at or below it.
    ProcessControl = 36,
    /// x0 system resource with DEVICE, x1 requester ID (segment << 16 | bus
    /// << 8 | device and function), x2 events 1..=MAX_MSI_EVENTS: makes the
    /// MSI device of the function; x1 returns a handle to it with
    /// OWNER_RIGHTS (spec 9, 11).
    MsiCreate = 37,
    /// x0 system resource with BUDGET, x1 CPU, x2 budget in ns, x3 period
    /// in ns, x4 the level `low` the thread falls to when its budget is
    /// gone, x5 a handle with NOTIFY to a channel or 0, x6 the most
    /// replenishments pending at once (0 means `SS_REPL_MAX`, 1 to
    /// `SS_REPL_MAX` are allowed): makes a time budget (spec 8); x1 returns
    /// a handle to it with `BUDGET_RIGHTS`. With x5 the budget has a place
    /// for the notifications of its overruns: one notification, source
    /// `Budget`, bit 0 (bits 1-63 are zero and reserved), with the label of
    /// the handle x5, at the level `low`, for each overrun; overruns that
    /// come between two firings of the budget's event merge (the count of
    /// the notification says how many posts merged; up to `SS_REPL_MAX` a
    /// period). An overrun left untold when the budget's thread ends is told
    /// when the budget's next thread becomes ready, and `BudgetInfo.overruns`
    /// always counts it. A handle with no label makes every budget report label 0, so
    /// the creator gives each budget a labelled handle. INVALID_ARGS for a
    /// CPU that is not up, a budget below `MIN_BUDGET_NS` or above the
    /// period, a period below `MIN_PERIOD_NS` or above `MAX_PERIOD_NS`, a level
    /// outside 1-63, or x6
    /// above `SS_REPL_MAX`.
    BudgetCreate = 38,
    /// x0 thread with MANAGE, x1 a new budget with BUDGET or 0, x2 the
    /// thread's current budget with BUDGET or 0 (spec 8). x1 and x2 both 0 is
    /// INVALID_ARGS. x1 != 0 and x2 = 0 binds: the thread works under the
    /// budget from now on; INVALID_ARGS for a thread of another CPU than the
    /// budget's, BAD_STATE for a thread that has a budget or ended, a budget
    /// that a thread has, or a thread of another CPU that has started. x1 = 0
    /// and x2 != 0 unbinds: x2 names the budget the thread has now (the
    /// proof of what it gives up; the right MANAGE alone does not unbind),
    /// the stint that runs is charged, the loan is paid, and the thread
    /// works at min(its base, `free` of its process) from now on; BAD_STATE
    /// when x2 is not the thread's budget (a thread with no budget among
    /// them), for a thread that ended, or that started on another CPU. Both
    /// set rebinds in one section: the old stint is charged, its loan paid,
    /// an overrun its place was not told of is posted, the old event goes,
    /// and the new budget is bound; the level is computed for the thread
    /// without a budget and again for the new one inside the same section, so
    /// no other thread or CPU sees the thread at `free`. The errors of unbind and of bind both
    /// apply.
    ThreadBindBudget = 39,
    /// x0 token, x1 description, x2-x9 bytes 0-63 of the reply, as `Reply`;
    /// x10 a handle with RECEIVE to the channel to receive on, as x0 of
    /// `Receive`. The kernel saves x10 at an upcall like every register, so
    /// a handler that calls `reply_receive` on another channel leaves the
    /// channel of the interrupted call as it was.
    /// One entry into the kernel makes the reply and then waits for the
    /// next request or notification, as two separate sections under the
    /// object lock (spec 6.1, 6.6): a server whose budget is gone never
    /// stays at EL0 between its reply and its receive. The checks run in
    /// this order: the description in x1, the handle in x10 (BAD_HANDLE,
    /// WRONG_TYPE, ACCESS_DENIED without RECEIVE), then the handles the
    /// reply carries and the token, with no effect before they pass. PEER_CLOSED of the reply half goes on to the receive; any
    /// other error of the reply half returns in x0 and the receive does not
    /// run. On an error x0 holds it and x1 says which half failed: 0, nothing
    /// happened (the checks failed or the reply was refused), and the handles of
    /// the reply stay with the caller as `Error::keeps_handles` says; 1, the
    /// reply was delivered or met PEER_CLOSED, its handles are gone, and the
    /// error is the receive half's (no other register is written). Once the reply half is done, the call ends as `Receive` does
    /// (x0-x11), always waiting.
    ReplyReceive = 40,
    /// x0 MSI device with MANAGE, x1 memory object with MAP_READ: the device
    /// takes a reference to the object and keeps it until `dma_unpin` or
    /// until the device itself goes, so its frames stay out of the frame
    /// allocator while a device that reads them may still run (spec 9).
    /// x1 returns the number of the pin, below `DMA_PINS_MAX`. The checks in
    /// the order of spec 11: x0 (BAD_HANDLE, WRONG_TYPE, ACCESS_DENIED
    /// without MANAGE), x1 (BAD_HANDLE, WRONG_TYPE, ACCESS_DENIED without
    /// MAP_READ); a device window (WRONG_TYPE); the boot image
    /// (INVALID_ARGS); an object the device holds already (BAD_STATE); no
    /// free number (LIMIT_REACHED). Kernel decision llq, 2026-12-18.
    DmaPin = 41,
    /// x0 MSI device with MANAGE, x1 the number of a pin or
    /// `DMA_UNPIN_ALL`: the device gives the reference or every reference
    /// back; the last reference to an object sets it going to cleanup as a
    /// closed handle does. A number with no pin (or past `DMA_PINS_MAX`) is
    /// INVALID_ARGS.
    DmaUnpin = 42,
    /// x0 a memory object with MAP_WRITE made with `MEM_LAZY`, x1 the offset
    /// and x2 the length in bytes, whole pages inside the object: takes the
    /// frames of the pages of the range that have none yet, now, and charges
    /// them to the quota of the process that pays for the object (spec 7.3,
    /// kernel decision lazy, 2026-12-21). The charge of the whole range is
    /// checked first: NO_MEMORY, and nothing is taken, when the quota falls
    /// short. A page that has its frame costs nothing more. A long call: it
    /// goes in portions, with interrupts polled between them. INVALID_ARGS
    /// for a range that is not whole pages, empty or past the object's end,
    /// and for an object that is not lazy; BAD_HANDLE, WRONG_TYPE and
    /// ACCESS_DENIED as for any lookup.
    MemCommit = 43,
    /// x0 system resource with WATCHDOG, x1 the period in ns, from
    /// `WATCHDOG_MIN_NS` to `WATCHDOG_MAX_NS`, x2 0: arms the watchdog of the
    /// machine or feeds it. A machine that goes without a feed for the period
    /// and a quarter more is reset through PSCI, and from the first call on a
    /// panic resets it as well; an exit of init with `INIT_END_OFF` still
    /// powers off. There is no way back to unarmed, and the right is the
    /// right to reset the machine. INVALID_ARGS for x2 or a period outside
    /// the bounds, then BAD_HANDLE, WRONG_TYPE and ACCESS_DENIED as for any
    /// lookup. A call that succeeds returns in x1 whether the watchdog is
    /// armed. 1: the kernel will ask the firmware to reset a machine that
    /// goes without another feed (the firmware can refuse). 0: nothing is
    /// armed, under `stafeto.watchdog=off` on the command line and on a
    /// machine whose device tree names no PSCI. Other values of x1 are
    /// reserved. WOULD_BLOCK when the kernel could not store the deadline:
    /// nothing is armed or fed, and the caller calls again.
    Watchdog = 44,
    /// x0 a process handle with DEBUG, x1 a channel with NOTIFY, x2 the
    /// priority of the session's notification, from 1 to the caller's
    /// ceiling, x3 flags (none is built yet, DEBUG_LAST is reserved, so 0)
    /// and x4 a memory object for the copies of pages that hold breakpoints,
    /// with MAP_EXEC, or 0. The object is plain cached memory of at most
    /// DEBUG_COPIES pages, neither lazy nor a device window (INVALID_ARGS);
    /// its creator pays for it. Returns in x1 the handle of a debug session with
    /// SESSION_RIGHTS; the process goes on running. A
    /// process has one session at a time (BAD_STATE for a second one, and
    /// for a process that has ended); ACCESS_DENIED for the caller's own
    /// process and for init. The caller's quota pays for the session and its
    /// notification. Closing the handle lets the process go: the pages shown
    /// from the copy object go back to the process's own pages, one in each
    /// section of the cleanup, and then a stopped process runs on.
    DebugAttach = 45,
    /// x0 a session with MANAGE, x1 the action, x2 a thread of the process
    /// by its number (`INFO_DEBUG_THREAD`) or 0, x3 flags, x4 reserved
    /// and 0.
    ///
    /// DEBUG_STOP (x2 and x3 0) stops the threads of the process before
    /// their next instruction and returns once none runs in EL0. A thread
    /// that waits goes on waiting and stops when its wait ends; a long call
    /// stops between two portions. A call on a stopped process returns at
    /// once. BAD_STATE for a process that ends: give up. WOULD_BLOCK when a
    /// CPU of the process did not reach a quiescent point in time: ask again.
    /// The gate stays up then, the threads that stand go on standing, and a
    /// thread that still runs stops at its next entry to the kernel; another
    /// STOP waits anew.
    ///
    /// DEBUG_RESUME lets the threads run on and clears the session's event.
    /// With DEBUG_ONLY thread x2 runs alone while the others stay stopped.
    /// With DEBUG_PASS thread x2, which the event names, takes its fault the
    /// usual way when it faults again at the same PC with the same class of
    /// exception and no other call, fault or stop comes between; a process
    /// that stands at its exit ends. INVALID_ARGS for unknown flags, for a
    /// flag with x2 = 0 and for x2 without a flag; BAD_STATE for x2 that
    /// names no thread the call can act on.
    DebugControl = 46,
    /// x0 a session with MANAGE, x1 a thread of the process by its number,
    /// x2 DEBUG_REGS_GET or DEBUG_REGS_SET. The registers lie in the data of
    /// the caller's message buffer from byte 0, UPCALL_CONTEXT_SIZE bytes in
    /// the layout of the upcall context: x0-x30, SP, PC, PSTATE, TPIDR_EL0,
    /// TPIDRRO_EL0, v0-v31, FPCR, FPSR. Returns in x1 flags:
    /// DEBUG_REGS_FP says that the FP and SIMD registers are the thread's
    /// (GET) or took the given values (SET); without it they are zero in a
    /// GET and unchanged by a SET, because another CPU still holds them.
    /// BAD_STATE for a process that does not stand, for a thread number that
    /// names no thread, and for a SET of a thread that waits in IPC or stands
    /// inside a long call. INVALID_ARGS for a SET with a PC, SP or PSTATE
    /// that no program may have, and for a TPIDRRO_EL0 other than the
    /// thread's. BAD_STATE too for a caller with no message buffer.
    /// ACCESS_DENIED for a session on the caller's own process, and
    /// INVALID_ARGS for x3 or x4 other than 0. The other bits of x1 are 0
    /// now; a later kernel may set them, and a reader ignores the ones it
    /// does not know.
    DebugRegisters = 47,
    /// x0 a session with MANAGE, x1 the action, x2 an address of the process,
    /// x3 a length or a page number.
    ///
    /// DEBUG_MEM_READ and DEBUG_MEM_WRITE move x3 bytes, 1 to
    /// DEBUG_MEMORY_MAX, inside one page at x2 between the process and the
    /// data of the caller's message buffer from byte 0. A read of a lazy page
    /// with no frame gives zeros and takes no frame; a write takes it at the
    /// cost of the process (NO_MEMORY). ACCESS_DENIED for a mapping with no
    /// access, for a device window and uncached memory, and for a write
    /// outside a ReadWrite mapping; INVALID_ARGS for an address that nothing
    /// maps; a message buffer of a thread reads and refuses a write. A write
    /// needs a process that stands and a mapping no long call works on
    /// (BAD_STATE). Every action gives ACCESS_DENIED for a session on the
    /// caller's own process and INVALID_ARGS for x4 other than 0.
    ///
    /// DEBUG_MEM_PATCH makes the page at x2 show page x3 of the session's copy
    /// object, of a ReadExec mapping of a standing process: the
    /// instructions written into the copy run there, and no other process
    /// sees them. PATCH of the same page again makes the CPUs see what was
    /// written into the copy since. DEBUG_MEM_UNPATCH (x3 0) gives the page
    /// back. The copy also goes when the process unmaps or protects its page,
    /// and when the session closes. BAD_STATE for a process that does not
    /// stand, a session with no copy object, a mapping a long call works on,
    /// a page with no frame, and a copy page shown at another address or an
    /// address that shows another copy page; ACCESS_DENIED for a mapping that
    /// is not ReadExec or is a device window; INVALID_ARGS for a page number
    /// past the object, for an address that nothing maps and for one that is
    /// not a page.
    DebugMemory = 48,
}

impl Call {
    /// Every call, in the order of its number.
    pub const ALL: [Call; 46] = [
        Call::HandleClose,
        Call::HandleDuplicate,
        Call::CreateChannel,
        Call::Send,
        Call::Receive,
        Call::Reply,
        Call::Notify,
        Call::MemCreate,
        Call::MemMap,
        Call::MemUnmap,
        Call::MemProtect,
        Call::ProcessCreate,
        Call::ProcessKill,
        Call::ProcessExit,
        Call::ThreadCreate,
        Call::ThreadStart,
        Call::ThreadExit,
        Call::ThreadSetPriority,
        Call::Yield,
        Call::DeviceWindowCreate,
        Call::IrqBind,
        Call::IrqAck,
        Call::ClockNow,
        Call::TimerCreate,
        Call::TimerSet,
        Call::TimerCancel,
        Call::ObjectInfo,
        Call::DebugWrite,
        Call::ThreadInterrupt,
        Call::ThreadUpcallBind,
        Call::ThreadUpcallControl,
        Call::ThreadUpcallRequest,
        Call::ThreadUpcallReturn,
        Call::ProcessControl,
        Call::MsiCreate,
        Call::BudgetCreate,
        Call::ThreadBindBudget,
        Call::ReplyReceive,
        Call::DmaPin,
        Call::DmaUnpin,
        Call::MemCommit,
        Call::Watchdog,
        Call::DebugAttach,
        Call::DebugControl,
        Call::DebugRegisters,
        Call::DebugMemory,
    ];

    pub const fn number(self) -> u16 {
        self as u16
    }

    /// The call with this number, if any: none for a retired number
    /// (RETIRED_CALLS).
    pub const fn from_number(number: u16) -> Option<Call> {
        match number {
            1..=28 => Some(Self::ALL[number as usize - 1]),
            30..=34 => Some(Self::ALL[number as usize - 2]),
            36..=48 => Some(Self::ALL[number as usize - 3]),
            _ => None,
        }
    }

    /// The highest number of a call.
    pub const HIGHEST: u16 = Call::DebugMemory.number();
}

/// Numbers of calls that went, never given again (spec 11): 29,
/// console_poll, and 35, request_identity. The next new call takes 49.
pub const RETIRED_CALLS: [u16; 2] = [29, 35];

/// System call numbers that belong to the kernel's test builds (spec 11):
/// no real system call gets one.
pub const TEST_CALLS: core::ops::RangeInclusive<u16> = 0xFF00..=0xFFFF;

/// Registers a call returns values in on success: x1-x9.
pub const RESULT_VALUES: usize = 9;

/// Slot zero and one slot for each number up to the highest call in the
/// KERNEL_STATS buffer; the slot of a retired number stays 0.
pub const KERNEL_CALL_SLOTS: usize = Call::HIGHEST as usize + 1;

/// Upcall context: 36 general/system words followed by 66 FP/SIMD words.
/// Located after message data and handle metadata, aligned for SIMD registers.
pub const UPCALL_CONTEXT_OFFSET: usize = 1120;
pub const UPCALL_CONTEXT_SIZE: usize = 816;
const _: () = {
    assert!(UPCALL_CONTEXT_OFFSET >= msgbuf::RESERVED);
    assert!(UPCALL_CONTEXT_OFFSET.is_multiple_of(16));
    assert!(UPCALL_CONTEXT_OFFSET + UPCALL_CONTEXT_SIZE <= msgbuf::SIZE);
};

/// Bytes a call carries in registers x2-x9 (spec 11): `debug_write` and,
/// from milestone 1.3, messages.
pub const INLINE_MAX: usize = 64;

/// Packs up to INLINE_MAX bytes into the words for x2-x9: byte i goes into
/// word i / 8 at bit 8 * (i % 8), low byte first; the rest is zero.
pub fn inline_words(bytes: &[u8]) -> [u64; 8] {
    assert!(bytes.len() <= INLINE_MAX, "x2-x9 carry at most 64 bytes");
    let mut words = [0; 8];
    let (whole, tail) = bytes.as_chunks::<8>();
    // Whole words as loads, the tail byte by byte: no call of memcpy for
    // a few bytes.
    for (word, chunk) in words.iter_mut().zip(whole) {
        *word = u64::from_le_bytes(*chunk);
    }
    if let Some(word) = words.get_mut(whole.len()) {
        for (i, byte) in tail.iter().enumerate() {
            *word |= u64::from(*byte) << (8 * i);
        }
    }
    words
}

/// The bytes that x2-x9 carry, in the order of `inline_words`.
pub fn inline_bytes(words: &[u64; 8]) -> [u8; INLINE_MAX] {
    let mut bytes = [0; INLINE_MAX];
    for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(words) {
        *chunk = word.to_le_bytes();
    }
    bytes
}

/// Bit 16 of the flags of `receive` (spec 6.1, 11), and of the description
/// of `send` from milestone 1.3c: the call does not wait. The other bits of
/// the flags are reserved.
pub const NO_WAIT: u64 = 1 << 16;

/// Bytes a message carries at most (spec 6.1, 6.2): bytes 0-63 in x2-x9,
/// the rest in the message buffer.
pub const MESSAGE_MAX: usize = 1024;

/// Handles a message carries at most (spec 6.1).
pub const MESSAGE_HANDLES: usize = 4;

/// Where the count of handles starts in the description of a message, x1
/// of `send`, `reply` and of the results that carry a message (spec 11):
/// bits 12-14. The length takes bits 0-10.
pub const HANDLES_SHIFT: u32 = 12;

/// The kind of the object a handle names, as the info words of a message
/// buffer give it for each handle that came (spec 4, 6.2); a handle with a
/// label names a channel. Memory objects come with milestone 1.3d,
/// interrupts and device windows with 1.3e: their codes are fixed already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    Process,
    Thread,
    Channel,
    Timer,
    Resource,
    /// A memory object (milestone 1.3d).
    Memory,
    /// An interrupt line (milestone 1.3e).
    Interrupt,
    /// A window on the registers of a device (milestone 1.3e).
    DeviceWindow,
    /// The MSI device of a PCI function (spec 9).
    MsiDevice,
    /// A time budget (spec 8).
    Budget,
    /// A debug session on a process (`debug_attach`).
    Debug,
    /// A kind this abi does not know, which a later kernel may give: its
    /// code.
    Unknown(u8),
}

impl ObjectKind {
    /// The code in bits 32-39 of an info word.
    pub const fn code(self) -> u8 {
        match self {
            ObjectKind::Process => 1,
            ObjectKind::Thread => 2,
            ObjectKind::Channel => 3,
            ObjectKind::Timer => 4,
            ObjectKind::Resource => 5,
            ObjectKind::Memory => 6,
            ObjectKind::Interrupt => 7,
            ObjectKind::DeviceWindow => 8,
            ObjectKind::MsiDevice => 9,
            ObjectKind::Budget => 10,
            ObjectKind::Debug => 11,
            ObjectKind::Unknown(code) => code,
        }
    }

    /// The kind with this code; `Unknown` for a code this abi does not
    /// know.
    pub const fn from_code(code: u8) -> ObjectKind {
        match code {
            1 => ObjectKind::Process,
            2 => ObjectKind::Thread,
            3 => ObjectKind::Channel,
            4 => ObjectKind::Timer,
            5 => ObjectKind::Resource,
            6 => ObjectKind::Memory,
            7 => ObjectKind::Interrupt,
            8 => ObjectKind::DeviceWindow,
            9 => ObjectKind::MsiDevice,
            10 => ObjectKind::Budget,
            11 => ObjectKind::Debug,
            _ => ObjectKind::Unknown(code),
        }
    }
}

/// The layout of a thread's message buffer (spec 6.2): one page, which
/// the kernel maps for each thread and whose address TPIDRRO_EL0 holds.
/// Bytes 0-63 of a message travel in x2-x9, and the kernel neither reads
/// nor writes them here; it copies bytes 64 up to the length from the
/// sender's buffer into the receiver's, at the same offsets.
///
/// | Bytes | Name | Owner |
/// |---|---|---|
/// | 0-1023 | `DATA` | the message (`COPIED` and up copied by the kernel); the kernel also writes the records of `object_info` `LOG` (up to 960 bytes) and `KERNEL_STATS` with x2 = 1 (one word for each of the `KERNEL_CALL_SLOTS` call slots, 392 bytes) here, from offset 0 |
/// | 1024-1055 | `HANDLES` | the handle values of a message |
/// | 1056-1087 | `INFO` | an info word for each handle that came |
/// | 1088-1119 | | unused |
/// | 1120-1935 | `CONTEXT` | the saved context of an entry, read at its return |
/// | 1936-1999 | `ENTRIES` | the entry record of `rt`, which the kernel never touches |
/// | 2000-4095 | | unused |
pub mod msgbuf {
    use crate::{INLINE_MAX, MESSAGE_HANDLES, MESSAGE_MAX, ObjectKind, Rights};

    /// The data of a message: MESSAGE_MAX bytes from the start.
    pub const DATA: usize = 0;
    /// The first byte of the data the kernel copies.
    pub const COPIED: usize = INLINE_MAX;
    /// The values of the handles of a message, MESSAGE_HANDLES words: the
    /// sender puts the first n there, and delivery writes the first n.
    pub const HANDLES: usize = DATA + MESSAGE_MAX;
    /// An info word for each handle that came (`info`), MESSAGE_HANDLES
    /// words, written by the kernel at delivery.
    pub const INFO: usize = HANDLES + 8 * MESSAGE_HANDLES;
    /// The end of the part a message uses: the offsets of `DATA` up to
    /// here are those of messages, handles and info words.
    pub const RESERVED: usize = INFO + 8 * MESSAGE_HANDLES;
    /// The saved context of an entry (`UPCALL_CONTEXT_OFFSET`).
    pub const CONTEXT: usize = crate::UPCALL_CONTEXT_OFFSET;
    /// The end of the saved context.
    pub const CONTEXT_END: usize = CONTEXT + crate::UPCALL_CONTEXT_SIZE;
    /// The entry record of `rt`: eight words, which only the thread that
    /// owns the page reads and writes. The kernel writes `HANDLES` and
    /// `INFO`, copies bytes from `COPIED` up to the length of a message,
    /// and reads `CONTEXT` at the return of an entry; it leaves these bytes
    /// alone.
    pub const ENTRIES: usize = CONTEXT_END;
    /// The size of the entry record in bytes.
    pub const ENTRIES_SIZE: usize = 64;
    // The words inside the record (handlers, TLS, flags) are the contract of
    // `rt` and relibc: `entries::ENTRY_*`.
    /// The size of the buffer, one page.
    pub const SIZE: usize = 4096;

    const _: () = {
        assert!(CONTEXT >= RESERVED);
        assert!(ENTRIES.is_multiple_of(8));
        assert!(ENTRIES + ENTRIES_SIZE <= SIZE);
    };

    /// The info word of a handle to an object of `kind` with `rights`:
    /// bits 0-31 the rights, bits 32-39 the kind.
    pub fn info(kind: ObjectKind, rights: Rights) -> u64 {
        u64::from(rights.0) | u64::from(kind.code()) << 32
    }

    /// The kind and the rights of info word `word`; a kind this abi does
    /// not know comes as ObjectKind::Unknown, with its rights.
    pub fn parse_info(word: u64) -> (ObjectKind, Rights) {
        (
            ObjectKind::from_code((word >> 32) as u8),
            Rights(word as u32),
        )
    }
}

/// Where the kind of what `receive` took starts in its x1: bits 24-27.
pub const SOURCE_SHIFT: u32 = 24;

/// Where the level that what `receive` took lends its receiver starts in
/// its x1: bits 32-37 (spec 6.6). Only the kernel writes it: `send` and
/// `reply` with any of these bits in their description fail with
/// INVALID_ARGS. For a request it is the lower of the effective priority
/// of the client at the meeting and the ceiling of the receiver's process,
/// never 0 (thread priorities are 1-63). One case tells more than the kernel
/// lends the receiver: a client whose budget ended in its `send` lends the low
/// level the budget left it until its replenishment, and tells the level it
/// sent at, as far as its base or its boost still reaches; the ceiling cuts
/// this level too. For a notification of a channel
/// that lends it is the same for the slot, and 0 for the others: 0 means
/// no level.
pub const LEVEL_SHIFT: u32 = 32;

/// The mask of the level once shifted down: six bits.
pub const LEVEL_BITS: u64 = 0x3F;

const _: () = assert!(LEVEL_SHIFT >= SOURCE_SHIFT + 4);
const _: () = assert!(PRIORITY_LEVELS as u64 <= 1 << 6);

/// Bit 63 of the bits of a session's notification: the last handle with
/// its label went, or the process that held it ended (spec 5.3). Only the
/// kernel posts it: `notify` with it fails with INVALID_ARGS.
pub const CLIENT_GONE: u64 = 1 << 63;

/// Notification slots of one channel, its slot of label 0 among them
/// (spec 6.5): a source past them fails with LIMIT_REACHED. A source holds
/// its slot from its creation until it goes.
pub const MAX_SLOTS: u32 = 1024;

/// What `receive` took (spec 6.5, 11): bits 24-27 of its x1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A request (milestone 1.3c).
    Message,
    /// The channel's slot of label 0: `notify` through a handle with no
    /// label.
    Unlabeled,
    /// The slot of a session: `notify` through a labelled handle, or
    /// CLIENT_GONE (spec 5.3).
    Session,
    /// A timer (spec 10).
    Timer,
    /// The exit of a process (`process_create` x3, spec 7.9) or the end of
    /// a thread through thread_exit (`thread_create` x7, spec 6.5); the
    /// label of the handle tells them apart.
    Exit,
    /// An interrupt line (milestone 1.3e).
    Interrupt,
    /// The overruns of a time budget: the place its creator gave it
    /// (`budget_create` x5, spec 8); the label of the handle tells which.
    Budget,
    /// The events of a debug session (`debug_attach`).
    Debug,
    /// A kind this abi does not know, which a later kernel may return: its
    /// code.
    Unknown(u64),
}

impl Source {
    /// The code in bits 24-27 of x1.
    pub const fn code(self) -> u64 {
        match self {
            Source::Message => 0,
            Source::Unlabeled => 1,
            Source::Session => 2,
            Source::Timer => 3,
            Source::Exit => 4,
            Source::Interrupt => 5,
            Source::Budget => 6,
            Source::Debug => 7,
            Source::Unknown(code) => code,
        }
    }

    /// The kind with this code; `Unknown` for a code this abi does not
    /// know.
    pub const fn from_code(code: u64) -> Source {
        match code {
            0 => Source::Message,
            1 => Source::Unlabeled,
            2 => Source::Session,
            3 => Source::Timer,
            4 => Source::Exit,
            5 => Source::Interrupt,
            6 => Source::Budget,
            7 => Source::Debug,
            _ => Source::Unknown(code),
        }
    }
}

/// A notification as `receive` returns it (spec 6.5, 11): the kind of its
/// source, the label of the handle the source came through (0 for none),
/// the bits posted since the last `receive` took the slot, ORed together,
/// and how many posts they merge, up to u32::MAX, and the level the
/// notification lends (bits 32-37 of x1, LEVEL_SHIFT; 0 for none).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Notification {
    pub source: Source,
    pub label: u64,
    pub bits: u64,
    pub count: u32,
    pub level: u8,
}

impl Notification {
    /// x1-x11 as `receive` leaves them: x1 the description (no data and no
    /// handles, the source in bits 24-27, the level in bits 32-37), x2 the
    /// bits, x3 the count, x4-x9 zero, x10 the label, and x11 the token of a
    /// request, which a notification does not have: 0.
    pub const fn to_words(self) -> [u64; 11] {
        let mut words = [0; 11];
        self.write_words(&mut words);
        words
    }

    /// Writes the words of `to_words` into `words` in place, as the kernel
    /// writes them into the registers of the thread that takes the
    /// notification.
    pub const fn write_words(self, words: &mut [u64; 11]) {
        *words = [0; 11];
        // The kernel's levels are priorities, 1-63: no mask on the way out.
        debug_assert!(self.level as u64 <= LEVEL_BITS);
        words[0] = self.source.code() << SOURCE_SHIFT | (self.level as u64) << LEVEL_SHIFT;
        words[1] = self.bits;
        words[2] = self.count as u64;
        words[9] = self.label;
    }

    /// The notification from x1-x11 after `receive`.
    pub const fn from_words(words: [u64; 11]) -> Notification {
        Notification {
            source: Source::from_code((words[0] >> SOURCE_SHIFT) & 0xF),
            label: words[9],
            bits: words[1],
            count: words[2] as u32,
            level: ((words[0] >> LEVEL_SHIFT) & LEVEL_BITS) as u8,
        }
    }
}

/// A message as `receive` returns it (spec 6.1, 11): x1 its description,
/// the length in bits 0-10 and the count of handles from HANDLES_SHIFT,
/// source 0; x2-x9 bytes 0-63 as `inline_words` packs them, zero past the
/// length; x10 the label of the handle the request came through, 0 for
/// none; x11 the token of its reply, never 0. The reply comes back to
/// `send` in x1-x9 the same way, without the level. `level` is what the
/// kernel adds to x1 in bits 32-37 (LEVEL_SHIFT) of a request `receive`
/// took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message {
    pub len: usize,
    pub handles: usize,
    pub words: [u64; 8],
    pub label: u64,
    pub token: u64,
    pub level: u8,
}

impl Message {
    /// The description in x1: the length and the count of handles, with no
    /// level: the description `send` takes cannot carry one.
    pub const fn description(&self) -> u64 {
        self.len as u64 | (self.handles as u64) << HANDLES_SHIFT
    }

    /// x1-x11 as `receive` leaves them for this message.
    pub const fn to_words(self) -> [u64; 11] {
        let mut words = [0; 11];
        debug_assert!(self.level as u64 <= LEVEL_BITS);
        words[0] = self.description() | (self.level as u64) << LEVEL_SHIFT;
        let mut i = 0;
        while i < 8 {
            words[1 + i] = self.words[i];
            i += 1;
        }
        words[9] = self.label;
        words[10] = self.token;
        words
    }

    /// The message from x1-x11 after `receive`, or from x1-x9 after `send`
    /// with x10 and x11 as 0.
    pub const fn from_words(words: [u64; 11]) -> Message {
        let mut data = [0; 8];
        let mut i = 0;
        while i < 8 {
            data[i] = words[1 + i];
            i += 1;
        }
        Message {
            len: (words[0] & ((1 << 11) - 1)) as usize,
            handles: ((words[0] >> HANDLES_SHIFT) & 0b111) as usize,
            words: data,
            label: words[9],
            token: words[10],
            level: ((words[0] >> LEVEL_SHIFT) & LEVEL_BITS) as u8,
        }
    }
}

/// `debug_attach` x3: the session stops its process only for a fault that no
/// handler of the process takes, and at a fatal `process_exit`; process_kill
/// is never held. The bit is reserved for the dumps of native services: the
/// kernel refuses it with INVALID_ARGS, as any other bit of x3.
pub const DEBUG_LAST: u64 = 1;
/// Kinds of `object_info` (spec 11); 0 is reserved, and so is x2, which
/// is 0.
///
/// PROCESS_STATE takes a process handle, with no right needed, and returns
/// `ProcessState::to_words` in x1-x4.
pub const INFO_PROCESS_STATE: u64 = 1;
/// PROCESS_MEMORY takes a process handle, with no right needed, and
/// returns `ProcessMemory::to_words` in x1-x3.
pub const INFO_PROCESS_MEMORY: u64 = 2;
/// PROCESS_HANDLES takes a process handle, with no right needed, and
/// returns `ProcessHandles::to_words` in x1-x3.
pub const INFO_PROCESS_HANDLES: u64 = 3;
/// KERNEL_STATS takes the system resource with KSTATS and returns
/// `KernelStats::to_words` in x1-x9.
pub const INFO_KERNEL_STATS: u64 = 4;
/// MEMORY takes a memory object's handle, a device window's too, with no
/// right needed, and returns `MemoryInfo::to_words` in x1-x4 (x4 is the object's reference
/// count) and in x5 `MEMORY_WRITE_COMBINE` for a write-combined device window,
/// `MEMORY_CLEANED` for an object cleaned at its creation, 0 for the rest.
pub const INFO_MEMORY: u64 = 5;
/// THREAD_STATE takes a thread handle, with no right needed, and returns
/// `ThreadInfo::to_words` in x1-x4 and in x5 the counter ticks the thread
/// has run, the stint it is in now included. A stint begins when the thread
/// returns to EL0 and ends when the scheduler takes the thread off the CPU
/// or an entry for an interrupt begins (the stint begins again at the next
/// return to EL0): idle time, cleanup, switches and the entries for
/// interrupts are nobody's. In x6 comes the part of x5 the thread spent in
/// the kernel, in its own calls and faults (its system time; the rest is
/// its user time), and in x7 the times the kernel took the thread off the
/// CPU while it was ready: a higher level or the cleanup queue took it, or
/// it lost its level with its budget gone; not a block, a yield or the end
/// of a quantum (the count wraps at 2^16). A preemption of a thread at
/// EL0 adds about the saving and the restoring of the registers to the ticks
/// of x5, and no more; a preemption that the thread's own call decides (the
/// call wakes a thread above it) adds about nothing.
pub const INFO_THREAD_STATE: u64 = 6;
/// CHANNEL takes a channel handle, a labelled copy too, with no right
/// needed, and returns `ChannelInfo::to_words` in x1-x4.
pub const INFO_CHANNEL: u64 = 7;
/// IRQ takes an interrupt binding's handle, with no right needed, and
/// returns `IrqInfo::to_words` in x1-x9.
pub const INFO_IRQ: u64 = 8;
/// LOG takes the system resource with KSTATS: it takes up to LOG_BATCH
/// records of the kernel log that nobody showed or took, LOG_RECORD bytes
/// each, into the start of the calling thread's message buffer, and
/// returns `LogBatch::to_words` in x1-x3 (spec 11, 16.3).
pub const INFO_LOG: u64 = 9;
/// object_info LOG x2: the number of the other CPU whose ring a peek reads
/// (the kth other than the caller's, 1 for the first) goes in the bits from
/// this one up, with the cursor plus 1 below.
pub const LOG_OTHER_SHIFT: u32 = 56;
/// object_info LOG x2, bit 55 of a peek at another CPU's ring: the reader is
/// the console, and what it was given counts as shown for the end of the
/// system (the ring's `seen` cursor moves). The kernel honours the bit for a
/// process that maps a device window (a driver) and ignores it for any
/// other, so a reader that only looks at the log hides nothing from the
/// owner's `take` and from the panic. A read with the bit starts at the latest
/// of the cursor it names, what the owner took and what the console was given,
/// so a driver that init starts again resumes where the last one stopped, and
/// `lost` counts from there. The cursor takes the bits below it.
pub const LOG_PEEK_SEEN: u64 = 1 << 55;
/// object_info LOG x2, value of the bits from `LOG_OTHER_SHIFT` up: the boot
/// log, the text the kernel wrote on its own port before a driver took the
/// port (spec 3.2, 16.3), in the order it went out. One log for the system,
/// read without moving anything, from the record `cursor - 1` (the cursor
/// plus 1 below, as for another CPU's ring; 0 is INVALID_ARGS, and so is
/// `LOG_PEEK_SEEN`). The records are of the kernel kind with byte 10
/// (`LOG_SHOWN_AT`) 1, and `LogBatch::lost` counts the records that did not
/// fit (the log keeps its first records and drops the rest), the same in
/// every answer. It is closed at the first device window over the port and
/// holds nothing on a machine with no port. The size of the log and the
/// number of records a ring holds are not part of the ABI: a reader learns
/// of a loss from `lost`. `lost` of a read that takes nothing (a read of
/// another CPU's ring, a peek of the own ring) counts every record written
/// over, shown ones too; only that of `take` is limited to records nobody
/// showed. Needs KSTATS.
pub const LOG_BOOT: u64 = 0xFF;
// Kind 10 went with PROCESS_IDENTITY: process IDs live in the process
// service (spec 11); a retired kind fails with INVALID_ARGS.
/// LABEL takes a labelled copy of a channel, with no right needed, and in
/// x2 a handle of the same channel with RECEIVE, and returns the copy's
/// label in x1: the owner of a channel learns which of its labels a copy
/// it was given carries, in O(1), with no notification through it
/// (spec 5.3, 11). WRONG_TYPE for a copy without a label, ACCESS_DENIED
/// for a copy of another channel.
pub const INFO_LABEL: u64 = 11;
/// SELF_THREAD requires x0 zero and x2 a subset of MANAGE | DUPLICATE |
/// TRANSFER (the rights the creator of a thread gets from thread_create),
/// returning one owned handle to the calling thread in x1 with those rights.
/// Its handle table insertion is paid by the caller's quota; errors leave no
/// new handle or thread reference.
pub const INFO_THREAD_SELF: u64 = 12;
/// THREAD_CURRENT takes a thread handle with any rights and x2 zero. It
/// compares its kernel object with the caller and returns only bool 0 or 1.
pub const INFO_THREAD_CURRENT: u64 = 13;
/// PROCESS_TIME takes a process handle, with no right needed, and returns
/// in x1 the counter ticks the threads of the process have run, those that
/// ended and the stint of the running one included, and in x2 the part of
/// them spent in the kernel. O(1).
pub const INFO_PROCESS_TIME: u64 = 14;
/// CPU takes x0 zero and in x2 the number of a CPU that is up, and returns
/// what that CPU counts about its own time, read only and without a lock:
/// in x1 the CPUs that are up, in x2 the counter ticks since the CPU
/// started, in x3 those it slept in `wfi` (idle), in x4 those its entries
/// from EL0 spent in the kernel (system time; the rest of the ticks since
/// the start is user time and the kernel's other work) and in x5 the number
/// of the CPU the caller runs on. INVALID_ARGS for a CPU past those that
/// are up or a handle in x0. x6 is the CPU mask of the caller's process
/// (`process_create` x8): the CPUs its threads may run on. A later
/// version may give the times x2 to x4 in steps of up to 1 ms.
pub const INFO_CPU: u64 = 15;
/// PROCESS_SHARES takes a process, no rights, and x2 zero. In x1-x3 the limit,
/// what is charged and what went back to the creator for the thread numbers
/// of the process (`ProcessShares::threads`), in x4-x6 the same for its
/// timers, and in x7 1 when the process pays from a share of its own, 0
/// when it pays from the share of its creator (spec 7.5, #354).
pub const INFO_PROCESS_SHARES: u64 = 16;
/// MSI_DEVICE takes an MSI device's handle, with no right needed, and
/// returns `MsiInfo::to_words` in x1-x3.
pub const INFO_MSI_DEVICE: u64 = 17;
/// STAMPS takes the system resource with KSTATS and reads, without changing
/// it, the ring of time stamps of one CPU (the kernel feature `stamps`, a
/// debug build; any other kernel answers INVALID_ARGS, as for an unknown
/// kind). x2 holds the number of the CPU from `STAMPS_CPU_SHIFT` up, `STAMPS_FREEZE`, and the
/// number of the first record wanted below. Up to `STAMPS_BATCH` records of
/// `STAMPS_RECORD` bytes go into the start of the caller's message buffer,
/// each as two words: the counter ticks (CNTVCT_EL0), then the key in bits
/// 0-31, the point in bits 32-39 and the CPU in bits 40-47. The reply has
/// in x1 the records given, in x2 the number of the next record, in x3 the
/// number of records the ring has made, and in x4 the leading records among
/// those given that the owner wrote over during the read (the caller drops
/// them). A first record older than the ring holds starts at the oldest one.
/// INVALID_ARGS for a CPU that is not up or whose ring has no memory.
pub const INFO_STAMPS: u64 = 18;
/// Control only: x2 selects the deadline, x3 is the exclusive counter
/// bound for every CPU. MAX re-arms timed capture. Any KSTATS holder
/// can change this bound, just as any holder can request FREEZE.
pub const STAMPS_DEADLINE: u64 = u64::MAX;
/// BUDGET takes a budget's handle, with no right needed, and returns
/// `BudgetInfo::to_words` in x1-x8.
pub const INFO_BUDGET: u64 = 19;
/// THREAD_PLACE takes a thread's handle in x0, with no right needed, and in x2 the system
/// resource with KSTATS (looked up first; ACCESS_DENIED without the right). It returns
/// `ThreadPlace::to_words` in x1-x8: where the thread stands and what the CPU it belongs to is
/// doing (stafeto#503, tasks/2026-11-20-thread-place-kernel-decision.md).
///
/// A diagnostic kind: its words and the values of x2 may change between series of this ABI, and
/// the kernel, `rt` and the services build no decision on it beyond printing it, with one
/// exception: x1, the CPU of the thread, may be decided on, since a thread never changes its CPU
/// once it started (init's watch of the services reads it, stafeto#1632). x2 and x3 are one read under the kernel lock, so they agree
/// with each other. x4-x8 are read with no lock while the CPU goes on (x4-x7 are the CPU's own
/// words, x8 sums the heads and tails of the queues, which the lock does not guard): they agree
/// with x2 only roughly, within the microseconds the CPU needs to change its thread. x8 = 0 proves
/// the thread is not queued; x8 > 0 does not prove it is.
///
/// x2 is a `PlaceState` code: 0 stopped, 1 running, 2 ready in the queue of its CPU, 3 waiting,
/// 4 the wait is over and the command that wakes the thread still stands for its CPU (the flags
/// in x3 are not zero), 5 the wait is over and the CPU has taken the flags but not finished
/// serving them, 6 parked, 7 ended. x3 is the command flags of the thread (1 wake, 2 start,
/// 4 unpark, 8 level, 16 boost, 32 end). x4 is the level of the last thread the CPU let go to
/// EL0, 0 while the CPU idles. x5 holds the bits `PLACE_IDLE` (the CPU is in its idle loop: the
/// window of the poll or `wfi`), `PLACE_POLLING` (it is in the window) and `PLACE_BELL` (another
/// CPU rang and no poll has begun since). x6 is the counter ticks since the CPU last served its
/// commands. x7 is the ticks since the thread of x4 began its stint on the CPU, or since the CPU
/// began its idle loop. x8 is the number of threads that stand in the queues of commands to the
/// CPU of x1.
///
/// A thread is stuck in the sense of a lost wake-up only when two readings at least 25 ms apart
/// both give x2 = 4 with the same x3 and the x6 of the second is at least that of the first plus
/// the time between them. A single x2 = 4 is the way every wake-up from another CPU passes. A CPU
/// with a thread at the services' levels serves the commands for threads of ordinary programs a
/// section in each 10 ms, so such a command may stand for several of these windows behind others:
/// x6 starts anew with each section.
/// Pictures: x2 = 4, x8 > 0, `PLACE_IDLE` and `PLACE_BELL` set and `PLACE_POLLING` clear: the CPU
/// was rung and sleeps in `wfi` with no SGI sent or arrived; x2 = 4, x8 > 0, `PLACE_BELL` clear
/// and x6 growing: the poll took the bell and the commands were not served; x2 = 4 and x8 = 0:
/// the thread never entered a queue, the command was lost on the sender's side; x2 = 5 for long
/// on an awake CPU: the service of the commands waits for a copy of a message or for the lock.
pub const INFO_THREAD_PLACE: u64 = 20;
/// DMA_PAGES takes an MSI device with MANAGE, in x2 the number of a pin (`dma_pin`), in x3
/// the first page and in x4 the count of pages, 1 to `DMA_PAGES_MAX`: the addresses a device
/// reads the pages at, one word each, go to the start of the caller's message buffer, and x1
/// returns the count. Without an SMMU the address is the physical one. INVALID_ARGS for a
/// number with no pin, a range past the object's end, a count outside 1 to 16 and a caller
/// without a message buffer (kernel decision llq, 2026-12-18).
pub const INFO_DMA_PAGES: u64 = 21;
/// object_info kind (the kernel feature `stamps`): x0 is a handle of a process with MANAGE, x2
/// is reserved and 0, and the reply is in x1 the serial of the process (32 bits, from 1, the
/// number the sampler of the program counter keeps the low 16 bits of). ACCESS_DENIED without
/// MANAGE, WRONG_TYPE for a handle of a thread. A kernel without `stamps` does not know the
/// kind (INVALID_ARGS).
pub const INFO_PROCESS_SERIAL: u64 = 22;
/// MEMORY_PRESENT takes a memory object made with `MEM_LAZY` in x0, x2 reserved and 0, in x3 the first page and
/// in x4 the count of pages, 1 to `PRESENT_PAGES_MAX`: one bit for each page, bit i of word
/// j for page `first + 64 * j + i`, set when the page has its frame, go to the start of the
/// caller's message buffer, x1 returns the count of pages that have one and x2 the touches of the object's pages that entered the kernel and took a descriptor. INVALID_ARGS for
/// an object that is not lazy, a range past the object's end, a count outside the bounds and
/// a caller without a message buffer (kernel decision lazy, 2026-12-21).
pub const INFO_MEMORY_PRESENT: u64 = 23;
/// MSI takes the system resource with DEVICE, x2 reserved and 0, and returns in x1 1 when the
/// kernel delivers message interrupts on this machine and 0 when it has none for any device: no
/// ITS in the device tree, or one the kernel turned off at boot. `msi_create` then fails with
/// INVALID_ARGS for every function, as it does for a wrong argument on a machine with MSI; this
/// kind tells the two apart.
pub const INFO_MSI: u64 = 24;
/// DEBUG_EVENT takes a debug session with MANAGE, x2 reserved and
/// 0. It returns in x1 the kind of the session's event (DEBUG_EVENT_*), in x2
/// the number of its thread, in x3 the ESR of a fault or the code of
/// `process_exit`, in x4 the FAR and in x5 the PC of a fault, and in x6
/// where the process stands (DEBUG_RUNNING, DEBUG_STOPPING, DEBUG_STOPPED).
/// The words an event lacks are 0. DEBUG_EVENT_ENDED gives in x2-x5 the
/// words of `ProcessState`: how the process ended.
pub const INFO_DEBUG_EVENT: u64 = 25;
/// DEBUG_THREAD takes a debug session with MANAGE and in x2 a thread number, 0 to begin.
/// It returns the thread of the process with the smallest number past x2: in
/// x1 its number, 0 when there is none, in x2 its state (`ThreadState`
/// code), in x3 its priority and in x4 its CPU; x5 and x6 are reserved and
/// 0. The kernel gives the number of a thread that ended to a new one: a
/// number names one thread only while the process stands.
pub const INFO_DEBUG_THREAD: u64 = 26;
/// DEBUG_MAPPING takes a debug session with MANAGE and in x2 an address. It returns the
/// first mapping of the process that ends past the address: in x1 its first
/// address, in x2 its pages, 0 when there is none, in x3 its access
/// (`Access` code) and in x4 its kind (DEBUG_MEMORY, DEBUG_DEVICE,
/// DEBUG_LAZY, and kinds that come later, which a reader must take); x5 and
/// x6 are reserved and 0.
pub const INFO_DEBUG_MAPPING: u64 = 27;
/// `object_info` kind: the timers of a CPU, for the line about a silent
/// service. x0 the system resource with KSTATS, since the deadlines tell when
/// other programs wake, and x2 the number of a CPU that is up (INVALID_ARGS
/// otherwise). Returns `CpuTimers` in x1-x5. The kernel
/// takes no lock: each word is one load, so the words may come from
/// different moments, and a reader that judges by them reads twice. The
/// nearest deadline also covers the held end of a closed LPI gate and the
/// end of the window of deferred commands. The CPU
/// watchdog's deadline counts only for the armed one, so the timer may be
/// armed earlier than the nearest deadline with nothing amiss.
pub const INFO_CPU_TIMERS: u64 = 28;
/// `debug_registers` x2: read the registers of a thread.
pub const DEBUG_REGS_GET: u64 = 0;
/// `debug_registers` x2: write the registers of a thread.
pub const DEBUG_REGS_SET: u64 = 1;
/// `debug_registers` x1 of the result: the FP and SIMD registers moved.
pub const DEBUG_REGS_FP: u64 = 1;
/// `debug_memory` x1: read bytes of the process.
pub const DEBUG_MEM_READ: u64 = 0;
/// `debug_memory` x1: write bytes of the process.
pub const DEBUG_MEM_WRITE: u64 = 1;
/// `debug_memory` x1: make a page of code show a copy page.
pub const DEBUG_MEM_PATCH: u64 = 2;
/// `debug_memory` x1: give the page of code back.
pub const DEBUG_MEM_UNPATCH: u64 = 3;
/// The most bytes one `debug_memory` moves.
pub const DEBUG_MEMORY_MAX: usize = 1024;
/// The most pages of the copy object of a session, and so the most pages of
/// one process that show a copy.
pub const DEBUG_COPIES: usize = 32;
/// `debug_control` x1: stop the process.
pub const DEBUG_STOP: u64 = 1;
/// `debug_control` x1: let the process run on.
pub const DEBUG_RESUME: u64 = 2;
/// `debug_control` x3 with DEBUG_RESUME: thread x2 runs alone.
pub const DEBUG_ONLY: u64 = 1;
/// `debug_control` x3 with DEBUG_RESUME: the fault of thread x2 goes the
/// usual way.
pub const DEBUG_PASS: u64 = 2;
/// The bit of a session's notification that says an event waits.
pub const DEBUG_BIT_STOPPED: u64 = 1;
/// The bit of a session's notification that says the process ended.
pub const DEBUG_BIT_ENDED: u64 = 2;
/// DEBUG_EVENT x1: no event waits.
pub const DEBUG_EVENT_NONE: u64 = 0;
/// DEBUG_EVENT x1: a thread faulted and stands on the instruction.
pub const DEBUG_EVENT_FAULT: u64 = 1;
/// DEBUG_EVENT x1: the thread that ran alone ended.
pub const DEBUG_EVENT_THREAD_EXIT: u64 = 2;
/// DEBUG_EVENT x1: a thread called `process_exit`, and the process waits.
pub const DEBUG_EVENT_PROCESS_EXIT: u64 = 3;
/// DEBUG_EVENT x1: the process ended (x2-x5 say how).
pub const DEBUG_EVENT_ENDED: u64 = 4;
/// DEBUG_EVENT x6: the threads run.
pub const DEBUG_RUNNING: u64 = 0;
/// DEBUG_EVENT x6: the gate is up and a thread may still run in EL0.
pub const DEBUG_STOPPING: u64 = 1;
/// DEBUG_EVENT x6: no thread of the process runs in EL0.
pub const DEBUG_STOPPED: u64 = 2;
/// DEBUG_MAPPING x4: pages of a memory object.
pub const DEBUG_MEMORY: u64 = 0;
/// DEBUG_MAPPING x4: a window on a device or memory without a cache.
pub const DEBUG_DEVICE: u64 = 1;
/// DEBUG_MAPPING x4: pages of a memory object made with `MEM_LAZY`, which
/// take their frames on a first touch.
pub const DEBUG_LAZY: u64 = 2;
/// Pages one `INFO_MEMORY_PRESENT` names at most.
pub const PRESENT_PAGES_MAX: u64 = 64;
/// THREAD_PLACE x5: the CPU is in its idle loop, in the window of its poll or asleep in `wfi`.
pub const PLACE_IDLE: u64 = 1;
/// THREAD_PLACE x5: the CPU is in the window of its poll.
pub const PLACE_POLLING: u64 = 2;
/// THREAD_PLACE x5: another CPU rang, and the CPU has begun no poll since.
pub const PLACE_BELL: u64 = 4;
/// object_info STAMPS x2: the CPU number goes in the bits from this one up.
pub const STAMPS_CPU_SHIFT: u32 = 48;
/// object_info STAMPS x2: with this bit set, every ring stops taking records
/// for good before the read (a dump that takes long, so that the idle CPUs
/// do not write over what the load made); the first record wanted is below
/// it.
pub const STAMPS_FREEZE: u64 = 1 << 47;
/// object_info STAMPS x2 (the kernel feature `stamps-pc`): read the ring of
/// samples of the program counter of the CPU (the ring of points is not read).
/// A record is `pack_pc`'s two words.
pub const STAMPS_PC: u64 = 1 << 46;
/// object_info STAMPS x2 with `STAMPS_PC`: the reply is the counters of the
/// sampler of the CPU (x1 samples taken, x2 deadlines that came due with the
/// kernel running, x3 deadlines that came due with the CPU idle, x4 the
/// period in ticks), and no record goes to the buffer.
pub const STAMPS_PC_STATS: u64 = 1 << 45;
/// object_info STAMPS x2 with `STAMPS_PC`: x3 holds a handle of a thread or a
/// process, and the reply is the serial of its process in x1 (the `process`
/// of the samples it made).
pub const STAMPS_PC_PROCESS: u64 = 1 << 44;
/// object_info STAMPS x2 (the kernel feature `stamps`): x3 is a thread number of the system
/// table (below 1024, the number the records of the rings carry), and the reply is in x1 the
/// serial of the process that holds the number now, or 0 for a free number (serials start at
/// 1). INVALID_ARGS for a number of 1024 or more. No record goes to the buffer.
pub const STAMPS_THREAD_PROCESS: u64 = 1 << 43;
/// The first record wanted lies below this bit.
pub const STAMPS_FIRST_LIMIT: u64 = 1 << 43;
/// The bits of the ticks a sample of the program counter keeps.
pub const PC_TICKS_BITS: u32 = 48;
/// The bits of the address a sample keeps: user addresses lie below 2^48.
pub const PC_ADDRESS_BITS: u32 = 48;

/// The two words of a sample of the program counter at EL0: word 0 holds the
/// low 48 bits of the counter ticks and, above them, the serial of the
/// process; word 1 holds the address in bits 0-47 and the thread number
/// above. A reader extends the ticks from the counter it reads at the dump.
pub const fn pack_pc(ticks: u64, pc: u64, thread: u16, process: u16) -> [u64; 2] {
    [
        ticks & ((1 << PC_TICKS_BITS) - 1) | (process as u64) << PC_TICKS_BITS,
        pc & ((1 << PC_ADDRESS_BITS) - 1) | (thread as u64) << PC_ADDRESS_BITS,
    ]
}

/// What `pack_pc` put in: the ticks (low 48 bits), the address, the thread
/// and the process.
pub const fn unpack_pc(words: [u64; 2]) -> (u64, u64, u16, u16) {
    (
        words[0] & ((1 << PC_TICKS_BITS) - 1),
        words[1] & ((1 << PC_ADDRESS_BITS) - 1),
        (words[1] >> PC_ADDRESS_BITS) as u16,
        (words[0] >> PC_TICKS_BITS) as u16,
    )
}
/// The bytes of one stamp as the message buffer takes it.
pub const STAMPS_RECORD: usize = 16;
/// The stamps one object_info(STAMPS) gives at most: 960 bytes of the buffer.
pub const STAMPS_BATCH: usize = 60;
/// The points of the kernel's time stamps (the `point` field of a record).
/// An interrupt came in (key: the line).
pub const STAMP_IRQ: u8 = 1;
/// A thread became ready (key: the thread number in bits 0-15, the cause in
/// bits 16-23, the CPU of the thread in bits 24-31).
pub const STAMP_READY: u8 = 2;
/// A thread got the CPU (key: the thread number).
pub const STAMP_RUN: u8 = 3;
/// An SGI of the commands was sent (key: the target CPU).
pub const STAMP_SGI_SENT: u8 = 4;
/// An SGI was received (key: its number).
pub const STAMP_SGI_GOT: u8 = 5;
/// The CPU went to `wfi` (key 0) and came out of it (key 1).
pub const STAMP_WFI: u8 = 6;
/// The effective level of the holder of a channel (a server that took its
/// last request or notification) fell, or was found, below the top of the
/// channel's queue (key: the thread number in bits 0-15, the kind in bits
/// 16-17 (1 a receive that took a notification, 2 a reply between the
/// halves of `reply_receive`), the holder's
/// level in bits 18-23 and the top of the queue in bits 24-29).
pub const STAMP_HOLDER: u8 = 7;
pub const STAMP_HOLDER_NOTICE: u8 = 1;
pub const STAMP_HOLDER_REPLY: u8 = 2;

/// Kernel detail records (spec 16.5). Points 14 through 21 are reserved.
pub const STAMP_SYS_IN: u8 = 8;
pub const STAMP_SYS_OUT: u8 = 9;
pub const STAMP_FAULT: u8 = 10;
pub const STAMP_TIMER: u8 = 11;
pub const STAMP_COPY: u8 = 12;
pub const STAMP_OBJ: u8 = 13;
pub const OBJ_TICKS_MAX: u32 = 0xff_ffff;
pub const TIMER_TICKS_MAX: u32 = 0x3f_ffff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detail {
    Sys {
        thread: u16,
        number: u16,
        entering: bool,
    },
    Fault {
        thread: u16,
        class: u8,
        code: u8,
        write: bool,
        delivered: bool,
    },
    Timer {
        level: u8,
        removed: u8,
        repeat: bool,
        ticks: u32,
    },
    Copy {
        receiver: u16,
        sender: u16,
        bytes: u16,
    },
    Obj {
        kind: u8,
        ticks: u32,
    },
}

impl Detail {
    pub fn decode(point: u8, key: u32) -> Option<Self> {
        let thread = key as u16;
        let class = ((key >> 16) & 63) as u8;
        let code = ((key >> 22) & 63) as u8;
        let write = key & (1 << 28) != 0;
        match point {
            STAMP_SYS_IN | STAMP_SYS_OUT => Some(Self::Sys {
                thread,
                number: (key >> 16) as u16,
                entering: point == STAMP_SYS_IN,
            }),
            STAMP_FAULT
                if key >> 30 == 0
                    && (!write || class == 0x24)
                    && (code == 0 || matches!(class, 0x20 | 0x24)) =>
            {
                Some(Self::Fault {
                    thread,
                    class,
                    code,
                    write,
                    delivered: key & (1 << 29) != 0,
                })
            }
            STAMP_TIMER if key & 63 != 0 => Some(Self::Timer {
                level: (key & 63) as u8,
                removed: ((key >> 6) & 7) as u8,
                repeat: key & 512 != 0,
                ticks: key >> 10,
            }),
            STAMP_COPY if (1..=MESSAGE_MAX - 64).contains(&((key >> 20) as usize)) => {
                Some(Self::Copy {
                    receiver: thread & 1023,
                    sender: ((key >> 10) & 1023) as u16,
                    bytes: (key >> 20) as u16,
                })
            }
            STAMP_OBJ if key >> 30 == 0 => Some(Self::Obj {
                kind: (key >> 24) as u8,
                ticks: key & OBJ_TICKS_MAX,
            }),
            _ => None,
        }
    }
}

pub fn stamp_obj(kind: u8, ticks: u64) -> u32 {
    (u32::from(kind) << 24) | ticks.min(u64::from(OBJ_TICKS_MAX)) as u32
}

pub fn stamp_timer(level: u8, removed: u8, repeat: bool, ticks: u64) -> u32 {
    u32::from(level)
        | (u32::from(removed) << 6)
        | (u32::from(repeat) << 9)
        | ((ticks.min(u64::from(TIMER_TICKS_MAX)) as u32) << 10)
}
/// The causes of `STAMP_READY`: a notification, the reply of a call, a
/// request that reached a waiting receiver, the close of a channel or the
/// end of a call by an interrupt, a command from another CPU, a timer, a
/// device interrupt.
pub const WAKE_NOTIFY: u8 = 1;
pub const WAKE_REPLY: u8 = 2;
pub const WAKE_REQUEST: u8 = 3;
pub const WAKE_OTHER: u8 = 4;
pub const WAKE_COMMAND: u8 = 5;
pub const WAKE_TIMER: u8 = 6;
pub const WAKE_IRQ: u8 = 7;
const _: () = assert!(STAMPS_RECORD * STAMPS_BATCH <= MESSAGE_MAX);

/// A record of the kernel log (spec 16.3), in the ring of the kernel and
/// in the message buffer alike, numbers least significant byte first:
/// bytes 0-7 the counter ticks (CNTVCT_EL0) when it was written, byte 8
/// its kind (text, kernel, or a trace event; never 0), byte 9 the length
/// of its text (1 to LOG_TEXT), bytes 10-15 zeros, bytes 16-79 the text,
/// zeros past its length. A text longer than LOG_TEXT takes several
/// records in a row; a reader joins their texts into one stream of bytes.
pub const LOG_RECORD: usize = 80;
/// The bytes of text a record holds at most.
pub const LOG_TEXT: usize = 64;
/// The records one object_info(LOG) takes at most: 960 bytes of the
/// message buffer.
pub const LOG_BATCH: usize = 12;
/// Where a record holds its kind, the length of its text and its text.
pub const LOG_KIND_AT: usize = 8;
pub const LOG_LEN_AT: usize = 9;
/// Byte 10 of a record that a read gives: 1 when the kernel showed it on its
/// console, as a peek at another CPU's ring can find and every record of the
/// boot log (`LOG_BOOT`) is; 0 otherwise and in every other read.
pub const LOG_SHOWN_AT: usize = 10;
pub const LOG_TEXT_AT: usize = 16;
/// The kind of a record of debug_write's bytes.
pub const LOG_TEXT_KIND: u8 = 1;
/// The kind of a record of a line of the kernel: the fault of a process
/// and, for init, its registers (spec 7.9).
pub const LOG_KERNEL_KIND: u8 = 2;
/// A traced system-call entry; text names the call and thread.
pub const LOG_SYSCALL_KIND: u8 = 3;
/// A traced switch to a thread.
pub const LOG_SWITCH_KIND: u8 = 4;
/// A traced interrupt acknowledgement.
pub const LOG_INTERRUPT_KIND: u8 = 5;

const _: () = assert!(LOG_RECORD * LOG_BATCH <= MESSAGE_MAX);
const _: () = assert!(LOG_TEXT_AT + LOG_TEXT == LOG_RECORD);

/// What one object_info(LOG) took (spec 11, 16.3): the records it put in
/// the message buffer, 0 to LOG_BATCH; the records nobody showed or took
/// that the ring wrote over since the last read; and the records nobody
/// showed or took that are left after these. That is the meaning for `take`.
/// For a read that takes nothing (a peek) `lost` counts the records from the
/// start of the read (the cursor; see `LOG_PEEK_SEEN`) up to the oldest one left in the ring, shown ones too, and `left` the
/// records after the batch; for `LOG_BOOT` they are the records that did not
/// fit and the records left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogBatch {
    pub count: u64,
    pub lost: u64,
    pub left: u64,
}

impl LogBatch {
    /// The words `object_info` returns in x1-x3.
    pub const fn to_words(self) -> [u64; 3] {
        [self.count, self.lost, self.left]
    }

    /// The batch from x1-x3 of `object_info`.
    pub const fn from_words(words: [u64; 3]) -> LogBatch {
        LogBatch {
            count: words[0],
            lost: words[1],
            left: words[2],
        }
    }
}

/// Bit 0 of the flags of `channel_create` (spec 6.5, 11): a wait channel.
/// The slots of a wait channel do not lend their priority to the receiver
/// (spec 6.6); the other bits are reserved.
pub const CHANNEL_WAIT: u64 = 1;

/// Bit 0 of the flags of `irq_bind` (spec 9, 11): the line is
/// edge-triggered; without it, level-triggered. The other bits are
/// reserved.
pub const TRIGGER_EDGE: u64 = 1;

/// The line of `irq_bind` that names the kernel log, in the place of a line of the
/// GIC (spec 9, 11): its binding is a source of notifications of one bit, posted when a
/// record lands in a ring of the log the console's driver has not taken (`irq_ack` arms
/// it). Outside the INTIDs, so that no line of the GIC has this number. The caller holds
/// KSTATS in x0 and a device window; one binding in the system.
pub const LOG_LINE: u64 = 0x8000_0000;

/// The most events a device of `msi_create` has (spec 9, 11): ENA gives a
/// function up to 33 vectors.
pub const MAX_MSI_EVENTS: u64 = 64;

/// A process's memory quota (spec 7.5), in bytes: the limit its parent
/// gave it, what is charged to it now, and what went back to the parent.
/// At its stage Quota the free part goes back and `returned` becomes
/// `quota` minus `used`. What is freed afterwards goes back in the step that
/// frees it, so `used` shrinks and `returned` grows; the rest goes back with
/// its shell. A child of a process past that stage leaves its late refunds
/// there until the next one goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessMemory {
    pub quota: u64,
    pub used: u64,
    pub returned: u64,
}

impl ProcessMemory {
    /// The words `object_info` returns in x1-x3.
    pub const fn to_words(self) -> [u64; 3] {
        [self.quota, self.used, self.returned]
    }

    /// The quota from x1-x3 of `object_info`.
    pub const fn from_words(words: [u64; 3]) -> ProcessMemory {
        ProcessMemory {
            quota: words[0],
            used: words[1],
            returned: words[2],
        }
    }
}

/// A share of a process (spec 7.5): a count of thread numbers or of timer
/// places, the limit its creator gave it, what is charged to it now, and
/// what went back to the creator, as `ProcessMemory` has them in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Share {
    pub limit: u64,
    pub used: u64,
    pub returned: u64,
}

/// The shares of a process (object_info PROCESS_SHARES): its thread
/// numbers and its timer places, and whether it pays from them. A process
/// that pays from the share of its creator has both at limit 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessShares {
    pub threads: Share,
    pub timers: Share,
    pub own: bool,
}

impl ProcessShares {
    /// The words `object_info` returns in x1-x7.
    pub const fn to_words(self) -> [u64; 7] {
        [
            self.threads.limit,
            self.threads.used,
            self.threads.returned,
            self.timers.limit,
            self.timers.used,
            self.timers.returned,
            self.own as u64,
        ]
    }

    /// The shares from x1-x7 of `object_info`.
    pub const fn from_words(w: [u64; 7]) -> ProcessShares {
        ProcessShares {
            threads: Share {
                limit: w[0],
                used: w[1],
                returned: w[2],
            },
            timers: Share {
                limit: w[3],
                used: w[4],
                returned: w[5],
            },
            own: w[6] != 0,
        }
    }
}

/// A memory object (spec 7.3, 11): its size in bytes, the pages whose
/// frames it owns, every page of an object `mem_create` made and none of a
/// device window, the mappings of it now, and every reference that keeps it
/// (its handles in any process, its mappings, its handles in transit inside
/// messages and the long call that makes it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryInfo {
    pub size: u64,
    pub pages: u64,
    pub mappings: u64,
    pub refs: u64,
}

impl MemoryInfo {
    /// The words `object_info` returns in x1-x4.
    pub const fn to_words(self) -> [u64; 4] {
        [self.size, self.pages, self.mappings, self.refs]
    }

    /// The object from x1-x4 of `object_info`.
    pub const fn from_words(words: [u64; 4]) -> MemoryInfo {
        MemoryInfo {
            size: words[0],
            pages: words[1],
            mappings: words[2],
            refs: words[3],
        }
    }
}

/// An interrupt binding (spec 9, 11): its line, whether the line is masked
/// until `irq_ack`, whether it is edge-triggered, its kind, the CPU its
/// interrupts go to, and for an LPI its number and the MSI address and data
/// a device writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrqInfo {
    /// The line of a shared peripheral interrupt, the INTID of an LPI.
    pub line: u64,
    pub masked: bool,
    pub edge: bool,
    /// The binding is an event of an MSI device (an LPI).
    pub lpi: bool,
    pub cpu: u64,
    /// The LPI's INTID, 0 for a line.
    pub lpi_number: u64,
    /// The physical address of GITS_TRANSLATER and the EventID, 0 for a
    /// line.
    pub msi_address: u64,
    pub msi_data: u64,
    /// The times an LPI of the binding closed a CPU's gate of LPIs (spec
    /// 9), 0 for a line. It points at the likely device behind a flood.
    pub gate_closes: u64,
}

impl IrqInfo {
    /// The info of a binding to a shared line, which goes to CPU `cpu`.
    pub const fn line(line: u64, masked: bool, edge: bool, cpu: u64) -> IrqInfo {
        IrqInfo {
            line,
            masked,
            edge,
            lpi: false,
            cpu,
            lpi_number: 0,
            msi_address: 0,
            msi_data: 0,
            gate_closes: 0,
        }
    }

    /// The words `object_info` returns in x1-x9: the line, 1 when masked,
    /// 1 when edge-triggered, the kind (0 line, 1 LPI), the CPU, the LPI
    /// number, the MSI address and data, the closes of the gate.
    pub const fn to_words(self) -> [u64; 9] {
        [
            self.line,
            self.masked as u64,
            self.edge as u64,
            self.lpi as u64,
            self.cpu,
            self.lpi_number,
            self.msi_address,
            self.msi_data,
            self.gate_closes,
        ]
    }

    /// The binding from x1-x9 of `object_info`.
    pub const fn from_words(words: [u64; 9]) -> IrqInfo {
        IrqInfo {
            line: words[0],
            masked: words[1] != 0,
            edge: words[2] != 0,
            lpi: words[3] != 0,
            cpu: words[4],
            lpi_number: words[5],
            msi_address: words[6],
            msi_data: words[7],
            gate_closes: words[8],
        }
    }
}

/// An MSI device (spec 9, 11): its DeviceID, its number of events and how
/// many of them are bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsiInfo {
    pub device_id: u64,
    pub events: u64,
    pub bound: u64,
}

impl MsiInfo {
    pub const fn to_words(self) -> [u64; 3] {
        [self.device_id, self.events, self.bound]
    }

    pub const fn from_words(words: [u64; 3]) -> MsiInfo {
        MsiInfo {
            device_id: words[0],
            events: words[1],
            bound: words[2],
        }
    }
}

/// The event of a debug session (`INFO_DEBUG_EVENT`): see the kind for the
/// meaning of each word.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DebugEvent {
    pub kind: u64,
    pub thread: u64,
    pub syndrome: u64,
    pub address: u64,
    pub pc: u64,
    pub state: u64,
}

impl DebugEvent {
    pub const fn to_words(self) -> [u64; 6] {
        [
            self.kind,
            self.thread,
            self.syndrome,
            self.address,
            self.pc,
            self.state,
        ]
    }

    pub const fn from_words(words: [u64; 6]) -> DebugEvent {
        DebugEvent {
            kind: words[0],
            thread: words[1],
            syndrome: words[2],
            address: words[3],
            pc: words[4],
            state: words[5],
        }
    }
}

/// A thread of a debugged process (`INFO_DEBUG_THREAD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DebugThread {
    pub number: u64,
    pub state: ThreadState,
    pub priority: u64,
    pub cpu: u64,
}

/// A mapping of a debugged process (`INFO_DEBUG_MAPPING`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DebugMapping {
    pub start: u64,
    pub pages: u64,
    pub access: u64,
    pub kind: u64,
}

/// A time budget (spec 8, 11), in counter ticks: the budget for each period,
/// the period, the level its thread falls to, the ticks it has left now, the
/// state (`BUDGET_FREE` for a budget no thread has, `BUDGET_FULL` for a
/// thread that works at its own level, `BUDGET_GONE` for one that works at
/// `low`), the sum of the ticks charged, the times the budget ran out and the
/// replenishments pending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetInfo {
    pub budget: u64,
    pub period: u64,
    pub low: u64,
    pub left: u64,
    pub state: u64,
    pub ran: u64,
    pub overruns: u64,
    pub pending: u64,
}

/// `BudgetInfo::state`: no thread has the budget.
pub const BUDGET_FREE: u64 = 0;
/// `BudgetInfo::state`: its thread works at its own level.
pub const BUDGET_FULL: u64 = 1;
/// `BudgetInfo::state`: its thread works at `low` until a replenishment.
pub const BUDGET_GONE: u64 = 2;

impl BudgetInfo {
    pub const fn to_words(self) -> [u64; 8] {
        [
            self.budget,
            self.period,
            self.low,
            self.left,
            self.state,
            self.ran,
            self.overruns,
            self.pending,
        ]
    }

    pub const fn from_words(words: [u64; 8]) -> BudgetInfo {
        BudgetInfo {
            budget: words[0],
            period: words[1],
            low: words[2],
            left: words[3],
            state: words[4],
            ran: words[5],
            overruns: words[6],
            pending: words[7],
        }
    }
}

/// What a thread does now (spec 8, 8.1): its state, and for a thread
/// that waits what it waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadState {
    /// Made and waiting for its first start.
    Stopped,
    /// Ready to run.
    Ready,
    /// On the CPU.
    Running,
    /// Waits in `receive`.
    Receiving,
    /// Waits in `send`, its request in the channel's queue.
    Sending,
    /// Waits for the reply to a request a receiver took.
    AwaitingReply,
    /// Ended; it never runs again.
    Ended,
    /// Suspended by the process, awaiting continuation.
    Parked,
    /// A state this abi does not know, which a later kernel may return:
    /// its code. The kernel this abi comes with never returns one.
    Unknown(u64),
}

impl ThreadState {
    /// The code in x1 of `object_info`: 0 to 7 in the order above.
    pub const fn code(self) -> u64 {
        match self {
            ThreadState::Stopped => 0,
            ThreadState::Ready => 1,
            ThreadState::Running => 2,
            ThreadState::Receiving => 3,
            ThreadState::Sending => 4,
            ThreadState::AwaitingReply => 5,
            ThreadState::Ended => 6,
            ThreadState::Parked => 7,
            ThreadState::Unknown(code) => code,
        }
    }

    /// The state with this code; `Unknown` for a code this abi does not
    /// know.
    pub const fn from_code(code: u64) -> ThreadState {
        match code {
            0 => ThreadState::Stopped,
            1 => ThreadState::Ready,
            2 => ThreadState::Running,
            3 => ThreadState::Receiving,
            4 => ThreadState::Sending,
            5 => ThreadState::AwaitingReply,
            6 => ThreadState::Ended,
            7 => ThreadState::Parked,
            _ => ThreadState::Unknown(code),
        }
    }
}

/// A thread (spec 8, 11): its state, its base priority, its effective
/// priority, which a boost lifts (spec 6.6), and its policy; `None` for a
/// policy this abi does not know, which `to_words` gives as u64::MAX.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadInfo {
    pub state: ThreadState,
    pub base: u8,
    pub priority: u8,
    pub policy: Option<Policy>,
}

impl ThreadInfo {
    /// The words `object_info` returns in x1-x4.
    pub const fn to_words(self) -> [u64; 4] {
        let policy = match self.policy {
            Some(p) => p as u64,
            None => u64::MAX,
        };
        [
            self.state.code(),
            self.base as u64,
            self.priority as u64,
            policy,
        ]
    }

    /// The thread from x1-x4 of `object_info`.
    pub const fn from_words(words: [u64; 4]) -> ThreadInfo {
        ThreadInfo {
            state: ThreadState::from_code(words[0]),
            base: words[1] as u8,
            priority: words[2] as u8,
            policy: Policy::from_raw(words[3]),
        }
    }
}

/// Where a thread stands (`INFO_THREAD_PLACE` x2). The values may change between series of this
/// ABI; a code this one does not know parses as `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaceState {
    /// Made and not started, or stopped.
    Stopped,
    /// On the CPU.
    Running,
    /// In the ready queue of its CPU.
    Ready,
    /// Waits in a channel.
    Waiting,
    /// Its wait is over and the wake command still stands for its CPU.
    WakeStanding,
    /// Its wait is over; its CPU took the flags and has not finished serving them.
    WakeTaken,
    /// Parked by its process.
    Parked,
    /// Ended.
    Ended,
}

impl PlaceState {
    /// The code in x2: 0 to 7 in the order above.
    pub const fn code(self) -> u64 {
        match self {
            PlaceState::Stopped => 0,
            PlaceState::Running => 1,
            PlaceState::Ready => 2,
            PlaceState::Waiting => 3,
            PlaceState::WakeStanding => 4,
            PlaceState::WakeTaken => 5,
            PlaceState::Parked => 6,
            PlaceState::Ended => 7,
        }
    }

    /// The state with this code, `None` for a code this abi does not know.
    pub const fn from_word(word: u64) -> Option<PlaceState> {
        match word {
            0 => Some(PlaceState::Stopped),
            1 => Some(PlaceState::Running),
            2 => Some(PlaceState::Ready),
            3 => Some(PlaceState::Waiting),
            4 => Some(PlaceState::WakeStanding),
            5 => Some(PlaceState::WakeTaken),
            6 => Some(PlaceState::Parked),
            7 => Some(PlaceState::Ended),
            _ => None,
        }
    }
}

/// What `INFO_CPU_TIMERS` returns in x1-x5. Deadlines are values of the
/// counter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuTimers {
    /// The levels whose firing stands in the CPU's cleanup queue, a bit for
    /// each.
    pub pending: u64,
    /// The nearest deadline of the timers of the levels that are not
    /// pending, 0 for none.
    pub nearest: u64,
    /// The deadline the CPU's timer is armed for, 0 while it is off.
    pub armed: u64,
    /// The top level of the CPU's cleanup queue, 0 when it is empty.
    pub cleanup_top: u64,
    /// The items in that queue.
    pub cleanup_len: u64,
}

impl CpuTimers {
    /// The words `object_info` returns in x1-x5.
    pub const fn to_words(self) -> [u64; 5] {
        [
            self.pending,
            self.nearest,
            self.armed,
            self.cleanup_top,
            self.cleanup_len,
        ]
    }

    /// The timers from x1-x5 of `object_info`.
    pub const fn from_words(words: [u64; 5]) -> CpuTimers {
        CpuTimers {
            pending: words[0],
            nearest: words[1],
            armed: words[2],
            cleanup_top: words[3],
            cleanup_len: words[4],
        }
    }
}

/// What `INFO_THREAD_PLACE` returns in x1-x8 (see the kind for the meaning of each word). It holds
/// the words and no judgement: whether a thread is stuck is for the reader to decide from two
/// readings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadPlace {
    pub cpu: u64,
    /// `None` for a code this abi does not know.
    pub state: Option<PlaceState>,
    pub cmds: u64,
    pub level: u64,
    pub cpu_flags: u64,
    pub drained_ticks: u64,
    pub stint_ticks: u64,
    pub queued: u64,
}

impl ThreadPlace {
    /// The words `object_info` returns in x1-x8.
    pub const fn to_words(self) -> [u64; 8] {
        let state = match self.state {
            Some(s) => s.code(),
            None => u64::MAX,
        };
        [
            self.cpu,
            state,
            self.cmds,
            self.level,
            self.cpu_flags,
            self.drained_ticks,
            self.stint_ticks,
            self.queued,
        ]
    }

    /// The place from x1-x8 of `object_info`.
    pub const fn from_words(words: [u64; 8]) -> ThreadPlace {
        ThreadPlace {
            cpu: words[0],
            state: PlaceState::from_word(words[1]),
            cmds: words[2],
            level: words[3],
            cpu_flags: words[4],
            drained_ticks: words[5],
            stint_ticks: words[6],
            queued: words[7],
        }
    }
}

/// A channel (spec 6.3, 6.5, 11): the slots and requests in its queue, the
/// receivers that wait in it (one of the two is 0), its sources, each of
/// which holds one of its abi::MAX_SLOTS slots, the slot of label 0 among
/// them, and whether its last handle with RECEIVE went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelInfo {
    pub queued: u64,
    pub receivers: u64,
    pub sources: u64,
    pub closed: bool,
}

impl ChannelInfo {
    /// The words `object_info` returns in x1-x4.
    pub const fn to_words(self) -> [u64; 4] {
        [
            self.queued,
            self.receivers,
            self.sources,
            self.closed as u64,
        ]
    }

    /// The channel from x1-x4 of `object_info`.
    pub const fn from_words(words: [u64; 4]) -> ChannelInfo {
        ChannelInfo {
            queued: words[0],
            receivers: words[1],
            sources: words[2],
            closed: words[3] != 0,
        }
    }
}

/// A process's handle table (spec 5.1): the handles that are live, the
/// entries retired at their last generation, which still take room, and
/// the limit `process_create` set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessHandles {
    pub live: u64,
    pub retired: u64,
    pub limit: u64,
}

impl ProcessHandles {
    /// The words `object_info` returns in x1-x3.
    pub const fn to_words(self) -> [u64; 3] {
        [self.live, self.retired, self.limit]
    }

    /// The table from x1-x3 of `object_info`.
    pub const fn from_words(words: [u64; 3]) -> ProcessHandles {
        ProcessHandles {
            live: words[0],
            retired: words[1],
            limit: words[2],
        }
    }
}

/// What the kernel counts about itself (spec 15.3, 16). Times are in ticks
/// of the counter CNTVCT_EL0 reads, at the frequency CNTFRQ_EL0 gives
/// (rt::time::frequency).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelStats {
    /// Ticks the kernel slept in `wfi` with nothing to do.
    pub idle: u64,
    /// The longest time from a timer's deadline to the thread that ran
    /// after its interrupt, when the interrupt woke the kernel from `wfi`.
    pub idle_latency: u64,
    /// The same, when the interrupt came while a thread ran at EL0 or the
    /// kernel worked.
    pub irq_latency: u64,
    /// Objects in the cleanup queue now.
    pub cleanup_queue: u64,
    /// The longest portion of cleanup or of a long call so far, in ticks:
    /// what one portion adds to the blocking of any thread (spec 7.7).
    pub longest_portion: u64,
    /// Free frames of the frame allocator.
    pub free_frames: u64,
    /// Pages the pools of kernel objects hold, and the list pages that name
    /// them: a pool takes a page as it grows, and the pages of a payer's
    /// pools go back with its shell (spec 7.8).
    pub pool_pages: u64,
    /// The longest portion of firings of timers so far, in ticks: up to
    /// 16 expired timers of one level, which the cleanup queue runs at that
    /// level (spec 7.7, 10).
    pub longest_firing: u64,
    /// The longest time from an EL0 entry to the first pending-interrupt
    /// poll on the way out of the kernel, or between two portions of a long
    /// call.
    pub entry_to_poll: u64,
}

impl KernelStats {
    /// The words `object_info` returns in x1-x9.
    pub const fn to_words(self) -> [u64; 9] {
        [
            self.idle,
            self.idle_latency,
            self.irq_latency,
            self.cleanup_queue,
            self.longest_portion,
            self.free_frames,
            self.pool_pages,
            self.longest_firing,
            self.entry_to_poll,
        ]
    }

    /// The counts from x1-x9 of `object_info`.
    pub const fn from_words(words: [u64; 9]) -> KernelStats {
        KernelStats {
            idle: words[0],
            idle_latency: words[1],
            irq_latency: words[2],
            cleanup_queue: words[3],
            longest_portion: words[4],
            free_frames: words[5],
            pool_pages: words[6],
            longest_firing: words[7],
            entry_to_poll: words[8],
        }
    }
}

/// Whether a process lives and, if not, why it ended (spec 7.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessState {
    Alive,
    Exited {
        code: u64,
    },
    Killed,
    /// A synchronous exception at EL0. FAR is 0 unless the fault sets it.
    Fault {
        esr: u64,
        far: u64,
        elr: u64,
    },
    /// A state this abi does not know, which a later kernel may return:
    /// the four words as `object_info` left them. The kernel this abi
    /// comes with never returns one.
    Unknown([u64; 4]),
}

impl ProcessState {
    /// The words `object_info` returns in x1-x4: the state (0 alive, 1
    /// exited, 2 killed, 3 fault), then the exit code, or ESR, FAR and ELR.
    pub const fn to_words(self) -> [u64; 4] {
        match self {
            ProcessState::Alive => [0, 0, 0, 0],
            ProcessState::Exited { code } => [1, code, 0, 0],
            ProcessState::Killed => [2, 0, 0, 0],
            ProcessState::Fault { esr, far, elr } => [3, esr, far, elr],
            ProcessState::Unknown(words) => words,
        }
    }

    /// The state from x1-x4 of `object_info`; `Unknown` for a state this
    /// abi does not know.
    pub const fn from_words(words: [u64; 4]) -> ProcessState {
        match words[0] {
            0 => ProcessState::Alive,
            1 => ProcessState::Exited { code: words[1] },
            2 => ProcessState::Killed,
            3 => ProcessState::Fault {
                esr: words[1],
                far: words[2],
                elr: words[3],
            },
            _ => ProcessState::Unknown(words),
        }
    }
}

/// Priority levels (spec 8): 0 to 63, higher runs first. Level 0 goes to
/// no thread: the kernel idles when no thread is ready.
pub const PRIORITY_LEVELS: u8 = 64;

/// The round-robin quantum (spec 8).
pub const RR_QUANTUM_NS: u64 = 4_000_000;

/// Bit 1 of the first value of `UpcallControl::Take`, and of the second
/// argument of a handler of an entry: the entry is a fault of the
/// interrupted code.
pub const UPCALL_TAKE_FAULT: u64 = 2;

/// The operations of `thread_upcall_control` (x0), each on the current
/// thread's entry state; any other value is INVALID_ARGS. The numbers 5 to
/// 12 were retired in epoch 2 and are never issued again: a new operation
/// takes 13 or above.
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpcallControl {
    /// Stop entries until ENABLE.
    Mask = 0,
    /// Allow entries; BAD_STATE while an entry waits for TAKE.
    Enable = 1,
    /// Take what an entry interrupted; BAD_STATE without one. Returns the
    /// previous mask in x1, with bit 1 set when a fault of the code made the
    /// entry (`Query` gives its ESR and FAR), then the PC in x2, the PSTATE
    /// in x3 and the stack pointer in x4.
    Take = 2,
    /// Start one level of entry deferral.
    Defer = 3,
    /// End one level of entry deferral; BAD_STATE without one.
    Resume = 4,
    /// x1 = 1: a fault of the thread's code at EL0 enters its open entry
    /// like a request; x1 = 0 (the start): it ends the process. A fault
    /// under a closed entry or a deferral ends it either way. Any other x1
    /// is INVALID_ARGS.
    Faults = 13,
    /// The alternate stack of the entry: x1 = base, x2 = size, both
    /// multiples of 16, the range inside user space; size 0 removes it.
    /// When an entry interrupts code whose stack pointer lies outside
    /// [base, base + size], it starts with SP = base + size; inside, SP stays.
    /// The kernel maps nothing. The interrupted SP comes back from `Take`.
    Stack = 14,
    /// x1 = depth, x2 = deferral count, both below 2^32: a thread that was
    /// never entered and has its entry bound takes the nesting of the thread
    /// it copies (a child of `fork` inside a handler); BAD_STATE otherwise.
    /// The entry stays shut.
    Adopt = 15,
    /// Returns the previous mask in x1, the ESR of the last fault that
    /// entered in x2, its FAR in x3 (0 where the fault sets none), the depth in
    /// x4 and the deferral count in x5.
    Query = 16,
}

impl UpcallControl {
    /// The operation a register holds; None for any other value.
    pub const fn from_raw(raw: u64) -> Option<UpcallControl> {
        match raw {
            0 => Some(UpcallControl::Mask),
            1 => Some(UpcallControl::Enable),
            2 => Some(UpcallControl::Take),
            3 => Some(UpcallControl::Defer),
            4 => Some(UpcallControl::Resume),
            13 => Some(UpcallControl::Faults),
            14 => Some(UpcallControl::Stack),
            15 => Some(UpcallControl::Adopt),
            16 => Some(UpcallControl::Query),
            _ => None,
        }
    }

    /// The value for a register.
    pub const fn raw(self) -> u64 {
        self as u64
    }
}

/// Scheduling policies (spec 8), as `thread_create` and
/// `thread_set_priority` take them. Both calls answer ACCESS_DENIED for
/// `Fifo` when the ceiling of the thread's process or of the caller is 2,
/// the level of the ordinary programs, or below: a thread with no quantum
/// there would keep its CPU from them.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    /// Round robin with a quantum of RR_QUANTUM_NS.
    RoundRobin = 0,
    /// First in, first out, no quantum: for real-time threads.
    Fifo = 1,
}

impl Policy {
    /// The policy a register holds; None for any other value.
    pub const fn from_raw(raw: u64) -> Option<Policy> {
        match raw {
            0 => Some(Policy::RoundRobin),
            1 => Some(Policy::Fifo),
            _ => None,
        }
    }
}

/// Bit 8 of the policy word of `thread_set_priority` (x2, policy in bits
/// 0-7): the thread goes to the tail of the list of its new level, as XSH
/// 2.8.4 says for a thread whose policy or priority changed by
/// pthread_setschedparam, sched_setscheduler or sched_setparam, also at an
/// unchanged level; the running thread gives the CPU up as by `yield`.
/// Without the bit the rules of pthread_setschedprio apply (raised: tail,
/// unchanged: stays, lowered: head). A thread at a level a boost holds
/// above its base does not move.
pub const POLICY_TAIL: u64 = 1 << 8;

/// The set of the first `n` CPUs, `n` from 0 to 64.
///
/// A set of CPUs is one 64-bit word in every system call, record and layout:
/// bit `n` is CPU `n`, for CPUs 0 to 63. The word always describes these 64
/// CPUs and its meaning never changes, whatever the count the kernel starts.
/// For `process_create` x8, 0 is the creator's set and a bit outside that set
/// is ACCESS_DENIED.
pub const fn first_cpus(n: usize) -> u64 {
    match n {
        0 => 0,
        1..64 => u64::MAX >> (64 - n),
        _ => u64::MAX,
    }
}

/// `thread_create` x5: the policy in bits 0-7 and, in bits 16-23, the CPU
/// the thread runs on, plus one. Zero is the CPU of the creating thread; a
/// number past the CPUs that are up is INVALID_ARGS. The thread stays on that
/// CPU: the kernel never moves a thread by itself. A CPU outside the CPU mask
/// of the target process (`process_create` x8) is ACCESS_DENIED; with no CPU
/// asked, the thread goes to the creator's CPU when the mask has it and to
/// the lowest CPU of the mask otherwise (spec 8).
pub const THREAD_CPU_SHIFT: u32 = 16;

/// Errors of system calls (spec 12), each with its code in x0; zero means
/// success. When several errors apply to one call, which of them it returns
/// is unspecified unless the text of the call says so, and may change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    BadHandle,
    WrongType,
    AccessDenied,
    InvalidArgs,
    NoMemory,
    LimitReached,
    PeerClosed,
    WouldBlock,
    BadState,
    /// The current IPC wait was interrupted through a MANAGE thread handle.
    Interrupted,
    /// A code this abi does not know, which a later kernel may return; it
    /// is above the codes of `KNOWN`. The kernel this abi comes with never
    /// returns one.
    Unknown(u64),
}

impl Error {
    /// The errors this abi knows, in the order of their codes from 1.
    pub const KNOWN: [Error; 10] = [
        Error::BadHandle,
        Error::WrongType,
        Error::AccessDenied,
        Error::InvalidArgs,
        Error::NoMemory,
        Error::LimitReached,
        Error::PeerClosed,
        Error::WouldBlock,
        Error::BadState,
        Error::Interrupted,
    ];

    /// The code of the error in x0.
    pub const fn code(self) -> u64 {
        match self {
            Error::BadHandle => 1,
            Error::WrongType => 2,
            Error::AccessDenied => 3,
            Error::InvalidArgs => 4,
            Error::NoMemory => 5,
            Error::LimitReached => 6,
            Error::PeerClosed => 7,
            Error::WouldBlock => 8,
            Error::BadState => 9,
            Error::Interrupted => 10,
            Error::Unknown(code) => code,
        }
    }

    /// The error whose code x0 holds after a call; None for 0, which is
    /// success, and `Unknown` for a code this abi does not know.
    pub const fn from_code(code: u64) -> Option<Error> {
        match code {
            0 => None,
            1..=10 => Some(Self::KNOWN[code as usize - 1]),
            _ => Some(Error::Unknown(code)),
        }
    }

    /// Whether the handles of a send or a reply that failed with this
    /// error stay in the caller's table (spec 6.1): they do when the call
    /// refused the message before it moved them (INVALID_ARGS, BAD_HANDLE,
    /// WRONG_TYPE, ACCESS_DENIED, BAD_STATE, WOULD_BLOCK), and they are gone
    /// with PEER_CLOSED, LIMIT_REACHED, NO_MEMORY and INTERRUPTED. A code of a later
    /// kernel counts as gone: a value that stays names no other object
    /// (spec 5.1), where one given back would be closed twice.
    pub const fn keeps_handles(self) -> bool {
        match self {
            Error::InvalidArgs
            | Error::BadHandle
            | Error::WrongType
            | Error::AccessDenied
            | Error::BadState
            | Error::WouldBlock => true,
            Error::PeerClosed
            | Error::LimitReached
            | Error::NoMemory
            | Error::Interrupted
            | Error::Unknown(_) => false,
        }
    }
}

/// The exit code of a program that panicked (lib/rt), the one Rust's own
/// programs exit with.
pub const PANIC_EXIT_CODE: u64 = 101;

/// The exit code with which init asks the kernel to power the machine off
/// (spec 7.9): the kernel prints one line and calls PSCI SYSTEM_OFF. The
/// bytes read "STOP" in the high half; the test init exits with 0, 1 and 2,
/// and a program that panicked with 101.
pub const INIT_END_OFF: u64 = 0x5354_4f50_0000_0000;

/// The exit code with which init asks the kernel to reset the machine
/// (spec 7.9): the kernel prints one line and calls PSCI SYSTEM_RESET. The
/// bytes read "RSET" in the high half.
pub const INIT_END_RESET: u64 = 0x5253_4554_0000_0000;

#[cfg(test)]
mod tests {
    #[test]
    fn detail_limits_and_reserved_bits() {
        use super::*;
        for point in [STAMP_SYS_IN, STAMP_SYS_OUT] {
            assert_eq!(
                Detail::decode(point, u32::MAX),
                Some(Detail::Sys {
                    thread: 65535,
                    number: 65535,
                    entering: point == STAMP_SYS_IN
                })
            );
        }
        assert_eq!(
            Detail::decode(STAMP_OBJ, stamp_obj(63, u64::MAX)),
            Some(Detail::Obj {
                kind: 63,
                ticks: OBJ_TICKS_MAX
            })
        );
        assert_eq!(
            Detail::decode(STAMP_TIMER, stamp_timer(63, 7, true, u64::MAX)),
            Some(Detail::Timer {
                level: 63,
                removed: 7,
                repeat: true,
                ticks: TIMER_TICKS_MAX
            })
        );
        let max_copy = (MESSAGE_MAX - 64) as u32;
        assert_eq!(Detail::decode(STAMP_COPY, 0), None);
        assert_eq!(Detail::decode(STAMP_COPY, (max_copy + 1) << 20), None);
        assert_eq!(
            Detail::decode(STAMP_COPY, max_copy << 20 | 1023 << 10 | 1),
            Some(Detail::Copy {
                receiver: 1,
                sender: 1023,
                bytes: max_copy as u16
            })
        );
        assert_eq!(
            Detail::decode(STAMP_FAULT, 0x3fe4_0007),
            Some(Detail::Fault {
                thread: 7,
                class: 36,
                code: 63,
                write: true,
                delivered: true
            })
        );
        for point in [STAMP_COPY, STAMP_FAULT, STAMP_OBJ] {
            assert_eq!(Detail::decode(point, 1 << 30), None);
        }
        assert_eq!(Detail::decode(STAMP_TIMER, 64), None);
    }
    use super::*;

    #[test]
    fn the_first_cpus_of_a_set() {
        assert_eq!(first_cpus(0), 0);
        assert_eq!(first_cpus(1), 1);
        assert_eq!(first_cpus(32), 0xffff_ffff);
        assert_eq!(first_cpus(63), u64::MAX >> 1);
        assert_eq!(first_cpus(64), u64::MAX);
        assert_eq!(first_cpus(65), u64::MAX);
    }

    #[test]
    fn self_thread_selectors_preserve_existing_numbers() {
        assert_eq!(INFO_THREAD_SELF, 12);
        assert_eq!(INFO_THREAD_CURRENT, 13);
        assert_eq!((INFO_PROCESS_TIME, POLICY_TAIL), (14, 256));
        assert_eq!(INFO_LABEL, 11);
        assert_eq!(Call::ObjectInfo.number(), 27);
        assert_eq!(Call::ALL.len(), 46);
    }

    #[test]
    fn handle_packs_index_and_generation() {
        let h = Handle::new(0xBEEF, 0x1234_5678_9ABC);
        assert_eq!(h.0, 0x1234_5678_9ABC_BEEF);
        assert_eq!((h.index(), h.generation()), (0xBEEF, 0x1234_5678_9ABC));
    }

    #[test]
    fn max_generation_keeps_the_index() {
        assert_eq!(Handle::GENERATION_BITS, 48);
        assert_eq!(Handle::MAX_GENERATION, (1 << 48) - 1);
        let h = Handle::new(Handle::MAX_INDEX, Handle::MAX_GENERATION);
        assert_eq!(h, Handle(u64::MAX));
        assert_eq!(
            (h.index(), h.generation()),
            (Handle::MAX_INDEX, Handle::MAX_GENERATION)
        );
    }

    #[test]
    fn handle_is_eight_bytes() {
        assert_eq!(core::mem::size_of::<Handle>(), 8);
    }

    #[test]
    fn handle_with_a_generation_is_never_zero() {
        assert_ne!(Handle::new(0, 1), Handle::INVALID);
    }

    #[test]
    fn rights_contain_their_subsets() {
        let r = Rights::SEND | Rights::DUPLICATE;
        assert!(r.contains(Rights::SEND));
        assert!(r.contains(Rights::NONE));
        assert!(!r.contains(Rights::RECEIVE));
        assert!(!r.contains(Rights::SEND | Rights::RECEIVE));
    }

    #[test]
    fn rights_are_distinct_bits() {
        let all = [
            Rights::DUPLICATE,
            Rights::TRANSFER,
            Rights::SEND,
            Rights::NOTIFY,
            Rights::RECEIVE,
            Rights::MAP_READ,
            Rights::MAP_WRITE,
            Rights::MAP_EXEC,
            Rights::MANAGE,
            Rights::DEVICE,
            Rights::DEBUG,
            Rights::KSTATS,
            Rights::BUDGET,
            Rights::WATCHDOG,
        ];
        let union = all.iter().fold(Rights::NONE, |a, b| a | *b);
        assert_eq!(union.0.count_ones(), 14);
        assert_eq!(union, Rights::ALL);
    }

    #[test]
    fn call_numbers_are_dense_from_one_but_the_retired() {
        assert_eq!(Call::ALL.len(), 46);
        let numbers = (1..=Call::HIGHEST).filter(|n| !RETIRED_CALLS.contains(n));
        for (call, n) in Call::ALL.iter().zip(numbers) {
            assert_eq!(call.number(), n);
            assert_eq!(Call::from_number(n), Some(*call));
            assert!(!TEST_CALLS.contains(&n));
        }
        for n in [
            0,
            29,
            35,
            49,
            0xFEFF,
            *TEST_CALLS.start(),
            *TEST_CALLS.end(),
        ] {
            assert_eq!(Call::from_number(n), None);
        }
        assert_eq!(KERNEL_CALL_SLOTS, 49);
    }

    #[test]
    fn a_debug_session_has_its_numbers() {
        assert_eq!(Call::DebugAttach.number(), 45);
        assert_eq!(Call::DebugControl.number(), 46);
        assert_eq!(Call::DebugRegisters.number(), 47);
        assert_eq!(Call::DebugMemory.number(), 48);
        assert_eq!((DEBUG_STOP, DEBUG_RESUME), (1, 2));
        assert_eq!((DEBUG_ONLY, DEBUG_PASS), (1, 2));
        assert_eq!((DEBUG_BIT_STOPPED, DEBUG_BIT_ENDED), (1, 2));
        assert_eq!(
            (INFO_DEBUG_EVENT, INFO_DEBUG_THREAD, INFO_DEBUG_MAPPING),
            (25, 26, 27)
        );
        assert_eq!(ObjectKind::Debug.code(), 11);
        assert_eq!(ObjectKind::from_code(11), ObjectKind::Debug);
        assert_eq!(PROCESS_RIGHTS, OWNER_RIGHTS | Rights::DEBUG);
        assert_eq!(SESSION_RIGHTS, Rights::MANAGE | Rights::TRANSFER);
    }

    #[test]
    fn calls_keep_the_order_of_the_spec() {
        assert_eq!(Call::HandleClose.number(), 1);
        assert_eq!(Call::MemCreate.number(), 8);
        assert_eq!(Call::ProcessCreate.number(), 12);
        assert_eq!(Call::ThreadCreate.number(), 15);
        assert_eq!(Call::Yield.number(), 19);
        assert_eq!(Call::ClockNow.number(), 23);
        assert_eq!(Call::ObjectInfo.number(), 27);
        assert_eq!(Call::DebugWrite.number(), 28);
        assert_eq!(Call::ThreadInterrupt.number(), 30);
        assert_eq!(Call::ThreadUpcallBind.number(), 31);
        assert_eq!(Call::ThreadUpcallControl.number(), 32);
        assert_eq!(Call::ThreadUpcallRequest.number(), 33);
        assert_eq!(Call::BudgetCreate.number(), 38);
        assert_eq!(Call::ThreadBindBudget.number(), 39);
        assert_eq!(Call::ReplyReceive.number(), 40);
        assert_eq!((Call::DmaPin.number(), Call::DmaUnpin.number()), (41, 42));
        assert_eq!(Call::MemCommit.number(), 43);
        assert_eq!(Call::Watchdog.number(), 44);
        assert_eq!(Call::ThreadUpcallReturn.number(), 34);
        assert_eq!(RESULT_VALUES, 9);
        assert_eq!(UPCALL_CONTEXT_OFFSET, 1120);
        assert_eq!(UPCALL_CONTEXT_SIZE, 36 * 8 + 32 * 16 + 2 * 8);
    }

    #[test]
    fn inline_bytes_fill_x2_to_x9_low_byte_first() {
        assert_eq!(INLINE_MAX, 64);
        let bytes: [u8; INLINE_MAX] = core::array::from_fn(|i| i as u8 + 1);
        let words = inline_words(&bytes);
        assert_eq!(words[0], 0x0807_0605_0403_0201);
        assert_eq!(words[7], 0x403F_3E3D_3C3B_3A39);
        assert_eq!(inline_bytes(&words), bytes);
        assert_eq!(inline_words(b"abc"), [0x63_6261, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(inline_words(b""), [0; 8]);
    }

    #[test]
    #[should_panic(expected = "at most 64 bytes")]
    fn inline_words_take_at_most_64_bytes() {
        inline_words(&[0; INLINE_MAX + 1]);
    }

    #[test]
    fn init_handles_are_the_first_entries_at_generation_one() {
        assert_eq!(INIT_RESOURCE, Handle::new(0, 1));
        assert_eq!(INIT_PROCESS, Handle::new(1, 1));
        assert_eq!(INIT_THREAD, Handle::new(2, 1));
        assert_eq!(INIT_BOOT_IMAGE, Handle::new(3, 1));
        assert_eq!(INIT_SEED, Handle::new(4, 1));
        assert_eq!(INIT_IDENTITY, Handle::new(5, 1));
        assert_eq!(INIT_DEVICE_TREE, Handle::new(6, 1));
        assert_eq!(INIT_DEVICE_TREE_RIGHTS, Rights::MAP_READ);
        assert_eq!(
            INIT_IDENTITY_RIGHTS.0 & (Rights::DUPLICATE.0 | Rights::TRANSFER.0),
            0
        );
    }

    #[test]
    fn the_identity_page_state_follows_the_tree() {
        let seed = [7u8; 32];
        let ok: &[&[u8]] = &[&seed];
        assert_eq!(identity_state(false, None, &[]), (IDENTITY_NONE, 0));
        assert_eq!(identity_state(false, None, ok), (IDENTITY_READY, 0));
        // A failure code wins over a seed, and is kept.
        assert_eq!(identity_state(false, Some(2), ok), (IDENTITY_FAILED, 2));
        assert_eq!(identity_state(false, Some(5), &[]), (IDENTITY_FAILED, 5));
        // A malformed tree: the parser's flag, a seed of another length, two seeds.
        let bad = (IDENTITY_FAILED, IDENTITY_FAILED_BAD_TREE);
        assert_eq!(identity_state(true, None, &[]), bad);
        assert_eq!(identity_state(true, Some(2), ok), bad);
        let short = [7u8; 31];
        let long = [7u8; 33];
        assert_eq!(identity_state(false, None, &[&short]), bad);
        assert_eq!(identity_state(false, None, &[&long]), bad);
        assert_eq!(identity_state(false, None, &[&seed, &seed]), bad);
        assert_eq!(identity_state(false, None, &[&[]]), bad);
        // An all-zero seed is no seed.
        let zero = [0u8; 32];
        assert_eq!(
            identity_state(false, None, &[&zero]),
            (IDENTITY_FAILED, IDENTITY_FAILED_ZERO_SEED)
        );
        // TAKEN is init's word: the kernel never gives it, and it differs from NONE.
        assert_ne!(IDENTITY_TAKEN, IDENTITY_NONE);
        for state in [
            identity_state(false, None, &[]).0,
            identity_state(false, None, ok).0,
            identity_state(true, None, &[]).0,
        ] {
            assert_ne!(state, IDENTITY_TAKEN);
        }
    }

    #[test]
    fn init_stack_and_message_buffer_have_fixed_places() {
        assert_eq!(INIT_STACK_TOP, 0x1_0000_0000);
        assert_eq!(INIT_MSGBUF, 0x1_0000_1000);
    }

    #[test]
    fn handles_from_the_kernel_carry_fixed_rights() {
        assert_eq!(
            INIT_RESOURCE_RIGHTS,
            Rights::DEVICE
                | Rights::DEBUG
                | Rights::KSTATS
                | Rights::BUDGET
                | Rights::WATCHDOG
                | Rights::DUPLICATE
                | Rights::TRANSFER
        );
        assert_eq!(
            OWNER_RIGHTS,
            Rights::DUPLICATE | Rights::TRANSFER | Rights::MANAGE
        );
        assert_eq!(
            CHANNEL_RIGHTS,
            Rights::SEND | Rights::NOTIFY | Rights::RECEIVE | Rights::DUPLICATE | Rights::TRANSFER
        );
        assert_eq!(
            MEMORY_RIGHTS,
            Rights::MAP_READ
                | Rights::MAP_WRITE
                | Rights::MAP_EXEC
                | Rights::DUPLICATE
                | Rights::TRANSFER
        );
        assert_eq!(
            INIT_BOOT_IMAGE_RIGHTS,
            Rights::MAP_READ | Rights::DUPLICATE | Rights::TRANSFER
        );
        assert_eq!(
            WINDOW_RIGHTS,
            Rights::MAP_READ | Rights::MAP_WRITE | Rights::DUPLICATE | Rights::TRANSFER
        );
        assert_eq!(DMA_MEMORY_RIGHTS, WINDOW_RIGHTS);
    }

    #[test]
    fn window_flags_are_bit_0() {
        assert_eq!((WINDOW_WRITE_COMBINE, MEMORY_WRITE_COMBINE), (1, 1));
    }

    #[test]
    fn mem_create_flags_are_bits_0_to_3() {
        assert_eq!(
            (MEM_CONTIGUOUS, MEM_UNCACHED, MEM_LAZY, MEM_CLEANED),
            (1, 2, 4, 8)
        );
        assert_eq!((MEMORY_WRITE_COMBINE, MEMORY_CLEANED), (1, 2));
        assert_eq!(MAX_CONTIGUOUS_PAGES, 1024);
    }

    #[test]
    fn sources_keep_their_codes() {
        let known = [
            (Source::Message, 0),
            (Source::Unlabeled, 1),
            (Source::Session, 2),
            (Source::Timer, 3),
            (Source::Exit, 4),
            (Source::Interrupt, 5),
            (Source::Budget, 6),
            (Source::Debug, 7),
        ];
        for (source, code) in known {
            assert_eq!(source.code(), code);
            assert_eq!(Source::from_code(code), source);
        }
        assert_eq!(Source::from_code(15), Source::Unknown(15));
        assert_eq!(Source::Unknown(15).code(), 15);
        assert_eq!((NO_WAIT, SOURCE_SHIFT), (1 << 16, 24));
        assert_eq!((LEVEL_SHIFT, LEVEL_BITS), (32, 0x3F));
        assert_eq!((MESSAGE_MAX, MESSAGE_HANDLES, HANDLES_SHIFT), (1024, 4, 12));
    }

    #[test]
    fn message_buffer_has_its_layout() {
        use msgbuf::*;
        assert_eq!(
            (DATA, COPIED, HANDLES, INFO, RESERVED, SIZE),
            (0, 64, 1024, 1056, 1088, 4096)
        );
        assert_eq!(
            (CONTEXT, CONTEXT_END, ENTRIES, ENTRIES_SIZE),
            (1120, 1936, 1936, 64)
        );
        let word = info(ObjectKind::Channel, Rights::SEND | Rights::TRANSFER);
        assert_eq!(word, 3 << 32 | 0b110);
        assert_eq!(
            parse_info(word),
            (ObjectKind::Channel, Rights::SEND | Rights::TRANSFER)
        );
        for code in 1..=11 {
            let kind = ObjectKind::from_code(code);
            assert_ne!(kind, ObjectKind::Unknown(code));
            assert_eq!(kind.code(), code);
            assert_eq!(parse_info(info(kind, Rights::NONE)), (kind, Rights::NONE));
        }
        assert_eq!(ObjectKind::from_code(0), ObjectKind::Unknown(0));
        assert_eq!(
            parse_info(12 << 32 | 0b100),
            (ObjectKind::Unknown(12), Rights::SEND)
        );
    }

    #[test]
    fn budgets_travel_in_eight_words() {
        let info = BudgetInfo {
            budget: 1,
            period: 2,
            low: 3,
            left: 4,
            state: BUDGET_GONE,
            ran: 6,
            overruns: 7,
            pending: 8,
        };
        assert_eq!(info.to_words(), [1, 2, 3, 4, 2, 6, 7, 8]);
        assert_eq!(BudgetInfo::from_words(info.to_words()), info);
        assert_eq!((INFO_BUDGET, BUDGET_FREE, BUDGET_FULL), (19, 0, 1));
        const { assert!(RESULT_VALUES >= 8) };
        assert_eq!(
            BUDGET_RIGHTS,
            Rights::BUDGET | Rights::DUPLICATE | Rights::TRANSFER
        );
    }

    #[test]
    fn thread_place_words_round_trip_and_unknown_states_parse_as_none() {
        assert_eq!(
            (INFO_THREAD_PLACE, PLACE_IDLE, PLACE_POLLING, PLACE_BELL),
            (20, 1, 2, 4)
        );
        let place = ThreadPlace {
            cpu: 1,
            state: Some(PlaceState::WakeStanding),
            cmds: 1,
            level: 0,
            cpu_flags: PLACE_IDLE | PLACE_BELL,
            drained_ticks: 6,
            stint_ticks: 7,
            queued: 1,
        };
        assert_eq!(place.to_words(), [1, 4, 1, 0, 5, 6, 7, 1]);
        assert_eq!(ThreadPlace::from_words(place.to_words()), place);
        for code in 0..8 {
            assert_eq!(
                PlaceState::from_word(code).map(PlaceState::code),
                Some(code)
            );
        }
        assert_eq!(PlaceState::from_word(8), None);
        let unknown = ThreadPlace::from_words([0, 99, 0, 0, 0, 0, 0, 0]);
        assert_eq!(unknown.state, None);
        assert_eq!(unknown.to_words()[1], u64::MAX);
        const { assert!(RESULT_VALUES >= 8) };
    }

    #[test]
    fn sessions_have_fixed_bounds() {
        assert_eq!(CLIENT_GONE, 1 << 63);
        assert_eq!(MAX_SLOTS, 1024);
    }

    #[test]
    fn upcall_control_has_nine_operations_and_retires_the_rest() {
        let operations = [
            (UpcallControl::Mask, 0),
            (UpcallControl::Enable, 1),
            (UpcallControl::Take, 2),
            (UpcallControl::Defer, 3),
            (UpcallControl::Resume, 4),
            (UpcallControl::Faults, 13),
            (UpcallControl::Stack, 14),
            (UpcallControl::Adopt, 15),
            (UpcallControl::Query, 16),
        ];
        for (operation, raw) in operations {
            assert_eq!(operation.raw(), raw);
            assert_eq!(UpcallControl::from_raw(raw), Some(operation));
        }
        // 5 to 12 are retired numbers, never issued again.
        for raw in (5..=12).chain([17, 1 << 32, u64::MAX]) {
            assert_eq!(UpcallControl::from_raw(raw), None, "{raw:#x}");
        }
    }

    #[test]
    fn timers_have_a_fixed_bound() {
        assert_eq!(MAX_TIMERS, 192);
        assert_eq!(MAX_SYSTEM_TIMERS, 8192);
        assert_eq!(MAX_SYSTEM_TIMERS.next_power_of_two().trailing_zeros(), 13);
    }

    #[test]
    fn mappings_have_a_fixed_bound_and_three_accesses() {
        assert_eq!(MAX_MAPPINGS, 128);
        let accesses = [
            (Access::None, 0, Rights::NONE),
            (Access::Read, 1, Rights::MAP_READ),
            (Access::ReadWrite, 3, Rights::MAP_READ | Rights::MAP_WRITE),
            (Access::ReadExec, 5, Rights::MAP_READ | Rights::MAP_EXEC),
        ];
        for (access, raw, rights) in accesses {
            assert_eq!((access.raw(), access.rights()), (raw, rights));
            assert_eq!(Access::from_raw(raw), Some(access));
        }
        for raw in [2, 4, 6, 7, 8, 1 << 32 | 1, u64::MAX] {
            assert_eq!(Access::from_raw(raw), None, "{raw:#x}");
        }
    }

    #[test]
    fn notification_travels_in_eleven_words() {
        let n = Notification {
            source: Source::Session,
            label: 0x1ABE1,
            bits: 1 << 63 | 5,
            count: u32::MAX,
            level: 31,
        };
        let words = [
            2 << 24 | 31 << 32,
            1 << 63 | 5,
            0xFFFF_FFFF,
            0,
            0,
            0,
            0,
            0,
            0,
            0x1ABE1,
            0,
        ];
        assert_eq!(n.to_words(), words);
        assert_eq!(Notification::from_words(words), n);
        let mut w = [u64::MAX; 11];
        n.write_words(&mut w);
        assert_eq!(w, words);
        let none = Notification { level: 0, ..n };
        assert_eq!(none.to_words()[0], 2 << 24);
    }

    #[test]
    fn a_level_rides_above_the_other_fields() {
        let words = [5 << 24 | 63 << 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let n = Notification::from_words(words);
        assert_eq!((n.source, n.level), (Source::Interrupt, 63));
        let words = [1024 | 4 << 12 | 63 << 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let m = Message::from_words(words);
        assert_eq!((m.len, m.handles, m.level), (1024, 4, 63));
    }

    #[test]
    fn message_travels_in_eleven_words() {
        let m = Message {
            len: 1024,
            handles: 4,
            words: core::array::from_fn(|i| i as u64 + 1),
            label: 0x1ABE1,
            token: 7 << 16 | 3,
            level: 28,
        };
        let words = [
            1024 | 4 << 12 | 28 << 32,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            0x1ABE1,
            7 << 16 | 3,
        ];
        assert_eq!(m.to_words(), words);
        assert_eq!(Message::from_words(words), m);
        assert_eq!(m.description(), 1024 | 4 << 12);
        let mut w = [u64::MAX; 11];
        Notification::from_words(words).write_words(&mut w);
        assert_eq!(w, Notification::from_words(words).to_words());
    }

    #[test]
    fn process_state_travels_in_four_words() {
        assert_eq!(INFO_PROCESS_STATE, 1);
        let fault = ProcessState::Fault {
            esr: 0x9200_0004,
            far: 0x1000,
            elr: 0x40_0000,
        };
        let states = [
            (ProcessState::Alive, [0, 0, 0, 0]),
            (ProcessState::Exited { code: 7 }, [1, 7, 0, 0]),
            (ProcessState::Killed, [2, 0, 0, 0]),
            (fault, [3, 0x9200_0004, 0x1000, 0x40_0000]),
        ];
        for (state, words) in states {
            assert_eq!(state.to_words(), words);
            assert_eq!(ProcessState::from_words(words), state);
        }
    }

    #[test]
    fn process_memory_travels_in_three_words() {
        assert_eq!(INFO_PROCESS_MEMORY, 2);
        let memory = ProcessMemory {
            quota: 64 << 10,
            used: 1536,
            returned: (64 << 10) - 1536,
        };
        assert_eq!(memory.to_words(), [64 << 10, 1536, (64 << 10) - 1536]);
        assert_eq!(ProcessMemory::from_words(memory.to_words()), memory);
        let shares = ProcessShares {
            threads: Share {
                limit: 4,
                used: 2,
                returned: 1,
            },
            timers: Share {
                limit: 8,
                used: 3,
                returned: 0,
            },
            own: true,
        };
        assert_eq!(ProcessShares::from_words(shares.to_words()), shares);
    }

    #[test]
    fn process_handles_travel_in_three_words() {
        assert_eq!(INFO_PROCESS_HANDLES, 3);
        let handles = ProcessHandles {
            live: 5,
            retired: 1,
            limit: 16,
        };
        assert_eq!(handles.to_words(), [5, 1, 16]);
        assert_eq!(ProcessHandles::from_words(handles.to_words()), handles);
    }

    #[test]
    fn memory_info_travels_in_four_words() {
        assert_eq!((INFO_MEMORY, MAX_MEMORY), (5, 1 << 30));
        let info = MemoryInfo {
            size: 3 << 12,
            pages: 3,
            mappings: 1,
            refs: 4,
        };
        assert_eq!(info.to_words(), [3 << 12, 3, 1, 4]);
        assert_eq!(MemoryInfo::from_words(info.to_words()), info);
    }

    #[test]
    fn irq_info_round_trips() {
        assert_eq!((INFO_IRQ, TRIGGER_EDGE), (8, 1));
        let info = IrqInfo::line(48, true, false, 0);
        assert_eq!(info.to_words(), [48, 1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(IrqInfo::from_words(info.to_words()), info);
        let edge = IrqInfo::line(34, false, true, 2);
        assert_eq!(IrqInfo::from_words(edge.to_words()), edge);
        let lpi = IrqInfo {
            line: 8193,
            masked: false,
            edge: true,
            lpi: true,
            cpu: 1,
            lpi_number: 8193,
            msi_address: 0x0809_0040,
            msi_data: 3,
            gate_closes: 7,
        };
        assert_eq!(lpi.to_words(), [8193, 0, 1, 1, 1, 8193, 0x0809_0040, 3, 7]);
        assert_eq!(IrqInfo::from_words(lpi.to_words()), lpi);
        assert_eq!((INFO_MSI_DEVICE, MAX_MSI_EVENTS), (17, 64));
        assert_eq!((INFO_STAMPS, STAMPS_RECORD, STAMPS_BATCH), (18, 16, 60));
        assert_eq!(unpack_pc(pack_pc(7, 0x40_1234, 9, 3)), (7, 0x40_1234, 9, 3));
        assert_eq!(
            pack_pc(u64::MAX, u64::MAX, 0, 0),
            [(1 << 48) - 1, (1 << 48) - 1]
        );
        assert_eq!(STAMPS_PC & STAMPS_FREEZE, 0);
        let msi = MsiInfo {
            device_id: 8,
            events: 3,
            bound: 2,
        };
        assert_eq!(MsiInfo::from_words(msi.to_words()), msi);
        assert_eq!(
            ObjectKind::from_code(ObjectKind::MsiDevice.code()),
            ObjectKind::MsiDevice
        );
    }

    #[test]
    fn thread_info_round_trips() {
        assert_eq!(INFO_THREAD_STATE, 6);
        assert_eq!(INFO_CPU, 15);
        assert_eq!(INFO_PROCESS_SHARES, 16);
        let states = [
            ThreadState::Stopped,
            ThreadState::Ready,
            ThreadState::Running,
            ThreadState::Receiving,
            ThreadState::Sending,
            ThreadState::AwaitingReply,
            ThreadState::Ended,
            ThreadState::Parked,
        ];
        for (code, state) in states.into_iter().enumerate() {
            assert_eq!(state.code(), code as u64);
            assert_eq!(ThreadState::from_code(code as u64), state);
        }
        assert_eq!(ThreadState::from_code(8), ThreadState::Unknown(8));
        let info = ThreadInfo {
            state: ThreadState::Sending,
            base: 5,
            priority: 25,
            policy: Some(Policy::Fifo),
        };
        assert_eq!(info.to_words(), [4, 5, 25, 1]);
        assert_eq!(ThreadInfo::from_words(info.to_words()), info);
        let odd = ThreadInfo::from_words([9, 1, 1, 2]);
        assert_eq!((odd.state, odd.policy), (ThreadState::Unknown(9), None));
        assert_eq!(odd.to_words(), [9, 1, 1, u64::MAX]);
    }

    #[test]
    fn channel_info_round_trips() {
        assert_eq!(INFO_CHANNEL, 7);
        let info = ChannelInfo {
            queued: 3,
            receivers: 0,
            sources: 4,
            closed: true,
        };
        assert_eq!(info.to_words(), [3, 0, 4, 1]);
        assert_eq!(ChannelInfo::from_words(info.to_words()), info);
        let waited = ChannelInfo {
            queued: 0,
            receivers: 2,
            sources: 1,
            closed: false,
        };
        assert_eq!(ChannelInfo::from_words(waited.to_words()), waited);
    }

    #[test]
    fn kernel_stats_travel_in_nine_words() {
        assert_eq!(INFO_KERNEL_STATS, 4);
        let words = [1, 2, 3, 4, 5, 6, 7, 8, 9];
        let stats = KernelStats::from_words(words);
        assert_eq!(
            (stats.idle, stats.cleanup_queue, stats.pool_pages),
            (1, 4, 7)
        );
        assert_eq!(
            (stats.idle_latency, stats.irq_latency, stats.longest_portion),
            (2, 3, 5)
        );
        assert_eq!((stats.free_frames, stats.longest_firing), (6, 8));
        assert_eq!(stats.entry_to_poll, 9);
        assert_eq!(stats.to_words(), words);
    }

    #[test]
    fn log_layout_is_fixed() {
        assert_eq!(INFO_LOG, 9);
        assert_eq!(INFO_LABEL, 11);
        assert_eq!((LOG_RECORD, LOG_TEXT, LOG_BATCH), (80, 64, 12));
        assert_eq!((LOG_KIND_AT, LOG_LEN_AT, LOG_TEXT_AT), (8, 9, 16));
        assert_eq!((LOG_TEXT_KIND, LOG_KERNEL_KIND), (1, 2));
        assert_eq!(LOG_RECORD * LOG_BATCH, 960);
        let batch = LogBatch {
            count: 12,
            lost: 6,
            left: 40,
        };
        assert_eq!(batch.to_words(), [12, 6, 40]);
        assert_eq!(LogBatch::from_words(batch.to_words()), batch);
    }

    #[test]
    fn unknown_process_state_keeps_its_words() {
        for words in [[4, 5, 6, 7], [u64::MAX, 0, 0, 1]] {
            let state = ProcessState::from_words(words);
            assert_eq!(state, ProcessState::Unknown(words));
            assert_eq!(state.to_words(), words);
        }
    }

    #[test]
    fn policies_and_levels_are_fixed() {
        assert_eq!(Policy::RoundRobin as u8, 0);
        assert_eq!(Policy::Fifo as u8, 1);
        assert_eq!(Policy::from_raw(0), Some(Policy::RoundRobin));
        assert_eq!(Policy::from_raw(1), Some(Policy::Fifo));
        assert_eq!(Policy::from_raw(2), None);
        assert_eq!(Policy::from_raw(1 << 32), None);
        assert_eq!(PRIORITY_LEVELS, 64);
        assert_eq!(RR_QUANTUM_NS, 4_000_000);
    }

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(Error::BadHandle.code(), 1);
        assert_eq!(Error::InvalidArgs.code(), 4);
        assert_eq!(Error::WouldBlock.code(), 8);
        assert_eq!(Error::BadState.code(), 9);
    }

    #[test]
    fn error_codes_come_back_from_x0() {
        assert_eq!(Error::from_code(0), None);
        for (i, e) in Error::KNOWN.iter().enumerate() {
            let code = i as u64 + 1;
            assert_eq!(e.code(), code);
            assert_eq!(Error::from_code(code), Some(*e));
        }
        assert_eq!(Error::from_code(4), Some(Error::InvalidArgs));
    }

    #[test]
    fn unknown_error_codes_come_back_as_they_are() {
        for code in [11, 1 << 32, u64::MAX] {
            assert_eq!(Error::from_code(code), Some(Error::Unknown(code)));
            assert_eq!(Error::Unknown(code).code(), code);
        }
    }

    #[test]
    fn kept_handles_follow_the_codes_of_6_1() {
        let kept = [
            Error::BadHandle,
            Error::WrongType,
            Error::AccessDenied,
            Error::InvalidArgs,
            Error::WouldBlock,
            Error::BadState,
        ];
        for e in Error::KNOWN {
            assert_eq!(e.keeps_handles(), kept.contains(&e), "{e:?}");
        }
        assert!(!Error::PeerClosed.keeps_handles());
        assert!(!Error::LimitReached.keeps_handles());
        assert!(!Error::NoMemory.keeps_handles());
        assert!(!Error::Unknown(11).keeps_handles());
    }

    #[test]
    fn the_end_codes_of_init_are_apart_from_the_codes_in_use() {
        assert_ne!(INIT_END_OFF, INIT_END_RESET);
        for used in [0, 1, 2, PANIC_EXIT_CODE, u64::MAX] {
            assert_ne!(INIT_END_OFF, used);
            assert_ne!(INIT_END_RESET, used);
        }
    }

    #[test]
    fn a_panic_ends_a_program_with_its_own_code() {
        assert_eq!(PANIC_EXIT_CODE, 101);
    }
}
