// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Writes the ELF core file of an AArch64 process (docs/crash-core.md): the
//! notes a debugger reads (the registers of every thread, the name and the
//! signal of the process, the auxiliary vector) and a PT_LOAD segment for
//! each run of its memory. A run of zero pages, or of pages with no frame,
//! takes a program header and no bytes of the file.
//!
//! The writer keeps no state of its own and allocates nothing: the caller
//! gives the table of runs and one page, and the bytes go out in order
//! through a `Sink`, so that a file cut short at a limit keeps its headers,
//! its registers and the memory the caller named first.

#![cfg_attr(not(test), no_std)]

pub mod text;

/// The page of the memory the writer walks.
pub const PAGE: usize = 4096;

/// The flags of a segment (PF_X, PF_W, PF_R).
pub const EXEC: u32 = 1;
pub const WRITE: u32 = 2;
pub const READ: u32 = 4;

/// The registers of a thread as the debugger shows them.
#[derive(Clone, Copy)]
pub struct Thread {
    pub tid: u32,
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
    pub tls: u64,
    pub vectors: [u128; 32],
    pub fpsr: u32,
    pub fpcr: u32,
}

impl Thread {
    pub const fn new(tid: u32) -> Thread {
        Thread {
            tid,
            x: [0; 31],
            sp: 0,
            pc: 0,
            pstate: 0,
            tls: 0,
            vectors: [0; 32],
            fpsr: 0,
            fpcr: 0,
        }
    }
}

/// What names the build of a program: the CRC-32 (`text::crc32`) and the
/// length of the bytes of its first executable segment, which a debugger
/// compares with the file it has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CodeId {
    pub crc: u32,
    pub len: u64,
}

/// The owner and the types of the notes of the code identities. The types are
/// none that Linux gives its notes: gdb reads a note by its type, whoever owns
/// it. The type is the version of a note: the layout of these two types never
/// changes, and a new layout takes a new type.
pub const NOTE_OWNER: &[u8] = b"STAFETO";
pub const NT_PROGRAM_CODE: u32 = if cfg!(feature = "break-core-note-type") {
    1
} else {
    0x5354_0001
};
pub const NT_LIBRARY_CODE: u32 = if cfg!(feature = "break-core-note-type") {
    2
} else {
    0x5354_0002
};

/// The process of the core.
#[derive(Clone, Copy)]
pub struct Info<'a> {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    /// The signal the process dies of, its code and the address of a fault.
    pub signal: i32,
    pub code: i32,
    pub address: u64,
    /// The name of the program, without a path.
    pub name: &'a [u8],
    /// AT_ENTRY, AT_PHDR and AT_BASE of the auxiliary vector; 0 when
    /// unknown (AT_BASE is where the shared C library lies).
    pub entry: u64,
    pub phdr: u64,
    pub base: u64,
    pub program_code: Option<CodeId>,
    pub library_code: Option<CodeId>,
}

/// A range of whole pages of the process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub address: u64,
    pub pages: usize,
    /// `READ`, `WRITE`, `EXEC`.
    pub flags: u32,
}

/// The threads and the memory of the process. The answers stay the same for
/// the whole of `write`.
pub trait Target {
    /// The threads, the one the signal stopped first.
    fn threads(&self) -> usize;
    fn thread(&self, index: usize) -> Thread;
    /// Each range of memory, the one the reader of the core needs most first
    /// (the stacks).
    fn regions(&self, each: &mut dyn FnMut(Region));
    /// The page at `address` into `page`; false for a page with no frame,
    /// which must not be touched.
    fn page(&self, address: u64, page: &mut [u8; PAGE]) -> bool;
    /// Whether the time for the core is over: the writer reads and writes
    /// no more.
    fn late(&self) -> bool {
        false
    }
}

/// The core file takes no more bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stopped;

/// Where the bytes of the core go, in order.
pub trait Sink {
    fn write(&mut self, bytes: &[u8]) -> Result<(), Stopped>;
}

/// A run of pages of one kind: one PT_LOAD segment.
#[derive(Clone, Copy, Debug, Default)]
pub struct Run {
    address: u64,
    pages: u64,
    flags: u32,
    data: bool,
}

/// The room `write` works in.
pub struct Room<'a> {
    /// One entry per segment; when they run out, the memory that is left is
    /// missing from the core.
    pub runs: &'a mut [Run],
    pub page: &'a mut [u8; PAGE],
    /// The bytes the sink takes: the memory past them is not read.
    pub limit: u64,
}

const EHDR: u64 = 64;
const PHDR: u64 = 56;
const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
/// e_phnum is 16 bits wide and 0xffff says that the count lies elsewhere.
const RUNS_MAX: usize = 0xfffe - 1;

const NT_PRSTATUS: u32 = 1;
const NT_FPREGSET: u32 = 2;
const NT_PRPSINFO: u32 = 3;
const NT_AUXV: u32 = 6;
const NT_SIGINFO: u32 = 0x5349_4749;
const NT_ARM_TLS: u32 = 0x401;

const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_BASE: u64 = 7;
const AT_ENTRY: u64 = 9;

/// The sizes of `struct elf_prstatus`, `elf_prpsinfo`, `user_fpsimd_state`
/// and `siginfo_t` of Linux on AArch64.
const PRSTATUS: usize = 392;
const PRPSINFO: usize = 136;
const FPSIMD: usize = 528;
const SIGINFO: usize = 128;

fn put<const N: usize>(at: &mut [u8], offset: usize, value: [u8; N]) {
    at[offset..offset + N].copy_from_slice(&value);
}

/// Counts the bytes, for the size of the notes before they are written.
struct Count(u64);

impl Sink for Count {
    fn write(&mut self, bytes: &[u8]) -> Result<(), Stopped> {
        self.0 += bytes.len() as u64;
        Ok(())
    }
}

/// One note: its header, its owner's name and its description, each padded
/// to four bytes.
fn note(sink: &mut dyn Sink, name: &[u8], kind: u32, body: &[u8]) -> Result<(), Stopped> {
    let mut head = [0u8; 12];
    put(&mut head, 0, (name.len() as u32 + 1).to_le_bytes());
    put(&mut head, 4, (body.len() as u32).to_le_bytes());
    put(&mut head, 8, kind.to_le_bytes());
    sink.write(&head)?;
    let mut owner = [0u8; 8];
    owner[..name.len()].copy_from_slice(name);
    sink.write(&owner[..(name.len() + 1).next_multiple_of(4)])?;
    sink.write(body)?;
    sink.write(&[0; 4][..body.len().next_multiple_of(4) - body.len()])
}

fn prstatus(sink: &mut dyn Sink, info: &Info, thread: &Thread) -> Result<(), Stopped> {
    let mut d = [0u8; PRSTATUS];
    put(&mut d, 0, info.signal.to_le_bytes());
    put(&mut d, 4, info.code.to_le_bytes());
    put(&mut d, 12, (info.signal as u16).to_le_bytes());
    put(&mut d, 32, thread.tid.to_le_bytes());
    put(&mut d, 36, info.ppid.to_le_bytes());
    for (i, x) in thread.x.iter().enumerate() {
        put(&mut d, 112 + 8 * i, x.to_le_bytes());
    }
    put(&mut d, 360, thread.sp.to_le_bytes());
    put(&mut d, 368, thread.pc.to_le_bytes());
    put(&mut d, 376, thread.pstate.to_le_bytes());
    put(&mut d, 384, 1i32.to_le_bytes());
    note(sink, b"CORE", NT_PRSTATUS, &d)
}

fn registers(sink: &mut dyn Sink, thread: &Thread) -> Result<(), Stopped> {
    let mut d = [0u8; FPSIMD];
    for (i, v) in thread.vectors.iter().enumerate() {
        put(&mut d, 16 * i, v.to_le_bytes());
    }
    put(&mut d, 512, thread.fpsr.to_le_bytes());
    put(&mut d, 516, thread.fpcr.to_le_bytes());
    note(sink, b"CORE", NT_FPREGSET, &d)?;
    note(sink, b"LINUX", NT_ARM_TLS, &thread.tls.to_le_bytes())
}

fn process(sink: &mut dyn Sink, info: &Info) -> Result<(), Stopped> {
    let mut d = [0u8; PRPSINFO];
    d[1] = b'R';
    put(&mut d, 16, info.uid.to_le_bytes());
    put(&mut d, 20, info.gid.to_le_bytes());
    put(&mut d, 24, info.pid.to_le_bytes());
    put(&mut d, 28, info.ppid.to_le_bytes());
    let name = &info.name[..info.name.len().min(15)];
    d[40..40 + name.len()].copy_from_slice(name);
    d[56..56 + name.len()].copy_from_slice(name);
    note(sink, b"CORE", NT_PRPSINFO, &d)?;
    let mut d = [0u8; SIGINFO];
    put(&mut d, 0, info.signal.to_le_bytes());
    put(&mut d, 8, info.code.to_le_bytes());
    put(&mut d, 16, info.address.to_le_bytes());
    note(sink, b"CORE", NT_SIGINFO, &d)?;
    let mut d = [0u8; 64];
    let pairs = [
        (AT_PHDR, info.phdr),
        (AT_ENTRY, info.entry),
        (AT_BASE, info.base),
        (AT_NULL, 0),
    ];
    for (i, (key, value)) in pairs.into_iter().enumerate() {
        put(&mut d, 16 * i, key.to_le_bytes());
        put(&mut d, 16 * i + 8, value.to_le_bytes());
    }
    note(sink, b"CORE", NT_AUXV, &d)?;
    for (kind, code) in [
        (NT_PROGRAM_CODE, info.program_code),
        (NT_LIBRARY_CODE, info.library_code),
    ] {
        if let Some(code) = code {
            let mut d = [0u8; 16];
            put(&mut d, 0, code.crc.to_le_bytes());
            put(&mut d, 8, code.len.to_le_bytes());
            note(sink, NOTE_OWNER, kind, &d)?;
        }
    }
    Ok(())
}

/// The notes in the order of a Linux core: the first thread, the process,
/// the other threads.
fn notes(sink: &mut dyn Sink, info: &Info, target: &impl Target) -> Result<(), Stopped> {
    for index in 0..target.threads() {
        let thread = target.thread(index);
        prstatus(sink, info, &thread)?;
        if index == 0 {
            process(sink, info)?;
        }
        registers(sink, &thread)?;
    }
    Ok(())
}

/// Splits the memory into runs of pages with bytes and without; returns how
/// many runs there are.
fn scan(target: &impl Target, room: &mut Room) -> usize {
    let mut count = 0;
    let mut bytes = 0u64;
    let limit = room.limit;
    let max = room.runs.len().min(RUNS_MAX);
    let (runs, page) = (&mut *room.runs, &mut *room.page);
    target.regions(&mut |region| {
        for i in 0..region.pages {
            if bytes >= limit || target.late() {
                return;
            }
            let address = region.address + (i * PAGE) as u64;
            let data = target.page(address, page) && page.iter().any(|&byte| byte != 0);
            bytes += if data { PAGE as u64 } else { 0 };
            if count > 0 {
                let last: &mut Run = &mut runs[count - 1];
                if last.address + last.pages * PAGE as u64 == address
                    && last.flags == region.flags
                    && last.data == data
                {
                    last.pages += 1;
                    continue;
                }
            }
            if count == max {
                return;
            }
            runs[count] = Run {
                address,
                pages: 1,
                flags: region.flags,
                data,
            };
            count += 1;
        }
    });
    count
}

fn header(
    sink: &mut dyn Sink,
    kind: u32,
    flags: u32,
    offset: u64,
    address: u64,
    filesz: u64,
    memsz: u64,
) -> Result<(), Stopped> {
    let mut d = [0u8; PHDR as usize];
    put(&mut d, 0, kind.to_le_bytes());
    put(&mut d, 4, flags.to_le_bytes());
    put(&mut d, 8, offset.to_le_bytes());
    put(&mut d, 16, address.to_le_bytes());
    put(&mut d, 32, filesz.to_le_bytes());
    put(&mut d, 40, memsz.to_le_bytes());
    let align: u64 = if kind == PT_LOAD { PAGE as u64 } else { 4 };
    put(&mut d, 48, align.to_le_bytes());
    sink.write(&d)
}

/// Writes the core of `target` to `sink`. `Stopped` when the sink took no
/// more: what it took is the front of the file.
pub fn write(
    info: &Info,
    target: &impl Target,
    mut room: Room,
    sink: &mut impl Sink,
) -> Result<(), Stopped> {
    let count = scan(target, &mut room);
    let mut size = Count(0);
    notes(&mut size, info, target)?;

    let mut ehdr = [0u8; EHDR as usize];
    ehdr[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put(&mut ehdr, 16, 4u16.to_le_bytes()); // ET_CORE
    put(&mut ehdr, 18, 183u16.to_le_bytes()); // EM_AARCH64
    put(&mut ehdr, 20, 1u32.to_le_bytes());
    put(&mut ehdr, 32, EHDR.to_le_bytes());
    put(&mut ehdr, 52, (EHDR as u16).to_le_bytes());
    put(&mut ehdr, 54, (PHDR as u16).to_le_bytes());
    put(&mut ehdr, 56, (count as u16 + 1).to_le_bytes());
    sink.write(&ehdr)?;

    let notes_at = EHDR + PHDR * (count as u64 + 1);
    header(sink, PT_NOTE, 0, notes_at, 0, size.0, 0)?;
    let data_at = (notes_at + size.0).next_multiple_of(PAGE as u64);
    let mut offset = data_at;
    for run in &room.runs[..count] {
        let len = run.pages * PAGE as u64;
        let filesz = if run.data { len } else { 0 };
        header(sink, PT_LOAD, run.flags, offset, run.address, filesz, len)?;
        offset += filesz;
    }
    notes(sink, info, target)?;

    let mut pad = data_at - (notes_at + size.0);
    room.page.fill(0);
    while pad > 0 {
        let n = pad.min(PAGE as u64) as usize;
        sink.write(&room.page[..n])?;
        pad -= n as u64;
    }
    for run in room.runs[..count].iter().filter(|run| run.data) {
        for i in 0..run.pages {
            if target.late() {
                return Err(Stopped);
            }
            if !target.page(run.address + i * PAGE as u64, room.page) {
                room.page.fill(0);
            }
            sink.write(room.page)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
