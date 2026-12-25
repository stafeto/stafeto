// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What a host debugger needs to know of a stafeto process, for
//! `cargo xtask core` and whatever else puts a debugger on one: the layout
//! of a thread and of the auxiliary vector as a core has them
//! (lib/elfcore), the file of the program by its entry point and the
//! identity of its code, and where the shared C library lies.

use elfcore::{CodeId, Thread, text};
use std::path::{Path, PathBuf};

/// The shared C library the programs of a build are linked against.
pub const LIBRARY: &str = "target/libc-so/libc.so";

/// What a core says about its process.
#[derive(Default)]
pub struct Process {
    pub name: String,
    pub entry: u64,
    /// Where the shared library lies; 0 for a static program.
    pub base: u64,
    pub threads: Vec<Thread>,
    pub program_code: Option<CodeId>,
    pub library_code: Option<CodeId>,
}

fn bytes<const N: usize>(from: &[u8], at: usize) -> Option<[u8; N]> {
    from.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn u64_at(from: &[u8], at: usize) -> Option<u64> {
    bytes(from, at).map(u64::from_le_bytes)
}

fn u32_at(from: &[u8], at: usize) -> Option<u32> {
    bytes(from, at).map(u32::from_le_bytes)
}

fn u16_at(from: &[u8], at: usize) -> Option<u16> {
    bytes(from, at).map(u16::from_le_bytes)
}

/// The thread of an NT_PRSTATUS note (`struct elf_prstatus` of AArch64);
/// its other registers come from the notes that follow it.
pub fn thread(status: &[u8]) -> Option<Thread> {
    let mut t = Thread::new(u32_at(status, 32)?);
    for (i, x) in t.x.iter_mut().enumerate() {
        *x = u64_at(status, 112 + 8 * i)?;
    }
    t.sp = u64_at(status, 360)?;
    t.pc = u64_at(status, 368)?;
    t.pstate = u64_at(status, 376)?;
    Some(t)
}

/// The process of a core; None for a file that is no ELF core.
pub fn read(core: &[u8]) -> Option<Process> {
    if core.get(..4)? != b"\x7fELF" || u16_at(core, 16)? != 4 {
        return None;
    }
    let phoff = u64_at(core, 32)? as usize;
    let count = u16_at(core, 56)? as usize;
    let mut out = Process::default();
    for i in 0..count {
        let header = core.get(phoff + 56 * i..)?;
        if u32_at(header, 0)? != 4 {
            continue;
        }
        let (mut at, size) = (u64_at(header, 8)? as usize, u64_at(header, 32)? as usize);
        let end = at.saturating_add(size).min(core.len());
        while at + 12 <= end {
            let (name, desc) = (u32_at(core, at)? as usize, u32_at(core, at + 4)? as usize);
            let kind = u32_at(core, at + 8)?;
            let body = at + 12 + name.next_multiple_of(4);
            let body_bytes = core.get(body..body + desc)?;
            let owner = core.get(at + 12..at + 12 + name.saturating_sub(1))?;
            note(&mut out, owner, kind, body_bytes)?;
            at = body + desc.next_multiple_of(4);
        }
    }
    Some(out)
}

fn note(out: &mut Process, owner: &[u8], kind: u32, body: &[u8]) -> Option<()> {
    if owner == elfcore::NOTE_OWNER {
        let code = CodeId {
            crc: u32_at(body, 0)?,
            len: u64_at(body, 8)?,
        };
        match kind {
            elfcore::NT_PROGRAM_CODE => out.program_code = Some(code),
            elfcore::NT_LIBRARY_CODE => out.library_code = Some(code),
            _ => {}
        }
        return Some(());
    }
    match kind {
        1 => out.threads.push(thread(body)?),
        2 => {
            let t = out.threads.last_mut()?;
            for (i, v) in t.vectors.iter_mut().enumerate() {
                *v = u128::from_le_bytes(bytes(body, 16 * i)?);
            }
            t.fpsr = u32_at(body, 512)?;
            t.fpcr = u32_at(body, 516)?;
        }
        0x401 => out.threads.last_mut()?.tls = u64_at(body, 0)?,
        3 => {
            let field = body.get(40..56)?;
            let len = field.iter().position(|&b| b == 0).unwrap_or(16);
            out.name = String::from_utf8_lossy(&field[..len]).into_owned();
        }
        6 => {
            for pair in body.as_chunks::<16>().0 {
                match u64_at(pair, 0)? {
                    7 => out.base = u64_at(pair, 8)?,
                    9 => out.entry = u64_at(pair, 8)?,
                    _ => {}
                }
            }
        }
        _ => {}
    }
    Some(())
}

/// A program header of an ELF file.
struct Segment {
    kind: u32,
    flags: u32,
    offset: u64,
    address: u64,
    /// The size in the file.
    size: u64,
}

fn segments(elf: &[u8]) -> Option<Vec<Segment>> {
    if elf.get(..4)? != b"\x7fELF" {
        return None;
    }
    let phoff = u64_at(elf, 32)? as usize;
    (0..u16_at(elf, 56)? as usize)
        .map(|i| {
            let at = phoff + 56 * i;
            Some(Segment {
                kind: u32_at(elf, at)?,
                flags: u32_at(elf, at + 4)?,
                offset: u64_at(elf, at + 8)?,
                address: u64_at(elf, at + 16)?,
                size: u64_at(elf, at + 32)?,
            })
        })
        .collect()
}

/// The identity of the code of an ELF file, as the process computes it of
/// its own memory: its first executable PT_LOAD.
pub fn code_of(elf: &[u8]) -> Option<CodeId> {
    let Segment {
        offset, size: len, ..
    } = segments(elf)?
        .into_iter()
        .find(|s| s.kind == 1 && s.flags & elfcore::EXEC != 0)?;
    let code = elf.get(offset as usize..offset.checked_add(len)? as usize)?;
    Some(CodeId {
        crc: text::crc32(0, code),
        len,
    })
}

/// The address an ELF file gives its first PT_LOAD, which holds its header:
/// what a debugger takes from the address the header has in memory.
pub fn first_address(elf: &[u8]) -> Option<u64> {
    segments(elf)?
        .into_iter()
        .find(|s| s.kind == 1)
        .map(|s| s.address)
}

/// The entry point of an ELF executable.
fn entry_of(path: &Path) -> Option<u64> {
    use std::io::Read;
    let mut header = [0; 32];
    std::fs::File::open(path)
        .ok()?
        .read_exact(&mut header)
        .ok()?;
    (header[..4] == *b"\x7fELF" && u16_at(&header, 16) == Some(2)).then(|| u64_at(&header, 24))?
}

/// The directories of a checkout that hold programs.
pub fn program_directories(root: &Path) -> Vec<PathBuf> {
    let bare = root.join("target/aarch64-unknown-none");
    let mut found: Vec<PathBuf> = std::fs::read_dir(bare)
        .into_iter()
        .flatten()
        .flatten()
        .map(|profile| profile.path())
        .collect();
    found.push(root.join("target/libc-so/programs"));
    found.push(root.join("target/libc-so/probes"));
    found
}

/// The files that may be the program of a core: those with its entry point.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// Those whose code is that of the process.
    pub same: Vec<PathBuf>,
    /// Those of another build.
    pub other: Vec<PathBuf>,
}

/// Whether the code of `path` is that of the process; true for a core that
/// names none.
pub fn same_code(path: &Path, code: Option<CodeId>) -> bool {
    code.is_none() || std::fs::read(path).is_ok_and(|elf| code_of(&elf) == code)
}

/// The programs in `directories` with the entry point of the process; of
/// each list those with its name alone when some have it.
pub fn find(directories: &[PathBuf], process: &Process) -> Found {
    let mut found = Found::default();
    for directory in directories {
        for file in std::fs::read_dir(directory).into_iter().flatten().flatten() {
            let path = file.path();
            if path.is_file() && entry_of(&path) == Some(process.entry) {
                if same_code(&path, process.program_code) {
                    found.same.push(path);
                } else {
                    found.other.push(path);
                }
            }
        }
    }
    let named = |p: &PathBuf| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(&process.name) && !process.name.is_empty())
    };
    for list in [&mut found.same, &mut found.other] {
        if list.iter().any(named) {
            list.retain(named);
        }
        list.sort();
    }
    found
}
