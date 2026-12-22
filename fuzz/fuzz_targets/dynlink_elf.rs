// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The dynamic-linking reader of the loader (`dynlink`): `module`, `relocate` and `lookup` over
//! two ELF files, the shared library and a program, as the loader maps them. The input is a header
//! (the bias of each module, the length of the first file) and the two files. The memory is the
//! mapped segments of the files, a page at a time, as the process has it: a read or a write outside
//! them is a fault.
//!
//! No panic. Every write is one whole aligned word inside a read-write segment of a module, no
//! read leaves the mapped pages, and the work is bounded: the reads of one run stay under a limit
//! that follows from the limits of the crate. After a relocation that succeeded every name of the
//! library is looked up and the same call twice gives the same answer.

#![no_main]

use dynlink::{Access, Fault, Memory, Module, Role, Segment, lookup, module, relocate};
use libfuzzer_sys::fuzz_target;
use std::cell::Cell;
use std::collections::BTreeMap;

const PAGE: u64 = 4096;
/// Reads of one run, at most: the records and lookups the crate bounds, with room.
const READS_MAX: u64 = 40_000_000;

struct Loaded<'a> {
    file: &'a [u8],
    headers: &'a [u8],
    bias: u64,
    /// (vaddr, filesz, offset, memsz, writable)
    loads: Vec<(u64, u64, u64, u64, bool)>,
}

fn load(file: &[u8], bias: u64) -> Option<Loaded<'_>> {
    let u64_at = |at: usize| Some(u64::from_le_bytes(file.get(at..at + 8)?.try_into().ok()?));
    let u16_at = |at: usize| Some(u16::from_le_bytes(file.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(file.get(at..at + 4)?.try_into().ok()?));
    if file.get(..4)? != b"\x7fELF" || u16_at(54)? != 56 {
        return None;
    }
    let (phoff, phnum) = (u64_at(32)? as usize, usize::from(u16_at(56)?));
    let headers = file.get(phoff..phoff.checked_add(phnum * 56)?)?;
    let mut loads = Vec::new();
    for h in 0..phnum {
        let at = phoff + h * 56;
        if u32_at(at)? == 1 {
            let (offset, vaddr, filesz, memsz) = (
                u64_at(at + 8)?,
                u64_at(at + 16)?,
                u64_at(at + 32)?,
                u64_at(at + 40)?,
            );
            if offset.checked_add(filesz)? > file.len() as u64 || filesz > memsz {
                return None;
            }
            loads.push((vaddr, filesz, offset, memsz, u32_at(at + 4)? & 2 != 0));
        }
    }
    Some(Loaded {
        file,
        headers,
        bias,
        loads,
    })
}

struct Space<'a> {
    parts: [&'a Loaded<'a>; 2],
    written: BTreeMap<u64, u8>,
    reads: Cell<u64>,
    /// The read-write segments, absolute: (start, end).
    writable: Vec<(u64, u64)>,
}

impl Space<'_> {
    /// The byte at `address` if a page of a segment maps it.
    fn byte(&self, address: u64) -> Option<u8> {
        if let Some(&b) = self.written.get(&address) {
            return Some(b);
        }
        for m in self.parts {
            for &(vaddr, filesz, offset, memsz, _) in &m.loads {
                let start = vaddr.checked_add(m.bias)?;
                let end = start.checked_add(memsz.checked_next_multiple_of(PAGE)?)?;
                if (start..end).contains(&address) {
                    let at = address - start;
                    return Some(if at < filesz {
                        m.file[(offset + at) as usize]
                    } else {
                        0
                    });
                }
            }
        }
        None
    }
}

impl Memory for Space<'_> {
    fn read(&self, address: u64, out: &mut [u8]) -> Result<(), Fault> {
        self.reads.set(self.reads.get() + 1);
        assert!(self.reads.get() < READS_MAX, "the work is not bounded");
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self
                .byte(address.checked_add(i as u64).ok_or(Fault)?)
                .ok_or(Fault)?;
        }
        Ok(())
    }

    fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), Fault> {
        assert_eq!(bytes.len(), 8, "a whole word");
        assert_eq!(address % 8, 0, "an aligned word");
        let end = address.checked_add(8).expect("no wrap");
        assert!(
            self.writable.iter().any(|&(s, e)| s <= address && end <= e),
            "a write outside the read-write segments: {address:#x}"
        );
        for (i, &b) in bytes.iter().enumerate() {
            self.written.insert(address + i as u64, b);
        }
        Ok(())
    }
}

fn writable(m: &Module) -> impl Iterator<Item = (u64, u64)> + '_ {
    m.segments
        .iter()
        .filter(|s: &&Segment| s.access == Access::ReadWrite)
        .map(|s| (s.vaddr + m.bias, s.vaddr + m.bias + s.memsz))
}

fuzz_target!(|data: &[u8]| {
    // Bias of the library and of the program in pages (the high bits move them far), the length of
    // the first file.
    if data.len() < 12 {
        return;
    }
    let word = |i: usize| u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
    let shift = |w: u32| (u64::from(w & 0xffff) << 12) << (w >> 28 & 0x1f);
    let (lib_bias, prog_bias) = (shift(word(0)), shift(word(4)));
    let split = (word(8) as usize).min(data.len() - 12);
    let (lib_file, prog_file) = data[12..].split_at(split);
    let (Some(lib), Some(prog)) = (load(lib_file, lib_bias), load(prog_file, prog_bias)) else {
        return;
    };
    let mut space = Space {
        parts: [&lib, &prog],
        written: BTreeMap::new(),
        reads: Cell::new(0),
        writable: Vec::new(),
    };
    let library = module(Role::Library, lib.headers, lib.bias, &space);
    let program = module(Role::Program, prog.headers, prog.bias, &space);
    if let Ok(m) = &library {
        let _ = m.init_arrays();
    }
    if let Ok(m) = &program {
        let _ = m.init_arrays();
        for name in [&b"main"[..], b"printf", b"", b"a"] {
            let _ = lookup(m, &space, name);
        }
    }
    let (Ok(library), Ok(program)) = (library, program) else {
        return;
    };
    space.writable = writable(&library).chain(writable(&program)).collect();
    let names: [&[u8]; 5] = [
        b"printf",
        b"malloc",
        b"environ",
        b"x",
        &prog_file[..8.min(prog_file.len())],
    ];
    let counts = relocate(&library, &program, &mut space);
    if let Ok(counts) = counts {
        assert!(counts.library.total() + counts.program.total() <= 2 * dynlink::RELOCS_MAX * 2);
        assert!(counts.lookups <= dynlink::LOOKUPS_MAX);
    }
    // A library answers every lookup, after a relocation or a refusal, and the same question
    // gives the same answer.
    for name in names {
        assert_eq!(
            lookup(&library, &space, name),
            lookup(&library, &space, name)
        );
    }
});
