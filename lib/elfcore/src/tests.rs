// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use super::*;

struct Vector(Vec<u8>, usize);

impl Sink for Vector {
    fn write(&mut self, bytes: &[u8]) -> Result<(), Stopped> {
        let n = bytes.len().min(self.1 - self.0.len());
        self.0.extend_from_slice(&bytes[..n]);
        if n < bytes.len() {
            Err(Stopped)
        } else {
            Ok(())
        }
    }
}

/// Two threads; a stack of two pages (the second one zero) and a heap of
/// three (the middle one without a frame).
struct Fake;

impl Target for Fake {
    fn threads(&self) -> usize {
        2
    }
    fn thread(&self, index: usize) -> Thread {
        let mut t = Thread::new(10 + index as u32);
        t.x[0] = 0x100 + index as u64;
        t.x[30] = 0x400 + index as u64;
        t.sp = 0x7000_0000 + index as u64;
        t.pc = 0x40_0000 + index as u64;
        t.tls = 0x99;
        t.vectors[31] = u128::MAX - index as u128;
        t.fpcr = 5;
        t
    }
    fn regions(&self, each: &mut dyn FnMut(Region)) {
        each(Region {
            address: 0x7000_0000,
            pages: 2,
            flags: READ | WRITE,
        });
        each(Region {
            address: 0x2000_0000,
            pages: 3,
            flags: READ,
        });
    }
    fn page(&self, address: u64, page: &mut [u8; PAGE]) -> bool {
        assert_ne!(address, 0x2000_1000 + 1);
        page.fill(match address {
            0x7000_0000 => 0xaa,
            0x2000_0000 => 0x11,
            0x2000_2000 => 0x22,
            _ => 0,
        });
        address != 0x2000_1000
    }
}

const INFO: Info = Info {
    pid: 7,
    ppid: 1,
    uid: 0,
    gid: 0,
    signal: 11,
    code: 1,
    address: 0xdead,
    name: b"a-program",
    entry: 0x40_0100,
    phdr: 0x40_0040,
    base: 0,
    program_code: None,
    library_code: None,
};

fn build(limit: usize) -> (Vec<u8>, Result<(), Stopped>) {
    let mut runs = [Run::default(); 16];
    let mut page = [0; PAGE];
    let mut sink = Vector(Vec::new(), limit);
    let result = write(
        &INFO,
        &Fake,
        Room {
            runs: &mut runs,
            page: &mut page,
            limit: u64::MAX,
        },
        &mut sink,
    );
    (sink.0, result)
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// (type, flags, offset, address, filesz, memsz) of each program header.
fn headers(core: &[u8]) -> Vec<(u32, u32, u64, u64, u64, u64)> {
    (0..u16_at(core, 56) as usize)
        .map(|i| {
            let p = &core[u64_at(core, 32) as usize + 56 * i..];
            (
                u32_at(p, 0),
                u32_at(p, 4),
                u64_at(p, 8),
                u64_at(p, 16),
                u64_at(p, 32),
                u64_at(p, 40),
            )
        })
        .collect()
}

/// (name, type, description) of each note.
fn parsed_notes(core: &[u8]) -> Vec<(Vec<u8>, u32, Vec<u8>)> {
    let (_, _, offset, _, size, _) = headers(core)[0];
    let mut bytes = &core[offset as usize..(offset + size) as usize];
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let (name, desc) = (u32_at(bytes, 0) as usize, u32_at(bytes, 4) as usize);
        let kind = u32_at(bytes, 8);
        let at = 12 + name.next_multiple_of(4);
        out.push((
            bytes[12..12 + name - 1].to_vec(),
            kind,
            bytes[at..at + desc].to_vec(),
        ));
        bytes = &bytes[at + desc.next_multiple_of(4)..];
    }
    out
}

#[test]
fn the_header_is_an_aarch64_core() {
    let (core, result) = build(usize::MAX);
    assert_eq!(result, Ok(()));
    assert_eq!(&core[..4], b"\x7fELF");
    assert_eq!((u16_at(&core, 16), u16_at(&core, 18)), (4, 183));
}

#[test]
fn the_notes_give_each_thread_its_registers_the_first_one_first() {
    let (core, _) = build(usize::MAX);
    let notes = parsed_notes(&core);
    let kinds: Vec<u32> = notes.iter().map(|n| n.1).collect();
    assert_eq!(
        kinds,
        [
            NT_PRSTATUS,
            NT_PRPSINFO,
            NT_SIGINFO,
            NT_AUXV,
            NT_FPREGSET,
            NT_ARM_TLS,
            NT_PRSTATUS,
            NT_FPREGSET,
            NT_ARM_TLS
        ]
    );
    for (index, note) in [&notes[0], &notes[6]].into_iter().enumerate() {
        let (name, _, d) = note;
        assert_eq!(name, b"CORE");
        assert_eq!(d.len(), 392);
        assert_eq!(u16_at(d, 12), 11);
        assert_eq!(u32_at(d, 32), 10 + index as u32);
        assert_eq!(u64_at(d, 112), 0x100 + index as u64);
        assert_eq!(u64_at(d, 112 + 8 * 30), 0x400 + index as u64);
        assert_eq!(u64_at(d, 360), 0x7000_0000 + index as u64);
        assert_eq!(u64_at(d, 368), 0x40_0000 + index as u64);
    }
    assert_eq!(&notes[1].2[40..49], b"a-program");
    assert_eq!(u64_at(&notes[2].2, 16), 0xdead);
    assert_eq!(u64_at(&notes[3].2, 24), 0x40_0100);
    assert_eq!(notes[4].2.len(), 528);
    assert_eq!(u32_at(&notes[4].2, 516), 5);
    assert_eq!(&notes[5].0, b"LINUX");
    assert_eq!(u64_at(&notes[5].2, 0), 0x99);
}

#[test]
fn zero_pages_and_absent_pages_take_no_bytes_of_the_file() {
    let (core, _) = build(usize::MAX);
    let loads: Vec<_> = headers(&core).into_iter().filter(|h| h.0 == 1).collect();
    let shape: Vec<_> = loads.iter().map(|h| (h.1, h.3, h.4, h.5)).collect();
    assert_eq!(
        shape,
        [
            (6, 0x7000_0000, 4096, 4096),
            (6, 0x7000_1000, 0, 4096),
            (4, 0x2000_0000, 4096, 4096),
            (4, 0x2000_1000, 0, 4096),
            (4, 0x2000_2000, 4096, 4096),
        ]
    );
    for (load, byte) in [(&loads[0], 0xaa), (&loads[2], 0x11), (&loads[4], 0x22)] {
        assert_eq!(load.2 % 4096, 0);
        let data = &core[load.2 as usize..][..4096];
        assert!(data.iter().all(|&b| b == byte));
    }
    assert_eq!(core.len() as u64, loads[4].2 + 4096);
}

#[test]
fn a_cut_core_keeps_its_headers_its_registers_and_the_first_region() {
    let (whole, _) = build(usize::MAX);
    let stack_end = headers(&whole)[1].2 as usize + 4096;
    let (cut, result) = build(stack_end + 100);
    assert_eq!(result, Err(Stopped));
    assert_eq!(cut, whole[..stack_end + 100]);
}

#[test]
fn a_full_table_of_runs_leaves_the_later_memory_out() {
    let mut runs = [Run::default(); 2];
    let mut page = [0; PAGE];
    let mut sink = Vector(Vec::new(), usize::MAX);
    write(
        &INFO,
        &Fake,
        Room {
            runs: &mut runs,
            page: &mut page,
            limit: u64::MAX,
        },
        &mut sink,
    )
    .unwrap();
    assert_eq!(headers(&sink.0).len(), 3);
}

#[test]
fn the_lines_of_a_dump_give_the_bytes_back_among_other_lines() {
    use text::*;
    let bytes: Vec<u8> = (0..1000u32).map(|i| (i * 7 + i / 251) as u8).collect();
    let mut out = String::new();
    let mut batch = [0; 256];
    let mut lines = Lines::begin(42, &mut batch, |b| {
        out.push_str(std::str::from_utf8(b).unwrap());
        out.push_str("init: another line\n");
        Ok(())
    })
    .unwrap();
    for chunk in bytes.chunks(130) {
        lines.write(chunk).unwrap();
    }
    lines.end().unwrap();
    let (mut back, mut next, mut ended) = (Vec::new(), 0, false);
    for line in out.lines() {
        match parse(line) {
            Some((42, Parsed::Data { number, base64 })) => {
                assert_eq!(number, next);
                next += 1;
                let mut chunk = [0; LINE];
                let n = decode(base64, &mut chunk).unwrap();
                back.extend_from_slice(&chunk[..n]);
            }
            Some((42, Parsed::End { bytes: n, crc })) => {
                assert_eq!((n, crc), (1000, crc32(0, &bytes)));
                ended = true;
            }
            _ => {}
        }
    }
    assert!(ended);
    assert_eq!(back, bytes);
    assert_eq!(crc32(0, b"123456789"), 0xcbf4_3926);
    assert_eq!(parse("[1.0] core-dump 3 begin"), Some((3, Parsed::Begin)));
}

#[test]
fn the_memory_past_the_limit_is_not_read() {
    let mut runs = [Run::default(); 16];
    let mut page = [0; PAGE];
    let mut sink = Vector(Vec::new(), usize::MAX);
    write(
        &INFO,
        &Fake,
        Room {
            runs: &mut runs,
            page: &mut page,
            limit: PAGE as u64,
        },
        &mut sink,
    )
    .unwrap();
    // The first page of the stack fills the limit: one run and no more.
    assert_eq!(headers(&sink.0).len(), 2);
}

/// `Fake` out of time.
struct Late;

impl Target for Late {
    fn threads(&self) -> usize {
        Fake.threads()
    }
    fn thread(&self, index: usize) -> Thread {
        Fake.thread(index)
    }
    fn regions(&self, each: &mut dyn FnMut(Region)) {
        Fake.regions(each);
    }
    fn page(&self, _: u64, _: &mut [u8; PAGE]) -> bool {
        panic!("a page is read after the deadline")
    }
    fn late(&self) -> bool {
        true
    }
}

#[test]
fn a_dump_out_of_time_reads_no_memory() {
    let mut runs = [Run::default(); 16];
    let mut page = [0; PAGE];
    let mut sink = Vector(Vec::new(), usize::MAX);
    let room = Room {
        runs: &mut runs,
        page: &mut page,
        limit: u64::MAX,
    };
    write(&INFO, &Late, room, &mut sink).unwrap();
    assert_eq!(headers(&sink.0).len(), 1);
}

#[test]
fn the_notes_give_the_library_and_the_code_identities() {
    let info = Info {
        base: 0x400_0000,
        program_code: Some(CodeId { crc: 5, len: 6 }),
        library_code: Some(CodeId { crc: 7, len: 8 }),
        ..INFO
    };
    let mut runs = [Run::default(); 16];
    let mut page = [0; PAGE];
    let mut sink = Vector(Vec::new(), usize::MAX);
    let room = Room {
        runs: &mut runs,
        page: &mut page,
        limit: u64::MAX,
    };
    write(&info, &Fake, room, &mut sink).unwrap();
    let notes = parsed_notes(&sink.0);
    let auxv = &notes.iter().find(|n| n.1 == 6).unwrap().2;
    assert_eq!(u64_at(auxv, 32), 7);
    assert_eq!(u64_at(auxv, 40), 0x400_0000);
    let codes: Vec<_> = notes
        .iter()
        .filter(|n| n.0 == NOTE_OWNER)
        .map(|n| (n.1, u32_at(&n.2, 0), u64_at(&n.2, 8)))
        .collect();
    assert_eq!(codes, [(NT_PROGRAM_CODE, 5, 6), (NT_LIBRARY_CODE, 7, 8)]);
}

/// A debugger may read a note by its type whoever owns it: gdb takes the first
/// note of type 2 for the vector registers. No note of stafeto in a written
/// core has a type of Linux: those are the small numbers (the general and the
/// vector registers, the process, the auxiliary vector, the register sets of
/// each machine) and three words.
#[test]
fn no_note_of_stafeto_has_a_type_a_debugger_knows() {
    let info = Info {
        program_code: Some(CodeId { crc: 5, len: 6 }),
        library_code: Some(CodeId { crc: 7, len: 8 }),
        ..INFO
    };
    let mut runs = [Run::default(); 16];
    let mut page = [0; PAGE];
    let mut sink = Vector(Vec::new(), usize::MAX);
    let room = Room {
        runs: &mut runs,
        page: &mut page,
        limit: u64::MAX,
    };
    write(&info, &Fake, room, &mut sink).unwrap();
    let own: Vec<u32> = parsed_notes(&sink.0)
        .into_iter()
        .filter(|(owner, ..)| owner != b"CORE" && owner != b"LINUX")
        .map(|(_, kind, _)| kind)
        .collect();
    assert_eq!(own.len(), 2);
    // NT_FILE, NT_PRXFPREG, NT_SIGINFO.
    let words = [0x4649_4c45, 0x46e6_2b7f, NT_SIGINFO];
    for kind in own {
        assert!(
            kind >= 0x1000 && !words.contains(&kind),
            "note type {kind:#x}"
        );
    }
}
