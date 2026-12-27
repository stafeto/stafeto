// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The seeds of the targets of the package and boot formats (`pkg_*`, `dynlink_elf`, `fdt_tree`).
//! The packages in `seeds/pkg_package/` are three real files of `target/pkg` (a build of the
//! system), copied as they are. The rest is made here from files of the tree: the revocation list,
//! its block, the official root and the release certificates of `keys/`, the device trees of
//! `kboot/tests/fixtures` and of the QEMU firmware fixture (the seed and the serial number of a
//! machine are zeroed), the packages above, and, when `STAFETO_LIBC_SO` names the directory
//! `target/libc-so` of a build, the real `libc.so` and a program linked against it, cut to what
//! the reader looks at.

use pkgfmt::index::{Entry, Header, write};
use pkgfmt::{Package, keyfile, sha};
use std::fs;
use std::path::Path;

fn put(root: &Path, target: &str, name: &str, bytes: &[u8]) {
    let dir = root.join(target);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(name), bytes).unwrap();
}

/// A device tree with the values of the properties named in `scrub` set to zero.
fn scrubbed(dtb: &[u8], scrub: &[&str]) -> Vec<u8> {
    let be = |at: usize| u32::from_be_bytes(dtb[at..at + 4].try_into().unwrap()) as usize;
    let (off_struct, off_strings) = (be(8), be(12));
    let mut out = dtb.to_vec();
    let mut at = off_struct;
    loop {
        match be(at) {
            1 => {
                let name = &dtb[at + 4..];
                let len = name.iter().position(|&b| b == 0).unwrap();
                at = (at + 4 + len + 1).next_multiple_of(4);
            }
            3 => {
                let (len, nameoff) = (be(at + 4), be(at + 8));
                let tail = &dtb[off_strings + nameoff..];
                let name = &tail[..tail.iter().position(|&b| b == 0).unwrap()];
                if scrub.iter().any(|s| s.as_bytes() == name) {
                    out[at + 12..at + 12 + len].fill(0);
                }
                at = (at + 12 + len).next_multiple_of(4);
            }
            9 => break,
            _ => at += 4,
        }
    }
    out
}

/// The loadable segments cut to their first `keep` bytes that hold the tables the reader reads:
/// a real file with the same headers, the same dynamic section and the same tables, and a
/// smaller body.
fn slim(file: &[u8]) -> Vec<u8> {
    let u64_at = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
    let u32_at = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let (phoff, phnum) = (
        u64_at(file, 32) as usize,
        u16::from_le_bytes(file[56..58].try_into().unwrap()) as usize,
    );
    // The virtual addresses the tables lie at, from the dynamic section.
    let mut dynamic = (0, 0);
    let mut loads = Vec::new();
    for i in 0..phnum {
        let h = &file[phoff + 56 * i..phoff + 56 * (i + 1)];
        match u32_at(h, 0) {
            1 => loads.push((u64_at(h, 8), u64_at(h, 16), u64_at(h, 32), u64_at(h, 40))),
            2 => dynamic = (u64_at(h, 8) as usize, u64_at(h, 32) as usize),
            _ => {}
        }
    }
    let mut want_end = vec![0u64; loads.len()];
    let mut mark = |vaddr: u64, len: u64| {
        for (i, &(_, v, filesz, _)) in loads.iter().enumerate() {
            if v <= vaddr && vaddr < v + filesz {
                want_end[i] = want_end[i].max((vaddr + len).min(v + filesz) - v);
            }
        }
    };
    let (mut strtab, mut strsz, mut hash, mut symtab) = (0, 0, 0, 0);
    let mut tables = [(0u64, 0u64); 3];
    for rec in file[dynamic.0..dynamic.0 + dynamic.1].chunks_exact(16) {
        let (tag, value) = (u64_at(rec, 0) as i64, u64_at(rec, 8));
        match tag {
            5 => strtab = value,
            10 => strsz = value,
            0x6fff_fef5 => hash = value,
            6 => symtab = value,
            7 => tables[0].0 = value,
            8 => tables[0].1 = value,
            23 => tables[1].0 = value,
            2 => tables[1].1 = value,
            36 => tables[2].0 = value,
            35 => tables[2].1 = value,
            _ => {}
        }
    }
    mark(strtab, strsz);
    // The symbols lie between the hash table and the strings.
    mark(symtab, strtab.saturating_sub(symtab));
    mark(hash, symtab.saturating_sub(hash));
    for (at, len) in tables {
        mark(at, len);
    }
    mark(loads[0].1, 0x1000);
    // The read-write segment keeps all it has; the others the part up to the last table.
    let mut out = file[..phoff + 56 * phnum].to_vec();
    out.resize(out.len().next_multiple_of(4096), 0);
    let mut headers = file[phoff..phoff + 56 * phnum].to_vec();
    let mut load = 0;
    for i in 0..phnum {
        let h = &mut headers[56 * i..56 * (i + 1)];
        if u32_at(h, 0) == 1 {
            let (offset, vaddr, filesz) = (u64_at(h, 8), u64_at(h, 16), u64_at(h, 32));
            let writable = u32_at(h, 4) & 2 != 0;
            let keep = if writable {
                filesz
            } else {
                want_end[load].min(filesz)
            };
            // Keep the offset congruent to the address modulo the page.
            let at = (out.len() as u64).next_multiple_of(4096) + vaddr % 4096;
            out.resize(at as usize, 0);
            out.extend_from_slice(&file[offset as usize..(offset + keep) as usize]);
            h[8..16].copy_from_slice(&at.to_le_bytes());
            h[32..40].copy_from_slice(&keep.to_le_bytes());
            load += 1;
        }
    }
    // The headers of the dynamic and TLS entries point at the old file offsets, which the reader
    // never uses (it takes the dynamic section from memory, by address).
    out[phoff..phoff + 56 * phnum].copy_from_slice(&headers);
    out
}

/// `seed` (a header, the library and a program as `dynlink_elf` reads them) with the first record
/// of the program's `DT_JMPREL` table moved to the first byte of its read-only segment: the
/// reader refuses it, and a reader that lets a relocation write there is caught at once.
fn place_in_read_only(seed: &[u8], lib_len: usize) -> Vec<u8> {
    let u64_at = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
    let u32_at = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let base = 12 + lib_len;
    let file = &seed[base..];
    let (phoff, phnum) = (
        u64_at(file, 32) as usize,
        u16::from_le_bytes(file[56..58].try_into().unwrap()) as usize,
    );
    let mut loads = Vec::new();
    let mut dynamic = (0u64, 0u64);
    for i in 0..phnum {
        let h = &file[phoff + 56 * i..phoff + 56 * (i + 1)];
        match u32_at(h, 0) {
            1 => loads.push((u64_at(h, 8), u64_at(h, 16), u64_at(h, 32))),
            2 => dynamic = (u64_at(h, 16), u64_at(h, 32)),
            _ => {}
        }
    }
    let offset_of = |vaddr: u64| {
        loads
            .iter()
            .find(|&&(_, v, size)| v <= vaddr && vaddr < v + size)
            .map(|&(off, v, _)| (off + vaddr - v) as usize)
            .unwrap()
    };
    let mut jmprel = 0;
    let at = offset_of(dynamic.0);
    for rec in file[at..at + dynamic.1 as usize].chunks_exact(16) {
        if u64_at(rec, 0) == 23 {
            jmprel = u64_at(rec, 8);
        }
    }
    let mut out = seed.to_vec();
    let place = offset_of(jmprel);
    out[base + place..base + place + 8].copy_from_slice(&loads[0].1.to_le_bytes());
    out
}

/// The base64 lines of a PEM text, without its armor.
fn body_of(pem: &str) -> String {
    pem.lines()
        .filter(|l| !l.starts_with("-----"))
        .map(|l| format!("{l}\n"))
        .collect()
}

pub fn write_all(root: &Path) {
    let tree = Path::new("..");
    let keys = tree.join("keys");
    let read = |p: &Path| fs::read(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));

    // The packages: the index of the three, of each, and the empty one.
    let packages = ["toybox-0.8.15-1", "ncompress-5.0-1", "nbase-10.1.0.29-1"];
    let files: Vec<Vec<u8>> = packages
        .iter()
        .map(|n| read(&root.join("pkg_package").join(format!("{n}.stpkg"))))
        .collect();
    let digests: Vec<String> = files
        .iter()
        .map(|f| {
            let mut hex = [0u8; 64];
            sha::hex(&sha::sha256(f), &mut hex).to_owned()
        })
        .collect();
    let names: Vec<String> = packages.iter().map(|n| format!("{n}.stpkg")).collect();
    let versions: Vec<String> = files
        .iter()
        .map(|f| {
            let p = Package::parse(f).unwrap();
            format!("{}-{}", p.meta.version, p.meta.release)
        })
        .collect();
    let entries: Vec<Entry<'_>> = files
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let p = Package::parse(f).unwrap();
            Entry {
                name: p.meta.name,
                version: &versions[i],
                provides: None,
                depends: (i == 2).then_some("toybox"),
                needs: (i == 1).then_some("display input"),
                license: p.meta.license,
                size: f.len() as u64,
                sha256: &digests[i],
                recipe: p.meta.recipe,
                file: &names[i],
                source: (i == 0).then_some("src/toybox-0.8.15-1-src.tar.xz"),
                summary: p.meta.summary,
            }
        })
        .collect();
    let header = Header {
        repository: "stafeto",
        series: Package::parse(&files[0]).unwrap().meta.series,
        arch: "aarch64",
        serial: 12,
        expires: 1_800_000_000,
    };
    put(
        root,
        "pkg_index",
        "three",
        write(&header, &entries).unwrap().as_bytes(),
    );
    put(
        root,
        "pkg_index",
        "one",
        write(&header, &entries[..1]).unwrap().as_bytes(),
    );
    put(
        root,
        "pkg_index",
        "empty",
        write(&header, &[]).unwrap().as_bytes(),
    );

    // The revocation lists: the real one, and one with entries.
    let real = read(&keys.join("revoked"));
    put(root, "pkg_revoked", "real", &real);
    let revoked = |n: &str, since| pkgfmt::Revocation {
        name: pkgfmt::Name::new(n).unwrap(),
        since,
    };
    let three = [
        revoked("stafeto-release-2026", 1_800_000_000),
        revoked("a-key", 0),
        revoked("z-key", 4_000_000_000),
    ];
    put(
        root,
        "pkg_revoked",
        "three",
        pkgfmt::revoked::write(7, &three).unwrap().as_bytes(),
    );

    // The edits of the signature checks: none, a byte in each place of the objects.
    for which in 0..5u8 {
        put(root, "pkg_verify", &format!("clean_{which}"), &[which]);
        for (k, at) in [0u16, 17, 100, 140, 300, 480, 3000, 20000]
            .into_iter()
            .enumerate()
        {
            let [lo, hi] = at.to_le_bytes();
            put(
                root,
                "pkg_verify",
                &format!("edit_{which}_{k}"),
                &[which, lo, hi, 1],
            );
        }
    }
    put(root, "pkg_verify", "blocks", &[5]);
    let mut block = vec![5];
    block.extend(read(&keys.join("revoked.sig")));
    put(root, "pkg_verify", "real_block", &block);

    // The small readers, one input for each.
    let with = |which: u8, bytes: &[u8]| [&[which][..], bytes].concat();
    put(
        root,
        "pkg_small",
        "public_key",
        &with(0, &read(&keys.join("stafeto-root-1.pub"))),
    );
    put(
        root,
        "pkg_small",
        "private_key",
        &with(1, body_of(&keyfile::private_pem(&[7; 32])).as_bytes()),
    );
    put(
        root,
        "pkg_small",
        "block",
        &with(2, &read(&keys.join("revoked.sig"))),
    );
    put(
        root,
        "pkg_small",
        "certificate",
        &with(3, &read(&keys.join("stafeto-release-2026.cert"))),
    );
    put(root, "pkg_small", "time", &with(4, b"2026-12-05T00:00:00Z"));
    put(
        root,
        "pkg_small",
        "time_february",
        &with(4, b"2026-02-28T23:59:59Z"),
    );
    put(
        root,
        "pkg_small",
        "time_leap",
        &with(4, b"2028-02-29T00:00:00Z"),
    );
    // Not a date: a reader that gives every month 31 days takes it.
    put(
        root,
        "pkg_small",
        "time_february_31",
        &with(4, b"2026-02-31T00:00:00Z"),
    );
    put(
        root,
        "pkg_small",
        "base64",
        &with(5, b"8dx4D8txlgoMV5y1CYcDJ6kg9fRqfKdrjHk/tJrNkEI="),
    );
    let p = Package::parse(&files[0]).unwrap();
    put(
        root,
        "pkg_small",
        "meta",
        &with(6, p.meta.to_text().unwrap().as_bytes()),
    );
    put(
        root,
        "pkg_small",
        "manifest",
        &with(7, p.image.file_at(2).unwrap().data),
    );

    // The device trees: the fixtures of the kernel's parser and the firmware tree of QEMU.
    let fixtures = tree.join("kboot/tests/fixtures");
    for entry in fs::read_dir(&fixtures).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "dtb") {
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            let blob = scrubbed(&read(&path), &["kaslr-seed", "rng-seed", "serial-number"]);
            put(root, "fdt_tree", &format!("{name}.dtb"), &blob);
        }
    }
    let qemu = read(&tree.join("boot/firmware-tree/tests/fixtures/qemu-efi/virt.dtb"));
    put(
        root,
        "fdt_tree",
        "qemu-efi-virt.dtb",
        &scrubbed(&qemu, &["kaslr-seed", "rng-seed", "serial-number"]),
    );

    // The linker: the real library and a program, when a build is at hand.
    if let Some(dir) = std::env::var_os("STAFETO_LIBC_SO") {
        let dir = Path::new(&dir);
        let lib = slim(&read(&dir.join("libc.so")));
        for program in ["so-hello", "so-image", "net-dns"] {
            let prog = slim(&read(&dir.join("probes").join(program)));
            let mut seed = Vec::new();
            seed.extend(0u32.to_le_bytes());
            seed.extend(0u32.to_le_bytes());
            seed.extend((lib.len() as u32).to_le_bytes());
            seed.extend(&lib);
            seed.extend(&prog);
            put(root, "dynlink_elf", &format!("libc-{program}"), &seed);
        }
    }

    // The seed with a relocation that writes into the read-only segment, from the seed above.
    let hello = root.join("dynlink_elf/libc-so-hello");
    if let Ok(seed) = fs::read(&hello) {
        let lib_len = u32::from_le_bytes(seed[8..12].try_into().unwrap()) as usize;
        put(
            root,
            "dynlink_elf",
            "libc-so-hello-place-in-read-only",
            &place_in_read_only(&seed, lib_len),
        );
    }

    // The window of an SD card: cards of 2^20 sectors (`fuzz_targets/sd_window.rs`).
    let entry = |index: u8, ours: bool, first: u64, end: u64| {
        let mut e = vec![index, u8::from(!ours)];
        e.extend(first.to_le_bytes());
        e.push(0);
        e.extend(end.to_le_bytes());
        e
    };
    let table = |damaged: u8, entries: &[Vec<u8>]| [&[2, damaged][..], &entries.concat()].concat();
    let ours = entry(1, true, 4096, 8191);
    let other = entry(0, false, 2048, 4095);
    let sound = table(0, &[other.clone(), ours.clone()]);
    put(root, "sd_window", "one", &sound);
    put(root, "sd_window", "backup", &table(1, &[other, ours.clone()]));
    let second = entry(9, true, 16384, 20479);
    put(root, "sd_window", "two", &table(0, &[ours.clone(), second]));
    let shared = entry(2, false, 8191, 9000);
    put(root, "sd_window", "shared", &table(0, &[ours, shared]));
    // A byte of the start entries changed after their checksum.
    let changed = [&sound[..], &[0xFF, 2, 0, 16, 0, 1]].concat();
    put(root, "sd_window", "changed", &changed);
    // What a card says of itself (`fuzz_targets/sd_card.rs`): a card of version 2.0 with a page
    // that names the performance function, and one whose first entry points past the page.
    let mut card = vec![0u8; 16 + 8 + 64 + 512];
    card[4..8].copy_from_slice(&(0x1234u32 << 8).to_le_bytes());
    card[8..12].copy_from_slice(&(9u32 << 8).to_le_bytes());
    card[12..16].copy_from_slice(&(1u32 << 22).to_le_bytes());
    card[16..20].copy_from_slice(&[0x02, 0x35, 0x80, 0x43]);
    card[24 + 13] = 0x03;
    card[24 + 16] = 0x01;
    let page = 88;
    card[page + 4] = 1;
    card[page + 16] = 2;
    card[page + 16 + 0x2A] = 1;
    card[page + 16 + 0x2C..page + 16 + 0x30].copy_from_slice(&(2u32 << 18).to_le_bytes());
    put(root, "sd_card", "performance", &card);
    card[page + 4] = 2;
    card[page + 16] = 1;
    card[page + 16 + 0x28..page + 16 + 0x2A].copy_from_slice(&0x01F0u16.to_le_bytes());
    put(root, "sd_card", "chain", &card);
}
