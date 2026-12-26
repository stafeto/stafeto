// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The capture of the sampler of the program counter (kernel feature `stamps-pc`) for a machine
//! with no way out but its console (stafeto#953): the program in the image (`tests/pc-capture`)
//! reads the rings of samples, folds them in the guest by (CPU, process, thread, address), writes
//! the fold as a compact record, wraps the record in gzip (stored blocks, no compression) and
//! base64, and puts it on the console between `STAFETO-BEGIN` and `STAFETO-END` lines, the
//! framing `cargo xtask aws bench` already reads. The host reads it back with `decode` (feature
//! `std`) and turns it into a flat profile (`cargo xtask profile`).
//!
//! The record (`PCF1`), every number a LEB128 varint:
//!
//! - the magic `PCF1`;
//! - `hz`, the counter's frequency;
//! - `cpus`, then for each CPU `taken`, `kernel`, `idle`, `period`, `head` (the counters of the
//!   sampler, abi::STAMPS_PC_STATS, and the samples its ring made in all);
//! - `dropped`, the samples the guest had no room for;
//! - `shift`, the low bits of every address that are zero (`2` is lossless for AArch64 code;
//!   a larger one is how the record fits the room it has: each address is cut to the line);
//! - `groups`, then for each group `cpu`, `process`, `thread`, `entries` and for each entry the
//!   address as the step from the one before (in units of `1 << shift`, the first from 0) and
//!   the count of samples at it.

#![cfg_attr(not(any(feature = "std", test)), no_std)]

#[cfg(any(feature = "std", test))]
extern crate std;

pub mod watch;

/// A sample as it is folded: the key `cpu << 32 | process << 16 | thread` and the address.
pub type Rec = [u64; 2];

/// The magic that opens a record.
pub const MAGIC: &[u8; 4] = b"PCF1";

/// The key of a group of samples.
pub const fn key(cpu: u64, process: u16, thread: u16) -> u64 {
    cpu << 32 | (process as u64) << 16 | thread as u64
}

/// The folded form of the two words of a sample the kernel wrote (abi::pack_pc) that CPU `cpu`'s
/// ring held.
pub fn from_words(cpu: u64, words: [u64; 2]) -> Rec {
    let (_, pc, thread, process) = abi::unpack_pc(words);
    [key(cpu, process, thread), pc]
}

/// Sorts the samples by key and address, so that equal ones are next to each other.
pub fn sort(recs: &mut [Rec]) {
    recs.sort_unstable();
}

/// Cuts every address to a multiple of `1 << shift`. The order of the samples stays.
pub fn coarsen(recs: &mut [Rec], shift: u32) {
    let mask = !((1u64 << shift) - 1);
    for r in recs {
        r[1] &= mask;
    }
}

/// The counters of the sampler of one CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counters {
    pub taken: u64,
    pub kernel: u64,
    pub idle: u64,
    pub period: u64,
    pub head: u64,
}

/// What a record says besides the samples.
#[derive(Debug, Clone, Copy)]
pub struct Header<'a> {
    pub hz: u64,
    pub cpus: &'a [Counters],
    pub dropped: u64,
}

/// A writer into a buffer that says when the buffer was too small.
struct Out<'a> {
    buf: &'a mut [u8],
    len: usize,
    full: bool,
}

impl Out<'_> {
    fn byte(&mut self, b: u8) {
        match self.buf.get_mut(self.len) {
            Some(slot) => {
                *slot = b;
                self.len += 1;
            }
            None => self.full = true,
        }
    }

    fn bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.byte(b);
        }
    }

    fn varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.byte(v as u8 | 0x80);
            v >>= 7;
        }
        self.byte(v as u8);
    }

    fn done(self) -> Option<usize> {
        (!self.full).then_some(self.len)
    }
}

/// The run of equal samples that starts at `at`: the key, the address, the count and the index
/// after it.
fn run(recs: &[Rec], at: usize) -> Option<(u64, u64, u64, usize)> {
    let first = *recs.get(at)?;
    let mut end = at + 1;
    while recs.get(end) == Some(&first) {
        end += 1;
    }
    Some((first[0], first[1], (end - at) as u64, end))
}

/// The entries of the group that starts at `at`: how many, and the index after the group.
fn group(recs: &[Rec], at: usize) -> (u64, usize) {
    let key = recs[at][0];
    let (mut entries, mut next) = (0, at);
    while let Some((k, _, _, end)) = run(recs, next) {
        if k != key {
            break;
        }
        entries += 1;
        next = end;
    }
    (entries, next)
}

/// Writes the record of `recs` (sorted, with the addresses cut by `coarsen(recs, shift)`) into
/// `buf`; None when it does not fit.
pub fn encode(header: &Header<'_>, recs: &[Rec], shift: u32, buf: &mut [u8]) -> Option<usize> {
    let mut out = Out {
        buf,
        len: 0,
        full: false,
    };
    out.bytes(MAGIC);
    out.varint(header.hz);
    out.varint(header.cpus.len() as u64);
    for c in header.cpus {
        for v in [c.taken, c.kernel, c.idle, c.period, c.head] {
            out.varint(v);
        }
    }
    out.varint(header.dropped);
    out.varint(u64::from(shift));
    let (mut groups, mut at) = (0, 0);
    while at < recs.len() {
        groups += 1;
        at = group(recs, at).1;
    }
    out.varint(groups);
    at = 0;
    while at < recs.len() {
        let (entries, next) = group(recs, at);
        let key = recs[at][0];
        out.varint(key >> 32);
        out.varint((key >> 16) & 0xffff);
        out.varint(key & 0xffff);
        out.varint(entries);
        let mut prev = 0;
        while let Some((_, pc, count, end)) = run(recs, at) {
            if end > next {
                break;
            }
            out.varint((pc - prev) >> shift);
            out.varint(count);
            prev = pc;
            at = end;
        }
        at = next;
    }
    out.done()
}

/// The CRC-32 of gzip.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

/// The room `gzip_stored` needs for `len` bytes.
pub const fn gzip_len(len: usize) -> usize {
    10 + len + 5 * (len / 65_535 + 1) + 8
}

/// Writes `data` as a gzip stream of stored (uncompressed) blocks into `out`; None when it does
/// not fit.
pub fn gzip_stored(data: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut o = Out {
        buf: out,
        len: 0,
        full: false,
    };
    o.bytes(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff]);
    let mut rest = data;
    loop {
        let n = rest.len().min(65_535);
        let (block, tail) = rest.split_at(n);
        o.byte(u8::from(tail.is_empty()));
        o.bytes(&(n as u16).to_le_bytes());
        o.bytes(&(!(n as u16)).to_le_bytes());
        o.bytes(block);
        rest = tail;
        if rest.is_empty() {
            break;
        }
    }
    o.bytes(&crc32(data).to_le_bytes());
    o.bytes(&(data.len() as u32).to_le_bytes());
    o.done()
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The base64 of `data` in lines of `width` characters (a multiple of 4, at most 64; the last
/// line may be shorter), each given to `emit`.
pub fn base64_lines(data: &[u8], width: usize, mut emit: impl FnMut(&str)) {
    assert!(width.is_multiple_of(4) && (4..=64).contains(&width));
    let mut line = [0u8; 64];
    let mut n = 0;
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let q = [
            b[0] >> 2,
            (b[0] & 3) << 4 | b[1] >> 4,
            (b[1] & 15) << 2 | b[2] >> 6,
            b[2] & 63,
        ];
        for (i, v) in q.iter().enumerate() {
            let pad = i > chunk.len();
            line[n] = if pad { b'=' } else { ALPHABET[*v as usize] };
            n += 1;
        }
        if n == width {
            emit(core::str::from_utf8(&line[..n]).unwrap_or(""));
            n = 0;
        }
    }
    if n > 0 {
        emit(core::str::from_utf8(&line[..n]).unwrap_or(""));
    }
}

/// Decides when the capture is made: after a long load and then quiet. The program asks it
/// every `STEP_MS` or so with the milliseconds and the samples taken so far (all CPUs).
#[derive(Debug, Clone, Copy)]
pub struct Trigger {
    history: [(u64, u64); Trigger::DEPTH],
    seen: usize,
    loaded_ms: u64,
    last_ms: u64,
}

impl Trigger {
    /// The observations kept: the rate is taken over this many steps.
    const DEPTH: usize = 6;
    /// The samples a second above which the machine is under load (the sampler takes about 1000
    /// a second of a CPU that runs EL0 code all the time).
    pub const LOAD_PER_S: u64 = 600;
    /// The samples a second below which the load is over.
    pub const QUIET_PER_S: u64 = 100;
    /// The load that must have lasted for the quiet after it to start the capture.
    pub const LOAD_MS: u64 = 8_000;

    pub const fn new() -> Trigger {
        Trigger {
            history: [(0, 0); Trigger::DEPTH],
            seen: 0,
            loaded_ms: 0,
            last_ms: 0,
        }
    }

    /// True when the load of at least `LOAD_MS` has just ended.
    pub fn observe(&mut self, ms: u64, taken: u64) -> bool {
        let slot = self.seen % Trigger::DEPTH;
        let old = (self.seen >= Trigger::DEPTH).then(|| self.history[slot]);
        self.history[slot] = (ms, taken);
        let step = ms.saturating_sub(self.last_ms);
        self.last_ms = ms;
        self.seen += 1;
        let Some((old_ms, old_taken)) = old else {
            return false;
        };
        if ms <= old_ms {
            return false;
        }
        let rate = taken.saturating_sub(old_taken) * 1000 / (ms - old_ms);
        if rate >= Trigger::LOAD_PER_S {
            self.loaded_ms += step;
        } else if rate < Trigger::QUIET_PER_S {
            if self.loaded_ms >= Trigger::LOAD_MS {
                return true;
            }
            self.loaded_ms = 0;
        }
        false
    }
}

impl Default for Trigger {
    fn default() -> Self {
        Trigger::new()
    }
}

/// One entry of a record read back.
#[cfg(any(feature = "std", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub cpu: u64,
    pub process: u16,
    pub thread: u16,
    pub pc: u64,
    pub count: u64,
}

/// A record read back.
#[cfg(any(feature = "std", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    pub hz: u64,
    pub cpus: std::vec::Vec<Counters>,
    pub dropped: u64,
    pub shift: u32,
    pub entries: std::vec::Vec<Entry>,
}

#[cfg(any(feature = "std", test))]
struct In<'a> {
    bytes: &'a [u8],
    at: usize,
}

#[cfg(any(feature = "std", test))]
impl In<'_> {
    fn varint(&mut self) -> Result<u64, std::string::String> {
        let (mut v, mut shift) = (0u64, 0);
        loop {
            let b = *self
                .bytes
                .get(self.at)
                .ok_or("the record ends inside a number")?;
            self.at += 1;
            if shift >= 64 {
                return Err("a number of the record is too long".into());
            }
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
            shift += 7;
        }
    }
}

/// Reads a record (`encode`).
#[cfg(any(feature = "std", test))]
pub fn decode(bytes: &[u8]) -> Result<Decoded, std::string::String> {
    use std::string::ToString;
    if !bytes.starts_with(MAGIC) {
        return Err("not a record of the profile (no PCF1)".into());
    }
    let mut r = In { bytes, at: 4 };
    let hz = r.varint()?;
    let ncpu = r.varint()?;
    if ncpu > 64 {
        return Err(std::format!("{ncpu} CPUs"));
    }
    let mut cpus = std::vec::Vec::new();
    for _ in 0..ncpu {
        cpus.push(Counters {
            taken: r.varint()?,
            kernel: r.varint()?,
            idle: r.varint()?,
            period: r.varint()?,
            head: r.varint()?,
        });
    }
    let dropped = r.varint()?;
    let shift = u32::try_from(r.varint()?).map_err(|e| e.to_string())?;
    if shift >= 48 {
        return Err(std::format!("shift {shift}"));
    }
    let groups = r.varint()?;
    let mut entries = std::vec::Vec::new();
    for _ in 0..groups {
        let cpu = r.varint()?;
        let process = u16::try_from(r.varint()?).map_err(|e| e.to_string())?;
        let thread = u16::try_from(r.varint()?).map_err(|e| e.to_string())?;
        let n = r.varint()?;
        let mut pc = 0u64;
        for _ in 0..n {
            pc += r.varint()? << shift;
            let count = r.varint()?;
            entries.push(Entry {
                cpu,
                process,
                thread,
                pc,
                count,
            });
        }
    }
    if r.at != bytes.len() {
        return Err(std::format!(
            "{} bytes after the record",
            bytes.len() - r.at
        ));
    }
    Ok(Decoded {
        hz,
        cpus,
        dropped,
        shift,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    fn sample(cpu: u64, process: u16, thread: u16, pc: u64) -> Rec {
        [key(cpu, process, thread), pc]
    }

    fn folded(mut recs: Vec<Rec>, shift: u32) -> Vec<Rec> {
        coarsen(&mut recs, shift);
        sort(&mut recs);
        recs
    }

    const HEADER: Header<'static> = Header {
        hz: 1_000_000_000,
        cpus: &[Counters {
            taken: 9,
            kernel: 2,
            idle: 1,
            period: 1000,
            head: 9,
        }],
        dropped: 3,
    };

    #[test]
    fn a_word_of_the_kernel_folds_to_its_cpu_process_thread_and_address() {
        let words = abi::pack_pc(123, 0x40_1234, 7, 5);
        assert_eq!(from_words(2, words), [key(2, 5, 7), 0x40_1234]);
    }

    #[test]
    fn the_fold_counts_equal_samples_and_the_record_reads_back() {
        let recs = folded(
            vec![
                sample(0, 5, 7, 0x2000),
                sample(0, 5, 7, 0x1000),
                sample(0, 5, 7, 0x2000),
                sample(0, 5, 8, 0x1000),
                sample(0, 6, 1, 0x300000),
                sample(0, 5, 7, 0x2000),
            ],
            2,
        );
        let mut buf = [0u8; 256];
        let n = encode(&HEADER, &recs, 2, &mut buf).unwrap();
        let d = decode(&buf[..n]).unwrap();
        assert_eq!((d.hz, d.dropped, d.shift), (1_000_000_000, 3, 2));
        assert_eq!(d.cpus, HEADER.cpus);
        let got: Vec<(u16, u16, u64, u64)> = d
            .entries
            .iter()
            .map(|e| (e.process, e.thread, e.pc, e.count))
            .collect();
        assert_eq!(
            got,
            vec![
                (5, 7, 0x1000, 1),
                (5, 7, 0x2000, 3),
                (5, 8, 0x1000, 1),
                (6, 1, 0x300000, 1)
            ]
        );
    }

    #[test]
    fn the_total_of_the_counts_is_the_number_of_samples_at_every_shift() {
        let mut raw = Vec::new();
        let mut x = 12345u64;
        for _ in 0..5000 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            raw.push(sample(
                (x >> 60) & 1,
                ((x >> 20) & 3) as u16,
                ((x >> 30) & 7) as u16,
                0x200000 + ((x >> 33) & 0xffff) * 4,
            ));
        }
        let mut sizes = Vec::new();
        for shift in [2, 4, 6, 8] {
            let recs = folded(raw.clone(), shift);
            let mut buf = vec![0u8; 100_000];
            let n = encode(&HEADER, &recs, shift, &mut buf).unwrap();
            sizes.push(n);
            let d = decode(&buf[..n]).unwrap();
            assert_eq!(d.entries.iter().map(|e| e.count).sum::<u64>(), 5000);
            assert!(d.entries.iter().all(|e| e.pc % (1 << shift) == 0));
        }
        assert!(
            sizes.windows(2).all(|w| w[1] < w[0]),
            "a larger shift makes a shorter record: {sizes:?}"
        );
    }

    #[test]
    fn a_record_that_does_not_fit_says_so_and_a_cut_one_does_not_read() {
        let recs = folded(vec![sample(0, 1, 1, 0x1000), sample(0, 1, 1, 0x1004)], 2);
        let mut small = [0u8; 20];
        assert_eq!(encode(&HEADER, &recs, 2, &mut small), None);
        let mut buf = [0u8; 64];
        let n = encode(&HEADER, &recs, 2, &mut buf).unwrap();
        assert!(decode(&buf[..n - 1]).is_err());
        assert!(decode(&buf[..n + 1]).is_err());
        assert!(decode(b"PCF2").is_err());
    }

    #[test]
    fn an_empty_fold_is_a_record_with_no_groups() {
        let mut buf = [0u8; 64];
        let n = encode(&HEADER, &[], 2, &mut buf).unwrap();
        assert!(decode(&buf[..n]).unwrap().entries.is_empty());
    }

    #[test]
    fn crc32_matches_the_known_value() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0);
    }

    fn base64_of(data: &[u8], width: usize) -> Vec<String> {
        let mut lines = Vec::new();
        base64_lines(data, width, |l| lines.push(l.into()));
        lines
    }

    #[test]
    fn base64_matches_the_standard_vectors_and_cuts_lines() {
        for (plain, coded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_of(plain.as_bytes(), 60).concat(), coded);
        }
        let lines = base64_of(&[0xffu8; 100], 8);
        assert!(lines.iter().take(lines.len() - 1).all(|l| l.len() == 8));
        assert!(lines.last().unwrap().len() <= 8);
        assert_eq!(base64_of(&[0xffu8; 100], 60).len(), 3);
    }

    fn gunzip(bytes: &[u8]) -> Vec<u8> {
        let mut c = Command::new("gunzip")
            .arg("-c")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = c.stdin.take().unwrap();
        let input = bytes.to_vec();
        let feeder = std::thread::spawn(move || stdin.write_all(&input));
        let out = c.wait_with_output().unwrap();
        feeder.join().unwrap().unwrap();
        assert!(out.status.success(), "gunzip refused the stream");
        out.stdout
    }

    #[test]
    fn gzip_of_stored_blocks_is_read_by_gunzip_for_every_size_at_the_block_edges() {
        for len in [0usize, 1, 100, 65_534, 65_535, 65_536, 131_070, 140_000] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 + i / 255) as u8).collect();
            let mut out = vec![0u8; gzip_len(len)];
            let n = gzip_stored(&data, &mut out).unwrap();
            assert!(n <= out.len());
            assert_eq!(gunzip(&out[..n]), data, "length {len}");
        }
        let mut small = [0u8; 10];
        assert_eq!(gzip_stored(&[1, 2, 3], &mut small), None);
    }

    #[test]
    fn the_whole_way_a_fold_goes_to_the_console_and_back() {
        let raw: Vec<Rec> = (0..3000u64)
            .map(|i| sample(0, 3 + (i % 2) as u16, 1, 0x200000 + (i % 97) * 4))
            .collect();
        let recs = folded(raw, 2);
        let mut plain = vec![0u8; 4096];
        let n = encode(&HEADER, &recs, 2, &mut plain).unwrap();
        let mut zipped = vec![0u8; gzip_len(n)];
        let z = gzip_stored(&plain[..n], &mut zipped).unwrap();
        let text = base64_of(&zipped[..z], 60).join("\n");
        // The reading the host does: join the lines, undo the base64, gunzip.
        let joined: String = text.lines().collect();
        let mut bytes = Vec::new();
        let (mut acc, mut bits) = (0u32, 0);
        for c in joined.bytes().filter(|c| *c != b'=') {
            let v = ALPHABET.iter().position(|a| *a == c).unwrap() as u32;
            acc = acc << 6 | v;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                bytes.push((acc >> bits) as u8);
                acc &= (1 << bits) - 1;
            }
        }
        let d = decode(&gunzip(&bytes)).unwrap();
        assert_eq!(d.entries.iter().map(|e| e.count).sum::<u64>(), 3000);
        assert_eq!(d.entries.len(), 2 * 97);
    }

    fn feed(t: &mut Trigger, from_ms: u64, to_ms: u64, per_s: u64, taken: &mut u64) -> Option<u64> {
        let mut ms = from_ms;
        while ms < to_ms {
            ms += 100;
            *taken += per_s / 10;
            if t.observe(ms, *taken) {
                return Some(ms);
            }
        }
        None
    }

    #[test]
    fn the_trigger_fires_after_a_long_load_once_it_is_quiet() {
        let (mut t, mut taken) = (Trigger::new(), 0);
        assert_eq!(feed(&mut t, 0, 2_000, 5, &mut taken), None);
        assert_eq!(feed(&mut t, 2_000, 17_000, 900, &mut taken), None);
        let fired = feed(&mut t, 17_000, 20_000, 3, &mut taken).expect("fires in the quiet");
        assert!((17_000..=18_000).contains(&fired), "{fired}");
    }

    #[test]
    fn a_short_or_a_half_load_does_not_fire_the_trigger() {
        let (mut t, mut taken) = (Trigger::new(), 0);
        // Five seconds of full load, quiet, then fifteen of half load, quiet: no capture.
        assert_eq!(feed(&mut t, 0, 5_000, 900, &mut taken), None);
        assert_eq!(feed(&mut t, 5_000, 10_000, 3, &mut taken), None);
        assert_eq!(feed(&mut t, 10_000, 25_000, 450, &mut taken), None);
        assert_eq!(feed(&mut t, 25_000, 30_000, 3, &mut taken), None);
    }

    #[test]
    fn the_trigger_fires_for_the_second_load_when_the_first_was_short() {
        let (mut t, mut taken) = (Trigger::new(), 0);
        assert_eq!(feed(&mut t, 0, 3_000, 900, &mut taken), None);
        assert_eq!(feed(&mut t, 3_000, 8_000, 3, &mut taken), None);
        assert_eq!(feed(&mut t, 8_000, 24_000, 900, &mut taken), None);
        assert!(feed(&mut t, 24_000, 26_000, 3, &mut taken).is_some());
    }
}
