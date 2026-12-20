// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The profile of the program counter (stafeto#953, 953.B): the kernel's
//! sampler (feature `stamps-pc`, kernel/src/stamps.rs) gathers samples of
//! the address an interrupt from EL0 found, with the thread and the
//! process, in a ring per CPU; a guest program reads them with object_info
//! STAMPS and writes them to the console as `pcp` lines (tests/pc-probe is
//! the model); the host turns them and the ELF files of the image into a
//! flat profile.
//!
//! - `cargo xtask profile LOG [--elf NAME=PATH]... [--image-dir DIR]
//!   [--process SERIAL=NAME]... [--top N]`: the flat profile of a capture.
//! - `cargo xtask pc-profile`: the probe on QEMU. A program that spins in
//!   two functions is profiled, and the hot one must come out on top.
//! - `cargo xtask pc-breaks`: the probe and the host tests on the sampler
//!   with a deliberate fault each; each must fail.
//! - `cargo xtask pc-identity [BASE]`: the kernel built without the
//!   feature has the same executable bytes as the kernel of `BASE`
//!   (default origin/main); a build with a deliberate difference must not.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, PROGRAM_TARGET, SVC_STACK_SIZE, UART_STACK_SIZE,
    Variant, build, build_boot_image, cargo_output, llvm_tool, qemu, root, run_cmd, stdout_of,
    target_dir,
};

const IMAGE: &str = "boot-pc-profile.img";
const PROGRAMS: [ImageProgram; 3] = [
    ("init", "init", INIT_STACK_SIZE, &["table-pc-probe"]),
    ("uart", "uart", UART_STACK_SIZE, &[]),
    ("pc-probe", "pc-probe", SVC_STACK_SIZE, &[]),
];
const TIMEOUT: Duration = Duration::from_secs(300);
/// The functions of the probe's spin (tests/pc-probe) and the share of the
/// samples the hot one must have: nine rounds in ten, less the margin of the
/// loop's own code and the entries.
const HOT: &str = "pc_probe_hot";
const COLD: &str = "pc_probe_cold";
/// The hot loop's share of all samples. The probe's own `__rt_main` loop takes a share that
/// varies with host load (17 % and 36 % in two full runs of ci), so the floor only rules out a
/// sampler that misses the spin; the split of hot against cold and the hot loop on top are the
/// tests of attribution.
const HOT_MIN_PERCENT: u64 = 40;
/// The hot loop's share of the samples of the hot and the cold loop together: the probe spends
/// nine tenths of the spin in the hot one.
const HOT_OF_PAIR_MIN_PERCENT: u64 = 80;
const COLD_MIN_PERCENT: u64 = 1;
const UNRESOLVED_MAX_PERCENT: u64 = 5;
const SAMPLES_MIN: u64 = 300;
/// The spread of the intervals, between the tenth and the ninetieth
/// percentile, in tenths of the period: a uniform draw over half to one and a
/// half of the period has 8; a fixed period has near 0.
const SPREAD_MIN_TENTHS: u64 = 5;

/// One sample, as the kernel wrote it (abi::pack_pc).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    pub cpu: u64,
    pub ticks: u64,
    pub pc: u64,
    pub thread: u16,
    pub process: u16,
}

/// The counters of the sampler of a CPU (abi::STAMPS_PC_STATS) and the
/// samples its ring made in all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuStats {
    pub cpu: u64,
    pub taken: u64,
    pub kernel: u64,
    pub idle: u64,
    pub period: u64,
    pub head: u64,
    /// The samples the guest says it wrote for the CPU.
    pub written: u64,
}

/// What a guest wrote: the `pcp` lines (tests/pc-probe).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Capture {
    pub hz: u64,
    pub processes: BTreeMap<u16, String>,
    pub stats: Vec<CpuStats>,
    pub samples: Vec<Sample>,
    pub done: bool,
}

fn number(word: &str, radix: u32, line: &str) -> Result<u64, String> {
    u64::from_str_radix(word, radix).map_err(|e| format!("{line:?}: {word:?}: {e}"))
}

/// The capture in `lines`: those with `pcp ` in them (the console may put
/// other text before it); a line of another kind is ignored, one of ours that
/// does not parse is an error.
pub fn parse(lines: &[String]) -> Result<Capture, String> {
    let mut c = Capture::default();
    for l in lines {
        let Some(at) = l.find("pcp ") else {
            continue;
        };
        let line = l[at..].trim_end();
        let w: Vec<&str> = line.split_whitespace().collect();
        match w.as_slice() {
            ["pcp", "hz", hz] => c.hz = number(hz, 10, line)?,
            ["pcp", "proc", serial, name] => {
                c.processes
                    .insert(number(serial, 10, line)? as u16, (*name).to_owned());
            }
            [
                "pcp",
                "stats",
                cpu,
                taken,
                kernel,
                idle,
                period,
                head,
                written,
            ] => c.stats.push(CpuStats {
                cpu: number(cpu, 10, line)?,
                taken: number(taken, 10, line)?,
                kernel: number(kernel, 10, line)?,
                idle: number(idle, 10, line)?,
                period: number(period, 10, line)?,
                head: number(head, 10, line)?,
                written: number(written, 10, line)?,
            }),
            ["pcp", "rec", cpu, w0, w1] => {
                let (ticks, pc, thread, process) =
                    abi::unpack_pc([number(w0, 16, line)?, number(w1, 16, line)?]);
                c.samples.push(Sample {
                    cpu: number(cpu, 10, line)?,
                    ticks,
                    pc,
                    thread,
                    process,
                });
            }
            ["pcp", "done"] => c.done = true,
            ["pcp", "error", ..] => return Err(format!("the guest says: {line}")),
            _ => return Err(format!("a line of the capture does not parse: {line:?}")),
        }
    }
    Ok(c)
}

/// The functions of one ELF file, by address.
pub struct Symbols {
    pub image: String,
    /// (start, end, name), sorted by start.
    funcs: Vec<(u64, u64, String)>,
}

impl Symbols {
    /// From the output of `llvm-nm -C --print-size --defined-only`: lines of
    /// address, size, type and name; the code symbols with a size count.
    pub fn from_nm(image: &str, nm: &str) -> Symbols {
        let mut funcs: Vec<(u64, u64, String)> = nm
            .lines()
            .filter_map(|l| {
                let mut f = l.splitn(4, ' ');
                let (addr, size, kind, name) = (f.next()?, f.next()?, f.next()?, f.next()?);
                if !matches!(kind, "T" | "t" | "W" | "w") {
                    return None;
                }
                let start = u64::from_str_radix(addr, 16).ok()?;
                let size = u64::from_str_radix(size, 16).ok()?;
                (size > 0).then(|| (start, start + size, name.to_owned()))
            })
            .collect();
        funcs.sort();
        Symbols {
            image: image.to_owned(),
            funcs,
        }
    }

    /// The function that holds `pc`.
    pub fn lookup(&self, pc: u64) -> Option<&str> {
        let i = self.funcs.partition_point(|f| f.0 <= pc);
        let f = self.funcs.get(i.checked_sub(1)?)?;
        (pc < f.1).then_some(f.2.as_str())
    }
}

/// A line of the flat profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub image: String,
    pub function: String,
    pub samples: u64,
}

/// The flat profile: what the samples say, function by function.
#[derive(Debug, PartialEq, Eq)]
pub struct Flat {
    /// All the samples, the unresolved ones too.
    pub total: u64,
    /// Most samples first, then by image and function.
    pub rows: Vec<Row>,
    /// The samples no function holds (no image for the process, an address no
    /// image has, or an address that two images have and nothing tells apart).
    pub unresolved: u64,
    /// The samples of each process.
    pub by_process: BTreeMap<u16, u64>,
}

/// Whether the file `file` belongs to the image `name`: the image's own file, or a file of the
/// libraries it loads, named `<image>+<library>` (`nginx-fast+libc.so`).
fn of_image(file: &str, name: &str) -> bool {
    file == name
        || file
            .strip_prefix(name)
            .is_some_and(|rest| rest.starts_with('+'))
}

/// Folds the samples of `cap` into functions. The image of a process is the
/// one `names` (the user's choice) or the capture names; a process with no
/// name takes the only image that holds the address.
pub fn flat(cap: &Capture, images: &[Symbols], names: &BTreeMap<u16, String>) -> Flat {
    let mut rows: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut by_process = BTreeMap::new();
    let mut unresolved = 0;
    for s in &cap.samples {
        *by_process.entry(s.process).or_insert(0) += 1;
        let named = names
            .get(&s.process)
            .or_else(|| cap.processes.get(&s.process));
        let found = match named {
            Some(name) => images
                .iter()
                .filter(|i| of_image(&i.image, name))
                .find_map(|i| i.lookup(s.pc).map(|f| (i, f))),
            None => {
                let mut all = images.iter().filter_map(|i| i.lookup(s.pc).map(|f| (i, f)));
                match (all.next(), all.next()) {
                    (Some(one), None) => Some(one),
                    _ => None,
                }
            }
        };
        match found {
            Some((i, f)) => *rows.entry((i.image.clone(), f.to_owned())).or_insert(0) += 1,
            None => unresolved += 1,
        }
    }
    let mut rows: Vec<Row> = rows
        .into_iter()
        .map(|((image, function), samples)| Row {
            image,
            function,
            samples,
        })
        .collect();
    rows.sort_by(|a, b| {
        b.samples
            .cmp(&a.samples)
            .then_with(|| (&a.image, &a.function).cmp(&(&b.image, &b.function)))
    });
    Flat {
        total: cap.samples.len() as u64,
        rows,
        unresolved,
        by_process,
    }
}

/// `n` out of `total` as a percentage with two decimals.
fn percent(n: u64, total: u64) -> String {
    let hundredths = (n * 10_000).checked_div(total).unwrap_or(0);
    format!("{}.{:02}", hundredths / 100, hundredths % 100)
}

/// The text of the profile: the counters of the sampler, then a line per
/// function (samples, percent of all samples, function, image), the
/// unresolved samples last.
pub fn render(cap: &Capture, f: &Flat, top: usize) -> String {
    let mut out = String::new();
    out.push_str(&format!("samples {}\n", f.total));
    for s in &cap.stats {
        out.push_str(&format!(
            "cpu {}: taken {} (in the ring {}), deadlines missed with the kernel running {}, with the CPU idle {}, period {} ticks\n",
            s.cpu, s.taken, s.head, s.kernel, s.idle, s.period
        ));
    }
    for (p, n) in &f.by_process {
        let name = cap.processes.get(p).map_or("", String::as_str);
        out.push_str(&format!("process {p} {name}: {n} samples\n"));
    }
    out.push_str("  samples  percent  function (image)\n");
    for r in f.rows.iter().take(top) {
        out.push_str(&format!(
            "{:9}  {:>7}  {} ({})\n",
            r.samples,
            percent(r.samples, f.total),
            r.function,
            r.image
        ));
    }
    if f.rows.len() > top {
        let rest: u64 = f.rows[top..].iter().map(|r| r.samples).sum();
        out.push_str(&format!(
            "{rest:9}  {:>7}  {} more functions\n",
            percent(rest, f.total),
            f.rows.len() - top
        ));
    }
    out.push_str(&format!(
        "{:9}  {:>7}  unresolved\n",
        f.unresolved,
        percent(f.unresolved, f.total)
    ));
    out
}

/// The serials of the processes of the records of init, from the lines of the report of the CPU
/// time that the image of the profile prints (`init: cost pcserial <program> <serial>`); the last
/// line of a serial wins.
pub fn serials(console: &str) -> BTreeMap<u16, String> {
    let mut out = BTreeMap::new();
    for line in console.lines() {
        let Some(at) = line.find("init: cost pcserial ") else {
            continue;
        };
        let w: Vec<&str> = line[at..].split_whitespace().collect();
        if let [_, _, _, program, serial] = w.as_slice()
            && let Ok(serial) = serial.parse::<u16>()
        {
            out.insert(serial, (*program).to_owned());
        }
    }
    out
}

/// A record of the capture program (tests/pc-capture, `pcfold`) as a capture: a sample for every
/// count of the entries (the ticks are not kept).
pub fn from_record(d: &pcfold::Decoded, processes: BTreeMap<u16, String>) -> Capture {
    let mut cap = Capture {
        hz: d.hz,
        processes,
        done: true,
        ..Capture::default()
    };
    for (cpu, c) in d.cpus.iter().enumerate() {
        let written = d
            .entries
            .iter()
            .filter(|e| e.cpu == cpu as u64)
            .map(|e| e.count)
            .sum();
        cap.stats.push(CpuStats {
            cpu: cpu as u64,
            taken: c.taken,
            kernel: c.kernel,
            idle: c.idle,
            period: c.period,
            head: c.head,
            written,
        });
    }
    for e in &d.entries {
        for _ in 0..e.count {
            cap.samples.push(Sample {
                cpu: e.cpu,
                ticks: 0,
                pc: e.pc,
                thread: e.thread,
                process: e.process,
            });
        }
    }
    cap
}

/// The share of the time the kernel ran among the deadlines of the sampler that came due while
/// a CPU was not idle: a deadline that came due in the kernel is counted and skipped, so this is
/// the kernel's share of the busy time of the CPUs, in tenths of a percent (None without any).
pub fn kernel_share_tenths(cap: &Capture) -> Option<u64> {
    let (taken, kernel) = cap
        .stats
        .iter()
        .fold((0, 0), |(t, k), s| (t + s.taken, k + s.kernel));
    (1000 * kernel).checked_div(taken + kernel)
}

/// The profile of a capture for each image: the samples of the processes the names (`names`, then
/// the capture's own, then `unnamed` for a serial that has none) put on one image, a flat profile
/// of that image's functions, with the percent of the image's samples and of all samples. A
/// serial with no name takes `unnamed` only when it holds a fiftieth of the samples. Images
/// with under a tenth of a percent of all samples are left out.
pub fn render_by_image(
    cap: &Capture,
    images: &[Symbols],
    names: &BTreeMap<u16, String>,
    unnamed: Option<&str>,
    top: usize,
) -> String {
    let mut all = names.clone();
    for (p, n) in &cap.processes {
        all.entry(*p).or_insert_with(|| n.clone());
    }
    let serials_seen: std::collections::BTreeSet<u16> =
        cap.samples.iter().map(|s| s.process).collect();
    // A POSIX process the report of init does not name is read as `unnamed` when it holds at
    // least a fiftieth of the samples (the worker); the shells and the commands that ran for a
    // moment stay together as `(unnamed)`.
    if let Some(default) = unnamed {
        for p in &serials_seen {
            let n = cap.samples.iter().filter(|s| s.process == *p).count() as u64;
            if n * 50 >= cap.samples.len() as u64 {
                all.entry(*p).or_insert_with(|| default.to_owned());
            }
        }
    }
    let mut groups: BTreeMap<String, Vec<u16>> = BTreeMap::new();
    for p in &serials_seen {
        let image = all
            .get(p)
            .cloned()
            .unwrap_or_else(|| "(unnamed)".to_owned());
        groups.entry(image).or_default().push(*p);
    }
    let total = cap.samples.len() as u64;
    let mut out = String::new();
    out.push_str(&format!("samples {total}\n"));
    for s in &cap.stats {
        out.push_str(&format!(
            "cpu {}: taken {} (in the ring {}), deadlines missed with the kernel running {}, with the CPU idle {}, period {} ticks\n",
            s.cpu, s.taken, s.head, s.kernel, s.idle, s.period
        ));
    }
    if let Some(k) = kernel_share_tenths(cap) {
        out.push_str(&format!(
            "kernel share of the busy time (deadlines due in the kernel over those due in the kernel or in EL0): {}.{}%\n",
            k / 10,
            k % 10
        ));
    }
    let mut order: Vec<(String, Vec<u16>, u64)> = groups
        .into_iter()
        .map(|(image, serials)| {
            let n = cap
                .samples
                .iter()
                .filter(|s| serials.contains(&s.process))
                .count() as u64;
            (image, serials, n)
        })
        .collect();
    order.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    for (image, serials, n) in order {
        if n * 1000 < total {
            continue;
        }
        let sub = Capture {
            hz: cap.hz,
            processes: all.clone(),
            stats: Vec::new(),
            samples: cap
                .samples
                .iter()
                .filter(|s| serials.contains(&s.process))
                .copied()
                .collect(),
            done: true,
        };
        let f = flat(&sub, images, &all);
        out.push_str(&format!(
            "\n== {image} (processes {serials:?}): {n} samples, {}% of all\n",
            percent(n, total)
        ));
        out.push_str("  samples  percent  of-all  function\n");
        for r in f.rows.iter().take(top) {
            let library = r
                .image
                .strip_prefix(image.as_str())
                .and_then(|l| l.strip_prefix('+'))
                .map_or(String::new(), |l| format!(" [{l}]"));
            out.push_str(&format!(
                "{:9}  {:>7}  {:>6}  {}{library}\n",
                r.samples,
                percent(r.samples, n),
                percent(r.samples, total),
                r.function
            ));
        }
        if f.rows.len() > top {
            let rest: u64 = f.rows[top..].iter().map(|r| r.samples).sum();
            out.push_str(&format!(
                "{rest:9}  {:>7}  {:>6}  {} more functions\n",
                percent(rest, n),
                percent(rest, total),
                f.rows.len() - top
            ));
        }
        out.push_str(&format!(
            "{:9}  {:>7}  {:>6}  unresolved (no function of the image holds the address)\n",
            f.unresolved,
            percent(f.unresolved, n),
            percent(f.unresolved, total)
        ));
    }
    out
}

/// The tenth to ninetieth percentile spread of the intervals between
/// consecutive samples of each CPU, in tenths of `period` (0 when there are
/// too few intervals to say).
pub fn spread_tenths(samples: &[Sample], period: u64) -> u64 {
    let mut deltas: Vec<u64> = Vec::new();
    let cpus: std::collections::BTreeSet<u64> = samples.iter().map(|s| s.cpu).collect();
    for cpu in cpus {
        let mut t: Vec<u64> = samples
            .iter()
            .filter(|s| s.cpu == cpu)
            .map(|s| s.ticks)
            .collect();
        t.sort_unstable();
        deltas.extend(t.windows(2).map(|w| w[1] - w[0]));
    }
    if deltas.len() < 50 || period == 0 {
        return 0;
    }
    deltas.sort_unstable();
    let (lo, hi) = (deltas[deltas.len() / 10], deltas[deltas.len() * 9 / 10]);
    (hi - lo) * 10 / period
}

/// The verdict of the probe on a capture: the hot function on top with most
/// of the samples, the cold one seen, little unresolved, every sample of the
/// probe's process and thread, the ring as long as the sampler took, and
/// the intervals spread.
pub fn verdict(cap: &Capture, f: &Flat) -> Result<String, String> {
    if !cap.done {
        return Err("the capture has no end line".to_owned());
    }
    let share = |name: &str| {
        f.rows
            .iter()
            .filter(|r| r.function.contains(name))
            .map(|r| r.samples)
            .sum::<u64>()
    };
    let (hot, cold) = (share(HOT), share(COLD));
    match f.rows.first() {
        Some(top) if top.function.contains(HOT) => {}
        top => return Err(format!("{HOT} is not on top: {top:?}")),
    }
    if hot * 100 < f.total * HOT_MIN_PERCENT {
        return Err(format!(
            "{HOT} has {} of the samples, under {HOT_MIN_PERCENT}%",
            percent(hot, f.total)
        ));
    }
    if cold * 100 < f.total * COLD_MIN_PERCENT {
        return Err(format!(
            "{COLD} has {} of the samples, under {COLD_MIN_PERCENT}%",
            percent(cold, f.total)
        ));
    }
    if hot * 100 < (hot + cold) * HOT_OF_PAIR_MIN_PERCENT {
        return Err(format!(
            "{HOT} has {} of the samples of the two loops, under {HOT_OF_PAIR_MIN_PERCENT}%",
            percent(hot, hot + cold)
        ));
    }
    if f.unresolved * 100 > f.total * UNRESOLVED_MAX_PERCENT {
        return Err(format!(
            "{} of the samples are unresolved, over {UNRESOLVED_MAX_PERCENT}%",
            percent(f.unresolved, f.total)
        ));
    }
    if f.total < SAMPLES_MIN {
        return Err(format!(
            "{} samples, fewer than {SAMPLES_MIN} for a spin of 1.5 s",
            f.total
        ));
    }
    // The kernel's own entries into the other processes (init, the console's driver) take a
    // few samples while the probe spins: the probe's process holds nearly all of them.
    let named: Vec<u16> = cap.processes.keys().copied().collect();
    let probe_samples: u64 = named.iter().filter_map(|p| f.by_process.get(p)).sum();
    if named.len() != 1 || probe_samples * 100 < f.total * 95 {
        return Err(format!(
            "the probe's process {named:?} has {probe_samples} of {} samples: {:?}",
            f.total, f.by_process
        ));
    }
    let threads: std::collections::BTreeSet<u16> = cap
        .samples
        .iter()
        .filter(|s| named.contains(&s.process))
        .map(|s| s.thread)
        .collect();
    if threads.len() != 1 {
        return Err(format!("the samples have threads {threads:?}, not one"));
    }
    for s in &cap.stats {
        let came = cap.samples.iter().filter(|x| x.cpu == s.cpu).count() as u64;
        if came != s.written {
            return Err(format!(
                "CPU {}: the guest wrote {} samples and {came} came to the console: lines were lost",
                s.cpu, s.written
            ));
        }
        if s.taken != s.head {
            return Err(format!(
                "CPU {}: the sampler took {} and the ring made {}",
                s.cpu, s.taken, s.head
            ));
        }
    }
    let period = cap.stats.first().map_or(0, |s| s.period);
    let spread = spread_tenths(&cap.samples, period);
    if spread < SPREAD_MIN_TENTHS {
        return Err(format!(
            "the intervals spread over {spread}/10 of the period, under {SPREAD_MIN_TENTHS}/10: no jitter"
        ));
    }
    Ok(format!(
        "{} samples, {HOT} {} and {COLD} {}, {} unresolved, intervals spread {spread}/10 of the period",
        f.total,
        percent(hot, f.total),
        percent(cold, f.total),
        percent(f.unresolved, f.total)
    ))
}

/// The functions of the ELF file `path` as `name`.
pub(crate) fn symbols_of(name: &str, path: &Path) -> Result<Symbols, String> {
    let nm = stdout_of(
        Command::new(llvm_tool("llvm-nm")?)
            .args(["-C", "--print-size", "--defined-only"])
            .arg(path),
    )?;
    let symbols = Symbols::from_nm(name, &nm);
    if symbols.funcs.is_empty() {
        return Err(format!(
            "{}: no function with a size (is the file stripped?)",
            path.display()
        ));
    }
    Ok(symbols)
}

/// `cargo xtask profile`.
pub fn profile(args: &[String]) -> Result<(), String> {
    let usage = "usage: cargo xtask profile LOG [--elf NAME=PATH]... [--image-dir DIR] [--process SERIAL=NAME]... [--console FILE]... [--unnamed NAME] [--top N]";
    let mut log = None;
    let mut elfs: Vec<(String, PathBuf)> = Vec::new();
    let mut names = BTreeMap::new();
    let mut top = 30;
    let mut consoles: Vec<String> = Vec::new();
    let mut unnamed: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let value =
            |it: &mut std::slice::Iter<String>| it.next().cloned().ok_or_else(|| usage.to_owned());
        match a.as_str() {
            "--elf" => {
                let v = value(&mut it)?;
                let (n, p) = v.split_once('=').ok_or(usage)?;
                elfs.push((n.to_owned(), PathBuf::from(p)));
            }
            "--image-dir" => {
                let dir = value(&mut it)?;
                let entries = std::fs::read_dir(&dir).map_err(|e| format!("{dir}: {e}"))?;
                for e in entries {
                    let e = e.map_err(|e| e.to_string())?;
                    if e.path().is_file() {
                        elfs.push((e.file_name().to_string_lossy().into_owned(), e.path()));
                    }
                }
            }
            "--process" => {
                let v = value(&mut it)?;
                let (s, n) = v.split_once('=').ok_or(usage)?;
                names.insert(
                    s.parse::<u16>().map_err(|e| format!("{v}: {e}"))?,
                    n.to_owned(),
                );
            }
            "--console" => consoles.push(value(&mut it)?),
            "--unnamed" => unnamed = Some(value(&mut it)?),
            "--top" => top = value(&mut it)?.parse().map_err(|e| format!("--top: {e}"))?,
            _ if log.is_none() => log = Some(a.clone()),
            _ => return Err(usage.to_owned()),
        }
    }
    let log = log.ok_or(usage)?;
    if elfs.is_empty() {
        return Err(format!("no ELF file given\n{usage}"));
    }
    let images = elfs
        .iter()
        .map(|(n, p)| symbols_of(n, p))
        .collect::<Result<Vec<_>, _>>()?;
    let bytes = std::fs::read(&log).map_err(|e| format!("{log}: {e}"))?;
    if bytes.starts_with(pcfold::MAGIC) {
        // The record of the capture program (`aws bench --profile`): the serials of init's
        // records come from the consoles.
        let mut text = String::new();
        for f in &consoles {
            text.push_str(&std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?);
            text.push('\n');
        }
        print!(
            "{}",
            profile_record(&bytes, &text, &images, &names, unnamed.as_deref(), top)?
        );
        return Ok(());
    }
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let cap = parse(&lines)?;
    print!("{}", render(&cap, &flat(&cap, &images, &names), top));
    Ok(())
}

/// The text of the profile of a record of the capture program: the names of the serials come
/// from `console` (init's report), then from `names`; a serial still without one is `unnamed`.
pub fn profile_record(
    record: &[u8],
    console: &str,
    images: &[Symbols],
    names: &BTreeMap<u16, String>,
    unnamed: Option<&str>,
    top: usize,
) -> Result<String, String> {
    let d = pcfold::decode(record)?;
    let mut all = serials(console);
    all.extend(names.iter().map(|(k, v)| (*k, v.clone())));
    let cap = from_record(&d, BTreeMap::new());
    let mut out = String::new();
    out.push_str(&format!(
        "record: {} entries, addresses cut to {} bytes, {} samples left out for room\n",
        d.entries.len(),
        1u64 << d.shift,
        d.dropped
    ));
    out.push_str(&render_by_image(&cap, images, &all, unnamed, top));
    Ok(out)
}

/// The probe on the kernel `variant` (the profile kernel, or one with a
/// deliberate fault): the text of the verdict, or why it failed.
fn run_probe(variant: Variant) -> Result<String, String> {
    let image = build_boot_image(IMAGE, &PROGRAMS, BOOT_PROFILE)?;
    let kernel = build(variant)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let waited = run.expect_seen("pcp done", TIMEOUT);
    let output = run.stop();
    waited?;
    // The lines stay for `cargo xtask profile`.
    let _ = std::fs::write(target_dir().join("pc-profile.log"), output.lines.join("\n"));
    let cap = parse(&output.lines)?;
    // The copy in the image has no symbols; the linker's file next to it has them and the
    // same addresses.
    let elf = cargo_output(&target_dir(), PROGRAM_TARGET, BOOT_PROFILE, "pc-probe");
    let images = [symbols_of("pc-probe", &elf)?];
    let f = flat(&cap, &images, &BTreeMap::new());
    let report = render(&cap, &f, 8);
    verdict(&cap, &f).map_err(|e| format!("{e}\n{report}"))
}

const CAPTURE_IMAGE: &str = "boot-pc-capture.img";
/// The capture program with its check on: the record `pc-probe` of init's table `table-pc-probe`
/// runs the package `pc-capture`, which spins in the two functions of the probe and captures at
/// once.
const CAPTURE_PROGRAMS: [ImageProgram; 3] = [
    ("init", "init", INIT_STACK_SIZE, &["table-pc-probe"]),
    ("uart", "uart", UART_STACK_SIZE, &[]),
    ("pc-probe", "pc-capture", SVC_STACK_SIZE, &["check"]),
];

/// The verdict on the record the capture program wrote on the console: the number of samples it
/// says it took is the number of samples in the record, the hot function is on top with most of
/// the samples, the cold one is seen, and little is unresolved.
pub fn capture_verdict(cap: &Capture, f: &Flat, reported: u64) -> Result<String, String> {
    let share = |name: &str| {
        f.rows
            .iter()
            .filter(|r| r.function.contains(name))
            .map(|r| r.samples)
            .sum::<u64>()
    };
    let (hot, cold) = (share(HOT), share(COLD));
    if f.total != reported {
        return Err(format!(
            "the program says {reported} samples and the record has {}",
            f.total
        ));
    }
    if f.total < SAMPLES_MIN {
        return Err(format!(
            "{} samples, fewer than {SAMPLES_MIN} for a spin of 1.5 s",
            f.total
        ));
    }
    match f.rows.first() {
        Some(top) if top.function.contains(HOT) => {}
        top => return Err(format!("{HOT} is not on top: {top:?}")),
    }
    if hot * 100 < f.total * HOT_MIN_PERCENT {
        return Err(format!(
            "{HOT} has {} of the samples, under {HOT_MIN_PERCENT}%",
            percent(hot, f.total)
        ));
    }
    if cold * 100 < f.total * COLD_MIN_PERCENT {
        return Err(format!(
            "{COLD} has {} of the samples, under {COLD_MIN_PERCENT}%",
            percent(cold, f.total)
        ));
    }
    if hot * 100 < (hot + cold) * HOT_OF_PAIR_MIN_PERCENT {
        return Err(format!(
            "{HOT} has {} of the samples of the two loops, under {HOT_OF_PAIR_MIN_PERCENT}%",
            percent(hot, hot + cold)
        ));
    }
    if f.unresolved * 100 > f.total * UNRESOLVED_MAX_PERCENT {
        return Err(format!(
            "{} of the samples are unresolved, over {UNRESOLVED_MAX_PERCENT}%",
            percent(f.unresolved, f.total)
        ));
    }
    if cap.stats.is_empty() {
        return Err("the record has no counters of a CPU".to_owned());
    }
    Ok(format!(
        "{} samples, {HOT} {} and {COLD} {}, {} unresolved",
        f.total,
        percent(hot, f.total),
        percent(cold, f.total),
        percent(f.unresolved, f.total)
    ))
}

/// `cargo xtask pc-capture`: the capture program on QEMU gives the record of the profile on the
/// console, in the framing `aws bench` reads, and the host reads it back.
pub fn capture() -> Result<(), String> {
    let image = build_boot_image(CAPTURE_IMAGE, &CAPTURE_PROGRAMS, BOOT_PROFILE)?;
    let kernel = build(Variant::StampsPc)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let waited = run.expect_seen("pcp done", TIMEOUT);
    let output = run.stop();
    waited?;
    let text = output.lines.join("\n");
    let _ = std::fs::write(target_dir().join("pc-capture.log"), &text);
    let record = crate::aws::records(&text)
        .remove("profile.pcf")
        .ok_or("no record profile.pcf came on the console (or its gzip check failed)")?;
    let reported = text
        .lines()
        .find_map(|l| {
            let w: Vec<&str> = l[l.find("pcp capture ")?..].split_whitespace().collect();
            match w.as_slice() {
                ["pcp", "capture", "samples", n, "dropped", d, ..] => {
                    Some(n.parse::<u64>().ok()? - d.parse::<u64>().ok()?)
                }
                _ => None,
            }
        })
        .ok_or("the program printed no `pcp capture` line")?;
    let d = pcfold::decode(&record)?;
    let cap = from_record(&d, BTreeMap::new());
    let elf = cargo_output(&target_dir(), PROGRAM_TARGET, BOOT_PROFILE, "pc-capture");
    let images = [symbols_of("pc-capture", &elf)?];
    let names = BTreeMap::new();
    let mut all = names.clone();
    for p in cap.samples.iter().map(|s| s.process) {
        all.entry(p).or_insert_with(|| "pc-capture".to_owned());
    }
    let f = flat(&cap, &images, &all);
    let report = render_by_image(&cap, &images, &names, Some("pc-capture"), 8);
    let summary = capture_verdict(&cap, &f, reported).map_err(|e| format!("{e}\n{report}"))?;
    println!("pc-capture: {summary} ({} bytes of record)", record.len());
    Ok(())
}

pub fn tail() -> Result<(), String> {
    const READER: &[&str] = if cfg!(feature = "break-tail-short") {
        &["break-tail-short"]
    } else {
        &["tail-probe"]
    };
    const PROGRAMS: [ImageProgram; 4] = [
        (
            "init",
            "init",
            INIT_STACK_SIZE,
            &["table-pc-probe", "timeline"],
        ),
        ("uart", "uart", UART_STACK_SIZE, &[]),
        ("tl-load", "pc-capture", SVC_STACK_SIZE, &["tail-probe"]),
        ("pc-probe", "pc-capture", SVC_STACK_SIZE, READER),
    ];
    let kernel = build(Variant::Stamps)?;
    let image = build_boot_image("boot-trace-tail.img", &PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let waited = run.expect_seen("timeline done", Duration::from_secs(60));
    let text = run.stop().lines.join("\n");
    std::fs::write(target_dir().join("trace-tail.log"), &text).map_err(|e| e.to_string())?;
    waited?;
    let raw = crate::aws::records(&text)
        .remove("timeline.tl")
        .ok_or("missing timeline")?;
    std::fs::write(target_dir().join("tail.tl"), &raw).map_err(|e| e.to_string())?;
    let (report, file) =
        crate::net_trace::perfetto::tail::analyse(&raw, trace::timeline::PROBE_RATE, &[])?;
    println!("{report}");
    if !report
        .lines()
        .skip_while(|l| !l.starts_with("share "))
        .nth(1)
        .is_some_and(|l| l.ends_with("switch pass"))
    {
        return Err("forced long switch pass did not lead the tail".into());
    }
    if !file
        .windows(b"tl-load thread ".len())
        .any(|w| w == b"tl-load thread ")
    {
        return Err("missing paced producer thread descriptor".into());
    }
    std::fs::write(target_dir().join("tail.pftrace"), file).map_err(|e| e.to_string())
}

/// The spinner outranks the victim while init remains able to run.
pub fn flight() -> Result<(), String> {
    const fn programs(broken: bool) -> [ImageProgram; 5] {
        let features: &'static [&str] = if broken {
            &["flight-spinner", "break-flight-empty"]
        } else {
            &["flight-spinner"]
        };
        [
            (
                "init",
                "init",
                INIT_STACK_SIZE,
                &["table-pc-probe", "flight"],
            ),
            ("uart", "uart", UART_STACK_SIZE, &[]),
            ("victim", "pc-capture", SVC_STACK_SIZE, features),
            ("tl-load", "pc-capture", SVC_STACK_SIZE, features),
            ("pc-probe", "pc-capture", SVC_STACK_SIZE, features),
        ]
    }
    const GOOD: [ImageProgram; 5] = programs(false);
    const BAD: [ImageProgram; 5] = programs(true);
    const REQUEST: [ImageProgram; 4] = [
        (
            "init",
            "init",
            INIT_STACK_SIZE,
            &["table-pc-probe", "timeline"],
        ),
        ("uart", "uart", UART_STACK_SIZE, &[]),
        ("tl-load", "pc-capture", SVC_STACK_SIZE, &["flight-request"]),
        (
            "pc-probe",
            "pc-capture",
            SVC_STACK_SIZE,
            &["flight-request"],
        ),
    ];
    let kernel = build(Variant::StampsDetail)?;
    for (name, programs, broken, manual) in [
        ("boot-flight.img", GOOD.as_slice(), false, false),
        ("boot-flight-empty.img", BAD.as_slice(), true, false),
        ("boot-flight-request.img", REQUEST.as_slice(), false, true),
    ] {
        let image = build_boot_image(name, programs, BOOT_PROFILE)?;
        let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
        let waited = run.expect_seen("flight done", Duration::from_secs(25));
        let text = run.stop().lines.join("\n");
        std::fs::write(target_dir().join(format!("{name}.log")), &text)
            .map_err(|e| e.to_string())?;
        waited?;
        if !manual && !text.contains("victim missed its heartbeat while others held its CPUs") {
            return Err("no watchdog starvation".into());
        }
        let record = crate::aws::records(&text)
            .remove("timeline.tl")
            .ok_or("missing flight dump");
        if broken {
            if record.is_ok() || text.contains("STAFETO-BEGIN timeline.tl") {
                return Err("empty control emitted a dump".into());
            }
            println!("flight: missing dump caught");
            continue;
        }
        let data = record?;
        if manual {
            crate::net_trace::perfetto::flight_request(&data)?;
            println!("flight: probe request decoded");
            continue;
        }
        let file = crate::net_trace::perfetto::flight_check(&data)?;
        for (name, bytes) in [("flight.tl", data), ("flight.pftrace", file)] {
            std::fs::write(target_dir().join(name), bytes).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// The writer and reader run in separate address spaces at level two.
pub fn timeline() -> Result<(), String> {
    crate::net_probe::timeline_virtio()?;
    const fn programs(broken: bool) -> [ImageProgram; 4] {
        let features: &'static [&str] = if broken {
            &["timeline", "check", "break-timeline-tail"]
        } else {
            &["timeline", "check"]
        };
        [
            (
                "init",
                "init",
                INIT_STACK_SIZE,
                &["table-pc-probe", "timeline"],
            ),
            ("uart", "uart", UART_STACK_SIZE, &[]),
            ("tl-load", "pc-capture", SVC_STACK_SIZE, features),
            ("pc-probe", "pc-capture", SVC_STACK_SIZE, features),
        ]
    }
    const GOOD: [ImageProgram; 4] = programs(false);
    const BAD: [ImageProgram; 4] = programs(true);
    let kernel = build(Variant::Stamps)?;
    for broken in [false, true] {
        let name = if broken {
            "boot-timeline-break.img"
        } else {
            "boot-timeline.img"
        };
        let image = build_boot_image(name, if broken { &BAD } else { &GOOD }, BOOT_PROFILE)?;
        let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
        let waited = run.expect_seen("timeline done", Duration::from_secs(60));
        let output = run.stop();
        let text = output.lines.join("\n");
        std::fs::write(target_dir().join(format!("{name}.log")), &text)
            .map_err(|e| e.to_string())?;
        waited?;
        let record = crate::aws::records(&text)
            .remove("timeline.tl")
            .ok_or("missing timeline.tl")?;
        let file = crate::net_trace::perfetto::timeline_check(&record, broken)?;
        if !broken {
            std::fs::write(target_dir().join("timeline.tl"), record).map_err(|e| e.to_string())?;
            std::fs::write(target_dir().join("trace.pftrace"), file).map_err(|e| e.to_string())?;
        }
    }
    println!("trace-timeline: CPU and switch slices, final pass and missing-tail control passed");
    Ok(())
}

/// `cargo xtask pc-profile`.
pub fn probe() -> Result<(), String> {
    let summary = run_probe(Variant::StampsPc)?;
    println!("pc-profile: {summary}");
    Ok(())
}

/// `cargo xtask pc-breaks`.
pub fn breaks() -> Result<(), String> {
    for (variant, what) in [
        (Variant::StampsPcAddress, "a wrong address in the sample"),
        (Variant::StampsPcNoJitter, "a fixed period"),
    ] {
        match run_probe(variant) {
            Ok(summary) => {
                return Err(format!("the probe passed with {what}: {summary}"));
            }
            Err(e) => println!(
                "pc-breaks: {what} is caught ({})",
                e.lines().next().unwrap_or("")
            ),
        }
    }
    // The catch-up after a missed deadline needs a miss, which the busy probe has none of: the
    // host test of the sampler catches it.
    for feature in ["break-pc-no-jitter", "break-pc-catch-up"] {
        let mut cmd = crate::cargo();
        cmd.args([
            "test",
            "--package",
            "kcore",
            "--lib",
            "--features",
            feature,
            "stamps::",
        ]);
        match run_cmd(&mut cmd) {
            Ok(()) => {
                return Err(format!(
                    "the host tests of the sampler passed with {feature}"
                ));
            }
            Err(_) => println!("pc-breaks: {feature} is caught by the host tests of the sampler"),
        }
    }
    Ok(())
}

/// The bytes of every section of `elf` that holds code, by name: what
/// `cargo xtask pc-identity` compares.
fn code_sections(elf: &Path) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let headers = stdout_of(
        Command::new(llvm_tool("llvm-objdump")?)
            .args(["-h", "-w"])
            .arg(elf),
    )?;
    // `Idx Name Size VMA LMA Type`: the type TEXT is a section of code.
    let names: Vec<String> = headers
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 5
                && f[0].parse::<u32>().is_ok()
                && f.last() == Some(&"TEXT")
                && f[2] != "00000000")
                .then(|| f[1].to_owned())
        })
        .collect();
    if names.is_empty() {
        return Err(format!("{}: no section with code", elf.display()));
    }
    let scratch = std::env::temp_dir().join(format!("pc-identity-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).map_err(|e| e.to_string())?;
    let mut sections = BTreeMap::new();
    for name in names {
        let out = scratch.join(name.replace('.', "_"));
        run_cmd(
            Command::new(llvm_tool("llvm-objcopy")?)
                .arg(format!("--dump-section={name}={}", out.display()))
                .arg(elf)
                .arg(scratch.join("unused")),
        )?;
        sections.insert(name, std::fs::read(&out).map_err(|e| e.to_string())?);
    }
    let _ = std::fs::remove_dir_all(&scratch);
    Ok(sections)
}

/// Whether `x` and `y` are the same `mov w2, #imm16` with another immediate: how
/// a panic location's line number reaches the code (the argument that follows
/// the file name), the one difference a change of lines makes.
fn is_line_word(x: u32, y: u32) -> bool {
    const MOVZ_W2: u32 = 0x5280_0002;
    const MASK: u32 = 0xffe0_001f;
    x != y && x & MASK == MOVZ_W2 && y & MASK == MOVZ_W2
}

/// The sections of code that differ between two ELF files: names with the
/// length of each side and the first byte that differs. A word that differs
/// only as the line of a panic location (`is_line_word`) is not a difference;
/// the count of those goes back as the second value, so that the report lists
/// it.
pub fn code_differences(
    a: &BTreeMap<String, Vec<u8>>,
    b: &BTreeMap<String, Vec<u8>>,
) -> (Vec<String>, usize) {
    let mut out = Vec::new();
    let mut lines = 0;
    for name in a
        .keys()
        .chain(b.keys())
        .collect::<std::collections::BTreeSet<_>>()
    {
        match (a.get(name), b.get(name)) {
            (Some(x), Some(y)) if x == y => {}
            (Some(x), Some(y)) if x.len() == y.len() && x.len() % 4 == 0 => {
                let word = |s: &[u8], i: usize| u32::from_le_bytes(s[i..i + 4].try_into().unwrap());
                let mut first = None;
                for i in (0..x.len()).step_by(4) {
                    let (p, q) = (word(x, i), word(y, i));
                    if p == q {
                        continue;
                    }
                    if is_line_word(p, q) {
                        lines += 1;
                    } else if first.is_none() {
                        first = Some(i);
                    }
                }
                if let Some(at) = first {
                    out.push(format!("{name}: same length, first difference at {at}"));
                }
            }
            (Some(x), Some(y)) => out.push(format!(
                "{name}: {} and {} bytes, first difference at {}",
                x.len(),
                y.len(),
                x.iter()
                    .zip(y)
                    .position(|(p, q)| p != q)
                    .unwrap_or(x.len().min(y.len()))
            )),
            (x, _) => out.push(format!(
                "{name}: in {} only",
                if x.is_some() { "the base" } else { "this tree" }
            )),
        }
    }
    (out, lines)
}

/// The path of the tree of the base: this tree's path with its last letter
/// changed, so that paths in panic messages keep their length and the
/// layout of the read-only data stays the same.
fn base_tree(root: &Path) -> Result<PathBuf, String> {
    let s = root.to_str().ok_or("the path of the tree is not text")?;
    let last = s.chars().last().ok_or("an empty path")?;
    let swapped = if last == 'b' { 'c' } else { 'b' };
    Ok(PathBuf::from(format!(
        "{}{swapped}",
        &s[..s.len() - last.len_utf8()]
    )))
}

/// Builds the normal kernel and the one of the kernel tests in `tree` with
/// its own target directory, and the code sections of each.
type Sections = BTreeMap<String, Vec<u8>>;

fn built_code(tree: &Path, changed: &[&str]) -> Result<Vec<(String, Sections)>, String> {
    let mut out = Vec::new();
    // The kernel, the kernel with its tests, and the programs that serve the names of the spans
    // (#952): init in its default table and in that of the network, and the process service.
    // `kcore` and `lib/rt` are linked into them.
    let builds: [(&str, &str, Option<&str>, &str); 6] = [
        ("normal", "kernel", None, crate::KERNEL_TARGET),
        ("ktest", "kernel", Some("ktest"), crate::KERNEL_TARGET),
        ("stamps", "kernel", Some("stamps"), crate::KERNEL_TARGET),
        (
            "stamps-pc",
            "kernel",
            Some("stamps,stamps-pc"),
            crate::KERNEL_TARGET,
        ),
        ("init", "init", None, "aarch64-unknown-none"),
        (
            "process service",
            "posix-process-service",
            None,
            "aarch64-unknown-none",
        ),
    ];
    for (label, package, features, target_triple) in builds {
        if changed.contains(&package) {
            continue;
        }
        let target = tree.join("target").join("identity");
        let mut cmd = crate::cargo();
        cmd.current_dir(tree)
            .env("CARGO_TARGET_DIR", &target)
            .args(["build", "--package", package, "--release", "--target"])
            .arg(target_triple);
        if let Some(f) = features {
            cmd.args(["--features", f]);
        }
        run_cmd(&mut cmd)?;
        let elf = target.join(target_triple).join("release").join(package);
        out.push((label.to_owned(), code_sections(&elf)?));
    }
    Ok(out)
}

/// `cargo xtask pc-identity [BASE]`.
pub fn identity(args: &[String]) -> Result<(), String> {
    let base_ref = args.first().map_or("origin/main", String::as_str);
    let here = root();
    // The check proves that the sampler leaves no code in a kernel built without it, by
    // comparing with a base that has the same kernel sources. A tree that changes the kernel
    // on purpose (with its own decision note and review) differs for that reason alone, so the
    // comparison says nothing there and is skipped with a line that names it.
    // A release commit changes the version of the system, which the kernel carries in its code
    // (`uname`); the comparison then differs for that reason alone and is skipped with a line.
    if args.is_empty() && version_differs(&here, base_ref)? {
        println!(
            "pc-identity: the version of the system differs from {base_ref} (a release commit); the comparison applies to trees that keep it, skipped"
        );
        return Ok(());
    }
    if args.is_empty() && kernel_sources_differ(&here, base_ref)? {
        println!(
            "pc-identity: the kernel sources differ from {base_ref}; the comparison applies to trees that keep them, skipped"
        );
        return Ok(());
    }
    let changed = if args.is_empty() {
        program_sources_differ(&here, base_ref)?
    } else {
        Vec::new()
    };
    for program in &changed {
        println!(
            "pc-identity: the sources of {program} differ from {base_ref}; it is left out of the comparison"
        );
    }
    let base = base_tree(&here)?;
    if base.exists() {
        return Err(format!(
            "{} exists: remove the worktree (`git worktree remove`) first",
            base.display()
        ));
    }
    run_cmd(
        Command::new("git")
            .current_dir(&here)
            .args(["worktree", "add", "--detach"])
            .arg(&base)
            .arg(base_ref),
    )?;
    let result = (|| {
        let theirs = built_code(&base, &changed)?;
        let ours = built_code(&here, &changed)?;
        let mut differences = Vec::new();
        let mut line_words = 0;
        for ((label, a), (_, b)) in theirs.iter().zip(&ours) {
            let (hard, lines) = code_differences(a, b);
            line_words += lines;
            for d in hard {
                differences.push(format!("{label}: {d}"));
            }
        }
        if differences.is_empty() {
            let bytes: usize = ours[0].1.values().map(Vec::len).sum();
            let compared: Vec<&str> = ours.iter().map(|(label, _)| label.as_str()).collect();
            println!(
                "pc-identity: executable sections of {} match {base_ref} ({bytes} bytes of code in the normal one; {line_words} words differ only as the line of a panic location)",
                compared.join(", ")
            );
            Ok(())
        } else {
            Err(format!(
                "the code differs from {base_ref}:\n{}",
                differences.join("\n")
            ))
        }
    })();
    let _ = run_cmd(
        Command::new("git")
            .current_dir(&here)
            .args(["worktree", "remove", "--force"])
            .arg(&base),
    );
    result
}

/// The deliberate break of the identity check: the kernel with code the build
/// without the feature must not have has other bytes than the kernel without
/// it, so the check would fail on it.
/// Whether the kernel sources (kernel, karch, kcore, kboot and the linker inputs under them)
/// differ between the working tree and `base_ref`.
fn kernel_sources_differ(here: &std::path::Path, base_ref: &str) -> Result<bool, String> {
    let status = Command::new("git")
        .current_dir(here)
        .args([
            "diff", "--quiet", base_ref, "--", "kernel", "karch", "kcore", "kboot",
        ])
        .status()
        .map_err(|e| format!("git diff: {e}"))?;
    match status.code() {
        Some(0) => Ok(false),
        Some(1) => Ok(true),
        _ => Err(format!("git diff against {base_ref} failed: {status}")),
    }
}

/// The programs among init and the process service whose sources differ from `base_ref`: a tree
/// that changes one of them on purpose differs there for that reason alone, so that program is
/// left out of the comparison and named on a line.
fn program_sources_differ(
    here: &std::path::Path,
    base_ref: &str,
) -> Result<Vec<&'static str>, String> {
    let mut changed = Vec::new();
    for (package, dir) in [
        ("init", "services/init"),
        ("posix-process-service", "services/process"),
    ] {
        let status = Command::new("git")
            .current_dir(here)
            .args(["diff", "--quiet", base_ref, "--", dir])
            .status()
            .map_err(|e| format!("git diff: {e}"))?;
        match status.code() {
            Some(0) => {}
            Some(1) => changed.push(package),
            _ => return Err(format!("git diff against {base_ref} failed: {status}")),
        }
    }
    Ok(changed)
}

/// Whether the `version` of the workspace in `Cargo.toml` differs between the working tree and
/// `base_ref`.
fn version_differs(here: &std::path::Path, base_ref: &str) -> Result<bool, String> {
    let version = |text: &str| {
        text.lines()
            .find(|line| line.trim_start().starts_with("version ="))
            .map(|line| line.trim().to_owned())
    };
    let ours =
        std::fs::read_to_string(here.join("Cargo.toml")).map_err(|e| format!("Cargo.toml: {e}"))?;
    let out = Command::new("git")
        .current_dir(here)
        .args(["show", &format!("{base_ref}:Cargo.toml")])
        .output()
        .map_err(|e| format!("git show: {e}"))?;
    if !out.status.success() {
        return Err(format!("git show {base_ref}:Cargo.toml failed"));
    }
    let theirs = String::from_utf8_lossy(&out.stdout);
    Ok(version(&ours) != version(&theirs))
}

pub fn identity_break() -> Result<(), String> {
    let clean = code_sections(&build(Variant::Normal)?.elf)?;
    let broken = code_sections(&build(Variant::TextBreak)?.elf)?;
    let (d, _) = code_differences(&clean, &broken);
    if d.is_empty() {
        return Err(
            "a kernel with extra code has the same executable bytes: the check is blind".to_owned(),
        );
    }
    println!("pc-identity: a deliberate difference is caught ({})", d[0]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NM: &str = "\
0000000000200000 0000000000000040 T _start
0000000000200100 0000000000000080 t pc_probe::pc_probe_hot
0000000000200200 0000000000000040 t pc_probe::pc_probe_cold
0000000000300000 0000000000000008 D a_datum
0000000000200400 0000000000000000 t no_size
";

    fn cap_of(rows: &[(u64, u16)], ticks: impl Fn(usize) -> u64) -> Capture {
        let mut c = Capture {
            hz: 24_000_000,
            done: true,
            ..Capture::default()
        };
        c.processes.insert(7, "pc-probe".to_owned());
        for (i, &(pc, process)) in rows.iter().enumerate() {
            c.samples.push(Sample {
                cpu: 0,
                ticks: ticks(i),
                pc,
                thread: 3,
                process,
            });
        }
        c.stats.push(CpuStats {
            cpu: 0,
            taken: rows.len() as u64,
            kernel: 0,
            idle: 0,
            period: 24_000,
            head: rows.len() as u64,
            written: rows.len() as u64,
        });
        c
    }

    /// Intervals of 12 000 to 36 000 ticks in a fixed pattern that spreads
    /// like a uniform draw.
    fn jittered(i: usize) -> u64 {
        (0..=i).map(|k| 12_000 + (k as u64 * 7919) % 24_000).sum()
    }

    fn images() -> Vec<Symbols> {
        vec![Symbols::from_nm("pc-probe", NM)]
    }

    fn rows(hot: usize, cold: usize, outside: usize) -> Vec<(u64, u16)> {
        let mut v = vec![(0x200104, 7); hot];
        v.extend(vec![(0x200210, 7); cold]);
        v.extend(vec![(0x500000, 7); outside]);
        v
    }

    fn record_of(rows: &[(u64, u16)]) -> Vec<u8> {
        let mut recs: Vec<pcfold::Rec> = rows
            .iter()
            .map(|&(pc, process)| pcfold::from_words(0, abi::pack_pc(1, pc, 3, process)))
            .collect();
        pcfold::coarsen(&mut recs, 2);
        pcfold::sort(&mut recs);
        let header = pcfold::Header {
            hz: 24_000_000,
            cpus: &[pcfold::Counters {
                taken: rows.len() as u64,
                kernel: 100,
                idle: 5,
                period: 24_000,
                head: rows.len() as u64,
            }],
            dropped: 0,
        };
        let mut buf = vec![0u8; 100_000];
        let n = pcfold::encode(&header, &recs, 2, &mut buf).unwrap();
        buf.truncate(n);
        buf
    }

    #[test]
    fn init_names_the_serials_in_its_report_and_the_last_line_wins() {
        let text = "x\ninit: cost at 1 hz 2\ninit: cost pcserial netd 7\nfoo init: cost pcserial datafsd 9\ninit: cost pcserial netd 8\ninit: cost pcserial bad x\ninit: cost netd 5 1\n";
        let got = serials(text);
        assert_eq!(got.get(&7).map(String::as_str), Some("netd"));
        assert_eq!(got.get(&8).map(String::as_str), Some("netd"));
        assert_eq!(got.get(&9).map(String::as_str), Some("datafsd"));
        assert_eq!(got.len(), 3);
    }

    #[test]
    fn a_record_reads_back_as_the_samples_it_folded_and_the_profile_names_the_images() {
        let mut rows = rows(60, 30, 10);
        rows.extend(vec![(0x200104, 8); 40]);
        let record = record_of(&rows);
        let console = "init: cost pcserial pc-probe 7\n";
        let text = profile_record(
            &record,
            console,
            &images(),
            &BTreeMap::new(),
            Some("pc-probe"),
            5,
        )
        .unwrap();
        assert!(text.contains("samples 140\n"), "{text}");
        // Serial 7 is named by init; serial 8 takes the image of the unnamed.
        assert!(
            text.contains("== pc-probe (processes [7, 8]): 140 samples"),
            "{text}"
        );
        assert!(text.contains("kernel share of the busy time"), "{text}");
        let hot = text.lines().find(|l| l.contains("pc_probe_hot")).unwrap();
        assert!(hot.trim_start().starts_with("100 "), "{hot}");
        assert!(text.contains("unresolved"), "{text}");
        assert!(text.contains("10  "), "{text}");
    }

    #[test]
    fn the_files_of_the_libraries_of_an_image_resolve_its_samples_and_a_short_process_stays_unnamed()
     {
        // The program holds 0x200100.., the library 0x4000000..; serial 8 is a process of 2 of 1000
        // samples (the 50th is the bar), serial 9 one of 1.
        let mut rows = vec![(0x200104, 7); 600];
        rows.extend(vec![(0x4000010, 7); 300]);
        rows.extend(vec![(0x200104, 8); 20]);
        rows.push((0x200104, 9));
        let record = record_of(&rows);
        let lib = Symbols::from_nm(
            "pc-probe+libc.so",
            "0000000004000000 0000000000000100 T memcpy\n",
        );
        let images = [images().remove(0), lib];
        let text =
            profile_record(&record, "", &images, &BTreeMap::new(), Some("pc-probe"), 5).unwrap();
        assert!(text.contains("memcpy [libc.so]"), "{text}");
        assert!(
            text.contains("== pc-probe (processes [7, 8]): 920 samples"),
            "{text}"
        );
        assert!(
            text.contains("== (unnamed) (processes [9]): 1 samples")
                || !text.contains("processes [9]"),
            "{text}"
        );
    }

    #[test]
    fn an_image_the_names_do_not_give_to_a_process_resolves_nothing_of_it() {
        let record = record_of(&rows(50, 0, 0));
        let console = "init: cost pcserial netd 7\n";
        let text = profile_record(&record, console, &images(), &BTreeMap::new(), None, 5).unwrap();
        // Serial 7 is netd, an image the list does not have.
        assert!(
            text.contains("== netd (processes [7]): 50 samples"),
            "{text}"
        );
        assert!(!text.contains("pc_probe_hot"), "{text}");
    }

    #[test]
    fn the_kernel_share_counts_the_deadlines_due_in_the_kernel() {
        let cap = from_record(
            &pcfold::decode(&record_of(&rows(900, 0, 0))).unwrap(),
            BTreeMap::new(),
        );
        // taken 900, kernel 100: a tenth.
        assert_eq!(kernel_share_tenths(&cap), Some(100));
        assert_eq!(kernel_share_tenths(&Capture::default()), None);
    }

    #[test]
    fn the_capture_verdict_passes_a_good_record_and_fails_what_is_wrong_with_it() {
        let good = from_record(
            &pcfold::decode(&record_of(&rows(900, 90, 10))).unwrap(),
            BTreeMap::new(),
        );
        let mut names = BTreeMap::new();
        names.insert(7u16, "pc-probe".to_owned());
        let f = flat(&good, &images(), &names);
        assert!(capture_verdict(&good, &f, 1000).is_ok());
        assert!(capture_verdict(&good, &f, 999).unwrap_err().contains("999"));
        let cold = from_record(
            &pcfold::decode(&record_of(&rows(300, 600, 0))).unwrap(),
            BTreeMap::new(),
        );
        let f = flat(&cold, &images(), &names);
        assert!(
            capture_verdict(&cold, &f, 900)
                .unwrap_err()
                .contains("not on top")
        );
        let few = from_record(
            &pcfold::decode(&record_of(&rows(90, 9, 1))).unwrap(),
            BTreeMap::new(),
        );
        let f = flat(&few, &images(), &names);
        assert!(
            capture_verdict(&few, &f, 100)
                .unwrap_err()
                .contains("fewer than")
        );
        let lost = from_record(
            &pcfold::decode(&record_of(&rows(890, 50, 60))).unwrap(),
            BTreeMap::new(),
        );
        let f = flat(&lost, &images(), &names);
        assert!(
            capture_verdict(&lost, &f, 1000)
                .unwrap_err()
                .contains("unresolved")
        );
    }

    #[test]
    fn symbols_hold_the_addresses_of_their_functions_only() {
        let s = &images()[0];
        assert_eq!(s.lookup(0x200104), Some("pc_probe::pc_probe_hot"));
        assert_eq!(s.lookup(0x200180), None);
        assert_eq!(s.lookup(0x2001ff), None);
        assert_eq!(s.lookup(0x200200), Some("pc_probe::pc_probe_cold"));
        assert_eq!(s.lookup(0x300000), None);
        assert_eq!(s.lookup(0x1fffff), None);
        assert_eq!(s.lookup(0x200400), None);
    }

    #[test]
    fn a_capture_parses_from_console_lines() {
        let w = abi::pack_pc(5, 0x200104, 3, 7);
        let lines: Vec<String> = [
            "boot noise".to_owned(),
            "pcp hz 24000000".to_owned(),
            "[0.1] pcp proc 7 pc-probe".to_owned(),
            format!("pcp rec 0 {:x} {:x}\r", w[0], w[1]),
            "pcp stats 0 1 2 3 24000 1 1".to_owned(),
            "pcp done".to_owned(),
        ]
        .to_vec();
        let c = parse(&lines).unwrap();
        assert_eq!(c.hz, 24_000_000);
        assert_eq!(c.processes[&7], "pc-probe");
        assert_eq!(
            c.samples,
            [Sample {
                cpu: 0,
                ticks: 5,
                pc: 0x200104,
                thread: 3,
                process: 7
            }]
        );
        assert_eq!(
            (c.stats[0].kernel, c.stats[0].idle, c.stats[0].head),
            (2, 3, 1)
        );
        assert!(c.done);
        assert!(parse(&["pcp rec 0 zz 1".to_owned()]).is_err());
        assert!(parse(&["pcp error serial Foo".to_owned()]).is_err());
    }

    #[test]
    fn the_flat_profile_counts_functions_and_the_unresolved_in_the_total() {
        let c = cap_of(&rows(90, 8, 2), jittered);
        let f = flat(&c, &images(), &BTreeMap::new());
        assert_eq!(f.total, 100);
        assert_eq!(f.unresolved, 2);
        assert_eq!(f.rows[0].samples, 90);
        assert!(f.rows[0].function.contains("hot"));
        let text = render(&c, &f, 5);
        assert!(
            text.contains("90.00  pc_probe::pc_probe_hot (pc-probe)"),
            "{text}"
        );
        assert!(text.contains("2.00  unresolved"), "{text}");
    }

    #[test]
    fn a_process_takes_the_image_it_is_named_for_and_a_wrong_name_resolves_nothing() {
        let c = cap_of(&rows(10, 0, 0), jittered);
        let wrong = BTreeMap::from([(7u16, "other".to_owned())]);
        assert_eq!(flat(&c, &images(), &wrong).unresolved, 10);
        // Two images that both hold the address and no name: ambiguous.
        let two = vec![Symbols::from_nm("a", NM), Symbols::from_nm("b", NM)];
        let mut c = cap_of(&rows(10, 0, 0), jittered);
        c.processes.clear();
        assert_eq!(flat(&c, &two, &BTreeMap::new()).unresolved, 10);
        let named = BTreeMap::from([(7u16, "b".to_owned())]);
        assert_eq!(flat(&c, &two, &named).unresolved, 0);
    }

    #[test]
    fn the_probe_passes_a_good_capture() {
        let c = cap_of(&rows(900, 90, 10), jittered);
        let f = flat(&c, &images(), &BTreeMap::new());
        let said = verdict(&c, &f).unwrap();
        assert!(said.contains("1000 samples"), "{said}");
    }

    #[test]
    fn the_probe_fails_what_a_broken_sampler_makes() {
        let good = rows(900, 90, 10);
        // The cold function on top.
        let c = cap_of(&rows(90, 900, 10), jittered);
        assert!(verdict(&c, &flat(&c, &images(), &BTreeMap::new())).is_err());
        // The addresses shifted: nothing resolves.
        let shifted: Vec<(u64, u16)> = good.iter().map(|&(pc, p)| (pc + 0x10_0000, p)).collect();
        let c = cap_of(&shifted, jittered);
        assert!(verdict(&c, &flat(&c, &images(), &BTreeMap::new())).is_err());
        // A fixed period.
        let c = cap_of(&good, |i| i as u64 * 24_000);
        let e = verdict(&c, &flat(&c, &images(), &BTreeMap::new())).unwrap_err();
        assert!(e.contains("no jitter"), "{e}");
        // Too few samples.
        let c = cap_of(&good[..100], jittered);
        assert!(verdict(&c, &flat(&c, &images(), &BTreeMap::new())).is_err());
        // The ring lost samples the sampler took.
        let mut c = cap_of(&good, jittered);
        c.stats[0].taken += 1;
        assert!(verdict(&c, &flat(&c, &images(), &BTreeMap::new())).is_err());
        // The console lost a line.
        let mut c = cap_of(&good, jittered);
        c.stats[0].written += 1;
        let e = verdict(&c, &flat(&c, &images(), &BTreeMap::new())).unwrap_err();
        assert!(e.contains("lines were lost"), "{e}");
        // A second process.
        let mut c = cap_of(&good, jittered);
        for s in c.samples.iter_mut().take(100) {
            s.process = 9;
        }
        assert!(verdict(&c, &flat(&c, &images(), &BTreeMap::new())).is_err());
    }

    #[test]
    fn a_uniform_draw_spreads_and_a_fixed_period_does_not() {
        let jittered: Vec<Sample> = cap_of(&rows(500, 0, 0), jittered).samples;
        assert!(spread_tenths(&jittered, 24_000) >= SPREAD_MIN_TENTHS);
        let fixed: Vec<Sample> = cap_of(&rows(500, 0, 0), |i| i as u64 * 24_000).samples;
        assert_eq!(spread_tenths(&fixed, 24_000), 0);
    }

    #[test]
    fn code_differences_name_the_section_and_the_first_byte() {
        let a = BTreeMap::from([(".text".to_owned(), vec![1, 2, 3])]);
        let b = BTreeMap::from([(".text".to_owned(), vec![1, 9, 3])]);
        assert!(code_differences(&a, &a).0.is_empty());
        let d = code_differences(&a, &b).0;
        assert_eq!(d.len(), 1);
        assert!(d[0].contains(".text") && d[0].ends_with("at 1"), "{d:?}");
        let c = BTreeMap::from([(".text".to_owned(), vec![1, 2, 3, 4])]);
        assert_eq!(code_differences(&a, &c).0.len(), 1);
        assert_eq!(code_differences(&a, &BTreeMap::new()).0.len(), 1);
    }

    #[test]
    fn a_changed_line_of_a_panic_location_is_no_difference_and_other_code_is() {
        // mov w2, #0x45b and mov w2, #0x46c, then nop.
        let mov = |imm: u32| (0x5280_0002u32 | imm << 5).to_le_bytes();
        let nop = 0xd503_201fu32.to_le_bytes();
        let make = |imm: u32| {
            let mut v = mov(imm).to_vec();
            v.extend(nop);
            BTreeMap::from([(".text".to_owned(), v)])
        };
        assert_eq!(code_differences(&make(0x45b), &make(0x46c)), (vec![], 1));
        // The same length with another instruction is a difference.
        let mut other = make(0x45b);
        other.get_mut(".text").unwrap()[4..8].copy_from_slice(&mov(1));
        assert_eq!(code_differences(&make(0x45b), &other).0.len(), 1);
        // A mov into another register is not a line.
        let mut w3 = make(0x45b);
        w3.get_mut(".text").unwrap()[..4]
            .copy_from_slice(&(0x5280_0003u32 | 0x46c << 5).to_le_bytes());
        assert_eq!(code_differences(&make(0x45b), &w3).0.len(), 1);
    }

    #[test]
    fn the_base_tree_keeps_the_length_of_the_path() {
        let b = base_tree(Path::new("/x/t953")).unwrap();
        assert_eq!(b, Path::new("/x/t95b"));
        assert_eq!(base_tree(Path::new("/x/ab")).unwrap(), Path::new("/x/ac"));
    }
}
