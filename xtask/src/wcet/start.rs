// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Direct paths on the caller's stack. An indirect transfer (including
//! stafeto_call_on to the private exec stack) is a boundary of this check.
use super::{Frames, Image, Walk, path_text};
use crate::{
    BUILD_LOCK, PROGRAM_TARGET, Profile, cargo, cargo_output, disasm, run_cmd, target_dir,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

const ROOTS: [&str; 4] = ["posix_spawn", "posix_spawnp", "execve", "fork"];
// rt::upcall::FRAME_SIZE and posix_abi::altstack::RESERVE.
const SIGNAL: u64 = 1904 + 4096;
// Direct paths can include mutually exclusive branches. These baselines
// track code growth. The painted guest stack measures actual use.
const BASE: [[u64; 4]; 2] = [[71168, 72480, 64304, 25792], [66528, 67840, 56832, 26672]];
const MARGIN: u64 = 512;
// The entries of the two stacks of a core dump (posix_abi::coredump), each
// with the size of its stack: what follows the switch to a stack is checked
// against that stack alone.
const DUMP: [(&str, u64); 2] = [
    ("stafeto_core_prepare", 24 * 1024),
    ("stafeto_core_take", 128 * 1024),
];

pub fn start_stack() -> Result<(), String> {
    crate::libc_so()?;
    let target = target_dir();
    let program = "posix-data-probe";
    let elf = cargo_output(&target, PROGRAM_TARGET, Profile::Release, program);
    let _guard = BUILD_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut build = cargo();
    build.args([
        "build",
        "--locked",
        "--release",
        "--target",
        PROGRAM_TARGET,
        "-p",
        program,
    ]);
    run_cmd(&mut build)?;
    let mut errors = Vec::new();
    for (path, base) in [&elf, &target.join("libc-so/libc.so")]
        .into_iter()
        .zip(BASE)
    {
        if let Err(error) = check(path, base) {
            errors.push(error);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

type Sites = BTreeMap<(String, String), usize>;

fn caller_name(name: &str) -> String {
    let name = name.split_once(" (.").map_or(name, |(base, _)| base);
    let name = name.split_once(".llvm.").map_or(name, |(base, _)| base);
    let name = match name.rsplit_once("::h") {
        Some((base, hash)) if hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()) => {
            base
        }
        _ => name,
    };
    // relibc's prefix keeps LLVM from demangling the Rust v0 crate path.
    if name.starts_with("__relibc__R")
        && let Some((prefix, rest)) = name.split_once("Cs")
        && let Some((_, path)) = rest.split_once('_')
    {
        return format!("{prefix}C{path}");
    }
    name.to_owned()
}

fn allowances(elf: &str) -> Result<Sites, String> {
    let mut sites = BTreeMap::new();
    for line in include_str!("start-indirect.txt")
        .lines()
        .filter(|s| !s.starts_with('#'))
    {
        let fields: Vec<_> = line.split(" | ").collect();
        let [image, op, count, caller, reason] = fields.as_slice() else {
            return Err(format!("bad startup site: {line}"));
        };
        if reason.trim().is_empty() {
            return Err(format!("startup site needs a reason: {line}"));
        }
        if *image == elf {
            let count = count
                .parse::<usize>()
                .map_err(|_| format!("bad count: {line}"))?;
            if count == 0
                || sites
                    .insert((caller.to_string(), op.to_string()), count)
                    .is_some()
            {
                return Err(format!("empty or duplicate startup allowance: {line}"));
            }
        }
    }
    Ok(sites)
}

fn check(path: &Path, base: [u64; 4]) -> Result<(), String> {
    let mut image = Image::load(path)?;
    let elf = path.file_name().unwrap().to_string_lossy();
    let mut sites = allowances(&elf)?;
    let mut failures = Vec::new();
    let mut report = String::new();
    for function in &mut image.functions {
        let name = &function.name;
        if name.contains("::panicking::")
            || name.contains("rust_begin_unwind")
            || name.contains("4core9panicking")
            || name == "relibc_panic"
        {
            function.insns.clear();
        }
    }
    let mut reached = BTreeSet::new();
    let mut entries = Vec::new();
    for symbol in ROOTS {
        let f = image
            .by_name(symbol)
            .ok_or_else(|| format!("{}: missing {symbol}", path.display()))?;
        reached.extend(image.reachable(f));
        entries.push((symbol, f));
    }
    let mut dumps = Vec::new();
    for (symbol, size) in DUMP {
        let f = image
            .by_name(symbol)
            .ok_or_else(|| format!("{}: missing {symbol}", path.display()))?;
        reached.extend(image.reachable(f));
        dumps.push((symbol, f, size));
    }
    let mut frames = Frames {
        sizes: BTreeMap::new(),
    };
    for &f in &reached {
        let function = &image.functions[f];
        if function.insns.is_empty() {
            let _ = writeln!(report, "panic boundary: {}", function.name);
        }
        let instructions = function
            .insns
            .iter()
            // The remaining pushes use the stack supplied by the caller.
            .take_while(|i| {
                !(function.name == "stafeto_call_on"
                    && i.mnemonic == "mov"
                    && i.operands == "sp, x0")
            })
            .map(|i| (i.mnemonic.as_str(), i.operands.as_str()));
        let size = disasm::fixed_frame(instructions, &function.name)?;
        frames.sizes.insert(function.start, size as u64);
        let calls = image.callees(f);
        for (addr, op) in calls.indirect {
            let offset = addr - function.start;
            let caller = caller_name(&function.name);
            let line = format!("{addr:#x} {op} {offset:#x} {caller}");
            let _ = writeln!(report, "{line}");
            match sites.get_mut(&(caller, op)) {
                Some(n) if *n > 0 => *n -= 1,
                _ => failures.push(format!("{elf}: unreviewed indirect transfer: {line}")),
            }
        }
        for addr in calls.stray {
            failures.push(format!(
                "{elf}: {addr:#x} unknown target in {}",
                image.label(f)
            ));
        }
    }
    for ((symbol, f), measured) in entries.into_iter().zip(base) {
        let limit = measured + MARGIN;
        let mut walk = Walk {
            image: &image,
            frames: &frames,
            memo: BTreeMap::new(),
            on_path: Vec::new(),
            recursion: BTreeSet::new(),
        };
        let (depth, chain) = walk.deepest(f);
        let total = depth + SIGNAL;
        let line = format!(
            "{} {symbol}: {depth} + {SIGNAL} = {total} bytes (limit {limit})",
            path.display()
        );
        println!("{line}");
        let detail = format!("{line}\n{}", path_text(&image, &frames, &chain));
        if total > limit {
            failures.push(format!(
                "{detail}A larger budget needs a reason in the pull request."
            ));
        }
        report.push_str(&detail);
        for cycle in walk.recursion {
            let _ = writeln!(
                report,
                "recursion counted once:\n{}",
                path_text(&image, &frames, &cycle)
            );
        }
    }
    for (symbol, f, size) in dumps {
        let mut walk = Walk {
            image: &image,
            frames: &frames,
            memo: BTreeMap::new(),
            on_path: Vec::new(),
            recursion: BTreeSet::new(),
        };
        let (depth, chain) = walk.deepest(f);
        let total = depth + SIGNAL;
        let line = format!(
            "{} {symbol}: {depth} + {SIGNAL} = {total} bytes (stack {size})",
            path.display()
        );
        println!("{line}");
        let detail = format!("{line}\n{}", path_text(&image, &frames, &chain));
        if total > size {
            failures.push(format!("{detail}The stack of the dump is too small."));
        }
        report.push_str(&detail);
    }
    let output = target_dir().join(format!("start-stack-{elf}.txt"));
    let part = output.with_extension(format!("{}.part", crate::unique_id()));
    std::fs::write(&part, report)
        .and_then(|()| std::fs::rename(&part, &output))
        .map_err(|e| e.to_string())?;
    println!("Paths and unresolved transfers: {}", output.display());
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n"))
    }
}
