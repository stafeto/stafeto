// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask core FILE` opens the core of a crashed program in a
//! debugger with the program's symbols (docs/crash-core.md). FILE is a core
//! file, or a log of the console with the lines of a dump (elfcore::text).

use elfcore::text::{self, Parsed};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const USAGE: &str = "core FILE [--exe ELF] [--pid N] [--batch]";

/// The dumps a log of the console holds, each with its PID; a dump with a
/// line lost or damaged is an error that names it.
pub fn from_log(log: &str) -> Vec<(u32, Result<Vec<u8>, String>)> {
    let mut open: BTreeMap<u32, (Vec<u8>, u64, Option<String>)> = BTreeMap::new();
    let mut done = Vec::new();
    for line in log.lines() {
        let Some((pid, parsed)) = text::parse(line) else {
            continue;
        };
        match parsed {
            Parsed::Begin => {
                open.insert(pid, (Vec::new(), 0, None));
            }
            Parsed::Data { number, base64 } => {
                let Some((bytes, next, error)) = open.get_mut(&pid) else {
                    continue;
                };
                let mut chunk = [0; text::LINE];
                match text::decode(base64, &mut chunk) {
                    Some(n) if number == *next => bytes.extend_from_slice(&chunk[..n]),
                    _ => {
                        error.get_or_insert(format!("line {next} of the dump is lost or damaged"));
                    }
                }
                *next += 1;
            }
            Parsed::End { bytes: len, crc } => {
                let Some((bytes, _, mut error)) = open.remove(&pid) else {
                    continue;
                };
                if bytes.len() as u64 != len || text::crc32(0, &bytes) != crc {
                    error.get_or_insert("the dump's length or checksum differs".to_owned());
                }
                done.push((pid, error.map_or(Ok(bytes), Err)));
            }
        }
    }
    done.extend(
        open.into_keys()
            .map(|pid| (pid, Err("the dump has no end line".to_owned()))),
    );
    done
}

/// What a core says about its process.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub name: String,
    pub entry: u64,
    pub threads: usize,
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The name, the entry point and the number of threads of a core; None for
/// a file that is no ELF core.
pub fn summary(core: &[u8]) -> Option<Summary> {
    if core.get(..4)? != b"\x7fELF" || u32_at(core, 16)? & 0xffff != 4 {
        return None;
    }
    let phoff = u64_at(core, 32)? as usize;
    let count = (u32_at(core, 56)? & 0xffff) as usize;
    let mut out = Summary::default();
    for i in 0..count {
        let header = core.get(phoff + 56 * i..)?;
        if u32_at(header, 0)? != 4 {
            continue;
        }
        let (mut at, size) = (u64_at(header, 8)? as usize, u64_at(header, 32)? as usize);
        let end = (at + size).min(core.len());
        while at + 12 <= end {
            let (name, desc) = (u32_at(core, at)? as usize, u32_at(core, at + 4)? as usize);
            let kind = u32_at(core, at + 8)?;
            let body = at + 12 + name.next_multiple_of(4);
            let body_bytes = core.get(body..body + desc)?;
            match kind {
                1 => out.threads += 1,
                3 => {
                    let field = body_bytes.get(40..56)?;
                    let len = field.iter().position(|&b| b == 0).unwrap_or(16);
                    out.name = String::from_utf8_lossy(&field[..len]).into_owned();
                }
                6 => {
                    for pair in body_bytes.as_chunks::<16>().0 {
                        if u64_at(pair, 0)? == 9 {
                            out.entry = u64_at(pair, 8)?;
                        }
                    }
                }
                _ => {}
            }
            at = body + desc.next_multiple_of(4);
        }
    }
    Some(out)
}

/// The entry point of an ELF executable.
fn entry_of(path: &Path) -> Option<u64> {
    use std::io::Read;
    let mut header = [0; 32];
    std::fs::File::open(path)
        .ok()?
        .read_exact(&mut header)
        .ok()?;
    let kind = u16::from_le_bytes([header[16], header[17]]);
    (header[..4] == *b"\x7fELF" && kind == 2).then(|| u64_at(&header, 24))?
}

/// The programs under `target` with the entry point of the core; those with
/// its name alone when some have it.
fn programs(target: &Path, summary: &Summary) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for profile in std::fs::read_dir(target).into_iter().flatten().flatten() {
        for file in std::fs::read_dir(profile.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            let path = file.path();
            if path.is_file() && entry_of(&path) == Some(summary.entry) {
                found.push(path);
            }
        }
    }
    let named = |p: &PathBuf| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(&summary.name) && !summary.name.is_empty())
    };
    if found.iter().any(named) {
        found.retain(named);
    }
    found.sort();
    found
}

/// The debugger of the host: lldb (also under the names of the LLVM
/// packages), then gdb.
pub fn debugger() -> Result<(PathBuf, bool), String> {
    let names = ["lldb", "lldb-23", "gdb-multiarch", "gdb"];
    names
        .iter()
        .find(|name| {
            Command::new(name)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        })
        .map(|name| (PathBuf::from(name), name.starts_with("lldb")))
        .ok_or_else(|| "no debugger: install lldb or gdb".to_owned())
}

/// The command that opens `core` of `exe` and shows every thread's
/// backtrace; with `batch` it ends there.
pub fn open(core: &Path, exe: &Path, batch: bool) -> Result<Command, String> {
    let (program, lldb) = debugger()?;
    let mut cmd = Command::new(program);
    if lldb {
        cmd.arg("--no-lldbinit");
        if batch {
            cmd.arg("--batch");
        }
        cmd.arg("--core").arg(core);
        cmd.args(["-o", "thread backtrace all"]).arg(exe);
    } else {
        if batch {
            cmd.arg("--batch");
        }
        cmd.args(["-nx", "-ex", "thread apply all backtrace"]);
        cmd.arg(exe).arg(core);
    }
    Ok(cmd)
}

/// `cargo xtask core`.
pub fn command(root: &Path, args: &[String]) -> Result<(), String> {
    let (mut file, mut exe, mut pid, mut batch) = (None, None, None, false);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--exe" => exe = Some(PathBuf::from(args.next().ok_or(USAGE)?)),
            "--pid" => {
                pid = Some(
                    args.next()
                        .and_then(|p| p.parse::<u32>().ok())
                        .ok_or(USAGE)?,
                )
            }
            "--batch" => batch = true,
            _ if file.is_none() => file = Some(PathBuf::from(arg)),
            _ => return Err(USAGE.to_owned()),
        }
    }
    let file = file.ok_or(USAGE)?;
    let bytes = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    let (path, core) = if bytes.starts_with(b"\x7fELF") {
        (file, bytes)
    } else {
        let dumps = from_log(&String::from_utf8_lossy(&bytes));
        let held: Vec<u32> = dumps.iter().map(|d| d.0).collect();
        let (number, dump) = dumps
            .into_iter()
            .rev()
            .find(|d| pid.is_none_or(|p| p == d.0))
            .ok_or_else(|| format!("no dump of that process; the log has {held:?}"))?;
        let core = dump.map_err(|e| format!("the dump of process {number}: {e}"))?;
        let path = root.join(format!("target/core/core.{number}"));
        write(&path, &core)?;
        println!("{} from the log (dumps of {held:?})", path.display());
        (path, core)
    };
    let summary = summary(&core).ok_or("the file is no ELF core")?;
    let exe = match exe {
        Some(exe) => exe,
        None => {
            let found = programs(&root.join("target/aarch64-unknown-none"), &summary);
            match found.as_slice() {
                [exe] => exe.clone(),
                [] => {
                    return Err(format!(
                        "no program under target/aarch64-unknown-none has the entry point {:#x} of {}: name it with --exe",
                        summary.entry, summary.name
                    ));
                }
                _ => {
                    return Err(format!(
                        "several programs fit, name one with --exe: {found:?}"
                    ));
                }
            }
        }
    };
    println!(
        "{}: {} threads, symbols from {}",
        summary.name,
        summary.threads,
        exe.display()
    );
    let status = open(&path, &exe, batch)?
        .status()
        .map_err(|e| format!("the debugger did not start: {e}"))?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| format!("the debugger ended with {status}"))
}

/// Writes a core for its owner alone: it holds the secrets of its process.
pub fn write(path: &Path, core: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let failed = |e: std::io::Error| format!("{}: {e}", path.display());
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(failed)?;
    }
    let _ = std::fs::remove_file(path);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| file.write_all(core))
        .map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elfcore::{Info, PAGE, Region, Room, Run, Sink, Stopped, Target, Thread};

    struct Two;
    impl Target for Two {
        fn threads(&self) -> usize {
            2
        }
        fn thread(&self, index: usize) -> Thread {
            Thread::new(index as u32 + 1)
        }
        fn regions(&self, _: &mut dyn FnMut(Region)) {}
        fn page(&self, _: u64, _: &mut [u8; PAGE]) -> bool {
            false
        }
    }
    struct Bytes(Vec<u8>);
    impl Sink for Bytes {
        fn write(&mut self, bytes: &[u8]) -> Result<(), Stopped> {
            self.0.extend_from_slice(bytes);
            Ok(())
        }
    }

    fn core() -> Vec<u8> {
        let info = Info {
            pid: 5,
            ppid: 1,
            uid: 0,
            gid: 0,
            signal: 11,
            code: 1,
            address: 0,
            name: b"two",
            entry: 0x1234,
            phdr: 0,
        };
        let mut sink = Bytes(Vec::new());
        let room = Room {
            runs: &mut [Run::default(); 1],
            page: &mut [0; PAGE],
        };
        elfcore::write(&info, &Two, room, &mut sink).unwrap();
        sink.0
    }

    #[test]
    fn a_core_tells_its_name_entry_and_threads() {
        assert_eq!(
            summary(&core()),
            Some(Summary {
                name: "two".to_owned(),
                entry: 0x1234,
                threads: 2
            })
        );
        assert_eq!(summary(b"\x7fELF"), None);
    }

    #[test]
    fn a_log_gives_its_dumps_and_names_a_lost_line() {
        let core = core();
        let mut log = String::from("stafeto booting\n");
        let mut batch = [0; 4096];
        let mut lines = text::Lines::begin(5, &mut batch, |b| {
            log.push_str(std::str::from_utf8(b).unwrap());
            Ok(())
        })
        .unwrap();
        lines.write(&core).unwrap();
        lines.end().unwrap();
        assert_eq!(from_log(&log), [(5, Ok(core))]);
        let lost: String = log
            .lines()
            .filter(|l| !l.starts_with("core-dump 5 1 "))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(
            from_log(&lost),
            [(5, Err("line 1 of the dump is lost or damaged".to_owned()))]
        );
    }
}
