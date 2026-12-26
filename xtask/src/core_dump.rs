// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask core FILE` opens the core of a crashed program in a
//! debugger with the program's symbols (docs/crash-core.md). FILE is a core
//! file, or a log of the console with the lines of a dump (elfcore::text).

use crate::debug_target::{self, Process};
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
/// backtrace; with `batch` it ends there. `library` is the shared C library
/// and what to add to its addresses.
pub fn open(
    core: &Path,
    exe: &Path,
    library: Option<(&Path, u64)>,
    batch: bool,
) -> Result<Command, String> {
    let (program, lldb) = debugger()?;
    let mut cmd = Command::new(program);
    if lldb {
        cmd.arg("--no-lldbinit");
        if batch {
            cmd.arg("--batch");
        }
        cmd.arg("--core").arg(core);
        if let Some((path, slide)) = library {
            let path = path.display();
            cmd.arg("-o")
                .arg(format!("target modules add \"{path}\""))
                .arg("-o")
                .arg(format!(
                    "target modules load --file \"{path}\" --slide {slide:#x}"
                ));
        }
        cmd.args(["-o", "thread backtrace all"]).arg(exe);
    } else {
        if batch {
            cmd.arg("--batch");
        }
        // A core of stafeto names no system, and gdb opens one as of Linux,
        // whose layout it has.
        cmd.arg("-nx").args(["-iex", "set osabi GNU/Linux"]);
        if let Some((path, slide)) = library {
            cmd.arg("-ex").arg(format!(
                "add-symbol-file \"{}\" -o {slide:#x}",
                path.display()
            ));
        }
        cmd.args(["-ex", "thread apply all backtrace"]);
        cmd.arg(exe).arg(core);
    }
    Ok(cmd)
}

/// The program of `process`: `named`, or the one file of the checkout with
/// its entry point and its code. A file of another build is said aloud.
fn program(root: &Path, process: &Process, named: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(exe) = named {
        if !debug_target::same_code(&exe, process.program_code) {
            eprintln!(
                "warning: {} is of another build than the process: the backtraces may be wrong",
                exe.display()
            );
        }
        return Ok(exe);
    }
    let found = debug_target::find(&debug_target::program_directories(root), process);
    let Process { name, entry, .. } = process;
    match (found.same.as_slice(), found.other.as_slice()) {
        ([exe], _) => Ok(exe.clone()),
        ([], []) => Err(format!(
            "no program under target has the entry point {entry:#x} of {name}: name it with --exe"
        )),
        ([], other) => Err(format!(
            "the programs with the entry point of {name} are of another build: {other:?}; \
             build the one that ran, or name a file with --exe"
        )),
        (same, _) => Err(format!(
            "several programs fit, name one with --exe: {same:?}"
        )),
    }
}

/// The shared C library of a process that has one, and what to add to the
/// addresses of its file.
fn library(root: &Path, process: &Process) -> Option<(PathBuf, u64)> {
    if process.base == 0 {
        return None;
    }
    let path = root.join(debug_target::LIBRARY);
    let Ok(elf) = std::fs::read(&path) else {
        eprintln!(
            "warning: no {}: the frames of the C library have no names",
            path.display()
        );
        return None;
    };
    if process.library_code.is_some() && debug_target::code_of(&elf) != process.library_code {
        eprintln!(
            "warning: {} is of another build than the process: its frames may be wrong",
            path.display()
        );
    }
    let slide = process.base - debug_target::first_address(&elf)?;
    Some((path, slide))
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
    let process = debug_target::read(&core).ok_or("the file is no ELF core")?;
    let exe = program(root, &process, exe)?;
    let library = library(root, &process);
    println!(
        "{}: {} threads, symbols from {}",
        process.name,
        process.threads.len(),
        exe.display()
    );
    let library = library.as_ref().map(|(p, slide)| (p.as_path(), *slide));
    let status = open(&path, &exe, library, batch)?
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
    use elfcore::{CodeId, Info, PAGE, Region, Room, Run, Sink, Stopped, Target, Thread};

    struct Two;
    impl Target for Two {
        fn threads(&self) -> usize {
            2
        }
        fn thread(&self, index: usize) -> Thread {
            let mut t = Thread::new(index as u32 + 1);
            t.x[30] = 30;
            t.sp = 31;
            t.pc = 32;
            t.tls = 33;
            t.vectors[31] = 34;
            t.fpcr = 35;
            t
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
            base: 0x400_0000,
            program_code: Some(CodeId { crc: 1, len: 2 }),
            library_code: None,
        };
        let mut sink = Bytes(Vec::new());
        let room = Room {
            runs: &mut [Run::default(); 1],
            page: &mut [0; PAGE],
            limit: u64::MAX,
        };
        elfcore::write(&info, &Two, room, &mut sink).unwrap();
        sink.0
    }

    #[test]
    fn a_core_tells_its_process_and_the_registers_of_its_threads() {
        let process = debug_target::read(&core()).unwrap();
        assert_eq!(
            (process.name.as_str(), process.entry, process.base),
            ("two", 0x1234, 0x400_0000)
        );
        assert_eq!(process.program_code, Some(CodeId { crc: 1, len: 2 }));
        assert_eq!(process.library_code, None);
        assert_eq!(process.threads.len(), 2);
        let t = &process.threads[1];
        assert_eq!(
            (t.tid, t.x[30], t.sp, t.pc, t.tls, t.vectors[31], t.fpcr),
            (2, 30, 31, 32, 33, 34, 35)
        );
        assert!(debug_target::read(b"\x7fELF").is_none());
    }

    /// An ELF executable with the entry 0x1234 and `code` as its one
    /// segment of code.
    fn elf(code: &[u8]) -> Vec<u8> {
        let mut file = vec![0u8; 120];
        file[..4].copy_from_slice(b"\x7fELF");
        file[16] = 2;
        file[24..32].copy_from_slice(&0x1234u64.to_le_bytes());
        file[32..40].copy_from_slice(&64u64.to_le_bytes());
        file[56] = 1;
        file[64] = 1;
        file[68] = 5;
        file[72..80].copy_from_slice(&120u64.to_le_bytes());
        file[96..104].copy_from_slice(&(code.len() as u64).to_le_bytes());
        file.extend_from_slice(code);
        file
    }

    #[test]
    fn a_program_of_another_build_is_told_apart() {
        let directory = std::env::temp_dir().join(format!("stafeto-core-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("two"), elf(b"built")).unwrap();
        std::fs::write(directory.join("two-old"), elf(b"older")).unwrap();
        let process = Process {
            name: "two".to_owned(),
            entry: 0x1234,
            program_code: debug_target::code_of(&elf(b"built")),
            ..Process::default()
        };
        let found = debug_target::find(std::slice::from_ref(&directory), &process);
        let _ = std::fs::remove_dir_all(&directory);
        assert_eq!(found.same, [directory.join("two")]);
        assert_eq!(found.other, [directory.join("two-old")]);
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
