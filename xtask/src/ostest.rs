// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask os-test`: the io, malloc, process, signal and pty suites of
//! os-test and the tests of its basic suite that start programs (spawn,
//! exec, fork; tools/build-os-test.py) on relibc. The tests of a suite are files of one boot's RAM service, and
//! the runner (tests/os-test-run) starts each as misc/run.sh does and marks
//! its output (`@@os-test begin NAME`, `@@os-test end NAME exit N`); `ci`
//! reads a test's outcome between the marks: what misc/run.sh writes, its
//! output, then `exit: N` when the output is empty or the status is 2 or
//! more. A test passes when one of its expectations
//! (<suite>.expect/<test>.*) is that text; a test of the basic suite, which
//! has none, when the outcome is `exit: 0`. The bounded readiness groups
//! basic/poll, basic/sys_select, signal/ppoll and pty run explicitly (5f). A test that faults, is killed or gives
//! no end within the runner's 10 s FAILs, and the run goes on. The
//! table goes to target/measure/os-test.txt; `ci` fails when a test of
//! tests/os-test/pass.txt does not pass. `cargo xtask os-test --one NAME`
//! runs one test in a boot of its own and shows its log, to look at a
//! failure.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

mod full;
pub use full::{run as run_full_basic, run_part as run_full_basic_part};

use crate::jobs::Job;
use crate::{
    BOOT_PROFILE, BUILD_LOCK, ImageProgram, PROGRAM_TARGET, cargo, llvm_tool, probe_kernel, qemu,
    rootfs, target_dir, write_boot_image_files,
};

/// The image of a suite: the RAM files with the tests, pipes, the console
/// and terminal, process and clock services, the loader and the runner.
pub(crate) const PROGRAMS: [ImageProgram; 13] = [
    ("init", "init", crate::INIT_STACK_SIZE, &["table-os-test"]),
    ("uart", "uart", crate::UART_STACK_SIZE, &[]),
    ("tty", "tty", crate::TTY_STACK_SIZE, &[]),
    ("ramfs", "ramfs", crate::RAMFS_STACK_SIZE, &[]),
    ("pipe", "pipe", crate::PIPE_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("os-test-run", "os-test-run", crate::POSIX_STACK_SIZE, &[]),
    ("loader", "loader", 0, &[]),
    ("busybox-probe", "busybox-probe", 0, &["applets"]),
    ("gencat", "gencat", crate::POSIX_STACK_SIZE, &[]),
    (
        "virtio-rng",
        "virtio-rng",
        crate::entropy::RNG_STACK_SIZE,
        &[],
    ),
    (
        "entropy",
        "entropy",
        crate::entropy::ENTROPY_STACK_SIZE,
        &[],
    ),
];

/// The image of the Open POSIX tests with their scratch files on the data volume (`cargo xtask
/// open-posix --data`): the image of a suite, the disk service of the volume and the data file
/// service, the table with them, and the runner and the tests with the paths under /data in the
/// layer.
pub(crate) const PROGRAMS_DATA: [ImageProgram; 15] = {
    let mut programs = [PROGRAMS[0]; 15];
    let mut at = 0;
    while at < PROGRAMS.len() {
        programs[at] = PROGRAMS[at];
        at += 1;
    }
    programs[0] = (
        "init",
        "init",
        crate::INIT_STACK_SIZE,
        &["table-os-test-data"],
    );
    programs[7] = (
        "os-test-run",
        "os-test-run",
        crate::POSIX_STACK_SIZE,
        &["data"],
    );
    programs[13] = (
        "virtio-blk",
        "virtio-blk",
        crate::blk_probe::BLK_STACK_SIZE,
        &[],
    );
    programs[14] = ("datafsd", "datafsd", 32 * 1024, &[]);
    programs
};

/// The image of the Open POSIX tests on the layered root (`cargo xtask open-posix --layered`): the
/// image of the tests on the data volume with the layer service, and the runner and every test with
/// the layer that sends every path of the root to it.
pub(crate) const PROGRAMS_LAYER: [ImageProgram; 16] = {
    let mut programs = [PROGRAMS[0]; 16];
    let mut at = 0;
    while at < PROGRAMS_DATA.len() {
        programs[at] = PROGRAMS_DATA[at];
        at += 1;
    }
    programs[0] = (
        "init",
        "init",
        crate::INIT_STACK_SIZE,
        &["table-os-test-layer"],
    );
    programs[7] = (
        "os-test-run",
        "os-test-run",
        crate::POSIX_STACK_SIZE,
        &["layer"],
    );
    programs[15] = ("layerd", "layerd", crate::LAYERD_STACK_SIZE, &[]);
    programs
};

/// The end of the runner in the log, when it ended.
const ENDED: &str = "init: os-test-run ended";
/// The marks of the runner (tests/os-test-run/run.c).
const BEGIN: &str = "@@os-test begin ";
const END: &str = "@@os-test end ";
/// The runner's line of a group of a test it could not empty.
const GROUP_LEFT: &str = "os-test-run: the group of ";
/// How a POSIX test ended by a signal, after the mark: `signal N`.
const SIGNAL: &str = "signal ";
/// How a test ended with a status, after the mark.
const EXIT_CODE: &str = "exit ";
/// The time a suite may take on TCG, its boot included.
const TIMEOUT: Duration = Duration::from_secs(600);

/// The result of a test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
    Unsupported,
    /// The standard leaves the outcome open: every expectation of the test
    /// is a `.unknown` file and the outcome is one of them.
    Unknown,
    /// A FAIL the project knows and has written down in
    /// `tests/os-test/exceptions.txt`: the exit code and the output are
    /// exactly the listed ones.
    Excepted,
}

impl Verdict {
    fn name(self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::Fail => "FAIL",
            Verdict::Unsupported => "UNSUPPORTED",
            Verdict::Unknown => "UNKNOWN",
            Verdict::Excepted => "EXCEPTED",
        }
    }
}

/// The end of a test as the runner's marks tell it.
#[derive(Debug, PartialEq, Eq)]
pub enum Ended {
    /// It exited: what misc/run.sh writes, which its expectations judge, and
    /// the exit status (a death by signal N is 128 + N).
    Exited(String, i64),
    /// It faulted, was killed or gave no end: a FAIL whatever it wrote.
    Failed(String),
}

/// Whether `line` (with or without its newline) is a whole line of a
/// service of the image or of the kernel, in the exact form that service
/// prints it: they print at any moment, also between the marks of a test, and
/// are not the test's output. A line a test writes, even one that starts
/// with the name of a service, is not skipped unless it has such a form.
pub fn service_line(line: &str) -> bool {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    const EXACT: [&str; 13] = [
        "init: services started",
        "ramfs: ready",
        "posix-process: ready (records with their processes, root by init's table)",
        "posix-process: loader ready",
        "clock: ready (unsynchronized start)",
        "pipe: ready",
        "tty: ready",
        "entropy: seeded from the device",
        // A service that has a budget says so when it binds it, as late as its first request.
        "ramfs: serve runs under its budget",
        "pipe: serve runs under its budget",
        "tty: serve runs under its budget",
        "uart: serve runs under its budget",
        "virtio-console: serve runs under its budget",
    ];
    if EXACT.contains(&line) {
        return true;
    }
    // `virtio-rng: virtio-mmio at 0xADDRESS, line N, status 0xS`
    if let Some(r) = line.strip_prefix("virtio-rng: virtio-mmio at 0x")
        && let Some((at, r)) = r.split_once(", line ")
        && let Some((n, status)) = r.split_once(", status 0x")
    {
        let hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
        return hex(at) && number(n) && hex(status);
    }
    // `entropy: seeded from the boot page (N bytes)`
    if let Some(n) = line
        .strip_prefix("entropy: seeded from the boot page (")
        .and_then(|r| r.strip_suffix(" bytes)"))
    {
        return number(n);
    }
    // `init: NAME ended: WHY` and the end of the policy that follows it
    if let Some(r) = line.strip_prefix("init: ")
        && let Some(r) = r.strip_suffix("not restarted")
        && let Some(r) = r.strip_suffix(", ")
        && let Some((name, why)) = r.split_once(" ended: ")
    {
        return !name.is_empty() && !name.contains(' ') && !why.is_empty();
    }
    // `init: NAME budget THREAD: at least N overruns, at least M in all, kernel counts K; next
    // line at L in all, ...`: init's notice of the overruns of a time budget (spec 8), which it
    // writes at the first and at each power of ten, whatever test is on the console then.
    if let Some(r) = line.strip_prefix("init: ")
        && let Some((name, r)) = r.split_once(" budget ")
        && let Some((thread, r)) = r.split_once(": at least ")
        && let Some((overruns, r)) = r.split_once(" overruns, at least ")
        && let Some((all, kernel)) = r.split_once(" in all, kernel counts ")
        && let Some((kernel, next)) = kernel.split_once("; next line at ")
        && let Some(next) = next.strip_suffix(" in all, the count is on the status page")
    {
        return !name.is_empty()
            && !name.contains(' ')
            && !thread.is_empty()
            && !thread.contains(' ')
            && number(overruns)
            && number(all)
            && number(kernel)
            && number(next);
    }
    // `ramfs: storage pages=N tables=N bytes`, `ramfs: layers bytes=N`
    if let Some(r) = line.strip_prefix("ramfs: storage pages=")
        && let Some(r) = r.strip_suffix(" bytes")
        && let Some((pages, tables)) = r.split_once(" tables=")
    {
        return number(pages) && number(tables);
    }
    if let Some(n) = line.strip_prefix("ramfs: layers bytes=") {
        return number(n);
    }
    // The layered root's service prints measurements of its start in many
    // forms, after the first test may have begun. No program of the suite has
    // its name or writes it.
    if line.starts_with("layerd: ") {
        return true;
    }
    // `clock: ready (started at S from F)`
    if line.starts_with("clock: ready (started at ") && line.ends_with(')') {
        return true;
    }
    // `process fault: ...` is the kernel's line about a program's fault.
    if line.starts_with("process fault: ") {
        return true;
    }
    // `service step|wait|wait cut|gap|preempt: T kind K N ticks ...`
    // (rt::service)
    for kind in ["step", "wait", "wait cut", "gap", "preempt"] {
        if let Some(r) = line
            .strip_prefix("service ")
            .and_then(|r| r.strip_prefix(kind))
            .and_then(|r| r.strip_prefix(": "))
        {
            let mut words = r.split(' ');
            return matches!(
                (words.next(), words.next(), words.next(), words.next(), words.next()),
                (Some(t), Some("kind"), Some(k), Some(n), Some("ticks")) if number(t) && number(k) && number(n)
            );
        }
    }
    false
}

/// The end of the test `name` in `log`, the lines of a boot joined: the
/// output between its marks (the services' and the kernel's own lines left
/// out) and `exit: N` as misc/run.sh adds it, for an empty output or a
/// status of 2 or more; a death by signal N is the shell's status 128 + N,
/// as run.sh sees it; no mark of the start or the end, a timeout the runner
/// killed and a failure of the runner are FAILs.
pub fn outcome(log: &str, name: &str) -> Ended {
    let begin = format!("{BEGIN}{name}\n");
    let Some(at) = log.find(&begin) else {
        return Ended::Failed("timeout: the test did not start\n".to_owned());
    };
    let rest = &log[at + begin.len()..];
    let mark = format!("{END}{name} ");
    let Some(end) = rest.find(&mark) else {
        return Ended::Failed("timeout: no end of the test\n".to_owned());
    };
    let how = rest[end + mark.len()..].lines().next().unwrap_or("");
    let mut text = String::new();
    for line in rest[..end].split_inclusive('\n') {
        if !(line.ends_with('\n') && service_line(line)) {
            text.push_str(line);
        }
    }
    let code = if let Some(n) = how.strip_prefix(SIGNAL).and_then(|n| n.parse::<i64>().ok()) {
        128 + n
    } else if let Some(code) = how
        .strip_prefix(EXIT_CODE)
        .and_then(|c| c.trim().parse::<i64>().ok())
    {
        code
    } else {
        text.push_str(&format!("exit: {how}\n"));
        return Ended::Failed(text);
    };
    if text.is_empty() || code >= 2 {
        text.push_str(&format!("exit: {code}\n"));
    }
    Ended::Exited(text, code)
}

/// How an outcome stands against the expectations of a test.
#[derive(Debug, PartialEq, Eq)]
pub enum Expectation {
    /// One of the expectations the standard defines.
    Defined,
    /// The test has only `.unknown` expectations and this is one of them.
    Open,
    /// None of them.
    Unmet,
}

/// The files `<test>.<anything>` of `expect` (as os-test's misc/html.c
/// reads them): the part of the name after `<test>.` and the text.
fn expectation_files(expect: &Path, test: &str) -> Result<Vec<(String, String)>, String> {
    let entries = std::fs::read_dir(expect).map_err(|e| format!("{}: {e}", expect.display()))?;
    let mut files = Vec::new();
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name
            .strip_prefix(test)
            .is_some_and(|rest| rest.starts_with('.'))
            && let Ok(text) = std::fs::read_to_string(&path)
        {
            files.push((name[test.len() + 1..].to_owned(), text));
        }
    }
    Ok(files)
}

/// Whether `outcome` meets the expectations in `files` (the part of a
/// file name after `<test>.` and its text): a defined one, or an
/// `unknown.*` one when the test has no defined expectation at all. os-test's
/// own classifier (misc/html.c) calls any match of an `unknown.*` file
/// UNKNOWN; this is stricter, so that a test with both kinds (such as
/// pty/tcsetpgrp-wrong-pid) can still PASS and be guarded by pass.txt.
fn judge_expectations(files: &[(String, String)], outcome: &str) -> Expectation {
    let open = |name: &str| name.starts_with("unknown.");
    if files
        .iter()
        .any(|(name, text)| !open(name) && text == outcome)
    {
        Expectation::Defined
    } else if files.iter().all(|(name, _)| open(name))
        && files.iter().any(|(_, text)| text == outcome)
    {
        Expectation::Open
    } else {
        Expectation::Unmet
    }
}

/// These three reopen probes require a genuine OFD conflict. Issue 8 requires
/// EAGAIN; their pinned Sortix expectations spell that error EWOULDBLOCK.
/// Keep the raw outcome and constrain the alternate spelling to its exact test,
/// exit status and defined upstream expectation, without aliasing other errno.
fn judge_test_expectations(
    name: &str,
    files: &[(String, String)],
    outcome: &str,
    code: i64,
) -> Expectation {
    let ordinary = judge_expectations(files, outcome);
    if ordinary != Expectation::Unmet {
        return ordinary;
    }
    let conflict_probe = matches!(
        name,
        "io/ofd-setlk-rd-reopen-wr" | "io/ofd-setlk-wr-reopen-rd" | "io/ofd-setlk-wr-reopen-wr"
    );
    if conflict_probe
        && code == 1
        && outcome == "F_OFD_SETLK: EAGAIN\n"
        && files.iter().any(|(kind, text)| {
            !kind.starts_with("unknown.") && text == "F_OFD_SETLK: EWOULDBLOCK\n"
        })
    {
        Expectation::Defined
    } else {
        Expectation::Unmet
    }
}

/// The macros of `<unistd.h>` that claim an option, by the option codes of
/// os-test's markers and of the standard's inventory (`cargo xtask
/// coverage` reads it too): the option is claimed when the header defines
/// one of them. Options not listed here are taken as claimed, so that
/// their failures stay FAILs.
const OPTION_MACROS: [(&str, &[&str]); 23] = [
    ("PS", &["_POSIX_PRIORITY_SCHEDULING"]),
    ("SPN", &["_POSIX_SPAWN"]),
    ("TSH", &["_POSIX_THREAD_PROCESS_SHARED"]),
    ("XSI", &["_XOPEN_UNIX"]),
    ("TPS", &["_POSIX_THREAD_PRIORITY_SCHEDULING"]),
    ("TSA", &["_POSIX_THREAD_ATTR_STACKADDR"]),
    ("TSS", &["_POSIX_THREAD_ATTR_STACKSIZE"]),
    ("SHM", &["_POSIX_SHARED_MEMORY_OBJECTS"]),
    ("TCT", &["_POSIX_THREAD_CPUTIME"]),
    ("ADV", &["_POSIX_ADVISORY_INFO"]),
    ("IP6", &["_POSIX_IPV6"]),
    ("RPP", &["_POSIX_THREAD_PRIO_PROTECT"]),
    ("TPP", &["_POSIX_THREAD_PRIO_PROTECT"]),
    ("TPI", &["_POSIX_THREAD_PRIO_INHERIT"]),
    (
        "MC1",
        &["_POSIX_THREAD_PRIO_INHERIT", "_POSIX_THREAD_PRIO_PROTECT"],
    ),
    ("MSG", &["_POSIX_MESSAGE_PASSING"]),
    ("TYM", &["_POSIX_TYPED_MEMORY_OBJECTS"]),
    ("SIO", &["_POSIX_SYNCHRONIZED_IO"]),
    ("FSC", &["_POSIX_FSYNC"]),
    ("ML", &["_POSIX_MEMLOCK"]),
    ("MLR", &["_POSIX_MEMLOCK_RANGE"]),
    ("CPT", &["_POSIX_CPUTIME"]),
    ("DC", &["_POSIX_DEVICE_CONTROL"]),
];

/// Whether `header` (the macros of unistd.h, one `#define NAME value` a
/// line as the preprocessor lists them) defines `macro_name`.
fn defines(header: &str, macro_name: &str) -> bool {
    header.lines().any(|line| {
        line.strip_prefix("#define ")
            .and_then(|rest| rest.strip_prefix(macro_name))
            .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
    })
}

/// Whether the system claims `option`, by the macros of unistd.h in `header`.
pub(crate) fn claims(header: &str, option: &str) -> bool {
    OPTION_MACROS
        .iter()
        .find(|(code, _)| *code == option)
        .is_none_or(|(_, macros)| macros.iter().any(|name| defines(header, name)))
}

/// The first unclaimed need among option codes: `A B` needs A and B, `A|B`
/// needs A or B.
pub(crate) fn unclaimed_need(codes: &str, header: &str) -> Option<String> {
    codes.split_whitespace().find_map(|need| {
        need.split('|')
            .all(|option| !claims(header, option))
            .then(|| need.to_owned())
    })
}

/// The unclaimed option a test needs, by the marker os-test puts first in
/// its source: `/*[A B]*/` needs A and B, `/*[A|B]*/` needs A or B.
fn unclaimed_option(source: &str, header: &str) -> Option<String> {
    let marker = source.lines().next()?.strip_prefix("/*[")?;
    let marker = marker.split_once("]*/")?.0;
    unclaimed_need(marker, header)
}

/// The verdict of a test by its expectations, whether it `exited` by
/// itself and its `text`; `unclaimed` tells whether it needs an option the
/// system does not claim (asked only when that can matter). A test that did
/// not exit, or died by a signal, is never UNSUPPORTED.
fn decide(
    met: Expectation,
    exited: bool,
    text: &str,
    unclaimed: impl FnOnce() -> Result<bool, String>,
) -> Result<Verdict, String> {
    Ok(match met {
        Expectation::Defined => Verdict::Pass,
        Expectation::Open => Verdict::Unknown,
        Expectation::Unmet if exited && !died_by_signal(text) && unclaimed()? => {
            Verdict::Unsupported
        }
        Expectation::Unmet => Verdict::Fail,
    })
}

/// The macros unistd.h defines in the sysroot of relibc, with the ones it
/// takes from the headers it includes, as `clang -dM -E` lists them
/// (`#define NAME value` a line).
fn unistd_macros() -> Result<String, String> {
    let sysroot = std::env::var_os("STAFETO_RELIBC_SYSROOT")
        .map_or_else(|| target_dir().join("relibc/sysroot"), PathBuf::from);
    macros_of(&sysroot.join("include"))
}

/// The macros of `include`/unistd.h, by the preprocessor.
pub(crate) fn macros_of(include: &Path) -> Result<String, String> {
    let brew = Path::new("/opt/homebrew/opt/llvm/bin/clang");
    let clang = if brew.exists() {
        brew.to_path_buf()
    } else {
        PathBuf::from("clang")
    };
    let resource = command_stdout(Command::new(&clang).arg("-print-resource-dir"))?;
    let resource_include = Path::new(resource.trim()).join("include");
    command_stdout(
        Command::new(&clang)
            .args(["--target=aarch64-linux-gnu", "-nostdinc", "-isystem"])
            .arg(include)
            .arg("-isystem")
            .arg(resource_include)
            .args(["-include", "unistd.h", "-E", "-dM", "-x", "c", "/dev/null"]),
    )
}

/// The standard output of `command`, or its failure.
fn command_stdout(command: &mut Command) -> Result<String, String> {
    let output = command.output().map_err(|e| format!("{command:?}: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "{command:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    String::from_utf8(output.stdout).map_err(|e| e.to_string())
}

/// Whether the text of an outcome ends with the status of a test that died
/// by a signal (128 or more as the shell sees it).
fn died_by_signal(text: &str) -> bool {
    text.lines()
        .next_back()
        .and_then(|line| line.strip_prefix("exit: "))
        .and_then(|code| code.parse::<i64>().ok())
        .is_some_and(|code| code >= 128)
}

/// Finds readiness calls, including ppoll and pselect.
fn needs_poll(source: &str) -> bool {
    ["poll(", "select("]
        .iter()
        .any(|call| source.contains(call))
}

/// Readiness coverage is enabled explicitly for the accepted groups.
fn readiness_group(name: &str) -> bool {
    name.starts_with("basic/poll/")
        || name.starts_with("basic/sys_select/")
        || name.starts_with("signal/ppoll-")
        || name.starts_with("pty/")
}

/// The time `ci` gives suite builds and boots, counted from the first
/// one's start. The terminal and readiness suites exhausted the former
/// 420-second budget while compiling io/basic images. Nine hundred seconds
/// allow the expanded set to compile and run on a loaded host; each guest
/// test retains its separate ten-second limit.
const BUDGET: Duration = Duration::from_secs(900);

/// The tests that pass on stafeto: `ci` fails when one of them does not.
const PASSING: &str = "tests/os-test/pass.txt";

/// The known failures with their exact outcome: a line a test, five fields
/// separated by tabs (name, exit code, output, norm, stage of the revision).
const EXCEPTIONS: &str = "tests/os-test/exceptions.txt";

/// One line of `EXCEPTIONS`.
#[derive(Debug, PartialEq, Eq)]
struct Exception {
    name: String,
    code: i64,
    /// The output as the runner reports it, with `\n` for a newline and
    /// `\\` for a backslash in the file.
    output: String,
}

/// The lines of the file of the exceptions (`#` for a comment). Every line
/// has the five fields, a numeric code, an output that ends with a newline,
/// a norm and a stage; a name may be listed once.
fn parse_exceptions(text: &str) -> Result<Vec<Exception>, String> {
    let mut list: Vec<Exception> = Vec::new();
    for (number, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let bad = |what: &str| format!("{EXCEPTIONS}:{}: {what}", number + 1);
        let [name, code, output, norm, stage] = fields[..] else {
            return Err(bad("five fields separated by tabs wanted"));
        };
        let code = code.parse().map_err(|_| bad("the code is no number"))?;
        let mut decoded = String::new();
        let mut chars = output.chars();
        while let Some(c) = chars.next() {
            decoded.push(if c == '\\' {
                match chars.next() {
                    Some('n') => '\n',
                    Some('\\') => '\\',
                    _ => return Err(bad("an escape of the output is \\n or \\\\")),
                }
            } else {
                c
            });
        }
        if name.is_empty() || norm.is_empty() || stage.is_empty() || !decoded.ends_with('\n') {
            return Err(bad(
                "a name, an output with its newline, a norm and a stage wanted",
            ));
        }
        if list.iter().any(|e| e.name == name) {
            return Err(bad("the name is listed twice"));
        }
        list.push(Exception {
            name: name.to_owned(),
            code,
            output: decoded,
        });
    }
    Ok(list)
}

fn read_exceptions() -> Result<Vec<Exception>, String> {
    let path = crate::root().join(EXCEPTIONS);
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{EXCEPTIONS}: {e}"))?;
    parse_exceptions(&text)
}

/// Whether the failure of `name` with this exit `code` and `output` is
/// listed: the name, the code and the whole output must match.
fn excepted(list: &[Exception], name: &str, code: i64, output: &str) -> bool {
    list.iter()
        .any(|e| e.name == name && e.code == code && e.output == output)
}

/// The name of os-test's licence (ISC) in an image with a test.
pub const LICENCE: &str = "OS-TEST-LICENSE";

/// The licence file another suite that uses this runner puts into its
/// images in place of os-test's: its name in the image and its path.
static OTHER_LICENCE: OnceLock<(&'static str, PathBuf)> = OnceLock::new();

/// Makes the images of this run of xtask carry the file `path` as `name`.
pub(crate) fn use_licence(name: &'static str, path: PathBuf) {
    let _ = OTHER_LICENCE.set((name, path));
}

/// The name and bytes of the licence the images of this run carry:
/// os-test's LICENSE (tools/build-os-test.py fetches the source) unless
/// `use_licence` named another.
pub fn licence() -> Result<(&'static str, Vec<u8>), String> {
    let (name, path) = OTHER_LICENCE
        .get()
        .cloned()
        .unwrap_or((LICENCE, target_dir().join("os-test/source/LICENSE")));
    std::fs::read(&path)
        .map(|bytes| (name, bytes))
        .map_err(|e| format!("{}: {e}", path.display()))
}

// The probe link plan and boot table must select the same filesystem.
// Both live for one xtask invocation, including the retry of a lost test.
static VARIANT: OnceLock<&'static str> = OnceLock::new();

fn suite_files(tests: &[(String, Vec<u8>)]) -> Vec<rootfs::RootFile> {
    if VARIANT.get() == Some(&"data") {
        rootfs::os_test_data(tests)
    } else {
        rootfs::os_test(tests)
    }
}

pub fn run_variant(layered: bool, jobs: usize) -> Result<(), String> {
    VARIANT
        .set(if layered { "layer" } else { "data" })
        .map_err(|_| "os-test root already selected")?;
    run_in_budget(jobs)
}

/// The suites within BUDGET (`cargo xtask os-test`), `jobs` boots at a
/// time: the run stops once the budget is spent, and the tests of PASSING
/// pass.
pub fn run_in_budget(jobs: usize) -> Result<(), String> {
    let (list, plan) = plan()?;
    crate::jobs::run_all(list, jobs)?;
    crate::jobs::run_all(vec![runner_check_job()], 1)?;
    finish(plan)
}

/// The rows of a run of the suites: a place for each test, filled as its
/// job ends.
type Rows = Arc<Mutex<Vec<Option<Row>>>>;

/// A test's name, its verdict and its outcome.
type Row = (String, Verdict, String);

/// The suites as a job for each test, and what `finish` needs.
pub struct Plan {
    rows: Rows,
    /// The start of the first test's job: the budget counts from it.
    started: Arc<OnceLock<Instant>>,
    /// Selected directory; a full CI run has no filter.
    suite: Option<String>,
    /// How long each suite's job ran, in the order the jobs ended.
    times: Times,
}

/// The names and run times of the suites' jobs.
type Times = Arc<Mutex<Vec<(String, Duration)>>>;

/// The suites as jobs (a boot a suite, the tests started from files), after
/// the build of os-test's tests. `ci` puts them among its own jobs.
pub fn plan() -> Result<(Vec<Job>, Plan), String> {
    plan_suite(None)
}

/// Select a whole directory with the regular runner and retained PASS gate.
pub fn run_suite(suite: &str, jobs: usize) -> Result<(), String> {
    let (list, plan) = plan_suite(Some(suite))?;
    crate::jobs::run_all(list, jobs)?;
    finish(plan)
}

fn in_suite(name: &str, suite: &str) -> bool {
    name.strip_prefix(suite)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn select_suite(tests: Vec<Test>, suite: &str) -> Result<Vec<Test>, String> {
    let selected: Vec<_> = tests
        .into_iter()
        .filter(|t| in_suite(&t.name, suite))
        .collect();
    if selected.is_empty() {
        Err(format!("unknown or empty os-test suite: {suite}"))
    } else {
        Ok(selected)
    }
}

fn plan_suite(suite: Option<&str>) -> Result<(Vec<Job>, Plan), String> {
    if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
        crate::relibc()?;
        crate::busybox_build()?;
    }
    let mut compile = crate::build_script(crate::root().join("tools/build-os-test.py"));
    if let Some(suite) = suite {
        compile.args(["--suite", suite]);
    }
    crate::run_cmd(&mut compile)?;
    let work = target_dir().join("os-test");
    let tests = tests_of(&work)?;
    let tests = match suite {
        Some(suite) => select_suite(tests, suite)?,
        None => tests,
    };
    let kernel = probe_kernel(&PROGRAMS)?;
    let mut places: Vec<Option<Row>> = Vec::new();
    for test in &tests {
        let source = source_of(&work, test)?;
        places.push(if needs_poll(&source) && !readiness_group(&test.name) {
            Some((
                test.name.clone(),
                Verdict::Unsupported,
                "readiness test awaits explicit coverage".to_owned(),
            ))
        } else if let Some(failed) = test.built.strip_prefix('!') {
            // A test that did not compile: os-test's outcome for it.
            let (verdict, text) = judge(&work, test, Ended::Exited(format!("{failed}\n"), 1))?;
            Some((test.name.clone(), verdict, text))
        } else {
            None
        });
    }
    let rows: Rows = Arc::new(Mutex::new(places));
    let started = Arc::new(OnceLock::new());
    let times: Times = Arc::new(Mutex::new(Vec::new()));
    let jobs = suite_jobs(&work, tests, &kernel, &rows, &started, &times)?;
    Ok((
        jobs,
        Plan {
            rows,
            started,
            suite: suite.map(str::to_owned),
            times,
        },
    ))
}

/// The end of a run of the suites: the table, the score and the list of
/// the tests that pass.
pub fn finish(plan: Plan) -> Result<(), String> {
    let rows: Vec<Row> = plan
        .rows
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .flatten()
        .cloned()
        .collect();
    let path = write(&rows, plan.suite.as_deref())?;
    println!("os-test: {}", score(&rows));
    println!("os-test table: {}", path.display());
    let took = plan.started.get().map_or(Duration::ZERO, Instant::elapsed);
    println!(
        "os-test boots: {} s of its {} s",
        took.as_secs(),
        BUDGET.as_secs()
    );
    let mut times = plan
        .times
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    times.sort_by_key(|(_, took)| std::cmp::Reverse(*took));
    for (job, took) in &times {
        println!("os-test job {job}: {} s", took.as_secs());
    }
    let path = crate::root().join(PASSING);
    let list = std::fs::read_to_string(&path).map_err(|e| format!("{PASSING}: {e}"))?;
    let list = match plan.suite.as_deref() {
        Some(suite) => list
            .lines()
            .filter(|name| in_suite(name.trim(), suite))
            .collect::<Vec<_>>()
            .join("\n"),
        None => list,
    };
    let (lost, new) = compare(&list, &rows);
    let (lost, floated) = if let Some(root) = VARIANT.get() {
        let expected = match *root {
            "layer" => include_str!("../../tests/os-test/layered-differences.txt"),
            _ => include_str!("../../tests/os-test/data-differences.txt"),
        };
        let mut differences = Vec::new();
        for name in lost {
            let Some((_, Verdict::Fail, detail)) = rows.iter().find(|r| r.0 == name) else {
                return Err(format!("os-test {root}: missing or incomplete {name}"));
            };
            differences.push(format!("{name}\t{}", detail.trim_end()));
        }
        differences.sort();
        for line in &differences {
            println!("os-test {root} differs from RAM: {line}");
        }
        if differences
            .iter()
            .map(String::as_str)
            .ne(expected.lines().filter(|l| !l.starts_with('#')))
        {
            return Err(format!("os-test {root}: changed differences from RAM"));
        }
        (Vec::new(), Vec::new())
    } else {
        retry_lost(lost)?
    };
    let held = exceptions_not_held(&read_exceptions()?, &rows, plan.suite.as_deref());
    if !held.is_empty() {
        return Err(format!(
            "os-test: {} of {EXCEPTIONS} are no longer the outcome of their tests: {}",
            held.len(),
            held.join(", ")
        ));
    }
    for name in &new {
        println!("os-test {name} passes and is not in {PASSING}");
    }
    if let Some(text) = floats_summary(&floated) {
        println!("{text}");
        append_step_summary(&text);
    }
    if lost.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "os-test: {} of {PASSING} no longer pass: {}",
            lost.len(),
            lost.join(", ")
        ))
    }
}

/// The line that closes a run which had tests float (lost in the run, passed
/// when it ran again): their number and names. None for no such test.
fn floats_summary(floated: &[String]) -> Option<String> {
    if floated.is_empty() {
        return None;
    }
    Some(format!(
        "os-test floats: {}: {}",
        floated.len(),
        floated.join(", ")
    ))
}

/// Adds `text` to the summary of the step in GitHub Actions, where
/// GITHUB_STEP_SUMMARY names the file.
fn append_step_summary(text: &str) {
    use std::io::Write;
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY")
        && let Ok(mut file) = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
    {
        let _ = writeln!(file, "### os-test\n{text}\n");
    }
}

/// The most tests of the list that a run may lose and still have them run
/// again: so many lost tell of a change that broke them.
const RETRY_MAX: usize = 8;

/// The tests of the list that did not pass (#285), run once more in a boot
/// of their own: a test that passes there is printed as one that floats
/// and kept; the others are given back. Past RETRY_MAX lost, none runs
/// again. The result is the tests still lost and the ones that floated.
fn retry_lost(lost: Vec<String>) -> Result<(Vec<String>, Vec<String>), String> {
    if lost.is_empty() || lost.len() > RETRY_MAX {
        return Ok((lost, Vec::new()));
    }
    let work = target_dir().join("os-test");
    let elfs = work.join("elfs");
    let tests = tests_of(&work)?;
    let mut files = Vec::new();
    let mut again = Vec::new();
    for name in &lost {
        match tests.iter().find(|t| &t.name == name) {
            Some(test) if !test.built.starts_with('!') => {
                files.push((test.name.clone(), test_elf(test, &test.built, &elfs)?));
                again.push(test);
            }
            _ => {}
        }
    }
    if files.is_empty() {
        return Ok((lost, Vec::new()));
    }
    let kernel = probe_kernel(&PROGRAMS)?;
    let (log, _) = boot(&kernel, "os-test-again.img", suite_files(&files), TIMEOUT)?;
    let mut still = Vec::new();
    let mut floated = Vec::new();
    for name in lost {
        let passed = match again.iter().find(|t| t.name == name) {
            Some(test) => judge(&work, test, outcome(&log, &name))?.0 == Verdict::Pass,
            None => false,
        };
        if passed {
            println!("os-test {name}: floats: lost in the run, passed when it ran again");
            floated.push(name);
        } else {
            still.push(name);
        }
    }
    Ok((still, floated))
}

/// The exceptions (of `suite`, or of all) whose test has no row EXCEPTED:
/// the outcome changed, so that the line is stale or the test fails in a new
/// way. A test that now passes belongs to `pass.txt` and leaves the file.
fn exceptions_not_held(list: &[Exception], rows: &[Row], suite: Option<&str>) -> Vec<String> {
    list.iter()
        .filter(|e| suite.is_none_or(|suite| in_suite(&e.name, suite)))
        .filter(|e| {
            !rows
                .iter()
                .any(|(name, verdict, _)| *name == e.name && *verdict == Verdict::Excepted)
        })
        .map(|e| e.name.clone())
        .collect()
}

/// The tests of `list` (one name a line, `#` for a comment) that do not
/// pass in `rows`, and the passing tests that `list` lacks.
fn compare(list: &str, rows: &[Row]) -> (Vec<String>, Vec<String>) {
    let listed: Vec<&str> = list
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    let passes = |name: &str| {
        rows.iter()
            .any(|(row, verdict, _)| row == name && *verdict == Verdict::Pass)
    };
    let lost = listed
        .iter()
        .filter(|name| !passes(name))
        .map(|name| (*name).to_owned())
        .collect();
    let new = rows
        .iter()
        .filter(|(row, verdict, _)| *verdict == Verdict::Pass && !listed.contains(&row.as_str()))
        .map(|(row, _, _)| row.clone())
        .collect();
    (lost, new)
}

/// A test `suite/test` of tests.txt: its name, the object it was
/// compiled to or the outcome of its compilation's failure, and the part
/// of the source tree its source and expectations are in.
struct Test {
    name: String,
    /// The suite of the name: `io`, `malloc`, `process`, `signal` or `basic`.
    suite: String,
    /// The name without the suite.
    test: String,
    built: String,
}

/// The tests of `work`/tests.txt in order.
fn tests_of(work: &Path) -> Result<Vec<Test>, String> {
    let list = std::fs::read_to_string(work.join("tests.txt"))
        .map_err(|e| format!("os-test list: {e}"))?;
    list.lines()
        .map(|line| {
            let (name, built) = line.split_once(' ').ok_or("a bad line of tests.txt")?;
            let (suite, test) = name.split_once('/').ok_or("a test without its suite")?;
            Ok(Test {
                name: name.to_owned(),
                suite: suite.to_owned(),
                test: test.to_owned(),
                built: built.to_owned(),
            })
        })
        .collect()
}

/// The source of `test`.
fn source_of(work: &Path, test: &Test) -> Result<String, String> {
    let path = work
        .join("source")
        .join(&test.suite)
        .join(format!("{}.c", test.test));
    std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
}

/// How `text`, the outcome of `test`, stands against the test's
/// expectations: of the suite's `.expect` directory, or `exit: 0` for the
/// basic suite, which has none.
fn expectation(work: &Path, test: &Test, text: &str, code: i64) -> Result<Expectation, String> {
    let expect = work.join("source").join(format!("{}.expect", test.suite));
    if test.suite == "basic" && !expect.exists() {
        return Ok(if text == "exit: 0\n" {
            Expectation::Defined
        } else {
            Expectation::Unmet
        });
    }
    // The expectations of a test of basic/<part>/<name> do not exist; the
    // others are named by the test alone.
    Ok(judge_test_expectations(
        &test.name,
        &expectation_files(&expect, &test.test)?,
        text,
        code,
    ))
}

/// The verdict and text of a test that `ended`: PASS for a defined
/// expectation, UNKNOWN for an open one, UNSUPPORTED when it needs an
/// option unistd.h does not claim and ended by itself (it did not fault, was
/// not killed and did not hang: those are FAILs whatever the option), else
/// FAIL.
fn judge(work: &Path, test: &Test, ended: Ended) -> Result<(Verdict, String), String> {
    let (text, exited, code) = match ended {
        Ended::Exited(text, code) => (text, true, Some(code)),
        Ended::Failed(text) => (text, false, None),
    };
    let met = if exited {
        expectation(work, test, &text, code.expect("exited has a status"))?
    } else {
        Expectation::Unmet
    };
    let verdict = decide(met, exited, &text, || {
        let source = source_of(work, test)?;
        Ok(unclaimed_option(&source, &unistd_macros()?).is_some())
    })?;
    if verdict == Verdict::Fail
        && let Some(code) = code
        && excepted(&read_exceptions()?, &test.name, code, &text)
    {
        return Ok((Verdict::Excepted, text));
    }
    Ok((verdict, text))
}

/// The link of the program os-test-probe, taken once from the build of
/// the probe with the first test's object: the arguments the linker got,
/// and the places in them that differ from test to test. Cargo's build of
/// the probe costs more than two seconds a test for a link that takes
/// a tenth of one, so the other tests are linked by the linker itself
/// with the same arguments, their own archive of one object first on the
/// search path.
pub(crate) struct ProbeLink {
    lld: PathBuf,
    ar: PathBuf,
    /// The arguments for rust-lld: the output file is at `output`, and
    /// the search path of libostest.a, ahead of the build script's own,
    /// at `search`.
    args: Vec<String>,
    output: usize,
    search: usize,
}

/// The words in double quotes of `line`, as rustc prints a command with
/// `--print link-args` (the escapes of a Rust string).
fn quoted_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c != '"' {
            continue;
        }
        let mut word = String::new();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => match chars.next() {
                    Some('n') => word.push('\n'),
                    Some('t') => word.push('\t'),
                    Some('r') => word.push('\r'),
                    Some('0') => word.push('\0'),
                    Some(other) => word.push(other),
                    None => break,
                },
                other => word.push(other),
            }
        }
        words.push(word);
    }
    words
}

/// The arguments of the linker in the `--print link-args` text `text`:
/// the words after rust-lld.
fn linker_arguments(text: &str) -> Result<Vec<String>, String> {
    let line = text
        .lines()
        .find(|l| l.contains("rust-lld\""))
        .ok_or("the build of os-test-probe printed no link line")?;
    let words = quoted_words(line);
    let at = words
        .iter()
        .position(|w| w.ends_with("rust-lld"))
        .ok_or("no rust-lld in the link line")?;
    Ok(words[at + 1..].to_vec())
}

/// Fails unless the archive reaches the linker as one `-lostest` found in
/// a `-L` directory (any other spelling would link every test with the
/// object of the first) and the line asks for the erratum 843419 fix.
fn check_link_line(args: &[String]) -> Result<(), String> {
    if args.iter().filter(|a| *a == "-lostest").count() != 1 {
        return Err("the link line of os-test-probe has not exactly one -lostest".into());
    }
    if !args.iter().any(|a| a == "--fix-cortex-a53-843419") {
        return Err("the link line of os-test-probe lacks --fix-cortex-a53-843419".into());
    }
    Ok(())
}

/// Keep the test archive's search directory ahead of all existing paths.
/// rust-lld uses the GNU flavor for the program target.
fn probe_search_start(args: &[String]) -> Result<usize, String> {
    let flavors = args.iter().enumerate().filter(|(_, a)| *a == "-flavor");
    let mut flavors = flavors.map(|(at, _)| at);
    match (flavors.next(), flavors.next()) {
        (None, None) => Ok(0),
        (Some(0), None) if args.get(1).is_some_and(|a| a == "gnu") => Ok(2),
        _ => Err("os-test-probe requires GNU linker arguments".into()),
    }
}

impl ProbeLink {
    /// Builds the probe with `object` and reads how it was linked; `dir`
    /// keeps the object of the program.
    pub(crate) fn new(object: &str, dir: &Path) -> Result<ProbeLink, String> {
        Self::new_with(object, dir, &[])
    }

    /// `new` with cargo features of the probe (`data`: the paths under /data in the layer).
    pub(crate) fn new_with(
        object: &str,
        dir: &Path,
        features: &[&str],
    ) -> Result<ProbeLink, String> {
        let _building = BUILD_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        // A new cfg flag makes cargo compile and link the probe again
        // even when nothing else changed, so that its link line prints.
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let mut cmd = cargo();
        cmd.env("STAFETO_OS_TEST_OBJECT", object)
            .arg("rustc")
            .args(BOOT_PROFILE.args())
            .args(["--target", PROGRAM_TARGET, "--package", "os-test-probe"])
            .args(["--bin", "os-test-probe"])
            .args(features.iter().flat_map(|f| ["--features", *f]))
            .args(["--"])
            .args(["--print", "link-args", "-C", "save-temps"])
            .args(["-A", "unexpected_cfgs", "--cfg"])
            .arg(format!("ostest_link_{stamp}"));
        let output = cmd.output().map_err(|e| format!("{cmd:?}: {e}"))?;
        let text = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        if !output.status.success() {
            return Err(format!("{cmd:?} failed:\n{text}"));
        }
        let mut args = linker_arguments(&text)?;
        check_link_line(&args)?;
        let mut objects = args.iter_mut().filter(|a| a.ends_with(".rcgu.o"));
        let (Some(program), None) = (objects.next(), objects.next()) else {
            return Err("os-test-probe is not one object of code".into());
        };
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let kept = dir.join("os-test-probe.o");
        std::fs::copy(&*program, &kept)
            .map_err(|e| format!("{} -> {}: {e}", program, kept.display()))?;
        *program = kept.display().to_string();
        let output = args
            .iter()
            .position(|a| a == "-o")
            .ok_or("no -o in the link line")?
            + 1;
        let search = probe_search_start(&args)?;
        args.splice(search..search, ["-L".to_owned(), String::new()]);
        Ok(ProbeLink {
            lld: llvm_tool("rust-lld")?,
            ar: llvm_tool("llvm-ar")?,
            args,
            output: if output > search { output + 2 } else { output },
            search: search + 1,
        })
    }

    /// The program of `object`, linked into `elf`; `dir` is the place of
    /// its archive.
    fn link(&self, object: &str, dir: &Path, elf: &Path) -> Result<(), String> {
        self.link_objects(&[object], dir, elf)
    }

    /// The program of the `objects` (one archive), as `link` makes it.
    pub(crate) fn link_objects(
        &self,
        objects: &[&str],
        dir: &Path,
        elf: &Path,
    ) -> Result<(), String> {
        self.link_objects_with(objects, dir, elf, &[])
    }

    /// `link_objects` with `extra` arguments for the linker after the
    /// template's (a stack size, `-z stack-size=N`).
    pub(crate) fn link_objects_with(
        &self,
        objects: &[&str],
        dir: &Path,
        elf: &Path,
        extra: &[&str],
    ) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let archive = dir.join("libostest.a");
        let _ = std::fs::remove_file(&archive);
        let mut ar = Command::new(&self.ar);
        ar.arg("crs").arg(&archive).args(objects);
        crate::run_cmd(&mut ar)?;
        let mut args = self.args.clone();
        args[self.search] = dir.display().to_string();
        args[self.output] = elf.display().to_string();
        args.extend(extra.iter().map(|arg| (*arg).to_owned()));
        let output = crate::checked_lld::link(&self.lld, &args, elf)?;
        crate::out::write(&String::from_utf8_lossy(&output.stdout), false);
        crate::out::write(&String::from_utf8_lossy(&output.stderr), true);
        if output.status.success() {
            Ok(())
        } else {
            let diagnostics = String::from_utf8_lossy(&output.stderr)
                .chars()
                .take(16_384)
                .collect::<String>();
            Err(format!(
                "native linker exited {}:\n{diagnostics}",
                output.status
            ))
        }
    }
}

/// Export an exact native link template for the host header census. `object`
/// is a known empty C main, not a potentially unsupported corpus test.
pub(crate) fn export_link_plan(directory: &Path, object: &str) -> Result<(), String> {
    std::fs::create_dir_all(directory).map_err(|e| format!("{}: {e}", directory.display()))?;
    let directory = directory
        .canonicalize()
        .map_err(|e| format!("{}: {e}", directory.display()))?;
    let link = ProbeLink::new(object, &directory)?;
    let args = exported_link_arguments(&link.args, link.output, link.search)?;
    for (name, path) in [
        ("lld", link.lld),
        ("ar", link.ar),
        ("nm", llvm_tool("llvm-nm")?),
    ] {
        let path = path
            .canonicalize()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        std::fs::write(directory.join(name), path.as_os_str().as_encoded_bytes())
            .map_err(|e| format!("write link tool {name}: {e}"))?;
    }
    std::fs::write(directory.join("args.nul"), args)
        .map_err(|e| format!("write link arguments: {e}"))
}

/// NUL-separated argv preserves spaces and escapes without shell evaluation.
fn exported_link_arguments(
    args: &[String],
    output: usize,
    search: usize,
) -> Result<Vec<u8>, String> {
    const OUTPUT: &str = "{OUTPUT}";
    const ARCHIVE: &str = "{ARCHIVE_DIR}";
    if output == 0
        || search == 0
        || args.get(output - 1).is_none_or(|arg| arg != "-o")
        || args.get(search - 1).is_none_or(|arg| arg != "-L")
        || output >= args.len()
        || search >= args.len()
        || args
            .iter()
            .any(|arg| arg.as_bytes().contains(&0) || matches!(arg.as_str(), OUTPUT | ARCHIVE))
    {
        return Err("invalid output/archive positions in the link plan".into());
    }
    let mut args = args.to_vec();
    args[output] = OUTPUT.into();
    args[search] = ARCHIVE.into();
    if args.first().is_none_or(|arg| arg != "-flavor") {
        args.splice(0..0, ["-flavor".into(), "gnu".into()]);
    }
    let mut encoded = Vec::new();
    for arg in args {
        encoded.extend_from_slice(arg.as_bytes());
        encoded.push(0);
    }
    Ok(encoded)
}

/// The ELF file of `test`, its object linked with the layer and relibc
/// into the program os-test-probe, stripped of what the image does not
/// need, `elfs`/`<name>` kept beside it. The first call builds the probe
/// (ProbeLink); every call links its test with the linker alone.
fn test_elf(test: &Test, object: &str, elfs: &Path) -> Result<Vec<u8>, String> {
    static LINK: OnceLock<Result<ProbeLink, String>> = OnceLock::new();
    let work = elfs.parent().unwrap_or(elfs).join("link");
    let link = LINK
        .get_or_init(|| match VARIANT.get() {
            Some(feature) => ProbeLink::new_with(object, &work, &[*feature]),
            None => ProbeLink::new(object, &work),
        })
        .as_ref()
        .map_err(Clone::clone)?;
    let name = test.name.replace('/', "__");
    let built = work.join(format!("{name}.elf"));
    link.link(object, &work.join(&name), &built)?;
    crate::disasm::erratum_835769(&built, &llvm_tool("llvm-objdump")?)?;
    crate::disasm::erratum_843419(&built)?;
    let kept = elfs.join(&name);
    crate::run_cmd(
        Command::new(llvm_tool("llvm-objcopy")?)
            .arg("--strip-all")
            .arg(&built)
            .arg(&kept),
    )?;
    std::fs::read(&kept).map_err(|e| format!("{}: {e}", kept.display()))
}

/// The runner's boot of an image with `files`, its log joined into one
/// text and as lines; an error when the image does not carry the licence.
pub(crate) fn boot(
    kernel: &crate::Artifacts,
    image: &str,
    files: Vec<rootfs::RootFile>,
    timeout: Duration,
) -> Result<(String, Vec<String>), String> {
    let Some(&variant) = VARIANT.get() else {
        return boot_with(kernel, image, &PROGRAMS, files, timeout, None);
    };
    let disk = target_dir().join(format!("os-test-{}.img", crate::unique_id()));
    let result = if variant == "layer" {
        crate::data_image::make_layer_blank_volume(&disk, 256 << 20)
            .and_then(|()| boot_with(kernel, image, &PROGRAMS_LAYER, files, timeout, Some(&disk)))
    } else {
        crate::qemu::store_file(&disk, 64 << 20, true)
            .and_then(|()| boot_with(kernel, image, &PROGRAMS_DATA, files, timeout, Some(&disk)))
    };
    let _ = std::fs::remove_file(disk);
    result
}

/// `boot` with the programs of the image and, for the Open POSIX tests on the data volume, the
/// disk file the volume lives on.
pub(crate) fn boot_with(
    kernel: &crate::Artifacts,
    image: &str,
    programs: &[ImageProgram],
    files: Vec<rootfs::RootFile>,
    timeout: Duration,
    disk: Option<&Path>,
) -> Result<(String, Vec<String>), String> {
    let image = write_boot_image_files(image, programs, BOOT_PROFILE, &[], files)?;
    carries_licence(&image)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    if let Some(disk) = disk {
        cmd.args(qemu::store(disk, None));
    }
    let run = qemu::run_until(cmd, timeout, Some(ENDED))?;
    let log = run
        .lines
        .iter()
        .map(|line| line.trim_end_matches('\r'))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    Ok((log, run.lines))
}

/// The check of the runner: a test that never ends gets SIGKILL after the
/// time the list gives it (a second here) and the run goes on with the
/// next, which exits with 7.
fn runner_check(kernel: &crate::Artifacts) -> Result<(), String> {
    let (log, _) = boot(
        kernel,
        "os-test-check.img",
        rootfs::runner_check(),
        Duration::from_secs(60),
    )?;
    match outcome(&log, "check/hang") {
        Ended::Failed(text) if text.contains("timeout") => {}
        other => return Err(format!("the runner did not kill a hung test: {other:?}")),
    }
    match outcome(&log, "check/quick") {
        Ended::Exited(text, 7) if text == "exit: 7\n" => {}
        other => return Err(format!("the runner did not go on after a kill: {other:?}")),
    }
    println!("os-test runner check passed");
    Ok(())
}

/// The suites as jobs, a boot for each: the rows of its tests go into
/// `rows` when its job ends. The tests that need poll or select, or did not
/// compile, get their rows before any boot.
fn suite_jobs(
    work: &Path,
    tests: Vec<Test>,
    kernel: &crate::Artifacts,
    rows: &Rows,
    started: &Arc<OnceLock<Instant>>,
    times: &Times,
) -> Result<Vec<Job>, String> {
    let tests = Arc::new(tests);
    let mut suites: Vec<String> = Vec::new();
    for test in tests.iter() {
        if !suites.contains(&test.suite) {
            suites.push(test.suite.clone());
        }
    }
    let mut jobs = Vec::new();
    for suite in suites {
        let (work, tests, kernel) = (work.to_path_buf(), Arc::clone(&tests), kernel.clone());
        let (rows, started) = (Arc::clone(rows), Arc::clone(started));
        let times = Arc::clone(times);
        jobs.push(crate::jobs::job(&format!("os-test {suite}"), move || {
            let begun = Instant::now();
            let result = (|| {
                let deadline = *started.get_or_init(Instant::now) + BUDGET;
                let left = |what: &str| {
                    deadline
                        .checked_duration_since(Instant::now())
                        .filter(|left| !left.is_zero())
                        .ok_or_else(|| format!("os-test spent its {} s {what}", BUDGET.as_secs()))
                };
                let elfs = work.join("elfs");
                std::fs::create_dir_all(&elfs).map_err(|e| format!("{}: {e}", elfs.display()))?;
                let mut files = Vec::new();
                let mut places = Vec::new();
                for (place, test) in tests.iter().enumerate() {
                    let empty =
                        rows.lock().unwrap_or_else(PoisonError::into_inner)[place].is_none();
                    if test.suite == suite && empty {
                        left(&format!("before {}", test.name))?;
                        files.push((test.name.clone(), test_elf(test, &test.built, &elfs)?));
                        places.push(place);
                    }
                }
                if files.is_empty() {
                    return Ok(());
                }
                let image = format!("os-test-{suite}.img");
                let (log, _) = boot(
                    &kernel,
                    &image,
                    suite_files(&files),
                    left(&format!("in {suite}"))?.min(TIMEOUT),
                )?;
                // A group the runner could not empty in 3 s (#342): the
                // tests after it may lose to its processes.
                for line in log.lines().filter(|l| l.starts_with(GROUP_LEFT)) {
                    println!("os-test {suite}: {line}");
                }
                for place in places {
                    let test = &tests[place];
                    let (verdict, text) = judge(&work, test, outcome(&log, &test.name))?;
                    println!(
                        "os-test {}: {} ({})",
                        test.name,
                        verdict.name(),
                        first_line(&text)
                    );
                    rows.lock().unwrap_or_else(PoisonError::into_inner)[place] =
                        Some((test.name.clone(), verdict, text));
                }
                Ok(())
            })();
            times
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((suite.clone(), begun.elapsed()));
            result
        }));
    }
    Ok(jobs)
}

/// The check of the runner as a job for the serial set: it reads the host's
/// time (a hung test is killed after a second).
pub fn runner_check_job() -> Job {
    crate::jobs::job("os-test runner check", || {
        if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
            crate::relibc()?;
            crate::busybox_build()?;
        }
        runner_check(&probe_kernel(&PROGRAMS)?)
    })
}

/// `cargo xtask os-test --one NAME`: the test `NAME` alone in a boot of
/// its own, with the whole log of the boot.
pub fn run_one(name: &str) -> Result<(), String> {
    if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
        crate::relibc()?;
        crate::busybox_build()?;
    }
    crate::run_cmd(&mut crate::build_script(
        crate::root().join("tools/build-os-test.py"),
    ))?;
    let work = target_dir().join("os-test");
    let elfs = work.join("elfs");
    std::fs::create_dir_all(&elfs).map_err(|e| format!("{}: {e}", elfs.display()))?;
    let tests = tests_of(&work)?;
    let test = tests
        .iter()
        .find(|t| t.name == name)
        .ok_or_else(|| format!("no test {name} in tests.txt"))?;
    if test.built.starts_with('!') {
        return Err(format!("{name} did not compile: {}", test.built));
    }
    let kernel = probe_kernel(&PROGRAMS)?;
    let file = (test.name.clone(), test_elf(test, &test.built, &elfs)?);
    let (log, _) = boot(
        &kernel,
        "os-test-one.img",
        rootfs::os_test(&[file]),
        TIMEOUT,
    )?;
    println!("{log}");
    let (verdict, text) = judge(&work, test, outcome(&log, name))?;
    finish_one(name, verdict, &text)
}

/// Preserve the displayed classification and propagate a failed single test.
fn finish_one(name: &str, verdict: Verdict, text: &str) -> Result<(), String> {
    println!("os-test {name}: {}\n{text}", verdict.name());
    if verdict == Verdict::Fail {
        Err(format!("os-test {name}: FAIL"))
    } else {
        Ok(())
    }
}

/// Fails unless the boot image at `path` carries os-test's licence.
fn carries_licence(path: &Path) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let image =
        bootimg::BootImage::parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    let (name, licence) = licence()?;
    if image
        .files()
        .any(|file| file.name == name && file.data == licence.as_slice())
    {
        Ok(())
    } else {
        Err(format!("{} carries no {name}", path.display()))
    }
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or("")
}

/// `PASS n, FAIL n, EXCEPTED n, UNSUPPORTED n, UNKNOWN n of n`.
fn score(rows: &[Row]) -> String {
    let count = |v| rows.iter().filter(|row| row.1 == v).count();
    format!(
        "PASS {}, FAIL {}, EXCEPTED {}, UNSUPPORTED {}, UNKNOWN {} of {}",
        count(Verdict::Pass),
        count(Verdict::Fail),
        count(Verdict::Excepted),
        count(Verdict::Unsupported),
        count(Verdict::Unknown),
        rows.len()
    )
}

/// target/measure/os-test.txt: the score and a row a test.
fn write(rows: &[Row], suite: Option<&str>) -> Result<PathBuf, String> {
    let dir = target_dir().join("measure");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut text = format!(
        "os-test io, malloc, process, signal, pty and basic tests on relibc (commit {}): {}\n\n| test | result | outcome |\n|---|---|---|\n",
        crate::rtbench2::commit(),
        score(rows)
    );
    for (name, verdict, outcome) in rows {
        text.push_str(&format!(
            "| {name} | {} | {} |\n",
            verdict.name(),
            outcome.trim_end().replace('\n', "; ")
        ));
    }
    let filename = suite.map_or_else(
        || "os-test.txt".to_owned(),
        |suite| format!("os-test-{}.txt", suite.replace('/', "-")),
    );
    let path = dir.join(filename);
    std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_summary_is_one_line_with_count_and_names() {
        assert_eq!(floats_summary(&[]), None);
        let two = ["basic/a/x".to_owned(), "basic/b/y".to_owned()];
        assert_eq!(
            floats_summary(&two).as_deref(),
            Some("os-test floats: 2: basic/a/x, basic/b/y")
        );
    }

    #[test]
    fn exported_plan_preserves_literal_arguments_and_exact_replacement_positions() {
        let args = [
            "-L",
            "",
            "a space/$(literal)`file.o",
            "-o",
            "old output",
            "-lostest",
        ]
        .map(String::from)
        .to_vec();
        let encoded = exported_link_arguments(&args, 4, 1).unwrap();
        let decoded = encoded
            .strip_suffix(&[0])
            .unwrap()
            .split(|byte| *byte == 0)
            .map(|word| std::str::from_utf8(word).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            decoded,
            [
                "-flavor",
                "gnu",
                "-L",
                "{ARCHIVE_DIR}",
                "a space/$(literal)`file.o",
                "-o",
                "{OUTPUT}",
                "-lostest"
            ]
        );
        assert!(exported_link_arguments(&args, 3, 1).is_err());
        let mut colliding = args;
        colliding.push("{OUTPUT}".into());
        assert!(exported_link_arguments(&colliding, 4, 1).is_err());
    }

    #[test]
    fn single_test_result_preserves_all_five_classifications() {
        for verdict in [
            Verdict::Pass,
            Verdict::Unknown,
            Verdict::Unsupported,
            Verdict::Excepted,
        ] {
            assert!(finish_one("io/single-host", verdict, "output\n").is_ok());
        }
        assert_eq!(
            finish_one("io/single-host", Verdict::Fail, "partial\n"),
            Err("os-test io/single-host: FAIL".to_owned())
        );
    }

    #[test]
    fn single_test_missing_start_end_and_timeout_propagate_failure() {
        let test = Test {
            name: "io/single-host".to_owned(),
            suite: "io".to_owned(),
            test: "single-host".to_owned(),
            built: String::new(),
        };
        for (log, wanted) in [
            ("init: boot stopped\n", "timeout: the test did not start"),
            (
                "@@os-test begin io/single-host\npartial\n",
                "timeout: no end of the test",
            ),
            (
                "@@os-test begin io/single-host\npartial\n\
                 @@os-test end io/single-host timeout\n",
                "exit: timeout",
            ),
        ] {
            let (verdict, text) = judge(
                Path::new("unused-single-test-expectations"),
                &test,
                outcome(log, &test.name),
            )
            .unwrap();
            assert_eq!(verdict, Verdict::Fail);
            assert!(text.contains(wanted), "{text:?}");
            assert_eq!(
                finish_one(&test.name, verdict, &text),
                Err("os-test io/single-host: FAIL".to_owned())
            );
        }
    }

    /// A boot's log: the services' lines around the runner's marks.
    fn log(text: &[&str]) -> String {
        text.join("\n") + "\n"
    }

    fn ofd_conflict_files() -> Vec<(String, String)> {
        vec![("posix".to_owned(), "F_OFD_SETLK: EWOULDBLOCK\n".to_owned())]
    }

    #[test]
    fn ofd_conflict_accepts_normative_errno_for_three_reopen_probes() {
        for name in [
            "io/ofd-setlk-rd-reopen-wr",
            "io/ofd-setlk-wr-reopen-rd",
            "io/ofd-setlk-wr-reopen-wr",
        ] {
            assert_eq!(
                judge_test_expectations(name, &ofd_conflict_files(), "F_OFD_SETLK: EAGAIN\n", 1),
                Expectation::Defined
            );
        }
    }

    #[test]
    fn ofd_conflict_rejects_success_wrong_errno_and_extra_output() {
        for output in [
            "exit: 0\n",
            "F_RDLCK\n",
            "F_UNLCK\n",
            "F_WRLCK\n",
            "F_OFD_SETLK: EBADF\n",
            "F_OFD_SETLK: EACCES\n",
            "F_OFD_SETLK: ENOLCK\n",
            "F_OFD_SETLK: EAGAIN\nextra\n",
            "fcntl: F_OFD_SETLK: EAGAIN\n",
        ] {
            assert_eq!(
                judge_test_expectations(
                    "io/ofd-setlk-rd-reopen-wr",
                    &ofd_conflict_files(),
                    output,
                    1
                ),
                Expectation::Unmet,
                "{output:?}"
            );
        }
    }

    #[test]
    fn ofd_conflict_rejects_unlisted_tests_and_wrong_exit_status() {
        for name in [
            "io/ofd-setlk-rd-reopen-rd",
            "io/setlk-rd-reopen-wr",
            "signal/ofd-setlk-rd-reopen-wr",
        ] {
            assert_eq!(
                judge_test_expectations(name, &ofd_conflict_files(), "F_OFD_SETLK: EAGAIN\n", 1),
                Expectation::Unmet
            );
        }
        for code in [0, 2, 139] {
            assert_eq!(
                judge_test_expectations(
                    "io/ofd-setlk-rd-reopen-wr",
                    &ofd_conflict_files(),
                    "F_OFD_SETLK: EAGAIN\n",
                    code
                ),
                Expectation::Unmet
            );
        }
    }

    #[test]
    fn ofd_conflict_requires_the_exact_defined_upstream_expectation() {
        for files in [
            vec![],
            vec![("posix".to_owned(), "F_OFD_SETLK: EBADF\n".to_owned())],
            vec![(
                "unknown.posix".to_owned(),
                "F_OFD_SETLK: EWOULDBLOCK\n".to_owned(),
            )],
        ] {
            assert_eq!(
                judge_test_expectations(
                    "io/ofd-setlk-rd-reopen-wr",
                    &files,
                    "F_OFD_SETLK: EAGAIN\n",
                    1
                ),
                Expectation::Unmet
            );
        }
    }

    #[test]
    fn ofd_conflict_preserves_ordinary_defined_and_unknown_results() {
        let name = "io/ofd-setlk-rd-reopen-wr";
        assert_eq!(
            judge_test_expectations(name, &ofd_conflict_files(), "F_OFD_SETLK: EWOULDBLOCK\n", 1),
            Expectation::Defined
        );
        let files = vec![(
            "unknown.posix".to_owned(),
            "F_OFD_SETLK: EAGAIN\n".to_owned(),
        )];
        assert_eq!(
            judge_test_expectations(name, &files, "F_OFD_SETLK: EAGAIN\n", 1),
            Expectation::Open
        );
    }

    #[test]
    fn reads_the_link_line_of_rustc() {
        let text = "warning: x\nLC_ALL=\"C\" PATH=\"/a b:/c\" \"/t/rust-lld\" \"-flavor\" \"gnu\" \
            \"/o/a\\\\b \\\"q\\\".rcgu.o\" \"-lostest\" \"-o\" \"/o/out\"\n    Finished\n";
        assert_eq!(
            linker_arguments(text).unwrap(),
            [
                "-flavor",
                "gnu",
                "/o/a\\b \"q\".rcgu.o",
                "-lostest",
                "-o",
                "/o/out"
            ]
        );
        assert!(linker_arguments("no link line here\n").is_err());
    }

    #[test]
    fn probe_archive_precedes_search_paths_with_rust_lld() {
        let parse = |flavor: &str| {
            linker_arguments(&format!(
                "\"/tools/rust-lld\" {flavor} \"a.rcgu.o\" \"-L\" \"/old path\" \
                 \"-lostest\" \"--fix-cortex-a53-843419\" \"-o\" \"old.elf\""
            ))
            .unwrap()
        };
        for mut args in [parse("\"-flavor\" \"gnu\""), parse("")] {
            check_link_line(&args).unwrap();
            let search = probe_search_start(&args).unwrap();
            args.splice(search..search, ["-L".to_owned(), "/test path".to_owned()]);
            let paths = args
                .windows(2)
                .filter(|pair| pair[0] == "-L")
                .map(|pair| pair[1].as_str())
                .collect::<Vec<_>>();
            assert_eq!(paths, ["/test path", "/old path"]);
        }
        for words in [
            vec!["-flavor"],
            vec!["-flavor", "darwin"],
            vec!["a.o", "-flavor", "gnu"],
            vec!["-flavor", "gnu", "-flavor", "gnu"],
        ] {
            let args = words.into_iter().map(str::to_owned).collect::<Vec<_>>();
            assert!(probe_search_start(&args).is_err());
        }
    }

    #[test]
    fn the_link_line_needs_one_archive_and_the_erratum_fix() {
        let line = |words: &[&str]| words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
        let fix = "--fix-cortex-a53-843419";
        assert!(check_link_line(&line(&["a.o", "-lostest", fix])).is_ok());
        assert!(check_link_line(&line(&["a.o", fix])).is_err());
        assert!(check_link_line(&line(&["a.o", "-lostest", "-lostest", fix])).is_err());
        assert!(check_link_line(&line(&["a.o", "/d/libostest.a", fix])).is_err());
        assert!(check_link_line(&line(&["a.o", "-lostest"])).is_err());
    }

    /// The test's own lines between its marks, `exit: N` for an empty
    /// output or a status of 2 or more.
    #[test]
    fn outcome_is_what_run_sh_writes() {
        let log = log(&[
            "boot complete",
            "init: services started",
            "ramfs: ready",
            "@@os-test begin io/open",
            "pipe: ready",
            "tty: ready",
            "entropy: seeded from the device",
            "open: EISDIR",
            "@@os-test end io/open exit 1",
            "@@os-test begin io/silent",
            "@@os-test end io/silent exit 0",
            "@@os-test begin io/aborted",
            "NULL",
            "@@os-test end io/aborted exit 134",
            "@@os-test begin io/unexpected",
            "tty: unexpected failure",
            "@@os-test end io/unexpected exit 1",
            "@@os-test begin basic/service-lines",
            "entropy: seeded from the boot page (32 bytes)",
            "service step: 12 kind 64 3480 ticks detail 3",
            "service wait: 15 kind 64 3480 ticks of 23806",
            "service gap: 9 kind 1 120 ticks of 900",
            "init: tty budget serve: at least 1 overruns, at least 1 in all, kernel counts 1; next line at 10 in all, the count is on the status page",
            "tty: serve runs under its budget",
            "uart: serve runs under its budget",
            "layerd: STARTING answered 1: build 1 (1 episodes, longest 0 ms)",
            "layerd: index of 0 names and 0 deletions built in 378 ms, 10 steps, 5 overruns, READY at 502 ms of uptime",
            "@@os-test end basic/service-lines exit 0",
            "@@os-test begin basic/service-lines-fail",
            "entropy: seeded from the boot page (32 bytes)",
            "ASSERT failed",
            "@@os-test end basic/service-lines-fail exit 1",
            "@@os-test begin basic/wait-cut",
            "virtio-rng: virtio-mmio at 0xa003e00, line 79, status 0x0",
            "virtio-rng: virtio-mmio at 0x10001000, line 5, status 0x1",
            "service wait cut: 15 kind 64 3480 ticks of 23806",
            "@@os-test end basic/wait-cut exit 0",
            "@@os-test begin basic/own-lines",
            "net: something failed",
            "clock: ready twice",
            "init: oops",
            "service step: x kind 1 2 ticks",
            "init: tty budget serve: at least x overruns, at least 1 in all, kernel counts 1; next line at 10 in all, the count is on the status page",
            "@@os-test end basic/own-lines exit 1",
        ]);
        assert_eq!(
            outcome(&log, "basic/wait-cut"),
            Ended::Exited("exit: 0\n".to_owned(), 0)
        );
        assert_eq!(
            outcome(&log, "basic/own-lines"),
            Ended::Exited(
                "net: something failed\nclock: ready twice\ninit: oops\nservice step: x kind 1 2 ticks\ninit: tty budget serve: at least x overruns, at least 1 in all, kernel counts 1; next line at 10 in all, the count is on the status page\n"
                    .to_owned(),
                1
            )
        );
        assert_eq!(
            outcome(&log, "basic/service-lines"),
            Ended::Exited("exit: 0\n".to_owned(), 0)
        );
        assert_eq!(
            outcome(&log, "basic/service-lines-fail"),
            Ended::Exited("ASSERT failed\n".to_owned(), 1)
        );
        assert_eq!(
            outcome(&log, "io/open"),
            Ended::Exited("open: EISDIR\n".to_owned(), 1)
        );
        assert_eq!(
            outcome(&log, "io/silent"),
            Ended::Exited("exit: 0\n".to_owned(), 0)
        );
        assert_eq!(
            outcome(&log, "io/aborted"),
            Ended::Exited("NULL\nexit: 134\n".to_owned(), 134)
        );
        assert_eq!(
            outcome(&log, "io/unexpected"),
            Ended::Exited("tty: unexpected failure\n".to_owned(), 1)
        );
    }

    /// Output with no newline before the end mark is the output as it is;
    /// a death by a signal is the shell's status 128 + N; the lines of the
    /// services and the kernel's fault line are not the test's.
    #[test]
    fn marks_leave_the_output_as_it_was() {
        let log = log(&[
            "@@os-test begin signal/raise",
            "SIGUSR1@@os-test end signal/raise exit 0",
            "@@os-test begin signal/fault",
            "partial",
            "process fault: data abort from EL0 (EC 0x24) ESR=0x92000006 FAR=0x0 ELR=0x22f244",
            "clock: ready (unsynchronized start)",
            "@@os-test end signal/fault signal 11",
        ]);
        assert_eq!(
            outcome(&log, "signal/raise"),
            Ended::Exited("SIGUSR1".to_owned(), 0)
        );
        assert_eq!(
            outcome(&log, "signal/fault"),
            Ended::Exited("partial\nexit: 139\n".to_owned(), 139)
        );
    }

    /// A timeout the runner killed, a failure of the runner, a test that
    /// did not start and a log without the end of the test are FAILs,
    /// never scored by the expectations; the names of tests that begin
    /// alike are told apart.
    #[test]
    fn a_test_without_an_exit_fails() {
        let log = log(&[
            "@@os-test begin io/hung",
            "partial",
            "@@os-test end io/hung timeout",
            "@@os-test begin io/hung-twice",
            "@@os-test begin io/refused",
            "@@os-test end io/refused error spawn 2",
        ]);
        assert_eq!(
            outcome(&log, "io/hung"),
            Ended::Failed("partial\nexit: timeout\n".to_owned())
        );
        assert!(matches!(
            outcome(&log, "io/hung-twice"),
            Ended::Failed(text) if text.starts_with("timeout")
        ));
        assert_eq!(
            outcome(&log, "io/refused"),
            Ended::Failed("exit: error spawn 2\n".to_owned())
        );
        assert!(matches!(
            outcome(&log, "io/none"),
            Ended::Failed(text) if text.starts_with("timeout")
        ));
    }

    /// `ci` names each test of the list that no longer passes, and the
    /// passing tests the list lacks.
    #[test]
    fn the_list_of_passing_tests_holds() {
        let row = |name: &str, verdict| (name.to_owned(), verdict, String::new());
        let rows = [
            row("io/a", Verdict::Pass),
            row("io/b", Verdict::Fail),
            row("io/c", Verdict::Pass),
        ];
        let (lost, new) = compare("# comment\nio/a\nio/b\n\nio/d\n", &rows);
        assert_eq!(lost, ["io/b", "io/d"]);
        assert_eq!(new, ["io/c"]);
        assert_eq!(compare("io/a\nio/c\n", &rows), (vec![], vec![]));
    }

    /// A test with only `.unknown` expectations is UNKNOWN on one of them
    /// and FAILs on any other text; a defined expectation wins, and a test
    /// with a defined and an open one does not become UNKNOWN.
    #[test]
    fn open_expectations_are_their_own_outcome() {
        let file = |name: &str, text: &str| (name.to_owned(), text.to_owned());
        let open = [file("unknown.1", "a\n"), file("unknown.2", "b\n")];
        assert_eq!(judge_expectations(&open, "b\n"), Expectation::Open);
        assert_eq!(judge_expectations(&open, "c\n"), Expectation::Unmet);
        let mixed = [file("posix.1", "a\n"), file("unknown.1", "b\n")];
        assert_eq!(judge_expectations(&mixed, "a\n"), Expectation::Defined);
        assert_eq!(judge_expectations(&mixed, "b\n"), Expectation::Unmet);
        assert_eq!(judge_expectations(&[], "a\n"), Expectation::Unmet);
        let plain = [file("1", "a\n")];
        assert_eq!(judge_expectations(&plain, "a\n"), Expectation::Defined);
    }

    const HEADER: &str = "#define _POSIX_SPAWN 202405L\n#define _POSIX_SHELL 1\n";

    /// The marker of a test names the options it needs: one unistd.h does
    /// not define makes it UNSUPPORTED, an alternative with a claimed option
    /// does not, and an option without a macro in the table stays claimed.
    #[test]
    fn unclaimed_options_are_read_from_the_marker() {
        let find = |source| unclaimed_option(source, HEADER);
        assert_eq!(find("/*[SPN PS]*/\n/* Test */"), Some("PS".to_owned()));
        assert_eq!(find("/*[XSI]*/\nint x;"), Some("XSI".to_owned()));
        assert_eq!(find("/*[TSH]*/\nint x;"), Some("TSH".to_owned()));
        assert_eq!(find("/*[SPN]*/\nint x;"), None);
        assert_eq!(find("/*[PS|SPN]*/\nint x;"), None);
        assert_eq!(find("/*[ZZZ]*/\nint x;"), None);
        assert_eq!(find("/*[RPP|TPP]*/\nint x;"), Some("RPP|TPP".to_owned()));
        assert_eq!(find("/*[MC1]*/\nint x;"), Some("MC1".to_owned()));
        assert_eq!(
            unclaimed_option("/*[MC1]*/\n", "#define _POSIX_THREAD_PRIO_INHERIT 1\n"),
            None
        );
        assert_eq!(find("/*[PS|XSI]*/\nint x;"), Some("PS|XSI".to_owned()));
        assert_eq!(find("/* Test sigaltstack. */"), None);
        assert_eq!(find(""), None);
        // The header decides: with _POSIX_SPAWN gone SPN is unclaimed, and
        // a longer macro name does not stand for a shorter one.
        assert_eq!(unclaimed_option("/*[SPN]*/\n", ""), Some("SPN".to_owned()));
        assert_eq!(
            unclaimed_option("/*[XSI]*/\n", "#define _XOPEN_UNIX_X 1\n"),
            Some("XSI".to_owned())
        );
        assert_eq!(
            unclaimed_option("/*[XSI]*/\n", "#define _XOPEN_UNIX 1\n"),
            None
        );
    }

    /// The macros come from the preprocessor: one that unistd.h takes from
    /// an included header or writes as `# define` still counts, a comment
    /// or a longer name does not.
    #[test]
    fn macros_come_from_the_preprocessor() {
        let dir = std::env::temp_dir().join(format!("stafeto-macros-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("unistd.h"),
            "#include <more.h>\n# define _POSIX_SPAWN 202405L\n// #define _XOPEN_UNIX 1\n#define _XOPEN_UNIX_X 1\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("more.h"),
            "#define _POSIX_THREAD_PROCESS_SHARED 202405L\n",
        )
        .unwrap();
        let macros = macros_of(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(claims(&macros, "SPN"));
        assert!(claims(&macros, "TSH"));
        assert!(!claims(&macros, "XSI"));
        assert!(!claims(&macros, "PS"));
    }

    /// A test that hangs, faults or is killed is a FAIL even for an option
    /// the system does not claim; one that exits by itself is UNSUPPORTED.
    #[test]
    fn a_crash_is_not_an_unsupported_option() {
        let unclaimed = || Ok(true);
        let by = |met, exited, text| decide(met, exited, text, unclaimed).unwrap();
        let unmet = || Expectation::Unmet;
        assert_eq!(by(unmet(), true, "first: EINVAL\n"), Verdict::Unsupported);
        assert_eq!(by(unmet(), true, "exit: 1\n"), Verdict::Unsupported);
        assert_eq!(by(unmet(), true, "partial\nexit: 139\n"), Verdict::Fail);
        assert_eq!(by(unmet(), true, "exit: 128\n"), Verdict::Fail);
        assert_eq!(by(unmet(), false, "timeout: no end\n"), Verdict::Fail);
        // A claimed option, a pass and an open outcome keep their verdicts.
        let claimed = || Ok(false);
        assert_eq!(
            decide(unmet(), true, "x\n", claimed).unwrap(),
            Verdict::Fail
        );
        assert_eq!(by(Expectation::Defined, true, "exit: 0\n"), Verdict::Pass);
        assert_eq!(by(Expectation::Open, true, "0\n"), Verdict::Unknown);
        assert!(!died_by_signal("first lockf: EINVAL\n"));
        assert!(!died_by_signal("exit: 127\n"));
        assert!(!died_by_signal(""));
    }

    const DUP3: &str = "# comment\n\nio/dup3\t1\tdup3: EBADF\\n\tnorm\t5g\n";

    /// The exception holds on the exact name, code and output.
    #[test]
    fn an_exception_holds_on_the_exact_outcome() {
        let list = parse_exceptions(DUP3).unwrap();
        assert_eq!(list.len(), 1);
        assert!(excepted(&list, "io/dup3", 1, "dup3: EBADF\n"));
        // Another text of the output, another code, a name outside the file.
        assert!(!excepted(&list, "io/dup3", 1, "dup3: EINVAL\n"));
        assert!(!excepted(&list, "io/dup3", 1, "dup3: EBADF\nmore\n"));
        assert!(!excepted(&list, "io/dup3", 2, "dup3: EBADF\n"));
        assert!(!excepted(&list, "io/dup2", 1, "dup3: EBADF\n"));
    }

    #[test]
    fn the_file_of_exceptions_is_read_strictly() {
        assert!(parse_exceptions("a\t1\tx\\n\tnorm\n").is_err());
        assert!(parse_exceptions("a\tone\tx\\n\tnorm\tstage\n").is_err());
        assert!(parse_exceptions("a\t1\tx\tnorm\tstage\n").is_err());
        assert!(parse_exceptions("a\t1\tx\\q\\n\tnorm\tstage\n").is_err());
        assert!(parse_exceptions("a\t1\tx\\n\tn\ts\na\t1\tx\\n\tn\ts\n").is_err());
        assert_eq!(
            parse_exceptions("a\t1\tx\\\\\\n\tn\ts\n").unwrap()[0].output,
            "x\\\n"
        );
    }

    /// A line whose test is not EXCEPTED is named, so that `ci` fails.
    #[test]
    fn a_stale_exception_is_named() {
        let list = parse_exceptions(DUP3).unwrap();
        let row = |verdict| ("io/dup3".to_owned(), verdict, String::new());
        assert!(exceptions_not_held(&list, &[row(Verdict::Excepted)], None).is_empty());
        assert_eq!(
            exceptions_not_held(&list, &[row(Verdict::Fail)], None),
            ["io/dup3"]
        );
        assert_eq!(
            exceptions_not_held(&list, &[row(Verdict::Pass)], None),
            ["io/dup3"]
        );
        assert!(exceptions_not_held(&list, &[], Some("basic")).is_empty());
    }

    #[test]
    fn the_score_counts_every_verdict() {
        let row = |verdict| (String::new(), verdict, String::new());
        let rows = [
            row(Verdict::Pass),
            row(Verdict::Fail),
            row(Verdict::Unsupported),
            row(Verdict::Unknown),
            row(Verdict::Unknown),
            row(Verdict::Excepted),
        ];
        assert_eq!(
            score(&rows),
            "PASS 1, FAIL 1, EXCEPTED 1, UNSUPPORTED 1, UNKNOWN 2 of 6"
        );
    }

    #[test]
    fn suite_selection_preserves_directory_boundaries_and_rejects_empty() {
        let tests = |names: &[&str]| {
            names
                .iter()
                .map(|name| Test {
                    name: (*name).to_owned(),
                    suite: "unused".to_owned(),
                    test: "unused".to_owned(),
                    built: "object".to_owned(),
                })
                .collect()
        };
        let selected = select_suite(
            tests(&[
                "pty/a",
                "pty-other/b",
                "basic/termios/a",
                "basic/termios-extra/b",
            ]),
            "pty",
        )
        .unwrap();
        assert_eq!(
            selected.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
            ["pty/a"]
        );
        let selected = select_suite(
            tests(&["basic/termios/a", "basic/termios-extra/b"]),
            "basic/termios",
        )
        .unwrap();
        assert_eq!(selected.len(), 1);
        assert!(select_suite(tests(&["pty-other/a"]), "pty").is_err());
        assert!(select_suite(tests(&[]), "basic/termios").is_err());
    }

    #[test]
    fn readiness_calls_and_explicit_groups() {
        assert!(readiness_group("basic/poll/poll"));
        assert!(readiness_group("basic/sys_select/select"));
        assert!(readiness_group("signal/ppoll-block-raise"));
        assert!(readiness_group("pty/pty-poll"));
        assert!(readiness_group("pty/pty-hup-poll"));
        assert!(!readiness_group("signal/other-poll"));
        assert!(needs_poll("int n = poll(fds, 1, 0);"));
        assert!(needs_poll("int n = ppoll(fds, 1, NULL, NULL);"));
        assert!(needs_poll("int n = select(1, &set, NULL, NULL, &tv);"));
        assert!(needs_poll(
            "int n = pselect(1, &set, NULL, NULL, NULL, NULL);"
        ));
        assert!(!needs_poll("int fd = open(path, O_RDWR);"));
        // Programs started from files run (5c), fork (5d) and pipes (5e).
        assert!(!needs_poll("execlp(argv[0], argv[0], \"2\", NULL);"));
        assert!(!needs_poll("pid_t child = fork();"));
        assert!(!needs_poll("if (pipe(fds) < 0)"));
        assert!(!needs_poll("if (pipe2(fds, O_CLOEXEC) < 0)"));
        assert!(!needs_poll(
            "posix_spawn(&pid, program, NULL, NULL, argv, environ);"
        ));
    }
}
