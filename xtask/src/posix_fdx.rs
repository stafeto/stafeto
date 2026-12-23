// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask posix-fdx [--part P]`: the C probe of the descriptor calls Wayland needs
//! (tests/posix-fdx), whose lines are set against those of Linux.
//!
//! The probe prints one line `name: outcome` for each check, between `posix-fdx: begin` and
//! `posix-fdx: end`; a name is `part.row`. The same C files are built for the host when the host
//! is Linux (the runners of the ci) and run there, and the lines they print must be the lines of
//! `tests/posix-fdx/linux.txt`, else the run fails and says what Linux printed (the reference
//! is written from the documented behaviour of Linux and the first run on Linux corrects it).
//! On any other host the Linux side is skipped (`linux: skipped`) and the guest's lines are set
//! against `linux.txt`. The guest's lines equal Linux's except for the rows of
//! `tests/posix-fdx/departures.txt`, each of which names the outcome of both sides.
//!
//! `--part P` judges the rows of the part `P` only (the guest runs the whole probe in any case).

use crate::{
    BOOT_PROFILE, BOOT_TIMEOUT, INIT_STACK_SIZE, ImageProgram, PIPE_STACK_SIZE, POSIX_STACK_SIZE,
    Profile, TERM_B, build_boot_image, longest_steps, probe_kernel, qemu, relibc, root,
    run_until_all, step_line,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

/// The parts of the probe: the prefix of the rows each part prints.
pub const PARTS: &[&str] = &[
    "peercred", "scm", "eventfd", "flock", "timerfd", "memfd", "signalfd", "mmap", "epipe",
];

const BEGIN: &str = "posix-fdx: begin";
const END: &str = "posix-fdx: end";

const fn programs(
    steps: &'static [&'static str],
    probe: &'static [&'static str],
    ramfs: &'static [&'static str],
) -> [ImageProgram; 11] {
    let mut file_service = crate::POSIX_PROCS_PROGRAMS[1];
    file_service.3 = ramfs;
    [
        ("init", "init", INIT_STACK_SIZE, &["table-posix-fdx"]),
        ("uart", "uart", crate::UART_STACK_SIZE, &[]),
        ("tty", "tty", crate::TTY_STACK_SIZE, &["quiet-steps"]),
        file_service,
        ("pipe", "pipe", PIPE_STACK_SIZE, steps),
        crate::POSIX_PROCS_PROGRAMS[3],
        crate::POSIX_PROCS_PROGRAMS[4],
        ("posix-fdx", "posix-fdx", POSIX_STACK_SIZE, probe),
        crate::POSIX_PROCS_PROGRAMS[6],
        crate::POSIX_PROCS_PROGRAMS[8],
        crate::POSIX_PROCS_PROGRAMS[9],
    ]
}
pub static PROGRAMS: [ImageProgram; 11] = programs(&[], &[], &[]);
pub static PROGRAMS_STEPS: [ImageProgram; 11] = programs(&["steps"], &[], &["steps"]);

/// The deliberate breaks of the layer and the services the probe must see: the feature that does
/// the wrong thing (of the probe's program, or of the pipe service), the programs it builds, and
/// the rows that must then print another outcome than the reference.
pub static BREAKS: [(&str, [ImageProgram; 11], &[&str]); 11] = [
    (
        "break-memfd-layer-offset",
        programs(&[], &["break-memfd-layer-offset"], &[]),
        &["memfd.shared-offset"],
    ),
    (
        "break-memfd-no-zero",
        programs(&[], &["break-memfd-no-zero"], &[]),
        &["memfd.shrink-grow-zero"],
    ),
    (
        "break-memfd-remap-copy",
        programs(&[], &["break-memfd-remap-copy"], &[]),
        &["memfd.mremap-maymove", "memfd.mremap-in-place"],
    ),
    (
        "break-memfd-no-hold",
        programs(&[], &["break-memfd-no-hold"], &[]),
        &[
            "memfd.mremap-after-close",
            "memfd.hold-released",
            "memfd.fork-hold",
        ],
    ),
    (
        "break-memfd-zero-floor",
        programs(&["break-memfd-zero-floor"], &[], &[]),
        &["memfd.zero-grant-refused"],
    ),
    (
        "break-eventfd-no-sequence",
        programs(&["break-eventfd-no-sequence"], &[], &[]),
        &["eventfd.epollet-rewrite", "eventfd.epollet-waker"],
    ),
    (
        "break-signalfd-router",
        programs(&[], &["break-signalfd-router"], &[]),
        &["signalfd.epoll-ready"],
    ),
    (
        "break-signalfd-publish-late",
        programs(&[], &["break-signalfd-publish-late"], &[]),
        &["signalfd.poll-ready"],
    ),
    (
        "break-ramfs-pass-leak",
        programs(&[], &[], &["break-ramfs-pass-leak"]),
        &["scm.ram-receiver-gone"],
    ),
    (
        "break-signalfd-foreign-read",
        programs(&[], &["break-signalfd-foreign-read"], &[]),
        &["signalfd.thread-directed-other-not-seen"],
    ),
    (
        "break-cancel-masks-error",
        programs(&[], &["break-cancel-masks-error"], &[]),
        &[
            "epipe.asleep-512",
            "epipe.asleep-4096",
            "epipe.default-action",
            "epipe.socketpair-4096",
        ],
    ),
];

/// The rows in `lines`, in order: the lines of the probe between its begin and end lines that
/// read `part.row: outcome`. Err when a line of the probe is missing.
pub fn rows(lines: &[String]) -> Result<Vec<(String, String)>, String> {
    let begin = lines
        .iter()
        .position(|l| l.trim() == BEGIN)
        .ok_or("the probe never printed its begin line")?;
    let end = lines
        .iter()
        .rposition(|l| l.trim() == END)
        .ok_or("the probe never printed its end line")?;
    if end < begin {
        return Err("the end line of the probe comes before its begin line".to_owned());
    }
    let mut out = Vec::new();
    for line in &lines[begin + 1..end] {
        let Some((name, outcome)) = line.trim().split_once(": ") else {
            continue;
        };
        if name.contains('.') && !name.contains(' ') && !outcome.is_empty() {
            out.push((name.to_owned(), outcome.to_owned()));
        }
    }
    Ok(out)
}

/// A reference file: one `name: outcome` line each; blank lines and `#` lines are comments.
pub fn parse_reference(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, outcome) = line
            .split_once(": ")
            .ok_or_else(|| format!("a line of the reference without `name: outcome`: {line:?}"))?;
        out.push((name.to_owned(), outcome.to_owned()));
    }
    Ok(out)
}

/// One departure: the row, the outcome of the guest, the outcome of Linux.
#[derive(Debug, PartialEq, Eq)]
pub struct Departure {
    pub guest: String,
    pub linux: String,
}

/// `departures.txt`: `name | guest outcome | linux outcome | reason`, one row each.
pub fn parse_departures(text: &str) -> Result<BTreeMap<String, Departure>, String> {
    let mut out = BTreeMap::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('|').map(str::trim).collect();
        let [name, guest, linux, reason] = parts.as_slice() else {
            return Err(format!(
                "a departure needs `name | guest | linux | reason`: {line:?}"
            ));
        };
        if reason.is_empty() {
            return Err(format!("the departure {name} gives no reason"));
        }
        let departure = Departure {
            guest: (*guest).to_owned(),
            linux: (*linux).to_owned(),
        };
        if out.insert((*name).to_owned(), departure).is_some() {
            return Err(format!("the departure {name} is listed twice"));
        }
    }
    Ok(out)
}

fn in_part(name: &str, part: Option<&str>) -> bool {
    part.is_none_or(|p| name.split_once('.').is_some_and(|(n, _)| n == p))
}

fn map(rows: &[(String, String)], part: Option<&str>) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (name, outcome) in rows.iter().filter(|(n, _)| in_part(n, part)) {
        if out.insert(name.clone(), outcome.clone()).is_some() {
            return Err(format!("the row {name} is printed twice"));
        }
    }
    Ok(out)
}

/// The rows on which the reference and the real lines of Linux differ, one a line: the name, what
/// linux.txt says and what Linux printed. A log shows the end of a long message only, so the
/// message holds the differences alone.
fn differing(want: &BTreeMap<String, String>, got: &BTreeMap<String, String>) -> String {
    let mut text = String::new();
    for name in want
        .keys()
        .chain(got.keys().filter(|n| !want.contains_key(*n)))
    {
        let (reference, real) = (want.get(name), got.get(name));
        if reference != real {
            text += &format!(
                "{name}: linux.txt says {}, Linux printed {}\n",
                reference.map_or("nothing", String::as_str),
                real.map_or("nothing", String::as_str)
            );
        }
    }
    text
}

/// The guest's rows against the rows of Linux, up to the departures: every row is on both sides,
/// equal unless it is a departure, and a departure names exactly what both sides print.
pub fn compare(
    guest: &[(String, String)],
    linux: &[(String, String)],
    departures: &BTreeMap<String, Departure>,
    part: Option<&str>,
) -> Result<(), String> {
    let guest = map(guest, part)?;
    let linux = map(linux, part)?;
    let mut problems = Vec::new();
    for name in guest.keys().chain(linux.keys()) {
        if !guest.contains_key(name) {
            problems.push(format!("{name}: Linux has it and the guest printed none"));
        } else if !linux.contains_key(name) {
            problems.push(format!("{name}: the guest printed it and Linux has none"));
        }
    }
    for (name, g) in &guest {
        let Some(l) = linux.get(name) else { continue };
        match departures.get(name) {
            None if g != l => problems.push(format!("{name}: guest {g:?}, Linux {l:?}")),
            Some(d) if d.guest != *g || d.linux != *l => problems.push(format!(
                "{name}: departure says guest {:?} and Linux {:?}, the lines are guest {g:?} and Linux {l:?}",
                d.guest, d.linux
            )),
            _ => {}
        }
    }
    for name in departures.keys().filter(|n| in_part(n, part)) {
        if !guest.contains_key(name) {
            problems.push(format!("{name}: a departure of a row nobody prints"));
        }
    }
    problems.sort();
    problems.dedup();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "the guest differs from Linux:\n  {}",
            problems.join("\n  ")
        ))
    }
}

fn probe_dir() -> PathBuf {
    root().join("tests/posix-fdx")
}

/// Builds the C files for the host and runs them where the host is Linux: Ok(None) elsewhere.
fn linux_rows() -> Result<Option<Vec<(String, String)>>, String> {
    if std::env::consts::OS != "linux" {
        return Ok(None);
    }
    let dir = probe_dir();
    let mut sources: Vec<PathBuf> = std::fs::read_dir(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "c"))
        .collect();
    sources.sort();
    let out = root().join("target/posix-fdx");
    std::fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    let binary = out.join("posix-fdx-linux");
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_owned());
    let status = Command::new(&cc)
        .args([
            "-std=gnu11",
            "-O2",
            "-fno-builtin",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pthread",
        ])
        .args(&sources)
        .arg("-o")
        .arg(&binary)
        .status()
        .map_err(|e| format!("{cc}: {e}"))?;
    if !status.success() {
        return Err(format!("the host compiler failed on the probe: {status}"));
    }
    // Some rows need the superuser (a connector that gives up its ids): run as root, by sudo
    // where the runner is not.
    let uid = Command::new("id")
        .arg("-u")
        .output()
        .map_err(|e| format!("id: {e}"))?;
    let root_user = String::from_utf8_lossy(&uid.stdout).trim() == "0";
    let mut cmd = if root_user {
        Command::new(&binary)
    } else {
        let mut c = Command::new("sudo");
        c.arg("-n").arg(&binary);
        c
    };
    let run = cmd.output().map_err(|e| format!("{cmd:?}: {e}"))?;
    let text = String::from_utf8_lossy(&run.stdout).into_owned();
    if !run.status.success() {
        return Err(format!(
            "the probe on Linux failed ({}; as root: {root_user}): {text}{}",
            run.status,
            String::from_utf8_lossy(&run.stderr)
        ));
    }
    let lines: Vec<String> = text.lines().map(str::to_owned).collect();
    rows(&lines).map(Some)
}

/// The judgement of the guest's lines: against the reference and, on Linux, the reference
/// against the real lines of the host.
fn judge(lines: &[String], part: Option<&str>) -> Result<(), String> {
    let dir = probe_dir();
    let reference = parse_reference(
        &std::fs::read_to_string(dir.join("linux.txt")).map_err(|e| format!("linux.txt: {e}"))?,
    )?;
    let departures = parse_departures(
        &std::fs::read_to_string(dir.join("departures.txt"))
            .map_err(|e| format!("departures.txt: {e}"))?,
    )?;
    match linux_rows()? {
        None => println!("linux: skipped"),
        Some(real) => {
            let (want, got) = (map(&reference, part)?, map(&real, part)?);
            if want != got {
                return Err(format!(
                    "tests/posix-fdx/linux.txt is not what Linux prints; the rows that differ (correct them in linux.txt):\n{}",
                    differing(&want, &got)
                ));
            }
            println!(
                "linux: the host's {} rows are those of linux.txt",
                got.len()
            );
        }
    }
    let guest = rows(lines)?;
    compare(&guest, &reference, &departures, part)?;
    println!(
        "posix-fdx: {} rows of the guest match Linux, {} departures",
        map(&guest, part)?.len(),
        departures.keys().filter(|n| in_part(n, part)).count()
    );
    Ok(())
}

fn run_guest(steps: bool) -> Result<Vec<String>, String> {
    let programs: &[ImageProgram] = if steps { &PROGRAMS_STEPS } else { &PROGRAMS };
    run_programs("boot-posix-fdx.img", programs, BOOT_PROFILE)
}

fn run_programs(
    name: &'static str,
    programs: &'static [ImageProgram],
    profile: Profile,
) -> Result<Vec<String>, String> {
    if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
        relibc()?;
    }
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(name, programs, profile)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS).args(qemu::ICOUNT);
    let output = run_until_all(
        cmd,
        BOOT_TIMEOUT,
        &["init: posix-fdx ended: ", "posix-fdx: ok"],
        &kernel.elf,
    )?;
    qemu::expect_marker(&output, "posix-fdx: ok")?;
    qemu::expect_stopped_on(&output, "init: posix-fdx ended: exit code 0, not restarted")?;
    Ok(output.lines)
}

/// One break built into the probe and run: the rows it is made for must print another outcome than
/// the reference (`linux.txt`). The images of the breaks have a name of their own, so that the
/// jobs of `ci` that run the normal probe at the same time keep their image.
fn break_probe(name: &str) -> Result<(), String> {
    let Some((feature, programs, rows_named)) = BREAKS
        .iter()
        .find(|(n, _, _)| *n == name || n.strip_prefix("break-") == Some(name))
    else {
        let names: Vec<&str> = BREAKS.iter().map(|(n, _, _)| *n).collect();
        return Err(format!("no break {name:?}; the breaks are {names:?}"));
    };
    let reference = parse_reference(
        &std::fs::read_to_string(probe_dir().join("linux.txt"))
            .map_err(|e| format!("linux.txt: {e}"))?,
    )?;
    let lines = run_programs("boot-posix-fdx-break.img", programs, Profile::Light)?;
    let guest = map(&rows(&lines)?, None)?;
    for name in *rows_named {
        let outcome = guest
            .get(*name)
            .ok_or_else(|| format!("{feature}: the probe printed no row {name}"))?;
        let want = reference
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, o)| o)
            .ok_or_else(|| format!("{name} is not in linux.txt"))?;
        if outcome == want {
            return Err(format!(
                "{feature}: the row {name} still prints {outcome:?}; the break is not caught"
            ));
        }
        println!(
            "posix-fdx-breaks: {feature}: {name} prints {outcome:?} (the reference says {want:?})"
        );
    }
    Ok(())
}

/// `cargo xtask posix-fdx-breaks`: every break of `BREAKS`, each seen by its rows.
pub fn breaks() -> Result<(), String> {
    for (name, _, _) in &BREAKS {
        break_probe(name)?;
    }
    Ok(())
}

/// `cargo xtask posix-fdx [--part P | --break NAME]`.
pub fn probe(args: &[String]) -> Result<(), String> {
    if let [flag, name] = args
        && flag == "--break"
    {
        return break_probe(name);
    }
    let part = match args {
        [] => None,
        [flag, p] if flag == "--part" => {
            if !PARTS.contains(&p.as_str()) {
                return Err(format!("no part {p:?}; the parts are {PARTS:?}"));
            }
            Some(p.as_str())
        }
        _ => return Err("usage: cargo xtask posix-fdx [--part P | --break NAME]".to_owned()),
    };
    let lines = run_guest(false)?;
    judge(&lines, part)
}

/// `cargo xtask posix-fdx-steps`: the same probe with the pipe service's step statistics: the
/// longest step of each kind stays under term B.
pub fn steps() -> Result<(), String> {
    let lines = run_guest(true)?;
    judge(&lines, None)?;
    let rows = longest_steps(&lines, "4");
    step_line::within_b(&lines, "4", step_line::Kinds::Except(&[64]))?;
    let mut worst = 0;
    for (kind, ticks, detail) in &rows {
        let name = match kind {
            26..=39 | 43 | 44 => format!("socket call {kind}"),
            64 => "heartbeat".to_owned(),
            65 => "own step".to_owned(),
            _ => format!("method {kind}"),
        };
        println!("pipe service {name}: {ticks} ticks, detail {detail}, B {TERM_B}");
        if *kind != 64 {
            worst = worst.max(*ticks);
            if *ticks > TERM_B {
                return Err(format!(
                    "the pipe service: a step past term B: {kind} {ticks}"
                ));
            }
        }
    }
    // The file service of RAM (tag 2 in this image): its steps are told as the pipe service's
    // are. The methods EXPORT (87) and ADOPT (88) must stay under term B; the rest is told for
    // the comparison with the steps before the passes.
    let mut ram_worst = (0, 0);
    for (kind, ticks, detail) in &longest_steps(&lines, "2") {
        println!("RAM service method {kind}: {ticks} ticks, detail {detail}, B {TERM_B}");
        if *kind != 64 && *ticks > ram_worst.1 {
            ram_worst = (*kind, *ticks);
        }
        if matches!(*kind, 87 | 88) && *ticks > TERM_B {
            return Err(format!(
                "the RAM service: a step of the passes past term B: {kind} {ticks}"
            ));
        }
    }
    println!(
        "posix-fdx-steps: the worst RAM step {} (method {}), the worst pipe step {worst} of B {TERM_B}",
        ram_worst.1, ram_worst.0
    );
    println!("posix-fdx-steps: the worst step {worst} of B {TERM_B}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &str) -> Vec<String> {
        text.lines().map(str::to_owned).collect()
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    }

    #[test]
    fn rows_are_the_lines_between_begin_and_end() {
        let l = lines(
            "init: x\nposix-fdx: begin\npeercred.pair: yes\nnoise\nscm.queue-16: no\nposix-fdx: end\nposix-fdx: ok",
        );
        assert_eq!(
            rows(&l).unwrap(),
            pairs(&[("peercred.pair", "yes"), ("scm.queue-16", "no")])
        );
        assert!(rows(&lines("peercred.pair: yes")).is_err());
        assert!(rows(&lines("posix-fdx: begin\npeercred.pair: yes")).is_err());
    }

    #[test]
    fn a_departure_names_both_sides_and_a_reason() {
        let d =
            parse_departures("# c\nscm.queue-16 | yes | no | Linux bounds by memory\n").unwrap();
        assert_eq!(
            d["scm.queue-16"],
            Departure {
                guest: "yes".to_owned(),
                linux: "no".to_owned()
            }
        );
        assert!(parse_departures("a.b | yes | no\n").is_err());
        assert!(parse_departures("a.b | yes | no |  \n").is_err());
        assert!(parse_departures("a.b | y | n | r\na.b | y | n | r\n").is_err());
    }

    #[test]
    fn the_guest_equals_linux_up_to_the_departures() {
        let linux = pairs(&[("a.x", "yes"), ("a.y", "no"), ("b.z", "yes")]);
        let none = BTreeMap::new();
        assert!(compare(&linux, &linux, &none, None).is_ok());
        // A different outcome, a missing row and an extra row fail.
        let other = pairs(&[("a.x", "yes"), ("a.y", "yes"), ("b.z", "yes")]);
        assert!(compare(&other, &linux, &none, None).is_err());
        assert!(compare(&linux[..2], &linux, &none, None).is_err());
        // A departure lets exactly the listed outcomes differ.
        let d = parse_departures("a.y | yes | no | r\n").unwrap();
        assert!(compare(&other, &linux, &d, None).is_ok());
        let third = pairs(&[("a.x", "yes"), ("a.y", "maybe"), ("b.z", "yes")]);
        assert!(compare(&third, &linux, &d, None).is_err());
        // A departure whose row now agrees is stale.
        assert!(compare(&linux, &linux, &d, None).is_err());
        // A part judges its rows only.
        assert!(compare(&other, &linux, &none, Some("b")).is_ok());
        assert!(compare(&other, &linux, &none, Some("a")).is_err());
    }

    #[test]
    fn the_probe_lists_its_parts() {
        for part in PARTS {
            assert!(
                probe_dir().join(format!("{part}.c")).exists()
                    || *part == "scm" && probe_dir().join("queue.c").exists(),
                "no C file for the part {part}"
            );
        }
        // Every row of the reference belongs to a part.
        let text = std::fs::read_to_string(probe_dir().join("linux.txt")).unwrap();
        for (name, _) in parse_reference(&text).unwrap() {
            assert!(PARTS.iter().any(|p| in_part(&name, Some(p))), "{name}");
        }
        let text = std::fs::read_to_string(probe_dir().join("departures.txt")).unwrap();
        let reference =
            parse_reference(&std::fs::read_to_string(probe_dir().join("linux.txt")).unwrap())
                .unwrap();
        for (name, d) in parse_departures(&text).unwrap() {
            let linux = reference.iter().find(|(n, _)| *n == name);
            assert_eq!(linux.map(|l| &l.1), Some(&d.linux), "{name}");
        }
    }

    #[test]
    fn the_difference_from_linux_names_only_the_rows_that_differ() {
        let row = |n: &str, o: &str| (n.to_owned(), o.to_owned());
        let want: BTreeMap<String, String> = [
            row("a.same", "yes"),
            row("b.other", "yes"),
            row("c.gone", "no"),
        ]
        .into();
        let got: BTreeMap<String, String> = [
            row("a.same", "yes"),
            row("b.other", "no"),
            row("d.new", "yes"),
        ]
        .into();
        assert_eq!(
            differing(&want, &got),
            "b.other: linux.txt says yes, Linux printed no\n\
             c.gone: linux.txt says no, Linux printed nothing\n\
             d.new: linux.txt says nothing, Linux printed yes\n"
        );
    }
}
