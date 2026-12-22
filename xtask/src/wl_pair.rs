// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask wl-pair [breaks]`: the pair probe of libwayland (tests/wl-pair) in QEMU. The server
//! is a libwayland server on relibc that makes its runtime directory, listens, starts the client
//! with `posix_spawn`, checks the pixels the client wrote in shared pools (memfd, in the second
//! run files of the runtime directory), grows a pool with `mremap`, takes SIGCHLD and the SIGTERM
//! it sends itself through the signalfd of its loop, and reads the credentials of the client with
//! SO_PEERCRED. The run needs the lines
//!
//! ```text
//! wl-pair-server: ticks 50 checked N matched N      (N at least 5, equal)
//! wl-pair-server: peer pid matches child: yes
//! wl-pair-server: child exit 0
//! wl-pair-client: results 5 matches 5
//! ```
//!
//! and the exit code 0 of the server, in both modes. `breaks` runs the probe on the layer with each
//! of three deliberate breaks, and the run must fail in the way each is made to.

use crate::{
    BOOT_PROFILE, BOOT_TIMEOUT, INIT_STACK_SIZE, ImageProgram, PIPE_STACK_SIZE, POSIX_STACK_SIZE,
    Profile, TTY_STACK_SIZE, UART_STACK_SIZE, build_boot_image, build_script, probe_kernel, qemu,
    relibc, root, run_cmd, run_until_all,
};

/// The programs of the image, the server and the client among them: the server is the record
/// init starts (`table_feature` names its table); the client is a file of the image, `/bin/wl-pair-client`.
const fn programs(
    table_feature: &'static [&'static str],
    server: &'static [&'static str],
    client: &'static [&'static str],
) -> [ImageProgram; 12] {
    [
        ("init", "init", INIT_STACK_SIZE, table_feature),
        ("uart", "uart", UART_STACK_SIZE, &[]),
        ("tty", "tty", TTY_STACK_SIZE, &[]),
        crate::POSIX_PROCS_PROGRAMS[1],
        ("pipe", "pipe", PIPE_STACK_SIZE, &["pipe-counters"]),
        crate::POSIX_PROCS_PROGRAMS[3],
        crate::POSIX_PROCS_PROGRAMS[4],
        ("wl-pair-server", "wl-pair-server", POSIX_STACK_SIZE, server),
        ("wl-pair-client", "wl-pair-client", POSIX_STACK_SIZE, client),
        crate::POSIX_PROCS_PROGRAMS[6],
        crate::POSIX_PROCS_PROGRAMS[8],
        crate::POSIX_PROCS_PROGRAMS[9],
    ]
}

pub static PROGRAMS: [ImageProgram; 12] = programs(&["table-wl-pair"], &[], &[]);
pub static PROGRAMS_FILE: [ImageProgram; 12] = programs(&["table-wl-pair-file"], &[], &[]);

/// The programs of the stress run: the services of the pair probe and the program `wl-bounds`,
/// which init starts as the hub and the hub starts as its clients (`table-wl-stress`).
pub static PROGRAMS_STRESS: [ImageProgram; 12] = [
    ("init", "init", INIT_STACK_SIZE, &["table-wl-stress"]),
    ("uart", "uart", UART_STACK_SIZE, &[]),
    ("tty", "tty", TTY_STACK_SIZE, &[]),
    crate::POSIX_PROCS_PROGRAMS[1],
    ("pipe", "pipe", PIPE_STACK_SIZE, &["pipe-counters"]),
    crate::POSIX_PROCS_PROGRAMS[3],
    crate::POSIX_PROCS_PROGRAMS[4],
    ("wl-bounds", "wl-bounds", POSIX_STACK_SIZE, &[]),
    ("wl-bounds-client", "wl-bounds", POSIX_STACK_SIZE, &[]),
    crate::POSIX_PROCS_PROGRAMS[6],
    crate::POSIX_PROCS_PROGRAMS[8],
    crate::POSIX_PROCS_PROGRAMS[9],
];

/// A deliberate break: its name, the programs with it, whether the files mode runs, and the
/// check of the lines that tells the break was seen.
type Break = (
    &'static str,
    [ImageProgram; 12],
    fn(&[String]) -> Result<(), String>,
);

fn expect_line(lines: &[String], want: &str) -> Result<(), String> {
    if lines.iter().any(|l| l.contains(want)) {
        Ok(())
    } else {
        Err(format!("the line {want:?} is missing"))
    }
}

/// With no SO_PEERCRED the client is refused and the server never says the peer matches.
fn peercred_seen(lines: &[String]) -> Result<(), String> {
    if lines
        .iter()
        .any(|l| l.contains("peer pid matches child: yes"))
    {
        return Err("the server read the credentials of its client".to_owned());
    }
    Ok(())
}

/// With mremap refusing, the growth of the pool fails: fewer buffers are checked than the five.
fn mremap_seen(lines: &[String]) -> Result<(), String> {
    match checked(lines) {
        Some((checked, _)) if checked >= 5 => Err(format!("{checked} buffers were checked")),
        _ => Ok(()),
    }
}

/// With F_GET_SEALS of a file not failing, the client of the files mode stops.
fn seals_seen(lines: &[String]) -> Result<(), String> {
    expect_line(lines, "F_GET_SEALS of a file did not fail")
}

pub static BREAKS: [Break; 3] = [
    (
        "break-wl-no-peercred",
        programs(&["table-wl-pair"], &["break-wl-no-peercred"], &[]),
        peercred_seen,
    ),
    (
        "break-wl-mremap-enosys",
        programs(&["table-wl-pair"], &["break-wl-mremap-enosys"], &[]),
        mremap_seen,
    ),
    (
        "break-wl-seals-file",
        programs(&["table-wl-pair-file"], &[], &["break-wl-seals-file"]),
        seals_seen,
    ),
];

/// The numbers of the server's closing line: buffers checked and matched.
fn checked(lines: &[String]) -> Option<(u32, u32)> {
    lines.iter().find_map(|line| {
        let words: Vec<&str> = line
            .split("wl-pair-server: ")
            .nth(1)?
            .split_whitespace()
            .collect();
        match words.as_slice() {
            ["ticks", ticks, "checked", checked, "matched", matched] if *ticks == "50" => {
                Some((checked.parse().ok()?, matched.parse().ok()?))
            }
            _ => None,
        }
    })
}

/// The counters of the pipe service's sockets with descriptions, as its last line
/// `pipe-counters: ...` tells them (feature `pipe-counters`, printed after the step of each session
/// that ends): the sends that met no room by cause, the refusals of the room in flight, and the
/// most each bound held beside the bound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub again: [u32; 2],
    pub parked: [u32; 2],
    pub too_many_refs: u32,
    pub no_buffers: u32,
    /// The most held, in flight of a root and in flight of the service, each with its bound.
    pub held: (u32, u32),
    pub root: (u32, u32),
    pub service: (u32, u32),
}

/// The last line of counters in `lines`.
pub fn counters(lines: &[String]) -> Option<Counters> {
    lines.iter().rev().find_map(|line| {
        let words: Vec<&str> = line
            .split("pipe-counters: ")
            .nth(1)?
            .split_whitespace()
            .collect();
        let number = |i: usize| -> Option<u32> { words.get(i)?.parse().ok() };
        match words.as_slice() {
            [
                "again",
                "list",
                _,
                "ring",
                _,
                "parked",
                "list",
                _,
                "ring",
                _,
                "too-many-refs",
                _,
                "no-buffers",
                _,
                "held-max",
                _,
                "of",
                _,
                "root-in-flight-max",
                _,
                "of",
                _,
                "service-in-flight-max",
                _,
                "of",
                _,
            ] => Some(Counters {
                again: [number(2)?, number(4)?],
                parked: [number(7)?, number(9)?],
                too_many_refs: number(11)?,
                no_buffers: number(13)?,
                held: (number(15)?, number(17)?),
                root: (number(19)?, number(21)?),
                service: (number(23)?, number(25)?),
            }),
            _ => None,
        }
    })
}

impl Counters {
    /// What the run shows of the room that is left: a send that met no room or waited, and a mark
    /// above three quarters of its bound, each said in a line (a raise of a bound is for the
    /// next task, with its reason).
    pub fn notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        let sends = [
            ("AGAIN of a list", self.again[0]),
            ("AGAIN of a ring", self.again[1]),
            ("a send that waited at a list", self.parked[0]),
            ("a send that waited at a ring", self.parked[1]),
        ];
        for (what, n) in sends {
            if n != 0 {
                notes.push(format!("{what}: {n}"));
            }
        }
        for (what, (mark, bound)) in [
            ("descriptions held by a session", self.held),
            ("descriptions in flight of a root", self.root),
            ("descriptions in flight of the service", self.service),
        ] {
            if mark * 4 > bound * 3 {
                notes.push(format!("{what}: {mark} of {bound}, above three quarters"));
            }
        }
        notes
    }

    /// The line of the run's report.
    pub fn report(&self) -> String {
        format!(
            "sends that met AGAIN list {} ring {}, waited list {} ring {}; ETOOMANYREFS {}, ENOBUFS {}; most held {} of {}, in flight of a root {} of {}, of the service {} of {}",
            self.again[0],
            self.again[1],
            self.parked[0],
            self.parked[1],
            self.too_many_refs,
            self.no_buffers,
            self.held.0,
            self.held.1,
            self.root.0,
            self.root.1,
            self.service.0,
            self.service.1
        )
    }
}

/// The judgement of one run: the lines the plan names.
pub fn judge(lines: &[String]) -> Result<(), String> {
    if counters(lines).is_none() {
        return Err("the pipe service never printed its `pipe-counters:` line".to_owned());
    }
    let Some((checked, matched)) = checked(lines) else {
        return Err("the server never printed `ticks 50 checked N matched N`".to_owned());
    };
    if checked < 5 || matched != checked {
        return Err(format!(
            "checked {checked} matched {matched}, wanted 5 or more and equal"
        ));
    }
    expect_line(lines, "wl-pair-server: peer pid matches child: yes")?;
    expect_line(lines, "wl-pair-server: child exit 0")?;
    expect_line(lines, "wl-pair-client: results 5 matches 5")
}

/// The errno values the stress run must meet, as relibc has them (those of Linux).
const EAGAIN: u32 = 11;
const EMFILE: u32 = 24;
const ETOOMANYREFS: u32 = 109;

/// The number after `errno` in the line of `lines` that starts with `prefix`.
fn errno_of(lines: &[String], prefix: &str) -> Option<u32> {
    lines.iter().find_map(|l| {
        let rest = l.split(prefix).nth(1)?;
        rest.split("errno ")
            .nth(1)?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    })
}

/// The judgement of the stress run: every bound answered with its errno, the counters of the pipe
/// service saw each of them, and every mark reached its bound.
pub fn judge_stress(lines: &[String]) -> Result<(), String> {
    for (prefix, errno, name) in [
        (
            "wl-bounds: hub: list full after 16 messages, ",
            EAGAIN,
            "the list of 16 messages (EAGAIN)",
        ),
        (
            "wl-bounds: hub: share full after 2 messages of 8, ",
            ETOOMANYREFS,
            "the share of a root (ETOOMANYREFS)",
        ),
        (
            "wl-bounds: hub: ring full after ",
            EAGAIN,
            "the ring (EAGAIN)",
        ),
        (
            "wl-bounds: hub: session full after ",
            EMFILE,
            "the descriptions of a session (EMFILE)",
        ),
    ] {
        match errno_of(lines, prefix) {
            Some(e) if e == errno => {}
            other => return Err(format!("{name}: wanted errno {errno}, got {other:?}")),
        }
    }
    let clients: Vec<u32> = (1..=7)
        .filter_map(|k| errno_of(lines, &format!("wl-bounds: client {k}: ")))
        .collect();
    if clients.len() != 7 {
        return Err(format!("{} of 7 clients told their end", clients.len()));
    }
    // The clients are of the hub's root, whose share of 32 the hub has taken: each meets ETOOMANYREFS.
    if clients.iter().any(|e| *e != ETOOMANYREFS) {
        return Err(format!(
            "a client of the root did not meet ETOOMANYREFS: {clients:?}"
        ));
    }
    expect_line(lines, "wl-bounds: hub: ok")?;
    let Some(c) = counters(lines) else {
        return Err("the pipe service never printed its `pipe-counters:` line".to_owned());
    };
    // ENOBUFS (the 128 of the service) takes five roots, and a POSIX image has one: no counter of it
    // here (the host tests of the pipe service reach it), and the service mark stands at the root's.
    if c.again[0] == 0 || c.again[1] == 0 || c.too_many_refs < 8 || c.no_buffers != 0 {
        return Err(format!("the counters missed a bound: {}", c.report()));
    }
    for (what, (mark, bound)) in [("held", c.held), ("root", c.root)] {
        if mark != bound {
            return Err(format!(
                "the mark of {what} is {mark}, the bound {bound}: {}",
                c.report()
            ));
        }
    }
    if c.service.0 != c.root.0 {
        return Err(format!(
            "the service holds {} in flight, the one root {}: {}",
            c.service.0,
            c.root.0,
            c.report()
        ));
    }
    Ok(())
}

/// `cargo xtask wl-pair stress`: a hub and seven clients of its root send descriptions nobody
/// reads, and the bounds of the sockets with descriptions that one root can reach must answer
/// with their errno.
fn stress() -> Result<(), String> {
    if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
        relibc()?;
    }
    let kernel = probe_kernel(&PROGRAMS_STRESS)?;
    let image = build_boot_image("boot-wl-stress.img", &PROGRAMS_STRESS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let output = run_until_all(cmd, BOOT_TIMEOUT, &["init: wl-bounds ended: "], &kernel.elf)?;
    judge_stress(&output.lines).map_err(|e| format!("wl-pair stress: {e}"))?;
    if !output
        .lines
        .iter()
        .any(|l| l.contains("init: wl-bounds ended: exit code 0, not restarted"))
    {
        return Err("wl-pair stress: the hub did not exit with 0".to_owned());
    }
    if let Some(c) = counters(&output.lines) {
        println!("wl-pair stress: {}", c.report());
    }
    println!(
        "wl-pair stress: the list, the ring, the share of a root and the descriptions of a session answered with their errno"
    );
    Ok(())
}

/// The libraries and the objects of the two programs: relibc, libffi, libwayland and the objects
/// that join them with tests/wl-pair.
fn libraries() -> Result<(), String> {
    if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
        relibc()?;
    }
    run_cmd(&mut build_script(root().join("tools/build-libffi.py")))?;
    run_cmd(&mut build_script(root().join("tools/build-wayland.py")))
}

fn run_image(
    name: &'static str,
    programs: &'static [ImageProgram],
    profile: Profile,
) -> Result<Vec<String>, String> {
    libraries()?;
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(name, programs, profile)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let output = run_until_all(
        cmd,
        BOOT_TIMEOUT,
        &["init: wl-pair-server ended: "],
        &kernel.elf,
    )?;
    Ok(output.lines)
}

/// One mode that must pass: the lines, and the server's exit code 0.
fn pass(name: &'static str, programs: &'static [ImageProgram], mode: &str) -> Result<(), String> {
    let lines = run_image(name, programs, BOOT_PROFILE)?;
    judge(&lines).map_err(|e| format!("wl-pair {mode}: {e}"))?;
    if !lines
        .iter()
        .any(|l| l.contains("init: wl-pair-server ended: exit code 0, not restarted"))
    {
        return Err(format!("wl-pair {mode}: the server did not exit with 0"));
    }
    if let Some((checked, _)) = checked(&lines) {
        println!(
            "wl-pair {mode}: ticks 50 checked {checked} matched {checked}, peer pid matches child, child exit 0"
        );
    }
    if let Some(c) = counters(&lines) {
        println!("wl-pair {mode}: {}", c.report());
        for note in c.notes() {
            println!("wl-pair {mode}: NOTE {note}");
        }
    }
    Ok(())
}

/// The breaks: each must be seen in its way, and the run must not judge as a pass.
pub fn breaks() -> Result<(), String> {
    for (name, programs, seen) in &BREAKS {
        let image: &'static str = "boot-wl-pair-break.img";
        let lines = run_image(image, programs, Profile::Light)?;
        if judge(&lines).is_ok() {
            return Err(format!("{name}: the run passed with the break in"));
        }
        seen(&lines).map_err(|e| format!("{name}: {e}"))?;
        println!("wl-pair break {name}: seen ({} lines)", lines.len());
    }
    Ok(())
}

/// `cargo xtask wl-pair [breaks]`.
pub fn run(args: &[String]) -> Result<(), String> {
    match args {
        [] => {
            pass("boot-wl-pair.img", &PROGRAMS, "memfd")?;
            pass("boot-wl-pair-file.img", &PROGRAMS_FILE, "files")?;
            println!("wl-pair: both modes passed");
            Ok(())
        }
        [word] if word == "breaks" => breaks(),
        [word] if word == "stress" => stress(),
        _ => Err("usage: cargo xtask wl-pair [breaks | stress]".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = "pipe-counters: again list 0 ring 0 parked list 0 ring 0 too-many-refs 0 no-buffers 0 held-max 9 of 32 root-in-flight-max 3 of 32 service-in-flight-max 3 of 128";

    fn good() -> Vec<String> {
        [
            "wl-pair-server: ticks 50 checked 6 matched 6",
            "wl-pair-server: peer pid matches child: yes",
            "wl-pair-server: child exit 0",
            "wl-pair-client: results 5 matches 5",
            LINE,
        ]
        .map(str::to_owned)
        .to_vec()
    }

    /// The probe needs the line of the pipe service's counters: a run without it fails.
    #[test]
    fn the_judge_wants_the_line_of_the_counters() {
        assert!(judge(&good()).is_ok());
        let mut lines = good();
        lines.pop();
        assert!(judge(&lines).unwrap_err().contains("pipe-counters"));
    }

    #[test]
    fn the_last_line_of_the_counters_is_read_with_its_bounds() {
        let mut lines = good();
        lines.push(
            "pipe-counters: again list 1 ring 2 parked list 3 ring 4 too-many-refs 5 no-buffers 6 held-max 32 of 32 root-in-flight-max 32 of 32 service-in-flight-max 128 of 128"
                .to_owned(),
        );
        let c = counters(&lines).unwrap();
        assert_eq!((c.again, c.parked), ([1, 2], [3, 4]));
        assert_eq!((c.too_many_refs, c.no_buffers), (5, 6));
        assert_eq!(
            (c.held, c.root, c.service),
            ((32, 32), (32, 32), (128, 128))
        );
        assert!(counters(&["pipe-counters: again list x".to_owned()]).is_none());
    }

    /// A send that met no room, or a mark above three quarters of its bound, is said.
    #[test]
    fn the_notes_name_a_send_that_met_no_room_and_a_mark_past_three_quarters() {
        let quiet = counters(&good()).unwrap();
        assert!(quiet.notes().is_empty());
        let busy = Counters {
            again: [1, 0],
            parked: [0, 2],
            held: (25, 32),
            service: (96, 128),
            ..quiet
        };
        let notes = busy.notes();
        assert!(
            notes.iter().any(|n| n.starts_with("AGAIN of a list: 1")),
            "{notes:?}"
        );
        assert!(
            notes
                .iter()
                .any(|n| n.starts_with("a send that waited at a ring: 2")),
            "{notes:?}"
        );
        assert!(
            notes
                .iter()
                .any(|n| n.contains("held by a session: 25 of 32")),
            "{notes:?}"
        );
        // 96 of 128 is exactly three quarters: not above.
        assert!(
            !notes.iter().any(|n| n.contains("of the service")),
            "{notes:?}"
        );
    }

    fn stress_lines() -> Vec<String> {
        let mut lines: Vec<String> = [
            "wl-bounds: hub: list full after 16 messages, errno 11",
            "wl-bounds: hub: share full after 2 messages of 8, errno 109",
            "wl-bounds: hub: ring full after 4096 bytes, errno 11",
            "wl-bounds: hub: session full after 10 more descriptions, errno 24",
            "wl-bounds: hub: ok",
            "pipe-counters: again list 1 ring 1 parked list 0 ring 0 too-many-refs 8 no-buffers 0 held-max 32 of 32 root-in-flight-max 32 of 32 service-in-flight-max 32 of 128",
        ]
        .map(str::to_owned)
        .to_vec();
        for k in 1..=7 {
            lines.push(format!(
                "wl-bounds: client {k}: 0 messages of 8 descriptions in flight, then errno 109"
            ));
        }
        lines
    }

    #[test]
    fn the_stress_run_passes_when_every_bound_answered_and_every_mark_reached_its_bound() {
        assert_eq!(judge_stress(&stress_lines()), Ok(()));
    }

    /// Each bound's errno, the seven clients, a client with ENOBUFS, the counters and the marks at
    /// their bounds are needed: without any of them the run fails.
    #[test]
    fn the_stress_run_fails_without_a_bound_an_errno_a_client_or_a_mark() {
        let drop_line = |start: &str| {
            let mut lines = stress_lines();
            lines.retain(|l| !l.starts_with(start));
            judge_stress(&lines).unwrap_err()
        };
        assert!(drop_line("wl-bounds: hub: list full").contains("EAGAIN"));
        assert!(drop_line("wl-bounds: hub: share full").contains("ETOOMANYREFS"));
        assert!(drop_line("wl-bounds: hub: session full").contains("EMFILE"));
        assert!(drop_line("wl-bounds: client 3").contains("6 of 7 clients"));
        assert!(drop_line("pipe-counters").contains("pipe-counters"));
        // A client that met another errno.
        let mut lines = stress_lines();
        lines.retain(|l| !l.starts_with("wl-bounds: client 7"));
        lines.push(
            "wl-bounds: client 7: 4 messages of 8 descriptions in flight, then errno 11".to_owned(),
        );
        assert!(judge_stress(&lines).unwrap_err().contains("ETOOMANYREFS"));
        // A mark short of its bound, or a counter at zero.
        for (from, to) in [
            (
                "service-in-flight-max 32 of 128",
                "service-in-flight-max 40 of 128",
            ),
            ("held-max 32 of 32", "held-max 31 of 32"),
            ("no-buffers 0", "no-buffers 2"),
            ("again list 1", "again list 0"),
            ("too-many-refs 8", "too-many-refs 3"),
        ] {
            let mut lines = stress_lines();
            for l in &mut lines {
                *l = l.replace(from, to);
            }
            assert!(judge_stress(&lines).is_err(), "{from}");
        }
    }
}
