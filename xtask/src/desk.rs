// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probes of the desk. `cargo xtask desk-probe --api` runs the C probe of the
//! manager's calls (`<stafeto/manager.h>`) as the record `desk` in the image
//! `boot-desk-api.img`, with the keyboard and the tablet on transports of their
//! own (15 and 6): the probe subscribes, starts a client, frames its window with a
//! window of its own, moves the pair, resizes the client, asks it to close, and
//! checks that the child of the manager is refused (tests/posix-manager). Its lines
//! are the checks; xtask reads the guest's `input at X Y` line and then presses a
//! key with the monitor of QEMU and moves and clicks the tablet through QMP, at
//! that point of the screen: the window with the focus must get them (the client
//! says so by changing its title, which the manager reads).
//!
//! `cargo xtask desk-probe` runs the manager `desk` itself (`boot-desk.img`, the
//! record `desk` of `table::desk`): it starts three clients, frames them, and
//! prints the list of the windows after each change (`desk: state ...`, each
//! window with its place, size and flags, from the lowest). xtask does what a
//! person does, one action at a time, with the pointer and the keys of QEMU, and
//! waits after each for the list that action must make: a click on a title
//! gives the window the focus and the top place, a drag of the title moves the
//! window and its frame, Super and Tab and Super, Shift and Tab go round the
//! windows, a click on a cell of the panel gives its window the focus, the close
//! button asks a window to close, Super and Q asks the window with the focus
//! (a client that ignores the request gets SIGTERM after 5 s), and Super and
//! Escape ends the manager, which the record starts again and which frames the
//! window that is open. The same run under -icount has the compositor count its
//! steps, which stay under the gates.

use std::time::Duration;

use crate::desk_scenario::{self, Driver, Reference};
use crate::focus_probe::Qmp;
use crate::gpu_probe::{self, Scratch};
use crate::monitor::Monitor;
use crate::qemu::{Input, Run};
use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, POSIX_STACK_SIZE, Variant, build,
    build_boot_image, comp_probe, input_probe, qemu,
};

/// The programs the images of the desk share: the services of the POSIX
/// programs, the display driver, the input driver (one program, a record for
/// each of the keyboard and the tablet) and the compositor, with `features` on
/// the three that count their steps.
const fn common(
    table: &'static [&'static str],
    steps: &'static [&'static str],
) -> [ImageProgram; 9] {
    [
        ("init", "init", INIT_STACK_SIZE, table),
        ("ramfs", "ramfs", crate::RAMFS_STACK_SIZE, &[]),
        (
            "posix-process-service",
            "posix-process-service",
            64 * 1024,
            &[],
        ),
        ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
        ("pipe", "pipe", crate::PIPE_STACK_SIZE, &[]),
        ("loader", "loader", 0, &[]),
        ("virtio-gpu", "virtio-gpu", gpu_probe::GPU_STACK_SIZE, steps),
        (
            "virtio-input",
            "virtio-input",
            input_probe::INPUT_STACK_SIZE,
            steps,
        ),
        (
            "compositor",
            "compositor",
            comp_probe::COMP_STACK_SIZE,
            steps,
        ),
    ]
}

/// The entropy service the programs of POSIX need: the driver and the service.
const ENTROPY: [ImageProgram; 2] = [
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

/// The stack of the manager: the PT_GNU_STACK its build script asks for (LVGL
/// recurses over the widgets and FreeType's rasterizer keeps a pool on it).
const DESK_STACK_SIZE: u32 = 256 * 1024;

/// The image of the C probe of the manager's calls (`desk-probe --api`): the
/// probe runs as the record `desk` under that name.
pub const API_PROGRAMS: [ImageProgram; 12] = {
    let c = common(&["table-desk"], &[]);
    [
        c[0],
        c[1],
        c[2],
        c[3],
        c[4],
        c[5],
        c[6],
        c[7],
        c[8],
        ("desk", "posix-manager-probe", POSIX_STACK_SIZE, &[]),
        ENTROPY[0],
        ENTROPY[1],
    ]
};

const fn desk_programs(
    table: &'static [&'static str],
    steps: &'static [&'static str],
    client: &'static str,
) -> [ImageProgram; 13] {
    let c = common(table, steps);
    [
        c[0],
        c[1],
        c[2],
        c[3],
        c[4],
        c[5],
        c[6],
        c[7],
        c[8],
        ("desk", "desk", DESK_STACK_SIZE, &[]),
        (client, "desk-client", POSIX_STACK_SIZE, &[]),
        ENTROPY[0],
        ENTROPY[1],
    ]
}

/// The image of the desk: the manager and the clients of the probe it starts.
pub const PROGRAMS: [ImageProgram; 13] = desk_programs(&["table-desk"], &[], "desk-client");

/// The same under -icount: the display driver, the input driver and the
/// compositor count their steps.
pub const STEPS_PROGRAMS: [ImageProgram; 13] =
    desk_programs(&["table-desk"], &["steps"], "desk-client");

/// The images with six clients of 400 by 300 (`many`) and with eight windows of clients (`sixteen`).
const MANY_PROGRAMS: [ImageProgram; 13] = desk_programs(&["table-desk-many"], &[], "dc");
const MANY_STEPS_PROGRAMS: [ImageProgram; 13] =
    desk_programs(&["table-desk-many"], &["steps"], "dc");
const SIXTEEN_PROGRAMS: [ImageProgram; 13] = desk_programs(&["table-desk-sixteen"], &[], "dc");

/// The image to try by hand: the manager with no arguments (`table-desk-manual`).
const MANUAL_PROGRAMS: [ImageProgram; 13] =
    desk_programs(&["table-desk-manual"], &[], "desk-client");

/// The lines of the probe, each a check that passed and each said once.
const LINES: [&str; 12] = [
    "posix-manager: a call before the subscription is EBADF, a second subscription EBUSY, an id that names no window EINVAL",
    "posix-manager: exec is refused with EPERM while the process is a manager",
    "posix-manager: a child of the manager is refused with EPERM",
    "posix-manager: the client's window is created and the manager gives it the focus",
    "posix-manager: the title and the kind of the program come by INFO",
    "posix-manager: a frame of the manager's own is linked, and the pair moves as one",
    "posix-manager: a move that would put the frame off the screen is refused and nothing moves",
    "posix-manager: the key and the pointer reached the window with the focus",
    "posix-manager: CONFIGURE got RESIZED and the frame follows the size",
    "posix-manager: the frame is hidden and shown with its window",
    "posix-manager: close asks the client, whose window goes, and the frame is hidden",
    "posix-manager: client ok",
];

/// The start of the line that tells the host where to press and move.
const INPUT: &str = "posix-manager: input at ";
const OK: &str = "posix-manager: ok";

/// The line of each input driver about its device, as far as the status: the
/// keyboard on transport 15 and the tablet on transport 6.
const KEYBOARD_LINE: &str = "virtio-input: virtio-mmio at 0xa001e00, line 63, status 0x0";
const TABLET_LINE: &str = "virtio-input: virtio-mmio at 0xa000c00, line 54, status 0x0";

/// The size of the screen the tablet's axes are scaled to.
const SCREEN: (u32, u32) = (640, 400);

/// The lines that end the probe in failure: a check that failed, and the
/// manager ending (the record restarts it, so the probe does not end).
fn failure(line: &str) -> Option<String> {
    let failed =
        line.starts_with("posix-manager: check failed") || line.starts_with("init: desk ended: ");
    failed.then(|| line.to_owned())
}

/// The point of the guest's `input at X Y` line.
fn input_point(line: &str) -> Result<(u32, u32), String> {
    let rest = line
        .strip_prefix(INPUT)
        .ok_or_else(|| format!("{line:?} is no input line"))?;
    let mut numbers = rest.split_whitespace().map(str::parse::<u32>);
    match (numbers.next(), numbers.next(), numbers.next()) {
        (Some(Ok(x)), Some(Ok(y)), None) if x < SCREEN.0 && y < SCREEN.1 => Ok((x, y)),
        _ => Err(format!("{line:?} has no point inside the screen")),
    }
}

/// Follows the run: the guest asks for input, xtask gives it, the manager says `ok`.
fn drive(run: &mut Run, scratch: &Scratch) -> Result<(u32, u32), String> {
    const WITHIN: Duration = Duration::from_secs(120);
    let mut monitor = Monitor::connect(&scratch.socket(), Duration::from_secs(20))?;
    let mut qmp = Qmp::connect(
        &scratch.socket().with_file_name("qmp.sock"),
        Duration::from_secs(20),
    )?;
    let line = run.expect_line(
        INPUT,
        |l| l.starts_with(INPUT) || failure(l).is_some(),
        WITHIN,
    )?;
    if let Some(failed) = failure(&line) {
        return Err(failed);
    }
    let point = input_point(&line)?;
    // The key goes to the keyboard (transport 15) and reaches the window with
    // the focus; then the tablet (transport 6) moves into the window and its
    // button goes down and up there.
    monitor.sendkey("a", Some(100))?;
    std::thread::sleep(Duration::from_millis(300));
    qmp.move_to(point.0, point.1, SCREEN.0, SCREEN.1)?;
    std::thread::sleep(Duration::from_millis(300));
    qmp.left_button(true)?;
    std::thread::sleep(Duration::from_millis(300));
    qmp.left_button(false)?;
    let line = run.expect_line(OK, |l| l == OK || failure(l).is_some(), WITHIN)?;
    match failure(&line) {
        Some(failed) => Err(failed),
        None => Ok(point),
    }
}

/// Judges the lines of a run: no check failed, both input drivers found their
/// devices, each line of the probe came once, and the manager said `ok`.
fn verdict(lines: &[String]) -> Result<(), String> {
    if let Some(failed) = lines.iter().find_map(|l| failure(l)) {
        return Err(failed);
    }
    for marker in LINES.iter().chain(&[OK, KEYBOARD_LINE, TABLET_LINE]) {
        let found = lines.iter().filter(|l| l.as_str() == *marker).count();
        if found != 1 {
            return Err(format!("{found} lines {marker:?}, 1 expected"));
        }
    }
    let inputs = lines.iter().filter(|l| l.starts_with(INPUT)).count();
    if inputs != 1 {
        return Err(format!("{inputs} lines {INPUT:?}, 1 expected"));
    }
    Ok(())
}

/// `cargo xtask desk-probe --api` and its boot in `test`.
pub fn api(machine: &qemu::Machine) -> Result<(), String> {
    crate::relibc()?;
    let kernel = build(Variant::KeepPieces)?;
    let image = build_boot_image("boot-desk-api.img", &API_PROGRAMS, BOOT_PROFILE)?;
    let scratch = Scratch::new()?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(["-display", "none", "-serial", "stdio", "-monitor"]);
    cmd.arg(format!(
        "unix:{},server=on,wait=off",
        scratch.socket().display()
    ));
    cmd.args(["-qmp"]);
    cmd.arg(format!(
        "unix:{},server=on,wait=off",
        scratch.socket().with_file_name("qmp.sock").display()
    ));
    cmd.args(qemu::gpu_args());
    cmd.args(qemu::KEYBOARD);
    cmd.args(qemu::DESK_TABLET);
    let mut run = Run::start(cmd, Input::Null)?;
    let driven = drive(&mut run, &scratch);
    let outcome = run.stop();
    let point = driven.map_err(|e| format!("desk-probe on {}: {e}", machine.name))?;
    verdict(&outcome.lines).map_err(|e| format!("desk-probe on {}: {e}", machine.name))?;
    println!(
        "desk-probe on {}: the manager of the C library subscribed, saw the client's window and gave it the focus, read its title and kind by INFO, framed it with a window of its own and moved the pair as one (a move that would put the frame off the screen moved nothing), resized it by CONFIGURE and heard RESIZED, hid and showed the pair, and asked it to close; the child of the manager was refused with EPERM; the key and the tablet's click at {point:?} reached the window with the focus through the keyboard on transport 15 and the tablet on transport 6: ok",
        machine.name
    );
    Ok(())
}

const RESTARTED: &str = "init: desk ended: exit code 0; restarts in ";
const READY: &str = "desk: ready 640x400";
const QUIT: &str = "desk: quit";
/// What the manager says of the memory it has (the line it prints when it is
/// ready and when it ends).
const MEMORY: &str = "desk: memory ";
/// The address space the manager gives a program it starts (6 MiB), and the scheduling: SCHED_RR
/// (2) at the priority 30, which is the level 20 under the manager's top of 22 (the client reads
/// its kernel base level itself).
const SPAWN_LIMIT: u64 = 6 << 20;
const CHILD_SCHEDULING: &str = "policy 2 priority 30 level 20";
/// The period of the compositor's frame clock the manager asks a window for a size by (ms).
const CONFIGURE_PERIOD_MS: u64 = 17;

/// The most pages of its own the manager said it held, in the lines
/// `desk: memory heap-bytes N own-pages M`.
fn most_own_pages(lines: &[String]) -> Option<u64> {
    lines
        .iter()
        .filter_map(|l| {
            l.strip_prefix(MEMORY)?
                .split("own-pages ")
                .nth(1)?
                .parse()
                .ok()
        })
        .max()
}

/// Whether a line is the manager or a client saying something went wrong, or
/// the manager ending any way but on Super and Escape.
pub(crate) fn said_failure(line: &str) -> bool {
    line.starts_with("desk: cannot")
        || line.starts_with("desk: no ")
        || line.starts_with("desk: bad ")
        || (line.starts_with("desk-client ") && line.contains("cannot"))
        || (line.starts_with("init: desk ended: ") && !line.starts_with(RESTARTED))
}

/// The sizes the manager asked windows for, in the lines `desk: configure NAME WxH states S
/// period P at T ms`: the name, the period and the time of each.
fn configures(lines: &[String]) -> Vec<(String, u64, u64)> {
    lines
        .iter()
        .filter_map(|l| {
            let rest = l.strip_prefix("desk: configure ")?;
            let name = rest.split(' ').next()?.to_owned();
            let after = rest.split(" period ").nth(1)?;
            let (period, at) = after.split_once(" at ")?;
            let at = at.strip_suffix(" ms")?;
            Some((name, period.parse().ok()?, at.parse().ok()?))
        })
        .collect()
}

/// Judges the lines of a run after the scenario: the clients the manager starts (three of its
/// arguments, five of the launch list) started once (none after the manager restarted), they
/// came up under its limit and scheduling, none failed, the manager asked each window for a size
/// at most once in a period of the frame clock, and the memory the manager had when it was
/// ready.
fn desk_verdict(lines: &[String]) -> Result<(), String> {
    // A line may have another program's text before it (the console is shared), so the lines
    // are counted where they begin or not.
    let count = |text: &str| lines.iter().map(|l| l.matches(text).count()).sum::<usize>();
    let clients = 3 + desk_scenario::LAUNCHED.len();
    let started = count(desk_scenario::STARTED);
    if started != clients {
        return Err(format!("{started} clients started, {clients} expected"));
    }
    for (text, wanted) in [
        (desk_scenario::BETA_CLOSED, 1),
        (desk_scenario::SIGTERM, 1),
        (QUIT, 1),
        (READY, 2),
        (RESTARTED, 1),
    ] {
        if count(text) != wanted {
            return Err(format!("{} lines {text:?}, {wanted} expected", count(text)));
        }
    }
    if let Some(bad) = lines.iter().find(|l| said_failure(l)) {
        return Err(format!("the run said {bad:?}"));
    }
    // The manager limits the address space of the programs it starts and gives them the
    // scheduling of a child, and both reach them.
    // The console is shared, so a client says its line a few times and one whole line of each is
    // what counts (a line with another program's text in the middle of it is no line).
    let mut names: Vec<&str> = lines
        .iter()
        .filter(|l| l.starts_with("desk-client ") && l.contains(": up, address space limit "))
        .filter(|l| {
            l.ends_with(&format!(
                "address space limit {SPAWN_LIMIT}, {CHILD_SCHEDULING}"
            ))
        })
        .filter_map(|l| l.strip_prefix("desk-client")?.split(": up").next())
        .collect();
    names.sort_unstable();
    names.dedup();
    let limited = names.len();
    if limited != clients {
        return Err(format!(
            "{limited} clients came up under the limit {SPAWN_LIMIT} and {CHILD_SCHEDULING}, {clients} expected"
        ));
    }
    // A window is asked for a size at most once in a period; and the run asked at all (a resize
    // by the grip, the maximize and the restore).
    let asked = configures(lines);
    if asked.len() < 3 {
        return Err(format!(
            "the manager asked for a size {} times, 3 or more expected",
            asked.len()
        ));
    }
    for (i, (name, period, at)) in asked.iter().enumerate() {
        let same = asked[..i]
            .iter()
            .filter(|a| a.0 == *name && a.1 == *period)
            .count();
        if same != 0 {
            return Err(format!(
                "{} CONFIGUREs of {name} in the period {period} of {CONFIGURE_PERIOD_MS} ms, 1 at most",
                same + 1
            ));
        }
        // The gap to the one before, to the millisecond: a period's number can differ by one for
        // two sizes a millisecond apart.
        if let Some(before) = asked[..i].iter().rev().find(|a| a.0 == *name)
            && at.wrapping_sub(before.2) < CONFIGURE_PERIOD_MS
        {
            return Err(format!(
                "CONFIGUREs of {name} {} ms apart, {CONFIGURE_PERIOD_MS} ms at least",
                at.wrapping_sub(before.2)
            ));
        }
    }
    if count(MEMORY) == 0 {
        return Err("the manager said nothing of its memory".to_owned());
    }
    Ok(())
}

/// The machine of the desk's runs: the monitor and QMP on sockets of `scratch`,
/// the display, the keyboard and the tablet, and `more` (the icount options).
fn desk_command(
    machine: &qemu::Machine,
    image: &std::path::Path,
    kernel: &std::path::Path,
    scratch: &Scratch,
    more: &[&str],
) -> std::process::Command {
    let mut cmd = qemu::command(machine, kernel, Some(image));
    cmd.args(["-display", "none", "-serial", "stdio", "-monitor"]);
    cmd.arg(format!(
        "unix:{},server=on,wait=off",
        scratch.socket().display()
    ));
    cmd.args(["-qmp"]);
    cmd.arg(format!(
        "unix:{},server=on,wait=off",
        scratch.socket().with_file_name("qmp.sock").display()
    ));
    cmd.args(qemu::gpu_args());
    cmd.args(qemu::KEYBOARD);
    cmd.args(qemu::DESK_TABLET);
    cmd.args(more);
    cmd
}

/// One run of the desk: the scenario (with the screen judged against the reference program when
/// `screens` has it), then the lines judged.
fn run_desk(
    machine: &qemu::Machine,
    kernel: &std::path::Path,
    image: &std::path::Path,
    more: &[&str],
    screens: Option<&Reference>,
) -> Result<Vec<String>, String> {
    let scratch = Scratch::new()?;
    let cmd = desk_command(machine, image, kernel, &scratch, more);
    let mut run = Run::start(cmd, Input::Null)?;
    let driven = (|| {
        let mut monitor = Monitor::connect(&scratch.socket(), Duration::from_secs(20))?;
        let mut qmp = Qmp::connect(
            &scratch.socket().with_file_name("qmp.sock"),
            Duration::from_secs(20),
        )?;
        let mut driver = Driver {
            monitor: &mut monitor,
            qmp: &mut qmp,
            screen: screens.map(|r| (&scratch, r)),
            within: if more.is_empty() {
                desk_scenario::WITHIN
            } else {
                desk_scenario::WITHIN_ICOUNT
            },
        };
        desk_scenario::scenario(&mut run, &mut driver)
    })();
    let outcome = run.stop();
    driven?;
    desk_verdict(&outcome.lines)?;
    Ok(outcome.lines)
}

/// The kinds of the compositor's steps the run under -icount must have: the
/// requests of the windows and of the manager and the compositor's own.
const DESK_COMP_KINDS: [(usize, &str); 8] = [
    (17, "Describe"),
    (18, "WindowCreate"),
    (19, "Attach"),
    (20, "Post"),
    (21, "Events"),
    (22, "Manage"),
    (28, "SetText"),
    (65, "a band of a frame and the end of a frame"),
];

/// `cargo xtask desk-probe`: the run of the desk, and, on QEMU's own
/// emulation, the same under -icount with the steps of the compositor judged
/// (0.9 of term B for a step, the bands and portions under the gate).
pub fn probe(machine: &qemu::Machine) -> Result<(), String> {
    crate::relibc()?;
    let kernel = build(Variant::KeepPieces)?;
    let image = build_boot_image("boot-desk.img", &PROGRAMS, BOOT_PROFILE)?;
    let reference = Reference::prepare()?;
    let lines = run_desk(machine, &kernel.image, &image, &[], Some(&reference))
        .map_err(|e| format!("desk-probe on {}: {e}", machine.name))?;
    let own = most_own_pages(&lines).unwrap_or(0);
    let asked = configures(&lines).len();
    println!(
        "desk-probe on {}: the manager framed three clients and kept their frames under the windows through a click on a title, a drag of a title, Super and Tab, Super, Shift and Tab, a click on a cell of the panel, a resize by the grip (the window was asked for a size {asked} times in all, never twice in a period of the frame clock, answered with a rounded size and the frame took that size), the maximize button and the same again, the minimize button and the panel's cell that brought the window back, the five launchers of the panel (sixteen windows with the panel, seven frames and a dock with no frame), the close button (the client closed), Super and Q (the client that ignores the request got SIGTERM after 5 s) and a window minimized when the manager ended on Super and Escape (the record started it again; it framed the windows that were open, showed the minimized one too and started no client); the list of the windows and the screen's CRC-32 (against desk-ref, which draws the same frames and panel on the host) matched after each of those steps; the most pages of its own the manager held (the panel and the frames) was {own}: ok",
        machine.name
    );
    if machine.is_hvf() {
        return Ok(());
    }
    let steps = build_boot_image("boot-desk-steps.img", &STEPS_PROGRAMS, BOOT_PROFILE)?;
    let lines = run_desk(machine, &kernel.image, &steps, qemu::ICOUNT, None)
        .map_err(|e| format!("desk-probe under -icount on {}: {e}", machine.name))?;
    let rows =
        crate::focus_probe::rows_of(&lines, comp_probe::COMP_TAG, "compositor", &DESK_COMP_KINDS)
            .map_err(|e| format!("desk-probe under -icount on {}: {e}", machine.name))?;
    let waits = crate::frame_probe::check_waits(&lines, init::table::desk::TABLE, "desk-probe")?;
    println!("{waits}");
    let text: Vec<String> = rows
        .iter()
        .map(|(kind, ticks, _)| format!("kind {kind} {ticks}"))
        .collect();
    println!(
        "desk-probe on {}: the longest steps of the compositor in the desk's run under -icount, ticks (0.9 of term B {}, portions {}): {}; {}",
        machine.name,
        gpu_probe::STEP_MAX,
        crate::PORTION_MAX,
        text.join(", "),
        sixteen_band_text(&lines)
            .map_err(|e| format!("desk-probe under -icount on {}: {e}", machine.name))?
    );
    Ok(())
}

/// The longest band step of the compositor from the list of sixteen windows on: the steps whose
/// lines the service printed after that list are those that passed the longest before, so a
/// step the sixteen windows made longer than all the earlier ones is among them. A run with no
/// list of sixteen windows did not reach the point the gate is for.
fn sixteen_band_text(lines: &[String]) -> Result<String, String> {
    let from = lines
        .iter()
        .position(|l| state_entries(l).is_some_and(|e| e.len() == 16))
        .ok_or("no list of sixteen windows in the run")?;
    let band = crate::longest_steps(&lines[from..], comp_probe::COMP_TAG)
        .into_iter()
        .find(|r| r.0 == 65)
        .map(|r| r.1);
    Ok(match band {
        Some(ticks) => format!(
            "the longest band step with the sixteen windows, ticks: {ticks} (portions {})",
            crate::PORTION_MAX
        ),
        None => "no band step with the sixteen windows passed the earlier greatest".to_owned(),
    })
}

/// The windows of a list `desk: state ...`: its entries.
fn state_entries(line: &str) -> Option<Vec<&str>> {
    let rest = line.strip_prefix("desk: state ")?;
    Some(rest.split("; ").collect())
}

/// What a run with many clients must show: the list of `clients` clients of 400 by 300 (each
/// `c1`, `c2`...), `frames` frames and the panel, in a line, once the manager has framed all
/// it can; and the frames it could not make said so.
fn many_verdict(lines: &[String], clients: usize, frames: usize) -> Result<usize, String> {
    let refused = lines
        .iter()
        .filter(|l| l.starts_with("desk: no frame for a window"))
        .count();
    if refused != clients - frames {
        return Err(format!(
            "{refused} windows without a frame, {} expected",
            clients - frames
        ));
    }
    if let Some(bad) = lines
        .iter()
        .find(|l| said_failure(l) && !l.starts_with("desk: no frame for a window"))
    {
        return Err(format!("the run said {bad:?}"));
    }
    let wanted = clients + frames + 1;
    let seen = lines
        .iter()
        .filter_map(|l| state_entries(l))
        .map(|e| e.len())
        .max()
        .unwrap_or(0);
    if seen != wanted {
        return Err(format!(
            "the longest list had {seen} windows, {wanted} expected"
        ));
    }
    Ok(wanted)
}

/// A run of the desk that starts `clients` clients of 400 by 300 and waits for the list with
/// all of them: the panel, the frames the manager's share holds and the clients.
fn many_run(
    machine: &qemu::Machine,
    kernel: &std::path::Path,
    image: &std::path::Path,
    more: &[&str],
    clients: usize,
    frames: usize,
) -> Result<Vec<String>, String> {
    let scratch = Scratch::new()?;
    let cmd = desk_command(machine, image, kernel, &scratch, more);
    let mut run = Run::start(cmd, Input::Null)?;
    let wanted = clients + frames + 1;
    // The list of every window can come before the manager has taken the last window in (it is
    // listed from the moment it is made, with no title yet, and the manager's turn that frames
    // it or says it has no room for a frame is a little later), so the run waits for the panel
    // too: the manager's panel line with a cell for every window comes after what it said about
    // the frames of that turn.
    let full = |l: &str| {
        l.strip_prefix("desk: panel ")
            .and_then(|p| p.split(" cells=").nth(1))
            .is_some_and(|cells| cells.split(',').count() == clients)
    };
    let driven = run
        .expect_line(
            "the list of every window",
            |l| state_entries(l).is_some_and(|e| e.len() == wanted) || failure(l).is_some(),
            desk_scenario::WITHIN,
        )
        .and_then(|line| match failure(&line) {
            Some(failed) => Err(failed),
            None => Ok(()),
        })
        .and_then(|()| {
            if run.lines().iter().any(|l| full(l)) {
                return Ok(());
            }
            run.expect_line(
                "the panel with a cell for every window",
                |l| full(l) || failure(l).is_some(),
                desk_scenario::WITHIN,
            )
            .and_then(|line| match failure(&line) {
                Some(failed) => Err(failed),
                None => Ok(()),
            })
        });
    let outcome = run.stop();
    driven?;
    many_verdict(&outcome.lines, clients, frames)?;
    Ok(outcome.lines)
}

/// `cargo xtask desk-probe many`: the manager's panel, six frames of 408 by 328 and six
/// clients of 400 by 300, 13 windows, all made (each buffer of a client is one mapping of the
/// compositor, however large); `desk-probe sixteen`: eight clients, the sixteen windows of
/// the service, the eighth frame refused by the manager's share of eight.
fn many(machine: &qemu::Machine, sixteen: bool) -> Result<(), String> {
    crate::relibc()?;
    let kernel = build(Variant::KeepPieces)?;
    let (clients, frames, name) = if sixteen {
        (8, 7, "sixteen")
    } else {
        (6, 6, "many")
    };
    let programs = if sixteen {
        &SIXTEEN_PROGRAMS
    } else {
        &MANY_PROGRAMS
    };
    let image = build_boot_image(
        if sixteen {
            "boot-desk-sixteen.img"
        } else {
            "boot-desk-many.img"
        },
        programs,
        BOOT_PROFILE,
    )?;
    let lines = many_run(machine, &kernel.image, &image, &[], clients, frames)
        .map_err(|e| format!("desk-probe {name} on {}: {e}", machine.name))?;
    let windows = many_verdict(&lines, clients, frames)?;
    println!(
        "desk-probe {name} on {}: the manager framed {frames} of {clients} clients of 400 by 300 and the list had all {windows} windows: ok",
        machine.name
    );
    Ok(())
}

/// `cargo xtask desk-probe many steps`: the run of `many` under -icount, the compositor's steps
/// judged by the gates (the step of a band of 13 stacked windows among them).
fn many_steps(machine: &qemu::Machine) -> Result<(), String> {
    crate::relibc()?;
    let kernel = build(Variant::KeepPieces)?;
    let image = build_boot_image(
        "boot-desk-many-steps.img",
        &MANY_STEPS_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let lines = many_run(machine, &kernel.image, &image, qemu::ICOUNT, 6, 6)
        .map_err(|e| format!("desk-probe many steps on {}: {e}", machine.name))?;
    let kinds = [
        (18, "WindowCreate"),
        (19, "Attach"),
        (65, "a band of a frame and the end of a frame"),
    ];
    let rows = crate::focus_probe::rows_of(&lines, comp_probe::COMP_TAG, "compositor", &kinds)
        .map_err(|e| format!("desk-probe many steps on {}: {e}", machine.name))?;
    let text: Vec<String> = rows
        .iter()
        .map(|(k, t, _)| format!("kind {k} {t}"))
        .collect();
    println!(
        "desk-probe many steps on {}: the steps are under the gates ({})",
        machine.name,
        text.join(", ")
    );
    Ok(())
}

/// `cargo xtask desk [--machine hvf]`: QEMU with the window of the screen (cocoa on a Mac), the
/// keyboard and the tablet of the window, and the console on the terminal, to try the manager by
/// hand. The panel's launchers start the five programs of `/etc/desk.conf` (windows of the probe's
/// client, 160 by 100 points and the like; the first, `delta`, has buffers for the whole screen
/// and can be resized by the corner of its frame), a window moves by its
/// title, maximizes, minimizes and closes by the buttons of its frame, Super and Tab switch the
/// windows, Super and Q ask the window with the focus to close, and Super and Escape end the
/// manager, which starts again. Ctrl-A X in the terminal quits QEMU.
pub fn window(args: &[String]) -> Result<(), String> {
    let machine = crate::lvgl::player_machine(args)?;
    if machine.is_hvf() {
        crate::hvf_host().map_err(|why| {
            format!(
                "--machine hvf needs macOS on Apple Silicon with the Hypervisor framework: {why}"
            )
        })?;
    }
    crate::relibc()?;
    // The plain kernel: the window of the manual run inherits stdout, and a kept header would
    // reach the terminal as raw bytes.
    let kernel = build(Variant::Normal)?;
    let image = build_boot_image("boot-desk-manual.img", &MANUAL_PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    if cfg!(target_os = "macos") {
        cmd.args(["-display", "cocoa"]);
    }
    cmd.args([
        "-chardev",
        "stdio,id=console,mux=on,signal=off",
        "-serial",
        "chardev:console",
        "-mon",
        "chardev=console,mode=readline",
    ]);
    cmd.args(qemu::gpu_args());
    cmd.args(qemu::KEYBOARD);
    cmd.args(qemu::DESK_TABLET);
    println!(
        "desk on {}: the panel at the top has a launcher for each program of /etc/desk.conf; click one to open a window; drag a title to move a window, the corner of the frame of `delta` to resize it (the others hold their own size), the buttons to minimize, maximize or close it; Super and Tab switch windows, Super and Q ask the window to close, Super and Escape end the manager (it starts again); Ctrl-A X quits QEMU",
        machine.name
    );
    let status = cmd
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .status()
        .map_err(|e| format!("{cmd:?}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("QEMU exited with {status}"))
    }
}

/// `cargo xtask desk-probe [--api | many [steps] | sixteen]`.
pub fn command(args: &[String], machine: &qemu::Machine) -> Result<(), String> {
    match args {
        [] => probe(machine),
        [flag] if flag == "--api" => api(machine),
        [mode] if mode == "many" => many(machine, false),
        [mode, steps] if mode == "many" && steps == "steps" => many_steps(machine),
        [mode] if mode == "sixteen" => many(machine, true),
        _ => Err("desk-probe [--api | many [steps] | sixteen]".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run() -> Vec<String> {
        let mut lines: Vec<String> = LINES.iter().map(|l| (*l).to_owned()).collect();
        lines.extend([
            format!("{INPUT}200 120"),
            OK.to_owned(),
            KEYBOARD_LINE.to_owned(),
            TABLET_LINE.to_owned(),
        ]);
        lines
    }

    #[test]
    fn a_run_with_every_line_once_passes() {
        assert_eq!(verdict(&run()), Ok(()));
    }

    #[test]
    fn a_missing_repeated_or_failed_line_is_named() {
        let mut lines = run();
        lines.retain(|l| l != KEYBOARD_LINE);
        assert!(verdict(&lines).unwrap_err().contains("0 lines"));
        let mut lines = run();
        lines.push(LINES[3].to_owned());
        assert!(verdict(&lines).unwrap_err().contains("2 lines"));
        let mut lines = run();
        lines.retain(|l| l != TABLET_LINE);
        assert!(verdict(&lines).unwrap_err().contains("0 lines"));
        let mut lines = run();
        lines.push("posix-manager: check failed at line 9: x (errno 1)".to_owned());
        assert!(verdict(&lines).unwrap_err().contains("check failed"));
        let mut lines = run();
        lines.push("init: desk ended: exit code 20; restarts in 100 ms".to_owned());
        assert!(verdict(&lines).unwrap_err().contains("exit code 20"));
    }

    #[test]
    fn the_input_line_names_a_point_inside_the_screen() {
        assert_eq!(
            input_point("posix-manager: input at 200 120"),
            Ok((200, 120))
        );
        assert!(input_point("posix-manager: input at 640 120").is_err());
        assert!(input_point("posix-manager: input at 2 x").is_err());
        assert!(input_point("posix-manager: input at 2 3 4").is_err());
        assert!(input_point("other").is_err());
    }

    /// The header compiles under every mode a program may use, with the layout
    /// assertions on, together with `<stafeto/window.h>` that it includes, and a
    /// wrong layout does not compile. Skipped when no clang is found (as the test
    /// of the window header in `posix_window.rs`).
    #[test]
    fn the_header_compiles_in_every_standard() {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let include = root.join("lib/posix-crt/include");
        let tool = |name: &str| {
            let brew = std::path::PathBuf::from("/opt/homebrew/opt/llvm/bin").join(name);
            if brew.exists() { brew } else { name.into() }
        };
        let compile =
            |program: &str, std: &str, lang: &str, source: &str, include: &std::path::Path| {
                let mut child = Command::new(tool(program))
                    .args([
                        "--target=aarch64-linux-gnu",
                        "-pedantic-errors",
                        "-Wall",
                        "-Wextra",
                        "-Werror",
                    ])
                    .args(["-fsyntax-only", "-x", lang, &format!("-std={std}")])
                    .arg("-I")
                    .arg(include)
                    .arg("-")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .ok()?;
                child.stdin.take()?.write_all(source.as_bytes()).ok()?;
                Some(child.wait().ok()?.success())
            };
        let source = "#include <stafeto/manager.h>\n#include <stafeto/manager.h>\nint main(void) { return STAFETO_MANAGER_WINDOWS_MAX; }\n";
        if compile("clang", "c11", "c", source, &include).is_none() {
            eprintln!("no clang: the header's standards are not tried");
            return;
        }
        for std in ["c99", "c11", "c17"] {
            assert_eq!(
                compile("clang", std, "c", source, &include),
                Some(true),
                "{std}"
            );
        }
        for std in ["c++98", "c++11", "c++17"] {
            assert_eq!(
                compile("clang++", std, "c++", source, &include),
                Some(true),
                "{std}"
            );
        }
        // A wrong size is refused in the old mode and the new one.
        let dir =
            std::env::temp_dir().join(format!("stafeto-manager-header-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("stafeto")).unwrap();
        std::fs::copy(
            include.join("stafeto/window.h"),
            dir.join("stafeto/window.h"),
        )
        .unwrap();
        let text = std::fs::read_to_string(include.join("stafeto/manager.h")).unwrap();
        let wrong = text.replace(
            "stafeto_manager_info) == 144",
            "stafeto_manager_info) == 145",
        );
        assert_ne!(text, wrong);
        std::fs::write(dir.join("stafeto/manager.h"), wrong).unwrap();
        for (program, std, lang) in [
            ("clang", "c99", "c"),
            ("clang", "c11", "c"),
            ("clang++", "c++98", "c++"),
            ("clang++", "c++17", "c++"),
        ] {
            assert_eq!(
                compile(program, std, lang, source, &dir),
                Some(false),
                "{std}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_most_pages_are_read_from_the_memory_lines() {
        let lines: Vec<String> = [
            "desk: memory heap-bytes 196608 own-pages 45",
            "desk: state panel@0,0/640x24/s",
            "desk: memory heap-bytes 196608 own-pages 307",
            "desk: memory heap-bytes 196608 own-pages 107",
        ]
        .iter()
        .map(|l| (*l).to_owned())
        .collect();
        assert_eq!(most_own_pages(&lines), Some(307));
        assert_eq!(most_own_pages(&lines[1..2]), None);
    }

    fn desk_run() -> Vec<String> {
        let names = [
            "alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "dock",
        ];
        let mut lines: Vec<String> = names
            .iter()
            .flat_map(|n| {
                [
                    format!("{}{n}", desk_scenario::STARTED),
                    format!(
                        "desk-client {n}: up, address space limit {SPAWN_LIMIT}, {CHILD_SCHEDULING}"
                    ),
                ]
            })
            .collect();
        lines.extend([
            READY.to_owned(),
            format!("{MEMORY}heap-bytes 196608 own-pages 45"),
            desk_scenario::BETA_CLOSED.to_owned(),
            format!("{}5001 ms", desk_scenario::SIGTERM),
            QUIT.to_owned(),
            format!("{RESTARTED}100 ms"),
            READY.to_owned(),
            "desk: configure alpha 240x145 states 0 period 100 at 1700 ms".to_owned(),
            "desk: configure alpha 240x145 states 0 period 101 at 1718 ms".to_owned(),
            "desk: configure alpha 632x348 states 1 period 300 at 5100 ms".to_owned(),
            "desk: configure beta 200x110 states 0 period 300 at 5101 ms".to_owned(),
        ]);
        lines
    }

    #[test]
    fn a_run_of_the_desk_with_each_line_once_passes() {
        assert_eq!(desk_verdict(&desk_run()), Ok(()));
    }

    #[test]
    fn a_run_with_a_missing_repeated_or_failed_line_is_named() {
        let started = desk_scenario::STARTED;
        let mut lines = desk_run();
        lines.retain(|l| !l.starts_with(started) || !l.ends_with("beta"));
        assert!(desk_verdict(&lines).unwrap_err().contains("7 clients"));
        // The manager starting the clients again after it restarted.
        let mut lines = desk_run();
        lines.push(format!("{started}alpha"));
        assert!(desk_verdict(&lines).unwrap_err().contains("9 clients"));
        let mut lines = desk_run();
        lines.retain(|l| !l.starts_with(desk_scenario::SIGTERM));
        assert!(desk_verdict(&lines).unwrap_err().contains("SIGTERM"));
        let mut lines = desk_run();
        lines.push("desk: no frame for a window: errno 12".to_owned());
        assert!(desk_verdict(&lines).unwrap_err().contains("no frame"));
        let mut lines = desk_run();
        lines.push("desk: cannot configure: errno 22".to_owned());
        assert!(
            desk_verdict(&lines)
                .unwrap_err()
                .contains("cannot configure")
        );
        let mut lines = desk_run();
        lines.push("init: desk ended: exit code 1; restarts in 100 ms".to_owned());
        assert!(desk_verdict(&lines).unwrap_err().contains("exit code 1"));
        let mut lines = desk_run();
        lines.retain(|l| !l.contains("beta: up"));
        assert!(
            desk_verdict(&lines)
                .unwrap_err()
                .contains("7 clients came up")
        );
        // A child that came up with the manager's own scheduling.
        let mut lines = desk_run();
        for l in lines.iter_mut().filter(|l| l.contains("delta: up")) {
            *l = l.replace("priority 30", "priority 0");
        }
        assert!(
            desk_verdict(&lines)
                .unwrap_err()
                .contains("7 clients came up")
        );
        let mut lines = desk_run();
        lines.retain(|l| !l.starts_with(MEMORY));
        assert!(desk_verdict(&lines).unwrap_err().contains("memory"));
    }

    /// The manager asks a window for a size at most once in a period: two lines of one window in
    /// one period are named, two windows in one period are not, and a run that asked for no size
    /// is no run of the scenario.
    #[test]
    fn two_sizes_asked_in_one_period_are_named() {
        let mut lines = desk_run();
        lines.push("desk: configure alpha 240x144 states 0 period 101 at 1719 ms".to_owned());
        let err = desk_verdict(&lines).unwrap_err();
        assert!(
            err.contains("2 CONFIGUREs of alpha in the period 101"),
            "{err}"
        );
        let mut lines = desk_run();
        lines.push("desk: configure beta 220x140 states 0 period 300 at 5105 ms".to_owned());
        assert!(
            desk_verdict(&lines)
                .unwrap_err()
                .contains("CONFIGUREs of beta")
        );
        let mut lines = desk_run();
        lines.retain(|l| !l.starts_with("desk: configure "));
        assert!(desk_verdict(&lines).unwrap_err().contains("0 times"));
        assert_eq!(configures(&desk_run()).len(), 4);
    }

    /// Two sizes of one window less than a period apart in milliseconds are named even when
    /// their periods differ.
    #[test]
    fn two_sizes_asked_a_few_milliseconds_apart_are_named() {
        let mut lines = desk_run();
        lines.retain(|l| !l.starts_with("desk: configure "));
        for (period, at) in [(100, 1710), (101, 1718), (200, 3400)] {
            lines.push(format!(
                "desk: configure alpha 240x145 states 0 period {period} at {at} ms"
            ));
        }
        let err = desk_verdict(&lines).unwrap_err();
        assert!(err.contains("8 ms apart"), "{err}");
    }

    /// The console is shared: a line of a client with another program's text in the middle is
    /// no line, and the client's second saying of it is the one that counts.
    #[test]
    fn a_client_line_cut_by_another_programs_text_is_said_again() {
        let whole =
            format!("desk-client eta: up, address space limit {SPAWN_LIMIT}, {CHILD_SCHEDULING}");
        let cut = format!(
            "desk-client eta: up, address space limit {SPAWN_LIMIT}, policy 2 service frame: 17 n 57"
        );
        let mut lines = desk_run();
        for l in lines.iter_mut().filter(|l| **l == whole) {
            *l = cut.clone();
        }
        let err = desk_verdict(&lines).unwrap_err();
        assert!(err.contains("7 clients came up"), "{err}");
        lines.push(whole);
        assert_eq!(desk_verdict(&lines), Ok(()));
    }

    /// A line of the manager with another program's text before it is counted all the same.
    #[test]
    fn a_manager_line_with_another_programs_text_before_it_is_counted() {
        let mut lines = desk_run();
        for l in lines
            .iter_mut()
            .filter(|l| l.starts_with(desk_scenario::STARTED))
        {
            *l = format!("service frame: 17 n 5{l}");
        }
        assert_eq!(desk_verdict(&lines), Ok(()));
    }

    #[test]
    fn the_band_of_sixteen_windows_is_looked_for_after_their_list() {
        let list = |n: usize| {
            let entries: Vec<String> = (0..n).map(|i| format!("w{i}@0,0/1x1/s")).collect();
            format!("desk: state {}", entries.join("; "))
        };
        assert!(
            sixteen_band_text(&[list(15)])
                .unwrap_err()
                .contains("no list of sixteen")
        );
        assert!(
            sixteen_band_text(&[list(16)])
                .unwrap()
                .contains("no band step")
        );
    }

    #[test]
    fn the_manager_ending_is_a_failure() {
        assert!(failure("init: desk ended: exit code 0; restarts in 100 ms").is_some());
        assert!(failure("init: desk ended: exit code 21, not restarted").is_some());
        assert!(failure("posix-manager: a child of the manager is refused with EPERM").is_none());
    }
}
