// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the display service (services/virtio-gpu) on QEMU's
//! virtio-gpu-device, which also runs under HVF. Two clients of the
//! service (tests/gpu-probe): the first opens the screen, shows a pattern
//! and then a rectangle of another colour, tries the refusals and ends
//! holding the screen; the second takes the screen once the first ended,
//! finds the buffer cleared, closes the screen and finds the buffer cleared
//! again, kills the service and opens the screen of the new instance.
//!
//! While the first client waits after each frame, xtask asks the monitor of
//! QEMU for a `screendump` and takes the CRC-32 of the colours: it equals
//! the CRC the guest printed for the buffer it drew, so the device showed
//! what the guest wrote (the pattern, then the rectangle at the offset
//! `y * stride + x * 4`). On HVF the same holds without any clean of the
//! cache, which is what spec 3, 3.4 expects of a cached buffer.
//!
//! A second run, under -icount (QEMU's own emulation), measures the steps
//! of the service: the probe in its `quick` build does not wait for the
//! monitor. Every step stays under 0.9 of term B, and a step of the
//! interrupt or of the clearing (one portion of 16 KiB) under PORTION_MAX.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::monitor::Monitor;
use crate::qemu::{Input, Run};
use crate::{
    BOOT_PROFILE, CHILD_STACK_SIZE, INIT_STACK_SIZE, ImageProgram, PORTION_MAX, TERM_B, Variant,
    build, build_boot_image, longest_steps, qemu, run_until,
};

/// The stack of the display service: its loop's table of 96 sessions and
/// the clones it gave.
pub const GPU_STACK_SIZE: u32 = 32 * 1024;

/// The probe's image: the service with CRASH, the two clients.
pub const PROGRAMS: [ImageProgram; 3] = [
    ("init", "init", INIT_STACK_SIZE, &["table-gpu"]),
    ("virtio-gpu", "virtio-gpu", GPU_STACK_SIZE, &["crash"]),
    ("gpu-probe", "gpu-probe", CHILD_STACK_SIZE, &[]),
];

/// The image of the run under -icount: the service counts its steps, the
/// clients do not wait for the monitor.
pub const STEPS_PROGRAMS: [ImageProgram; 3] = [
    ("init", "init", INIT_STACK_SIZE, &["table-gpu"]),
    (
        "virtio-gpu",
        "virtio-gpu",
        GPU_STACK_SIZE,
        &["crash", "steps"],
    ),
    ("gpu-probe", "gpu-probe", CHILD_STACK_SIZE, &["quick"]),
];

/// The service's line at each start: the transport, its line and the
/// device's status as the driver found it, before its own reset: 0 at the
/// machine's start and after init stopped the device.
pub const SERVICE_LINE: &str = "virtio-gpu: virtio-mmio at 0xa002e00, line 71, status 0x0";
pub const READY: &str = "virtio-gpu: screen ready, 640x400, stride 2560";
pub const RELEASED: &str = "gpu: screen released";
const PATTERN: &str = "gpu-probe: pattern crc ";
const PARTIAL: &str = "gpu-probe: partial crc ";
const POOL: &str = "gpu-probe: pool crc ";
const TARGET: &str = "gpu-probe: target crc ";
const ENDED: &str = "init: gpu-probe ended: exit code 0, not restarted";
const ENDED_B: &str = "init: gpu-probe-b ended: exit code 0, not restarted";
const B_ENDS: &str = "init: gpu-probe-b ended: ";

/// The lines each client prints once per check that passed, and how many
/// times a run has each.
const CHECKS: [(&str, usize); 14] = [
    ("gpu-probe: the owner's handles cannot be duplicated", 1),
    (
        "gpu-probe: screen 640x400, stride 2560, a cleared buffer",
        1,
    ),
    ("gpu-probe: rectangles outside the screen are INVALID", 1),
    ("gpu-probe: a second OPEN is BUSY", 1),
    ("gpu-probe: a session calls its own methods only", 1),
    (
        "gpu-probe: PIPELINES and SOURCE gave the records and the objects",
        1,
    ),
    (
        "gpu-probe: LAYERS showed the pool and the target and moved the cursor",
        1,
    ),
    (
        "gpu-probe: the screen came back cleared when its owner ended",
        1,
    ),
    (
        "gpu-probe: CLOSE returned the screen, a cleared buffer, FLUSH REVOKED",
        1,
    ),
    (
        "gpu-probe: OPEN is BUSY while a former owner keeps its buffer",
        1,
    ),
    ("gpu-probe: FLUSH after the service ended is PEER_CLOSED", 1),
    (
        "gpu-probe: a new session after the restart opened the screen",
        1,
    ),
    ("gpu-probe: ok", 2),
    (SERVICE_LINE, 2),
];

/// The tag of the service's lines of steps (rt::service::report_steps).
pub const GPU_TAG: &str = "12";
/// The kinds of the service's steps that must come: OPEN, FLUSH, CLOSE,
/// CLONE, PIPELINES, SOURCE, LAYERS (the methods of proto_gpu), and its own steps:
/// the interrupt and the portions of clearing (rt::service::step_own).
const STEP_KINDS: [(usize, &str); 8] = [
    (1, "Open"),
    (2, "Flush"),
    (3, "Close"),
    (8, "Clone"),
    (9, "Pipelines"),
    (10, "Source"),
    (11, "Layers"),
    (65, "the interrupt and a portion of clearing"),
];
/// The most one step of the service may take (spec 3, section 6): 0.9 of
/// term B, 18,369 ticks.
pub const STEP_MAX: u64 = TERM_B * 9 / 10;

/// The CRC after `prefix` in the line of the guest, eight hex digits.
pub fn crc_of(line: &str, prefix: &str) -> Result<u32, String> {
    let digits = line
        .split_once(prefix)
        .map(|(_, rest)| rest.trim())
        .ok_or_else(|| format!("no {prefix:?} in {line:?}"))?;
    u32::from_str_radix(digits, 16).map_err(|e| format!("the CRC in {line:?}: {e}"))
}

/// Judges the lines of a run: the service started twice, ready each time,
/// every check of the clients passed once, none failed, and the screen
/// went back at least three times (the first client's end, a CLOSE, the
/// second client's end under the new instance).
pub fn verdict(lines: &[String]) -> Result<(), String> {
    let lines = &crate::qemu::unglued(lines, RELEASED);
    let count = |marker: &str| {
        let marker = qemu::at_screen(marker);
        lines.iter().filter(|l| l.as_str() == marker).count()
    };
    if let Some(failed) = lines.iter().find(|l| l.starts_with("gpu-probe: failed")) {
        return Err(failed.clone());
    }
    for (marker, wanted) in CHECKS.iter().chain(&[(READY, 2)]) {
        if count(marker) != *wanted {
            let found: Vec<_> = lines
                .iter()
                .filter(|l| l.starts_with("virtio-gpu: ") || l.starts_with("gpu: "))
                .collect();
            return Err(format!(
                "{} lines {marker:?}, {wanted} expected; the service said {found:?}",
                count(marker)
            ));
        }
    }
    let released = count(RELEASED);
    if released < 3 {
        return Err(format!("the screen went back {released} times, 3 expected"));
    }
    Ok(())
}

/// The places the probe moves the cursor to, in order: the first with the
/// binding (an update), the rest moves.
const CURSOR_PLACES: [(u32, u32); 5] = [(10, 20), (30, 40), (50, 60), (70, 80), (90, 100)];

/// Whether `wanted` is a subsequence of `got`.
pub fn contains_in_order<T: PartialEq>(got: &[T], wanted: &[T]) -> bool {
    let mut at = got.iter();
    wanted.iter().all(|w| at.any(|g| g == w))
}

/// The device's trace against what the probe did: the scanout was set to
/// resource 1 (OPEN), 2 (the pool) and 1 again (the target) in this order
/// on the whole screen, and the cursor got an update from resource 3 and
/// then a move to each of the places that came after the update's, in
/// order, every move with `res 0x3`: QEMU takes the resource of every
/// cursor command as the pointer's on flag, so a move with resource 0
/// would hide the cursor. The update may carry the place of a later move
/// than the first, when the device had not returned the transfer by the
/// time the next row came and the moves merged into the update.
pub fn trace_verdict(events: &[qemu::GpuTrace]) -> Result<(), String> {
    use qemu::GpuTrace::{Cursor, Scanout};
    let screen = qemu::screen();
    let scanouts: Vec<u32> = events
        .iter()
        .filter_map(|e| match e {
            Scanout {
                id: 0,
                res,
                w,
                h,
                x: 0,
                y: 0,
            } if (*w, *h) == (screen.width, screen.height) => Some(*res),
            _ => None,
        })
        .collect();
    if !contains_in_order(&scanouts, &[1, 2, 1]) {
        return Err(format!(
            "the trace of SET_SCANOUT shows resources {scanouts:?}, 1, 2, 1 in order expected"
        ));
    }
    let cursor: Vec<(bool, u32, u32, u32)> = events
        .iter()
        .filter_map(|e| match e {
            Cursor { update, x, y, res } => Some((*update, *x, *y, *res)),
            _ => None,
        })
        .collect();
    let named = format!(
        "the trace of the cursor is {cursor:?}, an update from resource 3 at one of {:?}, then a move with resource 3 to each later place expected",
        &CURSOR_PLACES[..4]
    );
    // The first update from resource 3 at one of the places before the last.
    let Some((first, from)) = cursor.iter().enumerate().find_map(|(at, e)| {
        let (update, x, y, res) = *e;
        let place = CURSOR_PLACES[..4].iter().position(|p| *p == (x, y));
        (update && res == 3)
            .then_some(place)
            .flatten()
            .map(|p| (at, p))
    }) else {
        return Err(named);
    };
    let wanted: Vec<(bool, u32, u32, u32)> = CURSOR_PLACES[from + 1..]
        .iter()
        .map(|(x, y)| (false, *x, *y, 3))
        .collect();
    if !contains_in_order(&cursor[first + 1..], &wanted) {
        return Err(named);
    }
    Ok(())
}

/// The steps of the service (loop_steps of entropy.rs, with its own
/// bounds): every kind came, every row stays under STEP_MAX, and the rows
/// of the interrupt and of the portions under PORTION_MAX.
pub fn steps_verdict(lines: &[String]) -> Result<Vec<(usize, u64, u64)>, String> {
    let rows = longest_steps(lines, GPU_TAG);
    crate::step_line::within_b(lines, GPU_TAG, crate::step_line::Kinds::All)?;
    for (kind, name) in STEP_KINDS {
        if !rows.iter().any(|(k, ..)| *k == kind) {
            return Err(format!("the display service: no step {name}: {rows:?}"));
        }
    }
    if let Some(row) = rows.iter().find(|r| r.1 > STEP_MAX) {
        return Err(format!(
            "the display service: a step past 0.9 of term B ({STEP_MAX}): {row:?}"
        ));
    }
    if let Some(row) = rows.iter().find(|r| r.0 == 65 && r.1 > PORTION_MAX) {
        return Err(format!(
            "the display service: a portion or an interrupt past {PORTION_MAX}: {row:?}"
        ));
    }
    Ok(rows)
}

/// Where the run keeps its monitor's socket and the screenshots.
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new() -> Result<Scratch, String> {
        // One directory for each probe: the probes of a group run in threads
        // of one process, and two of them in one directory would bind the
        // same monitor socket and delete each other's screenshots.
        static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("stafeto-gpu-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Scratch(dir))
    }

    pub fn socket(&self) -> PathBuf {
        self.0.join("monitor.sock")
    }

    pub fn picture(&self) -> PathBuf {
        self.0.join("screen.ppm")
    }

    /// The file QEMU writes the trace of the display to.
    pub fn trace(&self) -> PathBuf {
        self.0.join("trace.log")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A screenshot of the monitor, of the run's screen (`qemu::screen`), whose CRC is the guest's.
pub fn compare(
    monitor: &mut Monitor,
    picture: &Path,
    line: &str,
    prefix: &str,
) -> Result<(), String> {
    compare_shot(monitor, picture, line, prefix).map(drop)
}

/// As `compare`, and the CRC-32 of the screenshot.
pub fn compare_shot(
    monitor: &mut Monitor,
    picture: &Path,
    line: &str,
    prefix: &str,
) -> Result<u32, String> {
    let wanted = crc_of(line, prefix)?;
    let shot = monitor.screendump(picture)?;
    let screen = qemu::screen();
    if (shot.width, shot.height) != (screen.width as usize, screen.height as usize) {
        return Err(format!(
            "the screenshot is {}x{}, {}x{} expected",
            shot.width, shot.height, screen.width, screen.height
        ));
    }
    if shot.crc32() != wanted {
        return Err(format!(
            "the screenshot's CRC-32 is {:08x}, the guest drew {wanted:08x} ({prefix:?}), {} colours",
            shot.crc32(),
            shot.colours()
        ));
    }
    println!(
        "gpu-probe: the screenshot after {:?} has the guest's CRC-32 {wanted:08x}, {} colours",
        prefix.trim(),
        shot.colours()
    );
    Ok(shot.crc32())
}

/// Follows the run: the screenshots against the guest's CRC-lines, then
/// the end of both clients.
fn drive(run: &mut Run, scratch: &Scratch) -> Result<(), String> {
    const WITHIN: Duration = Duration::from_secs(120);
    let mut monitor = Monitor::connect(&scratch.socket(), Duration::from_secs(20))?;
    for prefix in [PATTERN, PARTIAL, POOL, TARGET] {
        let line = run.expect_line(prefix, |l| l.contains(prefix), WITHIN)?;
        compare(&mut monitor, &scratch.picture(), &line, prefix)?;
    }
    run.expect_line(ENDED, |l| l == ENDED, WITHIN)?;
    run.expect_line(ENDED_B, |l| l == ENDED_B, WITHIN)?;
    // The service clears the screen of the second client in portions after
    // the client ended, so its line can come after the launcher's: the run
    // is not stopped before the third return of the screen.
    run.expect_times(RELEASED, 3, WITHIN)?;
    Ok(())
}

/// `cargo xtask gpu-probe` and its run in `test` under HVF: the probe on
/// `machine`, the screenshots of the monitor against the guest's CRC, and,
/// on QEMU's own emulation, the steps of the service under -icount.
pub fn probe(machine: &qemu::Machine) -> Result<(), String> {
    let kernel = build(Variant::KeepPieces)?;
    let image = build_boot_image("boot-gpu.img", &PROGRAMS, BOOT_PROFILE)?;
    let scratch = Scratch::new()?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(["-display", "none", "-serial", "stdio", "-monitor"]);
    cmd.arg(format!(
        "unix:{},server=on,wait=off",
        scratch.socket().display()
    ));
    cmd.args(qemu::gpu_args());
    cmd.args(qemu::gpu_trace(&scratch.trace()));
    let mut run = Run::start(cmd, Input::Null)?;
    let driven = drive(&mut run, &scratch);
    let outcome = run.stop();
    driven.map_err(|e| format!("gpu-probe on {}: {e}", machine.name))?;
    verdict(&outcome.lines).map_err(|e| format!("gpu-probe on {}: {e}", machine.name))?;
    let text = std::fs::read_to_string(scratch.trace())
        .map_err(|e| format!("gpu-probe on {}: the trace file: {e}", machine.name))?;
    let events =
        qemu::parse_gpu_trace(&text).map_err(|e| format!("gpu-probe on {}: {e}", machine.name))?;
    trace_verdict(&events).map_err(|e| format!("gpu-probe on {}: {e}", machine.name))?;
    println!(
        "gpu-probe on {}: the screen matched the guest's frames (the pool and the target too, the trace shows the scanout on resources 1, 2, 1 and the cursor's update and moves), one owner, the screen back three times, a restart",
        machine.name
    );
    if !machine.is_hvf() {
        steps(machine)?;
    }
    Ok(())
}

/// One case of `gpu-probe refuse`: the device (`xres` and `yres`, none for a plain device,
/// which QEMU sizes 1280 by 800), whether the image is the probe table of a large screen, and
/// the start of the driver's line.
pub struct Fallback {
    pub device: Option<(u32, u32)>,
    pub large_image: bool,
    pub said: &'static str,
}

/// The cases: a mode past the bounds (1920 by 1080) on the large image, a mode within the bounds
/// and past the 256 pages of each buffer of the shipped image (800 by 600, 469 pages), and a
/// plain device of QEMU's own default mode (1280 by 800, 1000 pages) on the shipped image, which
/// is how a user starts it. Each gets the screen of 640 by 400, as the images that ship always
/// showed, and the console says why.
pub const FALLBACKS: [Fallback; 3] = [
    Fallback {
        device: Some((1920, 1080)),
        large_image: true,
        said: "virtio-gpu: the mode 1920x1080 is not supported (the width is over 1280 points;",
    },
    Fallback {
        device: Some((800, 600)),
        large_image: false,
        said: "virtio-gpu: the mode 800x600 needs 469 pages and the buffers of this image have 256 pages each: the screen is the default 640x400",
    },
    Fallback {
        device: None,
        large_image: false,
        said: "virtio-gpu: the mode 1280x800 needs 1000 pages and the buffers of this image have 256 pages each: the screen is the default 640x400",
    },
];

/// The line the probe prints once it has the screen it expects.
const PROBE_SCREEN: &str = "gpu-probe: screen 640x400, stride 2560, a cleared buffer";

/// Judges the lines of a run with a device whose mode the driver does not take (`said`, the
/// start of its line): the driver says why on the console and the screen is 640 by 400 (the
/// driver's line of a screen ready, and the probe's own line of the screen it opened).
pub fn fallback_verdict(lines: &[String], said: &str) -> Result<(), String> {
    if !lines.iter().any(|l| l.starts_with(said)) {
        return Err(format!("no line of the driver starting {said:?}"));
    }
    let ready = "virtio-gpu: screen ready, 640x400, stride 2560";
    if !lines.iter().any(|l| l == ready) {
        return Err(format!("no line {ready:?}"));
    }
    if let Some(open) = lines.iter().find(|l| l.starts_with("gpu-probe: OPEN: ")) {
        return Err(format!("the probe's OPEN failed: {open:?}"));
    }
    if !lines.iter().any(|l| l == PROBE_SCREEN) {
        return Err(format!("no line {PROBE_SCREEN:?}"));
    }
    Ok(())
}

/// `cargo xtask gpu-probe refuse`: a device whose mode the driver does not take (past the
/// bounds, past the buffers of the image, or QEMU's own default of a plain device on a shipped
/// image) gets the screen of 640 by 400, as the images that ship always showed, and the console
/// says why; the screen is never cut to a part of a mode.
pub fn refuse(machine: &qemu::Machine) -> Result<(), String> {
    let kernel = build(Variant::KeepPieces)?;
    for case in &FALLBACKS {
        let image = if case.large_image {
            qemu::with_screen(proto_gpu::Mode::new(1024, 768), || {
                build_boot_image("boot-gpu.img", &PROGRAMS, BOOT_PROFILE)
            })?
        } else {
            build_boot_image("boot-gpu.img", &PROGRAMS, BOOT_PROFILE)?
        };
        let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        let device = match case.device {
            Some((w, h)) => format!("virtio-gpu-device,bus=virtio-mmio-bus.23,xres={w},yres={h}"),
            None => "virtio-gpu-device,bus=virtio-mmio-bus.23".to_owned(),
        };
        cmd.args(["-device".to_owned(), device]);
        let output = qemu::run_until(
            cmd,
            crate::BOOT_TIMEOUT * 2,
            Some("gpu-probe: pattern crc "),
        )?;
        let named = case
            .device
            .map_or("a plain device".to_owned(), |(w, h)| format!("{w}x{h}"));
        fallback_verdict(&output.lines, case.said)
            .map_err(|e| format!("gpu-probe refuse {named} on {}: {e}", machine.name))?;
        println!(
            "gpu-probe refuse on {}: {named} on {} image: the screen is 640x400 and the driver said why: ok",
            machine.name,
            if case.large_image {
                "the large"
            } else {
                "the shipped"
            }
        );
    }
    Ok(())
}

/// The run under -icount: the clients do not wait for the monitor, and the
/// service's steps are read from its lines.
fn steps(machine: &qemu::Machine) -> Result<(), String> {
    let kernel = build(Variant::KeepPieces)?;
    let image = build_boot_image("boot-gpu-steps.img", &STEPS_PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::gpu_args());
    cmd.args(qemu::ICOUNT);
    let output = run_until(cmd, crate::BOOT_TIMEOUT * 4, Some(B_ENDS), &kernel.elf)?;
    qemu::expect_stopped_on(&output, ENDED_B)?;
    qemu::expect_marker(&output, ENDED)?;
    if let Some(failed) = output
        .lines
        .iter()
        .find(|l| l.starts_with("gpu-probe: failed"))
    {
        return Err(format!("gpu-probe under -icount: {failed}"));
    }
    let rows = steps_verdict(&output.lines)?;
    crate::check_waits(&output.lines, &[GPU_TAG], "gpu-probe")?;
    let text: Vec<_> = rows
        .iter()
        .map(|(kind, ticks, _)| format!("kind {kind} {ticks}"))
        .collect();
    println!(
        "gpu-probe on {}: the longest steps under -icount, ticks (0.9 of term B {STEP_MAX}, portions {PORTION_MAX}): {}",
        machine.name,
        text.join(", ")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good_run() -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        for _ in 0..2 {
            lines.push(SERVICE_LINE.to_owned());
            lines.push(READY.to_owned());
        }
        for (marker, n) in CHECKS.iter().filter(|(m, _)| *m != SERVICE_LINE) {
            for _ in 0..*n {
                lines.push((*marker).to_owned());
            }
        }
        for _ in 0..3 {
            lines.push(RELEASED.to_owned());
        }
        lines
    }

    #[test]
    fn a_run_with_every_check_passes() {
        assert_eq!(verdict(&good_run()), Ok(()));
    }

    #[test]
    fn a_missing_or_a_failed_check_is_named() {
        let mut lines = good_run();
        lines.retain(|l| l != "gpu-probe: a second OPEN is BUSY");
        assert!(
            verdict(&lines)
                .unwrap_err()
                .contains("a second OPEN is BUSY")
        );
        let mut lines = good_run();
        lines.push("gpu-probe: failed: OPEN".to_owned());
        assert_eq!(verdict(&lines), Err("gpu-probe: failed: OPEN".to_owned()));
    }

    #[test]
    fn a_service_that_started_once_or_returned_the_screen_twice_fails() {
        let mut lines = good_run();
        let at = lines
            .iter()
            .rposition(|l| l == SERVICE_LINE)
            .expect("a start");
        lines.remove(at);
        assert!(verdict(&lines).is_err());
        let mut lines = good_run();
        let at = lines.iter().rposition(|l| l == RELEASED).expect("a return");
        lines.remove(at);
        assert!(verdict(&lines).unwrap_err().contains("2 times"));
    }

    #[test]
    fn the_crc_is_read_after_its_prefix() {
        assert_eq!(
            crc_of("gpu-probe: pattern crc 1a2b3c4d", PATTERN),
            Ok(0x1a2b_3c4d)
        );
        assert!(crc_of("gpu-probe: pattern crc zz", PATTERN).is_err());
        assert!(crc_of("gpu-probe: partial crc 12", PATTERN).is_err());
    }

    fn step(kind: usize, ticks: u64) -> String {
        format!("service step: {GPU_TAG} kind {kind} {ticks} ticks detail 0")
    }

    #[test]
    fn steps_under_the_bounds_pass() {
        let lines: Vec<String> = [
            (1, 3000),
            (2, 2500),
            (3, 900),
            (8, 2000),
            (9, 1500),
            (10, 2500),
            (11, 3000),
            (65, 5000),
            (64, 4000),
        ]
        .iter()
        .map(|&(k, t)| step(k, t))
        .collect();
        assert_eq!(steps_verdict(&lines).map(|r| r.len()), Ok(9));
    }

    #[test]
    fn a_step_past_the_bound_or_a_missing_kind_fails() {
        let base = [
            (1, 3000),
            (2, 2500),
            (3, 900),
            (8, 2000),
            (9, 1500),
            (10, 2500),
            (11, 3000),
            (65, 5000),
        ];
        let make = |over: Option<(usize, u64)>, skip: Option<usize>| -> Vec<String> {
            base.iter()
                .filter(|(k, _)| Some(*k) != skip)
                .map(|&(k, t)| match over {
                    Some((ok, ot)) if ok == k => step(k, ot),
                    _ => step(k, t),
                })
                .collect()
        };
        assert!(steps_verdict(&make(Some((2, STEP_MAX + 1)), None)).is_err());
        // A portion past 0.8 of term B but under 0.9 fails for the own kind
        // alone.
        assert!(steps_verdict(&make(Some((65, PORTION_MAX + 1)), None)).is_err());
        assert!(steps_verdict(&make(Some((2, PORTION_MAX + 1)), None)).is_ok());
        assert!(
            steps_verdict(&make(None, Some(8)))
                .unwrap_err()
                .contains("Clone")
        );
    }

    fn scanout(res: u32) -> qemu::GpuTrace {
        qemu::GpuTrace::Scanout {
            id: 0,
            res,
            w: 640,
            h: 400,
            x: 0,
            y: 0,
        }
    }

    fn cursor(update: bool, (x, y): (u32, u32), res: u32) -> qemu::GpuTrace {
        qemu::GpuTrace::Cursor { update, x, y, res }
    }

    fn good_trace() -> Vec<qemu::GpuTrace> {
        let mut t = vec![scanout(1), scanout(2), scanout(1)];
        t.push(cursor(true, CURSOR_PLACES[0], 3));
        for p in &CURSOR_PLACES[1..] {
            t.push(cursor(false, *p, 3));
        }
        t.push(cursor(true, (0, 0), 0));
        t.push(scanout(0));
        t
    }

    #[test]
    fn the_trace_of_a_good_run_passes_and_a_wrong_one_is_named() {
        assert_eq!(trace_verdict(&good_trace()), Ok(()));
        // The pool never shown.
        let mut t = good_trace();
        t.remove(1);
        assert!(trace_verdict(&t).unwrap_err().contains("SET_SCANOUT"));
        // The target not shown again.
        let mut t = good_trace();
        t.remove(2);
        assert!(trace_verdict(&t).is_err());
        // The update from the wrong resource, or a move missing.
        let mut t = good_trace();
        t[3] = cursor(true, CURSOR_PLACES[0], 2);
        assert!(trace_verdict(&t).unwrap_err().contains("cursor"));
        let mut t = good_trace();
        t.remove(5);
        assert!(trace_verdict(&t).is_err());
    }

    #[test]
    fn a_move_with_resource_0_fails_the_trace() {
        // QEMU hides the pointer on such a move.
        let mut t = good_trace();
        t[5] = cursor(false, CURSOR_PLACES[2], 0);
        assert!(trace_verdict(&t).is_err());
    }

    #[test]
    fn a_merged_first_move_is_tolerated_and_a_lost_later_one_is_not() {
        // The device returned the transfer late: the update carries the
        // place of the second move, and only the moves after it follow.
        let mut t = vec![scanout(1), scanout(2), scanout(1)];
        t.push(cursor(true, CURSOR_PLACES[1], 3));
        for p in &CURSOR_PLACES[2..] {
            t.push(cursor(false, *p, 3));
        }
        assert_eq!(trace_verdict(&t), Ok(()));
        t.pop();
        assert!(trace_verdict(&t).is_err());
    }

    #[test]
    fn the_bounds_are_the_specs() {
        assert_eq!(STEP_MAX, 18_369);
        assert_eq!(PORTION_MAX, 16_328);
    }

    #[test]
    fn the_table_stands_for_the_lines_lost_in_the_burst() {
        let lines: Vec<String> = [
            (1, 3000),
            (2, 2500),
            (3, 900),
            (8, 2000),
            (9, 1500),
            (10, 2500),
            (11, 3000),
            (65, 5000),
            (64, 4000),
        ]
        .iter()
        .map(|&(k, t)| step(k, t))
        .collect();
        let lost = crate::step_line::tabled(&lines);
        assert_eq!(steps_verdict(&lost).map(|r| r.len()), Ok(9));
        let mut missing = lost.clone();
        missing.remove(3);
        assert!(steps_verdict(&missing).unwrap_err().contains("Clone"));
    }

    #[test]
    fn a_device_the_driver_does_not_take_gets_640_by_400_and_a_line_that_says_why() {
        for case in &FALLBACKS {
            let said = case.said;
            let good = vec![
                format!("{said} ..."),
                "virtio-gpu: screen ready, 640x400, stride 2560".to_owned(),
                PROBE_SCREEN.to_owned(),
            ];
            assert_eq!(fallback_verdict(&good, said), Ok(()));
            // No reason, no screen of 640 by 400 or a failed OPEN fail.
            assert!(fallback_verdict(&good[1..], said).is_err());
            assert!(fallback_verdict(&good[..1], said).is_err());
            let mut open = good.clone();
            open.push("gpu-probe: OPEN: Status(Unknown(1004))".to_owned());
            assert!(
                fallback_verdict(&open, said)
                    .unwrap_err()
                    .contains("OPEN failed")
            );
            let mut large = good.clone();
            large[1] = "virtio-gpu: screen ready, 1280x800, stride 5120".to_owned();
            assert!(fallback_verdict(&large, said).is_err());
        }
        // A plain device is QEMU's own 1280 by 800 on a shipped image.
        assert!(
            FALLBACKS
                .iter()
                .any(|c| c.device.is_none() && !c.large_image)
        );
        assert!(FALLBACKS.iter().any(|c| c.large_image));
    }
}
