// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the window library in a dynamic program on libc.so (`cargo xtask window-so`,
//! tests/posix-so/dyn/window-so.c, started by tests/display-run with the role `window`): a window,
//! a post and the screen description with the names of `<stafeto/window.h>` taken from libc.so,
//! against the composition service and the display driver of QEMU's virtio-gpu-device. With
//! `breaks` the probe runs with a libc.so built without the window feature: the program does not
//! load and says no line, which the run must see.

use std::time::Duration;

use crate::gpu_probe;
use crate::qemu::{Input, Run};
use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, POSIX_STACK_SIZE, Variant, build,
    build_boot_image, libc_so, qemu,
};

/// The probe's image: the services of the POSIX probes, the driver, the compositor and the
/// launcher of the dynamic program.
pub const PROGRAMS: [ImageProgram; 11] = [
    ("init", "init", INIT_STACK_SIZE, &["table-window-so"]),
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
    ("virtio-gpu", "virtio-gpu", gpu_probe::GPU_STACK_SIZE, &[]),
    (
        "compositor",
        "compositor",
        crate::comp_probe::COMP_STACK_SIZE,
        &[],
    ),
    ("display-run", "display-run", POSIX_STACK_SIZE, &[]),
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

/// The lines of the probe, in the order it prints them.
pub const LINES: [&str; 4] = [
    "window-so: S1 a window of 200 by 100 with two buffers opens and info repeats open",
    "window-so: S2 a post frees the replaced buffer by the bit of the service",
    "window-so: S3 the screen is 640x400, XRGB8888",
    "window-so: ok",
];

const ENDED: &str = "init: display-run ended: exit code 0, not restarted";

/// Judges the lines of a run: every line of the probe once, in order, no check failed and the
/// launcher ended with the code 0.
pub fn verdict(lines: &[String]) -> Result<(), String> {
    if let Some(failed) = lines
        .iter()
        .find(|l| l.starts_with("window-so: check failed"))
    {
        return Err(failed.clone());
    }
    let mut at = 0;
    for want in LINES.iter().chain([&ENDED]) {
        let marker = qemu::at_screen(want);
        match lines[at..].iter().position(|l| *l == marker || *l == *want) {
            Some(found) => at += found + 1,
            None => return Err(format!("the line {want:?} did not come in its place")),
        }
    }
    Ok(())
}

/// `cargo xtask window-so breaks`: libc.so built with the break `STAFETO_BREAK_WINDOW_SO` (the
/// builder leaves the names of the window library out of its exports) does not link the program
/// (an old image would not load it), so S1 never runs and the run fails; then libc.so is built again as it was.
pub fn breaks() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let broken = std::process::Command::new(&exe)
        .arg("window-so")
        .env("STAFETO_BREAK_WINDOW_SO", "1")
        .output()
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&broken.stderr).into_owned()
        + &String::from_utf8_lossy(&broken.stdout);
    let restored = std::process::Command::new(&exe)
        .arg("libc-so")
        .status()
        .map_err(|e| e.to_string())?;
    if !restored.success() {
        return Err("window-so breaks: libc.so was not built again".to_owned());
    }
    // The link of the probe against the library fails on the first name of S1; an image that has
    // the program anyway would not load it, and the line S1 would not come.
    let caught = text.contains("undefined symbol: stafeto_window_open");
    if broken.status.success() || !(caught || !text.contains(LINES[0])) {
        return Err(format!(
            "window-so breaks: the break did not stop the program of S1: {text}"
        ));
    }
    println!(
        "window-so breaks: break-window-so-static-only (libc.so without the names of the window library) is caught by S1: {}",
        if caught {
            "the link of the program names stafeto_window_open"
        } else {
            "the line S1 did not come"
        }
    );
    Ok(())
}

/// `cargo xtask window-so`.
pub fn probe(machine: &qemu::Machine) -> Result<(), String> {
    libc_so()?;
    let kernel = build(Variant::KeepPieces)?;
    let image = build_boot_image("boot-window-so.img", &PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(["-display", "none", "-serial", "stdio"]);
    cmd.args(qemu::gpu_args());
    let mut run = Run::start(cmd, Input::Null)?;
    let ended = run.expect_line(
        ENDED,
        |l| l.starts_with("init: display-run ended: "),
        Duration::from_secs(120),
    );
    let outcome = run.stop();
    ended?;
    verdict(&outcome.lines).map_err(|e| format!("window-so on {}: {e}", machine.name))?;
    println!(
        "window-so on {}: the window library on libc.so: the screen description, a window, a post and the bit that frees the replaced buffer",
        machine.name
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> Vec<String> {
        let mut lines: Vec<String> = LINES.iter().map(|l| (*l).to_owned()).collect();
        lines.push(ENDED.to_owned());
        lines
    }

    #[test]
    fn a_run_with_every_line_passes() {
        assert_eq!(verdict(&good()), Ok(()));
    }

    /// The body of the function `name` in `text`: from its signature to the next function that
    /// starts a line.
    fn body<'a>(text: &'a str, name: &str) -> &'a str {
        let at = text
            .find(&format!("fn {name}("))
            .unwrap_or_else(|| panic!("no fn {name}"));
        let rest = &text[at..];
        let end = rest[1..]
            .find("\nfn ")
            .into_iter()
            .chain(rest[1..].find("\npub fn "))
            .chain(rest[1..].find("\npub(crate) fn "))
            .min()
            .map_or(rest.len(), |e| e + 1);
        &rest[..end]
    }

    /// The descriptor of the windows makes no call of the kernel under a lock of the layer: the
    /// hint is sent, the owner told and the accounts looked at with none held.
    #[test]
    fn the_wait_on_the_windows_makes_no_kernel_call_under_a_lock() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let window = std::fs::read_to_string(root.join("lib/posix-abi/src/window.rs")).unwrap();
        for name in [
            "prepare_hint",
            "send_hint",
            "wake_owner",
            "ready",
            "release_hint",
        ] {
            let text = body(&window, name);
            assert!(
                !text.contains(" lock()") && !text.contains("locked("),
                "{name} holds a lock"
            );
        }
        // The turn of the wait calls the claim outside the lock of the files, as the other local
        // entries are looked at: no `with_files` in the helpers of the windows.
        let wait = std::fs::read_to_string(root.join("lib/posix-abi/src/wait.rs")).unwrap();
        for name in ["windows_claim", "windows_ready", "windows_release"] {
            assert!(!body(&wait, name).contains("with_files"), "{name}");
        }
    }

    #[test]
    fn a_missing_line_or_a_failed_check_is_named() {
        let mut lines = good();
        lines.remove(1);
        assert!(verdict(&lines).unwrap_err().contains("S2"));
        let mut lines = good();
        lines.push("window-so: check failed at line 9: x (errno 1)".to_owned());
        assert!(verdict(&lines).unwrap_err().contains("check failed"));
        assert!(verdict(&[]).is_err());
    }
}
