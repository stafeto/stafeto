// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of exclusives and atomics on uncached memory (stafeto#1900; tests/uc-probe).
//!
//! `cargo xtask uc-probe [hvf]` runs it on QEMU's virt machine with a Cortex-A76, or under HVF,
//! and prints the lines of each case and of each process that ended. `cargo xtask pi5 --uc-probe
//! [--from N] [--out DIR]` writes the files of the card. The image holds init, the console and one
//! process for each case: nothing feeds the watchdog, so the board is back in its own system by
//! itself. After a case that stopped the machine, `--from N` builds the image that starts at the
//! case N.

use super::*;

/// The number of cases of tests/uc-probe, and of its records in init's table.
const CASES: usize = 9;

/// QEMU's virt machine with the board's core, which has the atomics of FEAT_LSE.
const A76: qemu::Machine = qemu::Machine {
    cpu: "cortex-a76",
    ..qemu::VIRT
};

const IMAGE_PI5: &str = "boot-pi5-uc-probe.img";
const IMAGE_QEMU: &str = "boot-pi5-uc-probe-qemu.img";

/// The programs of an image: init with the features `init`, the console and the probe.
fn with(init: &'static [&'static str]) -> Vec<ImageProgram> {
    let mut list: Vec<ImageProgram> = programs()
        .iter()
        .filter(|p| p.0 == "init" || p.1 == "uart")
        .copied()
        .collect();
    list[0] = ("init", "init", INIT_STACK_SIZE, init);
    list.push(("uc-probe", "uc-probe", SVC_STACK_SIZE, &[]));
    list
}

fn board_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| with(&["table-pi5", "pi5-uc-probe"]))
}

fn qemu_list() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| with(&["table-pi5", "pi5-qemu", "pi5-uc-probe"]))
}

/// The probe reads `STAFETO_UC_FROM` when it is built.
fn start_at(from: usize) {
    // SAFETY: no other thread of this process reads the environment; xtask is one thread here.
    unsafe { std::env::set_var("STAFETO_UC_FROM", from.to_string()) };
}

/// `cargo xtask uc-probe [hvf]`.
pub fn run(args: &[String]) -> Result<(), String> {
    let machine = match args {
        [] => A76,
        [word] if word == "hvf" => qemu::HVF_V2,
        _ => return Err("uc-probe: usage: cargo xtask uc-probe [hvf]".into()),
    };
    start_at(0);
    let kernel = probe_kernel(qemu_list())?;
    let image = build_boot_image(IMAGE_QEMU, qemu_list(), BOOT_PROFILE)?;
    let mut cmd = qemu::command(&machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let mut driven = Ok(());
    for case in 0..CASES {
        let ended = format!("init: uc{case} ended: ");
        driven = run
            .expect_line(&ended, |l| l.starts_with(&ended), BOOT_TIMEOUT)
            .map(drop);
        if driven.is_err() {
            break;
        }
    }
    let outcome = run.stop();
    println!("uc-probe on {}, {}:", machine.name, machine.cpu);
    for line in &outcome.lines {
        if line.starts_with("uc ") || line.starts_with("init: uc") || line.contains("fault") {
            println!("  {line}");
        }
    }
    driven
}

/// `cargo xtask pi5 --uc-probe [--from N] [--out DIR]`.
pub(super) fn board(args: &[String]) -> Result<(), String> {
    const USAGE: &str = "pi5: usage: cargo xtask pi5 --uc-probe [--from N] [--out DIR]";
    let (mut from, mut out) = (0, None::<PathBuf>);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--uc-probe" => {}
            "--from" => {
                from = args
                    .next()
                    .and_then(|n| n.parse().ok())
                    .filter(|n| *n < CASES)
                    .ok_or(USAGE)?;
            }
            "--out" => out = Some(PathBuf::from(args.next().ok_or(USAGE)?)),
            _ => return Err(USAGE.into()),
        }
    }
    let out = out.unwrap_or_else(|| target_dir().join("pi5-uc-probe"));
    start_at(from);
    let kernel = build(Variant::Pi5)?;
    let initrd = build_boot_image(IMAGE_PI5, board_programs(), BOOT_PROFILE)?;
    std::fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    for (from, to) in [(&kernel.image, KERNEL_NAME), (&initrd, INITRD_NAME)] {
        std::fs::copy(from, out.join(to))
            .map_err(|e| format!("{} -> {}: {e}", from.display(), out.join(to).display()))?;
    }
    for (name, bytes) in [
        (CMDLINE_NAME, CMDLINE.to_owned()),
        ("tryboot.txt", tryboot_txt(WATCHDOG_MAX, false, false)),
    ] {
        std::fs::write(out.join(name), bytes)
            .map_err(|e| format!("{}: {e}", out.join(name).display()))?;
    }
    println!("pi5: files in {}", out.display());
    Ok(())
}
