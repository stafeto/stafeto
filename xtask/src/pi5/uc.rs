// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of exclusives, atomics and cache maintenance at EL0, on uncached and on ordinary
//! memory (stafeto#1900; tests/uc-probe).
//!
//! `cargo xtask uc-probe [hvf]` runs it on QEMU's virt machine with a Cortex-A76, or under HVF,
//! and prints the lines of each case and of each process that ended; `cached` runs the cases on a
//! cacheable object and `time` the measure of the cache maintenance. `cargo xtask pi5 --uc-probe
//! [--from N] [--out DIR]` writes the files of the card. The image holds init, the console and one
//! process for each case: nothing feeds the watchdog, so the board is back in its own system by
//! itself. After a case that stopped the machine, `--from N` builds the image that starts at the
//! case N.

use super::*;

/// Which image of the probe: the cases on uncached memory, the cases on cacheable memory, or the
/// times of the cache maintenance.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Uncached,
    Cached,
    Times,
}

impl Part {
    /// The word of the command line that names the part.
    fn of(word: &str) -> Option<Part> {
        match word {
            "cached" => Some(Part::Cached),
            "time" => Some(Part::Times),
            _ => None,
        }
    }

    /// The names of the records of the part in init's table.
    fn records(self) -> Vec<String> {
        let cases = match self {
            Part::Uncached => 9,
            Part::Cached => 10,
            Part::Times => return vec!["uc-time".into()],
        };
        (0..cases).map(|n| format!("uc{n}")).collect()
    }

    fn images(self) -> (&'static str, &'static str) {
        match self {
            Part::Uncached => ("boot-pi5-uc-probe.img", "boot-pi5-uc-probe-qemu.img"),
            Part::Cached => ("boot-pi5-uc-cached.img", "boot-pi5-uc-cached-qemu.img"),
            Part::Times => ("boot-pi5-uc-time.img", "boot-pi5-uc-time-qemu.img"),
        }
    }

    /// The programs of the image for the board, or for QEMU's virt machine.
    fn programs(self, qemu: bool) -> &'static [ImageProgram] {
        static LISTS: [std::sync::OnceLock<Vec<ImageProgram>>; 6] =
            [const { std::sync::OnceLock::new() }; 6];
        let init: &'static [&'static str] = match (self, qemu) {
            (Part::Uncached, false) => &["table-pi5", "pi5-uc-probe"],
            (Part::Uncached, true) => &["table-pi5", "pi5-qemu", "pi5-uc-probe"],
            (Part::Cached, false) => &["table-pi5", "pi5-uc-cached"],
            (Part::Cached, true) => &["table-pi5", "pi5-qemu", "pi5-uc-cached"],
            (Part::Times, false) => &["table-pi5", "pi5-uc-time"],
            (Part::Times, true) => &["table-pi5", "pi5-qemu", "pi5-uc-time"],
        };
        LISTS[self as usize * 2 + usize::from(qemu)].get_or_init(|| with(init))
    }
}

/// The images of `pi5 --uc-probe`, which go to the board.
#[cfg(test)]
pub(super) fn board_images() -> [(&'static str, &'static [ImageProgram]); 3] {
    [Part::Uncached, Part::Cached, Part::Times].map(|part| (part.images().0, part.programs(false)))
}

/// QEMU's virt machine with the board's core, which has the atomics of FEAT_LSE.
const A76: qemu::Machine = qemu::Machine {
    cpu: "cortex-a76",
    ..qemu::VIRT
};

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

/// The probe reads `STAFETO_UC_FROM` and `STAFETO_UC_LOAD` when it is built.
fn build_with(from: usize, load: Option<&str>) {
    // SAFETY: no other thread of this process reads the environment; xtask is one thread here.
    unsafe {
        std::env::set_var("STAFETO_UC_FROM", from.to_string());
        match load {
            Some(load) => std::env::set_var("STAFETO_UC_LOAD", load),
            None => std::env::remove_var("STAFETO_UC_LOAD"),
        }
    }
}

/// The words `--load` and `uc-probe time` take (`STAFETO_UC_LOAD`, tests/uc-probe/src/times.rs).
const LOADS: [&str; 5] = ["idle", "busy", "portion", "ranges", "smp"];

/// What the program reads for the word of `--load`, and the kernel of the board that the word
/// asks for: `portion` and `smp` take the kernel that times its portions.
fn load_of(word: Option<&str>) -> (Option<&str>, Variant) {
    match word {
        Some("portion" | "smp") => (word, Variant::Pi5UcTime),
        _ => (word, Variant::Pi5),
    }
}

/// `cargo xtask uc-probe [hvf] [cached | time [idle | busy | portion | ranges | smp]]`, on four CPUs.
pub fn run(args: &[String]) -> Result<(), String> {
    const USAGE: &str = "uc-probe: usage: cargo xtask uc-probe [hvf] [cached | time [idle|busy|portion|ranges|smp]]";
    let (mut machine, mut part, mut load) = (A76, Part::Uncached, None);
    for word in args {
        match word.as_str() {
            "hvf" => machine = qemu::HVF_V2,
            word if LOADS.contains(&word) => load = Some(word),
            word => part = Part::of(word).ok_or(USAGE)?,
        }
    }
    let (load, variant) = load_of(load);
    build_with(0, load);
    let programs = part.programs(true);
    let kernel = match variant {
        Variant::Pi5 => probe_kernel(programs)?,
        timed => build(timed)?,
    };
    let image = build_boot_image(part.images().1, programs, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(["-smp", "4"]);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let mut driven = Ok(());
    for name in part.records() {
        let ended = format!("init: {name} ended: ");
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

/// `cargo xtask pi5 --uc-probe [cached | time] [--from N] [--load idle | busy | portion | ranges | smp] [--out DIR]`.
pub(super) fn board(args: &[String]) -> Result<(), String> {
    const USAGE: &str = "pi5: usage: cargo xtask pi5 --uc-probe [cached | time] [--from N] [--load idle|busy|portion|ranges|smp] [--out DIR]";
    let (mut from, mut out, mut load) = (0, None::<PathBuf>, None::<&str>);
    let mut part = Part::Uncached;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--uc-probe" => {}
            "--from" => from = args.next().and_then(|n| n.parse().ok()).ok_or(USAGE)?,
            "--load" => {
                load = Some(
                    args.next()
                        .map(String::as_str)
                        .filter(|l| LOADS.contains(l))
                        .ok_or(USAGE)?,
                );
            }
            "--out" => out = Some(PathBuf::from(args.next().ok_or(USAGE)?)),
            word => part = Part::of(word).ok_or(USAGE)?,
        }
    }
    let out = out.unwrap_or_else(|| target_dir().join("pi5-uc-probe"));
    let (load, variant) = load_of(load);
    build_with(from, load);
    let kernel = build(variant)?;
    let initrd = build_boot_image(part.images().0, part.programs(false), BOOT_PROFILE)?;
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
