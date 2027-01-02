// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of the V3D of the board (stafeto#1902, step 2; tests/v3d-probe).
//!
//! `cargo xtask pi5 --v3d-probe [--limit SECONDS] [--out DIR]` writes the files of the card. The
//! image is the shell image with the probe, on CPU 2, beside the power service, and like every
//! image of the board it arms the kernel's watchdog. A read that never ends and takes CPU 2 alone is named by that watchdog,
//! which resets the board (stafeto#1905). One that blocks the other CPUs or the registers of the
//! power manager stops the feeds, and the firmware's watchdog fires within 15 s, perhaps with no
//! line of the kernel. The time limit is the last resort. Nothing of the image writes to the
//! card.
//!
//! `cargo xtask v3d-probe` runs the same program on QEMU's virt machine, which has no V3D: the
//! four windows lie over the second flash bank, backed by a file with the registers of a model
//! of the board. The rows: the V3D on, in reset, with its SMS block powered off, and with a hub that
//! does not name itself. `v3d-probe breaks` builds the program that ignores the gates and
//! checks that the row of the V3D in reset catches it.

use super::*;
use v3d_probe::{Gate, Page, READS, REGISTERS, Reg};

const IMAGE: &str = "boot-pi5-v3d-probe.img";
const QEMU_IMAGE: &str = "boot-pi5-v3d-probe-qemu.img";
const BREAK_IMAGE: &str = "boot-pi5-v3d-probe-break.img";
/// All images have the files of the board's shell (`rootfs`).
pub const IMAGES: [&str; 3] = [IMAGE, QEMU_IMAGE, BREAK_IMAGE];
/// The limit of the board's run, and of the runs on QEMU.
const LIMIT: u32 = 120;
const QEMU_LIMIT: u32 = 20;

/// The programs of an image: init's table with the record of the probe, and the probe with the
/// features `probe`.
fn with(qemu: bool, probe: &'static [&'static str]) -> Vec<ImageProgram> {
    let mut list = if qemu { qemu_programs() } else { programs() }.to_vec();
    let init: &'static [&'static str] = if qemu {
        &["table-pi5", "pi5-qemu", "pi5-v3d-probe"]
    } else {
        &["table-pi5", "pi5-v3d-probe"]
    };
    list[0] = ("init", "init", INIT_STACK_SIZE, init);
    list.push(("v3d-probe", "v3d-probe", SVC_STACK_SIZE, probe));
    list
}

macro_rules! image {
    ($name:ident, $qemu:expr, $probe:expr) => {
        fn $name() -> &'static [ImageProgram] {
            static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
            LIST.get_or_init(|| with($qemu, $probe))
        }
    };
}

image!(board_probe, false, &[]);
image!(qemu_probe, true, &[]);
image!(qemu_break, true, &["break-read-when-off"]);

/// The images of `pi5 --v3d-probe` that go to the board.
#[cfg(test)]
pub(super) fn board_images() -> [(&'static str, &'static [ImageProgram]); 1] {
    [(IMAGE, board_probe())]
}

fn prepare(limit: u32) -> Result<(), String> {
    LIMIT_FILE
        .set(limit_bytes(limit))
        .map_err(|_| "v3d-probe: the limit is set twice")?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()
}

/// The limit and the directory of `pi5 --v3d-probe`.
fn arguments(args: &[String]) -> Result<(u32, Option<PathBuf>), String> {
    const USAGE: &str = "pi5: usage: cargo xtask pi5 --v3d-probe [--limit SECONDS] [--out DIR]";
    let (mut limit, mut out) = (LIMIT, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--v3d-probe" => {}
            // A run with no limit would leave the board to its power button.
            "--limit" => {
                limit = args
                    .next()
                    .and_then(|n| n.parse().ok())
                    .filter(|&n| n > 0)
                    .ok_or(USAGE)?;
            }
            "--out" => out = Some(PathBuf::from(args.next().ok_or(USAGE)?)),
            _ => return Err(USAGE.into()),
        }
    }
    Ok((limit, out))
}

/// `cargo xtask pi5 --v3d-probe [--limit SECONDS] [--out DIR]`.
pub(super) fn board(args: &[String]) -> Result<(), String> {
    let (limit, out) = arguments(args)?;
    let out = out.unwrap_or_else(|| target_dir().join("pi5-v3d-probe"));
    prepare(limit)?;
    let kernel = build(Variant::Pi5)?;
    let initrd = build_boot_image(IMAGE, board_probe(), BOOT_PROFILE)?;
    // Without it a read that never ends would have no watchdog of the kernel to name it.
    crate::armed::require(&initrd)?;
    write_boot_files(&out, &kernel.image, &initrd, &[])?;
    println!("pi5: files in {}", out.display());
    println!(
        "pi5: copy {KERNEL_NAME}, {INITRD_NAME}, {CMDLINE_NAME} and tryboot.txt to the first partition of the card, then `reboot \"0 tryboot\"`"
    );
    Ok(())
}

/// A V3D of the model on QEMU: which gate it closes, and what the run then has to say.
struct Row {
    name: &'static str,
    closed: Option<Gate>,
    reads: usize,
}

const ROWS: [Row; 4] = [
    Row {
        name: "on",
        closed: None,
        reads: READS,
    },
    Row {
        name: "off",
        closed: Some(Gate::Reset),
        reads: 1,
    },
    Row {
        name: "sms-off",
        closed: Some(Gate::Sms),
        reads: 3,
    },
    Row {
        name: "absent",
        closed: Some(Gate::Hub),
        reads: 5,
    },
];

/// Where register `r` lies in the file behind the flash bank: the pages in the order of the
/// windows of the QEMU table.
fn file_offset(r: &Reg) -> usize {
    let page = match r.page {
        Page::Pm => 0,
        Page::Sms => 0x1000,
        Page::Hub => 0x2000,
        Page::Core => 0x4000,
    };
    page + r.offset
}

/// The registers of the model of `row`: every register holds what the board has to read (or a
/// mark where it may read anything), and the register of a closed gate holds the value that
/// closes it. The blocks behind a closed gate hold their values too, so that a read of them
/// would not fault and shows only in the lines.
fn registers(row: &Row) -> Vec<(usize, u32)> {
    REGISTERS
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let value = match r.gate {
                Some(g) if Some(g) == row.closed => match g {
                    Gate::Reset | Gate::Hub => 0,
                    Gate::Sms => v3d_probe::SMS_POWERED_OFF,
                },
                _ if r.expect.mask == 0 => 0x5a00_0000 | i as u32,
                _ => r.expect.value,
            };
            (file_offset(r), value)
        })
        .collect()
}

/// One run of `row` with `image`: the lines of the probe and the verdict.
fn row_run(row: &Row, programs: &'static [ImageProgram], image: &str) -> Result<(), String> {
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(
        Box::leak(image.to_owned().into_boxed_str()),
        programs,
        BOOT_PROFILE,
    )?;
    let path = target_dir().join(format!("pi5-v3d/{}.img", row.name));
    std::fs::create_dir_all(target_dir().join("pi5-v3d")).map_err(|e| e.to_string())?;
    let mut bank = vec![0u8; 0x5000];
    for (at, value) in registers(row) {
        bank[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    std::fs::write(&path, &bank).map_err(|e| format!("{}: {e}", path.display()))?;
    std::fs::File::options()
        .write(true)
        .open(&path)
        .and_then(|f| f.set_len(64 << 20))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args([
        "-smp",
        "4",
        "-drive",
        &format!("if=pflash,format=raw,unit=1,file={}", path.display()),
    ]);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let driven = (|| {
        run.expect("v3d: windows mapped read-only", BOOT_TIMEOUT)?;
        run.expect("v3d: snapshot: ", DIALOG_STEP)?;
        run.expect("init: v3d-probe ended: exit code 0", DIALOG_STEP)
    })();
    let outcome = run.stop();
    let lines: Vec<&String> = outcome
        .lines
        .iter()
        .filter(|l| l.starts_with("v3d"))
        .collect();
    for line in &lines {
        println!("  {line}");
    }
    driven.map_err(|e| format!("v3d-probe {}: {e}", row.name))?;
    check(row, &lines)
}

/// The lines of a run of `row` say what the model holds, and no register behind a closed gate
/// was read.
fn check(row: &Row, lines: &[&String]) -> Result<(), String> {
    let name = row.name;
    let reading = lines.iter().filter(|l| l.contains(" reading ")).count();
    if reading != row.reads {
        return Err(format!(
            "v3d-probe {name}: read a block that is off: {reading} registers read, {} to read",
            row.reads
        ));
    }
    let differ = usize::from(row.closed.is_some());
    let want = format!(
        "v3d: snapshot: {} registers read, {differ} other than expected",
        row.reads
    );
    if !lines.iter().any(|l| **l == want) {
        return Err(format!("v3d-probe {name}: no line {want:?}"));
    }
    if row.closed.is_some() && !lines.iter().any(|l| l.starts_with("v3d: V3D ")) {
        return Err(format!("v3d-probe {name}: no line says why the run ended"));
    }
    Ok(())
}

/// `cargo xtask v3d-probe [breaks]`.
pub fn run(args: &[String]) -> Result<(), String> {
    let breaks = match args {
        [] => false,
        [b] if b == "breaks" => true,
        _ => return Err("v3d-probe: usage: cargo xtask v3d-probe [breaks]".into()),
    };
    prepare(QEMU_LIMIT)?;
    if breaks {
        return match row_run(&ROWS[1], qemu_break(), BREAK_IMAGE) {
            Err(e) if e.contains("read a block that is off") => {
                println!("v3d-probe breaks: break-read-when-off is caught ({e})");
                Ok(())
            }
            Err(e) => Err(format!("v3d-probe breaks: failed another way: {e}")),
            Ok(()) => Err("v3d-probe breaks: break-read-when-off passed the check".into()),
        };
    }
    for row in &ROWS {
        row_run(row, qemu_probe(), QEMU_IMAGE)?;
        println!("v3d-probe: row {}: pass", row.name);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn the_run_of_the_board_has_a_limit() {
        assert_eq!(arguments(&words("--v3d-probe")), Ok((120, None)));
        for refused in [
            "--v3d-probe --limit 0",
            "--v3d-probe --rp1",
            "--v3d-probe --out",
        ] {
            assert!(arguments(&words(refused)).is_err(), "{refused}");
        }
    }

    #[test]
    fn the_image_holds_the_probe_and_the_power_service_and_no_driver_of_the_card() {
        for list in [board_probe(), qemu_probe()] {
            assert_eq!(list.iter().filter(|p| p.1 == "v3d-probe").count(), 1);
            assert_eq!(list.iter().filter(|p| p.1 == "wdog").count(), 1);
            assert!(list[0].3.contains(&"pi5-v3d-probe"));
            assert!(list.iter().all(|p| p.1 != "sd-blk" && p.1 != "usb-input"));
        }
    }

    #[test]
    fn a_closed_gate_ends_the_run_of_its_row_after_its_register() {
        for row in &ROWS {
            let closing = REGISTERS.iter().position(|r| r.gate == row.closed);
            if let Some(at) = row.closed.and(closing) {
                assert_eq!(row.reads, at + 1, "{}", row.name);
            }
        }
    }
}
