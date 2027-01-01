// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The system through the EFI loader (stafeto-design tasks/2026-11-12-aws-efi-loader.md, section 7): the disk of
//! `efi_disk`, QEMU's edk2 firmware, the machines `EFI` and `EFI_EL2`, and
//! the checks that the system reaches the shell by this route and that the
//! kernel's boot report is the one of the same machine started with
//! `-kernel`.

use crate::qemu::{self, Machine};
use crate::{Artifacts, Variant, build, copy_whole, efi_disk, probe_kernel};
use std::path::{Path, PathBuf};

mod nbd;
use std::process::Command;
use std::time::{Duration, Instant};

/// The GICv3 machine with an ITS and ACPI tables, the kernel entered at EL1.
/// With `acpi=on` QEMU still builds a device tree for `-kernel`, which is
/// what the reference run takes (the note, section 7).
pub const EFI: Machine = Machine {
    name: "EFI",
    machine: "virt,gic-version=3,its=on,acpi=on,highmem-ecam=off",
    cpu: "cortex-a72",
    memory: "512M",
    accel: "tcg",
};

/// `EFI` with the kernel entered at EL2 (PSCI through SMC).
pub const EFI_EL2: Machine = Machine {
    name: "EFI_EL2",
    machine: "virt,gic-version=3,its=on,acpi=on,highmem-ecam=off,virtualization=on",
    cpu: "cortex-a72",
    memory: "512M",
    accel: "tcg",
};

/// `EFI` with 2 GiB: RAM spans two GiBs, which the break `break-dtb-gib`
/// needs to put the tree across a GiB boundary.
pub const EFI_2G: Machine = Machine {
    name: "EFI_2G",
    machine: "virt,gic-version=3,its=on,acpi=on,highmem-ecam=off",
    cpu: "cortex-a72",
    memory: "2G",
    accel: "tcg",
};

/// Where the loader puts the kernel on these machines: the first 2 MiB
/// boundary of free memory (the loader prints it).
const LOADER_KERNEL_PA: u64 = 0x4000_0000;

pub const MACHINES: [&Machine; 2] = [&EFI, &EFI_EL2];

/// The firmware's two files, as QEMU installs them under `share/qemu` next to
/// the binary: the code and the template of the variables (edk2's
/// descriptor `60-edk2-aarch64.json`).
pub struct Firmware {
    pub code: PathBuf,
    pub vars: PathBuf,
}

const CODE_FILE: &str = "edk2-aarch64-code.fd";
const VARS_FILE: &str = "edk2-arm-vars.fd";

pub fn firmware() -> Result<Firmware, String> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let qemu = std::env::split_paths(&path)
        .map(|d| d.join("qemu-system-aarch64"))
        .find(|p| p.is_file())
        .ok_or("no qemu-system-aarch64 on PATH")?;
    let qemu = qemu
        .canonicalize()
        .map_err(|e| format!("{}: {e}", qemu.display()))?;
    let share = qemu
        .parent()
        .and_then(Path::parent)
        .map(|p| p.join("share/qemu"))
        .ok_or("QEMU's binary has no prefix")?;
    let find = |name: &str| {
        let p = share.join(name);
        p.is_file().then_some(p.clone()).ok_or(format!(
            "{} is missing: this QEMU ships no edk2 firmware (a build from source installs it \
             next to the binary when bzip2 is present; the ci cache key of QEMU is raised then)",
            p.display()
        ))
    };
    Ok(Firmware {
        code: find(CODE_FILE)?,
        vars: find(VARS_FILE)?,
    })
}

/// The loader built for the UEFI target with `features`, copied to a name of
/// its own under target/. Jobs of one ci run build it at the same time: the build and its copy are
/// one step for them, since builds with other features write the same file.
pub fn build_loader(features: &[&str]) -> Result<PathBuf, String> {
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _tree = crate::tree_lock::hold()?;
    let _guard = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut cmd = crate::cargo();
    cmd.args([
        "build",
        "--package",
        "efi-loader",
        "--release",
        "--target",
        "aarch64-unknown-uefi",
    ]);
    if !features.is_empty() {
        cmd.args(["--features", &features.join(",")]);
    }
    crate::run_cmd(&mut cmd)?;
    let built = crate::target_dir().join("aarch64-unknown-uefi/release/efi-loader.efi");
    let tag = if features.is_empty() {
        "plain".to_string()
    } else {
        features.join("+")
    };
    let copy = crate::target_dir().join(format!("efi-loader-{tag}.efi"));
    copy_whole(&built, &copy)?;
    // The caller reads a copy of this run: the name above is also another run's.
    crate::private_image(&format!("efi-loader-{tag}.efi"), &copy)
}

/// The disk with the loader as the removable-media default, the kernel and
/// the boot image of `a`.
pub fn make_disk(loader: &Path, a: &Artifacts, out: &Path) -> Result<(), String> {
    make_disk_with(loader, a, out, Layout::Plain)
}

/// What a row does to the disk of `make_disk`.
#[derive(Clone, Copy, PartialEq)]
enum Layout {
    Plain,
    /// One byte of the file is changed after the digests were taken: the last one.
    Changed(&'static str),
    /// No boot.img on the disk.
    Missing,
    /// The disk of the row of a stalled read (`nbd`): boot.img is 4 MiB long and starts 2 MiB
    /// after Image.
    Stalled,
}

/// The list of `\stafeto\sha256`: the lines `sha256sum` writes in that directory.
fn digest_list(kernel: &[u8], image: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    [("Image", kernel), ("boot.img", image)]
        .iter()
        .map(|(name, bytes)| {
            let hex: String = Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            format!("{hex}  {name}\n")
        })
        .collect::<String>()
        .into_bytes()
}

fn make_disk_with(loader: &Path, a: &Artifacts, out: &Path, layout: Layout) -> Result<(), String> {
    if crate::armed::arms(&a.boot_image) {
        crate::armed::record(out);
    } else {
        crate::armed::reboots(out);
    }
    let read = |p: &Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
    let (loader, mut kernel, mut image) = (read(loader)?, read(&a.image)?, read(&a.boot_image)?);
    // The file between Image and boot.img, on the stalled disk alone.
    let mut gap = None;
    if layout == Layout::Stalled {
        if image.len() > nbd::IMAGE_BYTES {
            return Err("boot.img is longer than that of the stalled disk".into());
        }
        image.resize(nbd::IMAGE_BYTES, 0x5a);
        let filled = kernel.len().next_multiple_of(4096);
        let length = nbd::DISTANCE
            .checked_sub(filled)
            .ok_or("Image is longer than the distance of the stalled disk")?;
        gap = Some(vec![0x33; length]);
    }
    let list = digest_list(&kernel, &image);
    if let Layout::Changed(file) = layout {
        let bytes = if file == "Image" {
            &mut kernel
        } else {
            &mut image
        };
        *bytes.last_mut().ok_or("an empty file")? ^= 1;
    }
    let mut files = vec![
        efi_disk::EspFile {
            path: "EFI/BOOT/BOOTAA64.EFI",
            bytes: &loader,
        },
        efi_disk::EspFile {
            path: "stafeto/Image",
            bytes: &kernel,
        },
        efi_disk::EspFile {
            path: "stafeto/boot.img",
            bytes: &image,
        },
        efi_disk::EspFile {
            path: "stafeto/sha256",
            bytes: &list,
        },
    ];
    if layout == Layout::Missing {
        files.retain(|f| f.path != "stafeto/boot.img");
    }
    if let Some(gap) = &gap {
        // Before boot.img on the disk.
        files.insert(
            2,
            efi_disk::EspFile {
                path: "stafeto/gap",
                bytes: gap,
            },
        );
    }
    efi_disk::build(out, &files)
}

/// QEMU on `disk` under edk2: the firmware's code read-only, a fresh copy of
/// the template for the variables, the disk on an NVMe controller (the
/// nearest thing to EBS, which leaves the virtio-blk of the store alone),
/// `snapshot=on` unless the run writes to it (the dump of the tables).
pub fn command(
    m: &Machine,
    fw: &Firmware,
    disk: &Path,
    snapshot: bool,
    name: &str,
) -> Result<Command, String> {
    command_with_entropy(m, fw, disk, snapshot, name, true)
}

/// The file of the firmware's variables of the run `name` on `disk`: beside the disk, under the
/// lock a row holds on it (`row_lock`).
pub fn vars_of(disk: &Path, name: &str) -> PathBuf {
    let stem = disk.file_stem().unwrap_or_default().to_string_lossy();
    disk.with_file_name(format!("{stem}.{name}.vars.fd"))
}

/// `command`, with or without the virtio-rng device (`entropy`): without it the firmware has no
/// `EFI_RNG_PROTOCOL` on QEMU.
pub fn command_with_entropy(
    m: &Machine,
    fw: &Firmware,
    disk: &Path,
    snapshot: bool,
    name: &str,
    entropy: bool,
) -> Result<Command, String> {
    let source = disk.display().to_string();
    command_from(m, fw, disk, &source, snapshot, name, entropy)
}

/// `command_with_entropy` with the bytes of the drive at `source`, a path or a URL of QEMU;
/// `disk` names the files of the run.
fn command_from(
    m: &Machine,
    fw: &Firmware,
    disk: &Path,
    source: &str,
    snapshot: bool,
    name: &str,
    entropy: bool,
) -> Result<Command, String> {
    let vars = vars_of(disk, name);
    std::fs::copy(&fw.vars, &vars).map_err(|e| format!("{}: {e}", vars.display()))?;
    let mut c = Command::new("qemu-system-aarch64");
    crate::armed::keep_off(&mut c, disk);
    c.args([
        "-machine", m.machine, "-accel", m.accel, "-cpu", m.cpu, "-m", m.memory, "-smp", "2",
    ]);
    if entropy {
        c.args(qemu::ENTROPY);
    }
    c.args(qemu::NO_NIC);
    c.arg("-drive").arg(format!(
        "if=pflash,format=raw,unit=0,readonly=on,file={}",
        fw.code.display()
    ));
    c.arg("-drive").arg(format!(
        "if=pflash,format=raw,unit=1,file={}",
        vars.display()
    ));
    c.arg("-drive").arg(format!(
        "file={source},if=none,format=raw,id=esp{}",
        if snapshot { ",snapshot=on" } else { "" }
    ));
    c.args(["-device", "nvme,drive=esp,serial=stafeto-esp,bootindex=0"]);
    c.args(qemu::HEADLESS);
    Ok(c)
}

/// The lines of the boot report the two routes must give alike (the note,
/// section 7): the interrupt controller, the ITS, the CPUs, PSCI, the
/// timer's frequency. The memory and the boot image lines differ with the
/// places the loader and QEMU chose.
fn alike(line: &str) -> bool {
    // The lines of the ITS with a table address or a tick count in them (the
    // diagnostic lines of the tables and of the self-test) differ with the
    // places and the speed of each run.
    let by_run = [
        "its tables",
        "its cbaser",
        "its baser",
        "its mapc",
        "its self-test",
    ];
    ["gic ", "its ", "cpu ", "psci ", "timer ", "sgi ", "pl011 "]
        .iter()
        .any(|p| line.starts_with(p))
        && !by_run.iter().any(|p| line.starts_with(p))
}

/// What the loader says of the boot seed and what the kernel reports of it:
/// the bytes the loader says it put in `/chosen/rng-seed` (0 for `no
/// source`) and those the kernel's line `seed       N bytes` says it found
/// in the tree. The two lines hold no byte of the seed.
pub fn seed_lengths(lines: &[String]) -> Result<(usize, usize), String> {
    let loader = lines
        .iter()
        .find_map(|l| {
            let rest = l
                .split("efi-loader: boot seed ")
                .nth(1)
                .map(|r| r.split(' ').next().unwrap_or(""));
            match rest {
                Some(n) => Some(n.parse::<usize>().map_err(|_| format!("a seed line {l:?}"))),
                None => l
                    .contains("efi-loader: no source of random bytes")
                    .then_some(Ok(0)),
            }
        })
        .ok_or("the loader said nothing of the boot seed")??;
    let kernel = lines
        .iter()
        .find_map(|l| {
            l.strip_prefix("seed       ")
                .and_then(|r| r.strip_suffix(" bytes"))
        })
        .ok_or("the kernel's report has no seed line")?
        .parse::<usize>()
        .map_err(|_| "the kernel's seed line has no number")?;
    Ok((loader, kernel))
}

fn report_lines(lines: &[String]) -> Vec<String> {
    lines.iter().filter(|l| alike(l)).cloned().collect()
}

pub struct Booted {
    pub lines: Vec<String>,
    pub to_shell: Duration,
}

/// Boots `cmd` to the shell, runs `echo hello stafeto` there, and gives the console's
/// lines and the time from the start to the shell (host clock).
fn boot(cmd: Command, what: &str, elf: &Path) -> Result<Booted, String> {
    let start = Instant::now();
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let talked = (|| {
        run.expect_line(
            crate::SHELL_CONNECTED,
            |l| l == crate::SHELL_CONNECTED,
            Duration::from_secs(120),
        )?;
        let to_shell = start.elapsed();
        run.expect(crate::PROMPT, crate::DIALOG_STEP)?;
        run.send("echo hello stafeto")?;
        run.expect_line("echo", |l| l == "hello stafeto", crate::DIALOG_STEP)?;
        Ok::<_, String>(to_shell)
    })();
    let o = run.stop();
    crate::symbolize::backtrace(&o.lines, elf);
    let to_shell = talked.map_err(|e| format!("{what}: {e}"))?;
    if let Some(p) = o.lines.iter().find(|l| l.contains("KERNEL PANIC")) {
        return Err(format!("{what}: {p}"));
    }
    Ok(Booted {
        lines: o.lines,
        to_shell,
    })
}

/// Waits until no run of another worktree measures on the host (the rule
/// of the shared Mac): at most 40 minutes.
fn wait_for_quiet_mac() -> Result<(), String> {
    for _ in 0..40 {
        let out = Command::new("sh")
            .args([
                "-c",
                "ps -ax | grep -E 'vz-run|wrk |xtask net-bench' | grep -v grep | grep -v gated.sh | grep -v 'zsh -c' | wc -l",
            ])
            .output()
            .map_err(|e| e.to_string())?;
        if String::from_utf8_lossy(&out.stdout).trim() == "0" || std::env::var_os("CI").is_some() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(60));
    }
    Err("another run keeps measuring on this Mac".into())
}

/// `cargo xtask efi [EFI|EFI_EL2]`: for each machine, the reference boot with
/// `-kernel`, then the boot through the loader and edk2 from the disk, and
/// the comparison of the boot reports.
pub fn run(names: &[String]) -> Result<(), String> {
    let its = names.iter().any(|n| n == "its-64k");
    let names: Vec<String> = names.iter().filter(|n| *n != "its-64k").cloned().collect();
    let names = &names[..];
    let fw = firmware()?;
    let machines: Vec<&Machine> = if names.is_empty() {
        MACHINES.to_vec()
    } else {
        names
            .iter()
            .map(|n| {
                MACHINES
                    .into_iter()
                    .find(|m| m.name == n)
                    .ok_or(format!("no machine {n}"))
            })
            .collect::<Result<_, _>>()?
    };
    let a = build(if its {
        Variant::ItsProbe
    } else {
        Variant::Normal
    })?;
    let loader = build_loader(&[])?;
    for m in machines {
        let disk = crate::row_lock::own(&format!("efi-disk-{}.raw", m.name))?;
        make_disk(&loader, &a, &disk)?;
        wait_for_quiet_mac()?;
        let mut reference = qemu::command(m, &a.image, Some(&a.boot_image));
        reference.args(["-smp", "2"]).args(qemu::HEADLESS);
        let want = boot(reference, &format!("{} with -kernel", m.name), &a.elf)?;
        wait_for_quiet_mac()?;
        let cmd = command(m, &fw, &disk, true, m.name)?;
        let got = boot(cmd, &format!("{} through the loader", m.name), &a.elf)?;
        let (w, g) = (report_lines(&want.lines), report_lines(&got.lines));
        if w.is_empty() || w != g {
            return Err(format!(
                "{}: the boot report differs:\n-kernel: {w:#?}\nloader:  {g:#?}",
                m.name
            ));
        }
        let (said, found) = seed_lengths(&got.lines).map_err(|e| format!("{}: {e}", m.name))?;
        if said != found {
            return Err(format!(
                "{}: the loader put {said} bytes of seed in the tree, the kernel found {found}",
                m.name
            ));
        }
        let loader_lines: Vec<&String> = got
            .lines
            .iter()
            .filter(|l| l.contains("efi-loader:"))
            .collect();
        for l in &loader_lines {
            println!("{}: {l}", m.name);
        }
        println!(
            "efi on {}: ok; boot report equal to -kernel ({} lines), {:.1} s from the firmware to the shell (-kernel {:.1} s)",
            m.name,
            w.len(),
            got.to_shell.as_secs_f64(),
            want.to_shell.as_secs_f64()
        );
    }
    Ok(())
}

/// `cargo xtask efi-vz`: the disk of the loader with the kernel and the boot
/// image of VZ on Apple Virtualization.framework (`vz-run --efi`): the
/// system comes up to the shell through VZEFIBootLoader and the loader.
pub fn vz() -> Result<(), String> {
    let (kernel, boot) = crate::vz::images()?;
    let a = Artifacts {
        boot_image: boot,
        ..kernel
    };
    let loader = build_loader(&[])?;
    let disk = crate::row_lock::own("efi-disk-vz.raw")?;
    make_disk(&loader, &a, &disk)?;
    let runner = crate::vz::runner()?;
    wait_for_quiet_mac()?;
    let mut cmd = Command::new(runner);
    cmd.args(["--efi"]).arg(&disk).args(["--cpus", "2"]);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let found = run.expect_line(
        crate::SHELL_CONNECTED,
        |l| l == crate::SHELL_CONNECTED,
        Duration::from_secs(120),
    );
    let o = run.stop();
    found.map_err(|e| format!("VZ through the loader: {e}"))?;
    if o.lines.iter().any(|l| l.contains("KERNEL PANIC")) {
        return Err("VZ through the loader: the kernel panicked".into());
    }
    println!("efi on VZ: ok; the shell connected through VZEFIBootLoader and the loader");
    Ok(())
}

/// The slack around the host's samples taken before and after the run, in
/// seconds (the firmware's clock and the host's differ by rounding).
const TIME_SKEW: u64 = 2;

/// The seconds of the loader's line `efi-loader: time N from GetTime` and of
/// the clock service's line `clock: ready (started at M from the boot
/// image)`: the loader's between `before - TIME_SKEW` and
/// `after + TIME_SKEW` (the host's samples around the run), the clock's
/// equal to the loader's.
pub fn time_lines(lines: &[String], before: u64, after: u64) -> Result<(u64, u64), String> {
    let number = |line: &String, before: &str, after: &str| -> Option<u64> {
        line.split_once(before)?.1.split(after).next()?.parse().ok()
    };
    let loader = lines
        .iter()
        .find_map(|l| number(l, "efi-loader: time ", " from GetTime"))
        .ok_or("the loader printed no line `efi-loader: time N from GetTime`")?;
    let clock = lines
        .iter()
        .find_map(|l| number(l, "clock: ready (started at ", " from the boot image)"))
        .ok_or(
            "the clock service printed no line `clock: ready (started at N from the boot image)`",
        )?;
    if loader + TIME_SKEW < before || loader > after + TIME_SKEW {
        return Err(format!(
            "the loader's time {loader} is outside the host's {before}..{after} (with {TIME_SKEW} s of slack)"
        ));
    }
    if clock != loader {
        return Err(format!(
            "the clock started at {clock} and the loader said {loader}"
        ));
    }
    Ok((loader, clock))
}

/// `cargo xtask efi-time`: an image whose table has the clock service without
/// the PL031 window (the one of `posix-abi`) boots through the loader under
/// edk2, whose GetTime reads QEMU's PL031. The loader says the time it wrote
/// into `boot-time` and the clock service starts there, on the host's time.
pub fn time() -> Result<(), String> {
    crate::relibc()?;
    let fw = firmware()?;
    let kernel = probe_kernel(&crate::POSIX_ABI_PROGRAMS)?;
    let boot_image = crate::build_boot_image(
        "boot-efi-time.img",
        &crate::POSIX_ABI_PROGRAMS,
        crate::BOOT_PROFILE,
    )?;
    let a = Artifacts {
        boot_image,
        ..kernel
    };
    let loader = build_loader(&[])?;
    let disk = crate::row_lock::own("efi-disk-time.raw")?;
    make_disk(&loader, &a, &disk)?;
    wait_for_quiet_mac()?;
    let cmd = command(&EFI, &fw, &disk, true, "time")?;
    let host_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|e| e.to_string())
    };
    let before = host_now()?;
    let output = qemu::run_until(cmd, Duration::from_secs(180), Some("clock: ready"))?;
    let after = host_now()?;
    crate::symbolize::backtrace(&output.lines, &a.elf);
    if let Some(p) = output.lines.iter().find(|l| l.contains("KERNEL PANIC")) {
        return Err(format!("efi-time: {p}"));
    }
    let (loader, clock) = time_lines(&output.lines, before, after).map_err(|e| {
        format!(
            "efi-time: {e}; last lines: {:?}",
            output.lines.iter().rev().take(12).collect::<Vec<_>>()
        )
    })?;
    println!(
        "efi-time: the loader wrote {loader} from GetTime, the clock service started at {clock}, the host said {before}..{after}: ok"
    );
    Ok(())
}

/// Where the samples of the host test of the translation live.
pub const FIXTURES: &str = "boot/firmware-tree/tests/fixtures";

/// `cargo xtask efi-fixtures [NAME]`: the loader with `dump` on `EFI` writes
/// the firmware's ACPI tables, its memory map and the GUIDs of its
/// configuration tables to the ESP and stops; the files and QEMU's own
/// tree of the same machine (`dumpdtb`) go to `FIXTURES/qemu-efi/`.
pub fn fixtures(args: &[String]) -> Result<(), String> {
    // `efi-fixtures vz DISK`: the dump a run of vz-run --efi-writable left on DISK.
    if let [kind, disk] = args {
        if kind == "vz-disk" {
            // A fresh disk with the dump loader, for `vz-run --efi-writable`.
            let a = build(Variant::Normal)?;
            return make_disk(&build_loader(&["dump"])?, &a, Path::new(disk));
        }
        if kind != "vz" {
            return Err("usage: efi-fixtures [vz DISK]".into());
        }
        let out = crate::root().join(FIXTURES).join("vz-efi");
        std::fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
        for (name, bytes) in efi_disk::read_dir(Path::new(disk), "stafeto/dump")? {
            std::fs::write(out.join(&name), bytes).map_err(|e| format!("{name}: {e}"))?;
            println!("fixture vz-efi/{name}");
        }
        return Ok(());
    }
    let fw = firmware()?;
    let a = build(Variant::Normal)?;
    let loader = build_loader(&["dump"])?;
    let disk = crate::row_lock::own("efi-disk-dump.raw")?;
    make_disk(&loader, &a, &disk)?;
    wait_for_quiet_mac()?;
    let cmd = command(&EFI, &fw, &disk, false, "dump")?;
    let o = qemu::run_until(
        cmd,
        Duration::from_secs(120),
        Some("efi-loader: dump written"),
    )?;
    if !o.stopped_on_marker {
        return Err(format!(
            "the loader wrote no dump; last lines: {:?}",
            &o.lines[o.lines.len().saturating_sub(6)..]
        ));
    }
    let out = crate::root().join(FIXTURES).join("qemu-efi");
    std::fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    for (name, bytes) in efi_disk::read_dir(&disk, "stafeto/dump")? {
        std::fs::write(out.join(&name), bytes).map_err(|e| format!("{name}: {e}"))?;
        println!("fixture {name}");
    }
    // QEMU's tree of the same machine: the arguments of the run, and the
    // machine told to write it out and exit.
    let dtb = out.join("virt.dtb");
    wait_for_quiet_mac()?;
    let status = Command::new("qemu-system-aarch64")
        .args([
            "-machine",
            &format!("{},dumpdtb={}", EFI.machine, dtb.display()),
        ])
        .args([
            "-cpu", EFI.cpu, "-m", EFI.memory, "-smp", "2", "-display", "none",
        ])
        .args(qemu::ENTROPY)
        .args(qemu::NO_NIC)
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("dumpdtb: {status}"));
    }
    // QEMU writes its whole 1 MiB buffer and says so in the header: the
    // blob ends where its strings do, and the header says that.
    let mut blob = std::fs::read(&dtb).map_err(|e| e.to_string())?;
    let be = |at: usize| u32::from_be_bytes(blob[at..at + 4].try_into().unwrap()) as usize;
    let end = (be(8) + be(36)).max(be(12) + be(32));
    blob.truncate(end);
    blob[4..8].copy_from_slice(&(end as u32).to_be_bytes());
    std::fs::write(&dtb, blob).map_err(|e| e.to_string())?;
    std::fs::write(
        out.join("machine.txt"),
        format!(
            "{} -cpu {} -m {} -smp 2\n",
            EFI.machine, EFI.cpu, EFI.memory
        ),
    )
    .map_err(|e| e.to_string())?;
    println!("fixture virt.dtb");
    Ok(())
}

/// What a deliberate break must do (stafeto-design tasks/2026-11-12-aws-efi-loader.md, section 7), the host tests
/// of `firmware-tree` and the run of the loader under QEMU.
struct Break {
    feature: &'static str,
    /// The host test of firmware-tree that must fail with the feature, and words of its failure.
    host: Option<(&'static str, &'static str)>,
    /// The loader's own run: Some(what it must show).
    run: Option<Expect>,
}

enum Expect {
    /// The loader refuses, saying a text with this fragment, and the shell
    /// never comes.
    Refused(&'static str),
    /// The kernel's boot report lacks its `pl011` line and its boot line: the
    /// tree names a 16550 where the PL011 is, and the kernel drives that.
    NoPl011,
    /// The kernel panics before it knows its port; the text is read from
    /// the log ring in RAM through the monitor (spec 3.2).
    KernelPanic(&'static str),
    /// The loader says it put a seed in the tree and the kernel finds none
    /// (its line says 0 bytes): the system comes up all the same.
    NoSeed,
}

const BREAKS: [Break; 5] = [
    Break {
        feature: "break-merge",
        host: Some((
            "efimap::tests::neighbours_join_and_the_firmware_s_pieces_are_withheld",
            "assertion `left == right` failed",
        )),
        run: Some(Expect::Refused("more regions")),
    },
    Break {
        feature: "break-spcr",
        host: Some((
            "tests::qemu_shaped_tables_give_a_tree_the_kernel_reads_as_it_reads_qemus",
            "assertion `left == right` failed",
        )),
        run: Some(Expect::NoPl011),
    },
    Break {
        feature: "break-iort-count",
        host: Some((
            "tests::qemu_shaped_tables_give_a_tree_the_kernel_reads_as_it_reads_qemus",
            "rid 0xffff",
        )),
        run: None,
    },
    Break {
        feature: "break-dtb-gib",
        host: Some((
            "tests::the_tree_check_catches_what_would_panic_the_kernel",
            "assertion failed: matches!(check(&blob, &at), Err(Error::Check(m)) if",
        )),
        run: Some(Expect::KernelPanic("crosses a GiB boundary")),
    },
    Break {
        feature: "break-no-seed",
        host: Some((
            "tests::the_seed_goes_into_the_trees_chosen_node_and_the_kernel_finds_it",
            "the kernel finds no rng-seed in the tree",
        )),
        run: Some(Expect::NoSeed),
    },
];

/// A boot of `m` from a disk with the loader built with `features`: the
/// outcome of a run that stops on the shell or after `limit`.
fn loader_run(
    m: &Machine,
    a: &Artifacts,
    features: &[&str],
    limit: Duration,
) -> Result<qemu::Outcome, String> {
    loader_run_on(m, a, features, limit, Layout::Plain)
}

/// `loader_run` on a disk of `layout`.
fn loader_run_on(
    m: &Machine,
    a: &Artifacts,
    features: &[&str],
    limit: Duration,
    layout: Layout,
) -> Result<qemu::Outcome, String> {
    let fw = firmware()?;
    let loader = build_loader(features)?;
    // A name of the breaks' own: the boot of `m` itself is another job of `ci`.
    let disk = crate::row_lock::own(&format!("efi-disk-breaks-{}.raw", m.name))?;
    make_disk_with(&loader, a, &disk, layout)?;
    wait_for_quiet_mac()?;
    let cmd = command(m, &fw, &disk, true, m.name)?;
    qemu::run_until(cmd, limit, Some(crate::SHELL_CONNECTED))
}

/// What the loader says before it reads the three files again.
const AGAIN: &str = "reading the files again";
const RIGHT: &str = "efi-loader: the files are right at the second look";

/// A changed byte in either file refuses the start with a line that names the file, after a second
/// read of the files, and the loader that ignores the digests starts with the changed byte of
/// boot.img.
fn changed_bytes(a: &Artifacts) -> Result<(), String> {
    let limit = Duration::from_secs(120);
    for file in ["Image", "boot.img"] {
        let o = loader_run_on(&EFI, a, &[], limit, Layout::Changed(file))?;
        let differs = format!(r"stafeto\{file}: its SHA-256 differs");
        let refused = format!("efi-loader: refused: {differs}");
        if o.lines.iter().any(|l| l == crate::SHELL_CONNECTED)
            || !o
                .lines
                .iter()
                .any(|l| l.contains(&differs) && l.contains(AGAIN))
            || !o.lines.iter().any(|l| l.contains(&refused))
        {
            return Err(format!(
                "a changed byte of {file}: the loader did not read again and then refuse with {refused:?}"
            ));
        }
        println!("a changed byte of {file}: the loader reads again, refuses and names the file");
    }
    let o = loader_run_on(
        &EFI,
        a,
        &["break-no-digest"],
        limit,
        Layout::Changed("boot.img"),
    )?;
    if !o.lines.iter().any(|l| l == crate::SHELL_CONNECTED) {
        return Err(
            "break-no-digest: the loader that ignores the digests did not start the system".into(),
        );
    }
    println!("break-no-digest: the system starts with a changed byte of boot.img");
    Ok(())
}

/// A page that reads wrong with no error until the drivers are connected again: the second look
/// starts the system, and it refuses without the second look or without its reconnect.
fn stale_page(a: &Artifacts) -> Result<(), String> {
    let rows: [(&[&str], bool); 3] = [
        (&["probe-stale-page"], true),
        (&["probe-stale-page", "break-no-second-look"], false),
        (&["probe-stale-page", "break-no-reconnect"], false),
    ];
    for (features, starts) in rows {
        let o = loader_run(&EFI, a, features, Duration::from_secs(120))?;
        let shell = o.lines.iter().any(|l| l == crate::SHELL_CONNECTED);
        let refused = o
            .lines
            .iter()
            .any(|l| l.contains(r"efi-loader: refused: stafeto\boot.img: its SHA-256 differs"));
        let again = o.lines.iter().any(|l| l.contains(AGAIN));
        let right = o.lines.iter().any(|l| l.contains(RIGHT));
        let looked = !features.contains(&"break-no-second-look");
        if shell != starts || refused == starts || again != looked || right != starts {
            return Err(format!(
                "{}: shell {shell}, refused {refused}, read again {again}, right {right}",
                features.join("+")
            ));
        }
        println!(
            "{}: {}",
            features.join("+"),
            if starts {
                "the second read is right and the system comes up"
            } else {
                "the loader refused, as it must"
            }
        );
    }
    Ok(())
}

/// The second look at the files begins from the sizes (stafeto#1886): a size that reads short or
/// long and a file that reads as not found are right after the drivers are connected again, and a file
/// that the disk does not have refuses after two looks.
fn second_look(a: &Artifacts) -> Result<(), String> {
    const SHORT: &str = r"stafeto\boot.img: its SHA-256 differs";
    const NOT_FOUND: &str = r"cannot open stafeto\boot.img: UEFI Error NOT_FOUND";
    const LONG: &str = r"stafeto\boot.img is shorter than its size";
    let rows: [(&[&str], &str, Layout, bool, usize); 8] = [
        (&["probe-stale-size"], SHORT, Layout::Plain, true, 1),
        (
            &["probe-stale-size", "break-size-kept"],
            SHORT,
            Layout::Plain,
            false,
            1,
        ),
        (&["probe-large-size"], LONG, Layout::Plain, true, 1),
        (
            &["probe-large-size", "break-size-kept"],
            LONG,
            Layout::Plain,
            false,
            1,
        ),
        (&["probe-missing-once"], NOT_FOUND, Layout::Plain, true, 1),
        (
            &["probe-missing-once", "break-no-second-look"],
            NOT_FOUND,
            Layout::Plain,
            false,
            0,
        ),
        (&[], NOT_FOUND, Layout::Missing, false, 1),
        (&["break-third-look"], NOT_FOUND, Layout::Missing, false, 2),
    ];
    for (features, words, layout, starts, again) in rows {
        let o = loader_run_on(&EFI, a, features, Duration::from_secs(120), layout)?;
        let shell = o.lines.iter().any(|l| l == crate::SHELL_CONNECTED);
        let booted = o.lines.iter().any(|l| crate::is_booting(l));
        let refused = o
            .lines
            .iter()
            .any(|l| l.contains("efi-loader: refused:") && l.contains(words));
        let looked = o
            .lines
            .iter()
            .filter(|l| l.contains(AGAIN) && l.contains(words))
            .count();
        let right = o.lines.iter().any(|l| l.contains(RIGHT));
        let name = match (features.join("+"), layout == Layout::Missing) {
            (n, false) => n,
            (n, true) if n.is_empty() => "a disk with no boot.img".to_string(),
            (n, true) => format!("a disk with no boot.img, {n}"),
        };
        if shell != starts
            || booted != starts
            || refused == starts
            || looked != again
            || right != starts
        {
            return Err(format!(
                "{name}: shell {shell}, refused {refused}, read again {looked} times, right {right}: {:?}",
                o.lines
                    .iter()
                    .filter(|l| l.contains("efi-loader:"))
                    .collect::<Vec<_>>()
            ));
        }
        println!(
            "{name}: {}",
            if starts {
                "the second look is right and the system comes up".to_string()
            } else {
                format!("the loader refused, read {} times", again + 1)
            }
        );
    }
    Ok(())
}

/// The loader built with `feature` on `EFI_2G`, with a monitor: the kernel's
/// panic text is read from its log ring in RAM until it holds `text`.
fn ring_panic(a: &Artifacts, feature: &str, text: &str) -> Result<(), String> {
    let fw = firmware()?;
    let loader = build_loader(&[feature])?;
    let disk = crate::row_lock::own("efi-disk-EFI_2G.raw")?;
    make_disk(&loader, a, &disk)?;
    wait_for_quiet_mac()?;
    let mut cmd = command(&EFI_2G, &fw, &disk, true, EFI_2G.name)?;
    let port = crate::ring::free_port()?;
    // The headless arguments of `command` set `-monitor none`: the later
    // monitor of the ring wins.
    cmd.args(crate::ring::monitor_args(port));
    let dump = crate::row_lock::own("efi-ring.bin")?;
    crate::ring::wait_for_at(
        LOADER_KERNEL_PA,
        cmd,
        port,
        &dump,
        text,
        Duration::from_secs(120),
    )
    .map(|_| ())
    .map_err(|e| format!("{feature}: {e}"))
}

/// The loader's repeats after a time-out of a disk command (stafeto#1849), under edk2 with the
/// time-out injected by the loader: one of the first open and one of the first read start the
/// system, and one that stays refuses. Without the repeats the first row refuses. A volume that
/// does not come back uses up a repeat: once, the system starts; every time, the loader refuses
/// with the time-out that began the repeats.
fn time_outs(a: &Artifacts) -> Result<(), String> {
    const OPEN: &str = r"cannot open stafeto\Image: UEFI Error TIMEOUT";
    const READ: &str = r"cannot read stafeto\Image: UEFI Error TIMEOUT";
    let rows: [(&[&str], &[&str], bool); 5] = [
        (&["probe-time-out-once"], &[OPEN, READ], true),
        (&["probe-time-out-stays"], &[READ, READ, READ], false),
        (
            &["probe-time-out-once", "break-no-read-repeat"],
            &[OPEN],
            false,
        ),
        (
            &["probe-time-out-once", "probe-reconnect-fails-once"],
            &[OPEN, NOT_BACK, OPEN, READ],
            true,
        ),
        (
            &["probe-time-out-once", "probe-reconnect-fails-stays"],
            &[OPEN, NOT_BACK, OPEN, NOT_BACK, OPEN],
            false,
        ),
    ];
    for (features, said, starts) in rows {
        let o = loader_run(&EFI, a, features, Duration::from_secs(120))?;
        time_out_lines(&o.lines, said, starts)
            .map_err(|e| format!("{}: {e}", features.join("+")))?;
        println!(
            "{}: {}",
            features.join("+"),
            if starts {
                "the loader asked again and the system came up"
            } else {
                "the loader refused, as it must"
            }
        );
    }
    Ok(())
}

/// What the loader says of a volume that did not come back.
const NOT_BACK: &str = "the volume did not come back";

/// The lines of the loader that speak of a time-out or end a run must hold the texts of `said`,
/// one for each and in this order; the system `starts` or the run has no shell and no kernel.
fn time_out_lines(lines: &[String], said: &[&str], starts: bool) -> Result<(), String> {
    let found: Vec<&String> = lines
        .iter()
        .filter(|l| {
            l.contains("efi-loader: refused:")
                || (l.contains("efi-loader:") && l.contains("TIMEOUT"))
                || l.contains(NOT_BACK)
        })
        .collect();
    let alike = found.len() == said.len() && found.iter().zip(said).all(|(l, s)| l.contains(s));
    let shell = lines.iter().any(|l| l == crate::SHELL_CONNECTED);
    let booted = lines.iter().any(|l| crate::is_booting(l));
    // A start ends with no refusal, a refusal has `refused:` on its last line and repeats before.
    let ends = found
        .iter()
        .enumerate()
        .all(|(i, l)| l.contains("efi-loader: refused:") == (!starts && i + 1 == found.len()));
    if !alike || !ends || shell != starts || booted != starts {
        return Err(format!(
            "the loader said {found:?} for {said:?}, shell {shell}, kernel {booted}"
        ));
    }
    Ok(())
}

/// `cargo xtask efi-breaks`: every deliberate break fails its test: the host
/// tests that compare the tree, and the run under edk2 that sees the
/// loader refuse or the kernel stay silent; the stale key of the exit is
/// survived and, without the retry, refused.
pub fn breaks() -> Result<(), String> {
    // The edk2 files first: a QEMU without them fails here with the path.
    firmware()?;
    let a = build(Variant::Normal)?;
    for b in &BREAKS {
        if let Some((test, words)) = b.host {
            let args = ["-p", "firmware-tree", "--features", b.feature];
            crate::caught::host_break(&args, test, words)?;
            println!("{}: the host test {test} fails", b.feature);
        }
        let Some(expect) = &b.run else { continue };
        if let Expect::KernelPanic(text) = expect {
            ring_panic(&a, b.feature, text)?;
            println!(
                "{}: the run under edk2 ends in the kernel's panic",
                b.feature
            );
            continue;
        }
        let o = loader_run(&EFI, &a, &[b.feature], Duration::from_secs(90))?;
        let shell = o.lines.iter().any(|l| l == crate::SHELL_CONNECTED);
        let booted = o.lines.iter().any(|l| crate::is_booting(l));
        match expect {
            Expect::Refused(text) => {
                let said = o
                    .lines
                    .iter()
                    .any(|l| l.contains("efi-loader: refused") && l.contains(text));
                if shell || !said {
                    return Err(format!(
                        "{}: the loader did not refuse with {text:?}",
                        b.feature
                    ));
                }
            }
            Expect::KernelPanic(_) => unreachable!(),
            Expect::NoSeed => {
                let (said, found) = seed_lengths(&o.lines)?;
                if said == 0 || found != 0 || !shell {
                    return Err(format!(
                        "{}: the loader said {said} bytes, the kernel found {found}: the break was not caught as it must",
                        b.feature
                    ));
                }
            }
            Expect::NoPl011 => {
                // The tree names a 16550 at the PL011's address: the kernel
                // drives the wrong device (its LSR never shows room) and its
                // report, boot line included, is lost; the PL011 of the
                // driver still works, so the shell connects.
                if o.lines.iter().any(|l| l.starts_with("pl011 ")) || booted || !shell {
                    return Err(format!(
                        "{}: the kernel still reports its PL011, or the system did not come up",
                        b.feature
                    ));
                }
            }
        }
        println!("{}: the run under edk2 fails as it must", b.feature);
    }
    // The stale key: survived with the retry, refused without it.
    let o = loader_run(&EFI, &a, &["stale-key"], Duration::from_secs(120))?;
    if !o.lines.iter().any(|l| l == crate::SHELL_CONNECTED)
        || !o
            .lines
            .iter()
            .any(|l| l.contains("boot services left after 2 attempt"))
    {
        return Err("stale-key: the exit did not retry and succeed".into());
    }
    println!("stale-key: the exit retried once and the system came up");
    let o = loader_run(
        &EFI,
        &a,
        &["stale-key", "break-ebs-retry"],
        Duration::from_secs(90),
    )?;
    if o.lines.iter().any(|l| l == crate::SHELL_CONNECTED)
        || !o.lines.iter().any(|l| l.contains("stale memory map key"))
    {
        return Err("break-ebs-retry: the loader did not stop on the stale key".into());
    }
    println!("break-ebs-retry: the loader stops on the stale key");
    time_outs(&a)?;
    stale_page(&a)?;
    second_look(&a)?;
    changed_bytes(&a)?;
    nbd::rows(&a)?;
    println!(
        "break-clean: nothing catches it: TCG models no caches (G18, G38), and under HVF the loader \
         without the clean boots too; the clean is checked by reading the hand-over (cpu::clean_range)"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ESP of a shipped disk holds the loader, the two files it starts and their digests.
    #[test]
    fn a_shipped_disk_holds_the_loader_the_two_files_and_their_digests() {
        let dir = std::env::temp_dir().join(format!("stafeto-shipped-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        };
        let loader = file("loader.efi", b"MZ");
        let a = Artifacts {
            elf: dir.join("stafeto.elf"),
            image: file("stafeto.img", b"kernel"),
            boot_image: file("boot.img", b"programs"),
        };
        let disk = dir.join("disk.raw");
        make_disk(&loader, &a, &disk).unwrap();
        let names = |folder: &str| -> Vec<String> {
            let files = efi_disk::read_dir(&disk, folder).unwrap();
            files.into_iter().map(|(name, _)| name).collect()
        };
        assert_eq!(names("stafeto"), ["Image", "boot.img", "sha256"]);
        assert_eq!(names("EFI/BOOT"), ["BOOTAA64.EFI"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_reader_never_finds_a_part_of_a_file_that_is_copied_again() {
        let dir = std::env::temp_dir().join(format!("stafeto-copy-whole-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (from, to) = (dir.join("built.efi"), dir.join("copy.efi"));
        std::fs::write(&from, vec![7u8; 1 << 20]).unwrap();
        copy_whole(&from, &to).unwrap();
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                for _ in 0..200 {
                    copy_whole(&from, &to).unwrap();
                }
                done.store(true, std::sync::atomic::Ordering::Relaxed);
            });
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                assert_eq!(std::fs::read(&to).unwrap().len(), 1 << 20);
            }
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_row_of_time_outs_takes_its_lines_and_no_others() {
        let lines = |text: &[&str]| -> Vec<String> { text.iter().map(|l| l.to_string()).collect() };
        let again = "efi-loader: cannot read x: UEFI Error TIMEOUT: (): repeat 1 of 2";
        let refused = "efi-loader: refused: cannot read x: UEFI Error TIMEOUT: ()";
        let up = [again, "stafeto 0.12.0 booting", crate::SHELL_CONNECTED];
        assert_eq!(time_out_lines(&lines(&up), &["read x"], true), Ok(()));
        let down = [again, refused];
        let said = ["read x", "read x"];
        assert_eq!(time_out_lines(&lines(&down), &said, false), Ok(()));
        // A repeat too few, a refusal where the system must start, a start where it must refuse.
        assert!(time_out_lines(&lines(&[refused]), &said, false).is_err());
        assert!(time_out_lines(&lines(&[refused]), &["read x"], true).is_err());
        assert!(time_out_lines(&lines(&up), &["read x"], false).is_err());
    }

    #[test]
    fn the_time_lines_are_read_and_checked_against_the_host() {
        let (before, after) = (1_794_918_896, 1_794_918_956);
        let lines = |loader: u64, clock: u64| {
            vec![
                format!("efi-loader: time {loader} from GetTime"),
                format!("clock: ready (started at {clock} from the boot image)"),
            ]
        };
        let check = |loader: u64, clock: u64| time_lines(&lines(loader, clock), before, after);
        assert_eq!(check(before + 3, before + 3), Ok((before + 3, before + 3)));
        assert!(check(before - 2, before - 2).is_ok());
        assert!(check(after + 2, after + 2).is_ok());
        assert!(check(before - 3, before - 3).is_err());
        assert!(check(after + 3, after + 3).is_err());
        assert!(check(before + 3, before + 4).is_err());
        assert!(check(before + 3, before + 2).is_err());
        let host = before;
        let mut no_loader = lines(host, host);
        no_loader.remove(0);
        assert!(time_lines(&no_loader, before, after).is_err());
        let default = vec![
            "efi-loader: no time from GetTime (UNSUPPORTED)".to_string(),
            "clock: ready (unsynchronized start)".to_string(),
        ];
        assert!(time_lines(&default, before, after).is_err());
    }

    #[test]
    fn the_seed_lines_of_the_loader_and_the_kernel_are_read() {
        let lines = |text: &[&str]| -> Vec<String> { text.iter().map(|l| l.to_string()).collect() };
        let ok = lines(&[
            "efi-loader: boot seed 64 bytes (efi-rng, smccc-trng)",
            "seed       64 bytes",
        ]);
        assert_eq!(seed_lengths(&ok), Ok((64, 64)));
        let none = lines(&[
            "efi-loader: no source of random bytes (efi-rng, smccc-trng, rndr): the kernel gets no boot seed",
            "seed       0 bytes",
        ]);
        assert_eq!(seed_lengths(&none), Ok((0, 0)));
        let lost = lines(&[
            "EFI: efi-loader: boot seed 64 bytes (efi-rng)",
            "seed       0 bytes",
        ]);
        assert_eq!(seed_lengths(&lost), Ok((64, 0)));
        assert!(seed_lengths(&lines(&["seed       64 bytes"])).is_err());
        assert!(seed_lengths(&lines(&["efi-loader: boot seed 64 bytes (rndr)"])).is_err());
    }

    #[test]
    fn only_the_lines_of_the_hardware_are_compared() {
        assert!(alike(
            "gic        v3 distributor 0x8000000, redistributor 0x80a0000"
        ));
        assert!(!alike("memory     0x40000000..0x60000000"));
        assert!(!alike("its tables queue 0x78730000 prop 0x78620000"));
        assert!(!alike(
            "its self-test: LPI 8192 reached CPU 0 after 566 ticks"
        ));
        assert!(alike("its off: LPI 8192 did not reach CPU 0"));
        assert!(!alike("boot image 0x48000000..0x48005000"));
    }

    #[test]
    fn the_machines_differ_in_the_level_the_kernel_is_entered_at() {
        assert_eq!((EFI.psci(), EFI_EL2.psci()), ("Hvc", "Smc"));
        assert!(EFI.msi() && EFI_EL2.msi());
    }
}
