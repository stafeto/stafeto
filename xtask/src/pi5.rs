// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask pi5`: the files that boot stafeto on a Raspberry Pi 5 (BCM2712) to the shell on
//! the board's debug UART. The firmware loads the kernel, the boot image and its own device tree
//! from the first partition of the card; the files are a kernel image, a boot image, a command line and a
//! `tryboot.txt` that names them. The image is the shell image (`boot-ash-dialog.img`) with init's
//! table for the board (`table-pi5`: the PL011 of the debug connector, no PL031, no Virtio).
//!
//! Booting once without touching the board's own system: copy the three files to the partition
//! under their own names (`config.txt` and the files of the other system stay), then reboot
//! that system with `reboot "0 tryboot"`. The firmware reads `tryboot.txt` as
//! `config.txt` for that one boot and the next reset gets the normal boot back. The file arms the
//! hardware watchdog before the kernel starts (`kernel_watchdog_timeout`, at most 15 s: the
//! counter of the board has 20 bits of 1/65536 s), so a kernel that hangs ends in that reset too.
//! Nothing here is the board's own: the files hold no serial number, address or name.
//!
//! `--limit SECONDS` sets the dead-man switch of an unattended run (600 by default): after that long
//! the power service stops feeding the watchdog and the board resets. See docs/pi5-boot.md.
//!
//! `--marks` builds the kernel with the stage marks of its first instructions on the console
//! (`early-marks-pl011`), for a boot that stops before the kernel's own console is up.

use super::*;

/// The image of the board's shell.
pub const IMAGE: &str = "boot-pi5.img";

/// The physical address of the console's PL011 (`serial@7d001000` of the SoC bus), where the
/// stage marks of the first instructions go. Init's table has the same one (`table/pi5.rs`).
pub const CONSOLE_PA: &str = "0x107d001000";

/// Where the firmware puts the boot image: 256 MiB, clear of the kernel (which the firmware loads
/// at 2 MiB) and of the device tree (which it puts near the top of RAM).
const INITRD_AT: u64 = 0x1000_0000;

/// The command `reboot` of the shell: it makes the file the power service looks for, and the
/// service has init reset the system.
pub const REBOOT_SCRIPT: &[u8] = b"#!/bin/ash\n: > /run/reboot\n";

/// The seconds of an unattended run after which the power service stops feeding the watchdog,
/// unless `--limit` says otherwise: the board is back in its own system by itself after them.
const DEFAULT_LIMIT: u32 = 600;

static LIMIT_FILE: std::sync::OnceLock<&'static [u8]> = std::sync::OnceLock::new();

/// The bytes of `/etc/wdog-limit` of the image: the limit of this run of xtask.
pub fn limit_file() -> &'static [u8] {
    LIMIT_FILE.get_or_init(|| limit_bytes(DEFAULT_LIMIT))
}

fn limit_bytes(seconds: u32) -> &'static [u8] {
    Box::leak(format!("{seconds}\n").into_bytes().into_boxed_slice())
}

/// The longest watchdog the board's counter holds, in seconds.
const WATCHDOG_MAX: u32 = 15;

const KERNEL_NAME: &str = "stafeto-kernel.img";
const INITRD_NAME: &str = "stafeto-initrd.img";
const CMDLINE_NAME: &str = "stafeto-cmdline.txt";

/// The command line: a panic ends in SYSTEM_RESET. SYSTEM_OFF leaves the board halted until
/// its power button is pressed, and a hang is for the watchdog.
const CMDLINE: &str = "stafeto.panic=reset";

/// The image of the same shell on QEMU's virt machine (`cargo xtask pi5-dialog`): init's table
/// has the machine's own console and no window over the power manager.
pub const QEMU_IMAGE: &str = "boot-pi5-qemu.img";

/// The programs of the QEMU image: those of the board's, with init's table for QEMU.
pub fn qemu_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = programs().to_vec();
        programs[0] = ("init", "init", INIT_STACK_SIZE, &["table-pi5", "pi5-qemu"]);
        programs
    })
}

/// The programs of the image: those of the shell image with init's table of the board, and no
/// driver of the Virtio RNG (the board has no Virtio device).
pub fn programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = shell_programs().to_vec();
        programs[0] = ("init", "init", INIT_STACK_SIZE, &["table-pi5"]);
        programs.retain(|p| p.0 != "virtio-rng");
        programs.push(("wdog", "wdog", UART_STACK_SIZE, &[]));
        programs
    })
}

/// The `tryboot.txt` of a boot of the files under their names: the 64-bit kernel and its boot
/// image at their addresses, no check of the kernel's name against a device tree of its own
/// (`os_check=0`), the firmware's UART on, and the watchdog.
pub fn tryboot_txt(watchdog: u32) -> String {
    format!(
        "arm_64bit=1\nkernel={KERNEL_NAME}\ninitramfs {INITRD_NAME} {INITRD_AT:#x}\ncmdline={CMDLINE_NAME}\nos_check=0\nenable_uart=1\nkernel_watchdog_timeout={watchdog}\n"
    )
}

/// `cargo xtask pi5 [--marks] [--watchdog SECONDS] [--limit SECONDS] [--out DIR]`.
pub fn run(args: &[String]) -> Result<(), String> {
    let mut marks = false;
    let mut watchdog = WATCHDOG_MAX;
    let mut out = target_dir().join("pi5");
    let mut limit = DEFAULT_LIMIT;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--marks" => marks = true,
            "--watchdog" => {
                watchdog = args
                    .next()
                    .and_then(|n| n.parse().ok())
                    .filter(|n| (1..=WATCHDOG_MAX).contains(n))
                    .ok_or(format!("--watchdog takes 1 to {WATCHDOG_MAX} seconds"))?;
            }
            "--limit" => {
                limit = args
                    .next()
                    .and_then(|n| n.parse().ok())
                    .ok_or("--limit takes a count of seconds, 0 for none")?;
            }
            "--out" => {
                out = PathBuf::from(args.next().ok_or("--out takes a directory")?);
            }
            other => {
                return Err(format!(
                    "pi5: {other}: usage: cargo xtask pi5 [--marks] [--watchdog SECONDS] [--limit SECONDS] [--out DIR]"
                ));
            }
        }
    }
    LIMIT_FILE
        .set(limit_bytes(limit))
        .map_err(|_| "pi5: the limit is set twice")?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let kernel = build(if marks {
        Variant::Pi5Marks
    } else {
        Variant::Pi5
    })?;
    let initrd = build_boot_image(IMAGE, programs(), BOOT_PROFILE)?;
    std::fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    for (from, name) in [(&kernel.image, KERNEL_NAME), (&initrd, INITRD_NAME)] {
        std::fs::copy(from, out.join(name))
            .map_err(|e| format!("{} -> {}: {e}", from.display(), out.join(name).display()))?;
    }
    std::fs::write(out.join(CMDLINE_NAME), CMDLINE)
        .map_err(|e| format!("{}: {e}", out.join(CMDLINE_NAME).display()))?;
    let tryboot = out.join("tryboot.txt");
    std::fs::write(&tryboot, tryboot_txt(watchdog))
        .map_err(|e| format!("{}: {e}", tryboot.display()))?;
    println!("pi5: files in {}", out.display());
    println!(
        "pi5: copy {KERNEL_NAME}, {INITRD_NAME}, {CMDLINE_NAME} and tryboot.txt to the first partition of the card, then `reboot \"0 tryboot\"`"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tryboot_txt_names_the_files_the_address_and_the_watchdog() {
        let t = tryboot_txt(12);
        assert!(t.contains("kernel=stafeto-kernel.img\n"));
        assert!(t.contains("initramfs stafeto-initrd.img 0x10000000\n"));
        assert!(t.contains("kernel_watchdog_timeout=12\n"));
        assert!(t.contains("os_check=0\n"));
        assert!(t.contains("cmdline=stafeto-cmdline.txt\n"));
        assert_eq!(CMDLINE, "stafeto.panic=reset");
        assert!(t.lines().all(|l| !l.starts_with("config")));
    }

    #[test]
    fn the_reboot_command_and_the_limit_are_files_of_the_image() {
        assert!(REBOOT_SCRIPT.starts_with(b"#!/bin/ash\n"));
        assert!(REBOOT_SCRIPT.ends_with(b": > /run/reboot\n"));
        assert_eq!(limit_bytes(600), b"600\n");
        assert_eq!(limit_bytes(0), b"0\n");
    }

    #[test]
    fn the_image_has_the_boards_table_and_no_virtio_driver() {
        let programs = programs();
        assert_eq!(programs[0].3, ["table-pi5"]);
        assert!(programs.iter().all(|p| p.0 != "virtio-rng"));
        assert!(programs.iter().any(|p| p.0 == "entropy"));
    }
}

/// How long the dialog gives the limit of the image to pass, in seconds of the guest.
const DIALOG_LIMIT: u32 = 20;

/// `cargo xtask pi5-dialog`: the shell of the board's image on QEMU, with init's table for QEMU
/// (the same records, the machine's console, no power manager). The shell ends and comes back; the
/// power service says that its limit has passed; `reboot` ends in init's reset line and a second
/// boot, as on the board. What only the board shows (the watchdog, the PM page) is not tried.
pub fn dialog() -> Result<(), String> {
    LIMIT_FILE
        .set(limit_bytes(DIALOG_LIMIT))
        .map_err(|_| "pi5-dialog: the limit is set twice")?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let kernel = build(Variant::Normal)?;
    let image = build_boot_image(QEMU_IMAGE, qemu_programs(), BOOT_PROFILE)?;
    let cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    let mut cmd = cmd;
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let driven = (|| {
        run.expect(
            "power: feeding the watchdog every 250 ms for 20 s",
            BOOT_TIMEOUT,
        )?;
        run.expect("# ", BOOT_TIMEOUT)?;
        // The shell ends and the launcher, which init restarts, starts it again.
        run.send("exit")?;
        run.expect("ash-launch: ash on tty", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls /bin/reboot")?;
        run.expect_line("/bin/reboot", |l| l == "/bin/reboot", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.expect(
            "power: the time limit has passed, the watchdog is not fed any more",
            std::time::Duration::from_secs(60),
        )?;
        run.send("reboot")?;
        run.expect("power: reboot", DIALOG_STEP)?;
        run.expect("init: stopping the system (reset)", DIALOG_STEP)?;
        run.expect_line(
            "the reset line",
            |l| l == qemu::SYSTEM_RESET_LINE,
            DIALOG_STEP,
        )?;
        run.expect_line("the second banner", qemu::is_banner, BOOT_TIMEOUT)?;
        Ok::<(), String>(())
    })();
    let outcome = run.stop();
    symbolize::backtrace(&outcome.lines, &kernel.elf);
    driven.and(qemu::expect_system_reset(&outcome.lines))?;
    println!("pi5-dialog: the shell comes back, the limit passes, reboot resets the machine");
    Ok(())
}
