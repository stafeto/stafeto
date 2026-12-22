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

/// The seconds of an unattended run after which the power service stops feeding the watchdog,
/// unless `--limit` says otherwise: the board is back in its own system by itself after them.
const DEFAULT_LIMIT: u32 = 600;

/// The limit of the wake-up measurement: its seven phases, the settling and the copies of the
/// records take about 1150 s.
const WAKE_LIMIT: u32 = 1500;

/// The limit of the comparison: its four phases and the two copies of the records take about 800 s.
const COMPARE_LIMIT: u32 = 1200;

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

/// The image of the wake-up latency measurement (`cargo xtask pi5 --wake`): the board's with the
/// program of tests/wake-latency, as `aws image --wake` has it.
pub const WAKE_IMAGE: &str = "boot-pi5-wake.img";

/// The programs of the wake-up image: the board's, init's table with the record of the program,
/// and the program itself under the name its record runs.
pub fn wake_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = programs().to_vec();
        programs[0] = ("init", "init", INIT_STACK_SIZE, &["table-pi5", "pi5-wake"]);
        programs.push(("pc-capture", "wake-latency", SVC_STACK_SIZE, &[]));
        programs
    })
}

/// The image of the comparison with Linux (`cargo xtask pi5 --wake --compare`): the wake-up
/// image with the program built for the phases the Linux programs of tools/pi5-latency have an
/// equivalent of.
pub const COMPARE_IMAGE: &str = "boot-pi5-compare.img";

/// The image of the experiment of issue #1152 (`cargo xtask pi5 --compare --periods`): the
/// comparison image with a heartbeat period of its own for each service.
pub const PERIODS_IMAGE: &str = "boot-pi5-periods.img";

/// The programs of the experiment's image.
pub fn periods_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = compare_programs().to_vec();
        programs[0] = (
            "init",
            "init",
            INIT_STACK_SIZE,
            &["table-pi5", "pi5-wake", "pi5-periods"],
        );
        programs
    })
}

/// The image of the comparison at an equal fixed rate of the load (`cargo xtask pi5 --paced`):
/// the comparison image with the load paced by absolute deadlines (feature `paced` of the
/// program), the rates of `tools/pi5-latency` on the Linux side.
pub const PACED_IMAGE: &str = "boot-pi5-paced.img";

/// The experiment of issue #1152 without the look at `/run/reboot` in the power service
/// (`cargo xtask pi5 --compare --no-poll`): the comparison image, with the program `wdog` built
/// with its feature `no-poll`.
pub const NO_POLL_IMAGE: &str = "boot-pi5-nopoll.img";

/// The same with the register written at every tenth notification (`--rare-feed`).
pub const RARE_FEED_IMAGE: &str = "boot-pi5-rarefeed.img";

/// The programs of the no-poll image.
pub fn no_poll_programs(rare_feed: bool) -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    static RARE: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    (if rare_feed { &RARE } else { &LIST }).get_or_init(|| {
        let mut programs = compare_programs().to_vec();
        for p in &mut programs {
            if p.1 == "wdog" {
                p.3 = if rare_feed {
                    &["no-poll", "rare-feed"]
                } else {
                    &["no-poll"]
                };
            }
        }
        programs
    })
}

/// The paced image with the power service of the experiment (`--paced --no-poll`).
pub const PACED_NO_POLL_IMAGE: &str = "boot-pi5-paced-nopoll.img";

/// The programs of the paced image without the look at `/run/reboot`.
pub fn paced_no_poll_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = paced_programs().to_vec();
        for p in &mut programs {
            if p.1 == "wdog" {
                p.3 = &["no-poll"];
            }
        }
        programs
    })
}

/// The paced image whose power service times each part of its step (`--paced --time-steps`, issue
/// #1152): the service prints, every 60 s, the median and the greatest of each part.
pub const TIME_STEPS_IMAGE: &str = "boot-pi5-timesteps.img";

/// The same without the look at `/run/reboot` (`--paced --time-steps --no-poll`).
pub const TIME_STEPS_NO_POLL_IMAGE: &str = "boot-pi5-timesteps-nopoll.img";

/// The programs of the timing image.
pub fn time_steps_programs(no_poll: bool) -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    static NO_POLL: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    (if no_poll { &NO_POLL } else { &LIST }).get_or_init(|| {
        let mut programs = paced_programs().to_vec();
        for p in &mut programs {
            if p.1 == "wdog" {
                p.3 = if no_poll {
                    &["time-steps", "no-poll"]
                } else {
                    &["time-steps"]
                };
            }
        }
        programs
    })
}

/// The programs of the paced image.
pub fn paced_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = wake_programs().to_vec();
        let last = programs.len() - 1;
        programs[last] = (
            "pc-capture",
            "wake-latency",
            SVC_STACK_SIZE,
            &["compare", "paced"],
        );
        programs
    })
}

/// The programs of the comparison image.
pub fn compare_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = wake_programs().to_vec();
        let last = programs.len() - 1;
        programs[last] = ("pc-capture", "wake-latency", SVC_STACK_SIZE, &["compare"]);
        programs
    })
}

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

/// The images with a planted fault, for the proof that a hung init and a hung power service each
/// end in a reset within the limit (`--break-init-hang`, `--break-power-hang`): init stops answering
/// heartbeats 40 s after the boot, or the power service spins and feeds no more at the same time.
pub const BREAK_INIT_IMAGE: &str = "boot-pi5-break-init.img";
pub const BREAK_POWER_IMAGE: &str = "boot-pi5-break-power.img";

/// The programs of the image with the planted fault in init.
pub fn break_init_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = programs().to_vec();
        programs[0] = (
            "init",
            "init",
            INIT_STACK_SIZE,
            &["table-pi5", "break-heartbeat-hang"],
        );
        programs
    })
}

/// The programs of the image with the planted fault in the power service.
pub fn break_power_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = programs().to_vec();
        for p in &mut programs {
            if p.1 == "wdog" {
                p.3 = &["break-hang"];
            }
        }
        programs
    })
}

/// The `tryboot.txt` of a boot of the files under their names: the 64-bit kernel and its boot
/// image at their addresses, no check of the kernel's name against a device tree of its own
/// (`os_check=0`), the firmware's UART on, and the watchdog.
pub fn tryboot_txt(watchdog: u32, fixed_clock: bool) -> String {
    // The CPU at 2400 MHz and kept there: `force_turbo` stops the firmware from scaling it.
    let clock = if fixed_clock {
        "arm_freq=2400\nforce_turbo=1\n"
    } else {
        ""
    };
    format!(
        "arm_64bit=1\nkernel={KERNEL_NAME}\ninitramfs {INITRD_NAME} {INITRD_AT:#x}\ncmdline={CMDLINE_NAME}\nos_check=0\nenable_uart=1\nkernel_watchdog_timeout={watchdog}\n{clock}"
    )
}

/// `cargo xtask pi5 [--marks] [--watchdog SECONDS] [--limit SECONDS] [--wake] [--compare [--periods]] [--paced [--time-steps]] [--no-poll [--rare-feed]] [--fixed-clock] [--out DIR]`.
pub fn run(args: &[String]) -> Result<(), String> {
    let mut marks = false;
    let mut watchdog = WATCHDOG_MAX;
    let mut out = target_dir().join("pi5");
    let mut limit = None;
    let mut wake = false;
    let mut compare = false;
    let mut periods = false;
    let mut paced = false;
    let mut no_poll = false;
    let mut rare_feed = false;
    let mut time_steps = false;
    let mut fixed_clock = false;
    let mut break_init = false;
    let mut break_power = false;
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
                limit = Some(
                    args.next()
                        .and_then(|n| n.parse().ok())
                        .ok_or("--limit takes a count of seconds, 0 for none")?,
                );
            }
            "--periods" => periods = true,
            "--no-poll" => no_poll = true,
            "--rare-feed" => rare_feed = true,
            "--time-steps" => time_steps = true,
            "--paced" => {
                wake = true;
                compare = true;
                paced = true;
            }
            "--wake" => wake = true,
            "--compare" => {
                wake = true;
                compare = true;
            }
            "--break-init-hang" => break_init = true,
            "--break-power-hang" => break_power = true,
            "--fixed-clock" => fixed_clock = true,
            "--out" => {
                out = PathBuf::from(args.next().ok_or("--out takes a directory")?);
            }
            other => {
                return Err(format!(
                    "pi5: {other}: usage: cargo xtask pi5 [--marks] [--watchdog SECONDS] [--limit SECONDS] [--wake] [--compare [--periods]] [--paced] [--fixed-clock] [--break-init-hang | --break-power-hang] [--out DIR]"
                ));
            }
        }
    }
    // The wake-up measurement takes about 19 minutes (seven phases, two copies of the records).
    if (periods || no_poll) && !compare {
        return Err("pi5: --periods goes with --compare".into());
    }
    let limit = limit.unwrap_or(if compare {
        COMPARE_LIMIT
    } else if wake {
        WAKE_LIMIT
    } else {
        DEFAULT_LIMIT
    });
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
    let initrd = if break_init {
        build_boot_image(BREAK_INIT_IMAGE, break_init_programs(), BOOT_PROFILE)?
    } else if break_power {
        build_boot_image(BREAK_POWER_IMAGE, break_power_programs(), BOOT_PROFILE)?
    } else if time_steps && paced {
        build_boot_image(
            if no_poll {
                TIME_STEPS_NO_POLL_IMAGE
            } else {
                TIME_STEPS_IMAGE
            },
            time_steps_programs(no_poll),
            BOOT_PROFILE,
        )?
    } else if no_poll && paced {
        build_boot_image(PACED_NO_POLL_IMAGE, paced_no_poll_programs(), BOOT_PROFILE)?
    } else if no_poll {
        build_boot_image(
            if rare_feed {
                RARE_FEED_IMAGE
            } else {
                NO_POLL_IMAGE
            },
            no_poll_programs(rare_feed),
            BOOT_PROFILE,
        )?
    } else if paced {
        build_boot_image(PACED_IMAGE, paced_programs(), BOOT_PROFILE)?
    } else if periods {
        build_boot_image(PERIODS_IMAGE, periods_programs(), BOOT_PROFILE)?
    } else if compare {
        build_boot_image(COMPARE_IMAGE, compare_programs(), BOOT_PROFILE)?
    } else if wake {
        build_boot_image(WAKE_IMAGE, wake_programs(), BOOT_PROFILE)?
    } else {
        build_boot_image(IMAGE, programs(), BOOT_PROFILE)?
    };
    std::fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    for (from, name) in [(&kernel.image, KERNEL_NAME), (&initrd, INITRD_NAME)] {
        std::fs::copy(from, out.join(name))
            .map_err(|e| format!("{} -> {}: {e}", from.display(), out.join(name).display()))?;
    }
    std::fs::write(out.join(CMDLINE_NAME), CMDLINE)
        .map_err(|e| format!("{}: {e}", out.join(CMDLINE_NAME).display()))?;
    let tryboot = out.join("tryboot.txt");
    std::fs::write(&tryboot, tryboot_txt(watchdog, fixed_clock || wake))
        .map_err(|e| format!("{}: {e}", tryboot.display()))?;
    println!("pi5: files in {}", out.display());
    println!(
        "pi5: copy {KERNEL_NAME}, {INITRD_NAME}, {CMDLINE_NAME} and tryboot.txt to the first partition of the card, then `reboot \"0 tryboot\"`"
    );
    Ok(())
}

/// How long the dialog gives the limit of the image to pass, in seconds of the guest.
const DIALOG_LIMIT: u32 = 20;

/// `cargo xtask pi5-dialog`: the shell of the board's image on QEMU, with init's table for QEMU
/// (the same records, the machine's console, no power manager). The shell ends and comes back; the
/// power service says that its limit has passed; `touch /run/reboot` ends in init's reset line and a second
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
        run.expect(
            "power: the time limit has passed, the watchdog is not fed any more",
            std::time::Duration::from_secs(60),
        )?;
        run.send("touch /run/reboot")?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tryboot_txt_names_the_files_the_address_and_the_watchdog() {
        let t = tryboot_txt(12, false);
        assert!(!t.contains("force_turbo"));
        assert!(tryboot_txt(12, true).contains("arm_freq=2400\nforce_turbo=1\n"));
        assert!(t.contains("kernel=stafeto-kernel.img\n"));
        assert!(t.contains("initramfs stafeto-initrd.img 0x10000000\n"));
        assert!(t.contains("kernel_watchdog_timeout=12\n"));
        assert!(t.contains("os_check=0\n"));
        assert!(t.contains("cmdline=stafeto-cmdline.txt\n"));
        assert_eq!(CMDLINE, "stafeto.panic=reset");
        assert!(t.lines().all(|l| !l.starts_with("config")));
    }

    #[test]
    fn the_limit_is_a_file_of_the_image() {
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
