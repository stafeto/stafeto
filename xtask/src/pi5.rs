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

mod fb;
mod uc;
mod v3d;
pub use fb::qemu_double as fb_qemu;
pub(crate) use fb::{rgb_of, with_framebuffer};
pub use uc::run as uc_qemu;
pub(crate) use v3d::IMAGES as V3D_IMAGES;
pub use v3d::run as v3d_qemu;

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
pub const INITRD_NAME: &str = "stafeto-initrd.img";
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

/// The image of the probe of the cost of a call (`cargo xtask pi5 --call-cost`): the board's with
/// the program of tests/call-cost, init arming the kernel's watchdog.
pub const CALL_COST_IMAGE: &str = "boot-pi5-call-cost.img";
/// The same on QEMU's virt machine (`cargo xtask pi5-call-cost`), with a few calls a row.
pub const CALL_COST_QEMU_IMAGE: &str = "boot-pi5-call-cost-qemu.img";

fn call_cost(init: &'static [&'static str], probe: &'static [&'static str]) -> Vec<ImageProgram> {
    let mut programs = programs().to_vec();
    programs[0] = ("init", "init", INIT_STACK_SIZE, init);
    programs.push(("call-cost", "call-cost", SVC_STACK_SIZE, probe));
    programs
}

/// The programs of the board's image.
pub fn call_cost_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| call_cost(&["table-pi5", "pi5-call-cost", "watchdog"], &[]))
}

/// The programs of the image for QEMU.
pub fn call_cost_qemu_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        call_cost(
            &["table-pi5", "pi5-qemu", "pi5-call-cost", "watchdog"],
            &["check"],
        )
    })
}

/// `cargo xtask pi5-call-cost`: every row of the probe prints on QEMU. The numbers of an
/// emulator are no claim, and none of them is checked.
pub fn call_cost_qemu() -> Result<(), String> {
    LIMIT_FILE
        .set(limit_bytes(DEFAULT_LIMIT))
        .map_err(|_| "pi5-call-cost: the limit is set twice")?;
    shell_parts()?;
    let kernel = probe_kernel(call_cost_qemu_programs())?;
    let image = build_boot_image(
        CALL_COST_QEMU_IMAGE,
        call_cost_qemu_programs(),
        BOOT_PROFILE,
    )?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    // The probe takes CPUs 2 and 3, as the board has them.
    cmd.args(["-smp", "4"]);
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let driven = run.expect("call-cost done", BOOT_TIMEOUT);
    let outcome = run.stop();
    symbolize::backtrace(&outcome.lines, &kernel.elf);
    driven?;
    let rows: Vec<&String> = outcome
        .lines
        .iter()
        .filter(|l| l.contains("call-cost row "))
        .collect();
    for row in &rows {
        println!("{row}");
    }
    if rows.len() != 7 || outcome.lines.iter().any(|l| l.contains("call-cost error")) {
        return Err(format!("pi5-call-cost: {} rows of 7", rows.len()));
    }
    println!("pi5-call-cost: the seven rows printed");
    Ok(())
}

/// The image of the probe of the RP1 (`cargo xtask pi5 --rp1`, stafeto#1230 step 1): the board's
/// with the program of tests/rp1-probe and a record for it in init's table.
pub const RP1_IMAGE: &str = "boot-pi5-rp1.img";

/// The same on QEMU's virt machine (`cargo xtask pi5-rp1`): the bridge window lies over the
/// second flash bank, backed by a file of zeros, and there is no CPU window.
pub const RP1_QEMU_IMAGE: &str = "boot-pi5-rp1-qemu.img";

/// The RP1 service of step 2 (`cargo xtask pi5 --rp1-phy [--read-only]`): the board's image with
/// the program of services/rp1; `read-only` builds it to print the state and write nothing.
pub const RP1_PHY_IMAGE: &str = "boot-pi5-rp1-phy.img";
pub const RP1_PHY_RO_IMAGE: &str = "boot-pi5-rp1-phy-ro.img";
pub const RP1_PHY_QEMU_IMAGE: &str = "boot-pi5-rp1-phy-qemu.img";
pub const RP1_BEAT_IMAGE: &str = "boot-pi5-rp1-beat.img";
pub const RP1_BEAT_BREAK_IMAGE: &str = "boot-pi5-rp1-beat-break.img";
/// The image of `cargo xtask pi5-rp1 beat fifo`.
pub const RP1_FIFO_IMAGE: &str = "boot-pi5-rp1-fifo.img";
/// The same with the service at the programs' level.
pub const RP1_FIFO_BREAK_IMAGE: &str = "boot-pi5-rp1-fifo-break.img";
/// The probe of step 3 (`cargo xtask pi5 --gem-probe`): the RP1 service up to the link, then the
/// program of tests/gem-probe that brings the Ethernet controller up and shows its frames.
pub const GEM_PROBE_IMAGE: &str = "boot-pi5-gem-probe.img";

/// The programs of the probe's image: the service without the power cycle, and the probe.
pub fn gem_probe_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = rp1_service_programs(&["table-pi5", "pi5-gem"], &["no-cycle"]);
        programs.push(("gem-probe", "gem-probe", SVC_STACK_SIZE, PI5_NETD));
        programs
    })
}

/// The image of the network service on the Ethernet controller (`cargo xtask pi5 --gem-net`):
/// the RP1 service up to the link, then `netd` with a static address (`/etc/netd.conf`).
pub const GEM_IMAGE: &str = "boot-pi5-gem-net.img";

/// The address of the board in `/etc/netd.conf` of that image: a private network of the cable to
/// the host, whose end is the host's alias 10.77.5.1.
pub const GEM_NETD_CONF: &[u8] = b"address 10.77.5.2/24\ngateway 10.77.5.1\n";

/// The features of `netd` in an image for the board: it stays off an RP1 while the firmware's
/// window for the USB controllers is open (stafeto#1731).
const PI5_NETD: &[&str] = &["pi5-usb-window-check"];

/// The programs of that image.
pub fn gem_net_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = rp1_service_programs(&["table-pi5", "pi5-gem-net"], &["no-cycle"]);
        programs.push(("netd", "netd", crate::net::NETD_STACK_SIZE, PI5_NETD));
        programs
    })
}

/// The image of the first run of the SD card driver on the board (`cargo xtask pi5 --sd-read`):
/// the shell, the driver built so that it cannot write the card, and its reader.
pub const SD_IMAGE: &str = "boot-pi5-sd-read.img";
pub const SD_QEMU_IMAGE: &str = "boot-pi5-sd-read-qemu.img";
pub const SD_BREAK_IMAGE: &str = "boot-pi5-sd-read-break.img";
pub const SD_PART_IMAGE: &str = "boot-pi5-sd-read-part.img";

/// The shell's programs with init's table of the features `init`, the driver with `driver` and
/// the reader.
fn sd_programs(
    init: &'static [&'static str],
    driver: &'static [&'static str],
) -> Vec<ImageProgram> {
    let mut programs = programs().to_vec();
    programs[0] = ("init", "init", INIT_STACK_SIZE, init);
    programs.push(("sd-blk", "sd-blk", crate::blk_probe::BLK_STACK_SIZE, driver));
    programs.push(("sd-read", "sd-read", SVC_STACK_SIZE, &[]));
    programs
}

/// The programs of the board's image.
pub fn sd_read_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        sd_programs(
            &["table-pi5", "pi5-sd-read"],
            &["whole-card", "crash", "diagnose"],
        )
    })
}

/// The programs of the image for QEMU.
pub fn sd_read_qemu_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        sd_programs(
            &["table-pi5", "pi5-qemu", "pi5-sd-read"],
            &["whole-card", "crash", "diagnose"],
        )
    })
}

/// The programs of the image for QEMU whose driver serves its partition (`read-only` without
/// `whole-card`).
pub fn sd_read_part_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        sd_programs(
            &["table-pi5", "pi5-qemu", "pi5-sd-read"],
            &["read-only", "crash", "diagnose"],
        )
    })
}

/// The programs of the image for QEMU with the break of the driver.
pub fn sd_read_break_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        sd_programs(
            &["table-pi5", "pi5-qemu", "pi5-sd-read"],
            &["whole-card", "crash", "break-sd-blk-read-shift"],
        )
    })
}

/// `aa:bb:cc:dd:ee:ff`, the form the build of init takes in `STAFETO_PI5_MAC`.
fn is_mac(text: &str) -> bool {
    text.split(':').count() == 6
        && text
            .split(':')
            .all(|b| b.len() == 2 && b.bytes().all(|c| c.is_ascii_hexdigit()))
}

/// The image of the release (`cargo xtask pi5 --release-image`): the shell with the network and
/// the SSH server, the public key from the command line.
pub const SHELL_NET_IMAGE: &str = "boot-pi5-shell-net.img";
/// The same on QEMU's virt machine (`cargo xtask pi5-ssh`), where the network service drives the
/// Virtio device.
pub const SHELL_NET_QEMU_IMAGE: &str = "boot-pi5-shell-net-qemu.img";
/// The same with the planted fault of `pi5-ssh`, a launcher that runs the boot script in each of
/// its instances.
pub const SHELL_NET_BREAK_IMAGE: &str = "boot-pi5-shell-net-break.img";

/// The programs of the release's image: the board's, the RP1 service, `netd` and the programs of
/// the network packages.
pub fn shell_net_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut list =
            rp1_service_programs(&["table-pi5", "pi5-shell-net"], &["no-cycle"]).to_vec();
        list.push(("netd", "netd", crate::net::NETD_STACK_SIZE, PI5_NETD));
        list.extend(net_package_programs());
        list
    })
}

/// The programs of that image on QEMU.
pub fn shell_net_qemu_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut list = programs().to_vec();
        list[0] = (
            "init",
            "init",
            INIT_STACK_SIZE,
            &["table-pi5", "pi5-qemu", "pi5-shell-net"],
        );
        list.push((
            "netd",
            "netd",
            crate::net::NETD_STACK_SIZE,
            &["instances-2"],
        ));
        list.extend(net_package_programs());
        list
    })
}

fn net_package_programs() -> Vec<ImageProgram> {
    let net: Vec<crate::packages::Package> = crate::packages::of_image(SHELL_NET_IMAGE)
        .unwrap_or_else(|e| panic!("{SHELL_NET_IMAGE}: {e}"))
        .into_iter()
        .filter(|p| p.group() == crate::packages::Group::Net)
        .collect();
    crate::package_programs(&net)
}

/// The text of the archive's description.
const RELEASE_README: &str = include_str!("../../tools/pi5/README.md");
/// The notices of the Ethernet driver and of the RP1 service, as the archive names them.
const RELEASE_NOTICES: [(&str, &str); 2] = [
    ("NOTICE-gem", "lib/gem/NOTICE"),
    ("NOTICE-rp1", "services/rp1/NOTICE"),
];
/// The files of the Raspberry Pi 5 that a release carries, apart from the licences: the boot
/// partition's four, the description and the notices. No firmware of the board is among them.
pub const RELEASE_FILES: [&str; 7] = [
    KERNEL_NAME,
    INITRD_NAME,
    CMDLINE_NAME,
    "tryboot.txt",
    "README.md",
    "NOTICE-gem",
    "NOTICE-rp1",
];

/// Builds the image of the release and writes `RELEASE_FILES` into `dir`, which is made anew. The
/// image takes no MAC address at its build. `release-build` and `pi5 --release-image` use it.
pub fn release_boot_files(dir: &std::path::Path) -> Result<(), String> {
    crate::release_programs_check(shell_net_programs())?;
    network_boot_files(dir, SHELL_NET_IMAGE, shell_net_programs(), CMDLINE)?;
    for (file, from) in [("README.md", None)]
        .into_iter()
        .chain(RELEASE_NOTICES.map(|(file, from)| (file, Some(from))))
    {
        let bytes = match from {
            Some(from) => {
                std::fs::read(crate::root().join(from)).map_err(|e| format!("{from}: {e}"))?
            }
            None => RELEASE_README.as_bytes().to_vec(),
        };
        std::fs::write(dir.join(file), bytes)
            .map_err(|e| format!("{}: {e}", dir.join(file).display()))?;
    }
    Ok(())
}

/// Builds a network image of the board and writes the four files of the boot partition into
/// `dir`, which is made anew.
fn network_boot_files(
    dir: &std::path::Path,
    image: &str,
    programs: &'static [ImageProgram],
    cmdline: &str,
) -> Result<(), String> {
    // SAFETY: no other thread of this process reads the environment; xtask is one thread here.
    unsafe { std::env::remove_var("STAFETO_PI5_MAC") };
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    crate::net_build()?;
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let write = |file: &str, bytes: &[u8]| {
        std::fs::write(dir.join(file), bytes)
            .map_err(|e| format!("{}: {e}", dir.join(file).display()))
    };
    let read = |from: &std::path::Path| {
        std::fs::read(from).map_err(|e| format!("{}: {e}", from.display()))
    };
    let kernel = build(Variant::Pi5)?;
    write(KERNEL_NAME, &read(&kernel.image)?)?;
    // Written from the package files as they are now (see `base_image::rebuild_image`).
    let initrd = crate::write_boot_image(image, programs, BOOT_PROFILE)?;
    crate::armed::require(&initrd)?;
    write(INITRD_NAME, &read(&initrd)?)?;
    write(CMDLINE_NAME, cmdline.as_bytes())?;
    write(
        "tryboot.txt",
        tryboot_txt(WATCHDOG_MAX, false, true).as_bytes(),
    )
}

/// The seconds after which the debug image ends its run, unless `--limit` says otherwise.
const DEBUG_LIMIT: u32 = 3600;

/// The command line of the debug image: with the key SSH lets in, of which
/// init takes an `ssh-ed25519` line.
fn debug_cmdline(key: Option<&str>) -> Result<String, String> {
    let Some(text) = key else {
        return Ok(CMDLINE.to_owned());
    };
    let line = crate::debug_image::key_line(text)?;
    match line.split(' ').collect::<Vec<_>>()[..] {
        ["ssh-ed25519", blob, ..] => Ok(format!("{CMDLINE} stafeto.ssh_key=ssh-ed25519 {blob}")),
        _ => Err("pi5: the board takes a key of the kind ssh-ed25519".into()),
    }
}

/// `cargo xtask pi5 --debug [--key FILE] [--limit SECONDS] [--out DIR]`: the boot partition's
/// files of the debug image, with SSH for the key in FILE and the serial line of the console.
fn debug(args: &[String]) -> Result<(), String> {
    let usage = "pi5: cargo xtask pi5 --debug [--key FILE] [--limit SECONDS] [--out DIR]";
    let mut key = None;
    let mut limit = DEBUG_LIMIT;
    let mut out = target_dir().join("pi5-debug");
    let mut words = args.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "--debug" => {}
            "--key" => {
                let file = words.next().ok_or(usage)?;
                key = Some(std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?);
            }
            "--limit" => limit = words.next().and_then(|n| n.parse().ok()).ok_or(usage)?,
            "--out" => out = PathBuf::from(words.next().ok_or(usage)?),
            _ => return Err(usage.into()),
        }
    }
    crate::local_relibc::refuse()?;
    let cmdline = debug_cmdline(key.as_deref())?;
    if key.is_none() {
        println!("pi5: no --key: SSH of this image lets nobody in, the serial console does");
    }
    LIMIT_FILE
        .set(limit_bytes(limit))
        .map_err(|_| "pi5: the limit is set twice")?;
    network_boot_files(
        &out,
        crate::debug_image::PI5_IMAGE,
        crate::debug_image::pi5_programs(),
        &cmdline,
    )?;
    println!("pi5: files in {}", out.display());
    println!(
        "pi5: copy {KERNEL_NAME}, {INITRD_NAME}, {CMDLINE_NAME} and tryboot.txt to the first partition of the card, then `reboot \"0 tryboot\"`"
    );
    Ok(())
}

/// `cargo xtask pi5 --release-image`: the directory `stafeto-VERSION-pi5` in `out` with
/// `RELEASE_FILES`, to try on a card. The archive of a release holds the same files and the
/// licences, made by `release-pack` from signed packages (docs/release.md).
fn release(out: &std::path::Path) -> Result<(), String> {
    let dir = out.join(format!("stafeto-{}-pi5", env!("CARGO_PKG_VERSION")));
    release_boot_files(&dir)?;
    println!("pi5: {}", dir.display());
    Ok(())
}

/// The probe of step 1 with the planted fault `break-ignore-link`, on QEMU.
pub const RP1_BREAK_QEMU_IMAGE: &str = "boot-pi5-rp1-break-qemu.img";

/// The images of the Ethernet driver's probes (`--gem-net` with `--gem-die`, `--gem-poll`,
/// `--gem-no-iack`, `--gem-faults` or one of `--gem-cycle*`): `netd`, and `rp1` for the cycles,
/// with a probe feature. The images in which `netd` ends have init watch the rings it kept for
/// 300 ms after the stop (`dma-watch`). `--gem-cycle` ends `netd` again and again,
/// `--gem-cycle-rp1` ends `rp1`, `--gem-cycle-both` ends `netd` and `rp1` follows it.
pub fn gem_variant_programs(variant: GemVariant) -> &'static [ImageProgram] {
    static LISTS: [std::sync::OnceLock<Vec<ImageProgram>>; 7] =
        [const { std::sync::OnceLock::new() }; 7];
    const PLAIN: &[&str] = &["table-pi5", "pi5-gem-net"];
    const WATCHED: &[&str] = &["table-pi5", "pi5-gem-net", "dma-watch"];
    const CYCLED: &[&str] = &["table-pi5", "pi5-gem-net", "pi5-gem-cycle", "dma-watch"];
    let (init, netd, rp1): (
        &'static [&'static str],
        &'static [&'static str],
        &'static [&'static str],
    ) = match variant {
        GemVariant::Die => (
            WATCHED,
            &["pi5-usb-window-check", "probe-gem-die"],
            &["no-cycle"],
        ),
        GemVariant::Poll => (
            PLAIN,
            &["pi5-usb-window-check", "probe-gem-poll"],
            &["no-cycle"],
        ),
        GemVariant::NoIack => (
            PLAIN,
            &["pi5-usb-window-check", "probe-gem-no-iack"],
            &["no-cycle"],
        ),
        GemVariant::Faults => (
            WATCHED,
            &["pi5-usb-window-check", "probe-gem-faults"],
            &["no-cycle"],
        ),
        GemVariant::Cycle => (
            CYCLED,
            &["pi5-usb-window-check", "probe-gem-cycle"],
            &["no-cycle"],
        ),
        GemVariant::CycleRp1 => (CYCLED, PI5_NETD, &["no-cycle", "probe-rp1-cycle"]),
        GemVariant::CycleBoth => (
            CYCLED,
            &["pi5-usb-window-check", "probe-gem-cycle"],
            &["no-cycle", "probe-rp1-follow"],
        ),
    };
    LISTS[variant as usize].get_or_init(|| {
        let mut programs = rp1_service_programs(init, rp1);
        programs.push(("netd", "netd", crate::net::NETD_STACK_SIZE, netd));
        programs
    })
}

/// A probe of the Ethernet driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GemVariant {
    Die,
    Poll,
    NoIack,
    Faults,
    Cycle,
    CycleRp1,
    CycleBoth,
}

pub(crate) fn rp1_service_programs(
    init: &'static [&'static str],
    features: &'static [&'static str],
) -> Vec<ImageProgram> {
    let mut programs = programs().to_vec();
    programs[0] = ("init", "init", INIT_STACK_SIZE, init);
    programs.push(("rp1", "rp1", SVC_STACK_SIZE, features));
    programs
}

/// The files of a boot of the board in `out`: `kernel` and `initrd` under the names that
/// `tryboot.txt` gives, a command line file with each of `words` added to the board's own
/// (`stafeto-cmdline-NAME.txt`, to copy over the one `tryboot.txt` names), and a limit of `limit` seconds in the image's `/etc/wdog-limit`, which
/// [`set_limit`] set before the image was built.
pub(crate) fn write_boot_files(
    out: &Path,
    kernel: &Path,
    initrd: &Path,
    words: &[(&str, &str)],
) -> Result<(), String> {
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    for (from, name) in [(kernel, KERNEL_NAME), (initrd, INITRD_NAME)] {
        std::fs::copy(from, out.join(name))
            .map_err(|e| format!("{} -> {}: {e}", from.display(), out.join(name).display()))?;
    }
    let mut files = vec![
        (CMDLINE_NAME.to_owned(), CMDLINE.to_owned()),
        (
            "tryboot.txt".to_owned(),
            tryboot_txt(WATCHDOG_MAX, false, true),
        ),
    ];
    for (name, word) in words {
        files.push((
            format!("stafeto-cmdline-{name}.txt"),
            format!("{CMDLINE} {word}"),
        ));
    }
    for (name, text) in files {
        let name = name.as_str();
        std::fs::write(out.join(name), text)
            .map_err(|e| format!("{}: {e}", out.join(name).display()))?;
    }
    Ok(())
}

/// Sets the time limit of the images of this run of xtask, once.
pub(crate) fn set_limit(seconds: u32) -> Result<(), String> {
    LIMIT_FILE
        .set(limit_bytes(seconds))
        .map_err(|_| "pi5: the limit is set twice".to_owned())
}

/// The programs of the service's image for the board.
pub fn rp1_phy_programs(read_only: bool) -> &'static [ImageProgram] {
    static RW: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    static RO: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    let init: &[&str] = &["table-pi5", "pi5-rp1-phy"];
    if read_only {
        RO.get_or_init(|| rp1_service_programs(init, &["read-only"]))
    } else {
        RW.get_or_init(|| rp1_service_programs(init, &[]))
    }
}

/// The programs of the service's image for QEMU.
pub fn rp1_phy_qemu_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| rp1_service_programs(&["table-pi5", "pi5-qemu", "pi5-rp1-phy"], &[]))
}

/// The programs of the probe of the beat beside a SCHED_FIFO program that never waits, with the
/// service's record as it ships or left at the programs' level.
fn rp1_fifo_programs(planted: bool) -> &'static [ImageProgram] {
    static GOOD: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    static PLANTED: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    let with = |init: &'static [&'static str]| {
        let mut programs = rp1_service_programs(init, &["probe-stay"]);
        programs.push(("console-flood", "console-flood", SVC_STACK_SIZE, &[]));
        programs
    };
    if planted {
        PLANTED.get_or_init(|| {
            with(&[
                "table-pi5",
                "pi5-qemu",
                "pi5-rp1-phy",
                "probe-beat-spin",
                "break-rp1-plain",
            ])
        })
    } else {
        GOOD.get_or_init(|| with(&["table-pi5", "pi5-qemu", "pi5-rp1-phy", "probe-beat-spin"]))
    }
}

/// How long the FIFO program spins: a silent `rp1` is given its deadline of 30 s and, on a busy
/// machine, one more deadline of periods.
const FIFO_WAIT: std::time::Duration = std::time::Duration::from_secs(100);

/// `cargo xtask pi5-rp1 beat fifo [break]`: the service beats while a SCHED_FIFO program that
/// never waits keeps the only CPU. With `break` the service stands at the programs' level.
fn rp1_fifo_beat(planted: bool) -> Result<(), String> {
    LIMIT_FILE
        .set(limit_bytes(RP1_FIFO_LIMIT))
        .map_err(|_| "pi5-rp1: the limit is set twice")?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let programs = rp1_fifo_programs(planted);
    let name = if planted {
        RP1_FIFO_BREAK_IMAGE
    } else {
        RP1_FIFO_IMAGE
    };
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let zeros = target_dir().join("pi5-rp1-flash.img");
    std::fs::File::create(&zeros)
        .and_then(|f| f.set_len(64 << 20))
        .map_err(|e| format!("{}: {e}", zeros.display()))?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args([
        "-drive",
        &format!("if=pflash,format=raw,unit=1,file={}", zeros.display()),
    ]);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let spinning = run.expect("beat-spin: SCHED_FIFO", BOOT_TIMEOUT);
    let missed = spinning.and_then(|()| run.comes("init: rp1 missed its heartbeat", FIFO_WAIT));
    run.stop();
    match (planted, missed?) {
        (false, false) => println!("pi5-rp1 beat fifo: init hears the service beside a FIFO spin"),
        (true, true) => println!("pi5-rp1 beat fifo break: the silent service is caught"),
        (false, true) => return Err("pi5-rp1 beat fifo: init missed the heartbeat of rp1".into()),
        (true, false) => {
            return Err("pi5-rp1 beat fifo break: the planted fault went unseen".into());
        }
    }
    Ok(())
}

/// The programs of the probe of the beat: the service's, staying after its run, with the planted
/// fault or without it.
fn rp1_beat_programs(planted: bool) -> &'static [ImageProgram] {
    static GOOD: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    static PLANTED: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    let init: &[&str] = &["table-pi5", "pi5-qemu", "pi5-rp1-phy"];
    if planted {
        PLANTED.get_or_init(|| rp1_service_programs(init, &["probe-stay", "break-low-beat"]))
    } else {
        GOOD.get_or_init(|| rp1_service_programs(init, &["probe-stay"]))
    }
}

/// How long the probe of the beat keeps a program busy: the first miss of a silent `rp1` comes
/// 36 s after its last beat (its deadline and one period).
const BEAT_WAIT: std::time::Duration = std::time::Duration::from_secs(50);

/// `cargo xtask pi5-rp1 beat [break]`: the service beats while a program of the shell keeps the
/// only CPU busy. With `break` the timer of the beat stands at priority 1, and init must miss it.
fn rp1_beat(planted: bool) -> Result<(), String> {
    LIMIT_FILE
        .set(limit_bytes(RP1_LIMIT))
        .map_err(|_| "pi5-rp1: the limit is set twice")?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let programs = rp1_beat_programs(planted);
    let name = if planted {
        RP1_BEAT_BREAK_IMAGE
    } else {
        RP1_BEAT_IMAGE
    };
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let zeros = target_dir().join("pi5-rp1-flash.img");
    std::fs::File::create(&zeros)
        .and_then(|f| f.set_len(64 << 20))
        .map_err(|e| format!("{}: {e}", zeros.display()))?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args([
        "-drive",
        &format!("if=pflash,format=raw,unit=1,file={}", zeros.display()),
    ]);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let driven = (|| {
        run.expect("rp1: done, LinkDown", BOOT_TIMEOUT)?;
        run.expect("# ", BOOT_TIMEOUT)?;
        run.send("while :; do :; done &")
    })();
    let missed = driven.and_then(|()| run.comes("init: rp1 missed its heartbeat", BEAT_WAIT));
    let outcome = run.stop();
    let missed = missed?;
    if outcome
        .lines
        .iter()
        .any(|l| l.contains("rp1: READY was refused"))
    {
        return Err("pi5-rp1 beat: the service did not come up".into());
    }
    match (planted, missed) {
        (false, false) => println!("pi5-rp1 beat: init hears the service under a busy program"),
        (true, true) => println!("pi5-rp1 beat break: the late beat is caught"),
        (false, true) => return Err("pi5-rp1 beat: init missed the heartbeat of rp1".into()),
        (true, false) => return Err("pi5-rp1 beat break: the planted fault went unseen".into()),
    }
    Ok(())
}

/// The programs of the image of the probe with the planted fault.
pub fn rp1_break_qemu_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = rp1_programs_with(&["table-pi5", "pi5-qemu", "pi5-rp1"]);
        for p in &mut programs {
            if p.1 == "rp1-probe" {
                p.3 = &["break-ignore-link"];
            }
        }
        programs
    })
}

/// The limit of a run of the probe, in seconds: the board is back in its own system by itself
/// after it.
const RP1_LIMIT: u32 = 120;
/// The limit of the run beside a FIFO program, past `FIFO_WAIT` and the boot.
const RP1_FIFO_LIMIT: u32 = 300;

fn rp1_programs_with(features: &'static [&'static str]) -> Vec<ImageProgram> {
    let mut programs = programs().to_vec();
    programs[0] = ("init", "init", INIT_STACK_SIZE, features);
    programs.push(("rp1-probe", "rp1-probe", SVC_STACK_SIZE, &[]));
    programs
}

/// The programs of the probe's image for the board.
pub fn rp1_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| rp1_programs_with(&["table-pi5", "pi5-rp1"]))
}

/// The programs of the probe's image for QEMU.
pub fn rp1_qemu_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| rp1_programs_with(&["table-pi5", "pi5-qemu", "pi5-rp1"]))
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

/// The shell image with the console on the screen (`--hdmi`, stafeto#1620).
pub const SCREEN_IMAGE: &str = "boot-pi5-hdmi.img";

/// The programs of that image: those of the shell image, the service and its table.
pub fn screen_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = programs().to_vec();
        programs[0] = (
            "init",
            "init",
            INIT_STACK_SIZE,
            &["table-pi5", "pi5-screen"],
        );
        programs.push(("screen", "screen", SCREEN_STACK_SIZE, &[]));
        programs
    })
}

/// The parts of the shell image that are built before the programs.
pub fn shell_parts() -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()
}

/// The time limit of the image of the probe `name`, set once in a run of xtask.
pub fn probe_limit(name: &str) -> Result<(), String> {
    let limit = limit_bytes(DEFAULT_LIMIT);
    if *LIMIT_FILE.get_or_init(|| limit) == limit {
        Ok(())
    } else {
        Err(format!("{name}: another limit is set"))
    }
}

/// The shell image with the pins of the header (`--gpio`, stafeto#1774).
pub const GPIO_IMAGE: &str = "boot-pi5-gpio.img";

/// The shell image with the power service of the radio chip (`--radio`, stafeto#1928). No
/// release image has it, and it takes a time limit: a read of the chip's blocks that never ends
/// is not yet shown to be ended by the watchdog (stafeto#1905).
pub const RADIO_IMAGE: &str = "boot-pi5-radio.img";
/// The board's probe of that service (`--radio-board`), with the same time limit.
pub const RADIO_BOARD_IMAGE: &str = "boot-pi5-radio-board.img";

pub fn radio_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = programs().to_vec();
        // The kernel's watchdog over init is named here: no table of this machine asks for it
        // by itself (`armed::ships`), and a held CPU is found by it.
        programs[0] = (
            "init",
            "init",
            INIT_STACK_SIZE,
            &["table-pi5", "pi5-radio", "watchdog"],
        );
        programs.push(("radio-power", "radio-power", SVC_STACK_SIZE, &[]));
        programs.push(("bthci", "bthci-service", SVC_STACK_SIZE, &[]));
        programs
    })
}

/// The same with the Wi-Fi driver (`--wlan`, stafeto#1925), under the same rule of the time
/// limit.
pub const WLAN_IMAGE: &str = "boot-pi5-wlan.img";
/// The stack of the driver, which holds the settings and two pieces of the upload.
pub const WLAN_STACK_SIZE: u32 = 64 * 1024;

/// The same with the driver that gives function 2 a block size (`--block-512`).
fn wlan_block_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = wlan_programs().to_vec();
        if let Some(wlan) = programs.iter_mut().find(|p| p.0 == "wlan") {
            wlan.3 = &["block-512"];
        }
        programs
    })
}

pub fn wlan_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = radio_programs().to_vec();
        // The driver drives a controller of a radio on a board nobody may be watching: init
        // arms the kernel's watchdog.
        programs[0] = (
            "init",
            "init",
            INIT_STACK_SIZE,
            &["table-pi5", "pi5-wlan", "watchdog"],
        );
        programs.push(("wlan", "wlan", WLAN_STACK_SIZE, &[]));
        programs
    })
}

/// The same with a service that times the registers and the program `gpio-measure` (`--gpio-measure`).
pub const GPIO_MEASURE_IMAGE: &str = "boot-pi5-gpio-measure.img";

pub fn gpio_measure_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = gpio_programs().to_vec();
        for p in programs.iter_mut().filter(|p| p.1 == "gpio") {
            p.3 = &["measure"];
        }
        programs
    })
}

/// The same with the control loop of 1 ms on GPIO17 and GPIO27 (`--ctl-loop`).
pub const CTL_IMAGE: &str = "boot-pi5-ctl-loop.img";

pub fn ctl_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = gpio_programs().to_vec();
        programs[0].3 = &["table-pi5", "pi5-ctl"];
        for p in programs.iter_mut().filter(|p| p.1 == "gpio") {
            p.3 = &["count"];
        }
        programs.push(("ctl-loop", "ctl-loop", SVC_STACK_SIZE, &[]));
        programs
    })
}

/// The programs of that image: those of the shell image, the RP1's service and the pin service.
pub fn gpio_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = programs().to_vec();
        programs[0] = ("init", "init", INIT_STACK_SIZE, &["table-pi5", "pi5-gpio"]);
        programs.push(("rp1", "rp1", SVC_STACK_SIZE, &[]));
        programs.push(("gpio", "gpio", crate::gpio_probe::GPIO_STACK_SIZE, &[]));
        programs
    })
}

/// The programs of that image on QEMU's double of the board.
pub fn screen_qemu_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = screen_programs().to_vec();
        programs[0] = (
            "init",
            "init",
            INIT_STACK_SIZE,
            &["table-pi5", "pi5-screen", "pi5-qemu"],
        );
        programs
    })
}

/// The kernel and the boot image of the double, with the services the shell needs built first.
pub fn screen_qemu_images() -> Result<(Artifacts, PathBuf), String> {
    LIMIT_FILE
        .set(limit_bytes(DEFAULT_LIMIT))
        .map_err(|_| "screen-probe: the limit is set twice")?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let kernel = probe_kernel(screen_qemu_programs())?;
    let image = build_boot_image(SCREEN_IMAGE, screen_qemu_programs(), BOOT_PROFILE)?;
    Ok((kernel, image))
}

/// The images with a planted fault, for the proof that a hung init and a hung power service each
/// end in a reset within the limit (`--break-init-hang`, `--break-power-hang`, one of them): init
/// blocks in a call and answers no heartbeat after 40 s of the boot, or the power service spins
/// and feeds no more at the same time. The files go to `target/pi5-break-init` and
/// `target/pi5-break-power`.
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
/// `rp1` adds `pciex4_reset=0`: the firmware then leaves the PCIe bridge and the RP1 as its
/// bootloader brought them up (this file only; `config.txt` and the EEPROM stay as they are).
pub fn tryboot_txt(watchdog: u32, fixed_clock: bool, rp1: bool) -> String {
    // The CPU at 2400 MHz and kept there: `force_turbo` stops the firmware from scaling it.
    let clock = if fixed_clock {
        "arm_freq=2400\nforce_turbo=1\n"
    } else {
        ""
    };
    let rp1 = if rp1 { "pciex4_reset=0\n" } else { "" };
    format!(
        "arm_64bit=1\nkernel={KERNEL_NAME}\ninitramfs {INITRD_NAME} {INITRD_AT:#x}\ncmdline={CMDLINE_NAME}\nos_check=0\nenable_uart=1\nkernel_watchdog_timeout={watchdog}\n{rp1}{clock}"
    )
}

/// `cargo xtask pi5 --release-image [--out DIR]`, or `cargo xtask pi5 [--marks] [--watchdog SECONDS] [--limit SECONDS] [--wake | --sd-read | --call-cost] [--hdmi] [--gpio | --gpio-measure | --ctl-loop] [--rp1 | --rp1-phy [--read-only] | --gem-probe | --gem-net [--mac aa:bb:cc:dd:ee:ff] [--gem-die | --gem-poll | --gem-no-iack | --gem-faults | --gem-cycle | --gem-cycle-rp1 | --gem-cycle-both]] [--fixed-clock] [--break-init-hang | --break-power-hang] [--stop-probe hold|hang|early] [--out DIR]`.
pub fn run(args: &[String]) -> Result<(), String> {
    let mut marks = false;
    let mut watchdog = WATCHDOG_MAX;
    let mut out = None::<PathBuf>;
    let mut limit = None;
    let mut wake = false;
    let mut call_cost = false;
    let mut with_radio = false;
    let mut radio_board = false;
    let mut with_wlan = false;
    let mut block_512 = false;
    let mut country = None;
    let mut with_screen = false;
    let mut with_pins = false;
    let mut pins_measured = false;
    let mut with_loop = false;
    let mut rp1 = false;
    let mut rp1_phy = false;
    let mut gem_probe = false;
    let mut gem_net = false;
    let mut gem_variant = None;
    let mut mac = None::<String>;
    let mut read_only = false;
    let mut sd_read = false;
    let mut fixed_clock = false;
    let mut stop_probe = None;
    let mut break_init = false;
    let mut break_power = false;
    if args.iter().any(|a| a == "--debug") {
        return debug(args);
    }
    if args.iter().any(|a| a == "--fb-probe" || a == "--fb-paint") {
        return fb::board(args);
    }
    if args.iter().any(|a| a == "--uc-probe") {
        return uc::board(args);
    }
    if args.iter().any(|a| a == "--v3d-probe") {
        return v3d::board(args);
    }
    if args.iter().any(|a| a == "--release-image") {
        crate::armed::refuse_off("pi5 --release-image")?;
        crate::low_lpi::refuse("pi5 --release-image")?;
        let out = match args {
            [_] => target_dir().join("pi5-release"),
            [first, flag, dir] if first == "--release-image" && flag == "--out" => {
                PathBuf::from(dir)
            }
            _ => return Err("pi5: --release-image takes --out DIR and nothing else".into()),
        };
        return release(&out);
    }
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
            "--wake" => wake = true,
            "--call-cost" => call_cost = true,
            "--hdmi" => with_screen = true,
            "--gpio" => with_pins = true,
            "--gpio-measure" => (with_pins, pins_measured) = (true, true),
            "--ctl-loop" => (with_pins, with_loop) = (true, true),
            "--radio" => with_radio = true,
            "--radio-board" => (with_radio, radio_board) = (true, true),
            "--wlan" => (with_radio, with_wlan) = (true, true),
            "--block-512" => block_512 = true,
            "--country" => {
                country = Some(
                    args.next()
                        .and_then(|code| cyw::up::Country::new(code.as_bytes()).and(Some(code)))
                        .ok_or("--country takes the two capital letters of a country")?
                        .clone(),
                );
            }
            "--rp1" => rp1 = true,
            "--rp1-phy" => rp1_phy = true,
            "--gem-probe" => gem_probe = true,
            "--gem-net" => gem_net = true,
            "--gem-die" => gem_variant = Some(GemVariant::Die),
            "--gem-poll" => gem_variant = Some(GemVariant::Poll),
            "--gem-no-iack" => gem_variant = Some(GemVariant::NoIack),
            "--gem-faults" => gem_variant = Some(GemVariant::Faults),
            "--gem-cycle" => gem_variant = Some(GemVariant::Cycle),
            "--gem-cycle-rp1" => gem_variant = Some(GemVariant::CycleRp1),
            "--gem-cycle-both" => gem_variant = Some(GemVariant::CycleBoth),
            "--mac" => {
                mac = Some(
                    args.next()
                        .filter(|m| is_mac(m))
                        .ok_or("--mac takes aa:bb:cc:dd:ee:ff")?
                        .clone(),
                );
            }
            "--read-only" => read_only = true,
            "--sd-read" => sd_read = true,
            "--break-init-hang" => break_init = true,
            "--break-power-hang" => break_power = true,
            "--fixed-clock" => fixed_clock = true,
            "--stop-probe" => {
                let word = args.next().map(String::as_str);
                stop_probe = Some(
                    StopProbe::ALL
                        .into_iter()
                        .find(|p| Some(p.name()) == word)
                        .ok_or("--stop-probe takes hold, hang or early")?,
                );
            }
            "--out" => {
                out = Some(PathBuf::from(args.next().ok_or("--out takes a directory")?));
            }
            other => {
                return Err(format!(
                    "pi5: {other}: usage: cargo xtask pi5 [--marks] [--watchdog SECONDS] [--limit SECONDS] [--wake | --sd-read | --call-cost] [--hdmi] [--gpio | --gpio-measure | --ctl-loop | --radio | --radio-board | --wlan [--block-512] [--country CC], each with --limit SECONDS] [--rp1 | --rp1-phy [--read-only] | --gem-probe | --gem-net [--mac aa:bb:cc:dd:ee:ff] [--gem-die | --gem-poll | --gem-no-iack | --gem-faults | --gem-cycle | --gem-cycle-rp1 | --gem-cycle-both]] [--fixed-clock] [--break-init-hang | --break-power-hang] [--stop-probe hold|hang|early] [--out DIR]"
                ));
            }
        }
    }
    if call_cost
        && (stop_probe.is_some()
            || wake
            || sd_read
            || with_screen
            || with_pins
            || with_radio
            || break_init
            || break_power
            || rp1
            || rp1_phy
            || gem_probe
            || gem_net)
    {
        return Err("pi5: --call-cost stands alone: it is an image of its own kind".into());
    }
    if stop_probe.is_some()
        && (wake
            || with_screen
            || with_pins
            || rp1
            || rp1_phy
            || gem_probe
            || gem_net
            || break_init
            || break_power)
    {
        return Err("pi5: --stop-probe is an image of its own".into());
    }
    if (rp1 || rp1_phy || gem_probe || gem_net)
        && (wake
            || break_init
            || break_power
            || [rp1, rp1_phy, gem_probe, gem_net]
                .iter()
                .filter(|b| **b)
                .count()
                > 1)
    {
        return Err(
            "pi5: --rp1 and --rp1-phy stand alone: each is an image of its own kind".into(),
        );
    }
    if sd_read
        && (with_screen
            || with_pins
            || wake
            || break_init
            || break_power
            || rp1
            || rp1_phy
            || gem_probe
            || gem_net
            || with_radio)
    {
        return Err("pi5: --sd-read stands alone: it is an image of its own kind".into());
    }
    if with_pins
        && (with_screen
            || wake
            || break_init
            || break_power
            || rp1
            || rp1_phy
            || gem_probe
            || gem_net)
    {
        return Err("pi5: --gpio is an image of its own".into());
    }
    if with_radio
        && (stop_probe.is_some()
            || with_pins
            || with_screen
            || wake
            || break_init
            || break_power
            || rp1
            || rp1_phy
            || gem_probe
            || gem_net)
    {
        return Err("pi5: --radio is an image of its own".into());
    }
    if block_512 && !with_wlan {
        return Err("pi5: --block-512 goes with --wlan".into());
    }
    if country.is_some() && !with_wlan {
        return Err("pi5: --country goes with --wlan".into());
    }
    if with_radio && limit.is_none_or(|l| l == 0) {
        return Err("pi5: --radio and --wlan take a time limit: give --limit SECONDS".into());
    }
    if with_screen && (wake || break_init || break_power || rp1 || rp1_phy || gem_probe || gem_net)
    {
        return Err("pi5: --hdmi stands alone: it is the shell image with the screen".into());
    }
    if gem_variant.is_some() && !gem_net {
        return Err("pi5: the probes of the driver go with --gem-net".into());
    }
    if read_only && !rp1_phy {
        return Err("pi5: --read-only goes with --rp1-phy".into());
    }
    if mac.is_some() && !(gem_probe || gem_net) {
        return Err("pi5: --mac goes with --gem-probe or --gem-net".into());
    }
    if let Some(mac) = &mac {
        // The build of init reads it (`table/pi5.rs`); xtask is a single thread here.
        // SAFETY: no other thread of this process reads the environment.
        unsafe { std::env::set_var("STAFETO_PI5_MAC", mac) };
    }
    let rp1_any = rp1 || rp1_phy || gem_probe || gem_net || with_pins;
    if break_init && break_power {
        return Err(
            "pi5: --break-init-hang and --break-power-hang are one fault each: give one".into(),
        );
    }
    // A planted-fault image has a directory of its own, so that it never lands over the files of
    // the normal image.
    let out = out.unwrap_or_else(|| {
        target_dir().join(match (break_init, break_power) {
            (true, _) => "pi5-break-init",
            (_, true) => "pi5-break-power",
            _ if rp1 => "pi5-rp1",
            _ if rp1_phy => "pi5-rp1-phy",
            _ if gem_probe => "pi5-gem-probe",
            _ if gem_net => "pi5-gem-net",
            _ if sd_read => "pi5-sd-read",
            _ if call_cost => "pi5-call-cost",
            _ if with_screen => "pi5-hdmi",
            _ if radio_board => "pi5-radio-board",
            _ if with_wlan => "pi5-wlan",
            _ if with_radio => "pi5-radio",
            _ if with_loop => "pi5-ctl-loop",
            _ if pins_measured => "pi5-gpio-measure",
            _ if with_pins => "pi5-gpio",
            _ => match stop_probe {
                Some(StopProbe::Hold) => "pi5-stop-hold",
                Some(StopProbe::Hang) => "pi5-stop-hang",
                Some(StopProbe::Early) => "pi5-stop-early",
                None => "pi5",
            },
        })
    });
    // The wake-up measurement takes about 19 minutes (seven phases, two copies of the records).
    let limit = limit.unwrap_or(if stop_probe.is_some() {
        0
    } else if wake {
        WAKE_LIMIT
    } else if rp1_any && !with_pins {
        RP1_LIMIT
    } else {
        DEFAULT_LIMIT
    });
    LIMIT_FILE
        .set(limit_bytes(limit))
        .map_err(|_| "pi5: the limit is set twice")?;
    shell_parts()?;
    let kernel = build(if marks {
        Variant::Pi5Marks
    } else {
        Variant::Pi5
    })?;
    let initrd = if let Some(probe) = stop_probe {
        build_boot_image(probe.image(), probe.programs(false), BOOT_PROFILE)?
    } else if break_init {
        build_boot_image(BREAK_INIT_IMAGE, break_init_programs(), BOOT_PROFILE)?
    } else if break_power {
        build_boot_image(BREAK_POWER_IMAGE, break_power_programs(), BOOT_PROFILE)?
    } else if rp1 {
        build_boot_image(RP1_IMAGE, rp1_programs(), BOOT_PROFILE)?
    } else if rp1_phy {
        let (name, programs) = if read_only {
            (RP1_PHY_RO_IMAGE, rp1_phy_programs(true))
        } else {
            (RP1_PHY_IMAGE, rp1_phy_programs(false))
        };
        build_boot_image(name, programs, BOOT_PROFILE)?
    } else if gem_probe {
        build_boot_image(GEM_PROBE_IMAGE, gem_probe_programs(), BOOT_PROFILE)?
    } else if gem_net {
        let programs = match gem_variant {
            Some(variant) => gem_variant_programs(variant),
            None => gem_net_programs(),
        };
        build_boot_image(GEM_IMAGE, programs, BOOT_PROFILE)?
    } else if sd_read {
        build_boot_image(SD_IMAGE, sd_read_programs(), BOOT_PROFILE)?
    } else if call_cost {
        let initrd = build_boot_image(CALL_COST_IMAGE, call_cost_programs(), BOOT_PROFILE)?;
        crate::armed::require(&initrd)?;
        initrd
    } else if wake {
        build_boot_image(WAKE_IMAGE, wake_programs(), BOOT_PROFILE)?
    } else if radio_board {
        build_boot_image(
            RADIO_BOARD_IMAGE,
            crate::radio_power::board_programs(),
            BOOT_PROFILE,
        )?
    } else if with_wlan {
        let programs = if block_512 {
            wlan_block_programs()
        } else {
            wlan_programs()
        };
        build_boot_image(WLAN_IMAGE, programs, BOOT_PROFILE)?
    } else if with_radio {
        build_boot_image(RADIO_IMAGE, radio_programs(), BOOT_PROFILE)?
    } else if with_screen {
        build_boot_image(SCREEN_IMAGE, screen_programs(), BOOT_PROFILE)?
    } else if with_loop {
        build_boot_image(CTL_IMAGE, ctl_programs(), BOOT_PROFILE)?
    } else if pins_measured {
        build_boot_image(GPIO_MEASURE_IMAGE, gpio_measure_programs(), BOOT_PROFILE)?
    } else if with_pins {
        build_boot_image(GPIO_IMAGE, gpio_programs(), BOOT_PROFILE)?
    } else {
        build_boot_image(IMAGE, programs(), BOOT_PROFILE)?
    };
    if with_wlan {
        crate::armed::require(&initrd)?;
    }
    std::fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    for (from, name) in [(&kernel.image, KERNEL_NAME), (&initrd, INITRD_NAME)] {
        std::fs::copy(from, out.join(name))
            .map_err(|e| format!("{} -> {}: {e}", from.display(), out.join(name).display()))?;
    }
    std::fs::write(out.join(CMDLINE_NAME), CMDLINE)
        .map_err(|e| format!("{}: {e}", out.join(CMDLINE_NAME).display()))?;
    if with_wlan {
        let path = out.join(INITRD_NAME);
        let mut image = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        println!("{}", slot_lines(&image)?);
        match &country {
            Some(code) => {
                name_country(&mut image, code)?;
                std::fs::write(&path, &image).map_err(|e| format!("{}: {e}", path.display()))?;
                println!(
                    "pi5: the image names the country {code}: the driver starts the radio and scans passively"
                );
            }
            None => println!("pi5: the image names no country: the radio stays off"),
        }
    }
    let tryboot = out.join("tryboot.txt");
    std::fs::write(
        &tryboot,
        tryboot_txt(watchdog, fixed_clock || wake, rp1_any),
    )
    .map_err(|e| format!("{}: {e}", tryboot.display()))?;
    if with_screen {
        fb::add_screen(&out)?;
        println!("pi5: copy overlays/ of the directory to the card too");
    }
    println!("pi5: files in {}", out.display());
    println!(
        "pi5: copy {KERNEL_NAME}, {INITRD_NAME}, {CMDLINE_NAME} and tryboot.txt to the first partition of the card, then `reboot \"0 tryboot\"`"
    );
    Ok(())
}

/// Where the owner of the board writes the firmware's files into the image of `--wlan`: the
/// offsets of the slot's regions in `image`, which holds the slot once.
pub(crate) fn slot_lines(image: &[u8]) -> Result<String, String> {
    use cyw::slot::*;
    let at = slot_at(image)?;
    Ok(format!(
        "pi5: the firmware slot of {INITRD_NAME}, to be filled on the board with `dd conv=notrunc`: \
         firmware at byte {}, settings at byte {}, countries at byte {}",
        at + FIRMWARE_AT,
        at + SETTINGS_AT,
        at + COUNTRIES_AT
    ))
}

/// Writes the two letters of the owner's country into the slot of `image`.
pub(crate) fn name_country(image: &mut [u8], code: &str) -> Result<(), String> {
    let at = slot_at(image)? + cyw::slot::COUNTRY_AT;
    image[at..at + 2].copy_from_slice(code.as_bytes());
    Ok(())
}

/// Where the slot begins in `image`.
fn slot_at(image: &[u8]) -> Result<usize, String> {
    use cyw::slot::*;
    let mut found = image
        .windows(MARK.len())
        .enumerate()
        .filter(|(_, w)| *w == MARK.as_slice())
        .map(|(at, _)| at);
    let (Some(at), None) = (found.next(), found.next()) else {
        return Err("pi5: the image does not hold the firmware slot once".into());
    };
    if image.len() < at + BYTES {
        return Err("pi5: the firmware slot is cut".into());
    }
    Ok(at)
}

/// `cargo xtask pi5-rp1 [break | phy]`: the program of the RP1 on QEMU's virt machine, whose
/// bridge window lies over the second flash bank, backed by a file of zeros (a read of unassigned
/// space there ends in an external abort of the program): every register reads 0, so the link is
/// down and the program says so and goes no further. It proves the start (the windows arrive and
/// map), the printing, the end and that nothing is read or written past a link that is down; what
/// the board shows (the registers) is not tried. With no argument the step 1 probe runs; `phy` runs
/// the service of step 2 (no write may appear); `break` runs the probe with the planted fault
/// `break-ignore-link`, which must be caught.
pub fn rp1_qemu(args: &[String]) -> Result<(), String> {
    let mode = args.first().map(String::as_str).unwrap_or("");
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["beat", "fifo"] => return rp1_fifo_beat(false),
        ["beat", "fifo", "break"] => return rp1_fifo_beat(true),
        ["beat"] => return rp1_beat(false),
        ["beat", "break"] => return rp1_beat(true),
        [] | ["break"] | ["phy"] => {}
        _ => return Err("pi5-rp1: usage: cargo xtask pi5-rp1 [break | phy | beat [break]]".into()),
    }
    LIMIT_FILE
        .set(limit_bytes(RP1_LIMIT))
        .map_err(|_| "pi5-rp1: the limit is set twice")?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let (name, programs) = match mode {
        "phy" => (RP1_PHY_QEMU_IMAGE, rp1_phy_qemu_programs()),
        "break" => (RP1_BREAK_QEMU_IMAGE, rp1_break_qemu_programs()),
        _ => (RP1_QEMU_IMAGE, rp1_qemu_programs()),
    };
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let zeros = target_dir().join("pi5-rp1-flash.img");
    std::fs::File::create(&zeros)
        .and_then(|f| f.set_len(64 << 20))
        .map_err(|e| format!("{}: {e}", zeros.display()))?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args([
        "-drive",
        &format!("if=pflash,format=raw,unit=1,file={}", zeros.display()),
    ]);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let down = if mode == "phy" {
        "rp1: the link is down, nothing is read or written"
    } else {
        "rp1: the link is down, nothing else is read"
    };
    let driven = (|| {
        run.expect(
            if mode == "phy" {
                "rp1: service starts"
            } else {
                "rp1: probe starts, cpu windows 1c false 1f false"
            },
            BOOT_TIMEOUT,
        )?;
        run.expect(
            "rp1: link status 0x00000000 phylinkup 0 dl_active 0",
            DIALOG_STEP,
        )?;
        run.expect(down, DIALOG_STEP)?;
        run.expect("rp1: done, LinkDown", DIALOG_STEP)?;
        run.expect("# ", BOOT_TIMEOUT)?;
        Ok::<(), String>(())
    })();
    let outcome = run.stop();
    if mode == "break" {
        // The planted fault lets the probe past the link check: the run must not pass.
        return match driven {
            Err(_) if outcome.lines.iter().any(|l| l.starts_with("rp1: ext cfg")) => {
                println!("pi5-rp1 break: the probe went past a link that is down, and is caught");
                Ok(())
            }
            Err(e) => Err(format!("pi5-rp1 break: the run failed some other way: {e}")),
            Ok(()) => Err("pi5-rp1 break: the planted fault went unseen".into()),
        };
    }
    driven?;
    // Nothing past the link check printed: no function, no chip and no write.
    for word in [
        "rp1: ext cfg",
        "rp1: BAR1 at",
        "rp1 2",
        "gem ",
        "rp1: write",
    ] {
        if let Some(line) = outcome.lines.iter().find(|l| l.starts_with(word)) {
            return Err(format!(
                "pi5-rp1: the program went past a link that is down: {line}"
            ));
        }
    }
    println!("pi5-rp1: the program starts, finds the link down and stops there");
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
    let kernel = probe_kernel(qemu_programs())?;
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
        // A busy program on the only CPU, above the thread that looks for the request: the look
        // comes late, the step lends the thread the service's level after 5 s, and the request
        // is answered within the bound of the page (6.5 s) and a margin for the emulator.
        // The first loan passes before the request: the thread is back at its own level under the
        // busy program, and the step must lend it the level again.
        run.send("while :; do :; done &")?;
        run.expect(
            "power: the look was overdue and ran at the service's level",
            std::time::Duration::from_secs(20),
        )?;
        std::thread::sleep(std::time::Duration::from_secs(3));
        run.send("touch /run/reboot")?;
        let asked = std::time::Instant::now();
        run.expect("power: reboot", std::time::Duration::from_secs(30))?;
        println!(
            "pi5-dialog: the request under a busy loop took {:?}",
            asked.elapsed()
        );
        run.expect("init: stopping the system (reset)", DIALOG_STEP)?;
        run.expect_line(
            "the reset line",
            |l| l == qemu::SYSTEM_RESET_LINE,
            DIALOG_STEP,
        )?;
        run.expect_line("the second banner", qemu::is_banner, BOOT_TIMEOUT)?;
        // `poweroff` says what it can do on the board, then stops the system.
        run.expect("# ", BOOT_TIMEOUT)?;
        run.send("poweroff")?;
        run.expect("poweroff restarts this board", DIALOG_STEP)?;
        run.expect("init: stopping the system (off)", DIALOG_STEP)?;
        Ok::<(), String>(())
    })();
    let outcome = run.stop();
    symbolize::backtrace(&outcome.lines, &kernel.elf);
    driven.and(qemu::expect_system_reset(&outcome.lines))?;
    // The request goes to init once: one SHUTDOWN, one stop of the system.
    for line in ["power: reboot", "init: stopping the system (reset)"] {
        let n = outcome.lines.iter().filter(|l| l.contains(line)).count();
        if n != 1 {
            return Err(format!(
                "pi5-dialog: {line:?} appears {n} times, once is the rule"
            ));
        }
    }
    println!(
        "pi5-dialog: the shell comes back, the limit passes, reboot resets the machine, poweroff says that the board restarts"
    );
    files_lost(&kernel)
}

pub const FILES_LOST_IMAGE: &str = "boot-pi5-files-lost.img";

pub const NO_LEND_IMAGE: &str = "boot-pi5-no-lend.img";

fn no_lend_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = qemu_programs().to_vec();
        for p in &mut programs {
            if p.1 == "wdog" {
                p.3 = &["break-no-lend"];
            }
        }
        programs
    })
}

/// `cargo xtask pi5-dialog-break`: the QEMU image whose step never lends the look thread its level.
/// Under a busy program the reset request must stay unanswered for 20 s, which shows that the
/// check of `pi5-dialog` can fail.
pub fn dialog_break() -> Result<(), String> {
    LIMIT_FILE
        .set(limit_bytes(DIALOG_LIMIT))
        .map_err(|_| "pi5-dialog-break: the limit is set twice")?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let kernel = probe_kernel(no_lend_programs())?;
    let image = build_boot_image(NO_LEND_IMAGE, no_lend_programs(), BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let driven = (|| {
        run.expect("# ", BOOT_TIMEOUT)?;
        run.send("while :; do :; done &")?;
        run.send("touch /run/reboot")?;
        match run.expect("power: reboot", std::time::Duration::from_secs(20)) {
            Err(_) => Ok(()),
            Ok(()) => {
                Err("the request was answered with no lend: the check cannot fail".to_string())
            }
        }
    })();
    drop(run.stop());
    driven?;
    println!("pi5-dialog-break: with no lend the request stays unanswered under a busy loop");
    Ok(())
}

/// The images of the probe of a long stop with no shell (`--stop-probe`).
pub const STOP_IMAGES: [&str; 3] = [
    "boot-pi5-stop-hold.img",
    "boot-pi5-stop-hang.img",
    "boot-pi5-stop-early.img",
];

/// The three runs of the probe of a long stop: init holds the stop for 20 s; init also hangs 5 s
/// into it; the power service stops feeding with the other services (`break-wdog-early-stop`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopProbe {
    Hold,
    Hang,
    Early,
}

impl StopProbe {
    const ALL: [StopProbe; 3] = [StopProbe::Hold, StopProbe::Hang, StopProbe::Early];

    fn name(self) -> &'static str {
        ["hold", "hang", "early"][self as usize]
    }

    fn image(self) -> &'static str {
        STOP_IMAGES[self as usize]
    }

    fn init(self) -> &'static [&'static str] {
        match self {
            StopProbe::Hold => &["table-pi5", "pi5-no-shell", "pi5-hold-stop"],
            StopProbe::Hang => &["table-pi5", "pi5-no-shell", "pi5-hang-stop"],
            StopProbe::Early => &[
                "table-pi5",
                "pi5-no-shell",
                "pi5-hold-stop",
                "break-wdog-early-stop",
            ],
        }
    }

    /// The programs of the run: those of the board's image, or of QEMU's (`qemu`), with no
    /// launcher of a shell and no terminal service; the power service counts its feeds and asks
    /// for the reset by itself.
    fn programs(self, qemu: bool) -> &'static [ImageProgram] {
        let mut init = self.init().to_vec();
        if qemu {
            init.push("pi5-qemu");
        }
        let init: &'static [&'static str] = Box::leak(init.into_boxed_slice());
        let mut list = programs().to_vec();
        list.retain(|p| p.0 != "ash-launcher" && p.0 != "tty");
        list[0] = ("init", "init", INIT_STACK_SIZE, init);
        for p in &mut list {
            if p.1 == "wdog" {
                p.3 = &["feed-counter", "probe-ask-reset"];
            }
        }
        Box::leak(list.into_boxed_slice())
    }
}

/// One guest of a probe of the feed: the image of `programs` on QEMU's virt machine.
fn boot(
    image: &'static str,
    programs: &'static [ImageProgram],
    cpus: usize,
) -> Result<qemu::Run, String> {
    let image = build_boot_image(image, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    if cpus > 1 {
        cmd.args(["-smp", &cpus.to_string()]);
    }
    qemu::Run::start(cmd, qemu::Input::Pipe)
}

/// The images of `--stop-probe` on QEMU, judged as the board's run is read: the held stop keeps
/// the feed and ends, a hung init stops it, and the early stop of the feed is caught.
fn stop_probes(breaks: bool) -> Result<(), String> {
    let run_of = |probe: StopProbe| -> Result<Vec<String>, String> {
        let mut run = boot(probe.image(), probe.programs(true), 1)?;
        let driven = (|| {
            if probe == StopProbe::Hang {
                run.expect(
                    "init: the planted hang",
                    std::time::Duration::from_secs(120),
                )?;
                let _ = run.expect("no such line", std::time::Duration::from_secs(30));
            } else {
                run.expect_line(
                    "the time of init's stop",
                    |l| said_ms(l, "init: stopped in ").is_some(),
                    std::time::Duration::from_secs(150),
                )?;
            }
            Ok::<(), String>(())
        })();
        let outcome = run.stop();
        driven?;
        Ok(outcome.lines)
    };
    if breaks {
        return match check_long_stop(&run_of(StopProbe::Early)?) {
            Err(e) if e.contains("the watchdog bites") => {
                println!("pi5-feed breaks: the early stop with no shell is caught ({e})");
                Ok(())
            }
            Err(e) => Err(format!("pi5-feed breaks: the run failed: {e}")),
            Ok(()) => Err("pi5-feed breaks: the early stop of the feed went unseen".into()),
        };
    }
    check_long_stop(&run_of(StopProbe::Hold)?)?;
    println!("pi5-feed: with no shell the feed lasts through a stop of 20 s");
    let lines = run_of(StopProbe::Hang)?;
    let hung = lines
        .iter()
        .find_map(|l| said_ms(l, "init: the planted hang in the stop at "))
        .ok_or("pi5-feed: init did not hang in the stop")?;
    let last = fed_times(&lines).last().copied().unwrap_or(0);
    if last > hung + 1_000 || last + 3_000 < hung {
        return Err(format!(
            "pi5-feed: init hung at {hung} ms of the stop, the last feed at {last} ms"
        ));
    }
    println!("pi5-feed: with no shell an init that hangs in the stop stops the feed");
    Ok(())
}

/// The images of the probe of the feed (`cargo xtask pi5-feed`): a program at 31, a thread above
/// the service and a restart of the file service; a hung init; an init that refuses; the same with
/// the planted fault that feeds on no answer.
pub const FEED_IMAGES: [&str; 7] = [
    "boot-pi5-feed-load.img",
    "boot-pi5-feed-hang.img",
    "boot-pi5-feed-refuse.img",
    "boot-pi5-feed-break.img",
    "boot-pi5-feed-stop.img",
    "boot-pi5-feed-stop-hang.img",
    "boot-pi5-feed-stop-break.img",
];

fn feed_programs(
    init: &'static [&'static str],
    wdog: &'static [&'static str],
    ramfs: bool,
) -> Vec<ImageProgram> {
    let mut programs = qemu_programs().to_vec();
    programs[0] = ("init", "init", INIT_STACK_SIZE, init);
    for p in &mut programs {
        if p.1 == "wdog" {
            p.3 = wdog;
        }
        if p.1 == "ramfs" && ramfs {
            p.3 = &["break-exit-late"];
        }
    }
    programs
}

/// The time of the watchdog that the feed sets, and the planted stop of the probe.
const WDOG_MS: u64 = 15_000;
const HELD_STOP_MS: u64 = 20_000;

/// The number before ` ms` in the line that starts with `prefix`.
fn said_ms(line: &str, prefix: &str) -> Option<u64> {
    line.strip_prefix(prefix)?.strip_suffix(" ms")?.parse().ok()
}

/// The model of the board's watchdog over a stop of the system that init held: no two feeds, and
/// no feed and the end of the hold, lie more than `WDOG_MS` apart, init's stop ran to its end,
/// and the last feed, which the power service gives at its own notice, comes less than `WDOG_MS`
/// before that end.
fn check_long_stop(lines: &[String]) -> Result<(), String> {
    let over = lines
        .iter()
        .position(|l| said_ms(l, "init: the planted stop is over at ").is_some())
        .ok_or("pi5-feed: the planted stop did not end")?;
    let end = said_ms(&lines[over], "init: the planted stop is over at ").unwrap_or(0);
    let mut times = fed_times(&lines[..over]);
    times.push(end);
    let gap = times.windows(2).map(|w| w[1].saturating_sub(w[0])).max();
    let gap = gap.ok_or("pi5-feed: no feed before the stop ended")?;
    if gap > WDOG_MS {
        return Err(format!(
            "pi5-feed: the watchdog bites, {gap} ms pass with no feed in the stop"
        ));
    }
    let took = lines
        .iter()
        .find_map(|l| said_ms(l, "init: stopped in "))
        .ok_or("pi5-feed: init did not finish the stop")?;
    if took < HELD_STOP_MS {
        return Err(format!(
            "pi5-feed: the stop took {took} ms, the probe held none"
        ));
    }
    let notice = lines
        .iter()
        .position(|l| l == "init: stopping power")
        .ok_or("pi5-feed: init did not stop the power service")?;
    let last = fed_times(&lines[notice..])
        .last()
        .copied()
        .ok_or("pi5-feed: the power service did not feed at its notice")?;
    // The hold ends `HELD_STOP_MS` after the stop began, and the stop took `took`.
    let stopped = end.saturating_sub(HELD_STOP_MS) + took;
    let left = stopped.saturating_sub(last);
    if left >= WDOG_MS {
        return Err(format!(
            "pi5-feed: the watchdog bites, the stop ends {left} ms after the last feed"
        ));
    }
    Ok(())
}

/// The guest times (ms) of the lines `power: fed N at MS ms`.
fn fed_times(lines: &[String]) -> Vec<u64> {
    lines
        .iter()
        .filter_map(|l| {
            let rest = l.strip_prefix("power: fed ")?;
            let (_, at) = rest.split_once(" at ")?;
            at.strip_suffix(" ms")?.trim().parse().ok()
        })
        .collect()
}

fn fed_in(times: &[u64], from: u64, to: u64) -> usize {
    times.iter().filter(|&&t| t >= from && t <= to).count()
}

/// `cargo xtask pi5-feed [breaks]`: the rule that the power service feeds the watchdog only on
/// init's answer to its last HEARTBEAT with status 0 and while the limit from the boot has not
/// passed, on QEMU, with a counter standing for the register (`feed-counter`; a line a feed).
/// Six things: a stop of the system of 20 s, longer than the watchdog's time, keeps the feed and
/// ends; a hung init in such a stop stops the feed; a hung init stops the feed (and one that refuses every heartbeat); a program at
/// level 31 that keeps the CPU does not; a thread above the service on its CPU does; a restart of
/// the file service does not. `breaks` runs the init that refuses with the planted fault
/// `break-feed-unanswered`, and the long stop with `break-wdog-early-stop` (the power service
/// stops with the others), and wants both to fail.
pub fn feed(args: &[String]) -> Result<(), String> {
    let breaks = args.first().is_some_and(|a| a == "breaks");
    LIMIT_FILE
        .set(limit_bytes(0))
        .map_err(|_| "pi5-feed: the limit is set twice")?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    const INIT: &[&str] = &["table-pi5", "pi5-qemu", "pi5-feed-probe"];
    const INIT_HANG: &[&str] = &[
        "table-pi5",
        "pi5-qemu",
        "pi5-feed-probe",
        "break-heartbeat-hang",
    ];
    const INIT_REFUSE: &[&str] = &[
        "table-pi5",
        "pi5-qemu",
        "pi5-feed-probe",
        "break-heartbeat-refuse",
    ];
    // The init that stops answering: the feed stops at 40 s of the boot, and stays stopped.
    let stopped = |image: &'static str,
                   init: &'static [&'static str],
                   wdog: &'static [&'static str]|
     -> Result<u64, String> {
        let programs: &'static [ImageProgram] =
            Box::leak(feed_programs(init, wdog, false).into_boxed_slice());
        let mut run = boot(image, programs, 1)?;
        let driven = run.expect_line(
            "a feed after 36 s of the boot",
            |l| {
                fed_times(&[l.to_string()])
                    .first()
                    .is_some_and(|&t| t >= 36_000)
            },
            std::time::Duration::from_secs(120),
        );
        // The guest runs on after 40 s with no line from the service; the wait is wall time.
        let _ = run.expect("no such line", std::time::Duration::from_secs(30));
        let outcome = run.stop();
        driven?;
        // The feed times; the caller judges the last of them.
        Ok(fed_times(&outcome.lines).last().copied().unwrap_or(0))
    };
    // A feed stops with init's answers at 40 s: the last one lies between 38 s and 42 s.
    let stops_with_init = |last: u64| -> Result<(), String> {
        if last >= 42_000 {
            Err(format!(
                "the feed went on after init stopped answering: last at {last} ms"
            ))
        } else if last < 38_000 {
            Err(format!(
                "the feed stopped before init did: last at {last} ms"
            ))
        } else {
            Ok(())
        }
    };
    // A reset asked from the shell, with the planted long stop: the lines up to the exit of the
    // machine, or for 30 s of wall time when init hangs.
    let long_stop = |image: &'static str,
                     init: &'static [&'static str],
                     ends: bool|
     -> Result<Vec<String>, String> {
        let programs: &'static [ImageProgram] =
            Box::leak(feed_programs(init, &["feed-counter"], false).into_boxed_slice());
        let mut run = boot(image, programs, 1)?;
        let driven = (|| {
            run.expect("# ", BOOT_TIMEOUT)?;
            run.send("touch /run/reboot")?;
            if ends {
                run.expect_line(
                    "the time of init's stop",
                    |l| said_ms(l, "init: stopped in ").is_some(),
                    std::time::Duration::from_secs(90),
                )?;
            } else {
                run.expect("init: the planted hang", std::time::Duration::from_secs(60))?;
                let _ = run.expect("no such line", std::time::Duration::from_secs(30));
            }
            Ok::<(), String>(())
        })();
        let outcome = run.stop();
        driven?;
        Ok(outcome.lines)
    };
    const INIT_HOLD: &[&str] = &["table-pi5", "pi5-qemu", "pi5-hold-stop"];
    const INIT_HOLD_HANG: &[&str] = &["table-pi5", "pi5-qemu", "pi5-hang-stop"];
    const INIT_EARLY: &[&str] = &[
        "table-pi5",
        "pi5-qemu",
        "pi5-hold-stop",
        "break-wdog-early-stop",
    ];
    if breaks {
        stop_probes(true)?;
        match check_long_stop(&long_stop(FEED_IMAGES[6], INIT_EARLY, true)?) {
            Err(e) if e.contains("the watchdog bites") => {
                println!("pi5-feed breaks: the power service that stops early is caught ({e})")
            }
            Err(e) => return Err(format!("pi5-feed breaks: the run failed: {e}")),
            Ok(()) => return Err("pi5-feed breaks: the early stop of the feed went unseen".into()),
        }
        const WDOG_BREAK: &[&str] = &["feed-counter", "break-feed-unanswered"];
        // Only the sign of the planted fault counts as caught: the feed goes on past 42 s. A failed
        // build, a failed boot or a feed that stopped early is an error of the probe.
        return match stopped(FEED_IMAGES[3], INIT_REFUSE, WDOG_BREAK) {
            Ok(last) if last >= 42_000 => {
                println!("pi5-feed breaks: the feed with no answer is caught (feeds to {last} ms)");
                Ok(())
            }
            Ok(last) => Err(format!(
                "pi5-feed breaks: the feed on no answer stopped at {last} ms; the fault went unseen"
            )),
            Err(e) => Err(format!("pi5-feed breaks: the run failed: {e}")),
        };
    }
    stop_probes(false)?;
    // A stop of the system longer than the watchdog's time, and the same with an init that
    // hangs in it.
    check_long_stop(&long_stop(FEED_IMAGES[4], INIT_HOLD, true)?)?;
    println!("pi5-feed: the feed lasts through a stop of 20 s, and the stop ends");
    let lines = long_stop(FEED_IMAGES[5], INIT_HOLD_HANG, false)?;
    let hung = lines
        .iter()
        .find_map(|l| said_ms(l, "init: the planted hang in the stop at "))
        .ok_or("pi5-feed: init did not hang in the stop")?;
    let fed = fed_times(&lines);
    let last = fed.last().copied().unwrap_or(0);
    // The feed comes every 250 ms; a loaded host may hold the service back for a few beats.
    if last > hung + 1_000 || last + 3_000 < hung {
        return Err(format!(
            "pi5-feed: init hung at {hung} ms of the stop, the last feed at {last} ms"
        ));
    }
    println!("pi5-feed: an init that hangs in the stop stops the feed");
    // 1. A hung init (it blocks in its answer) and an init that refuses.
    stops_with_init(stopped(FEED_IMAGES[1], INIT_HANG, &["feed-counter"])?)?;
    println!("pi5-feed: a hung init stops the feed");
    stops_with_init(stopped(FEED_IMAGES[2], INIT_REFUSE, &["feed-counter"])?)?;
    println!("pi5-feed: an init that refuses stops the feed");
    // 2 to 4, on 4 CPUs. A program at level 31, the top of the programs, with a thread on each CPU
    // that spins for 20 s from 6 s (`probe-load`); a thread above the service on its CPU for
    // 0.7 s from 28 s; the file service ended at 30 s and started again.
    let programs: &'static [ImageProgram] = Box::leak(
        feed_programs(INIT, &["feed-counter", "probe-above", "probe-load"], true)
            .into_boxed_slice(),
    );
    let mut run = boot(FEED_IMAGES[0], programs, 4)?;
    let driven = (|| {
        run.expect("# ", BOOT_TIMEOUT)?;
        run.send("while :; do :; done &")?;
        run.send("while :; do :; done &")?;
        // The power service asks for a reset when ten looks in a row have found the file service
        // gone, some 13 s after its end: the wait stops short of that, so that no second boot is
        // needed, and an image that arms the watchdog runs with `-no-reboot`.
        run.expect_line(
            "a feed after 41 s of the boot",
            |l| {
                fed_times(&[l.to_string()])
                    .first()
                    .is_some_and(|&t| t >= 41_000)
            },
            std::time::Duration::from_secs(150),
        )
        .map(drop)
    })();
    let outcome = run.stop();
    driven?;
    let times = fed_times(&outcome.lines);
    let check = |what: &str, ok: bool| -> Result<(), String> {
        if ok {
            Ok(())
        } else {
            Err(format!("pi5-feed: {what}; feeds at {times:?}"))
        }
    };
    check(
        "a program at level 31 on every CPU stopped the feed",
        fed_in(&times, 8_000, 24_000) >= 56,
    )?;
    // Each load thread says how long the kernel let it run on its own CPU: the loops held them all.
    for cpu in 0..4 {
        let prefix = format!("power: probe, load thread {cpu} on cpu {cpu} ran ");
        let ran = outcome
            .lines
            .iter()
            .find_map(|l| {
                let rest = l.strip_prefix(prefix.as_str())?;
                rest.split_once(" ms of ")?.0.parse::<u64>().ok()
            })
            .ok_or(format!(
                "pi5-feed: the load thread of cpu {cpu} did not report"
            ))?;
        check(
            &format!("the load of cpu {cpu} ran only {ran} ms of its 20000"),
            ran >= 16_000,
        )?;
    }
    println!(
        "pi5-feed: a program at level 31 that keeps every CPU for 20 s does not stop the feed"
    );
    // The thread above the service says when it spun; no feed falls in between, and feeds go on
    // before and after.
    let spun = outcome
        .lines
        .iter()
        .find_map(|l| {
            let rest = l.strip_prefix("power: probe, the thread above the service spun from ")?;
            let (from, to) = rest.split_once(" ms to ")?;
            Some((
                from.parse::<u64>().ok()?,
                to.strip_suffix(" ms")?.parse::<u64>().ok()?,
            ))
        })
        .ok_or("pi5-feed: the thread above the service did not spin")?;
    check(
        "the thread above the service did not stop the feed",
        fed_in(&times, spun.0 + 50, spun.0 + 690) == 0 && spun.1 - spun.0 >= 690,
    )?;
    check(
        "the feed did not come back after the thread above",
        fed_in(&times, spun.0.saturating_sub(2_000), spun.0) >= 6
            && fed_in(&times, spun.0 + 720, spun.0 + 2_700) >= 6,
    )?;
    println!("pi5-feed: a thread above the service on its CPU stops the feed, and it comes back");
    check(
        "the restart of the file service stopped the feed",
        fed_in(&times, 32_000, 40_000) >= 20,
    )?;
    println!("pi5-feed: a restart of the file service does not stop the feed");
    Ok(())
}

/// The programs of the QEMU image whose file service ends 30 s after the boot.
fn files_lost_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = qemu_programs().to_vec();
        for p in &mut programs {
            if p.1 == "ramfs" {
                p.3 = &["break-exit-late"];
            }
        }
        programs
    })
}

/// The file service is gone (it is never restarted): after ten looks that fail the power service
/// asks init for the shutdown, once, and the machine resets. A slow start of the file service
/// does not do that (the host tests of `wdog` hold the rule; here the boot of the service passes
/// first).
fn files_lost(kernel: &Artifacts) -> Result<(), String> {
    let image = build_boot_image(FILES_LOST_IMAGE, files_lost_programs(), BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let driven = (|| {
        run.expect("power: feeding the watchdog every 250 ms", BOOT_TIMEOUT)?;
        run.expect(
            "power: the file service is gone, asking init for a reset",
            std::time::Duration::from_secs(90),
        )?;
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
    driven.and(qemu::expect_system_reset(&outcome.lines))?;
    for line in [
        "power: the file service is gone",
        "init: stopping the system (reset)",
    ] {
        let n = outcome.lines.iter().filter(|l| l.contains(line)).count();
        if n != 1 {
            return Err(format!(
                "pi5-dialog: {line:?} appears {n} times, once is the rule"
            ));
        }
    }
    println!("pi5-dialog: a dead file service ends in one SHUTDOWN and a reset");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every image that `cargo xtask pi5` builds for the board.
    fn board_images() -> Vec<(&'static str, &'static [ImageProgram])> {
        let mut list = vec![
            (IMAGE, programs()),
            (SCREEN_IMAGE, screen_programs()),
            (WAKE_IMAGE, wake_programs()),
            (GPIO_IMAGE, gpio_programs()),
            (GPIO_MEASURE_IMAGE, gpio_measure_programs()),
            (CTL_IMAGE, ctl_programs()),
            (RP1_IMAGE, rp1_programs()),
            (RP1_PHY_IMAGE, rp1_phy_programs(false)),
            (RP1_PHY_RO_IMAGE, rp1_phy_programs(true)),
            (GEM_PROBE_IMAGE, gem_probe_programs()),
            (GEM_IMAGE, gem_net_programs()),
            (BREAK_INIT_IMAGE, break_init_programs()),
            (BREAK_POWER_IMAGE, break_power_programs()),
            (SHELL_NET_IMAGE, shell_net_programs()),
            (
                crate::debug_image::PI5_IMAGE,
                crate::debug_image::pi5_programs(),
            ),
        ];
        for variant in [
            GemVariant::Die,
            GemVariant::Poll,
            GemVariant::NoIack,
            GemVariant::Faults,
            GemVariant::Cycle,
            GemVariant::CycleRp1,
            GemVariant::CycleBoth,
        ] {
            list.push((GEM_IMAGE, gem_variant_programs(variant)));
        }
        for probe in StopProbe::ALL {
            list.push((probe.image(), probe.programs(false)));
        }
        list.extend(fb::board_images());
        list.extend(uc::board_images());
        list.extend(v3d::board_images());
        list.extend([
            (SD_IMAGE, sd_read_programs()),
            (RADIO_IMAGE, radio_programs()),
            (RADIO_BOARD_IMAGE, crate::radio_power::board_programs()),
            (WLAN_IMAGE, wlan_programs()),
            (CALL_COST_IMAGE, call_cost_programs()),
        ]);
        list
    }

    /// The images of the board that do not arm the kernel's watchdog, each with the reason why an
    /// armed one would spoil its experiment. None needs that today: the probes of a hung init,
    /// of a hung power service and of a long stop are ended by the firmware's watchdog after
    /// 15 s, long before the 30 s of the kernel's.
    const UNARMED: [(&str, &str); 0] = [];

    /// The images of `pi5.rs` and `pi5/` that run on QEMU alone.
    const QEMU_ONLY: [&str; 40] = [
        "boot-pi5-qemu.img",
        "boot-pi5-call-cost-qemu.img",
        "boot-pi5-rp1-qemu.img",
        "boot-pi5-rp1-phy-qemu.img",
        "boot-pi5-rp1-beat.img",
        "boot-pi5-rp1-beat-break.img",
        "boot-pi5-rp1-fifo.img",
        "boot-pi5-rp1-fifo-break.img",
        "boot-pi5-rp1-break-qemu.img",
        "boot-pi5-shell-net-qemu.img",
        "boot-pi5-shell-net-break.img",
        "boot-pi5-files-lost.img",
        "boot-pi5-no-lend.img",
        "boot-pi5-feed-load.img",
        "boot-pi5-feed-hang.img",
        "boot-pi5-feed-refuse.img",
        "boot-pi5-feed-break.img",
        "boot-pi5-feed-stop.img",
        "boot-pi5-feed-stop-hang.img",
        "boot-pi5-feed-stop-break.img",
        "boot-pi5-fb-break.img",
        "boot-pi5-v3d-probe-qemu.img",
        "boot-pi5-v3d-probe-break.img",
        "boot-pi5-fb-16.img",
        "boot-pi5-fb-32.img",
        "boot-pi5-fb-720.img",
        "boot-pi5-sd-read-qemu.img",
        "boot-pi5-sd-read-break.img",
        "boot-pi5-sd-read-part.img",
        "boot-pi5-wlan-qemu.img",
        "boot-pi5-wlan-break.img",
        "boot-pi5-uc-probe-qemu.img",
        "boot-pi5-uc-cached-qemu.img",
        "boot-pi5-uc-time-qemu.img",
        "boot-pi5-radio-power.img",
        "boot-pi5-radio-power-break.img",
        "boot-pi5-radio-board-qemu.img",
        "boot-pi5-radio-board-break.img",
        "boot-pi5-radio-board-fail.img",
        "boot-pi5-radio-board-agent.img",
    ];

    /// An image for the board arms the kernel's watchdog, or stands on the list with a reason.
    #[test]
    fn every_image_of_the_board_arms_the_watchdog_or_says_why_not() {
        for (name, programs) in board_images() {
            let armed = crate::armed::is_armed(&crate::armed::arm(programs));
            let listed = UNARMED.iter().any(|(n, why)| *n == name && !why.is_empty());
            assert!(
                armed != listed,
                "{name}: armed {armed}, on the list of the unarmed {listed}"
            );
        }
    }

    /// No image of these files escapes the two lists above.
    #[test]
    fn every_image_name_is_of_the_board_or_of_qemu() {
        let board = board_images();
        for source in [
            include_str!("pi5.rs"),
            include_str!("pi5/fb.rs"),
            include_str!("pi5/uc.rs"),
            include_str!("radio_power.rs"),
            include_str!("pi5/v3d.rs"),
        ] {
            for name in source.split('"').filter(|w| {
                w.starts_with("boot-pi5") && w.ends_with(".img") && !w.contains([' ', '*'])
            }) {
                assert!(
                    board.iter().any(|(n, _)| *n == name) || QEMU_ONLY.contains(&name),
                    "{name}"
                );
            }
        }
        // A new file of `pi5/` has to stand in the list of sources above.
        let files = std::fs::read_dir(crate::root().join("xtask/src/pi5")).unwrap();
        assert_eq!(files.count(), 3);
    }

    #[test]
    fn the_command_line_of_the_debug_image_holds_the_key() {
        assert_eq!(debug_cmdline(None), Ok(CMDLINE.to_owned()));
        assert_eq!(
            debug_cmdline(Some("ssh-ed25519 AAAA me@host\n")),
            Ok(format!("{CMDLINE} stafeto.ssh_key=ssh-ed25519 AAAA"))
        );
        assert!(debug_cmdline(Some("ssh-rsa AAAA me@host")).is_err());
        assert!(debug_cmdline(Some("no public key")).is_err());
    }

    #[test]
    fn tryboot_txt_names_the_files_the_address_and_the_watchdog() {
        let t = tryboot_txt(12, false, false);
        assert!(!t.contains("force_turbo"));
        assert!(!t.contains("pciex4_reset"));
        assert!(tryboot_txt(12, false, true).contains("pciex4_reset=0\n"));
        assert!(tryboot_txt(12, true, false).contains("arm_freq=2400\nforce_turbo=1\n"));
        assert!(t.contains("kernel=stafeto-kernel.img\n"));
        assert!(t.contains("initramfs stafeto-initrd.img 0x10000000\n"));
        assert!(t.contains("kernel_watchdog_timeout=12\n"));
        assert!(t.contains("os_check=0\n"));
        assert!(t.contains("cmdline=stafeto-cmdline.txt\n"));
        assert_eq!(CMDLINE, "stafeto.panic=reset");
        assert!(t.lines().all(|l| !l.starts_with("config")));
    }

    #[test]
    fn the_probe_image_has_the_probe_and_its_own_table() {
        assert_eq!(rp1_programs()[0].3, ["table-pi5", "pi5-rp1"]);
        assert_eq!(
            rp1_qemu_programs()[0].3,
            ["table-pi5", "pi5-qemu", "pi5-rp1"]
        );
        for list in [rp1_programs(), rp1_qemu_programs()] {
            assert_eq!(list.iter().filter(|p| p.1 == "rp1-probe").count(), 1);
            assert!(list.iter().any(|p| p.1 == "wdog"));
        }
        assert_eq!(RP1_LIMIT, 120);
        let rw = rp1_phy_programs(false);
        let ro = rp1_phy_programs(true);
        assert_eq!(rw[0].3, ["table-pi5", "pi5-rp1-phy"]);
        assert!(rw.iter().any(|p| p.1 == "rp1" && p.3.is_empty()));
        assert!(ro.iter().any(|p| p.1 == "rp1" && p.3 == ["read-only"]));
        assert!(rp1_phy_qemu_programs()[0].3.contains(&"pi5-qemu"));
        assert!(
            rp1_break_qemu_programs()
                .iter()
                .any(|p| p.3 == ["break-ignore-link"])
        );
    }

    #[test]
    fn the_limit_is_a_file_of_the_image() {
        assert_eq!(limit_bytes(600), b"600\n");
        assert_eq!(limit_bytes(0), b"0\n");
    }

    #[test]
    fn the_firmware_slot_is_found_once_and_named_by_its_offsets() {
        let mut image = vec![1; 100];
        image.extend(cyw::slot::empty());
        let line = slot_lines(&image).unwrap();
        assert!(line.contains("firmware at byte 4196,"), "{line}");
        assert!(line.contains("settings at byte 659556,"), "{line}");
        assert!(slot_lines(&image[..200]).is_err(), "a slot that is cut");
        assert!(slot_lines(&[1; 100]).is_err(), "no slot");
        image.extend(cyw::slot::MARK);
        assert!(slot_lines(&image).is_err(), "two slots");
    }

    #[test]
    fn the_country_is_written_into_its_two_bytes_of_the_slot() {
        let mut image = vec![1; 100];
        image.extend(cyw::slot::empty());
        let before = image.clone();
        name_country(&mut image, "DE").unwrap();
        let at = 100 + cyw::slot::COUNTRY_AT;
        assert_eq!(&image[at..at + 2], b"DE");
        image[at..at + 2].fill(0);
        assert!(image == before, "another byte of the image changed");
        assert!(name_country(&mut [1; 100], "DE").is_err(), "no slot");
    }

    #[test]
    fn the_image_has_the_boards_table_and_no_virtio_driver() {
        let programs = programs();
        assert_eq!(programs[0].3, ["table-pi5"]);
        assert!(programs.iter().all(|p| p.0 != "virtio-rng"));
        assert!(programs.iter().any(|p| p.0 == "entropy"));
    }
}
