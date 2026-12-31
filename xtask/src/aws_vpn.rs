// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The image kind `vpn` of `cargo xtask aws image --kind vpn` (#886): the root disk of the VPN
//! server and nothing else. The disk holds the loader of the VPN image (the identity of the server
//! from NitroTPM), the kernel and a boot image of seven programs: init, the console's driver, the
//! RAM files, the entropy service, the network service with the ENA, the tunnel service and the
//! power button's service. The root is sealed: the boot image is the whole system, the disk is read
//! by the firmware and the loader before the kernel starts and no program of the image opens a block
//! device afterwards. There is no data volume, no SSH and no shell, and nothing on the network but
//! the tunnel's UDP port reaches a program.
//!
//! `--plan` builds the disk on this machine, runs the checks of the image, prints the sizes, the
//! programs and the call of `ec2 register-image` with its options (`--tpm-support v2.0`,
//! `--imds-support v2.0`), and calls no AWS service: nothing is uploaded or registered. Without
//! `--plan` the disk goes up as one snapshot and is registered under the name
//! `stafeto-vpn-<session>`. `cargo xtask vpn-writes` is the proof that a boot, a handshake, a
//! restart of the tunnel service and the stop of the system send no write request to the disk.
//!
//! A release stages the same disk beside the disks of the main image ([`stage_release_disk`]) and
//! `cargo xtask aws release VERSION` registers it as `stafeto-vpn-VERSION` (`aws_release`).

use super::*;
use crate::{BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, UART_STACK_SIZE, build_boot_image};

/// The programs of the image, in the order of the boot image.
pub(crate) const PROGRAMS: [ImageProgram; 7] = [
    ("init", "init", INIT_STACK_SIZE, &["table-aws-vpn"]),
    ("uart", "uart", UART_STACK_SIZE, &[]),
    ("ramfs", "ramfs", crate::RAMFS_STACK_SIZE, &[]),
    (
        "entropy",
        "entropy",
        crate::entropy::ENTROPY_STACK_SIZE,
        &[],
    ),
    ("netd", "netd", crate::net::NETD_STACK_SIZE, &["boot-peers"]),
    ("wgd", "wgd", 512 * 1024, &["boot-peers"]),
    ("power", "power", 32 * 1024, &[]),
];

/// The programs that serve a block device, keep files on one or run on top of one. None is in the
/// image, and `check_programs` refuses a list that has one.
const DISK_PROGRAMS: [&str; 9] = [
    "nvme-blk",
    "virtio-blk",
    "mem-blk",
    "datafsd",
    "layerd",
    "pkgd",
    "datakey",
    "pkg",
    "layer",
];

/// The programs of a shell and of a server that logs in: not in the image.
const SHELL_PROGRAMS: [&str; 6] = [
    "ash-launcher",
    "busybox-probe",
    "dropbear",
    "tty",
    "posix-process-service",
    "pipe",
];

/// The files of the boot image that are no programs: the table of the files of the RAM file
/// service, `/etc/netd.conf` and the notices and licences of what the image holds. The image has
/// no account files: none of its programs reads one.
fn is_data_file(name: &str) -> bool {
    [
        "rootfs",
        "netd.conf",
        "ENA-NOTICE",
        "THIRD-PARTY-NOTICES",
        "stafeto-source",
    ]
    .contains(&name)
        || name.starts_with("stafeto-notice-")
        || name.starts_with("crate-licence-")
}

/// The files of licences the image must hold, besides the notices of the crates.
const LICENCE_FILES: [&str; 6] = [
    "/usr/share/licenses/stafeto/LICENSE",
    "/usr/share/licenses/stafeto/LICENSE-MIT",
    "/usr/share/licenses/stafeto/LICENSE-GCC-exception-3.1",
    "/usr/share/licenses/stafeto/relibc-THIRD-PARTY-NOTICES",
    crate::rootfs::SOURCE_OFFER,
    crate::rootfs::ENA_NOTICE,
];

/// The crates from outside the tree that the programs of the image, the kernel and the loader
/// link, each as `name version` (tools/check-licenses.py).
fn linked_crates() -> Result<Vec<String>, String> {
    let out = Command::new("python3")
        .arg("-B")
        .arg(crate::root().join("tools/check-licenses.py"))
        .arg("--crates")
        .args(PROGRAMS.iter().map(|p| p.1))
        .args(["kernel", "efi-loader"])
        .current_dir(crate::root())
        .output()
        .map_err(|e| format!("check-licenses --crates: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "check-licenses --crates: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect())
}

/// The crates of `crates` with no section in `notices` (`name version (where): licence`).
fn without_notice<'a>(notices: &str, crates: &'a [String]) -> Vec<&'a str> {
    crates
        .iter()
        .filter(|c| {
            let title = format!("{c} (");
            !notices.lines().any(|line| line.starts_with(&title))
        })
        .map(String::as_str)
        .collect()
}

/// Fails unless the boot image holds the licence files and the notices of every linked crate.
fn check_notices(image: &bootimg::BootImage<'_>) -> Result<(), String> {
    let table = image
        .files()
        .find(|f| f.name == "rootfs")
        .ok_or("vpn image: no table of files")?;
    let table = bootimg::rootfs::Rootfs::parse(table.data, image.count())
        .map_err(|e| format!("vpn image: {e}"))?;
    let read = |path: &str| {
        table
            .find(path)
            .and_then(|n| image.file_at(table.entry(n as u32).file))
            .filter(|f| !f.data.is_empty())
            .ok_or_else(|| format!("vpn image: no {path}"))
    };
    for path in LICENCE_FILES {
        read(path)?;
    }
    let notices = read("/usr/share/licenses/stafeto/relibc-THIRD-PARTY-NOTICES")?;
    let notices = String::from_utf8_lossy(notices.data);
    let crates = linked_crates()?;
    if crates.is_empty() {
        return Err("vpn image: no linked crate was found".into());
    }
    let missing = without_notice(&notices, &crates);
    if !missing.is_empty() {
        return Err(format!("vpn image: no notice of {}", missing.join(", ")));
    }
    Ok(())
}

/// What the options of the command say.
struct Options {
    plan: bool,
    session: Option<String>,
}

fn options(args: &[String]) -> Result<Options, String> {
    let usage = "usage: cargo xtask aws image --kind vpn [--plan] [--session ID]";
    let mut rest = args.iter();
    let mut found = Options {
        plan: false,
        session: None,
    };
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--kind" => {
                if rest.next().map(String::as_str) != Some("vpn") {
                    return Err(usage.into());
                }
            }
            "--plan" => found.plan = true,
            "--session" => found.session = Some(rest.next().ok_or(usage)?.clone()),
            other => {
                return Err(format!(
                    "{other}: the image kind vpn takes no such option; {usage}"
                ));
            }
        }
    }
    Ok(found)
}

/// Whether the command is the plan of the VPN image (it makes no AWS call, the startup sweep included).
pub(super) fn is_plan(args: &[String]) -> bool {
    flag(args, "--kind").as_deref() == Some("vpn") && args.iter().any(|a| a == "--plan")
}

/// The programs of the list are the ones the image is meant to have and no program of a disk or of
/// a shell is among them. The programs are the files of the boot image: this is the row of the image
/// checks that says no program of the image holds a handle with write rights to a block device
/// (init gives a handle to a device only to the record whose table entry has a window or a
/// binding of it, and no record of the table of the image maps an NVMe function: `table::aws`,
/// the test `the_vpn_table_has_the_tunnel_and_no_disk`).
pub(crate) fn check_programs(names: &[&str]) -> Result<(), String> {
    for name in names {
        if DISK_PROGRAMS.contains(name) {
            return Err(format!(
                "vpn image: the program {name} serves or keeps files on a block device"
            ));
        }
        if SHELL_PROGRAMS.contains(name) {
            return Err(format!(
                "vpn image: the program {name} belongs to a shell or a login"
            ));
        }
    }
    let want: Vec<&str> = PROGRAMS.iter().map(|p| p.0).collect();
    let mut got: Vec<&str> = names.to_vec();
    got.sort_unstable();
    let mut sorted = want.clone();
    sorted.sort_unstable();
    if got != sorted {
        return Err(format!(
            "vpn image: the programs are {got:?}, the image has {sorted:?}"
        ));
    }
    Ok(())
}

/// The check of the built boot image at `path`: its files are the programs of the image.
pub(crate) fn check_image(path: &Path) -> Result<Vec<String>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let image =
        bootimg::BootImage::parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    let names: Vec<&str> = image
        .files()
        .map(|f| f.name)
        .filter(|n| !is_data_file(n))
        .collect();
    check_programs(&names)?;
    check_notices(&image)?;
    crate::net_try::check_built(path)?;
    Ok(image
        .files()
        .map(|f| format!("{} {} bytes", f.name, f.data.len()))
        .collect())
}

/// Builds the boot image of `programs` with the loader of `loader_features` and the disk of
/// them at `out`; the result is the boot image.
pub(crate) fn build_disk(
    name: &'static str,
    programs: &'static [ImageProgram],
    loader_features: &[&str],
    out: &Path,
) -> Result<PathBuf, String> {
    // The notices of the image are written by the build of relibc.
    crate::relibc()?;
    let kernel = build(Variant::Normal)?;
    let boot_image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let a = Artifacts {
        boot_image: boot_image.clone(),
        ..kernel
    };
    let loader = efi::build_loader(loader_features)?;
    efi::make_disk(&loader, &a, out)?;
    Ok(boot_image)
}

/// The call of `ec2 register-image` the image makes: the root snapshot alone, NitroTPM and IMDSv2.
fn registration(s: &Session, snap: &str, name: &str) -> Vec<String> {
    register_args(s, snap, None, name, true)
}

/// The name of the public image of release `version`.
pub(super) fn release_name(version: &str) -> String {
    format!("stafeto-vpn-{version}")
}

/// The description of the public image of release `version`.
fn release_description(version: &str) -> String {
    format!(
        "stafeto VPN server {version}: WireGuard on arm64, up to 8 devices, no SSH and no shell. Guide: https://github.com/stafeto/stafeto/blob/v{version}/docs/vpn.md"
    )
}

/// The call of `ec2 register-image` of the release image: the registration of the image with the
/// name of the release and its description. The tags of `s` carry the version, which keeps the
/// image from `clean` and `sweep`.
pub(super) fn release_registration(s: &Session, snap: &str, version: &str) -> Vec<String> {
    let mut args = registration(s, snap, &release_name(version));
    args.extend(["--description".to_owned(), release_description(version)]);
    args
}

/// Builds the boot image and the disk of the VPN image at `disk` and runs the checks of the image.
fn build_checked(disk: &Path) -> Result<(PathBuf, Vec<String>), String> {
    let boot_image = build_disk("boot-aws-vpn.img", &PROGRAMS, &["vpn-identity"], disk)?;
    crate::armed::require(disk)?;
    let files = check_image(&boot_image)?;
    Ok((boot_image, files))
}

/// The disk of the VPN image for a release, at `disk` (`aws_release::stage_disks`); the result is
/// its boot image.
pub(super) fn stage_release_disk(disk: &Path) -> Result<PathBuf, String> {
    let (boot_image, _) = build_checked(disk)?;
    Ok(boot_image)
}

pub(crate) fn sha256_hex(path: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let mut file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(crate::layer_seal::hex(&hash.finalize().into()))
}

pub(crate) fn run(args: &[String]) -> Result<(), String> {
    crate::armed::refuse_off("aws image --kind vpn")?;
    let o = options(args)?;
    crate::local_relibc::refuse()?;
    crate::relibc()?;
    let session = match (&o.session, o.plan) {
        (Some(id), _) => Session::open(Some(id.clone()))?,
        // The plan has no session on disk: the tags it prints name the session `0`.
        (None, true) => Session {
            id: "0".to_owned(),
            dir: crate::target_dir().join("vpn-image"),
            version: None,
        },
        (None, false) => Session::open(None)?,
    };
    std::fs::create_dir_all(&session.dir).map_err(|e| e.to_string())?;
    let disk = session.dir.join("disk.raw");
    let (boot_image, files) = build_checked(&disk)?;
    let boot_len = std::fs::metadata(&boot_image)
        .map_err(|e| e.to_string())?
        .len();
    let disk_len = std::fs::metadata(&disk).map_err(|e| e.to_string())?.len();
    println!(
        "vpn image: boot image {boot_len} bytes, disk {disk_len} bytes, sha256 {}",
        sha256_hex(&disk)?
    );
    println!("vpn image: {} files of the boot image:", files.len());
    for f in &files {
        println!("vpn image:   {f}");
    }
    let call = registration(
        &session,
        "snap-PLAN",
        &format!("stafeto-vpn-{}", session.id),
    );
    if o.plan {
        println!("vpn image: plan: nothing is uploaded or registered; the call would be:");
        println!("vpn image:   aws {}", call.join(" "));
        return Ok(());
    }
    let snap = direct_snapshot(&session, &disk, "vpn")?;
    let args = registration(&session, &snap, &format!("stafeto-vpn-{}", session.id));
    let name = format!("stafeto-vpn-{}", session.id);
    session.note("intent", Kind::Image, &name)?;
    let ami = aws_s(&args)?;
    session.note("created", Kind::Image, &ami)?;
    println!(
        "vpn image: {} registered; session {}",
        redact(&ami),
        session.id
    );
    std::fs::write(session.dir.join("ami-vpn.txt"), &ami).map_err(|e| e.to_string())?;
    Ok(())
}

/// `cargo xtask aws image --kind vpn --plan` as a step of ci: the checks of the image and the
/// plan, on this machine.
pub(crate) fn plan_step() -> Result<(), String> {
    run(&["--kind".to_owned(), "vpn".to_owned(), "--plan".to_owned()])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names() -> Vec<&'static str> {
        PROGRAMS.iter().map(|p| p.0).collect()
    }

    #[test]
    fn a_crate_with_no_section_in_the_notices_is_found() {
        let notices = "====\nsubtle 2.6.1 (linked by wgd): BSD-3-Clause\n====\nsha2 0.11.1 (the layer): MIT\n";
        let crates: Vec<String> = ["subtle 2.6.1", "sha2 0.11.1", "subtle 2.6.2", "sha 0.11.1"]
            .iter()
            .map(|c| c.to_string())
            .collect();
        assert_eq!(
            without_notice(notices, &crates),
            ["subtle 2.6.2", "sha 0.11.1"]
        );
    }

    #[test]
    fn the_crates_of_the_tunnel_are_among_those_the_image_links() {
        let crates = linked_crates().unwrap();
        for name in [
            "x25519-dalek ",
            "curve25519-dalek ",
            "subtle ",
            "smoltcp ",
            "uefi ",
        ] {
            assert!(
                crates.iter().any(|c| c.starts_with(name)),
                "{name}: {crates:?}"
            );
        }
    }

    #[test]
    fn the_programs_of_the_image_pass_their_check() {
        check_programs(&names()).unwrap();
    }

    #[test]
    fn a_program_of_a_disk_or_a_shell_is_refused() {
        for extra in DISK_PROGRAMS.iter().chain(SHELL_PROGRAMS.iter()) {
            let mut list = names();
            list.push(extra);
            assert!(check_programs(&list).is_err(), "{extra}");
        }
        let mut short = names();
        short.pop();
        assert!(check_programs(&short).is_err());
    }

    #[test]
    fn the_files_of_the_image_have_the_netd_settings_and_no_account_database() {
        let files = crate::rootfs::files_of("boot-aws-vpn.img");
        let paths: Vec<&str> = files.iter().map(|f| f.path).collect();
        assert!(paths.contains(&"/etc/netd.conf"));
        for gone in ["/etc/passwd", "/etc/group", "/etc/shadow"] {
            assert!(!paths.contains(&gone), "{gone}");
        }
    }

    #[test]
    fn init_of_the_image_has_the_table_and_no_data_volume() {
        assert_eq!(PROGRAMS[0].3, ["table-aws-vpn"]);
        assert!(!PROGRAMS.iter().any(|p| p.3.contains(&"layered-root")));
    }

    #[test]
    fn the_registration_has_nitrotpm_imds_v2_and_the_root_alone() {
        let s = Session {
            id: "9999-1".to_owned(),
            dir: PathBuf::new(),
            version: None,
        };
        let line = registration(&s, "snap-0123456789abcdef1", "stafeto-vpn-9999-1").join(" ");
        for part in [
            "--tpm-support v2.0",
            "--imds-support v2.0",
            "--boot-mode uefi",
            "--architecture arm64",
            "--ena-support",
            "--root-device-name /dev/sda1",
            "DeviceName=/dev/sda1,Ebs={SnapshotId=snap-0123456789abcdef1",
        ] {
            assert!(line.contains(part), "{part}: {line}");
        }
        assert!(!line.contains("/dev/sdf"), "{line}");
        assert_eq!(line.matches("DeviceName=").count(), 1, "{line}");
    }

    #[test]
    fn the_release_image_has_its_name_its_description_and_the_version_tag() {
        let s = Session {
            id: "9999-2".to_owned(),
            dir: PathBuf::new(),
            version: Some("0.12.0".to_owned()),
        };
        let args = release_registration(&s, "snap-0123456789abcdef1", "0.12.0");
        let line = args.join(" ");
        for part in [
            "--name stafeto-vpn-0.12.0",
            "--tpm-support v2.0",
            "--imds-support v2.0",
            "Key=version,Value=0.12.0",
            "Key=session,Value=9999-2",
            "Key=project,Value=stafeto",
        ] {
            assert!(line.contains(part), "{part}: {line}");
        }
        let at = args.iter().position(|a| a == "--description").unwrap();
        let text = &args[at + 1];
        // EC2 takes 255 characters.
        assert!(text.len() <= 255 && text.is_ascii(), "{text}");
        assert!(text.contains("blob/v0.12.0/docs/vpn.md"), "{text}");
        assert!(crate::root().join("docs/vpn.md").is_file());
    }

    #[test]
    fn the_plan_is_asked_for_by_the_flag_and_takes_no_other_option() {
        let plan: Vec<String> = ["image", "--kind", "vpn", "--plan"]
            .map(String::from)
            .to_vec();
        assert!(is_plan(&plan));
        assert!(!is_plan(&["image".to_owned(), "--plan".to_owned()]));
        assert!(options(&["--kind", "vpn", "--public"].map(String::from)).is_err());
        assert!(
            options(&["--kind", "vpn", "--plan"].map(String::from))
                .unwrap()
                .plan
        );
    }
}
