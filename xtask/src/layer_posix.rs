// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask layer-posix [breaks]`: the POSIX layer on the layered root (tests/layer-posix) on
//! QEMU's `virt` with a virtio disk that holds a data volume made offline
//! (`data_image::make_layer_posix_volume`: the live layer 00 with marks of deletion, names that
//! shadow lower ones, an opaque directory, files of another owner and closed directories, a
//! directory whose first sixteen lower names the layer hides). The image has the RAM files (the
//! lower set of the probe: `boot-layer-posix.img`, with the programs the probe starts), the process,
//! clock and pipe services, the disk service of the volume, the data file service, the layer service
//! and the probe, a POSIX process of the root whose layer sends every path of the root but the
//! pass-through names to the layer service (the feature `layer`). The probe prints a line for each
//! check (`layer-posix: <check> ok`) and ends with `layer-posix: checks passed`.
//!
//! `ash` runs the shell of the layered root (`boot-layer-ash.img`, the same volume and lower set
//! without the programs of the C probe): BusyBox's `ash` with a script of `ls -la /etc`, reads of
//! names of the layers, a listing in which the layer hides lower names, a directory of the lower set
//! alone, a write below `/tmp` and a write the root refuses (tests/busybox, feature `ash-layer`).
//!
//! `breaks` builds the probe's layer with each deliberate break (no path routed to the layer
//! service, no session for a child) and runs the probe against it: the probe must fail, and the
//! check each break is meant for must be one of the failures.

use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, probe_kernel, qemu, run_until,
    write_boot_image_files,
};
use std::path::PathBuf;

pub(crate) const PREFIX: &str = "layer-posix: ";
pub(crate) const ENDS: &str = "init: layer-posix ended: ";
const PASSED: &str = "layer-posix: checks passed";
const IMAGE: &str = "boot-layer-posix.img";

/// The image is written under one name (the files of its lower set are the ones `rootfs::files_of`
/// lists for the name), and the jobs of one `xtask ci` run side by side in a process, so the write is
/// done one at a time and each run boots from a copy of its own.
static IMAGE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

const ASH_IMAGE: &str = "boot-layer-ash.img";
const ASH_ENDS: &str = "init: busybox-probe ended: ";

/// The size of the disk file: the layout takes 1 MiB for the table, `store` half of the rest, and the
/// data partition of 31 MiB holds the volume of the probe.
pub(crate) const DISK_BYTES: u64 = 64 << 20;

/// The longest a boot may take: the start of the volume, the index and 24 checks with their forks.
pub(crate) const LIMIT: std::time::Duration = std::time::Duration::from_secs(300);

/// The checks of the probe, in the order it runs them: the line of each is `layer-posix: <check> ok`.
pub const CHECKS: [&str; 37] = [
    "a file of the layer of the user is read",
    "a lower file is read",
    "the room of the root is the data volume's",
    "pathnames of 4000 bytes on the layered root",
    "a short relative path with a long current directory",
    "the 32nd supplementary group counts on the layered root",
    "a name of the layer shadows the lower one",
    "the names the layer deletes are gone",
    "stat of paths and the layered device",
    "access and readlink",
    "a merged directory is listed once",
    "a lower directory is listed",
    "a listing goes on over empty replies",
    "an opaque directory lists its own names",
    "paths against a merged directory",
    "paths against a lower directory",
    "the pass-through names are the services' own",
    "a path out of a pass-through directory is the root's",
    "a link below a pass-through directory is routed through the layer",
    "chdir and fchdir",
    "realpath",
    "a forked child shares the directory description",
    "a spawned program keeps the directory description",
    "an exec keeps the directory description",
    "programs of the layers",
    "a forked child binds its own identity",
    "rights of another user",
    "writes to the lower set are refused",
    "the attributes of descriptions are kept",
    "a lower link leads through the merged view",
    "a lock file below /var/lock is locked",
    "descriptions keep the device across fork and exec",
    "a description of the service has no path after exec",
    "a set-ID program is given the service's session",
    "a set-ID program keeps the genuine session and binds it",
    "the directory of the layers is hidden from programs",
    "a link into /proc is followed",
];

/// The deliberate breaks, the program each is a feature of and the check each one fails.
pub const BREAKS: [(&str, &str, &str); 8] = [
    (
        "break-layer-route",
        "layer-posix",
        "a file of the layer of the user is read",
    ),
    (
        "break-layer-clone",
        "layer-posix",
        "a forked child shares the directory description",
    ),
    // The file service expands a link that reaches the root from a descriptor itself, and its write
    // guard is off.
    (
        "break-layered-guard",
        "ramfs",
        "a link below a pass-through directory is routed through the layer",
    ),
    (
        "break-layer-statvfs",
        "layer-posix",
        "the room of the root is the data volume's",
    ),
    (
        "break-layer-fd-guard",
        "layer-posix",
        "the attributes of descriptions are kept",
    ),
    (
        "break-layer-proc-link",
        "layer-posix",
        "a link into /proc is followed",
    ),
    (
        "break-layer-unverified",
        "loader",
        "a set-ID program is given the service's session",
    ),
    // The data file service shows `/.layers` to every session, so a program sees the layers.
    (
        "break-datafs-layers-visible",
        "datafsd",
        "the directory of the layers is hidden from programs",
    ),
];

const PASSED_WRITE: &str = "layer-posix: write checks passed";
const PASSED_REREAD: &str = "layer-posix: reread checks passed";

/// The checks of the write phase (`cargo xtask layer-posix write`): the changes of names on the
/// layer, in the order the probe runs them.
pub const WRITE_CHECKS: [&str; 32] = [
    "a program starts with no record of a CLOSE",
    "a file is created and written",
    "a file of the layer is rewritten",
    "a refused slash changes nothing",
    "directories are made and removed",
    "names are deleted from the layer and from the lower set",
    "directories are removed and made again opaque",
    "an opaque directory removed or moved stays removed",
    "names are renamed inside the layer",
    "symbolic links of the layer",
    "hard links, reserved names and long paths",
    "the rights of another user on the layer",
    "a sticky directory is kept",
    "a program of the lower set is not written",
    "changes against descriptions",
    "the mode of a directory of the layer by its description",
    "two users hold files of the layer up to their limits",
    "a create or a cut refused at a limit makes no file",
    "a jump out of an open loses no number and no place",
    "a fork inside an open opens in both processes",
    "an exec or a spawn during an open takes no place of it",
    "a close left by an exec, a jump or a fork loses no description",
    "a jump at the mark of a close leaves no mark behind",
    "an open goes on through a change of the user",
    "a fork inside a create makes no second open of it",
    "a fork inside a cut cuts once",
    "a jump out of an open of the data volume loses no description",
    "a fork inside a create on the data volume makes no second open of it",
    "a fork inside a cut on the data volume cuts once",
    "an openat against a directory of the layer cuts a lower file",
    "many processes of one user open up to their share",
    "an open goes on through a lapsed binding",
];

/// The checks of the second boot of the write probe, on the disk the first one left.
pub const REREAD_CHECKS: [&str; 5] = [
    "the names made are kept",
    "the names deleted stay deleted",
    "a directory made over a removed one is opaque",
    "the links are kept",
    "the numbers go on and the owners are kept",
];

/// The breaks of the layer service and of the C library (`break-posix-`) the write probe must catch: the feature, the phase whose probe
/// must fail (the second boot reads what the first left) and the check that must be one of the
/// failures.
pub const WRITE_BREAKS: [(&str, bool, &str); 10] = [
    // The sticky bit of a directory is not looked at by a removal or a rename.
    ("break-layerd-sticky", false, "a sticky directory is kept"),
    // The mark of the deletion of a lower name is not written to the volume: the index hides the
    // name until the service starts again.
    (
        "break-layerd-no-mark",
        true,
        "the names deleted stay deleted",
    ),
    (
        "break-layerd-place-late",
        false,
        "a create or a cut refused at a limit makes no file",
    ),
    (
        "break-posix-place-unowed",
        false,
        "a jump out of an open loses no number and no place",
    ),
    (
        "break-posix-open-forked",
        false,
        "a fork inside an open opens in both processes",
    ),
    (
        "break-posix-exec-places",
        false,
        "an exec or a spawn during an open takes no place of it",
    ),
    (
        "break-posix-lapsed-final",
        false,
        "an open goes on through a lapsed binding",
    ),
    (
        "break-posix-open-unheld",
        false,
        "a fork inside a create makes no second open of it",
    ),
    (
        "break-posix-record-first",
        false,
        "an exec or a spawn during an open takes no place of it",
    ),
    (
        "break-posix-mark-first",
        false,
        "a jump at the mark of a close leaves no mark behind",
    ),
];

/// The features each program of the image is built with.
#[derive(Clone, Copy, Default)]
pub(crate) struct Build {
    pub(crate) probe: &'static [&'static str],
    pub(crate) ramfs: &'static [&'static str],
    pub(crate) loader: &'static [&'static str],
    pub(crate) layerd: &'static [&'static str],
    pub(crate) datafs: &'static [&'static str],
    /// The programs build with `Profile::Light`: the boot of a deliberate break whose verdict
    /// is the name of a check of the probe that failed.
    pub(crate) light: bool,
}

/// The image's programs; the probe is built with `probe` features, the RAM file service with
/// `ramfs` features, the loader with `loader` features and the layer service with `layerd`.
fn programs(build: Build) -> Vec<ImageProgram> {
    let Build {
        probe,
        ramfs,
        loader,
        layerd,
        datafs,
        light: _,
    } = build;
    vec![
        ("init", "init", INIT_STACK_SIZE, &["table-layer-posix"][..]),
        ("ramfs", "ramfs", crate::RAMFS_STACK_SIZE, ramfs),
        (
            "posix-process-service",
            "posix-process-service",
            64 * 1024,
            &[],
        ),
        ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
        ("pipe", "pipe", crate::PIPE_STACK_SIZE, &[]),
        ("loader", "loader", 0, loader),
        // The helper the probe of the stack of layers starts (`/bin/layer-names freeze|list`).
        ("layer-names", "layer-names", crate::POSIX_STACK_SIZE, &[]),
        (
            "virtio-blk",
            "virtio-blk",
            crate::blk_probe::BLK_STACK_SIZE,
            &[],
        ),
        ("datafsd", "datafsd", 32 * 1024, datafs),
        ("layerd", "layerd", crate::LAYERD_STACK_SIZE, layerd),
        (
            "layer-posix",
            "layer-posix-probe",
            crate::POSIX_STACK_SIZE,
            probe,
        ),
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
    ]
}

/// The programs of the plain image, for the check of the stacks of every list of programs.
#[cfg(test)]
pub fn plain_programs() -> Vec<ImageProgram> {
    programs(Build::default())
}

/// The disk of the run: a file of the process's name, removed at the end.
pub(crate) struct Disk(pub(crate) PathBuf);

impl Drop for Disk {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub fn command(args: &[String], machine: &qemu::Machine) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None => probe(machine),
        Some("breaks") if args.len() == 1 => breaks(machine),
        Some("ash") if args.len() == 1 => ash(machine),
        Some("script") if args.len() == 1 => script(machine),
        Some("script") if args.len() == 2 && args[1] == "breaks" => script_breaks(machine),
        Some("boot") if args.len() == 1 => boot_check(machine),
        Some("boot") if args.len() == 2 && args[1] == "breaks" => boot_breaks(machine),
        Some("write") if args.len() == 1 => write(machine),
        Some("write") if args.len() == 2 && args[1] == "breaks" => write_breaks(machine),
        Some("copy") if args.len() == 1 => copy(machine),
        Some("copy") if args.len() == 2 && args[1] == "breaks" => copy_breaks(machine),
        Some("copy") if args.len() == 2 && args[1] == "race" => copy_race(machine),
        Some("copy") if args.len() == 2 && args[1] == "full" => copy_full(machine),
        Some("copy") if args.len() == 3 && args[1] == "full" && args[2] == "breaks" => {
            copy_full_breaks(machine)
        }
        Some("copyfull") if args.len() == 1 => copy_place(machine),
        Some("copyfull") if args.len() == 2 && args[1] == "breaks" => copy_place_breaks(machine),
        Some("building") if args.len() == 1 => building(machine),
        Some("growth") if args.len() == 1 => growth(machine),
        Some("growth") if args.len() == 2 && args[1] == "breaks" => growth_breaks(machine),
        Some("lend-lock") if args.len() == 1 => lend_lock(machine),
        Some("lend-lock") if args.len() == 2 && args[1] == "breaks" => lend_lock_breaks(machine),
        Some("lend-walk") if args.len() == 1 => lend_walk(machine),
        Some("lend-walk") if args.len() == 2 && args[1] == "breaks" => lend_walk_breaks(machine),
        Some("lend-kill") if args.len() == 1 => lend_kill(machine),
        Some("lend-kill") if args.len() == 2 && args[1] == "breaks" => lend_kill_breaks(machine),
        Some("walking") if args.len() == 1 => walking(machine),
        Some("walking") if args.len() == 2 && args[1] == "breaks" => walking_breaks(machine, None),
        Some("walking") if args.len() == 3 && args[1] == "break" => {
            walking_breaks(machine, Some(args[2].as_str()))
        }
        Some("restartloop") if args.len() == 1 => restartloop(machine),
        Some("clone-share") if args.len() == 1 => clone_share(machine),
        Some("clone-share") if args.len() == 2 && args[1] == "break" => clone_share_break(machine),
        Some("poison") if args.len() == 1 => poison(machine),
        Some("poison") if args.len() == 2 && args[1] == "breaks" => poison_breaks(machine),
        Some("diechain") if args.len() == 1 => diechain(machine),
        Some("diechain") if args.len() == 2 && args[1] == "breaks" => diechain_breaks(machine),
        Some("statstorm") if args.len() == 1 => statstorm(machine),
        Some("statstorm") if args.len() == 2 && args[1] == "breaks" => statstorm_breaks(machine),
        Some("restartloop") if args.len() == 2 && args[1] == "five" => {
            for _ in 0..5 {
                restartloop(machine)?;
            }
            Ok(())
        }
        Some("restartloop") if args.len() == 2 && args[1] == "breaks" => {
            restartloop_breaks(machine)
        }
        Some("building") if args.len() == 2 && args[1] == "breaks" => building_breaks(machine),
        Some("building") if args.len() == 2 && args[1] == "stall" => stall_breaks(machine),
        Some("building") if args.len() == 2 && args[1] == "starved" => {
            starved_build(machine, false)
        }
        Some("building") if args.len() == 3 && args[1] == "starved" && args[2] == "break" => {
            starved_build(machine, true)
        }
        Some("building") if args.len() == 2 && args[1] == "late" => late_waiter(machine, false),
        Some("building") if args.len() == 3 && args[1] == "late" && args[2] == "break" => {
            late_waiter(machine, true)
        }
        Some("restart") if args.len() == 1 => restart(machine),
        Some("restart") if args.len() == 2 && args[1] == "breaks" => restart_breaks(machine),
        Some("freeze") if args.len() == 1 => freeze(machine),
        Some("freeze") if args.len() == 2 && args[1] == "breaks" => freeze_breaks(machine),
        Some("rollback") if args.len() == 1 => rollback(machine),
        Some("rollback") if args.len() == 2 && args[1] == "breaks" => rollback_breaks(machine),
        Some(other) => Err(format!(
            "layer-posix [breaks | ash | script [breaks] | boot [breaks] | write [breaks] | copy [breaks | race | full [breaks]] | copyfull [breaks] | restart [breaks] | building [breaks | stall | starved [break] | late [break]] | walking [breaks] | lend-lock [breaks] | lend-walk [breaks] | lend-kill [breaks] | restartloop [breaks | five] | growth [breaks] | diechain [breaks] | poison [breaks] | statstorm [breaks] | clone-share [break] | freeze [breaks] | rollback [breaks]]: unknown argument {other}"
        )),
    }
}

/// The image of the shell: the C probe's services with BusyBox's probe in its place.
fn ash_programs() -> Vec<ImageProgram> {
    let mut list = programs(Build::default());
    list[0].3 = &["table-layer-ash"];
    let at = list
        .iter()
        .position(|p| p.0 == "layer-posix")
        .expect("the probe is in the image");
    list[at] = (
        "busybox-probe",
        "busybox-probe",
        crate::POSIX_STACK_SIZE,
        &["ash-layer"],
    );
    list
}

/// The programs of the image of the shell, for the check of the stacks.
#[cfg(test)]
pub fn plain_ash_programs() -> Vec<ImageProgram> {
    ash_programs()
}

/// The shell on the layered root: its output is the script's, in order.
pub fn ash(machine: &qemu::Machine) -> Result<(), String> {
    crate::relibc()?;
    crate::busybox_build()?;
    let kernel = probe_kernel(&ash_programs())?;
    // The shell's own program is a file of the lower set too: the write the script makes to it is
    // refused (a program is never copied up), where a write to a data file would be copied.
    let program = crate::rootfs::RootFile {
        path: "/bin/busybox-probe",
        mode: 0o755,
        uid: 0,
        gid: 0,
        source: Some(crate::rootfs::Source::Elf("busybox-probe")),
    };
    let image =
        write_boot_image_files(ASH_IMAGE, &ash_programs(), BOOT_PROFILE, &[], vec![program])?;
    let disk =
        Disk(std::env::temp_dir().join(format!("stafeto-layer-ash-{}.img", crate::unique_id())));
    crate::data_image::make_layer_posix_volume(&disk.0, DISK_BYTES)?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS).args(qemu::store(&disk.0, None));
    let started = std::time::Instant::now();
    let output = run_until(cmd, LIMIT, Some(ASH_ENDS), &kernel.elf)?;
    registered(&output.lines)?;
    qemu::expect_stopped_on(
        &output,
        "init: busybox-probe ended: exit code 0, not restarted",
    )?;
    read_ash(&output.lines)?;
    println!(
        "layer-posix ash on {}: the shell on the layered root in {} s: ok",
        machine.name,
        started.elapsed().as_secs()
    );
    Ok(())
}

/// The last word of a line of a long listing.
fn last_word(line: &str) -> &str {
    line.split_whitespace().last().unwrap_or("")
}

/// The output of the script of the shell (tests/busybox, `ASH_LAYER_SCRIPT`) after
/// `layer-shell-ready`: the long listing of `/etc` (BusyBox's `ls` of this build prints the mode,
/// the links, the size and the name, in the reverse of the order the directory gives them) with the
/// names of the layer of the user and of the lower set and the sizes of the layer's files, then the
/// lines of the rest of the script, in order (`ls -1` of `/many` is in the same reverse order).
pub fn read_ash(lines: &[String]) -> Result<(), String> {
    // The line of the data file service at a new peak of its tables comes at any time.
    // Init's lines about budgets come at any time too.
    let kept = crate::init_lines::without_also(lines, |l| l.contains("datafs: peak "));
    let lines = &kept[..];
    let at = lines
        .iter()
        .position(|l| l == "layer-shell-ready")
        .ok_or_else(|| {
            format!(
                "no layer-shell-ready; last lines: {:?}",
                &lines[lines.len().saturating_sub(8)..]
            )
        })?;
    let rest = &lines[at + 1..];
    let end = rest
        .iter()
        .position(|l| l == "lower of etc")
        .ok_or("no line of the file layer-lower after the listing")?;
    let listing = &rest[..end];
    let find = |name: &str| listing.iter().find(|l| last_word(l) == name);
    let wanted = [
        ("layer-own", "-rw-r-----", "25"),
        ("layer-note", "-rw-r--r--", "11"),
        ("layer-world", "-rw-r--r--", "13"),
        ("layer-secret", "-rw-------", "7"),
        ("layer-lower", "-rw-r--r--", "13"),
        (".", "drwxr-xr-x", "0"),
        ("..", "drwxr-xr-x", "0"),
    ];
    for (name, mode, size) in wanted {
        match find(name) {
            Some(line)
                if line.starts_with(mode) && line.split_whitespace().nth(2) == Some(size) => {}
            other => {
                return Err(format!(
                    "the long listing has no {name:?} of mode {mode} and size {size}: {other:?}"
                ));
            }
        }
    }
    // Each name once: the layer of the user and the lower set do not list one twice.
    for (name, _, _) in wanted {
        if listing.iter().filter(|l| last_word(l) == name).count() != 1 {
            return Err(format!("the listing has {name:?} not once: {listing:?}"));
        }
    }
    if find("layer-hidden").is_some() {
        return Err("the listing shows layer-hidden, which the layer deletes".to_owned());
    }
    // The listings of `ls -1` come in the order the build's `ls` makes of them, so each is a set.
    let got = &rest[end..];
    let fixed = [
        "lower of etc",
        "owned bytes of the layer",
        "upper shadow",
        "hidden-gone",
    ];
    let sets: [&[&str]; 2] = [&["f16", "f17", "f18", "f19", "own"], &["a", "b", "c"]];
    let tail = ["a", "tmp-bytes"];
    let want = fixed.len() + sets[0].len() + sets[1].len() + tail.len();
    let mut at = 0;
    let mut ok = got.len() >= want && got[..fixed.len()].iter().zip(fixed).all(|(l, w)| l == w);
    at += fixed.len();
    for set in sets {
        if !ok {
            break;
        }
        let mut have: Vec<&str> = got[at..at + set.len()].iter().map(String::as_str).collect();
        have.sort_unstable();
        let mut wanted = set.to_vec();
        wanted.sort_unstable();
        ok = have == wanted;
        at += set.len();
    }
    ok = ok
        && got[at..at + tail.len()]
            .iter()
            .zip(tail)
            .all(|(l, w)| l == w);
    if !ok {
        return Err(format!(
            "the lines after the listing are not the script's ({fixed:?}, {sets:?}, {tail:?}): {got:?}"
        ));
    }
    let after = &got[..want];
    // The write and the `mv` of the program are refused, and the program is there.
    let mut rest = got[after.len()..].iter();
    for wanted in ["write-refused", "mv-refused", "moved-none", "program-kept"] {
        if !rest.any(|l| l == wanted) {
            return Err(format!(
                "the shell did not say {wanted:?} after the listing: {:?}",
                &got[after.len()..]
            ));
        }
    }
    Ok(())
}

/// A disk for a run: the volume of the probe, made offline.
fn new_disk() -> Result<Disk, String> {
    let disk =
        Disk(std::env::temp_dir().join(format!("stafeto-layer-posix-{}.img", crate::unique_id())));
    crate::data_image::make_layer_posix_volume(&disk.0, DISK_BYTES)?;
    Ok(disk)
}

/// One boot with the programs built as `build` says, on a disk of its own; the lines of the
/// console.
fn boot(machine: &qemu::Machine, with: Build) -> Result<(qemu::Outcome, u64), String> {
    boot_on(machine, with, &new_disk()?)
}

/// One boot on `disk`: the second boot of the write probe reads what the first left on it.
pub(crate) fn boot_on(
    machine: &qemu::Machine,
    with: Build,
    disk: &Disk,
) -> Result<(qemu::Outcome, u64), String> {
    boot_with(machine, with, disk, Vec::new(), LIMIT)
}

/// `boot_on` with files besides the lower set of the image and the longest the boot may take.
fn boot_with(
    machine: &qemu::Machine,
    with: Build,
    disk: &Disk,
    extra: Vec<crate::rootfs::RootFile>,
    limit: std::time::Duration,
) -> Result<(qemu::Outcome, u64), String> {
    boot_until(machine, with, disk, extra, limit, &[], ENDS)
}

/// `boot_with` for a build that takes `env` and a run that stops on the line `stop`.
pub(crate) fn boot_until(
    machine: &qemu::Machine,
    with: Build,
    disk: &Disk,
    extra: Vec<crate::rootfs::RootFile>,
    limit: std::time::Duration,
    env: &[(&str, &str)],
    stop: &str,
) -> Result<(qemu::Outcome, u64), String> {
    boot_machine(machine, with, Some(disk), extra, limit, env, stop)
}

/// `boot_until` on a machine that may have no disk at all (`disk` None): the data file service finds
/// no volume then.
fn boot_machine(
    machine: &qemu::Machine,
    with: Build,
    disk: Option<&Disk>,
    extra: Vec<crate::rootfs::RootFile>,
    limit: std::time::Duration,
    env: &[(&str, &str)],
    stop: &str,
) -> Result<(qemu::Outcome, u64), String> {
    crate::relibc()?;
    let kernel = probe_kernel(&programs(with))?;
    let image = {
        let _writing = IMAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let made = write_boot_image_files(
            IMAGE,
            &programs(with),
            if with.light {
                crate::Profile::Light
            } else {
                BOOT_PROFILE
            },
            env,
            extra,
        )?;
        let own = made.with_file_name(format!("boot-layer-posix-run-{}.img", crate::unique_id()));
        std::fs::copy(&made, &own).map_err(|e| format!("{}: {e}", own.display()))?;
        own
    };
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    if let Some(disk) = disk {
        cmd.args(qemu::store(&disk.0, None));
    }
    let started = std::time::Instant::now();
    let output = run_until(cmd, limit, Some(stop), &kernel.elf);
    // The image is this run's alone.
    let _ = std::fs::remove_file(&image);
    Ok((output?, started.elapsed().as_secs()))
}

/// The lines of the probe, text after the prefix.
pub(crate) fn mine(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .filter_map(|l| l.find(PREFIX).map(|at| &l[at + PREFIX.len()..]))
        .collect()
}

/// The root of the layer service is registered, or the probe could not have taken it.
pub(crate) fn registered(lines: &[String]) -> Result<(), String> {
    if lines.iter().any(|l| {
        l.contains("layerd: root registered with the process service")
            || l.contains("layerd: root registered after ")
    }) {
        return Ok(());
    }
    Err(format!(
        "the layer service did not say its root is registered: {:?}",
        lines
            .iter()
            .filter(|l| l.contains("layerd:"))
            .collect::<Vec<_>>()
    ))
}

/// The layer service has asked the RAM file service for its write guard once its index was built
/// (`layerd: write guard of the root on`, after the line that says the build began; it comes a step
/// after READY, so the probe may speak first), and the file service accepted it.
pub(crate) fn guarded(lines: &[String]) -> Result<(), String> {
    let at = |needle: &str| lines.iter().position(|l| l.contains(needle));
    let (Some(guard), Some(begun)) = (
        at("layerd: write guard of the root on"),
        at("building the index"),
    ) else {
        return Err(format!(
            "the layer service did not say that the write guard is on after its index was built: {:?}",
            lines
                .iter()
                .filter(|l| l.contains("layerd:"))
                .collect::<Vec<_>>()
        ));
    };
    if guard < begun {
        return Err("the write guard was on before the index began to build".to_owned());
    }
    if lines.iter().any(|l| l.contains("layerd: GUARD refused")) {
        return Err("the RAM file service refused GUARD".to_owned());
    }
    Ok(())
}

/// Each check has exactly one line `ok`, in the order of `CHECKS`; no line says a check failed; the
/// line of the end comes once, after every check.
pub fn read_lines(lines: &[String]) -> Result<(), String> {
    read_checks(lines, &CHECKS, PASSED)
}

/// `read_lines` for the checks `checks` and the line of the end `passed`.
pub(crate) fn read_checks(lines: &[String], checks: &[&str], passed: &str) -> Result<(), String> {
    registered(lines)?;
    guarded(lines)?;
    let mine = mine(lines);
    if let Some(bad) = mine
        .iter()
        .find(|l| l.contains("FAILED") || l.contains("checks failed") || l.contains("check failed"))
    {
        return Err(format!("layer-posix: {bad}"));
    }
    let mut next = 0;
    let mut ended = false;
    for line in &mine {
        if *line == &passed[PREFIX.len()..] {
            if next != checks.len() {
                return Err(format!("the end after {next} of {} checks", checks.len()));
            }
            ended = true;
            continue;
        }
        let Some(name) = line.strip_suffix(" ok") else {
            continue;
        };
        if ended {
            return Err(format!("a line after the end: {line:?}"));
        }
        match checks.get(next) {
            Some(expected) if *expected == name => next += 1,
            Some(expected) => {
                return Err(format!(
                    "the check {name:?} came where {expected:?} was due"
                ));
            }
            None => return Err(format!("an extra check line {line:?}")),
        }
    }
    if !ended {
        return Err(format!(
            "the probe said {next} of {} checks and no end",
            checks.len()
        ));
    }
    Ok(())
}

pub fn probe(machine: &qemu::Machine) -> Result<(), String> {
    let (output, seconds) = boot(machine, Build::default())?;
    read_lines(&output.lines)?;
    qemu::expect_stopped_on(
        &output,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    println!(
        "layer-posix on {}: {} checks of the POSIX layer on the layered root in {} s: ok",
        machine.name,
        CHECKS.len(),
        seconds
    );
    Ok(())
}

/// The build of the probe's image with the break `feature` of `program`.
fn break_build(feature: &'static str, program: &str) -> Build {
    let features: &'static [&'static str] = Box::leak(vec![feature].into_boxed_slice());
    let mut build = Build {
        light: true,
        ..Build::default()
    };
    match program {
        "ramfs" => build.ramfs = features,
        "loader" => build.loader = features,
        "datafsd" => build.datafs = features,
        _ => build.probe = features,
    }
    build
}

/// Each break, one boot each: the probe must fail and name the check the break is for.
pub fn breaks(machine: &qemu::Machine) -> Result<(), String> {
    for (feature, program, check) in BREAKS {
        let (output, seconds) = boot(machine, break_build(feature, program))?;
        let mine = mine(&output.lines);
        if mine.iter().any(|l| *l == &PASSED[PREFIX.len()..]) {
            return Err(format!(
                "layer-posix breaks: {feature} did not fail the probe"
            ));
        }
        let failed: Vec<&&str> = mine.iter().filter(|l| l.contains(" FAILED")).collect();
        let wanted = format!("{check} FAILED");
        if !failed.iter().any(|l| l.starts_with(&wanted)) {
            return Err(format!(
                "layer-posix breaks: {feature} did not fail {check:?}; the checks that failed: {failed:?}"
            ));
        }
        println!("layer-posix breaks: {feature} is caught by {check:?} (in {seconds} s)");
    }
    Ok(())
}

const GROWTH_CHECK: &str = "another program's calls run while a file grows";
/// The check of the growth probe (`cargo xtask layer-posix growth`).
pub const GROWTH_CHECKS: [&str; 1] = [GROWTH_CHECK];
const PASSED_GROWTH: &str = "layer-posix: growth checks passed";
/// The disk of the growth probe: the data partition holds the file of 1 GiB. The file is sparse on
/// the host until the guest writes it.
const GROWTH_DISK_BYTES: u64 = 2560 << 20;
/// The longest a boot of the growth probe may take: 1 GiB of zeros goes onto the volume.
const GROWTH_LIMIT: std::time::Duration = std::time::Duration::from_secs(900);

/// One boot of the growth probe: its lines, after the check of the probe's verdict.
fn growth_boot(
    machine: &qemu::Machine,
    probe: &'static [&'static str],
    datafs: &'static [&'static str],
) -> Result<(qemu::Outcome, u64), String> {
    let disk = Disk(std::env::temp_dir().join(format!(
        "stafeto-layer-posix-growth-{}.img",
        crate::unique_id()
    )));
    crate::data_image::make_layer_posix_volume(&disk.0, GROWTH_DISK_BYTES)?;
    boot_with(
        machine,
        Build {
            probe,
            datafs,
            ..Build::default()
        },
        &disk,
        Vec::new(),
        GROWTH_LIMIT,
    )
}

/// One break of the growth in the data file service: a call of the other program waited for the growth.
fn growth_break(machine: &qemu::Machine, feature: &'static str) -> Result<(), String> {
    let datafs: &'static [&'static str] = Box::leak(vec![feature].into_boxed_slice());
    let (output, seconds) = growth_boot(machine, &["phase-growth", "growth-small"], datafs)?;
    let failed = format!("{GROWTH_CHECK} FAILED");
    let lines = mine(&output.lines);
    if !lines.iter().any(|l| l.starts_with(&failed)) {
        return Err(format!(
            "layer-posix growth breaks: {feature} did not fail {GROWTH_CHECK:?}: {lines:?}"
        ));
    }
    // The row has to fail for the reason it is there for: a call waited for the growth.
    let between = |l: &&str, from: &str, to: &str| -> Option<u64> {
        l.split_once(from)?.1.split_once(to)?.0.parse().ok()
    };
    let number = |from: &str, to: &str| lines.iter().find_map(|l| between(l, from, to));
    let waited = number(" rounds in ", " ms").map(|took| {
        let longest = [
            (" ms, longest call on /data ", " ms, on"),
            (" ms, on the layered root ", " ms"),
            ("longest stat of the growing file ", " ms"),
        ]
        .into_iter()
        .filter_map(|(from, to)| {
            lines
                .iter()
                .filter(|l| !l.contains("with nothing growing"))
                .find_map(|l| between(l, from, to))
        });
        (took, longest.max().unwrap_or(0))
    });
    if !waited.is_some_and(|(took, longest)| 2 * longest >= took) {
        return Err(format!(
            "layer-posix growth breaks: {feature}: no call waited for half of the growth: {lines:?}"
        ));
    }
    println!("layer-posix growth breaks: {feature} is caught by {GROWTH_CHECK:?} (in {seconds} s)");
    Ok(())
}

/// `layer-posix growth`: a user grows a file of the layered root to 1 GiB with `ftruncate` while another
/// program stats it, makes files on /data and on the layered root, renames and unlinks the growing file and
/// opens it with truncation, and none of those calls but the open waits for the
/// growth (each takes under an eighth of the time of the growth, whatever the speed of the host).
pub fn growth(machine: &qemu::Machine) -> Result<(), String> {
    let (output, seconds) = growth_boot(machine, &["phase-growth"], &[])?;
    for line in mine(&output.lines) {
        if line.starts_with("growth: ") {
            println!("layer-posix growth: {line}");
        }
    }
    read_checks(&output.lines, &GROWTH_CHECKS, PASSED_GROWTH)?;
    qemu::expect_stopped_on(
        &output,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    println!("layer-posix growth on {}: in {seconds} s: ok", machine.name);
    Ok(())
}

/// The breaks of `layer-posix growth`: the data file service fills the gap in one job, or holds a change of
/// the file's name or an open with truncation for the whole growth, and the calls of the other program
/// wait for it.
pub fn growth_breaks(machine: &qemu::Machine) -> Result<(), String> {
    for feature in [
        "break-grow-whole",
        "break-grow-move-held",
        "break-grow-trunc-held",
    ] {
        growth_break(machine, feature)?;
    }
    // What a job of a growing file and a walk beside the changes do.
    for (feature, test, words) in [
        (
            "break-grow-unheld",
            "a_long_truncate_runs_in_steps_and_the_jobs_of_other_files_run_between",
            "a second writer of the file wrote while it grew",
        ),
        (
            "break-grow-stat-held",
            "a_stat_of_a_growing_file_answers_its_old_size_at_once",
            "a STAT waited for the growth",
        ),
        (
            "break-grow-walk-blind",
            "walks_in_a_growth_keep_its_blocks",
            "walks_in_a_growth_keep_its_blocks",
        ),
        (
            "break-datafs-walk-file-whole",
            "a_walk_in_a_long_growth_counts_the_file_in_steps",
            "a step of the walk read",
        ),
        (
            "break-grow-walk-syncs",
            "a_cut_of_the_power_after_a_walk_in_a_growth_leaves_the_old_size",
            "the walk committed the growth",
        ),
        (
            "break-grow-kept",
            "a_write_the_device_refuses_after_its_growth_leaves_the_old_size",
            "the refused write kept the growth",
        ),
        (
            "break-grow-discard-silent",
            "a_growth_that_cannot_be_cut_back_tells_each_close_of_the_loss",
            "the close told nothing of the loss",
        ),
        (
            "break-grow-move-syncs",
            "a_cut_in_the_change_of_a_growing_name_leaves_one_name_and_the_old_size",
            "change 0",
        ),
        (
            "break-grow-attach-kept",
            "a_growing_file_that_loses_its_entry_answers_io",
            "the growth and the rename",
        ),
        (
            "break-datafs-broken-open",
            "an_open_after_a_discard_leaves_other_files_alone",
            "the open truncated another file",
        ),
    ] {
        crate::caught::host_break(
            &["-p", "datafs", "--features", feature, "--lib"],
            &format!("tests_grow::{test}"),
            words,
        )?;
        println!("layer-posix growth breaks: {feature} fails the host tests of datafs");
    }
    Ok(())
}

const PASSED_SCRIPT: &str = "layer-posix: script checks passed";
const PASSED_BARE: &str = "layer-posix: bare checks passed";

/// The checks of the scripts of a layer of the user (`cargo xtask layer-posix script`), in the order
/// the probe runs them.
pub const SCRIPT_CHECKS: [&str; 5] = [
    "a script of the layer runs through its interpreter",
    "a script with no execute bit is refused",
    "an interpreter the layer deletes is not found",
    "an interpreter of the layer is refused",
    "a set-ID script runs with the caller's identity",
];

/// The checks of a machine with no data volume (`cargo xtask layer-posix boot`).
pub const BARE_CHECKS: [&str; 3] = [
    "the root is the file service's alone",
    "a write to the root goes to memory",
    "the links of the root are followed by the file service",
];

/// The deliberate breaks of the scripts and the check each fails: the interpreter's path is not
/// checked by the layer service (a name the layer deletes is found by the loader).
pub const SCRIPT_BREAKS: [(&str, &str); 1] = [(
    "break-layer-script",
    "an interpreter the layer deletes is not found",
)];

const SCRIPT_PROBE: &[&str] = &["phase-script"];
const BARE_PROBE: &[&str] = &["phase-bare"];

/// `layer-posix script`: a script in a layer of the user runs through its interpreter, with the
/// interpreter's path checked as any program's.
pub fn script(machine: &qemu::Machine) -> Result<(), String> {
    let (output, seconds) = boot(
        machine,
        Build {
            probe: SCRIPT_PROBE,
            ..Build::default()
        },
    )?;
    read_checks(&output.lines, &SCRIPT_CHECKS, PASSED_SCRIPT)?;
    qemu::expect_stopped_on(
        &output,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    println!(
        "layer-posix script on {}: {} checks of the scripts of a layer of the user in {seconds} s: ok",
        machine.name,
        SCRIPT_CHECKS.len()
    );
    Ok(())
}

/// The build of the probe's image for the script phase with the break `feature`.
fn script_break_build(feature: &'static str) -> Build {
    Build {
        probe: Box::leak(vec!["phase-script", feature].into_boxed_slice()),
        light: true,
        ..Build::default()
    }
}

/// Each break of the scripts, one boot each: the probe must fail and name the check the break is for.
pub fn script_breaks(machine: &qemu::Machine) -> Result<(), String> {
    for (feature, check) in SCRIPT_BREAKS {
        let (output, seconds) = boot(machine, script_break_build(feature))?;
        let mine = mine(&output.lines);
        if mine.iter().any(|l| *l == &PASSED_SCRIPT[PREFIX.len()..]) {
            return Err(format!(
                "layer-posix script breaks: {feature} did not fail the probe"
            ));
        }
        let failed: Vec<&&str> = mine.iter().filter(|l| l.contains(" FAILED")).collect();
        let wanted = format!("{check} FAILED");
        if !failed.iter().any(|l| l.starts_with(&wanted)) {
            return Err(format!(
                "layer-posix script breaks: {feature} did not fail {check:?}; the checks that failed: {failed:?}"
            ));
        }
        println!("layer-posix script breaks: {feature} is caught by {check:?} (in {seconds} s)");
    }
    Ok(())
}

/// One boot of the probe `bare` on a machine with no disk: the data file service finds no volume.
fn bare_boot(machine: &qemu::Machine, build: Build) -> Result<(qemu::Outcome, u64), String> {
    boot_machine(machine, build, None, Vec::new(), LIMIT, &[], ENDS)
}

/// What a machine with no data volume says: the data file service has no disk, the layer service
/// does not serve and asks no guard of the RAM file service, and its root is registered all the same
/// (the launcher waits for its READY).
fn read_bare(lines: &[String]) -> Result<(), String> {
    let said = |needle: &str| lines.iter().any(|l| l.contains(needle));
    for needle in ["datafs: no disk", "layerd: not serving: NoStore"] {
        if !said(needle) {
            return Err(format!(
                "a machine with no volume did not say {needle:?}: {:?}",
                lines
                    .iter()
                    .filter(|l| l.contains("datafs:") || l.contains("layerd:"))
                    .collect::<Vec<_>>()
            ));
        }
    }
    if said("layerd: write guard of the root on") {
        return Err(
            "the layer service asked for the write guard on a machine with no volume".into(),
        );
    }
    let mut passed = lines.to_vec();
    // The check of the lines of the probe alone: registered, and no failures.
    registered(&passed)?;
    passed.retain(|l| l.contains(PREFIX));
    let mine = mine(&passed);
    if let Some(bad) = mine
        .iter()
        .find(|l| l.contains("FAILED") || l.contains("check failed"))
    {
        return Err(format!("layer-posix: {bad}"));
    }
    let oks: Vec<&str> = mine.iter().filter_map(|l| l.strip_suffix(" ok")).collect();
    if oks != BARE_CHECKS || !mine.iter().any(|l| *l == &PASSED_BARE[PREFIX.len()..]) {
        return Err(format!(
            "the checks of a machine with no volume came out as {oks:?} and {mine:?}"
        ));
    }
    Ok(())
}

/// `layer-posix boot`: a machine with a volume has the write guard on after READY (the probe of the
/// plain run reads it), and a machine with no volume has none and writes to memory.
pub fn boot_check(machine: &qemu::Machine) -> Result<(), String> {
    let (with, with_seconds) = boot(machine, Build::default())?;
    read_lines(&with.lines)?;
    qemu::expect_stopped_on(&with, "init: layer-posix ended: exit code 0, not restarted")?;
    let (bare, bare_seconds) = bare_boot(
        machine,
        Build {
            probe: BARE_PROBE,
            ..Build::default()
        },
    )?;
    read_bare(&bare.lines)?;
    qemu::expect_stopped_on(&bare, "init: layer-posix ended: exit code 0, not restarted")?;
    println!(
        "layer-posix boot on {}: the write guard is on after READY with a volume ({with_seconds} s), and with no volume the root writes to memory with no guard ({bare_seconds} s): ok",
        machine.name
    );
    Ok(())
}

/// The break of the guard: the RAM file service guards from its start, so a machine with no volume
/// cannot write. The probe of that machine must fail the check of the write.
pub const BOOT_BREAKS: [(&str, &str); 2] = [
    (
        "break-ramfs-guard-early",
        "a write to the root goes to memory",
    ),
    (
        "break-ramfs-bounce-early",
        "the links of the root are followed by the file service",
    ),
];

/// The build of the probe's image for a machine with no volume, with the break `feature` of the
/// RAM file service.
fn boot_break_build(feature: &'static str) -> Build {
    Build {
        probe: BARE_PROBE,
        ramfs: Box::leak(vec![feature].into_boxed_slice()),
        light: true,
        ..Build::default()
    }
}

pub fn boot_breaks(machine: &qemu::Machine) -> Result<(), String> {
    for (feature, check) in BOOT_BREAKS {
        let (output, seconds) = bare_boot(machine, boot_break_build(feature))?;
        let mine = mine(&output.lines);
        if mine.iter().any(|l| *l == &PASSED_BARE[PREFIX.len()..]) {
            return Err(format!(
                "layer-posix boot breaks: {feature} did not fail the probe"
            ));
        }
        let failed: Vec<&&str> = mine.iter().filter(|l| l.contains(" FAILED")).collect();
        let wanted = format!("{check} FAILED");
        if !failed.iter().any(|l| l.starts_with(&wanted)) {
            return Err(format!(
                "layer-posix boot breaks: {feature} did not fail {check:?}; the checks that failed: {failed:?}"
            ));
        }
        println!("layer-posix boot breaks: {feature} is caught by {check:?} (in {seconds} s)");
    }
    Ok(())
}

const WRITE_PROBE: &[&str] = &["phase-write"];
const REREAD_PROBE: &[&str] = &["phase-reread"];
/// The data file service of the changes: the binding of one place goes (`probe-place-lapse`).
const WRITE_DATAFS: &[&str] = &["probe-place-lapse"];

/// The write probe: the changes of names on the layer in one boot, and a second boot on the same disk
/// that reads what the first left (the names, the marks, the opaque directory, the links, the
/// numbers).
pub fn write(machine: &qemu::Machine) -> Result<(), String> {
    let disk = new_disk()?;
    let (first, first_seconds) = boot_on(
        machine,
        Build {
            probe: WRITE_PROBE,
            datafs: WRITE_DATAFS,
            ..Build::default()
        },
        &disk,
    )?;
    read_checks(&first.lines, &WRITE_CHECKS, PASSED_WRITE)?;
    qemu::expect_stopped_on(
        &first,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    let (second, second_seconds) = boot_on(
        machine,
        Build {
            probe: REREAD_PROBE,
            ..Build::default()
        },
        &disk,
    )?;
    read_checks(&second.lines, &REREAD_CHECKS, PASSED_REREAD)?;
    qemu::expect_stopped_on(
        &second,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    println!(
        "layer-posix write on {}: {} checks of the changes in {first_seconds} s, {} checks of the names they left on a second boot in {second_seconds} s: ok",
        machine.name,
        WRITE_CHECKS.len(),
        REREAD_CHECKS.len(),
    );
    Ok(())
}

/// The builds of the first boot (the changes) and of the second (the names they left) with the
/// break `feature` of the layer service, or of the probe's C library.
fn write_break_builds(feature: &'static str) -> (Build, Build) {
    let one: &'static [&'static str] = Box::leak(vec![feature].into_boxed_slice());
    let library = feature.starts_with("break-posix-");
    let write: &'static [&'static str] = if library {
        Box::leak(vec![WRITE_PROBE[0], feature].into_boxed_slice())
    } else {
        WRITE_PROBE
    };
    let build = |probe, datafs| Build {
        probe,
        datafs,
        layerd: if library { &[] } else { one },
        light: true,
        ..Build::default()
    };
    (build(write, WRITE_DATAFS), build(REREAD_PROBE, &[]))
}

/// The image programs of every build of the breaks that build light, in the order of the
/// families, for `prebuild`.
pub fn break_programs() -> Vec<Vec<ImageProgram>> {
    let mut builds: Vec<Build> = BREAKS.iter().map(|(f, p, _)| break_build(f, p)).collect();
    builds.extend(SCRIPT_BREAKS.iter().map(|(f, _)| script_break_build(f)));
    builds.extend(BOOT_BREAKS.iter().map(|(f, _)| boot_break_build(f)));
    for (feature, reread, _) in WRITE_BREAKS {
        let (write, again) = write_break_builds(feature);
        builds.push(write);
        if reread {
            builds.push(again);
        }
    }
    builds.into_iter().map(programs).collect()
}

/// Each break of the layer service, with the boots it needs: the probe must fail and name the check
/// the break is for.
pub fn write_breaks(machine: &qemu::Machine) -> Result<(), String> {
    for (feature, reread, check) in WRITE_BREAKS {
        let disk = new_disk()?;
        let (write_build, reread_build) = write_break_builds(feature);
        let (mut output, mut seconds) = boot_on(machine, write_build, &disk)?;
        if reread {
            // The first boot must pass (the break shows only after the service starts again).
            read_checks(&output.lines, &WRITE_CHECKS, PASSED_WRITE)?;
            let (second, more) = boot_on(machine, reread_build, &disk)?;
            (output, seconds) = (second, seconds + more);
        }
        let passed = if reread { PASSED_REREAD } else { PASSED_WRITE };
        let mine = mine(&output.lines);
        if mine.iter().any(|l| *l == &passed[PREFIX.len()..]) {
            return Err(format!(
                "layer-posix write breaks: {feature} did not fail the probe"
            ));
        }
        let failed: Vec<&&str> = mine.iter().filter(|l| l.contains(" FAILED")).collect();
        let wanted = format!("{check} FAILED");
        if !failed.iter().any(|l| l.starts_with(&wanted)) {
            return Err(format!(
                "layer-posix write breaks: {feature} did not fail {check:?}; the checks that failed: {failed:?}"
            ));
        }
        println!("layer-posix write breaks: {feature} is caught by {check:?} (in {seconds} s)");
    }
    Ok(())
}

// ------------------------------------------------------------------------------------- restart

const PASSED_RESTART: &str = "layer-posix: restart checks passed";

/// The checks of the restarts of the services in the middle of a call (`cargo xtask layer-posix
/// restart`), in the order the probe runs them. The layer service and the data file service are
/// built to end after a change of a name `.die-after` (`.data-die-after` for the data file service) and before the answer, and on an open of
/// `.die` for writing with O_TRUNC.
pub const RESTART_CHECKS: [&str; 14] = [
    "layer: a mkdir carried out before the service went is EIO and made once",
    "layer: a mkdir that waits for the new root is not ended by a handler",
    "layer: an rmdir carried out before the service went is EIO and done once",
    "layer: a stat that waits for the new root goes on at a handler with SA_RESTART",
    "layer: a read is sent once to the next instance",
    "layer: a change on a session that died with nothing in flight succeeds",
    "layer: the resolver reads the resolv.conf written after the restart",
    "data: a mkdir carried out before the service went is EIO and made once",
    "data: an rmdir carried out before the service went is EIO and done once",
    "data: an exclusive create carried out before the service went is EIO and made once",
    "data: a read is sent once to the next instance",
    "data: a write on a description of the old session is EIO with no question about the session",
    "data: a change on a session that died with nothing in flight succeeds",
    "data: the close of an upper file its open emptied is EIO after the service went",
];

/// The deliberate break of the client (a request that changes is sent again) and the checks it
/// fails: each change a service carried out before it went gets the answer of its second execution
/// (EEXIST or ENOENT). The client of the data file service waits for the new root as the layer's
/// client does, so the data checks tell the break too.
pub const RESTART_BREAKS: [(&str, &[&str]); 5] = [
    (
        "break-resend-all",
        &[
            "layer: a mkdir carried out before the service went is EIO and made once",
            "layer: an rmdir carried out before the service went is EIO and done once",
            "data: a mkdir carried out before the service went is EIO and made once",
            "data: an rmdir carried out before the service went is EIO and done once",
            "data: an exclusive create carried out before the service went is EIO and made once",
        ],
    ),
    (
        "break-restart-eintr",
        &[
            "layer: a mkdir that waits for the new root is not ended by a handler",
            "layer: a stat that waits for the new root goes on at a handler with SA_RESTART",
        ],
    ),
    (
        "break-restart-no-firm",
        &["layer: a mkdir that waits for the new root is not ended by a handler"],
    ),
    (
        "break-session-description-look",
        &[
            "data: a write on a description of the old session is EIO with no question about the session",
        ],
    ),
    (
        "break-posix-adopt-unmarked",
        &["data: the close of an upper file its open emptied is EIO after the service went"],
    ),
];

const RESTART_PROBE: &[&str] = &["phase-restart"];
const RESTART_SERVICES: &[&str] = &["probe-restart"];

/// Five restarts of each service, each with the mount of the volume and the build of the index.
const RESTART_LIMIT: std::time::Duration = std::time::Duration::from_secs(900);

fn restart_build(probe: &'static [&'static str]) -> Build {
    Build {
        probe,
        layerd: RESTART_SERVICES,
        datafs: RESTART_SERVICES,
        ..Build::default()
    }
}

/// The console tells of the ends: each service ended after a change, before the answer, and on the
/// name `.die`, and init marked none of them broken.
pub fn read_restarts(lines: &[String]) -> Result<(), String> {
    let count = |text: &str| lines.iter().filter(|l| l.contains(text)).count();
    for (text, least) in [
        (
            "layerd: probe-restart: the service ends after the change, before the answer",
            2,
        ),
        (
            "datafs: probe-restart: the service ends after the change, before the answer",
            3,
        ),
        (
            "layerd: probe-restart: the service ends with the exit code 1",
            1,
        ),
        (
            "datafs: probe-restart: the service ends with the exit code 1",
            1,
        ),
    ] {
        let found = count(text);
        if found < least {
            return Err(format!(
                "the console has {found} lines with {text:?}, at least {least} were due"
            ));
        }
    }
    if let Some(broken) = lines
        .iter()
        .find(|l| l.contains("marked broken") || l.contains("; broken:"))
    {
        return Err(format!("init marked a service broken: {broken}"));
    }
    Ok(())
}

/// `layer-posix restart`: a change the service carried out and did not answer is EIO and is not
/// made again, a read goes on once with the next instance, for the layer service and for the data
/// file service.
pub fn restart(machine: &qemu::Machine) -> Result<(), String> {
    let (output, seconds) = boot_with(
        machine,
        restart_build(RESTART_PROBE),
        &new_disk()?,
        Vec::new(),
        RESTART_LIMIT,
    )?;
    read_checks(&output.lines, &RESTART_CHECKS, PASSED_RESTART)?;
    read_restarts(&output.lines)?;
    qemu::expect_stopped_on(
        &output,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    println!(
        "layer-posix restart on {}: {} checks of the calls over the end of the layer service and of the data file service in {seconds} s: ok",
        machine.name,
        RESTART_CHECKS.len()
    );
    Ok(())
}

/// Each break of the client, one boot each: the probe must fail and name the checks the break is for.
pub fn restart_breaks(machine: &qemu::Machine) -> Result<(), String> {
    for (feature, checks) in RESTART_BREAKS {
        let probe: &'static [&'static str] =
            Box::leak(vec!["phase-restart", feature].into_boxed_slice());
        let (output, seconds) = boot_with(
            machine,
            restart_build(probe),
            &new_disk()?,
            Vec::new(),
            RESTART_LIMIT,
        )?;
        let mine = mine(&output.lines);
        if mine.iter().any(|l| *l == &PASSED_RESTART[PREFIX.len()..]) {
            return Err(format!(
                "layer-posix restart breaks: {feature} did not fail the probe"
            ));
        }
        let failed: Vec<&&str> = mine.iter().filter(|l| l.contains(" FAILED")).collect();
        for check in checks {
            let wanted = format!("{check} FAILED");
            if !failed.iter().any(|l| l.starts_with(&wanted)) {
                return Err(format!(
                    "layer-posix restart breaks: {feature} did not fail {check:?}; the checks that failed: {failed:?}"
                ));
            }
        }
        println!(
            "layer-posix restart breaks: {feature} is caught by {} checks (in {seconds} s)",
            checks.len()
        );
    }
    Ok(())
}

/// A build of the index that a SCHED_FIFO 10 loop of 70 s keeps off the CPU, on one CPU: the watch
/// counts no stall for that time and the same instance finishes the build. With
/// `break-layerd-build-starved-as-stall` the watch ends it.
pub fn starved_build(machine: &qemu::Machine, brk: bool) -> Result<(), String> {
    const SAID: &str = "layerd: the build of the index made no progress for 60 s";
    const AFTER: &str = "layer-posix: starved build: stat after the loop took";
    let layerd: &'static [&'static str] = if brk {
        &["probe-slow-build", "break-layerd-build-starved-as-stall"]
    } else {
        &["probe-slow-build"]
    };
    let disk = building_disk()?;
    let (output, seconds) = qemu::on_cpus(1, || {
        boot_until(
            machine,
            Build {
                probe: &["phase-starved"],
                layerd,
                ..Build::default()
            },
            &disk,
            Vec::new(),
            BUILDING_LIMIT,
            &[],
            if brk {
                SAID
            } else {
                "init: layer-posix ended: "
            },
        )
    })?;
    let said = output.lines.iter().any(|l| l.contains(SAID));
    if brk {
        if !said {
            return Err(
                "layer-posix building starved breaks: break-layerd-build-starved-as-stall is not caught: no watch ended the instance".into(),
            );
        }
        println!(
            "layer-posix building starved break: break-layerd-build-starved-as-stall is caught (in {seconds} s)"
        );
        return Ok(());
    }
    let built = output
        .lines
        .iter()
        .filter(|l| l.contains("layerd: index of") && l.contains("READY at"))
        .count();
    if said || built != 1 || !output.lines.iter().any(|l| l.contains(AFTER)) {
        return Err(format!(
            "layer-posix building starved: the watch spoke: {said}, {built} builds finished, the line after the loop: {}",
            output.lines.iter().any(|l| l.contains(AFTER))
        ));
    }
    qemu::expect_stopped_on(
        &output,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    println!(
        "layer-posix building starved on {}: the build outlived a loop of 70 s in one instance ({seconds} s): ok",
        machine.name
    );
    Ok(())
}

/// A SCHED_FIFO 20 program that comes to wait for the build of the index after a SCHED_FIFO 10 loop
/// took the only CPU: the build goes on at the level of the waiter. With
/// `break-layerd-ready-waiter-unlent` it waits for the end of the loop. An order posted before the
/// waiter came and not sent yet is held by a host test (`break-layerd-build-data-unlent`).
pub fn late_waiter(machine: &qemu::Machine, brk: bool) -> Result<(), String> {
    const FAILED: &str = "took < LATE_WAIT_MS";
    let layerd: &'static [&'static str] = if brk {
        &["break-layerd-ready-waiter-unlent"]
    } else {
        &[]
    };
    let disk = building_disk()?;
    let (output, seconds) = qemu::on_cpus(1, || {
        boot_until(
            machine,
            Build {
                probe: &["phase-late"],
                layerd,
                ..Build::default()
            },
            &disk,
            Vec::new(),
            BUILDING_LIMIT,
            &[],
            "init: layer-posix ended: ",
        )
    })?;
    if brk {
        if !output.lines.iter().any(|l| l.contains(FAILED)) {
            return Err(
                "layer-posix building late break: break-layerd-ready-waiter-unlent is not caught"
                    .into(),
            );
        }
        println!(
            "layer-posix building late break: break-layerd-ready-waiter-unlent is caught (in {seconds} s)"
        );
        return Ok(());
    }
    qemu::expect_stopped_on(
        &output,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    println!(
        "layer-posix building late on {}: the build went on at the level of who waits for it ({seconds} s): ok",
        machine.name
    );
    Ok(())
}

/// The watch of the build (`layerd::buildwatch`) with a build that stops after 100 steps
/// (`probe-stall-build`): the service ends itself after 60 s with no progress and says so, and with
/// `break-layerd-build-stall-unwatched` it does not, so the run times out with no such line.
pub fn stall_breaks(machine: &qemu::Machine) -> Result<(), String> {
    const SAID: &str = "layerd: the build of the index made no progress for 60 s";
    const BROKEN: &str = "init: layerd ended: exit code 8 3 times in a row, marked broken";
    for unwatched in [false, true] {
        let layerd: &'static [&'static str] = if unwatched {
            &["probe-stall-build", "break-layerd-build-stall-unwatched"]
        } else {
            &["probe-stall-build"]
        };
        // With the watch the run goes on until init marks the service broken (three exits with the
        // code 8, about 66 s each); without it the first instance never ends and the run times out.
        let (stop, limit) = if unwatched {
            (SAID, 150)
        } else {
            ("marked broken", 330)
        };
        let (output, seconds) = boot_until(
            machine,
            Build {
                probe: BUILDING_PROBE,
                layerd,
                ..Build::default()
            },
            &building_disk()?,
            Vec::new(),
            std::time::Duration::from_secs(limit),
            &[],
            stop,
        )?;
        let said = output.lines.iter().filter(|l| l.contains(SAID)).count();
        let broken = output.lines.iter().any(|l| {
            l.contains("init: layerd") && l.contains("exit code 8 3 times in a row, marked broken")
        });
        let restarted = output
            .lines
            .iter()
            .filter(|l| l.contains("init: layerd ended: exit code 8; restarts in"))
            .count();
        if unwatched {
            if said != 0 {
                return Err(format!(
                    "layer-posix building breaks: break-layerd-build-stall-unwatched did not hold: the watch said {said} times"
                ));
            }
            println!(
                "layer-posix building breaks: break-layerd-build-stall-unwatched is caught: a stalled build is not ended after {seconds} s"
            );
        } else {
            if said != 3 || !broken || restarted != 2 {
                return Err(format!(
                    "layer-posix building breaks: a stalled build: the watch said {said} times (3 due), {restarted} restarts (2 due), broken mark {broken} ({BROKEN:?} due)"
                ));
            }
            // No instance after the mark: nothing more of the service is said.
            println!(
                "layer-posix building breaks: a stalled build is ended by its watch three times (exit code 8) and init marks the service broken and stops restarting it (in {seconds} s)"
            );
        }
    }
    Ok(())
}

// ----------------------------------------------------------------------------------- restartloop

const PASSED_RESTARTLOOP: &str = "layer-posix: restartloop checks passed";

/// The line of the probe that finds fewer timers of the recheck than held waits.
const RECHECK_LEFT_OUT: &str = "the recheck of a held wait was left out";

/// One line of the loop probe: the kind (`restart` or `rollback`), the name (`lower name` or `layer
/// name`), the calls answered and failed, the longest wait and the reference time (the time from the
/// die to the first answer, or the time the rollback took), all in ms.
#[derive(Debug, PartialEq, Eq)]
pub struct LoopLine {
    pub kind: String,
    pub name: String,
    pub answered: u64,
    pub failed: u64,
    pub longest: u64,
    pub reference: u64,
}

fn number_before(text: &str, marker: &str) -> Option<u64> {
    text.split(marker)
        .next()?
        .rsplit(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// The lines `layer-posix: restartloop: <kind> (<name>): N answered, M failed (errno E, K of them EIO), longest wait L
/// ms, <what> R ms`.
pub fn read_loop_lines(lines: &[String]) -> Vec<LoopLine> {
    let mut out = Vec::new();
    for l in lines {
        let Some(rest) = l.split("layer-posix: restartloop: ").nth(1) else {
            continue;
        };
        let Some((head, tail)) = rest.split_once("): ") else {
            continue;
        };
        let Some((kind, name)) = head.split_once(" (") else {
            continue;
        };
        if kind != "restart" && kind != "rollback" {
            continue;
        }
        let (Some(answered), Some(failed), Some(longest)) = (
            number_before(tail, " answered"),
            number_before(tail, " failed"),
            tail.split("longest wait ")
                .nth(1)
                .and_then(|t| t.split(' ').next())
                .and_then(|t| t.parse::<u64>().ok()),
        ) else {
            continue;
        };
        let Some(reference) = tail.rsplit(' ').nth(1).and_then(|t| t.parse::<u64>().ok()) else {
            continue;
        };
        out.push(LoopLine {
            kind: kind.to_owned(),
            name: name.to_owned(),
            answered,
            failed,
            longest,
            reference,
        });
    }
    out
}

/// No call failed with EIO, and the longest wait of each loop is at most the time from the end of the
/// service to the end of the build of the new instance (`restart_ms`) or the time the rollback took,
/// and 100 ms more (250 ms more for a restart: the recheck of a waiter whose service ended).
pub fn loop_bounds(loops: &[LoopLine], restart_ms: u64) -> Result<(), String> {
    for l in loops {
        // A waiter whose service ended under it asks again every `WAIT_RECHECK_NS` (250 ms), so a call
        // that spans several instances ends at most that much after the build of the last one.
        let bound = if l.kind == "restart" {
            restart_ms + 250
        } else {
            l.reference
        } + 100;
        if l.failed != 0 {
            return Err(format!(
                "{} ({}): {} calls failed",
                l.kind, l.name, l.failed
            ));
        }
        if l.longest > bound {
            return Err(format!(
                "{} ({}): the longest wait {} ms is over {bound} ms",
                l.kind, l.name, l.longest
            ));
        }
    }
    Ok(())
}

/// `layer-posix statstorm`: 24 threads of one process stat names of the layered root at once, and no
/// call ends with EMFILE or EIO.
pub fn statstorm(machine: &qemu::Machine) -> Result<(), String> {
    let (output, seconds) = boot_with(
        machine,
        Build {
            probe: &["phase-statstorm"],
            ..Build::default()
        },
        &new_disk()?,
        Vec::new(),
        LIMIT,
    )?;
    for l in output
        .lines
        .iter()
        .filter(|l| l.contains("statstorm:") || l.contains("TRACE"))
    {
        println!("{l}");
    }
    let said = output
        .lines
        .iter()
        .find(|l| l.contains("layer-posix: statstorm: "))
        .ok_or("the probe told no line of the storm")?
        .clone();
    if !output.lines.iter().any(|l| l.contains(PASSED_STATSTORM)) {
        return Err(format!("layer-posix statstorm: {said}"));
    }
    println!(
        "layer-posix statstorm on {}: {said} (in {seconds} s): ok",
        machine.name
    );
    Ok(())
}

/// `layer-posix statstorm breaks`: with `break-stat-limit-retry` the storm ends with EMFILE.
pub fn statstorm_breaks(machine: &qemu::Machine) -> Result<(), String> {
    let probe: &'static [&'static str] =
        Box::leak(vec!["phase-statstorm", "break-stat-limit-retry"].into_boxed_slice());
    let (output, seconds) = boot_with(
        machine,
        Build {
            probe,
            ..Build::default()
        },
        &new_disk()?,
        Vec::new(),
        LIMIT,
    )?;
    let said = output
        .lines
        .iter()
        .find(|l| l.contains("layer-posix: statstorm: "))
        .cloned()
        .unwrap_or_default();
    let emfile = said
        .split(" EMFILE")
        .next()
        .and_then(|h| h.rsplit(' ').next())
        .and_then(|n| n.parse::<u64>().ok())
        .unwrap_or(0);
    if emfile == 0 || output.lines.iter().any(|l| l.contains(PASSED_STATSTORM)) {
        return Err(format!(
            "layer-posix statstorm breaks: break-stat-limit-retry did not give EMFILE: {said:?}"
        ));
    }
    println!(
        "layer-posix statstorm breaks: break-stat-limit-retry is caught by {emfile} EMFILE of the storm (in {seconds} s)"
    );
    Ok(())
}

const PASSED_STATSTORM: &str = "layer-posix: statstorm checks passed";

const PASSED_DIECHAIN: &str = "layer-posix: diechain checks passed";

/// The lines of the layer service that ends at its first request (`probe-die-first-request`).
const DIE_LINE: &str = "layerd: probe-die-first-request: the service ends";

/// `layer-posix diechain`: two threads of a running program stat a name while three instances of the
/// layer service in a row end at their first request that names it; no call may end with EIO, since a
/// call that only reads is sent to each new instance until the window of its first close is spent.
pub fn diechain(machine: &qemu::Machine) -> Result<(), String> {
    let (output, seconds) = boot_with(
        machine,
        Build {
            probe: &["phase-diechain"],
            layerd: &["probe-die-first-request"],
            ..Build::default()
        },
        &new_disk()?,
        Vec::new(),
        LIMIT,
    )?;
    for l in output
        .lines
        .iter()
        .filter(|l| l.contains("layer-posix: diechain") || l.contains(DIE_LINE))
    {
        println!("{l}");
    }
    let died = output.lines.iter().filter(|l| l.contains(DIE_LINE)).count();
    if died != 3 {
        return Err(format!(
            "layer-posix diechain: {died} instances ended at their first request, 3 were due"
        ));
    }
    if !output.lines.iter().any(|l| l.contains(PASSED_DIECHAIN)) {
        return Err("layer-posix diechain: a call failed, see the lines".to_owned());
    }
    println!(
        "layer-posix diechain on {}: no call failed across three instances that ended at their first request (in {seconds} s): ok",
        machine.name
    );
    Ok(())
}

/// The checks of the clone-share role.
#[cfg(test)]
const CLONE_SHARE_CHECKS: [&str; 3] = [
    "a user that clones leaves the others their forks",
    "a user that takes sessions leaves the others their forks",
    "a user that fills its share leaves the others their opens",
];

const PASSED_CLONE_SHARE: &str = "layer-posix: clone share checks passed";

/// Boots the probe of the users' shares of the layer service's sessions.
fn clone_share_boot(
    machine: &qemu::Machine,
    probe: &'static [&'static str],
    layerd: &'static [&'static str],
    datafs: &'static [&'static str],
) -> Result<(qemu::Outcome, u64), String> {
    let (output, seconds) = boot_with(
        machine,
        Build {
            probe,
            layerd,
            datafs,
            ..Build::default()
        },
        &new_disk()?,
        Vec::new(),
        LIMIT,
    )?;
    for l in output.lines.iter().filter(|l| l.contains("clone-share:")) {
        println!("{l}");
    }
    Ok((output, seconds))
}

/// `layer-posix clone-share`: a user that takes every session the layer service gives it, by
/// CLONE and by SESSION, leaves the superuser and another user their forks (#1837).
pub fn clone_share(machine: &qemu::Machine) -> Result<(), String> {
    let (output, seconds) = clone_share_boot(machine, &["phase-cloneshare"], &[], &[])?;
    if !output.lines.iter().any(|l| l.contains(PASSED_CLONE_SHARE)) {
        return Err(format!(
            "layer-posix clone-share: a check failed; last lines: {:?}",
            &output.lines[output.lines.len().saturating_sub(20)..]
        ));
    }
    println!(
        "layer-posix clone-share on {}: in {seconds} s: ok",
        machine.name
    );
    Ok(())
}

/// `layer-posix clone-share break`: with no share of a user (`break-layerd-clone-share`) the
/// superuser's fork beside the clones fails, and with a place of an unbound session filled
/// (`break-datafs-place-unbound`) its open beside the users' files fails.
pub fn clone_share_break(machine: &qemu::Machine) -> Result<(), String> {
    let (output, seconds) = clone_share_boot(
        machine,
        &["phase-cloneshare"],
        &["break-layerd-clone-share"],
        &[],
    )?;
    for half in ["clones", "sessions"] {
        let line = format!("beside the {half} a fork of the superuser: errno ");
        let superuser_refused = output
            .lines
            .iter()
            .any(|l| l.contains(&line) && !l.contains("a fork of the superuser: errno 0,"));
        if !superuser_refused {
            return Err(format!(
                "layer-posix clone-share break: the superuser still forked beside the {half}; last lines: {:?}",
                &output.lines[output.lines.len().saturating_sub(20)..]
            ));
        }
    }
    println!("layer-posix clone-share break: caught in {seconds} s");
    // A forked child's session with the data file service is a clone nobody bound. The EMPTY of
    // its first open answers NOT_BOUND, the layer binds and asks again, and the file is counted
    // for the child's user; OPEN_INTO answers PLACE_LAPSED for a place of an unbound session.
    // With neither (`break-datafs-place-unbound`) the users' forked children share the part of
    // the unnamed.
    let (output, seconds) = clone_share_boot(
        machine,
        &["phase-cloneshare"],
        &[],
        &["break-datafs-place-unbound"],
    )?;
    let refused = output
        .lines
        .iter()
        .any(|l| l.contains("opens: user 1000 ") && !l.contains("the superuser errno 0"));
    if !refused {
        return Err(format!(
            "layer-posix open-share break: the superuser's child still opened; last lines: {:?}",
            &output.lines[output.lines.len().saturating_sub(20)..]
        ));
    }
    println!("layer-posix open-share break: caught in {seconds} s");
    Ok(())
}

const PASSED_POISON: &str = "layer-posix: poison checks passed";

/// The lines of the layer service that ends while it serves the poison request (`probe-poison`).
const POISON_LINE: &str = "layerd: probe-poison: the service ends";

/// What init says when it gives a service up: `init: layerd ended: exit code 1; broken: 5 failures in
/// 60 s`.
fn init_marked_broken(lines: &[String]) -> bool {
    lines
        .iter()
        .any(|l| l.contains("layerd ended") && l.contains("broken"))
}

/// `layer-posix poison`: a request that ends the service every time it is served ends four instances
/// (the one the call had open and three fresh ones) and then the call answers EIO. Init marks no
/// service broken, and the next ordinary stat succeeds.
pub fn poison(machine: &qemu::Machine) -> Result<(), String> {
    let (output, seconds) = boot_with(
        machine,
        Build {
            probe: &["phase-poison"],
            layerd: &["probe-poison"],
            ..Build::default()
        },
        &new_disk()?,
        Vec::new(),
        LIMIT,
    )?;
    for l in output
        .lines
        .iter()
        .filter(|l| l.contains("layer-posix: poison") || l.contains(POISON_LINE))
    {
        println!("{l}");
    }
    let died = output
        .lines
        .iter()
        .filter(|l| l.contains(POISON_LINE))
        .count();
    if died != 4 {
        return Err(format!(
            "layer-posix poison: {died} instances ended under the request, 4 were due"
        ));
    }
    if init_marked_broken(&output.lines) {
        return Err("layer-posix poison: init marked the layer service broken".to_owned());
    }
    if !output.lines.iter().any(|l| l.contains(PASSED_POISON)) {
        return Err(
            "layer-posix poison: the call or the next stat did not answer as due".to_owned(),
        );
    }
    println!(
        "layer-posix poison on {}: four instances ended, the call answered EIO, init marked none broken and the next stat succeeded (in {seconds} s): ok",
        machine.name
    );
    Ok(())
}

/// `layer-posix poison breaks`: with no limit on the deaths of fresh sessions
/// (`break-posix-poison-resend`) the request is sent to every new instance until init gives the
/// service up.
pub fn poison_breaks(machine: &qemu::Machine) -> Result<(), String> {
    let (output, seconds) = boot_with(
        machine,
        Build {
            probe: &["phase-poison", "break-posix-poison-resend"],
            layerd: &["probe-poison"],
            ..Build::default()
        },
        &new_disk()?,
        Vec::new(),
        LIMIT,
    )?;
    if !init_marked_broken(&output.lines) || output.lines.iter().any(|l| l.contains(PASSED_POISON))
    {
        return Err(
            "layer-posix poison breaks: break-posix-poison-resend did not reach the broken mark of init"
                .to_owned(),
        );
    }
    let died = output
        .lines
        .iter()
        .filter(|l| l.contains(POISON_LINE))
        .count();
    println!(
        "layer-posix poison breaks: break-posix-poison-resend is caught: {died} instances ended and init marked the service broken (in {seconds} s)"
    );
    Ok(())
}

/// `layer-posix diechain breaks`: the first version of the client sent a read request again once
/// (`break-posix-one-resend`), so the second instance that ends under a call gives it EIO.
pub fn diechain_breaks(machine: &qemu::Machine) -> Result<(), String> {
    let (output, seconds) = boot_with(
        machine,
        Build {
            probe: &["phase-diechain", "break-posix-one-resend"],
            layerd: &["probe-die-first-request"],
            ..Build::default()
        },
        &new_disk()?,
        Vec::new(),
        LIMIT,
    )?;
    let failed = output
        .lines
        .iter()
        .filter(|l| l.contains("layer-posix: diechain: FAILED CALL") && l.contains("errno 5"))
        .count();
    if failed == 0 || output.lines.iter().any(|l| l.contains(PASSED_DIECHAIN)) {
        return Err(format!(
            "layer-posix diechain breaks: break-posix-one-resend did not fail the row ({failed} calls with EIO)"
        ));
    }
    println!(
        "layer-posix diechain breaks: break-posix-one-resend is caught by {failed} calls that ended with EIO (in {seconds} s)"
    );
    Ok(())
}

/// `layer-posix restartloop breaks`: a thread that never asks again after the first answer BUILDING
/// waits for ever when the service ends under it, so the probe does not end in its time when the
/// restart hits a waiting thread; the count of the timers of the recheck against the held waits
/// fails the probe in every run.
pub fn restartloop_breaks(machine: &qemu::Machine) -> Result<(), String> {
    // The recheck left out: the probe does not end. The own check that never gives way: the ROLLBACK
    // waits for the check and keeps the jobs out, so a stat of a layer name ends with EIO and the
    // probe fails with no line of the check giving way.
    for (probe_break, layerd_break) in [
        (Some("break-posix-wait-no-recheck"), None),
        (None, Some("break-layerd-own-check-holds")),
    ] {
        let probe: &'static [&'static str] = match probe_break {
            Some(b) => Box::leak(vec!["phase-restartloop", b].into_boxed_slice()),
            None => &["phase-restartloop"],
        };
        let layerd: &'static [&'static str] = match layerd_break {
            // The check of the service waits at its start, so it is in work when the ROLLBACK
            // comes on a host of any speed (a fast host ends the check of 8,192 names within
            // the silence of the probe, and the break would hold nothing).
            Some(b) => Box::leak(vec!["probe-restart", "probe-slow-check", b].into_boxed_slice()),
            None => &["probe-restart"],
        };
        let boot = || {
            let disk = building_disk()?;
            boot_until(
                machine,
                Build {
                    probe,
                    layerd,
                    ..Build::default()
                },
                &disk,
                Vec::new(),
                std::time::Duration::from_secs(120),
                &[],
                ENDS,
            )
        };
        // A probe with a break may be caught by the hang of the run: its timeout is part of the
        // verdict, so the pool does not stretch it.
        let (mut output, mut seconds) = if probe_break.is_some() {
            crate::qemu::exact(boot)?
        } else {
            boot()?
        };
        // The check of the service begins at a quiet moment: on a slow host the ROLLBACK may come
        // before it, and such a boot says nothing of a check that holds.
        let in_work = |output: &crate::qemu::Outcome| {
            output
                .lines
                .iter()
                .any(|l| l.contains("layerd: layer 00 checked"))
        };
        let mut boots = 1;
        while layerd_break.is_some() && !in_work(&output) {
            if boots == 3 {
                return Err(
                    "layer-posix restartloop breaks: no check was in work at the rollback in three boots"
                        .into(),
                );
            }
            boots += 1;
            println!(
                "layer-posix restartloop breaks: no check was in work at the rollback, once more"
            );
            (output, seconds) = boot()?;
        }
        let passed = output.lines.iter().any(|l| l.contains(PASSED_RESTARTLOOP));
        let gave_way = output
            .lines
            .iter()
            .any(|l| l.contains("the check of the layers gave way to a rollback"));
        let name = probe_break.or(layerd_break).unwrap_or("");
        let caught = if probe_break.is_some() {
            // The row asserts the count of the timers of the recheck, so the break fails it in
            // every run; the probe that never ends is the other way it can be caught.
            !passed
                && (output.timed_out || output.lines.iter().any(|l| l.contains(RECHECK_LEFT_OUT)))
        } else {
            !passed && !gave_way
        };
        if !caught {
            return Err(format!(
                "layer-posix restartloop breaks: {name} did not hold the probe (passed {passed}, gave way {gave_way}, timed out {})",
                output.timed_out
            ));
        }
        println!("layer-posix restartloop breaks: {name} is caught by the probe (in {seconds} s)");
    }
    Ok(())
}

/// `layer-posix restartloop`: threads of a running program stat in a loop while the layer service
/// ends and comes back and while a ROLLBACK rebuilds the index of 8,192 names.
pub fn restartloop(machine: &qemu::Machine) -> Result<(), String> {
    // STAFETO_RESTARTLOOP_TRACE: the layer client says why a call failed (#916).
    let traced = std::env::var_os("STAFETO_RESTARTLOOP_TRACE").is_some();
    let (output, seconds) = boot_with(
        machine,
        Build {
            probe: if traced {
                &["phase-restartloop", "restartloop-trace"]
            } else {
                &["phase-restartloop"]
            },
            layerd: if std::env::var_os("STAFETO_RESTARTLOOP_SLOWDIE").is_some() {
                &["probe-restart", "probe-die-slow"]
            } else {
                &["probe-restart"]
            },
            ..Build::default()
        },
        &building_disk()?,
        Vec::new(),
        BUILDING_LIMIT,
    )?;
    let loops = read_loop_lines(&output.lines);
    for l in output.lines.iter().filter(|l| {
        l.contains("layer-posix: restartloop")
            || l.contains("layerd: index of")
            || l.contains("init: layerd ended")
            || (traced && l.contains("posix-abi: layer"))
    }) {
        println!("{l}");
    }
    if loops.len() != 4 {
        return Err(format!(
            "the probe told {} lines of calls, 4 were due",
            loops.len()
        ));
    }
    let passed = output.lines.iter().any(|l| l.contains(PASSED_RESTARTLOOP));
    if !passed {
        return Err("layer-posix restartloop: a call failed, see the lines".to_owned());
    }
    // The time from the end of the service to the end of the build of the new instance, on the one
    // clock of the guest: the longest wait of a call may exceed it by 100 ms at most.
    let die = output
        .lines
        .iter()
        .find_map(|l| {
            l.split("restartloop: die sent at ")
                .nth(1)?
                .split(' ')
                .next()?
                .parse::<u64>()
                .ok()
        })
        .ok_or("no line of the end of the service")?;
    let ready = output
        .lines
        .iter()
        .filter(|l| l.contains("layerd: index of 8192 names"))
        .filter_map(|l| {
            l.split("READY at ")
                .nth(1)?
                .split(' ')
                .next()?
                .parse::<u64>()
                .ok()
        })
        .next_back()
        .ok_or("no line of the end of the build of the new instance")?;
    loop_bounds(&loops, ready.saturating_sub(die))?;
    // The program was quiet for 5 s, so the service's own check was running when the ROLLBACK came:
    // it gave way, and the ROLLBACK took what it takes with no check (about 0.1 s) and at most the
    // longest hash of one file of the volume (2 s under QEMU) more.
    // On a fast host the check of the 8,192 names is over within the silence, and the service says
    // so before the rollback is sent: then there was nothing to give way.
    let at = |needle: &str| output.lines.iter().position(|l| l.contains(needle));
    let gave_way = at("layerd: the check of the layers gave way to a rollback at layer").is_some();
    let sent = at("layer-names: rollback sent at ");
    let finished_before = sent.is_some_and(|sent| {
        output.lines[..sent]
            .iter()
            .filter(|l| l.contains("layerd: layer ") && l.contains(" checked, "))
            .count()
            >= 2
    });
    if !gave_way && !finished_before {
        return Err("the check of the layers did not give way to the rollback".to_owned());
    }
    let rollback = loops
        .iter()
        .find(|l| l.kind == "rollback")
        .map_or(0, |l| l.reference);
    if rollback > 3_000 {
        return Err(format!(
            "the rollback took {rollback} ms, 3,000 were the most"
        ));
    }
    let worst = loops.iter().map(|l| l.longest).max().unwrap_or(0);
    println!(
        "layer-posix restartloop on {}: no EIO in {} calls across a restart and a rollback of 8,192 names (the rollback took {rollback} ms, the check gave way), longest wait {worst} ms, in {seconds} s: ok",
        machine.name,
        loops.iter().map(|l| l.answered).sum::<u64>()
    );
    Ok(())
}

// -------------------------------------------------------------------------------------- building

const PASSED_BUILDING: &str = "layer-posix: building checks passed";

/// The checks of the building probe (`cargo xtask layer-posix building`), in the order it runs them.
pub const BUILDING_CHECKS: [&str; 3] = [
    "a handler inside a call before its first wait ends the call with EINTR",
    "a program blocked on the build is interrupted by a signal as the rules say",
    "twelve threads wait for the build with no EIO and past the window",
];

/// The deliberate breaks of the building probe: the feature, whether it belongs to the probe or to
/// the layer service, and what catches it. The first is a failure of a check of the probe, the second
/// is init's line that the layer service is not ready after 30 s (READY said at the end of the build), and the
/// third tells nobody that the build is over, which the line of the service shows.
pub const BUILDING_BREAKS: [(&str, bool, &str); 4] = [
    (
        "break-outer-restart-nested-clears",
        true,
        "a handler inside a call before its first wait ends the call with EINTR",
    ),
    (
        "break-posix-build-window",
        true,
        "twelve threads wait for the build with no EIO and past the window",
    ),
    ("break-layerd-register-late", false, "not ready after 30 s"),
    ("break-layerd-ready-unnotified", false, "told"),
];

/// The layer service builds the 8,192 names slowly (`probe-slow-build`, about 40 s), so the build outlasts
/// the window of 6.2 s of the clients and the start deadline of init of 30 s.
const BUILDING_LAYERD: &[&str] = &["probe-slow-build"];
const BUILDING_PROBE: &[&str] = &["phase-building", "probe-signal-in-route"];
/// The longest a boot of the building probe may take: the slow build, the checks and the end.
const BUILDING_LIMIT: std::time::Duration = std::time::Duration::from_secs(420);
/// The longest a boot of a break may take.
const BUILDING_BREAK_LIMIT: std::time::Duration = std::time::Duration::from_secs(240);

fn building_disk() -> Result<Disk, String> {
    let disk = Disk(std::env::temp_dir().join(format!(
        "stafeto-layer-posix-building-{}.img",
        crate::unique_id()
    )));
    crate::data_image::make_layer_steps_volume(&disk.0, crate::layer_steps::DISK_BYTES)?;
    Ok(disk)
}

/// What the console says of a build that no window and no deadline ended: the service registered
/// once (init did not start it again), init marked no service silent, and the service told the
/// programs that waited for READY, four of the 12 threads (the places of one session), in one line.
pub fn read_building(lines: &[String]) -> Result<u32, String> {
    if let Some(late) = lines.iter().find(|l| l.contains("layerd not ready after")) {
        return Err(format!("init gave up waiting for the service: {late}"));
    }
    if let Some(silent) = lines.iter().find(|l| l.contains("silent service")) {
        return Err(format!(
            "init marked a service silent in the build: {silent}"
        ));
    }
    let registered = lines
        .iter()
        .filter(|l| l.contains("layerd: root registered"))
        .count();
    if registered != 1 {
        return Err(format!(
            "the layer service registered its root {registered} times, once was due: init started it again"
        ));
    }
    let told: u32 = lines
        .iter()
        .filter(|l| l.contains("layerd: READY told to "))
        .filter_map(|l| {
            l.split("layerd: READY told to ")
                .nth(1)?
                .split(' ')
                .next()?
                .parse::<u32>()
                .ok()
        })
        .sum();
    // One session of 12 threads holds four places (`PER_OWNER`): the others pause and ask
    // again.
    if told != 4 {
        return Err(format!(
            "the service told {told} waiting programs that the build was over, 4 were due (a session holds four places)"
        ));
    }
    Ok(told)
}

// ------------------------------------------------------------------------------- the lends (#1784)

/// A row of what the layer service lends the data file service, on one CPU: the role of the probe,
/// the features of the data file service, and each break with the service it stands in.
struct LendRow {
    name: &'static str,
    probe: &'static [&'static str],
    datafs: &'static [&'static str],
    failed: &'static str,
    /// A line, and one that must come after it: the walk row's second walk, the one that is
    /// judged, held back a write of COMPOSITION.
    after: Option<(&'static str, &'static str)>,
    breaks: &'static [(&'static str, &'static str)],
}

/// A SCHED_FIFO 20 program changes a name behind the change of an ordinary one beside a busy
/// SCHED_FIFO 10 loop.
const LEND_LOCK: LendRow = LendRow {
    name: "lend-lock",
    probe: &["phase-lend-lock"],
    datafs: &["probe-slow-change"],
    failed: "longest < LEND_LOCK_LIMIT_MS",
    after: None,
    breaks: &[
        ("layerd", "break-layerd-lock-waiter-unlent"),
        ("datafsd", "break-datafs-lend-ignored"),
    ],
};

/// A SCHED_FIFO 20 program waits for the end of the walk of the data file service through the layer
/// service, beside a busy SCHED_FIFO 10 loop.
const LEND_WALK: LendRow = LendRow {
    name: "lend-walk",
    probe: &["phase-lend-walk"],
    datafs: WALKING_DATAFS,
    failed: "took <= bound",
    after: Some((
        "layer-posix: lend-walk: alone:",
        "layerd: a write of COMPOSITION came back WALKING",
    )),
    breaks: &[
        ("layerd", "break-layerd-walk-waiter-unlent"),
        ("layerd", "break-layerd-walk-write-unlent"),
        ("datafsd", "break-datafs-walk-lend-dropped"),
    ],
};

/// A SCHED_FIFO 20 program that waits for the end of the walk is killed: a SCHED_FIFO 10 loop then
/// keeps its CPU while the walk goes on.
const LEND_KILL: LendRow = LendRow {
    name: "lend-kill",
    probe: &["phase-lend-kill"],
    datafs: WALKING_DATAFS,
    failed: "killed * 10 <= waited",
    after: None,
    breaks: &[("layerd", "break-layerd-lend-kept")],
};

/// Whether the lines the row asks for in order are there.
fn lend_in_order(row: &LendRow, lines: &[String]) -> bool {
    row.after.is_none_or(|(first, then)| {
        lines
            .iter()
            .position(|l| l.contains(first))
            .is_some_and(|at| lines[at..].iter().any(|l| l.contains(then)))
    })
}

fn lend_boot(
    machine: &qemu::Machine,
    row: &LendRow,
    brk: Option<(&'static str, &'static str)>,
) -> Result<(qemu::Outcome, u64), String> {
    let mut with = Build {
        probe: row.probe,
        datafs: row.datafs,
        ..Build::default()
    };
    if let Some((program, feature)) = brk {
        if program == "layerd" {
            with.layerd = Box::leak(vec![feature].into_boxed_slice());
        } else {
            let mut features = row.datafs.to_vec();
            features.push(feature);
            with.datafs = Box::leak(features.into_boxed_slice());
        }
    }
    let disk = if row.datafs == WALKING_DATAFS {
        walking_disk()?
    } else {
        new_disk()?
    };
    qemu::on_cpus(1, || {
        boot_until(
            machine,
            with,
            &disk,
            Vec::new(),
            WALKING_LIMIT,
            &[],
            "init: layer-posix ended: ",
        )
    })
}

fn lend_row(machine: &qemu::Machine, row: &LendRow) -> Result<(), String> {
    let (output, seconds) = lend_boot(machine, row, None)?;
    for line in mine(&output.lines) {
        println!("layer-posix {}: {line}", row.name);
    }
    let passed = format!("{PREFIX}{} checks passed", row.name);
    if !output.lines.iter().any(|l| l.contains(&passed)) {
        return Err(format!(
            "layer-posix {}: {:?}",
            row.name,
            mine(&output.lines)
        ));
    }
    if !lend_in_order(row, &output.lines) {
        return Err(format!(
            "layer-posix {}: the lines {:?} did not come in this order",
            row.name, row.after
        ));
    }
    if row.datafs == WALKING_DATAFS {
        let walk = walking_time(&output.lines)?;
        if walk < WALKING_MIN_MS {
            return Err(format!(
                "layer-posix {}: the walk took {walk} ms, under {WALKING_MIN_MS} ms",
                row.name
            ));
        }
    }
    qemu::expect_stopped_on(
        &output,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    println!(
        "layer-posix {} on {}: in {seconds} s: ok",
        row.name, machine.name
    );
    Ok(())
}

/// Each break of a row, one boot each: the wait of the real-time program is too long.
fn lend_breaks(machine: &qemu::Machine, row: &LendRow) -> Result<(), String> {
    for &brk in row.breaks {
        let (output, seconds) = lend_boot(machine, row, Some(brk))?;
        // A break is caught by its check; the walk row's break must meet the held write as
        // well, so that it is the write that was left to the thread's level.
        if !output.lines.iter().any(|l| l.contains(row.failed))
            || !lend_in_order(row, &output.lines)
        {
            return Err(format!(
                "layer-posix {} breaks: {} is not caught: {:?}",
                row.name,
                brk.1,
                mine(&output.lines)
            ));
        }
        println!(
            "layer-posix {} breaks: {} is caught by {:?} (in {seconds} s)",
            row.name, brk.1, row.failed
        );
    }
    Ok(())
}

pub fn lend_lock(machine: &qemu::Machine) -> Result<(), String> {
    lend_row(machine, &LEND_LOCK)
}

pub fn lend_lock_breaks(machine: &qemu::Machine) -> Result<(), String> {
    lend_breaks(machine, &LEND_LOCK)
}

pub fn lend_walk(machine: &qemu::Machine) -> Result<(), String> {
    lend_row(machine, &LEND_WALK)
}

pub fn lend_walk_breaks(machine: &qemu::Machine) -> Result<(), String> {
    lend_breaks(machine, &LEND_WALK)
}

pub fn lend_kill(machine: &qemu::Machine) -> Result<(), String> {
    lend_row(machine, &LEND_KILL)
}

pub fn lend_kill_breaks(machine: &qemu::Machine) -> Result<(), String> {
    lend_breaks(machine, &LEND_KILL)
}

// --------------------------------------------------------------------------------------- walking

const PASSED_WALKING: &str = "layer-posix: walking checks passed";

/// The check of the walking probe (`cargo xtask layer-posix walking`).
pub const WALKING_CHECKS: [&str; 1] = [
    "an open with O_TRUNC waits for the walk of the data file service and a signal ends the wait of another",
];

const WALKING_PROBE: &[&str] = &["phase-walking"];
/// The layer service of the walking row is built with the measurement of its steps: the row judges
/// the steps of the loop through the walk (the cold walk of #910).
const WALKING_LAYERD: &[&str] = &["steps"];
/// The longest step of the loop through the walk, wall time, at most (us).
const WALK_STEP_MAX_US: u64 = 50_000;
/// The steps of change jobs among the steps of the walk, at most, in percent. A loop that asks a
/// held job again at each notice makes 92 to 99.7 % of its steps for it, on a slow host and on a
/// fast one; a good walk makes 13 to 44 %. A rate of steps does not tell them apart: the budget of
/// the loop and the speed of the host set it.
const WALK_JOB_STEPS_PERCENT: u64 = 70;
/// The steps of the walk that are no step of a change job, at most: a good walk has under 200
/// (heartbeats and answers), a loop that asks itself for a step at every step has thousands.
const WALK_OTHER_STEPS_MAX: u64 = 1000;
/// The longest gap between two steps of the loop in the walk, at most, in percent of the heartbeat
/// period. In a quiet stretch the heartbeat alone wakes the loop, so a gap is a period and the delay
/// of the wake (1,000,012 us was measured on a hosted runner); a beat that is missed makes two.
const WALK_GAP_MAX_PERCENT: u64 = 150;
/// The data file service ends on the name `.die` (`probe-restart`).
const WALKING_DATAFS: &[&str] = &["probe-restart", "probe-slow-walk"];
const WALKING_LIMIT: std::time::Duration = std::time::Duration::from_secs(600);
/// The walk must last at least this long for the signal of the probe to land in the middle of it, ms.
const WALKING_MIN_MS: u64 = 5_000;

pub(crate) fn walking_disk() -> Result<Disk, String> {
    let disk = Disk(std::env::temp_dir().join(format!(
        "stafeto-layer-posix-walking-{}.img",
        crate::unique_id()
    )));
    crate::data_image::make_layer_posix_fill_volume(&disk.0, crate::data_image::DEFAULT_SIZE)?;
    Ok(disk)
}

/// The time of the walk the new instance of the data file service made after its end, ms, from its
/// line `datafs: first walk N blocks used, M reads, T ms`.
pub fn walking_time(lines: &[String]) -> Result<u64, String> {
    lines
        .iter()
        .filter(|l| l.contains("datafs: first walk "))
        .filter_map(|l| {
            l.rsplit(", ")
                .next()?
                .strip_suffix(" ms")?
                .parse::<u64>()
                .ok()
        })
        .next_back()
        .ok_or_else(|| "the data file service told no walk of its volume".to_owned())
}

/// `layer-posix walking`: the data file service ends and walks a volume of 106,000 reads; an open with
/// O_TRUNC of a file of the layer waits and succeeds when the walk ends (the file is empty), and a
/// signal ends the wait of a thread whose handler has no SA_RESTART with EINTR in the middle of the walk.
pub fn walking(machine: &qemu::Machine) -> Result<(), String> {
    walking_on(machine, "layer-posix walking", walking_disk)
}

/// The row of the cold walk on the disk `disk` makes: `layer-posix walking` on the volume of the
/// POSIX probe, `layer-steps walk` on the scale volume of 8,192 names (`walking_steps_disk`).
pub(crate) fn walking_on(
    machine: &qemu::Machine,
    name: &str,
    disk: fn() -> Result<Disk, String>,
) -> Result<(), String> {
    let (output, seconds) = boot_with(
        machine,
        Build {
            probe: WALKING_PROBE,
            datafs: WALKING_DATAFS,
            layerd: WALKING_LAYERD,
            ..Build::default()
        },
        &disk()?,
        Vec::new(),
        WALKING_LIMIT,
    )?;
    read_checks(&output.lines, &WALKING_CHECKS, PASSED_WALKING)?;
    let window = walk_window(&output.lines)?;
    crate::layer_steps::ratchet(&output.lines)?;
    let walk = walking_time(&output.lines)?;
    if walk < WALKING_MIN_MS {
        return Err(format!(
            "{name}: the walk took {walk} ms, under {WALKING_MIN_MS} ms: the signal cannot land in the middle of it"
        ));
    }
    qemu::expect_stopped_on(
        &output,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    println!(
        "{name} on {}: through the walk the loop took {} steps, the longest {} us of wall time (at most {WALK_STEP_MAX_US}), the longest gap between two steps {} us (the heartbeat period {} us), no direct call in the steps of the reaper, the commit and the changes",
        machine.name, window.0, window.1, window.2, window.3
    );
    println!(
        "{name} on {}: the walk of the data file service took {walk} ms; an open with O_TRUNC waited for it and the file is empty, a signal ended the wait of a thread without SA_RESTART with EINTR, in {seconds} s: ok",
        machine.name
    );
    Ok(())
}

/// The window of the walk in the steps of the loop, from the line `layerd: walk window: N steps, the
/// longest A us of wall time, the longest gap between two steps G us, heartbeat period H us, over T us`: the
/// steps, the longest step, the longest gap and the period. The longest step is at most
/// `WALK_STEP_MAX_US`, no beat of the heartbeat was missed (`WALK_GAP_MAX_PERCENT`), and the loop did
/// not spin (`WALK_JOB_STEPS_PERCENT`, `WALK_OTHER_STEPS_MAX`).
pub fn walk_window(lines: &[String]) -> Result<(u64, u64, u64, u64), String> {
    let mut best: Option<[u64; 6]> = None;
    for l in lines {
        let Some(rest) = l.split_once("layerd: walk window: ").map(|p| p.1) else {
            continue;
        };
        let nums: Vec<u64> = rest
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|w| w.parse().ok())
            .collect();
        if let Ok(window) = <[u64; 6]>::try_from(nums)
            && best.is_none_or(|b| window[0] > b[0])
        {
            best = Some(window);
        }
    }
    let [steps, longest, gap, period, over, jobs] =
        best.ok_or("layer-posix walking: the layer service told no window of the walk")?;
    if steps == 0 {
        return Err("layer-posix walking: no step of the loop in the walk".into());
    }
    if longest > WALK_STEP_MAX_US {
        return Err(format!(
            "layer-posix walking: a step of the loop took {longest} us of wall time in the walk, over {WALK_STEP_MAX_US} us"
        ));
    }
    if period != 0 && gap.saturating_mul(100) > period.saturating_mul(WALK_GAP_MAX_PERCENT) {
        return Err(format!(
            "layer-posix walking: the loop made no step for {gap} us in the walk, over {WALK_GAP_MAX_PERCENT} % of the heartbeat period of {period} us"
        ));
    }
    if jobs.saturating_mul(100) > steps.saturating_mul(WALK_JOB_STEPS_PERCENT) {
        return Err(format!(
            "layer-posix walking: {jobs} of the {steps} steps of the loop in {over} us of the walk are steps of change jobs, over {WALK_JOB_STEPS_PERCENT} %"
        ));
    }
    let others = steps.saturating_sub(jobs);
    if others > WALK_OTHER_STEPS_MAX {
        return Err(format!(
            "layer-posix walking: the loop took {others} steps in {over} us of the walk that are no step of a change job, over {WALK_OTHER_STEPS_MAX}"
        ));
    }
    Ok((steps, longest, gap, period))
}

/// The breaks of the walking probe: the feature, whether it belongs to the probe (the client) or to the
/// layer service, and the line the break leaves. `break-posix-walking-no-retry` gives WALKING to the
/// caller, who sees EAGAIN; `break-layerd-worker-walk-waits` keeps the worker waiting for the walk, so
/// no job runs and no WALKING reaches the client.
const WALKING_BREAKS: [(&str, bool, &str); 4] = [
    (
        "break-posix-walking-no-retry",
        true,
        "layer-posix: walking: the thread with the handler ended with rc -1 errno 11",
    ),
    (
        "break-layerd-worker-walk-waits",
        false,
        "layer-posix: walking: 0 answers WALKING",
    ),
    // The client keeps asking every 20 ms: the requests in the quiet seconds are many. The line is
    // the check that fails, since the length of the quiet time follows the load of the host.
    ("break-posix-walking-no-wait", true, ": fresh <= 2 (errno"),
    // The layer service tells nobody: the wait ends by its timer.
    (
        "break-layerd-walk-unnotified",
        false,
        "waits ended by notification 0",
    ),
];

/// The features of `walking_breaks`, one boot each.
pub fn walking_break_features() -> Vec<&'static str> {
    WALKING_BREAKS
        .iter()
        .map(|b| b.0)
        .chain([
            "break-layerd-walk-blocks",
            "break-layerd-walk-chatter",
            "break-layerd-walk-spin",
        ])
        .collect()
}

/// Each break of the walking probe, one boot each: the row fails and says what the break leaves.
pub fn walking_breaks(machine: &qemu::Machine, only: Option<&str>) -> Result<(), String> {
    let wanted = |feature: &str| only.is_none_or(|f| f == feature);
    for (feature, in_probe, line) in WALKING_BREAKS {
        if !wanted(feature) {
            continue;
        }
        let mut with = Build {
            probe: WALKING_PROBE,
            datafs: WALKING_DATAFS,
            ..Build::default()
        };
        if in_probe {
            with.probe = Box::leak(vec!["phase-walking", feature].into_boxed_slice());
        } else {
            with.layerd = Box::leak(vec![feature].into_boxed_slice());
        }
        let (output, seconds) = boot_until(
            machine,
            with,
            &walking_disk()?,
            Vec::new(),
            WALKING_LIMIT,
            &[],
            ENDS,
        )?;
        let mine = mine(&output.lines);
        let passed = mine.iter().any(|l| *l == &PASSED_WALKING[PREFIX.len()..]);
        let failed = mine
            .iter()
            .any(|l| l.starts_with(&format!("{} FAILED", WALKING_CHECKS[0])));
        let seen = output.lines.iter().any(|l| l.contains(line));
        if passed || !failed || !seen {
            return Err(format!(
                "layer-posix walking breaks: {feature} is not caught (passed {passed}, failed {failed}, line {line:?} seen {seen}); the lines: {mine:?}"
            ));
        }
        println!("layer-posix walking breaks: {feature} is caught: {line} (in {seconds} s)");
    }
    // The loop holds one step for 80 ms in the walk: the row of the steps of the walk fails.
    if wanted("break-layerd-walk-blocks") {
        let (output, seconds) = boot_until(
            machine,
            Build {
                probe: WALKING_PROBE,
                datafs: WALKING_DATAFS,
                layerd: &["steps", "break-layerd-walk-blocks"],
                ..Build::default()
            },
            &walking_disk()?,
            Vec::new(),
            WALKING_LIMIT,
            &[],
            ENDS,
        )?;
        match walk_window(&output.lines) {
            Err(e) if e.contains("a step of the loop took") => println!(
                "layer-posix walking breaks: break-layerd-walk-blocks is caught: {e} (in {seconds} s)"
            ),
            other => {
                return Err(format!(
                    "layer-posix walking breaks: break-layerd-walk-blocks is not caught: {other:?}"
                ));
            }
        }
    }
    // The loop asks for a step at every step: the steps come by thousands in a second.
    if wanted("break-layerd-walk-chatter") {
        let (output, seconds) = boot_until(
            machine,
            Build {
                probe: WALKING_PROBE,
                datafs: WALKING_DATAFS,
                layerd: &["steps", "break-layerd-walk-chatter"],
                ..Build::default()
            },
            &walking_disk()?,
            Vec::new(),
            std::time::Duration::from_secs(150),
            &[],
            ENDS,
        )?;
        match walk_window(&output.lines) {
            // The loop that asks for a step at every step starves the walk, which then never ends in
            // the time of the row: no window is told, or the window has thousands of steps of its own.
            Err(e)
                if e.contains("no step of a change job") || e.contains("no window of the walk") =>
            {
                println!(
                    "layer-posix walking breaks: break-layerd-walk-chatter is caught: {e} (in {seconds} s)"
                )
            }
            other => {
                return Err(format!(
                    "layer-posix walking breaks: break-layerd-walk-chatter is not caught: {other:?}"
                ));
            }
        }
    }
    if wanted("break-layerd-walk-spin") {
        let (output, seconds) = boot_until(
            machine,
            Build {
                probe: WALKING_PROBE,
                datafs: WALKING_DATAFS,
                layerd: &["steps", "break-layerd-walk-spin"],
                ..Build::default()
            },
            &walking_disk()?,
            Vec::new(),
            std::time::Duration::from_secs(150),
            &[],
            ENDS,
        )?;
        match walk_window(&output.lines) {
            Err(e)
                if e.contains("are steps of change jobs")
                    || e.contains("no window of the walk") =>
            {
                println!(
                    "layer-posix walking breaks: break-layerd-walk-spin is caught: {e} (in {seconds} s)"
                );
            }
            other => {
                return Err(format!(
                    "layer-posix walking breaks: break-layerd-walk-spin is not caught: {other:?}"
                ));
            }
        }
    }
    Ok(())
}

/// `layer-posix building`: a build of the index of 40 s, with threads and signals of programs that
/// wait for it.
pub fn building(machine: &qemu::Machine) -> Result<(), String> {
    let (output, seconds) = boot_with(
        machine,
        Build {
            probe: BUILDING_PROBE,
            layerd: BUILDING_LAYERD,
            ..Build::default()
        },
        &building_disk()?,
        Vec::new(),
        BUILDING_LIMIT,
    )?;
    read_checks(&output.lines, &BUILDING_CHECKS, PASSED_BUILDING)?;
    let told = read_building(&output.lines)?;
    let longest = output
        .lines
        .iter()
        .filter(|l| l.contains("layer-posix: building: "))
        .filter_map(|l| {
            l.rsplit("longest wait ")
                .next()?
                .split(' ')
                .next()?
                .parse::<u64>()
                .ok()
        })
        .max()
        .unwrap_or(0);
    qemu::expect_stopped_on(
        &output,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    println!(
        "layer-posix building on {}: a build of {seconds} s of the whole boot, 12 threads of one session waited up to {longest} ms (the window is 6,200 ms) with no EIO, {told} notifications held and told, a signal ended the wait with EINTR without SA_RESTART and the wait went on with it, init kept the service: ok",
        machine.name
    );
    Ok(())
}

/// Each break, one boot each.
pub fn building_breaks(machine: &qemu::Machine) -> Result<(), String> {
    for (feature, in_probe, caught) in BUILDING_BREAKS {
        let list: &'static [&'static str] = Box::leak(vec![feature].into_boxed_slice());
        let mut with = Build {
            probe: BUILDING_PROBE,
            layerd: BUILDING_LAYERD,
            ..Build::default()
        };
        if in_probe {
            with.probe = Box::leak(
                vec!["phase-building", "probe-signal-in-route", feature].into_boxed_slice(),
            );
        } else {
            with.layerd = Box::leak(vec!["probe-slow-build", list[0]].into_boxed_slice());
        }
        let stop = ENDS;
        let (output, seconds) = boot_until(
            machine,
            with,
            &building_disk()?,
            Vec::new(),
            BUILDING_BREAK_LIMIT,
            &[],
            stop,
        )?;
        let mine = mine(&output.lines);
        let passed = mine.iter().any(|l| *l == &PASSED_BUILDING[PREFIX.len()..]);
        let found = match caught {
            // No program is told that the build is over (the waiters find it out by their recheck,
            // 250 ms later at most, so the probe still ends): the service's line is missing.
            // The check of the probe fails on the count of the waits that ended by the timer (the
            // main sign), and the line of the service that says how many it told is missing (the
            // second).
            "told" => {
                !passed
                    && mine.iter().any(|l| {
                        l.starts_with(
                        "twelve threads wait for the build with no EIO and past the window FAILED",
                    )
                    })
                    && read_building(&output.lines).is_err_and(|e| e.contains("told 0"))
            }
            "not ready after 30 s" => output
                .lines
                .iter()
                .any(|l| l.contains("layerd not ready after 30 s")),
            check => {
                !passed
                    && mine
                        .iter()
                        .any(|l| l.starts_with(&format!("{check} FAILED")))
            }
        };
        if !found {
            return Err(format!(
                "layer-posix building breaks: {feature} is not caught by {caught:?}; the lines: {mine:?}"
            ));
        }
        println!("layer-posix building breaks: {feature} is caught by {caught:?} (in {seconds} s)");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------- copy

const PASSED_COPY: &str = "layer-posix: copy checks passed";
const PASSED_COPY_REREAD: &str = "layer-posix: copy reread checks passed";

/// The checks of the copy phase (`cargo xtask layer-posix copy`): a lower file is copied up when it
/// is written, in the order the probe runs them.
pub const COPY_CHECKS: [&str; 14] = [
    "a lower file that is written is copied up",
    "the copy keeps the owner, the mode, the times and the number",
    "a cut open makes an empty copy with the lower attributes",
    "chmod, chown, utimensat and truncate of a lower file copy it up",
    "chmod, chown and utimensat of a lower directory keep its number",
    "lchown of a lower link copies the link",
    "a lower program is never copied up and still runs",
    "a read open copies nothing",
    "a user without write rights is refused and nothing is copied",
    "two writers of one file make one copy",
    "a signal during the wait of a copy is EINTR without SA_RESTART",
    "a signal during the wait of a copy goes on with SA_RESTART",
    "the numbers of the copies are kept",
    "a lower file and a lower link are renamed after their copy with a mark on the old name",
];

/// The check of the second boot of the copy probe, on the disk the first one left.
pub const COPY_REREAD_CHECKS: [&str; 1] = ["the copies are the layer's with the numbers they had"];

/// The breaks of the copy up the probe must catch: the feature of the layer service and the checks
/// that must be among the failures.
pub const COPY_BREAKS: [(&str, &[&str]); 4] = [
    // The copy and the directories of its path take numbers of the counter: `st_ino` changes.
    (
        "break-layerd-copy-counter-ino",
        &["a lower file that is written is copied up"],
    ),
    // The copy keeps the owner, mode and times the volume gave it.
    (
        "break-layerd-copy-attrs",
        &["the copy keeps the owner, the mode, the times and the number"],
    ),
    // A program is copied like any file.
    (
        "break-layerd-copy-elf",
        &["a lower program is never copied up and still runs"],
    ),
    // The rename of a lower file leaves the old name unmarked: the lower name shows again.
    (
        "break-layerd-rename-no-mark",
        &["a lower file and a lower link are renamed after their copy with a mark on the old name"],
    ),
];

/// The copies of the whole run: the files of the checks that copy (nine of the probe, the two of two
/// signals and the two files of the renames), and the five writes and the two renames of a program
/// that begin a copy the worker refuses. The link of a rename is copied in the job: no copy of the table.
/// The cut of a lower file takes a place to read its first bytes and makes no file: that place
/// counts as dropped.
const COPIES_RESERVED: u32 = 19;
const COPIES_MADE_VISIBLE: u32 = 11;
const COPIES_DROPPED: u32 = 1;
const COPIES_FAILED: u32 = 7;

const COPY_PROBE: &[&str] = &["phase-copy"];
/// The layer service of the copy probe tells the counters of its copies.
const COPY_LAYERD: &[&str] = &["probe-copies"];
const COPY_REREAD_PROBE: &[&str] = &["phase-copyreread"];

/// The size of the disk of the copy probe: the data partition holds the copies (35 MiB of files
/// above all) and the rest of the volume.
const COPY_DISK_BYTES: u64 = 192 << 20;
/// The longest a boot of the copy probe may take: 35 MiB are copied through the window of a service
/// under emulation.
const COPY_LIMIT: std::time::Duration = std::time::Duration::from_secs(900);
/// The bytes of the lower files of 16 MiB and of 3 MiB (`BIG_BYTE` of the probe).
const BIG_BYTES: usize = 16 << 20;
const TWO_BYTES: usize = 3 << 20;

/// The byte `i` of the big lower files: what the probe compares (`BIG_BYTE` of layer.c).
fn big_byte(i: usize) -> u8 {
    ((i.wrapping_mul(7) + (i >> 12)) | 1) as u8
}

fn big(len: usize) -> &'static [u8] {
    Box::leak(
        (0..len)
            .map(big_byte)
            .collect::<Vec<u8>>()
            .into_boxed_slice(),
    )
}

/// The files of the lower set the copy probe writes (besides those of the image): the directory
/// `/copyup`, with files of other owners and modes, a directory, links, files of 16 and 3 MiB, and
/// the names the renames take.
pub fn copy_lower_files() -> Vec<crate::rootfs::RootFile> {
    use crate::rootfs::{RootFile, Source};
    let of = |path: &'static str, mode: u32, (uid, gid): (u32, u32), source: Source| RootFile {
        path,
        mode,
        uid,
        gid,
        source: Some(source),
    };
    let bytes = |name: &'static str, text: &'static [u8]| Source::Bytes(name, text);
    let dir = |path: &'static str, mode: u32, (uid, gid): (u32, u32)| RootFile {
        path,
        mode,
        uid,
        gid,
        source: None,
    };
    let user = (1000, 100);
    vec![
        dir("/copyup", 0o755, (0, 0)),
        of(
            "/copyup/append",
            0o640,
            user,
            bytes("lp-copy-append", b"lower line\n"),
        ),
        of(
            "/copyup/attrs",
            0o751,
            (1001, 102),
            bytes("lp-copy-attrs", b"attrs bytes\n"),
        ),
        of(
            "/copyup/big1",
            0o644,
            (0, 0),
            Source::Bytes("lp-copy-big1", big(BIG_BYTES)),
        ),
        of(
            "/copyup/big2",
            0o644,
            (0, 0),
            Source::Bytes("lp-copy-big2", big(BIG_BYTES)),
        ),
        of(
            "/copyup/chmod",
            0o644,
            user,
            bytes("lp-copy-chmod", b"chmod me\n"),
        ),
        of(
            "/copyup/chown",
            0o644,
            user,
            bytes("lp-copy-chown", b"chown me\n"),
        ),
        dir("/copyup/dir", 0o750, user),
        of(
            "/copyup/dir/in",
            0o644,
            (0, 0),
            bytes("lp-copy-dir-in", b"inside\n"),
        ),
        of(
            "/copyup/link",
            bootimg::rootfs::SYMLINK_MODE,
            (0, 0),
            Source::Link("append"),
        ),
        of(
            "/copyup/read",
            0o644,
            (0, 0),
            bytes("lp-copy-read", b"read only\n"),
        ),
        of(
            "/copyup/rn-file",
            0o640,
            user,
            bytes("lp-copy-rn-file", b"rename me\n"),
        ),
        of(
            "/copyup/rn-link",
            bootimg::rootfs::SYMLINK_MODE,
            (0, 0),
            Source::Link("rn-file"),
        ),
        of(
            "/copyup/rn-move",
            0o644,
            (0, 0),
            bytes("lp-copy-rn-move", b"move me\n"),
        ),
        of(
            "/copyup/trunc",
            0o600,
            user,
            bytes("lp-copy-trunc", b"to be cut\n"),
        ),
        of(
            "/copyup/trunc2",
            0o644,
            (0, 0),
            bytes("lp-copy-trunc2", b"truncate me\n"),
        ),
        of(
            "/copyup/two",
            0o644,
            (0, 0),
            Source::Bytes("lp-copy-two", big(TWO_BYTES)),
        ),
        of(
            "/copyup/utime",
            0o644,
            (0, 0),
            bytes("lp-copy-utime", b"utime\n"),
        ),
    ]
}

/// The counters of the last line of the layer service about its copies at or before `at` of the
/// console: reserved, made visible, dropped, failed.
fn copy_counts(lines: &[String], at: usize) -> Option<[u32; 4]> {
    lines[..at].iter().rev().find_map(|l| {
        let rest = l.split_once("layerd: copies ")?.1;
        let rest = rest.split_once(": ")?.1;
        let mut numbers = rest
            .split(", ")
            .map(|part| part.split_whitespace().next()?.parse().ok());
        Some([
            numbers.next()??,
            numbers.next()??,
            numbers.next()??,
            numbers.next()??,
        ])
    })
}

/// The place of the line the probe says as a marker.
fn marker(lines: &[String], name: &str) -> Result<usize, String> {
    let wanted = format!("{PREFIX}marker {name}");
    lines
        .iter()
        .position(|l| l.ends_with(&wanted))
        .ok_or_else(|| format!("the probe said no marker {name:?}"))
}

/// What the lines of the layer service say of the copies: a read open reserves none, two writers
/// reserve one, and the run ends with the counts the checks make; the start of each boot found
/// `work/` empty.
pub fn read_copy_counts(lines: &[String]) -> Result<(), String> {
    let counts = |name: &str| -> Result<[u32; 4], String> {
        let at = marker(lines, name)?;
        Ok(copy_counts(lines, at).unwrap_or([0; 4]))
    };
    let (begin, end) = (counts("read-begin")?, counts("read-end")?);
    if begin != end {
        return Err(format!(
            "a read open changed the copies of the service: {begin:?} before, {end:?} after"
        ));
    }
    let (begin, end) = (counts("deny-begin")?, counts("deny-end")?);
    if begin != end {
        return Err(format!(
            "a user without the right to write made a copy: {begin:?} before, {end:?} after"
        ));
    }
    let (begin, end) = (counts("two-begin")?, counts("two-end")?);
    if end[0] != begin[0] + 1 {
        return Err(format!(
            "two writers of one file made {} copies ({begin:?} before, {end:?} after)",
            end[1].saturating_sub(begin[0])
        ));
    }
    let last = copy_counts(lines, lines.len()).ok_or("the layer service said nothing of copies")?;
    let due = [
        COPIES_RESERVED,
        COPIES_MADE_VISIBLE,
        COPIES_DROPPED,
        COPIES_FAILED,
    ];
    if last != due {
        return Err(format!(
            "the copies at the end are {last:?} (reserved, made visible, dropped, failed), {due:?} were due"
        ));
    }
    Ok(())
}

/// The start of a boot found `work/` empty.
pub(crate) fn read_work_empty(lines: &[String]) -> Result<(), String> {
    if lines
        .iter()
        .any(|l| l.contains("layerd: work/ is empty at the start"))
    {
        return Ok(());
    }
    Err(format!(
        "the layer service did not find work/ empty at its start: {:?}",
        lines
            .iter()
            .filter(|l| l.contains("layerd: work/"))
            .collect::<Vec<_>>()
    ))
}

/// The copy probe: a lower file is copied up when it is written (one boot), and a second boot on the
/// disk reads the copies, their numbers and what they hold, and finds `work/` empty.
pub fn copy(machine: &qemu::Machine) -> Result<(), String> {
    let disk = copy_disk()?;
    let (first, first_seconds) = boot_with(
        machine,
        Build {
            probe: COPY_PROBE,
            layerd: COPY_LAYERD,
            ..Build::default()
        },
        &disk,
        copy_lower_files(),
        COPY_LIMIT,
    )?;
    read_checks(&first.lines, &COPY_CHECKS, PASSED_COPY)?;
    read_work_empty(&first.lines)?;
    read_copy_counts(&first.lines)?;
    // These boots run on the host's clock (no -icount).
    timer_endings(&first.lines, false)?;
    qemu::expect_stopped_on(
        &first,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    let (second, second_seconds) = boot_with(
        machine,
        Build {
            probe: COPY_REREAD_PROBE,
            layerd: COPY_LAYERD,
            ..Build::default()
        },
        &disk,
        copy_lower_files(),
        COPY_LIMIT,
    )?;
    read_checks(&second.lines, &COPY_REREAD_CHECKS, PASSED_COPY_REREAD)?;
    read_work_empty(&second.lines)?;
    qemu::expect_stopped_on(
        &second,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    println!(
        "layer-posix copy on {}: {} checks of the copy up in {first_seconds} s, {} check of the copies on a second boot in {second_seconds} s: ok",
        machine.name,
        COPY_CHECKS.len(),
        COPY_REREAD_CHECKS.len(),
    );
    Ok(())
}

fn copy_disk() -> Result<Disk, String> {
    let disk = Disk(std::env::temp_dir().join(format!(
        "stafeto-layer-posix-copy-{}.img",
        crate::unique_id()
    )));
    crate::data_image::make_layer_posix_volume(&disk.0, COPY_DISK_BYTES)?;
    Ok(disk)
}

/// How long after the timer of a waiter fired the service may tell the same wait, ms: a stall of the
/// host (a run without -icount) can delay the step of the service past the 250 ms of the timer.
pub const TIMER_TELL_MS: u64 = 300;

/// The waits for a copy that ended by the timer of the recheck, judged against the telling of the
/// service. A run under -icount allows none (the virtual time does not stall: a timer ending is a
/// lost wake). Without it an ending is allowed when the service told that same wait (the ticket)
/// no earlier than the deadline of the timer and no later than `TIMER_TELL_MS` after the waiter took
/// the expiry, since the notification of a telling before the deadline would have ended the wait.
/// The waiter may run long after the deadline on a loaded host, and a telling between the two is
/// late as well. An ending with no telling in that time is a lost wake. The resend after the ending
/// succeeded when the probe went on to its other checks.
pub fn timer_endings(lines: &[String], icount: bool) -> Result<(), String> {
    let number = |text: &str, marker: &str| -> Option<u64> {
        text.split(marker)
            .nth(1)?
            .split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse()
            .ok()
    };
    let endings: Vec<(u64, u64, u64)> = lines
        .iter()
        .filter(|l| l.contains("layer-posix: a wait for a copy ended by the timer: "))
        .filter_map(|l| {
            Some((
                number(l, "ticket ")?,
                number(l, "armed for ")?,
                number(l, " at ")?,
            ))
        })
        .collect();
    let told: Vec<(u64, u64)> = lines
        .iter()
        .filter(|l| l.contains("layerd: told ") && l.contains(" waiters of ticket "))
        .filter_map(|l| Some((number(l, "ticket ")?, number(l, " at ")?)))
        .collect();
    if endings.is_empty() {
        return Ok(());
    }
    if icount {
        return Err(format!(
            "layer-posix copy: {} waits for a copy ended by the timer under -icount: a lost wake",
            endings.len()
        ));
    }
    for (ticket, armed, fired) in &endings {
        let ok = told
            .iter()
            .any(|(t, at)| t == ticket && *at + 1 >= *armed && *at <= *fired + TIMER_TELL_MS);
        if !ok {
            return Err(format!(
                "layer-posix copy: a wait for the copy {ticket} ended by a timer armed for {armed} ms, taken at {fired} ms, and the service told it at {:?} ms, outside the deadline to {TIMER_TELL_MS} ms after the receipt: a lost wake",
                told.iter()
                    .filter(|(t, _)| t == ticket)
                    .map(|(_, at)| *at)
                    .collect::<Vec<_>>()
            ));
        }
    }
    Ok(())
}

/// Each break of the copy up, one boot each: the probe must fail and name the checks the break is
/// for.
pub fn copy_breaks(machine: &qemu::Machine) -> Result<(), String> {
    for (feature, checks) in COPY_BREAKS {
        let layerd: &'static [&'static str] =
            Box::leak(vec!["probe-copies", feature].into_boxed_slice());
        let disk = copy_disk()?;
        let (output, seconds) = boot_with(
            machine,
            Build {
                probe: COPY_PROBE,
                layerd,
                ..Build::default()
            },
            &disk,
            copy_lower_files(),
            COPY_LIMIT,
        )?;
        let mine = mine(&output.lines);
        if mine.iter().any(|l| *l == &PASSED_COPY[PREFIX.len()..]) {
            return Err(format!(
                "layer-posix copy breaks: {feature} did not fail the probe"
            ));
        }
        let failed: Vec<&&str> = mine.iter().filter(|l| l.contains(" FAILED")).collect();
        for check in checks {
            let wanted = format!("{check} FAILED");
            if !failed.iter().any(|l| l.starts_with(&wanted)) {
                return Err(format!(
                    "layer-posix copy breaks: {feature} did not fail {check:?}; the checks that failed: {failed:?}"
                ));
            }
        }
        println!("layer-posix copy breaks: {feature} is caught by {checks:?} (in {seconds} s)");
    }
    Ok(())
}

// ------------------------------------------------------------------------------------- freeze

const PASSED_FREEZE: &str = "layer-posix: freeze checks passed";
const PASSED_FREEZE_REREAD: &str = "layer-posix: freeze reread checks passed";

/// The checks of the freeze phase (`cargo xtask layer-posix freeze`), in the order the probe runs
/// them: the C probe makes names, the helper `/bin/layer-names freeze` freezes the live layer, and the
/// probe works on the names of the frozen layer.
pub const FREEZE_CHECKS: [&str; 11] = [
    "the live layer is frozen with its names in it",
    "the names read the same after the freeze",
    "a write to a frozen file copies it up",
    "an unlink of a frozen name hides it",
    "a rename of a frozen name gives the new name and hides the old",
    "a directory made over a removed frozen one is empty",
    "a link of a frozen layer is renamed and lchowned",
    "a freeze with a writer is busy and without one goes through",
    "sixty files of the layer are open at once in three processes",
    "the directory of the layers and its files are hidden",
    "LIST offers the frozen layers and the live one",
];

/// The check of the second boot, on the disk the first one left.
pub const FREEZE_REREAD_CHECKS: [&str; 1] = ["the stack of layers is the same after a restart"];

/// The check of the third boot, on the same disk.
pub const SEAL_FIRST_CHECKS: [&str; 2] = [
    "a freeze beside the check of the service is answered",
    "a session that takes no result holds two and another is served",
];

/// The breaks the freeze probe must catch: the feature, the program it is a feature of (`layerd` or
/// `datafsd`), whether the check is of the second boot, and the check that must fail.
pub const FREEZE_BREAKS: [(&str, &str, bool, &str); 6] = [
    // The unlink of a frozen name leaves no mark: the name is back after a restart.
    (
        "break-layerd-frozen-no-mark",
        "layerd",
        true,
        "the stack of layers is the same after a restart",
    ),
    // The copy up of a frozen file reads the lower set.
    (
        "break-layerd-frozen-copy-source",
        "layerd",
        false,
        "a write to a frozen file copies it up",
    ),
    // FREEZE does not ask for the writers.
    (
        "break-layerd-freeze-writers",
        "layerd",
        false,
        "a freeze with a writer is busy and without one goes through",
    ),
    // The build reads the layers top first: an opaque directory keeps what lies below it.
    (
        "break-layerd-build-order",
        "layerd",
        true,
        "the stack of layers is the same after a restart",
    ),
    // The table of open files has 24 places.
    (
        "break-datafs-files-24",
        "datafsd",
        false,
        "sixty files of the layer are open at once in three processes",
    ),
    // A link of a frozen layer is EXDEV for a rename and not supported for an lchown, as in part A.
    (
        "break-layerd-frozen-link-exdev",
        "layerd",
        false,
        "a link of a frozen layer is renamed and lchowned",
    ),
];

const FREEZE_PROBE: &[&str] = &["phase-freeze"];
const FREEZE_REREAD_PROBE: &[&str] = &["phase-freezereread"];
const SEAL_FIRST_PROBE: &[&str] = &["phase-sealfirst"];

/// The probe of the stack of layers: a freeze and the names over the frozen layer (one boot), and a
/// second boot on the disk the first one left, which builds the stack from the volume.
pub fn freeze(machine: &qemu::Machine) -> Result<(), String> {
    let disk = new_disk()?;
    let (first, first_seconds) = boot_on(
        machine,
        Build {
            probe: FREEZE_PROBE,
            ..Build::default()
        },
        &disk,
    )?;
    read_checks(&first.lines, &FREEZE_CHECKS, PASSED_FREEZE)?;
    qemu::expect_stopped_on(
        &first,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    let (second, second_seconds) = boot_on(
        machine,
        Build {
            probe: FREEZE_REREAD_PROBE,
            ..Build::default()
        },
        &disk,
    )?;
    read_checks(&second.lines, &FREEZE_REREAD_CHECKS, PASSED_FREEZE_REREAD)?;
    read_work_empty(&second.lines)?;
    // The second boot builds both sealed layers from their manifests (the line of the build says so).
    if !second
        .lines
        .iter()
        .any(|l| l.contains("layerd: 2 sealed layers built from their manifests"))
    {
        return Err(format!(
            "layer-posix freeze: the second boot did not build the two sealed layers from their manifests: {:?}",
            second
                .lines
                .iter()
                .filter(|l| l.contains("layerd:"))
                .collect::<Vec<_>>()
        ));
    }
    // The file COMPOSITION on the disk is version 2 with the two frozen layers, both sealed (a
    // FREEZE waits for the seal), and the live one; the files of each sealed layer are there.
    let text = crate::data_image::read_volume_file(&disk.0, b"/.layers/COMPOSITION")?;
    let text = String::from_utf8_lossy(&text);
    for want in [
        "STAFLAYR 2\n",
        "layer 00 frozen sealed",
        "layer 01 frozen sealed",
        "layer 02 live unsealed",
    ] {
        if !text.contains(want) {
            return Err(format!(
                "layer-posix freeze: COMPOSITION on the disk lacks {want:?}: {text:?}"
            ));
        }
    }
    for file in [
        &b"/.layers/00.MANIFEST"[..],
        b"/.layers/00.INODES",
        b"/.layers/01.MANIFEST",
        b"/.layers/01.INODES",
    ] {
        if crate::data_image::read_volume_file(&disk.0, file)?.is_empty() {
            return Err(format!(
                "layer-posix freeze: {} on the disk is empty",
                String::from_utf8_lossy(file)
            ));
        }
    }
    qemu::expect_stopped_on(
        &second,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    let third = seal_first(machine, &disk, &["probe-slow-check"])?;
    if !third.gave_way {
        return Err(
            "layer-posix freeze: the check of the service did not give way to the seal".into(),
        );
    }
    if !third.sealed_first {
        return Err(
            "layer-posix freeze: the seal of the layer 02 came after the check of the layer 00"
                .into(),
        );
    }
    let third_seconds = third.seconds;
    println!(
        "layer-posix freeze on {}: {} checks of the stack in {first_seconds} s, {} check after a restart in {second_seconds} s, a freeze whose seal went ahead of the check of the service in {third_seconds} s: ok",
        machine.name,
        FREEZE_CHECKS.len(),
        FREEZE_REREAD_CHECKS.len(),
    );
    Ok(())
}

/// The third boot on the disk of the two frozen layers: the service's own check begins at the first
/// quiet moment, and a FREEZE comes while its first job is at the hasher (`probe-slow-check`). Then
/// one session takes no result of its long operations.
struct Third {
    /// The line of the check that gave way to a seal.
    gave_way: bool,
    /// The layer the FREEZE made was sealed before the check ended the layer it was at: an order
    /// of two lines, with no bound of time.
    sealed_first: bool,
    seconds: u64,
}

fn seal_first(
    machine: &qemu::Machine,
    disk: &Disk,
    layerd: &'static [&'static str],
) -> Result<Third, String> {
    let (output, seconds) = boot_on(
        machine,
        Build {
            probe: SEAL_FIRST_PROBE,
            layerd,
            ..Build::default()
        },
        disk,
    )?;
    read_checks(
        &output.lines,
        &SEAL_FIRST_CHECKS,
        "layer-posix: seal first checks passed",
    )?;
    qemu::expect_stopped_on(
        &output,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    let at = |needle: &str| output.lines.iter().position(|l| l.contains(needle));
    let sealed = at("layerd: layer 02 sealed");
    Ok(Third {
        gave_way: at("the check of the layers gave way to a seal").is_some(),
        sealed_first: sealed.is_some_and(|sealed| {
            at("layerd: layer 00 checked").is_none_or(|checked| sealed < checked)
        }),
        seconds,
    })
}

/// `break-layerd-seal-behind-check`: the seal waits for the check, and no line says it gave way.
fn seal_first_break(machine: &qemu::Machine) -> Result<(), String> {
    let disk = new_disk()?;
    boot_on(
        machine,
        Build {
            probe: FREEZE_PROBE,
            ..Build::default()
        },
        &disk,
    )?;
    let third = seal_first(
        machine,
        &disk,
        &["probe-slow-check", "break-layerd-seal-behind-check"],
    )?;
    if third.gave_way || third.sealed_first {
        return Err(
            "layer-posix freeze breaks: break-layerd-seal-behind-check did not fail the row".into(),
        );
    }
    println!(
        "layer-posix freeze breaks: break-layerd-seal-behind-check is caught by the seal behind the check (in {} s)",
        third.seconds
    );
    Ok(())
}

/// `break-layerd-held-unbounded`: the third FREEZE of the session that takes no result is accepted.
fn held_break(machine: &qemu::Machine) -> Result<(), String> {
    let disk = new_disk()?;
    let build = |probe: &'static [&'static str]| Build {
        probe,
        layerd: &["break-layerd-held-unbounded"],
        ..Build::default()
    };
    boot_on(machine, build(FREEZE_PROBE), &disk)?;
    let (output, seconds) = boot_on(machine, build(SEAL_FIRST_PROBE), &disk)?;
    let wanted = format!("{} FAILED", SEAL_FIRST_CHECKS[1]);
    if !mine(&output.lines).iter().any(|l| l.starts_with(&wanted)) {
        return Err(
            "layer-posix freeze breaks: break-layerd-held-unbounded did not fail the row".into(),
        );
    }
    println!(
        "layer-posix freeze breaks: break-layerd-held-unbounded is caught by {:?} (in {seconds} s)",
        SEAL_FIRST_CHECKS[1]
    );
    Ok(())
}

/// Each break of the stack, one or two boots each: the probe must fail and name the check the break is
/// for.
pub fn freeze_breaks(machine: &qemu::Machine) -> Result<(), String> {
    two_boot_breaks(
        machine,
        "freeze",
        &FREEZE_BREAKS,
        (FREEZE_PROBE, FREEZE_REREAD_PROBE),
        (PASSED_FREEZE, PASSED_FREEZE_REREAD),
    )?;
    seal_first_break(machine)?;
    held_break(machine)
}

/// The breaks of a probe of one boot or two: the feature, the program it is a feature of, whether
/// the check is of the second boot, and the check that must fail.
fn two_boot_breaks(
    machine: &qemu::Machine,
    name: &str,
    breaks: &[(&'static str, &'static str, bool, &'static str)],
    (probe, reread): (&'static [&'static str], &'static [&'static str]),
    (passed_first, passed_second): (&str, &str),
) -> Result<(), String> {
    for &(feature, program, second, check) in breaks {
        let features: &'static [&'static str] = Box::leak(vec![feature].into_boxed_slice());
        let build = |probe: &'static [&'static str]| {
            let mut b = Build {
                probe,
                ..Build::default()
            };
            if program == "layerd" {
                b.layerd = features;
            } else {
                b.datafs = features;
            }
            b
        };
        let disk = new_disk()?;
        let (output, seconds) = if second {
            // The first boot must pass as it does without the break, and the second one fails.
            let (first, _) = boot_on(machine, build(probe), &disk)?;
            let _ = first;
            boot_on(machine, build(reread), &disk)?
        } else {
            boot_on(machine, build(probe), &disk)?
        };
        let mine = mine(&output.lines);
        let passed = if second {
            &passed_second[PREFIX.len()..]
        } else {
            &passed_first[PREFIX.len()..]
        };
        if mine.contains(&passed) {
            return Err(format!(
                "layer-posix {name} breaks: {feature} did not fail the probe"
            ));
        }
        let failed: Vec<&&str> = mine.iter().filter(|l| l.contains(" FAILED")).collect();
        let wanted = format!("{check} FAILED");
        if !failed.iter().any(|l| l.starts_with(&wanted)) {
            return Err(format!(
                "layer-posix {name} breaks: {feature} did not fail {check:?}; the checks that failed: {failed:?}"
            ));
        }
        println!("layer-posix {name} breaks: {feature} is caught by {check:?} (in {seconds} s)");
    }
    Ok(())
}

// ------------------------------------------------------------------------------------- rollback

const PASSED_ROLLBACK: &str = "layer-posix: rollback checks passed";
const PASSED_ROLLBACK_REREAD: &str = "layer-posix: rollback reread checks passed";

/// The checks of the rollback phase (`cargo xtask layer-posix rollback`), in the order the probe runs
/// them: three frozen layers and a live one, a rollback to the lowest, a rollback forward, a
/// removal of a deferred subtree and a squash of two layers.
pub const ROLLBACK_CHECKS: [&str; 6] = [
    "the names of three layers and a live one are made",
    "a rollback to the lowest layer takes the names above it away",
    "a rollback forward brings every name back with its bytes",
    "a removal takes a deferred subtree and leaves the rest",
    "a squash of two layers keeps the names and the bytes",
    "a file read through the data cache follows a freeze, a rollback and a squash",
];

/// The check of the second boot, on the disk the first one left.
pub const ROLLBACK_REREAD_CHECKS: [&str; 1] =
    ["the stack after a rollback and a removal is the same after a restart"];

/// The breaks the rollback probe must catch.
pub const ROLLBACK_BREAKS: [(&str, &str, bool, &str); 2] = [
    // The live layer is dropped whatever it holds: the rollback forward finds /rb/d gone.
    (
        "break-layerd-rollback-drop-live",
        "layerd",
        false,
        "a rollback forward brings every name back with its bytes",
    ),
    // The squash moves the files down into the lowest layer of its range, which is removed after.
    (
        "break-layerd-squash-in-place",
        "layerd",
        false,
        "a squash of two layers keeps the names and the bytes",
    ),
];

const ROLLBACK_PROBE: &[&str] = &["phase-rollback"];
const ROLLBACK_REREAD_PROBE: &[&str] = &["phase-rollbackreread"];

/// The probe of ROLLBACK and REMOVE: the names across a rollback and a rollback forward (one boot), and a
/// second boot on the disk the first one left.
pub fn rollback(machine: &qemu::Machine) -> Result<(), String> {
    let disk = new_disk()?;
    let (first, first_seconds) = boot_on(
        machine,
        Build {
            probe: ROLLBACK_PROBE,
            ..Build::default()
        },
        &disk,
    )?;
    read_checks(&first.lines, &ROLLBACK_CHECKS, PASSED_ROLLBACK)?;
    qemu::expect_stopped_on(
        &first,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    let (second, second_seconds) = boot_on(
        machine,
        Build {
            probe: ROLLBACK_REREAD_PROBE,
            ..Build::default()
        },
        &disk,
    )?;
    read_checks(
        &second.lines,
        &ROLLBACK_REREAD_CHECKS,
        PASSED_ROLLBACK_REREAD,
    )?;
    read_work_empty(&second.lines)?;
    // COMPOSITION on the disk: the two layers that stay, the new live layer, and no line of a layer
    // that goes; the layers that went have no directory, MANIFEST or INODES.
    let text = crate::data_image::read_volume_file(&disk.0, b"/.layers/COMPOSITION")?;
    let text = String::from_utf8_lossy(&text);
    for want in [
        "STAFLAYR 2\n",
        "layer 00 frozen sealed",
        "layer 01 frozen sealed",
        "layer 09 frozen sealed",
        "layer 13 frozen sealed",
        "layer 12 live unsealed",
    ] {
        if !text.contains(want) {
            return Err(format!(
                "layer-posix rollback: COMPOSITION on the disk lacks {want:?}: {text:?}"
            ));
        }
    }
    for gone in [
        "removing", "deferred", "squash", "layer 02", "layer 03", "layer 05", "layer 06",
        "layer 07", "layer 08", "layer 10", "layer 11",
    ] {
        if text.contains(gone) {
            return Err(format!(
                "layer-posix rollback: COMPOSITION on the disk still has {gone:?}: {text:?}"
            ));
        }
    }
    for file in [
        &b"/.layers/02.MANIFEST"[..],
        b"/.layers/03.MANIFEST",
        b"/.layers/05.MANIFEST",
        b"/.layers/06.MANIFEST",
        b"/.layers/07.MANIFEST",
        b"/.layers/02.INODES",
    ] {
        if crate::data_image::read_volume_file(&disk.0, file).is_ok_and(|b| !b.is_empty()) {
            return Err(format!(
                "layer-posix rollback: {} is still on the disk",
                String::from_utf8_lossy(file)
            ));
        }
    }
    qemu::expect_stopped_on(
        &second,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    println!(
        "layer-posix rollback on {}: {} checks of the rollbacks in {first_seconds} s, {} check after a restart in {second_seconds} s: ok",
        machine.name,
        ROLLBACK_CHECKS.len(),
        ROLLBACK_REREAD_CHECKS.len(),
    );
    Ok(())
}

pub fn rollback_breaks(machine: &qemu::Machine) -> Result<(), String> {
    two_boot_breaks(
        machine,
        "rollback",
        &ROLLBACK_BREAKS,
        (ROLLBACK_PROBE, ROLLBACK_REREAD_PROBE),
        (PASSED_ROLLBACK, PASSED_ROLLBACK_REREAD),
    )
}

// ------------------------------------------------------------------ races, full volume and cut

const PASSED_RACE: &str = "layer-posix: copy race checks passed";
const PASSED_FULL: &str = "layer-posix: copy full checks passed";
const PASSED_FULL_REREAD: &str = "layer-posix: copy full reread checks passed";
const PASSED_CUT: &str = "layer-posix: cut verify checks passed";

/// The checks of the race probe (`cargo xtask layer-posix copy race`): names that change while the
/// copy of a rename goes on, in the order the probe runs them.
pub const RACE_CHECKS: [&str; 4] = [
    "a name deleted during the copy of a rename stays deleted",
    "a name made during the copy of a rename is the one that moves",
    "two renames of one file make one move",
    "more files than places for copies are all copied",
];

/// The checks of the probe of the volume too small for a copy (`cargo xtask layer-posix copy full`),
/// and of the boot after it.
pub const FULL_CHECKS: [&str; 2] = [
    "a copy without space is ENOSPC for every waiter and for a rename",
    "the lower file is whole after a copy without space",
];
pub const FULL_REREAD_CHECKS: [&str; 1] = ["the lower file is whole and the copy is tried again"];

/// The checks of the verification after a cut (`cargo xtask layer-cut copy`).
pub const CUT_CHECKS: [&str; 3] = [
    "the copied file is whole with the lower attributes",
    "the renamed file has the old name or the new, never both and never torn",
    "the rename that was cut goes through when it is asked again",
];

const RACE_BYTES: usize = 3 << 20;
const SMALL_BYTES: usize = 1 << 20;
const FULL_BYTES: usize = 20 << 20;
const CUT_BYTES: usize = 200 << 10;
/// The disk of the probe of the full volume: the data partition is about 16 MiB.
const FULL_DISK_BYTES: u64 = 34 << 20;
const RACE_DISK_BYTES: u64 = 128 << 20;
/// The disk of the cut probe: the copies are 200 KiB.
pub(crate) const CUT_DISK_BYTES: u64 = 64 << 20;
/// The files of the race probe that more than fill the table of copies.
const RACE_MORE: [&str; 14] = [
    "/race/f00",
    "/race/f01",
    "/race/f02",
    "/race/f03",
    "/race/f04",
    "/race/f05",
    "/race/f06",
    "/race/f07",
    "/race/f08",
    "/race/f09",
    "/race/f10",
    "/race/f11",
    "/race/f12",
    "/race/f13",
];

fn pattern_file(
    path: &'static str,
    mode: u32,
    owner: (u32, u32),
    name: &'static str,
    bytes: &'static [u8],
) -> crate::rootfs::RootFile {
    crate::rootfs::RootFile {
        path,
        mode,
        uid: owner.0,
        gid: owner.1,
        source: Some(crate::rootfs::Source::Bytes(name, bytes)),
    }
}

fn directory(path: &'static str) -> crate::rootfs::RootFile {
    crate::rootfs::RootFile {
        path,
        mode: 0o755,
        uid: 0,
        gid: 0,
        source: None,
    }
}

/// The lower files of the race probe: three of 3 MiB to rename and fourteen of 1 MiB to write.
pub fn race_lower_files() -> Vec<crate::rootfs::RootFile> {
    let (large, small) = (big(RACE_BYTES), big(SMALL_BYTES));
    let mut files = vec![
        directory("/race"),
        pattern_file("/race/rc-a", 0o644, (0, 0), "lp-race-a", large),
        pattern_file("/race/rc-b", 0o644, (0, 0), "lp-race-b", large),
        pattern_file("/race/rc-c", 0o644, (0, 0), "lp-race-c", large),
    ];
    for path in RACE_MORE {
        files.push(pattern_file(path, 0o644, (0, 0), "lp-race-f", small));
    }
    files
}

const PASSED_PLACE: &str = "layer-posix: copy place checks passed";

/// The check of the probe of the full table of copies (`cargo xtask layer-posix copyfull`).
pub const PLACE_CHECKS: [&str; 1] =
    ["fourteen writers make the first write to their own file at once"];

const PLACE_BYTES: usize = 1 << 20;
const PLACE_DISK_BYTES: u64 = 128 << 20;
/// The window a client asks again for after an answer STARTING (`BUSY_WINDOW_NS` of the client), ms.
const BUSY_WINDOW_MS: u64 = 6200;
/// The files of the probe of the full table: one for each process, more than the table holds.
const PLACE_FILES: [&str; 14] = [
    "/place/p00",
    "/place/p01",
    "/place/p02",
    "/place/p03",
    "/place/p04",
    "/place/p05",
    "/place/p06",
    "/place/p07",
    "/place/p08",
    "/place/p09",
    "/place/p10",
    "/place/p11",
    "/place/p12",
    "/place/p13",
];

/// The lower files of the probe of the full table of copies.
pub fn place_lower_files() -> Vec<crate::rootfs::RootFile> {
    let bytes = big(PLACE_BYTES);
    let mut files = vec![directory("/place")];
    for path in PLACE_FILES {
        files.push(pattern_file(path, 0o644, (0, 0), "lp-place", bytes));
    }
    files
}

/// What the probe of the full table says of its writes.
#[derive(Debug, PartialEq, Eq)]
pub struct PlaceLine {
    pub writes: u64,
    pub failed: u64,
    pub eio: u64,
    pub longest_ms: u64,
    pub shortest_ms: u64,
    /// The waits for a copy that the service held and that ended by its notification, and by the
    /// recheck of the timer.
    pub notified: u64,
    pub timed: u64,
}

/// The line `layer-posix: copyplace: N writes, F failed (E EIO, O other), longest wait L ms, shortest S
/// ms, waits ended by the notification A, by the timer B`.
pub fn place_line(lines: &[String]) -> Option<PlaceLine> {
    let rest = lines
        .iter()
        .find_map(|l| l.split("layer-posix: copyplace: ").nth(1))?;
    let after = |marker: &str| -> Option<u64> {
        rest.split(marker)
            .nth(1)?
            .split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse()
            .ok()
    };
    Some(PlaceLine {
        writes: number_before(rest, " writes")?,
        failed: number_before(rest, " failed")?,
        eio: number_before(rest, " EIO")?,
        longest_ms: number_before(rest, " ms, shortest")?,
        shortest_ms: after("shortest ")?,
        notified: after("by the notification ")?,
        timed: after("by the timer ")?,
    })
}

/// What the service says of the waiters it told that a place was free: how many, how many sent
/// their request again and the worst gap (ms) between the telling and the request, from the last
/// line `layerd: STARTING answered ...: ... copy place told N, resent M, worst gap G ms`.
pub fn place_told(lines: &[String]) -> Option<(u64, u64, u64)> {
    let line = lines
        .iter()
        .rev()
        .find(|l| l.contains("layerd: STARTING answered") && l.contains("copy place told "))?;
    let rest = line.split("copy place told ").nth(1)?;
    let told = rest.split(',').next()?.trim().parse().ok()?;
    let resent = rest
        .split("resent ")
        .nth(1)?
        .split(',')
        .next()?
        .trim()
        .parse()
        .ok()?;
    let gap = rest
        .split("worst gap ")
        .nth(1)?
        .split(' ')
        .next()?
        .parse()
        .ok()?;
    Some((told, resent, gap))
}

/// The gap the waiter's resend may take after the service told it, ms.
const PLACE_GAP_MS: u64 = 300;

fn place_boot(
    machine: &qemu::Machine,
    layerd: &'static [&'static str],
) -> Result<(qemu::Outcome, u64), String> {
    let disk = small_disk("place", PLACE_DISK_BYTES)?;
    // The tellings of the service are logged (`probe-copies`): the host finds the telling of each wait
    // that ended by its timer.
    let layerd: &'static [&'static str] = if layerd.contains(&"probe-copies") {
        layerd
    } else {
        Box::leak(
            layerd
                .iter()
                .copied()
                .chain(["probe-copies"])
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        )
    };
    boot_with(
        machine,
        Build {
            probe: &["phase-copyplace"],
            layerd,
            ..Build::default()
        },
        &disk,
        place_lower_files(),
        COPY_LIMIT,
    )
}

/// The full table of copies: twelve processes and two threads of the probe make the first write to a
/// file of their own at once (the guest has room for thirteen children only). Twelve copies fit the
/// table and two requests wait for a place. Every write is done, none fails, the service told the
/// waiters, and the longest wait is longer than the window that an answer STARTING gives (the copies
/// of the probe end 7 s late).
pub fn copy_place(machine: &qemu::Machine) -> Result<(), String> {
    let (output, seconds) = place_boot(machine, &["probe-slow-copy"])?;
    read_checks(&output.lines, &PLACE_CHECKS, PASSED_PLACE)?;
    let line = place_line(&output.lines)
        .ok_or_else(|| "the probe did not say how its writes went".to_owned())?;
    let (told, resent, gap) = place_told(&output.lines)
        .ok_or_else(|| "the service did not say which waiters it told".to_owned())?;
    if line.writes != 14 || line.failed != 0 || line.eio != 0 {
        return Err(format!("layer-posix copyfull: {line:?}"));
    }
    if told == 0 {
        return Err("layer-posix copyfull: the service told no waiting program".to_owned());
    }
    if line.longest_ms <= BUSY_WINDOW_MS || line.longest_ms < line.shortest_ms {
        return Err(format!(
            "layer-posix copyfull: the longest wait {} ms is not longer than the window of {BUSY_WINDOW_MS} ms",
            line.longest_ms
        ));
    }
    // These boots run on the host's clock (no -icount).
    place_ends(&line, told, &output.lines, false)?;
    if resent != told || gap > PLACE_GAP_MS {
        return Err(format!(
            "layer-posix copyfull: of {told} waiters told {resent} sent their request again, the worst gap {gap} ms (at most {PLACE_GAP_MS} ms)"
        ));
    }
    qemu::expect_stopped_on(
        &output,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    println!(
        "layer-posix copyfull on {}: 14 writes, 0 failed, the service told {told} waiting programs and all {resent} sent their request again within {gap} ms (worst), {} waits ended by the notification and {} by the timer (each told by the service at once), longest wait {} ms (window {BUSY_WINDOW_MS} ms), shortest {} ms, in {seconds} s: ok",
        machine.name, line.notified, line.timed, line.longest_ms, line.shortest_ms
    );
    Ok(())
}

/// How the waits of the full table of copies ended: every wait that the service told ended by the
/// notification or by the timer, and each ending by the timer has the telling of the service for the
/// same ticket at or after the timer and within 300 ms (`timer_endings`: the verdict of `copy`; under
/// -icount no ending by the timer passes).
pub fn place_ends(
    line: &PlaceLine,
    told: u64,
    lines: &[String],
    icount: bool,
) -> Result<(), String> {
    if line.notified + line.timed < told {
        return Err(format!(
            "layer-posix copyfull: {} waits ended by the notification and {} by the timer, the service told {told}",
            line.notified, line.timed
        ));
    }
    if line.timed == 0 {
        return Ok(());
    }
    timer_endings(lines, icount)
        .map_err(|e| e.replace("layer-posix copy:", "layer-posix copyfull:"))
}

/// The breaks of the full table of copies: `break-layerd-copy-full-starting` (the old answer
/// STARTING): the requests that find the table full ask again for the window and then fail with EIO;
/// `break-layerd-copy-place-unwoken`: the service tells no waiter, so every wait ends by the timer of
/// the recheck and the resend comes late.
pub fn copy_place_breaks(machine: &qemu::Machine) -> Result<(), String> {
    let breaks: [(&'static [&'static str], &str); 2] = [
        (
            &["probe-slow-copy", "break-layerd-copy-full-starting"],
            "break-layerd-copy-full-starting",
        ),
        (
            &["probe-slow-copy", "break-layerd-copy-place-unwoken"],
            "break-layerd-copy-place-unwoken",
        ),
    ];
    for (features, name) in breaks {
        let (output, seconds) = place_boot(machine, features)?;
        let line = place_line(&output.lines)
            .ok_or_else(|| "the probe did not say how its writes went".to_owned())?;
        let told = place_told(&output.lines);
        let passed = output.lines.iter().any(|l| l.contains(PASSED_PLACE));
        let caught = if name == "break-layerd-copy-full-starting" {
            line.eio != 0 && !passed
        } else {
            // No waiter is told: the waits end by the timer, and the service has no telling to
            // measure a resend against.
            line.timed != 0 && told.is_none_or(|(told, _, _)| told == 0)
        };
        if !caught {
            return Err(format!(
                "layer-posix copyfull breaks: {name} did not hold the probe: {line:?}, told {told:?}"
            ));
        }
        println!(
            "layer-posix copyfull breaks: {name} is caught by the probe ({} of {} writes failed with EIO, {} waits ended by the timer, in {seconds} s)",
            line.eio, line.writes, line.timed
        );
    }
    Ok(())
}

/// The lower file of the probe of the full volume: 20 MiB on a volume of 16 MiB.
pub fn full_lower_files() -> Vec<crate::rootfs::RootFile> {
    vec![
        directory("/full"),
        pattern_file("/full/big", 0o644, (0, 0), "lp-full-big", big(FULL_BYTES)),
    ]
}

/// The lower files of the cut probe: a file to copy up and a file to rename, with owners and modes of
/// their own.
pub fn cut_lower_files() -> Vec<crate::rootfs::RootFile> {
    let bytes = big(CUT_BYTES);
    vec![
        directory("/cutup"),
        pattern_file("/cutup/a", 0o640, (1000, 100), "lp-cut-a", bytes),
        pattern_file("/cutup/b", 0o600, (1001, 101), "lp-cut-b", bytes),
    ]
}

pub(crate) fn small_disk(name: &str, bytes: u64) -> Result<Disk, String> {
    let disk = Disk(std::env::temp_dir().join(format!(
        "stafeto-layer-posix-{name}-{}.img",
        crate::unique_id()
    )));
    crate::data_image::make_layer_posix_volume(&disk.0, bytes)?;
    Ok(disk)
}

/// Names that change during the copy of a rename: a name deleted, a name made, two renames of one
/// file, and more files than places in the table of copies.
pub fn copy_race(machine: &qemu::Machine) -> Result<(), String> {
    let disk = small_disk("race", RACE_DISK_BYTES)?;
    let (output, seconds) = boot_with(
        machine,
        Build {
            probe: &["phase-copyrace"],
            ..Build::default()
        },
        &disk,
        race_lower_files(),
        COPY_LIMIT,
    )?;
    read_checks(&output.lines, &RACE_CHECKS, PASSED_RACE)?;
    read_work_empty(&output.lines)?;
    qemu::expect_stopped_on(
        &output,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    println!(
        "layer-posix copy race on {}: {} checks of names that change during a copy in {seconds} s: ok",
        machine.name,
        RACE_CHECKS.len()
    );
    Ok(())
}

/// The break of the probe of the volume too small for a copy: `break-layerd-walk-end-lost` (the end of the
/// walk of the data file service is told to the loop before it takes the answer WALKING of the removal
/// of the file the failed copy left in `work/`, and the loop holds the reaper for a notice that is gone):
/// the file stays, its blocks stay used, and the probe finds no room for 64 KiB (#966).
pub fn copy_full_breaks(machine: &qemu::Machine) -> Result<(), String> {
    let disk = small_disk("fullbreak", FULL_DISK_BYTES)?;
    let (first, seconds) = boot_with(
        machine,
        Build {
            probe: &["phase-copyfull"],
            layerd: &["break-layerd-walk-end-lost"],
            ..Build::default()
        },
        &disk,
        full_lower_files(),
        COPY_LIMIT,
    )?;
    let caught = first
        .lines
        .iter()
        .any(|l| l.contains("the lower file is whole after a copy without space FAILED"))
        && first.lines.iter().any(|l| l.contains("made (errno 28)"));
    if !caught {
        return Err(
            "layer-posix copy full breaks: break-layerd-walk-end-lost did not hold the probe"
                .to_owned(),
        );
    }
    println!(
        "layer-posix copy full breaks: break-layerd-walk-end-lost is caught by the probe (no room for 64 KiB after the copy, in {seconds} s)"
    );
    Ok(())
}

/// A copy on a volume that is too small: ENOSPC for every waiter, the lower file whole, and a second
/// boot that finds `work/` empty (the copy left nothing).
pub fn copy_full(machine: &qemu::Machine) -> Result<(), String> {
    let disk = small_disk("full", FULL_DISK_BYTES)?;
    let (first, first_seconds) = boot_with(
        machine,
        Build {
            probe: &["phase-copyfull"],
            ..Build::default()
        },
        &disk,
        full_lower_files(),
        COPY_LIMIT,
    )?;
    read_checks(&first.lines, &FULL_CHECKS, PASSED_FULL)?;
    qemu::expect_stopped_on(
        &first,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    let (second, second_seconds) = boot_with(
        machine,
        Build {
            probe: &["phase-copyfullreread"],
            ..Build::default()
        },
        &disk,
        full_lower_files(),
        COPY_LIMIT,
    )?;
    read_checks(&second.lines, &FULL_REREAD_CHECKS, PASSED_FULL_REREAD)?;
    read_work_empty(&second.lines)?;
    qemu::expect_stopped_on(
        &second,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    println!(
        "layer-posix copy full on {}: ENOSPC for the waiters of a copy of 20 MiB on 16 MiB in {first_seconds} s, the lower file whole and work/ empty on a second boot in {second_seconds} s: ok",
        machine.name
    );
    Ok(())
}

/// The points of the cut: the number, what has happened, whether the cut leaves a file in `work/` (the
/// points before the rename of the copy into the layer do), and whether the rename of `/cutup/b` is
/// done (the name found after the cut is the new one). Points 1 to 4 fire in the open of `/cutup/a`,
/// before the probe has begun the rename, so `/cutup/b` has its old name there; point 5 leaves the
/// copy under the old name (its mark is written, the move is not), and point 6 the new name.
pub const CUT_POINTS: [(u8, &str, bool, bool); 6] = [
    (1, "the file in work/ is made, no byte in it", true, false),
    (
        2,
        "the first cell of the file in work/ is written",
        true,
        false,
    ),
    (3, "the file in work/ is whole and closed", true, false),
    (4, "the copy is renamed into the layer", false, false),
    (5, "the old name of the rename is marked", false, false),
    (6, "the volume has the new name of the rename", false, true),
];

/// The names the probe found after a cut, from its line `cut found the old name N, the new name M`.
pub fn cut_found(lines: &[String]) -> Result<(bool, bool), String> {
    lines
        .iter()
        .find_map(|l| {
            let rest = l.split_once("cut found the old name ")?.1;
            let (old, new) = rest.split_once(", the new name ")?;
            Some((old.trim() == "1", new.trim() == "1"))
        })
        .ok_or_else(|| "the probe did not say which names it found".to_owned())
}

/// How many names `work/` held at the start of a boot, from the line of the layer service.
pub fn work_held(lines: &[String]) -> Result<usize, String> {
    if lines
        .iter()
        .any(|l| l.contains("layerd: work/ is empty at the start"))
    {
        return Ok(0);
    }
    lines
        .iter()
        .find_map(|l| {
            l.split_once("layerd: work/ held ")?
                .1
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .ok_or_else(|| "the layer service said nothing of work/ at its start".to_owned())
}

/// One point of the cut: the service stops at the point and the machine is killed, then the same disk
/// is started again with the verification.
fn cut_point(
    machine: &qemu::Machine,
    point: u8,
    what: &str,
    leaves: bool,
    moved: bool,
) -> Result<(), String> {
    let disk = small_disk(&format!("cut{point}"), CUT_DISK_BYTES)?;
    let at = point.to_string();
    let marker = format!("layerd: cut point {point}");
    let (cut, cut_seconds) = boot_until(
        machine,
        Build {
            probe: &["phase-cut"],
            layerd: &["probe-cut"],
            ..Build::default()
        },
        &disk,
        cut_lower_files(),
        LIMIT,
        &[("STAFETO_LAYERD_CUT_AT", &at)],
        &marker,
    )?;
    if !cut.stopped_on_marker {
        return Err(format!(
            "layer-cut {point}: the service never said {marker:?}: {:?}",
            cut.lines
                .iter()
                .filter(|l| l.contains("layer-posix:") || l.contains("layerd:"))
                .collect::<Vec<_>>()
        ));
    }
    let (verify, verify_seconds) = boot_until(
        machine,
        Build {
            probe: &["phase-cutverify"],
            ..Build::default()
        },
        &disk,
        cut_lower_files(),
        LIMIT,
        &[],
        ENDS,
    )
    .map_err(|e| format!("layer-cut {point}: {e}"))?;
    read_checks(&verify.lines, &CUT_CHECKS, PASSED_CUT)
        .map_err(|e| format!("layer-cut {point} ({what}): {e}"))?;
    let found = cut_found(&verify.lines)?;
    if found != (!moved, moved) {
        return Err(format!(
            "layer-cut {point} ({what}): the probe found (old name, new name) {found:?}, {:?} were due",
            (!moved, moved)
        ));
    }
    let held = work_held(&verify.lines)?;
    if (held > 0) != leaves {
        return Err(format!(
            "layer-cut {point} ({what}): work/ held {held} names at the start of the next boot, {} were due",
            if leaves { "some" } else { "none" }
        ));
    }
    qemu::expect_stopped_on(
        &verify,
        "init: layer-posix ended: exit code 0, not restarted",
    )?;
    println!(
        "layer-cut copy {point}: cut when {what} ({cut_seconds} s), the old file or the new after it ({verify_seconds} s), work/ held {held}: ok"
    );
    Ok(())
}

/// `cargo xtask layer-cut copy [point]`: the power cut during a copy up and between the steps of the
/// rename of a lower file.
pub fn cut_command(args: &[String], machine: &qemu::Machine) -> Result<(), String> {
    match args {
        [what] if what == "copy" => {
            for (point, what, leaves, moved) in CUT_POINTS {
                cut_point(machine, point, what, leaves, moved)?;
            }
            Ok(())
        }
        [what, point] if what == "copy" => {
            let point: u8 = point
                .parse()
                .map_err(|_| format!("layer-cut copy: {point} is not a point"))?;
            let (_, what, leaves, moved) = CUT_POINTS
                .iter()
                .copied()
                .find(|(p, _, _, _)| *p == point)
                .ok_or_else(|| format!("layer-cut copy: no point {point}"))?;
            cut_point(machine, point, what, leaves, moved)
        }
        _ => Err("layer-cut copy [point 1 to 6]".to_owned()),
    }
}

/// The break of the cut probe: the worker makes the copy at its final name, so a cut leaves a partial
/// file under the name.
pub const CUT_BREAK: (&str, u8) = ("break-layerd-copy-rename-open", 2);

/// `cargo xtask layer-cut breaks`: the break that makes the copy visible before its end must fail the
/// verification of a cut in the middle of the copy.
pub fn cut_breaks(machine: &qemu::Machine) -> Result<(), String> {
    let (feature, point) = CUT_BREAK;
    let disk = small_disk("cutbreak", CUT_DISK_BYTES)?;
    let at = point.to_string();
    let marker = format!("layerd: cut point {point}");
    let layerd: &'static [&'static str] = Box::leak(vec!["probe-cut", feature].into_boxed_slice());
    let (cut, _) = boot_until(
        machine,
        Build {
            probe: &["phase-cut"],
            layerd,
            ..Build::default()
        },
        &disk,
        cut_lower_files(),
        LIMIT,
        &[("STAFETO_LAYERD_CUT_AT", &at)],
        &marker,
    )?;
    if !cut.stopped_on_marker {
        return Err(format!(
            "layer-cut breaks: {feature}: no cut at point {point}"
        ));
    }
    let (verify, seconds) = boot_until(
        machine,
        Build {
            probe: &["phase-cutverify"],
            layerd,
            ..Build::default()
        },
        &disk,
        cut_lower_files(),
        LIMIT,
        &[],
        ENDS,
    )?;
    let mine = mine(&verify.lines);
    if mine.iter().any(|l| *l == &PASSED_CUT[PREFIX.len()..]) {
        return Err(format!(
            "layer-cut breaks: {feature} did not fail the verification"
        ));
    }
    let wanted = format!("{} FAILED", CUT_CHECKS[0]);
    if !mine.iter().any(|l| l.starts_with(&wanted)) {
        return Err(format!(
            "layer-cut breaks: {feature} did not fail {:?}; the lines: {mine:?}",
            CUT_CHECKS[0]
        ));
    }
    println!(
        "layer-cut breaks: {feature} is caught by {:?} after a cut at point {point} (in {seconds} s)",
        CUT_CHECKS[0]
    );
    Ok(())
}

const PASSED_SYNC: &str = "layer-posix: sync verify checks passed";
/// The checks after the cut that follows the writes with O_SYNC (`cargo xtask layer-cut sync`);
/// the first three are files the layer service opens.
pub const SYNC_CHECKS: [&str; 4] = [
    "a new file opened with O_SYNC is on the disk",
    "a lower file opened with O_SYNC is on the disk",
    "an upper file opened with O_SYNC is on the disk",
    "a file given O_SYNC by fcntl is on the disk",
];
/// The layer service that drops O_SYNC.
const SYNC_BREAK: &str = "break-layerd-sync";

fn sync_lower_files() -> Vec<crate::rootfs::RootFile> {
    vec![
        directory("/cutsync"),
        pattern_file(
            "/cutsync/lower",
            0o644,
            (0, 0),
            "lp-sync-lower",
            b"before\n",
        ),
    ]
}

/// The writes with O_SYNC, the machine killed once they have returned, and the lines of the boot
/// that reads the files.
fn cut_after_synced_writes(
    machine: &qemu::Machine,
    layerd: &'static [&'static str],
) -> Result<(Vec<String>, u64), String> {
    let disk = small_disk("cutsync", CUT_DISK_BYTES)?;
    let marker = "layer-posix: sync cut now";
    let (cut, _) = boot_until(
        machine,
        Build {
            probe: &["phase-sync"],
            layerd,
            ..Build::default()
        },
        &disk,
        sync_lower_files(),
        LIMIT,
        &[],
        marker,
    )?;
    if !cut.stopped_on_marker {
        return Err(format!(
            "layer-cut sync: the probe never said {marker:?}: {:?}",
            mine(&cut.lines)
        ));
    }
    let (verify, seconds) = boot_until(
        machine,
        Build {
            probe: &["phase-syncverify"],
            layerd,
            ..Build::default()
        },
        &disk,
        sync_lower_files(),
        LIMIT,
        &[],
        ENDS,
    )?;
    Ok((verify.lines, seconds))
}

/// `cargo xtask layer-cut sync` (#1867): a write with O_SYNC to a file of the layer of the user is
/// on the disk when it returns.
fn cut_sync(machine: &qemu::Machine) -> Result<(), String> {
    let (lines, seconds) = cut_after_synced_writes(machine, &[])?;
    read_checks(&lines, &SYNC_CHECKS, PASSED_SYNC)?;
    println!(
        "layer-cut sync on {}: the writes with O_SYNC are there after a cut ({seconds} s): ok",
        machine.name
    );
    Ok(())
}

/// The break of O_SYNC loses the three writes of the files the layer service opened.
fn sync_break(machine: &qemu::Machine) -> Result<(), String> {
    let layerd: &'static [&'static str] = Box::leak(vec![SYNC_BREAK].into_boxed_slice());
    let (lines, seconds) = cut_after_synced_writes(machine, layerd)?;
    let mine = mine(&lines);
    for check in &SYNC_CHECKS[..3] {
        let wanted = format!("{check} FAILED");
        if !mine.iter().any(|l| *l == wanted) {
            return Err(format!(
                "layer-cut breaks: {SYNC_BREAK} did not fail {check:?}; the lines: {mine:?}"
            ));
        }
    }
    // The flag set by fcntl does not go through the layer service: its file stays, so the volume
    // was read.
    let kept = format!("{} ok", SYNC_CHECKS[3]);
    if !mine.iter().any(|l| *l == kept) {
        return Err(format!(
            "layer-cut breaks: {SYNC_BREAK}: {:?} did not pass; the lines: {mine:?}",
            SYNC_CHECKS[3]
        ));
    }
    println!(
        "layer-cut breaks: {SYNC_BREAK} is caught by {:?} after a cut (in {seconds} s)",
        SYNC_CHECKS[0]
    );
    Ok(())
}

pub fn cut(args: &[String], machine: &qemu::Machine) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("breaks") if args.len() == 1 => {
            cut_breaks(machine)?;
            sync_break(machine)
        }
        Some("sync") if args.len() == 1 => cut_sync(machine),
        _ => cut_command(args, machine),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_time_of_the_walk_is_read_from_the_line_of_the_data_service() {
        let lines = vec!["datafs: first walk 197647 blocks used, 97684 reads, 25943 ms".to_owned()];
        assert_eq!(walking_time(&lines), Ok(25_943));
        assert!(walking_time(&[]).is_err());
    }

    fn timer_lines(ending: Option<(u64, u64)>, tell: Option<(u64, u64)>) -> Vec<String> {
        let mut v = vec![
            "layer-posix: held waits for a copy ended by the notification 5, by the timer 1"
                .to_owned(),
        ];
        if let Some((ticket, ms)) = ending {
            v.push(format!(
                "layer-posix: a wait for a copy ended by the timer: ticket {ticket} at {ms} ms, armed for {ms} ms"
            ));
        }
        if let Some((ticket, ms)) = tell {
            v.push(format!(
                "layerd: told 1 waiters of ticket {ticket} at {ms} ms of uptime"
            ));
        }
        v
    }

    #[test]
    fn a_timer_ending_is_allowed_when_the_service_told_that_wait_within_300_ms() {
        assert_eq!(timer_endings(&timer_lines(None, None), false), Ok(()));
        // Told 120 ms after the timer: a stall of the host.
        assert_eq!(
            timer_endings(&timer_lines(Some((7, 5_000)), Some((7, 5_120))), false),
            Ok(())
        );
        assert_eq!(
            timer_endings(&timer_lines(Some((7, 5_000)), Some((7, 5_300))), false),
            Ok(())
        );
    }

    /// The waiter took the expiry 40 ms after the deadline: a telling between the two is late, one
    /// before the deadline is lost.
    #[test]
    fn a_telling_after_the_deadline_is_late_even_when_the_waiter_runs_later() {
        let lines = |tell| {
            let mut v = timer_lines(None, Some((7, tell)));
            v.push(
                "layer-posix: a wait for a copy ended by the timer: ticket 7 at 5040 ms, armed for 5000 ms"
                    .to_owned(),
            );
            v
        };
        assert_eq!(timer_endings(&lines(5_006), false), Ok(()));
        let err = timer_endings(&lines(4_994), false).unwrap_err();
        assert!(err.contains("lost wake"), "{err}");
    }

    #[test]
    fn a_timer_ending_with_no_telling_in_300_ms_is_a_lost_wake() {
        // No telling at all, one for another ticket, one too late, and one before the timer (the
        // notification of it would have ended the wait).
        for tell in [None, Some((8, 5_100)), Some((7, 5_301)), Some((7, 4_900))] {
            let err = timer_endings(&timer_lines(Some((7, 5_000)), tell), false).unwrap_err();
            assert!(err.contains("lost wake"), "{tell:?}: {err}");
        }
    }

    fn place_line_of(notified: u64, timed: u64) -> PlaceLine {
        PlaceLine {
            writes: 14,
            failed: 0,
            eio: 0,
            longest_ms: 9_000,
            shortest_ms: 10,
            notified,
            timed,
        }
    }

    #[test]
    fn a_wait_of_the_full_table_that_ended_by_the_timer_passes_with_its_telling_within_300_ms() {
        // The line the probe tells: 15 by the notification, 1 by the timer, the service told 2.
        let lines = timer_lines(Some((260, 24_657)), Some((260, 24_660)));
        assert_eq!(place_ends(&place_line_of(15, 1), 2, &lines, false), Ok(()));
        // No ending by the timer: the counts alone decide.
        assert_eq!(place_ends(&place_line_of(16, 0), 2, &[], false), Ok(()));
    }

    #[test]
    fn a_wait_of_the_full_table_that_ended_by_the_timer_with_no_telling_is_a_lost_wake() {
        for tell in [
            None,
            Some((261, 24_660)),
            Some((260, 25_000)),
            Some((260, 24_000)),
        ] {
            let lines = timer_lines(Some((260, 24_657)), tell);
            let err = place_ends(&place_line_of(15, 1), 2, &lines, false).unwrap_err();
            assert!(
                err.contains("lost wake") && err.contains("copyfull"),
                "{tell:?}: {err}"
            );
        }
    }

    #[test]
    fn under_icount_a_wait_of_the_full_table_that_ended_by_the_timer_fails_and_the_counts_must_cover_the_told()
     {
        let lines = timer_lines(Some((260, 24_657)), Some((260, 24_660)));
        assert!(place_ends(&place_line_of(15, 1), 2, &lines, true).is_err());
        // Fewer waits ended than the service told.
        assert!(place_ends(&place_line_of(1, 0), 2, &[], false).is_err());
    }

    #[test]
    fn under_icount_any_timer_ending_fails() {
        assert!(timer_endings(&timer_lines(None, None), true).is_ok());
        let err =
            timer_endings(&timer_lines(Some((7, 5_000)), Some((7, 5_010))), true).unwrap_err();
        assert!(err.contains("-icount"), "{err}");
    }

    fn lines(names: &[&str]) -> Vec<String> {
        let mut v = vec![
            "layerd: root registered with the process service".to_owned(),
            "layerd: live layer 00, building the index".to_owned(),
            "layerd: write guard of the root on".to_owned(),
        ];
        v.extend(names.iter().map(|n| format!("{PREFIX}{n}")));
        v
    }

    fn all_ok() -> Vec<String> {
        let mut names: Vec<String> = CHECKS.iter().map(|c| format!("{c} ok")).collect();
        names.push(PASSED[PREFIX.len()..].to_owned());
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        lines(&refs)
    }

    /// The layer service must say its write guard is on, after it began to build and before the
    /// probe speaks, and no refusal of GUARD may be on the console. (The planted fault: a run with
    /// no guard line passes.)
    #[test]
    fn the_write_guard_line_is_required_in_its_place() {
        let without = |drop: &str| -> Vec<String> {
            all_ok().into_iter().filter(|l| !l.contains(drop)).collect()
        };
        assert!(read_lines(&without("write guard")).is_err());
        let mut early = all_ok();
        let guard = early.remove(2);
        early.insert(0, guard);
        assert!(
            read_lines(&early).is_err(),
            "the guard before the build began"
        );
        let mut refused = all_ok();
        refused.insert(3, "layerd: GUARD refused: Unknown(501)".to_owned());
        assert!(read_lines(&refused).is_err());
    }

    fn bare(names: &[&str]) -> Vec<String> {
        let mut v = vec![
            "datafs: no disk: no data volume on this machine".to_owned(),
            "layerd: root registered with the process service".to_owned(),
            "layerd: not serving: NoStore".to_owned(),
        ];
        v.extend(names.iter().map(|n| format!("{PREFIX}{n}")));
        v
    }

    fn bare_ok() -> Vec<String> {
        let mut names: Vec<String> = BARE_CHECKS.iter().map(|c| format!("{c} ok")).collect();
        names.push(PASSED_BARE[PREFIX.len()..].to_owned());
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        bare(&refs)
    }

    /// A machine with no volume says the data service has no disk and the layer service does not
    /// serve, asks no guard, and its probe passes with every check once.
    #[test]
    fn a_machine_with_no_volume_has_no_guard_and_passes_its_checks() {
        assert_eq!(read_bare(&bare_ok()), Ok(()));
        let mut guarded = bare_ok();
        guarded.push("layerd: write guard of the root on".to_owned());
        assert!(read_bare(&guarded).is_err());
        let no_disk: Vec<String> = bare_ok().into_iter().skip(1).collect();
        assert!(read_bare(&no_disk).is_err());
        let mut failed = bare_ok();
        failed.insert(
            3,
            format!("{PREFIX}a write to the root goes to memory FAILED"),
        );
        assert!(read_bare(&failed).is_err());
        let mut short = bare_ok();
        short.remove(3);
        assert!(read_bare(&short).is_err());
    }

    #[test]
    fn a_run_with_every_check_in_order_and_the_end_passes() {
        assert_eq!(read_lines(&all_ok()), Ok(()));
    }

    #[test]
    fn a_failed_check_a_missing_check_or_a_missing_end_fails() {
        let mut v = all_ok();
        v.insert(3, format!("{PREFIX}a lower file is read FAILED"));
        assert!(read_lines(&v).is_err());
        let mut v = all_ok();
        v.insert(3, format!("{PREFIX}check failed at line 9: x (errno 2)"));
        assert!(read_lines(&v).is_err());
        let mut v = all_ok();
        v.remove(6);
        assert!(read_lines(&v).is_err());
        let mut v = all_ok();
        v.pop();
        assert!(read_lines(&v).is_err());
        let mut v = all_ok();
        v.swap(5, 6);
        assert!(read_lines(&v).is_err());
        let mut v = all_ok();
        v.remove(0);
        assert!(read_lines(&v).is_err(), "no root registered");
    }

    #[test]
    fn the_output_of_the_shell_is_read_line_by_line() {
        let long = |mode: &str, size: &str, name: &str| format!("{mode}    1 {size:>9} {name}");
        let mut lines: Vec<String> = vec![
            "layer-shell-ready".into(),
            "datafs: first walk made by a request, 32 blocks used".into(),
        ];
        lines.push(long("-rw-------", "80", "shadow"));
        lines.push(long("-rw-r-----", "25", "layer-own"));
        lines.push(long("-rw-r--r--", "11", "layer-note"));
        lines.push(long("-rw-r--r--", "13", "layer-world"));
        lines.push(long("-rw-------", "7", "layer-secret"));
        lines.push(long("-rw-r--r--", "13", "layer-lower"));
        lines.push(long("drwxr-xr-x", "0", ".."));
        lines.push(long("drwxr-xr-x", "0", "."));
        for l in [
            "lower of etc",
            "owned bytes of the layer",
            "upper shadow",
            "hidden-gone",
            "f19",
            "f18",
            "f17",
            "f16",
            "own",
            "c",
            "b",
            "a",
            "a",
            "tmp-bytes",
            "ash: can't create /bin/busybox-probe: Read-only file system",
            "write-refused",
            "mv-refused",
            "moved-none",
            "program-kept",
        ] {
            lines.push(l.to_owned());
        }
        assert_eq!(read_ash(&lines), Ok(()));
        // The deleted name in the listing, a name twice, a missing name, a size that is not the
        // layer's, a lower name that stayed hidden, and a write that went through each fail it.
        let mut bad = lines.clone();
        bad.insert(3, long("-rw-r--r--", "20", "layer-hidden"));
        assert!(read_ash(&bad).is_err());
        let mut bad = lines.clone();
        bad.insert(3, long("-rw-r--r--", "13", "layer-lower"));
        assert!(read_ash(&bad).is_err());
        let mut bad = lines.clone();
        bad.remove(4);
        assert!(read_ash(&bad).is_err());
        let mut bad = lines.clone();
        bad[3] = long("-rw-r-----", "99", "layer-own");
        assert!(read_ash(&bad).is_err());
        let mut bad = lines.clone();
        bad.retain(|l| l != "f17");
        assert!(read_ash(&bad).is_err());
        let mut bad = lines.clone();
        bad.retain(|l| l != "write-refused");
        assert!(read_ash(&bad).is_err());
        assert!(read_ash(&lines[1..]).is_err());
    }

    #[test]
    fn jobs_that_run_side_by_side_never_share_a_disk() {
        // The jobs of one `xtask ci` run in threads of one process: the name of the
        // disk of a run is its own (a shared disk made QEMU fail to get its write lock).
        let names: Vec<(String, std::path::PathBuf)> = std::thread::scope(|scope| {
            let runs: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        let disk = new_disk().unwrap();
                        (crate::unique_id(), disk.0.clone())
                    })
                })
                .collect();
            runs.into_iter().map(|run| run.join().unwrap()).collect()
        });
        for (i, a) in names.iter().enumerate() {
            for b in &names[i + 1..] {
                assert_ne!(a.0, b.0);
                assert_ne!(a.1, b.1);
            }
        }
    }

    #[test]
    fn every_break_names_a_check_of_the_probe() {
        for (feature, program, check) in BREAKS {
            assert!(CHECKS.contains(&check), "{feature}");
            assert!(feature.starts_with("break-layer") || feature == "break-datafs-layers-visible");
            assert!(
                ["layer-posix", "ramfs", "loader", "datafsd"].contains(&program),
                "{feature}"
            );
        }
        for (feature, checks) in RESTART_BREAKS {
            assert!(feature.starts_with("break-"));
            for check in checks {
                assert!(RESTART_CHECKS.contains(check), "{feature}");
            }
        }
        // The checks of the file are the checks of the C program, each once.
        let source = include_str!("../../tests/layer-posix/layer.c");
        for check in CHECKS
            .iter()
            .chain(&WRITE_CHECKS)
            .chain(&REREAD_CHECKS)
            .chain(&COPY_CHECKS)
            .chain(&COPY_REREAD_CHECKS)
            .chain(&RACE_CHECKS)
            .chain(&FULL_CHECKS)
            .chain(&PLACE_CHECKS)
            .chain(&FULL_REREAD_CHECKS)
            .chain(&CUT_CHECKS)
            .chain(&SCRIPT_CHECKS)
            .chain(&BARE_CHECKS)
            .chain(&RESTART_CHECKS)
            .chain(&BUILDING_CHECKS)
            .chain(&WALKING_CHECKS)
            .chain(&FREEZE_CHECKS)
            .chain(&FREEZE_REREAD_CHECKS)
            .chain(&SEAL_FIRST_CHECKS)
            .chain(&ROLLBACK_CHECKS)
            .chain(&ROLLBACK_REREAD_CHECKS)
            .chain(&crate::layer_cut_ops::CUT_OPS_CHECKS)
            .chain(&crate::layer_tamper::TAMPER_CHECKS)
            .chain(&GROWTH_CHECKS)
            .chain(&CLONE_SHARE_CHECKS)
            .chain(&SYNC_CHECKS)
        {
            let quoted = format!("run_check(\"{check}\"");
            assert_eq!(source.matches(&quoted).count(), 1, "{check}");
        }
        assert_eq!(
            source.matches("run_check(\"").count(),
            CHECKS.len()
                + RESTART_CHECKS.len()
                + BUILDING_CHECKS.len()
                + WALKING_CHECKS.len()
                + GROWTH_CHECKS.len()
                + CLONE_SHARE_CHECKS.len()
                + SYNC_CHECKS.len()
                + SEAL_FIRST_CHECKS.len()
                + WRITE_CHECKS.len()
                + REREAD_CHECKS.len()
                + COPY_CHECKS.len()
                + COPY_REREAD_CHECKS.len()
                + RACE_CHECKS.len()
                + FULL_CHECKS.len()
                + PLACE_CHECKS.len()
                + FULL_REREAD_CHECKS.len()
                + CUT_CHECKS.len()
                + SCRIPT_CHECKS.len()
                + BARE_CHECKS.len()
                + FREEZE_CHECKS.len()
                + FREEZE_REREAD_CHECKS.len()
                + ROLLBACK_CHECKS.len()
                + ROLLBACK_REREAD_CHECKS.len()
                + crate::layer_cut_ops::CUT_OPS_CHECKS.len()
                + crate::layer_tamper::TAMPER_CHECKS.len()
        );
        for (feature, check) in SCRIPT_BREAKS {
            assert!(SCRIPT_CHECKS.contains(&check), "{feature}");
        }
        for (_, check) in BOOT_BREAKS {
            assert!(BARE_CHECKS.contains(&check));
        }
        // The breaks of the copy probe name checks of its phase.
        for (feature, checks) in COPY_BREAKS {
            assert!(
                feature.starts_with("break-layerd-copy-")
                    || feature.starts_with("break-layerd-rename-"),
                "{feature}"
            );
            for check in checks {
                assert!(COPY_CHECKS.contains(check), "{feature}: {check}");
            }
        }
        // The cut points are numbered as the service numbers them, and the break of the cut probe
        // names the first check of the verification.
        let points: Vec<u8> = CUT_POINTS.iter().map(|p| p.0).collect();
        assert_eq!(points, [1, 2, 3, 4, 5, 6]);
        assert!(CUT_POINTS.iter().filter(|p| p.2).count() == 3);
        assert_eq!(CUT_POINTS.iter().filter(|p| p.3).count(), 1);
        assert_eq!(
            cut_found(&["layer-posix: cut found the old name 0, the new name 1".to_owned()]),
            Ok((false, true))
        );
        assert!(CUT_BREAK.0.starts_with("break-layerd-copy-"));
        // The breaks of the freeze probe name a check of the phase they are caught in.
        for (feature, program, reread, check) in FREEZE_BREAKS {
            let checks: &[&str] = if reread {
                &FREEZE_REREAD_CHECKS
            } else {
                &FREEZE_CHECKS
            };
            assert!(checks.contains(&check), "{feature}");
            assert!(["layerd", "datafsd"].contains(&program), "{feature}");
            assert!(feature.starts_with("break-layerd-") || feature.starts_with("break-datafs-"));
        }
        for (feature, program, reread, check) in ROLLBACK_BREAKS {
            let checks: &[&str] = if reread {
                &ROLLBACK_REREAD_CHECKS
            } else {
                &ROLLBACK_CHECKS
            };
            assert!(checks.contains(&check), "{feature}");
            assert_eq!(program, "layerd");
            assert!(feature.starts_with("break-layerd-"));
        }
        // The breaks of the write probe name a check of its phase.
        for (feature, reread, check) in WRITE_BREAKS {
            let checks: &[&str] = if reread {
                &REREAD_CHECKS
            } else {
                &WRITE_CHECKS
            };
            assert!(checks.contains(&check), "{feature}");
            assert!(
                feature.starts_with("break-layerd-") || feature.starts_with("break-posix-"),
                "{feature}"
            );
        }
    }

    #[test]
    fn the_lines_of_the_full_table_probe_are_read() {
        let lines = vec![
            "layerd: STARTING answered 1: build 1 (1 episodes, longest 0 ms)".to_owned(),
            "layerd: STARTING answered 25: build 1 (1 episodes, longest 0 ms) jobs 24 (1 episodes, longest 13 ms) copy place told 4, resent 4, worst gap 12 ms".to_owned(),
            "layer-posix: copyplace: 14 writes, 0 failed (0 EIO, 0 other), longest wait 14210 ms, shortest 7101 ms, waits ended by the notification 5, by the timer 0".to_owned(),
        ];
        assert_eq!(place_told(&lines), Some((4, 4, 12)));
        assert_eq!(
            place_line(&lines),
            Some(PlaceLine {
                writes: 14,
                failed: 0,
                eio: 0,
                longest_ms: 14210,
                shortest_ms: 7101,
                notified: 5,
                timed: 0
            })
        );
        let broken = vec![
            "layer-posix: copyplace: 14 writes, 2 failed (2 EIO, 0 other), longest wait 6300 ms, shortest 7100 ms, waits ended by the notification 0, by the timer 0".to_owned(),
        ];
        assert_eq!(place_line(&broken).map(|l| (l.failed, l.eio)), Some((2, 2)));
        assert_eq!(place_line(&[]), None);
    }

    fn copy_lines(read: [u32; 2], two: [u32; 2], last: [u32; 4]) -> Vec<String> {
        let line = |what: &str, c: [u32; 4]| {
            format!(
                "layerd: copies {what}: {} reserved, {} made visible, {} dropped, {} failed",
                c[0], c[1], c[2], c[3]
            )
        };
        let mark = |name: &str| format!("{PREFIX}marker {name}");
        vec![
            line("queued", [3, 2, 0, 0]),
            mark("read-begin"),
            line("over", [read[0], 2, 0, 0]),
            mark("read-end"),
            mark("deny-begin"),
            mark("deny-end"),
            line("queued", [two[0], 2, 0, 0]),
            mark("two-begin"),
            line("queued", [two[1], 2, 0, 0]),
            mark("two-end"),
            line("over", last),
        ]
    }

    #[test]
    fn the_counts_of_the_copies_say_a_read_made_none_and_two_writers_made_one() {
        let last = [
            COPIES_RESERVED,
            COPIES_MADE_VISIBLE,
            COPIES_DROPPED,
            COPIES_FAILED,
        ];
        assert_eq!(read_copy_counts(&copy_lines([3, 3], [4, 5], last)), Ok(()));
        // A read that reserved a copy, and two writers that reserved two, fail it.
        let err = read_copy_counts(&copy_lines([4, 0], [4, 5], last)).unwrap_err();
        assert!(err.contains("read open"), "{err}");
        let err = read_copy_counts(&copy_lines([3, 3], [4, 6], last)).unwrap_err();
        assert!(err.contains("two writers"), "{err}");
        // Two writers that made none are no better.
        assert!(read_copy_counts(&copy_lines([3, 3], [4, 4], last)).is_err());
        // The end of the run is the count of the checks.
        assert!(read_copy_counts(&copy_lines([3, 3], [4, 5], [14, 10, 0, 5])).is_err());
        assert!(read_copy_counts(&copy_lines([3, 3], [4, 5], [15, 9, 1, 5])).is_err());
        // No marker is no proof.
        assert!(read_copy_counts(&[]).is_err());
    }

    #[test]
    fn the_lower_files_of_the_copy_probe_are_in_ascending_order_and_have_the_sizes_the_probe_says()
    {
        let files = copy_lower_files();
        let paths: Vec<&str> = files.iter().map(|f| f.path).collect();
        let mut sorted = paths.clone();
        sorted.sort_unstable();
        assert_eq!(paths, sorted);
        assert_eq!(paths.first(), Some(&"/copyup"));
        // The file names of the sources of one image are all different and short.
        let mut names: Vec<String> = files
            .iter()
            .filter_map(|f| f.source.as_ref().map(crate::rootfs::Source::file_name))
            .collect();
        let count = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count);
        assert!(names.iter().all(|n| n.len() <= bootimg::NAME_MAX));
        // The bytes of the big file are the ones layer.c compares: the first byte and one past the
        // middle.
        assert_eq!(big_byte(0), 1);
        let source = include_str!("../../tests/layer-posix/layer.c");
        assert!(source.contains("#define BIG_BYTES (16UL << 20)"));
        assert!(source.contains("#define TWO_BYTES (3UL << 20)"));
        assert!(source.contains("(unsigned char)(((i) * 7 + ((i) >> 12)) | 1)"));
        assert_eq!(BIG_BYTES, 16 << 20);
        assert_eq!(TWO_BYTES, 3 << 20);
        assert_eq!(big_byte(4096), ((4096 * 7 + 1) | 1) as u8);
    }

    #[test]
    fn the_image_has_the_layer_service_after_the_data_service_and_before_the_probe() {
        let p = plain_programs();
        let at = |name: &str| p.iter().position(|x| x.0 == name).unwrap();
        assert!(at("datafsd") < at("layerd") && at("layerd") < at("layer-posix"));
    }

    #[test]
    fn the_building_probe_reads_the_console_of_a_build_that_nothing_cut_short() {
        let good = |told: &str| {
            vec![
                "layerd: root registered with the process service".to_owned(),
                format!("layerd: READY told to {told} waiting programs"),
            ]
        };
        assert_eq!(read_building(&good("4")), Ok(4));
        // The service told another number of programs.
        assert!(read_building(&good("3")).is_err());
        // Init started the service again, or gave up waiting for it, or marked it silent.
        let mut twice = good("4");
        twice.push("layerd: root registered with the process service".to_owned());
        assert!(
            read_building(&twice)
                .unwrap_err()
                .contains("started it again")
        );
        let mut late = good("4");
        late.push("init: layerd not ready after 30 s".to_owned());
        assert!(read_building(&late).unwrap_err().contains("gave up"));
        let mut silent = good("4");
        silent.push("init: layerd silent service".to_owned());
        assert!(read_building(&silent).is_err());
        // Every break has a catcher the run can name.
        for (_, _, caught) in BUILDING_BREAKS {
            assert!(!caught.is_empty());
        }
    }

    #[test]
    fn the_loop_lines_are_read_and_judged_against_the_time_the_service_took() {
        let lines = vec![
            "layer-posix: restartloop: restart (lower name): 532 answered, 0 failed (errno 0, 0 of them EIO), longest wait 2619 ms, die to the first answer 2639 ms".to_owned(),
            "layer-posix: restartloop: rollback (layer name): 301 answered, 0 failed (errno 0, 0 of them EIO), longest wait 41 ms, the rollback took 105 ms".to_owned(),
        ];
        let loops = read_loop_lines(&lines);
        assert_eq!(loops.len(), 2);
        assert_eq!(
            (
                loops[0].answered,
                loops[0].failed,
                loops[0].longest,
                loops[0].reference
            ),
            (532, 0, 2619, 2639)
        );
        assert_eq!(loops[1].kind, "rollback");
        assert_eq!(loop_bounds(&loops, 2625), Ok(()));
        // A wait over the restart plus 100 ms, a failed call, and a rollback wait over its time.
        assert!(loop_bounds(&loops, 2200).is_err());
        let mut failed = read_loop_lines(&lines);
        failed[0].failed = 1;
        assert!(loop_bounds(&failed, 2625).is_err());
        let mut slow = read_loop_lines(&lines);
        slow[1].longest = 300;
        assert!(loop_bounds(&slow, 2625).is_err());
    }

    #[test]
    fn the_exit_code_of_a_stalled_build_is_the_one_init_breaks_the_service_on() {
        assert_eq!(
            init::table::pkg::LAYERD.broken_after,
            Some((layerd::buildwatch::STALL_EXIT_CODE, 3, 120_000_000_000))
        );
    }
}

#[cfg(test)]
mod walk_window_tests {
    use super::walk_window;

    fn judged(steps: u64, over: u64, jobs: u64) -> Result<(), String> {
        judged_with_gap(323_388, steps, over, jobs)
    }

    fn judged_with_gap(gap: u64, steps: u64, over: u64, jobs: u64) -> Result<(), String> {
        walk_window(&[format!(
            "layerd: walk window: {steps} steps, the longest 2402 us of wall time, the longest gap between two steps {gap} us, heartbeat period 1000000 us, over {over} us, {jobs} steps of change jobs"
        )])
        .map(drop)
    }

    /// The figures of real runs: good walks of 13 s and of 28 s, and a loop that spins on a held
    /// job on a fast host and on a slow one. The last row is made up: a loop that asks itself for
    /// steps, at the rate of a slow host.
    #[test]
    fn a_spin_is_told_from_a_good_walk_at_any_speed() {
        for (steps, over, jobs) in [(224, 28_193_177, 62), (164, 13_367_510, 70)] {
            judged(steps, over, jobs).unwrap();
        }
        for (steps, over, jobs) in [(38_318, 17_772_750, 38_204), (2_195, 31_378_570, 2_024)] {
            let why = judged(steps, over, jobs).unwrap_err();
            assert!(why.contains("are steps of change jobs"), "{why}");
        }
        let why = judged(2_100, 30_000_000, 60).unwrap_err();
        assert!(why.contains("no step of a change job"), "{why}");
    }

    /// The gaps of real runs stay within a beat and the delay of its wake, and the spin among them
    /// is told as a spin. The last row is made up: a loop that missed a beat.
    #[test]
    fn a_late_beat_is_told_from_a_missed_one() {
        judged_with_gap(994_644, 224, 39_869_654, 61).unwrap();
        judged_with_gap(1_000_012, 224, 31_112_527, 61).unwrap();
        let why = judged_with_gap(1_000_012, 2_075, 31_112_527, 1_911).unwrap_err();
        assert!(why.contains("are steps of change jobs"), "{why}");
        let why = judged_with_gap(2_000_000, 224, 31_112_527, 61).unwrap_err();
        assert!(why.contains("made no step for"), "{why}");
    }
}
