// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Run both upstream test formats with the BusyBox build that supplied /bin.

use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::time::Duration;

use crate::{BOOT_PROFILE, BOOT_TIMEOUT, DIALOG_STEP, SERVICES_STARTED, qemu};

const CASES: &str = include_str!("../../tools/busybox-pass.txt");
static SCRIPT: OnceLock<Vec<u8>> = OnceLock::new();
static DATA_VOLUME: OnceLock<bool> = OnceLock::new();

pub fn has_volume() -> bool {
    DATA_VOLUME.get().copied().unwrap_or(false)
}

pub fn script() -> &'static [u8] {
    SCRIPT
        .get()
        .expect("prepare BusyBox tests before the image")
}

/// `runtest` with a link in its directory of links for each applet it was asked to test. As
/// upstream writes it, it links every applet of the program: each link is a file of the RAM file
/// system, and with the unpacked suite they took almost the whole share of files of one account
/// (`INODE_SHARE`), so the cases that make two files failed with "No space left on device"
/// (stafeto#1830).
fn link_the_asked_applets(runtest: &str) -> Result<String, String> {
    const EVERY: &str = "for i in $implemented; do";
    if runtest.matches(EVERY).count() != 1 {
        return Err(format!("runtest has no single line `{EVERY}`"));
    }
    Ok(runtest.replace(EVERY, "for i in $applets; do"))
}

fn prepare() -> Result<Vec<u8>, String> {
    let source = crate::target_dir().join("busybox-utils/source");
    let mut applets = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut script = String::from(
        "set -e\nmkdir /tmp/bb\ncd /tmp/bb\nln -s /bin/busybox busybox\nmkdir testsuite\n",
    );
    for case in CASES.lines() {
        let Some((app, name)) = case.split_once('/') else {
            return Err(format!("bad case {case}"));
        };
        if app.is_empty()
            || name.is_empty()
            || !names.insert(name)
            || ![app, name].iter().all(|s| {
                s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
        {
            return Err(format!("bad case {case}"));
        }
        if applets.insert(app) {
            script.push_str(&format!("mkdir testsuite/{app}\n"));
        }
    }
    if applets.is_empty() {
        return Err("empty BusyBox pass list".into());
    }
    // One image file keeps the installed root small. The scripts expand
    // into a private writable directory on this fresh RAM filesystem.
    for file in [".config", "testsuite/runtest", "testsuite/testing.sh"]
        .into_iter()
        .map(str::to_owned)
        .chain(CASES.lines().map(|s| format!("testsuite/{s}")))
    {
        let path = source.join(&file);
        let mut text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if file == "testsuite/runtest" {
            text = link_the_asked_applets(&text)?;
        }
        if text.lines().any(|l| l == "BB_END") {
            return Err(format!("delimiter in {file}"));
        }
        script.push_str(&format!("cat >{file} <<'BB_END'\n{text}"));
        if !text.ends_with('\n') {
            script.push('\n');
        }
        script.push_str("BB_END\n");
    }
    // An extra boundary check, reported separately from upstream.
    script.push_str(
        "printf '%08193d\\n' 1 > long\n\
         test \"$(busybox wc -L < long)\" -eq 8193\n\
         i=0\n\
         while [ $i -lt 16 ]; do busybox cat long >> large; i=$((i+1)); done\n\
         test \"$(busybox wc -c < large)\" -eq 131104\n\
         busybox cp large copy\n\
         busybox cmp large copy\n\
         rm long large copy\n\
         echo long-line-ok\n\
         cd testsuite\n\
         if [ \"$1\" = break ]; then echo 'exit 1' >> cat/cat-prints-a-file; fi\n\
         exec sh ./runtest -v",
    );
    for app in applets {
        script.push(' ');
        script.push_str(app);
    }
    script.push('\n');
    Ok(script.into_bytes())
}

fn check(code: i32, lines: &[String]) -> Result<(), String> {
    let mut wanted: BTreeSet<_> = CASES
        .lines()
        .map(|s| s.split_once('/').unwrap().1)
        .collect();
    for line in lines {
        let line = line.trim();
        if let Some(name) = line.strip_prefix("PASS: ") {
            if !wanted.remove(name) {
                return Err(format!("unexpected BusyBox pass: {name}"));
            }
        } else if line.starts_with("FAIL:")
            || line.starts_with("UNTESTED:")
            || line.starts_with("SKIPPED:")
        {
            return Err(line.into());
        }
    }
    if code != 0 || !wanted.is_empty() || !lines.iter().any(|l| l.trim() == "long-line-ok") {
        return Err(format!("BusyBox exit {code}, missing {wanted:?}"));
    }
    println!("BusyBox: {} upstream cases passed", CASES.lines().count());
    Ok(())
}

const NEW: &str = include_str!("../../tools/busybox-new-cases.txt");
const AUDIT: &str = include_str!("../../tools/busybox-audit.txt");
/// Applets whose suite still has cases that fail or skip: only the cases of
/// the pass list must pass, and no other case may start to pass unlisted.
const PARTIAL: &str = include_str!("../../tools/busybox-partial.txt");

fn new_script(apps: &BTreeSet<&str>, tmp: &str) -> Result<Vec<u8>, String> {
    let source = crate::target_dir().join("busybox-utils/source");
    let tests = source.join("testsuite");
    // The data volume cannot create the harness symlink. Its cases can
    // still invoke the same BusyBox binary from the image.
    let bindir = if tmp == "/data" {
        "export bindir=$PWD"
    } else {
        "ln -s /bin/busybox busybox\nexport bindir=$PWD"
    };
    let mut script =
        format!("set -e\nmkdir {tmp}/bb\ncd {tmp}/bb\n{bindir}\nmkdir cases\ncd cases\n",);
    let add = |out: &mut String, path: &std::path::Path, name: &str| -> Result<(), String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if text.lines().any(|l| l == "BB_END") {
            return Err(format!("delimiter in {name}"));
        }
        out.push_str(&format!("cat >{name} <<'BB_END'\n{text}"));
        if !text.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("BB_END\n");
        Ok(())
    };
    add(&mut script, &source.join(".config"), "../.config")?;
    add(&mut script, &tests.join("testing.sh"), "testing.sh")?;
    script.push_str("export SHELL=/bin/sh\nexport OPTIONFLAGS=:$(sed -nr 's/^CONFIG_//p' ../.config | sed 's/=.*//' | xargs | sed 's/ /:/g'):\n");
    for &app in apps {
        if app.is_empty() || !app.bytes().all(|b| b.is_ascii_lowercase()) {
            return Err(format!("bad applet {app}"));
        }
        if app == "bc" {
            // Keep each fixture in its own compound command to bound ash's parser stack.
            let mut paths = std::fs::read_dir(&tests)
                .map_err(|e| e.to_string())?
                .map(|e| e.map(|f| f.path()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            paths.sort();
            for path in paths {
                let name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or("invalid fixture name")?;
                if name.starts_with("bc")
                    && (name.ends_with(".bc") || name.ends_with("_results.txt"))
                {
                    script.push_str("if [ \"$1\" = bc ]; then\n");
                    add(&mut script, &path, name)?;
                    script.push_str("fi\n");
                }
            }
        }
        script.push_str(&format!("if [ \"$1\" = {app} ]; then\n"));
        let name = format!("{app}.tests");
        add(&mut script, &tests.join(&name), &name)?;
        script.push_str("fi\n");
    }
    script.push_str("exec sh \"$1.tests\"\n");
    Ok(script.into_bytes())
}

#[cfg(test)]
fn check_new(app: &str, code: i32, lines: &[String]) -> Result<(), String> {
    check_variant("", app, code, lines)
}

fn check_variant(root: &str, app: &str, code: i32, lines: &[String]) -> Result<(), String> {
    let mut expected: Vec<_> = NEW
        .lines()
        .filter_map(|l| l.split_once(' '))
        .filter_map(|(a, n)| (a == app).then_some(n))
        .collect();
    let partial = PARTIAL.lines().any(|l| l == app);
    let differences = match root {
        "--data" => include_str!("../../tools/busybox-data-differences.txt"),
        "--layered" => include_str!("../../tools/busybox-layered-differences.txt"),
        _ => "",
    };
    let mut failures = Vec::new();
    for name in differences
        .lines()
        .filter_map(|line| line.split_once(' '))
        .filter_map(|(a, n)| (a == app).then_some(n))
    {
        let pos = expected
            .iter()
            .position(|&n| n == name)
            .ok_or_else(|| format!("unknown {app} case: {name}"))?;
        expected.remove(pos);
        failures.push(name);
    }
    let expected_code = failures.len() as i32;
    let mut actual = Vec::new();
    for line in lines {
        let line = line.trim();
        if let Some(name) = line.strip_prefix("PASS: ") {
            actual.push(name.trim());
        }
        if let Some(name) = line.strip_prefix("FAIL: ")
            && let Some(pos) = failures.iter().position(|&n| n == name.trim())
        {
            failures.remove(pos);
            println!("BusyBox {root} differs from RAM: {app} {name}");
            continue;
        }
        if !partial
            && (line.starts_with("FAIL:")
                || line.starts_with("SKIPPED:")
                || line.starts_with("UNTESTED:"))
        {
            return Err(format!("{app}: {line}"));
        }
    }
    expected.sort_unstable();
    actual.sort_unstable();
    if !failures.is_empty()
        || (code != expected_code && !partial)
        || (expected.is_empty() && expected_code == 0)
        || actual != expected
    {
        return Err(format!(
            "{app}: exit {code}, expected {expected:?}, saw {actual:?}"
        ));
    }
    Ok(())
}

pub fn run(args: &[String]) -> Result<(), String> {
    let (root, args) = match args {
        [mode, flag] if mode == "new" && matches!(flag.as_str(), "--data" | "--layered") => {
            (flag.as_str(), &args[..1])
        }
        _ => ("", args),
    };
    let tmp = if root == "--data" { "/data" } else { "/tmp" };
    let command = match args {
        [] => "sh /bb-tests 2>&1",
        [mode] if mode == "new" => "new",
        [mode] if mode == "audit" => "audit",
        [mode] if mode == "break" => "sh /bb-tests break 2>&1",
        _ => return Err("usage: cargo xtask busybox-tests [break|new|audit]".into()),
    };
    crate::relibc()?;
    crate::busybox_build()?;
    crate::nano_build()?;
    let apps: BTreeSet<_> = match command {
        "audit" => AUDIT.lines().collect(),
        "new" => NEW
            .lines()
            .map(|line| {
                line.split_once(' ')
                    .map(|(a, _)| a)
                    .ok_or("bad BusyBox name")
            })
            .collect::<Result<_, _>>()?,
        _ => BTreeSet::new(),
    };
    if matches!(command, "new" | "audit") && apps.is_empty() {
        return Err("empty BusyBox suite".into());
    }
    SCRIPT
        .set(if apps.is_empty() {
            prepare()?
        } else {
            new_script(&apps, tmp)?
        })
        .map_err(|_| "BusyBox suite already prepared")?;
    let (run, _disk) = start_shell(root, "boot-busybox-tests.img")?;
    run_cases(run, command, apps, tmp, root)
}

pub(crate) struct Disk(std::path::PathBuf);

impl Drop for Disk {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(crate) fn start_shell(
    root: &str,
    image: &'static str,
) -> Result<(qemu::Run, Option<Disk>), String> {
    DATA_VOLUME
        .set(!root.is_empty())
        .map_err(|_| "shell root already selected")?;
    let files = image == "boot-root-tests.img";
    static PROGRAMS: OnceLock<Vec<crate::ImageProgram>> = OnceLock::new();
    let programs = PROGRAMS.get_or_init(|| {
        let mut list = if root.is_empty() {
            crate::shell_program_list()
        } else {
            crate::vi_dialog::programs().to_vec()
        };
        if files {
            list.push((
                "netd",
                "netd",
                crate::net::NETD_STACK_SIZE,
                &["instances-2"],
            ));
        }
        list[0].3 = match root {
            "--layered" => {
                list.push(("layerd", "layerd", crate::LAYERD_STACK_SIZE, &[]));
                if files {
                    &["root-tests", "busybox-tests-layer"]
                } else {
                    &["busybox-tests-layer"]
                }
            }
            "--data" if files => &["root-tests", "busybox-tests-data"],
            "--data" => &["busybox-tests-data"],
            _ if files => &["table-net"],
            _ => &["busybox-tests"],
        };
        list
    });
    let image = crate::build_boot_image(image, programs, BOOT_PROFILE)?;
    let kernel = crate::probe_kernel(programs)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    if files {
        cmd.args(qemu::net(&[]));
    }
    let disk = if root.is_empty() {
        None
    } else {
        let disk = crate::target_dir().join(format!("bb-{}.img", crate::unique_id()));
        if root == "--layered" {
            crate::data_image::make_layer_blank_volume(&disk, 256 << 20)?;
        } else {
            qemu::store_file(&disk, 64 << 20, true)?;
        }
        cmd.args(qemu::store(&disk, None));
        Some(Disk(disk))
    };
    Ok((qemu::Run::start(cmd, qemu::Input::Pipe)?, disk))
}

fn run_cases(
    mut run: qemu::Run,
    command: &str,
    apps: BTreeSet<&str>,
    tmp: &str,
    root: &str,
) -> Result<(), String> {
    let result = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("S=ok")?;
        run.expect("# ", DIALOG_STEP)?;
        if !apps.is_empty() {
            let mut failed = Vec::new();
            for app in apps {
                let cmd =
                    format!("sh /bb-tests {app} 2>&1; status=$?; rm -r {tmp}/bb && (exit $status)");
                let (code, lines) =
                    crate::net_tls::coded(&mut run, &cmd, app, Duration::from_secs(120))?;
                let count = |prefix: &str| lines.iter().filter(|s| s.starts_with(prefix)).count();
                let (pass, fail, skip) = (count("PASS:"), count("FAIL:"), count("SKIPPED:"));
                println!("suite {app} pass {pass} fail {fail} skip {skip} rc {code}");
                for line in &lines {
                    if let Some((status, name)) = line.trim().split_once(": ")
                        && matches!(status, "PASS" | "FAIL" | "SKIPPED" | "UNTESTED")
                    {
                        println!("bb-case\t{app}\t{status}\t{name}");
                    }
                }
                if command == "new" {
                    if let Err(e) = check_variant(root, app, code, &lines) {
                        failed.push(e);
                    }
                } else if code != 0 || fail > 0 || pass == 0 {
                    failed.push(app.to_owned());
                }
            }
            if !failed.is_empty() {
                return Err(format!("BusyBox failures: {failed:?}"));
            }
            return Ok(());
        }
        let (code, lines) =
            crate::net_tls::coded(&mut run, command, "bb", Duration::from_secs(180))?;
        check(code, &lines)
    })();
    run.stop();
    result
}

#[test]
fn data_requires_the_expected_failure_to_run() {
    assert!(check_variant("--data", "ls", 0, &[]).is_err());
    assert!(check_variant("--data", "ls", 1, &["FAIL: ls symlink_to_dir".into()]).is_ok());
    assert!(check_variant("--data", "ls", 1, &["FAIL: unrelated".into()]).is_err());
}

#[test]
fn new_suite_checks_names_even_when_the_count_matches() {
    let mut lines = vec!["PASS: expand placeholder".to_string()];
    assert!(check_new("expand", 0, &lines).is_err());
    lines[0] = format!(
        "PASS: {}",
        NEW.lines().find_map(|s| s.strip_prefix("expand ")).unwrap()
    );
    assert!(check_new("expand", 0, &lines).is_ok());
    assert!(check_new("expand", 1, &lines).is_err());
    lines.push("SKIPPED: optional".into());
    assert!(check_new("expand", 0, &lines).is_err());
}

#[test]
fn zero_exit_cannot_hide_a_missing_or_repeated_case() {
    let mut lines = vec!["long-line-ok".to_string()];
    lines.extend(
        CASES
            .lines()
            .map(|s| format!("PASS: {}", s.split_once('/').unwrap().1)),
    );
    assert!(check(0, &lines).is_ok());
    let last = lines.pop().unwrap();
    assert!(check(0, &lines).is_err());
    lines.push(lines[1].clone());
    lines.push(last);
    assert!(check(0, &lines).is_err());
}

#[test]
fn partial_applet_may_fail_cases_outside_its_list() {
    let mut lines: Vec<String> = NEW
        .lines()
        .filter_map(|l| l.split_once(' '))
        .filter(|(a, _)| *a == "sed")
        .map(|(_, name)| format!("PASS: {name}"))
        .collect();
    lines.push("FAIL: sed embedded NUL".into());
    lines.push("SKIPPED: other".into());
    assert!(check_new("sed", 2, &lines).is_ok());
    lines.remove(0);
    assert!(check_new("sed", 2, &lines).is_err());
}

#[test]
fn runtest_links_the_applets_it_was_asked_to_test() {
    let upstream = "mkdir \"$LINKSDIR\"\nfor i in $implemented; do\n\tln -s x y\ndone\n";
    let ours = link_the_asked_applets(upstream).unwrap();
    assert!(ours.contains("for i in $applets; do") && !ours.contains("$implemented"));
    assert!(link_the_asked_applets("for applet in $applets; do").is_err());
}
