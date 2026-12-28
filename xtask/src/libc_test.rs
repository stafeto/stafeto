// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Run one libc-test executable per process, grouped by interface.

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::Duration;

use crate::{BOOT_PROFILE, BOOT_TIMEOUT, DIALOG_STEP, SERVICES_STARTED, net, qemu};

type File = (&'static str, &'static str, &'static [u8]);
static FILES: OnceLock<Vec<File>> = OnceLock::new();

/// The guest kills a case after this many seconds. functional/wordexp starts
/// a shell for every expansion: 4.4 s on a Mac, and a GitHub runner is about
/// 2.6 times slower. The host waits 20 s more for the reply.
const CASE_SECONDS: u64 = 40;

fn differences(root: &str, portable: bool) -> Result<BTreeMap<&'static str, &'static str>, String> {
    let list = if portable {
        include_str!("../../tests/posix-procs/root-differences.txt")
    } else {
        include_str!("../../tools/libc-test-root-differences.txt")
    };
    let mut expected = BTreeMap::new();
    for line in list.lines().filter(|l| !l.starts_with('#')) {
        let mut fields = line.splitn(3, ' ');
        let (Some(volume), Some(name), Some(detail)) =
            (fields.next(), fields.next(), fields.next())
        else {
            return Err(format!("invalid root difference: {line}"));
        };
        if !matches!(volume, "data" | "layered") || detail.is_empty() {
            return Err(format!("invalid root difference: {line}"));
        }
        if volume == root.trim_start_matches("--") && expected.insert(name, detail).is_some() {
            return Err(format!("duplicate root difference: {line}"));
        }
    }
    Ok(expected)
}

pub fn files() -> &'static [File] {
    FILES
        .get()
        .expect("prepare libc-test before building the image")
}

pub fn run(args: &[String]) -> Result<(), String> {
    run_suite(args, false)
}

pub fn run_suite(args: &[String], portable: bool) -> Result<(), String> {
    let (root, args) = match args {
        [flag] if matches!(flag.as_str(), "--ramfs" | "--layered" | "--data") => (
            Some(if flag == "--ramfs" { "" } else { flag.as_str() }),
            &args[..0],
        ),
        _ => (None, args),
    };
    if portable && root.is_none() {
        return Err("usage: cargo xtask posix-files [--ramfs|--layered|--data]".into());
    }
    if !args.is_empty() && args != ["audit"] {
        return Err("usage: cargo xtask libc-test [audit]".into());
    }
    // Package stamps use the pinned revision, so install its headers first.
    crate::relibc()?;
    crate::busybox_build()?;
    crate::nano_build()?;
    if root.is_none() {
        crate::net_build()?;
    }
    crate::libc_so()?;
    let mut command = crate::build_script(crate::root().join("tools/libc-test.py"));
    command.args(args);
    if portable {
        command.arg("--files").arg(root.unwrap());
    }
    crate::run_cmd(&mut command)?;
    let dir = crate::target_dir().join(if portable { "files-probe" } else { "libc-test" });
    let manifest = std::fs::read_to_string(dir.join("manifest")).map_err(|e| e.to_string())?;
    let mut files: Vec<File> = vec![];
    let mut cases = vec![];
    let mut failures: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut expected = differences(root.unwrap_or_default(), portable)?;
    for (i, line) in manifest.lines().enumerate() {
        let [area, name, stage] = line.split_whitespace().collect::<Vec<_>>()[..] else {
            return Err(format!("bad manifest: {line}"));
        };
        if stage != "run" {
            failures
                .entry(area)
                .or_default()
                .push(format!("{name} ({stage})"));
            continue;
        }
        let tag = format!("lc{i}");
        let path = format!("/lc/{tag}");
        let bytes = std::fs::read(dir.join(name.replace('/', "-"))).map_err(|e| e.to_string())?;
        cases.push((area, name, path.clone(), tag.clone()));
        files.push((path.leak(), tag.leak(), bytes.leak()));
    }
    if cases.is_empty() {
        return Err("no libc-test executable".into());
    }
    if !portable {
        for path in [
            "/lc/COPYRIGHT",
            "/lc/dlopen_dso.so",
            "/lc/src/functional/tls_align_dso.so",
            "/lc/src/functional/tls_init_dso.so",
        ] {
            let tag = path.rsplit('/').next().unwrap();
            let bytes = std::fs::read(dir.join(tag)).map_err(|e| e.to_string())?;
            files.push((path, tag, bytes.leak()));
        }
    }
    FILES.set(files).map_err(|_| "libc-test already prepared")?;
    let (mut run, _disk) = if let Some(root) = root {
        crate::busybox_tests::start_shell(root, "boot-root-tests.img")?
    } else {
        let kernel = crate::probe_kernel(net::programs())?;
        let image = crate::build_boot_image("boot-libc-test.img", net::programs(), BOOT_PROFILE)?;
        let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS).args(qemu::net(&[]));
        (qemu::Run::start(cmd, qemu::Input::Pipe)?, None)
    };
    let result = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("S=ok")?;
        run.expect("# ", DIALOG_STEP)?;
        let prep = if root == Some("--data") {
            "mkdir /data/lc && cd /data/lc && export TMPDIR=$PWD && cp -R /lc/src ."
        } else {
            "cd /tmp && ln -s /lc/src src"
        };
        let (status, _) = crate::net_tls::coded(&mut run, prep, "prep", Duration::from_secs(30))?;
        if status != 0 {
            return Err(format!("libc-test setup failed: {status}"));
        }
        let mut passed = 0;
        for (area, name, path, tag) in cases {
            // The descriptor checks require terminal stdout (ftruncate,
            // fstatvfs). Redirect only upstream programs with long output.
            let command = if portable {
                format!("timeout -s KILL {CASE_SECONDS} {path}")
            } else {
                format!(
                    "timeout -s KILL {CASE_SECONDS} {path} > /tmp/lcout 2>&1; r=$?; head -c 400 /tmp/lcout; echo; (exit $r)"
                )
            };
            let (code, lines) = crate::net_tls::coded(
                &mut run,
                &command,
                &tag,
                Duration::from_secs(CASE_SECONDS + 20),
            )?;
            println!("libc-test {area} {name} {code} {lines:?}");
            if portable
                && !lines
                    .iter()
                    .any(|line| line.starts_with(&format!("files-result {name} ")))
            {
                return Err(format!("missing completion for {name}"));
            }
            println!("root-case\t{name}\t{code}");
            if let Some(detail) = expected.remove(name) {
                if code == 1 && lines.iter().any(|l| l.contains(detail)) {
                    println!("expected difference: {name}: {detail}");
                } else {
                    failures
                        .entry(area)
                        .or_default()
                        .push(format!("{name} expected exit 1 and {detail}"));
                }
            } else if code == 0 {
                passed += 1;
            } else {
                failures
                    .entry(area)
                    .or_default()
                    .push(format!("{name} ({code})"));
            }
        }
        println!("libc-test: {passed} passed");
        for (area, items) in &failures {
            println!("libc-test failures {area}: {}", items.join(", "));
        }
        if !expected.is_empty() {
            return Err(format!("unexecuted root differences: {expected:?}"));
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err("libc-test failures".into())
        }
    })();
    run.stop();
    result
}
