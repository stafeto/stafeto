// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Run one libc-test executable per process, grouped by interface.

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::Duration;

use crate::{BOOT_PROFILE, BOOT_TIMEOUT, DIALOG_STEP, SERVICES_STARTED, Variant, net, qemu};

type File = (&'static str, &'static str, &'static [u8]);
static FILES: OnceLock<Vec<File>> = OnceLock::new();

pub fn files() -> &'static [File] {
    FILES
        .get()
        .expect("prepare libc-test before building the image")
}

pub fn run(args: &[String]) -> Result<(), String> {
    if !args.is_empty() && args != ["audit"] {
        return Err("usage: cargo xtask libc-test [audit]".into());
    }
    // Package stamps use the pinned revision, so install its headers first.
    crate::relibc()?;
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::net_build()?;
    crate::libc_so()?;
    crate::run_cmd(
        std::process::Command::new("python3")
            .arg(crate::root().join("tools/libc-test.py"))
            .args(args),
    )?;
    let dir = crate::target_dir().join("libc-test");
    let manifest = std::fs::read_to_string(dir.join("manifest")).map_err(|e| e.to_string())?;
    let mut files: Vec<File> = vec![];
    let mut cases = vec![];
    let mut failures: BTreeMap<&str, Vec<String>> = BTreeMap::new();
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
    FILES.set(files).map_err(|_| "libc-test already prepared")?;
    let kernel = crate::build(Variant::Normal)?;
    let image = crate::build_boot_image("boot-libc-test.img", net::programs(), BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS).args(qemu::net(&[]));
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let result = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("S=ok; cd /tmp && ln -s /lc/src src")?;
        run.expect("# ", DIALOG_STEP)?;
        let mut passed = 0;
        for (area, name, path, tag) in cases {
            let command = format!(
                "timeout -s KILL 10 {path} > /tmp/lcout 2>&1; r=$?; head -c 400 /tmp/lcout; echo; (exit $r)"
            );
            let (code, lines) =
                crate::net_tls::coded(&mut run, &command, &tag, Duration::from_secs(30))?;
            println!("libc-test {area} {name} {code} {lines:?}");
            if code == 0 {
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
        if failures.is_empty() {
            Ok(())
        } else {
            Err("libc-test failures".into())
        }
    })();
    run.stop();
    result
}
