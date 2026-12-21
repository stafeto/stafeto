// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Run the old-style tests with the BusyBox build that supplied /bin.

use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::time::Duration;

use crate::{BOOT_PROFILE, BOOT_TIMEOUT, DIALOG_STEP, SERVICES_STARTED, Variant, qemu};

const CASES: &str = include_str!("../../tools/busybox-pass.txt");
static SCRIPT: OnceLock<Vec<u8>> = OnceLock::new();

pub fn script() -> &'static [u8] {
    SCRIPT
        .get()
        .expect("prepare BusyBox tests before the image")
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
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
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

pub fn run(args: &[String]) -> Result<(), String> {
    let command = match args {
        [] => "sh /bb-tests 2>&1",
        [mode] if mode == "break" => "sh /bb-tests break 2>&1",
        _ => return Err("usage: cargo xtask busybox-tests [break]".into()),
    };
    crate::relibc()?;
    crate::busybox_build()?;
    crate::nano_build()?;
    SCRIPT
        .set(prepare()?)
        .map_err(|_| "BusyBox suite already prepared")?;
    let kernel = crate::build(Variant::Normal)?;
    static PROGRAMS: OnceLock<Vec<crate::ImageProgram>> = OnceLock::new();
    let programs = PROGRAMS.get_or_init(|| {
        let mut list = crate::shell_program_list();
        list[0].3 = &["busybox-tests"];
        list
    });
    let image = crate::build_boot_image("boot-busybox-tests.img", programs, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let result = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("S=ok")?;
        run.expect("# ", DIALOG_STEP)?;
        let (code, lines) =
            crate::net_tls::coded(&mut run, command, "bb", Duration::from_secs(180))?;
        check(code, &lines)
    })();
    run.stop();
    result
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
