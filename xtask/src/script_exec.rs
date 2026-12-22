// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Starting a file that is no ELF program from the shell image (#1131): a text file with the
//! execute bit, typed by name at the prompt of the interactive ash and handed to `sh -c`, then the
//! same in bash. The interpreter line applies on RAM and the layered root. The shell handles
//! plain text after ENOEXEC.
//!
//! The ash of BusyBox runs such a file by starting itself again through `CONFIG_BUSYBOX_EXEC_PATH`
//! (`/bin/busybox`). The images have no `/proc/self/exe`, its former value, and the failed start
//! left the name of the file in the block of the path search, which the next step of the search
//! copied over itself until it ran off the heap (SIGSEGV). `script-exec breaks` starts a script that
//! ends in SIGSEGV as the cases do and expects the probe to fail on it.

use super::*;

/// One script and what starting it prints.
struct Case {
    name: &'static str,
    /// The file as `printf` takes it (`\n` is a newline).
    body: String,
    /// The arguments of the command.
    args: &'static str,
    /// Started by its name, found by the search of PATH (a directory before the last one).
    by_name: bool,
    /// Lines the run prints, in order.
    lines: Vec<String>,
    /// The exit status of the command.
    status: u8,
}

fn cases(dir: &str) -> Vec<Case> {
    let mut cases = Vec::new();
    let mut add = |name, body: &str, args, status, lines: &[&str]| {
        cases.push(Case {
            name,
            body: body.into(),
            args,
            status,
            by_name: matches!(name, "pathrun" | "ls" | "wc"),
            lines: lines.iter().map(|s| s.to_string()).collect(),
        });
    };
    add(
        "pathrun",
        "echo pathrun-ran:$1\\n",
        "p",
        0,
        &["pathrun-ran:p"],
    );
    add(
        "sh",
        "#!/bin/sh\\necho sh-ran:$#:$1\\n",
        "x",
        0,
        &["sh-ran:1:x"],
    );
    add(
        "ash",
        "#!/bin/ash -e\\necho ash-ran\\nfalse\\nexit 42\\n",
        "",
        1,
        &["ash-ran"],
    );
    add(
        "plain",
        "echo plain-ran:$1\\nexit 3\\n",
        "y",
        3,
        &["plain-ran:y"],
    );
    add(
        "nested",
        &format!("#!/bin/sh\\n{dir}/sh z\\n{dir}/plain w\\necho nested-done:$?\\n"),
        "",
        0,
        &["sh-ran:1:z", "plain-ran:w", "nested-done:3"],
    );
    // Two bytes of magic, nine of path, one newline. The extra space
    // pushes the newline out of the head, so the shell runs the body.
    let limit = |n: usize| format!("#!{}/bin/echo\\necho fallback\\n", " ".repeat(n - 12));
    add("long", &limit(256), "", 0, &[&format!("{dir}/long")]);
    add("over", &limit(257), "", 0, &["fallback"]);
    add("ls", "echo mine-ls:$1\\n", "s", 0, &["mine-ls:s"]);
    add("wc", "echo mine-wc:$1\\n", "s", 0, &["mine-wc:s"]);
    add(
        "missing",
        "#!/bin/no-such-interpreter\\nexit 42\\n",
        "",
        127,
        &[],
    );
    add("space", "#! /bin/sh\\nexit 13\\n", "", 13, &[]);
    add("crlf", "#!/bin/ash -e\\r\\nfalse\\nexit 42\\n", "", 1, &[]);
    add("directory", "#!/bin\\nexit 42\\n", "", 126, &[]);
    add("denied", "#!/etc/motd\\nexit 42\\n", "", 126, &[]);
    add("empty", "", "", 0, &[]);
    add("hash", "#", "", 0, &[]);
    add("setid", "#!/bin/sh\\nexit 17\\n", "", 17, &[]);
    add(
        "argv",
        "#!/bin/printf <%s>\\\\n\\nexit 42\\n",
        "first second",
        0,
        &[&format!("<{dir}/argv>"), "<first>", "<second>"],
    );
    add(
        "recursive",
        &format!("#!{dir}/ash\\nexit 19\\n"),
        "",
        if dir == "/tmp" { 19 } else { 126 },
        &[],
    );
    cases
}

/// Types `command`, waits for the prompt `prompt` after it.
fn at(run: &mut qemu::Run, command: &str, prompt: &str) -> Result<(), String> {
    run.send(command)?;
    run.expect(prompt, DIALOG_STEP)
}

/// Starts every case with `how` (a command prefix such as `/tmp/` or `sh -c '/tmp/`).
fn start(
    run: &mut qemu::Run,
    prompt: &str,
    mode: &str,
    dir: &str,
    wrap: &dyn Fn(&str) -> String,
    cases: Vec<Case>,
) -> Result<(), String> {
    for case in cases {
        let command = if case.by_name {
            wrap(&format!("PATH={dir}:$PATH {} {}", case.name, case.args))
        } else {
            wrap(&format!("{dir}/{} {}", case.name, case.args))
        };
        run.send(&format!("{command}; echo status:$?"))?;
        for line in &case.lines {
            run.expect_line(
                &format!("{mode}: {} prints {line:?}", case.name),
                |l| l == line,
                DIALOG_STEP,
            )?;
        }
        // Bash 5.3 execute_cmd.c returns EX_NOEXEC after its bad-interpreter
        // diagnostic even for ENOENT. Ash returns 127.
        let expected = if case.name == "missing" && mode.starts_with("bash") {
            126
        } else {
            case.status
        };
        let status = format!("status:{expected}");
        let actual = run.expect_line(
            &format!("{mode}: {} status", case.name),
            |l| l.starts_with("status:"),
            DIALOG_STEP,
        )?;
        if actual != status {
            return Err(format!(
                "{mode}: {}: {actual}, expected {status}",
                case.name
            ));
        }
        run.expect(prompt, DIALOG_STEP)?;
    }
    Ok(())
}

/// Expansions of `/proc/[0-9]*` the row of #1146 makes while a second job starts and ends
/// processes. `STAFETO_GLOB_N` sets another count for a long run outside the row.
const GLOB_EXPANSIONS: u32 = 300;
/// Guest seconds the expansions may take.
const GLOB_LIMIT_S: u64 = 20;

/// The glob `/proc/[0-9]*` ended the shell with exit 139 once (#1146), seen in the image of
/// `net-cwrelay` and not again. While a second job starts and ends short processes without
/// pause, a shell expands the glob and reads every `cmdline` of the list a fixed number of times:
/// the shell exits with 0, no process faults, the list is never empty. A process that ended
/// between the list and the read is an error message of the read and nothing else.
fn glob_churn(run: &mut qemu::Run) -> Result<(), String> {
    let n = std::env::var("STAFETO_GLOB_N")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(GLOB_EXPANSIONS);
    let script = format!(
        "( while :; do cat /dev/null; done ) & c=$!; s=$(date +%s); n=0; empty=0; \
         while [ $n -lt {n} ]; do set -- /proc/[0-9]*; \
         if [ \"$1\" = \"/proc/[0-9]*\" ]; then empty=$((empty+1)); fi; \
         for p; do read x < $p/cmdline; done; n=$((n+1)); done; \
         e=$(date +%s); kill $c; wait $c; echo glob-done:$n:$empty:$((e-s))"
    );
    run.send(&format!("sh -c '{script}'; echo status:$?"))?;
    let within = Duration::from_secs(60 + u64::from(n) / 10);
    let done = run.expect_line(
        "glob: the expansions end",
        |l| l.starts_with("glob-done:"),
        within,
    )?;
    let want = format!("glob-done:{n}:0:");
    let took = done
        .strip_prefix(&want)
        .and_then(|t| t.parse::<u64>().ok())
        .ok_or_else(|| {
            format!("glob: {done:?}, expected {want}<seconds> (an empty list ends the row)")
        })?;
    if n == GLOB_EXPANSIONS && took > GLOB_LIMIT_S {
        return Err(format!(
            "glob: {n} expansions took {took} s of guest time, limit {GLOB_LIMIT_S} s"
        ));
    }
    let status = run.expect_line("glob: status", |l| l.starts_with("status:"), DIALOG_STEP)?;
    if status != "status:0" {
        return Err(format!("glob: the shell ended with {status}"));
    }
    run.expect("# ", DIALOG_STEP)?;
    println!(
        "script-exec: {n} expansions of /proc/[0-9]* beside a job that starts processes: {took} s, exit 0"
    );
    Ok(())
}

pub fn script_exec(breaks: bool) -> Result<(), String> {
    if breaks {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let broken = std::process::Command::new(&exe)
            .arg("script-exec")
            .env("STAFETO_LAYER_EXTRA_FEATURES", "break-ram-script")
            .output()
            .map_err(|e| e.to_string())?;
        run_cmd(std::process::Command::new(exe).arg("libc-so"))?;
        let text = String::from_utf8_lossy(&broken.stderr);
        if broken.status.success() || !text.contains("ash: ash: status:42, expected status:1") {
            return Err(format!(
                "unexpected result of ignoring the RAM script line: {text}"
            ));
        }
        println!("script-exec: ignoring the RAM interpreter lost -e and returned 42");
    }
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    dialog("/tmp", breaks)?;
    if !breaks {
        dialog("/home", false)?;
    }
    Ok(())
}

fn dialog(dir: &str, breaks: bool) -> Result<(), String> {
    let kernel = build(Variant::Normal)?;
    let (mut run, _disk) = if dir == "/tmp" {
        let image = build_boot_image("boot-ash-dialog.img", shell_programs(), BOOT_PROFILE)?;
        let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        (qemu::Run::start(cmd, qemu::Input::Pipe)?, None)
    } else {
        busybox_tests::start_shell("--layered", vi_dialog::IMAGE)?
    };
    let talked = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect("# ", DIALOG_STEP)?;
        for case in cases(dir) {
            let (body, name) = (&case.body, case.name);
            let mode = if name == "setid" { "4755" } else { "755" };
            at(
                &mut run,
                &format!("printf '%b' '{body}' > {dir}/{name} && chmod {mode} {dir}/{name}"),
                "# ",
            )?;
        }
        if breaks {
            // A script that ends in SIGSEGV where the cases expect a normal end: the probe must
            // fail on it, by the line it never prints and by its status.
            at(
                &mut run,
                "printf 'kill -SEGV $$\\n' > /tmp/crash && chmod 755 /tmp/crash",
                "# ",
            )?;
            let crash = Case {
                name: "crash",
                body: String::new(),
                args: "",
                by_name: false,
                lines: vec!["crash-ran".into()],
                status: 0,
            };
            return match start(&mut run, "# ", "ash", dir, &|c| c.to_string(), vec![crash]) {
                Err(_) => Ok(()),
                Ok(()) => Err("the break (a script that ends in SIGSEGV) was not caught".into()),
            };
        }
        start(&mut run, "# ", "ash", dir, &|c| c.to_string(), cases(dir))?;
        start(
            &mut run,
            "# ",
            "sh -c",
            dir,
            &|c| format!("sh -c '{c}'"),
            cases(dir),
        )?;
        if dir == "/tmp" {
            glob_churn(&mut run)?;
        }
        at(&mut run, "PS1='B$ ' bash --norc", "B$ ")?;
        start(&mut run, "B$ ", "bash", dir, &|c| c.to_string(), cases(dir))?;
        start(
            &mut run,
            "B$ ",
            "bash -c",
            dir,
            &|c| format!("bash -c '{c}'"),
            cases(dir),
        )?;
        run.type_raw(b"\x04")?;
        run.expect("# ", DIALOG_STEP)?;
        run.type_raw(b"\x04")?;
        run.expect(
            "init: busybox-probe ended: exit code 0, not restarted",
            DIALOG_STEP,
        )
    })();
    let output = run.stop();
    symbolize::backtrace(&output.lines, &kernel.elf);
    talked?;
    let crashed = output.lines.iter().any(|line| {
        line.contains("process fault:")
            || line.contains("KERNEL PANIC")
            || line.contains("Segmentation fault")
    });
    if breaks != crashed {
        return Err(if breaks {
            "the deliberate break did not end in SIGSEGV".into()
        } else {
            "a process faulted while a script started".to_string()
        });
    }
    println!("script-exec{} passed", if breaks { " breaks" } else { "" });
    Ok(())
}
