// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Starting a file that is no ELF program from the shell image (#1131): a text file with the
//! execute bit, typed by name at the prompt of the interactive ash and handed to `sh -c`, then the
//! same in bash. The files of the RAM root are scripts of the lower set: the loader answers
//! ENOEXEC for them (`#!` or none) and the shell runs the file itself, so the shell does the
//! work and no process may fault on the way.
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

fn cases() -> Vec<Case> {
    // The line of a script at the length limit of the head the process service reads: 254 bytes
    // and the newline.
    let mut long = String::from("#!/bin/sh");
    long.push_str(&" ".repeat(254 - long.len()));
    long.push_str("\\necho long-ran\\n");
    let mut over = String::from("#!/bin/sh");
    over.push_str(&" ".repeat(300 - over.len()));
    over.push_str("\\necho over-ran\\n");
    vec![
        Case {
            name: "pathrun",
            body: "echo pathrun-ran:$1\\n".into(),
            args: "p",
            by_name: true,
            lines: vec!["pathrun-ran:p".into()],
            status: 0,
        },
        Case {
            name: "sh",
            body: "#!/bin/sh\\necho sh-ran:$#:$1\\n".into(),
            args: "x",
            by_name: false,
            lines: vec!["sh-ran:1:x".into()],
            status: 0,
        },
        Case {
            name: "ash",
            body: "#!/bin/ash -e\\necho ash-ran\\n".into(),
            args: "",
            by_name: false,
            lines: vec!["ash-ran".into()],
            status: 0,
        },
        Case {
            name: "plain",
            body: "echo plain-ran:$1\\nexit 3\\n".into(),
            args: "y",
            by_name: false,
            lines: vec!["plain-ran:y".into()],
            status: 3,
        },
        Case {
            name: "nested",
            body: "#!/bin/sh\\n/tmp/sh z\\n/tmp/plain w\\necho nested-done:$?\\n".into(),
            args: "",
            by_name: false,
            lines: vec![
                "sh-ran:1:z".into(),
                "plain-ran:w".into(),
                "nested-done:3".into(),
            ],
            status: 0,
        },
        Case {
            name: "long",
            body: long,
            args: "",
            by_name: false,
            lines: vec!["long-ran".into()],
            status: 0,
        },
        Case {
            name: "over",
            body: over,
            args: "",
            by_name: false,
            lines: vec!["over-ran".into()],
            status: 0,
        },
        // A program of the user's that stands earlier in PATH wins over an applet of the same name,
        // one that runs inside the shell (`ls`) and one that is started as a file (`wc`).
        Case {
            name: "ls",
            body: "echo mine-ls:$1\\n".into(),
            args: "s",
            by_name: true,
            lines: vec!["mine-ls:s".into()],
            status: 0,
        },
        Case {
            name: "wc",
            body: "echo mine-wc:$1\\n".into(),
            args: "s",
            by_name: true,
            lines: vec!["mine-wc:s".into()],
            status: 0,
        },
        // The loader does not read `#!` of the RAM root (the lower set): a file whose interpreter
        // is missing is still no program (ENOEXEC) and the shell runs it itself.
        Case {
            name: "missing",
            body: "#!/bin/no-such-interpreter\\necho missing-ran\\n".into(),
            args: "",
            by_name: false,
            lines: vec!["missing-ran".into()],
            status: 0,
        },
    ]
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
    wrap: &dyn Fn(&str) -> String,
    cases: Vec<Case>,
) -> Result<(), String> {
    for case in cases {
        let command = if case.by_name {
            wrap(&format!("PATH=/tmp:$PATH {} {}", case.name, case.args))
        } else {
            wrap(&format!("/tmp/{} {}", case.name, case.args))
        };
        run.send(&format!("{command}; echo status:$?"))?;
        for line in &case.lines {
            run.expect_line(
                &format!("{mode}: {} prints {line:?}", case.name),
                |l| l == line,
                DIALOG_STEP,
            )?;
        }
        let status = format!("status:{}", case.status);
        run.expect_line(
            &format!("{mode}: {} status", case.name),
            |l| l == status,
            DIALOG_STEP,
        )?;
        run.expect(prompt, DIALOG_STEP)?;
    }
    Ok(())
}

pub fn script_exec(breaks: bool) -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let kernel = build(Variant::Normal)?;
    let image = build_boot_image("boot-ash-dialog.img", shell_programs(), BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let talked = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect("# ", DIALOG_STEP)?;
        for case in cases() {
            let (body, name) = (&case.body, case.name);
            at(
                &mut run,
                &format!("printf '{body}' > /tmp/{name} && chmod 755 /tmp/{name}"),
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
            return match start(&mut run, "# ", "ash", &|c| c.to_string(), vec![crash]) {
                Err(_) => Ok(()),
                Ok(()) => Err("the break (a script that ends in SIGSEGV) was not caught".into()),
            };
        }
        start(&mut run, "# ", "ash", &|c| c.to_string(), cases())?;
        start(
            &mut run,
            "# ",
            "sh -c",
            &|c| format!("sh -c '{c}'"),
            cases(),
        )?;
        at(&mut run, "PS1='B$ ' bash --norc", "B$ ")?;
        start(&mut run, "B$ ", "bash", &|c| c.to_string(), cases())?;
        start(
            &mut run,
            "B$ ",
            "bash -c",
            &|c| format!("bash -c '{c}'"),
            cases(),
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
