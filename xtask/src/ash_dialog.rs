// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The dialog with ash: the shell of the image on the serial console.

use super::*;

pub(crate) fn ash_dialog() -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let kernel = probe_kernel(shell_programs())?;
    clock_probe::date_images_back()?;
    let image = build_boot_image("boot-ash-dialog.img", shell_programs(), BOOT_PROFILE)?;
    image_has_notices(&image)?;
    notices::image_has_package_notices(&image, "boot-ash-dialog.img", "busybox")?;
    notices::image_has_package_notices(&image, "boot-ash-dialog.img", "bash")?;
    packages::check()?;
    packages::table("boot-ash-dialog.img", &image)?;
    // What `ls -l` shows of the files of /bin: the mode, the links and the
    // size of the ELF file of the program the file holds (rootfs.rs).
    let elf_size = |program: &str| -> Result<String, String> {
        let elf = private_elf(&image, program);
        let meta = std::fs::metadata(&elf).map_err(|e| format!("{}: {e}", elf.display()))?;
        Ok(meta.len().to_string())
    };
    let busybox = elf_size("busybox-probe")?;
    // BusyBox is one file; ash, sh and the utilities are symbolic links to
    // it (rootfs.rs), each as long as its target name.
    let link = |name: &'static str| ("lrwxrwxrwx", "1".to_string(), name, "7".to_string());
    let bin_listing = [
        link("ash"),
        // Two more links: /libexec/login-probe and /libexec/crypt-probe are names of the same file.
        ("-rwxr-xr-x", "3".to_string(), "busybox", busybox.clone()),
        ("-rwxr-xr-x", "1".to_string(), "bash", elf_size("bash")?),
        link("cat"),
        link("head"),
        ("-rwxr-xr-x", "1".to_string(), "htop", elf_size("htop")?),
        link("ls"),
        link("mktemp"),
        ("-rwxr-xr-x", "1".to_string(), "nano", elf_size("nano")?),
        link("nc"),
        ("-rwxr-xr-x", "1".to_string(), "ncdu", elf_size("ncdu")?),
        link("sh"),
        link("sleep"),
        link("timeout"),
        link("wc"),
    ];
    // The entries of /bin: the table of the image lists them (rootfs.rs).
    let bin_count = rootfs::bin_entries().to_string();
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let talked = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo interactive-ready")?;
        run.expect("echo interactive-ready", DIALOG_STEP)?;
        run.expect_line(
            "interactive-ready",
            |line| line == "interactive-ready",
            DIALOG_STEP,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        // Each builtin produces an observed result. The numeric false cases
        // also check exit status, and command bypasses the function named echo.
        let builtin_cases: &[(&str, &[&str])] = &[
            ("echo arithmetic:$((6 * 7))", &["arithmetic:42"]),
            (
                "test 7 -eq 7; echo test-true:$?; test 7 -eq 8; echo test-false:$?",
                &["test-true:0", "test-false:1"],
            ),
            (
                "[ word = word ]; echo bracket-true:$?; [ word = other ]; echo bracket-false:$?",
                &["bracket-true:0", "bracket-false:1"],
            ),
            (
                "printf 'formatted:%04d:%s\\n' 7 word",
                &["formatted:0007:word"],
            ),
            (
                "set -- -a -b value; while getopts 'ab:' opt; do echo option:$opt:$OPTARG; done; echo option-index:$OPTIND",
                &["option:a:", "option:b:value", "option-index:4"],
            ),
            ("alias hello='echo alias-ready'", &[]),
            ("hello", &["alias-ready"]),
            (
                "unalias hello; command -v hello >/dev/null; echo unalias:$?",
                &["unalias:127"],
            ),
            (
                "echo() { printf 'function:%s\\n' \"$1\"; }; echo called; command echo bypassed; unset -f echo",
                &["function:called", "bypassed"],
            ),
            ("command -v printf", &["printf"]),
            // The time zones come from the TZif files of /usr/share/zoneinfo
            // (UTC needs no file) and from POSIX rules in TZ; 2200000000 is
            // after the last transition of the files, which the rule in their
            // footer gives.
            (
                "for z in UTC Europe/Berlin Asia/Kolkata Australia/Sydney; do TZ=$z date -d @1700000000 '+%Y-%m-%d %H:%M:%S %Z'; done",
                &[
                    "2023-11-14 22:13:20 UTC",
                    "2023-11-14 23:13:20 CET",
                    "2023-11-15 03:43:20 IST",
                    "2023-11-15 09:13:20 AEDT",
                ],
            ),
            (
                "TZ=Europe/Berlin date -d @1720000000 '+%H:%M:%S %Z'; TZ=Australia/Sydney date -d @1720000000 '+%H:%M:%S %Z'; TZ=America/Los_Angeles date -d @1720000000 '+%H:%M:%S %Z %z'",
                &["11:46:40 CEST", "19:46:40 AEST", "02:46:40 PDT -0700"],
            ),
            (
                "TZ=Europe/Berlin date -d @2200000000 '+%Y-%m-%d %H:%M:%S %Z'; TZ=America/New_York date -d @2200000000 '+%H:%M:%S %Z'",
                &["2039-09-19 01:06:40 CEST", "19:06:40 EDT"],
            ),
            (
                "TZ=EST5EDT date -d @1720000000 '+%H:%M:%S %Z'; TZ=XYZ-3 date -d @1720000000 '+%H:%M:%S %Z'; TZ=Nowhere/Land date -d @1720000000 '+%H:%M:%S %Z'",
                &["05:46:40 EDT", "12:46:40 XYZ", "09:46:40 UTC"],
            ),
        ];
        for (command, expected) in builtin_cases {
            run.send(command)?;
            for expected_line in *expected {
                run.expect_line(expected_line, |line| line == *expected_line, DIALOG_STEP)?;
            }
            run.expect("# ", DIALOG_STEP)?;
        }
        // The line editor of the shell erases the "x" on screen (backspace
        // and clear to the end of the line) and ash gets "echo abc".
        run.send("echo abx\x7fc")?;
        run.expect("echo abx\x08\x1b[Jc", DIALOG_STEP)?;
        run.expect_line("abc", |line| line == "abc", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        line_editing(&mut run)?;
        // The name of the terminal is the layer's to resolve (5f): the
        // shell opens /dev/console for a redirection, and a file of /bin
        // that the shell forks and execs writes to the descriptor it
        // inherits (the terminal moves through exec).
        run.send("echo console >/dev/console")?;
        run.expect("echo console >/dev/console", DIALOG_STEP)?;
        run.expect_line("console", |line| line == "console", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("/bin/ls -1 /etc >/dev/console")?;
        run.expect("/bin/ls -1 /etc >/dev/console", DIALOG_STEP)?;
        run.expect_line("motd", |line| line == "motd", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // The first goal of 5f: INTR at the console reaches the shell's
        // foreground group, the shell's session's (its getty made it): the
        // command ends by SIGINT and the shell, which catches it, goes on.
        run.send("echo sleeping; sleep 100")?;
        run.expect_line("sleeping", |line| line == "sleeping", DIALOG_STEP)?;
        std::thread::sleep(Duration::from_secs(2));
        run.type_raw(b"\x03")?;
        run.expect("^C", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo $?")?;
        run.expect_line("130", |line| line == "130", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo stopping; sleep 100")?;
        run.expect_line("stopping", |line| line == "stopping", DIALOG_STEP)?;
        std::thread::sleep(Duration::from_secs(1));
        run.type_raw(b"\x1a")?;
        run.expect("^Z", DIALOG_STEP)?;
        run.expect("Stopped", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("jobs")?;
        run.expect("Stopped", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("bg")?;
        run.expect("sleep 100", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("fg")?;
        run.expect("sleep 100", DIALOG_STEP)?;
        std::thread::sleep(Duration::from_millis(500));
        run.type_raw(b"\x03")?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo $?")?;
        run.expect_line("130", |line| line == "130", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls -1 /")?;
        run.expect("ls -1 /", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls -1 /etc")?;
        run.expect("ls -1 /etc", DIALOG_STEP)?;
        run.expect_line("motd", |line| line == "motd", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls -la")?;
        run.expect("ls -la", DIALOG_STEP)?;
        // The directories show as such: st_mode of a directory.
        run.expect("dr-xr-xr-x", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // The time of the host in `date`, the time of the build on the files.
        clock_probe::check(&mut run, &image)?;
        // The files of the boot image's table: the modes and the sizes of
        // the ELF files, the links to BusyBox with their targets, one
        // command each.
        for (mode, links, name, size) in &bin_listing {
            let command = format!("ls -l /bin/{name}");
            run.send(&command)?;
            run.expect(&command, DIALOG_STEP)?;
            let tail = if mode.starts_with('l') {
                format!("/bin/{name} -> busybox")
            } else {
                format!("/bin/{name}")
            };
            run.expect_line(
                name,
                |line| {
                    let words: Vec<_> = line.split_whitespace().collect();
                    line.starts_with(mode)
                        && words.get(1).copied() == Some(links.as_str())
                        && words.contains(&size.as_str())
                        && line.ends_with(&tail)
                },
                DIALOG_STEP,
            )?;
            run.expect("# ", DIALOG_STEP)?;
        }
        // The service and the test program are in /libexec, set-user-ID
        // service of another owner among them.
        let service = "ls -l /libexec/ramfs";
        run.send(service)?;
        run.expect(service, DIALOG_STEP)?;
        let ramfs_size = elf_size("ramfs")?;
        run.expect_line(
            "/libexec/ramfs",
            |line| {
                line.starts_with("-rwsr-x---")
                    && line.split_whitespace().any(|word| word == ramfs_size)
                    && line.ends_with("/libexec/ramfs")
            },
            DIALOG_STEP,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls --help")?;
        run.expect("ls --help", DIALOG_STEP)?;
        run.expect("Usage: ls", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("le /?")?;
        run.expect("le /?", DIALOG_STEP)?;
        run.expect("ash: le: not found", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // A command with a path is no applet: ash forks for it (5d) and
        // the child execs the file. A file that is missing ends the child
        // with 127 and the shell goes on.
        run.send("/bin/x")?;
        run.expect("/bin/x", DIALOG_STEP)?;
        run.expect("ash: /bin/x: not found", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo $?")?;
        run.expect("echo $?", DIALOG_STEP)?;
        run.expect_line("127", |line| line == "127", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // External programs: fork and exec of a file of /bin, alone, in a
        // list and with a status.
        run.send("/bin/ls -la")?;
        run.expect("/bin/ls -la", DIALOG_STEP)?;
        run.expect("dr-xr-xr-x", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("/bin/ls -1 /etc")?;
        run.expect("/bin/ls -1 /etc", DIALOG_STEP)?;
        run.expect_line("motd", |line| line == "motd", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo hi && ls -1 /etc")?;
        run.expect("echo hi && ls -1 /etc", DIALOG_STEP)?;
        run.expect_line("hi", |line| line == "hi", DIALOG_STEP)?;
        run.expect_line("motd", |line| line == "motd", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo hi && /bin/ls -1 /etc")?;
        run.expect("echo hi && /bin/ls -1 /etc", DIALOG_STEP)?;
        run.expect_line("hi", |line| line == "hi", DIALOG_STEP)?;
        run.expect_line("motd", |line| line == "motd", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("/bin/ash -c 'exit 3'")?;
        run.expect("/bin/ash -c 'exit 3'", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo $?")?;
        run.expect("echo $?", DIALOG_STEP)?;
        run.expect_line("3", |line| line == "3", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("/bin/ash -c '/bin/ash -c \"exit 4\"; echo inner $?'")?;
        run.expect_line("inner 4", |line| line == "inner 4", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls /missing")?;
        run.expect("ls /missing", DIALOG_STEP)?;
        run.expect("No such file or directory", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo $?")?;
        run.expect("echo $?", DIALOG_STEP)?;
        run.expect_line("1", |line| line == "1", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo after-ls")?;
        run.expect("echo after-ls", DIALOG_STEP)?;
        run.expect_line("after-ls", |line| line == "after-ls", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("cd etc")?;
        run.expect("cd etc", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("pwd")?;
        run.expect("pwd", DIALOG_STEP)?;
        run.expect_line("/etc", |line| line == "/etc", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls -la")?;
        run.expect("ls -la", DIALOG_STEP)?;
        run.expect("motd", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("cd ..")?;
        run.expect("cd ..", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls tmp")?;
        run.expect("ls tmp", DIALOG_STEP)?;
        run.expect("probe", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls /etc")?;
        run.expect("ls /etc", DIALOG_STEP)?;
        run.expect("motd", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("cd /missing")?;
        run.expect("cd /missing", DIALOG_STEP)?;
        run.expect("No such file or directory", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo after-cd-error")?;
        run.expect("echo after-cd-error", DIALOG_STEP)?;
        run.expect_line(
            "after-cd-error",
            |line| line == "after-cd-error",
            DIALOG_STEP,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        // Pipelines (5e): each side a child of the shell, the ends of the
        // pipe service's pipes as its standard streams.
        run.send("ls /etc | cat")?;
        run.expect("ls /etc | cat", DIALOG_STEP)?;
        run.expect_line("motd", |line| line == "motd", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo hello | cat | cat")?;
        run.expect("echo hello | cat | cat", DIALOG_STEP)?;
        run.expect_line("hello", |line| line == "hello", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // The shell of `system` and `popen` is in the image: /bin/sh runs a
        // command of its own and reads one from a pipe.
        run.send("/bin/sh -c 'echo shell-ran $0 $((6*7))'")?;
        run.expect_line("sh ran", |line| line == "shell-ran ash 42", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo 'echo piped-sh' | /bin/sh")?;
        run.expect_line("sh from a pipe", |line| line == "piped-sh", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls /bin | wc -l")?;
        run.expect("ls /bin | wc -l", DIALOG_STEP)?;
        run.expect_line(
            "the count of /bin",
            |line| line.trim() == bin_count,
            DIALOG_STEP,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        // The utilities of XCU: each of the 112 answers `command -v`,
        // 28 names a line.
        for names in XCU_UTILITIES.chunks(28) {
            let command = format!(
                "n=0; for u in {}; do command -v $u >/dev/null && n=$((n+1)); done; echo found:$n",
                names.join(" ")
            );
            run.send(&command)?;
            let missing = names.iter().filter(|n| XCU_MISSING.contains(n)).count();
            let expected = format!("found:{}", names.len() - missing);
            run.expect_line(&expected, |line| line == expected, DIALOG_STEP)?;
            run.expect("# ", DIALOG_STEP)?;
        }
        // What the utilities do.
        for (command, lines) in UTILITY_DIALOG {
            dialog_command(&mut run, command, lines)?;
        }
        // ps: the process service lists a background sleep with its
        // parent, the shell, and no longer once it is gone.
        run.send("/bin/sleep 100 & echo pids:$$:$!")?;
        let pids = run.expect_line("pids", |line| line.starts_with("pids:"), DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        let mut pids = pids.trim().split(':').skip(1);
        let (shell, child) = (
            pids.next().ok_or("no shell pid")?.to_string(),
            pids.next().ok_or("no child pid")?.to_string(),
        );
        // The child execs the program a moment after the fork.
        dialog_command(&mut run, "sleep 2", &[])?;
        run.send("ps -o pid,ppid,comm")?;
        run.expect_line(
            "the header of ps",
            |line| line.split_whitespace().collect::<Vec<_>>() == ["PID", "PPID", "COMMAND"],
            DIALOG_STEP,
        )?;
        run.expect_line(
            "sleep in ps",
            |line| {
                line.split_whitespace().collect::<Vec<_>>()
                    == [child.as_str(), shell.as_str(), "sleep"]
            },
            DIALOG_STEP,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        dialog_command(&mut run, "ps -o comm | grep -c '^sleep$'", &["=1"])?;
        dialog_command(&mut run, "ps | head -1", &["~PID"])?;
        dialog_command(
            &mut run,
            "ps -o pid,stat | awk -v p=$! '$1==p {print $2}'",
            // A sleeping process runs no ticks: its state is S.
            &["S"],
        )?;
        dialog_command(
            &mut run,
            "kill $!; wait $!; ps -o pid | awk -v p=$! '$1==p' | wc -l",
            &["=0"],
        )?;
        // nice sets the nice value, which `ps` shows (/proc/<pid>/stat).
        dialog_command(
            &mut run,
            "nice -n 5 /bin/sleep 100 & sleep 1; ps -o pid,nice | awk -v p=$! '$1==p {print $2}'; kill $!; wait $!",
            &["=5"],
        )?;
        // The directory of /proc with a slash lists as without, and the
        // directory of a process lists its three files.
        dialog_command(&mut run, "ls -1 /proc/ | grep -cx uptime", &["=1"])?;
        dialog_command(
            &mut run,
            "ls -1 /proc/$$ | sort | tr '\\n' ' '; echo",
            &["~cmdline stat statm status task"],
        )?;
        // The threads of a process: its main thread is the one entry of
        // task, whose number is the PID, and its status counts it.
        dialog_command(
            &mut run,
            "ls -1 /proc/$$/task | grep -cx $$; awk '$1==\"Threads:\" {print $2}' /proc/$$/status; awk '{print $1}' /proc/$$/task/$$/stat | grep -cx $$",
            &["1", "1", "1"],
        )?;
        dialog_command(
            &mut run,
            "ls /proc/999999; echo missing $?",
            &["~missing 1"],
        )?;
        // Behind the names are the applets: of the 112 names, ten are
        // builtins of the shell and `sh` is the shell's second name, and the
        // other 101 are applets BusyBox lists, less the ones it lacks.
        run.send("busybox --list >/tmp/applets; : >/tmp/want")?;
        run.expect("# ", DIALOG_STEP)?;
        for names in XCU_UTILITIES.chunks(28) {
            run.send(&format!("printf '%s\\n' {} >>/tmp/want", names.join(" ")))?;
            run.expect("# ", DIALOG_STEP)?;
        }
        run.send("grep -cxF -f /tmp/want /tmp/applets")?;
        let applets = (101 - XCU_MISSING.len()).to_string();
        run.expect_line("applets", |line| line == applets, DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // Time and sockets: sleep and timeout, and nc over the
        // loopback of the socket service, a server in the background and a
        // client that sends it a line.
        run.send("sleep 1; echo slept $?")?;
        run.expect_line("slept 0", |line| line == "slept 0", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("timeout 5 /bin/ls /bin/nc; echo in-time-status $?")?;
        run.expect_line("in-time", |line| line == "/bin/nc", DIALOG_STEP)?;
        run.expect_line(
            "in-time-status 0",
            |line| line == "in-time-status 0",
            DIALOG_STEP,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("timeout 1 /bin/sleep 30; echo cut-short $?")?;
        run.expect_line("cut-short 143", |line| line == "cut-short 143", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("nc -l -p 4040 > /tmp/nc.out & sleep 1; echo hello-nc | nc 127.0.0.1 4040; wait; cat /tmp/nc.out")?;
        run.expect_line("nc line", |line| line == "hello-nc", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // A writer that writes nothing and outlasts its reader's start: the
        // reader sits in `read` on the empty pipe when the last end of the
        // writer closes, and that end wakes it.
        run.send("(/bin/ls /bin > /dev/null) | cat; echo piped $?")?;
        run.expect_line("piped 0", |line| line == "piped 0", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("/bin/ls /nope | /bin/cat; echo status $?")?;
        run.expect_line("status 0", |line| line == "status 0", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // A job in the background reads /dev/null; `wait` returns when it
        // ends and gives its status.
        run.send("/bin/ls -1 /etc & wait")?;
        run.expect("/bin/ls -1 /etc & wait", DIALOG_STEP)?;
        let mut accounts = vec!["motd", "passwd", "group", "shadow"];
        while !accounts.is_empty() {
            let name = run.expect_line(
                "a remaining /etc account file",
                |line| accounts.contains(&line),
                DIALOG_STEP,
            )?;
            accounts.retain(|account| *account != name);
        }
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo job-ended & wait; echo wait $?")?;
        run.expect_line("job-ended", |line| line == "job-ended", DIALOG_STEP)?;
        run.expect_line("wait 0", |line| line == "wait 0", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // Whatever a command writes to /dev/null is gone, and its input
        // from there is at the end.
        run.send("echo lost > /dev/null && echo gone; echo more >> /dev/null && echo gone-too")?;
        run.expect_line("gone", |line| line == "gone", DIALOG_STEP)?;
        run.expect_line("gone-too", |line| line == "gone-too", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("cat < /dev/null; echo null $?")?;
        run.expect_line("null 0", |line| line == "null 0", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // The random devices (5e'): character devices by `ls -l`, read
        // through pipelines by the children of the shell (the layer of
        // each serves the bytes from its own generator), a write taken.
        for name in ["null", "random", "urandom"] {
            let command = format!("ls -l /dev/{name}");
            run.send(&command)?;
            run.expect(&command, DIALOG_STEP)?;
            run.expect_line(
                name,
                |line| {
                    line.starts_with("crw-rw-rw-")
                        && line.split_whitespace().last() == Some(format!("/dev/{name}").as_str())
                },
                DIALOG_STEP,
            )?;
            run.expect("# ", DIALOG_STEP)?;
        }
        run.send("head -c 4096 /dev/urandom | wc -c")?;
        run.expect("head -c 4096 /dev/urandom | wc -c", DIALOG_STEP)?;
        run.expect_line("4096 bytes", |line| line.trim() == "4096", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("head -c 100 /dev/random | wc -c")?;
        run.expect("head -c 100 /dev/random | wc -c", DIALOG_STEP)?;
        run.expect_line("100 bytes", |line| line.trim() == "100", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // The writer never ends: the reader's exit closes the pipe.
        run.send("cat /dev/urandom | head -c 100 | wc -c")?;
        run.expect("cat /dev/urandom | head -c 100 | wc -c", DIALOG_STEP)?;
        run.expect_line("100 bytes by cat", |line| line.trim() == "100", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // The lines of #1234: a writer with large writes whose reader ends is ended by SIGPIPE
        // (status 141) and says nothing.
        dialog_command(
            &mut run,
            "(dd if=/dev/zero bs=4096 count=1000; echo dd:$? >&2) | head -c 1000 >/dev/null",
            &["=dd:141"],
        )?;
        dialog_command(
            &mut run,
            "(cat /dev/zero; echo cat:$? >&2) | head -c 65536 >/dev/null",
            &["=cat:141"],
        )?;
        run.send("echo lost > /dev/urandom && echo taken")?;
        run.expect_line("taken", |line| line == "taken", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // ash's $RANDOM is a generator of the shell (seeded with the
        // process number and the time); a seed given repeats it.
        run.send(
            "a=$RANDOM; b=$RANDOM; case $a in $b) echo same-random;; *) echo differ-random;; esac",
        )?;
        run.expect_line("differ-random", |line| line == "differ-random", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("RANDOM=7; a=$RANDOM; RANDOM=7; b=$RANDOM; case $a in $b) echo repeats;; *) echo no-repeat;; esac")?;
        run.expect_line("repeats", |line| line == "repeats", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // mktemp creates an exclusive file with a name from the generator.
        run.send("mktemp /tmp/dialog.XXXXXX; echo mktemp $?")?;
        let temporary = run.expect_line(
            "temporary file name",
            |line| {
                line.strip_prefix("/tmp/dialog.").is_some_and(|suffix| {
                    suffix.len() == 6 && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
                })
            },
            DIALOG_STEP,
        )?;
        run.expect_line("mktemp 0", |line| line == "mktemp 0", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send(&format!("/bin/ls {temporary}; echo temporary-file $?"))?;
        run.expect_line(
            "created temporary file",
            |line| line == temporary,
            DIALOG_STEP,
        )?;
        run.expect_line(
            "temporary-file 0",
            |line| line == "temporary-file 0",
            DIALOG_STEP,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        // Every search through PATH tries each directory in turn, and the
        // images of the failed attempts go back to the pool of the process
        // service: 40 searches with three misses each end as the first did.
        run.send("saved=$PATH; PATH=/miss1:/miss2:/miss3:$saved; i=0; while [ $i -lt 40 ]; do uname > /dev/null || break; i=$((i+1)); done; PATH=$saved; echo path-misses $i")?;
        run.expect_line(
            "path-misses 40",
            |line| line == "path-misses 40",
            DIALOG_STEP,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        window_and_top(&mut run)?;
        // Ctrl-D on an empty line ends the shell.
        run.type_raw(b"\x04")?;
        run.expect(
            "init: busybox-probe ended: exit code 0, not restarted",
            DIALOG_STEP,
        )
    })();
    let output = run.stop();
    symbolize::backtrace(&output.lines, &kernel.elf);
    talked?;
    if output.lines.iter().any(|line| {
        line.contains("process fault:")
            || line.contains("KERNEL PANIC")
            || line.contains("out of memory")
            || line.contains("I/O error")
    }) {
        return Err("ash dialog faulted".into());
    }
    if !["etc", "tmp"]
        .iter()
        .all(|entry| output.lines.iter().any(|line| line == entry))
    {
        return Err("ash root listing is incomplete".into());
    }
    if !["etc", "tmp"].iter().all(|entry| {
        output
            .lines
            .iter()
            .any(|line| line.starts_with('d') && line.ends_with(entry))
    }) {
        return Err("ash long listing is incomplete".into());
    }
    let elf = private_elf(&image, "busybox-probe");
    // Information only: a program's size has no bound, the kernel's has.
    let text = text_size(&elf)?;
    println!("BusyBox ash interactive guest dialog passed; .text {text} bytes");
    Ok(())
}
