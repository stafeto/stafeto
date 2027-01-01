// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The proof of the release's image of the Raspberry Pi 5 on QEMU (`cargo xtask pi5-ssh`,
//! stafeto-design tasks/2026-12-22-pi5-ethernet-design.md, 14): the image with init's table of
//! the release for QEMU's virt machine, where the network service drives the Virtio device, and
//! the public key in the command line (`-append`), as the firmware of the board puts
//! `stafeto-cmdline.txt` into the tree.
//!
//! With a lease that names no name server (a user network with `restrict=on`) the server starts at
//! once: the boot script takes a `resolv.conf` with text as the sign of the lease (stafeto#1264).
//!
//! With a key: init takes it, `boot-key` writes it, the client `ssh` of the host logs in as
//! `user` and reaches root with `doas`; the shell ends three times and comes back, the boot script
//! has run once and one SSH server runs. With no key and with a damaged one: init says so, the
//! server does not start, the login fails and the shell of the console lives. No line of the
//! console holds the key or the command line. A launcher that runs the boot script in each of its
//! instances (`break-rc-every-start`) must be caught by the same look at the console.

use std::path::Path;
use std::time::{Duration, Instant};

use crate::net_ssh::{Client, host_ssh, make_key, run_for};
use crate::net_tls::capture;
use crate::qemu::{self, Forward, Proto};
use crate::{BOOT_PROFILE, BOOT_TIMEOUT, DIALOG_STEP, ImageProgram, build_boot_image, pi5};

/// QEMU's machine with the memory the Raspberry Pi 5 with 1 GiB has for a system (1008 MiB,
/// what its firmware leaves), so that a table that asks for more quota than the board gives
/// fails here.
const BOARD_MEMORY: qemu::Machine = qemu::Machine {
    name: "1008M",
    memory: "1008M",
    ..qemu::VIRT_2G
};

const HOST_KEY: &str = "/etc/dropbear/dropbear_ed25519_host_key";
const LOGIN_WITHIN: Duration = Duration::from_secs(120);
/// The time a second run of the boot script has to show itself after a shell came back.
const SECOND_RUN_WITHIN: Duration = Duration::from_secs(20);

/// The time the server has to start after its script's line and a lease with no name server: the
/// script waits for the lease, and a script that misses it starts the server a minute late.
const NO_SERVER_WITHIN: Duration = Duration::from_secs(40);

/// The line `boot-key` prints for the key it wrote.
const WRITTEN: &str = "boot-key: the key of the command line opens the account user";

const BREAK_IMAGE: &str = pi5::SHELL_NET_BREAK_IMAGE;

/// The programs of the image with the launcher that runs the boot script in each instance.
fn break_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = pi5::shell_net_qemu_programs().to_vec();
        for p in &mut programs {
            if p.1 == "ash-launcher" {
                p.3 = &["interactive", "break-rc-every-start"];
            }
        }
        programs
    })
}

/// A boot of `programs` with `cmdline`, whose SSH port is `client`'s, on the network `net` makes.
fn boot(
    image_name: &'static str,
    programs: &'static [ImageProgram],
    cmdline: &str,
    client: &Client,
    net: fn(&[Forward]) -> Vec<String>,
) -> Result<qemu::Run, String> {
    let kernel = crate::probe_kernel(programs)?;
    let image = build_boot_image(image_name, programs, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&BOARD_MEMORY, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(net(&[Forward {
        proto: Proto::Tcp,
        host: client.port,
        guest: 22,
    }]));
    cmd.args(["-append", cmdline]);
    qemu::Run::start(cmd, qemu::Input::Pipe)
}

/// Waits for a line that holds `text`, after the lines the run has moved past.
fn holds(run: &mut qemu::Run, text: &str, within: Duration) -> Result<(), String> {
    run.expect_line(text, |l| l.contains(text), within)
        .map(drop)
}

/// The number of lines of the console that hold `text`.
fn count(lines: &[String], text: &str) -> usize {
    lines.iter().filter(|l| l.contains(text)).count()
}

/// No line of the console holds the key or a word of the command line that carries it.
fn no_secrets(lines: &[String], key: &str) -> Result<(), String> {
    let blob = key.split_whitespace().nth(1).ok_or("the key has no body")?;
    for word in [blob, "stafeto.ssh_key", "stafeto.panic"] {
        if let Some(line) = lines.iter().find(|l| l.contains(word)) {
            return Err(format!("pi5-ssh: the console shows {word:?}: {line}"));
        }
    }
    Ok(())
}

fn login(client: &Client, key: &Path, command: &str) -> Result<crate::net_ssh::Ended, String> {
    let mut ssh = client.command("user", Some(key), true);
    ssh.arg(command);
    run_for(ssh, b"", LOGIN_WITHIN)
}

/// `login`, asked again while the connection is refused: the server starts to listen a moment
/// after its line, when its loop has seen the lease.
fn first_login(
    client: &Client,
    key: &Path,
    command: &str,
) -> Result<crate::net_ssh::Ended, String> {
    let began = Instant::now();
    loop {
        let said = login(client, key, command)?;
        if said.code != Some(255) || began.elapsed() > LOGIN_WITHIN {
            return Ok(said);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Ends the shell of the console; the launcher comes back with a new one.
fn end_shell(run: &mut qemu::Run) -> Result<(), String> {
    run.send("exit")?;
    run.expect("ash-launch: ash on tty", DIALOG_STEP)?;
    run.expect("# ", DIALOG_STEP)
}

/// The case with a key: see the head of the file.
fn with_key(client: &Client, key: &Path, line: &str) -> Result<(), String> {
    let cmdline = format!("stafeto.panic=reset stafeto.ssh_key={line} a comment");
    let mut run = boot(
        pi5::SHELL_NET_QEMU_IMAGE,
        pi5::shell_net_qemu_programs(),
        &cmdline,
        client,
        qemu::net,
    )?;
    let driven = (|| {
        run.expect_seen("SSH key accepted", BOOT_TIMEOUT)?;
        run.expect_seen(WRITTEN, BOOT_TIMEOUT)?;
        holds(&mut run, "net: lease ", BOOT_TIMEOUT)?;
        holds(&mut run, "ssh: host key SHA256:", LOGIN_WITHIN)?;
        holds(&mut run, "dropbear: dropbear ", LOGIN_WITHIN)?;
        let said = first_login(client, key, "echo ssh-ok-$((6*7)); id -un; doas id")?;
        let text = said.text();
        if said.code != Some(0)
            || !text.contains("ssh-ok-42")
            || !text.contains("user\n")
            || !text.contains("uid=0(root)")
        {
            return Err(format!(
                "pi5-ssh: the login with the key gave {:?}: {text:?} {:?}",
                said.code, said.stderr
            ));
        }
        for _ in 0..3 {
            end_shell(&mut run)?;
        }
        run.send("S=ok")?;
        run.expect("# ", DIALOG_STEP)?;
        // A second run of the boot script would show itself within this time.
        capture(
            &mut run,
            &format!("sleep {}", SECOND_RUN_WITHIN.as_secs()),
            "quiet",
            SECOND_RUN_WITHIN * 3,
        )?;
        let servers = capture(&mut run, "ps | grep -c '[d]ropbear$'", "ps", DIALOG_STEP)?;
        if !servers.iter().any(|l| l.trim() == "1") {
            return Err(format!(
                "pi5-ssh: the servers that run are {servers:?}, not 1"
            ));
        }
        let said = login(client, key, "echo again-$((6*7))")?;
        if said.code != Some(0) || !said.text().contains("again-42") {
            return Err(format!(
                "pi5-ssh: the login after three shells gave {:?}: {:?}",
                said.code, said.stderr
            ));
        }
        Ok(())
    })();
    let outcome = run.stop();
    driven?;
    for (text, times) in [
        (WRITTEN, 1),
        ("ssh: host key SHA256:", 1),
        ("dropbear: dropbear ", 1),
    ] {
        let found = count(&outcome.lines, text);
        if found != times {
            return Err(format!("pi5-ssh: {text:?} appears {found} times"));
        }
    }
    no_secrets(&outcome.lines, line)?;
    println!("pi5-ssh: the key opens the account user, three shells leave one SSH server");
    Ok(())
}

/// A case with no key to use: init says `said`, no server starts, a login fails and the shell of
/// the console lives.
fn without_key(
    client: &Client,
    key: &Path,
    line: &str,
    cmdline: &str,
    said: &str,
) -> Result<(), String> {
    let mut run = boot(
        pi5::SHELL_NET_QEMU_IMAGE,
        pi5::shell_net_qemu_programs(),
        cmdline,
        client,
        qemu::net,
    )?;
    let driven = (|| {
        run.expect_seen(said, BOOT_TIMEOUT)?;
        run.expect_seen(
            "dropbear: no authorized_keys of user, SSH stays off",
            BOOT_TIMEOUT,
        )?;
        holds(&mut run, "net: lease ", BOOT_TIMEOUT)?;
        let tried = login(client, key, "echo in")?;
        if tried.code == Some(0) || tried.text().contains("in") {
            return Err(format!("pi5-ssh: a login went through: {:?}", tried.text()));
        }
        run.send("S=ok")?;
        run.expect("# ", DIALOG_STEP)?;
        let shell = capture(&mut run, "echo alive-$((6*7))", "alive", DIALOG_STEP)?;
        if !shell.iter().any(|l| l.contains("alive-42")) {
            return Err(format!("pi5-ssh: the shell of the console said {shell:?}"));
        }
        Ok(())
    })();
    let outcome = run.stop();
    driven?;
    if count(&outcome.lines, "dropbear: dropbear ") != 0 {
        return Err("pi5-ssh: a server started with no key".into());
    }
    no_secrets(&outcome.lines, line)?;
    println!("pi5-ssh: {said}: port 22 stays closed, the console has its shell");
    Ok(())
}

/// A lease that names no name server: the server starts at once and the key logs in.
fn without_name_server(client: &Client, key: &Path, line: &str) -> Result<(), String> {
    let cmdline = format!("stafeto.panic=reset stafeto.ssh_key={line}");
    let mut run = boot(
        pi5::SHELL_NET_QEMU_IMAGE,
        pi5::shell_net_qemu_programs(),
        &cmdline,
        client,
        qemu::net_restricted,
    )?;
    let driven = (|| {
        run.expect_seen("net: resolv.conf no server", BOOT_TIMEOUT)?;
        let server = format!("dropbear: dropbear -F -s -j -k -w -K 60 -r {HOST_KEY}");
        run.expect_seen(&server, LOGIN_WITHIN)?;
        let began = Instant::now();
        run.expect_seen("Not backgrounding", LOGIN_WITHIN)?;
        let started = began.elapsed();
        if started > NO_SERVER_WITHIN {
            return Err(format!(
                "pi5-ssh: with no name server the server started after {:.1} s",
                started.as_secs_f64()
            ));
        }
        let said = first_login(client, key, "echo ssh-ok-$((6*7))")?;
        if said.code != Some(0) || !said.text().contains("ssh-ok-42") {
            return Err(format!(
                "pi5-ssh: the login with no name server gave {:?}: {:?}",
                said.code, said.stderr
            ));
        }
        Ok(started)
    })();
    let outcome = run.stop();
    let started = driven?;
    no_secrets(&outcome.lines, line)?;
    println!(
        "pi5-ssh: a lease with no name server: the server starts in {:.1} s",
        started.as_secs_f64()
    );
    Ok(())
}

/// The planted fault: a second run of the boot script after the shell comes back.
fn caught(client: &Client, line: &str) -> Result<(), String> {
    let cmdline = format!("stafeto.panic=reset stafeto.ssh_key={line}");
    let mut run = boot(BREAK_IMAGE, break_programs(), &cmdline, client, qemu::net)?;
    let driven = (|| {
        holds(&mut run, "dropbear: dropbear ", LOGIN_WITHIN)?;
        end_shell(&mut run)?;
        let began = Instant::now();
        while count(run.lines(), WRITTEN) < 2 {
            if began.elapsed() > SECOND_RUN_WITHIN {
                return Err("pi5-ssh: the script that runs in each instance went unseen".to_owned());
            }
            std::thread::sleep(Duration::from_millis(200));
            run.send("")?;
            run.expect("# ", DIALOG_STEP)?;
        }
        Ok(())
    })();
    drop(run.stop());
    driven?;
    println!("pi5-ssh: a boot script run in each instance of the launcher is caught");
    Ok(())
}

/// The programs, kernels and images of the check, built with no guest run.
fn build() -> Result<(), String> {
    for (image, programs) in [
        (pi5::SHELL_NET_QEMU_IMAGE, pi5::shell_net_qemu_programs()),
        (BREAK_IMAGE, break_programs()),
    ] {
        crate::probe_kernel(programs)?;
        build_boot_image(image, programs, BOOT_PROFILE)?;
    }
    Ok(())
}

/// `cargo xtask pi5-ssh [build]`.
pub fn run(args: &[String]) -> Result<(), String> {
    match args {
        [] => prove(),
        [word] if word == "build" => {
            programs()?;
            build()
        }
        _ => Err(format!("usage: cargo xtask pi5-ssh [build], got {args:?}")),
    }
}

/// The host's programs that the images hold.
fn programs() -> Result<(), String> {
    crate::relibc()?;
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::bash_build()?;
    crate::net_build()
}

fn prove() -> Result<(), String> {
    println!("pi5-ssh: host client {}", host_ssh()?);
    programs()?;
    let dir = crate::target_dir().join("pi5-ssh");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let (key, line) = make_key(&dir, "good")?;
    let mut words = line.split_whitespace();
    let line = format!(
        "{} {}",
        words.next().ok_or("no kind")?,
        words.next().ok_or("no body")?
    );
    let client = Client {
        port: crate::net_curl::free_tcp_port()?,
        dir: dir.clone(),
    };
    with_key(&client, &key, &line)?;
    without_name_server(&client, &key, &line)?;
    without_key(
        &client,
        &key,
        &line,
        "stafeto.panic=reset",
        "no SSH key in the command line",
    )?;
    let damaged = line.replacen("AAAA", "AAA-", 1);
    without_key(
        &client,
        &key,
        &line,
        &format!("stafeto.panic=reset stafeto.ssh_key={damaged}"),
        "the SSH key in the command line is not valid",
    )?;
    caught(&client, &line)
}
