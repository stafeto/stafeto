// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask boot-timeline`: the image of the shell on EC2 as QEMU can run it (init's table
//! `table-aws-qemu`, as `net-try`) is started through the EFI loader under edk2 with its ESP on
//! one NVMe controller and a data volume on a second. The host takes the time each line of the
//! console arrives, the first SSH banner and the first finished command; the rows are made by
//! `boot_timeline`. The image is the one a probe of `net-try` builds: its `ec2-key` writes the
//! key of the run and asks no metadata service.

use crate::boot_timeline::{Seen, build};
use crate::net_ssh::{Client, run_for};
use crate::qemu::{self, Forward, Proto};
use crate::{Artifacts, data_image, efi};
use std::cell::RefCell;
use std::io::Read as _;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// How long the whole start may take under emulation.
const WITHIN: Duration = Duration::from_secs(600);
/// The last step of the boot script: the run ends once it and the first command are done.
const LAST_STEP: &str = "rc: stamp fast ";
/// The line of the loop that starts the SSH server: nothing is asked of port 22 before it.
const SERVER_STARTS: &str = "rc: stamp dropbear-start ";

pub(crate) fn command(args: &[String]) -> Result<(), String> {
    match args {
        [] => run(false).map(|_| ()),
        [word] if word == "break" => broken(),
        [word, file] if word == "parse" => parse(Path::new(file)),
        _ => Err("usage: cargo xtask boot-timeline [break | parse CONSOLE_LOG]".into()),
    }
}

/// The table of a console taken from elsewhere, such as the console output of an EC2 instance:
/// the stamps alone, with no rows of SSH.
fn parse(file: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let timeline = build(&lines, None)?;
    print!("{}", timeline.table());
    let out = file.with_extension("pftrace");
    std::fs::write(&out, timeline.perfetto()).map_err(|e| format!("{}: {e}", out.display()))?;
    println!("boot-timeline: Perfetto file {}", out.display());
    Ok(())
}

/// The deliberate break `break-no-stamp` of the loader: the check must name the phase.
fn broken() -> Result<(), String> {
    match run(true) {
        Err(e) if e.contains("phases are missing") && e.contains("\"files\"") => {
            println!("boot-timeline break: ok, the run failed with: {e}");
            Ok(())
        }
        Err(e) => Err(format!("boot-timeline break: another failure: {e}")),
        Ok(()) => Err("boot-timeline break: the run passed without the loader's stamp".into()),
    }
}

/// Asks `address` for an SSH banner until one comes: a new connection every `every`, at most
/// `at_once` in flight, so that a connection that hangs does not hold up the next. The time is
/// that of the first bytes `SSH-`. QEMU's forward takes a connection at once and closes it when
/// the guest refuses, and EC2 drops it until the instance is up: both end in the next attempt.
pub(crate) fn banner(
    address: SocketAddr,
    at_once: usize,
    every: Duration,
    deadline: Instant,
    stop: &AtomicBool,
) -> Option<Instant> {
    let (said, first) = mpsc::channel();
    std::thread::scope(|scope| {
        let waiting = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        while !stop.load(Ordering::Relaxed) && Instant::now() < deadline {
            if let Ok(at) = first.try_recv() {
                return Some(at);
            }
            if waiting.load(Ordering::Relaxed) < at_once {
                let (said, waiting) = (said.clone(), waiting.clone());
                waiting.fetch_add(1, Ordering::Relaxed);
                scope.spawn(move || {
                    let answered = TcpStream::connect_timeout(&address, Duration::from_secs(1))
                        .ok()
                        .and_then(|mut s| {
                            s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
                            let mut head = [0u8; 4];
                            s.read_exact(&mut head).ok()?;
                            (&head == b"SSH-").then(Instant::now)
                        });
                    if let Some(at) = answered {
                        let _ = said.send(at);
                    }
                    waiting.fetch_sub(1, Ordering::Relaxed);
                });
            }
            std::thread::sleep(every);
        }
        None
    })
}

/// The first command over SSH that ends well, and when.
fn first_command(client: &Client, key: &Path, stop: &AtomicBool) -> Result<Instant, String> {
    let mut last = String::new();
    while !stop.load(Ordering::Relaxed) {
        let mut ssh = client.command("user", Some(key), true);
        ssh.arg("echo stafeto-up");
        match run_for(ssh, b"", Duration::from_secs(60)) {
            Ok(said) if said.code == Some(0) && said.text().contains("stafeto-up") => {
                return Ok(Instant::now());
            }
            Ok(said) => last = format!("status {:?}: {}", said.code, said.stderr),
            Err(e) => last = e,
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(format!("no command ran over SSH: {last}"))
}

/// The guest's parts: the kernel, the boot image and the loader's disk.
fn build_guest(broken: bool, dir: &Path) -> Result<(Artifacts, PathBuf), String> {
    let kernel = crate::probe_kernel(&crate::aws_qemu_program_list(true, false))?;
    let image = crate::net_try::build_image(true)?;
    let loader = efi::build_loader(if broken { &["break-no-stamp"] } else { &[] })?;
    let artifacts = Artifacts {
        boot_image: image,
        ..kernel
    };
    let esp = dir.join("esp.raw");
    efi::make_disk(&loader, &artifacts, &esp)?;
    Ok((artifacts, esp))
}

fn run(broken: bool) -> Result<(), String> {
    println!("boot-timeline: host client {}", crate::net_ssh::host_ssh()?);
    let dir = crate::row_lock::own(if broken {
        "boot-timeline-break"
    } else {
        "boot-timeline"
    })?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // The key goes first: the script of the image that writes it is made once.
    let key = crate::net_ssh::run_key()?;
    crate::relibc()?;
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::net_build()?;
    crate::probe_ca::ensure(false)?;
    crate::keys::dev_keys(&crate::root())?;
    let (_, esp) = build_guest(broken, &dir)?;
    let volume = dir.join("data.raw");
    data_image::make(&volume, data_image::DEFAULT_SIZE)?;

    let firmware = efi::firmware()?;
    let port = crate::net_try::free_ports(1)?[0];
    let mut cmd = efi::command(&efi::EFI_2G, &firmware, &esp, true, "boot-timeline")?;
    crate::net_try::data_drive(&mut cmd, crate::net_try::DATA_SERIAL, &volume);
    cmd.args(qemu::net(&[Forward {
        proto: Proto::Tcp,
        host: port,
        guest: 22,
    }]));

    let seen: Rc<RefCell<Vec<(Instant, String)>>> = Rc::default();
    let echo = {
        let seen = seen.clone();
        Box::new(move |line: &str| {
            println!("{line}");
            seen.borrow_mut().push((Instant::now(), line.to_owned()));
        })
    };
    let start = Instant::now();
    let mut guest = qemu::Run::start_with(cmd, qemu::Input::Null, echo)?;
    let client = Client {
        port,
        dir: dir.to_path_buf(),
    };
    let stop = AtomicBool::new(false);
    let said = |text: &str| seen.borrow().iter().any(|(_, l)| l.contains(text));
    // Takes in the console until `done` or the deadline: the line's time is taken as it comes.
    let mut drain = |done: &dyn Fn() -> bool| {
        while !done() && start.elapsed() < WITHIN {
            if guest
                .expect_line("more output", |_| false, Duration::from_millis(20))
                .is_err_and(|e| e.starts_with("the output ended"))
            {
                break;
            }
        }
        done()
    };
    let server = drain(&|| said(SERVER_STARTS));
    let timed = std::thread::scope(|scope| {
        let ssh = server.then(|| {
            scope.spawn(|| {
                // Few at once: the server makes a process for each connection.
                let address = SocketAddr::from(([127, 0, 0, 1], port));
                let at = banner(
                    address,
                    4,
                    Duration::from_millis(100),
                    start + WITHIN,
                    &stop,
                )
                .ok_or("no SSH banner".to_owned())?;
                let done = first_command(&client, &key, &stop)?;
                Ok::<_, String>((at, done))
            })
        });
        drain(&|| {
            ssh.as_ref()
                .is_none_or(std::thread::ScopedJoinHandle::is_finished)
                && said(LAST_STEP)
        });
        stop.store(true, Ordering::Relaxed);
        ssh.map(|t| t.join().map_err(|_| "the SSH thread panicked".to_owned())?)
    });
    let outcome = guest.stop();

    let arrived: Vec<(Instant, String)> = seen.borrow().clone();
    let lines: Vec<String> = arrived.iter().map(|(_, l)| l.clone()).collect();
    let at = |t: Instant| t.duration_since(start).as_secs_f64();
    std::fs::write(dir.join("console.log"), lines.join("\n"))
        .map_err(|e| format!("console.log: {e}"))?;
    if let Some(p) = outcome.lines.iter().find(|l| l.contains("KERNEL PANIC")) {
        return Err(format!("boot-timeline: {p}"));
    }
    // The stamps are checked before the SSH: a phase that is missing is what the run is for.
    build(&lines, None)?;
    let (banner, command) = timed.ok_or("the SSH server was never started")??;
    let observed = Seen {
        lines: arrived.iter().map(|(t, _)| at(*t)).collect(),
        banner: at(banner),
        command: at(command),
    };
    let mut recorded = String::new();
    for ((t, line), _) in arrived.iter().zip(&observed.lines) {
        recorded += &format!("{:.6}\t{line}\n", at(*t));
    }
    recorded += &format!(
        "banner\t{:.6}\ncommand\t{:.6}\n",
        observed.banner, observed.command
    );
    std::fs::write(dir.join("recorded.txt"), recorded).map_err(|e| format!("recorded.txt: {e}"))?;
    let timeline = build(&lines, Some(&observed))?;
    let table = timeline.table();
    std::fs::write(dir.join("timeline.txt"), &table).map_err(|e| format!("timeline.txt: {e}"))?;
    std::fs::write(dir.join("boot.pftrace"), timeline.perfetto())
        .map_err(|e| format!("boot.pftrace: {e}"))?;
    print!("{table}");
    println!(
        "boot-timeline: from the start of QEMU to the banner {:.2} s, to the first command {:.2} s (host clock, emulation)",
        observed.banner, observed.command
    );
    println!("boot-timeline: files in {}", dir.display());
    Ok(())
}
