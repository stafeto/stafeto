// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask aws boot-time` (#1002, docs/boot-timeline.md): the time from the answer of
//! `run-instances` to the first SSH banner and to the first finished command, for the stafeto
//! image and for Amazon Linux 2023. Both get the same instance type, subnet, security group and
//! key pair and are asked the same way, one instance at a time, in alternating order.

use super::*;
use crate::boot_timeline_run::banner;
use crate::net_ssh::run_for;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// How long one instance may take to answer before the run gives up.
const WITHIN: Duration = Duration::from_secs(600);
/// How often a new connection to port 22 starts, and how many may wait at once.
const EVERY: Duration = Duration::from_millis(200);
const AT_ONCE: usize = 8;
/// The pause between two tries of the command.
const AGAIN: Duration = Duration::from_millis(500);
/// How long a stafeto instance stays after its measurement for its console to reach the API.
const CONSOLE_WAIT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum System {
    Stafeto,
    Linux,
}

impl System {
    fn name(self) -> &'static str {
        match self {
            System::Stafeto => "stafeto",
            System::Linux => "linux",
        }
    }

    /// The account the key pair of the instance opens.
    fn user(self) -> &'static str {
        match self {
            System::Stafeto => "user",
            System::Linux => "ec2-user",
        }
    }
}

/// What one instance took, in seconds from the answer of `run-instances`.
#[derive(Debug, Clone)]
struct Sample {
    system: System,
    /// When the first connection to port 22 started: a banner this close to it is an upper bound.
    probe: f64,
    banner: f64,
    command: f64,
    attempts: u32,
}

/// The order of the launches: in each pair the system that went second goes first next, so that
/// a drift of the region falls on both.
fn order(runs: usize) -> Vec<System> {
    (0..runs)
        .flat_map(|i| {
            if i % 2 == 0 {
                [System::Stafeto, System::Linux]
            } else {
                [System::Linux, System::Stafeto]
            }
        })
        .collect()
}

/// The median, the smallest and the largest of `values`, which is not empty. The median of an
/// even count is the mean of the two in the middle.
fn spread(values: &[f64]) -> (f64, f64, f64) {
    let mut v = values.to_vec();
    v.sort_by(f64::total_cmp);
    let n = v.len();
    let median = if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    };
    (median, v[0], v[n - 1])
}

fn report(samples: &[Sample]) -> String {
    let mut out = String::from(
        "# Boot to SSH, seconds from the answer of run-instances\n\n\
         | system | runs | banner median (min to max) | first command median (min to max) |\n\
         |---|---|---|---|\n",
    );
    for system in [System::Stafeto, System::Linux] {
        let of: Vec<&Sample> = samples.iter().filter(|s| s.system == system).collect();
        if of.is_empty() {
            continue;
        }
        let banner = spread(&of.iter().map(|s| s.banner).collect::<Vec<_>>());
        let command = spread(&of.iter().map(|s| s.command).collect::<Vec<_>>());
        let _ = writeln!(
            out,
            "| {} | {} | {:.2} ({:.2} to {:.2}) | {:.2} ({:.2} to {:.2}) |",
            system.name(),
            of.len(),
            banner.0,
            banner.1,
            banner.2,
            command.0,
            command.1,
            command.2
        );
    }
    out.push_str("\n| run | system | first connect | banner | command | command tries |\n|---|---|---|---|---|---|\n");
    for (i, s) in samples.iter().enumerate() {
        let _ = writeln!(
            out,
            "| {} | {} | {:.2} | {:.2} | {:.2} | {} |",
            i + 1,
            s.system.name(),
            s.probe,
            s.banner,
            s.command,
            s.attempts
        );
    }
    out
}

/// The public address of instance `id`, asked every half second.
fn address(id: &str, deadline: Instant, stop: &AtomicBool) -> Result<Ipv4Addr, String> {
    let mut last = String::from("no answer");
    while Instant::now() < deadline && !stop.load(Ordering::Relaxed) {
        match aws(&[
            "ec2",
            "describe-instances",
            "--instance-ids",
            id,
            "--query",
            "Reservations[0].Instances[0].PublicIpAddress",
        ]) {
            Ok(a) => match a.parse() {
                Ok(a) => return Ok(a),
                Err(_) => last = "no public address yet".into(),
            },
            // The instance may not be known to this call for a moment after it was made.
            Err(e) => last = e,
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(format!("the instance has no public address: {last}"))
}

/// Measures instance `id`, whose `run-instances` answered at `from`.
fn measure(
    id: &str,
    from: Instant,
    system: System,
    key: &Path,
    stop: &AtomicBool,
) -> Result<Sample, String> {
    let deadline = from + WITHIN;
    let at = |t: Instant| t.duration_since(from).as_secs_f64();
    let ip = address(id, deadline, stop)?;
    let probe = Instant::now();
    let answered = banner(SocketAddr::from((ip, 22)), AT_ONCE, EVERY, deadline, stop)
        .ok_or_else(|| format!("{}: no SSH banner", system.name()))?;
    let mut attempts = 0;
    let mut last = String::new();
    while Instant::now() < deadline && !stop.load(Ordering::Relaxed) {
        attempts += 1;
        let mut ssh = Command::new("ssh");
        ssh.args(["-F", "/dev/null", "-i"])
            .arg(key)
            .args(["-o", "StrictHostKeyChecking=no"])
            .args(["-o", "UserKnownHostsFile=/dev/null"])
            .args(["-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none"])
            .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5"])
            .arg(format!("{}@{ip}", system.user()))
            .arg("echo boot-time-up");
        match run_for(ssh, b"", Duration::from_secs(30)) {
            Ok(said) if said.code == Some(0) && said.text().contains("boot-time-up") => {
                return Ok(Sample {
                    system,
                    probe: at(probe),
                    banner: at(answered),
                    command: at(Instant::now()),
                    attempts,
                });
            }
            Ok(said) => last = format!("status {:?}: {}", said.code, said.stderr.trim()),
            Err(e) => last = e,
        }
        std::thread::sleep(AGAIN);
    }
    Err(format!(
        "{}: no command ran over SSH in {attempts} tries: {}",
        system.name(),
        redact(&last)
    ))
}

struct Plan {
    ty: String,
    stafeto: String,
    linux: String,
    group: String,
    key_name: String,
    out: PathBuf,
}

/// One instance from launch to termination.
fn one(s: &Session, plan: &Plan, system: System, run: usize) -> Result<(Sample, f64), String> {
    let key = s.dir.join("try-key");
    let stop = Arc::new(AtomicBool::new(false));
    let mut probe = None;
    let expires = utc_stamp(now_epoch() + 3600);
    let ami = match system {
        System::Stafeto => &plan.stafeto,
        System::Linux => &plan.linux,
    };
    let made = launch_watched(
        s,
        &Launch {
            ami,
            ty: &plan.ty,
            user_data: None,
            extra_snapshot: None,
            group: Some(&plan.group),
            public_ip: true,
            private_ip: None,
            key_name: Some(&plan.key_name),
            expires: Some(&expires),
            placement: None,
            iam_profile: None,
        },
        None,
        &mut |id, from| {
            let (id, key, stop) = (id.to_owned(), key.clone(), stop.clone());
            probe = Some(std::thread::spawn(move || {
                measure(&id, from, system, &key, &stop)
            }));
        },
    );
    let (id, started) = match made {
        Ok(made) => made,
        Err(e) => {
            // `launch` has removed what it made; the probe of it has nothing to find.
            stop.store(true, Ordering::Relaxed);
            if let Some(probe) = probe {
                let _ = probe.join();
            }
            return Err(e);
        }
    };
    let result = probe
        .ok_or_else(|| "run-instances gave no answer to measure from".to_string())
        .and_then(|p| p.join().map_err(|_| "the probe panicked".to_string())?);
    // The console has the stamps of the start (`cargo xtask boot-timeline parse FILE`).
    if system == System::Stafeto {
        std::thread::sleep(CONSOLE_WAIT);
        match console(&id) {
            Ok(text) => {
                let file = plan.out.join(format!("console-{run}.log"));
                if let Err(e) = std::fs::write(&file, redact(&text)) {
                    eprintln!("boot-time: {}: {e}", file.display());
                }
            }
            Err(e) => eprintln!("boot-time: console: {e}"),
        }
    }
    let lived = started.elapsed().as_secs_f64();
    release(s, Kind::Instance, &id, result).map(|sample| (sample, lived))
}

pub(super) fn run(args: &[String]) -> Result<(), String> {
    let stafeto = flag(args, "--stafeto-ami").ok_or("boot-time needs --stafeto-ami")?;
    let ty = flag(args, "--type").unwrap_or_else(|| "c6g.medium".into());
    let runs: usize = match flag(args, "--runs") {
        None => 5,
        Some(n) => n
            .parse()
            .ok()
            .filter(|n| (1..=10).contains(n))
            .ok_or("--runs takes a whole number from 1 to 10")?,
    };
    crate::net_ssh::host_ssh()?;
    let linux = match flag(args, "--linux-ami") {
        Some(ami) => ami,
        None => neighbour_ami()?,
    };
    let s = Session::open(flag(args, "--session"))?;
    let result = (|| {
        let live = live_instances()?;
        if live > 0 {
            return Err(format!(
                "{live} instances of the project are alive: a measurement runs with none"
            ));
        }
        let cidr = operator_address()?;
        let key_name = try_key(&s)?;
        let group = try_group(&s, &cidr)?;
        assert_try(&group, &cidr)?;
        let out = s.dir.join("boot-time");
        std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
        let plan = Plan {
            ty: ty.clone(),
            stafeto,
            linux,
            group,
            key_name,
            out,
        };
        println!(
            "boot-time: {} instances of {} in {}, one at a time, session {}",
            runs * 2,
            plan.ty,
            zone(),
            s.id
        );
        let mut samples = Vec::new();
        let mut lived = 0.0;
        let mut failed = Ok(());
        for (i, system) in order(runs).into_iter().enumerate() {
            match one(&s, &plan, system, i + 1) {
                Ok((sample, secs)) => {
                    println!(
                        "boot-time: run {} {}: banner {:.2} s, command {:.2} s",
                        i + 1,
                        system.name(),
                        sample.banner,
                        sample.command
                    );
                    lived += secs;
                    samples.push(sample);
                    // Written after every run: a later failure loses nothing.
                    std::fs::write(plan.out.join("report.md"), report(&samples))
                        .map_err(|e| format!("report.md: {e}"))?;
                }
                Err(e) => {
                    failed = Err(format!("run {} {}: {e}", i + 1, system.name()));
                    break;
                }
            }
        }
        print!("{}", report(&samples));
        println!(
            "boot-time: {:.0} instance-seconds; files in {}",
            lived,
            plan.out.display()
        );
        failed
    })();
    let cleaned = clean(&s, true);
    result.and(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_pair_starts_with_the_system_that_went_second() {
        use System::{Linux, Stafeto};
        assert_eq!(order(2), [Stafeto, Linux, Linux, Stafeto]);
        assert_eq!(order(5).iter().filter(|s| **s == Linux).count(), 5);
    }

    #[test]
    fn the_spread_is_median_smallest_and_largest() {
        assert_eq!(spread(&[3.0, 1.0, 2.0]), (2.0, 1.0, 3.0));
        assert_eq!(spread(&[4.0, 1.0, 2.0, 3.0]), (2.5, 1.0, 4.0));
    }

    #[test]
    fn the_report_keeps_each_run() {
        let sample = |system, banner| Sample {
            system,
            probe: 1.5,
            banner,
            command: banner + 1.0,
            attempts: 2,
        };
        let text = report(&[
            sample(System::Stafeto, 10.0),
            sample(System::Linux, 20.0),
            sample(System::Stafeto, 12.0),
        ]);
        assert!(
            text.contains("| stafeto | 2 | 11.00 (10.00 to 12.00) | 12.00 (11.00 to 13.00) |"),
            "{text}"
        );
        assert!(
            text.contains("| 3 | stafeto | 1.50 | 12.00 | 13.00 | 2 |"),
            "{text}"
        );
    }

    #[test]
    fn the_banner_is_found_on_a_port_that_starts_to_answer_late() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("the port").port();
        let server = std::thread::spawn(move || {
            // The first connections are closed with nothing said, as an early server does.
            for n in 0..10 {
                let Ok((mut c, _)) = listener.accept() else {
                    return;
                };
                if n == 3 {
                    let _ = c.write_all(b"SSH-2.0-test\r\n");
                    return;
                }
            }
        });
        let stop = AtomicBool::new(false);
        let at = SocketAddr::from(([127, 0, 0, 1], port));
        let deadline = Instant::now() + Duration::from_secs(20);
        assert!(banner(at, 1, Duration::from_millis(10), deadline, &stop).is_some());
        server.join().expect("the server");
    }
}
