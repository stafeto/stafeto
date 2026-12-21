// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `xtask aws outbound-check --ami AMI [--session S]`: the release check of the connections the
//! image starts towards real services (issue 1018). It boots the image as a try-out (t4g.small,
//! IMDSv2, no instance role), logs in over SSH, runs one script on the guest and judges its
//! output on the host, once after the boot, once after a reboot and once after a stop and a
//! start. The session is cleaned at the end with the image kept.
//!
//! On the guest, for every name of `HOSTS`: curl resolves the name with getaddrinfo and makes
//! an HTTPS request with the full certificate check (`remote_ip` and the status code), and
//! busybox `nslookup` resolves the same name. Then the clock against the `Date` header of an
//! HTTPS answer (the try-out group lets HTTPS and DNS out, so the NTP port is shut), and
//! `doas pkg update`.

use super::*;
use std::net::IpAddr;

/// The real names, two to five labels. Every one answers HTTPS on 443.
const HOSTS: [&str; 24] = [
    "example.com",
    "github.com",
    "crates.io",
    "cloudflare.com",
    "api.github.com",
    "pkg.stafeto.org",
    "releases.stafeto.org",
    "www.wikipedia.org",
    "aws.amazon.com",
    "registry.npmjs.org",
    "static.crates.io",
    "raw.githubusercontent.com",
    "www.google.com",
    "logs.eu-central-1.amazonaws.com",
    "sts.eu-central-1.amazonaws.com",
    "s3.eu-central-1.amazonaws.com",
    "dynamodb.eu-central-1.amazonaws.com",
    "www.bbc.co.uk",
    "s3.dualstack.eu-central-1.amazonaws.com",
    "www.cs.ox.ac.uk",
    "one.one.one.one",
    "www.mozilla.org",
    "docs.rs",
    "index.crates.io",
];

/// The endpoint whose `Date` header serves as the reference clock.
const CLOCK_HOST: &str = "aws.amazon.com";

/// The most the clock of the guest may differ from the reference, in seconds.
const CLOCK_LIMIT: i64 = 2;

/// The script of the guest, read by `sh -s`. One tagged line per fact; the host does the judging.
fn guest_script() -> String {
    let hosts = HOSTS.join(" ");
    format!(
        r#"for h in {hosts}; do
  curl -sS -o /dev/null -w 'OUT %{{remote_ip}} %{{http_code}}\n' --connect-timeout 10 --max-time 25 "https://$h/" 2>&1 | while read l; do echo "C|$h|$l"; done
  nslookup "$h" 2>&1 | while read l; do echo "NS|$h|$l"; done
done
echo "CLOCK1|$(date +%s)"
curl -sSI --connect-timeout 10 --max-time 25 "https://{CLOCK_HOST}/" 2>&1 | while read l; do echo "HDR|$l"; done
echo "CLOCK2|$(date +%s)"
out=$(doas pkg update 2>&1)
echo "PKGRC|$?"
echo "$out" | while read l; do echo "PKG|$l"; done
echo "END|done"
"#
    )
}

/// One judged check.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    phase: String,
    check: String,
    ok: bool,
    detail: String,
}

/// The number of labels of a name.
fn labels(host: &str) -> usize {
    host.split('.').count()
}

/// An address that no real service has: unspecified, loopback, or one of the guest's own.
fn bad_address(a: &IpAddr, own: &[IpAddr]) -> Option<&'static str> {
    if a.is_unspecified() {
        Some("unspecified address")
    } else if a.is_loopback() {
        Some("loopback address")
    } else if own.contains(a) {
        Some("the guest's own address")
    } else {
        None
    }
}

/// The addresses a busybox `nslookup` answer lists: the `Address` lines after the first
/// `Name:` line (the lines before it name the resolver).
fn nslookup_addresses(lines: &[&str]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut named = false;
    for l in lines {
        let l = l.trim();
        if l.starts_with("Name:") {
            named = true;
        } else if named && l.starts_with("Address") {
            // "Address: A", "Address 1: A host" and "Address: A#53" all occur.
            let found = l
                .split_whitespace()
                .skip(1)
                .map(|t| t.trim_end_matches(':').split('#').next().unwrap_or(""))
                .find_map(|t| t.parse::<IpAddr>().ok());
            if let Some(a) = found {
                out.push(a);
            }
        }
    }
    out
}

/// Days since 1970-01-01 of a civil date (the algorithm of H. Hinnant).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// The epoch seconds of an HTTP `Date` header line ("Date: Mon, 21 Dec 2026 10:00:00 GMT").
fn http_date_epoch(line: &str) -> Option<i64> {
    let (name, value) = line.split_once(':')?;
    if !name.trim().eq_ignore_ascii_case("date") {
        return None;
    }
    let t: Vec<&str> = value.split_whitespace().collect();
    // [weekday,] day month year hh:mm:ss GMT
    let t = if t.first()?.ends_with(',') {
        &t[1..]
    } else {
        &t[..]
    };
    let day: i64 = t.first()?.parse().ok()?;
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let name = *t.get(1)?;
    let month = months.iter().position(|m| m.eq_ignore_ascii_case(name))? as i64 + 1;
    let year: i64 = t.get(2)?.parse().ok()?;
    let mut hms = t.get(3)?.split(':').map(|x| x.parse::<i64>().ok());
    let (h, m, s) = (hms.next()??, hms.next()??, hms.next()??);
    Some(days_from_civil(year, month, day) * 86400 + h * 3600 + m * 60 + s)
}

/// The facts of one host in the output of the guest.
#[derive(Default)]
struct HostFacts<'a> {
    curl: Vec<&'a str>,
    ns: Vec<&'a str>,
}

/// Judges the output of the guest script of one phase. `own` are the addresses of the guest.
fn judge(phase: &str, output: &str, own: &[IpAddr]) -> Vec<Row> {
    let mut rows = Vec::new();
    let mut add = |check: String, ok: bool, detail: String| {
        rows.push(Row {
            phase: phase.to_string(),
            check,
            ok,
            detail,
        });
    };
    let mut hosts: BTreeMap<&str, HostFacts> = BTreeMap::new();
    let (mut c1, mut c2) = (None, None);
    let mut dates = Vec::new();
    let (mut pkg_rc, mut pkg_lines) = (None, Vec::new());
    let mut ended = false;
    for l in output.lines() {
        let mut p = l.splitn(3, '|');
        match (p.next(), p.next(), p.next()) {
            (Some("C"), Some(h), Some(t)) => hosts.entry(h).or_default().curl.push(t),
            (Some("NS"), Some(h), Some(t)) => hosts.entry(h).or_default().ns.push(t),
            (Some("CLOCK1"), Some(v), _) => c1 = v.trim().parse::<i64>().ok(),
            (Some("CLOCK2"), Some(v), _) => c2 = v.trim().parse::<i64>().ok(),
            (Some("HDR"), Some(v), rest) => {
                let line = match rest {
                    Some(r) => format!("{v}|{r}"),
                    None => v.to_string(),
                };
                dates.push(line);
            }
            (Some("PKGRC"), Some(v), _) => pkg_rc = v.trim().parse::<i32>().ok(),
            (Some("PKG"), Some(v), _) => pkg_lines.push(v.trim().to_string()),
            (Some("END"), _, _) => ended = true,
            _ => {}
        }
    }
    for h in HOSTS {
        let n = labels(h);
        let f = hosts.remove(h).unwrap_or_default();
        // The OUT line of curl: `OUT <remote_ip> <http_code>`; the remote address is empty when
        // the name did not resolve or nothing was reached.
        let out = f.curl.iter().rev().find_map(|t| {
            let w: Vec<&str> = t.split_whitespace().collect();
            (w.first() == Some(&"OUT") && w.len() >= 2).then_some(w)
        });
        let (gai, code) = match &out {
            Some(w) if w.len() >= 3 => (w[1].parse::<IpAddr>().ok(), w[2]),
            Some(w) => (None, w[1]),
            None => (None, "000"),
        };
        let ns = nslookup_addresses(&f.ns);
        let (ok, detail) = match (&gai, ns.is_empty()) {
            (None, _) => (false, "getaddrinfo (curl) resolved no address".to_string()),
            (Some(a), _) if bad_address(a, own).is_some() => (
                false,
                format!("getaddrinfo gave {}", bad_address(a, own).unwrap_or("")),
            ),
            (Some(_), true) => (false, "nslookup listed no address".to_string()),
            (Some(a), false) => match ns.iter().find_map(|x| bad_address(x, own)) {
                Some(why) => (false, format!("nslookup gave {why}")),
                None => (
                    true,
                    if ns.contains(a) {
                        "getaddrinfo is among the nslookup addresses".to_string()
                    } else {
                        "getaddrinfo and nslookup answered other addresses of the name".to_string()
                    },
                ),
            },
        };
        add(format!("dns {h} ({n} labels)"), ok, detail);
        let status: Option<u16> = code.parse().ok().filter(|c| (100..=599).contains(c));
        let err = f
            .curl
            .iter()
            .find(|t| !t.starts_with("OUT") && !t.is_empty())
            .map(|t| t.to_string())
            .unwrap_or_default();
        match status {
            Some(c) => add(format!("https {h}"), true, format!("HTTP {c}")),
            None => add(
                format!("https {h}"),
                false,
                if err.is_empty() {
                    format!("no HTTP answer (code {code})")
                } else {
                    err
                },
            ),
        }
    }
    // The clock: the guest's `date` before and after the request, against its `Date` header.
    let reference = dates.iter().find_map(|d| http_date_epoch(d));
    match (c1, c2, reference) {
        (Some(a), Some(b), Some(r)) => {
            let off = if r < a {
                a - r
            } else if r > b {
                r - b
            } else {
                0
            };
            add(
                "clock against the Date header".into(),
                off <= CLOCK_LIMIT,
                format!("off by {off} s (limit {CLOCK_LIMIT} s)"),
            );
        }
        _ => add(
            "clock against the Date header".into(),
            false,
            "no guest date or no Date header in the answer".into(),
        ),
    }
    match pkg_rc {
        Some(0) => add(
            "doas pkg update".into(),
            true,
            pkg_lines.last().cloned().unwrap_or_default(),
        ),
        Some(rc) => add(
            "doas pkg update".into(),
            false,
            format!(
                "exit {rc}: {}",
                pkg_lines.last().cloned().unwrap_or_default()
            ),
        ),
        None => add("doas pkg update".into(), false, "did not run".into()),
    }
    if !ended {
        add(
            "the script ran to its end".into(),
            false,
            "no end marker in the output of the guest".into(),
        );
    }
    rows
}

/// The table, one line per check, then the verdict line. Addresses and ids are redacted.
fn table(rows: &[Row]) -> String {
    let mut out = String::new();
    let w = rows.iter().map(|r| r.check.len()).max().unwrap_or(0);
    let pw = rows.iter().map(|r| r.phase.len()).max().unwrap_or(0);
    for r in rows {
        let _ = writeln!(
            out,
            "{}  {:<pw$}  {:<w$}  {}",
            if r.ok { "PASS" } else { "FAIL" },
            r.phase,
            r.check,
            redact(&r.detail)
        );
    }
    let failed = rows.iter().filter(|r| !r.ok).count();
    let _ = writeln!(
        out,
        "{} of {} checks failed: {}",
        failed,
        rows.len(),
        if failed == 0 { "PASS" } else { "FAIL" }
    );
    out
}

fn ssh_command(s: &Session, addr: &str) -> Command {
    let mut c = Command::new("ssh");
    c.args(["-i"])
        .arg(s.dir.join("try-key"))
        .args([
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=8",
        ])
        .arg(format!("user@{addr}"));
    c
}

/// Runs `remote` on the guest with `input` on its standard input; the standard output.
fn ssh_run(s: &Session, addr: &str, remote: &str, input: &str) -> Result<String, String> {
    let mut child = ssh_command(s, addr)
        .arg(remote)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("ssh: {e}"))?;
    if let Some(mut w) = child.stdin.take() {
        let _ = w.write_all(input.as_bytes());
    }
    let o = child.wait_with_output().map_err(|e| format!("ssh: {e}"))?;
    let text = String::from_utf8_lossy(&o.stdout).to_string();
    if o.status.success() || text.contains("END|") {
        Ok(text)
    } else {
        Err(redact(&format!(
            "ssh exit {:?}: {}",
            o.status.code(),
            String::from_utf8_lossy(&o.stderr).trim()
        )))
    }
}

/// Waits until the guest takes an SSH login.
fn wait_ssh(s: &Session, addr: &str) -> Result<(), String> {
    for _ in 0..48 {
        if ssh_run(s, addr, "true", "").is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(5));
    }
    Err("no SSH login within four minutes".into())
}

/// One phase: the address of the instance (it changes over a stop and a start), the login and
/// the script, judged.
fn phase(s: &Session, name: &str, id: &str) -> Vec<Row> {
    let fail = |why: String| {
        vec![Row {
            phase: name.to_string(),
            check: "login and run".into(),
            ok: false,
            detail: why,
        }]
    };
    let addr = match public_address(id) {
        Ok(a) => a,
        Err(e) => return fail(e),
    };
    let _ = std::fs::write(s.dir.join("address"), format!("{addr}\n"));
    if let Err(e) = wait_ssh(s, &addr) {
        return fail(e);
    }
    let mut own: Vec<IpAddr> = vec![];
    own.extend(addr.parse::<IpAddr>().ok());
    if let Ok(p) = instance_ip(id) {
        own.extend(p.parse::<IpAddr>().ok());
    }
    println!("{name}: running the checks on the guest");
    match ssh_run(s, &addr, "sh -s", &guest_script()) {
        Ok(out) => {
            let _ = std::fs::write(s.dir.join(format!("outbound-{name}.raw")), redact(&out));
            judge(name, &out, &own)
        }
        Err(e) => fail(e),
    }
}

/// The launch must be what the issue says: IMDSv2 required and no instance profile.
fn launch_rows(id: &str) -> Vec<Row> {
    let get = |q: &str| {
        aws(&[
            "ec2",
            "describe-instances",
            "--instance-ids",
            id,
            "--query",
            q,
        ])
    };
    let tokens = get("Reservations[0].Instances[0].MetadataOptions.HttpTokens");
    let profile = get("Reservations[0].Instances[0].IamInstanceProfile.Id");
    let ty = get("Reservations[0].Instances[0].InstanceType");
    vec![
        Row {
            phase: "launch".into(),
            check: "IMDSv2 required".into(),
            ok: tokens.as_deref() == Ok("required"),
            detail: format!("HttpTokens {}", tokens.unwrap_or_else(|e| e)),
        },
        Row {
            phase: "launch".into(),
            check: "no instance role".into(),
            ok: matches!(profile.as_deref(), Ok("None" | "null" | "")),
            detail: "no instance profile is attached".into(),
        },
        Row {
            phase: "launch".into(),
            check: "instance type".into(),
            ok: ty.as_deref() == Ok("t4g.small"),
            detail: ty.unwrap_or_else(|e| e),
        },
    ]
}

pub(super) fn run(args: &[String]) -> Result<(), String> {
    let ami = flag(args, "--ami").ok_or("outbound-check needs --ami")?;
    let s = Session::open(flag(args, "--session"))?;
    println!("outbound-check: session {}", s.id);
    let boot_args: Vec<String> = [
        "--ami",
        &ami,
        "--try",
        "--lifetime-hours",
        "2",
        "--end",
        "fast: nginx-fast on 8080",
        "--serial",
        "180",
        "--session",
        &s.id,
    ]
    .map(String::from)
    .to_vec();
    let mut rows: Vec<Row> = Vec::new();
    let result = (|| -> Result<(), String> {
        boot(&boot_args)?;
        let id = s
            .live()
            .into_iter()
            .find(|(k, _)| *k == Kind::Instance)
            .map(|(_, i)| i)
            .ok_or("the session has no instance after the boot")?;
        guard(Kind::Instance, &id)?;
        rows.extend(launch_rows(&id));
        rows.extend(phase(&s, "boot", &id));
        println!("outbound-check: rebooting");
        aws(&["ec2", "reboot-instances", "--instance-ids", &id])?;
        // The guest needs a moment to go down: a login at once would reach the old boot.
        std::thread::sleep(Duration::from_secs(40));
        rows.extend(phase(&s, "reboot", &id));
        println!("outbound-check: stopping and starting");
        aws(&["ec2", "stop-instances", "--instance-ids", &id])?;
        aws(&["ec2", "wait", "instance-stopped", "--instance-ids", &id])?;
        aws(&["ec2", "start-instances", "--instance-ids", &id])?;
        aws(&["ec2", "wait", "instance-running", "--instance-ids", &id])?;
        rows.extend(phase(&s, "stop-start", &id));
        Ok(())
    })();
    if let Err(e) = &result {
        rows.push(Row {
            phase: "run".into(),
            check: "the check itself".into(),
            ok: false,
            detail: redact(e),
        });
    }
    let cleaned = clean_checked(&s, true, false);
    let text = table(&rows);
    println!("--- outbound check (addresses and ids redacted) ---");
    print!("{text}");
    let _ = std::fs::write(s.dir.join("outbound-summary.txt"), &text);
    if let Err(e) = cleaned {
        return Err(format!("cleaning the session failed: {e}"));
    }
    if rows.iter().all(|r| r.ok) {
        Ok(())
    } else {
        Err("outbound-check failed".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn labels_are_counted() {
        assert_eq!(labels("github.com"), 2);
        assert_eq!(labels("logs.eu-central-1.amazonaws.com"), 4);
        assert_eq!(labels("s3.dualstack.eu-central-1.amazonaws.com"), 5);
        for n in 2..=5 {
            assert!(HOSTS.iter().any(|h| labels(h) == n), "{n} labels");
        }
    }

    #[test]
    fn bad_addresses_are_found() {
        let own = [ip("10.0.1.7")];
        assert!(bad_address(&ip("0.0.0.0"), &own).is_some());
        assert!(bad_address(&ip("127.0.0.1"), &own).is_some());
        assert!(bad_address(&ip("::1"), &own).is_some());
        assert!(bad_address(&ip("::"), &own).is_some());
        assert!(bad_address(&ip("10.0.1.7"), &own).is_some());
        assert!(bad_address(&ip("140.82.121.4"), &own).is_none());
    }

    #[test]
    fn nslookup_addresses_skip_the_resolver() {
        let lines = [
            "Server:\t\t10.0.0.2",
            "Address:\t10.0.0.2:53",
            "",
            "Non-authoritative answer:",
            "Name:\tgithub.com",
            "Address: 140.82.121.4",
            "Address 2: 2606:4700::1 host",
        ];
        assert_eq!(
            nslookup_addresses(&lines),
            [ip("140.82.121.4"), ip("2606:4700::1")]
        );
        assert!(nslookup_addresses(&["Server: x", "Address: 10.0.0.2:53"]).is_empty());
    }

    #[test]
    fn the_date_header_becomes_epoch_seconds() {
        assert_eq!(
            http_date_epoch("Date: Thu, 01 Jan 1970 00:00:10 GMT"),
            Some(10)
        );
        assert_eq!(
            http_date_epoch("date: Mon, 21 Dec 2026 10:00:00 GMT"),
            Some(1_797_847_200)
        );
        assert_eq!(http_date_epoch("Server: x"), None);
        assert_eq!(http_date_epoch("Date: garbage"), None);
    }

    fn good_host(h: &str) -> String {
        format!(
            "C|{h}|OUT 140.82.121.4 200\nNS|{h}|Server:\t10.0.0.2\nNS|{h}|Address:\t10.0.0.2:53\nNS|{h}|Name:\t{h}\nNS|{h}|Address: 140.82.121.4\n"
        )
    }

    fn good_output() -> String {
        let mut o = String::new();
        for h in HOSTS {
            o.push_str(&good_host(h));
        }
        o.push_str("CLOCK1|1797847200\nHDR|HTTP/1.1 200 OK\nHDR|Date: Mon, 21 Dec 2026 10:00:01 GMT\nCLOCK2|1797847201\nPKGRC|0\nPKG|series 0.9 serial 12\nEND|done\n");
        o
    }

    #[test]
    fn a_good_run_passes_every_check() {
        let rows = judge("boot", &good_output(), &[ip("10.0.1.7")]);
        assert_eq!(rows.len(), HOSTS.len() * 2 + 2);
        assert!(rows.iter().all(|r| r.ok), "{rows:?}");
        assert!(table(&rows).contains("0 of 50 checks failed: PASS"));
    }

    #[test]
    fn an_unspecified_answer_for_a_four_label_name_fails_that_name_only() {
        let bad = "logs.eu-central-1.amazonaws.com";
        let o = good_output().replace(
            &format!("C|{bad}|OUT 140.82.121.4 200"),
            &format!("C|{bad}|OUT 0.0.0.0 000"),
        );
        let rows = judge("boot", &o, &[]);
        let failed: Vec<&Row> = rows.iter().filter(|r| !r.ok).collect();
        assert_eq!(failed.len(), 2, "{failed:?}");
        assert!(failed.iter().all(|r| r.check.contains(bad)));
        assert!(failed[0].detail.contains("unspecified"));
        assert!(table(&rows).contains("FAIL"));
    }

    #[test]
    fn an_unresolved_name_and_a_certificate_error_are_reported() {
        let h = "github.com";
        let o = good_output().replace(
            &format!("C|{h}|OUT 140.82.121.4 200"),
            &format!("C|{h}|curl: (60) SSL certificate problem\nC|{h}|OUT 140.82.121.4 000"),
        );
        let rows = judge("boot", &o, &[]);
        let r = rows
            .iter()
            .find(|r| r.check == format!("https {h}"))
            .unwrap();
        assert!(!r.ok);
        assert!(r.detail.contains("certificate"));
        let o = good_output().replace(
            &format!("C|{h}|OUT 140.82.121.4 200"),
            &format!("C|{h}|curl: (6) Could not resolve host\nC|{h}|OUT  000"),
        );
        let rows = judge("boot", &o, &[]);
        let d = rows
            .iter()
            .find(|r| r.check.starts_with("dns github"))
            .unwrap();
        assert!(!d.ok);
        assert!(d.detail.contains("no address"));
    }

    #[test]
    fn the_guest_own_address_and_a_missing_nslookup_answer_fail() {
        let o = good_output().replace("OUT 140.82.121.4 200", "OUT 10.0.1.7 200");
        let rows = judge("boot", &o, &[ip("10.0.1.7")]);
        assert!(rows.iter().filter(|r| !r.ok).count() >= HOSTS.len());
        let o = good_output().replace("NS|example.com|Address: 140.82.121.4\n", "");
        let rows = judge("boot", &o, &[]);
        let d = rows
            .iter()
            .find(|r| r.check.starts_with("dns example.com"))
            .unwrap();
        assert!(d.detail.contains("nslookup"));
    }

    #[test]
    fn a_wrong_clock_a_failed_pkg_and_a_cut_script_fail() {
        let o = good_output()
            .replace("CLOCK1|1797847200", "CLOCK1|1767225600")
            .replace("CLOCK2|1797847201", "CLOCK2|1767225601");
        let rows = judge("boot", &o, &[]);
        assert!(
            !rows
                .iter()
                .find(|r| r.check.starts_with("clock"))
                .unwrap()
                .ok
        );
        let o = good_output().replace("PKGRC|0", "PKGRC|1");
        let rows = judge("boot", &o, &[]);
        assert!(
            !rows
                .iter()
                .find(|r| r.check.contains("pkg update"))
                .unwrap()
                .ok
        );
        let o = good_output().replace("END|done\n", "");
        let rows = judge("boot", &o, &[]);
        assert!(
            rows.iter()
                .any(|r| !r.ok && r.check.contains("ran to its end"))
        );
    }

    #[test]
    fn the_table_carries_no_address() {
        let rows = vec![Row {
            phase: "boot".into(),
            check: "x".into(),
            ok: false,
            detail: "answer from 140.82.121.4".into(),
        }];
        assert!(!table(&rows).contains("140.82"));
    }
}
