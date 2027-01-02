// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! TLS in the guest (`cargo xtask net-tls`): curl and `openssl s_client` of
//! the image against two `openssl s_server -WWW` of the host, each on a free
//! port of 127.0.0.1 that the guest reaches as 10.0.2.2. Server A has a
//! certificate of the probe CA (`probe_ca.rs`) for `host.stafeto.test` and
//! 10.0.2.2; server B a self-signed one. The image (`boot-net-tls.img`)
//! carries the root certificates of Mozilla with the probe CA added as its
//! CA file, and a file of 256 KiB that the host serves too. xtask drives
//! `ash` over the serial port, as `net-wget` does:
//!
//! 0. The guest's clock against the host's (the certificates are checked
//!    against it); `openssl version` (OpenSSL's start, which tries the
//!    extensions of the CPU under SIGILL, passed) and `curl -V`.
//! 1. curl of the page from A: the chain is checked, the body is the page.
//! 2. The same with `--tlsv1.3`: the handshake says TLSv1.3.
//! 3. A by the name of its certificate (`--connect-to`): exit 0.
//! 4. A by a name its certificate does not hold: exit 60 and curl's message
//!    of a name that matches no subject.
//! 5. B: exit 60 and the message of a self-signed certificate (no CA knows
//!    it); with `-k`: exit 0 and the page.
//! 6. `openssl s_client` to A with `-verify_hostname host.stafeto.test`:
//!    `Verification: OK` and TLSv1.3; to A as `wrong.test`: a hostname
//!    mismatch; to B: a failure. All with `-verify_return_error`.
//! 7. The file of 256 KiB from A: full TLS records.
//! 8. curl to a port without a listener: exit 7 within the 5 s of `-m`.
//! 9. `openssl speed -evp aes-128-gcm -seconds 1 -bytes 16384`: a number.
//!
//! `cargo xtask net-tls steps` runs steps 1 and 7 with the network service
//! counting its steps under `-icount shift=4,sleep=on` and judges every step
//! against 0.9 of term B. `cargo xtask net-tls internet` (a manual run)
//! fetches `https://example.com/` with the root certificates of Mozilla of
//! the image with the network (`boot-net.img`).

use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::net_wget::{step, steps_verdict};
use crate::{
    BOOT_PROFILE, BOOT_TIMEOUT, DIALOG_STEP, ImageProgram, SERVICES_STARTED, build_boot_image,
    busybox_build, nano_build, net, net_curl, packages, probe_ca, probe_kernel, qemu, relibc,
    rootfs, symbolize,
};

/// The image of the probe and that of its run with the counted steps.
pub const IMAGE: &str = "boot-net-tls.img";
/// The check of CCM (tools/openssl/ccm-check.c) in that image.
pub const CCM_CHECK: &str = "/bin/ccm-check";
pub const STEPS_IMAGE: &str = "boot-net-tls-steps.img";
/// The CA file of the images with the network (package ca-bundle), which
/// curl names at its build.
pub const CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
/// The large file of the probe, which the host serves too.
pub const BIG: &str = "/www/256k.bin";
const BIG_LEN: usize = 256 * 1024;
/// The version the programs of the image print.
const OPENSSL_VERSION: &str = "OpenSSL 3.5.10";

/// The whole run may take this long (the ci group allows 120 s).
const RUN_WITHIN: Duration = Duration::from_secs(110);
/// The time one curl or s_client may take.
const FETCH_WITHIN: Duration = Duration::from_secs(30);
/// The run of `openssl speed`: one second of work and the start.
const SPEED_WITHIN: Duration = Duration::from_secs(30);
/// curl's limit for the port without a listener, and the time it may take.
const REFUSED_LIMIT_S: u64 = 5;

/// The programs of the image of the probe: those of the network shell and the check of CCM.
pub fn programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = net::programs().to_vec();
        programs.push(("ccm-check", "ccm-check", 0, &["dynamic"]));
        programs
    })
}

/// The names of the licence notes of the image.
const OPENSSL_LICENSE: &str = "OPENSSL-LICENSE";
const OPENSSL_SOURCE: &str = "OPENSSL-SOURCE";
const CURL_LICENSE: &str = "CURL-LICENSE";
const CURL_SOURCE: &str = "CURL-SOURCE";
const CA_BUNDLE_LICENSE: &str = "CA-BUNDLE-LICENSE";
const CA_BUNDLE_SOURCE: &str = "CA-BUNDLE-SOURCE";

/// How a run goes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Normal,
    Chains,
    Steps,
    Internet,
}

/// The bytes of the root certificates as tools/build-ca-bundle.py left
/// them; empty while the script has not run (the check of the descriptions
/// needs the paths of an image only, and the build of an image refuses an
/// empty CA file: `ca_file_of`).
pub fn ca_bundle() -> &'static [u8] {
    static BUNDLE: std::sync::Mutex<Option<&'static [u8]>> = std::sync::Mutex::new(None);
    file_once_made(
        &BUNDLE,
        &crate::target_dir().join("ca-bundle/ca-certificates.crt"),
    )
}

/// The bytes of the file at `path`, kept in `cell` once the file exists and
/// is not empty: a file that a script of the same run of xtask makes later
/// is read then, so no run keeps an empty file.
pub fn file_once_made(
    cell: &std::sync::Mutex<Option<&'static [u8]>>,
    path: &Path,
) -> &'static [u8] {
    let mut kept = cell
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(bytes) = *kept {
        return bytes;
    }
    match std::fs::read(path) {
        Ok(bytes) if !bytes.is_empty() => {
            let bytes: &'static [u8] = Box::leak(bytes.into_boxed_slice());
            *kept = Some(bytes);
            bytes
        }
        _ => &[],
    }
}

/// Whether the list of the image `name` has the CA file; an error when it
/// has one whose bytes are empty (the root certificates or the probe CA not
/// made yet).
pub fn ca_file_of(name: &str, files: &[rootfs::RootFile]) -> Result<bool, String> {
    let Some(file) = files.iter().find(|f| f.path == CA_BUNDLE) else {
        return Ok(false);
    };
    match file.source {
        Some(rootfs::Source::Bytes(_, bytes)) if !bytes.is_empty() => Ok(true),
        _ => Err(format!(
            "{name}: {CA_BUNDLE} is empty: run tools/build-ca-bundle.py (and cargo xtask probe-ca for the probe's images)"
        )),
    }
}

/// The bytes of `/www/256k.bin`: 256 KiB from a generator with a fixed
/// seed, so that the host knows the file without reading the image.
pub fn big_file() -> &'static [u8] {
    static FILE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    FILE.get_or_init(|| {
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        let mut out = Vec::with_capacity(BIG_LEN);
        while out.len() < BIG_LEN {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.extend_from_slice(&state.to_le_bytes());
        }
        out.truncate(BIG_LEN);
        out
    })
}

/// The licence texts and the notes of the sources of OpenSSL, curl and the
/// root certificates, for an image that holds them; `programs` are those of
/// the image that link OpenSSL (`curl`, `nginx`, `openssl`): OpenSSL's
/// licence and note go into an image where any of them is.
pub fn terms_files(
    programs: &[&str],
    curl: bool,
    bundle: bool,
) -> Result<Vec<(&'static str, Vec<u8>)>, String> {
    let openssl = !programs.is_empty();
    let changes = packages::load()?
        .into_iter()
        .find(|p| p.name == "openssl")
        .map(|p| p.changes.join(", "))
        .unwrap_or_default();
    let relibc = crate::script_value("tools/build-relibc.py", "COMMIT")?;
    let commit = crate::rtbench2::commit();
    let mut files = Vec::new();
    if openssl {
        let version = packages::value("openssl", "version")?;
        let sha256 = packages::value("openssl", "sha256")?;
        let url = packages::value("openssl", "url")?;
        let line = std::fs::read_to_string(crate::target_dir().join("openssl/configure-line.txt"))
            .map_err(|e| format!("openssl/configure-line.txt: {e}: tools/build-openssl.py"))?;
        files.push((OPENSSL_LICENSE, crate::notices::licence_text("openssl")?));
        files.push((
            OPENSSL_SOURCE,
            format!(
                "OpenSSL {version}, Copyright (c) the OpenSSL Project Authors.\n\
                 Licensed under the Apache License 2.0 (OPENSSL-LICENSE).\n\
                 Linked statically into {} of this image.\n\n\
                 Its source: {url}\n\
                 (SHA-256 {sha256}), built by tools/build-openssl.py\n\
                 of https://github.com/stafeto/stafeto at commit {commit}\n\
                 with these changes of that repository: {changes}\n\
                 and with\n\
                 {}\
                 linked with relibc https://github.com/stafeto/relibc at commit {relibc}\n\
                 (THIRD-PARTY-NOTICES).\n",
                linked_into(programs),
                line
            )
            .into_bytes(),
        ));
    }
    if curl {
        let version = packages::value("curl", "version")?;
        let sha256 = packages::value("curl", "sha256")?;
        let url = packages::value("curl", "url")?;
        files.push((CURL_LICENSE, crate::notices::licence_text("curl")?));
        files.push((
            CURL_SOURCE,
            format!(
                "curl {version}, Copyright (c) Daniel Stenberg and the contributors.\n\
                 Licensed under the curl licence (CURL-LICENSE).\n\n\
                 Its source: {url}\n\
                 (SHA-256 {sha256}), built unchanged by tools/build-curl.py\n\
                 of https://github.com/stafeto/stafeto at commit {commit}; linked\n\
                 with OpenSSL (OPENSSL-SOURCE) and relibc\n\
                 https://github.com/stafeto/relibc at commit {relibc}\n\
                 (THIRD-PARTY-NOTICES).\n"
            )
            .into_bytes(),
        ));
    }
    if bundle {
        let version = packages::value("ca-bundle", "version")?;
        let sha256 = packages::value("ca-bundle", "sha256")?;
        let url = packages::value("ca-bundle", "url")?;
        let data = ca_bundle();
        let count = data
            .split(|&b| b == b'\n')
            .filter(|l| l.starts_with(b"-----BEGIN CERTIFICATE-----"))
            .count();
        files.push((
            CA_BUNDLE_LICENSE,
            crate::notices::licence_text("ca-bundle")?,
        ));
        files.push((
            CA_BUNDLE_SOURCE,
            format!(
                "{CA_BUNDLE} holds the root certificates of Mozilla of {version}\n\
                 ({count} certificates), made from Mozilla's certdata.txt, which is\n\
                 under the Mozilla Public License 2.0 (CA-BUNDLE-LICENSE). The page of\n\
                 the file, https://curl.se/docs/caextract.html, says it is \"licensed\n\
                 under the same license as the Mozilla source file: MPL 2.0\".\n\n\
                 Its source: {url}\n\
                 (SHA-256 {sha256}), put in the image unchanged by\n\
                 tools/build-ca-bundle.py.\n"
            )
            .into_bytes(),
        ));
    }
    Ok(files)
}

/// The programs `names` in the words of a sentence, sorted: `a`, `a and
/// b`, `a, b and c`.
fn linked_into(names: &[&str]) -> String {
    let mut names = names.to_vec();
    names.sort_unstable();
    match names.split_last() {
        None => String::new(),
        Some((last, [])) => (*last).to_owned(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
    }
}

/// `openssl s_server -WWW` on a free port of 127.0.0.1 with the certificate
/// `name` of the probe CA, serving the page and the large file from a
/// directory of its own.
struct Server {
    port: u16,
    child: Child,
    _stdin: std::process::ChildStdin,
}

impl Server {
    fn start(directory: &Path, ca: &Path, name: &str) -> Result<Server, String> {
        let port = free_port()?;
        let mut child = Command::new("openssl")
            .current_dir(directory)
            .args(["s_server", "-accept", &format!("127.0.0.1:{port}")])
            .args(["-WWW", "-quiet", "-cert"])
            .arg(ca.join(format!("{name}.crt")))
            .arg("-key")
            .arg(ca.join(format!("{name}.key")))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("openssl s_server: {e}"))?;
        let stdin = child.stdin.take().ok_or("openssl s_server: no stdin")?;
        let address: SocketAddr = ([127, 0, 0, 1], port).into();
        let started = Instant::now();
        while TcpStream::connect_timeout(&address, Duration::from_millis(300)).is_err() {
            if started.elapsed() > Duration::from_secs(10) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "openssl s_server {name} did not listen within 10 s"
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(Server {
            port,
            child,
            _stdin: stdin,
        })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A free port of the host, taken and given back.
fn free_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("a free port: {e}"))?;
    listener
        .local_addr()
        .map(|a| a.port())
        .map_err(|e| format!("a free port: {e}"))
}

/// Sends `command` between two marker lines and gives the lines between
/// them, waiting up to `within` for the end. The markers hold the shell
/// variable `S` (`ok`), so the echo of the typed line, wrapped at the width
/// of the terminal, never reads as a marker.
pub(crate) fn capture(
    run: &mut qemu::Run,
    command: &str,
    marker: &str,
    within: Duration,
) -> Result<Vec<String>, String> {
    let (begin, end) = (format!("begin-ok-{marker}"), format!("end-ok-{marker}"));
    run.send(&format!(
        "echo begin-$S-{marker}; {command}; echo end-$S-{marker}"
    ))?;
    run.expect_line(&end, |l| l.trim_end().ends_with(&end), within)?;
    captured_lines(run.lines(), &begin, &end)
}

// The expanded marker can follow an interrupted command echo. The typed
// command itself contains the literal $S and cannot satisfy this suffix.
fn captured_lines(text: &[String], begin: &str, end: &str) -> Result<Vec<String>, String> {
    let first = text
        .iter()
        .rposition(|l| l.trim_end().ends_with(begin))
        .ok_or_else(|| format!("no {begin} line"))?;
    let last = text
        .iter()
        .rposition(|l| l.trim_end().ends_with(end))
        .ok_or_else(|| format!("no {end} line"))?;
    // The lines of the counted steps of the service come at any time.
    let between = text
        .get(first + 1..last)
        .ok_or_else(|| format!("{end} came before {begin}"))?;
    Ok(crate::init_lines::without(between)
        .iter()
        .filter(|l| !l.starts_with("service "))
        .cloned()
        .collect())
}

/// The exit code a command printed as `rc=N` at its end.
fn exit_code(lines: &[String]) -> Option<i32> {
    lines
        .iter()
        .rev()
        .find_map(|l| l.trim().strip_prefix("rc=")?.parse().ok())
}

/// Runs `command` and gives its exit code and output.
pub(crate) fn coded(
    run: &mut qemu::Run,
    command: &str,
    marker: &str,
    within: Duration,
) -> Result<(i32, Vec<String>), String> {
    let lines = capture(run, &format!("{command}; echo rc=$?"), marker, within)?;
    let code = exit_code(&lines).ok_or_else(|| format!("{marker}: no exit code in {lines:?}"))?;
    Ok((code, lines))
}

/// Runs `command`, which must end with exit code `wanted` and, with
/// `said`, print a line that holds it (curl ends with 60 for every failed
/// check of a certificate; the message tells which check it was).
fn expect_code(
    run: &mut qemu::Run,
    command: &str,
    marker: &str,
    wanted: i32,
    said: Option<&str>,
) -> Result<Duration, String> {
    let began = Instant::now();
    let (code, lines) = coded(run, &format!("{command} 2>&1"), marker, FETCH_WITHIN)?;
    if code != wanted || said.is_some_and(|text| !lines.iter().any(|l| l.contains(text))) {
        return Err(format!(
            "{marker}: `{command}` ended with {code}, wanted {wanted}{}: {lines:?}",
            said.map(|t| format!(" and {t:?}")).unwrap_or_default()
        ));
    }
    Ok(began.elapsed())
}

/// What curl prints when the name is not in the certificate, and when no
/// CA of the file signed it (server B is self-signed).
const WRONG_NAME: &str = "no alternative certificate subject name matches";
const UNKNOWN_CA: &str = "self-signed certificate";

/// Whether a line of `curl -v` or `openssl s_client` names TLS 1.3 as the
/// version of the connection made (the lines of the handshake name the
/// versions offered).
pub(crate) fn negotiated_tls13(line: &str) -> bool {
    let line = line.trim();
    (line.contains("SSL connection using TLSv1.3") || line.starts_with("Protocol"))
        && line.contains("TLSv1.3")
}

/// What `openssl speed` printed: the line of its table for AES-128-GCM.
fn speed_line(lines: &[String]) -> Option<String> {
    lines
        .iter()
        .find(|l| l.trim_start().starts_with("AES-128-GCM") && l.contains('k'))
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// A nonce set after a CCM key is whole or refused (CVE-2026-72896).
fn ccm(run: &mut qemu::Run) -> Result<(), String> {
    let lines = capture(run, CCM_CHECK, "ccm", FETCH_WITHIN)?;
    if !lines.iter().any(|l| l.trim() == "ccm-check: ok") {
        return Err(format!("ccm-check: {lines:?}"));
    }
    println!("net-tls: ccm-check: a nonce set after the key is used whole");
    Ok(())
}

/// Step 0: the clock, and the versions of the programs.
fn versions(run: &mut qemu::Run) -> Result<(), String> {
    let date = capture(run, "date +%s", "clock", DIALOG_STEP)?;
    let off = probe_ca::clock_verdict(&date)?;
    println!("net-tls: the guest's clock is {off} s from the host's");
    let version = capture(run, "openssl version", "ov", FETCH_WITHIN)?;
    if !version.iter().any(|l| l.contains(OPENSSL_VERSION)) {
        return Err(format!("openssl version: {version:?}"));
    }
    let curl = capture(run, "curl -V", "cv", FETCH_WITHIN)?;
    let all = curl.join("\n");
    if !all.contains("OpenSSL/3.5.10") || !all.contains("https") {
        return Err(format!("curl -V: {curl:?}"));
    }
    if all.contains("HTTP2") || all.contains("IPv6") {
        return Err(format!("curl -V names HTTP2 or IPv6: {curl:?}"));
    }
    println!("net-tls: {}", version.join(" ").trim());
    println!("net-tls: {}", curl.first().map_or("", |l| l.trim()));
    Ok(())
}

/// Keep the fixture alive through the last guest check.
fn chains(run: &mut qemu::Run, ca: &Path) -> Result<(), String> {
    let mut child = Command::new("python3")
        .arg(crate::root().join("tools/tls-chains.py"))
        .arg(ca)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("TLS fixture: {e}"))?;
    let result = (|| {
        let mut ports = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ports)
            .map_err(|e| format!("TLS fixture ports: {e}"))?;
        let ports = ports
            .split_whitespace()
            .map(str::parse::<u16>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        let [http, h2] = ports[..] else {
            return Err("TLS fixture failed to start".to_owned());
        };
        for name in [
            "one",
            "two",
            "cross",
            "long",
            "reordered",
            "expired",
            "wrong",
        ] {
            let host = format!("{name}.stafeto.test");
            let (code, evidence) = match name {
                "expired" => (60, "certificate has expired".to_owned()),
                "wrong" => (60, WRONG_NAME.to_owned()),
                _ => (0, format!("fixture-{name}")),
            };
            expect_code(
                run,
                &format!("curl -fsS -m 15 --connect-to {host}:443:10.0.2.2:{http} https://{host}/"),
                name,
                code,
                Some(&evidence),
            )?;
            println!("net-tls: {name}: {evidence}");
        }
        expect_code(
            run,
            &format!(
                "openssl s_client -connect 10.0.2.2:{h2} -servername one.stafeto.test -verify_hostname one.stafeto.test -CAfile {CA_BUNDLE} -verify_return_error -alpn h2 </dev/null"
            ),
            "alpn",
            0,
            Some("ALPN protocol: h2"),
        )?;
        println!("net-tls: guest ALPN h2; host h2load 100 streams");
        Ok(())
    })();
    // EOF stops both loopback listeners, including on a guest assertion failure.
    drop(child.stdin.take());
    let status = child.wait().map_err(|e| e.to_string())?;
    result?;
    if !status.success() {
        return Err(format!("TLS fixture: {status}"));
    }
    Ok(())
}

/// `cargo xtask net-tls [steps|internet|chains] [MACHINE]`.
pub fn command(args: &[String]) -> Result<(), String> {
    let (mode, rest) = match args.first().map(String::as_str) {
        Some("steps") => (Mode::Steps, &args[1..]),
        Some("chains") => (Mode::Chains, &args[1..]),
        Some("internet") => (Mode::Internet, &args[1..]),
        _ => (Mode::Normal, args),
    };
    let machine = match rest {
        [] => &qemu::VIRT,
        [name] => match name.as_str() {
            "hvf" => &qemu::HVF_V3,
            "tcg" => &qemu::VIRT,
            other => qemu::machine(Some(&other.to_owned()))?,
        },
        _ => return Err("usage: cargo xtask net-tls [steps|internet|chains] [tcg|hvf]".to_owned()),
    };
    probe(machine, mode)
}

pub fn probe(machine: &'static qemu::Machine, mode: Mode) -> Result<(), String> {
    if machine.is_hvf() {
        crate::hvf_host().map_err(|why| format!("hvf needs macOS on Apple Silicon: {why}"))?;
    }
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    relibc()?;
    let ca = probe_ca::ensure(false)?;
    let (name, programs) = match mode {
        Mode::Normal | Mode::Chains => (IMAGE, programs()),
        Mode::Steps => (STEPS_IMAGE, net_curl::steps_programs()),
        Mode::Internet => (net::IMAGE, net::programs()),
    };
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    image_has_tls_files(&image, name)?;
    let directory = crate::target_dir().join("net-tls");
    std::fs::create_dir_all(&directory).map_err(|e| format!("{directory:?}: {e}"))?;
    std::fs::write(directory.join("index.html"), rootfs::www_index())
        .map_err(|e| format!("the page: {e}"))?;
    std::fs::write(directory.join("256k.bin"), big_file())
        .map_err(|e| format!("the large file: {e}"))?;
    let servers = if matches!(mode, Mode::Internet | Mode::Chains) {
        None
    } else {
        let host = Command::new("openssl")
            .arg("version")
            .output()
            .map_err(|e| format!("openssl is needed for the servers: {e}"))?;
        println!(
            "net-tls: host {}",
            String::from_utf8_lossy(&host.stdout).trim()
        );
        Some((
            Server::start(&directory, &ca, "host-a")?,
            Server::start(&directory, &ca, "host-b")?,
            free_port()?,
        ))
    };
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net(&[]));
    if mode == Mode::Steps {
        cmd.args(["-icount", "shift=4,sleep=on"]);
    }
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let started = Instant::now();
    let mut times: Vec<(String, Duration)> = Vec::new();
    let talked = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect_line(
            "the lease",
            |l| l.contains("net: lease 10.0.2.15/24 gw 10.0.2.2 dns 10.0.2.3"),
            BOOT_TIMEOUT,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("S=ok")?;
        run.expect("# ", DIALOG_STEP)?;
        versions(&mut run)?;
        if mode == Mode::Normal {
            ccm(&mut run)?;
        }
        if mode == Mode::Chains {
            return chains(&mut run, &ca);
        }
        if mode == Mode::Internet {
            let t = step(
                &mut run,
                "internet-curl",
                "curl -sS -m 30 https://example.com/ | grep '<title>Example Domain</title>'",
                Duration::from_secs(60),
            )?;
            times.push(("example.com over https".into(), t));
            return Ok(());
        }
        let (a, b, c) = servers
            .as_ref()
            .map(|(a, b, c)| (a.port, b.port, *c))
            .ok_or("no servers")?;
        let big = |run: &mut qemu::Run| {
            step(
                run,
                "big",
                &format!(
                    "curl -sS -o /tmp/big https://10.0.2.2:{a}/256k.bin && cmp /tmp/big {BIG}"
                ),
                FETCH_WITHIN,
            )
        };
        // 1. The chain of A against the CA file.
        let t = step(
            &mut run,
            "chain",
            &format!(
                "curl -sS -o /tmp/i https://10.0.2.2:{a}/index.html && cmp /tmp/i /www/index.html"
            ),
            FETCH_WITHIN,
        )?;
        times.push(("page of 64 KiB, chain checked".into(), t));
        if mode == Mode::Steps {
            let t = big(&mut run)?;
            times.push(("file of 256 KiB".into(), t));
            return Ok(());
        }
        // 2. TLS 1.3.
        let (code, shown) = coded(
            &mut run,
            &format!("curl -sSv --tlsv1.3 -o /dev/null https://10.0.2.2:{a}/index.html 2>&1"),
            "v13",
            FETCH_WITHIN,
        )?;
        if code != 0 || !shown.iter().any(|l| negotiated_tls13(l)) {
            return Err(format!(
                "curl --tlsv1.3 ended with {code} with no connection of TLSv1.3: {shown:?}"
            ));
        }
        // 3. The name of the certificate.
        let t = expect_code(
            &mut run,
            &format!(
                "curl -sS -o /dev/null --connect-to host.stafeto.test:{a}:10.0.2.2:{a} https://host.stafeto.test:{a}/index.html"
            ),
            "san",
            0,
            None,
        )?;
        times.push(("by name".into(), t));
        // 4. A name the certificate does not hold.
        expect_code(
            &mut run,
            &format!(
                "curl -sS -o /dev/null --connect-to wrong.test:{a}:10.0.2.2:{a} https://wrong.test:{a}/index.html"
            ),
            "wrong-name",
            60,
            Some(WRONG_NAME),
        )?;
        // 5. A CA nobody knows, and the same without the check.
        expect_code(
            &mut run,
            &format!("curl -sS -o /dev/null https://10.0.2.2:{b}/index.html"),
            "unknown-ca",
            60,
            Some(UNKNOWN_CA),
        )?;
        step(
            &mut run,
            "insecure",
            &format!(
                "curl -sSk -o /tmp/b https://10.0.2.2:{b}/index.html && cmp /tmp/b /www/index.html"
            ),
            FETCH_WITHIN,
        )?;
        // 6. openssl s_client.
        let (code, lines) = coded(
            &mut run,
            &format!(
                "openssl s_client -connect 10.0.2.2:{a} -servername host.stafeto.test -verify_hostname host.stafeto.test -CAfile {CA_BUNDLE} -verify_return_error </dev/null 2>&1"
            ),
            "s-client-a",
            FETCH_WITHIN,
        )?;
        if code != 0
            || !lines.iter().any(|l| l.contains("Verification: OK"))
            || !lines.iter().any(|l| negotiated_tls13(l))
        {
            return Err(format!("s_client to A ended with {code}: {lines:?}"));
        }
        let (code, lines) = coded(
            &mut run,
            &format!(
                "openssl s_client -connect 10.0.2.2:{a} -verify_hostname wrong.test -CAfile {CA_BUNDLE} -verify_return_error </dev/null 2>&1"
            ),
            "s-client-name",
            FETCH_WITHIN,
        )?;
        if code == 0 || !lines.iter().any(|l| l.contains("hostname mismatch")) {
            return Err(format!(
                "s_client to A as wrong.test ended with {code}: {lines:?}"
            ));
        }
        let (code, lines) = coded(
            &mut run,
            &format!(
                "openssl s_client -connect 10.0.2.2:{b} -CAfile {CA_BUNDLE} -verify_return_error </dev/null 2>&1"
            ),
            "s-client-b",
            FETCH_WITHIN,
        )?;
        if code == 0 || !lines.iter().any(|l| l.contains(UNKNOWN_CA)) {
            return Err(format!("s_client to B passed the check: {lines:?}"));
        }
        // 7. Full records.
        let t = big(&mut run)?;
        times.push(("file of 256 KiB".into(), t));
        // 8. No listener.
        let t = expect_code(
            &mut run,
            &format!("curl -sS -m {REFUSED_LIMIT_S} https://10.0.2.2:{c}/"),
            "refused",
            7,
            None,
        )?;
        if t > Duration::from_secs(REFUSED_LIMIT_S) {
            return Err(format!(
                "a refused connection took {:.1} s",
                t.as_secs_f64()
            ));
        }
        times.push(("refused".into(), t));
        // 9. The speed of AES-128-GCM, with the extensions the CPU has and
        // with none (OPENSSL_armcap=0 skips the tries under SIGILL): the
        // first is the faster only when the tries found AES and PMULL.
        for (armcap, marker) in [("", "speed"), ("OPENSSL_armcap=0 ", "speed-c")] {
            let lines = capture(
                &mut run,
                &format!("{armcap}openssl speed -evp aes-128-gcm -seconds 1 -bytes 16384 2>&1"),
                marker,
                SPEED_WITHIN,
            )?;
            let line = speed_line(&lines).ok_or_else(|| format!("openssl speed: {lines:?}"))?;
            println!("net-tls: {armcap}openssl speed: {line}");
        }
        Ok::<(), String>(())
    })();
    let output = run.stop();
    symbolize::backtrace(&output.lines, &kernel.elf);
    if talked.is_err() {
        let from = output.lines.len().saturating_sub(40);
        println!("net-tls: the last lines of the console:");
        for line in &output.lines[from..] {
            println!("  {line}");
        }
    }
    talked?;
    drop(servers);
    if output.lines.iter().any(|line| {
        line.contains("process fault:")
            || line.contains("KERNEL PANIC")
            || line.contains("out of memory")
            || line.contains("init: net ended: fault")
    }) {
        return Err("the network image faulted".into());
    }
    if mode == Mode::Steps {
        let rows = steps_verdict(&output.lines)?;
        let worst = rows.iter().max_by_key(|r| r.1).copied().unwrap_or_default();
        println!(
            "net-tls steps: the longest step is kind {} with {} ticks and detail {} (the bound is {}); every kind: {rows:?}",
            worst.0,
            worst.1,
            worst.2,
            crate::net_probe::STEP_MAX
        );
    }
    let elapsed = started.elapsed();
    for (what, time) in &times {
        println!("net-tls: {what}: {:.2} s", time.as_secs_f64());
    }
    if mode == Mode::Normal && elapsed > RUN_WITHIN {
        return Err(format!(
            "the run took {:.0} s, past the {} s of the group",
            elapsed.as_secs_f64(),
            RUN_WITHIN.as_secs()
        ));
    }
    println!(
        "net-tls passed in {:.0} s on {}",
        elapsed.as_secs_f64(),
        machine.name
    );
    Ok(())
}

/// Fails unless the boot image at `path` carries, in the package file of
/// `ca-bundle`, the CA file it should (with the probe CA in the images of
/// the probe), and the notices of OpenSSL, curl and the root certificates in
/// their packages.
fn image_has_tls_files(path: &Path, name: &str) -> Result<(), String> {
    let wanted = if name == net::IMAGE {
        ca_bundle()
    } else {
        probe_ca::bundle_with_ca()
    };
    let layered = rootfs::layered(name)?;
    let bundle = layered
        .packages
        .iter()
        .find(|l| l.package.name == "ca-bundle")
        .ok_or_else(|| format!("{name} holds no package ca-bundle"))?;
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let held =
        crate::notices::layer_content(&bytes, &crate::pkg::file_name(&bundle.package), CA_BUNDLE)?;
    if wanted.is_empty() || held != wanted {
        return Err(format!("{name} carries no whole CA file"));
    }
    for package in ["openssl", "curl", "ca-bundle"] {
        crate::notices::image_has_package_notices(path, name, package)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_markers_survive_a_cut_echo_and_require_expansion() {
        let lines = [
            "/ # echo begin-$Sbegin-ok-probe".to_string(),
            "result".to_string(),
            "service step: end-ok-probe".to_string(),
        ];
        let read = |lines: &[String]| captured_lines(lines, "begin-ok-probe", "end-ok-probe");
        assert_eq!(read(&lines).unwrap(), ["result"]);
        let mut bad = lines.clone();
        bad[0] = "/ # echo begin-$S-probe".into();
        assert!(read(&bad).is_err());
        let mut bad = lines;
        bad[2].push_str("-other");
        assert!(read(&bad).is_err());
    }

    /// The note of OpenSSL's source names the programs that link it.
    #[test]
    fn net_tls_programs_that_link_openssl() {
        assert_eq!(linked_into(&["openssl"]), "openssl");
        assert_eq!(linked_into(&["openssl", "curl"]), "curl and openssl");
        assert_eq!(
            linked_into(&["openssl", "nginx", "curl"]),
            "curl, nginx and openssl"
        );
        assert_eq!(linked_into(&["nginx"]), "nginx");
        assert_eq!(linked_into(&[]), "");
    }

    /// A file missing at the first read is read again later, and an empty
    /// CA file stops the build of an image.
    #[test]
    fn net_tls_ca_file_is_never_kept_empty() {
        static CELL: std::sync::Mutex<Option<&'static [u8]>> = std::sync::Mutex::new(None);
        let path = std::env::temp_dir().join(format!("stafeto-net-tls-{}.pem", std::process::id()));
        let _ = std::fs::remove_file(&path);
        assert!(file_once_made(&CELL, &path).is_empty());
        std::fs::write(&path, b"roots").unwrap();
        assert_eq!(file_once_made(&CELL, &path), b"roots");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(file_once_made(&CELL, &path), b"roots");
        let mut files = rootfs::files_of(net::IMAGE);
        let at = files.iter().position(|f| f.path == CA_BUNDLE).unwrap();
        files[at].source = Some(rootfs::Source::Bytes("ca-certificates.crt", b""));
        assert!(
            ca_file_of(net::IMAGE, &files)
                .unwrap_err()
                .contains("is empty")
        );
        files[at].source = Some(rootfs::Source::Bytes("ca-certificates.crt", b"x"));
        assert_eq!(ca_file_of(net::IMAGE, &files), Ok(true));
        assert_eq!(
            ca_file_of(
                "boot-ash-dialog.img",
                &rootfs::files_of("boot-ash-dialog.img")
            ),
            Ok(false)
        );
    }

    #[test]
    fn net_tls_large_file_is_fixed() {
        assert_eq!(big_file().len(), BIG_LEN);
        assert_ne!(&big_file()[..8], &big_file()[8..16]);
    }

    #[test]
    fn net_tls_version_of_the_connection() {
        assert!(negotiated_tls13(
            "* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519MLKEM768 / id-ecPublicKey"
        ));
        assert!(negotiated_tls13("Protocol: TLSv1.3"));
        assert!(negotiated_tls13("    Protocol  : TLSv1.3"));
        assert!(!negotiated_tls13(
            "* TLSv1.3 (OUT), TLS handshake, Client hello (1):"
        ));
        assert!(!negotiated_tls13("Protocol: TLSv1.2"));
    }

    #[test]
    fn net_tls_exit_code_and_speed_lines() {
        let lines: Vec<String> = ["curl: (60) SSL certificate problem", "rc=60"]
            .map(String::from)
            .to_vec();
        assert_eq!(exit_code(&lines), Some(60));
        assert_eq!(exit_code(&[]), None);
        let speed: Vec<String> = [
            "Doing AES-128-GCM ops for 1s on 16384 size blocks: 52 AES-128-GCM ops in 1.00s",
            "type             16384 bytes",
            "AES-128-GCM       851968.00k",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(
            speed_line(&speed).as_deref(),
            Some("AES-128-GCM 851968.00k")
        );
    }

    /// The images of the probe swap the CA file of the package for the one
    /// with the probe CA and add the large file; the image of the network
    /// keeps the package's.
    #[test]
    fn net_tls_images_list_their_ca_file() {
        for name in [IMAGE, STEPS_IMAGE] {
            let files = rootfs::files_of(name);
            let bundle = files.iter().find(|f| f.path == CA_BUNDLE).unwrap();
            assert_eq!(
                bundle.source.map(|s| s.file_name()).as_deref(),
                Some("bundle-with-ca.crt")
            );
            assert!(files.iter().any(|f| f.path == BIG));
            assert!(files.iter().any(|f| f.path == "/bin/curl"));
            assert!(files.iter().any(|f| f.path == "/bin/openssl"));
        }
        let files = rootfs::files_of(net::IMAGE);
        let bundle = files.iter().find(|f| f.path == CA_BUNDLE).unwrap();
        assert_eq!(
            bundle.source.map(|s| s.file_name()).as_deref(),
            Some("ca-certificates.crt")
        );
        assert!(!files.iter().any(|f| f.path == BIG));
        let shell = rootfs::files_of("boot-ash-dialog.img");
        assert!(
            !shell
                .iter()
                .any(|f| f.path == "/bin/curl" || f.path == CA_BUNDLE)
        );
    }
}
