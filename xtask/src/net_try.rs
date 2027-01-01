// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The try-out image of EC2 on QEMU (`cargo xtask net-try`): `boot-aws-qemu.img`, the image of
//! the shell on EC2 (`boot-aws.img`: nginx on 80 and 443, nginx-fast on 8080 through the switch,
//! Dropbear, `pkg`, the page written at boot) with init's table `table-aws-qemu`, the services
//! of the AWS table over virtio-net and the PL011. QEMU's user network stands for the VPC: its
//! ports 22, 80, 443 and 8080 and every other port of the scan below are forwarded from the host.
//!
//! The image has no metadata service to ask for the key of the instance, so its `ec2-key` writes
//! a key the probe made (net-ec2-key is the probe of the real one), and its official repository is
//! the mirror of the probe (`tools/pkg-mirror.py`, the probe CA in the certificate file, the
//! development root in the keys), as in `pkg-probe`.
//!
//! The steps:
//!
//! 0. The image check (`check_files`, the plan's security floor) on both images: no file in
//!    `/etc/dropbear`, every entry of `/etc/shadow` locked with `!`, no private key anywhere
//!    (no file named as one, no PEM or OpenSSH private key in a file of text, none in any file of
//!    the built image), the boot script starts nothing but the five servers' scripts and none of
//!    them starts BusyBox `httpd` or `telnetd`, and the settings of nginx name no port besides
//!    80, 443 and 8080.
//! 1. The console says, once the boot script has run: the SSH host key line, the page written,
//!    the certificate, nginx on 80 and 443, nginx-fast on 8080.
//! 2. The page: the same bytes on 80, 443 (TLS 1.3, the certificate the instance made) and 8080
//!    and in `/www/index.html`, with what the plan says it must tell.
//! 3. A login with the probe key; the host key the client saw is the one the console named; the
//!    private key and certificate of nginx were made on the instance (the key is `-rw-------`).
//! 4. `pkg update` and `pkg search` against the mirror of the probe.
//! 5. The processes: dropbear, nginx and nginx-fast run, `httpd` and `telnetd` do not.
//! 6. The scan: of the ports of the host's forwards (1 to 1 024, 8 000 to 8 199 and a few usual
//!    ones) only 22, 80, 443 and 8080 keep a connection open.
//! 7. The console shows no fault.
//! 8. The data volume (`persist`, also `cargo xtask net-try persist` alone): the same image on
//!    EFI's machine with a second NVMe controller that stands for the second EBS volume. The first
//!    boot formats it and keeps the host key, the second boot of the same file mounts it and
//!    serves the same key; with no controller the record is left out and the key is new; a
//!    controller with another serial number over a blank-looking file is left alone.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::net_ssh::{Client, host_ssh, run_for};
use crate::qemu::{Forward, Proto};
use crate::rootfs::{RootFile, Source};
use crate::{
    Artifacts, BOOT_PROFILE, SERVICES_STARTED, busybox_build, efi, keys, nano_build, packages,
    pkg_probe, probe_ca, probe_kernel, qemu, relibc, rootfs, symbolize,
};

pub(crate) mod sched_load;

/// The image of the run.
pub const IMAGE: &str = "boot-aws-qemu.img";
/// The image of EC2, which the image check covers as well.
pub const AWS_IMAGE: &str = "boot-aws.img";

/// The ports that answer on the instance.
pub(crate) const OPEN: [u16; 4] = [22, 80, 443, 8080];
/// The port of the mirror of the probe (the image names it, `pkg_probe::official_address`).
const MIRROR_PORT: u16 = 8443;

/// The boot scripts the list of `/etc/rc` may name: the servers' and helpers' of the image, and
/// `layer-time`, which only the image of the measurement of the layered root has (`aws image
/// --layered`), and `layer-cli`, which only the image of the probe of the command `layer` has
/// (`cargo xtask layer-cli`); the list skips a script the image has no file for.
const SCRIPTS: [&str; 9] = [
    "ec2-key",
    "boot-key",
    "ntpd",
    "dropbear",
    "landing",
    "web",
    "fast",
    "layer-time",
    "layer-cli",
];
/// Programs that listen on a port when started, which no boot script of the image runs.
const FORBIDDEN: [&str; 7] = [
    "httpd", "telnetd", "inetd", "ftpd", "tftpd", "dnsd", "udhcpd",
];

/// A console line wait: the boot script of the image runs after the services started and the
/// lease came, with the certificate made on an emulated CPU.
pub(crate) const BOOT_WITHIN: Duration = Duration::from_secs(300);
/// One login or one command through `ssh`.
pub(crate) const SSH_WITHIN: Duration = Duration::from_secs(240);
/// `pkg update` over TLS on an emulated CPU.
const PKG_WITHIN: Duration = Duration::from_secs(300);
/// The whole run.
const RUN_WITHIN: Duration = Duration::from_secs(1500);
/// How long a connection of the scan is watched: a closed port shuts it at once.
const SCAN_WINDOW: Duration = Duration::from_secs(5);
/// The second look at a port the first found open, at a slow guest.
const SCAN_RECHECK: Duration = Duration::from_secs(20);

// ---- the key of the probe ----------------------------------------------------------------

/// The public key line `ec2-key` of the image writes where nothing runs: a fixed one of the right
/// form (the key of a run is `net_ssh::run_key`'s).
const PLACEHOLDER_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA placeholder";

/// The script that stands for `ec2-key` in the image of the run: it writes the key of the run as
/// the metadata of an instance would give it (the placeholder while no run has made its key).
///
/// The text depends on the key of the run at the moment of the call and on nothing else: nothing is kept for the
/// life of the process, because a job that asked for the script before `run_key` made the key (the
/// image of `layer-cli` is made from the list of this image, `rootfs::layered`) would otherwise fix
/// the placeholder for `net-try`, which runs in the same process.
pub fn key_script() -> &'static [u8] {
    key_script_for(crate::net_ssh::run_key_line().as_deref())
}

/// The script for `key` (None: the placeholder). One text is made for each key and kept, so the
/// calls with one key give one slice, and a call with another key gives its own script.
pub fn key_script_for(key: Option<&str>) -> &'static [u8] {
    static SCRIPTS: std::sync::Mutex<Vec<(String, &'static [u8])>> =
        std::sync::Mutex::new(Vec::new());
    let key = key.unwrap_or(PLACEHOLDER_KEY);
    let mut scripts = SCRIPTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, bytes)) = scripts.iter().find(|(k, _)| k == key) {
        return bytes;
    }
    let text = crate::net_ssh::key_script_text(key, "");
    let bytes: &'static [u8] = Box::leak(text.into_bytes().into_boxed_slice());
    scripts.push((key.to_owned(), bytes));
    bytes
}

/// The script of an image that has no login to a key of a run (the probe `layer-cli`): the
/// placeholder key, whatever the key of the run is.
pub fn placeholder_key_script() -> &'static [u8] {
    key_script_for(None)
}

// ---- the image check ---------------------------------------------------------------------

/// The bytes of a file of text of the image.
fn bytes_of<'a>(files: &'a [RootFile], path: &str) -> Option<&'a [u8]> {
    files
        .iter()
        .find(|f| f.path == path)
        .and_then(|f| match f.source {
            Some(Source::Bytes(_, bytes)) => Some(bytes),
            _ => None,
        })
}

/// Whether `bytes` hold the head of a private key: a PEM block (`-----BEGIN ... PRIVATE KEY-----`)
/// or the magic of an OpenSSH key file.
pub fn holds_private_key(bytes: &[u8]) -> bool {
    const BEGIN: &[u8] = b"-----BEGIN ";
    if bytes.windows(15).any(|w| w == b"openssh-key-v1\0") {
        return true;
    }
    let mut from = 0;
    while let Some(at) = bytes[from..].windows(BEGIN.len()).position(|w| w == BEGIN) {
        let start = from + at + BEGIN.len();
        let head = &bytes[start..bytes.len().min(start + 40)];
        let label = head.split(|&b| b == b'-').next().unwrap_or(&[]);
        if label.ends_with(b"PRIVATE KEY") {
            return true;
        }
        from = start;
    }
    false
}

/// The ports a settings file of nginx listens on: the number after each `listen`.
fn listen_ports(text: &str) -> Vec<u16> {
    text.lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            (words.next() == Some("listen")).then(|| words.next())?
        })
        .filter_map(|w| {
            w.trim_end_matches(';')
                .rsplit(':')
                .next()
                .and_then(|p| p.parse().ok())
        })
        .collect()
}

/// The words of a script that are not in its comments.
fn code_words(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .flat_map(|l| l.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')))
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The image check of the plan (the security floor of the try-out), on the files of an image: it
/// gives one line for each rule that holds, and an error for the first that does not.
pub fn check_files(files: &[RootFile]) -> Result<Vec<String>, String> {
    let mut report = Vec::new();

    // No key of the host: the SSH server makes its own at boot.
    let held: Vec<&str> = files
        .iter()
        .map(|f| f.path)
        .filter(|p| p.starts_with("/etc/dropbear/"))
        .collect();
    if !held.is_empty() {
        return Err(format!("the image holds files of /etc/dropbear: {held:?}"));
    }
    report.push("no file in /etc/dropbear".to_owned());

    // Every account locked.
    let shadow = bytes_of(files, "/etc/shadow").ok_or("the image has no /etc/shadow")?;
    let shadow = String::from_utf8_lossy(shadow);
    let mut accounts = 0;
    for line in shadow.lines() {
        let field = line.split(':').nth(1).unwrap_or("");
        if !field.starts_with('!') {
            return Err(format!(
                "/etc/shadow: the entry of {} is not locked with !",
                line.split(':').next().unwrap_or("?")
            ));
        }
        accounts += 1;
    }
    if accounts == 0 {
        return Err("/etc/shadow has no entry".to_owned());
    }
    report.push(format!(
        "all {accounts} entries of /etc/shadow start with !"
    ));

    // No private key: by name and by content.
    for f in files {
        let path = f.path;
        let name = path.rsplit('/').next().unwrap_or(path);
        let named = path.ends_with(".key")
            || path.ends_with(".pem")
            || path.ends_with("_key")
            || name.starts_with("id_")
            || name.contains("host_key");
        if named {
            return Err(format!("{path} is named as a private key"));
        }
        if let Some(Source::Bytes(_, bytes)) = f.source
            && holds_private_key(bytes)
        {
            return Err(format!("{path} holds a private key"));
        }
    }
    report.push("no file named as a private key, none of text holds one".to_owned());

    // The boot script starts the servers of the image and nothing else.
    let rc = bytes_of(files, "/etc/rc").ok_or("the image has no /etc/rc")?;
    let rc = String::from_utf8_lossy(rc);
    let list = rc
        .lines()
        .find_map(|l| l.trim().strip_prefix("for name in "))
        .and_then(|l| l.split(';').next())
        .ok_or("/etc/rc has no list of scripts")?;
    for name in list.split_whitespace() {
        if !SCRIPTS.contains(&name) {
            return Err(format!(
                "/etc/rc runs {name}, which is no script of the image"
            ));
        }
    }
    for f in files.iter().filter(|f| f.path.starts_with("/etc/rc.d/")) {
        let Some(Source::Bytes(_, bytes)) = f.source else {
            continue;
        };
        for word in code_words(&String::from_utf8_lossy(bytes)) {
            if FORBIDDEN.contains(&word.as_str()) {
                return Err(format!("{} starts {word}", f.path));
            }
        }
    }
    for path in ["/etc/inetd.conf", "/etc/inittab", "/etc/rc.local"] {
        if files.iter().any(|f| f.path == path) {
            return Err(format!("the image has {path}"));
        }
    }
    report.push(format!(
        "/etc/rc runs {} and no script starts httpd, telnetd or another server of BusyBox",
        list.trim()
    ));

    // The ports: the settings of nginx and the options of the SSH server.
    let mut ports = std::collections::BTreeSet::new();
    for f in files
        .iter()
        .filter(|f| f.path.starts_with("/etc/nginx/") && f.path.ends_with(".conf"))
    {
        if let Some(Source::Bytes(_, bytes)) = f.source {
            for port in listen_ports(&String::from_utf8_lossy(bytes)) {
                if !OPEN.contains(&port) {
                    return Err(format!("{} listens on port {port}", f.path));
                }
                ports.insert(port);
            }
        }
    }
    for want in [80, 443, 8080] {
        if !ports.contains(&want) {
            return Err(format!("no settings of nginx listen on {want}"));
        }
    }
    let dropbear = bytes_of(files, "/etc/rc.d/dropbear").ok_or("the image has no rc.d/dropbear")?;
    let dropbear = String::from_utf8_lossy(dropbear);
    // The options of the server are the words of the line `args=...`.
    let args = dropbear
        .lines()
        .find(|l| l.starts_with("args="))
        .ok_or("/etc/rc.d/dropbear has no line of options")?;
    if code_words(args).iter().any(|w| w == "-p") {
        return Err("/etc/rc.d/dropbear gives the server a port (-p)".to_owned());
    }
    report.push("nginx listens on 80, 443 and 8080, the SSH server on its own port 22".to_owned());
    Ok(report)
}

/// The check on the files of the image `name` as the table lists them.
pub fn check_image(name: &str) -> Result<Vec<String>, String> {
    check_files(&rootfs::files_of(name)).map_err(|e| format!("{name}: {e}"))
}

/// The check of the built image: no file of its container holds a private key.
pub(crate) fn check_built(path: &Path) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let image =
        bootimg::BootImage::parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut files = 0;
    for f in image.files() {
        if holds_private_key(f.data) {
            return Err(format!(
                "{}: the file {:?} of the image holds a private key",
                path.display(),
                f.name
            ));
        }
        files += 1;
    }
    println!(
        "net-try: none of the {files} files of the built image holds a private key ({} bytes)",
        bytes.len()
    );
    Ok(())
}

/// The notices of every package of the image `name` are in the built image at `path`.
pub fn check_notices(path: &Path, name: &str) -> Result<(), String> {
    // A package with no file of its own (pcre2, musl-fts) has its notices in the packages linked
    // with it, as `rootfs::layered` has it.
    let all: Vec<_> = packages::of_image(name)?
        .into_iter()
        .filter(|p| !(p.files.is_empty() && p.dirs.is_empty()))
        .collect();
    for package in &all {
        crate::notices::image_has_package_notices(path, name, &package.name)?;
    }
    println!(
        "net-try: the built {name} holds the notices of all {} of its packages",
        all.len()
    );
    Ok(())
}

/// The gate of the image of EC2: the image check on its lists and on the built image, and the
/// notices of its packages. `aws image` runs it before the disk is registered.
pub fn gate_aws_image(path: &Path) -> Result<(), String> {
    for line in check_image(AWS_IMAGE)? {
        println!("aws: {AWS_IMAGE}: {line}");
    }
    check_built(path)?;
    check_notices(path, AWS_IMAGE)
}

// ---- the clients -------------------------------------------------------------------------

/// `n` free ports of the host, taken together so that no two are the same.
pub(crate) fn free_ports(n: usize) -> Result<Vec<u16>, String> {
    let held: Vec<TcpListener> = (0..n)
        .map(|_| TcpListener::bind("127.0.0.1:0").map_err(|e| format!("a free port: {e}")))
        .collect::<Result<_, _>>()?;
    held.iter()
        .map(|l| l.local_addr().map(|a| a.port()).map_err(|e| e.to_string()))
        .collect()
}

/// A GET of `/` over plain HTTP: the status line and the body.
fn http_get(port: u16) -> Result<(String, Vec<u8>), String> {
    let address: SocketAddr = ([127, 0, 0, 1], port).into();
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(30))
        .map_err(|e| format!("port {port}: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(120)))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(b"GET / HTTP/1.0\r\nHost: probe\r\n\r\n")
        .map_err(|e| format!("port {port}: {e}"))?;
    let mut reply = Vec::new();
    stream
        .read_to_end(&mut reply)
        .map_err(|e| format!("port {port}: {e}"))?;
    let split = reply
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| format!("port {port}: no end of the head in {} bytes", reply.len()))?;
    let head = String::from_utf8_lossy(&reply[..split]).into_owned();
    let status = head.lines().next().unwrap_or("").to_owned();
    Ok((status, reply[split + 4..].to_vec()))
}

/// The body of the answer `answer` of an HTTP/1.1 server to a request with `Connection: close`
/// (a status 200 and a head that ends at the first empty line).
fn http1_body(answer: &[u8]) -> Result<Vec<u8>, String> {
    let cut = answer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("the answer has no end of head")?;
    let head = String::from_utf8_lossy(&answer[..cut]);
    if !head.starts_with("HTTP/1.1 200") {
        return Err(format!(
            "the answer on 443 starts with {:?}",
            head.lines().next()
        ));
    }
    if head.to_ascii_lowercase().contains("transfer-encoding") {
        return Err("the answer on 443 is chunked".to_owned());
    }
    Ok(answer[cut + 4..].to_vec())
}

/// `https_get` with `openssl s_client` (TLS 1.3 only, the certificate of the instance is not
/// checked): the body, and the version HTTP/1.1 the request speaks.
fn https_get_openssl(port: u16) -> Result<(Vec<u8>, String), String> {
    let mut child = Command::new("openssl")
        .args(["s_client", "-quiet", "-tls1_3", "-connect"])
        .arg(format!("127.0.0.1:{port}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("openssl: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("no stdin of openssl")?
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .map_err(|e| format!("openssl: {e}"))?;
    let out = child
        .wait_with_output()
        .map_err(|e| format!("openssl: {e}"))?;
    Ok((http1_body(&out.stdout)?, "1.1".to_owned()))
}

/// A GET of `/` over TLS 1.3 with the host's `curl`, which accepts the certificate of the
/// instance (it is self-signed): the body and the HTTP version curl negotiated.
pub(crate) fn https_get(port: u16) -> Result<(Vec<u8>, String), String> {
    let out = Command::new("curl")
        .args([
            "-sk",
            "--tlsv1.3",
            "--max-time",
            "120",
            "-w",
            "\n%{http_version}",
        ])
        .arg(format!("https://127.0.0.1:{port}/"))
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    // Exit status 4 is "not built in": the curl of macOS (SecureTransport) has no TLS 1.3. The
    // client of OpenSSL, which the other TLS probes use, makes the request.
    if out.status.code() == Some(4) {
        return https_get_openssl(port);
    }
    if !out.status.success() {
        return Err(format!(
            "curl of https://127.0.0.1:{port}/ ended with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let mut body = out.stdout;
    let cut = body
        .iter()
        .rposition(|&b| b == b'\n')
        .ok_or("curl gave no version")?;
    let version = String::from_utf8_lossy(&body[cut + 1..]).trim().to_owned();
    body.truncate(cut);
    Ok((body, version))
}

/// What the page must say (the plan's section 3, item 4, and section 1, item 6).
const PAGE_SAYS: [&str; 17] = [
    "experimental operating system",
    "microkernel written in Rust",
    "This is an experimental system",
    "Keep no secrets on it",
    "only to your own address",
    "ssh user@",
    "key pair you chose when you launched",
    "pkg update",
    "pkg search nginx",
    "pkg install htop",
    "A reboot or a stop of the instance removes them all",
    "changes each time the instance starts",
    "stays the same after a reboot and after a stop and start",
    "left out of the block device mappings",
    ":8080/",
    "<td>8080</td>",
    "nginx-fast",
];

/// The body of the page the way the guest wrote it, checked for what it must tell.
fn check_page(body: &[u8], from: &str) -> Result<(), String> {
    let text = String::from_utf8_lossy(body);
    let mut lacking = Vec::new();
    for words in PAGE_SAYS {
        if !text.contains(words) {
            lacking.push(words);
        }
    }
    if !lacking.is_empty() {
        return Err(format!("the page of {from} does not say {lacking:?}"));
    }
    for hole in ["@ADDRESS@", "@TYPE@", "@VERSION@"] {
        if text.contains(hole) {
            return Err(format!("the page of {from} still holds {hole}"));
        }
    }
    Ok(())
}

/// The guest ports the scan forwards: 1 to 1 024, 8 000 to 8 199 and the usual ones, less
/// those that answer.
fn scan_ports() -> Vec<u16> {
    let mut ports: Vec<u16> = (1..=1024).chain(8000..=8199).collect();
    ports.extend([
        2222, 3000, 3306, 5000, 5432, 6379, 8443, 9000, 9090, 9200, 27017,
    ]);
    ports.retain(|p| !OPEN.contains(p));
    ports
}

/// Whether a connection to the forwarded port stays open for `window`: QEMU takes the connection
/// at once and shuts it when the guest refuses, so a connection that lives is a port that listens.
fn stays_open(host: u16, window: Duration) -> bool {
    let address: SocketAddr = ([127, 0, 0, 1], host).into();
    let Ok(mut stream) = TcpStream::connect_timeout(&address, Duration::from_secs(10)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(window));
    let mut byte = [0u8; 1];
    match stream.read(&mut byte) {
        Ok(0) => false,
        Ok(_) => true,
        Err(e) => matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
    }
}

/// The guest ports of `forwards` that listen.
fn scan(forwards: &[(u16, u16)]) -> Vec<u16> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let open = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..32 {
            scope.spawn(|| {
                loop {
                    let at = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(&(host, guest)) = forwards.get(at) else {
                        return;
                    };
                    if stays_open(host, SCAN_WINDOW) {
                        open.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push((host, guest));
                    }
                }
            });
        }
    });
    let mut found = open
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // A guest slow to refuse shows as open the first time: look again, one at a time.
    found.retain(|&(host, _)| stays_open(host, SCAN_RECHECK));
    let mut ports: Vec<u16> = found.into_iter().map(|(_, guest)| guest).collect();
    ports.sort_unstable();
    ports
}

/// Waits up to `within` until each of `wanted` (a name for the error and a text) is in a line of
/// the console, in whatever order they come (the scripts of the image run their servers in
/// subshells): the first line of each.
pub(crate) fn console_lines(
    run: &mut qemu::Run,
    wanted: &[(&str, &str)],
    within: Duration,
) -> Result<Vec<String>, String> {
    let deadline = Instant::now() + within;
    loop {
        let found: Vec<Option<String>> = wanted
            .iter()
            .map(|(_, text)| run.lines().iter().find(|l| l.contains(text)).cloned())
            .collect();
        if found.iter().all(Option::is_some) {
            return Ok(found.into_iter().flatten().collect());
        }
        if Instant::now() > deadline {
            let missing: Vec<&str> = wanted
                .iter()
                .zip(&found)
                .filter(|(_, f)| f.is_none())
                .map(|(w, _)| w.0)
                .collect();
            return Err(format!(
                "the console did not show {missing:?} within {} s; last lines: {:?}",
                within.as_secs(),
                run.lines().iter().rev().take(12).collect::<Vec<_>>()
            ));
        }
        // Takes in what the console printed since: the wait ends at its short deadline.
        let _ = run.expect_line("more output", |_| false, Duration::from_millis(500));
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A page over plain HTTP, asked again until the server answers 200 (its worker may not have
/// bound the port yet when its line is on the console).
fn page_of(port: u16, within: Duration) -> Result<Vec<u8>, String> {
    let began = Instant::now();
    loop {
        match http_get(port) {
            Ok((status, body)) if status.contains("200") && !body.is_empty() => return Ok(body),
            other => {
                if began.elapsed() > within {
                    return Err(format!("the page on port {port} did not come: {other:?}"));
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        }
    }
}

/// The command a line of `ssh` runs on the guest, its output and status checked by the caller.
fn guest(
    client: &Client,
    key: &Path,
    command: &str,
    within: Duration,
) -> Result<crate::net_ssh::Ended, String> {
    // The key opens `user`; the commands of the run need root (`pkg`, the files of nginx), so
    // they go through `doas`.
    let mut ssh = client.command("user", Some(key), true);
    ssh.arg(format!("doas ash -c '{}'", command.replace('\'', "'\\''")));
    run_for(ssh, b"", within)
}

/// `guest`, failed when the status is not 0.
pub(crate) fn guest_ok(
    client: &Client,
    key: &Path,
    command: &str,
    within: Duration,
) -> Result<String, String> {
    let said = guest(client, key, command, within)?;
    if said.code != Some(0) {
        return Err(format!(
            "{command:?} on the guest ended with {:?}: {} {}",
            said.code,
            said.text(),
            said.stderr
        ));
    }
    Ok(said.text())
}

// ---- the run -----------------------------------------------------------------------------

/// The connections of the load step of nginx-fast. The worker holds the buffers of all the
/// answers together: with the quota of a command (32 MiB) refusals start between 200 and 250.
const FAST_WIDE: usize = 300;

/// The bytes of `/www/64k.bin`, 64 KiB from `/dev/zero`.
fn fast_wide_page() -> &'static [u8] {
    static PAGE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    PAGE.get_or_init(|| vec![0; 65536])
}

static FILE_PROBE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn sendfile_enabled() -> bool {
    std::env::var("STAFETO_FAST_SENDFILE").as_deref() == Ok("1")
}

pub(crate) fn file_probe() -> bool {
    FILE_PROBE.load(std::sync::atomic::Ordering::Relaxed)
}

fn file_bytes(first: &[u8], next: &[u8]) -> Result<(), String> {
    let mut expected = vec![b'0'; 65536];
    if first != expected {
        return Err("mixed file generations".into());
    }
    expected[65535] = b'X';
    if next != expected {
        return Err("stale file after write".into());
    }
    Ok(())
}

#[test]
fn sendfile_rejects_a_changed_tail_and_a_stale_second_response() {
    let old = vec![b'0'; 65536];
    let mut new = old.clone();
    new[65535] = b'X';
    assert!(file_bytes(&old, &new).is_ok());
    assert!(file_bytes(&new, &new).is_err());
    assert!(file_bytes(&old, &old).is_err());
    assert!(file_bytes(&old[..65535], &new).is_err());
}

fn reset_sample(line: &str) -> bool {
    let Some((_, fields)) = line.split_once("fast: file request 3 external ") else {
        return false;
    };
    let Some((count, held)) = fields.trim().split_once(" owner 3 held ") else {
        return false;
    };
    let Some(held) = held.strip_suffix(" pins 0") else {
        return false;
    };
    count.parse::<u64>().is_ok_and(|n| n > 0) && held.parse::<u64>().is_ok_and(|n| n >= 2)
}

#[test]
fn reset_requires_its_own_submission_and_release() {
    let line = "fast: file request 3 external 17 owner 3 held 2 pins 0";
    assert!(reset_sample(line));
    for (from, to) in [
        ("request 3", "request 2"),
        ("owner 3", "owner 2"),
        ("held 2", "held 1"),
        ("pins 0", "pins 1"),
        ("external 17", "external 0"),
    ] {
        assert!(!reset_sample(&line.replace(from, to)));
    }
}

fn sendfile_case(
    client: &Client,
    key: &Path,
    host: u16,
    run: &mut qemu::Run,
) -> Result<String, String> {
    let address = ([127, 0, 0, 1], host).into();
    let guest = |cmd| guest_ok(client, key, cmd, SSH_WITHIN);
    guest(
        "mkdir -p /data/www && printf '%065536d' 0 >/data/www/pin.bin && chmod 644 /data/www/pin.bin && test \"$(wc -c </data/www/pin.bin)\" -eq 65536",
    )?;
    let mut c = crate::nginx_probe::Connection::open(address, Duration::from_secs(60))?;
    let socket = c.stream();
    socket
        .write_all(b"GET /pin.bin HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut bytes = vec![0; 1024];
    socket.read_exact(&mut bytes).map_err(|e| e.to_string())?;
    let body = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("missing header")?
        + 4;
    if !bytes.starts_with(b"HTTP/1.1 200 ") || body >= bytes.len() {
        return Err("missing initial file bytes".into());
    }
    guest("printf X | dd of=/data/www/pin.bin bs=1 seek=65535 conv=notrunc")?;
    socket.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    let mut next = crate::nginx_probe::Connection::open(address, Duration::from_secs(60))?;
    file_bytes(&bytes[body..], &next.get("/pin.bin")?)?;
    // Include client startup and the first read, so a buffered console
    // line or a scaled QEMU hang guard cannot extend the release deadline.
    let began = Instant::now();
    let natural = std::env::var("STAFETO_BREAK_SENDFILE_NATURAL").as_deref() == Ok("1");
    let reset = Command::new("python3")
        .args([
            "-c",
            r#"
import socket, struct, sys
with socket.socket() as s:
    s.settimeout(30)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii',1,0))
    s.connect(('127.0.0.1', int(sys.argv[1])))
    s.sendall(b'GET /pin.bin HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
    data = s.recv(1024, socket.MSG_WAITALL)
    if len(data)!=1024 or not data.startswith(b'HTTP/1.1 200 ') or not data.endswith(b'0'*128):
        sys.exit('reset before file bytes')
    if sys.argv[2] == 'natural':
        while chunk := s.recv(8192):
            data += chunk
        if data.partition(b'\r\n\r\n')[2] != b'0'*65535+b'X':
            sys.exit('incomplete natural transfer')
"#,
            &host.to_string(),
            if natural { "natural" } else { "reset" },
        ])
        .status()
        .map_err(|e| e.to_string())?;
    if !reset.success() {
        return Err("mid-send reset failed".into());
    }
    let sample = run
        .expect_line(
            "sendfile reset release",
            reset_sample,
            Duration::from_secs(2),
        )
        .map_err(|e| {
            let last = run
                .lines()
                .iter()
                .rev()
                .find(|l| l.contains("fast: file request"));
            format!("sendfile reset ownership: {last:?}: {e}")
        })?;
    let elapsed = began.elapsed();
    if elapsed > Duration::from_secs(2) {
        return Err(format!("sendfile release too late ({elapsed:?}): {sample}"));
    }
    Ok(format!(
        "old response intact, next response current, reset after first KiB in {elapsed:?}: {sample}"
    ))
}

/// `cargo xtask net-try [MACHINE]`.
pub fn command(args: &[String]) -> Result<(), String> {
    if args == ["sendfile"] {
        if !sendfile_enabled() {
            return Err("set STAFETO_FAST_SENDFILE=1 for the sendfile build".into());
        }
        FILE_PROBE.store(true, std::sync::atomic::Ordering::Relaxed);
        return run_probe(&qemu::VIRT_2G, true);
    }
    if let [first, rest @ ..] = args
        && first == "restart"
    {
        return crate::net_restart::command(rest);
    }
    if args == ["layered-pkg"] {
        return layered_pkg_probe();
    }
    if let [first, n] = args
        && first == "cores"
    {
        let n = n.parse().ok().filter(|n| (1..=8).contains(n));
        return cores_probe(n.ok_or("net-try cores takes a number from 1 to 8")?);
    }
    if args == ["walk"] {
        return home_walk();
    }
    if args == ["beside"] {
        return beside();
    }
    if args == ["rt-lend"] {
        return rt_lend(None);
    }
    if args == ["rt-lend", "break"] {
        return rt_lend_break();
    }
    let (persist_only, args) = match args {
        [first, rest @ ..] if first == "persist" => (true, rest),
        _ => (false, args),
    };
    let machine = match args {
        [] => &qemu::VIRT_2G,
        [name] => match name.as_str() {
            "tcg" => &qemu::VIRT_2G,
            other => qemu::machine(Some(&other.to_owned()))?,
        },
        _ => return Err("usage: cargo xtask net-try [persist|layered-pkg|walk] [tcg]".to_owned()),
    };
    if persist_only {
        return persist_probe(machine);
    }
    probe(machine)
}

/// Whether the boots over a data volume run under HVF (`sched-load`, which measures time).
static HVF: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// EFI's machine under HVF.
static EFI_HVF: qemu::Machine = qemu::Machine {
    name: "EFI HVF",
    machine: "virt,gic-version=3,acpi=on,highmem-ecam=off",
    cpu: "host",
    memory: "2G",
    accel: "hvf,kernel-irqchip=on",
};

/// The logins of `net-try beside`, and the time each may take. A login beside the loop takes
/// some 3 to 5 s on one CPU where a quiet one takes about 1 s under TCG (stafeto#1746); a starved
/// one waits for minutes, until dropbear's limit for a login ends it.
const BESIDE_LOGINS: u32 = 10;
const BESIDE_QUIET: Duration = Duration::from_secs(5);
const BESIDE_WITHIN: Duration = Duration::from_secs(20);
/// How long the busy loop runs before it ends by itself: more than the logins take.
const BESIDE_LOOP_SECS: u64 = 360;
/// The row runs on one CPU: with two the threads of the layer service have budgets and stand above
/// ordinary programs, with one they share the CPU round robin with them. `efi::command` asks for two, and the last `-smp` wins.
static ONE_CPU: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `cargo xtask net-try beside`: the layered image of the try-out on one CPU. A shell loop of the
/// ordinary policy computes without a pause; after each quiet time a new login lists `/proc` and
/// `/etc/passwd` (stafeto#1754). On one CPU the threads of the layer service stand level with the
/// ordinary programs and share the CPU with the loop round robin, so the logins come through with
/// or without a lend: the lend matters for a real-time client, which this row has none of. The row
/// stops at the first late login: a login that hangs keeps its connection, and `dropbear` then
/// refuses the ones after it at once, so they would say nothing more.
fn beside() -> Result<(), String> {
    one_cpu_boot("beside", None, &logins_beside_a_loop)?;
    println!(
        "net-try beside: {BESIDE_LOGINS} logins with a listing of /proc and /etc/passwd beside a busy loop, each within {} s",
        BESIDE_WITHIN.as_secs()
    );
    Ok(())
}

/// Boots the layered image of the try-out on one CPU over a blank data volume, the layer service
/// built with `fault`, and runs `session` in it.
fn one_cpu_boot(
    row: &str,
    fault: Option<&'static str>,
    session: &dyn Fn(&Client, &Path) -> Result<(), String>,
) -> Result<(), String> {
    println!("net-try: host client {}", host_ssh()?);
    let tag = fault.map_or("sound", |_| "broken");
    let dir = crate::row_lock::own(&format!("net-try-{row}-{tag}"))?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let good = crate::net_ssh::run_key()?;
    probe_ca::ensure(false)?;
    keys::dev_keys(&crate::root())?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    let mut programs = crate::aws_qemu_program_list(true, false);
    if let Some(feature) = fault {
        for p in programs.iter_mut().filter(|p| p.1 == "layerd") {
            let mut features = p.3.to_vec();
            features.push(feature);
            p.3 = Box::leak(features.into_boxed_slice());
        }
    }
    let kernel = probe_kernel(&programs)?;
    let image = image_with_programs(&programs)?;
    let esp = crate::row_lock::own(&format!("efi-disk-net-try-{row}-{tag}.raw"))?;
    let artifacts = Artifacts {
        boot_image: image,
        ..kernel.clone()
    };
    efi::make_disk(&efi::build_loader(&[])?, &artifacts, &esp)?;
    let rig = Rig {
        firmware: efi::firmware()?,
        esp,
        elf: &kernel.elf,
        good: &good,
        dir: &dir,
    };
    let volume = dir.join("volume.raw");
    qemu::store_file(&volume, VOLUME_BYTES, true)?;
    ONE_CPU.store(true, std::sync::atomic::Ordering::SeqCst);
    boot_with_volume(
        &rig,
        &Volume::Serial(DATA_SERIAL, &volume),
        row,
        &[],
        &|client, key| session(client, key).map(|()| String::new()),
    )?;
    Ok(())
}

/// How long the loop of `net-try rt-lend` runs, and the files its reader reads.
const RT_LOOP_SECS: u64 = 30;
const RT_FILES: u32 = 32;
/// The fault of the break of that row.
const RT_BREAK: &str = "break-layerd-posted-unlent";
/// What the row says when the first read came only after the loop, which the break wants.
const RT_LATE: &str = "the first read came only after the loop ended";

/// `cargo xtask net-try rt-lend [break]`: the layered image on one CPU, a loop and a reader both
/// at SCHED_RR 1 (stafeto#1758). The threads of the layer service have no budget there and stand
/// below that priority, so the reader gets its files only through the lend of its level. No login
/// falls inside the measurement: the program prints its times after the loop has ended.
fn rt_lend(fault: Option<&'static str>) -> Result<(), String> {
    one_cpu_boot("rt-lend", fault, &reads_beside_a_loop)
}

/// The break: the step that posted an order lends nothing, so a read waits for the end of the loop.
fn rt_lend_break() -> Result<(), String> {
    match rt_lend(Some(RT_BREAK)) {
        Err(e) if e.contains(RT_LATE) => {
            println!("net-try rt-lend break: {RT_BREAK} fails the row: {e}");
            Ok(())
        }
        Err(e) => Err(format!(
            "net-try rt-lend break: {RT_BREAK} failed the row at the wrong place: {e}"
        )),
        Ok(()) => Err(format!(
            "net-try rt-lend break: {RT_BREAK} did not fail the row"
        )),
    }
}

fn reads_beside_a_loop(client: &Client, key: &Path) -> Result<(), String> {
    // The program names files of the layered root, so its layer asks the layer service.
    let program = sched_load::loop_program(&["posix-crt/layer"])?;
    sched_load::put(client, key, "/tmp/rtloop", &program)?;
    // Files of the live layer: each stat and open of them is an order to the data file service.
    guest_ok(
        client,
        key,
        &format!(
            "mkdir /root/rt && i=0; while [ $i -lt {RT_FILES} ]; do echo $i >/root/rt/$i; i=$((i+1)); done; sync; ls /root/rt 2>&1 | wc -l; nproc"
        ),
        SSH_WITHIN,
    )
    .and_then(|said| match said.trim() {
        said if said.split_whitespace().eq([RT_FILES.to_string().as_str(), "1"]) => Ok(()),
        other => Err(format!(
            "net-try rt-lend: wanted {RT_FILES} files and one CPU, got {other:?}"
        )),
    })?;
    let said = guest_ok(
        client,
        key,
        &format!("/tmp/rtloop lent {RT_LOOP_SECS} /root/rt {RT_FILES}"),
        SSH_WITHIN,
    )?;
    let number = |after: &str| {
        said.lines()
            .filter(|l| l.starts_with("lent: "))
            .find_map(|l| l.split_once(after))
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .and_then(|n| n.parse::<u64>().ok())
            .ok_or_else(|| format!("net-try rt-lend: no \"{after}\" in {said:?}"))
    };
    let (held, first, last) = (
        number("held the CPU ")?,
        number("the first at ")?,
        number("the last at ")?,
    );
    println!(
        "net-try rt-lend: the loop held the CPU {held} ms of {} ms; {RT_FILES} reads, the first at {first} ms, the last at {last} ms",
        RT_LOOP_SECS * 1000
    );
    let ran = RT_LOOP_SECS * 1000;
    if held < ran / 2 {
        return Err(format!(
            "net-try rt-lend: the loop held the CPU {held} ms of {ran} ms only"
        ));
    }
    if first >= ran {
        return Err(format!("net-try rt-lend: {RT_LATE}: at {first} ms"));
    }
    if last > ran / 2 {
        return Err(format!(
            "net-try rt-lend: the last read came at {last} ms, over half of the {ran} ms of the loop"
        ));
    }
    Ok(())
}

/// Says whether the listing of a login holds the file and at least one process of `/proc`.
fn lists_both(listed: &str) -> bool {
    listed.lines().any(|l| l == "/etc/passwd") && listed.lines().any(|l| l.parse::<u32>().is_ok())
}

fn logins_beside_a_loop(client: &Client, key: &Path) -> Result<(), String> {
    // The command writes no file: a new name would start a write of COMPOSITION, and a layer
    // service that waits for that write looks at its reasons in every step.
    let loop_number = guest_ok(
        client,
        key,
        &format!(
            "nproc; sh -c 'while :; do :; done' </dev/null >/dev/null 2>&1 & p=$!; (sleep {BESIDE_LOOP_SECS}; kill $p) </dev/null >/dev/null 2>&1 & echo $p"
        ),
        SSH_WITHIN,
    )?;
    let Some(loop_number) = loop_number.trim().strip_prefix("1\n") else {
        return Err(format!(
            "net-try beside: the guest has to have one CPU: {loop_number:?}"
        ));
    };
    for i in 1..=BESIDE_LOGINS {
        std::thread::sleep(BESIDE_QUIET);
        let began = Instant::now();
        let mut ssh = client.command("user", Some(key), true);
        // `ls` ends with an error when a process ends between the reading of `/proc` and the look
        // at its name, so the row judges what was listed and leaves the status of `ls` out.
        ssh.arg("ls /proc /etc/passwd 2>/dev/null; true")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = ssh.spawn().map_err(|e| format!("ssh: {e}"))?;
        let mut ended = None;
        while ended.is_none() && began.elapsed() < BESIDE_WITHIN {
            std::thread::sleep(Duration::from_millis(20));
            ended = child.try_wait().map_err(|e| format!("ssh: {e}"))?;
        }
        let _ = child.kill();
        let _ = child.wait();
        // The listing is some hundreds of bytes, which the pipe holds until the client ends.
        let mut listed = String::new();
        if let (Some(_), Some(mut out)) = (ended, child.stdout.take()) {
            std::io::Read::read_to_string(&mut out, &mut listed)
                .map_err(|e| format!("ssh: {e}"))?;
        }
        match ended {
            Some(code) if code.success() && !lists_both(&listed) => {
                return Err(format!(
                    "net-try beside: login {i} did not list /etc/passwd and the processes: {listed:?}"
                ));
            }
            Some(code) if code.success() => println!(
                "net-try beside: login {i} came through in {} ms",
                began.elapsed().as_millis()
            ),
            Some(code) => return Err(format!("net-try beside: login {i} ended with {code}")),
            None => {
                return Err(format!(
                    "net-try beside: login {i} of {BESIDE_LOGINS} beside a busy loop did not come through within {} s",
                    BESIDE_WITHIN.as_secs()
                ));
            }
        }
    }
    // The loop ran through every login: without it the logins say nothing.
    // `ps` names the loop `busybox` like the shells, so its number is asked.
    guest_ok(client, key, &format!("kill -0 {loop_number}"), SSH_WITHIN).map_err(|e| {
        format!("net-try beside: the busy loop was gone before the logins ended: {e}")
    })?;
    Ok(())
}

/// The CPUs of the boots of `net-try cores`; 0 for every other run.
static CORES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// `cargo xtask net-try cores N`: the placement of `aws bench --cores` tried on QEMU with N
/// CPUs (stafeto#1283). The image is the try-out's with `all-cpus`, as `aws image --all-cpus`
/// builds it for EC2, booted from the EFI loader with a data volume (the layered root takes the
/// settings on it, as on EC2); `tools/aws/prep-fast-cores.sh` runs over SSH as the bench runs it,
/// the page of port 8080 is asked for in a loop, and the busy time of each CPU is read before and
/// after. The numbers of an emulator say nothing about speed.
fn cores_probe(n: u32) -> Result<(), String> {
    // SAFETY: xtask is single-threaded here, before the lists of the image are made.
    unsafe { std::env::set_var("STAFETO_ALL_CPUS", "1") };
    CORES.store(n, std::sync::atomic::Ordering::SeqCst);
    println!("net-try: host client {}", host_ssh()?);
    let dir = crate::row_lock::own("net-try-cores")?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let good = crate::net_ssh::run_key()?;
    // The image of the try-out names the probe's authority among its certificates.
    probe_ca::ensure(false)?;
    keys::dev_keys(&crate::root())?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    let kernel = probe_kernel(&crate::aws_qemu_program_list(true, false))?;
    let image = build_image(true)?;
    let esp = crate::row_lock::own("efi-disk-net-try-cores.raw")?;
    let artifacts = Artifacts {
        boot_image: image,
        ..kernel.clone()
    };
    efi::make_disk(&efi::build_loader(&[])?, &artifacts, &esp)?;
    let rig = Rig {
        firmware: efi::firmware()?,
        esp,
        elf: &kernel.elf,
        good: &good,
        dir: &dir,
    };
    let volume = dir.join("volume.raw");
    qemu::store_file(&volume, VOLUME_BYTES, true)?;
    let http = free_ports(1)?[0];
    let booted = boot_forwarded(
        &rig,
        &Volume::Serial(DATA_SERIAL, &volume),
        "cores",
        &[("nginx-fast", "fast: nginx-fast on 8080")],
        Some(http),
        &|client, key, _| {
            let page = page_of(http, BOOT_WITHIN)?;
            // `guest_ok` runs its command as root in a shell of its own, as the bench's
            // `doas sh -s` does.
            let script = include_str!("../../tools/aws/prep-fast-cores.sh");
            let said = guest_ok(client, key, script, SSH_WITHIN)?;
            print!("{said}");
            if !said.contains(&format!("placement: ok: {n} CPUs")) {
                return Err("the script did not report its placement".into());
            }
            let stat = "grep '^cpu' /proc/stat";
            let before = guest_ok(client, key, stat, SSH_WITHIN)?;
            let until = Instant::now() + Duration::from_secs(20);
            let answered: u32 = std::thread::scope(|scope| {
                let loads: Vec<_> = (0..16)
                    .map(|_| {
                        scope.spawn(move || {
                            let mut count = 0;
                            while Instant::now() < until {
                                count += u32::from(http_get(http).is_ok());
                            }
                            count
                        })
                    })
                    .collect();
                loads.into_iter().filter_map(|l| l.join().ok()).sum()
            });
            let after = guest_ok(client, key, stat, SSH_WITHIN)?;
            println!(
                "net-try: {answered} answers in 20 s on {n} CPUs, the page {} bytes",
                page.len()
            );
            println!("net-try: /proc/stat before the load\n{before}net-try: after it\n{after}");
            if page_of(http, SSH_WITHIN)? != page {
                return Err("the page changed or stopped after the load".into());
            }
            Ok(String::new())
        },
    )?;
    for line in booted.lines.iter().filter(|l| l.starts_with("fast: ")) {
        println!("{line}");
    }
    Ok(())
}

pub fn probe(machine: &'static qemu::Machine) -> Result<(), String> {
    run_probe(machine, false)
}

/// Whether `persist` runs the cases of the account files (`cargo xtask users persist`) and not
/// those of the host key.
static ACCOUNTS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `cargo xtask users persist`: two boots of the image of the try-out over one data volume; the
/// account files, the home of `user` and the host key come back at the second.
pub fn accounts_persist() -> Result<(), String> {
    ACCOUNTS.store(true, std::sync::atomic::Ordering::SeqCst);
    run_probe(&qemu::VIRT_2G, true)
}

/// `cargo xtask net-try persist`: only the cases of the data volume (`persist`), on EFI's machine.
fn persist_probe(machine: &'static qemu::Machine) -> Result<(), String> {
    run_probe(machine, true)
}

fn run_probe(machine: &'static qemu::Machine, persist_only: bool) -> Result<(), String> {
    // The table holds 1.2 GiB of quotas (the memory the try-out is sized for is a t4g.small's 2 GiB).
    if machine.ram() < 2 << 30 {
        return Err(format!(
            "net-try needs a machine of 2 GiB, {} has {}",
            machine.name, machine.memory
        ));
    }
    println!("net-try: host client {}", host_ssh()?);
    // The key of the run goes first: the script of the image that writes it is made once, from
    // the key as it is when the lists of the image are first read.
    let dir = crate::row_lock::own("net-try")?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let good = crate::net_ssh::run_key()?;
    // Step 0 on the lists, before anything is built.
    for image in [AWS_IMAGE, IMAGE] {
        for line in check_image(image)? {
            println!("net-try: {image}: {line}");
        }
    }
    relibc()?;
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    let kernel = probe_kernel(&crate::aws_qemu_program_list(true, false))?;
    // The mirror of the probe: one small base package, signed by the development keys.
    let ca = probe_ca::ensure(false)?;
    keys::dev_keys(&crate::root())?;
    let www = dir.join("www");
    let series = crate::pkg::series();
    std::fs::create_dir_all(www.join(&series)).map_err(|e| e.to_string())?;
    let repository = pkg_probe::make_repository(&dir.join("repository"), &["ncompress"], 2)?;
    pkg_probe::point_at(&www.join(&series).join("aarch64"), &repository)?;
    // The image of the main boot is the shipping one: the layered root, with no data volume.
    let image = build_image(true)?;
    if persist_only {
        return persist_cases(&kernel, &dir, &good);
    }
    let mirror = pkg_probe::Mirror::start(
        &www,
        MIRROR_PORT,
        &ca.join("host-a.crt"),
        &ca.join("host-a.key"),
        None,
    )?;

    // The forwards: the four ports of the instance, and every port the scan looks at.
    let scanned = scan_ports();
    let host_ports = free_ports(OPEN.len() + scanned.len())?;
    let mut forwards: Vec<Forward> = Vec::new();
    for (host, guest) in host_ports.iter().zip(OPEN.iter().chain(scanned.iter())) {
        forwards.push(Forward {
            proto: Proto::Tcp,
            host: *host,
            guest: *guest,
        });
    }
    let port_of = |guest: u16| {
        forwards
            .iter()
            .find(|f| f.guest == guest)
            .map(|f| f.host)
            .expect("a forwarded port")
    };
    let (ssh_port, http, https, fast) = (port_of(22), port_of(80), port_of(443), port_of(8080));
    let client = Client {
        port: ssh_port,
        dir: dir.to_path_buf(),
    };

    let mut cmd = qemu::on_cpus(2, || qemu::command(machine, &kernel.image, Some(&image)));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net_on(machine, &forwards));
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let started = Instant::now();
    let talked = (|| {
        // 1. The console after the boot script.
        let lines = console_lines(
            &mut run,
            &[
                ("the end of the start of the services", SERVICES_STARTED),
                ("the lease", "net: lease "),
                (
                    "the key of the probe",
                    "ec2-key: the key of the probe is placed",
                ),
                ("the SSH host key", "ssh: host key SHA256:"),
                ("the page", "landing: page written for "),
                ("the certificate", "web: certificate "),
                ("nginx", "web: nginx on 80 and 443"),
                ("nginx-fast", "fast: nginx-fast on 8080"),
                ("the seed of the entropy service", "entropy: seeded"),
            ],
            BOOT_WITHIN,
        )?;
        for line in &lines[2..] {
            println!("net-try: the console says {:?}", line.trim());
        }
        let fingerprint = format!(
            "SHA256:{}",
            lines[3].split_once("SHA256:").map_or("", |(_, f)| f).trim()
        );

        // 2. The page on the three ports.
        let page = page_of(http, BOOT_WITHIN)?;
        println!("net-try: port 80 answers 200 with {} bytes", page.len());
        check_page(&page, "port 80")?;
        let (tls, version) = https_get(https)?;
        if tls != page {
            return Err(format!(
                "the page on 443 ({} bytes) is not the page on 80 ({} bytes)",
                tls.len(),
                page.len()
            ));
        }
        println!(
            "net-try: port 443 (TLS 1.3, the certificate of the instance, HTTP version {version}) gives the same page"
        );
        let fast_page = page_of(fast, BOOT_WITHIN)?;
        if fast_page != page {
            return Err(format!(
                "port 8080 answered {} bytes, wanted the page of 80 ({} bytes)",
                fast_page.len(),
                page.len()
            ));
        }
        println!("net-try: port 8080 (nginx-fast through the switch) gives the same page");

        // 3. The login, the host key, the files of the instance.
        let said = guest(&client, &good, "echo ssh-ok-$((6*7)); id -u", SSH_WITHIN)?;
        // `guest` runs the command as root through `doas` after a login as `user`: the id is 0.
        if said.code != Some(0)
            || !said.text().contains("ssh-ok-42")
            || !said.text().contains("\n0")
        {
            return Err(format!(
                "the login with the key gave {:?}: {:?} {:?}",
                said.code,
                said.text(),
                said.stderr
            ));
        }
        println!("net-try: the login with the probe key runs a command");
        // The shipping image on a machine with no data volume: df answers for the root
        // (stafeto#1678) and /data is not listed.
        let mounts = guest_ok(&client, &good, "df && cat /proc/mounts", SSH_WITHIN)?;
        if !mounts.lines().any(|l| l.ends_with("% /")) || mounts.contains(" /data ") {
            return Err(format!(
                "with no volume df and /proc/mounts said {mounts:?}"
            ));
        }
        println!("net-try: df answers for the root of a machine with no data volume");
        let mut ssh = client.command("root", Some(&good), true);
        ssh.arg("echo root-in");
        let root = run_for(ssh, b"", SSH_WITHIN)?;
        if root.code == Some(0) || root.text().contains("root-in") {
            return Err(format!("root logged in over SSH: {:?}", root.text()));
        }
        println!("net-try: a login as root with the probe key is refused");
        let known = Command::new("ssh-keygen")
            .arg("-l")
            .arg("-f")
            .arg(dir.join("known_hosts"))
            .output()
            .map_err(|e| format!("ssh-keygen: {e}"))?;
        let known = String::from_utf8_lossy(&known.stdout).into_owned();
        if !known.contains(&fingerprint) {
            return Err(format!(
                "the client saw {known:?}, the console said {fingerprint}"
            ));
        }
        println!("net-try: the host key the client saw is the one the console named");
        let guest_page = guest(&client, &good, "cat /www/index.html", SSH_WITHIN)?;
        if guest_page.stdout != page {
            return Err("/www/index.html on the guest is not the page the ports gave".to_owned());
        }
        let listing = guest_ok(
            &client,
            &good,
            "ls -l /etc/nginx/server.key /etc/nginx/server.crt /etc/dropbear/dropbear_ed25519_host_key; openssl x509 -in /etc/nginx/server.crt -noout -subject -enddate",
            SSH_WITHIN,
        )?;
        let key_line = listing
            .lines()
            .find(|l| l.ends_with("/etc/nginx/server.key"))
            .ok_or_else(|| format!("no server.key on the guest: {listing:?}"))?;
        if !key_line.starts_with("-rw-------") {
            return Err(format!(
                "the key of nginx is not private to root: {key_line:?}"
            ));
        }
        let host_line = listing
            .lines()
            .find(|l| l.ends_with("/etc/dropbear/dropbear_ed25519_host_key"))
            .ok_or_else(|| format!("no host key on the guest: {listing:?}"))?;
        if !host_line.starts_with("-rw-------") {
            return Err(format!(
                "the host key of SSH is not private to root: {host_line:?}"
            ));
        }
        if !listing.contains("stafeto") {
            return Err(format!("the certificate is missing: {listing:?}"));
        }
        println!(
            "net-try: the key and the certificate of nginx and the host key of SSH were made on the instance, the key is -rw-------"
        );

        // The worker of nginx-fast under its grant of quota (192 MiB): a file of 64 KiB on
        // `FAST_WIDE` connections at once, which a worker with the quota of a command cannot
        // hold.
        guest_ok(
            &client,
            &good,
            "dd if=/dev/zero of=/www/64k.bin bs=1024 count=64",
            SSH_WITHIN,
        )?;
        let (opened, answered) = crate::fast_nginx::wide(
            SocketAddr::from(([127, 0, 0, 1], fast)),
            FAST_WIDE,
            "/64k.bin",
            fast_wide_page(),
        )?;
        println!(
            "net-try: {FAST_WIDE} connections at once on 8080, each with 64 KiB: opened in {} ms, answered in {} ms",
            opened.as_millis(),
            answered.as_millis()
        );

        // 4. The package manager against the mirror of the probe.
        // As root through `doas` over SSH: the loader verifies the package session of the
        // set-user-ID `doas` and of the `pkg` it starts.
        let updated = guest_ok(&client, &good, "pkg update 2>&1", PKG_WITHIN)?;
        if !updated.contains("serial 2") {
            return Err(format!("pkg update said {updated:?}, wanted serial 2"));
        }
        let found = guest_ok(&client, &good, "pkg search compress 2>&1", SSH_WITHIN)?;
        if !found.contains("ncompress") {
            return Err(format!("pkg search compress said {found:?}"));
        }
        println!(
            "net-try: doas pkg update (serial 2) and doas pkg search compress find ncompress over SSH"
        );

        // 5. The processes.
        let names = guest_ok(
            &client,
            &good,
            "for p in /proc/[0-9]*; do c=$(tr '\\0' ' ' < $p/cmdline 2>/dev/null); echo \"proc $c\"; done",
            SSH_WITHIN,
        )?;
        let running = |name: &str| {
            names.lines().any(|l| {
                l.strip_prefix("proc ")
                    .and_then(|c| c.split_whitespace().next())
                    .is_some_and(|c| c.rsplit('/').next() == Some(name))
            })
        };
        for name in ["dropbear", "nginx", "nginx-fast"] {
            if !running(name) {
                return Err(format!("no process named {name}: {names:?}"));
            }
        }
        for name in FORBIDDEN {
            if running(name) {
                return Err(format!("a process named {name} runs"));
            }
        }
        println!(
            "net-try: dropbear, nginx and nginx-fast run; httpd, telnetd and the other servers of BusyBox do not"
        );

        // 6. The scan.
        let pairs: Vec<(u16, u16)> = forwards
            .iter()
            .filter(|f| !OPEN.contains(&f.guest))
            .map(|f| (f.host, f.guest))
            .collect();
        let began = Instant::now();
        let open = scan(&pairs);
        if !open.is_empty() {
            return Err(format!(
                "these ports of the guest keep a connection: {open:?}"
            ));
        }
        // The same look at the four that answer, so that a scan that sees nothing is no pass.
        for port in OPEN {
            if !stays_open(port_of(port), Duration::from_secs(3)) {
                return Err(format!("port {port} shuts the connection of the scan"));
            }
        }
        println!(
            "net-try: of {} ports scanned ({} s) none listens; 22, 80, 443 and 8080 do",
            pairs.len(),
            began.elapsed().as_secs()
        );
        Ok::<(), String>(())
    })();
    let output = run.stop();
    symbolize::backtrace(&output.lines, &kernel.elf);
    drop(mirror);
    talked?;
    if output.lines.iter().any(|line| {
        line.contains("process fault:")
            || line.contains("KERNEL PANIC")
            || line.contains("out of memory")
            || line.contains("init: net ended: fault")
    }) {
        return Err("the try-out image faulted".into());
    }
    let elapsed = started.elapsed();
    if elapsed > RUN_WITHIN {
        return Err(format!(
            "the run took {:.0} s, past {} s",
            elapsed.as_secs_f64(),
            RUN_WITHIN.as_secs()
        ));
    }
    println!(
        "net-try passed in {:.0} s on {}",
        elapsed.as_secs_f64(),
        machine.name
    );
    // The same images with a data volume: the host key and the accounts outlive the boot.
    persist_cases(&kernel, &dir, &good)
}

/// The image of the try-out on QEMU, plain or with the layered root (the parameter makes the list
/// of programs; no variable of the environment is read or set), checked as `run_probe` checks it.
pub(crate) fn build_image(layered: bool) -> Result<PathBuf, String> {
    image_with_programs(&crate::aws_qemu_program_list(layered, false))
}

pub(crate) fn image_with_programs(programs: &[crate::ImageProgram]) -> Result<PathBuf, String> {
    image_named(IMAGE, programs)
}

fn image_named(name: &str, programs: &[crate::ImageProgram]) -> Result<PathBuf, String> {
    let roots = pkg_probe::roots_path();
    let roots_text = roots.display().to_string();
    let image = crate::write_boot_image_files(
        name,
        programs,
        BOOT_PROFILE,
        &[("STAFETO_PKG_ROOTS", &roots_text)],
        Vec::new(),
    )?;
    check_built(&image)?;
    check_notices(&image, name)?;
    Ok(image)
}

/// The cases of the data volume: the plain image's (`persist`), then the layered image's
/// (`layered_persist`, which also boots over the volume the plain image made) and the package
/// upgrade over a copied-up file (`layered_pkg_cases`). `users persist` runs the account cases of
/// the plain image alone.
fn persist_cases(kernel: &Artifacts, dir: &Path, good: &Path) -> Result<(), String> {
    let plain = build_image(false)?;
    let Some(made) = persist(kernel, &plain, dir, good)? else {
        return Ok(());
    };
    let layered = build_image(true)?;
    layered_persist(kernel, &layered, dir, good, &made)?;
    layered_pkg_cases(kernel, &layered, dir, good)
}

/// `cargo xtask net-try layered-pkg`: the package cases alone (`layered_pkg_cases`) on the layered
/// image, in a run of their own.
fn layered_pkg_probe() -> Result<(), String> {
    let dir = crate::row_lock::own("net-try-layered")?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let good = crate::net_ssh::run_key()?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    let kernel = probe_kernel(&crate::aws_qemu_program_list(true, false))?;
    let image = build_image(true)?;
    layered_pkg_cases(&kernel, &image, &dir, &good)
}

/// `pkg upgrade` over a file of `/etc` that is already copied up into the layer of the user, with
/// the write guard of the RAM file service on. The image is the layered one (the layer service, the
/// data volume as the second NVMe controller, the mirror of the probe on the user network). The mirror
/// is on the port the image names (`MIRROR_PORT`), so the cases run after the main boot's mirror is
/// gone. Steps, over SSH as root through `doas`:
///
/// 1. `pkg install confpkg` (version 1.0: `/etc/confpkg.conf`, `/etc/confpkg.extra` and
///    `/opt/confpkg/confpkg.conf.pkg`, each `confpkg v1`), and the file reads `confpkg v1`.
/// 2. A line appended to `/etc/confpkg.conf`: the file is copied up into the layer of the user.
/// 3. The mirror serves version 2.0 (serial 3); `pkg update`, `pkg upgrade`.
/// 4. The file of the layer is kept (`confpkg v1` and the line); the files of the lower set that
///    nothing wrote, `/etc/confpkg.extra` and the twin, read `confpkg v2`.
/// 5. `pkg remove confpkg`: the file of the layer stays, the lower files go.
fn layered_pkg_cases(
    kernel: &Artifacts,
    image: &Path,
    dir: &Path,
    good: &Path,
) -> Result<(), String> {
    let (dir, good) = (&dir.join("layered-pkg"), good);
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let ca = probe_ca::ensure(false)?;
    keys::dev_keys(&crate::root())?;
    let www = dir.join("www");
    let series = crate::pkg::series();
    std::fs::create_dir_all(www.join(&series)).map_err(|e| e.to_string())?;
    let base = pkg_probe::make_repository(&dir.join("repository"), &["ncompress"], 1)?;
    let (one, two) = crate::pkg_states::conf_states(&dir.join("states"), &base)?;
    let link = www.join(&series).join("aarch64");
    pkg_probe::point_at(&link, &one)?;
    let mirror = pkg_probe::Mirror::start(
        &www,
        MIRROR_PORT,
        &ca.join("host-a.crt"),
        &ca.join("host-a.key"),
        None,
    )?;
    let firmware = efi::firmware()?;
    let loader = efi::build_loader(&[])?;
    let esp = crate::row_lock::own("efi-disk-net-try-layered.raw")?;
    let artifacts = Artifacts {
        boot_image: image.to_path_buf(),
        ..kernel.clone()
    };
    efi::make_disk(&loader, &artifacts, &esp)?;
    let volume = dir.join("data-volume.raw");
    qemu::store_file(&volume, VOLUME_BYTES, true)?;
    let rig = Rig {
        firmware,
        esp,
        elf: &kernel.elf,
        good,
        dir,
    };
    let conf = crate::pkg_states::CONF;
    let inside = |client: &Client, key: &Path| -> Result<String, String> {
        let say = |command: &str| guest_ok(client, key, command, PKG_WITHIN);
        let must = |what: &str, text: &str, wanted: &str| -> Result<(), String> {
            if text.contains(wanted) {
                Ok(())
            } else {
                Err(format!("{what}: wanted {wanted:?}, got {text:?}"))
            }
        };
        must("pkg update", &say("pkg update 2>&1")?, "serial 2")?;
        must(
            "pkg install",
            &say(&format!("pkg install {conf} 2>&1"))?,
            &format!("installed {conf} 1.0-1"),
        )?;
        let file = "/etc/confpkg.conf";
        let extra = "/etc/confpkg.extra";
        let twin = "/opt/confpkg/confpkg.conf.pkg";
        must(
            "the file as installed",
            &say(&format!("cat {file}"))?,
            "confpkg v1",
        )?;
        must(
            "the second file as installed",
            &say(&format!("cat {extra}"))?,
            "confpkg v1",
        )?;
        // A write to a file of the lower set: the copy up.
        say(&format!("echo user-edit >> {file}"))?;
        let edited = say(&format!("cat {file}"))?;
        must("the copy of the layer", &edited, "user-edit")?;
        // The upgrade under the guard.
        pkg_probe::point_at(&link, &two)?;
        must("pkg update", &say("pkg update 2>&1")?, "serial 3")?;
        must(
            "pkg upgrade",
            &say("pkg upgrade 2>&1")?,
            &format!("upgrading {conf} 1.0-1 -> 2.0-1"),
        )?;
        let kept = say(&format!("cat {file}"))?;
        if kept != edited || !kept.contains("confpkg v1") {
            return Err(format!(
                "the file of the layer changed in the upgrade: {edited:?} then {kept:?}"
            ));
        }
        // The files of the lower set that nothing wrote are the new version: the second file of
        // `/etc` (the directory the file of the layer is in) and the twin.
        must(
            "the second file of /etc after the upgrade",
            &say(&format!("cat {extra}"))?,
            "confpkg v2",
        )?;
        must(
            "the lower file after the upgrade",
            &say(&format!("cat {twin}"))?,
            "confpkg v2",
        )?;
        // The removal takes the files of the lower set and leaves the file of the layer.
        must(
            "pkg remove",
            &say(&format!("pkg remove {conf} 2>&1"))?,
            &format!("removed {conf} 2.0-1"),
        )?;
        let after = say(&format!(
            "cat {file}; ls {twin} 2>&1 || echo twin-gone; ls {extra} 2>&1 || echo extra-gone"
        ))?;
        if !after.contains("user-edit")
            || !after.contains("twin-gone")
            || !after.contains("extra-gone")
        {
            return Err(format!("after the removal: {after:?}"));
        }
        Ok(String::new())
    };
    let booted = boot_with_volume(
        &rig,
        &Volume::Serial(DATA_SERIAL, &volume),
        "layered-pkg",
        &[("the guard", "layerd: write guard of the root on")],
        &inside,
    )?;
    drop(mirror);
    if !booted.said("layerd: write guard of the root on") {
        return Err("the console never said that the write guard is on".to_owned());
    }
    println!(
        "net-try layered-pkg: pkg install, a copy up of /etc/confpkg.conf, pkg upgrade (the file of the layer kept, the lower file new) and pkg remove ran on the layered root with the guard on"
    );
    Ok(())
}

// ---- the data volume ---------------------------------------------------------------------

/// The size of the file that stands for the data volume (sparse).
const VOLUME_BYTES: u64 = 64 << 20;
/// The serial number the record `datadisk` of the image on QEMU asks for.
pub(crate) const DATA_SERIAL: &str = "stafeto-data";
/// The serial number of the boot disk, which the record never names.
const OTHER_SERIAL: &str = "stafeto-esp";
/// The line of the disk service that leaves a volume alone.
const LEFT_ALONE: &str = "nvme: datadisk is not the data volume, left alone";
/// The line of the boot script that gives the fingerprint of the host key.
const KEY_LINE: &str = "ssh: host key SHA256:";

/// Time the boot on a fresh local disk, then check persistence on the same disk.
pub fn delayed_root() -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    let mut programs = crate::aws_qemu_program_list(true, false);
    let data = programs
        .iter_mut()
        .find(|p| p.1 == "datafsd")
        .ok_or("missing datafsd")?;
    data.3 = &["probe-disk-delay"];
    let mut kernel = probe_kernel(&programs)?;
    kernel.boot_image = image_with_programs(&programs)?;
    let firmware = efi::firmware()?;
    let loader = efi::build_loader(&[])?;
    let dir = crate::target_dir().join(format!("disk-delay-{}", crate::unique_id()));
    std::fs::create_dir(&dir).map_err(|e| e.to_string())?;
    let esp = dir.join("esp.raw");
    let disk = dir.join("data.raw");
    efi::make_disk(&loader, &kernel, &esp)?;
    qemu::store_file(&disk, VOLUME_BYTES, true)?;
    let mut first = None;
    let mut verdict = Ok(());
    for (case, volume) in [
        ("cold", "data volume formatted"),
        ("warm", "data volume mounted"),
    ] {
        let mut cmd = efi::command(
            &efi::EFI_2G,
            &firmware,
            &esp,
            true,
            &format!("disk-delay-{case}"),
        )?;
        data_drive(&mut cmd, DATA_SERIAL, &disk);
        cmd.args(qemu::net(&[]));
        let began = Instant::now();
        let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
        let result = (|| {
            run.expect_line("host key", |l| l.contains(KEY_LINE), KEY_LIMIT)?;
            let elapsed = began.elapsed();
            console_lines(
                &mut run,
                &[
                    ("volume", volume),
                    ("server", "dropbear: dropbear -F"),
                    ("guard", "layerd: write guard of the root on"),
                    ("delay", "datafs: read floor 600 us"),
                ],
                BOOT_WITHIN,
            )?;
            println!(
                "disk-delay: layered {case} boot to host key {:.3} s",
                elapsed.as_secs_f64()
            );
            // On the layered root the live layer persists the file itself.
            // Keep watching through datakey's 120 one-second checks (#994).
            if case == "cold"
                && !run.lines().iter().any(|l| l.contains(KEY_TIMEOUT))
                && let Err(e) = qemu::exact(|| {
                    run.expect_line(
                        "late host key warning",
                        |l| l.contains(KEY_TIMEOUT),
                        Duration::from_secs(125),
                    )
                })
                && !e.starts_with("timed out waiting")
            {
                return Err(e);
            }
            Ok::<_, String>(elapsed)
        })();
        let output = run.stop();
        verdict = verdict.and(boot_gate(&output.lines, result?));
        let boot = Booted {
            lines: output.lines,
            seen: String::new(),
            extra: String::new(),
        };
        let fingerprint = boot.fingerprint()?;
        if let Some(previous) = first.as_ref()
            && previous != &fingerprint
        {
            return Err("disk-delay: layered boot fingerprint changed".into());
        }
        first = Some(fingerprint);
    }
    println!("disk-delay: layered fingerprint stable after reboot");
    verdict
}

const KEY_TIMEOUT: &str = "datakey: no host key appeared";
const KEY_LIMIT: Duration = Duration::from_secs(120);

fn boot_gate(lines: &[String], elapsed: Duration) -> Result<(), String> {
    if elapsed >= KEY_LIMIT {
        return Err(format!("disk-delay: host key deadline at {elapsed:?}"));
    }
    if let Some(line) = lines.iter().find(|l| {
        l.contains(KEY_TIMEOUT)
            || l.contains("process fault:")
            || l.contains("KERNEL PANIC")
            || l.contains("; restarts in ")
    }) {
        return Err(format!("disk-delay: {line}"));
    }
    Ok(())
}

pub(crate) fn data_drive(cmd: &mut Command, serial: &str, file: &Path) {
    cmd.arg("-drive").arg(format!(
        "file={},if=none,format=raw,id=data,cache=writeback,werror=report,rerror=report",
        file.display()
    ));
    cmd.args([
        "-device",
        &format!("nvme,serial={serial},bus=pcie.0,addr=0x4,drive=data"),
    ]);
}

/// What the machine has as the second NVMe controller.
enum Volume<'a> {
    /// No second controller.
    Absent,
    /// A controller with this serial number over this file.
    Serial(&'a str, &'a Path),
}

/// One boot of the image on EFI's machine: the lines of the console, the fingerprint the client
/// saw at a login (the file `known_hosts` of `ssh_dir`), and the lines that were wanted.
struct Booted {
    lines: Vec<String>,
    seen: String,
    /// What the `inside` of the boot gave (the account probe's output).
    extra: String,
}

impl Booted {
    fn said(&self, text: &str) -> bool {
        self.lines.iter().any(|l| l.contains(text))
    }

    fn position(&self, text: &str) -> Option<usize> {
        self.lines.iter().position(|l| l.contains(text))
    }

    /// The fingerprint of the boot script's line.
    fn fingerprint(&self) -> Result<String, String> {
        let found: Vec<&str> = self
            .lines
            .iter()
            .filter_map(|l| l.split_once(KEY_LINE).map(|(_, f)| f.trim()))
            .collect();
        match found.as_slice() {
            [one] if !one.is_empty() => Ok(format!("SHA256:{one}")),
            other => Err(format!(
                "one line {KEY_LINE:?} wanted, the console has {other:?}"
            )),
        }
    }
}

/// The SHA-256 of a file as text.
fn file_sha256(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut buf = [0u8; 64];
    Ok(pkgfmt::sha::hex(&pkgfmt::sha::sha256(&bytes), &mut buf).to_string())
}

/// What every boot of `persist` shares.
struct Rig<'a> {
    firmware: efi::Firmware,
    esp: crate::row_lock::Owned,
    elf: &'a Path,
    good: &'a Path,
    dir: &'a Path,
}

/// Boots the image from `esp` on EFI's machine with `volume` as the second controller, waits for
/// the boot script's lines and `wanted`, logs in with `good` and reads the host key the client
/// saw, then stops the machine.
fn boot_with_volume(
    rig: &Rig,
    volume: &Volume,
    case: &str,
    wanted: &[(&str, &str)],
    inside: &dyn Fn(&Client, &Path) -> Result<String, String>,
) -> Result<Booted, String> {
    boot_forwarded(rig, volume, case, wanted, None, &|c, k, _| inside(c, k))
}

fn boot_forwarded(
    rig: &Rig,
    volume: &Volume,
    case: &str,
    wanted: &[(&str, &str)],
    http: Option<u16>,
    inside: &dyn Fn(&Client, &Path, &mut qemu::Run) -> Result<String, String>,
) -> Result<Booted, String> {
    let Rig {
        firmware,
        esp,
        elf,
        good,
        dir,
    } = rig;
    let ssh_dir = dir.join(format!("persist-{case}"));
    let _ = std::fs::remove_dir_all(&ssh_dir);
    std::fs::create_dir_all(&ssh_dir).map_err(|e| format!("{}: {e}", ssh_dir.display()))?;
    let port = free_ports(1)?[0];
    let mut forwards = vec![Forward {
        proto: Proto::Tcp,
        host: port,
        guest: 22,
    }];
    if let Some(host) = http {
        forwards.push(Forward {
            proto: Proto::Tcp,
            host,
            guest: 8080,
        });
    }
    let vars = format!("net-try-{case}");
    let machine = if HVF.load(std::sync::atomic::Ordering::SeqCst) {
        &EFI_HVF
    } else {
        &efi::EFI_2G
    };
    let mut cmd = efi::command(machine, firmware, esp, true, &vars)?;
    if let Volume::Serial(serial, file) = volume {
        data_drive(&mut cmd, serial, file);
    }
    let cores = CORES.load(std::sync::atomic::Ordering::SeqCst);
    if cores != 0 {
        // `net-try cores`: the places of the grant for eight workers need more than 2 GiB.
        cmd.args(["-smp", &cores.to_string(), "-m", "4G"]);
    }
    if ONE_CPU.load(std::sync::atomic::Ordering::SeqCst) {
        cmd.args(["-smp", "1"]);
    }
    cmd.args(qemu::net(&forwards));
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let client = Client {
        port,
        dir: ssh_dir.clone(),
    };
    let talked = (|| {
        let mut every = vec![
            ("the lease", "net: lease "),
            (
                "the key of the probe",
                "ec2-key: the key of the probe is placed",
            ),
            ("the SSH host key", KEY_LINE),
            ("the server", "dropbear: dropbear -F"),
            ("the free pages of init", "init: free pages "),
        ];
        every.extend_from_slice(wanted);
        console_lines(&mut run, &every, BOOT_WITHIN)?;
        // The login: the server may not listen yet when its line is on the console.
        let began = Instant::now();
        loop {
            let tried = guest(&client, good, "echo ssh-ok-$((6*7))", SSH_WITHIN);
            match &tried {
                Ok(said) if said.code == Some(0) && said.text().contains("ssh-ok-42") => break,
                Ok(said) if began.elapsed() > SSH_WITHIN => {
                    return Err(format!(
                        "no login on the case {case}: {:?} {:?} {:?}",
                        said.code,
                        said.text(),
                        said.stderr
                    ));
                }
                Err(why) if began.elapsed() > SSH_WITHIN => {
                    return Err(format!("no login on the case {case}: {why}"));
                }
                _ => std::thread::sleep(Duration::from_secs(3)),
            }
        }
        let known = Command::new("ssh-keygen")
            .arg("-l")
            .arg("-f")
            .arg(ssh_dir.join("known_hosts"))
            .output()
            .map_err(|e| format!("ssh-keygen: {e}"))?;
        let extra = inside(&client, good, &mut run)?;
        Ok((String::from_utf8_lossy(&known.stdout).into_owned(), extra))
    })();
    let output = run.stop();
    symbolize::backtrace(&output.lines, elf);
    let (seen, extra) = talked?;
    crate::ping_flood::within_allowance(&output.lines)
        .map_err(|e| format!("the case {case}: {e}"))?;
    if let Some(line) = output.lines.iter().find(|l| {
        l.contains("process fault:")
            || l.contains("KERNEL PANIC")
            || l.contains("out of memory")
            || l.contains("; restarts in ")
    }) {
        return Err(format!(
            "the case {case} faulted or restarted a service: {line}"
        ));
    }
    Ok(Booted {
        lines: output.lines,
        seen,
        extra,
    })
}

/// The cases of the data volume on the image of the try-out (the table `table-aws-qemu`, whose
/// records `datadisk`, `datafs` and `datakey` mirror EC2's): the second NVMe controller of EFI's
/// machine stands for the second EBS volume. The first boot of a blank volume formats it and
/// keeps the host key; the second boot of the same file mounts it, never formats it again, and
/// serves the same key (the console and the client say so). With no second controller the record
/// is left out and the key is new at each boot. A controller with another serial number over a
/// file that looks blank is left alone: the file's SHA-256 is the same after the boot.
fn persist(
    kernel: &Artifacts,
    image: &Path,
    dir: &Path,
    good: &Path,
) -> Result<Option<(PathBuf, String)>, String> {
    let firmware = efi::firmware()?;
    let loader = efi::build_loader(&[])?;
    let esp = crate::row_lock::own("efi-disk-net-try.raw")?;
    let artifacts = Artifacts {
        boot_image: image.to_path_buf(),
        ..kernel.clone()
    };
    efi::make_disk(&loader, &artifacts, &esp)?;
    let volume = dir.join("data-volume.raw");
    qemu::store_file(&volume, VOLUME_BYTES, true)?;
    let rig = Rig {
        firmware,
        esp,
        elf: &kernel.elf,
        good,
        dir,
    };
    if file_probe() {
        let host = free_ports(1)?[0];
        let boot = boot_forwarded(
            &rig,
            &Volume::Serial(DATA_SERIAL, &volume),
            "sendfile",
            &[("fast", "fast: nginx-fast on 8080")],
            Some(host),
            &|client, key, run| sendfile_case(client, key, host, run),
        )?;
        println!("sendfile: {}", boot.extra);
        return Ok(None);
    }
    let boot = |volume: &Volume, case: &str, wanted: &[(&str, &str)]| {
        boot_with_volume(&rig, volume, case, wanted, &|_, _| Ok(String::new()))
    };
    if ACCOUNTS.load(std::sync::atomic::Ordering::SeqCst) {
        accounts_cases(&rig, &volume, false)?;
        return Ok(None);
    }
    let kept = |b: &Booted, key: &str| -> Result<(), String> {
        if !b.seen.contains(key) {
            return Err(format!(
                "the client saw {:?}, the console said {key}",
                b.seen
            ));
        }
        Ok(())
    };

    // 1. A blank volume: formatted, the key kept.
    let first = boot(
        &Volume::Serial(DATA_SERIAL, &volume),
        "first",
        &[
            ("the key kept", "datakey: host key saved to /data"),
            ("the volume formatted", "data volume formatted"),
        ],
    )?;
    if !first.said("datakey: no host key on /data") {
        return Err("the first boot did not find a blank volume".into());
    }
    let before = first.fingerprint()?;
    kept(&first, &before)?;
    println!(
        "net-try persist: the first boot formatted the blank volume and kept the host key ({before})"
    );
    let free_first = first
        .lines
        .iter()
        .find(|l| l.contains("init: free pages "))
        .cloned()
        .unwrap_or_default();

    // 2. The same file: mounted, never formatted again, the same key served.
    let second = boot(
        &Volume::Serial(DATA_SERIAL, &volume),
        "second",
        &[
            ("the key restored", "datakey: host key restored from /data"),
            ("the volume mounted", "datafs: data volume mounted"),
        ],
    )?;
    if second.said("data volume formatted") || second.said("datakey: no host key") {
        return Err("the second boot formatted the volume or found no key".into());
    }
    let after = second.fingerprint()?;
    if before != after {
        return Err(format!(
            "the host key changed between two boots of one volume: {before} then {after}"
        ));
    }
    kept(&second, &before)?;
    let order = (
        second.position("datakey: host key restored from /data"),
        second.position(KEY_LINE),
        second.position("dropbear: dropbear -F"),
    );
    match order {
        (Some(restored), Some(key), Some(server)) if restored < key && key < server => {}
        other => {
            return Err(format!(
                "the server did not start with the restored key, the lines stand at {other:?}"
            ));
        }
    }
    println!(
        "net-try persist: the second boot of the same volume mounted it, formatted nothing, and Dropbear served the same key ({after}) on the console and to the client"
    );

    // 3. No second controller: the record is left out, the key is new.
    // The image has a data service and the machine no volume: df answers (stafeto#1678) and
    // lists no /data.
    let bare = boot_with_volume(
        &rig,
        &Volume::Absent,
        "absent",
        &[("the record left out", "init: left out: ")],
        &|client, key| as_user(client, key, "df && cat /proc/mounts"),
    )?;
    if !bare.extra.contains(" /proc proc ") || bare.extra.contains(" /data ") {
        return Err(format!(
            "with no volume df and /proc/mounts said {:?}",
            bare.extra
        ));
    }
    if !bare.said("init: left out: datadisk") || !bare.said("datafs: no disk: ") {
        return Err("the boot with no volume did not leave datadisk out".into());
    }
    if bare.said("datakey: host key saved") || bare.said("datakey: host key restored") {
        return Err("a key was kept or restored with no volume".into());
    }
    let key = bare.fingerprint()?;
    kept(&bare, &key)?;
    if key == before {
        return Err("the key with no volume is the key of the volume".into());
    }
    println!(
        "net-try persist: with no second controller init left datadisk out, datafs has no disk, and the key is a per-boot one ({key})"
    );

    // 4. Another serial number over a file that looks blank: left alone, the file unchanged.
    let wrong = dir.join("wrong-volume.raw");
    qemu::store_file(&wrong, VOLUME_BYTES, true)?;
    let digest = file_sha256(&wrong)?;
    let stranger = boot(
        &Volume::Serial(OTHER_SERIAL, &wrong),
        "wrong",
        &[("the volume left alone", LEFT_ALONE)],
    )?;
    let left = stranger
        .lines
        .iter()
        .filter(|l| l.contains(LEFT_ALONE))
        .count();
    if left != 1 {
        return Err(format!("{left} lines {LEFT_ALONE:?}, one expected"));
    }
    if stranger.said("data volume formatted")
        || stranger.said("datakey: host key saved")
        || stranger.said("datakey: host key restored")
        || !stranger.said("datafs: no disk: ")
    {
        return Err("the controller with another serial number was served".into());
    }
    let key = stranger.fingerprint()?;
    kept(&stranger, &key)?;
    if key == before {
        return Err("the key of the other volume is the key of the data volume".into());
    }
    let digest_after = file_sha256(&wrong)?;
    if digest != digest_after {
        return Err(format!(
            "the file of the other controller changed: SHA-256 {digest} before, {digest_after} after"
        ));
    }
    println!(
        "net-try persist: the controller with another serial number was left alone, the file that looks blank has the same SHA-256 after the boot ({digest_after}), and the key is a per-boot one"
    );
    println!("net-try persist: {free_first}");

    // 5. The accounts over a reboot, on a volume of their own (the same boots as
    // `cargo xtask users persist`, which has no job of its own in ci: the two share the image,
    // the directory and the key of the run, so they run in this one).
    let accounts_volume = dir.join("accounts-volume.raw");
    qemu::store_file(&accounts_volume, VOLUME_BYTES, true)?;
    let fingerprint = accounts_cases(&rig, &accounts_volume, false)?;
    println!("net-try persist passed");
    Ok(Some((accounts_volume, fingerprint)))
}

/// The commands of the first boot of `accounts_cases`, as `user` (the key opens it): a note in
/// the home, an account added and two passwords set through `doas`.
const ACCOUNTS_FIRST: &str = "PATH=/bin; export PATH; echo kept > \"$HOME/note\"; echo home=$HOME; \
     doas adduser -D -h /data/home/bob bob; echo 'bob:pw-1' | doas chpasswd; \
     echo 'root:rootpw-2' | doas chpasswd; id -un";
/// The commands of the second boot: what came back.
const ACCOUNTS_SECOND: &str = "PATH=/bin; export PATH; cat \"$HOME/note\"; echo home=$HOME; \
     grep '^bob:' /etc/passwd; doas grep '^root:' /etc/shadow | cut -c1-8; doas grep '^bob:' /etc/shadow | cut -c1-8; \
     ls -ldn /data/home/user /data/home/bob; id -un; \
     echo measure-meminfo; head -3 /proc/meminfo; \
     echo measure-processes $(ls -d /proc/[0-9]* | wc -l); \
     for p in /proc/[0-9]*; do read c < $p/cmdline; case $c in datakey*) echo measure-datakey ${p#/proc/}: $(cat $p/statm);; esac; done";

/// A command of `user` over `ssh` (no `doas` around it).
fn as_user(client: &Client, key: &Path, command: &str) -> Result<String, String> {
    let mut ssh = client.command("user", Some(key), true);
    ssh.arg(command);
    let said = run_for(ssh, b"", SSH_WITHIN)?;
    if said.code != Some(0) {
        return Err(format!(
            "{command:?} ended with {:?}: {} {}",
            said.code,
            said.text(),
            said.stderr
        ));
    }
    Ok(said.text())
}

/// The accounts over a reboot: the first boot of a blank volume makes the home of `user` on it
/// (`/data/home/user`, the key of the instance is there), `user` writes a note, adds an account
/// and sets two passwords with `doas`, and `datakey` keeps the three account files; the second
/// boot of the same file brings the note, the account and the root hash back, with the same host
/// key.
fn accounts_cases(rig: &Rig, volume: &Path, layered: bool) -> Result<String, String> {
    // On the layered root the account files and the key are files of the layer of the user, which
    // the volume keeps itself: `datakey` has no line to say for them.
    let home = (
        "the home made",
        "datakey: /data/home/user made, owner 1000:100",
    );
    let first_lines: &[(&str, &str)] = if layered {
        &[home]
    } else {
        &[home, ("the key kept", "datakey: host key saved to /data")]
    };
    let first = boot_with_volume(
        rig,
        &Volume::Serial(DATA_SERIAL, volume),
        "accounts-first",
        first_lines,
        &|client, key| {
            let said = as_user(client, key, ACCOUNTS_FIRST)?;
            // Two looks of a second agree, then the three files are written: a few seconds.
            std::thread::sleep(Duration::from_secs(10));
            Ok(said)
        },
    )?;
    for want in ["home=/data/home/user", "user"] {
        if !first.extra.contains(want) {
            return Err(format!(
                "the first boot said {:?}, wanted {want:?}",
                first.extra
            ));
        }
    }
    if !layered && !first.said("datakey: accounts saved to /data") {
        return Err("the first boot did not save the accounts to /data".into());
    }
    let before = first.fingerprint()?;
    println!("net-try accounts: the first boot made /data/home/user and kept the accounts");
    let restored: &[(&str, &str)] = if layered {
        &[]
    } else {
        &[(
            "the accounts restored",
            "datakey: accounts restored from /data (3 of 3 files there)",
        )]
    };
    let second = boot_with_volume(
        rig,
        &Volume::Serial(DATA_SERIAL, volume),
        "accounts-second",
        restored,
        &|client, key| as_user(client, key, ACCOUNTS_SECOND),
    )?;
    check_accounts_back(&second, !layered)?;
    let after = second.fingerprint()?;
    if before != after {
        return Err(format!("the host key changed: {before} then {after}"));
    }
    // What the permanent datakey holds of the pool: the free memory and the number of processes
    // with it running, and its own size (statm: pages), for the notes.
    for line in second.extra.lines().skip_while(|l| *l != "measure-meminfo") {
        println!("net-try accounts: {line}");
    }
    for line in second
        .lines
        .iter()
        .filter(|l| l.contains("init: free pages "))
    {
        println!("net-try accounts: {line}");
    }
    println!(
        "net-try accounts: the second boot brought the note, the account bob, the hashes of root and bob and the home back, with the same host key"
    );
    println!("net-try accounts passed");
    Ok(before)
}

/// What the second boot of the account cases says came back: the note, the home, the account bob,
/// the hashes of root and bob, the owners of the homes.
fn check_accounts_back(second: &Booted, datakey_kept: bool) -> Result<(), String> {
    for want in [
        "kept\n",
        "home=/data/home/user",
        "bob:x:100",
        "root:$6$",
        "bob:$6$",
        "drwx------",
        " 1000     100 ",
    ] {
        if !second.extra.contains(want) {
            return Err(format!(
                "the second boot said {:?}, wanted {want:?}",
                second.extra
            ));
        }
    }
    // `datakey` restores the three files only when it kept them (a plain root or a plain volume);
    // on a layered root the layer is where the accounts are, and it says 0 of 3.
    if datakey_kept
        && (second.said("datakey: accounts restored from /data (0 of 3") || second.said("left out"))
    {
        return Err("the second boot left an entry out".into());
    }
    Ok(())
}

/// The cases of the data volume on the layered image. The layer of the user keeps `/etc` on the
/// volume itself, so the host key the boot script makes and the accounts `adduser` writes outlive a
/// boot with no help of `datakey`:
///
/// 1. A blank volume: formatted; the second boot of the same file serves the same host key.
/// 2. The account cases (`accounts_cases`, layered): the note, the account bob, the hashes and the
///    homes come back, with the same key.
/// 3. The way up from a plain image (`made`: the volume of the plain accounts case, with
///    `/ssh/dropbear_ed25519_host_key` and the account files `datakey` kept): the first layered
///    boot of it serves the same host key and has the accounts.
fn layered_persist(
    kernel: &Artifacts,
    image: &Path,
    dir: &Path,
    good: &Path,
    made: &(PathBuf, String),
) -> Result<(), String> {
    let firmware = efi::firmware()?;
    let loader = efi::build_loader(&[])?;
    let esp = crate::row_lock::own("efi-disk-net-try-layered.raw")?;
    let artifacts = Artifacts {
        boot_image: image.to_path_buf(),
        ..kernel.clone()
    };
    efi::make_disk(&loader, &artifacts, &esp)?;
    let rig = Rig {
        firmware,
        esp,
        elf: &kernel.elf,
        good,
        dir,
    };
    let guard = ("the guard", "layerd: write guard of the root on");
    let boot = |volume: &Path, case: &str, wanted: &[(&str, &str)]| {
        boot_with_volume(
            &rig,
            &Volume::Serial(DATA_SERIAL, volume),
            case,
            wanted,
            &|_, _| Ok(String::new()),
        )
    };
    let kept = |b: &Booted, key: &str| -> Result<(), String> {
        if !b.seen.contains(key) {
            return Err(format!(
                "the client saw {:?}, the console said {key}",
                b.seen
            ));
        }
        Ok(())
    };

    // 1. A blank volume, twice.
    let volume = dir.join("layered-volume.raw");
    qemu::store_file(&volume, VOLUME_BYTES, true)?;
    let first = boot(&volume, "layered-first", &[guard])?;
    if !first.said("data volume formatted") {
        return Err("the first layered boot did not find a blank volume".into());
    }
    let before = first.fingerprint()?;
    kept(&first, &before)?;
    let second = boot(&volume, "layered-second", &[guard])?;
    if second.said("data volume formatted") {
        return Err("the second layered boot formatted the volume".into());
    }
    let after = second.fingerprint()?;
    if before != after {
        return Err(format!(
            "the host key changed between two layered boots of one volume: {before} then {after}"
        ));
    }
    kept(&second, &before)?;
    println!(
        "net-try layered persist: the second boot of the same volume mounted it and Dropbear served the same key ({after}) on the console and to the client"
    );

    // 2. The accounts, on a volume of their own.
    let accounts = dir.join("layered-accounts-volume.raw");
    qemu::store_file(&accounts, VOLUME_BYTES, true)?;
    accounts_cases(&rig, &accounts, true)?;

    // 3. The volume a plain image made, on its first layered boot.
    let (plain_volume, plain_key) = made;
    let up = boot_with_volume(
        &rig,
        &Volume::Serial(DATA_SERIAL, plain_volume),
        "layered-upgrade",
        &[(
            "the accounts restored",
            "datakey: accounts restored from /data (3 of 3 files there)",
        )],
        &|client, key| as_user(client, key, ACCOUNTS_SECOND),
    )?;
    check_accounts_back(&up, true)?;
    let now = up.fingerprint()?;
    if &now != plain_key {
        return Err(format!(
            "the volume of a plain image changed its host key on the first layered boot: {plain_key} then {now}"
        ));
    }
    kept(&up, plain_key)?;
    println!(
        "net-try layered persist: the volume of a plain image kept its host key ({now}) and its accounts on its first layered boot"
    );
    println!("net-try layered persist passed");
    Ok(())
}

// ---- the home of `user` while the volume is walked ---------------------------------------

/// The image of `net-try walk`: a name of its own, because `net-try` writes its image beside it.
const WALK_IMAGE: &str = "boot-aws-qemu-walk.img";

/// Whether `name` is the image of `net-try walk`.
pub fn is_walk_image(name: &str) -> bool {
    name == WALK_IMAGE
}

/// The line of `datafs` about a volume with no saved window, and the lines of `datakey`.
const WALKED: &str = "datafs: no window of a clean stop: the volume is walked";
const HOME_WAITS: &str =
    "datakey: the volume is walked after a stop that was not clean, the home of user waits for it";
const HOME_LATER: &str = "datakey: the volume is walked, the home of user is made after the walk";
const HOME_AGAIN: &str = "datakey: the home of user was looked at again after the walk";
/// The end of the service on a layered root: the home was the last thing it stayed for.
const DATAKEY_ENDED: &str = "init: datakey ended: exit code 0";
const HOME_MADE: &str = "datakey: /data/home/user made, owner 1000:100";
const HOME_LOST: &str = "datakey: the home of user could not be made";
const HOMES_OPENED: &str = "datakey: /data/home was closed to its accounts, its mode is 0711 now";
/// The line of the boot script that makes the home `datakey` did not.
const SCRIPT_MADE: &str = "ec2-key: /data/home/user is made empty on the data volume";

/// `datakey` met a walk that outlasted its wait, and came back to the home after it.
fn home_looked_again(lines: &[String]) -> Result<(), String> {
    let said = |text: &str| lines.iter().any(|l| l.contains(text));
    for text in [WALKED, HOME_LATER, HOME_AGAIN, DATAKEY_ENDED] {
        if !said(text) {
            return Err(format!("no line {text:?}"));
        }
    }
    if said(HOME_LOST) {
        return Err(format!("a line {HOME_LOST:?}"));
    }
    Ok(())
}

/// `datakey` met the walk, waited for it and made the home; the boot script found it.
fn home_waited(lines: &[String]) -> Result<(), String> {
    let said = |text: &str| lines.iter().any(|l| l.contains(text));
    for text in [WALKED, HOME_WAITS, HOME_MADE] {
        if !said(text) {
            return Err(format!("no line {text:?}"));
        }
    }
    for text in [HOME_LOST, SCRIPT_MADE] {
        if said(text) {
            return Err(format!("a line {text:?}"));
        }
    }
    Ok(())
}

/// `cargo xtask net-try walk`: the first login on a volume that a stop that was not clean left with
/// no saved window. The data file service walks it (each step 15 ms longer, `probe-slow-walk`) and
/// holds every change back while `datakey` prepares the home of `user`. Each boot ends with a login by
/// the key of the run, and `user` sees its home.
///
/// 1. No `/home` on the volume: `datakey` waits for the walk and makes the home.
/// 2. `/home` with the mode 0700 (the boot script of 0.9.2 left it so) and a home that is still root's (a cut
///    before its change of owner): `datakey` repairs both.
/// 3. A walk that outlasts the wait of `datakey` (the feature `break-datakey-no-wait` waits for nothing):
///    `datakey` looks at the home again at a later look, after the walk.
/// 4. The break `break-datakey-home-once` with the same: `datakey` gives the home up until the next
///    boot, which the check of case 3 must catch. The boot script makes the home then, and the login
///    must work all the same.
fn home_walk() -> Result<(), String> {
    use crate::data_image::LayerEntry;
    let dir = crate::row_lock::own("net-try-walk")?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let good = crate::net_ssh::run_key()?;
    relibc()?;
    busybox_build()?;
    nano_build()?;
    crate::net_build()?;
    let loader = efi::build_loader(&[])?;
    let esp = crate::row_lock::own("efi-disk-net-try-walk.raw")?;
    let volume = dir.join("walk-volume.raw");
    let closed = [
        LayerEntry::dir("/home", 0o700, 0, 0),
        LayerEntry::dir("/home/user", 0o700, 0, 0),
    ];
    let late: &[&str] = &["break-datakey-no-wait"];
    let once: &[&str] = &["break-datakey-no-wait", "break-datakey-home-once"];
    for (case, homes, datakey) in [
        ("walk-no-home", &[][..], &[][..]),
        ("walk-closed-home", &closed[..], &[][..]),
        ("walk-late", &[][..], late),
        ("walk-break", &[][..], once),
    ] {
        let mut programs = crate::aws_qemu_program_list(true, false);
        for p in &mut programs {
            if p.1 == "datafsd" {
                p.3 = &["probe-slow-walk"];
            } else if p.1 == "datakey" && !datakey.is_empty() {
                p.3 = datakey;
            }
        }
        let mut kernel = probe_kernel(&programs)?;
        kernel.boot_image = image_named(WALK_IMAGE, &programs)?;
        efi::make_disk(&loader, &kernel, &esp)?;
        crate::data_image::make_home_walk_volume(&volume, homes)?;
        let rig = Rig {
            firmware: efi::firmware()?,
            esp: esp.clone(),
            elf: &kernel.elf,
            good: &good,
            dir: &dir,
        };
        let boot = boot_with_volume(
            &rig,
            &Volume::Serial(DATA_SERIAL, &volume),
            case,
            &[],
            &|client, key| {
                as_user(
                    client,
                    key,
                    "cd && pwd && ls -ldn /data/home /data/home/user",
                )
            },
        );
        let _ = std::fs::remove_file(&volume);
        let boot = boot?;
        let verdict = home_waited(&boot.lines);
        let said = |text: &str| boot.said(text);
        let homes_mode = match case {
            "walk-closed-home" => "drwx--x--x",
            _ => "drwxr-xr-x",
        };
        for want in ["/data/home/user\n", homes_mode, "drwx------"] {
            if !boot.extra.contains(want) {
                return Err(format!(
                    "net-try {case}: user saw {:?}, wanted {want:?}",
                    boot.extra
                ));
            }
        }
        if !datakey.is_empty() {
            let looked = home_looked_again(&boot.lines);
            let caught = case == "walk-break" && said(HOME_LOST) && said(SCRIPT_MADE);
            match (case, looked) {
                ("walk-late", Ok(())) => println!(
                    "net-try {case}: datakey made the home after a walk that outlasted its wait: ok"
                ),
                ("walk-break", Err(why)) if said(WALKED) && caught => println!(
                    "net-try {case}: the check caught the service that gives the home up ({why}), and the home the boot script made let the key in: ok"
                ),
                (_, other) => {
                    return Err(format!(
                        "net-try {case}: not as expected: {other:?}, {:?}",
                        boot.lines
                            .iter()
                            .filter(|l| l.contains("datakey") || l.contains("ec2-key"))
                            .collect::<Vec<_>>()
                    ));
                }
            }
            continue;
        }
        verdict.map_err(|e| format!("net-try {case}: {e}"))?;
        if (case == "walk-closed-home") != said(HOMES_OPENED) {
            return Err(format!(
                "net-try {case}: the line {HOMES_OPENED:?} is wrong"
            ));
        }
        let walk = boot
            .lines
            .iter()
            .find(|l| l.contains("datafs: first walk "))
            .map_or("", |l| l.trim());
        println!(
            "net-try {case}: datakey waited for the walk ({walk}) and the key let user in: ok"
        );
    }
    println!("net-try walk passed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_check_of_the_walk_catches_a_home_that_was_given_up() {
        let lines = |texts: &[&str]| texts.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>();
        assert!(home_waited(&lines(&[WALKED, HOME_WAITS, HOME_MADE])).is_ok());
        // The console of the instance that let nobody in.
        assert!(home_waited(&lines(&[WALKED, HOME_LOST, SCRIPT_MADE])).is_err());
        // A walk that was over before the service asked shows nothing.
        assert!(home_waited(&lines(&[WALKED, HOME_MADE])).is_err());
        assert!(
            home_looked_again(&lines(&[WALKED, HOME_LATER, HOME_AGAIN, DATAKEY_ENDED])).is_ok()
        );
        // A service that stays when the home is made.
        assert!(home_looked_again(&lines(&[WALKED, HOME_LATER, HOME_AGAIN])).is_err());
        assert!(home_looked_again(&lines(&[WALKED, HOME_LOST, SCRIPT_MADE])).is_err());
    }

    #[test]
    fn a_timely_fingerprint_does_not_hide_a_late_warning() {
        let mut lines = vec![format!("{KEY_LINE}example")];
        assert!(boot_gate(&lines, Duration::from_secs(15)).is_ok());
        assert!(boot_gate(&lines, KEY_LIMIT).is_err());
        lines.push("datakey: no host key appeared in 120 s, nothing is kept".into());
        assert!(boot_gate(&lines, Duration::from_secs(15)).is_err());
    }

    #[test]
    fn the_body_of_an_http1_answer_is_cut_at_the_head() {
        let body = http1_body(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab\r\nc").unwrap();
        assert_eq!(body, b"ab\r\nc");
        assert!(http1_body(b"HTTP/1.1 404 Not Found\r\n\r\n").is_err());
        assert!(http1_body(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n").is_err());
        assert!(http1_body(b"HTTP/1.1 200 OK\r\n").is_err());
    }
    use crate::packages;

    const fn text(path: &'static str, bytes: &'static [u8]) -> RootFile {
        RootFile {
            path,
            mode: 0o644,
            uid: 0,
            gid: 0,
            source: Some(Source::Bytes("test", bytes)),
        }
    }

    fn without(files: Vec<RootFile>, path: &str) -> Vec<RootFile> {
        files.into_iter().filter(|f| f.path != path).collect()
    }

    /// A job that asks for the script of `ec2-key` before the key of the run is made (the list of
    /// the image of `layer-cli` is the try-out's, `rootfs::layered`) leaves nothing that the image
    /// of `net-try` takes: its script carries the key of its run, whatever was asked first.
    #[test]
    fn the_script_of_the_run_carries_its_key_whatever_asked_first() {
        const RUN: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJustTheKeyOfTheRunForTheTestXXXXXXXXXXXX run";
        // The probe's image is made first, from the list of the try-out's image, with no key made.
        let _ = rootfs::layered(crate::layer_cli::IMAGE).unwrap();
        let first = key_script_for(None);
        assert!(String::from_utf8_lossy(first).contains(PLACEHOLDER_KEY));
        // Then the run makes its key: its image has that key and not the placeholder.
        let run = key_script_for(Some(RUN));
        let text = String::from_utf8_lossy(run);
        assert!(text.contains(RUN), "{text}");
        assert!(!text.contains(PLACEHOLDER_KEY));
        // And the probe still has the placeholder.
        assert_eq!(placeholder_key_script(), first);
    }

    #[test]
    fn both_images_of_the_try_out_pass_the_image_check() {
        for image in [AWS_IMAGE, IMAGE] {
            let report = check_image(image).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(report.len(), 5, "{image}: {report:?}");
        }
    }

    #[test]
    fn the_images_hold_the_servers_and_the_files_of_the_try_out() {
        for image in [AWS_IMAGE, IMAGE] {
            let files = rootfs::files_of(image);
            for path in [
                "/bin/nginx",
                "/bin/nginx-fast",
                "/bin/dropbear",
                "/bin/dropbearkey",
                "/bin/openssl",
                "/bin/pkg",
                "/bin/layer",
                "/etc/rc",
                "/etc/rc.d/ec2-key",
                "/etc/rc.d/dropbear",
                "/etc/rc.d/landing",
                "/etc/rc.d/web",
                "/etc/rc.d/fast",
                "/etc/nginx/nginx-try.conf",
                "/etc/nginx/nginx-fast-try.conf",
                "/etc/nginx/tls.conf",
                "/etc/nginx/try-req.cnf",
                "/etc/netd.conf",
                "/www",
                "/etc/dropbear",
            ] {
                assert!(files.iter().any(|f| f.path == path), "{image}: {path}");
            }
            // The page is written at boot, and the certificate and its key are made at boot.
            for path in [
                "/www/index.html",
                "/etc/nginx/server.key",
                "/etc/nginx/server.crt",
            ] {
                assert!(files.iter().all(|f| f.path != path), "{image}: {path}");
            }
            let conf = bytes_of(&files, "/etc/netd.conf").unwrap();
            assert_eq!(conf, b"switch 8\nflows 16384\n");
            let packages = packages::of_image(image).unwrap();
            for name in [
                "nginx",
                "nginx-fast",
                "dropbear",
                "openssl",
                "curl",
                "ca-bundle",
            ] {
                assert!(packages.iter().any(|p| p.name == name), "{image}: {name}");
            }
        }
    }

    #[test]
    fn the_probes_of_the_c_library_are_not_in_the_images_of_the_try_out() {
        for image in [AWS_IMAGE, IMAGE] {
            let files = rootfs::files_of(image);
            for path in rootfs::AWS_WITHOUT {
                assert!(files.iter().all(|f| f.path != path), "{image}: {path}");
            }
            let layers = rootfs::layered(image).unwrap();
            let busybox = layers
                .packages
                .iter()
                .find(|l| l.package.name == "busybox")
                .unwrap();
            assert_eq!(busybox.removed, rootfs::AWS_WITHOUT);
        }
        // The shell image keeps them.
        let files = rootfs::files_of("boot-ash-dialog.img");
        assert!(files.iter().any(|f| f.path == "/libexec/login-probe"));
    }

    #[test]
    fn a_host_key_in_the_image_fails_the_check() {
        let mut files = rootfs::files_of(AWS_IMAGE);
        files.push(text("/etc/dropbear/dropbear_ed25519_host_key", b"x"));
        let error = check_files(&files).unwrap_err();
        assert!(error.contains("/etc/dropbear"), "{error}");
    }

    #[test]
    fn an_account_that_is_not_locked_fails_the_check() {
        for shadow in [
            &b"root::20000:0:99999:7:::\n"[..],
            b"root:*:20000:0:99999:7:::\n",
            b"root:$6$salt$hash:20000:0:99999:7:::\n",
            b"root:!:20000:0:99999:7:::\nuser::20000:0:99999:7:::\n",
        ] {
            let mut files = without(rootfs::files_of(AWS_IMAGE), "/etc/shadow");
            files.push(text("/etc/shadow", shadow));
            let error = check_files(&files).unwrap_err();
            assert!(error.contains("not locked"), "{error}");
        }
    }

    #[test]
    fn a_private_key_anywhere_fails_the_check() {
        let mut files = rootfs::files_of(AWS_IMAGE);
        files.push(text("/root/.ssh/id_ed25519", b"x"));
        assert!(check_files(&files).unwrap_err().contains("private key"));
        let mut files = rootfs::files_of(AWS_IMAGE);
        files.push(text("/etc/nginx/server.key", b"x"));
        assert!(check_files(&files).unwrap_err().contains("private key"));
        let mut files = rootfs::files_of(AWS_IMAGE);
        files.push(text(
            "/etc/notes",
            b"a\n-----BEGIN EC PRIVATE KEY-----\nMHcC\n-----END EC PRIVATE KEY-----\n",
        ));
        assert!(
            check_files(&files)
                .unwrap_err()
                .contains("holds a private key")
        );
        let mut files = rootfs::files_of(AWS_IMAGE);
        files.push(text("/etc/notes", b"openssh-key-v1\0\0\0"));
        assert!(
            check_files(&files)
                .unwrap_err()
                .contains("holds a private key")
        );
    }

    #[test]
    fn a_certificate_is_no_private_key() {
        assert!(!holds_private_key(
            b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
        ));
        assert!(!holds_private_key(b"-----BEGIN PUBLIC KEY-----\nMFkw\n"));
        assert!(holds_private_key(b"-----BEGIN PRIVATE KEY-----\n"));
        assert!(holds_private_key(b"-----BEGIN RSA PRIVATE KEY-----\n"));
        assert!(holds_private_key(b"-----BEGIN OPENSSH PRIVATE KEY-----\n"));
        // A format string of a library is no key.
        assert!(!holds_private_key(b"-----BEGIN %s-----\n"));
    }

    #[test]
    fn a_script_that_starts_httpd_or_telnetd_fails_the_check() {
        for body in [
            &b"httpd -p 8081 -h /www\n"[..],
            b"    telnetd -l /bin/ash\n",
            b"( /bin/busybox httpd -f ) &\n",
        ] {
            let mut files = without(rootfs::files_of(AWS_IMAGE), "/etc/rc.d/fast");
            files.push(text("/etc/rc.d/fast", body));
            let error = check_files(&files).unwrap_err();
            assert!(error.contains("/etc/rc.d/fast starts"), "{error}");
        }
        // The words in a comment start nothing.
        let mut files = without(rootfs::files_of(AWS_IMAGE), "/etc/rc.d/fast");
        files.push(text("/etc/rc.d/fast", b"# no httpd and no telnetd here\n"));
        assert!(check_files(&files).is_ok());
    }

    #[test]
    fn a_script_outside_the_list_or_an_inetd_fails_the_check() {
        let mut files = without(rootfs::files_of(AWS_IMAGE), "/etc/rc");
        files.push(text(
            "/etc/rc",
            b"for name in ec2-key backdoor; do\n:\ndone\n",
        ));
        assert!(check_files(&files).unwrap_err().contains("backdoor"));
        let mut files = rootfs::files_of(AWS_IMAGE);
        files.push(text(
            "/etc/inetd.conf",
            b"23 stream tcp nowait root telnetd\n",
        ));
        assert!(check_files(&files).unwrap_err().contains("/etc/inetd.conf"));
    }

    #[test]
    fn a_port_besides_the_four_fails_the_check() {
        let mut files = rootfs::files_of(AWS_IMAGE);
        files.push(text(
            "/etc/nginx/extra.conf",
            b"server {\n    listen 8081;\n}\n",
        ));
        assert!(check_files(&files).unwrap_err().contains("port 8081"));
        let mut files = without(rootfs::files_of(AWS_IMAGE), "/etc/rc.d/dropbear");
        files.push(text("/etc/rc.d/dropbear", b"args=\"-F -p 2222\"\n"));
        assert!(check_files(&files).unwrap_err().contains("-p"));
    }

    #[test]
    fn the_listen_lines_give_their_ports() {
        let ports = listen_ports(
            "    listen 80 reuseport;\n    listen 443 ssl reuseport;\n    listen 8080;\n    listen 127.0.0.1:9000;\n# listen 1;\n    server_name listen;\n",
        );
        assert_eq!(ports, [80, 443, 8080, 9000]);
    }

    #[test]
    fn the_scan_leaves_out_the_four_ports_and_holds_the_low_ones() {
        let ports = scan_ports();
        for open in OPEN {
            assert!(!ports.contains(&open));
        }
        for port in [1, 21, 23, 25, 53, 81, 111, 1024, 8000, 8081, 8199] {
            assert!(ports.contains(&port), "{port}");
        }
        let mut sorted = ports.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), ports.len());
    }

    #[test]
    fn the_page_template_says_what_the_plan_asks_for() {
        let page = String::from_utf8(rootfs::landing_script().to_vec()).unwrap();
        // The page of the template with the holes the script fills in.
        let page = page
            .replace("@ADDRESS@", "203.0.113.7")
            .replace("@TYPE@", "t4g.small");
        let start = page.find("<!DOCTYPE html>").unwrap();
        let end = page.find("</html>").unwrap();
        check_page(&page.as_bytes()[start..end], "the template").unwrap();
        assert!(!page.contains("@VERSION@"));
        assert!(page.contains(env!("CARGO_PKG_VERSION")));
        // A page with a part cut out fails.
        let cut = page[start..end].replace("pkg search nginx", "pkg find nginx");
        assert!(check_page(cut.as_bytes(), "the cut").is_err());
    }

    #[test]
    fn the_boot_script_lists_the_scripts_in_the_order_of_their_needs() {
        let rc = include_str!("../../tools/rc/rc");
        let line = rc.lines().find(|l| l.starts_with("for name in ")).unwrap();
        assert_eq!(
            line,
            "for name in ec2-key boot-key ntpd dropbear landing web fast layer-time layer-cli; do"
        );
        let names: Vec<&str> = line["for name in ".len()..line.len() - 4]
            .split_whitespace()
            .collect();
        assert_eq!(names, SCRIPTS);
    }

    #[test]
    fn the_scripts_of_the_image_name_the_lines_the_check_script_expects() {
        let landing = include_str!("../../tools/rc/landing");
        assert!(landing.contains("landing: page written for"));
        let web = include_str!("../../tools/rc/web");
        assert!(web.contains("web: certificate"));
        assert!(web.contains("web: nginx on 80 and 443"));
        let fast = include_str!("../../tools/rc/fast");
        assert!(fast.contains("fast: nginx-fast on"));
        let dropbear = include_str!("../../tools/rc/dropbear");
        assert!(dropbear.contains("ssh: host key"));
        let check = include_str!("../../tools/aws/try-check.sh");
        for line in [
            "ssh: host key SHA256:",
            "landing: page written for",
            "web: certificate",
            "web: nginx on 80 and 443",
            "fast: nginx-fast on 8080",
        ] {
            assert!(check.contains(line), "try-check.sh lacks {line}");
        }
    }

    #[test]
    fn the_nginx_settings_of_the_image_have_their_workers_and_the_ports() {
        let conf = rootfs::try_nginx_conf();
        assert!(conf.contains("worker_processes 2;"));
        assert!(conf.contains("include /etc/nginx/tls.conf;"));
        assert!(conf.contains("server_tokens off;") && conf.contains("keepalive_timeout 15;"));
        assert!(listen_ports(conf).contains(&80));
        let fast = rootfs::try_fast_conf();
        assert!(fast.contains("worker_processes 1;"));
        assert!(!fast.contains("worker_processes 2;"));
        assert!(fast.contains("server_tokens off;") && fast.contains("keepalive_timeout 15;"));
        assert_eq!(listen_ports(fast), [8080]);
        assert_eq!(listen_ports(crate::nginx_probe::TLS_CONF), [443]);
    }
}
