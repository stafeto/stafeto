// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of nginx on the shared sockets of the network service
//! (`cargo xtask nginx-probe`, its own job of ci): the image of the shell with
//! the network service and nginx (`boot-nginx-probe.img`) on QEMU's user
//! network, a port of the host forwarded to the port 80 of the guest and
//! another to its port 443 (nginx's server of TLS 1.3 and HTTP/2,
//! tools/nginx/tls.conf, with the certificate the probe CA signed for
//! `nginx.stafeto.test`). xtask drives `ash` over the serial port and talks
//! to nginx as a client of the host:
//!
//! 0. The guest's clock is within 600 s of the host's: the certificate is
//!    checked against it. `nginx -V` names OpenSSL and the modules of TLS
//!    and HTTP/2.
//! 1. `nginx -c /etc/nginx/nginx.conf &`: the console shows `using the
//!    "epoll" event method` and four `start worker process` lines.
//!    `cargo xtask nginx-probe spread` boots the image on four CPUs, starts nginx and requires
//!    the four workers on four different CPUs, by the `processor` field of `/proc/<pid>/stat`.
//!    The workers are placed by the process service (`place`, docs/smp.md) on
//!    the least busy CPUs of the shell's mask. A pin made after `fork`, nginx's
//!    `worker_cpu_affinity` (`sched_setaffinity` in the worker), only records
//!    the mask and moves no running thread, so the probe asserts nothing of
//!    the CPU a worker stands on; the measurement keeps its workers off CPU 0
//!    with the mask of the shell's launcher (`--image pinned` of `net-bench`).
//! 2. Five processes `nginx`; the four workers have the user ID 65534
//!    (`nobody`) in `/proc/<pid>/status`, the master 0.
//! 3. 200 requests HTTP/1.1 `GET /index.html` over 16 connections that stay
//!    open (12 or 13 each), every body the page of the image.
//! 4. `posix-net stat` before and after five `GET /256k.bin`, each checked by
//!    its SHA-256: the network service's counter of the shared buffers grew
//!    by 5 x 256 KiB at least (the answers went through the buffer). Five
//!    `GET /10k.bin` by their SHA-256.
//!
//!    - 4a: The host's curl with `--tlsv1.3 --http2` and the probe CA: the
//!      connection is TLS 1.3, the answer HTTP/2, the page whole; with
//!      `--http1.1` the answer is HTTP/1.1 over TLS. The curl of macOS has
//!      no `--tlsv1.3`; there the version comes from what `-v` says alone.
//!    - 4b: 100 requests of the page in one curl with `--http2 --parallel`:
//!      one connection, every answer HTTP/2 and every body the page; the
//!      file of 256 KiB over HTTP/2 by its SHA-256.
//!    - 4c: Without the probe CA curl ends with 60 (no CA of the host signed
//!      the certificate); with `-k` it fetches the page.
//!    - 4d: The guest's curl against nginx over the network service's
//!      loopback, its certificate given as the anchor: the page whole.
//!    - 4e: `h2load -n 1000 -c 10 -m 10` from the host: 1000 answers 2xx over
//!      TLS 1.3 and h2, none failed. A check: its rate is no measurement
//!      (that runs with `--rate`); the connections open ten milliseconds apart
//!      (`-r 1 --rate-period=10ms`). Where the host has no h2load the step
//!      says so and is skipped, on the runner of ci (GITHUB_ACTIONS) it
//!      fails: the runner installs it (nghttp2-client in
//!      .github/actions/setup).
//!    - 4f: Connections to the TLS port that the host resets, or closes after
//!      three bytes of a record, or holds idle, while the workers are stopped
//!      (SIGSTOP; SIGCONT follows on every way out of the step); each round is
//!      followed by an ordinary request that gets the page. The host cannot
//!      send a SYN alone through the forwarding of the emulator (it finishes
//!      each handshake), so the half-open entries are covered by the unit
//!      tests of `queue` in the network service.
//!    - 4g: Rounds of what a port scan does, from the host (stafeto-design#764):
//!      connections to ports 80 and 443 that the host resets at once, closes
//!      at once, opens and resets before the handshake ends, or holds and then
//!      resets all together, the workers running (`NGINX_SCAN_PORTS` `80` or
//!      `443` takes one port). Right after each round, with no pause, ONE
//!      request of the page over TLS, ONE over HTTP, and a
//!      keep-alive connection opened before the round must still answer. Any
//!      single failure fails the run. `NGINX_SCAN_ROUNDS` sets the rounds (5;
//!      a larger number lifts the time bound of the run: it is a hunt for a
//!      rare failure).
//!    - 4h: The scan itself, frame by frame (stafeto/stafeto#439). Two QEMU
//!      filters on the user network give xtask the guest's device below the
//!      forwarding (`scan_replay`): xtask plays a host that sends a bare SYN,
//!      an RST in SYN-RECEIVED, the ACK of a SYN-ACK and an RST after it,
//!      bursts of SYN A, RST A, SYN B that the guest takes in one step, and a
//!      flood of SYNs past the room of the queues. Right after it ONE request
//!      over TLS, ONE over HTTP and a keep-alive connection opened before the
//!      scan must answer, and the counters of the network service on the
//!      console (`net: queues ...`) must show `queue_reaped` raised against
//!      the report before the scan, the sockets in use and the entries of the
//!      demultiplexer back within a small bound of their level before it (no
//!      leak: `scan_replay::SOCKETS_SLACK`, `DEMUX_SLACK`), and `listen_short`
//!      0 (`syn_dropped`, `embryo_recycled` and `key_stale` are printed with
//!      them and need not change: they depend on how well the queues kept
//!      up). The first request has 5 s. The step waits for the reports (up to
//!      35 s before, 80 s after).
//!
//! 5. `kill -HUP` of the master: `reconfiguring`; meanwhile a new connection
//!    every 50 ms asks for the page, and none fails; 5 s later five
//!    processes `nginx`, the four workers new, each holding a shared buffer
//!    (`posix-net stat`; a worker asks on its first connection, so one new
//!    connection every 50 ms goes until all four have, 2 s at most), and an
//!    answer of 256 KiB goes through them; 4b again, against the new workers.
//! 6. `kill -QUIT` of the master: it ends within 10 s.
//! 7. `nginx -c /etc/nginx/exclusive.conf &` (one listening socket for the
//!    four workers, EPOLLEXCLUSIVE), 40 requests over 8 connections,
//!    `kill -QUIT`.
//!
//! No line `[alert]`, `[emerg]` or `[crit]` in the whole run: they would
//! show nginx's self-check of EPOLLRDHUP timing out or a worker not spawned.
//! The settings are those of the package with 256 connections a worker and
//! keep-alive of 75 s; `netd.conf` gives eight buffers.
//!
//! `cargo xtask nginx-probe steps` runs the same with the service counting its
//! steps (`netd` built with the feature `steps`, under -icount with the guest
//! sleeping in real time), of the steps of TLS 4a and 4b alone, and judges
//! every step against 0.9 of term B.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::qemu::{Forward, Proto};
use crate::{
    BOOT_PROFILE, BOOT_TIMEOUT, DIALOG_STEP, ImageProgram, SERVICES_STARTED, build_boot_image, net,
    packages, probe_kernel, qemu, rootfs, symbolize, target_dir,
};

/// The images of the probe and of its run with the counted steps.
pub const IMAGE: &str = "boot-nginx-probe.img";
pub const STEPS_IMAGE: &str = "boot-nginx-probe-steps.img";

/// nginx's settings of the package (tools/nginx/nginx.conf).
pub const NGINX_CONF: &str = include_str!("../../tools/nginx/nginx.conf");
/// nginx's server of TLS and HTTP/2, which the probe's settings include,
/// and the certificate and key it names.
pub const TLS_CONF: &str = include_str!("../../tools/nginx/tls.conf");
pub const TLS_CONF_PATH: &str = "/etc/nginx/tls.conf";
pub const SERVER_CRT: &str = "/etc/nginx/server.crt";
pub const SERVER_KEY: &str = "/etc/nginx/server.key";
/// The name of the server of TLS, which its certificate holds.
const TLS_NAME: &str = "nginx.stafeto.test";
/// The requests of step 4b over one connection of HTTP/2, and the most
/// streams at once.
const H2_REQUESTS: usize = 100;
const H2_STREAMS: usize = 10;
/// h2load's run of step 4e: the requests, the connections and the streams
/// of each.
const H2LOAD_REQUESTS: usize = 1000;
const H2LOAD_CONNECTIONS: usize = 10;
const H2LOAD_STREAMS: usize = 10;
/// One connection every this long (`-r 1 --rate-period`), so that the
/// one-connection queue of the host's end of the forward never overflows
/// (see `net_curl::FORWARD_CONNECT_GAP`; h2load opens all ten in the same
/// instant otherwise, and macOS resets those that find the queue full).
const H2LOAD_CONNECTION_PERIOD: &str = "10ms";
/// How long a run of the host's curl or h2load may take.
const CLIENT_WITHIN: Duration = Duration::from_secs(120);
/// `/etc/netd.conf` of the probe: DHCP, and eight sessions with a shared
/// buffer: in a reload the four new workers ask for theirs while the four
/// old ones still hold theirs, and a refused buffer stays refused until
/// `exec`.
pub const NETD_CONF: &[u8] = b"buffers 8\n";

/// nginx's licence and PCRE2's in an image, and the notes of their sources.
const NGINX_LICENSE: &str = "NGINX-LICENSE";
const NGINX_SOURCE: &str = "NGINX-SOURCE";
const PCRE2_LICENCE: &str = "PCRE2-LICENCE";
const PCRE2_SOURCE: &str = "PCRE2-SOURCE";

/// The lengths of the files the probe fetches besides the page.
pub const WWW_10K_LEN: usize = 10 * 1024;
pub const WWW_256K_LEN: usize = 256 * 1024;

/// The requests of step 3 and the connections they share; those of step 7.
const REQUESTS: usize = 200;
const CONNECTIONS: usize = 16;
const EXCLUSIVE_REQUESTS: usize = 40;
const EXCLUSIVE_CONNECTIONS: usize = 8;
/// The large and the small files fetched in step 4.
const LARGE_FETCHES: usize = 5;
const SMALL_FETCHES: usize = 5;
/// The workers of the settings.
const WORKERS: usize = 4;
/// How long a request may take to be answered whole.
const READ_WITHIN: Duration = Duration::from_secs(30);
/// How long the first request waits for nginx to listen.
const LISTEN_WITHIN: Duration = Duration::from_secs(30);
/// How long nginx may take to start its workers, and the master to end.
const START_WITHIN: Duration = Duration::from_secs(30);
const QUIT_WITHIN: Duration = Duration::from_secs(10);
/// The gap between the connections of the reload, and how long after
/// `reconfiguring` the probe keeps asking before it counts the processes.
const RELOAD_GAP: Duration = Duration::from_millis(50);
const RELOAD_FOR: Duration = Duration::from_secs(5);
/// How long after the reload every new worker must hold a shared buffer. A
/// worker asks for its buffer on its first call of a stream of more than 800
/// bytes, so one that has accepted no connection has none. The probe sends
/// single connections, one every `SPREAD_GAP`, and reads the count every
/// `BUFFER_EVERY`: the service gives the connections of the group round-robin
/// to the workers, so four connections reach four workers.
const BUFFER_WITHIN: Duration = Duration::from_secs(2);
const BUFFER_EVERY: Duration = Duration::from_millis(200);
const SPREAD_GAP: Duration = Duration::from_millis(50);
/// The connections sent in each `SPREAD_GAP`.
const SPREAD_CONNECTIONS: usize = 1;
/// The whole run on TCG without -icount.
const RUN_WITHIN: Duration = Duration::from_secs(360);
/// The kinds of the network service's steps (the methods of proto/net,
/// 65 its own work) that nginx's traffic must show: own work, ACCEPT, SEND,
/// RECV, CLONE (a fork), BUFFER, EPOLL_SET and EPOLL_WAIT.
const STEP_KINDS: [(usize, &str); 8] = [
    (65, "the own steps"),
    (6, "Accept"),
    (8, "Send"),
    (10, "Recv"),
    (19, "Clone"),
    (BUFFER_KIND, "Buffer"),
    (22, "EpollSet"),
    (33, "EpollWait"),
];
/// The method BUFFER of the network service (proto/net), as a kind of step.
const BUFFER_KIND: usize = 25;
/// CLONE and CLONE_MORE, which copy a session's sockets in portions.
const CLONE_KINDS: [usize; 2] = [19, 20];

/// The keep-alive timeout of the probe's nginx, in seconds. A connection that a step holds idle
/// through rounds of scan traffic (4g, 4h) must outlive them on a slow runner: a round took more
/// than 10 s there and nginx closed the held connection (stafeto#595).
const KEEPALIVE_S: u64 = 75;

/// The probe's settings: the package's with 256 connections a worker,
/// keep-alive of 75 s (`KEEPALIVE_S`) and the server of TLS.
pub fn probe_conf() -> &'static str {
    static TEXT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| {
        let text = replaced(
            NGINX_CONF,
            "worker_connections 512;",
            "worker_connections 256;",
        );
        let text = replaced(
            &text,
            "keepalive_timeout 65;",
            &format!("keepalive_timeout {KEEPALIVE_S};"),
        );
        replaced(
            &text,
            "    server {\n",
            &format!("    include {TLS_CONF_PATH};\n    server {{\n"),
        )
    })
}

/// Fails where the list of the image `name` has nginx's key or certificate
/// with no bytes: the probe CA was not made (`cargo xtask probe-ca`).
pub fn key_files_of(name: &str, files: &[rootfs::RootFile]) -> Result<(), String> {
    for file in files
        .iter()
        .filter(|f| f.path == SERVER_CRT || f.path == SERVER_KEY)
    {
        if !matches!(file.source, Some(rootfs::Source::Bytes(_, bytes)) if !bytes.is_empty()) {
            return Err(format!(
                "{name}: {} is empty: run cargo xtask probe-ca",
                file.path
            ));
        }
    }
    Ok(())
}

/// The probe's settings with one listening socket that the four workers
/// share: nginx sets EPOLLEXCLUSIVE on it.
pub fn exclusive_conf() -> &'static str {
    static TEXT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| replaced(probe_conf(), "listen 80 reuseport;", "listen 80;"))
}

/// `text` with the one `from` made `to`.
pub(crate) fn replaced(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "{from} in nginx's settings");
    text.replace(from, to)
}

/// `len` bytes from a fixed generator seeded with `seed`: the host knows the
/// files without reading the image.
pub(crate) fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut bytes = Vec::with_capacity(len + 8);
    while bytes.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend_from_slice(&state.to_le_bytes());
    }
    bytes.truncate(len);
    bytes
}

/// The bytes of `/www/10k.bin` and `/www/256k.bin`.
pub fn www_10k() -> &'static [u8] {
    static BYTES: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    BYTES.get_or_init(|| noise(0x6a09_e667_f3bc_c908, WWW_10K_LEN))
}

/// `/www/256k.bin` is the file of the images with the network that the probe
/// of TLS fetches too.
pub fn www_256k() -> &'static [u8] {
    crate::net_tls::big_file()
}

/// The directory of nginx's source as tools/build-nginx.py unpacked it.
fn nginx_source() -> Result<std::path::PathBuf, String> {
    let version = packages::value("nginx", "version")?;
    Ok(target_dir().join(format!("nginx/nginx-{version}")))
}

/// `conf/mime.types` of nginx's source, read once in a run of xtask. Where
/// the script has not run (the check of the descriptions needs the paths of
/// an image only) it is empty, and the build of an image with nginx refuses
/// it so (`terms_files`).
pub fn mime_types() -> &'static [u8] {
    static BYTES: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    BYTES.get_or_init(|| {
        nginx_source()
            .and_then(|dir| std::fs::read(dir.join("conf/mime.types")).map_err(|e| e.to_string()))
            .unwrap_or_default()
    })
}

/// The files of the terms of nginx and PCRE2 for an image whose programs
/// include nginx: the names and the bytes, to go in the image's list.
pub fn terms_files() -> Result<[(&'static str, Vec<u8>); 4], String> {
    if mime_types().is_empty() {
        return Err("nginx's mime.types is missing: run tools/build-nginx.py".to_owned());
    }
    let nginx = packages::value("nginx", "version")?;
    let nginx_url = packages::value("nginx", "url")?;
    let nginx_sha256 = packages::value("nginx", "sha256")?;
    let pcre2 = packages::value("pcre2", "version")?;
    let pcre2_url = packages::value("pcre2", "url")?;
    let pcre2_sha256 = packages::value("pcre2", "sha256")?;
    let nginx_licence = crate::notices::licence_text("nginx")?;
    let pcre2_licence = crate::notices::licence_text("pcre2")?;
    let relibc = crate::script_value("tools/build-relibc.py", "COMMIT")?;
    let commit = crate::rtbench2::commit();
    let nginx_note = format!(
        "/bin/nginx is nginx {nginx}, Copyright (C) Igor Sysoev and Nginx, Inc.\n\
         Licensed under the BSD 2-clause licence (NGINX-LICENSE).\n\n\
         Its source: {nginx_url}\n\
         (SHA-256 {nginx_sha256}), built by tools/build-nginx.py of\n\
         https://github.com/stafeto/stafeto at commit {commit}: configure's\n\
         run-probes answered by tools/nginx/autotest-answer.py through\n\
         tools/nginx/cross-autotest.patch (auto/feature, auto/types/sizeof,\n\
         auto/endianness); no other file of nginx changed. /etc/nginx/mime.types\n\
         is the conf/mime.types of the source. Linked with PCRE2 {pcre2}\n\
         (PCRE2-SOURCE), OpenSSL with the modules of TLS and HTTP/2\n\
         (OPENSSL-SOURCE) and relibc https://github.com/stafeto/relibc at\n\
         commit {relibc} (THIRD-PARTY-NOTICES).\n"
    );
    let pcre2_note = format!(
        "/bin/nginx holds PCRE2 {pcre2}, the 8-bit library without JIT,\n\
         Copyright (c) University of Cambridge and the PCRE2 contributors.\n\
         Licensed under the BSD 3-clause licence with the PCRE2 exception\n\
         (PCRE2-LICENCE, the LICENCE.md of the release).\n\n\
         Its source: {pcre2_url}\n\
         (SHA-256 {pcre2_sha256}), built unchanged by nginx's Makefile\n\
         from tools/build-nginx.py.\n"
    );
    Ok([
        (NGINX_LICENSE, nginx_licence),
        (NGINX_SOURCE, nginx_note.into_bytes()),
        (PCRE2_LICENCE, pcre2_licence),
        (PCRE2_SOURCE, pcre2_note.into_bytes()),
    ])
}

/// The programs of the probe's image: those of the shell with the network
/// and nginx, with the network service built with its feature `probe-dump` (the dump of the
/// send queues and interest records that step 4b prints when it fails, `posix-net dump`). The
/// image is the probe's alone: no shipped image has a `probe-*` feature
/// (`no_shipped_image_builds_a_program_with_a_probe_break_or_crash_feature`).
pub fn programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = net::programs().to_vec();
        for program in &mut programs {
            if program.0 == "netd" {
                program.3 = &["instances-2", "probe-dump"];
            }
        }
        programs
    })
}

/// The programs of the image of the run with the counted steps: the network
/// service prints its longest steps.
pub fn steps_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = programs().to_vec();
        for program in &mut programs {
            if program.0 == "netd" {
                program.3 = &["steps"];
            }
        }
        programs
    })
}

/// SHA-256 (FIPS 180-4) of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in message.chunks(64) {
        let mut w = [0u32; 64];
        for (i, word) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 32];
    for (chunk, word) in out.chunks_mut(4).zip(h) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A connection that stays open for several requests of HTTP/1.1.
pub(crate) struct Connection {
    stream: TcpStream,
    /// Bytes read past the last answer.
    rest: Vec<u8>,
}

impl Connection {
    pub(crate) fn open(address: SocketAddr, within: Duration) -> Result<Connection, String> {
        let stream = crate::net_curl::connect_forwarded(&address, within)
            .map_err(|e| format!("connect: {e}"))?;
        stream
            .set_read_timeout(Some(within))
            .and_then(|()| stream.set_write_timeout(Some(within)))
            .and_then(|()| stream.set_nodelay(true))
            .map_err(|e| format!("socket options: {e}"))?;
        Ok(Connection {
            stream,
            rest: Vec::new(),
        })
    }

    /// One GET of `path`: the body of a 200 whose length the header gives.
    pub(crate) fn get(&mut self, path: &str) -> Result<Vec<u8>, String> {
        self.get_observed(path, || {})
    }

    pub(crate) fn get_observed(
        &mut self,
        path: &str,
        first_byte: impl FnOnce(),
    ) -> Result<Vec<u8>, String> {
        self.stream
            .write_all(
                format!(
                    "GET {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: nginx-probe\r\n\r\n"
                )
                .as_bytes(),
            )
            .map_err(|e| format!("request: {e}"))?;
        if self.rest.is_empty() {
            self.fill()?;
        }
        first_byte();
        let end = loop {
            if let Some(at) = self.rest.windows(4).position(|w| w == b"\r\n\r\n") {
                break at;
            }
            self.fill()?;
        };
        let head = String::from_utf8_lossy(&self.rest[..end]).into_owned();
        let status = head.lines().next().unwrap_or("");
        if !status.starts_with("HTTP/1.1 200 ") {
            return Err(format!("status line {status:?}"));
        }
        let length = content_length(&head).ok_or_else(|| format!("no length in {head:?}"))?;
        self.rest.drain(..end + 4);
        while self.rest.len() < length {
            self.fill()?;
        }
        let body: Vec<u8> = self.rest.drain(..length).collect();
        Ok(body)
    }

    /// The socket of the connection.
    pub(crate) fn stream(&mut self) -> &mut TcpStream {
        &mut self.stream
    }

    fn fill(&mut self) -> Result<(), String> {
        let mut chunk = [0u8; 16 * 1024];
        match self.stream.read(&mut chunk) {
            Ok(0) => Err(format!(
                "the connection closed with {} bytes pending",
                self.rest.len()
            )),
            Ok(n) => {
                self.rest.extend_from_slice(&chunk[..n]);
                Ok(())
            }
            Err(e) => Err(format!("read after {} bytes: {e}", self.rest.len())),
        }
    }
}

/// The value of `Content-Length` in the head of an answer.
fn content_length(head: &str) -> Option<usize> {
    head.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().ok())?
    })
}

/// Fails unless `body` is `want`, by SHA-256; names the first difference.
pub(crate) fn same(what: &str, body: &[u8], want: &[u8]) -> Result<(), String> {
    if sha256(body) == sha256(want) {
        return Ok(());
    }
    let first = body.iter().zip(want).position(|(a, b)| a != b);
    Err(format!(
        "{what}: {} bytes with SHA-256 {}, wanted {} bytes with {}; the first difference at {first:?}",
        body.len(),
        hex(&sha256(body)),
        want.len(),
        hex(&sha256(want))
    ))
}

/// `requests` GETs of the page over `connections` connections at once,
/// each connection open for its share; every body is the page. The
/// connections are made one after another: slirp listens on the forwarded
/// port of the host with a backlog of one, and macOS gives up a connection
/// whose SYN found that queue full after 7.8 s (sixteen connects at once to
/// a listener of backlog 1 that accepts every 0.5 s lose nine of them on
/// the host alone).
pub(crate) fn pages(
    address: SocketAddr,
    requests: usize,
    connections: usize,
) -> Result<(), String> {
    let mut open = Vec::new();
    for n in 0..connections {
        open.push(
            Connection::open(address, READ_WITHIN)
                .map_err(|e| format!("connection {} of {connections}: {e}", n + 1))?,
        );
    }
    let started = Instant::now();
    let threads: Vec<_> = open
        .into_iter()
        .enumerate()
        .map(|(n, mut connection)| {
            let share = requests / connections + usize::from(n < requests % connections);
            std::thread::spawn(move || -> Result<(), String> {
                for k in 0..share {
                    let body = connection
                        .get("/index.html")
                        .map_err(|e| format!("request {} of {share}: {e}", k + 1))?;
                    same("the page", &body, rootfs::www_index())?;
                }
                Ok(())
            })
        })
        .collect();
    // Every connection's end, so that a failure names all that failed and
    // when.
    let mut failed = Vec::new();
    for (n, thread) in threads.into_iter().enumerate() {
        let result = thread
            .join()
            .map_err(|_| "a request thread panicked".to_owned())?;
        if let Err(why) = result {
            failed.push(format!(
                "connection {} of {connections} ({} ms): {why}",
                n + 1,
                started.elapsed().as_millis()
            ));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("; "))
    }
}

/// The first request, which waits for nginx to listen: a SYN that comes
/// before a worker listens is answered by a reset that slirp turns into a
/// closed connection.
pub(crate) fn first_page(address: SocketAddr) -> Result<(), String> {
    let started = Instant::now();
    loop {
        let answer = Connection::open(address, Duration::from_secs(2))
            .and_then(|mut c| c.get("/index.html"));
        match answer {
            Ok(body) => return same("the first page", &body, rootfs::www_index()),
            Err(_) if started.elapsed() < LISTEN_WITHIN => {
                std::thread::sleep(Duration::from_millis(300))
            }
            Err(why) => return Err(format!("the first request: {why}")),
        }
    }
}

/// What a line of the console says after the probe's marker: the shell
/// prints `ngx-TAG-end` for `echo ngx-"TAG"-end`, which the echo of the
/// typed command does not hold.
pub(crate) fn marker(run: &mut qemu::Run, tag: &str, within: Duration) -> Result<(), String> {
    run.send(&format!("echo ngx-\"{tag}\"-end"))?;
    let want = format!("ngx-{tag}-end");
    run.expect_line(&want.clone(), |l| l.trim_end().ends_with(&want), within)?;
    Ok(())
}

/// The processes of the guest whose name holds `nginx`: (PID, user ID).
pub(crate) fn nginx_processes(run: &mut qemu::Run, tag: &str) -> Result<Vec<(u32, u32)>, String> {
    let from = run.lines().len();
    run.send("grep -E '^(Name|Uid):' /proc/[0-9]*/status")?;
    marker(run, tag, DIALOG_STEP)?;
    Ok(processes_of(&run.lines()[from..]))
}

/// The nginx processes in the lines `/proc/PID/status:Name:\tNAME` and
/// `/proc/PID/status:Uid:\tREAL ...` of `grep`.
fn processes_of(lines: &[String]) -> Vec<(u32, u32)> {
    let mut names: Vec<(u32, String)> = Vec::new();
    let mut users: Vec<(u32, u32)> = Vec::new();
    for line in lines {
        let Some(rest) = line.split("/proc/").nth(1) else {
            continue;
        };
        let Some((pid, rest)) = rest.split_once("/status:") else {
            continue;
        };
        let Ok(pid) = pid.parse::<u32>() else {
            continue;
        };
        if let Some(name) = rest.strip_prefix("Name:") {
            names.push((pid, name.trim().to_owned()));
        } else if let Some(ids) = rest.strip_prefix("Uid:")
            && let Some(Ok(uid)) = ids.split_whitespace().next().map(str::parse::<u32>)
        {
            users.push((pid, uid));
        }
    }
    let mut out: Vec<(u32, u32)> = names
        .iter()
        .filter(|(_, name)| name.contains("nginx"))
        .filter_map(|(pid, _)| users.iter().find(|(p, _)| p == pid).copied())
        .collect();
    out.sort_unstable();
    out
}

/// The master (user 0) and the workers (user 65534) of `processes`, or why
/// they are not one master and four workers.
fn master_and_workers(processes: &[(u32, u32)]) -> Result<(u32, Vec<u32>), String> {
    let masters: Vec<u32> = processes.iter().filter(|p| p.1 == 0).map(|p| p.0).collect();
    let workers: Vec<u32> = processes
        .iter()
        .filter(|p| p.1 == 65534)
        .map(|p| p.0)
        .collect();
    if processes.len() != WORKERS + 1 || masters.len() != 1 || workers.len() != WORKERS {
        return Err(format!(
            "the nginx processes (PID, user ID) are {processes:?}: wanted a master of user 0 and {WORKERS} workers of user 65534"
        ));
    }
    Ok((masters[0], workers))
}

/// Waits for `count` more lines of nginx that hold `what`.
pub(crate) fn lines_of(
    run: &mut qemu::Run,
    what: &str,
    count: usize,
    within: Duration,
) -> Result<(), String> {
    for _ in 0..count {
        run.expect_line(what, |l| l.contains(what), within)?;
    }
    Ok(())
}

/// `nginx -c SETTINGS &`, with its PID in the shell's `M`: the event method
/// and the four workers on the console.
pub(crate) fn start(run: &mut qemu::Run, settings: &str) -> Result<(), String> {
    run.send(&format!("nginx -c {settings} & M=$!"))?;
    run.expect_line(
        "the event method",
        |l| l.contains("using the \"epoll\" event method"),
        START_WITHIN,
    )?;
    lines_of(run, "start worker process ", WORKERS, START_WITHIN)
}

/// `kill -QUIT` of the master and the wait for it: within `QUIT_WITHIN`.
fn quit(run: &mut qemu::Run, tag: &str) -> Result<(), String> {
    let started = Instant::now();
    run.send("kill -QUIT $M; wait $M")?;
    marker(run, tag, QUIT_WITHIN)?;
    let took = started.elapsed();
    if took > QUIT_WITHIN {
        return Err(format!("the master took {} ms to end", took.as_millis()));
    }
    println!(
        "nginx-probe: SIGQUIT ended nginx in {} ms",
        took.as_millis()
    );
    Ok(())
}

/// The counter of the shared buffers of the network service in KiB, from
/// `posix-net stat`: `posix-net: buffers N limit L buffered K KiB`.
pub(crate) fn buffered(run: &mut qemu::Run) -> Result<(u32, u64), String> {
    run.send("posix-net stat")?;
    let line = run.expect_line(
        "posix-net stat",
        |l| l.contains("posix-net: buffers ") && l.contains(" buffered "),
        DIALOG_STEP,
    )?;
    stat_numbers(&line).ok_or_else(|| format!("the line {line:?}"))
}

/// Reads the count of sessions with a shared buffer until it is `wanted`:
/// after each short reading `single` is called for each connection to send
/// before the next reading (`BUFFER_EVERY` over `SPREAD_GAP`, one at a time)
/// and the count is read again, until `within` has passed. The last reading
/// comes back either way, so that the caller names a short count.
fn until_whole(
    wanted: u32,
    within: Duration,
    mut read: impl FnMut() -> Result<(u32, u64), String>,
    mut single: impl FnMut() -> Result<(), String>,
) -> Result<(u32, u64), String> {
    let began = Instant::now();
    let between = (BUFFER_EVERY.as_millis() / SPREAD_GAP.as_millis()) as usize * SPREAD_CONNECTIONS;
    loop {
        let (sessions, kib) = read()?;
        if sessions == wanted || began.elapsed() >= within {
            return Ok((sessions, kib));
        }
        for _ in 0..between {
            single()?;
        }
    }
}

/// One new connection that asks for the page, and then the gap.
fn single_page(address: SocketAddr) -> Result<(), String> {
    let body = Connection::open(address, READ_WITHIN)
        .and_then(|mut c| c.get("/index.html"))
        .map_err(|e| format!("a single connection after the reload: {e}"))?;
    same("the page after the reload", &body, rootfs::www_index())?;
    std::thread::sleep(SPREAD_GAP);
    Ok(())
}

/// (sessions with a buffer, KiB through the buffers) of the line of
/// `posix-net stat`.
fn stat_numbers(line: &str) -> Option<(u32, u64)> {
    let rest = line.split("posix-net: buffers ").nth(1)?;
    let mut words = rest.split_whitespace();
    let sessions = words.next()?.parse().ok()?;
    let kib = rest
        .split(" buffered ")
        .nth(1)?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    Some((sessions, kib))
}

/// The size of the pieces nginx sends a file in (`output_buffers 2 32k` of
/// tools/nginx/nginx.conf, `sendfile off`).
const SEND_PIECE: usize = 32 * 1024;

/// Whether `grown` KiB (the difference of two readings of the counter) show
/// that `answers` answers of `len` bytes went through the shared buffers.
///
/// A call of more than `proto_net::DATA_MAX` bytes goes through a cell and the
/// counter takes every byte it carries; a call of at most that many goes in
/// the message and the counter does not see it. nginx sends a file in pieces
/// of `SEND_PIECE` on a non-blocking socket, so when the queue of the socket
/// takes only a part of a piece, the call that sends the rest may be one of at
/// most `DATA_MAX` bytes. The rest of a piece is smaller after each partial
/// send, so at most one such call (of at most `DATA_MAX` bytes) falls to each
/// piece, and the header of the answer goes in a message too. The counter also
/// takes the bytes of the requests, which are read through a cell (a buffer of
/// 1 KiB, more than `DATA_MAX`); that only raises it.
///
/// The readings are whole KiB, each rounded down, so two of them differ from
/// the true growth by less than 1 KiB either way. The least growth that passes
/// is the bytes of the answers less the most that messages may carry (a
/// piece each) less 1 KiB for the rounding. A fall-back of the whole path
/// leaves growth near zero and fails.
fn through_buffers(grown: u64, answers: usize, len: usize) -> Result<(), String> {
    let pieces = answers * len.div_ceil(SEND_PIECE);
    let by_message = (pieces * proto_net::DATA_MAX).div_ceil(1024) as u64;
    let total = (answers * len / 1024) as u64;
    let least = total - by_message - 1;
    if grown < least {
        return Err(format!(
            "the shared buffers carried {grown} KiB for {answers} answers of {} KiB (wanted {least} at least: {total} KiB less {by_message} KiB that messages may carry less 1 KiB of rounding): the answers did not go through them",
            len / 1024
        ));
    }
    Ok(())
}

/// Step 4: five answers of 256 KiB through the shared buffers, five of 10 KiB.
fn large_files(run: &mut qemu::Run, address: SocketAddr) -> Result<(), String> {
    let (_, before) = buffered(run)?;
    let mut fetched = Vec::new();
    for n in 0..LARGE_FETCHES {
        let mut connection = Connection::open(address, READ_WITHIN)
            .map_err(|e| format!("GET /256k.bin {}: {e}", n + 1))?;
        let at = Instant::now();
        let body = connection
            .get("/256k.bin")
            .map_err(|e| format!("GET /256k.bin {}: {e}", n + 1))?;
        fetched.push(at.elapsed());
        same(&format!("GET /256k.bin {}", n + 1), &body, www_256k())?;
    }
    let (sessions, after) = buffered(run)?;
    let answer = fetched.iter().sum::<Duration>() / LARGE_FETCHES as u32;
    let grown = after.wrapping_sub(before);
    through_buffers(grown, LARGE_FETCHES, WWW_256K_LEN)?;
    for n in 0..SMALL_FETCHES {
        let body = Connection::open(address, READ_WITHIN)
            .and_then(|mut c| c.get("/10k.bin"))
            .map_err(|e| format!("GET /10k.bin {}: {e}", n + 1))?;
        same(&format!("GET /10k.bin {}", n + 1), &body, www_10k())?;
    }
    println!(
        "nginx-probe: {LARGE_FETCHES} x 256 KiB and {SMALL_FETCHES} x 10 KiB by SHA-256; the shared buffers carried {grown} KiB, {sessions} sessions hold one"
    );
    // The cost of reading the file nginx sends: the file service answers
    // pread in messages of at most 1 016 bytes (proto_fs::MAX_READ).
    run.send(&format!("posix-net readfile /www/256k.bin {READ_ROUNDS}"))?;
    let line = run.expect_line(
        "posix-net readfile",
        |l| l.contains("posix-net: readfile "),
        DIALOG_STEP * 3,
    )?;
    let read = readfile_mean(&line).ok_or_else(|| format!("the line {line:?}"))?;
    println!(
        "nginx-probe: a pread of /www/256k.bin in 32 KiB pieces takes {read} us on the mean ({READ_ROUNDS} rounds, {} messages of the file service of at most {} bytes); a GET of it from the host {} us",
        WWW_256K_LEN.div_ceil(proto_fs_max_read()),
        proto_fs_max_read(),
        answer.as_micros()
    );
    Ok(())
}

/// The reads of the file in `posix-net readfile`.
const READ_ROUNDS: usize = 100;

/// The most bytes the file service answers a read with (proto_fs::MAX_READ:
/// MESSAGE_MAX less the reply's header).
fn proto_fs_max_read() -> usize {
    1016
}

/// The mean time of one read in microseconds of the line `posix-net:
/// readfile B bytes N rounds mean M us least L us most X us`.
pub(crate) fn readfile_mean(line: &str) -> Option<u64> {
    line.split(" mean ")
        .nth(1)?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// Step 5: SIGHUP under a new connection every 50 ms; none fails, and new
/// workers stand in for the old ones.
fn reload(run: &mut qemu::Run, address: SocketAddr, old: &[u32]) -> Result<(), String> {
    let stop = Arc::new(AtomicBool::new(false));
    let asking = {
        let stop = stop.clone();
        std::thread::spawn(move || -> Result<usize, String> {
            let mut done = 0;
            while !stop.load(Ordering::Relaxed) {
                let body = Connection::open(address, READ_WITHIN)
                    .and_then(|mut c| c.get("/index.html"))
                    .map_err(|e| format!("request {} of the reload: {e}", done + 1))?;
                same("the page in the reload", &body, rootfs::www_index())?;
                done += 1;
                std::thread::sleep(RELOAD_GAP);
            }
            Ok(done)
        })
    };
    let asked = (|| {
        std::thread::sleep(Duration::from_millis(500));
        run.send("kill -HUP $M")?;
        run.expect_line(
            "reconfiguring",
            |l| l.contains("reconfiguring"),
            START_WITHIN,
        )?;
        lines_of(run, "start worker process ", WORKERS, START_WITHIN)?;
        std::thread::sleep(RELOAD_FOR);
        Ok::<(), String>(())
    })();
    stop.store(true, Ordering::Relaxed);
    let done = asking
        .join()
        .map_err(|_| "the thread of the reload panicked".to_owned())??;
    asked?;
    let (_, workers) = master_and_workers(&nginx_processes(run, "reload")?)?;
    if let Some(pid) = workers.iter().find(|w| old.contains(w)) {
        return Err(format!(
            "worker {pid} lived through the reload (old {old:?}, now {workers:?})"
        ));
    }
    println!(
        "nginx-probe: SIGHUP under {done} requests on new connections, none failed; workers {old:?} became {workers:?}"
    );
    // The new workers took their buffers while the old ones still held
    // theirs: the old ones gave them back, the new ones hold one each, and an
    // answer of 256 KiB goes through the buffers.
    let (_, before) = buffered(run)?;
    let body = Connection::open(address, READ_WITHIN)
        .and_then(|mut c| c.get("/256k.bin"))
        .map_err(|e| format!("GET /256k.bin after the reload: {e}"))?;
    same("GET /256k.bin after the reload", &body, www_256k())?;
    // A new worker asks for its buffer when it first reads a request of more
    // than 800 bytes from a connection it accepted. The service hands the
    // connections of the group to the workers round-robin
    // (services/netd/src/reuse.rs), so single connections 50 ms apart reach
    // all four workers within 2 s, as the ones of the reload itself did.
    // The KiB of the answer are read first: the connections that follow
    // carry the page through the buffers too.
    let (_, after) = buffered(run)?;
    let answered = Instant::now();
    let (sessions, _) = until_whole(
        WORKERS as u32,
        BUFFER_WITHIN,
        || buffered(run),
        || single_page(address),
    )?;
    let grown = after.wrapping_sub(before);
    if sessions as usize != WORKERS {
        return Err(format!(
            "after the reload {sessions} sessions hold a shared buffer (wanted {WORKERS}, one for each new worker)"
        ));
    }
    through_buffers(grown, 1, WWW_256K_LEN).map_err(|e| format!("after the reload: {e}"))?;
    println!(
        "nginx-probe: after the reload {sessions} sessions hold a buffer ({} ms after the answer, on single connections), and 256 KiB went through them",
        answered.elapsed().as_millis()
    );
    Ok(())
}

/// What `nginx -V` printed names the modules of TLS and HTTP/2 and the
/// OpenSSL nginx was built with.
fn modules_verdict(lines: &[String]) -> Result<(), String> {
    let all = lines.join(" ");
    let words: Vec<&str> = all.split_whitespace().collect();
    for module in ["--with-http_ssl_module", "--with-http_v2_module"] {
        if !words.contains(&module) {
            return Err(format!("nginx -V names no {module}: {lines:?}"));
        }
    }
    if !all.contains("built with OpenSSL 3.") {
        return Err(format!("nginx -V names no OpenSSL: {lines:?}"));
    }
    let version = lines
        .iter()
        .find(|l| l.contains("built with OpenSSL"))
        .map_or("", |l| l.trim());
    println!("nginx-probe: {version}; the modules of TLS and HTTP/2 are in");
    Ok(())
}

/// The host's curl against nginx's server of TLS on the forwarded port:
/// `nginx.stafeto.test` resolved to 127.0.0.1, the certificate checked
/// against the probe CA (`ca.crt` of `ca`), the bodies written to `dir`.
pub(crate) struct Tls {
    pub(crate) port: u16,
    pub(crate) ca: PathBuf,
    pub(crate) dir: PathBuf,
}

/// What a run of the host's curl ended with: its code, what it wrote
/// (`-w`) and what it said on stderr.
struct Ended {
    code: i32,
    written: String,
    said: String,
}

impl Tls {
    fn url(&self, path: &str) -> String {
        format!("https://{TLS_NAME}:{}{path}", self.port)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// curl with `args`, with the probe CA when `checked`.
    fn curl(&self, checked: bool, args: &[String]) -> Result<Ended, String> {
        self.curl_watched(checked, args, None, &mut || {})
    }

    /// curl as `curl`, and when it still runs after `watch` seconds `at_watch` is called once
    /// (with curl running on): the guest is asked for its state while the sockets still stand.
    fn curl_watched(
        &self,
        checked: bool,
        args: &[String],
        watch: Option<Duration>,
        at_watch: &mut dyn FnMut(),
    ) -> Result<Ended, String> {
        let mut command = Command::new("curl");
        command
            .args(["-sS", "--max-time"])
            .arg(CLIENT_WITHIN.as_secs().to_string())
            .arg("--resolve")
            .arg(format!("{TLS_NAME}:{}:127.0.0.1", self.port));
        if checked {
            command.arg("--cacert").arg(self.ca.join("ca.crt"));
        }
        command
            .args(args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let began = Instant::now();
        let mut child = command
            .spawn()
            .map_err(|e| format!("the host's curl: {e}"))?;
        let mut watched = watch.is_none();
        loop {
            if child
                .try_wait()
                .map_err(|e| format!("the host's curl: {e}"))?
                .is_some()
            {
                break;
            }
            if !watched && watch.is_some_and(|w| began.elapsed() >= w) {
                watched = true;
                at_watch();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("the host's curl: {e}"))?;
        Ok(Ended {
            code: output.status.code().unwrap_or(-1),
            written: String::from_utf8_lossy(&output.stdout).into_owned(),
            said: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// The last lines of what a client said, for an error.
fn last_lines(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(12)..].join(" | ")
}

/// Fails unless the file `path` holds `want`.
fn same_file(what: &str, path: &Path, want: &[u8]) -> Result<(), String> {
    let body = std::fs::read(path).map_err(|e| format!("{what}: {}: {e}", path.display()))?;
    same(what, &body, want)
}

fn arg(text: impl Into<String>) -> String {
    text.into()
}

/// What curl says when it was built without an option it was given: the
/// curl of macOS (LibreSSL) has no `--tlsv1.3`.
const NOT_BUILT_IN: &str = "not found built-in";

/// Step 4a: TLS 1.3 with HTTP/2, and HTTP/1.1 over TLS. curl asks for TLS
/// 1.3 alone (`--tlsv1.3`) where it can; either way what it says (`-v`)
/// must name TLS 1.3 as the version of the connection.
pub(crate) fn tls_versions(tls: &Tls) -> Result<(), String> {
    let mut only13 = true;
    for (flag, version) in [("--http2", "2"), ("--http1.1", "1.1")] {
        let out = tls.file("version.html");
        let at = Instant::now();
        let fetch = |only13: bool| {
            let mut args = vec![arg("-v")];
            if only13 {
                args.push(arg("--tlsv1.3"));
            }
            args.extend([
                arg(flag),
                arg("-w"),
                arg("%{http_version}"),
                arg("-o"),
                arg(out.to_string_lossy()),
                tls.url("/index.html"),
            ]);
            tls.curl(true, &args)
        };
        let mut ended = fetch(only13)?;
        if only13 && ended.code == 4 && ended.said.contains(NOT_BUILT_IN) {
            println!(
                "nginx-probe: 4a: the host's curl has no --tlsv1.3 (code 4); the version is checked in what it says"
            );
            only13 = false;
            ended = fetch(only13)?;
        }
        let tls13 = ended.said.lines().any(crate::net_tls::negotiated_tls13);
        if ended.code != 0 || ended.written.trim() != version || !tls13 {
            return Err(format!(
                "4a: curl --tlsv1.3 {flag} ended with {}, HTTP version {:?} (wanted {version}), TLS 1.3 {tls13}: {}",
                ended.code,
                ended.written.trim(),
                last_lines(&ended.said)
            ));
        }
        same_file(
            &format!("4a: the page with {flag}"),
            &out,
            rootfs::www_index(),
        )?;
        println!(
            "nginx-probe: 4a: TLS 1.3, HTTP/{version} with {flag}, the page whole in {} ms",
            at.elapsed().as_millis()
        );
    }
    Ok(())
}

/// (HTTP version, new connections) of each transfer in what curl wrote
/// with `-w '%{http_version} %{num_connects} ...\n'`.
fn transfers_of(written: &str) -> Vec<(String, usize)> {
    written
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let version = words.next()?;
            Some((version.to_owned(), words.next()?.parse().ok()?))
        })
        .collect()
}

/// The transfers of a line of `-w '%{http_version} %{num_connects} %{exitcode} %{errormsg}
/// %{size_download} %{time_total}\n'` that did not end with exit code 0, or took past `slow`
/// seconds, one text each: the exit code, its message, the bytes and the seconds. The message
/// may hold spaces, so the numbers are taken from the ends of the line.
fn failed_transfers(written: &str, slow: f64) -> Vec<String> {
    let mut found = Vec::new();
    for (n, line) in written.lines().enumerate() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.len() < 5 || words[1].parse::<usize>().is_err() {
            continue;
        }
        let (code, size, seconds) = (words[2], words[words.len() - 2], words[words.len() - 1]);
        let message = words[3..words.len() - 2].join(" ");
        let late = seconds.parse::<f64>().is_ok_and(|s| s > slow);
        if code != "0" || late {
            found.push(format!(
                "transfer {n}: exit code {code} ({message}), {size} bytes, {seconds} s"
            ));
        }
    }
    found
}

/// How long step 4b may take: a run takes about 2 s, and a connection that nginx closes after its
/// send timeout of 60 s (#826) takes 60 s or more.
const H2_WITHIN: Duration = Duration::from_secs(20);

/// What the guest says of its sockets while step 4b stands or after it failed: the network
/// service's dump of the send queues and interest records of both its instances (`posix-net
/// dump`, a service built with `probe-dump`) and its counters (`posix-net stat`, with
/// `late_ready`), printed into the log. What the guest cannot say is told in a line.
fn guest_diagnosis(run: &mut qemu::Run, when: &str) {
    match crate::net_tls::capture(run, "posix-net dump; posix-net stat", "diag", DIALOG_STEP) {
        Ok(lines) => {
            println!("nginx-probe: the guest {when}:");
            for line in lines {
                println!("nginx-probe:   {}", line.trim_end());
            }
        }
        Err(e) => println!("nginx-probe: the guest could not be asked {when}: {e}"),
    }
}

/// `late_ready` of `posix-net stat`: the takes at a deadline that found records, since boot.
fn late_ready(run: &mut qemu::Run) -> Result<u64, String> {
    let lines = crate::net_tls::capture(run, "posix-net stat", "late", DIALOG_STEP)?;
    lines
        .iter()
        .find_map(|l| {
            l.trim()
                .strip_prefix("posix-net: late_ready ")?
                .trim()
                .parse()
                .ok()
        })
        .ok_or_else(|| format!("no late_ready line in {lines:?}"))
}

/// Step 4b with the guest watched: `late_ready` is read before and after and the difference
/// printed; when 4b has not ended after `H2_WITHIN` the guest's dump is taken at that time, while
/// curl runs on and the sockets stand; a failure that came with no such time takes it after.
fn streams_watched(run: &mut qemu::Run, tls: &Tls, when: &str) -> Result<(), String> {
    let before = late_ready(run);
    let dumped = std::cell::Cell::new(false);
    let result = tls_streams_with(tls, when, &mut || {
        dumped.set(true);
        guest_diagnosis(
            run,
            &format!(
                "{} s into step 4b {when}, curl still running",
                H2_WITHIN.as_secs()
            ),
        );
    });
    if result.is_err() && !dumped.get() {
        guest_diagnosis(run, &format!("after the failure of step 4b {when}"));
    }
    match (before, late_ready(run)) {
        (Ok(before), Ok(after)) => println!(
            "nginx-probe: 4b {when}: late_ready {before} before, {after} after, {} during the step",
            after.saturating_sub(before)
        ),
        (before, after) => println!(
            "nginx-probe: 4b {when}: late_ready could not be read: before {before:?}, after {after:?}"
        ),
    }
    result
}

/// Step 4b: 100 requests of the page in one curl, HTTP/2 streams of one
/// connection, and the file of 256 KiB over HTTP/2.
pub(crate) fn tls_streams(tls: &Tls, when: &str) -> Result<(), String> {
    tls_streams_with(tls, when, &mut || {})
}

/// Step 4b; `at_watch` is called once when the run of the 100 requests has taken `H2_WITHIN`
/// and curl still runs.
fn tls_streams_with(tls: &Tls, when: &str, at_watch: &mut dyn FnMut()) -> Result<(), String> {
    let mut args = vec![
        arg("--http2"),
        arg("--parallel"),
        arg("--parallel-max"),
        arg(H2_STREAMS.to_string()),
        arg("-w"),
        arg(
            "%{http_version} %{num_connects} %{exitcode} %{errormsg} %{size_download} %{time_total}\\n",
        ),
    ];
    for n in 0..H2_REQUESTS {
        args.push(arg("-o"));
        args.push(arg(tls.file(&format!("stream-{n}")).to_string_lossy()));
        args.push(tls.url("/index.html"));
    }
    let at = Instant::now();
    let ended = tls.curl_watched(true, &args, Some(H2_WITHIN), at_watch)?;
    let took = at.elapsed();
    let transfers = transfers_of(&ended.written);
    let connects: usize = transfers.iter().map(|t| t.1).sum();
    let failed = failed_transfers(&ended.written, H2_WITHIN.as_secs_f64());
    if took > H2_WITHIN {
        return Err(format!(
            "4b {when}: {H2_REQUESTS} requests took {:.1} s, past {} s (a run takes about 2 s; curl ended with {}): {} | {}",
            took.as_secs_f64(),
            H2_WITHIN.as_secs(),
            ended.code,
            failed.join(" | "),
            last_lines(&ended.said)
        ));
    }
    if ended.code != 0
        || transfers.len() != H2_REQUESTS
        || transfers.iter().any(|t| t.0 != "2")
        || connects != 1
    {
        return Err(format!(
            "4b {when}: curl --http2 --parallel ended with {}, {} transfers of {H2_REQUESTS} over {connects} connections (wanted one), versions {:?}, after {:.1} s: {} | {}",
            ended.code,
            transfers.len(),
            transfers.iter().map(|t| t.0.as_str()).collect::<Vec<_>>(),
            took.as_secs_f64(),
            failed.join(" | "),
            last_lines(&ended.said)
        ));
    }
    for n in 0..H2_REQUESTS {
        same_file(
            &format!("4b {when}: stream {}", n + 1),
            &tls.file(&format!("stream-{n}")),
            rootfs::www_index(),
        )?;
    }
    let big = tls.file("256k.bin");
    let at = Instant::now();
    let ended = tls.curl(
        true,
        &[
            arg("--http2"),
            arg("-w"),
            arg("%{http_version}"),
            arg("-o"),
            arg(big.to_string_lossy()),
            tls.url("/256k.bin"),
        ],
    )?;
    let big_took = at.elapsed();
    if ended.code != 0 || ended.written.trim() != "2" {
        return Err(format!(
            "4b {when}: GET /256k.bin over HTTP/2 ended with {}, HTTP version {:?}: {}",
            ended.code,
            ended.written.trim(),
            last_lines(&ended.said)
        ));
    }
    same_file(&format!("4b {when}: /256k.bin"), &big, www_256k())?;
    println!(
        "nginx-probe: 4b {when}: {H2_REQUESTS} requests as HTTP/2 streams of one connection in {} ms, every page whole; 256 KiB over HTTP/2 in {} ms",
        took.as_millis(),
        big_took.as_millis()
    );
    Ok(())
}

/// Step 4c: the certificate is the probe CA's, which the host does not
/// know.
pub(crate) fn tls_unknown_ca(tls: &Tls) -> Result<(), String> {
    let ended = tls.curl(
        false,
        &[arg("-o"), arg("/dev/null"), tls.url("/index.html")],
    )?;
    if ended.code != 60 {
        return Err(format!(
            "4c: curl without the probe CA ended with {} (wanted 60): {}",
            ended.code,
            last_lines(&ended.said)
        ));
    }
    let out = tls.file("insecure.html");
    let ended = tls.curl(
        false,
        &[
            arg("-k"),
            arg("-o"),
            arg(out.to_string_lossy()),
            tls.url("/index.html"),
        ],
    )?;
    if ended.code != 0 {
        return Err(format!(
            "4c: curl -k ended with {}: {}",
            ended.code,
            last_lines(&ended.said)
        ));
    }
    same_file("4c: the page with -k", &out, rootfs::www_index())?;
    println!("nginx-probe: 4c: without the probe CA curl ends with 60, with -k the page is whole");
    Ok(())
}

/// Step 4d: the guest's curl against nginx over the loopback of the network
/// service; the leaf is the anchor (curl takes a partial chain).
fn tls_in_guest(run: &mut qemu::Run) -> Result<(), String> {
    let at = Instant::now();
    let (code, lines) = crate::net_tls::coded(
        run,
        &format!(
            "curl -sS --cacert {SERVER_CRT} --resolve {TLS_NAME}:443:127.0.0.1 -o /tmp/tls.html https://{TLS_NAME}/index.html 2>&1 && cmp /tmp/tls.html /www/index.html 2>&1"
        ),
        "guest-tls",
        READ_WITHIN,
    )?;
    if code != 0 {
        return Err(format!(
            "4d: the guest's curl over the loopback ended with {code}: {lines:?}"
        ));
    }
    println!(
        "nginx-probe: 4d: the guest's curl over the loopback fetched the page whole in {} ms",
        at.elapsed().as_millis()
    );
    Ok(())
}

/// The host side of step 4f: `rounds` times, `per` connections to the
/// forwarded TLS port, then each closed the way `mode` says: `reset` (RST at
/// once), `hello` (three bytes of a record, then RST), `idle` (held for two
/// seconds, then an ordinary close).
const ABUSE_CLIENT: &str = r#"
import socket, struct, sys, time
port, mode, rounds, per = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
rst = struct.pack("ii", 1, 0)
for _ in range(rounds):
    conns = []
    for _ in range(per):
        s = socket.socket()
        s.settimeout(3)
        try:
            s.connect(("127.0.0.1", port))
        except OSError:
            s.close()
            continue
        conns.append(s)
    time.sleep(2 if mode == "idle" else 0.5)
    for s in conns:
        try:
            if mode == "hello":
                s.send(b"\x16\x03\x01")
            if mode != "idle":
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, rst)
        except OSError:
            pass
        s.close()
"#;

/// Step 4f: connections to the TLS port that end before any handshake, then
/// an ordinary request. Each connection that the peer resets while it waits
/// for `accept` leaves its socket of the queue closed, and the queues of the
/// four workers (32 each) are gone after 128 of them: the SYNs of the next
/// client go unanswered (stafeto-design#763). The workers are stopped
/// (SIGSTOP) while the connections come and go, so that every connection
/// is still in the queue when it ends.
pub(crate) fn tls_abuse(run: &mut qemu::Run, tls: &Tls, workers: &[u32]) -> Result<(), String> {
    let pids: Vec<String> = workers.iter().map(u32::to_string).collect();
    let pids = pids.join(" ");
    for (mode, stopped, rounds, per) in [
        ("reset", true, 12, 12),
        ("hello", true, 12, 12),
        ("idle", false, 2, 40),
    ] {
        let at = Instant::now();
        let mut outcome = abuse_mode(run, tls, &pids, mode, stopped, rounds, per);
        // Control for #1021: the first page must fail while every worker is paused.
        if stopped
            && outcome.is_ok()
            && std::env::var("STAFETO_TLS_BREAK").as_deref() == Ok("paused")
        {
            outcome = tls_page_after(tls, mode, rounds, per);
        }
        // The workers run again on every way out of the round, an error
        // included, so that the steps after it (and the shutdown) find them
        // as they were.
        let resumed = if stopped {
            run.send(&format!("kill -CONT {pids}"))
                .and_then(|()| marker(run, &format!("cont-{mode}"), DIALOG_STEP))
        } else {
            Ok(())
        };
        outcome?;
        resumed?;
        tls_page_after(tls, mode, rounds, per)?;
        println!(
            "nginx-probe: 4f {mode}: {} connections ended before the handshake, the next request got the page ({} ms)",
            rounds * per,
            at.elapsed().as_millis()
        );
    }
    Ok(())
}

/// The part of a round of step 4f in which the workers may be stopped: the
/// stop, the connections of the client.
fn abuse_mode(
    run: &mut qemu::Run,
    tls: &Tls,
    pids: &str,
    mode: &str,
    stopped: bool,
    rounds: usize,
    per: usize,
) -> Result<(), String> {
    if stopped {
        run.send(&format!("kill -STOP {pids}"))?;
        marker(run, &format!("stop-{mode}"), DIALOG_STEP)?;
    }
    let ran = Command::new("python3")
        .args(["-I", "-c", ABUSE_CLIENT])
        .arg(tls.port.to_string())
        .args([mode, &rounds.to_string(), &per.to_string()])
        .output()
        .map_err(|e| format!("4f {mode}: python3: {e}"))?;
    if !ran.status.success() {
        return Err(format!(
            "4f {mode}: the client ended with {}: {}",
            ran.status,
            last_lines(&String::from_utf8_lossy(&ran.stderr))
        ));
    }
    Ok(())
}

/// After the round of step 4f, with the workers running: an ordinary request
/// gets the page.
fn tls_page_after(tls: &Tls, mode: &str, rounds: usize, per: usize) -> Result<(), String> {
    std::thread::sleep(Duration::from_secs(1));
    let out = tls.file(&format!("abuse-{mode}.html"));
    let ended = tls.curl(
        true,
        &[
            arg("--max-time"),
            arg("20"),
            arg("-o"),
            arg(out.to_string_lossy()),
            tls.url("/index.html"),
        ],
    )?;
    if ended.code != 0 {
        return Err(format!(
            "4f {mode}: after {rounds} rounds of {per} connections that ended before the handshake curl ended with {}: {}",
            ended.code,
            last_lines(&ended.said)
        ));
    }
    same_file(&format!("4f {mode}: the page"), &out, rootfs::www_index())
}

/// One round of step 4g from the host: against each of the two ports, `per`
/// connections reset at once, `per` closed at once, `per` opened without
/// blocking and reset before the handshake ends, and `per` held until all are
/// open and then reset together. No pause: the caller asks for a page the
/// moment this ends.
const SCAN_CLIENT: &str = r#"
import socket, struct, sys
ports, per = [int(p) for p in sys.argv[1].split(",")], int(sys.argv[2])
rst = struct.pack("ii", 1, 0)
# SO_LINGER is set before the connect: macOS refuses it (EINVAL) on a socket that is shut down.
def opened(port, reset=False):
    s = socket.socket()
    if reset:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, rst)
    s.settimeout(2)
    try:
        s.connect(("127.0.0.1", port))
    except OSError:
        s.close()
        return None
    return s
for port in ports:
    for _ in range(per):
        s = opened(port, True)
        if s:
            s.close()
    for _ in range(per):
        s = opened(port)
        if s:
            s.close()
    for _ in range(per):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, rst)
        s.setblocking(False)
        s.connect_ex(("127.0.0.1", port))
        s.close()
    held = [opened(port, True) for _ in range(per)]
    for s in held:
        if s:
            s.close()
"#;

/// The rounds of step 4g and whether the time bound of the run still holds:
/// `NGINX_SCAN_ROUNDS` (a number from 1 up) raises them above the five of a
/// plain run and lifts the bound.
fn scan_rounds(text: Option<&str>) -> (usize, bool) {
    match text.and_then(|t| t.trim().parse::<usize>().ok()) {
        Some(n) if n >= 1 => (n, n > SCAN_ROUNDS),
        _ => (SCAN_ROUNDS, false),
    }
}

const SCAN_ROUNDS: usize = 5;
const SCAN_PER: usize = 12;

/// Step 4g. The first request after a round of scan traffic is the one that
/// failed once on a real machine, so each check is made once, at once, and a
/// failure ends the run with the round and the check named.
pub(crate) fn tls_scan(tls: &Tls, address: SocketAddr, rounds: usize) -> Result<(), String> {
    // Both ports by default; `NGINX_SCAN_PORTS` `80` or `443` takes one.
    let ports = match std::env::var("NGINX_SCAN_PORTS").as_deref() {
        Ok("80") => address.port().to_string(),
        Ok("443") => tls.port.to_string(),
        _ => format!("{},{}", address.port(), tls.port),
    };
    let at = Instant::now();
    for round in 1..=rounds {
        let round_began = Instant::now();
        let mut held = Connection::open(address, CLIENT_WITHIN)
            .map_err(|e| format!("4g round {round}: the long-lived connection: {e}"))?;
        same(
            &format!("4g round {round}: the long-lived connection before the round"),
            &held.get("/index.html").map_err(|e| format!("4g round {round}: reading the page on the long-lived connection before the round: {e}"))?,
            rootfs::www_index(),
        )?;
        // The connection is idle from here to its last request.
        let held_idle_since = Instant::now();
        let ran = Command::new("python3")
            .args(["-I", "-c", SCAN_CLIENT])
            .arg(&ports)
            .arg(SCAN_PER.to_string())
            .output()
            .map_err(|e| format!("4g round {round}: python3: {e}"))?;
        if !ran.status.success() {
            return Err(format!(
                "4g round {round}: the client ended with {}: {}",
                ran.status,
                last_lines(&String::from_utf8_lossy(&ran.stderr))
            ));
        }
        // The first requests, at once.
        let out = tls.file(&format!("scan-{round}.html"));
        let ended = tls.curl(
            true,
            &[
                arg("--max-time"),
                arg("20"),
                arg("-o"),
                arg(out.to_string_lossy()),
                tls.url("/index.html"),
            ],
        )?;
        if ended.code != 0 {
            return Err(format!(
                "4g round {round}: the first request over TLS after the scan traffic ended with {}: {}",
                ended.code,
                last_lines(&ended.said)
            ));
        }
        same_file(
            &format!("4g round {round}: the page over TLS"),
            &out,
            rootfs::www_index(),
        )?;
        let mut plain = Connection::open(address, CLIENT_WITHIN).map_err(|e| {
            format!("4g round {round}: the first connection to HTTP after the scan traffic: {e}")
        })?;
        same(
            &format!("4g round {round}: the page over HTTP"),
            &plain.get("/index.html").map_err(|e| format!("4g round {round}: reading the page on the first HTTP connection after the scan traffic: {e}"))?,
            rootfs::www_index(),
        )?;
        same(
            &format!("4g round {round}: the long-lived connection after the round"),
            &held.get("/index.html").map_err(|e| format!("4g round {round}: reading the page on the long-lived connection after the round (opened before it): {e}; the connection was idle for {} s against the keep-alive of {KEEPALIVE_S} s", held_idle_since.elapsed().as_secs()))?,
            rootfs::www_index(),
        )?;
        println!(
            "nginx-probe: 4g round {round}: {} ms",
            round_began.elapsed().as_millis()
        );
    }
    println!(
        "nginx-probe: 4g {rounds} rounds of {} connections to port(s) {ports} ended at once or before the handshake: every first request, over TLS and over HTTP, and the long-lived connection answered ({} ms)",
        SCAN_PER * 4,
        at.elapsed().as_millis()
    );
    Ok(())
}

/// The seconds the first request after the scan of step 4h may take (curl `--max-time`): a
/// service that stopped taking frames after the flood of unanswered RSTs answers late, as each
/// frame it sends moves the queue on by one batch (stafeto#456).
const FIRST_AFTER_SCAN_S: &str = "5";

/// Step 4h: the scan of `scan_replay` against ports 80 and 443, the first
/// requests after it, and the counters of the network service.
fn tls_raw_scan(
    run: &mut qemu::Run,
    tls: &Tls,
    address: SocketAddr,
    tap: &crate::scan_replay::Tap,
) -> Result<(), String> {
    use crate::scan_replay as replay;
    let at = Instant::now();
    // The report that the changes of the steps before it are in: the counters
    // are said once in 30 s and only when one changed, so a quiet service
    // says nothing and the last report stands.
    // The reports said so far are behind a mark, so that the wait is for a
    // new one.
    run.send("echo raw-scan-start")?;
    run.expect_line("the mark of 4h", |l| l == "raw-scan-start", DIALOG_STEP)?;
    run.expect("# ", DIALOG_STEP)?;
    let _ = run.expect_line(
        "the counters before the scan",
        |l| l.contains("net: queues sockets"),
        Duration::from_secs(35),
    );
    let before = replay::latest(run.lines());
    // Two seconds of the guest's own traffic through the mirror, with a
    // request in flight: the proof that the filters deliver before the scan
    // relies on them.
    tap.forget();
    tap.record(true);
    let mut held = Connection::open(address, CLIENT_WITHIN)
        .map_err(|e| format!("4h: the long-lived connection: {e}"))?;
    same(
        "4h: the long-lived connection before the scan",
        &held.get("/index.html").map_err(|e| {
            format!("4h: reading the page on the long-lived connection before the scan: {e}")
        })?,
        rootfs::www_index(),
    )?;
    // The connection is idle from here to its last request.
    let held_idle_since = Instant::now();
    std::thread::sleep(Duration::from_secs(2));
    println!("nginx-probe: 4h before the scan: {}", tap.facts());
    if tap.frames() == 0 {
        return Err(format!(
            "4h: the mirror (filter-mirror queue=rx, outdev) delivered no frame of the guest in 2 s of its traffic: {}",
            tap.facts()
        ));
    }
    tap.forget();
    let done = replay::replay(tap, &[80, 443]);
    tap.record(false);
    let done = done.map_err(|e| format!("4h: {e}"))?;
    // The first requests, at once.
    let mark = replay::capture_mark(tap.pcap());
    let out = tls.file("raw-scan.html");
    let ended = tls.curl(
        true,
        &[
            arg("--max-time"),
            arg(FIRST_AFTER_SCAN_S),
            arg("-o"),
            arg(out.to_string_lossy()),
            tls.url("/index.html"),
        ],
    )?;
    if ended.code != 0 {
        // What would tell a defect of the service from a state only the
        // replay makes: the segments the guest saw and sent for the request
        // (the capture), what the replay did, and the counters of the queues
        // as the service says them next (up to 35 s).
        let capture = replay::capture_since(tap.pcap(), mark, 443, 60);
        let _ = run.expect_line(
            "the counters after the failed request",
            |l| l.contains("net: queues sockets"),
            Duration::from_secs(35),
        );
        let said: Vec<String> = run
            .lines()
            .iter()
            .filter(|l| l.contains("net: queues") || l.contains("net: listener"))
            .rev()
            .take(14)
            .cloned()
            .collect();
        return Err(format!(
            "4h: the first request over TLS after the scan did not finish in {FIRST_AFTER_SCAN_S} s (curl ended with {}): {}; the replay: {done:?}; counters before {before:?}, after {:?}; the last counter lines (newest first): {said:?}; {capture}",
            ended.code,
            last_lines(&ended.said),
            replay::latest(run.lines())
        ));
    }
    same_file("4h: the page over TLS", &out, rootfs::www_index())?;
    let mut plain = Connection::open(address, CLIENT_WITHIN)
        .map_err(|e| format!("4h: the first connection to HTTP after the scan: {e}"))?;
    same(
        "4h: the page over HTTP",
        &plain.get("/index.html").map_err(|e| {
            format!("4h: reading the page on the first HTTP connection after the scan: {e}")
        })?,
        rootfs::www_index(),
    )?;
    same(
        "4h: the long-lived connection after the scan",
        &held.get("/index.html").map_err(|e| format!("4h: reading the page on the long-lived connection after the scan (opened before it): {e}; the connection was idle for {} s against the keep-alive of {KEEPALIVE_S} s", held_idle_since.elapsed().as_secs()))?,
        rootfs::www_index(),
    )?;
    // The counters: the first report after the scan may come before its last
    // frames count, so reports are read until the judgement holds.
    let deadline = Instant::now() + Duration::from_secs(80);
    let (after, verdict) = loop {
        let after = replay::latest(run.lines());
        let verdict = replay::judge(before, after);
        let left = deadline.saturating_duration_since(Instant::now());
        if verdict.is_ok() || left.is_zero() {
            break (after, verdict);
        }
        if run
            .expect_line(
                "the counters after the scan",
                |l| l.contains("net: queues sockets"),
                left,
            )
            .is_err()
        {
            let after = replay::latest(run.lines());
            break (after, replay::judge(before, after));
        }
    };
    println!(
        "nginx-probe: 4h scan of guest ports 80 and 443 frame by frame: {} SYNs sent, {} SYN-ACKs read, {} handshakes ended and reset; counters {before:?} -> {after:?} ({} ms)",
        done.syns,
        done.synacks_seen,
        done.handshakes_ended,
        at.elapsed().as_millis()
    );
    verdict.map_err(|e| format!("4h: {e}; counters {before:?} -> {after:?}"))
}

/// What h2load said, judged: TLS 1.3, h2, every request a 2xx; the rate in
/// requests a second.
fn h2load_verdict(said: &str) -> Result<f64, String> {
    let line = |head: &str| {
        said.lines()
            .map(str::trim)
            .find(|l| l.starts_with(head))
            .unwrap_or("")
    };
    let n = H2LOAD_REQUESTS;
    let requests = format!(
        "requests: {n} total, {n} started, {n} done, {n} succeeded, 0 failed, 0 errored, 0 timeout"
    );
    if line("requests:") != requests
        || !line("status codes:").starts_with(&format!("status codes: {n} 2xx,"))
        || !line("TLS Protocol:").ends_with("TLSv1.3")
        || !line("Application protocol:").ends_with("h2")
    {
        return Err(format!("h2load: {}", last_lines(said)));
    }
    line("finished in")
        .split(", ")
        .find_map(|w| w.strip_suffix(" req/s")?.parse().ok())
        .ok_or_else(|| format!("h2load: no rate in {:?}", line("finished in")))
}

/// Step 4e on a host without h2load: skipped on a developer's machine,
/// refused on the runner of ci, which installs it (nghttp2-client).
fn without_h2load(in_ci: bool) -> Result<(), String> {
    if in_ci {
        return Err("4e: h2load is missing on the runner of ci (nghttp2-client)".to_owned());
    }
    println!("nginx-probe: 4e: h2load: not installed, skipped");
    Ok(())
}

/// Step 4e: h2load from the host, a check of h2 under ten connections; its
/// rate is printed, no measurement.
fn h2load(port: u16) -> Result<(), String> {
    let output = Command::new("h2load")
        .args(["-n", &H2LOAD_REQUESTS.to_string()])
        .args(["-c", &H2LOAD_CONNECTIONS.to_string()])
        .args(["-m", &H2LOAD_STREAMS.to_string()])
        .args(["-r", "1"])
        .arg(format!("--rate-period={H2LOAD_CONNECTION_PERIOD}"))
        .args(["-T", &CLIENT_WITHIN.as_secs().to_string()])
        .arg(format!("https://127.0.0.1:{port}/index.html"))
        .output();
    let output = match output {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return without_h2load(std::env::var_os("GITHUB_ACTIONS").is_some());
        }
        other => other.map_err(|e| format!("h2load: {e}"))?,
    };
    let said = String::from_utf8_lossy(&output.stdout);
    let rate = h2load_verdict(&said)?;
    println!(
        "nginx-probe: 4e: h2load: {H2LOAD_REQUESTS} requests over {H2LOAD_CONNECTIONS} connections of TLS 1.3 and h2, all 2xx; {rate:.0} req/s (a check, no measurement)"
    );
    Ok(())
}

/// `cargo xtask nginx-probe [steps] [MACHINE]`.
pub fn command(args: &[String]) -> Result<(), String> {
    if args == ["burst"] || args == ["burst", "break"] {
        return run_probe(&qemu::VIRT, false, Some(args.len() == 2), false);
    }
    if args == ["spread"] {
        return qemu::on_cpus(SPREAD_CPUS, || run_probe(&qemu::VIRT, false, None, true));
    }
    if args.first().map(String::as_str) == Some("cache") {
        return crate::nginx_cache::command(&args[1..]);
    }
    let (steps, rest) = match args.first().map(String::as_str) {
        Some("steps") => (true, &args[1..]),
        _ => (false, args),
    };
    let machine = match rest {
        [] => &qemu::VIRT,
        [name] => match name.as_str() {
            "hvf" => &qemu::HVF_V3,
            "tcg" => &qemu::VIRT,
            other => qemu::machine(Some(&other.to_owned()))?,
        },
        _ => return Err("usage: cargo xtask nginx-probe [steps] [tcg|hvf]".to_owned()),
    };
    if steps && machine.is_hvf() {
        return Err("nginx-probe steps runs under -icount, on TCG only".to_owned());
    }
    probe(machine, steps)
}

/// Whether the guest of the probe was started in this process: an error before it is the build's
/// (relibc, the packages, the image), which no quarantine hides.
static BOOTED: AtomicBool = AtomicBool::new(false);

pub fn booted() -> bool {
    BOOTED.load(Ordering::SeqCst)
}

pub fn probe(machine: &'static qemu::Machine, steps: bool) -> Result<(), String> {
    run_probe(machine, steps, None, false)
}

/// The CPUs of `nginx-probe spread`: as many as nginx's settings name workers.
const SPREAD_CPUS: usize = WORKERS;

/// `nginx-probe spread`: on `SPREAD_CPUS` CPUs the four workers of one master stand on four
/// different CPUs, by the `processor` field of `/proc/<pid>/stat`.
fn workers_spread(run: &mut qemu::Run) -> Result<(), String> {
    start(run, "/etc/nginx/nginx.conf")?;
    let (_, workers) = master_and_workers(&nginx_processes(run, "spread")?)?;
    let mut cpus = Vec::new();
    for pid in &workers {
        let lines = crate::net_tls::capture(
            run,
            &format!("cut -d' ' -f39 /proc/{pid}/stat"),
            &format!("cpu{pid}"),
            DIALOG_STEP,
        )?;
        let cpu = lines
            .iter()
            .find_map(|l| l.trim().parse::<usize>().ok())
            .ok_or_else(|| format!("no CPU of worker {pid}: {lines:?}"))?;
        cpus.push(cpu);
    }
    println!("nginx-probe: workers {workers:?} stand on CPUs {cpus:?}");
    let mut distinct = cpus.clone();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() != WORKERS {
        return Err(format!(
            "nginx-probe spread: {WORKERS} workers on {SPREAD_CPUS} CPUs stand on {cpus:?}"
        ));
    }
    quit(run, "spread-quit")
}

fn burst(run: &mut qemu::Run) -> Result<(), String> {
    run.send(
        "sed 's/worker_processes 4;/worker_processes 2;/' /etc/nginx/nginx.conf >/tmp/burst.conf",
    )?;
    marker(run, "settings", DIALOG_STEP)?;
    run.send("nginx -c /tmp/burst.conf & M=$!")?;
    lines_of(run, "start worker process ", 2, START_WITHIN)?;
    run.send("sleep 1")?;
    marker(run, "warm", DIALOG_STEP)?;
    let workers: Vec<_> = nginx_processes(run, "burst")?
        .into_iter()
        .filter_map(|(pid, uid)| (uid == 65534).then_some(pid))
        .collect();
    let [first, second] = workers.as_slice() else {
        return Err(format!("wanted two nginx workers, got {workers:?}"));
    };
    let lines = crate::net_tls::capture(
        run,
        &format!("posix-net nginx-burst {first} {second}"),
        "connections",
        START_WITHIN,
    )?;
    for line in &lines {
        println!("{line}");
    }
    if !lines
        .iter()
        .any(|l| l.starts_with("posix-net: burst connected 64 delayed 0 launch_ms "))
        || lines.iter().any(|l| l.contains("net: first drop"))
    {
        return Err("nginx burst: expected 64 timely connections and no listener drop".into());
    }
    quit(run, "burst-quit")
}

fn run_probe(
    machine: &'static qemu::Machine,
    steps: bool,
    burst_break: Option<bool>,
    spread: bool,
) -> Result<(), String> {
    // A short run of its own, with no filters of the scan and none of the steps.
    let short = burst_break.is_some() || spread;
    if machine.is_hvf() {
        crate::hvf_host().map_err(|why| format!("hvf needs macOS on Apple Silicon: {why}"))?;
    }
    crate::relibc()?;
    crate::busybox_build()?;
    crate::nano_build()?;
    crate::net_build()?;
    let ca = crate::probe_ca::ensure(false)?;
    let (name, programs) = if let Some(broken) = burst_break {
        let mut list = programs().to_vec();
        for p in &mut list {
            if p.0 == "netd" {
                p.3 = if broken {
                    &["instances-2", "break-backlog"]
                } else {
                    &["instances-2", "probe-backlog"]
                };
            }
        }
        (
            IMAGE,
            Box::leak(list.into_boxed_slice()) as &'static [ImageProgram],
        )
    } else if steps {
        (STEPS_IMAGE, steps_programs())
    } else {
        (IMAGE, programs())
    };
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    crate::notices::image_has_package_notices(&image, name, "nginx")?;
    let port = crate::net_curl::free_tcp_port()?;
    let address: SocketAddr = ([127, 0, 0, 1], port).into();
    // The guard holds the lock of the folder to the end of the probe.
    let dir = crate::row_lock::own("nginx-probe")?;
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let tls = Tls {
        port: crate::net_curl::free_tcp_port()?,
        ca,
        dir: dir.to_path_buf(),
    };
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::net(&[
        Forward {
            proto: Proto::Tcp,
            host: port,
            guest: 80,
        },
        Forward {
            proto: Proto::Tcp,
            host: tls.port,
            guest: 443,
        },
    ]));
    // The filters of step 4h (the steps image measures under -icount and
    // has no such step).
    let tap_paths = crate::scan_replay::paths(&tls.dir);
    if !steps && !short {
        cmd.args(crate::scan_replay::qemu_args(&tap_paths));
    }
    if steps {
        cmd.args(["-icount", "shift=4,sleep=on"]);
    }
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    BOOTED.store(true, Ordering::SeqCst);
    // Connected at once and read all the run: QEMU reports each frame it
    // cannot send to a filter's chardev that has no client.
    let tap = if steps || short {
        None
    } else {
        match crate::scan_replay::Tap::connect(&tap_paths) {
            Ok(t) => Some(t),
            Err(e) => {
                let _ = run.stop();
                return Err(format!("nginx-probe: {e}"));
            }
        }
    };
    let (scan_rounds, longer) = scan_rounds(std::env::var("NGINX_SCAN_ROUNDS").ok().as_deref());
    let started = Instant::now();
    let talked = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect_line("the lease", |l| l.contains("net: lease "), BOOT_TIMEOUT)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("S=ok")?;
        run.expect("# ", DIALOG_STEP)?;
        if spread {
            return workers_spread(&mut run);
        }
        if short {
            return burst(&mut run);
        }
        // 0.
        let date = crate::net_tls::capture(&mut run, "date +%s", "clock", DIALOG_STEP)?;
        let off = crate::probe_ca::clock_verdict(&date)?;
        println!("nginx-probe: the guest's clock is {off} s from the host's");
        let built = crate::net_tls::capture(&mut run, "nginx -V 2>&1", "version", DIALOG_STEP)?;
        modules_verdict(&built)?;
        // 1 and 2.
        start(&mut run, "/etc/nginx/nginx.conf")?;
        let (master, workers) = master_and_workers(&nginx_processes(&mut run, "start")?)?;
        println!("nginx-probe: master {master} (user 0), workers {workers:?} (user 65534)");
        // 3.
        first_page(address)?;
        let at = Instant::now();
        pages(address, REQUESTS, CONNECTIONS)?;
        println!(
            "nginx-probe: {REQUESTS} requests over {CONNECTIONS} connections in {} ms",
            at.elapsed().as_millis()
        );
        // 4.
        large_files(&mut run, address)?;
        tls_versions(&tls)?;
        streams_watched(&mut run, &tls, "before the reload")?;
        if !steps {
            tls_unknown_ca(&tls)?;
            tls_in_guest(&mut run)?;
            tls_abuse(&mut run, &tls, &workers)?;
            tls_scan(&tls, address, scan_rounds)?;
            tls_raw_scan(
                &mut run,
                &tls,
                address,
                tap.as_ref().ok_or("4h: no filters")?,
            )?;
            h2load(tls.port)?;
        }
        // 5 (and 4b again), 6.
        reload(&mut run, address, &workers)?;
        streams_watched(&mut run, &tls, "after the reload")?;
        quit(&mut run, "quit")?;
        // 7.
        start(&mut run, "/etc/nginx/exclusive.conf")?;
        first_page(address)?;
        pages(address, EXCLUSIVE_REQUESTS, EXCLUSIVE_CONNECTIONS)?;
        println!(
            "nginx-probe: one listening socket for {WORKERS} workers: {EXCLUSIVE_REQUESTS} requests over {EXCLUSIVE_CONNECTIONS} connections"
        );
        quit(&mut run, "exclusive")
    })();
    let output = run.stop();
    symbolize::backtrace(&output.lines, &kernel.elf);
    talked?;
    verdict(&output.lines)?;
    crate::net_probe::placing_fault(&output.lines)?;
    if steps {
        let rows = steps_verdict(&output.lines)?;
        let worst = rows.iter().max_by_key(|r| r.1).copied().unwrap_or_default();
        let buffer = rows.iter().find(|r| r.0 == BUFFER_KIND).copied();
        println!(
            "nginx-probe steps: the longest step is kind {} with {} ticks and detail {} (the bound is {}); BUFFER {buffer:?}; every kind: {rows:?}",
            worst.0,
            worst.1,
            worst.2,
            crate::net_probe::STEP_MAX
        );
    }
    let elapsed = started.elapsed();
    if !steps && !longer && elapsed > RUN_WITHIN {
        return Err(format!(
            "the run took {:.0} s, past {} s",
            elapsed.as_secs_f64(),
            RUN_WITHIN.as_secs()
        ));
    }
    println!(
        "nginx-probe passed in {:.0} s on {}",
        elapsed.as_secs_f64(),
        machine.name
    );
    Ok(())
}

/// The longest step of each kind of the network service in `lines`: every
/// kind of `STEP_KINDS` is there, none passes 0.9 of term B, and CLONE stays
/// within its portion (0.8 of term B).
fn steps_verdict(lines: &[String]) -> Result<Vec<(usize, u64, u64)>, String> {
    let rows = crate::net_probe::longest_over_starts(lines);
    crate::step_line::within_b(
        lines,
        crate::net_probe::NET_TAG,
        crate::step_line::Kinds::All,
    )?;
    for (kind, name) in STEP_KINDS {
        if !rows.iter().any(|(k, ..)| *k == kind) {
            return Err(format!("the network service: no step {name}: {rows:?}"));
        }
    }
    if let Some(row) = rows.iter().find(|r| r.1 > crate::net_probe::STEP_MAX) {
        return Err(format!(
            "the network service: a step past 0.9 of term B ({}): {row:?}",
            crate::net_probe::STEP_MAX
        ));
    }
    if let Some(row) = rows
        .iter()
        .find(|r| CLONE_KINDS.contains(&r.0) && r.1 > crate::net_probe::PORTION_MAX)
    {
        return Err(format!(
            "the network service: CLONE past 0.8 of term B ({}): {row:?}",
            crate::net_probe::PORTION_MAX
        ));
    }
    Ok(rows)
}

/// Fails on a line of nginx at `crit` or above, or on a fault of the
/// image.
pub(crate) fn verdict(lines: &[String]) -> Result<(), String> {
    if let Some(line) = lines.iter().find(|l| {
        ["[alert]", "[emerg]", "[crit]"]
            .iter()
            .any(|w| l.contains(w))
    }) {
        return Err(format!("nginx: {line}"));
    }
    if let Some(line) = lines.iter().find(|line| {
        line.contains("process fault:")
            || line.contains("KERNEL PANIC")
            || line.contains("out of memory")
            || line.contains("init: net ended: fault")
    }) {
        return Err(format!("the image faulted: {line}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_request_after_the_scan_has_five_seconds() {
        assert_eq!(FIRST_AFTER_SCAN_S, "5");
    }

    #[test]
    fn the_rounds_of_the_scan_step_come_from_the_environment() {
        assert_eq!(scan_rounds(None), (5, false));
        assert_eq!(scan_rounds(Some("")), (5, false));
        assert_eq!(scan_rounds(Some("0")), (5, false));
        assert_eq!(scan_rounds(Some("x")), (5, false));
        assert_eq!(scan_rounds(Some("3")), (3, false));
        assert_eq!(scan_rounds(Some("5")), (5, false));
        assert_eq!(scan_rounds(Some("40")), (40, true));
    }

    #[test]
    fn sha256_meets_the_vectors_of_fips_180() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    /// The probe's settings differ from the package's in the connections,
    /// the keep-alive, the server of TLS they include and, for `exclusive`,
    /// the listening socket only.
    #[test]
    fn the_variants_of_the_settings() {
        assert!(!NGINX_CONF.contains("include /etc/nginx/tls.conf;"));
        assert!(NGINX_CONF.contains("user nobody nobody;"));
        assert!(NGINX_CONF.contains("listen 80 reuseport;"));
        assert!(NGINX_CONF.contains("accept_mutex off;"));
        assert!(NGINX_CONF.contains("error_log stderr notice;"));
        let probe = probe_conf();
        assert!(probe.contains("worker_connections 256;"));
        assert!(probe.contains("keepalive_timeout 75;"));
        assert!(probe.contains("    include /etc/nginx/tls.conf;\n    server {\n"));
        assert_eq!(probe.lines().count(), NGINX_CONF.lines().count() + 1);
        let exclusive = exclusive_conf();
        assert!(exclusive.contains("listen 80;") && !exclusive.contains("reuseport"));
        assert!(exclusive.contains("include /etc/nginx/tls.conf;"));
    }

    /// The server of TLS: TLS 1.3 alone, HTTP/2, the key and certificate
    /// of the image, the name of the certificate.
    #[test]
    fn the_server_of_tls() {
        for line in [
            "listen 443 ssl reuseport;",
            "http2 on;",
            "server_name nginx.stafeto.test;",
            "ssl_certificate /etc/nginx/server.crt;",
            "ssl_certificate_key /etc/nginx/server.key;",
            "ssl_protocols TLSv1.3;",
            "ssl_session_cache shared:SSL:1m;",
            "ssl_buffer_size 16k;",
        ] {
            assert!(
                TLS_CONF.lines().any(|l| l.trim() == line),
                "{line} in tls.conf"
            );
        }
        assert!(TLS_CONF.contains(&format!("server_name {TLS_NAME};")));
    }

    #[test]
    fn nginx_names_its_modules() {
        let printed = [
            "nginx version: nginx/1.30.6",
            "built with OpenSSL 3.5.9 30 Sep 2026",
            "TLS SNI support enabled",
            "configure arguments: --crossbuild=Linux::aarch64 --with-http_ssl_module --with-http_v2_module",
        ]
        .map(str::to_owned);
        assert!(modules_verdict(&printed).is_ok());
        let mut without = printed.clone();
        without[3] = without[3].replace(" --with-http_v2_module", "");
        assert!(modules_verdict(&without).unwrap_err().contains("http_v2"));
        let mut plain = printed.clone();
        plain[1] = "built by clang".to_owned();
        assert!(modules_verdict(&plain).is_err());
    }

    #[test]
    fn the_transfers_of_curl_parallel() {
        assert_eq!(
            transfers_of("2 1\n2 0\n2 0\n"),
            [
                ("2".to_owned(), 1),
                ("2".to_owned(), 0),
                ("2".to_owned(), 0)
            ]
        );
        assert_eq!(transfers_of("1.1 1\n"), [("1.1".to_owned(), 1)]);
        assert_eq!(
            transfers_of("2 1 0  3721 0.5\n2 0 18 Transferred a partial file 100 61.9\n"),
            [("2".to_owned(), 1), ("2".to_owned(), 0)]
        );
        assert!(transfers_of("curl: (7) refused\n").is_empty());
    }

    #[test]
    fn the_failed_transfers_of_curl_parallel() {
        let written =
            "2 1 0  3721 0.5\n2 0 18 Transferred a partial file 100 61.9\n2 0 0  3721 25.0\n";
        assert_eq!(
            failed_transfers(written, 20.0),
            [
                "transfer 1: exit code 18 (Transferred a partial file), 100 bytes, 61.9 s",
                "transfer 2: exit code 0 (), 3721 bytes, 25.0 s"
            ]
        );
        assert!(failed_transfers("2 1 0  3721 0.5\n", 20.0).is_empty());
        assert!(failed_transfers("curl: (7) refused\n", 20.0).is_empty());
    }

    #[test]
    fn the_verdict_of_h2load() {
        let good = "starting benchmark...
spawning thread #0: 10 total client(s). 1000 total requests
TLS Protocol: TLSv1.3
Cipher: TLS_AES_256_GCM_SHA384
Server Temp Key: X25519 253 bits
Application protocol: h2

finished in 4.12s, 242.72 req/s, 15.21MB/s
requests: 1000 total, 1000 started, 1000 done, 1000 succeeded, 0 failed, 0 errored, 0 timeout
status codes: 1000 2xx, 0 3xx, 0 4xx, 0 5xx
";
        assert_eq!(h2load_verdict(good).unwrap(), 242.72);
        let failed = good.replace("1000 succeeded, 0 failed", "990 succeeded, 10 failed");
        assert!(h2load_verdict(&failed).is_err());
        assert!(h2load_verdict(&good.replace("1000 2xx", "990 2xx")).is_err());
        assert!(h2load_verdict(&good.replace("TLSv1.3", "TLSv1.2")).is_err());
        assert!(h2load_verdict(&good.replace("protocol: h2", "protocol: http/1.1")).is_err());
    }

    /// The words of the commands `apt-get install` of a workflow's steps,
    /// over the lines that end in a backslash; comments are not commands.
    fn installed(text: &str) -> Vec<&str> {
        let mut words = Vec::new();
        let mut going = false;
        for line in text.lines().map(str::trim) {
            if line.starts_with('#') {
                going = false;
                continue;
            }
            if let Some(rest) = line.split_once("apt-get install").map(|(_, r)| r) {
                going = true;
                words.extend(rest.split_whitespace());
            } else if going {
                words.extend(line.split_whitespace());
            }
            going = going && line.ends_with('\\');
        }
        words
    }

    #[test]
    fn h2load_may_be_missing_off_ci_alone() {
        assert!(without_h2load(false).is_ok());
        assert!(without_h2load(true).unwrap_err().contains("h2load"));
    }

    /// The runner of ci installs h2load, so that step 4e runs there.
    #[test]
    fn the_runner_has_h2load() {
        let setup = std::fs::read_to_string(crate::root().join(".github/actions/setup/action.yml"))
            .unwrap();
        assert!(
            installed(&setup).contains(&"nghttp2-client"),
            "nghttp2-client in the packages of the runner"
        );
        assert!(!installed("# apt-get install nghttp2-client\n").contains(&"nghttp2-client"));
        assert!(
            !installed("apt-get install a \\\n  b\n# nghttp2-client\n").contains(&"nghttp2-client")
        );
    }

    #[test]
    fn the_files_are_fixed_noise() {
        assert_eq!(www_10k().len(), WWW_10K_LEN);
        assert_eq!(www_256k().len(), WWW_256K_LEN);
        assert_ne!(&www_256k()[..WWW_10K_LEN], www_10k());
        assert_eq!(noise(1, 20), noise(1, 20));
    }

    #[test]
    fn the_length_comes_from_the_head() {
        assert_eq!(
            content_length("HTTP/1.1 200 OK\r\nServer: nginx\r\ncontent-length: 10240\r\n"),
            Some(10240)
        );
        assert_eq!(content_length("HTTP/1.1 200 OK\r\nServer: nginx"), None);
    }

    /// The reload step asks on single connections, a few between two
    /// readings, and gives the workers 2 s: no bursts of connections held
    /// open together (stafeto-design#574).
    #[test]
    fn the_reload_sends_single_connections_within_two_seconds() {
        assert_eq!(SPREAD_CONNECTIONS, 1);
        assert_eq!(SPREAD_GAP, Duration::from_millis(50));
        assert_eq!(BUFFER_EVERY, Duration::from_millis(200));
        assert_eq!(BUFFER_WITHIN, Duration::from_secs(2));
    }

    #[test]
    fn no_connection_is_sent_when_the_count_is_whole() {
        let mut sent = 0;
        let got = until_whole(
            4,
            Duration::from_secs(60),
            || Ok((4, 300)),
            || {
                sent += 1;
                Ok(())
            },
        );
        assert_eq!(got, Ok((4, 300)));
        assert_eq!(sent, 0);
    }

    #[test]
    fn single_connections_go_between_the_readings_until_the_count_is_whole() {
        // Three readings are short, the fourth is whole; four single
        // connections (200 ms over 50 ms) go after each short one.
        let mut counts = vec![(4, 300), (3, 290), (3, 280), (2, 270)];
        let mut sent = 0;
        let got = until_whole(
            4,
            Duration::from_secs(60),
            || Ok(counts.pop().unwrap()),
            || {
                sent += 1;
                Ok(())
            },
        );
        assert_eq!(got, Ok((4, 300)));
        assert_eq!(sent, 3 * 4);
    }

    #[test]
    fn a_short_count_comes_back_when_the_time_is_up() {
        let mut sent = 0;
        let got = until_whole(
            4,
            Duration::ZERO,
            || Ok((3, 290)),
            || {
                sent += 1;
                Ok(())
            },
        );
        assert_eq!(got, Ok((3, 290)));
        assert_eq!(sent, 0);
    }

    #[test]
    fn a_failed_connection_ends_the_wait() {
        let got = until_whole(
            4,
            Duration::from_secs(60),
            || Ok((3, 290)),
            || Err("a single connection after the reload: reset".to_owned()),
        );
        assert_eq!(
            got,
            Err("a single connection after the reload: reset".to_owned())
        );
    }

    #[test]
    fn the_reload_leaves_room_for_old_and_new_workers() {
        let text = std::str::from_utf8(NETD_CONF).unwrap();
        let limit: usize = text
            .strip_prefix("buffers ")
            .and_then(|n| n.trim().parse().ok())
            .unwrap();
        assert!(limit >= 2 * WORKERS, "{text:?}");
    }

    #[test]
    fn the_processes_come_from_the_status_files() {
        let lines: Vec<String> = [
            "# grep -E '^(Name|Uid):' /proc/[0-9]*/status",
            "/proc/1/status:Name:\tinit",
            "/proc/1/status:Uid:\t0\t0\t0\t0",
            "/proc/40/status:Name:\tnginx",
            "/proc/40/status:Uid:\t0\t0\t0\t0",
            "/proc/41/status:Name:\tnginx",
            "/proc/41/status:Uid:\t65534\t65534\t65534\t65534",
        ]
        .map(str::to_owned)
        .to_vec();
        assert_eq!(processes_of(&lines), [(40, 0), (41, 65534)]);
        assert!(master_and_workers(&processes_of(&lines)).is_err());
        let all = [(40, 0), (41, 65534), (42, 65534), (43, 65534), (44, 65534)];
        assert_eq!(
            master_and_workers(&all).unwrap(),
            (40, vec![41, 42, 43, 44])
        );
        assert!(
            master_and_workers(&[(40, 0), (41, 0), (42, 65534), (43, 65534), (44, 65534)]).is_err()
        );
    }

    #[test]
    fn the_judging_of_the_buffers_takes_the_calls_of_messages_and_the_rounding() {
        let len = 256 * 1024;
        // The two readings that failed: 91358 to 91613 for one answer and
        // 12922 to 14201 for five. A few calls of messages and the rounding
        // explain both.
        assert!(through_buffers(91613 - 91358, 1, len).is_ok());
        assert!(through_buffers(14201 - 12922, 5, len).is_ok());
        // The readings that passed.
        for (grown, answers) in [(256, 1), (1280, 5), (1281, 5), (1282, 5)] {
            assert!(through_buffers(grown, answers, len).is_ok());
        }
        // The edges: 8 pieces of 800 bytes are 7 KiB and 1 KiB of rounding.
        assert!(through_buffers(248, 1, len).is_ok());
        assert!(through_buffers(247, 1, len).is_err());
        assert!(through_buffers(1247, 5, len).is_ok());
        assert!(through_buffers(1246, 5, len).is_err());
        // The whole path by messages leaves only the requests in the counter.
        assert!(through_buffers(1, 1, len).is_err());
        assert!(through_buffers(3, 5, len).is_err());
        // Half of the bytes by messages fails.
        assert!(through_buffers(128, 1, len).is_err());
        assert!(through_buffers(640, 5, len).is_err());
    }

    #[test]
    fn the_counter_comes_from_posix_net_stat() {
        assert_eq!(
            stat_numbers("posix-net: buffers 3 limit 4 buffered 1290 KiB"),
            Some((3, 1290))
        );
        assert_eq!(stat_numbers("posix-net: 63 checks ok"), None);
    }

    #[test]
    fn the_steps_need_every_kind_of_nginx_and_stay_within_the_bound() {
        let line = |kind: usize, ticks: u64| {
            format!("service step: {} kind {kind} {ticks} ticks detail 0", "14")
        };
        let mut lines: Vec<String> = STEP_KINDS.iter().map(|(k, _)| line(*k, 5000)).collect();
        assert_eq!(steps_verdict(&lines).unwrap().len(), STEP_KINDS.len());
        lines.push(line(BUFFER_KIND, crate::net_probe::STEP_MAX + 1));
        assert!(steps_verdict(&lines).unwrap_err().contains("0.9 of term B"));
        lines.pop();
        lines.push(line(20, crate::net_probe::PORTION_MAX + 1));
        assert!(steps_verdict(&lines).unwrap_err().contains("CLONE"));
        lines.pop();
        lines.retain(|l| !l.contains(&format!("kind {BUFFER_KIND} ")));
        assert!(steps_verdict(&lines).unwrap_err().contains("Buffer"));
    }

    #[test]
    fn the_time_of_a_read_comes_from_posix_net_readfile() {
        assert_eq!(
            readfile_mean(
                "posix-net: readfile 262144 bytes 100 rounds mean 4210 us least 3900 us most 7000 us"
            ),
            Some(4210)
        );
        assert_eq!(readfile_mean("posix-net: readfile /x: No such file"), None);
        assert_eq!(proto_fs_max_read(), proto_fs::MAX_READ);
    }

    #[test]
    fn a_line_of_nginx_at_crit_or_above_fails_the_run() {
        let ok = ["2026/11/05 [notice] 40#0: start worker process 41".to_owned()];
        assert!(verdict(&ok).is_ok());
        for word in ["alert", "emerg", "crit"] {
            let bad = [format!("2026/11/05 [{word}] 41#0: epoll_wait() timed out")];
            assert!(verdict(&bad).is_err(), "{word}");
        }
    }

    /// The image of the probe holds nginx, its settings of the probe and
    /// the files it fetches; the image of the steps counts the service's
    /// steps.
    #[test]
    fn the_images_hold_nginx_and_the_files_of_the_probe() {
        let files = rootfs::files_of(IMAGE);
        let has = |path: &str| files.iter().find(|f| f.path == path);
        assert!(has("/bin/nginx").is_some());
        assert!(has("/www/256k.bin").is_some());
        assert_eq!(
            has("/etc/nginx/nginx.conf").and_then(|f| f.source),
            Some(rootfs::Source::Bytes(
                "nginx-probe.conf",
                probe_conf().as_bytes()
            ))
        );
        assert!(programs().iter().any(|p| p.0 == "nginx"));
        let netd = steps_programs().iter().find(|p| p.0 == "netd").unwrap();
        assert_eq!(netd.3, &["steps"]);
        assert_eq!(
            has(TLS_CONF_PATH).and_then(|f| f.source),
            Some(rootfs::Source::Bytes("nginx-tls.conf", TLS_CONF.as_bytes()))
        );
        let key = has(SERVER_KEY).unwrap();
        assert_eq!((key.mode, key.uid, key.gid), (0o600, 0, 0));
        assert!(has(SERVER_CRT).is_some());
        // The image of the package's nginx has no key and no server of TLS.
        let net = rootfs::files_of(crate::net::IMAGE);
        assert!(
            !net.iter()
                .any(|f| [TLS_CONF_PATH, SERVER_KEY, SERVER_CRT].contains(&f.path))
        );
    }

    /// An image whose key or certificate has no bytes is refused.
    #[test]
    fn an_empty_key_is_refused() {
        let file = |path, bytes: &'static [u8]| rootfs::RootFile {
            path,
            mode: 0o600,
            uid: 0,
            gid: 0,
            source: Some(rootfs::Source::Bytes("key", bytes)),
        };
        assert!(key_files_of("x", &[file(SERVER_KEY, b"k"), file(SERVER_CRT, b"c")]).is_ok());
        assert!(
            key_files_of("x", &[file(SERVER_KEY, b""), file(SERVER_CRT, b"c")])
                .unwrap_err()
                .contains(SERVER_KEY)
        );
        assert!(key_files_of("x", &[]).is_ok());
    }

    /// The probe is a unit of a share of the workflow, with its logs kept, and the final job
    /// waits for the shares.
    #[test]
    fn the_workflow_has_a_job_of_the_probe() {
        let workflow =
            std::fs::read_to_string(crate::root().join(".github/workflows/ci.yml")).unwrap();
        assert!(workflow.contains("run: cargo xtask ci --share "));
        assert!(workflow.contains("if: failure() || (always() && matrix.logs)"));
        assert!(workflow.contains("needs: [build, share, deep, lint]"));
    }
}
