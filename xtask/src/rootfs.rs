// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The files of the RAM file service that a boot image carries: the table
//! `rootfs` (lib/bootimg/src/rootfs.rs) names each with its path, mode and
//! owner and takes the bytes from a file of the image: a program's ELF file
//! as the linker wrote it, a variant of one (its own copy, with more
//! memory in its data segment when asked), bytes of the list itself, or the
//! target of a symbolic link.
//! `table` writes the table of an image, and `tests` checks that each
//! image's list names programs the image has.

use bootimg::rootfs::{self, Entry};

/// A path of the RAM service's tree: a directory (`source` is `None`) or
/// a file whose bytes `source` gives. Entries with one source are hard
/// links, so they share mode and owner.
pub struct RootFile {
    pub path: &'static str,
    /// The permission bits and the set-ID and sticky bits.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub source: Option<Source>,
}

/// Where the bytes of a file come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The ELF file of the image program, as the linker wrote it.
    Elf(&'static str),
    /// A copy of that ELF file of its own, `tag` naming it, whose data
    /// segment takes `extra` more bytes of memory: a second file of one
    /// program with another mode, or one too big for its quota.
    Variant {
        program: &'static str,
        tag: &'static str,
        extra: u64,
    },
    /// These bytes, in an image file of this name.
    Bytes(&'static str, &'static [u8]),
    /// The compiled terminfo entry of this name, which tools/build-ncurses.py
    /// writes into target/ncurses/terminfo.
    Terminfo(&'static str),
    /// A symbolic link to this target, a name in the directory of the link.
    /// Its bytes are the target; links to one target share the image file.
    Link(&'static str),
}

impl Source {
    /// The name of its file in the image.
    pub fn file_name(&self) -> String {
        match *self {
            Source::Elf(program) => elf_name(program),
            Source::Variant { program, tag, .. } => format!("{program}-{tag}.elf"),
            Source::Bytes(name, _) => name.to_string(),
            Source::Terminfo(entry) => format!("terminfo-{entry}"),
            Source::Link(target) => format!("link-{target}"),
        }
    }

    /// The image program whose ELF file it takes, if any.
    pub fn program(&self) -> Option<&'static str> {
        match *self {
            Source::Elf(program) | Source::Variant { program, .. } => Some(program),
            Source::Bytes(..) | Source::Terminfo(_) | Source::Link(_) => None,
        }
    }

    /// Its bytes, the ELF file of a program read with `elf`.
    pub fn bytes(&self, elf: impl Fn(&str) -> Result<Vec<u8>, String>) -> Result<Vec<u8>, String> {
        match *self {
            Source::Elf(program) => elf(program),
            Source::Variant { program, extra, .. } => grow_data(elf(program)?, extra),
            Source::Bytes(_, bytes) => Ok(bytes.to_vec()),
            Source::Link(target) => Ok(target.as_bytes().to_vec()),
            Source::Terminfo(entry) => {
                let path = crate::target_dir()
                    .join("ncurses/terminfo")
                    .join(&entry[..1])
                    .join(entry);
                std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
            }
        }
    }
}

/// `elf` with its writable loadable segment `extra` bytes bigger in
/// memory (p_memsz).
fn grow_data(mut elf: Vec<u8>, extra: u64) -> Result<Vec<u8>, String> {
    let u16_at = |b: &[u8], at: usize| u16::from_le_bytes([b[at], b[at + 1]]);
    let u64_at = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
    if elf.len() < 64 || elf[..4] != *b"\x7fELF" {
        return Err("not an ELF file".into());
    }
    let (table, count) = (u64_at(&elf, 32) as usize, usize::from(u16_at(&elf, 56)));
    for i in 0..count {
        let h = table + 56 * i;
        let kind = u32::from_le_bytes(elf[h..h + 4].try_into().unwrap());
        let flags = u32::from_le_bytes(elf[h + 4..h + 8].try_into().unwrap());
        if kind == 1 && flags & 2 != 0 {
            let size = u64_at(&elf, h + 40) + extra;
            elf[h + 40..h + 48].copy_from_slice(&size.to_le_bytes());
            return Ok(elf);
        }
    }
    Err("no writable segment".into())
}

/// The bytes of the lower files `layer-time` copies up: the byte at i is (i % 251) | 1, so that no
/// file starts with the mark of a program (a program is never copied up).
fn pattern(bytes: usize) -> &'static [u8] {
    Box::leak(
        (0..bytes)
            .map(|i| (i % 251) as u8 | 1)
            .collect::<Vec<u8>>()
            .into_boxed_slice(),
    )
}

/// The files of the measurement of the layered root (`cargo xtask aws image --layered`): the program
/// and the lower files it opens for writing, of 1 KiB, 1 MiB and 16 MiB, and a file of 1 MiB it opens
/// with a truncation.
pub fn layer_time_files() -> Vec<RootFile> {
    let data = |path: &'static str, tag: &'static str, bytes: usize| RootFile {
        path,
        mode: 0o644,
        uid: 0,
        gid: 0,
        source: Some(Source::Bytes(tag, pattern(bytes))),
    };
    let mut files = vec![
        file("/bin/layer-time", 0o755, ROOT, "layer-time"),
        file("/bin/layer-names", 0o755, ROOT, "layer-names"),
        of(
            "/etc/rc.d/layer-time",
            0o755,
            ROOT,
            Source::Bytes("layer-time-rc", include_bytes!("../../tools/rc/layer-time")),
        ),
        dir("/usr/share/layer-time"),
        data("/usr/share/layer-time/small", "layer-time-small", 1024),
        data("/usr/share/layer-time/medium", "layer-time-medium", 1 << 20),
        data("/usr/share/layer-time/big", "layer-time-big", 16 << 20),
        data("/usr/share/layer-time/trunc", "layer-time-trunc", 1 << 20),
    ];
    // The file the part C6 copies up while the data file service ends (the large volume only).
    if crate::layer_big() {
        files.push(data(
            "/usr/share/layer-time/copy-me",
            "layer-time-copy-me",
            16 << 20,
        ));
    }
    files
}

/// The program that sends the long requests of the layer service (`layer-names`) as the file the
/// probe of the command `layer` uses for the queue of orders.
pub fn layer_names_file() -> RootFile {
    file("/bin/layer-names", 0o755, ROOT, "layer-names")
}

/// The program of the measurement of the switch's response: the consumers that keep the switch
/// busy and the loads of files, pipes and the terminal (`cargo xtask switch-response`).
pub fn switch_probe_file() -> RootFile {
    file("/bin/switch-probe", 0o755, ROOT, "switch-probe")
}

/// `/etc/cwrelay.conf` with no block: the reporter `cwrelay` reads it, asks no metadata service
/// and ends.
pub fn cwrelay_off_file() -> RootFile {
    of(
        "/etc/cwrelay.conf",
        0o644,
        ROOT,
        Source::Bytes("cwrelay-off.conf", b""),
    )
}

/// The program that makes the network service say its totals (`posix-net stat`), which the images of
/// the try-out do not hold: the measurement of the switch's response asks for its report with it.
pub fn posix_net_file() -> RootFile {
    file("/bin/posix-net", 0o755, ROOT, "posix-net")
}

/// The files of `cargo xtask layer-load sealed`: those of the probe of the layer service under
/// load, with the script of the wait for a seal in place of the script of the phases.
pub fn layer_sealed_files() -> Vec<RootFile> {
    let mut files = layer_load_files();
    for f in files.iter_mut() {
        if f.path == "/etc/rc.d/layer-time" {
            *f = of(
                "/etc/rc.d/layer-time",
                0o755,
                ROOT,
                Source::Bytes(
                    "layer-sealed-rc",
                    include_bytes!("../../tools/rc/layer-sealed"),
                ),
            );
        }
    }
    files
}

/// The program of the fault of `net-try restart` (`fast-echo 7 --crash`): it imports a hook of the
/// probes, so its image takes probe/libc.so.
pub fn fast_echo_file() -> RootFile {
    file("/bin/fast-echo", 0o755, ROOT, "fast-echo")
}

/// The files of the probe of the layer service under load (`cargo xtask layer-load`), which the
/// image of the try-out on QEMU gets as extra files: the program that sends the freezes and the
/// script of the phases, which takes the file of the script of the measurement.
pub fn layer_load_files() -> Vec<RootFile> {
    vec![
        file("/bin/layer-names", 0o755, ROOT, "layer-names"),
        of(
            "/etc/rc.d/layer-time",
            0o755,
            ROOT,
            Source::Bytes("layer-load-rc", include_bytes!("../../tools/rc/layer-load")),
        ),
        // The files of the lower set the phases write for the first time (a copy up each).
        of(
            "/etc/lend-quiet",
            0o644,
            ROOT,
            Source::Bytes(
                "lend-quiet",
                b"a file of the lower set, copied up in the quiet phase\n",
            ),
        ),
        of(
            "/etc/lend-load",
            0o644,
            ROOT,
            Source::Bytes(
                "lend-load",
                b"a file of the lower set, copied up in the loaded phase\n",
            ),
        ),
    ]
}

const fn dir(path: &'static str) -> RootFile {
    RootFile {
        path,
        mode: 0o755,
        uid: 0,
        gid: 0,
        source: None,
    }
}

const fn file(
    path: &'static str,
    mode: u32,
    (uid, gid): (u32, u32),
    program: &'static str,
) -> RootFile {
    RootFile {
        path,
        mode,
        uid,
        gid,
        source: Some(Source::Elf(program)),
    }
}

/// A file of `source`.
const fn of(path: &'static str, mode: u32, (uid, gid): (u32, u32), source: Source) -> RootFile {
    RootFile {
        path,
        mode,
        uid,
        gid,
        source: Some(source),
    }
}

const ROOT: (u32, u32) = (0, 0);
/// An owner other than root, for the checks of owners in listings.
const USER: (u32, u32) = (1000, 100);
/// The owner of the RAM service's file (set-user-ID to it): a number no account has and nobody
/// logs in as, so that no member of the group of `user` is more than that by running it.
const SERVICE_OWNER: (u32, u32) = (65533, 65533);

/// The rules of `doas` (/etc/doas.conf): one line, with no `keepenv` and no `persist`.
pub const DOAS_CONF: &[u8] = b"permit nopass :wheel\n";

/// The group file of the images that hold `doas`: the same and the group `wheel`, whose members
/// the rule of /etc/doas.conf lets run any command as root. The probe images keep the file of
/// three groups, which their tests count.
const GROUP_WITH_WHEEL: &[u8] =
    b"root:x:0:root\nwheel:x:10:user\nuser:x:100:user\nnobody:x:65534:nobody\n";

/// The group file of the images with the pins of the header: `gpio` is `proto_gpio::GROUP`.
const GROUP_WITH_PINS: &[u8] =
    b"root:x:0:root\nwheel:x:10:user\nuser:x:100:user\ngpio:x:986:user\nnobody:x:65534:nobody\n";

/// Account databases are ordinary root-owned files in each shipped image.
fn accounts() -> [RootFile; 4] {
    [
        dir("/etc"),
        of(
            "/etc/passwd",
            0o644,
            ROOT,
            Source::Bytes(
                "passwd",
                b"root:x:0:0:root:/root:/bin/ash\nuser:x:1000:100:user:/home/user:/bin/ash\nnobody:x:65534:65534:nobody:/:/bin/ash\n",
            ),
        ),
        of(
            "/etc/group",
            0o644,
            ROOT,
            Source::Bytes("group", b"root:x:0:root\nuser:x:100:user\nnobody:x:65534:nobody\n"),
        ),
        // Every account is locked: `!` in the password field matches no
        // hash, and the image carries no password of any owner.
        of(
            "/etc/shadow",
            0o600,
            ROOT,
            Source::Bytes(
                "shadow",
                b"root:!:20000:0:99999:7:::\nuser:!:20000:0:99999:7:::\nnobody:!:20000:0:99999:7:::\n",
            ),
        ),
    ]
}

/// The probe of the RAM service: itself as a program and as a hard link,
/// the service as a set-user-ID file of another owner, and a link of the
/// probe at the longest path (a directory name of 255 bytes, then a file
/// name of 254: 511 bytes; tests/ramfs builds the same path).
fn ramfs() -> Vec<RootFile> {
    let deep_dir: &'static str = Box::leak(format!("/{}", "n".repeat(255)).into_boxed_str());
    let deep: &'static str = Box::leak(format!("{deep_dir}/{}", "m".repeat(254)).into_boxed_str());
    vec![
        dir("/bin"),
        file("/bin/ramfs-probe", 0o755, ROOT, "ramfs-probe"),
        file("/bin/probe", 0o755, ROOT, "ramfs-probe"),
        file("/bin/ramfs", 0o4750, USER, "ramfs"),
        dir(deep_dir),
        file(deep, 0o755, ROOT, "ramfs-probe"),
    ]
}

/// The probe of the time budgets of the services (tests/service-budget): the directories of a
/// path of eight names of 60 bytes (488 bytes: the probe builds the same path) and a file at
/// its end, which the greedy client asks the RAM service to look up.
fn service_budget() -> Vec<RootFile> {
    let name = "n".repeat(60);
    let mut files = Vec::new();
    let mut path = String::new();
    for depth in 1..=8 {
        path.push('/');
        path.push_str(&name);
        let leaked: &'static str = Box::leak(path.clone().into_boxed_str());
        files.push(if depth < 8 {
            dir(leaked)
        } else {
            file(leaked, 0o755, ROOT, "service-budget")
        });
    }
    files
}

/// `/dev/null`: the RAM service serves the entry of this path as the null
/// device (writes dropped, reads at the end), so the bytes are none.
fn null_device() -> RootFile {
    of("/dev/null", 0o666, ROOT, Source::Bytes("null", b""))
}

/// `/dev/pts` is the directory for synthetic PTY slave paths (5f).
/// `/dev/random` and `/dev/urandom` (5e'): the RAM service serves the
/// entries of these paths as random devices (writes dropped; the client's
/// layer reads them from its generator), so the bytes are none. With
/// `/dev/null` they are the device nodes of an image where POSIX programs
/// run, and the image has the entropy service for them.
fn devices() -> [RootFile; 7] {
    [
        dir("/dev/pts"),
        // The names of shm_open: files here are the shared memory objects.
        RootFile {
            path: "/dev/shm",
            mode: 0o1777,
            uid: 0,
            gid: 0,
            source: None,
        },
        null_device(),
        of("/dev/zero", 0o666, ROOT, Source::Bytes("zero", b"")),
        of("/dev/full", 0o666, ROOT, Source::Bytes("full", b"")),
        of("/dev/random", 0o666, ROOT, Source::Bytes("random", b"")),
        of("/dev/urandom", 0o666, ROOT, Source::Bytes("urandom", b"")),
    ]
}

/// The user accounting file of the dialog's image: one record of struct utmpx as musl lays
/// it out (400 bytes: type 0, pid 4, line 8, id 40, user 44, host 76, session 336, time
/// 344): USER_PROCESS, "user" on the line "console", id "c1", process 1.
static UTMPX: [u8; 400] = {
    let mut record = [0u8; 400];
    let user = b"user";
    let id = b"c1";
    let line = b"console";
    let mut i = 0;
    while i < user.len() {
        record[44 + i] = user[i];
        i += 1;
    }
    i = 0;
    while i < id.len() {
        record[40 + i] = id[i];
        i += 1;
    }
    i = 0;
    while i < line.len() {
        record[8 + i] = line[i];
        i += 1;
    }
    record[4] = 1; // ut_pid
    record[0] = 7; // ut_type: USER_PROCESS
    record
};

/// The files the base system owns in the shell image (init and the
/// services): their directories, the RAM service and the files of the
/// accounts and the device nodes. Every other file belongs to a package.
const SYSTEM_PATHS: [&str; 125] = [
    "/bin",
    "/lib",
    "/lib/libc.so",
    "/libexec",
    "/libexec/ramfs",
    "/bin/su",
    "/bin/passwd",
    "/bin/doas",
    "/home",
    "/dev",
    "/proc",
    "/data",
    "/sys",
    "/sys/devices",
    "/sys/devices/system",
    "/sys/devices/system/cpu",
    "/sys/devices/system/cpu/cpu0",
    "/sys/devices/system/cpu/cpu1",
    "/sys/devices/system/cpu/cpu2",
    "/sys/devices/system/cpu/cpu3",
    "/sys/devices/system/cpu/cpu4",
    "/sys/devices/system/cpu/cpu5",
    "/sys/devices/system/cpu/cpu6",
    "/sys/devices/system/cpu/cpu7",
    "/sys/devices/system/cpu/cpu8",
    "/sys/devices/system/cpu/cpu9",
    "/sys/devices/system/cpu/cpu10",
    "/sys/devices/system/cpu/cpu11",
    "/sys/devices/system/cpu/cpu12",
    "/sys/devices/system/cpu/cpu13",
    "/sys/devices/system/cpu/cpu14",
    "/sys/devices/system/cpu/cpu15",
    "/sys/devices/system/cpu/cpu16",
    "/sys/devices/system/cpu/cpu17",
    "/sys/devices/system/cpu/cpu18",
    "/sys/devices/system/cpu/cpu19",
    "/sys/devices/system/cpu/cpu20",
    "/sys/devices/system/cpu/cpu21",
    "/sys/devices/system/cpu/cpu22",
    "/sys/devices/system/cpu/cpu23",
    "/sys/devices/system/cpu/cpu24",
    "/sys/devices/system/cpu/cpu25",
    "/sys/devices/system/cpu/cpu26",
    "/sys/devices/system/cpu/cpu27",
    "/sys/devices/system/cpu/cpu28",
    "/sys/devices/system/cpu/cpu29",
    "/sys/devices/system/cpu/cpu30",
    "/sys/devices/system/cpu/cpu31",
    "/root",
    "/var",
    "/var/log",
    "/var/run",
    "/var/lock",
    "/run",
    "/run/utmpx",
    "/var/mail",
    "/var/spool",
    "/var/spool/at",
    "/var/spool/lp",
    "/var/run/utmpx",
    "/etc",
    "/etc/mtab",
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow",
    "/etc/doas.conf",
    "/etc/resolv.conf",
    // The image on VZ with a static address for its second device.
    "/etc/netd.conf",
    // The image of the Raspberry Pi 5: the limit of the power service (`pi5::limit_file`).
    "/etc/wdog-limit",
    // The image of the Raspberry Pi 5: what `poweroff` says there (`pi5_poweroff_note`).
    "/etc/poweroff-note",
    // The routes of the probe of the CloudWatch reporter (`cargo xtask net-cwrelay`).
    "/etc/cwrelay-test",
    // The images with a safe mode: the start as the loader counted it and the file that shows
    // the line about it to a login shell (`mode_files`).
    "/etc/boot-mode",
    "/etc/profile",
    // The boot script and the files it runs (`rc_files`).
    "/etc/rc",
    "/etc/rc.d",
    "/etc/cwrelay.conf",
    "/etc/rc.d/ssh-key-lib",
    "/etc/rc.d/ec2-key",
    "/etc/rc.d/boot-key",
    "/etc/rc.d/ntpd",
    "/etc/rc.d/dropbear",
    "/etc/rc.d/fast",
    // The image of the try-out on EC2: the page written at boot, the web server's start, and the
    // settings of nginx, of nginx-fast and of the certificate it makes.
    "/etc/rc.d/landing",
    "/etc/rc.d/web",
    "/etc/nginx/nginx-try.conf",
    "/etc/nginx/nginx-fast-try.conf",
    "/etc/nginx/bench",
    "/etc/nginx/bench/1k.bin",
    "/etc/nginx/bench/10k.bin",
    "/etc/nginx/bench/256k.bin",
    "/etc/nginx/try-req.cnf",
    // The image with the network service: the page `httpd` serves and the
    // probe of the sockets.
    "/www",
    "/www/index.html",
    // The large file of the probe of TLS (net_tls.rs), and its check of CCM.
    "/www/256k.bin",
    "/bin/ccm-check",
    "/bin/net-sock",
    "/bin/net-dns",
    "/bin/posix-net",
    // The program of the probe of NTP (net_ntp.rs).
    "/bin/ntp-watch",
    // The image of the probe of the second network device's owner.
    "/bin/fast-echo",
    // The image of the switch's probe.
    "/bin/switch-probe",
    // The image of the probe of F-Stack on its loopback.
    "/bin/fstack-probe",
    // The probe of the layer's sockets over the stack in a process.
    "/bin/fast-layer",
    // The image of `nginx-probe`: the files it fetches and the setting of
    // nginx with one listening socket for all the workers.
    "/www/10k.bin",
    // The image of `nginx-probe cache`: the page the shell copies to the data volume.
    "/www/page.html",
    // ... and the file of 1 MiB of the download of nginx on the stack.
    "/www/1m.bin",
    // ... and the small page whose answer times the wake of the idle loop.
    "/www/tiny.txt",
    "/etc/nginx/exclusive.conf",
    // The images of nginx on the stack: the variant of its settings that
    // runs the worker under nobody.
    "/etc/nginx/nginx-fast-nobody.conf",
    "/etc/nginx/nginx-fast-4.conf",
    "/etc/nginx/nginx-fast-9.conf",
    "/etc/nginx/nginx-fast-b.conf",
    "/etc/nginx/nginx-fast-sndbuf.conf",
    // ... and nginx's server of TLS with the key and the certificate the
    // probe CA made for it.
    "/etc/nginx/tls.conf",
    "/etc/nginx/server.crt",
    "/etc/nginx/server.key",
    // The images of the measurement of stage P7: the settings of W4 and W5,
    // the plain ones with the include of that server.
    "/etc/nginx/nginx-tls.conf",
    "/etc/nginx/nginx-fast-tls.conf",
    // The images of nginx's measurement: the smallest file of the load.
    "/www/1k.bin",
    // The package tool and what it trusts: the official repository's line and the roots
    // of the build (the owner's repositories and keys come from the layer of settings).
    "/bin/pkg",
    "/bin/layer",
    "/etc/pkg",
    "/etc/pkg/keys",
    "/etc/pkg/official",
    "/etc/pkg/keys/stafeto.pub",
];

/// Whether the base system owns `path`: the paths above and the device
/// nodes below /dev.
pub fn is_system(path: &str) -> bool {
    SYSTEM_PATHS.contains(&path)
        || path == ENA_NOTICE
        || path == "/usr/share/licenses"
        || path == "/usr/share/licenses/stafeto"
        || path.starts_with("/dev/")
        // The sets W1 and W2 of the load, in the image of the measurement
        // of stage P7 (`net_bench_files`).
        || path == "/www/s"
        || path == "/www/l"
        || path.starts_with("/www/s/")
        || path.starts_with("/www/l/")
        || ZONES
            .iter()
            .any(|(zone, _)| path == format!("{ZONEINFO}/{zone}"))
        || ZONE_DIRS.iter().any(|d| path == format!("{ZONEINFO}/{d}"))
        || path == ZONEINFO
}

/// Where the image keeps its time zones: TZif files, which the C library reads
/// for TZ=<name>. The set is UTC and ten common zones (docs/status.md); the
/// files are `zic -b slim` output of tzdata 2026e (docs/zoneinfo.md).
const ZONEINFO: &str = "/usr/share/zoneinfo";
const ZONE_DIRS: [&str; 5] = ["Etc", "Europe", "America", "Asia", "Australia"];
const ZONES: [(&str, &[u8]); 10] = [
    ("Etc/UTC", include_bytes!("../zoneinfo/Etc/UTC")),
    ("Europe/London", include_bytes!("../zoneinfo/Europe/London")),
    ("Europe/Berlin", include_bytes!("../zoneinfo/Europe/Berlin")),
    ("Europe/Moscow", include_bytes!("../zoneinfo/Europe/Moscow")),
    (
        "America/New_York",
        include_bytes!("../zoneinfo/America/New_York"),
    ),
    (
        "America/Chicago",
        include_bytes!("../zoneinfo/America/Chicago"),
    ),
    (
        "America/Los_Angeles",
        include_bytes!("../zoneinfo/America/Los_Angeles"),
    ),
    ("Asia/Tokyo", include_bytes!("../zoneinfo/Asia/Tokyo")),
    ("Asia/Kolkata", include_bytes!("../zoneinfo/Asia/Kolkata")),
    (
        "Australia/Sydney",
        include_bytes!("../zoneinfo/Australia/Sydney"),
    ),
];

/// The programs of the images that the build of libc.so makes (`cargo xtask
/// libc-so`, spec 2, 3.12.3), each with its file under target/libc-so: the
/// shared library itself, the good dynamic programs of tests/posix-so and the
/// bad ones the loader refuses.
pub const SHARED: [(&str, &str); 27] = [
    ("libc.so", "libc.so"),
    ("so-hello", "probes/so-hello"),
    ("so-image", "probes/so-image"),
    ("so-tls", "probes/so-tls"),
    ("so-tbss", "probes/so-tbss"),
    ("so-tls-rs", "probes/so-tls-rs"),
    ("core-so", "probes/core-so"),
    ("bad-interp", "probes/bad-interp"),
    ("bad-copy", "probes/bad-copy"),
    ("bad-tls", "probes/bad-tls"),
    ("bad-tls-size", "probes/bad-tls-size"),
    ("bad-needed", "probes/bad-needed"),
    ("bad-symbol", "probes/bad-symbol"),
    ("bad-ifunc", "probes/bad-ifunc"),
    ("bad-pie", "probes/bad-pie"),
    ("display-probe", "probes/display-probe"),
    ("window-so", "probes/window-so"),
    ("window-poll", "probes/window-poll"),
    ("net-sock", "probes/net-sock"),
    ("net-dns", "probes/net-dns"),
    ("posix-net", "probes/posix-net"),
    ("ntp-watch", "probes/ntp-watch"),
    ("gpio-probe", "probes/gpio-probe"),
    ("gpio-measure", "probes/gpio-measure"),
    ("gpio-cli", "probes/gpio-cli"),
    ("fast-echo", "probes/fast-echo"),
    ("switch-probe", "probes/switch-probe"),
];

/// The path of the library in the images, which the loader opens.
pub const LIBRARY: &str = "/lib/libc.so";

/// The file of `program` the build of libc.so wrote, if it is one of its.
pub fn shared_path(program: &str) -> Option<&'static str> {
    SHARED.iter().find(|(n, _)| *n == program).map(|(_, p)| *p)
}

/// The directory of the library and the library, for an image that has a
/// dynamic program (the loader opens it for every one of them).
fn library() -> Vec<RootFile> {
    vec![dir("/lib"), file(LIBRARY, 0o755, ROOT, "libc.so")]
}

/// The dynamic programs of the probe of tests/posix-so (the library comes
/// with `procs`).
fn shared_files() -> Vec<RootFile> {
    let mut files = Vec::new();
    // The owner of the second network device goes into the image of its
    // probe alone (fast_probe.rs).
    for (name, _) in SHARED[1..].iter().filter(|(n, _)| {
        !matches!(
            *n,
            "fast-echo" | "switch-probe" | "core-so" | "gpio-cli" | "gpio-probe" | "gpio-measure"
        )
    }) {
        let path: &'static str = match *name {
            "so-hello" => "/bin/so-hello",
            "so-image" => "/bin/so-image",
            "so-tls" => "/bin/so-tls",
            "so-tbss" => "/bin/so-tbss",
            "so-tls-rs" => "/bin/so-tls-rs",
            "bad-interp" => "/bin/bad-interp",
            "bad-copy" => "/bin/bad-copy",
            "bad-tls" => "/bin/bad-tls",
            "bad-tls-size" => "/bin/bad-tls-size",
            "bad-needed" => "/bin/bad-needed",
            "bad-symbol" => "/bin/bad-symbol",
            "bad-ifunc" => "/bin/bad-ifunc",
            "display-probe" => "/bin/display-probe",
            "window-so" => "/bin/window-so",
            "window-poll" => "/bin/window-poll",
            "net-sock" => "/bin/net-sock",
            "net-dns" => "/bin/net-dns",
            "posix-net" => "/bin/posix-net",
            "ntp-watch" => "/bin/ntp-watch",
            _ => "/bin/bad-pie",
        };
        files.push(file(path, 0o755, ROOT, name));
    }
    files
}

/// The directories and files of the time zones of the image.
fn zoneinfo() -> Vec<RootFile> {
    fn leak(text: String) -> &'static str {
        Box::leak(text.into_boxed_str())
    }
    let mut files = vec![dir(ZONEINFO)];
    files.extend(
        ZONE_DIRS
            .iter()
            .map(|d| dir(leak(format!("{ZONEINFO}/{d}")))),
    );
    files.extend(ZONES.iter().map(|&(zone, bytes)| {
        of(
            leak(format!("{ZONEINFO}/{zone}")),
            0o644,
            ROOT,
            Source::Bytes(leak(format!("zoneinfo-{}", zone.replace('/', "-"))), bytes),
        )
    }));
    files
}

/// The WAD of Freedoom as `tools/build-freedoom.py` unpacked it, read once
/// in a run of xtask. Where the script has not run (the check of the
/// descriptions needs the paths of an image only) the file is empty, and
/// the build of the games image refuses an image that carries it so.
fn freedoom_wad() -> &'static [u8] {
    static WAD: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    WAD.get_or_init(|| {
        let version = crate::packages::value("freedoom", "version").unwrap_or_default();
        let path = crate::target_dir().join(format!("freedoom/freedoom-{version}/freedoom1.wad"));
        std::fs::read(path).unwrap_or_default()
    })
}

/// The font file of the LVGL demo (Liberation Sans Regular), which the build
/// of the package `lvgl` copies out of its archive to `target/lvgl/`. Like the
/// WAD, it is empty when the build has not run (the check of the descriptions
/// needs the paths of an image only).
fn lvgl_font() -> &'static [u8] {
    static FONT: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    FONT.get_or_init(|| {
        let path = crate::target_dir().join("lvgl/LiberationSans-Regular.ttf");
        std::fs::read(path).unwrap_or_default()
    })
}

/// The bytes of the files that packages name as `bytes:<name>`.
fn named_bytes(name: &str) -> Result<&'static [u8], String> {
    match name {
        "inputrc" => Ok(INPUTRC),
        "htoprc" => Ok(b"hide_userland_threads=1\n"),
        // The shells a login may use (Dropbear refuses an account whose shell is not listed).
        "shells" => Ok(b"/bin/ash\n/bin/sh\n"),
        "freedoom1.wad" => Ok(freedoom_wad()),
        "LiberationSans-Regular.ttf" => Ok(lvgl_font()),
        "fstack.ini" => Ok(include_bytes!("../../ports/f-stack/fstack.ini")),
        "ca-certificates.crt" => Ok(crate::net_tls::ca_bundle()),
        "mime.types" => Ok(crate::nginx_probe::mime_types()),
        "nginx.conf" => Ok(crate::nginx_probe::NGINX_CONF.as_bytes()),
        "nginx-fast.conf" => Ok(crate::fast_nginx::NGINX_FAST_CONF.as_bytes()),
        other => Err(format!("no bytes are named {other}")),
    }
}

/// The directories and files of `packages`, with the owner root.
pub fn package_files(packages: &[crate::packages::Package]) -> Result<Vec<RootFile>, String> {
    fn leak(text: &str) -> &'static str {
        Box::leak(text.to_owned().into_boxed_str())
    }
    let mut files = Vec::new();
    for package in packages {
        files.extend(package.dirs.iter().map(|d| dir(leak(d))));
        for (path, from) in &package.files {
            let (kind, name) = from
                .split_once(':')
                .ok_or(format!("{from}: no source kind"))?;
            files.push(match kind {
                "elf" => file(leak(path), 0o755, ROOT, leak(name)),
                "terminfo" => of(leak(path), 0o644, ROOT, Source::Terminfo(leak(name))),
                "link" => of(
                    leak(path),
                    bootimg::rootfs::SYMLINK_MODE,
                    ROOT,
                    Source::Link(leak(name)),
                ),
                "bytes" => of(
                    leak(path),
                    0o644,
                    ROOT,
                    Source::Bytes(leak(name), named_bytes(name)?),
                ),
                other => return Err(format!("{from}: {other} is no source kind")),
            });
        }
    }
    Ok(files)
}

/// How many names of /bin beyond `ash`, `sh` and `busybox` are links to
/// BusyBox in the shell image: the utilities of the packages that BusyBox
/// carries.
#[cfg(test)]
pub fn utilities() -> usize {
    files_of("boot-ash-dialog.img")
        .iter()
        .filter(|f| f.source == Some(Source::Link("busybox")))
        .count()
        - 2
}

/// How many names `ls /bin` shows in the shell image of the dialogs: every file and link of the
/// image directly under /bin (the set-user-ID programs and the links to BusyBox among them).
pub fn bin_entries() -> usize {
    files_of("boot-ash-dialog.img")
        .iter()
        .filter(|f| {
            f.source.is_some()
                && f.path
                    .strip_prefix("/bin/")
                    .is_some_and(|rest| !rest.contains('/'))
        })
        .count()
}

/// The shell's image: the base system (the RAM service, its directories and
/// files) and the files of the packages in `packages/`: BusyBox with its
/// applet names (the shell, `ash`, among them) as symbolic links, and the
/// add-ons. The service is a set-user-ID file of another owner.
fn dialog(image: &str) -> Vec<RootFile> {
    shell_files(image).unwrap_or_else(|e| panic!("the shell image: {e}"))
}

/// The files of the shell image `image`: the same base system, and the
/// packages the image holds (`packages::of_image`), the games with them in
/// the games image.
fn shell_files(image: &str) -> Result<Vec<RootFile>, String> {
    let mut files = library();
    // The mount point of the data volume, for an image whose table has the data file service: the
    // layer sends the paths there to the service by their text and the directory shows `/data` in
    // `ls /`. An image with no service has no `/data` (a path there answers EIO after a second,
    // so `du /` and `find /` would meet it).
    if has_data_service(image) {
        files.push(dir("/data"));
    }
    files.extend([
        dir("/bin"),
        dir("/libexec"),
        file("/libexec/ramfs", 0o4750, SERVICE_OWNER, "ramfs"),
        // The three programs with the set-user-ID bit of root. They are system files and no
        // package's: the package file refuses a set-ID mode (a package may never bring one), and
        // the packages `busybox-suid` and `doas` only build the programs.
        file("/bin/su", 0o4755, ROOT, "busybox-suid"),
        file("/bin/passwd", 0o4755, ROOT, "busybox-suid"),
        file("/bin/doas", 0o4755, ROOT, "doas"),
        // The one rule of `doas`: the members of `wheel` run any command as root with no
        // password (the key that opens the account is the proof). Readable by root alone. It
        // is a file of the images that hold `doas`: the probe images list /etc in full.
        of(
            "/etc/doas.conf",
            0o400,
            ROOT,
            Source::Bytes("doas.conf", DOAS_CONF),
        ),
        // The homes of the ordinary accounts: `adduser -h /home/<name>` makes one here (in memory).
        dir("/home"),
        dir("/dev"),
        dir("/proc"),
        // The directory of the CPUs, which htop and `nproc --all` count: a
        // directory for each CPU the machine can have, of which the
        // listing (the layer's) names the CPUs that are up.
        dir("/sys"),
        dir("/sys/devices"),
        dir("/sys/devices/system"),
        dir("/sys/devices/system/cpu"),
        dir("/sys/devices/system/cpu/cpu0"),
        dir("/sys/devices/system/cpu/cpu1"),
        dir("/sys/devices/system/cpu/cpu2"),
        dir("/sys/devices/system/cpu/cpu3"),
        dir("/sys/devices/system/cpu/cpu4"),
        dir("/sys/devices/system/cpu/cpu5"),
        dir("/sys/devices/system/cpu/cpu6"),
        dir("/sys/devices/system/cpu/cpu7"),
        dir("/sys/devices/system/cpu/cpu8"),
        dir("/sys/devices/system/cpu/cpu9"),
        dir("/sys/devices/system/cpu/cpu10"),
        dir("/sys/devices/system/cpu/cpu11"),
        dir("/sys/devices/system/cpu/cpu12"),
        dir("/sys/devices/system/cpu/cpu13"),
        dir("/sys/devices/system/cpu/cpu14"),
        dir("/sys/devices/system/cpu/cpu15"),
        dir("/sys/devices/system/cpu/cpu16"),
        dir("/sys/devices/system/cpu/cpu17"),
        dir("/sys/devices/system/cpu/cpu18"),
        dir("/sys/devices/system/cpu/cpu19"),
        dir("/sys/devices/system/cpu/cpu20"),
        dir("/sys/devices/system/cpu/cpu21"),
        dir("/sys/devices/system/cpu/cpu22"),
        dir("/sys/devices/system/cpu/cpu23"),
        dir("/sys/devices/system/cpu/cpu24"),
        dir("/sys/devices/system/cpu/cpu25"),
        dir("/sys/devices/system/cpu/cpu26"),
        dir("/sys/devices/system/cpu/cpu27"),
        dir("/sys/devices/system/cpu/cpu28"),
        dir("/sys/devices/system/cpu/cpu29"),
        dir("/sys/devices/system/cpu/cpu30"),
        dir("/sys/devices/system/cpu/cpu31"),
        // The home of root (the account's directory in /etc/passwd), where
        // htop and the other programs keep their settings.
        RootFile {
            mode: 0o700,
            ..dir("/root")
        },
        dir("/var"),
        dir("/var/log"),
        dir("/var/mail"),
        dir("/var/spool"),
        dir("/var/spool/at"),
        dir("/var/spool/lp"),
        // The table of mounts is the one the layer makes, as on Linux.
        RootFile {
            path: "/etc/mtab",
            mode: bootimg::rootfs::SYMLINK_MODE,
            uid: ROOT.0,
            gid: ROOT.1,
            source: Some(Source::Link("/proc/mounts")),
        },
    ]);
    if crate::layered_root() {
        // On the layered root /run and /tmp pass through to the RAM file service, which has the
        // locks; what the upper layer holds under /var lives in the data service, which has none.
        // So /var/run and /var/lock lead into /run, where lock files and pid files can be locked.
        let link = |path: &'static str| RootFile {
            path,
            mode: bootimg::rootfs::SYMLINK_MODE,
            uid: ROOT.0,
            gid: ROOT.1,
            source: Some(Source::Link("/run")),
        };
        files.extend([
            dir("/run"),
            of("/run/utmpx", 0o644, ROOT, Source::Bytes("utmpx", &UTMPX)),
            link("/var/lock"),
            link("/var/run"),
        ]);
    } else {
        files.extend([
            dir("/var/run"),
            of(
                "/var/run/utmpx",
                0o644,
                ROOT,
                Source::Bytes("utmpx", &UTMPX),
            ),
        ]);
    }
    files.extend(package_files(&crate::packages::of_image(image)?)?);
    if is_aws_image(image) {
        files.retain(|f| !AWS_WITHOUT.contains(&f.path));
    }
    files.extend(zoneinfo());
    files.extend(devices());
    Ok(files)
}

/// The tree of an image split in two: what the table `rootfs` of the image
/// holds, and the packages whose package files (`.stpkg`) the image holds
/// as layers (docs/packages.md).
pub struct Layered {
    /// The files of the table: the system's, with the directories above
    /// them (a layer's directory merges with the table's).
    pub system: Vec<RootFile>,
    pub packages: Vec<LayerPackage>,
}

/// A package of an image.
pub struct LayerPackage {
    pub package: crate::packages::Package,
    /// The bytes that replace the package's own at paths of the package (a probe's settings, a certificate file with its own
    /// authority): the image holds a variant of the package file.
    pub replaced: Vec<(&'static str, &'static [u8])>,
    /// The paths of the package that the image's package file leaves out (the probes of BusyBox
    /// in the image of EC2): the image holds a variant of the package file.
    pub removed: Vec<&'static str>,
}

/// The shell images whose init table has the data file service: the images of the try-out.
pub fn has_data_service(name: &str) -> bool {
    is_aws_image(name)
        || name == crate::vi_dialog::IMAGE
        || (matches!(name, "boot-busybox-tests.img" | "boot-root-tests.img")
            && crate::busybox_tests::has_volume())
}

/// The images of the try-out on EC2 and on QEMU.
pub fn is_aws_image(name: &str) -> bool {
    matches!(twin(name), "boot-aws.img" | "boot-aws-qemu.img")
}

/// The image whose tree and packages `name` has: the images of the probe `layer-cli` are the image of
/// the try-out on QEMU with files of their own (`layer_cli::extra_files`), so that the probe and
/// `net-try` write no file together; the images of `switch-response` are the same image with the
/// servers of the try-out off and the program `switch-probe` (`switch_response::extra_files`); the
/// images of `otel-live` are the image of the shell with the network and `traced`.
pub fn twin(name: &str) -> &str {
    // The debug image is the image of the SSH server with `gdbstub`.
    if name == crate::debug_image::IMAGE {
        return crate::net_ssh::IMAGE;
    }
    if name == crate::debug_image::PI5_IMAGE {
        return crate::pi5::SHELL_NET_IMAGE;
    }
    // The image of a large screen (`large_name`) has the files of the image it is made from.
    if let Some(base) = small_name(name) {
        return base;
    }
    // The parts of the breaks of `posix-resources` boot the image of the probe under their own names.
    if crate::POSIX_RESOURCES_BREAK_IMAGES.contains(&name) {
        return "boot-posix-resources.img";
    }
    // The images of `netd-demand` are the image of `fast-probe switch` with another netd.
    if crate::netd_demand::is_image(name) || name == crate::fast_nginx::SWITCH_HELD_IMAGE {
        return crate::fast_nginx::SWITCH_IMAGE;
    }
    // The break of net-curl is the image of the shell with the network and another netd.
    if name == crate::net_curl::BREAK_IMAGE || name == crate::net_curl::BREAK_WHOLE_IMAGE {
        return crate::net::IMAGE;
    }
    // The image with the shell on the screen has the files of the shell's.
    if name == crate::screen_probe::SHELL_IMAGE {
        return "boot-ash-dialog.img";
    }
    if name == crate::pi5::QEMU_IMAGE
        || name == crate::pi5::WAKE_IMAGE
        || name == crate::pi5::CALL_COST_IMAGE
        || name == crate::pi5::CALL_COST_QEMU_IMAGE
        || name == crate::pi5::RP1_IMAGE
        || name == crate::pi5::SD_IMAGE
        || name == crate::pi5::SD_QEMU_IMAGE
        || name == crate::pi5::SD_BREAK_IMAGE
        || name == crate::pi5::SD_PART_IMAGE
        || name == crate::pi5::RP1_QEMU_IMAGE
        || name == crate::pi5::RP1_PHY_IMAGE
        || name == crate::pi5::RP1_PHY_RO_IMAGE
        || name == crate::pi5::RP1_PHY_QEMU_IMAGE
        || name == crate::pi5::RP1_BEAT_IMAGE
        || name == crate::pi5::RP1_BEAT_BREAK_IMAGE
        || name == crate::pi5::RP1_FIFO_IMAGE
        || name == crate::pi5::RP1_FIFO_BREAK_IMAGE
        || crate::pi5::V3D_IMAGES.contains(&name)
        || name == crate::pi5::GEM_PROBE_IMAGE
        || name == crate::pi5::GEM_IMAGE
        || name == crate::pi5::RP1_BREAK_QEMU_IMAGE
        || name == crate::pi5::SCREEN_IMAGE
        || name == crate::pi5::RADIO_IMAGE
        || name == crate::pi5::RADIO_BOARD_IMAGE
        || name == crate::radio_power::BOARD_QEMU_IMAGE
        || name == crate::radio_power::BOARD_BREAK_IMAGE
        || name == crate::radio_power::BOARD_FAIL_IMAGE
        || name == crate::radio_power::BOARD_AGENT_IMAGE
        || name == crate::bthci::ANSWERS_IMAGE
        || name == crate::bthci::SILENT_IMAGE
        || name == crate::bthci::RUBBISH_IMAGE
        || name == crate::bthci::BREAK_IMAGE
        || name == crate::pi5::WLAN_IMAGE
        || crate::gpio_probe::has_pins(name)
        || name == crate::pi5::BREAK_INIT_IMAGE
        || name == crate::pi5::BREAK_POWER_IMAGE
        || name == crate::pi5::FILES_LOST_IMAGE
        || name == crate::pi5::NO_LEND_IMAGE
        || crate::pi5::FEED_IMAGES.contains(&name)
        || crate::user_flood::IMAGES.contains(&name)
        || crate::pi5::STOP_IMAGES.contains(&name)
        || crate::cpu_held::IMAGES.contains(&name)
    {
        return crate::pi5::IMAGE;
    }
    if crate::ramfs_room::is_image(name) {
        return "boot-ash-dialog.img";
    }
    if name == crate::pi5::SHELL_NET_QEMU_IMAGE || name == crate::pi5::SHELL_NET_BREAK_IMAGE {
        return crate::pi5::SHELL_NET_IMAGE;
    }
    if crate::layer_cli::is_image(name)
        || crate::switch_response::is_image(name)
        || crate::net_restart::is_image(name)
        || crate::net_try::is_walk_image(name)
    {
        crate::net_try::IMAGE
    } else if crate::otel_live::is_image(name) {
        crate::net::IMAGE
    } else {
        name
    }
}

/// The name of the image `name` made with the large buffers of the display driver: `boot-x.img`
/// becomes `boot-x-large.img`.
pub fn large_name(name: &str) -> String {
    format!("{}-large.img", name.strip_suffix(".img").unwrap_or(name))
}

/// The image a `large_name` was made from: `boot-x-large.img` gives `boot-x.img`; `None` for a
/// name that is no large one. The few names are leaked once each (a name is asked for a few
/// times in a run).
fn small_name(name: &str) -> Option<&'static str> {
    static KNOWN: std::sync::Mutex<Vec<(String, &'static str)>> = std::sync::Mutex::new(Vec::new());
    let base = name.strip_suffix("-large.img")?;
    let mut known = KNOWN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, found)) = known.iter().find(|(n, _)| n == name) {
        return Some(found);
    }
    let small: &'static str = Box::leak(format!("{base}.img").into_boxed_str());
    known.push((name.to_owned(), small));
    Some(small)
}

/// The probes of BusyBox's package (tests of the C library's account and journal calls) that
/// the images of the try-out leave out: nothing of them is for a visitor.
pub const AWS_WITHOUT: [&str; 2] = ["/libexec/login-probe", "/libexec/crypt-probe"];

/// The paths `package` names, the files and its directories.
fn owns(package: &crate::packages::Package, path: &str) -> bool {
    package.files.iter().any(|(p, _)| p == path) || package.dirs.iter().any(|d| d == path)
}

/// Splits the list of the image `name` (`files_of`) into its table and its
/// layers: the files a package of the image names are the package's, with
/// the bytes the list gives them when those differ from the package's own;
/// all others are the system's.
pub fn layered(name: &str) -> Result<Layered, String> {
    let image = name;
    let name = twin(name);
    let packages: Vec<crate::packages::Package> = crate::packages::of_image(name)?
        .into_iter()
        .filter(|p| !(p.files.is_empty() && p.dirs.is_empty()))
        .collect();
    let declared = package_files(&packages)?;
    let mut layers: Vec<LayerPackage> = packages
        .iter()
        .map(|p| LayerPackage {
            package: p.clone(),
            replaced: Vec::new(),
            removed: if is_aws_image(name) && p.name == "busybox" {
                AWS_WITHOUT.to_vec()
            } else {
                Vec::new()
            },
        })
        .collect();
    let mut system = Vec::new();
    // The images of `switch-response` have the packages of their twin and files of their own (the
    // servers of the try-out off); the other twins take the list of the image they stand for.
    let list = if crate::switch_response::is_image(image)
        || image == crate::pi5::GEM_IMAGE
        || image == crate::debug_image::IMAGE
        || image == crate::debug_image::PI5_IMAGE
        || image == crate::screen_probe::SHELL_IMAGE
        || crate::gpio_probe::has_pins(image)
    {
        image
    } else {
        name
    };
    for f in files_of(list) {
        let Some(at) = packages.iter().position(|p| owns(p, f.path)) else {
            system.push(f);
            continue;
        };
        let own = declared
            .iter()
            .find(|d| d.path == f.path)
            .ok_or_else(|| format!("{name}: {} is declared by no package", f.path))?;
        if f.source == own.source && (f.mode, f.uid, f.gid) == (own.mode, own.uid, own.gid) {
            continue;
        }
        match (f.source, own.source) {
            (Some(Source::Bytes(_, bytes)), Some(Source::Bytes(..)))
                if (f.mode, f.uid, f.gid) == (own.mode, own.uid, own.gid) =>
            {
                layers[at].replaced.push((f.path, bytes));
            }
            _ => {
                return Err(format!(
                    "{name}: {} of {} differs from the package's in more than its bytes",
                    f.path, packages[at].name
                ));
            }
        }
    }
    // The table holds the directories above its files, as a package that
    // names them would give them.
    let mut have: Vec<&'static str> = system.iter().map(|f| f.path).collect();
    let mut above = Vec::new();
    for f in &system {
        for (i, _) in f.path.match_indices('/').skip(1) {
            let parent = &f.path[..i];
            if !have.contains(&parent) {
                have.push(parent);
                above.push(
                    declared
                        .iter()
                        .find(|d| d.path == parent && d.source.is_none())
                        .map_or(dir(parent), |d| RootFile {
                            path: parent,
                            mode: d.mode,
                            uid: d.uid,
                            gid: d.gid,
                            source: None,
                        }),
                );
            }
        }
    }
    system.extend(above);
    Ok(Layered {
        system,
        packages: layers,
    })
}

/// The notice of the ENA driver (`lib/ena/NOTICE`: the BSD-3-Clause text of the
/// headers whose numbers the driver carries, which its second condition asks
/// every binary distribution to reproduce): the directories and the file an
/// image with `netd` holds under `/usr/share/licenses/stafeto/`.
pub fn ena_notice() -> Vec<RootFile> {
    vec![
        dir("/usr"),
        dir("/usr/share"),
        dir("/usr/share/licenses"),
        dir("/usr/share/licenses/stafeto"),
        of(
            ENA_NOTICE,
            0o644,
            ROOT,
            Source::Bytes("ENA-NOTICE", include_bytes!("../../lib/ena/NOTICE")),
        ),
    ]
}

/// Whether `name` is the VPN image, the released one or that of its check of writes.
pub fn is_vpn_image(name: &str) -> bool {
    matches!(name, "boot-aws-vpn.img" | "boot-vpn-writes.img")
}

/// Where the offer of the source lies in an image with the notices of the system.
pub const SOURCE_OFFER: &str = "/usr/share/licenses/stafeto/SOURCE";

/// The text of `SOURCE_OFFER`: where the corresponding source of the system is.
fn source_offer(version: &str, commit: &str) -> String {
    format!(
        "stafeto {version}, built at commit {commit}. The system is under GPL-3.0-or-later\n\
         (LICENSE beside this file).\n\n\
         The corresponding source is the archive stafeto-{version}-gpl-sources.tar.xz. It also\n\
         holds the sources of the GPL packages in this image and of relibc:\n\n\
         https://github.com/stafeto/stafeto/releases/tag/v{version}\n\
         https://releases.stafeto.org/v{version}/stafeto-{version}-gpl-sources.tar.xz\n\n\
         The tree at https://github.com/stafeto/stafeto holds the commit named above.\n"
    )
}

/// Where the notice of the ENA driver lies in an image.
pub const ENA_NOTICE: &str = "/usr/share/licenses/stafeto/ena-NOTICE";

/// The directories and files of the notices of the system, which an image
/// with layers holds under `/usr/share/licenses/stafeto/`: the licences of
/// the tree, the notices of relibc (the file of the container the image
/// carries for the programs on relibc) and of the crates that programs
/// link (`docs/licenses`).
pub fn system_notices(relibc: &'static [u8]) -> Result<Vec<RootFile>, String> {
    fn leak(text: String) -> &'static str {
        Box::leak(text.into_boxed_str())
    }
    let root = crate::root();
    let base = "/usr/share/licenses/stafeto";
    let mut files = vec![
        dir("/usr"),
        dir("/usr/share"),
        dir("/usr/share/licenses"),
        dir(base),
    ];
    for (n, name) in ["LICENSE", "LICENSE-MIT", "LICENSE-GCC-exception-3.1"]
        .into_iter()
        .enumerate()
    {
        let bytes = std::fs::read(root.join(name)).map_err(|e| format!("{name}: {e}"))?;
        files.push(of(
            leak(format!("{base}/{name}")),
            0o644,
            ROOT,
            Source::Bytes(
                leak(format!("stafeto-notice-{n}")),
                Box::leak(bytes.into_boxed_slice()),
            ),
        ));
    }
    let offer = source_offer(env!("CARGO_PKG_VERSION"), &crate::rtbench2::commit());
    files.push(of(
        SOURCE_OFFER,
        0o644,
        ROOT,
        Source::Bytes("stafeto-source", leak(offer).as_bytes()),
    ));
    files.push(of(
        leak(format!("{base}/relibc-THIRD-PARTY-NOTICES")),
        0o644,
        ROOT,
        Source::Bytes("THIRD-PARTY-NOTICES", relibc),
    ));
    files.push(dir(leak(format!("{base}/crates"))));
    // The tree of docs/licenses, in order, with the files named by number.
    let mut stack = vec![(root.join("docs/licenses"), format!("{base}/crates"))];
    let mut count = 0;
    while let Some((from, to)) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&from)
            .map_err(|e| format!("{}: {e}", from.display()))?
            .flatten()
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            let path = format!("{to}/{name}");
            if e.path().is_dir() {
                files.push(dir(leak(path.clone())));
                stack.push((e.path(), path));
            } else {
                let bytes = std::fs::read(e.path()).map_err(|e| e.to_string())?;
                count += 1;
                files.push(of(
                    leak(path),
                    0o644,
                    ROOT,
                    Source::Bytes(
                        leak(format!("crate-licence-{count}")),
                        Box::leak(bytes.into_boxed_slice()),
                    ),
                ));
            }
        }
    }
    Ok(files)
}

/// Fails unless each file of the image `name` belongs to exactly one
/// package or to the base system, and each file a package names is in the
/// image. `files` is the list of the image.
pub fn check_owners(
    name: &str,
    files: &[RootFile],
    packages: &[crate::packages::Package],
) -> Result<(), String> {
    let mut wrong = Vec::new();
    for f in files {
        let mut owners: Vec<&str> = packages
            .iter()
            .filter(|p| {
                p.files.iter().any(|(path, _)| path == f.path) || p.dirs.iter().any(|d| d == f.path)
            })
            .map(|p| p.name.as_str())
            .chain(is_system(f.path).then_some("system"))
            .collect();
        // The directories above the time zones belong to the system in an image that holds no
        // package that makes them (ncurses does, in the images with the add-ons).
        if owners.is_empty() && matches!(f.path, "/usr" | "/usr/share") {
            owners.push("system");
        }
        if owners.len() != 1 {
            wrong.push(format!("{} ({})", f.path, owners.join(", ")));
        }
    }
    for p in packages {
        for path in p.files.iter().map(|f| &f.0).chain(&p.dirs) {
            if is_aws_image(name) && AWS_WITHOUT.contains(&path.as_str()) {
                continue;
            }
            if !files.iter().any(|f| f.path == path) {
                wrong.push(format!("{path} of {} is not in the image", p.name));
            }
        }
    }
    // The data volume is mounted at /data (the layer sends the paths there to the data file
    // service): a file of the image below it would be hidden, and so is the target of a
    // link that named a place there (a link names a file of its own directory, below).
    for f in files {
        if f.path.starts_with("/data/") {
            wrong.push(format!(
                "{} is below /data, which the data volume covers",
                f.path
            ));
        }
    }
    // A link names a file of its own directory that the image has and that
    // is no link itself; a link to an absolute path names a directory the image has. The one
    // link to a node the layer makes is /etc/mtab, below the directory /proc.
    for f in files {
        if let Some(Source::Link(target)) = f.source
            && target.starts_with('/')
        {
            let directory = if (f.path, target) == ("/etc/mtab", "/proc/mounts") {
                "/proc"
            } else {
                target
            };
            if !files
                .iter()
                .any(|g| g.path == directory && g.source.is_none())
            {
                wrong.push(format!(
                    "{} links to {target}, which is no directory of the image",
                    f.path
                ));
            }
            continue;
        }
        if let Some(Source::Link(target)) = f.source {
            let at = f.path.rfind('/').unwrap_or(0);
            let whole = format!("{}/{target}", &f.path[..at]);
            let kind = files.iter().find(|g| g.path == whole).map(|g| g.source);
            if !matches!(kind, Some(Some(source)) if !matches!(source, Source::Link(_))) {
                wrong.push(format!(
                    "{} links to {whole}, which is no file of the image",
                    f.path
                ));
            }
        }
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{name}: files without exactly one owner: {}",
            wrong.join("; ")
        ))
    }
}

/// The table of the packages of the image `name`: name, version, licence,
/// kind, files and bytes, with `size` giving the bytes of a source. A
/// source that several paths name (the hard links of BusyBox) counts once,
/// for the first package that names it.
pub fn package_table(
    name: &str,
    size: impl Fn(&Source) -> Result<u64, String>,
) -> Result<String, String> {
    let packages = crate::packages::of_image(name)?;
    let files = files_of(name);
    check_owners(name, &files, &packages)?;
    let mut counted: Vec<Source> = Vec::new();
    let mut rows = Vec::new();
    let mut tally = |owns: &dyn Fn(&str) -> bool| -> Result<(usize, u64), String> {
        let (mut count, mut bytes) = (0, 0);
        for f in files.iter().filter(|f| owns(f.path)) {
            let Some(source) = f.source else { continue };
            count += 1;
            if !counted.contains(&source) {
                counted.push(source);
                bytes += size(&source)?;
            }
        }
        Ok((count, bytes))
    };
    for p in &packages {
        let owns =
            |path: &str| p.files.iter().any(|(f, _)| f == path) || p.dirs.iter().any(|d| d == path);
        let (count, bytes) = tally(&owns)?;
        let kind = p.kind.word();
        rows.push((
            p.name.clone(),
            p.version.clone(),
            p.license.clone(),
            kind,
            count,
            bytes,
        ));
    }
    let (count, bytes) = tally(&|path| is_system(path))?;
    rows.push((
        "(system)".into(),
        "-".into(),
        "-".into(),
        "system",
        count,
        bytes,
    ));
    let mut out = format!(
        "{:<12} {:<14} {:<17} {:<8} {:>6} {:>10}\n",
        "package", "version", "license", "kind", "files", "bytes"
    );
    for (name, version, license, kind, count, bytes) in &rows {
        out +=
            &format!("{name:<12} {version:<14} {license:<17} {kind:<8} {count:>6} {bytes:>10}\n");
    }
    let total: u64 = rows.iter().map(|r| r.5).sum();
    out += &format!(
        "{:<12} {:<14} {:<17} {:<8} {:>6} {:>10}\n",
        "total",
        "",
        "",
        "",
        rows.iter().map(|r| r.4).sum::<usize>(),
        total
    );
    Ok(out)
}

/// /etc/inputrc of the shell image.
const INPUTRC: &[u8] = b"\"\\e[1~\": beginning-of-line\n\
\"\\e[H\": beginning-of-line\n\
\"\\eOH\": beginning-of-line\n\
\"\\e[4~\": end-of-line\n\
\"\\e[F\": end-of-line\n\
\"\\eOF\": end-of-line\n\
\"\\e[3~\": delete-char\n";

/// The probe of POSIX processes (5c): BusyBox as `/bin/ls`, the probe as
/// a child, a set-user-ID copy of it of root, a copy whose data asks for
/// more memory than a child's quota, a set-user-ID file of root that is
/// no program, a text file with the execute bits, a file without them and
/// a directory only root may search.
fn procs() -> Vec<RootFile> {
    const NOBODY_DIR: u32 = 0o700;
    let mut files = library();
    files.extend([
        dir("/bin"),
        file("/bin/ls", 0o755, ROOT, "busybox-probe"),
        file("/bin/cat", 0o755, ROOT, "busybox-probe"),
        file("/bin/procs-child", 0o755, ROOT, "posix-procs"),
        of(
            "/bin/procs-setid",
            0o4755,
            ROOT,
            Source::Variant {
                program: "posix-procs",
                tag: "setid",
                extra: 0,
            },
        ),
        of(
            "/bin/procs-big",
            0o755,
            ROOT,
            Source::Variant {
                program: "posix-procs",
                tag: "big",
                extra: 24 << 20,
            },
        ),
        of(
            "/bin/setid-junk",
            0o4755,
            ROOT,
            Source::Bytes("setid-junk", b"not a program\n"),
        ),
        of(
            "/bin/script",
            0o755,
            ROOT,
            Source::Bytes("script", b"#!/bin/sh\necho no\n"),
        ),
        of("/bin/data", 0o644, ROOT, Source::Bytes("data", b"data\n")),
        dir("/dev"),
        RootFile {
            mode: NOBODY_DIR,
            ..dir("/sbin")
        },
        file("/sbin/procs-child", 0o755, ROOT, "posix-procs"),
    ]);
    files.extend(devices());
    files
}

/// The probe of the terminal (5f): itself as the file its "run" and
/// "spawned" roles start from, and the null device, a character device
/// that is no terminal.
fn posix_tty() -> Vec<RootFile> {
    vec![
        dir("/bin"),
        file("/bin/posix-tty", 0o755, ROOT, "posix-tty"),
        file("/bin/posix-tty-suid", 0o4755, ROOT, "posix-tty-suid"),
        dir("/dev"),
        null_device(),
    ]
}

/// Four directories of the boot table for the probe of the change jobs:
/// renames of names that are in the table stage the most the service pays.
fn change_dirs() -> [RootFile; 5] {
    [
        dir("/chg"),
        dir("/chg/a"),
        dir("/chg/b"),
        dir("/chg/c"),
        dir("/chg/d"),
    ]
}

/// The probe of the longest step of the process service (5c): the probe
/// itself as the file its children run.
fn steps() -> Vec<RootFile> {
    let mut files = vec![
        dir("/bin"),
        file("/bin/procs-child", 0o755, ROOT, "posix-procs"),
        dir("/dev"),
    ];
    files.extend(devices());
    files.extend(change_dirs());
    files
}

/// rtbench 2 (5c): the benchmark's children are files of it, the program
/// itself under a role its first argument names; BusyBox gives the `ls` and
/// the `cat` of the pipeline of S22 (5e).
fn rtbench() -> Vec<RootFile> {
    let mut files = library();
    files.extend([
        dir("/bin"),
        file("/bin/rtbench-posix", 0o755, ROOT, "rtbench-posix"),
        file("/bin/ls", 0o755, ROOT, "busybox-probe"),
        file("/bin/cat", 0o755, ROOT, "busybox-probe"),
        file("/bin/ls-dyn", 0o755, ROOT, "busybox-dyn"),
        file("/bin/cat-dyn", 0o755, ROOT, "busybox-dyn"),
        dir("/dev"),
    ]);
    files.extend(devices());
    files
}

/// The files of an image of os-test (5c): each test `name` (`suite/test`,
/// or `basic/part/test`) a file `/os-test/<name>` with the bytes of its
/// ELF file, in the directory of its suite, and the list the runner reads,
/// `/os-test/list`: a line a test with its name, its directory
/// (`/os-test/<suite>`) and its path from there. Names and bytes live for
/// the rest of the run of xtask.
pub fn os_test(tests: &[(String, Vec<u8>)]) -> Vec<RootFile> {
    os_test_with_fixtures(tests, &[])
}

/// Keep executable files on the image while exercising a writable data cwd.
pub fn os_test_data(tests: &[(String, Vec<u8>)]) -> Vec<RootFile> {
    let mut files = os_test(tests);
    let mut list = String::from("mkdir /data/tmp\nenv TMPDIR /data/tmp\n");
    for (name, _) in tests {
        // These upstream cases spawn themselves through a relative path.
        // Their executable tree lives on the image; TMPDIR stays on data.
        if name.starts_with("basic/spawn/") || name.starts_with("basic/unistd/") {
            list.push_str(&format!("{name} /os-test/basic {}\n", &name[6..]));
        } else {
            list.push_str(&format!("{name} /data/tmp /os-test/{name}\n"));
        }
    }
    let entry = files
        .iter_mut()
        .find(|f| f.path == "/os-test/list")
        .unwrap();
    entry.source = Some(Source::Bytes("list", list.into_bytes().leak()));
    files
}

/// The databases of `netdb.h` that the images of os-test carry in `/etc`.
fn network_databases() -> [RootFile; 4] {
    [
        of(
            "/etc/hosts",
            0o644,
            ROOT,
            Source::Bytes(
                "hosts",
                b"127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost\n",
            ),
        ),
        of(
            "/etc/services",
            0o644,
            ROOT,
            Source::Bytes(
                "services",
                b"echo\t\t7/tcp\necho\t\t7/udp\nftp\t\t21/tcp\nssh\t\t22/tcp\ntelnet\t\t23/tcp\n\
smtp\t\t25/tcp\t\tmail\ndomain\t\t53/tcp\ndomain\t\t53/udp\nhttp\t\t80/tcp\t\twww\n\
pop3\t\t110/tcp\nntp\t\t123/udp\nimap\t\t143/tcp\nhttps\t\t443/tcp\n",
            ),
        ),
        of(
            "/etc/protocols",
            0o644,
            ROOT,
            Source::Bytes(
                "protocols",
                b"ip\t0\tIP\nicmp\t1\tICMP\ntcp\t6\tTCP\nudp\t17\tUDP\nipv6\t41\tIPv6\n\
ipv6-icmp\t58\tIPv6-ICMP\n",
            ),
        ),
        of(
            "/etc/networks",
            0o644,
            ROOT,
            Source::Bytes("networks", b"loopback\t127\n"),
        ),
    ]
}

/// Source fixtures remain regular data files outside the executable runner list.
pub fn os_test_with_fixtures(
    tests: &[(String, Vec<u8>)],
    fixtures: &[(String, Vec<u8>)],
) -> Vec<RootFile> {
    fn leak(text: String) -> &'static str {
        Box::leak(text.into_boxed_str())
    }
    let mut files = vec![dir("/dev")];
    files.extend(devices());
    files.extend(network_databases());
    files.push(dir("/bin"));
    files.push(of("/bin/sh", 0o755, ROOT, Source::Elf("busybox-probe")));
    // The message catalog compiler of the tests of nl_types.
    files.push(of("/bin/gencat", 0o755, ROOT, Source::Elf("gencat")));
    files.push(dir("/os-test"));
    let mut list = String::new();
    for (n, (name, elf)) in tests.iter().enumerate() {
        let parts: Vec<&str> = name.split('/').collect();
        // The directories above the file, from the suite down.
        for depth in 1..parts.len() {
            let path = leak(format!("/os-test/{}", parts[..depth].join("/")));
            if !files.iter().any(|f| f.path == path) {
                files.push(dir(path));
            }
        }
        let suite = parts[0];
        list.push_str(&format!(
            "{name} /os-test/{suite} {}\n",
            parts[1..].join("/")
        ));
        let file_name = leak(format!("t{n}"));
        let bytes: &'static [u8] = Box::leak(elf.clone().into_boxed_slice());
        files.push(of(
            leak(format!("/os-test/{name}")),
            0o755,
            ROOT,
            Source::Bytes(file_name, bytes),
        ));
    }
    for (n, (name, contents)) in fixtures.iter().enumerate() {
        let parts: Vec<&str> = name.split('/').collect();
        for depth in 1..parts.len() {
            let path = leak(format!("/os-test/{}", parts[..depth].join("/")));
            if !files.iter().any(|f| f.path == path) {
                files.push(dir(path));
            }
        }
        let bytes: &'static [u8] = Box::leak(contents.clone().into_boxed_slice());
        files.push(of(
            leak(format!("/os-test/{name}")),
            0o644,
            ROOT,
            Source::Bytes(leak(format!("fixture{n}")), bytes),
        ));
    }
    let list: &'static [u8] = Box::leak(list.into_bytes().into_boxed_slice());
    files.push(of(
        "/os-test/list",
        0o644,
        ROOT,
        Source::Bytes("list", list),
    ));
    files
}

/// The files of an image of the Open POSIX Test Suite: the tests of
/// `os_test` (`/tmp` is the RAM service's own), and a list that runs each in the directory
/// of its own file with its time limit in milliseconds (`limits`, one for
/// each test).
pub fn open_posix(tests: &[(String, Vec<u8>)], limits: &[u64]) -> Vec<RootFile> {
    open_posix_with(tests, limits, None, "")
}

/// The files of a boot of the Open POSIX tests with their scratch files on the data volume: the
/// list starts with the directory `tmp` names, made on the volume, and the variable `TMPDIR` the
/// suite's tests read.
pub fn open_posix_data(tests: &[(String, Vec<u8>)], limits: &[u64], tmp: &str) -> Vec<RootFile> {
    open_posix_with(tests, limits, Some(tmp), "")
}

/// The files of a boot of the save scenario (`cargo xtask data-save`): the runner with no test and
/// the lines of `script`, which make or read back a file of the volume.
pub fn data_save(script: &str) -> Vec<RootFile> {
    open_posix_with(&[], &[], Some("/data/tmp"), script)
}

fn open_posix_with(
    tests: &[(String, Vec<u8>)],
    limits: &[u64],
    tmp: Option<&str>,
    script: &str,
) -> Vec<RootFile> {
    /// Tests that print a usage line without an argument: the number of
    /// threads the suite's README gives them.
    const ARGUMENTS: [(&str, &str); 2] = [
        ("stress/mqueues/multi_send_rev_1", "2"),
        ("stress/mqueues/multi_send_rev_2", "2"),
    ];
    assert_eq!(tests.len(), limits.len());
    let mut files = os_test_with_fixtures(tests, &[]);
    files.retain(|f| f.path != "/os-test/list");
    // The suite's helpers read /proc/<pid>/stat to see a child sleep.
    files.push(dir("/proc"));
    // Programs the tests start by name (exec of /bin/sleep and /bin/ls):
    // links of the shell's file, which BusyBox runs as the applet it is
    // named as.
    files.push(of("/bin/sleep", 0o755, ROOT, Source::Elf("busybox-probe")));
    files.push(of("/bin/ls", 0o755, ROOT, Source::Elf("busybox-probe")));
    let mut list = String::new();
    if let Some(tmp) = tmp {
        list.push_str(&format!("mkdir {tmp}\nenv TMPDIR {tmp}\n"));
    }
    list.push_str(script);
    let mut limit = None;
    for ((name, _), ms) in tests.iter().zip(limits) {
        if limit != Some(*ms) {
            list.push_str(&format!("limit {ms}\n"));
            limit = Some(*ms);
        }
        let (directory, file) = name.rsplit_once('/').unwrap_or(("", name));
        let argument = ARGUMENTS
            .iter()
            .find(|(test, _)| test == name)
            .map_or(String::new(), |(_, arg)| format!(" {arg}"));
        list.push_str(&format!("{name} /os-test/{directory} {file}{argument}\n"));
    }
    let list: &'static [u8] = Box::leak(list.into_bytes().into_boxed_slice());
    files.push(of(
        "/os-test/list",
        0o644,
        ROOT,
        Source::Bytes("list", list),
    ));
    files
}

/// The files of the check of the runner of os-test: two files that are the
/// runner itself, `hang` (never ends) and `quick` (exits with 7), and a
/// list that gives each a second (`limit`).
pub fn runner_check() -> Vec<RootFile> {
    vec![
        dir("/os-test"),
        dir("/os-test/check"),
        file("/os-test/check/hang", 0o755, ROOT, "os-test-run"),
        file("/os-test/check/quick", 0o755, ROOT, "os-test-run"),
        of(
            "/os-test/list",
            0o644,
            ROOT,
            Source::Bytes(
                "list",
                b"limit 1000\ncheck/hang /os-test/check hang\ncheck/quick /os-test/check quick\n",
            ),
        ),
    ]
}

/// `/etc/netd.conf` of the image of the probe with a static address: the
/// QEMU user network's own settings, so that no DHCP frame is needed.
const NETD_CONF_STATIC: &[u8] = b"address 10.0.2.15/24\ngateway 10.0.2.2\ndns 10.0.2.3\n";

/// `/etc/netd.conf` of the VZ image with a static address for the second
/// device: no address for the first, which keeps DHCP.
const NETD_CONF_STATIC1: &[u8] = b"address1 192.168.64.250/24\n";

/// What `poweroff` says on a Raspberry Pi 5 before it stops the system
/// (tools/busybox/compat/sys/reboot.h): the kernel of the board resets where another powers
/// off. stafeto#1737 makes the board switch off, and this file goes then.
fn pi5_poweroff_note() -> RootFile {
    of(
        "/etc/poweroff-note",
        0o644,
        ROOT,
        Source::Bytes(
            "poweroff-note",
            b"poweroff restarts this board; remove its power to switch it off (stafeto#1737)\n",
        ),
    )
}

/// `/etc/netd.conf` of the VZ images with one device: the segmentation offload on.
const NETD_CONF_TSO: &[u8] = b"tso 1\n";

/// The files of the images whose init table has a safe mode (`is_aws_image`): `/etc/boot-mode`,
/// which the EFI loader overwrites with the mode and the number of the start and `/etc/rc` reads,
/// and `/etc/profile`, which shows the line of `/etc/rc` about it to a login shell. An image
/// without them starts as ever: the loader finds no file and says so.
fn mode_files() -> [RootFile; 2] {
    const NO_MODE: [u8; boot_ladder::MODE_SIZE] = boot_ladder::mode_file(boot_ladder::Start {
        count: 0,
        mode: boot_ladder::Mode::Normal,
    });
    [
        of(
            "/etc/boot-mode",
            0o444,
            ROOT,
            Source::Bytes(boot_ladder::MODE_FILE, &NO_MODE),
        ),
        of(
            "/etc/profile",
            0o644,
            ROOT,
            Source::Bytes(
                "profile",
                b"if [ -f /run/boot-banner ]; then cat /run/boot-banner; fi\nif [ -f /run/no-volume ]; then cat /run/no-volume; fi\n",
            ),
        ),
    ]
}

/// The boot script `/etc/rc` that the launcher runs at each boot (tests/ash-launcher), and
/// the files of `/etc/rc.d` it runs: `ec2-key` writes the key of the instance's key pair
/// (with `ssh-key-lib`, shared with `boot-key` of the Raspberry Pi 5) and `dropbear` starts the SSH server that reads it (tools/rc).
pub fn rc_files() -> Vec<RootFile> {
    vec![
        of(
            "/etc/rc",
            0o755,
            ROOT,
            Source::Bytes("rc", include_bytes!("../../tools/rc/rc")),
        ),
        dir("/etc/rc.d"),
        of(
            "/etc/rc.d/ssh-key-lib",
            0o644,
            ROOT,
            Source::Bytes("ssh-key-lib", include_bytes!("../../tools/rc/ssh-key-lib")),
        ),
        of(
            "/etc/rc.d/ec2-key",
            0o755,
            ROOT,
            Source::Bytes("ec2-key", include_bytes!("../../tools/rc/ec2-key")),
        ),
        // Writes nothing without the argument that the launcher gives on the Raspberry Pi 5.
        of(
            "/etc/rc.d/boot-key",
            0o755,
            ROOT,
            Source::Bytes("boot-key", include_bytes!("../../tools/rc/boot-key")),
        ),
        // Starts nothing without /etc/ntp.conf, which no image ships.
        ntpd_script(),
        of(
            "/etc/rc.d/dropbear",
            0o755,
            ROOT,
            Source::Bytes("dropbear", include_bytes!("../../tools/rc/dropbear")),
        ),
        of(
            "/etc/rc.d/fast",
            0o755,
            ROOT,
            Source::Bytes("fast", include_bytes!("../../tools/rc/fast")),
        ),
    ]
}

/// `/etc/rc.d/ntpd`, the daemon of the time (tools/rc/ntpd).
fn ntpd_script() -> RootFile {
    of(
        "/etc/rc.d/ntpd",
        0o755,
        ROOT,
        Source::Bytes("ntpd", include_bytes!("../../tools/rc/ntpd")),
    )
}

/// The settings of nginx on EC2: the package's with two workers (the CPUs of a t4g.small) and the
/// server of TLS 1.3 and HTTP/2 that `/etc/rc.d/web` gives a certificate at boot.
pub fn try_nginx_conf() -> &'static str {
    static TEXT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| {
        let text = crate::nginx_probe::replaced(
            crate::nginx_probe::NGINX_CONF,
            "worker_processes 4;",
            "worker_processes 2;",
        );
        let text = try_http(&text);
        crate::nginx_probe::replaced(
            &text,
            "    server {\n",
            &format!(
                "    include {};\n    server {{\n",
                crate::nginx_probe::TLS_CONF_PATH
            ),
        )
    })
}

/// The settings of the try-out in the `http` block: no version in the `Server` header, and
/// connections that idle for 15 s at most (a visitor on the open internet).
fn try_http(text: &str) -> String {
    let text = crate::nginx_probe::replaced(
        text,
        "    access_log off;\n",
        "    access_log off;\n    server_tokens off;\n",
    );
    crate::nginx_probe::replaced(&text, "keepalive_timeout 65;", "keepalive_timeout 15;")
}

/// The lines of `env` that give the worker its round policy and its counters, from the
/// variables `cargo xtask aws image --fast-flush N --fast-round-us T --fast-stats` set; none by
/// default, so that the public image carries no knob.
fn fast_policy_env() -> Vec<String> {
    let mut lines = Vec::new();
    for var in ["STAFETO_FAST_FLUSH_EVERY", "STAFETO_FAST_ROUND_US"] {
        if let Some(value) = std::env::var(var)
            .ok()
            .filter(|v| v.parse::<u32>().is_ok_and(|n| n > 0))
        {
            lines.push(format!("env {var}={value};\n"));
        }
    }
    if std::env::var("STAFETO_TRY_FAST_STATS").as_deref() == Ok("1") {
        lines.push("env STAFETO_FAST_STATS=1;\n".to_owned());
    }
    lines
}

/// The settings of nginx-fast on EC2: the package's (one worker, which the stack of the process
/// gives a whole vCPU: a second worker on a machine of two CPUs costs more in the switch than it
/// brings) on port 8080.
pub fn try_fast_conf() -> &'static str {
    static TEXT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| {
        let mut conf = crate::nginx_probe::replaced(
            &try_http(crate::fast_nginx::NGINX_FAST_CONF),
            "listen 80;",
            "listen 8080;",
        );
        if crate::net_try::sendfile_enabled() {
            conf = crate::nginx_probe::replaced(&conf, "sendfile off;", "sendfile on;");
        }
        if crate::net_try::file_probe() {
            conf = crate::nginx_probe::replaced(
                &conf,
                "location / { }",
                "location / { }\n        location = /pin.bin { root /data/www; limit_rate 8k; }",
            );
            conf.push_str("\nenv STAFETO_FAST_STATS=1;\n");
        }
        for line in fast_policy_env() {
            conf.push_str(&line);
        }
        conf
    })
}

/// The boot script that writes the first page of the instance, with the version of the build in
/// the text.
pub fn landing_script() -> &'static [u8] {
    static TEXT: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| {
        include_str!("../../tools/rc/landing")
            .replace("@VERSION@", env!("CARGO_PKG_VERSION"))
            .into_bytes()
    })
}

/// What the image of the try-out on EC2 adds to the shell's: the boot scripts of the page and of
/// nginx, the settings of nginx and nginx-fast, the request of the certificate (the certificate
/// and its key are made on the instance, none is in the image), the directory of the page, and
/// the settings of the network service with the switch that nginx-fast is a consumer of.
pub fn try_files() -> Vec<RootFile> {
    let mut files = vec![
        dir("/www"),
        of(
            "/etc/rc.d/landing",
            0o755,
            ROOT,
            Source::Bytes("landing", landing_script()),
        ),
        of(
            "/etc/rc.d/web",
            0o755,
            ROOT,
            Source::Bytes("web", include_bytes!("../../tools/rc/web")),
        ),
        of(
            "/etc/nginx/nginx-try.conf",
            0o644,
            ROOT,
            Source::Bytes("nginx-try.conf", try_nginx_conf().as_bytes()),
        ),
        of(
            crate::nginx_probe::TLS_CONF_PATH,
            0o644,
            ROOT,
            Source::Bytes("nginx-tls.conf", crate::nginx_probe::TLS_CONF.as_bytes()),
        ),
        of(
            "/etc/nginx/nginx-fast-try.conf",
            0o644,
            ROOT,
            Source::Bytes("nginx-fast-try.conf", try_fast_conf().as_bytes()),
        ),
        of(
            "/etc/nginx/try-req.cnf",
            0o644,
            ROOT,
            Source::Bytes("try-req.cnf", include_bytes!("../../tools/aws/try-req.cnf")),
        ),
        of(
            "/etc/netd.conf",
            0o644,
            ROOT,
            Source::Bytes("netd-aws-switch.conf", crate::fast_nginx::aws_netd_conf()),
        ),
    ];
    if crate::cost_requested() {
        files.push(dir("/etc/nginx/bench"));
        for (path, bytes) in bench_files() {
            files.push(of(path, 0o644, ROOT, Source::Bytes(path, bytes)));
        }
    }
    files
}

pub(crate) fn bench_files() -> [(&'static str, &'static [u8]); 3] {
    [
        ("/etc/nginx/bench/1k.bin", crate::nginx_bench::www_1k()),
        ("/etc/nginx/bench/10k.bin", crate::nginx_probe::www_10k()),
        ("/etc/nginx/bench/256k.bin", crate::net_tls::big_file()),
    ]
}

/// The files of the shell images with the network service: the shell's, the
/// page `httpd -h /www` serves, and the probes of the sockets and of the
/// resolver. `/etc/resolv.conf` is the network service's to write.
fn net_files(image: &str) -> Vec<RootFile> {
    let mut files = dialog(image);
    files.push(dir("/www"));
    files.push(of(
        "/www/index.html",
        0o644,
        ROOT,
        Source::Bytes("www-index", www_index()),
    ));
    files.push(file("/bin/net-sock", 0o755, ROOT, "net-sock"));
    files.push(file("/bin/net-dns", 0o755, ROOT, "net-dns"));
    files.push(file("/bin/posix-net", 0o755, ROOT, "posix-net"));
    files.push(file("/bin/ntp-watch", 0o755, ROOT, "ntp-watch"));
    // The boot script of the daemon of the time, for the probe of NTP (net_ntp.rs); the
    // images that run `/etc/rc` have it with the others (`rc_files`).
    if image == "boot-net.img" {
        files.push(dir("/etc/rc.d"));
        files.push(ntpd_script());
    }
    files
}
/// The account of the SSH probe whose password field is `*`, in the two files of the accounts of
/// the image (no image that ships has one: stafeto-design#631).
pub const SSH_PROBE_STAR: &str = "star";

/// The accounts of the image of `net-ssh`: those of the shell and one more, `star`, whose field of
/// /etc/shadow is `*`: the probe shows that a password is refused for it as for the locked accounts
/// (/etc/passwd is read-only, so the image has to carry it).
fn add_star(image: &str, files: &mut [RootFile]) {
    for (path, name, line) in [
        (
            "/etc/passwd",
            "passwd-star",
            format!("{SSH_PROBE_STAR}:x:1001:100:{SSH_PROBE_STAR}:/tmp:/bin/ash\n"),
        ),
        (
            "/etc/shadow",
            "shadow-star",
            format!("{SSH_PROBE_STAR}:*:20000:0:99999:7:::\n"),
        ),
    ] {
        let file = files
            .iter_mut()
            .find(|f| f.path == path)
            .unwrap_or_else(|| panic!("{image}: no {path}"));
        let Some(Source::Bytes(_, bytes)) = file.source else {
            panic!("{image}: {path} is not bytes");
        };
        let mut text = bytes.to_vec();
        text.extend_from_slice(line.as_bytes());
        file.source = Some(Source::Bytes(name, Box::leak(text.into_boxed_slice())));
    }
}
/// The files of the images of `nginx-probe`: those of the shell with the
/// network (nginx among them), with the probe's variant of nginx's settings
/// as the package's, the variant with one listening socket, the
/// files of 10 KiB and 256 KiB the probe fetches, `netd.conf` with eight
/// buffers, and the server of TLS (`tls.conf`) with nginx's certificate and
/// key from the probe CA, the key readable by root alone.
fn nginx_files(image: &str) -> Vec<RootFile> {
    let mut files = net_files(image);
    let settings = files
        .iter_mut()
        .find(|f| f.path == "/etc/nginx/nginx.conf")
        .unwrap_or_else(|| panic!("{image}: no /etc/nginx/nginx.conf"));
    settings.source = Some(Source::Bytes(
        "nginx-probe.conf",
        crate::nginx_probe::probe_conf().as_bytes(),
    ));
    files.extend([
        of(
            "/etc/nginx/exclusive.conf",
            0o644,
            ROOT,
            Source::Bytes(
                "nginx-exclusive.conf",
                crate::nginx_probe::exclusive_conf().as_bytes(),
            ),
        ),
        of(
            "/www/10k.bin",
            0o644,
            ROOT,
            Source::Bytes("nginx-10k", crate::nginx_probe::www_10k()),
        ),
        of(
            "/www/256k.bin",
            0o644,
            ROOT,
            Source::Bytes("www-256k", crate::net_tls::big_file()),
        ),
        of(
            "/etc/netd.conf",
            0o644,
            ROOT,
            Source::Bytes("netd.conf", crate::nginx_probe::NETD_CONF),
        ),
        of(
            crate::nginx_probe::TLS_CONF_PATH,
            0o644,
            ROOT,
            Source::Bytes("nginx-tls.conf", crate::nginx_probe::TLS_CONF.as_bytes()),
        ),
        of(
            crate::nginx_probe::SERVER_CRT,
            0o644,
            ROOT,
            Source::Bytes("nginx.crt", crate::probe_ca::nginx_certificate()),
        ),
        of(
            crate::nginx_probe::SERVER_KEY,
            0o600,
            ROOT,
            Source::Bytes("nginx.key", crate::probe_ca::nginx_key()),
        ),
    ]);
    files
}

/// The files of the images of `nginx-probe cache`: those of the probe of nginx with the settings of
/// tools/nginx/cache.conf (a server on 80 from /data/www, one on 8081 from /tmp/www) and the page
/// the shell copies into both.
fn nginx_cache_files(image: &str) -> Vec<RootFile> {
    let mut files = nginx_files(image);
    let settings = files
        .iter_mut()
        .find(|f| f.path == "/etc/nginx/nginx.conf")
        .unwrap_or_else(|| panic!("{image}: no /etc/nginx/nginx.conf"));
    settings.source = Some(Source::Bytes(
        "nginx-cache.conf",
        crate::nginx_cache::CONF.as_bytes(),
    ));
    files.push(of(
        "/www/page.html",
        0o644,
        ROOT,
        Source::Bytes("cache-page", crate::nginx_cache::page()),
    ));
    files
}

/// The files of the images of nginx on the stack (`cargo xtask fast-probe
/// nginx`, `net-vz --fast --nginx`): those of the shell with the network, with
/// the probe's variant of the settings of `nginx-fast` as the
/// package's, the variant under nobody, the files of 10 KiB and 256 KiB the
/// probe fetches, the second device's fixed address in `netd.conf`, and the
/// server of TLS with the probe CA's certificate and key.
fn fast_nginx_files(image: &str) -> Vec<RootFile> {
    let mut files = net_files(image);
    let settings = files
        .iter_mut()
        .find(|f| f.path == "/etc/nginx/nginx-fast.conf")
        .unwrap_or_else(|| panic!("{image}: no /etc/nginx/nginx-fast.conf"));
    settings.source = Some(Source::Bytes(
        "nginx-fast-probe.conf",
        crate::fast_nginx::probe_conf().as_bytes(),
    ));
    files.extend([
        of(
            "/etc/nginx/nginx-fast-nobody.conf",
            0o644,
            ROOT,
            Source::Bytes(
                "nginx-fast-nobody.conf",
                crate::fast_nginx::nobody_conf().as_bytes(),
            ),
        ),
        of(
            crate::fast_nginx::SNDBUF_CONF,
            0o644,
            ROOT,
            Source::Bytes(
                "nginx-fast-sndbuf.conf",
                crate::fast_nginx::sndbuf_conf().as_bytes(),
            ),
        ),
        of(
            "/www/10k.bin",
            0o644,
            ROOT,
            Source::Bytes("nginx-10k", crate::nginx_probe::www_10k()),
        ),
        of(
            "/www/256k.bin",
            0o644,
            ROOT,
            Source::Bytes("www-256k", crate::net_tls::big_file()),
        ),
        of(
            "/www/1m.bin",
            0o644,
            ROOT,
            Source::Bytes("www-1m", crate::fast_nginx::one_mib()),
        ),
        of(
            "/www/tiny.txt",
            0o644,
            ROOT,
            Source::Bytes("www-tiny", crate::fast_nginx::TINY),
        ),
        of(
            "/etc/netd.conf",
            0o644,
            ROOT,
            Source::Bytes(
                "netd.conf",
                if image == crate::fast_nginx::VZ_IMAGE
                    || image == crate::fast_nginx::VZ_STEPS_IMAGE
                {
                    crate::fast_probe::NETD_CONF_VZ_STATIC
                } else {
                    crate::fstack_device::NETD_CONF
                },
            ),
        ),
        of(
            crate::nginx_probe::TLS_CONF_PATH,
            0o644,
            ROOT,
            Source::Bytes("nginx-tls.conf", crate::nginx_probe::TLS_CONF.as_bytes()),
        ),
        of(
            crate::nginx_probe::SERVER_CRT,
            0o644,
            ROOT,
            Source::Bytes("nginx.crt", crate::probe_ca::nginx_certificate()),
        ),
        of(
            crate::nginx_probe::SERVER_KEY,
            0o600,
            ROOT,
            Source::Bytes("nginx.key", crate::probe_ca::nginx_key()),
        ),
    ]);
    files
}

/// The files of the images of the switch: those of the images of nginx on
/// the stack with the settings under nobody, `netd.conf` with the switch (and
/// the address of the lease, no second device), and the probe of the ring.
fn switch_files(image: &str) -> Vec<RootFile> {
    let mut files = fast_nginx_files(image);
    for (path, name, bytes) in [
        (
            "/etc/nginx/nginx-fast.conf",
            "nginx-fast-switch.conf",
            crate::fast_nginx::switch_conf().as_bytes(),
        ),
        (
            "/etc/netd.conf",
            "netd-switch.conf",
            crate::fast_nginx::switch_netd_conf(),
        ),
    ] {
        let file = files
            .iter_mut()
            .find(|f| f.path == path)
            .unwrap_or_else(|| panic!("{image}: no {path}"));
        file.source = Some(Source::Bytes(name, bytes));
    }
    files.push(file("/bin/switch-probe", 0o755, ROOT, "switch-probe"));
    files.push(of(
        "/etc/nginx/nginx-fast-4.conf",
        0o644,
        ROOT,
        Source::Bytes("nginx-fast-4.conf", crate::fast_switch::conf4().as_bytes()),
    ));
    files.push(of(
        "/etc/nginx/nginx-fast-9.conf",
        0o644,
        ROOT,
        Source::Bytes("nginx-fast-9.conf", crate::fast_switch::conf9().as_bytes()),
    ));
    files.push(of(
        "/etc/nginx/nginx-fast-b.conf",
        0o644,
        ROOT,
        Source::Bytes("nginx-fast-b.conf", crate::fast_switch::conf_b().as_bytes()),
    ));
    files
}

/// The files of the images of nginx's measurement (`nginx-bench`): those of
/// the shell with the network (nginx with the package's settings among
/// them), the variant of the settings with one listening socket, the files
/// of 1 KiB, 10 KiB and 256 KiB of the load and, in the images without the
/// shared buffers, `netd.conf` with `buffers 0`.
fn nginx_bench_files(image: &str) -> Vec<RootFile> {
    let mut files = net_files(image);
    files.extend([
        of(
            "/etc/nginx/exclusive.conf",
            0o644,
            ROOT,
            Source::Bytes(
                "nginx-bench-exclusive.conf",
                crate::nginx_bench::exclusive_conf().as_bytes(),
            ),
        ),
        of(
            "/www/1k.bin",
            0o644,
            ROOT,
            Source::Bytes("nginx-1k", crate::nginx_bench::www_1k()),
        ),
        of(
            "/www/10k.bin",
            0o644,
            ROOT,
            Source::Bytes("nginx-10k", crate::nginx_probe::www_10k()),
        ),
        of(
            "/www/256k.bin",
            0o644,
            ROOT,
            Source::Bytes("www-256k", crate::net_tls::big_file()),
        ),
    ]);
    if image.ends_with("-nobuf.img") {
        files.push(of(
            "/etc/netd.conf",
            0o644,
            ROOT,
            Source::Bytes("netd.conf", crate::nginx_bench::NO_BUFFERS_CONF),
        ));
    }
    files
}

/// The files of the image of the measurement of stage P7 (`boot-net-bench.img`):
/// those of the images of nginx's measurement and the two sets of the load,
/// W1 under `/www/s/` and W2 under `/www/l/` (`linux_guest::www_files`), the
/// same files as the Linux guest carries.
fn net_bench_files(image: &str) -> Vec<RootFile> {
    let mut files = nginx_bench_files(image);
    files.push(dir("/www/s"));
    files.push(dir("/www/l"));
    // W4 and W5: the settings with the server of TLS (both variants, the
    // row picks its own), the server of TLS, the probe CA's key and
    // certificate, the key readable by root alone.
    files.extend([
        of(
            crate::linux_guest::TLS_CONF,
            0o644,
            ROOT,
            Source::Bytes(
                "nginx-tls.conf",
                crate::linux_guest::nginx_tls_conf().as_bytes(),
            ),
        ),
        of(
            crate::linux_guest::FAST_TLS_CONF,
            0o644,
            ROOT,
            Source::Bytes(
                "nginx-fast-tls.conf",
                crate::linux_guest::nginx_fast_tls_conf().as_bytes(),
            ),
        ),
        of(
            crate::nginx_probe::TLS_CONF_PATH,
            0o644,
            ROOT,
            Source::Bytes(
                "nginx-tls.conf-server",
                crate::nginx_probe::TLS_CONF.as_bytes(),
            ),
        ),
        of(
            crate::nginx_probe::SERVER_CRT,
            0o644,
            ROOT,
            Source::Bytes("nginx.crt", crate::probe_ca::nginx_certificate()),
        ),
        of(
            crate::nginx_probe::SERVER_KEY,
            0o600,
            ROOT,
            Source::Bytes("nginx.key", crate::probe_ca::nginx_key()),
        ),
    ]);
    for (path, bytes) in crate::linux_guest::www_files() {
        if path.starts_with("/www/s/") || path.starts_with("/www/l/") {
            let name: &'static str = Box::leak(path[1..].replace('/', "-").into_boxed_str());
            files.push(of(path, 0o644, ROOT, Source::Bytes(name, bytes)));
        }
    }
    files
}

/// The bytes of `/www/index.html` of the image with the network service: 64
/// KiB of lines from a fixed generator, so that the host knows the page
/// without reading the image (`cargo xtask net-curl`).
pub fn www_index() -> &'static [u8] {
    static PAGE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    PAGE.get_or_init(|| {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut page = Vec::with_capacity(WWW_INDEX_LEN);
        let mut line = 0;
        while page.len() < WWW_INDEX_LEN {
            let text = format!("{line:06} {:016x}{:016x}{:016x}\n", next(), next(), next());
            page.extend_from_slice(text.as_bytes());
            line += 1;
        }
        page.truncate(WWW_INDEX_LEN - 1);
        page.push(b'\n');
        page
    })
}

/// The length of the page.
pub const WWW_INDEX_LEN: usize = 64 * 1024;

/// The names of the images that carry a table, which `files_of` lists.
#[cfg(test)]
pub const IMAGES: &[&str] = &[
    "boot-ramfs.img",
    "boot-net.img",
    "boot-ssh-probe.img",
    "boot-net-curl-steps.img",
    "boot-net-tls.img",
    "boot-net-tls-steps.img",
    "boot-posix-net-steps.img",
    "boot-nginx-probe.img",
    "boot-nginx-probe-steps.img",
    "boot-nginx-cache.img",
    "boot-nginx-cache-off.img",
    "boot-nginx-cache-files-24.img",
    "boot-nginx-bench.img",
    "boot-nginx-bench-nobuf.img",
    "boot-nginx-bench-vz.img",
    "boot-nginx-bench-vz-nobuf.img",
    "boot-fast-nginx.img",
    "boot-fast-nginx-crash.img",
    "boot-fast-nginx-steps.img",
    "boot-fast-nginx-vz.img",
    "boot-fast-nginx-vz-steps.img",
    "boot-fast-scale.img",
    "boot-fast-switch.img",
    "boot-fast-switch-steps.img",
    "boot-fast-switch-unbound.img",
    "boot-fast-switch-vz.img",
    "boot-net-vz.img",
    "boot-net-vz2.img",
    "boot-net-vz2-static.img",
    "boot-net-vz-steps.img",
    "boot-net-vz2-steps.img",
    "boot-fast-vz.img",
    "boot-fast-vz-static.img",
    "boot-fast-vz-steps.img",
    "boot-net-probe.img",
    "boot-net-probe-static.img",
    "boot-net-rc.img",
    "boot-cwrelay.img",
    "boot-cwrelay-early.img",
    "boot-cwrelay-plain.img",
    "boot-cwrelay-traced.img",
    "boot-cwrelay-ring.img",
    "boot-cwrelay-poll.img",
    "boot-cwrelay-restart.img",
    "boot-cwrelay-silent.img",
    "boot-cwrelay-data.img",
    "boot-cwrelay-delta.img",
    "boot-cwrelay-sum.img",
    "boot-cwrelay-floor.img",
    "boot-cwrelay-limit.img",
    "boot-cwrelay-hog.img",
    "boot-cwrelay-fifo.img",
    "boot-net-probe-its.img",
    "boot-net-probe-its-static.img",
    "boot-net-its.img",
    "boot-net-steps.img",
    "boot-net-probe-two.img",
    "boot-net-steps-two.img",
    "boot-ash-dialog.img",
    "boot-vi-dialog.img",
    "boot-pi5.img",
    "boot-doom.img",
    "boot-doom-steps.img",
    "boot-lvgl.img",
    "boot-lvgl-steps.img",
    "boot-base.img",
    "boot-full.img",
    "boot-pkg-probe.img",
    "boot-pkg-probe-memory.img",
    "boot-aws.img",
    "boot-aws-qemu.img",
    "boot-sporadic.img",
    "boot-sched-recipe.img",
    "boot-sched-recipe-break.img",
    "boot-sched-signal.img",
    "boot-sched-signal-next.img",
    "boot-sched-signal-look.img",
    "boot-sched-signal-every.img",
    "boot-sched-signal-cancel.img",
    "boot-sched-signal-set.img",
    "boot-sched-signal-main.img",
    "boot-sched-signal-first.img",
    "boot-sched-signal-default.img",
    "boot-sched-signal-cpu.img",
    "boot-sched-signal-return.img",
    "boot-sched-signal-unlimited.img",
    "boot-sched-signal-zombie.img",
    "boot-sched-signal-heir.img",
    "boot-sched-signal-exit-hook.img",
    "boot-sched-signal-hook-swap.img",
    "boot-sched-signal-jump.img",
    "boot-sched-signal-last-owner.img",
    "boot-sched-signal-kept.img",
    "boot-sched-signal-stale.img",
    "boot-sched-signal-end-leaves.img",
    "boot-sched-signal-unpaid.img",
    "boot-sched-signal-own.img",
    "boot-sched-signal-jump-keeps.img",
    "boot-sched-signal-end-skips.img",
    "boot-posix-procs.img",
    "boot-posix-procs-cwd.img",
    "boot-posix-procs-kept.img",
    "boot-posix-procs-places.img",
    "boot-posix-procs-places-bind.img",
    "boot-posix-procs-users.img",
    "boot-posix-procs-user-records.img",
    "boot-posix-procs-user-loaders.img",
    "boot-posix-procs-user-loaders-each.img",
    "boot-posix-procs-user-wait.img",
    "boot-posix-procs-user-pool.img",
    "boot-posix-procs-free.img",
    "boot-posix-procs-free-break.img",
    "boot-posix-procs-free-user.img",
    "boot-posix-procs-levels.img",
    "boot-posix-procs-levels-break.img",
    "boot-posix-procs-levels-router.img",
    "boot-posix-procs-fork-stop.img",
    "boot-posix-procs-deferred-stop.img",
    "boot-posix-procs-fork-lock.img",
    "boot-posix-procs-clock.img",
    "boot-posix-procs-ceiling.img",
    "boot-posix-procs-locks.img",
    "boot-posix-lifetimes.img",
    "boot-posix-lock-rules.img",
    "boot-posix-lock-core.img",
    "boot-posix-lock-pages.img",
    "boot-posix-lock-fifo.img",
    "boot-posix-spawn-churn.img",
    "boot-posix-spawn-churn-steps.img",
    "boot-posix-sync.img",
    "boot-posix-math.img",
    "boot-posix-park.img",
    "boot-posix-glob.img",
    "boot-posix-fifo.img",
    "boot-posix-fifo-steps.img",
    "boot-posix-fifo-break.img",
    "boot-posix-resources.img",
    "boot-posix-map.img",
    "boot-posix-map-big.img",
    "boot-posix-so.img",
    "boot-posix-lock-ring.img",
    "boot-posix-shares.img",
    "boot-posix-native-scopes.img",
    "boot-posix-native-scopes-vz.img",
    "boot-posix-jobs.img",
    "boot-posix-steps.img",
    "boot-posix-tty.img",
    "boot-posix-tty-steps.img",
    "boot-posix-tty-control-steps.img",
    "boot-posix-tty-vz.img",
    "boot-posix-tty-clones-clock.img",
    "boot-posix-tty-clones-identity.img",
    "boot-posix-tty-clones-pipe.img",
    "boot-posix-tty-clones-terminal.img",
    "boot-posix-tty-jump-keeps.img",
    "boot-posix-tty-jump-cancels.img",
    "rtbench-posix.img",
    "rtbench-posix-vz.img",
    "rtbench-posix-short.img",
];

/// The official roots, as the file `/etc/pkg/keys/stafeto.pub` of a release holds them: the
/// bytes `pkgfmt::OFFICIAL_ROOTS` bakes into `pkg` and `pkgd`.
fn official_roots() -> Vec<u8> {
    pkgfmt::OFFICIAL_ROOTS.concat().into_bytes()
}

/// The package tool and the files of what it trusts (pk4-design R15): `/bin/pkg`, the
/// directories of `/etc/pkg`, the line of the official repository and the roots.
fn pkg_files(address: &str, roots: &[u8]) -> Vec<RootFile> {
    let leak = |text: String| -> &'static [u8] { Box::leak(text.into_bytes().into_boxed_slice()) };
    let official: &'static [u8] = leak(format!("stafeto {address}\n"));
    let roots: &'static [u8] = Box::leak(roots.to_vec().into_boxed_slice());
    vec![
        file("/bin/pkg", 0o755, ROOT, "pkg"),
        // The command of the layers: a program of every image that has the package tool.
        file("/bin/layer", 0o755, ROOT, "layer"),
        dir("/etc/pkg"),
        dir("/etc/pkg/keys"),
        of(
            "/etc/pkg/official",
            0o444,
            ROOT,
            Source::Bytes("pkg-official", official),
        ),
        of(
            "/etc/pkg/keys/stafeto.pub",
            0o444,
            ROOT,
            Source::Bytes("pkg-roots", roots),
        ),
    ]
}

/// The lower set of the probes of the POSIX layer on the layered root (the image `boot-layer-posix.img`
/// and the image of its shell `boot-layer-ash.img`): the files the layer of the volume
/// (`data_image::LAYER_POSIX_VOLUME_ENTRIES`) shadows, deletes or hides, the programs the C probe
/// starts when `programs` (one a set-ID program of another owner, one the layer deletes), a
/// directory the layer does not touch and one whose lower entries the layer hides in a row.
fn layer_posix_lower(programs: bool) -> Vec<RootFile> {
    // In the strictly ascending order of the paths.
    let mut files = vec![dir("/bin")];
    if programs {
        files.extend([
            file("/bin/layer-names", 0o755, ROOT, "layer-names"),
            file("/bin/layer-posix", 0o755, ROOT, "layer-posix"),
            of(
                "/bin/layer-posix-gone",
                0o755,
                ROOT,
                Source::Bytes("layer-posix-gone", b"the layer deletes this program\n"),
            ),
            // Owned by another user, set-ID: a spawn of it runs with a real ID that differs
            // from the effective one, and the loader verifies its layer session with the
            // root of the service.
            of(
                "/bin/layer-posix-suid",
                0o4755,
                (1000, 100),
                Source::Variant {
                    program: "layer-posix",
                    tag: "setid",
                    extra: 4096,
                },
            ),
        ]);
    }
    files.push(dir("/dev"));
    files.extend(devices());
    files.extend([
        of(
            "/etc/layer-hidden",
            0o644,
            ROOT,
            Source::Bytes("layerp-etc-hidden", b"hidden by the layer\n"),
        ),
        of(
            "/etc/layer-lower",
            0o644,
            ROOT,
            Source::Bytes("layerp-etc-lower", b"lower of etc\n"),
        ),
        dir("/lowdir"),
        of(
            "/lowdir/l1",
            0o644,
            ROOT,
            Source::Bytes("layerp-lowdir-l1", b"l1\n"),
        ),
        of(
            "/lowdir/l2",
            0o644,
            ROOT,
            Source::Bytes("layerp-lowdir-l2", b"l2\n"),
        ),
        dir("/lower"),
        of(
            "/lower/hidden",
            0o644,
            ROOT,
            Source::Bytes("layerp-lower-hidden", b"lower hidden\n"),
        ),
        of(
            "/lower/keep",
            0o644,
            ROOT,
            Source::Bytes("layerp-lower-keep", b"lower keep\n"),
        ),
        of(
            "/lower/shadowed",
            0o644,
            ROOT,
            Source::Bytes("layerp-lower-shadowed", b"lower shadowed\n"),
        ),
        // A lower directory closed to other users (0700).
        RootFile {
            path: "/lowpriv",
            mode: 0o700,
            uid: 0,
            gid: 0,
            source: None,
        },
        of(
            "/lowpriv/f",
            0o644,
            ROOT,
            Source::Bytes("layerp-lowpriv-f", b"lower closed\n"),
        ),
        // Twenty lower files, of which the layer hides the first sixteen: the first
        // listings of the merged directory have no entry and say there is more.
        dir("/many"),
    ]);
    for i in 0..20 {
        let path: &'static str = Box::leak(format!("/many/f{i:02}").into_boxed_str());
        let name: &'static str = Box::leak(format!("layerp-many-{i:02}").into_boxed_str());
        let bytes: &'static [u8] =
            Box::leak(format!("many {i:02}\n").into_bytes().into_boxed_slice());
        files.push(of(path, 0o644, ROOT, Source::Bytes(name, bytes)));
    }
    files.extend([
        // A lower directory no layer touches: the file service lists it.
        dir("/plain"),
        of(
            "/plain/a",
            0o644,
            ROOT,
            Source::Bytes("layerp-plain-a", b"a\n"),
        ),
        of(
            "/plain/b",
            0o644,
            ROOT,
            Source::Bytes("layerp-plain-b", b"b\n"),
        ),
        of(
            "/plain/c",
            0o644,
            ROOT,
            Source::Bytes("layerp-plain-c", b"c\n"),
        ),
        dir("/private"),
        of(
            "/private/lower",
            0o644,
            ROOT,
            Source::Bytes("layerp-private-lower", b"lower private\n"),
        ),
    ]);
    if programs {
        // Two symbolic links of the lower set, to a directory and to a file of it, which a path
        // meets through the merged view (the RAM file service of a layered image answers the
        // expansion of a link with a redirect that routes by the path).
        let link = |path: &'static str, target: &'static str| {
            of(
                path,
                bootimg::rootfs::SYMLINK_MODE,
                ROOT,
                Source::Link(target),
            )
        };
        let at = files
            .iter()
            .position(|f| f.path == "/lower/shadowed")
            .expect("the lower set has /lower/shadowed");
        files.insert(at, link("/lower/ln", "keep"));
        let at = files
            .iter()
            .position(|f| f.path == "/lowpriv")
            .expect("the lower set has /lowpriv");
        files.insert(at, link("/lowlink", "lower"));
        // The table of mounts, as the shell images have it.
        let at = files
            .iter()
            .position(|f| f.path == "/lowdir")
            .expect("the lower set has /lowdir");
        files.insert(at, link("/etc/mtab", "/proc/mounts"));
        // A link to a program, which the loader reaches through the walk of the exec (the
        // probe `bare` starts it: the layered argument alone must not bounce that walk).
        if let Some(at) = files.iter().position(|f| f.path == "/bin/layer-posix-suid") {
            files.insert(at, link("/bin/layer-posix-ln", "layer-posix"));
        }
        // The links of the shell images into /run (a pass-through name): a lock file below them
        // reaches the RAM file service, which has the locks.
        files.extend([
            dir("/var"),
            link("/var/lock", "/run"),
            link("/var/run", "/run"),
        ]);
    }
    files
}

/// The bytes of `/etc/cache-fork`: `image_byte` of tests/posix-data/cachefork.c.
static CACHE_FORK_FILE: [u8; 150 * 1024] = {
    let mut bytes = [0; 150 * 1024];
    let mut at = 0;
    while at < bytes.len() {
        bytes[at] = (at % 251) as u8;
        at += 1;
    }
    bytes
};

/// The list of the image `name`: none for an image with no table.
pub fn files_of(name: &str) -> Vec<RootFile> {
    let image = name;
    let name = twin(name);
    let mut files = match name {
        "boot-ramfs.img" => ramfs(),
        // The probe of core files (tests/core-probe): itself as the file its
        // loader-started copy runs, which can fork; a copy of it that its
        // caller may run and not read, a set-ID one of another user and a
        // program on libc.so.
        "boot-core.img" | "boot-core-break.img" => {
            let copy = |tag, extra| Source::Variant {
                program: "posix-procs",
                tag,
                extra,
            };
            let mut files = vec![
                dir("/bin"),
                file("/bin/core-child", 0o755, ROOT, "posix-procs"),
                of("/bin/core-hidden", 0o711, ROOT, copy("hidden", 4096)),
                file("/bin/core-so", 0o755, ROOT, "core-so"),
                of("/bin/core-suid", 0o4755, (1000, 100), copy("setid", 8192)),
                dir("/dev"),
            ];
            files.extend(devices());
            files.extend(library());
            files
        }
        "boot-core-data.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/core-child", 0o755, ROOT, "posix-data"),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        "boot-service-budget.img"
        | "boot-service-budget-1.img"
        | "boot-service-budget-ramfs-unbound.img"
        | "boot-service-budget-pipe-unbound.img"
        | "boot-service-budget-tty-unbound.img"
        | "boot-service-budget-beat-spin.img"
        | "boot-service-budget-uncounted.img"
        | "boot-service-budget-core.img"
        | "boot-service-budget-core-unbound.img" => service_budget(),
        "boot-ramfs-cleanup.img"
        | "boot-loader-abort.img"
        | "boot-loader-abort-steps.img"
        | "boot-loader-info.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/posix-files", 0o755, ROOT, "posix-files"),
                dir("/dev"),
            ];
            files.extend(devices());
            // The probe of these images runs the Change stages of
            // posix-files too (feature loader-abort takes `files`), whose
            // cancelled renames work on the directories of the boot table.
            if name != "boot-ramfs-cleanup.img" {
                files.extend(change_dirs());
            }
            files
        }
        "boot-posix-files.img" | "boot-posix-files-steps.img" | "boot-posix-data-steps.img" => {
            let mut files = vec![dir("/dev")];
            files.extend(devices());
            files.extend(change_dirs());
            files
        }
        "boot-image-gates.img"
        | "boot-image-gates-steps.img"
        | "boot-image-gates-normal-steps.img" => vec![
            dir("/bin"),
            file("/bin/posix-files", 0o755, ROOT, "posix-files"),
            of(
                "/bin/setid-image",
                0o6755,
                (37, 43),
                Source::Variant {
                    program: "posix-files",
                    tag: "setid",
                    extra: 0,
                },
            ),
        ],
        // The layer probe: the directories of its layers (xtask layer_probe adds the layers
        // as files of /test/layers; /etc/passwd comes with the accounts, for a layer to clash with)
        // and the devices the POSIX layer opens.
        "boot-layer-probe.img" | "boot-layer-probe-steps.img" => {
            let mut files = vec![dir("/dev"), dir("/test"), dir("/test/layers")];
            files.extend(devices());
            files
        }
        "boot-busybox-tests.img" => {
            let mut files = dialog(name);
            files.push(of(
                "/bb-tests",
                0o444,
                ROOT,
                Source::Bytes("bb-tests", crate::busybox_tests::script()),
            ));
            files
        }
        // The release's image of the Raspberry Pi 5: the shell with the network packages and
        // the boot script, which gets the key of the command line (`boot-key`). No metadata
        // service to ask (`ec2-key`), no static address and no limit of an unattended run.
        "boot-pi5-shell-net.img" => {
            let mut files = dialog(name);
            for d in ["/usr", "/usr/share"] {
                if !files.iter().any(|f| f.path == d) {
                    files.push(dir(d));
                }
            }
            files.extend(
                rc_files()
                    .into_iter()
                    .filter(|f| f.path != "/etc/rc.d/ec2-key"),
            );
            files.push(pi5_poweroff_note());
            files
        }
        // The shell of the Raspberry Pi 5: the limit of the unattended run (xtask `pi5 --limit`).
        "boot-pi5.img" => {
            let mut files = dialog(name);
            files.push(of(
                "/etc/wdog-limit",
                0o644,
                ROOT,
                Source::Bytes("wdog-limit", crate::pi5::limit_file()),
            ));
            files.push(pi5_poweroff_note());
            files
        }
        "boot-ash-dialog.img"
        | "boot-vi-dialog.img"
        | "boot-doom.img"
        | "boot-doom-steps.img"
        | "boot-lvgl.img"
        | "boot-lvgl-steps.img" => dialog(name),
        // The probe of the boot script: the shell with the network, the script, and the
        // static address of `net-ec2-key` (the service of the metadata is not on the link).
        "boot-net-rc.img" => {
            let mut files = net_files(name);
            files.extend(rc_files());
            // The SSH server is the probe of `net-ssh`'s; here it stays off, as its lines would
            // come between those the probe reads.
            for f in files.iter_mut().filter(|f| f.path == "/etc/rc.d/dropbear") {
                f.source = Some(Source::Bytes("dropbear-off", b"# off in this image\n"));
            }
            files.push(of(
                "/etc/netd.conf",
                0o644,
                ROOT,
                Source::Bytes("netd.conf", crate::net_ec2_key::NETD_CONF),
            ));
            files
        }
        // The probe of the CloudWatch reporter: the shell with the network and the boot script
        // as `net-ec2-key` has them, the root certificates with the probe CA (the fake endpoints
        // have a certificate it signed), and the routes the program built for the test takes.
        "boot-cwrelay.img"
        | "boot-cwrelay-early.img"
        | "boot-cwrelay-plain.img"
        | "boot-cwrelay-traced.img"
        | "boot-cwrelay-ring.img"
        | "boot-cwrelay-poll.img"
        | "boot-cwrelay-restart.img"
        | "boot-cwrelay-silent.img"
        | "boot-cwrelay-data.img"
        | "boot-cwrelay-delta.img"
        | "boot-cwrelay-sum.img"
        | "boot-cwrelay-floor.img"
        | "boot-cwrelay-limit.img"
        | "boot-cwrelay-hog.img"
        | "boot-cwrelay-fifo.img" => {
            let mut files = net_files(name);
            files.extend(rc_files());
            for f in files.iter_mut().filter(|f| f.path == "/etc/rc.d/dropbear") {
                f.source = Some(Source::Bytes("dropbear-off", b"# off in this image\n"));
            }
            for f in files
                .iter_mut()
                .filter(|f| f.path == crate::net_tls::CA_BUNDLE)
            {
                f.source = Some(Source::Bytes(
                    "bundle-with-ca.crt",
                    crate::probe_ca::bundle_with_ca(),
                ));
            }
            files.push(of(
                "/etc/netd.conf",
                0o644,
                ROOT,
                Source::Bytes("netd.conf", crate::net_ec2_key::NETD_CONF),
            ));
            files.push(of(
                "/etc/cwrelay-test",
                0o644,
                ROOT,
                Source::Bytes("cwrelay-test", crate::cwrelay_guest::ROUTES),
            ));
            files
        }
        // The base image has no package that makes /usr and /usr/share,
        // which the time zones stand in.
        // The probe of the package tool (crate::pkg_probe) is the base image with the probe CA
        // in the certificate file and the mirror of the probe as the official repository,
        // trusting the development root.
        // The full image without a package (`image full --without`) is the full image.
        name if matches!(
            name,
            "boot-base.img"
                | "boot-full.img"
                | "boot-pkg-probe.img"
                | "boot-pkg-probe-memory.img"
                | "boot-aws.img"
                | "boot-aws-qemu.img"
        ) || crate::packages::without_name(name).is_some() =>
        {
            let mut files = dialog(name);
            if is_aws_image(name) && crate::aws_otel::requested() {
                files.push(of(
                    "/etc/otel.conf",
                    0o644,
                    ROOT,
                    Source::Bytes("otel.conf", crate::aws_otel::config()),
                ));
            }
            for d in ["/usr", "/usr/share"] {
                if !files.iter().any(|f| f.path == d) {
                    files.push(dir(d));
                }
            }
            if matches!(
                name,
                "boot-pkg-probe.img" | "boot-pkg-probe-memory.img" | "boot-aws-qemu.img"
            ) {
                for f in files
                    .iter_mut()
                    .filter(|f| f.path == crate::net_tls::CA_BUNDLE)
                {
                    f.source = Some(Source::Bytes(
                        "bundle-with-ca.crt",
                        crate::probe_ca::bundle_with_ca(),
                    ));
                }
                files.extend(pkg_files(
                    &crate::pkg_probe::official_address(),
                    &crate::pkg_probe::roots_file(),
                ));
            } else {
                files.extend(pkg_files(
                    &crate::pkg::official_address(),
                    &official_roots(),
                ));
            }
            // The shell on EC2 runs the boot script, which fetches the key of the instance, makes
            // the page and starts the servers; the image of the try-out is the one on EC2 with
            // the Virtio network device (`cargo xtask net-try`), which has no metadata service to
            // fetch the key from: its script writes the key of the run.
            if name == "boot-aws.img" || name == "boot-aws-qemu.img" {
                files.extend(rc_files());
                files.extend(mode_files());
                files.extend(try_files());
                if crate::layer_time() {
                    files.extend(layer_time_files());
                    // The image of the large volume runs the part C6 of the script (the data file
                    // service ends, clean and not clean, and the next change is timed).
                    if crate::layer_big() {
                        files.push(of(
                            "/etc/layer-time-big",
                            0o644,
                            ROOT,
                            Source::Bytes("layer-time-fill-marker", b"1\n"),
                        ));
                    }
                    // The try-out on QEMU's emulation runs the freezes with no loops by default
                    // (`cargo xtask layer-time loops N` sets the number); the image of EC2 has no
                    // such file and runs two.
                    if let Ok(loops) = std::env::var("STAFETO_LAYER_TIME_LOOPS") {
                        let text: &'static [u8] =
                            Box::leak(format!("{loops}\n").into_bytes().into_boxed_slice());
                        files.push(of(
                            "/etc/layer-time-loops",
                            0o644,
                            ROOT,
                            Source::Bytes("layer-time-loops", text),
                        ));
                    }
                }
                if name == "boot-aws-qemu.img" {
                    // The probe of the command `layer` has no login: its image must not fix the key of a run
                    // of `net-try` that builds its own image in the same process.
                    let script = if crate::layer_cli::is_image(image)
                        || crate::switch_response::is_image(image)
                    {
                        crate::net_try::placeholder_key_script()
                    } else {
                        crate::net_try::key_script()
                    };
                    for f in files.iter_mut().filter(|f| f.path == "/etc/rc.d/ec2-key") {
                        f.source = Some(Source::Bytes("ec2-key-probe", script));
                    }
                    // The measurement of the switch's response starts none of the servers of the
                    // try-out: its load is the programs the probe starts by hand.
                    if crate::switch_response::is_image(image) {
                        for f in files.iter_mut().filter(|f| {
                            matches!(
                                f.path,
                                "/etc/rc.d/dropbear"
                                    | "/etc/rc.d/landing"
                                    | "/etc/rc.d/web"
                                    | "/etc/rc.d/fast"
                            )
                        }) {
                            f.source = Some(Source::Bytes("rc-off", b"# off in this image\n"));
                        }
                    }
                }
            }
            files
        }
        "boot-kit.img" => {
            let mut files = net_files(name);
            for tag in [
                "kit-dynamic",
                "kit-static",
                "kit-echo",
                "kit-std",
                "kit-fmt",
                "kit-tls",
                "kit-tls-dynamic",
                "kit-align",
                "kit-math",
                "kit-c11",
            ] {
                let data = std::fs::read(crate::target_dir().join("kit-probe").join(tag)).unwrap();
                files.push(of(
                    format!("/bin/{tag}").leak(),
                    0o755,
                    ROOT,
                    Source::Bytes(tag, data.leak()),
                ));
            }
            files
        }
        "boot-event-suites.img" | "boot-rust-overflow.img" => {
            let mut files = net_files(name);
            let programs: &[(&str, &str)] = if name == "boot-rust-overflow.img" {
                &[("/bin/rust-overflow", "rust-overflow")]
            } else {
                &[
                    ("/bin/uv-tests", "uv-tests"),
                    ("/bin/mio-tests", "mio-tests"),
                ]
            };
            for &(path, tag) in programs {
                let data =
                    std::fs::read(crate::target_dir().join("event-suites").join(tag)).unwrap();
                files.push(of(path, 0o755, ROOT, Source::Bytes(tag, data.leak())));
            }
            files
        }
        "boot-libc-test.img" | "boot-root-tests.img" => {
            let mut files = if name == "boot-root-tests.img" {
                dialog(name)
            } else {
                net_files(name)
            };
            files.push(dir("/lc"));
            files.push(dir("/lc/src"));
            files.push(dir("/lc/src/functional"));
            for &(path, tag, bytes) in crate::libc_test::files() {
                files.push(of(path, 0o755, ROOT, Source::Bytes(tag, bytes)));
            }
            files
        }
        "boot-net.img"
        | "boot-net-its.img"
        | "boot-net-curl-steps.img"
        | "boot-posix-net-steps.img" => net_files(name),
        // The probe of the SSH server: the shell with the network and the boot script, whose
        // `ec2-key` places the key of the probe (it has no metadata service to ask).
        "boot-ssh-probe.img" => {
            let mut files = net_files(name);
            files.extend(rc_files());
            let script = crate::net_ssh::key_script();
            for f in files.iter_mut().filter(|f| f.path == "/etc/rc.d/ec2-key") {
                f.source = Some(Source::Bytes("ec2-key-probe", script));
            }
            files
        }
        // The shell's image with the probe of F-Stack.
        "boot-fstack-probe.img" => {
            let mut files = dialog(name);
            files.push(file("/bin/fstack-probe", 0o755, ROOT, "fstack-probe"));
            files
        }
        // The probe of TLS: the root certificates with the probe's own CA,
        // and a large file for full TLS records.
        "boot-net-tls.img" | "boot-net-tls-steps.img" => {
            let mut files = net_files(name);
            if name == crate::net_tls::IMAGE {
                files.push(file(crate::net_tls::CCM_CHECK, 0o755, ROOT, "ccm-check"));
            }
            for f in files
                .iter_mut()
                .filter(|f| f.path == crate::net_tls::CA_BUNDLE)
            {
                f.source = Some(Source::Bytes(
                    "bundle-with-ca.crt",
                    crate::probe_ca::bundle_with_ca(),
                ));
            }
            files.push(of(
                crate::net_tls::BIG,
                0o644,
                ROOT,
                Source::Bytes("www-256k", crate::net_tls::big_file()),
            ));
            files
        }
        "boot-nginx-probe.img" | "boot-nginx-probe-steps.img" => nginx_files(name),
        n if crate::nginx_cache::is_image(n) => nginx_cache_files(n),
        "boot-fast-nginx.img"
        | "boot-fast-nginx-crash.img"
        | "boot-fast-nginx-steps.img"
        | "boot-fast-nginx-vz.img"
        | "boot-fast-nginx-vz-steps.img" => {
            let mut files = fast_nginx_files(name);
            // The method that makes the service fault is `fast-echo`'s.
            if name == crate::fast_nginx::CRASH_IMAGE {
                files.push(file("/bin/fast-echo", 0o755, ROOT, "fast-echo"));
            }
            files
        }
        "boot-fast-scale.img" => crate::fast_scale::files(switch_files(name)),
        "boot-fast-switch.img"
        | "boot-fast-switch-steps.img"
        | "boot-fast-switch-unbound.img"
        | "boot-fast-switch-vz.img" => switch_files(name),
        "boot-nginx-bench.img"
        | "boot-nginx-bench-nobuf.img"
        | "boot-nginx-bench-vz.img"
        | "boot-nginx-bench-vz-nobuf.img" => nginx_bench_files(name),
        "boot-net-bench.img"
        | "boot-net-bench-profile.img"
        | "boot-net-bench-pinned.img"
        | "boot-net-bench-cpu0.img"
        | "boot-net-bench-trace.img" => net_bench_files(name),
        // The row F1: the files of S4's image and the static address of the
        // second device, the one the stack owns.
        "boot-net-bench-fast.img" | "boot-net-bench-trace-fast.img" => {
            let mut files = net_bench_files(name);
            files.push(of(
                "/etc/netd.conf",
                0o644,
                ROOT,
                Source::Bytes("netd.conf", crate::fast_probe::NETD_CONF_VZ_STATIC),
            ));
            // The second device is claimed by the superuser (CLAIM).
            if let Some(f) = files
                .iter_mut()
                .find(|f| f.path == "/etc/nginx/nginx-fast.conf")
            {
                f.source = Some(Source::Bytes(
                    "nginx-fast-root.conf",
                    crate::fast_nginx::root_conf().as_bytes(),
                ));
            }
            files
        }
        // The row F1s: the files of S4's image, with the package's settings (the worker
        // runs as nobody) and the switch's `netd.conf`; the stack shares the first
        // device's address.
        "boot-net-bench-switch.img"
        | "boot-net-bench-switch-profile.img"
        | "boot-net-bench-switch-pinned.img"
        | "boot-net-bench-trace-switch.img" => {
            let mut files = net_bench_files(name);
            for (path, label, bytes) in [
                (
                    "/etc/nginx/nginx-fast.conf",
                    "nginx-fast.conf",
                    crate::fast_nginx::NGINX_FAST_CONF.as_bytes(),
                ),
                (
                    "/etc/netd.conf",
                    "netd-switch.conf",
                    crate::fast_nginx::switch_netd_conf(),
                ),
            ] {
                match files.iter_mut().find(|f| f.path == path) {
                    Some(f) => f.source = Some(Source::Bytes(label, bytes)),
                    None => files.push(of(path, 0o644, ROOT, Source::Bytes(label, bytes))),
                }
            }
            files
        }
        // The images on Apple VZ: the network service writes `resolv.conf`
        // from the lease. The image with a static address for the second
        // device has the file `netd.conf` too.
        "boot-net-vz2.img" | "boot-net-vz2-steps.img" => net_files(name),
        // One device on VZ with the segmentation offload asked for (`tso 1`): the device merges
        // the segments it receives, and the switch cuts them again.
        "boot-net-vz.img" | "boot-net-vz-steps.img" => {
            let mut files = net_files(name);
            files.push(of(
                "/etc/netd.conf",
                0o644,
                ROOT,
                Source::Bytes("netd.conf", NETD_CONF_TSO),
            ));
            files
        }
        "boot-net-vz2-static.img" => {
            let mut files = net_files(name);
            files.push(of(
                "/etc/netd.conf",
                0o644,
                ROOT,
                Source::Bytes("netd.conf", NETD_CONF_STATIC1),
            ));
            files
        }
        // The shell with both network devices, `handover 1`, and the
        // program that claims the second.
        "boot-fast-probe.img" | "boot-fast-probe-steps.img" | "boot-fast-probe-crash.img" => {
            let mut files = net_files(name);
            files.push(of(
                "/etc/netd.conf",
                0o644,
                ROOT,
                Source::Bytes("netd.conf", crate::fast_probe::NETD_CONF),
            ));
            files.push(file("/bin/fast-echo", 0o755, ROOT, "fast-echo"));
            files
        }
        // The shell with both network devices, `handover 1` and the fixed
        // address of the second, and the probe of the stack on it.
        "boot-fstack-device.img" | "boot-fstack-device-steps.img" => {
            let mut files = net_files(name);
            files.push(of(
                "/etc/netd.conf",
                0o644,
                ROOT,
                Source::Bytes("netd.conf", crate::fstack_device::NETD_CONF),
            ));
            files.push(file("/bin/fstack-probe", 0o755, ROOT, "fstack-probe"));
            files
        }
        // The same, with the program that carries the stack as plain sockets.
        "boot-fast-layer.img" => {
            let mut files = net_files(name);
            files.push(of(
                "/etc/netd.conf",
                0o644,
                ROOT,
                Source::Bytes("netd.conf", crate::fstack_device::NETD_CONF),
            ));
            files.push(file("/bin/fast-layer", 0o755, ROOT, "fast-layer"));
            files
        }
        "boot-fstack-device-dhcp.img" => {
            let mut files = net_files(name);
            files.push(of(
                "/etc/netd.conf",
                0o644,
                ROOT,
                Source::Bytes("netd.conf", crate::fstack_device::NETD_CONF_DHCP),
            ));
            files.push(file("/bin/fstack-probe", 0o755, ROOT, "fstack-probe"));
            files
        }
        // The same on Apple VZ.
        "boot-fast-vz.img" | "boot-fast-vz-steps.img" | "boot-fast-vz-static.img" => {
            let mut files = net_files(name);
            files.push(of(
                "/etc/netd.conf",
                0o644,
                ROOT,
                Source::Bytes(
                    "netd.conf",
                    if name == "boot-fast-vz-static.img" {
                        crate::fast_probe::NETD_CONF_VZ_STATIC
                    } else {
                        crate::fast_probe::NETD_CONF
                    },
                ),
            ));
            files.push(file("/bin/fast-echo", 0o755, ROOT, "fast-echo"));
            files
        }
        "boot-wgd-probe.img"
        | "boot-wgd-restart.img"
        | "boot-wgd-writable.img"
        | "boot-wgd-open.img"
        | "boot-wgd-fresh-key.img"
        | "boot-wgd-late-join.img"
        | "boot-wgd-flood.img"
        | "boot-wgd-burst.img"
        | "boot-wgd-idle.img" => vec![of(
            "/etc/netd.conf",
            0o644,
            ROOT,
            Source::Bytes(
                "netd.conf",
                b"address 10.0.2.15/24\ngateway 10.0.2.2\nswitch 1\n",
            ),
        )],
        "boot-vpn-data.img"
        | "boot-vpn-data-crash.img"
        | "boot-vpn-data-break.img"
        | "boot-vpn-data-hang.img"
        | "boot-vpn-data-hangbreak.img" => vec![of(
            "/etc/netd.conf",
            0o644,
            ROOT,
            Source::Bytes("netd.conf", crate::vpn_boot_data::NETD_CONF),
        )],
        "boot-vpn-identity.img" | "boot-vpn-identity-break.img" => {
            vec![of(
                "/etc/netd.conf",
                0o644,
                ROOT,
                Source::Bytes("netd.conf", crate::vpn_boot_data::NETD_CONF_WIDE),
            )]
        }
        "boot-vpn-writes.img" => vec![of(
            "/etc/netd.conf",
            0o644,
            ROOT,
            Source::Bytes("netd.conf", crate::vpn_boot_data::NETD_CONF_TWIN),
        )],
        // The VPN image of EC2: the address comes from DHCP; the tunnel service is the one consumer
        // of the switch.
        "boot-aws-vpn.img" => vec![of(
            "/etc/netd.conf",
            0o644,
            ROOT,
            Source::Bytes("netd.conf", crate::vpn_boot_data::NETD_CONF_AWS),
        )],
        "boot-net-probe-static.img" | "boot-net-probe-its-static.img" => vec![of(
            "/etc/netd.conf",
            0o644,
            ROOT,
            Source::Bytes("netd.conf", NETD_CONF_STATIC),
        )],
        "boot-posix-native-scopes.img" | "boot-posix-native-scopes-vz.img" => {
            let mut files = procs();
            files.push(file(
                "/bin/native-scopes",
                0o755,
                ROOT,
                "posix-thread-probe",
            ));
            files
        }
        "boot-posix-so.img" => {
            let mut files = procs();
            files.extend(shared_files());
            files
        }
        "boot-posix-procs.img"
        | "boot-posix-procs-cwd.img"
        | "boot-posix-procs-kept.img"
        | "boot-posix-procs-places.img"
        | "boot-posix-procs-places-bind.img"
        | "boot-posix-procs-users.img"
        | "boot-posix-procs-user-records.img"
        | "boot-posix-procs-user-loaders.img"
        | "boot-posix-procs-user-loaders-each.img"
        | "boot-posix-procs-user-wait.img"
        | "boot-posix-procs-user-pool.img"
        | "boot-posix-procs-free.img"
        | "boot-posix-procs-free-break.img"
        | "boot-posix-procs-free-user.img"
        | "boot-posix-procs-levels.img"
        | "boot-posix-procs-levels-break.img"
        | "boot-posix-procs-levels-router.img"
        | "boot-posix-procs-fork-stop.img"
        | "boot-posix-procs-deferred-stop.img"
        | "boot-posix-procs-fork-lock.img"
        | "boot-posix-procs-clock.img"
        | "boot-posix-procs-ceiling.img"
        | "boot-posix-procs-locks.img"
        | "boot-sporadic.img"
        | "boot-sched-recipe.img"
        | "boot-sched-recipe-break.img"
        | "boot-sched-signal.img"
        | "boot-sched-signal-next.img"
        | "boot-sched-signal-look.img"
        | "boot-sched-signal-every.img"
        | "boot-sched-signal-cancel.img"
        | "boot-sched-signal-set.img"
        | "boot-sched-signal-main.img"
        | "boot-sched-signal-first.img"
        | "boot-sched-signal-default.img"
        | "boot-sched-signal-cpu.img"
        | "boot-sched-signal-return.img"
        | "boot-sched-signal-unlimited.img"
        | "boot-sched-signal-zombie.img"
        | "boot-sched-signal-heir.img"
        | "boot-sched-signal-exit-hook.img"
        | "boot-sched-signal-hook-swap.img"
        | "boot-sched-signal-jump.img"
        | "boot-sched-signal-last-owner.img"
        | "boot-sched-signal-kept.img"
        | "boot-sched-signal-stale.img"
        | "boot-sched-signal-end-leaves.img"
        | "boot-sched-signal-unpaid.img"
        | "boot-sched-signal-own.img"
        | "boot-sched-signal-jump-keeps.img"
        | "boot-sched-signal-end-skips.img"
        | "boot-posix-jobs.img"
        | "boot-posix-lifetimes.img"
        | "boot-posix-lock-rules.img"
        | "boot-posix-lock-core.img"
        | "boot-posix-lock-pages.img"
        | "boot-posix-lock-fifo.img"
        | "boot-posix-spawn-churn.img"
        | "boot-posix-spawn-churn-steps.img"
        | "boot-posix-sync.img"
        | "boot-posix-math.img"
        | "boot-posix-park.img"
        | "boot-posix-glob.img"
        | "boot-posix-fifo.img"
        | "boot-posix-fifo-steps.img"
        | "boot-posix-fifo-break.img"
        | "boot-posix-resources.img"
        | "boot-posix-map.img"
        | "boot-posix-map-big.img"
        | "boot-posix-lock-ring.img"
        | "boot-posix-shares.img" => procs(),
        "boot-posix-poll.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/posix-poll", 0o755, ROOT, "posix-poll"),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        "boot-posix-fdx.img" | "boot-posix-fdx-break.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/posix-fdx", 0o755, ROOT, "posix-fdx"),
                dir("/dev"),
            ];
            files.extend(devices());
            files.extend(network_databases());
            files
        }
        "boot-wl-pair.img" | "boot-wl-pair-file.img" | "boot-wl-pair-break.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/wl-pair-client", 0o755, ROOT, "wl-pair-client"),
                dir("/dev"),
            ];
            files.extend(devices());
            files.extend(network_databases());
            files
        }
        "boot-wl-stress.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/wl-bounds-client", 0o755, ROOT, "wl-bounds-client"),
                dir("/dev"),
            ];
            files.extend(devices());
            files.extend(network_databases());
            files
        }
        "boot-posix-sock.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/posix-sock", 0o755, ROOT, "posix-sock"),
                dir("/dev"),
            ];
            files.extend(devices());
            files.extend(network_databases());
            files
        }
        "boot-posix-ipc.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/posix-ipc", 0o755, ROOT, "posix-ipc"),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        "boot-posix-pty.img" | "boot-posix-pty-steps.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/posix-pty", 0o755, ROOT, "posix-pty"),
                file("/bin/ash", 0o755, ROOT, "busybox-probe"),
                file("/bin/sleep", 0o755, ROOT, "busybox-probe"),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        "boot-posix-display.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/posix-display", 0o755, ROOT, "posix-display"),
                // Owned by another user: a spawn of it runs with a real ID
                // that differs from the effective one (AT_SECURE).
                of(
                    "/bin/posix-display-suid",
                    0o4755,
                    (1000, 100),
                    Source::Variant {
                        program: "posix-display",
                        tag: "setid",
                        // A file of its own: equal bytes would be one file.
                        extra: 4096,
                    },
                ),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        "boot-data-posix.img"
        | "boot-data-posix-write.img"
        | "boot-data-posix-cap.img"
        | "boot-data-posix-full.img"
        | "boot-data-posix-crash.img"
        | "boot-data-posix-walk.img"
        | "boot-data-posix-walk-verify.img"
        | "boot-data-posix-walk-lend.img"
        | "boot-data-posix-stuck-lend.img"
        | "boot-data-posix-grow-lend.img"
        | "boot-data-posix-crash-lend.img"
        | "boot-data-posix-verify.img"
        | "boot-data-posix-restart.img"
        | "boot-data-posix-throughput.img"
        | "boot-data-posix-fast.img"
        | "boot-data-posix-atomic.img"
        | "boot-data-posix-steps.img"
        | "boot-data-posix-clone-share.img"
        | "boot-data-posix-cache-fork.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/posix-data", 0o755, ROOT, "posix-data"),
                // Owned by another user, set-ID: a spawn of it runs with a real ID that differs from
                // the effective one, and the loader passes the data session of its caller only if it
                // is the genuine one.
                of(
                    "/bin/posix-data-suid",
                    0o4755,
                    (1000, 100),
                    Source::Variant {
                        program: "posix-data",
                        tag: "setid",
                        extra: 4096,
                    },
                ),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        // The lower set of the probe of the names of the layered root: the files the layer of the
        // volume (`data_image::LAYER_VOLUME_ENTRIES`) shadows, deletes or hides.
        "boot-layer-names.img" | "boot-layer-steps.img" | "boot-layer-restart.img" => {
            // In the strictly ascending order of the paths.
            let mut files = vec![
                dir("/bin"),
                file("/bin/layer-names", 0o755, ROOT, "layer-names"),
                dir("/dev"),
            ];
            files.extend(devices());
            // `/etc` and the account files come from `accounts`.
            files.extend([
                of(
                    "/etc/layer-hidden",
                    0o644,
                    ROOT,
                    Source::Bytes("layer-etc-hidden", b"hidden by the layer\n"),
                ),
                of(
                    "/etc/layer-lower",
                    0o644,
                    ROOT,
                    Source::Bytes("layer-etc-lower", b"lower of etc\n"),
                ),
                dir("/lowdir"),
                of(
                    "/lowdir/l1",
                    0o644,
                    ROOT,
                    Source::Bytes("layer-lowdir-l1", b"l1\n"),
                ),
                of(
                    "/lowdir/l2",
                    0o644,
                    ROOT,
                    Source::Bytes("layer-lowdir-l2", b"l2\n"),
                ),
                dir("/lower"),
                of(
                    "/lower/hidden",
                    0o644,
                    ROOT,
                    Source::Bytes("layer-lower-hidden", b"lower hidden\n"),
                ),
                of(
                    "/lower/keep",
                    0o644,
                    ROOT,
                    Source::Bytes("layer-lower-keep", b"lower keep\n"),
                ),
                of(
                    "/lower/shadowed",
                    0o644,
                    ROOT,
                    Source::Bytes("layer-lower-shadowed", b"lower shadowed\n"),
                ),
                // A lower directory closed to other users (0700).
                RootFile {
                    path: "/lowpriv",
                    mode: 0o700,
                    uid: 0,
                    gid: 0,
                    source: None,
                },
                of(
                    "/lowpriv/f",
                    0o644,
                    ROOT,
                    Source::Bytes("layer-lowpriv-f", b"lower closed\n"),
                ),
                dir("/private"),
                of(
                    "/private/lower",
                    0o644,
                    ROOT,
                    Source::Bytes("layer-private-lower", b"lower private\n"),
                ),
            ]);
            files
        }
        // The lower sets of the probes of the POSIX layer on the layered root (tests/layer-posix and
        // the shell of tests/busybox).
        "boot-layer-posix.img" => layer_posix_lower(true),
        "boot-layer-ash.img" => layer_posix_lower(false),
        "boot-cxx-probe.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/cxx-probe", 0o755, ROOT, "cxx-probe"),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        "boot-gles-pbuffer.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/gles-cube", 0o755, ROOT, "gles-cube"),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        // The arguments of the program and the list of its cases are files of the
        // image (xtask/src/deqp.rs), whose contents change from start to start.
        "boot-deqp.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/deqp", 0o755, ROOT, "deqp"),
                dir("/dev"),
            ];
            files.extend(devices());
            files.extend([
                of(
                    "/etc/deqp.args",
                    0o644,
                    ROOT,
                    Source::Bytes("deqp.args", crate::deqp::args_bytes()),
                ),
                of(
                    "/etc/deqp.cases",
                    0o644,
                    ROOT,
                    Source::Bytes("deqp.cases", crate::deqp::cases_bytes()),
                ),
            ]);
            files
        }
        "boot-posix-window.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/posix-window", 0o755, ROOT, "posix-window"),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        // The C probe of the manager's calls runs as the program `desk` and starts
        // its own file once, as the client it frames.
        "boot-desk-api.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/desk", 0o755, ROOT, "desk"),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        // The desk: the manager, the clients of the probe it starts, its launch list (the
        // accounts bring /etc), and the font of its titles (the package of LVGL puts the same
        // file in the same place).
        "boot-desk.img" | "boot-desk-steps.img" | "boot-desk-manual.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/desk", 0o755, ROOT, "desk"),
                file("/bin/desk-client", 0o755, ROOT, "desk-client"),
                of(
                    "/etc/desk.conf",
                    0o644,
                    ROOT,
                    Source::Bytes("desk.conf", crate::desk_scenario::CONF),
                ),
                dir("/usr"),
                dir("/usr/share"),
                dir("/usr/share/fonts"),
                of(
                    "/usr/share/fonts/LiberationSans-Regular.ttf",
                    0o644,
                    ROOT,
                    Source::Bytes("LiberationSans-Regular.ttf", lvgl_font()),
                ),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        // The desk with many clients: the client's file has a short name, for the own
        // arguments of the manager's record hold 240 bytes.
        "boot-desk-many.img" | "boot-desk-many-steps.img" | "boot-desk-sixteen.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/desk", 0o755, ROOT, "desk"),
                file("/bin/dc", 0o755, ROOT, "dc"),
                dir("/usr"),
                dir("/usr/share"),
                dir("/usr/share/fonts"),
                of(
                    "/usr/share/fonts/LiberationSans-Regular.ttf",
                    0o644,
                    ROOT,
                    Source::Bytes("LiberationSans-Regular.ttf", lvgl_font()),
                ),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        // The cube starts its own file once: the copy that draws can fork.
        "boot-gles-window.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/gles-cube", 0o755, ROOT, "gles-cube"),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        // The demo of scenes starts the cube and the field of cubes from their files.
        "boot-gles.img" | "boot-gles-steps.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/wfc-demo", 0o755, ROOT, "wfc-demo"),
                file("/bin/gles-cube", 0o755, ROOT, "gles-cube"),
                file("/bin/gles3-demo", 0o755, ROOT, "gles3-demo"),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        "boot-wfc.img" | "boot-wfc-steps.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/wfc-demo", 0o755, ROOT, "wfc-demo"),
                file("/bin/wfc-producer", 0o755, ROOT, "wfc-producer"),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        "boot-wfd.img" | "boot-wfd-steps.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/wfd-demo", 0o755, ROOT, "wfd-demo"),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        "boot-pkg-slot.img" | "boot-pkg-slot-break.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/pkg-slot", 0o755, ROOT, "pkg-slot"),
                // Owned by another user: a spawn of it runs with a real ID that differs from the
                // effective one (AT_SECURE).
                of(
                    "/bin/pkg-slot-suid",
                    0o4755,
                    (1000, 100),
                    Source::Variant {
                        program: "pkg-slot",
                        tag: "setid",
                        // A file of its own: equal bytes would be one file.
                        extra: 4096,
                    },
                ),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        "boot-window-poll.img" => {
            let mut files = library();
            files.extend([
                dir("/bin"),
                file("/bin/display-run", 0o755, ROOT, "display-run"),
                file("/bin/window-poll", 0o755, ROOT, "window-poll"),
                dir("/dev"),
            ]);
            files.extend(devices());
            files
        }
        "boot-window-so.img" => {
            let mut files = library();
            files.extend([
                dir("/bin"),
                file("/bin/display-run", 0o755, ROOT, "display-run"),
                file("/bin/window-so", 0o755, ROOT, "window-so"),
                dir("/dev"),
            ]);
            files.extend(devices());
            files
        }
        "boot-display.img" => {
            let mut files = library();
            files.extend([
                dir("/bin"),
                file("/bin/display-run", 0o755, ROOT, "display-run"),
                file("/bin/display-probe", 0o755, ROOT, "display-probe"),
                dir("/dev"),
            ]);
            files.extend(devices());
            files
        }
        "boot-posix-random.img"
        | "boot-posix-random-break.img"
        | "boot-posix-random-restart.img"
        | "boot-posix-random-rejoin.img"
        | "boot-posix-random-limit.img"
        | "boot-posix-random-rejoin-steps.img"
        | "boot-posix-random-restart-break.img"
        | "boot-posix-random-net.img"
        | "boot-posix-random-net2.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/posix-random", 0o755, ROOT, "posix-random"),
                // Owned by another user: a spawn of it runs with a real ID that
                // differs from the effective one (AT_SECURE).
                of(
                    "/bin/posix-random-suid",
                    0o4755,
                    (1000, 100),
                    Source::Variant {
                        program: "posix-random",
                        tag: "setid",
                        // A file of its own: equal bytes would be one file.
                        extra: 4096,
                    },
                ),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        "boot-loader-channels.img" => {
            let mut files = vec![
                dir("/bin"),
                file("/bin/procs-child", 0o755, ROOT, "posix-procs"),
                dir("/dev"),
            ];
            files.extend(devices());
            files
        }
        "boot-posix-steps.img" => steps(),
        "boot-posix-tty.img"
        | "boot-posix-tty-steps.img"
        | "boot-posix-tty-control-steps.img"
        | "boot-posix-tty-vz.img"
        | "boot-posix-tty-clones-clock.img"
        | "boot-posix-tty-clones-identity.img"
        | "boot-posix-tty-clones-pipe.img"
        | "boot-posix-tty-clones-terminal.img"
        | "boot-posix-tty-jump-keeps.img"
        | "boot-posix-tty-jump-cancels.img" => posix_tty(),
        "rtbench-posix.img" | "rtbench-posix-vz.img" | "rtbench-posix-short.img" => rtbench(),
        _ => Vec::new(),
    };
    // The probe of the shell on the screen runs a boot script beside its two shells.
    if image == crate::screen_probe::SHELL_IMAGE {
        files.push(of(
            "/etc/rc",
            0o755,
            ROOT,
            Source::Bytes("rc-screen", b"echo screen-rc >/dev/console\n"),
        ));
    }
    // The images with the pins of the header: the command, the pins they give and the group whose
    // members may open them.
    if crate::gpio_probe::has_pins(image) {
        files.push(file("/bin/gpio", 0o755, ROOT, "gpio-cli"));
        files.push(of(
            "/etc/gpio.conf",
            0o644,
            ROOT,
            Source::Bytes("gpio.conf", crate::gpio_probe::CONF),
        ));
        if image != crate::pi5::GPIO_IMAGE {
            files.push(file("/bin/gpio-probe", 0o755, ROOT, "gpio-probe"));
            files.push(file("/bin/gpio-measure", 0o755, ROOT, "gpio-measure"));
        }
    }
    // The image of the network service on the Raspberry Pi 5's Ethernet controller: its address.
    if image == crate::pi5::GEM_IMAGE {
        files.push(of(
            "/etc/netd.conf",
            0o644,
            ROOT,
            Source::Bytes("netd-gem.conf", crate::pi5::GEM_NETD_CONF),
        ));
    }
    // The VPN image has seven native programs and none of them reads an account database: its
    // files are `/etc/netd.conf` and the notice of the ENA driver.
    if is_vpn_image(name) {
        files.insert(0, dir("/etc"));
    } else {
        files.extend(accounts());
    }
    // An image that holds `doas` has the group `wheel` its rule names.
    if files.iter().any(|f| f.path == "/bin/doas") {
        for f in files.iter_mut().filter(|f| f.path == "/etc/group") {
            f.source = Some(Source::Bytes(
                "group",
                if crate::gpio_probe::has_pins(image) {
                    GROUP_WITH_PINS
                } else {
                    GROUP_WITH_WHEEL
                },
            ));
        }
    }
    if name == "boot-ssh-probe.img" {
        add_star(name, &mut files);
    }
    // The immutable file of more than one portion that `data-posix cache-fork` reads.
    if image == "boot-data-posix-cache-fork.img" {
        files.push(of(
            "/etc/cache-fork",
            0o644,
            ROOT,
            Source::Bytes("cache-fork", &CACHE_FORK_FILE),
        ));
    }
    // The debug image of the board ends its run by itself: a system with no
    // link to the network is then back without its console.
    if image == crate::debug_image::PI5_IMAGE {
        files.push(of(
            "/etc/wdog-limit",
            0o644,
            ROOT,
            Source::Bytes("wdog-limit", crate::pi5::limit_file()),
        ));
    }
    if image == crate::debug_image::IMAGE
        || image == crate::debug_image::PI5_IMAGE
        || (image == "boot-aws.img" && crate::debug_image::ec2_requested())
    {
        files.push(file("/bin/gdbstub", 0o755, ROOT, "gdbstub"));
        files.push(file("/bin/debug-target", 0o755, ROOT, "debug-target"));
        keep_alive(&mut files);
    }
    files
}

/// The SSH server of the debug image asks a silent client for an answer and
/// closes the connection when none comes, so that the debugger of a lost
/// network ends and its program runs on.
fn keep_alive(files: &mut [RootFile]) {
    static SCRIPT: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let script = SCRIPT.get_or_init(|| {
        let script = include_str!("../../tools/rc/dropbear");
        let options = "args=\"-F -s -j -k -w -K 60";
        assert!(script.contains(options), "the options of rc/dropbear");
        script
            .replacen(
                options,
                &format!("args=\"-F -s -j -k -w -K {DEBUG_KEEP_ALIVE}"),
                1,
            )
            .into_bytes()
    });
    for f in files.iter_mut().filter(|f| f.path == "/etc/rc.d/dropbear") {
        f.source = Some(Source::Bytes("dropbear-debug", script));
    }
}

/// The seconds between two of the server's questions; Dropbear ends a
/// connection that left three in a row without an answer.
pub const DEBUG_KEEP_ALIVE: u32 = 15;

/// The sources of the image files the table needs, each once, in the
/// order of their first use.
pub fn sources(files: &[RootFile]) -> Vec<Source> {
    let mut out: Vec<Source> = Vec::new();
    for source in files.iter().filter_map(|f| f.source) {
        if !out.contains(&source) {
            out.push(source);
        }
    }
    out
}

/// The programs whose ELF files the table needs, each once.
#[cfg(test)]
pub fn programs(files: &[RootFile]) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for program in sources(files).iter().filter_map(Source::program) {
        if !out.contains(&program) {
            out.push(program);
        }
    }
    out
}

/// The name of the image file that holds the ELF file of `program`.
pub fn elf_name(program: &str) -> String {
    format!("{program}.elf")
}

/// A time `set_build_time` fixed for the images built from now on; 0 for none.
static BUILD_TIME: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Fixes the build time of the images built from now on (a dialog that
/// checks the time of the files makes it differ from the time of the boot).
pub fn set_build_time(seconds: u64) {
    BUILD_TIME.store(seconds, std::sync::atomic::Ordering::Relaxed);
}

/// The time the files of an image get: SOURCE_DATE_EPOCH when it is set
/// (seconds since the epoch, so that a build repeats), else the time of the
/// build.
pub fn fixed_build_time() -> Option<u64> {
    match BUILD_TIME.load(std::sync::atomic::Ordering::Relaxed) {
        0 => None,
        seconds => Some(seconds),
    }
}

pub fn build_time() -> Result<u64, String> {
    let fixed = BUILD_TIME.load(std::sync::atomic::Ordering::Relaxed);
    if fixed != 0 {
        return Ok(fixed);
    }
    match std::env::var("SOURCE_DATE_EPOCH") {
        Ok(text) => text
            .trim()
            .parse()
            .map_err(|_| format!("SOURCE_DATE_EPOCH={text:?} is no number of seconds")),
        Err(_) => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|e| format!("the clock of the host is before the epoch: {e}")),
    }
}

/// The table for `files` of a build with no time.
#[cfg(test)]
pub fn table(files: &[RootFile], first: u32, total: u32) -> Result<Vec<u8>, String> {
    table_at(files, first, total, 0)
}

/// The table for `files` of a build at `time`: the file of `sources()[i]` is
/// file `first + i` of an image of `total` files, the table itself the last.
pub fn table_at(files: &[RootFile], first: u32, total: u32, time: u64) -> Result<Vec<u8>, String> {
    let wanted = sources(files);
    let entries: Vec<Entry<'_>> = files
        .iter()
        .map(|f| {
            let (kind, file) = match f.source {
                None => (rootfs::DIRECTORY, 0),
                Some(source) => {
                    let n = wanted.iter().position(|s| *s == source).unwrap_or(0);
                    let kind = match source {
                        Source::Link(_) => rootfs::SYMLINK,
                        _ => rootfs::REGULAR,
                    };
                    (kind, first + n as u32)
                }
            };
            Entry {
                path: f.path,
                mode: kind | f.mode,
                uid: f.uid,
                gid: f.gid,
                file,
            }
        })
        .collect();
    rootfs::write::rootfs_at(&entries, total, time).map_err(|e| format!("rootfs: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bootimg::rootfs::Rootfs;

    #[test]
    fn source_fixtures_keep_exact_bytes_and_permissions_without_runner_rows() {
        let tests = vec![
            ("basic/unistd/faccessat".into(), vec![1]),
            ("basic/unistd/fchownat".into(), vec![2]),
        ];
        let fixtures = vec![
            (
                "basic/unistd/faccessat.c".into(),
                b"/* faccessat */\n".to_vec(),
            ),
            (
                "basic/unistd/fchownat.c".into(),
                b"/* fchownat */\n".to_vec(),
            ),
        ];
        let mut files = os_test_with_fixtures(&tests, &fixtures);
        // The accounts bring /etc, as in an image.
        files.extend(accounts());
        let Some(Source::Bytes(_, list)) = files
            .iter()
            .find(|f| f.path == "/os-test/list")
            .unwrap()
            .source
        else {
            panic!("list bytes");
        };
        assert_eq!(
            std::str::from_utf8(list).unwrap(),
            "basic/unistd/faccessat /os-test/basic unistd/faccessat\nbasic/unistd/fchownat /os-test/basic unistd/fchownat\n"
        );
        for (name, expected) in fixtures {
            let path = format!("/os-test/{name}");
            let file = files.iter().find(|f| f.path == path).unwrap();
            assert_eq!(file.mode, 0o644);
            let Some(Source::Bytes(_, bytes)) = file.source else {
                panic!("fixture bytes");
            };
            assert_eq!(bytes, expected);
        }
        let total = sources(&files).len() as u32 + 3;
        assert!(Rootfs::parse(&table(&files, 3, total).unwrap(), total).is_ok());
    }

    /// stafeto-design#631: no image has an empty or `*` password field. The
    /// field of /etc/passwd is `x`, that of /etc/shadow starts with `!`, and
    /// each name of the one file is in the other.
    #[test]
    fn no_image_has_an_empty_or_star_password_field() {
        for image in IMAGES {
            let files = files_of(image);
            let text = |path: &str| -> String {
                let file = files
                    .iter()
                    .find(|f| f.path == path)
                    .unwrap_or_else(|| panic!("{image}: no {path}"));
                let Some(Source::Bytes(_, bytes)) = file.source else {
                    panic!("{image}: {path} is not bytes");
                };
                String::from_utf8(bytes.to_vec()).unwrap()
            };
            let field = |line: &str| line.split(':').nth(1).unwrap_or("").to_owned();
            let passwd: Vec<(String, String)> = text("/etc/passwd")
                .lines()
                .map(|l| (l.split(':').next().unwrap().to_owned(), field(l)))
                .collect();
            let shadow: Vec<(String, String)> = text("/etc/shadow")
                .lines()
                .map(|l| (l.split(':').next().unwrap().to_owned(), field(l)))
                .collect();
            assert!(!passwd.is_empty(), "{image}");
            for (name, value) in &passwd {
                assert_eq!(value, "x", "{image}: /etc/passwd field of {name}");
            }
            for (name, value) in &shadow {
                // The probe of the SSH server carries one account whose field is `*`, to show
                // that a password is refused for it too.
                let probe_star = image == &"boot-ssh-probe.img" && name == SSH_PROBE_STAR;
                if probe_star {
                    assert_eq!(value, "*");
                    continue;
                }
                assert!(
                    value.starts_with('!') && value != "*",
                    "{image}: /etc/shadow field of {name} is not locked"
                );
            }
            let names =
                |rows: &[(String, String)]| rows.iter().map(|r| r.0.clone()).collect::<Vec<_>>();
            assert_eq!(names(&passwd), names(&shadow), "{image}");
            let shadow_file = files.iter().find(|f| f.path == "/etc/shadow").unwrap();
            assert_eq!(
                shadow_file.mode & 0o077,
                0,
                "{image}: /etc/shadow is open to others"
            );
            assert_eq!(
                (shadow_file.uid, shadow_file.gid),
                ROOT,
                "{image}: /etc/shadow owner"
            );
        }
    }

    /// Privilege in the images (stafeto#565): the only files with the set-user-ID or set-group-ID
    /// bit are `su`, `passwd` and `doas` (root's) and the RAM service's own file and probe fixture;
    /// `/bin/busybox` and the links to it carry no bit (a set-user-ID BusyBox would give every
    /// applet the bit through its links); no image has a table of applets for BusyBox
    /// (/etc/busybox.conf); the one rule of `doas` is `permit nopass :wheel`, readable by root
    /// alone; and no shipped shadow field is a hash.
    #[test]
    fn the_images_give_privilege_to_three_programs_and_to_no_other_file() {
        const SUID: [&str; 3] = ["/bin/su", "/bin/passwd", "/bin/doas"];
        for image in IMAGES {
            let files = files_of(image);
            assert!(
                files.iter().all(|f| f.path != "/etc/busybox.conf"),
                "{image}: /etc/busybox.conf"
            );
            for f in &files {
                if f.mode & 0o6000 == 0 {
                    continue;
                }
                if SUID.contains(&f.path) {
                    assert_eq!(
                        (f.mode, f.uid, f.gid),
                        (0o4755, 0, 0),
                        "{image}: {}",
                        f.path
                    );
                    assert!(
                        matches!(f.source, Some(Source::Elf(_))),
                        "{image}: {}",
                        f.path
                    );
                } else if files.iter().any(|f| f.path == "/bin/doas") {
                    // An image with the packages of the shell has no other file with a bit but
                    // the RAM service's own (the probe images carry fixtures of their own).
                    assert!(
                        ["/libexec/ramfs"].contains(&f.path),
                        "{image}: {} has a set-ID bit",
                        f.path
                    );
                }
            }
            if let Some(busybox) = files.iter().find(|f| f.path == "/bin/busybox") {
                assert_eq!(busybox.mode, 0o755, "{image}: /bin/busybox");
            }
            // `wheel` is in the group file of the images that hold `doas`, and in no other.
            let group = files.iter().find(|f| f.path == "/etc/group").unwrap();
            let Some(Source::Bytes(_, group)) = group.source else {
                panic!("{image}: /etc/group is not bytes");
            };
            assert_eq!(
                group.windows(8).any(|w| w == b"wheel:x:"),
                files.iter().any(|f| f.path == "/bin/doas"),
                "{image}: group wheel and /bin/doas"
            );
            // The rule file is in the images that hold `doas`, and in no other.
            let conf = files.iter().find(|f| f.path == "/etc/doas.conf");
            assert_eq!(
                conf.is_some(),
                files.iter().any(|f| f.path == "/bin/doas"),
                "{image}: /etc/doas.conf and /bin/doas"
            );
            if let Some(conf) = conf {
                assert_eq!((conf.mode, conf.uid, conf.gid), (0o400, 0, 0), "{image}");
                let Some(Source::Bytes(_, rules)) = conf.source else {
                    panic!("{image}: /etc/doas.conf is not bytes");
                };
                assert_eq!(rules, b"permit nopass :wheel\n", "{image}");
            }
            let shadow = files.iter().find(|f| f.path == "/etc/shadow").unwrap();
            let Some(Source::Bytes(_, bytes)) = shadow.source else {
                panic!("{image}: /etc/shadow is not bytes");
            };
            for line in std::str::from_utf8(bytes).unwrap().lines() {
                let field = line.split(':').nth(1).unwrap();
                assert!(
                    field == "!" || field == "*",
                    "{image}: a hash in /etc/shadow"
                );
            }
        }
        let shell = files_of("boot-ash-dialog.img");
        for path in SUID {
            assert!(
                shell.iter().any(|f| f.path == path),
                "the shell image has no {path}"
            );
        }
    }

    /// No image ships a key of anyone's: no `authorized_keys` and no `.ssh` directory (the key of
    /// an instance is written at boot by `ec2-key`).
    #[test]
    fn no_image_contains_an_authorized_keys_file_or_a_ssh_directory() {
        for image in IMAGES {
            for f in files_of(image) {
                let bad = f.path.rsplit('/').next() == Some("authorized_keys")
                    || f.path.split('/').any(|part| part == ".ssh");
                assert!(!bad, "{image}: {}", f.path);
            }
        }
    }

    /// The accounts of the image keep to the rule of the account files kept on the data volume
    /// (stafeto#565): identifiers under 1000 for the image's own accounts, except `user` (1000)
    /// and `nobody` (65534), so that an account an operator adds never meets one of the image.
    #[test]
    fn the_accounts_of_the_images_keep_their_identifiers_apart_from_the_operators() {
        for image in IMAGES {
            let files = files_of(image);
            let Some(Source::Bytes(_, bytes)) = files
                .iter()
                .find(|f| f.path == "/etc/passwd")
                .unwrap()
                .source
            else {
                panic!("{image}: /etc/passwd is not bytes");
            };
            for line in std::str::from_utf8(bytes).unwrap().lines() {
                let f: Vec<&str> = line.split(':').collect();
                let (name, uid): (&str, u32) = (f[0], f[2].parse().unwrap());
                let probe_star = image == &"boot-ssh-probe.img" && name == SSH_PROBE_STAR;
                assert!(
                    uid < 1000
                        || (name, uid) == ("user", 1000)
                        || (name, uid) == ("nobody", 65534)
                        || probe_star,
                    "{image}: account {name} has uid {uid}"
                );
            }
        }
    }

    #[test]
    fn hard_links_of_a_program_share_one_file_and_the_table_reads_back() {
        let bytes = table(&ramfs(), 5, 9).unwrap();
        let read = Rootfs::parse(&bytes, 9).unwrap();
        let find = |path| read.entry(read.find(path).unwrap() as u32);
        let (probe, link, service) = (
            find("/bin/ramfs-probe"),
            find("/bin/probe"),
            find("/bin/ramfs"),
        );
        assert_eq!(probe.file, link.file);
        assert_ne!(probe.file, service.file);
        // The programs are numbered from `first` in order of first use.
        assert_eq!((probe.file, service.file), (5, 6));
        assert_eq!(service.mode, rootfs::REGULAR | 0o4750);
        assert_eq!((service.uid, service.gid), USER);
        assert!(find("/bin").is_directory());
    }

    /// The count of /bin the dialogs wait for is the entries of the image list; the names that
    /// are no link to BusyBox are 8 programs (busybox, bash, htop, nano, ncdu, su, passwd and
    /// doas) and the names ash and sh, which `utilities` leaves out.
    #[test]
    fn the_count_of_bin_follows_the_list_of_the_shell_image() {
        assert_eq!(bin_entries(), utilities() + 10);
        let files = files_of("boot-ash-dialog.img");
        for name in ["su", "passwd", "doas"] {
            assert!(
                files.iter().any(|f| f.path == format!("/bin/{name}")),
                "{name}"
            );
        }
    }

    #[test]
    fn symbolic_links_of_the_shell_image_read_back_as_links_to_busybox() {
        let files = files_of("boot-ash-dialog.img");
        let total = sources(&files).len() as u32 + 3;
        let bytes = table(&files, 3, total).unwrap();
        let read = Rootfs::parse(&bytes, total).unwrap();
        let find = |path| read.entry(read.find(path).unwrap() as u32);
        let (cat, ls, busybox) = (find("/bin/cat"), find("/bin/ls"), find("/bin/busybox"));
        assert!(cat.is_symlink() && ls.is_symlink() && !busybox.is_symlink());
        assert_eq!(cat.file, ls.file);
        assert_eq!(cat.mode, rootfs::SYMLINK | 0o777);
        assert_eq!(
            Source::Link("busybox").bytes(|_| Err("no program".into())),
            Ok(b"busybox".to_vec())
        );
        // The service and the test program are out of /bin.
        assert!(read.find("/bin/ramfs").is_none() && read.find("/bin/login-probe").is_none());
        assert!(find("/libexec/ramfs").mode & 0o4000 != 0);
        assert!(find("/libexec/login-probe").mode & rootfs::FORMAT == rootfs::REGULAR);
    }

    /// A link to a name the image lacks, or to another link, is refused.
    #[test]
    fn a_link_must_name_a_file_of_its_directory() {
        let image = "boot-ash-dialog.img";
        let packages = crate::packages::of_image(image).unwrap();
        let mut dangling = files_of(image);
        dangling.push(of("/bin/ghost", 0o777, ROOT, Source::Link("nothing")));
        let mut owned = packages.clone();
        owned[0]
            .files
            .push(("/bin/ghost".into(), "link:nothing".into()));
        let error = check_owners(image, &dangling, &owned).unwrap_err();
        assert!(
            error.contains("/bin/ghost links to /bin/nothing"),
            "{error}"
        );
        let mut chained = files_of(image);
        chained.push(of("/bin/again", 0o777, ROOT, Source::Link("cat")));
        owned[0].files.pop();
        owned[0]
            .files
            .push(("/bin/again".into(), "link:cat".into()));
        let error = check_owners(image, &chained, &owned).unwrap_err();
        assert!(error.contains("/bin/again links to /bin/cat"), "{error}");
    }

    /// The data volume covers /data: a file of the image there would never be reached.
    /// Only an image whose table has the data file service keeps the mount point: in the others a
    /// path under /data answers EIO, so `du /` and `find /` would stop at the directory.
    #[test]
    fn only_an_image_with_the_data_service_has_the_mount_point() {
        let has = |image: &str| files_of(image).iter().any(|f| f.path == "/data");
        assert!(!has("boot-ash-dialog.img"));
        assert!(!has("boot-full.img"));
        assert!(has("boot-aws.img") && has("boot-aws-qemu.img"));
        assert!(has_data_service("boot-aws.img") && !has_data_service("boot-ash-dialog.img"));
    }

    #[test]
    fn no_file_of_the_image_is_under_the_data_volume() {
        let image = "boot-ash-dialog.img";
        let packages = crate::packages::of_image(image).unwrap();
        // The image has none now; `/bin/data` and `/database` are other names.
        check_owners(image, &files_of(image), &packages).unwrap();
        let mut covered = files_of(image);
        covered.push(of("/data/keep", 0o644, ROOT, Source::Bytes("keep", b"x")));
        let mut owned = packages.clone();
        owned[0].files.push(("/data/keep".into(), "keep".into()));
        let error = check_owners(image, &covered, &owned).unwrap_err();
        assert!(error.contains("/data/keep is below /data"), "{error}");
        let mut near = files_of(image);
        near.push(of("/database", 0o644, ROOT, Source::Bytes("near", b"x")));
        let mut owned = packages.clone();
        owned[0].files.push(("/database".into(), "near".into()));
        let error = check_owners(image, &near, &owned).err().unwrap_or_default();
        assert!(!error.contains("below /data"), "{error}");
    }

    #[test]
    fn the_table_carries_the_time_of_the_build() {
        let bytes = table_at(&ramfs(), 5, 9, 1_790_000_123).unwrap();
        assert_eq!(Rootfs::parse(&bytes, 9).unwrap().time(), 1_790_000_123);
        assert_eq!(
            Rootfs::parse(&table(&ramfs(), 5, 9).unwrap(), 9)
                .unwrap()
                .time(),
            0
        );
        // SOURCE_DATE_EPOCH is a number of seconds.
        assert!(
            build_time().unwrap() > 1_700_000_000 || std::env::var("SOURCE_DATE_EPOCH").is_ok()
        );
    }

    #[test]
    fn the_table_must_fit_the_image() {
        // One file too few: the second program's number is out of range.
        assert!(table(&ramfs(), 5, 6).is_err());
        // Two links with different modes cannot share a file.
        let bad = [file("/a", 0o755, ROOT, "p"), file("/b", 0o644, ROOT, "p")];
        assert!(table(&bad, 1, 2).is_err());
    }

    #[test]
    fn the_parts_of_the_posix_resources_breaks_hold_the_files_of_the_probe() {
        let paths = |image| -> Vec<_> { files_of(image).iter().map(|f| f.path).collect() };
        for image in crate::POSIX_RESOURCES_BREAK_IMAGES {
            assert_eq!(paths(image), paths("boot-posix-resources.img"), "{image}");
        }
    }

    #[test]
    fn lock_probe_images_include_the_mapped_child() {
        for image in [
            "boot-posix-lock-rules.img",
            "boot-posix-lock-core.img",
            "boot-posix-lock-pages.img",
            "boot-posix-lock-fifo.img",
            "boot-posix-spawn-churn.img",
            "boot-posix-spawn-churn-steps.img",
            "boot-posix-sync.img",
            "boot-posix-resources.img",
            "boot-posix-map.img",
            "boot-posix-map-big.img",
            "boot-posix-so.img",
        ] {
            let files = files_of(image);
            assert!(
                files.iter().any(|file| file.path == "/bin/procs-child"),
                "{image}"
            );
        }
    }

    /// The table of an image and the files of its layers make the tree the
    /// list of the image names: no path of a package is in the table, the
    /// bytes a probe puts at a path of a package are the variant's, the
    /// table alone is a table the file service reads, and the paths the
    /// table gains are the directories above its files.
    #[test]
    fn the_table_and_the_layers_of_an_image_make_the_tree_it_had() {
        let mut layered_images = 0;
        for image in IMAGES {
            let full = files_of(image);
            let split = layered(image).unwrap_or_else(|e| panic!("{image}: {e}"));
            // A directory both name is the table's directory above a file,
            // which merges with the package's.
            for f in &split.system {
                assert!(
                    f.source.is_none() || !split.packages.iter().any(|l| owns(&l.package, f.path)),
                    "{image}: {} is a path of the table and of a package",
                    f.path
                );
            }
            let all: Vec<_> = split.packages.iter().map(|l| l.package.clone()).collect();
            let declared = package_files(&all).unwrap();
            let mut merged: Vec<(&str, u32, u32, u32, Option<Source>)> = Vec::new();
            for f in &split.system {
                merged.push((f.path, f.mode, f.uid, f.gid, f.source));
            }
            for f in &declared {
                if split.packages.iter().any(|l| l.removed.contains(&f.path)) {
                    continue;
                }
                let mut source = f.source;
                for l in &split.packages {
                    if let Some((_, bytes)) = l.replaced.iter().find(|(p, _)| *p == f.path) {
                        let was = full.iter().find(|g| g.path == f.path).unwrap();
                        assert!(
                            matches!(was.source, Some(Source::Bytes(_, b)) if b == *bytes),
                            "{image}: {} is not the variant's bytes",
                            f.path
                        );
                        source = was.source;
                    }
                }
                merged.push((f.path, f.mode, f.uid, f.gid, source));
            }
            merged.sort_by(|a, b| a.0.cmp(b.0));
            // A path two sources name is a directory both name, alike.
            for pair in merged.windows(2) {
                if pair[0].0 == pair[1].0 {
                    assert!(
                        pair[0].4.is_none() && pair[0] == pair[1],
                        "{image}: {} is in two sources",
                        pair[0].0
                    );
                }
            }
            merged.dedup_by(|a, b| a.0 == b.0);
            let mut want: Vec<_> = full
                .iter()
                .map(|f| (f.path, f.mode, f.uid, f.gid, f.source))
                .collect();
            want.sort_by(|a, b| a.0.cmp(b.0));
            assert_eq!(merged, want, "{image}");
            // The table alone is a table.
            let total = sources(&split.system).len() as u32;
            let bytes = table(&split.system, 0, total).unwrap_or_else(|e| panic!("{image}: {e}"));
            Rootfs::parse(&bytes, total).unwrap_or_else(|e| panic!("{image}: {e}"));
            // An image with no package has no layer and a table of its list.
            if split.packages.is_empty() {
                assert_eq!(split.system.len(), full.len(), "{image}");
            } else {
                layered_images += 1;
            }
        }
        assert!(layered_images >= 20, "{layered_images} images with layers");
    }

    /// The variants: the certificate file of the probe's authority in the
    /// image of the probe of TLS, the settings of the probes of nginx.
    #[test]
    fn the_probes_put_their_bytes_in_variants_of_packages() {
        let replaced = |image: &str| -> Vec<(String, String)> {
            layered(image)
                .unwrap()
                .packages
                .iter()
                .flat_map(|l| {
                    l.replaced
                        .iter()
                        .map(|(p, _)| (l.package.name.clone(), (*p).to_string()))
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        assert_eq!(
            replaced("boot-net-tls.img"),
            [(
                "ca-bundle".into(),
                "/etc/ssl/certs/ca-certificates.crt".into()
            )]
        );
        assert_eq!(
            replaced("boot-nginx-probe.img"),
            [("nginx".into(), "/etc/nginx/nginx.conf".into())]
        );
        assert_eq!(
            replaced("boot-fast-nginx.img"),
            [("nginx-fast".into(), "/etc/nginx/nginx-fast.conf".into())]
        );
        assert!(replaced("boot-net.img").is_empty());
        assert!(replaced("boot-doom.img").is_empty());
        // The images that ship hold the certificate file of the package, byte for byte: the
        // probe CA is in the probe's image alone (pk4-design R4).
        assert!(replaced("boot-base.img").is_empty());
        assert!(replaced("boot-full.img").is_empty());
        // Signing puts the files of the release over those of the image by their names, so the
        // image of the Raspberry Pi 5 holds no variant of a package either.
        assert!(replaced("boot-pi5-shell-net.img").is_empty());
        let split = layered("boot-pi5-shell-net.img").unwrap();
        assert!(split.packages.iter().all(|l| l.removed.is_empty()));
        assert_eq!(
            replaced("boot-pkg-probe.img"),
            [(
                "ca-bundle".into(),
                "/etc/ssl/certs/ca-certificates.crt".into()
            )]
        );
    }

    /// The note of `poweroff` is in the images of the Raspberry Pi 5 and in no other.
    #[test]
    fn the_poweroff_note_is_in_the_images_of_the_pi() {
        for (image, note) in [
            ("boot-pi5.img", true),
            ("boot-pi5-shell-net.img", true),
            ("boot-ash-dialog.img", false),
            ("boot-base.img", false),
            ("boot-aws.img", false),
        ] {
            let there = files_of(image)
                .iter()
                .any(|f| f.path == "/etc/poweroff-note");
            assert_eq!(there, note, "{image}");
        }
    }

    /// `/etc/boot-mode` and `/etc/profile` are in the images whose init table has a safe mode
    /// (`init::safe::has_modes`: the tables of the try-out) and in no other: the boot script of an
    /// image without the file starts as ever, and the loader says the image has no safe mode.
    #[test]
    fn the_mode_file_is_in_the_images_with_a_safe_mode() {
        for (image, modes) in [
            ("boot-aws.img", true),
            ("boot-aws-qemu.img", true),
            ("boot-base.img", false),
            ("boot-full.img", false),
            ("boot-pi5-shell-net.img", false),
            ("boot-net-rc.img", false),
            ("boot-aws-vpn.img", false),
        ] {
            let files = files_of(image);
            for path in ["/etc/boot-mode", "/etc/profile"] {
                assert_eq!(
                    files.iter().any(|f| f.path == path),
                    modes,
                    "{image} {path}"
                );
            }
        }
    }

    /// The package tool and what it trusts are paths of the system in the base and the full
    /// image: the tool, `/etc/pkg` and its two files, which a package cannot hold. The images
    /// that ship name the official address of the series and the official roots; the probe's
    /// image names its mirror and the development root.
    #[test]
    fn the_images_hold_the_package_tool_and_what_it_trusts() {
        let bytes = |image: &str, path: &str| -> Option<Vec<u8>> {
            match files_of(image).iter().find(|f| f.path == path)?.source? {
                Source::Bytes(_, b) => Some(b.to_vec()),
                _ => None,
            }
        };
        for image in [
            "boot-base.img",
            "boot-full.img",
            "boot-pkg-probe.img",
            "boot-pkg-probe-memory.img",
            "boot-aws.img",
        ] {
            let files = files_of(image);
            let tool = files.iter().find(|f| f.path == "/bin/pkg").unwrap();
            assert_eq!((tool.mode, tool.uid, tool.gid), (0o755, 0, 0), "{image}");
            assert_eq!(tool.source, Some(Source::Elf("pkg")));
            for path in ["/etc/pkg", "/etc/pkg/keys"] {
                let d = files.iter().find(|f| f.path == path).unwrap();
                assert_eq!((d.mode, d.source), (0o755, None), "{image} {path}");
            }
            for path in ["/etc/pkg/official", "/etc/pkg/keys/stafeto.pub"] {
                let f = files.iter().find(|f| f.path == path).unwrap();
                assert_eq!((f.mode, f.uid, f.gid), (0o444, 0, 0), "{image} {path}");
                assert!(is_system(path));
            }
            assert!(is_system("/bin/pkg"));
            // The command of the layers comes with the package tool.
            let command = files.iter().find(|f| f.path == "/bin/layer").unwrap();
            assert_eq!(
                (command.mode, command.uid, command.gid),
                (0o755, 0, 0),
                "{image}"
            );
            assert_eq!(command.source, Some(Source::Elf("layer")));
            assert!(is_system("/bin/layer"));
        }
        for image in ["boot-base.img", "boot-full.img", "boot-aws.img"] {
            assert_eq!(
                bytes(image, "/etc/pkg/official").unwrap(),
                format!("stafeto {}\n", crate::pkg::official_address()).into_bytes(),
                "{image}"
            );
            assert_eq!(
                bytes(image, "/etc/pkg/keys/stafeto.pub").unwrap(),
                pkgfmt::OFFICIAL_ROOTS.concat().into_bytes(),
                "{image}"
            );
        }
        assert_eq!(
            bytes("boot-pkg-probe.img", "/etc/pkg/official").unwrap(),
            format!(
                "stafeto https://10.0.2.2:8443/{}/aarch64\n",
                crate::pkg::series()
            )
            .into_bytes()
        );
        // The shell image without packages tools holds none of it.
        assert!(
            files_of("boot-ash-dialog.img")
                .iter()
                .all(|f| f.path != "/bin/pkg" && f.path != "/bin/layer")
        );
    }

    /// Each file of the shell image has one owner; a file nobody owns, a
    /// file two packages claim and a file a package lacks are refused.
    #[test]
    fn every_file_of_the_shell_image_has_one_owner() {
        let image = "boot-ash-dialog.img";
        let packages = crate::packages::of_image(image).unwrap();
        let files = files_of(image);
        check_owners(image, &files, &packages).unwrap();
        // A file no package and no system path owns.
        let mut stray = files_of(image);
        stray.push(file("/bin/stray", 0o755, ROOT, "ramfs"));
        let error = check_owners(image, &stray, &packages).unwrap_err();
        assert!(error.contains("/bin/stray"), "{error}");
        // A path two packages name.
        let mut twice = packages.clone();
        let with_files: Vec<usize> = (0..twice.len())
            .filter(|&n| !twice[n].files.is_empty())
            .collect();
        let path = twice[with_files[0]].files[0].clone();
        twice[with_files[1]].files.push(path.clone());
        let error = check_owners(image, &files, &twice).unwrap_err();
        assert!(error.contains(&path.0), "{error}");
        // A file a package names and the image lacks.
        let mut lacking = packages.clone();
        lacking[with_files[0]]
            .files
            .push(("/bin/ghost".into(), "elf:busybox-probe".into()));
        let error = check_owners(image, &files, &lacking).unwrap_err();
        assert!(error.contains("/bin/ghost"), "{error}");
        // A package that installs nothing leaves nothing to own: its row
        // has no files, and some other package links it in (the fts of
        // pax).
        for p in packages.iter().filter(|p| p.files.is_empty()) {
            assert!(
                crate::packages::SERVICE_LIBRARIES.contains(&p.name.as_str())
                    || crate::packages::BUILD_ONLY.contains(&p.name.as_str())
                    || crate::packages::SYSTEM_PROGRAMS.contains(&p.name.as_str())
                    || packages.iter().any(|q| q.build_depends.contains(&p.name)),
                "{} installs nothing and no package links it in",
                p.name
            );
        }
    }

    /// The table counts the BusyBox program once for its many names.
    #[test]
    fn the_table_counts_a_shared_program_once() {
        let table = package_table("boot-ash-dialog.img", |source| {
            Ok(match source {
                Source::Elf("busybox-probe") => 1000,
                Source::Elf(_) => 10,
                Source::Link(_) => 0,
                _ => 1,
            })
        })
        .unwrap();
        let row = |name: &str| {
            table
                .lines()
                .find(|l| l.split_whitespace().next() == Some(name))
                .unwrap_or_else(|| panic!("no row {name}: {table}"))
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(row("busybox").last().unwrap(), "1000");
        assert_eq!(row("sbase").last().unwrap(), "0");
        assert_eq!(row("nano").last().unwrap(), "10");
    }

    #[test]
    fn every_list_names_programs_of_its_image() {
        use crate::cwrelay_guest::Kind;
        let shell = crate::shell_programs();
        let programs_of = |image: &str| -> Vec<&str> {
            let list: &[crate::ImageProgram] = match image {
                "boot-ramfs.img" => &crate::RAMFS_PROGRAMS,
                "boot-ash-dialog.img" => shell,
                "boot-vi-dialog.img" => crate::vi_dialog::programs(),
                "boot-pi5.img" => crate::pi5::programs(),
                "boot-doom.img" => crate::doom::programs(),
                "boot-doom-steps.img" => crate::doom::steps_programs(),
                "boot-lvgl.img" => crate::lvgl_image::programs(),
                "boot-lvgl-steps.img" => crate::lvgl_image::steps_programs(),
                "boot-base.img" | "boot-full.img" | "boot-pkg-probe.img" => {
                    crate::base_image::programs(image)
                }
                "boot-pkg-probe-memory.img" => crate::base_image::memory_programs(),
                "boot-net.img" => crate::net::programs(),
                "boot-ssh-probe.img" => crate::net_ssh::programs(),
                "boot-net-rc.img" => crate::net_ec2_key::programs(),
                "boot-cwrelay.img" => crate::cwrelay_guest::programs(Kind::Mirror),
                "boot-cwrelay-early.img" => crate::cwrelay_guest::programs(Kind::Early),
                "boot-cwrelay-plain.img" => crate::cwrelay_guest::programs(Kind::Plain),
                "boot-cwrelay-traced.img" => crate::cwrelay_guest::programs(Kind::Traced),
                "boot-cwrelay-ring.img" => crate::cwrelay_guest::programs(Kind::BreakRing),
                "boot-cwrelay-poll.img" => crate::cwrelay_guest::programs(Kind::BreakPoll),
                "boot-cwrelay-restart.img" => crate::cwrelay_guest::programs(Kind::Restart),
                "boot-cwrelay-silent.img" => crate::cwrelay_guest::programs(Kind::BreakSilent),
                "boot-cwrelay-data.img" => crate::cwrelay_guest::programs(Kind::Data),
                "boot-cwrelay-delta.img" => crate::cwrelay_guest::programs(Kind::BreakDelta),
                "boot-cwrelay-sum.img" => crate::cwrelay_guest::programs(Kind::BreakSum),
                "boot-cwrelay-floor.img" => crate::cwrelay_guest::programs(Kind::BreakFloor),
                "boot-cwrelay-limit.img" => crate::cwrelay_guest::programs(Kind::BreakFirst),
                "boot-cwrelay-hog.img" => crate::cwrelay_guest::programs(Kind::BreakHog),
                "boot-cwrelay-fifo.img" => crate::cwrelay_guest::programs(Kind::Fifo),
                "boot-aws.img" => crate::aws_programs(),
                "boot-aws-qemu.img" => crate::aws_qemu_programs(),
                "boot-net-vz.img" => crate::net::vz_programs(false),
                "boot-net-vz-steps.img" => crate::net::vz_steps_programs(false),
                "boot-net-vz2-steps.img" => crate::net::vz_steps_programs(true),
                "boot-net-vz2.img" | "boot-net-vz2-static.img" => crate::net::vz_programs(true),
                "boot-fast-vz.img" | "boot-fast-vz-static.img" => crate::net::vz_programs(true),
                "boot-fast-vz-steps.img" => crate::net::vz_steps_programs(true),
                "boot-net-curl-steps.img" | "boot-net-tls-steps.img" => {
                    crate::net_curl::steps_programs()
                }
                "boot-net-tls.img" => crate::net_tls::programs(),
                "boot-fast-nginx.img" => {
                    crate::fast_nginx::programs(crate::fast_nginx::Kind::Plain)
                }
                "boot-fast-nginx-crash.img" => {
                    crate::fast_nginx::programs(crate::fast_nginx::Kind::Crash)
                }
                "boot-fast-nginx-steps.img" => {
                    crate::fast_nginx::programs(crate::fast_nginx::Kind::Steps)
                }
                "boot-fast-nginx-vz.img" => {
                    crate::fast_nginx::programs(crate::fast_nginx::Kind::Vz)
                }
                "boot-fast-nginx-vz-steps.img" => {
                    crate::fast_nginx::programs(crate::fast_nginx::Kind::VzSteps)
                }
                "boot-fast-scale.img" => {
                    crate::fast_nginx::programs(crate::fast_nginx::Kind::Scale)
                }
                "boot-fast-switch.img" => {
                    crate::fast_nginx::programs(crate::fast_nginx::Kind::Switch)
                }
                "boot-fast-switch-steps.img" => {
                    crate::fast_nginx::programs(crate::fast_nginx::Kind::SwitchSteps)
                }
                "boot-fast-switch-unbound.img" => {
                    crate::fast_nginx::programs(crate::fast_nginx::Kind::SwitchUnbound)
                }
                "boot-net-bench-switch.img" | "boot-net-bench-trace-switch.img" => {
                    crate::linux_guest::bench_switch_programs()
                }
                "boot-net-bench-trace.img" => crate::linux_guest::bench_programs(),
                "boot-net-bench-trace-fast.img" => crate::linux_guest::bench_fast_programs(),
                "boot-net-bench-switch-profile.img" => {
                    crate::linux_guest::bench_switch_profile_programs()
                }
                "boot-net-bench-switch-pinned.img" => {
                    crate::linux_guest::bench_switch_pinned_programs()
                }
                "boot-fast-switch-vz.img" => {
                    crate::fast_nginx::programs(crate::fast_nginx::Kind::SwitchVz)
                }
                "boot-nginx-probe.img" => crate::nginx_probe::programs(),
                "boot-nginx-probe-steps.img" => crate::nginx_probe::steps_programs(),
                "boot-nginx-cache.img" => crate::nginx_cache::programs(false),
                "boot-nginx-cache-off.img" => crate::nginx_cache::programs(true),
                "boot-nginx-cache-files-24.img" => crate::nginx_cache::files_break_programs(),
                "boot-nginx-bench.img" | "boot-nginx-bench-nobuf.img" => {
                    crate::nginx_bench::programs(false)
                }
                "boot-nginx-bench-vz.img" | "boot-nginx-bench-vz-nobuf.img" => {
                    crate::nginx_bench::programs(true)
                }
                "boot-posix-net-steps.img" => crate::posix_net::steps_programs(),
                "boot-net-probe.img" | "boot-net-probe-static.img" => &crate::net_probe::PROGRAMS,
                "boot-net-probe-its.img" | "boot-net-probe-its-static.img" => {
                    &crate::net_probe::ITS_PROGRAMS
                }
                "boot-net-its.img" => crate::net::its_programs(),
                "boot-net-steps.img" => &crate::net_probe::STEPS_PROGRAMS,
                "boot-net-probe-two.img" => &crate::net_probe::TWO_PROGRAMS,
                "boot-net-steps-two.img" => &crate::net_probe::TWO_STEPS_PROGRAMS,
                "boot-posix-procs-free.img" => &crate::POSIX_FREE_PROGRAMS,
                "boot-posix-procs-free-break.img" => &crate::POSIX_FREE_BREAK_PROGRAMS,
                "boot-posix-procs-free-user.img" => &crate::POSIX_FREE_USER_PROGRAMS,
                "boot-posix-procs-levels.img" => &crate::POSIX_LEVELS_PROGRAMS,
                "boot-posix-procs-levels-break.img" => &crate::POSIX_LEVELS_BREAK_PROGRAMS,
                "boot-posix-procs-levels-router.img" => &crate::POSIX_LEVELS_ROUTER_PROGRAMS,
                "boot-posix-procs-fork-stop.img" => &crate::POSIX_FORK_STOP_BREAK_PROGRAMS,
                "boot-posix-procs-deferred-stop.img" => &crate::POSIX_DEFERRED_STOP_BREAK_PROGRAMS,
                "boot-posix-procs-fork-lock.img" => &crate::POSIX_FORK_LOCK_BREAK_PROGRAMS,
                "boot-posix-procs-clock.img" => &crate::POSIX_CLOCK_BREAK_PROGRAMS,
                "boot-posix-procs-ceiling.img" => &crate::POSIX_CEILING_BREAK_PROGRAMS,
                "boot-posix-procs-locks.img" => &crate::POSIX_LOCKS_PROGRAMS,
                "boot-posix-procs.img"
                | "boot-posix-procs-cwd.img"
                | "boot-posix-procs-kept.img"
                | "boot-posix-procs-places.img"
                | "boot-posix-procs-places-bind.img"
                | "boot-posix-jobs.img" => &crate::POSIX_PROCS_PROGRAMS,
                "boot-posix-procs-users.img" => &crate::POSIX_USERS_PROGRAMS,
                "boot-posix-procs-user-records.img" => &crate::POSIX_USER_RECORDS_BREAK_PROGRAMS,
                "boot-posix-procs-user-loaders.img" => &crate::POSIX_USER_LOADERS_BREAK_PROGRAMS,
                "boot-posix-procs-user-wait.img" => &crate::POSIX_USER_WAIT_BREAK_PROGRAMS,
                "boot-posix-procs-user-loaders-each.img" => {
                    &crate::POSIX_USER_LOADERS_EACH_BREAK_PROGRAMS
                }
                "boot-posix-procs-user-pool.img" => &crate::POSIX_USER_POOL_BREAK_PROGRAMS,
                "boot-sporadic.img" => &crate::SPORADIC_PROGRAMS,
                "boot-sched-recipe.img" => &crate::SCHED_RECIPE_PROGRAMS,
                "boot-sched-recipe-break.img" => &crate::SCHED_RECIPE_BREAK_PROGRAMS,
                "boot-sched-signal.img" => &crate::sched_signal::PROGRAMS,
                "boot-sched-signal-next.img" => &crate::sched_signal::NEXT_PROGRAMS,
                "boot-sched-signal-look.img" => &crate::sched_signal::SECOND_LOOK_PROGRAMS,
                "boot-sched-signal-every.img" => &crate::sched_signal::EVERY_DELIVERY_PROGRAMS,
                "boot-sched-signal-cancel.img" => &crate::sched_signal::CANCEL_PROGRAMS,
                "boot-sched-signal-set.img" => &crate::sched_signal::SET_PROGRAMS,
                "boot-sched-signal-main.img" => &crate::sched_signal::MAIN_ONLY_PROGRAMS,
                "boot-sched-signal-first.img" => &crate::sched_signal::FIRST_PROGRAMS,
                "boot-sched-signal-default.img" => &crate::sched_signal::DEFAULT_PROGRAMS,
                "boot-sched-signal-cpu.img" => &crate::sched_signal::ROUTER_CPU_PROGRAMS,
                "boot-sched-signal-return.img" => &crate::sched_signal::RETURN_PROGRAMS,
                "boot-sched-signal-unlimited.img" => &crate::sched_signal::UNLIMITED_PROGRAMS,
                "boot-sched-signal-zombie.img" => &crate::sched_signal::ZOMBIE_PROGRAMS,
                "boot-sched-signal-heir.img" => &crate::sched_signal::HEIR_PROGRAMS,
                "boot-sched-signal-exit-hook.img" => &crate::sched_signal::NO_EXIT_HOOK_PROGRAMS,
                "boot-sched-signal-hook-swap.img" => &crate::sched_signal::HOOK_SWAP_PROGRAMS,
                "boot-sched-signal-jump.img" => &crate::sched_signal::JUMP_PROGRAMS,
                "boot-sched-signal-last-owner.img" => &crate::sched_signal::LAST_OWNER_PROGRAMS,
                "boot-sched-signal-kept.img" => &crate::sched_signal::KEPT_PROGRAMS,
                "boot-sched-signal-stale.img" => &crate::sched_signal::STALE_PROGRAMS,
                "boot-sched-signal-end-leaves.img" => &crate::sched_signal::END_LEAVES_PROGRAMS,
                "boot-sched-signal-unpaid.img" => &crate::sched_signal::FULL_UNPAID_PROGRAMS,
                "boot-sched-signal-own.img" => &crate::sched_signal::OWN_WAITED_PROGRAMS,
                "boot-sched-signal-jump-keeps.img" => &crate::sched_signal::JUMP_KEEPS_PROGRAMS,
                "boot-sched-signal-end-skips.img" => &crate::sched_signal::END_SKIPS_PROGRAMS,
                "boot-posix-math.img" => &crate::POSIX_MATH_PROGRAMS,
                "boot-posix-park.img" => &crate::POSIX_PARK_PROGRAMS,
                "boot-posix-glob.img" => &crate::POSIX_GLOB_PROGRAMS,
                "boot-posix-fifo.img" => &crate::POSIX_FIFO_PROGRAMS,
                "boot-posix-fifo-steps.img" => &crate::POSIX_FIFO_STEPS_PROGRAMS,
                "boot-posix-fifo-break.img" => &crate::POSIX_FIFO_BREAK_PROGRAMS,
                "boot-posix-lifetimes.img" => &crate::POSIX_LIFETIMES_PROGRAMS,
                "boot-posix-lock-rules.img" => &crate::POSIX_LOCK_LIFECYCLE_PROGRAMS,
                "boot-posix-lock-core.img" => &crate::POSIX_LOCK_CORE_PROGRAMS,
                "boot-posix-lock-pages.img" => &crate::POSIX_LOCK_PAGE_PROGRAMS,
                "boot-posix-lock-fifo.img" => &crate::POSIX_LOCK_FIFO_PROGRAMS,
                "boot-posix-spawn-churn.img" => &crate::POSIX_SPAWN_CHURN_PROGRAMS,
                "boot-posix-spawn-churn-steps.img" => &crate::POSIX_SPAWN_CHURN_STEPS_PROGRAMS,
                "boot-posix-sync.img" => &crate::POSIX_SYNC_PROGRAMS,
                "boot-posix-resources.img" => &crate::POSIX_RESOURCES_PROGRAMS,
                "boot-posix-map.img" => &crate::POSIX_MAP_PROGRAMS,
                "boot-posix-map-big.img" => &crate::POSIX_MAP_BIG_PROGRAMS,
                "boot-posix-so.img" => &crate::POSIX_SO_PROGRAMS,
                "boot-posix-lock-ring.img" => &crate::POSIX_LOCK_RING_PROGRAMS,
                "boot-posix-shares.img" => &crate::POSIX_SHARES_PROGRAMS,
                "boot-posix-native-scopes.img" => &crate::POSIX_NATIVE_SCOPE_PROGRAMS,
                "boot-posix-native-scopes-vz.img" => &crate::POSIX_VZ_NATIVE_SCOPE_PROGRAMS,
                "boot-posix-steps.img" => &crate::POSIX_STEPS_PROGRAMS,
                "boot-posix-tty.img" => &crate::POSIX_TTY_PROGRAMS,
                "boot-posix-tty-steps.img" => &crate::POSIX_TTY_STEPS_PROGRAMS,
                "boot-posix-tty-control-steps.img" => &crate::POSIX_TTY_CONTROL_PROGRAMS,
                "boot-posix-tty-vz.img" => &crate::POSIX_TTY_VZ_PROGRAMS,
                "boot-posix-tty-clones-clock.img"
                | "boot-posix-tty-clones-identity.img"
                | "boot-posix-tty-clones-pipe.img"
                | "boot-posix-tty-clones-terminal.img" => &crate::POSIX_TTY_PROGRAMS,
                "boot-posix-tty-jump-keeps.img" => &crate::POSIX_TTY_JUMP_KEEPS_PROGRAMS,
                "boot-posix-tty-jump-cancels.img" => &crate::POSIX_TTY_JUMP_CANCELS_PROGRAMS,
                "rtbench-posix.img" | "rtbench-posix-short.img" => &crate::RTBENCH_POSIX_PROGRAMS,
                "rtbench-posix-vz.img" => &crate::RTBENCH_POSIX_VZ_PROGRAMS,
                other => panic!("no programs known for {other}"),
            };
            list.iter().map(|p| p.0).collect()
        };
        for image in IMAGES {
            let files = files_of(image);
            let have = programs_of(image);
            for program in programs(&files) {
                assert!(
                    have.contains(&program) || shared_path(program).is_some(),
                    "{image}: {program}"
                );
            }
            // Build and parse each image's real file table, including devices.
            let total = sources(&files).len() as u32;
            let bytes = table(&files, 0, total).unwrap_or_else(|error| panic!("{image}: {error}"));
            Rootfs::parse(&bytes, total).unwrap_or_else(|error| panic!("{image}: {error}"));
            // Every entry has its parent directory in the list.
            for f in &files {
                let parent = &f.path[..f.path.rfind('/').unwrap()];
                assert!(parent.is_empty() || files.iter().any(|d| d.path == parent));
            }
        }
        // The longest path of the probe's list is the longest there is.
        let deep = ramfs().iter().map(|f| f.path.len()).max();
        assert_eq!(deep, Some(bootimg::rootfs::PATH_MAX));
    }

    /// The files of an image of os-test: each suite's directory, the tests
    /// below it as files of their own, and the list of the runner with the
    /// directory a test runs in and its path from there.
    #[test]
    fn an_os_test_image_lists_its_tests_and_their_directories() {
        let tests = [
            ("io/open".to_owned(), vec![1, 2, 3]),
            ("basic/spawn/posix_spawn".to_owned(), vec![4, 5]),
            ("basic/unistd/execl".to_owned(), vec![6]),
        ];
        let mut files = os_test(&tests);
        // The accounts bring /etc, as in an image.
        files.extend(accounts());
        // The directories are listed once, the runner's list is a file.
        let paths: Vec<&str> = files.iter().map(|f| f.path).collect();
        for dir in [
            "/os-test",
            "/os-test/io",
            "/os-test/basic",
            "/os-test/basic/spawn",
            "/os-test/basic/unistd",
        ] {
            assert_eq!(paths.iter().filter(|p| **p == dir).count(), 1, "{dir}");
        }
        let list = files.iter().find(|f| f.path == "/os-test/list").unwrap();
        let Some(Source::Bytes(_, text)) = list.source else {
            panic!("the list is bytes");
        };
        assert_eq!(
            std::str::from_utf8(text).unwrap(),
            "io/open /os-test/io open\n\
             basic/spawn/posix_spawn /os-test/basic spawn/posix_spawn\n\
             basic/unistd/execl /os-test/basic unistd/execl\n"
        );
        // Each test is a file of its own, and the table reads back with
        // the directories above them (it refuses a file without its
        // parent).
        let wanted = sources(&files);
        assert_eq!(wanted.len(), 18);
        let bytes = table(&files, 3, 3 + wanted.len() as u32 + 1).unwrap();
        let read = Rootfs::parse(&bytes, 3 + wanted.len() as u32 + 1).unwrap();
        for path in [
            "/os-test/io/open",
            "/os-test/basic/spawn/posix_spawn",
            "/os-test/basic/unistd/execl",
        ] {
            let entry = read.entry(read.find(path).unwrap() as u32);
            assert_eq!(entry.mode, rootfs::REGULAR | 0o755, "{path}");
        }
        // The check of the runner has its hung test and its quick one, the
        // runner itself twice, so one image file.
        let check = runner_check();
        assert_eq!(sources(&check).len(), 2);
        assert!(table(&check, 3, 6).is_ok());
    }

    /// Every image where POSIX programs run has the device nodes of the
    /// null and the random devices, in a directory `/dev`.
    #[test]
    fn the_images_of_posix_programs_have_the_device_nodes() {
        for name in [
            "boot-ash-dialog.img",
            "boot-vi-dialog.img",
            "boot-pi5.img",
            "boot-doom.img",
            "boot-doom-steps.img",
            "boot-lvgl.img",
            "boot-lvgl-steps.img",
            "boot-posix-procs.img",
            "boot-posix-lifetimes.img",
            "boot-posix-lock-rules.img",
            "boot-posix-lock-core.img",
            "boot-posix-lock-pages.img",
            "boot-posix-lock-fifo.img",
            "boot-posix-spawn-churn.img",
            "boot-posix-spawn-churn-steps.img",
            "boot-posix-sync.img",
            "boot-posix-resources.img",
            "boot-posix-map.img",
            "boot-posix-map-big.img",
            "boot-posix-so.img",
            "boot-posix-lock-ring.img",
            "boot-posix-shares.img",
            "boot-posix-random.img",
            "boot-posix-random-restart.img",
            "boot-posix-random-rejoin.img",
            "boot-posix-random-limit.img",
            "boot-posix-random-rejoin-steps.img",
            "boot-posix-display.img",
            "boot-data-posix.img",
            "boot-data-posix-write.img",
            "boot-data-posix-cap.img",
            "boot-data-posix-full.img",
            "boot-data-posix-crash.img",
            "boot-data-posix-verify.img",
            "boot-data-posix-restart.img",
            "boot-data-posix-throughput.img",
            "boot-data-posix-fast.img",
            "boot-data-posix-atomic.img",
            "boot-data-posix-steps.img",
            "boot-data-posix-cache-fork.img",
            "boot-layer-names.img",
            "boot-layer-steps.img",
            "boot-layer-restart.img",
            "boot-layer-posix.img",
            "boot-layer-ash.img",
            "boot-posix-window.img",
            "boot-window-so.img",
            "boot-window-poll.img",
            "boot-desk-api.img",
            "boot-desk.img",
            "boot-desk-steps.img",
            "boot-desk-manual.img",
            "boot-cxx-probe.img",
            "boot-gles-pbuffer.img",
            "boot-deqp.img",
            "boot-gles-window.img",
            "boot-gles.img",
            "boot-gles-steps.img",
            "boot-wfc.img",
            "boot-wfc-steps.img",
            "boot-wfd.img",
            "boot-wfd-steps.img",
            "boot-pkg-slot.img",
            "boot-pkg-slot-break.img",
            "boot-display.img",
            "boot-posix-pty.img",
            "boot-posix-steps.img",
            "rtbench-posix.img",
            "rtbench-posix-vz.img",
            "rtbench-posix-short.img",
        ] {
            let files = files_of(name);
            for path in [
                "/dev",
                "/dev/pts",
                "/dev/shm",
                "/dev/null",
                "/dev/zero",
                "/dev/full",
                "/dev/random",
                "/dev/urandom",
            ] {
                assert_eq!(
                    files.iter().filter(|f| f.path == path).count(),
                    1,
                    "{name} {path}"
                );
            }
        }
        let os_test = os_test(&[]);
        for path in [
            "/dev",
            "/dev/pts",
            "/dev/shm",
            "/dev/null",
            "/dev/zero",
            "/dev/full",
            "/dev/random",
            "/dev/urandom",
        ] {
            assert!(os_test.iter().any(|f| f.path == path), "os-test {path}");
        }
    }

    /// A variant is a file of its own, its data segment grown; bytes of the
    /// list are a file of their own too.
    #[test]
    fn variants_and_bytes_are_files_of_their_own() {
        let list = procs();
        let wanted = sources(&list);
        let names: Vec<String> = wanted.iter().map(Source::file_name).collect();
        assert!(names.contains(&"posix-procs.elf".to_string()));
        assert!(names.contains(&"posix-procs-setid.elf".to_string()));
        assert!(names.contains(&"setid-junk".to_string()));
        assert!(names.iter().all(|n| n.len() <= bootimg::NAME_MAX));
        // A file of 56-byte headers: one writable segment of 0x100 bytes.
        let mut elf = vec![0; 64 + 56];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        elf[68..72].copy_from_slice(&6u32.to_le_bytes());
        elf[104..112].copy_from_slice(&0x100u64.to_le_bytes());
        let big = Source::Variant {
            program: "p",
            tag: "big",
            extra: 0x1000,
        };
        let grown = big.bytes(|_| Ok(elf.clone())).unwrap();
        assert_eq!(
            u64::from_le_bytes(grown[104..112].try_into().unwrap()),
            0x1100
        );
        assert!(Source::Bytes("x", b"y").bytes(|_| Err("no".into())).is_ok());
    }

    /// Fails if the notice of the ENA driver is left out of the files an image with
    /// `netd` holds: the BSD-3-Clause text must go with the binary.
    #[test]
    fn the_notice_of_the_ena_driver_is_a_file_of_the_system_with_its_text() {
        let files = ena_notice();
        let f = files.iter().find(|f| f.path == ENA_NOTICE).unwrap();
        let Some(Source::Bytes(_, bytes)) = &f.source else {
            panic!("the notice is bytes");
        };
        let text = std::str::from_utf8(bytes).unwrap();
        assert!(text.contains("BSD 3-Clause") && text.contains("Redistributions in binary form"));
        assert!(is_system(ENA_NOTICE));
        // The directories come before the file.
        let at = |p: &str| files.iter().position(|f| f.path == p).unwrap();
        assert!(at("/usr/share/licenses/stafeto") < at(ENA_NOTICE));
    }
}
