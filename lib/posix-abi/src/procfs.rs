// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `/proc` for the programs that read it (BusyBox `ps`): read only, in the
//! shape Linux gives it, and made from the process service's List.
//!
//! The directory `/proc` is a directory of the image. What lies under it
//! has no file in the file service: `/proc/<pid>/stat`, `statm`, `cmdline`
//! and `status`, and `/proc/uptime`, `stat`, `meminfo`, `cpuinfo` and `loadavg` are
//! text made at the open of the path and
//! handed over as the read end of a pipe whose write end is closed, so the
//! descriptor reads, polls, is inherited and closes like any other; the
//! listing of `/proc` (`getdents`) names the live PIDs, and `stat` of
//! `/proc/<pid>` gives the directory of a process, owned by its effective
//! user. A path to open for writing, or to create, is EROFS.
//!
//! `/proc/mounts` lists the mounted file systems in the shape Linux gives
//! them (`getmntent` reads it, for `df`). A path reaches `/proc` by its
//! absolute form: the current directory and the dots and slashes of the
//! path are applied first (`absolute`), so `./proc/1` from `/` and
//! `/etc/../proc/1` name the same node as `/proc/1`.

use crate::constants::{EINVAL, EIO, EMFILE, ENOENT, O_ACCMODE, O_CREAT, O_DIRECTORY, O_TRUNC};
use core::fmt::Write;
use proto_fs::{NodeInfo, Timestamp};
use proto_process::Listing;

const EROFS: i32 = 30;
const ENOTDIR: i32 = 20;
const EISDIR: i32 = 21;
/// Processes the service lists, at most.
const PROCESSES: usize = proto_process::RECORDS;
/// The device number `stat` gives for the nodes of `/proc` (the ASCII of
/// "proc").
const DEVICE: u64 = 0x7072_6f63;

/// What a path under `/proc` names.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Node {
    /// `/proc/<pid>`.
    Process(u32),
    /// `/proc/<pid>/stat`, `statm`, `cmdline` or `status`.
    File(u32, File),
    /// `/proc/<pid>/task`.
    TaskDir(u32),
    /// `/proc/<pid>/task/<tid>`, the thread of place `n` (its number is the
    /// PID plus `n`).
    Task(u32, u32),
    /// `/proc/<pid>/task/<tid>/stat` and the rest.
    TaskFile(u32, u32, File),
    /// `/proc/uptime`.
    Uptime,
    /// `/proc/stat`.
    SystemStat,
    /// `/proc/cpuinfo`.
    Cpuinfo,
    /// `/proc/meminfo`.
    Meminfo,
    /// `/proc/loadavg`.
    Loadavg,
    /// The time budgets of the services and their overruns (#1723).
    Budgets,
    /// `/proc/mounts`.
    Mounts,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum File {
    Stat,
    Cmdline,
    Status,
    Statm,
}

impl Node {
    /// Whether the node is a directory.
    fn is_directory(&self) -> bool {
        matches!(self, Node::Process(_) | Node::TaskDir(_) | Node::Task(..))
    }

    /// The node as a number and a PID (`from_code` is the inverse), for the
    /// descriptor an exec carries.
    fn code(&self) -> (u32, u32) {
        match *self {
            Node::Process(pid) => (1, pid),
            Node::Uptime => (2, 0),
            Node::SystemStat => (3, 0),
            Node::Cpuinfo => (4, 0),
            Node::Meminfo => (5, 0),
            Node::Loadavg => (6, 0),
            Node::Mounts => (7, 0),
            Node::Budgets => (13, 0),
            Node::File(pid, file) => (8 + file as u32, pid),
            Node::TaskDir(pid) => (12, pid),
            Node::Task(pid, n) => (16 + n, pid),
            Node::TaskFile(pid, n, file) => (128 + n * 4 + file as u32, pid),
        }
    }

    fn from_code(code: u32, pid: u32) -> Option<Node> {
        Some(match code {
            1 => Node::Process(pid),
            2 => Node::Uptime,
            3 => Node::SystemStat,
            4 => Node::Cpuinfo,
            5 => Node::Meminfo,
            6 => Node::Loadavg,
            13 => Node::Budgets,
            7 => Node::Mounts,
            8 => Node::File(pid, File::Stat),
            9 => Node::File(pid, File::Cmdline),
            10 => Node::File(pid, File::Status),
            11 => Node::File(pid, File::Statm),
            12 => Node::TaskDir(pid),
            16..=79 => Node::Task(pid, code - 16),
            128..=383 => Node::TaskFile(
                pid,
                (code - 128) / 4,
                match (code - 128) % 4 {
                    0 => File::Stat,
                    1 => File::Cmdline,
                    2 => File::Status,
                    _ => File::Statm,
                },
            ),
            _ => return None,
        })
    }
}

/// The node a path under `/proc` names, if it is one of these. The path is
/// absolute and the part after "/proc/" is not empty.
fn parse(path: &[u8]) -> Option<Node> {
    let rest = path.strip_prefix(b"/proc/")?;
    let rest = rest.strip_suffix(b"/").unwrap_or(rest);
    if rest == b"uptime" {
        return Some(Node::Uptime);
    }
    if rest == b"mounts" {
        return Some(Node::Mounts);
    }
    if rest == b"stat" {
        return Some(Node::SystemStat);
    }
    if rest == b"cpuinfo" {
        return Some(Node::Cpuinfo);
    }
    if rest == b"meminfo" {
        return Some(Node::Meminfo);
    }
    if rest == b"loadavg" {
        return Some(Node::Loadavg);
    }
    if rest == b"budgets" {
        return Some(Node::Budgets);
    }
    let (number, tail) = match rest.iter().position(|&b| b == b'/') {
        Some(at) => (&rest[..at], Some(&rest[at + 1..])),
        None => (rest, None),
    };
    if number.is_empty() || number.len() > 10 || !number.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let pid = core::str::from_utf8(number).ok()?.parse::<u32>().ok()?;
    match tail {
        None => Some(Node::Process(pid)),
        Some(name) => {
            // `task`, `task/<tid>` and `task/<tid>/<file>`: a thread's
            // number is the PID plus the place of the thread (the main
            // thread's is the PID); htop reads the statistics there.
            let Some(rest) = name.strip_prefix(b"task") else {
                return file_named(name).map(|file| Node::File(pid, file));
            };
            if rest.is_empty() || rest == b"/" {
                return Some(Node::TaskDir(pid));
            }
            let rest = rest.strip_prefix(b"/")?;
            let (tid, file) = match rest.iter().position(|&b| b == b'/') {
                Some(at) => (&rest[..at], Some(&rest[at + 1..])),
                None => (rest, None),
            };
            if tid.is_empty() || tid.len() > 10 || !tid.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let tid = core::str::from_utf8(tid).ok()?.parse::<u32>().ok()?;
            let n = tid.checked_sub(pid).filter(|n| *n < 64)?;
            match file {
                None | Some(b"") => Some(Node::Task(pid, n)),
                Some(name) => file_named(name).map(|file| Node::TaskFile(pid, n, file)),
            }
        }
    }
}

/// The file of a process `name` names, if it is one of these.
fn file_named(name: &[u8]) -> Option<File> {
    match name {
        b"stat" => Some(File::Stat),
        b"cmdline" => Some(File::Cmdline),
        b"status" => Some(File::Status),
        b"statm" => Some(File::Statm),
        _ => None,
    }
}

/// Whether a path is under `/proc` (not `/proc` itself, with or without a
/// slash at its end: the image's directory serves those).
pub fn is_under(path: &[u8]) -> bool {
    path.len() > b"/proc/".len() && path.starts_with(b"/proc/")
}

/// A path in its absolute form: made against the current directory, then
/// simplified (`posix_path::simplify`).
pub struct Absolute {
    bytes: [u8; crate::names::MAX_PATH + 1],
    length: usize,
    /// Whether the text began under `/proc` before it was simplified: `/proc` is then where a `..`
    /// of a process's directory leads. Any other text that ends there has parts the services walk.
    from_proc: bool,
}

impl Absolute {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }

    /// Whether the path names a node under `/proc`.
    pub fn is_under(&self) -> bool {
        is_under(self.bytes())
    }

    /// Whether the path is the directory `/proc` itself.
    pub fn is_proc(&self) -> bool {
        matches!(self.bytes(), b"/proc" | b"/proc/")
    }

    /// Whether the path leads from a directory under `/proc` back to `/proc`.
    pub fn is_back_at_proc(&self) -> bool {
        self.from_proc && self.is_proc()
    }
}

/// The absolute form of `path`, if it can be made (an empty path, a path
/// too long or one with a NUL byte has none: the file service answers it).
pub fn absolute(path: &[u8]) -> Option<Absolute> {
    let resolved =
        crate::shared::with_files(|files| files.resolve(path).map_err(crate::error)).ok()?;
    let mut out = Absolute {
        bytes: [0; crate::names::MAX_PATH + 1],
        length: 0,
        // `resolve` has applied a `..` that leaves `/proc`: the text it got says where it began.
        from_proc: is_under(resolved.as_bytes())
            || if path.first() == Some(&b'/') {
                is_under(path)
            } else {
                crate::shared::with_files(|files| Ok(is_under(files.cwd()))).ok()?
            },
    };
    out.length = posix_path::simplify(resolved.as_bytes(), &mut out.bytes);
    Some(out)
}

/// The process `pid` in the service's table: its record is `pid % RECORDS`,
/// and the first live record from that index is the record itself when it
/// is live, so one request answers.
fn find(pid: u32) -> Result<Listing, i32> {
    let (_, found, _) = crate::process::list(pid % PROCESSES as u32)?;
    found.filter(|l| l.pid == pid).ok_or(ENOENT)
}

/// The live PIDs, in the order of the table: how many went into `pids`.
pub fn pids(pids: &mut [u32; PROCESSES]) -> Result<usize, i32> {
    let (mut cursor, mut count) = (0, 0);
    loop {
        let (next, found, _) = crate::process::list(cursor)?;
        if let Some(listing) = found
            && count < PROCESSES
        {
            pids[count] = listing.pid;
            count += 1;
        }
        match next {
            Some(next) => cursor = next,
            None => return Ok(count),
        }
    }
}

/// The text in a buffer of the caller's.
struct Text<'a> {
    bytes: &'a mut [u8],
    len: usize,
}

/// The most bytes a short path or line holds.
const PATH_TEXT: usize = 2048;

impl Write for Text<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let room = self.bytes.len() - self.len;
        let n = s.len().min(room);
        self.bytes[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

impl<'a> Text<'a> {
    fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes, len: 0 }
    }

    fn push(&mut self, bytes: &[u8]) {
        let room = self.bytes.len() - self.len;
        let n = bytes.len().min(room);
        self.bytes[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
    }
}

fn name_of(l: &Listing) -> &str {
    let end = l.name.iter().position(|&b| b == 0).unwrap_or(l.name.len());
    match core::str::from_utf8(&l.name[..end]) {
        Ok(name) if !name.is_empty() => name,
        _ => "?",
    }
}

fn state_letter(l: &Listing) -> char {
    match l.state {
        1 => 'T',
        2 => 'Z',
        3 => 'S',
        _ => 'R',
    }
}

/// The state as the line `State:` of Linux's `status` has it.
fn state_text(l: &Listing) -> &'static str {
    match l.state {
        1 => "T (stopped)",
        2 => "Z (zombie)",
        3 => "S (sleeping)",
        _ => "R (running)",
    }
}

/// The bytes of a page, as Linux counts `statm` and `rss`.
const PAGE: u64 = 4096;

/// What the whole table of processes comes to.
struct Totals {
    /// Live processes.
    processes: u32,
    /// Those not stopped or ended.
    running: u32,
    /// The highest PID of a live process.
    last_pid: u32,
    /// The time all processes ran, those that ended included, in hundredths
    /// of a second: it only grows.
    busy: u64,
}

fn totals() -> Result<Totals, i32> {
    let mut t = Totals {
        processes: 0,
        running: 0,
        last_pid: 0,
        busy: 0,
    };
    let (mut cursor, mut live) = (0, 0u64);
    loop {
        let (next, found, pool) = crate::process::list(cursor)?;
        if let Some(l) = found {
            t.processes += 1;
            if l.state == 0 {
                t.running += 1;
            }
            t.last_pid = t.last_pid.max(l.pid);
            // The time of a zombie is in the pool's account already.
            if l.state != 2 {
                live = live.saturating_add(l.ticks);
            }
        }
        match next {
            Some(next) => cursor = next,
            None => {
                // The pool of the last reply is the latest: a process that
                // ended while the table was read is counted there.
                let all = live.saturating_add(pool.retired);
                t.busy = rt::time::ticks_to_ns(all) / 10_000_000;
                return Ok(t);
            }
        }
    }
}

/// The calendar second the machine started: now less `up` seconds, 0 where
/// the clock cannot be read.
fn boot_time(up: u64) -> u64 {
    crate::clock::gettime(crate::clock::CLOCK_REALTIME)
        .ok()
        .and_then(|now| u64::try_from(now.seconds).ok())
        .map_or(0, |now| now.saturating_sub(up))
}

/// The terminal as Linux's tty_nr: the console is device 5,1, a PTY 136,n.
fn tty_nr(l: &Listing) -> u32 {
    match l.tty {
        0 => 0,
        1 => (5 << 8) | 1,
        n => (136 << 8) | ((n - 2) & 0xff),
    }
}

/// Whether the place `n` of the threads of `l` holds a live thread (a
/// process whose layer set no mask has its main thread alone).
fn thread_lives(l: &Listing, n: u32) -> bool {
    let mask = if l.threads == 0 { 1 } else { l.threads };
    n < 64 && mask >> n & 1 != 0
}

/// How many threads the process of `l` has.
fn thread_count(l: &Listing) -> u32 {
    if l.threads == 0 {
        1
    } else {
        l.threads.count_ones()
    }
}

/// The text of the file `kind` of the process of `l`, for the thread
/// `tid` (the main thread's number is the PID). The state and the times
/// are the process's: the service sees the main thread alone.
fn render(text: &mut Text, l: &Listing, kind: File, tid: u32) {
    match kind {
        File::Stat => {
            // pid (comm) state ppid pgrp session tty_nr tpgid flags
            // minflt cminflt majflt cmajflt utime stime cutime cstime
            // priority nice num_threads itrealvalue starttime vsize rss
            // and the 28 fields after it as Linux has them (rsslim,
            // the addresses, the signal sets, exit_signal 17,
            // processor and so on), which htop reads one by one.
            let _ = writeln!(
                text,
                "{} ({}) {} {} {} {} {} {} 0 0 0 0 0 {} 0 0 0 {} {} {} 0 0 {} {} \
                 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 {} 0 0 0 0 0 0 0 0 0 0 0 0 0",
                tid,
                name_of(l),
                state_letter(l),
                l.parent,
                l.pgid,
                l.sid,
                tty_nr(l),
                l.pgid,
                // utime in clock ticks of 100 a second: all the time
                // is user time.
                rt::time::ticks_to_ns(l.ticks) / 10_000_000,
                20 + l.nice,
                l.nice,
                thread_count(l),
                l.memory,
                l.memory / PAGE,
                l.cpu,
            );
        }
        File::Statm => {
            // size resident shared text lib data dt, in pages: all
            // the memory charged to the process is resident.
            let pages = l.memory / PAGE;
            let _ = writeln!(text, "{pages} {pages} 0 0 0 {pages} 0");
        }
        File::Cmdline => {
            // The name the program has; nothing for a process that
            // was not started from a file.
            if l.name[0] != 0 {
                let end = l.name.iter().position(|&b| b == 0).unwrap_or(l.name.len());
                text.push(&l.name[..end]);
                text.push(&[0]);
            }
        }
        File::Status => {
            let _ = write!(
                text,
                "Name:\t{}\nState:\t{}\nTgid:\t{}\nPid:\t{}\nPPid:\t{}\nTracerPid:\t0\n\
                 Uid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\n\
                 VmSize:\t{:8} kB\nVmRSS:\t{:8} kB\nThreads:\t{}\n",
                name_of(l),
                state_text(l),
                l.pid,
                tid,
                l.parent,
                l.uid,
                l.euid,
                l.euid,
                l.euid,
                l.gid,
                l.egid,
                l.egid,
                l.egid,
                l.memory >> 10,
                l.memory >> 10,
                thread_count(l),
            );
        }
    }
}

/// The pages the text of `node` may take: the files with a part for each CPU
/// pass one page from about 16 CPUs on, and `/proc/budgets` with a full table of
/// budgets passes one.
fn pages_of(node: &Node) -> usize {
    match node {
        Node::SystemStat | Node::Cpuinfo => 4,
        Node::Budgets => posix_fs::budgets::PAGES,
        _ => 1,
    }
}

/// The time of each CPU into `rows`, from the kernel's count of it (user,
/// system, idle). Without that count (a CPU it does not tell) the one row is
/// CPU 0: the time the processes ran (`busy`) is its user time and the rest
/// of the `up` hundredths since the start is idle.
fn cpu_rows(
    rows: &mut [crate::cpus::Times; u64::BITS as usize],
    up: u64,
    busy: u64,
) -> &[crate::cpus::Times] {
    let cpus = crate::cpus::count();
    let known = (0..cpus)
        .map(|i| crate::cpus::times(i).map(|row| rows[i] = row))
        .all(|row| row.is_some());
    if known {
        return &rows[..cpus];
    }
    rows[0] = crate::cpus::Times {
        user: busy,
        system: 0,
        idle: up.saturating_sub(busy),
    };
    &rows[..1]
}

/// The text of `/proc/budgets` (`posix_fs::budgets`), the rows in the order of the system's
/// table.
fn budgets_text(text: &mut Text<'_>) -> Result<(), i32> {
    let _ = text.write_str(posix_fs::budgets::HEADER);
    let mut cursor = Some(0);
    while let Some(at) = cursor {
        let (next, row) = crate::process::system_budget(at)?;
        if let Some(b) = row {
            let _ = posix_fs::budgets::line(text, &b);
        }
        cursor = next;
    }
    Ok(())
}

/// The text of `node` into `out`: its length.
fn content(node: &Node, out: &mut [u8]) -> Result<usize, i32> {
    let mut text = Text::new(out);
    match *node {
        Node::Uptime => {
            let ns = rt::time::ticks_to_ns(rt::time::now());
            let up = ns / 10_000_000;
            let busy = totals().map_or(0, |t| t.busy);
            // The second number is the idle time summed over the CPUs, as
            // Linux counts it: it grows by up to a second a second for each.
            let mut rows = [crate::cpus::Times::default(); u64::BITS as usize];
            let idle = posix_fs::cpus::idle(cpu_rows(&mut rows, up, busy));
            let _ = writeln!(
                text,
                "{}.{:02} {}.{:02}",
                ns / 1_000_000_000,
                up % 100,
                idle / 100,
                idle % 100
            );
        }
        Node::SystemStat => {
            let t = totals()?;
            let up = rt::time::ticks_to_ns(rt::time::now()) / 10_000_000;
            // user nice system idle iowait irq softirq steal guest guest_nice
            // in hundredths of a second. Each CPU has a line of its own; the
            // line of the sum comes first.
            let mut rows = [crate::cpus::Times::default(); u64::BITS as usize];
            let rows = cpu_rows(&mut rows, up, t.busy);
            let _ = posix_fs::cpus::stat(&mut text, rows);
            let _ = write!(
                text,
                "intr 0\nctxt 0\nbtime {}\nprocesses {}\nprocs_running {}\nprocs_blocked 0\n",
                boot_time(up / 100),
                t.last_pid,
                t.running,
            );
        }
        Node::Cpuinfo => {
            let _ = posix_fs::cpus::cpuinfo(&mut text, crate::cpus::count());
        }
        Node::Meminfo => {
            let pool = crate::process::list(0)?.2;
            let (total, free) = (pool.total >> 10, pool.free >> 10);
            let _ = write!(
                text,
                "MemTotal:       {total:8} kB\nMemFree:        {free:8} kB\nMemAvailable:   {free:8} kB\n\
                 Buffers:        {z:8} kB\nCached:         {z:8} kB\nSwapCached:     {z:8} kB\n\
                 SwapTotal:      {z:8} kB\nSwapFree:       {z:8} kB\nShmem:          {z:8} kB\n",
                z = 0
            );
        }
        Node::Loadavg => {
            let t = totals()?;
            // The averages of the run queue are not kept (the layer does
            // not see the scheduler's queue): 0.00 for each of the three.
            let _ = writeln!(
                text,
                "0.00 0.00 0.00 {}/{} {}",
                t.running.max(1),
                t.processes,
                t.last_pid
            );
        }
        Node::File(pid, kind) => {
            let l = find(pid)?;
            render(&mut text, &l, kind, l.pid);
        }
        Node::TaskFile(pid, n, kind) => {
            let l = find(pid)?;
            if !thread_lives(&l, n) {
                return Err(ENOENT);
            }
            render(&mut text, &l, kind, l.pid + n);
        }
        Node::Budgets => budgets_text(&mut text)?,
        Node::Mounts => {
            mounts_text(&mut text);
        }
        Node::Process(_) | Node::TaskDir(_) | Node::Task(..) => return Err(EINVAL),
    }
    Ok(text.len)
}

/// `/proc/mounts`: the root is the file service's, or on the layered root the layers over the
/// data volume, where the file service keeps /tmp; the data volume is at /data unless the image
/// has no data service or the service has no volume (`data::present` asks, and takes a session
/// when the program has none; a service that cannot be reached now is listed); /proc is this.
fn mounts_text(text: &mut Text) {
    let layered = matches!(
        crate::layer::route(crate::names::AT_FDCWD, b"/"),
        Ok(Some(_))
    );
    let root = if layered {
        "overlay / overlay rw 0 0\n"
    } else {
        "ramfs / ramfs rw 0 0\n"
    };
    let _ = text.write_str(root);
    if crate::data::present() {
        let _ = text.write_str("datafs /data datafs rw,nosuid 0 0\n");
    }
    if layered {
        let _ = text.write_str("ramfs /tmp ramfs rw 0 0\n");
    }
    let _ = text.write_str("proc /proc proc ro 0 0\n");
}

/// The descriptions of the open files and directories of `/proc` (the
/// `Target::Proc` of a descriptor): one for each descriptor that `open`
/// made, shared by the duplicates of it. A file keeps the text made at its
/// open in pages of the heap, which the last `close` gives back; a directory
/// of a process keeps the PID. Nothing is held by a service. `fork` copies
/// the table with the memory (the child's offsets are its own from then);
/// `exec` carries the node and the offset (`inherit`), and the new image
/// makes the text again at its first read.
const DESCRIPTIONS: usize = 64;

#[derive(Clone, Copy)]
struct Description {
    node: Node,
    /// Where the next read starts; for a directory, where the next
    /// `posix_getdents` does.
    offset: u64,
    /// The text: its page in the heap (0 until it is made) and its length.
    page: usize,
    len: usize,
}

struct Table {
    lock: posix_sync::OwnWord,
    slots: core::cell::UnsafeCell<[Option<Description>; DESCRIPTIONS]>,
}

// SAFETY: `lock` guards `slots`.
unsafe impl Sync for Table {}

static TABLE: Table = Table {
    lock: posix_sync::OwnWord::new(0),
    slots: core::cell::UnsafeCell::new([None; DESCRIPTIONS]),
};

/// The table of descriptions held, in a section of the layer (a handler of
/// a signal runs after it, never inside it, so that it can open a file of
/// `/proc` while the code it interrupted opened another).
fn with_table<R>(run: impl FnOnce(&mut [Option<Description>; DESCRIPTIONS]) -> R) -> R {
    use core::sync::atomic::Ordering;
    posix_sync::enter();
    while !TABLE.lock.take(0, 1) {
        TABLE.lock.wait(1);
    }
    // SAFETY: the lock gives this borrow alone.
    let result = run(unsafe { &mut *TABLE.slots.get() });
    TABLE.lock.store(0, Ordering::Release);
    TABLE.lock.wake(u32::MAX);
    posix_sync::leave();
    result
}

/// # Safety
/// The fork child's sole thread, before any use of `/proc`.
pub unsafe fn after_fork() {
    TABLE.lock.store(0, core::sync::atomic::Ordering::Relaxed);
}

/// A free description for `description`: its number.
fn take(description: Description) -> Result<u32, i32> {
    posix_fs::set_proc_release(release);
    with_table(|slots| {
        let at = slots.iter().position(Option::is_none).ok_or(EMFILE)?;
        slots[at] = Some(description);
        Ok(at as u32)
    })
}

/// The last descriptor of description `id` closed: its page goes back.
fn release(id: u32) {
    let gone = with_table(|slots| slots.get_mut(id as usize).and_then(Option::take));
    if let Some(description) = gone
        && description.page != 0
    {
        free_text(&description.node, description.page);
    }
}

/// The text of `node` in pages of the heap: the page and the length.
fn make_text(node: &Node) -> Result<(usize, usize), i32> {
    let size = pages_of(node) * PAGE as usize;
    let page = crate::allocation::map_pages(size).map_err(|_| crate::constants::ENOMEM)?;
    // SAFETY: the pages are the heap's, fresh, given to this caller alone.
    let out = unsafe { core::slice::from_raw_parts_mut(page.as_ptr(), size) };
    match content(node, out) {
        Ok(len) => Ok((page.as_ptr() as usize, len)),
        Err(e) => {
            free_text(node, page.as_ptr() as usize);
            Err(e)
        }
    }
}

/// The pages `make_text` gave for `node` go back.
fn free_text(node: &Node, page: usize) {
    if let Some(pointer) = core::ptr::NonNull::new(page as *mut u8) {
        // SAFETY: the pages came from `map_pages` with this size and nothing
        // reads them now.
        unsafe { crate::allocation::unmap_pages(pointer, pages_of(node) * PAGE as usize) };
    }
}

/// Description `id` with the text of its file made (a file of the exec made
/// has none until now).
fn text_of(id: u32) -> Result<(), i32> {
    let node = with_table(|slots| {
        slots
            .get(id as usize)
            .copied()
            .flatten()
            .map(|d| (d.node, d.page != 0))
    })
    .ok_or(crate::constants::EBADF)?;
    if node.1 {
        return Ok(());
    }
    if node.0.is_directory() {
        return Err(EISDIR);
    }
    let (page, len) = make_text(&node.0)?;
    let kept = with_table(|slots| match slots.get_mut(id as usize) {
        Some(Some(d)) if d.page == 0 => {
            d.page = page;
            d.len = len;
            true
        }
        _ => false,
    });
    if !kept {
        free_text(&node.0, page);
    }
    Ok(())
}

/// A read of description `id`: up to `out.len()` bytes from its offset;
/// EISDIR for a directory.
pub fn read(id: u32, out: &mut [u8]) -> Result<usize, i32> {
    text_of(id)?;
    with_table(|slots| {
        let d = slots
            .get_mut(id as usize)
            .and_then(Option::as_mut)
            .ok_or(crate::constants::EBADF)?;
        let start = usize::try_from(d.offset).unwrap_or(usize::MAX).min(d.len);
        let n = out.len().min(d.len - start);
        // SAFETY: the page holds `len` bytes and stays until the last close.
        let text = unsafe { core::slice::from_raw_parts(d.page as *const u8, d.len) };
        out[..n].copy_from_slice(&text[start..start + n]);
        d.offset += n as u64;
        Ok(n)
    })
}

/// lseek of description `id` (`whence` 0, 1 or 2); EINVAL for a negative
/// result. A directory has no end to measure from.
pub fn seek(id: u32, offset: i64, whence: i32) -> Result<i64, i32> {
    let directory = with_table(|slots| {
        slots
            .get(id as usize)
            .copied()
            .flatten()
            .map(|d| d.node.is_directory())
    })
    .ok_or(crate::constants::EBADF)?;
    if !directory {
        text_of(id)?;
    }
    with_table(|slots| {
        let d = slots
            .get_mut(id as usize)
            .and_then(Option::as_mut)
            .ok_or(crate::constants::EBADF)?;
        let base = match whence {
            0 => 0,
            1 => i64::try_from(d.offset).map_err(|_| EINVAL)?,
            2 if !directory => d.len as i64,
            _ => return Err(EINVAL),
        };
        let at = base
            .checked_add(offset)
            .filter(|at| *at >= 0)
            .ok_or(EINVAL)?;
        d.offset = at as u64;
        Ok(at)
    })
}

/// The information `fstat` gives of description `id`.
pub fn description_stat(id: u32) -> Result<NodeInfo, i32> {
    let node = with_table(|slots| slots.get(id as usize).copied().flatten().map(|d| d.node))
        .ok_or(crate::constants::EBADF)?;
    stat_node(&node)
}

/// The directory of `/proc` that description `id` is, if it is one.
pub fn directory_of(id: u32) -> Option<Dir> {
    with_table(
        |slots| match slots.get(id as usize).copied().flatten()?.node {
            Node::Process(pid) => Some(Dir::Process(pid)),
            Node::TaskDir(pid) => Some(Dir::Tasks(pid)),
            Node::Task(pid, n) => Some(Dir::Task(pid, n)),
            _ => None,
        },
    )
}

/// A directory of a process under `/proc`: `/proc/<pid>`, its `task`, and
/// `task/<tid>` of the thread of place `n`.
#[derive(Clone, Copy)]
pub enum Dir {
    Process(u32),
    Tasks(u32),
    Task(u32, u32),
}

/// The path of directory description `id` (`fchdir`): ENOTDIR for a file, ENOENT when the process
/// or the thread is gone.
pub fn directory_path(id: u32, out: &mut [u8]) -> Result<usize, i32> {
    let directory = directory_of(id).ok_or(crate::constants::ENOTDIR)?;
    let mut text = Text::new(out);
    let _ = match directory {
        Dir::Process(pid) => write!(text, "/proc/{pid}"),
        Dir::Tasks(pid) => write!(text, "/proc/{pid}/task"),
        Dir::Task(pid, n) => write!(text, "/proc/{pid}/task/{}", pid + n),
    };
    let length = text.len;
    stat(&out[..length])?;
    Ok(length)
}

/// The offset of directory description `id`, and its set (`posix_getdents`).
pub fn directory_offset(id: u32, set: Option<u64>) -> Result<u64, i32> {
    with_table(|slots| {
        let d = slots
            .get_mut(id as usize)
            .and_then(Option::as_mut)
            .ok_or(crate::constants::EBADF)?;
        if let Some(offset) = set {
            d.offset = offset;
        }
        Ok(d.offset)
    })
}

/// What an exec carries of a description: the node as a number of the
/// node, the PID and the offset; `inherit` makes it again.
pub fn carried(id: u32) -> Option<(u32, u32, u32)> {
    with_table(|slots| {
        let d = slots.get(id as usize).copied().flatten()?;
        let (code, pid) = d.node.code();
        Some((code, pid, u32::try_from(d.offset).unwrap_or(u32::MAX)))
    })
}

/// A description of what `carried` gave, in the new image: its number.
pub fn inherit(code: u32, pid: u32, offset: u32) -> Option<u32> {
    let node = Node::from_code(code, pid)?;
    take(Description {
        node,
        offset: u64::from(offset),
        page: 0,
        len: 0,
    })
    .ok()
}

/// Opens a path under `/proc`: a description of the layer holding the text
/// of the file, or the PID of a directory of a process, and the lowest free
/// descriptor for it. ENOENT for a name that is none of those above or a
/// process that is gone, EROFS to write or create, ENOTDIR for a directory
/// flag on a file.
pub fn open(path: &[u8], flags: i32) -> Result<i32, i32> {
    let node = parse(path).ok_or(ENOENT)?;
    if path.ends_with(b"/") && !node.is_directory() {
        stat(path)?;
    }
    if flags & O_ACCMODE != 0 || flags & (O_CREAT | O_TRUNC) != 0 {
        return Err(EROFS);
    }
    let (page, len) = if node.is_directory() {
        // The directory of a process or of its threads: only the node is
        // kept; a thread that is gone has no directory.
        stat_node(&node)?;
        (0, 0)
    } else if flags & O_DIRECTORY != 0 {
        return Err(ENOTDIR);
    } else {
        make_text(&node)?
    };
    let id = match take(Description {
        node,
        offset: 0,
        page,
        len,
    }) {
        Ok(id) => id,
        Err(errno) => {
            if page != 0 {
                free_text(&node, page);
            }
            return Err(errno);
        }
    };
    let inserted = crate::shared::growing(|files| {
        files
            .insert_proc(id, crate::descriptor_flags(flags))
            .map_err(crate::shared::page_error)
    });
    match inserted {
        Ok(fd) => Ok(fd as i32),
        Err(errno) => {
            release(id);
            Err(errno)
        }
    }
}

/// The path of `name` read against the directory descriptor `dirfd`, when the
/// descriptor is one of `/proc`: the description of a directory of a process
/// (`open`) gives `/proc/<pid>/<name>`, and the directory `/proc` itself (a
/// directory of the image: the node that `stat` of `/proc` names) gives
/// `/proc/<name>`. The programs that walk `/proc` with `openat` (htop) open
/// a process's files this way. `None` for an absolute name, any other
/// descriptor and a path too long.
pub fn relative(dirfd: i32, name: &[u8]) -> Option<Absolute> {
    let mut bytes = [0; PATH_TEXT];
    let length = joined(dirfd, name, &mut bytes)?;
    absolute(&bytes[..length]).filter(Absolute::is_under)
}

/// The path of `name` read against a directory of a process when it comes out of the nodes under
/// `/proc` (`..` to `/proc`, `../..` and what lies beyond), as an absolute path for the services.
/// Only the `..` that leave the directories of processes are applied (`Files::resolve`): the
/// rest goes as it was written, so the file service follows a link before a later `..` and stops
/// at a missing name. Whether the path comes out is told by its simplified form, as for every
/// path of `/proc`. `None` for a path that stays under `/proc` (`relative`), for one past the
/// 511 bytes of the services and for any other descriptor. The directory `/proc` itself is one of
/// the file service, which takes its `..`.
#[inline(never)]
pub fn leaving(dirfd: i32, name: &[u8]) -> Option<posix_fs::Resolved> {
    let fd = u32::try_from(dirfd).ok()?;
    if cfg!(feature = "break-proc-leaving") || name.first().is_none_or(|&b| b == b'/') {
        return None;
    }
    crate::shared::held(fd, |_, target| match target {
        posix_fs::Target::Proc(_) => Ok(()),
        _ => Err(EIO),
    })
    .ok()?;
    let mut bytes = [0; PATH_TEXT];
    let length = joined(dirfd, name, &mut bytes)?;
    let text = &bytes[..length];
    if absolute(text)?.is_under() {
        return None;
    }
    crate::shared::with_files(|files| files.resolve(text).map_err(crate::error)).ok()
}

/// The absolute text of `name` against a descriptor of `/proc`, in `bytes`: its length.
fn joined(dirfd: i32, name: &[u8], bytes: &mut [u8; PATH_TEXT]) -> Option<usize> {
    use posix_fs::Target;
    if name.is_empty() || name[0] == b'/' {
        return None;
    }
    let fd = u32::try_from(dirfd).ok()?;
    let proc_directory = crate::shared::held(fd, |_, target| match target {
        Target::Proc(id) => Ok(Some(id)),
        Target::Ram(_) => Ok(None),
        _ => Err(EIO),
    })
    .ok()?;
    let mut text = Text::new(bytes);
    match proc_directory {
        Some(id) => match directory_of(id)? {
            Dir::Process(pid) => write!(text, "/proc/{pid}/").ok()?,
            Dir::Tasks(pid) => write!(text, "/proc/{pid}/task/").ok()?,
            Dir::Task(pid, n) => write!(text, "/proc/{pid}/task/{}/", pid + n).ok()?,
        },
        None => {
            let this = crate::names::fstatat(dirfd, None, 0).ok()?;
            let proc = crate::names::fstatat(crate::names::AT_FDCWD, Some(b"/proc"), 0).ok()?;
            if this.kind != 1 || (this.device, this.inode) != (proc.device, proc.inode) {
                return None;
            }
            text.write_str("/proc/").ok()?;
        }
    }
    if text.len + name.len() > text.bytes.len() {
        return None;
    }
    let (head, tail) = (text.len, name.len());
    text.bytes[head..head + tail].copy_from_slice(name);
    text.len += tail;
    Some(text.len)
}

/// `stat` of `/proc/<pid>` (a directory of the process's effective user),
/// of its files and of `/proc/uptime` (regular files of root and the user).
/// ENOTDIR for a slash after a file.
pub fn stat(path: &[u8]) -> Result<NodeInfo, i32> {
    let node = parse(path).ok_or(ENOENT)?;
    let info = stat_node(&node)?;
    if path.ends_with(b"/") && info.kind != 1 {
        return Err(ENOTDIR);
    }
    Ok(info)
}

/// access of a path under `/proc`: `bits` as `R_OK`, `W_OK` and `X_OK`, with the real
/// identifiers unless `effective`. The file system is read only: EROFS for `W_OK`.
pub fn access(path: &[u8], bits: i32, effective: bool) -> Result<(), i32> {
    let info = stat(path)?;
    if bits & 2 != 0 {
        return Err(EROFS);
    }
    let (uid, gid) = if effective {
        (crate::process::geteuid(), crate::process::getegid())
    } else {
        (crate::process::getuid(), crate::process::getgid())
    };
    let allowed = posix_change::mode_allows(
        info.permissions,
        info.kind == 1,
        info.uid,
        info.gid,
        uid,
        gid,
        bits as u32,
    );
    if allowed {
        Ok(())
    } else {
        Err(crate::constants::EACCES)
    }
}

/// readlink of a path under `/proc`: no node of it is a link, so EINVAL for one that exists.
pub fn readlink(path: &[u8]) -> Result<usize, i32> {
    stat(path).and(Err(EINVAL))
}

/// The canonical path of a path under `/proc`: the node exists, and the simplified path without
/// a slash at its end is canonical, since no node of `/proc` is a link.
pub fn realpath(path: &[u8], out: &mut [u8]) -> Result<usize, i32> {
    stat(path)?;
    let path = path.strip_suffix(b"/").unwrap_or(path);
    out.get_mut(..path.len())
        .ok_or(crate::constants::ENAMETOOLONG)?
        .copy_from_slice(path);
    Ok(path.len())
}

/// The mark of the inodes of the nodes under `task`.
const TASK: u64 = 1 << 60;

fn stat_node(node: &Node) -> Result<NodeInfo, i32> {
    let (kind, permissions, uid, gid, inode) = match *node {
        Node::Process(pid) => {
            let l = find(pid)?;
            (1, 0o555, l.euid, l.egid, u64::from(pid) << 4)
        }
        Node::File(pid, file) => {
            let l = find(pid)?;
            (
                2,
                0o444,
                l.euid,
                l.egid,
                (u64::from(pid) << 4) | (1 + file as u64),
            )
        }
        Node::TaskDir(pid) => {
            let l = find(pid)?;
            (1, 0o555, l.euid, l.egid, TASK | (u64::from(pid) << 4) | 8)
        }
        Node::Task(pid, n) => {
            let l = find(pid)?;
            if !thread_lives(&l, n) {
                return Err(ENOENT);
            }
            (
                1,
                0o555,
                l.euid,
                l.egid,
                TASK | (u64::from(pid) << 12) | (u64::from(n) << 4) | 9,
            )
        }
        Node::TaskFile(pid, n, file) => {
            let l = find(pid)?;
            if !thread_lives(&l, n) {
                return Err(ENOENT);
            }
            (
                2,
                0o444,
                l.euid,
                l.egid,
                TASK | (u64::from(pid) << 12) | (u64::from(n) << 4) | (10 + file as u64),
            )
        }
        Node::Uptime => (2, 0o444, 0, 0, 1),
        Node::Mounts => (2, 0o444, 0, 0, 3),
        Node::SystemStat => (2, 0o444, 0, 0, 5),
        Node::Cpuinfo => (2, 0o444, 0, 0, 8),
        Node::Meminfo => (2, 0o444, 0, 0, 6),
        Node::Loadavg => (2, 0o444, 0, 0, 7),
        Node::Budgets => (2, 0o444, 0, 0, 9),
    };
    let now = Timestamp::ZERO;
    Ok(NodeInfo {
        kind,
        permissions,
        device: DEVICE,
        special_device: 0,
        inode,
        links: if kind == 1 { 2 } else { 1 },
        uid,
        gid,
        size: 0,
        block_size: 4096,
        blocks: 0,
        access_time: now,
        modify_time: now,
        change_time: now,
    })
}

/// Whether `info` is the node of the directory `/proc` of the image, whose
/// listing is the live PIDs.
pub fn is_directory(info: &NodeInfo) -> bool {
    use core::sync::atomic::{AtomicU64, Ordering};
    static DEVICE_OF: AtomicU64 = AtomicU64::new(0);
    static INODE_OF: AtomicU64 = AtomicU64::new(0);
    if info.kind != 1 {
        return false;
    }
    if INODE_OF.load(Ordering::Acquire) == 0 {
        let Ok(proc) = crate::names::fstatat(crate::names::AT_FDCWD, Some(b"/proc"), 0) else {
            return false;
        };
        DEVICE_OF.store(proc.device, Ordering::Relaxed);
        INODE_OF.store(proc.inode.max(1), Ordering::Release);
    }
    info.device == DEVICE_OF.load(Ordering::Relaxed)
        && info.inode == INODE_OF.load(Ordering::Acquire)
}

/// The entries of the listing of `/proc` in Linux's dirent64 records from
/// `position`: ".", "..", "uptime", "mounts", "stat", "meminfo", "loadavg",
/// "cpuinfo", "budgets" and the live PIDs in ascending
/// order; for the directory of a process (`pid`), ".", ".." and its four
/// files. The offset after a PID is its number plus 4 (the fixed entries have
/// 1 to 4), so a listing that goes on in several calls, while processes
/// start and end, takes each process that lives throughout once.
pub fn entries(out: &mut [u8], position: u64, dir: Option<Dir>) -> Result<usize, i32> {
    entries_from(out, position, dir).map(|(used, _)| used)
}

/// `entries`, and the position after the last entry it gave.
pub fn entries_from(out: &mut [u8], position: u64, dir: Option<Dir>) -> Result<(usize, u64), i32> {
    /// The entries before the PIDs of `/proc`.
    const FIXED: u64 = 9;
    let mut list = [0u32; PROCESSES];
    let count = match dir {
        Some(_) => 0,
        None => pids(&mut list)?,
    };
    // The places of the threads a listing of `task` names.
    let threads = match dir {
        Some(Dir::Tasks(pid)) => {
            let l = find(pid)?;
            if l.threads == 0 { 1 } else { l.threads }
        }
        _ => 0,
    };
    list[..count].sort_unstable();
    let list = &list[..count];
    let at = core::cell::Cell::new(position);
    let used = posix_change::dirent::fill(
        out,
        |name| {
            let here = at.get();
            let (len, kind, inode, after) = if let Some(dir) = dir {
                let (pid, base) = match dir {
                    Dir::Process(pid) => (pid, u64::from(pid) << 4),
                    Dir::Tasks(pid) => (pid, TASK | u64::from(pid) << 4 | 8),
                    Dir::Task(pid, n) => (pid, TASK | u64::from(pid) << 12 | u64::from(n) << 4 | 9),
                };
                if let Dir::Tasks(pid) = dir {
                    // ".", "..", then the thread of each live place: the
                    // offset after the thread of place n is n + 3.
                    match here {
                        0 | 1 => {
                            let text: &[u8] = if here == 0 { b"." } else { b".." };
                            let inode = if here == 0 { base } else { u64::from(pid) << 4 };
                            name[..text.len()].copy_from_slice(text);
                            (text.len(), 4, inode, here + 1)
                        }
                        _ => {
                            let Some(n) = ((here - 2)..64).find(|n| threads >> n & 1 != 0) else {
                                return Ok(None);
                            };
                            let mut digits = [0u8; 10];
                            let mut number = pid + n as u32;
                            let mut start = digits.len();
                            loop {
                                start -= 1;
                                digits[start] = b'0' + (number % 10) as u8;
                                number /= 10;
                                if number == 0 {
                                    break;
                                }
                            }
                            let len = digits.len() - start;
                            name[..len].copy_from_slice(&digits[start..]);
                            let inode = TASK | u64::from(pid) << 12 | n << 4 | 9;
                            (len, 4, inode, n + 3)
                        }
                    }
                } else {
                    let last = if matches!(dir, Dir::Process(_)) { 7 } else { 6 };
                    if here >= last {
                        return Ok(None);
                    }
                    let (text, kind, inode): (&[u8], u8, u64) = match here {
                        0 => (b".", 4, base),
                        1 => (b"..", 4, 2),
                        6 => (b"task", 4, TASK | u64::from(pid) << 4 | 8),
                        n => {
                            let (text, file): (&[u8], File) = match n {
                                2 => (b"cmdline", File::Cmdline),
                                3 => (b"stat", File::Stat),
                                4 => (b"statm", File::Statm),
                                _ => (b"status", File::Status),
                            };
                            let inode = match dir {
                                Dir::Task(pid, k) => {
                                    TASK | u64::from(pid) << 12
                                        | u64::from(k) << 4
                                        | (10 + file as u64)
                                }
                                _ => (u64::from(pid) << 4) | (1 + file as u64),
                            };
                            (text, 8, inode)
                        }
                    };
                    name[..text.len()].copy_from_slice(text);
                    (text.len(), kind, inode, here + 1)
                }
            } else if here < FIXED {
                let (text, kind, inode): (&[u8], u8, u64) = match here {
                    0 => (b".", 4, 2),
                    1 => (b"..", 4, 2),
                    2 => (b"uptime", 8, 1),
                    3 => (b"mounts", 8, 3),
                    4 => (b"stat", 8, 5),
                    5 => (b"meminfo", 8, 6),
                    6 => (b"loadavg", 8, 7),
                    7 => (b"cpuinfo", 8, 8),
                    _ => (b"budgets", 8, 9),
                };
                name[..text.len()].copy_from_slice(text);
                (text.len(), kind, inode, here + 1)
            } else {
                // The first process after the offset.
                let Some(&number) = list.iter().find(|&&p| u64::from(p) + FIXED > here) else {
                    return Ok(None);
                };
                let mut digits = [0u8; 10];
                let mut n = number;
                let mut start = digits.len();
                loop {
                    start -= 1;
                    digits[start] = b'0' + (n % 10) as u8;
                    n /= 10;
                    if n == 0 {
                        break;
                    }
                }
                let len = digits.len() - start;
                name[..len].copy_from_slice(&digits[start..]);
                (len, 4, u64::from(number) << 4, u64::from(number) + FIXED)
            };
            let item = posix_change::dirent::Item {
                inode,
                kind,
                name_len: len,
                before: here as i64,
                after: after as i64,
            };
            at.set(after);
            Ok(Some(item))
        },
        |offset| {
            at.set(u64::try_from(offset).map_err(|_| EINVAL)?);
            Ok(())
        },
    )?;
    Ok((used, at.get()))
}
