// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask debug`: a session of gdb or lldb on a program of a running
//! guest (docs/debugging.md).
//!
//! ```text
//! cargo xtask debug [--listen PORT] [--exe ELF] [--batch] HOST PID
//! cargo xtask debug [--listen PORT] [--exe ELF] [--batch] -- COMMAND...
//! cargo xtask debug [--listen PORT] [--exe ELF] [--batch] --serial DEVICE [--baud N]
//! ```
//!
//! The first form runs `ssh -T HOST doas gdbstub PID`, the second any
//! command whose standard streams are those of a `gdbstub`. The third takes a
//! serial line on whose console a person has started `gdbstub --serial
//! PID`: DEVICE is a terminal of this machine, or `ADDRESS:PORT` for the
//! serial line a QEMU serves on TCP. The bytes of the line go through the
//! filter of `gdbproto::filter`, and the rest of the line is printed.
//!
//! Before a debugger joins, the command speaks to the stub itself: it asks for
//! the name of the program, finds the file under `target` whose code is the
//! code in the program's memory, and gives that file to gdb. It listens on
//! 127.0.0.1 alone and takes one connection: gdb, which it starts, or with
//! `--listen` whatever the developer connects. With `--batch` the commands of
//! the session are read from standard input to its end before gdb starts.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant, SystemTime};

use gdbproto::PACKET_MAX;
use gdbproto::filter::{Filter, Lost, Out};
use gdbproto::packet::{Framer, Input};

#[cfg(test)]
mod tests;

const USAGE: &str = "debug [--listen PORT] [--exe ELF] [--batch] (HOST PID | -- COMMAND... | \
                     --serial DEVICE [--baud N])";

/// How long the stub may take for its first answer: a login over SSH on a
/// loaded guest takes some seconds.
const FIRST_ANSWER: Duration = Duration::from_secs(90);
const ANSWER: Duration = Duration::from_secs(30);
/// The bytes of one `m` request.
const READ: u64 = 1024;
/// What is compared first, and over a serial line the size of each piece of
/// the samples of the code.
const HEAD: usize = 1024;

/// How much of the program's memory is read before it is compared.
const PORTION: usize = 16 * 1024;
const SAMPLE: usize = 256;
const SAMPLES: usize = 16;

#[derive(Debug, PartialEq, Eq)]
enum Via {
    Command(Vec<String>),
    Serial { device: String, baud: u32 },
}

#[derive(Debug, PartialEq, Eq)]
struct Options {
    listen: Option<u16>,
    exe: Option<PathBuf>,
    batch: bool,
    via: Via,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let bad = || USAGE.to_owned();
    let (mut listen, mut exe, mut batch, mut serial, mut baud) = (None, None, false, None, None);
    let mut plain = Vec::new();
    let mut command = None;
    let mut words = args.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "--listen" => listen = Some(words.next().and_then(|w| w.parse().ok()).ok_or_else(bad)?),
            "--exe" => exe = Some(PathBuf::from(words.next().ok_or_else(bad)?)),
            "--batch" => batch = true,
            "--serial" => serial = Some(words.next().ok_or_else(bad)?.clone()),
            "--baud" => baud = Some(words.next().and_then(|w| w.parse().ok()).ok_or_else(bad)?),
            "--" => command = Some(words.by_ref().cloned().collect::<Vec<_>>()),
            option if option.starts_with('-') => return Err(bad()),
            other => plain.push(other.to_owned()),
        }
    }
    let via = match (serial, command, plain.as_slice()) {
        (Some(device), None, []) => Via::Serial {
            device,
            baud: baud.unwrap_or(115_200),
        },
        (None, Some(command), []) if baud.is_none() && !command.is_empty() => Via::Command(command),
        (None, None, [host, pid]) if baud.is_none() && pid.parse::<u32>().is_ok() => Via::Command(
            ["ssh", "-T", host, "doas", "gdbstub", pid]
                .map(str::to_owned)
                .to_vec(),
        ),
        _ => return Err(bad()),
    };
    Ok(Options {
        listen,
        exe,
        batch,
        via,
    })
}

/// What reaches the command: bytes of the two sides and their ends.
enum Event {
    /// Bytes of the stub, past the filter on a serial line.
    Stub(Vec<u8>),
    StubGone(String),
    /// Bytes of the debugger.
    Local(Vec<u8>),
    LocalGone,
}

/// Bytes on their way into the filter of a serial line.
enum Side {
    Debugger(Vec<u8>),
    Line(Vec<u8>),
    LineGone,
}

enum Way {
    /// The stub's standard input.
    Direct(Box<dyn Write + Send>),
    Filtered(Sender<Side>),
}

/// The stub at the other end.
struct Stub {
    way: Option<Way>,
    events: Receiver<Event>,
    /// For the thread that reads the debugger.
    sender: Sender<Event>,
    /// Received from the stub and not yet taken by the framer.
    left: std::collections::VecDeque<u8>,
    framer: Box<Framer<PACKET_MAX>>,
    child: Option<Child>,
}

/// Passes what `from` gives to `to` until it ends.
fn pump<T: Send + 'static>(
    mut from: impl Read + Send + 'static,
    to: Sender<T>,
    bytes: impl Fn(Vec<u8>) -> T + Send + 'static,
    end: T,
) {
    std::thread::spawn(move || {
        let mut buf = [0; 4096];
        loop {
            match from.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if to.send(bytes(buf[..n].to_vec())).is_err() {
                        return;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = to.send(end);
    });
}

/// The filter of a serial line on a thread of its own: `device` takes what
/// goes to the line, `text` what the line carries beside the protocol.
fn filter(from: Receiver<Side>, to: Sender<Event>, mut device: impl Write, mut text: impl Write) {
    let mut filter = Box::new(Filter::new());
    let start = Instant::now();
    loop {
        let came = from.recv_timeout(Duration::from_millis(100));
        let now = start.elapsed().as_millis() as u64;
        let mut gone = false;
        let mut out = |out: Out| match out {
            Out::Device(bytes) => {
                gone |= device
                    .write_all(bytes)
                    .and_then(|()| device.flush())
                    .is_err();
            }
            Out::Debugger(bytes) => gone |= to.send(Event::Stub(bytes.to_vec())).is_err(),
            Out::Text(bytes) => {
                let _ = text.write_all(bytes).and_then(|()| text.flush());
            }
        };
        match came {
            Ok(Side::Debugger(bytes)) => filter.from_debugger(&bytes, now, &mut out),
            Ok(Side::Line(bytes)) => filter.from_device(&bytes, now, &mut out),
            Ok(Side::LineGone) => {
                let _ = to.send(Event::StubGone("the serial line ended".to_owned()));
                return;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        if let Err(lost) = filter.tick(now, &mut out) {
            let why = match lost {
                Lost::NoAnswer => {
                    "no answer on the serial line: is `gdbstub --serial PID` running there?"
                }
                Lost::OtherVersion => "the stub and the filter differ in version",
            };
            let _ = to.send(Event::StubGone(why.to_owned()));
            return;
        }
        if gone {
            return;
        }
    }
}

impl Stub {
    fn new(sender: Sender<Event>, events: Receiver<Event>, way: Way, child: Option<Child>) -> Self {
        Stub {
            way: Some(way),
            events,
            sender,
            left: Default::default(),
            framer: Box::new(Framer::new()),
            child,
        }
    }

    /// A stub whose standard streams are `read` and `write`.
    fn direct(
        read: impl Read + Send + 'static,
        write: impl Write + Send + 'static,
        child: Option<Child>,
    ) -> Self {
        let (sender, events) = mpsc::channel();
        let gone = Event::StubGone("the stub's side ended".to_owned());
        pump(read, sender.clone(), Event::Stub, gone);
        Stub::new(sender, events, Way::Direct(Box::new(write)), child)
    }

    /// A stub behind a serial line.
    fn serial(
        read: impl Read + Send + 'static,
        write: impl Write + Send + 'static,
        text: impl Write + Send + 'static,
    ) -> Self {
        let (sender, events) = mpsc::channel();
        let (into, from) = mpsc::channel();
        pump(read, into.clone(), Side::Line, Side::LineGone);
        let to = sender.clone();
        std::thread::spawn(move || filter(from, to, write, text));
        Stub::new(sender, events, Way::Filtered(into), None)
    }

    fn spawn(command: &[String]) -> Result<Self, String> {
        use std::os::unix::process::CommandExt;
        let (program, args) = command.split_first().ok_or_else(|| USAGE.to_owned())?;
        // A group of its own: Ctrl-C at the terminal belongs to the debugger.
        let mut child = Command::new(program)
            .args(args)
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{program}: {e}"))?;
        let write = child.stdin.take().ok_or("the transport has no input")?;
        let read = child.stdout.take().ok_or("the transport has no output")?;
        Ok(Stub::direct(read, write, Some(child)))
    }

    fn filtered(&self) -> bool {
        matches!(self.way, Some(Way::Filtered(_)))
    }

    fn send(&mut self, bytes: &[u8]) -> Result<(), String> {
        let sent = match self.way.as_mut() {
            Some(Way::Direct(to)) => to.write_all(bytes).and_then(|()| to.flush()).is_ok(),
            Some(Way::Filtered(to)) => to.send(Side::Debugger(bytes.to_vec())).is_ok(),
            None => false,
        };
        if sent {
            Ok(())
        } else {
            Err("the stub is gone".to_owned())
        }
    }

    /// Sends `command` and gives the payload of the packet that answers it.
    fn ask(&mut self, command: &str, within: Duration) -> Result<Vec<u8>, String> {
        self.send(&packet(command))?;
        let until = Instant::now() + within;
        loop {
            while let Some(byte) = self.left.pop_front() {
                match self.framer.feed(byte) {
                    Input::Packet => {
                        let payload = self.framer.payload().to_vec();
                        self.send(b"+")?;
                        return Ok(payload);
                    }
                    Input::Bad => self.send(b"-")?,
                    _ => {}
                }
            }
            let left = until.saturating_duration_since(Instant::now());
            match self.events.recv_timeout(left) {
                Ok(Event::Stub(bytes)) => self.left.extend(bytes),
                Ok(Event::StubGone(why)) => return Err(why),
                Ok(_) => {}
                Err(_) => return Err(format!("the stub did not answer {command:?}")),
            }
        }
    }

    /// The path of the program the stub is attached to.
    fn program(&mut self) -> Result<String, String> {
        if self.filtered() {
            // A debugger whose line was cut while the program ran left the
            // stub waiting for the program to stop, and the interrupt stops
            // it. It follows a first packet: before one the stub takes it as
            // the order to give the line up. A stopped program ignores it.
            self.send(&packet("?"))?;
            self.send(b"\x03")?;
            self.drain();
        }
        let reply = self.ask("qXfer:exec-file:read::0,400", FIRST_ANSWER)?;
        let name = match reply.split_first() {
            Some((b'l' | b'm', name)) if !name.is_empty() => name,
            _ => return Err("the stub named no program".to_owned()),
        };
        Ok(String::from_utf8_lossy(name).into_owned())
    }

    /// Drops what the stub says within a second: the answers that nobody
    /// waits for.
    fn drain(&mut self) {
        std::thread::sleep(Duration::from_secs(1));
        while self.events.try_recv().is_ok() {}
        self.left.clear();
        *self.framer = Framer::new();
    }

    /// `len` bytes of the program's memory at `address`, or None where it has
    /// none.
    fn memory(&mut self, address: u64, len: usize) -> Result<Option<Vec<u8>>, String> {
        let mut bytes = Vec::with_capacity(len);
        while bytes.len() < len {
            let want = (len - bytes.len()).min(READ as usize);
            let at = address + bytes.len() as u64;
            let reply = self.ask(&format!("m{at:x},{want:x}"), ANSWER)?;
            let Some(got) = unhex(&reply).filter(|got| !got.is_empty() && got.len() <= want) else {
                return Ok(None);
            };
            bytes.extend(got);
        }
        Ok(Some(bytes))
    }

    /// Ends the stub's input, so that the program runs on, and waits for the
    /// transport.
    fn close(mut self) {
        self.way = None;
        let Some(mut child) = self.child.take() else {
            return;
        };
        let until = Instant::now() + Duration::from_secs(10);
        while Instant::now() < until && matches!(child.try_wait(), Ok(None)) {
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// `payload` as a packet.
fn packet(payload: &str) -> Vec<u8> {
    let sum = payload.bytes().fold(0u8, u8::wrapping_add);
    format!("${payload}#{sum:02x}").into_bytes()
}

fn unhex(text: &[u8]) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// What the command reads of a file of a program.
struct Image {
    /// The address of the first executable segment and its bytes.
    address: u64,
    code: Vec<u8>,
    dynamic: bool,
    symbols: bool,
}

/// The segments of a little-endian ELF64 file; None for any other file.
fn image(file: &[u8]) -> Option<Image> {
    let number = |at: usize, size: usize| -> Option<u64> {
        let mut bytes = [0; 8];
        bytes[..size].copy_from_slice(file.get(at..at.checked_add(size)?)?);
        Some(u64::from_le_bytes(bytes))
    };
    if !file.starts_with(b"\x7fELF\x02\x01") {
        return None;
    }
    // A table of headers: its offset, the size and the number of its entries.
    let table = |offset: usize, size: usize, count: usize| -> Option<Vec<usize>> {
        let (offset, size, count) = (number(offset, 8)?, number(size, 2)?, number(count, 2)?);
        (0..count)
            .map(|n| usize::try_from(offset.checked_add(n * size)?).ok())
            .collect()
    };
    let mut code = None;
    let mut dynamic = false;
    for at in table(0x20, 0x36, 0x38)? {
        let (kind, flags) = (number(at, 4)?, number(at + 4, 4)?);
        dynamic |= kind == 2;
        if kind == 1 && flags & 1 != 0 && code.is_none() {
            let offset = usize::try_from(number(at + 8, 8)?).ok()?;
            let size = usize::try_from(number(at + 32, 8)?).ok()?;
            let bytes = file.get(offset..offset.checked_add(size)?)?;
            code = Some((number(at + 16, 8)?, bytes.to_vec()));
        }
    }
    let symbols = table(0x28, 0x3a, 0x3c)
        .is_some_and(|sections| sections.iter().any(|&at| number(at + 4, 4) == Some(2)));
    let (address, code) = code.filter(|(_, code)| !code.is_empty())?;
    Some(Image {
        address,
        code,
        dynamic,
        symbols,
    })
}

/// The pieces of the code compared over a slow line: its start and, spread to
/// its end, `SAMPLES` pieces.
fn samples(len: usize) -> Vec<(usize, usize)> {
    let mut pieces = vec![(0, len.min(HEAD))];
    let last = len.saturating_sub(SAMPLE);
    for n in 1..=SAMPLES {
        let at = (last as u64 * n as u64 / SAMPLES as u64) as usize & !3;
        pieces.push((at, (len - at).min(SAMPLE)));
    }
    pieces
}

/// Whether the program's memory holds the code of `image`: all of it, or over
/// a serial line its start and samples of the rest.
fn matches(stub: &mut Stub, image: &Image) -> Result<bool, String> {
    let len = image.code.len();
    let pieces = if stub.filtered() {
        samples(len)
    } else {
        let head = len.min(HEAD);
        vec![(0, head), (head, len - head)]
    };
    for (at, size) in pieces {
        if size == 0 {
            continue;
        }
        // In portions: a file of another build is refused at its first
        // difference, with the rest of its code unread.
        for from in (at..at + size).step_by(PORTION) {
            let len = PORTION.min(at + size - from);
            let device = stub.memory(image.address + from as u64, len)?;
            if device.as_deref() != image.code.get(from..from + len) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Where under `target` the programs of the system are built: those on
/// libc.so, and the native ones. The copies that probes make lie elsewhere.
const PLACES: [&str; 2] = ["libc-so/programs", "aarch64-unknown-none/release"];

/// The files under `dir` whose name is `name` or starts with it.
fn named(dir: &Path, name: &str, found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let file = entry.file_name();
        let file = file.to_string_lossy();
        if kind.is_dir() {
            if file != "incremental" && file != ".fingerprint" {
                named(&entry.path(), name, found);
            }
        } else if kind.is_file() && file.starts_with(name) {
            found.push(entry.path());
        }
    }
}

/// The file of the system's programs under `dir` named after `name` whose code the program's memory
/// holds: one with symbols before one without, then the newest.
fn find(stub: &mut Stub, dir: &Path, name: &str) -> Result<Option<(PathBuf, Image)>, String> {
    let mut paths = Vec::new();
    for place in PLACES {
        named(&dir.join(place), name, &mut paths);
    }
    let mut files: Vec<(bool, bool, SystemTime, PathBuf, Image)> = paths
        .into_iter()
        .filter_map(|path| {
            let exact = path.file_name().is_some_and(|f| f == name);
            let made = std::fs::metadata(&path).and_then(|m| m.modified()).ok()?;
            let image = image(&std::fs::read(&path).ok()?)?;
            Some((image.symbols, exact, made, path, image))
        })
        .collect();
    // Among files alike, the one nearer to the top: the build of the image
    // lies above the copies that probes make.
    let depth = |path: &Path| std::cmp::Reverse(path.components().count());
    files.sort_by_key(|a| std::cmp::Reverse((a.0, a.1, depth(&a.3), a.2)));
    // Copies of one build have the same code, which is compared once.
    let mut refused: Vec<(u64, Vec<u8>)> = Vec::new();
    for (_, _, _, path, image) in files {
        if refused
            .iter()
            .any(|(at, code)| *at == image.address && *code == image.code)
        {
            continue;
        }
        if matches(stub, &image)? {
            return Ok(Some((path, image)));
        }
        refused.push((image.address, image.code));
    }
    Ok(None)
}

/// The files with symbols of the program the stub holds: the program's, and
/// `libc.so` for a dynamic one.
struct Files {
    program: PathBuf,
    library: Option<PathBuf>,
}

fn files(stub: &mut Stub, under: &Path, exe: Option<&Path>) -> Result<Files, String> {
    let path = stub.program()?;
    let name = path.rsplit('/').next().unwrap_or(&path).to_owned();
    eprintln!("debug: looking under target for the file of {path}");
    let differ = |what: &str| {
        format!(
            "{what} for {path} on the device: the code in its memory is another build's; \
             build the image again, or name the file with --exe"
        )
    };
    let (program, found) = match exe {
        Some(file) => {
            let bytes = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
            let image = image(&bytes).ok_or_else(|| format!("{} is no program", file.display()))?;
            if !matches(stub, &image)? {
                return Err(differ(&format!("{} does not fit", file.display())));
            }
            (file.to_owned(), image)
        }
        // An applet of BusyBox is a link to the file of BusyBox.
        None => match find(stub, under, &name)? {
            Some(found) => found,
            None => find(stub, under, "busybox")?.ok_or_else(|| differ("no file under target"))?,
        },
    };
    let library = if found.dynamic {
        let library = under.join("libc-so/libc.so");
        let held = std::fs::read(&library).ok().and_then(|file| image(&file));
        let library = match held {
            Some(held) if matches(stub, &held)? => Some(library),
            _ => None,
        };
        if library.is_none() {
            eprintln!("debug: target/libc-so/libc.so has other code than the program's library");
        }
        library
    } else {
        None
    };
    Ok(Files { program, library })
}

/// Follows the debugger's packets for the one that ends its session.
struct Ends {
    framer: Box<Framer<PACKET_MAX>>,
    ended: bool,
}

impl Ends {
    fn see(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if self.framer.feed(byte) == Input::Packet {
                let payload = self.framer.payload();
                self.ended |= payload.starts_with(b"D") || payload == b"k";
            }
        }
    }
}

/// Passes the bytes between the debugger at `socket` and the stub until one
/// side ends. A debugger that leaves a serial line without detaching is
/// detached for, since the line stays open.
fn relay(stub: &mut Stub, socket: TcpStream) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("the debugger's connection: {e}");
    let read = socket.try_clone().map_err(fail)?;
    let mut write = socket;
    pump(read, stub.sender.clone(), Event::Local, Event::LocalGone);
    let held: Vec<u8> = stub.left.drain(..).collect();
    write.write_all(&held).map_err(fail)?;
    let mut ends = Ends {
        framer: Box::new(Framer::new()),
        ended: false,
    };
    loop {
        match stub.events.recv() {
            Ok(Event::Stub(bytes)) => {
                if write.write_all(&bytes).is_err() {
                    break;
                }
            }
            Ok(Event::Local(bytes)) => {
                ends.see(&bytes);
                stub.send(&bytes)?;
            }
            Ok(Event::LocalGone) => break,
            Ok(Event::StubGone(why)) => {
                if !ends.ended {
                    eprintln!("debug: {why}");
                }
                return Ok(());
            }
            Err(_) => break,
        }
    }
    if stub.filtered() && !ends.ended {
        // The interrupt stops a program that runs; a stopped one ignores it.
        stub.send(b"\x03")?;
        stub.drain();
        stub.ask("D", ANSWER)?;
    }
    Ok(())
}

/// The commands of a `--batch` session in a file of their own: gdb takes no
/// pipe as a script.
struct Script(PathBuf);

impl Script {
    fn read(mut from: impl Read) -> Result<Self, String> {
        let path = std::env::temp_dir().join(format!("stafeto-debug-{}.gdb", crate::unique_id()));
        let mut bytes = Vec::new();
        from.read_to_end(&mut bytes)
            .and_then(|_| std::fs::write(&path, &bytes))
            .map_err(|e| format!("the commands of --batch: {e}"))?;
        Ok(Script(path))
    }
}

impl Drop for Script {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The arguments of gdb; `script` holds the commands of `--batch`.
fn gdb_args(files: &Files, port: u16, script: Option<&Path>) -> Vec<String> {
    let mut commands = vec![
        "set remotetimeout 60".to_owned(),
        // No file of this machine stands for one of the guest.
        "set sysroot /nonexistent".to_owned(),
        // The debug information names the tree by a fixed name.
        format!(
            "set substitute-path {} \"{}\"",
            crate::build_paths::TREE,
            crate::root().display()
        ),
        format!("file \"{}\"", files.program.display()),
    ];
    if let Some(library) = &files.library {
        commands.push(format!("add-symbol-file \"{}\" -o 0", library.display()));
    }
    commands.push(format!("target remote 127.0.0.1:{port}"));
    let mut args: Vec<String> = ["-q", "-iex", "set auto-load off"]
        .map(str::to_owned)
        .to_vec();
    if script.is_some() {
        args.extend(["-batch", "-iex", "set confirm off"].map(str::to_owned));
    }
    for command in commands {
        args.extend(["-ex".to_owned(), command]);
    }
    if let Some(script) = script {
        args.extend(["-x".to_owned(), script.display().to_string()]);
    }
    args
}

/// What a developer types to join on a port of `--listen`.
fn by_hand(files: &Files, port: u16) -> String {
    let file = files.program.display();
    let mut text = format!(
        "debug: listening on 127.0.0.1:{port} for one debugger\n\
         gdb:\n  set auto-load off\n  set remotetimeout 60\n  file {file}\n"
    );
    if let Some(library) = &files.library {
        text += &format!("  add-symbol-file {} -o 0\n", library.display());
    }
    text += &format!(
        "  target remote 127.0.0.1:{port}\n\
         lldb:\n  settings set plugin.process.gdb-remote.packet-timeout 60\n  target create {file}\n  \
         gdb-remote 127.0.0.1:{port}\n  target modules load --file {file} --slide 0\n"
    );
    if let Some(library) = &files.library {
        let library = library.display();
        text += &format!(
            "  target modules add {library}\n  target modules load --file {library} --slide 0\n"
        );
    }
    text
}

/// Ctrl-C belongs to gdb, which shares the terminal: the command lives on.
fn ignore_interrupts() {
    unsafe extern "C" {
        fn signal(signal: i32, handler: extern "C" fn(i32)) -> usize;
    }
    extern "C" fn nothing(_: i32) {}
    const SIGINT: i32 = 2;
    // SAFETY: the handler does nothing, which any context allows.
    unsafe {
        signal(SIGINT, nothing);
    }
}

/// The mode of a serial terminal, set back when the session ends.
struct Mode {
    device: String,
    was: String,
}

fn stty(device: &str, args: &[&str]) -> Result<String, String> {
    let flag = if cfg!(target_os = "macos") {
        "-f"
    } else {
        "-F"
    };
    let out = Command::new("stty")
        .args([flag, device])
        .args(args)
        .output()
        .map_err(|e| format!("stty: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "stty {device}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

impl Drop for Mode {
    fn drop(&mut self) {
        let _ = stty(&self.device, &[&self.was]);
    }
}

/// The serial line `device` names, and for a terminal the mode to set back.
fn line(device: &str, baud: u32) -> Result<(Stub, Option<Mode>), String> {
    let fail = |e: std::io::Error| format!("{device}: {e}");
    if !Path::new(device).exists() && device.contains(':') {
        let socket = TcpStream::connect(device).map_err(fail)?;
        let read = socket.try_clone().map_err(fail)?;
        return Ok((Stub::serial(read, socket, std::io::stdout()), None));
    }
    // Open before the mode is set: a system resets the mode of a terminal
    // that nothing holds open.
    let file = File::options()
        .read(true)
        .write(true)
        .open(device)
        .map_err(fail)?;
    let mode = Mode {
        device: device.to_owned(),
        was: stty(device, &["-g"])?,
    };
    let baud = baud.to_string();
    stty(device, &["raw", "-echo", "clocal", &baud])?;
    let read = file.try_clone().map_err(fail)?;
    Ok((Stub::serial(read, file, std::io::stdout()), Some(mode)))
}

/// The first connection to `listener`; None once `gdb` has ended without one.
fn accept(listener: &TcpListener, gdb: Option<&mut Child>) -> Result<Option<TcpStream>, String> {
    let fail = |e: std::io::Error| format!("the port of the debugger: {e}");
    let Some(gdb) = gdb else {
        return Ok(Some(listener.accept().map_err(fail)?.0));
    };
    listener.set_nonblocking(true).map_err(fail)?;
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false).map_err(fail)?;
                return Ok(Some(socket));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if !matches!(gdb.try_wait(), Ok(None)) {
                    return Ok(None);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(fail(e)),
        }
    }
}

/// One session over `stub` with the files under `under`.
fn serve(mut stub: Stub, under: &Path, options: &Options) -> Result<(), String> {
    let files = files(&mut stub, under, options.exe.as_deref())?;
    eprintln!("debug: symbols of {}", files.program.display());
    let listener = TcpListener::bind(("127.0.0.1", options.listen.unwrap_or(0)))
        .map_err(|e| format!("a port of 127.0.0.1: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let script = match options.batch && options.listen.is_none() {
        true => Some(Script::read(std::io::stdin().lock())?),
        false => None,
    };
    let mut gdb = match options.listen {
        Some(_) => {
            println!("{}", by_hand(&files, port));
            None
        }
        None => {
            // A distribution's `gdb` may know the host's processor alone.
            let program = crate::debug_probe::gdb().unwrap_or_else(|_| PathBuf::from("gdb"));
            let child = Command::new(&program)
                .args(gdb_args(
                    &files,
                    port,
                    script.as_ref().map(|s| s.0.as_path()),
                ))
                .spawn()
                .map_err(|e| format!("gdb (name it in STAFETO_GDB, or use --listen): {e}"))?;
            ignore_interrupts();
            Some(child)
        }
    };
    let connected = accept(&listener, gdb.as_mut())?;
    drop(listener);
    let relayed = match connected {
        Some(socket) => relay(&mut stub, socket),
        None => Err("gdb ended before it connected".to_owned()),
    };
    stub.close();
    if let Some(mut gdb) = gdb {
        let status = gdb.wait().map_err(|e| format!("gdb: {e}"))?;
        if !status.success() {
            return Err(format!("gdb ended with {status}"));
        }
    }
    relayed
}

pub fn command(args: &[String]) -> Result<(), String> {
    let options = parse(args)?;
    let (stub, _mode) = match &options.via {
        Via::Command(command) => (Stub::spawn(command)?, None),
        Via::Serial { device, baud } => line(device, *baud)?,
    };
    serve(stub, &crate::target_dir(), &options)
}
