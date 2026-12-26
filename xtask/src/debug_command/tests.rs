// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask debug` against a stub of its own on a pair of sockets.

use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};

use super::*;

const AT: u64 = 0x40_0000;
const NAME: &str = "/bin/debug-target";
/// Text of a serial line with the characters of the protocol.
const NOISE: &[u8] = b"noise + - $ # % line $OK#00\r\n";

/// A little-endian ELF64 file with one executable segment of `code` at `at`.
fn program(at: u64, code: &[u8], symbols: bool) -> Vec<u8> {
    let mut file = vec![0; 64 + 56];
    file[..6].copy_from_slice(b"\x7fELF\x02\x01");
    let mut put = |offset: usize, size: usize, value: u64| {
        file[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
    };
    put(0x20, 8, 64);
    put(0x36, 2, 56);
    put(0x38, 2, 1);
    put(64, 4, 1);
    put(64 + 4, 4, 1);
    put(64 + 8, 8, 64 + 56);
    put(64 + 16, 8, at);
    put(64 + 32, 8, code.len() as u64);
    file.extend_from_slice(code);
    if symbols {
        let sections = file.len() as u64;
        file.extend_from_slice(&[0; 64]);
        file[sections as usize + 4] = 2;
        file[0x28..0x30].copy_from_slice(&sections.to_le_bytes());
        file[0x3a] = 64;
        file[0x3c] = 1;
    }
    file
}

fn code(changed: Option<usize>) -> Vec<u8> {
    let mut code: Vec<u8> = (0..5000u32).map(|n| (n * 7 % 251) as u8).collect();
    if let Some(at) = changed {
        code[at] ^= 0xff;
    }
    code
}

/// Answers the packets that arrive on `line`, with `noise` around each
/// answer, and gives the list of commands it saw.
fn stub(mut line: UnixStream, noise: &'static [u8]) -> Arc<Mutex<Vec<String>>> {
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let all = seen.clone();
    std::thread::spawn(move || {
        let mut framer: Box<Framer<PACKET_MAX>> = Box::new(Framer::new());
        let memory = code(None);
        let mut byte = [0];
        while let Ok(1) = line.read(&mut byte) {
            if framer.feed(byte[0]) != Input::Packet {
                continue;
            }
            let command = String::from_utf8_lossy(framer.payload()).into_owned();
            all.lock().unwrap().push(command.clone());
            let reply = if command.starts_with("qXfer:exec-file:read") {
                format!("l{NAME}")
            } else if let Some(range) = command.strip_prefix('m') {
                let (at, len) = range.split_once(',').unwrap();
                let at = u64::from_str_radix(at, 16).unwrap().wrapping_sub(AT) as usize;
                let len = usize::from_str_radix(len, 16).unwrap();
                match memory.get(at..at.saturating_add(len)) {
                    Some(bytes) => bytes.iter().map(|b| format!("{b:02x}")).collect(),
                    None => "E01".to_owned(),
                }
            } else {
                "OK".to_owned()
            };
            let mut answer = noise.to_vec();
            answer.push(b'+');
            answer.extend(packet(&reply));
            answer.extend_from_slice(noise);
            if line.write_all(&answer).is_err() {
                break;
            }
        }
    });
    seen
}

#[derive(Clone, Default)]
struct Text(Arc<Mutex<Vec<u8>>>);

impl Write for Text {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A stub over a transport, or behind a serial line with noise.
fn connected(serial: bool) -> (Stub, Arc<Mutex<Vec<String>>>, Text) {
    let (near, far) = UnixStream::pair().unwrap();
    let read = near.try_clone().unwrap();
    let text = Text::default();
    if serial {
        let seen = stub(far, NOISE);
        (Stub::serial(read, near, text.clone()), seen, text)
    } else {
        let seen = stub(far, b"");
        (Stub::direct(read, near, None), seen, text)
    }
}

/// A directory of files of programs that goes away with the test.
struct Built(PathBuf);

impl Built {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "stafeto-debug-command-{name}-{}",
            crate::unique_id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        for place in ["incremental", "aarch64-unknown-none/release", "probes"] {
            std::fs::create_dir_all(dir.join(place)).unwrap();
        }
        Built(dir)
    }

    /// A file where the programs of the system are built.
    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join("aarch64-unknown-none/release").join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for Built {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn words(line: &str) -> Vec<String> {
    line.split_whitespace().map(str::to_owned).collect()
}

#[test]
fn the_three_forms_of_the_command_line() {
    let ssh = parse(&words("user@board 12")).unwrap();
    assert_eq!(
        ssh.via,
        Via::Command(words("ssh -T user@board doas gdbstub 12"))
    );
    let own = parse(&words(
        "--listen 2345 --batch -- ssh -p 2222 x doas gdbstub 7",
    ))
    .unwrap();
    assert_eq!(own.listen, Some(2345));
    assert!(own.batch);
    assert_eq!(own.via, Via::Command(words("ssh -p 2222 x doas gdbstub 7")));
    let serial = parse(&words("--exe a.elf --serial /dev/cu.board")).unwrap();
    assert_eq!(serial.exe, Some(PathBuf::from("a.elf")));
    assert_eq!(
        serial.via,
        Via::Serial {
            device: "/dev/cu.board".to_owned(),
            baud: 115_200
        }
    );
    for bad in [
        "",
        "board",
        "board init",
        "--serial",
        "--serial d 12",
        "--baud 9600 board 12",
        "--",
        "--other board 12",
    ] {
        assert!(parse(&words(bad)).is_err(), "{bad:?}");
    }
}

#[test]
fn the_program_and_its_file_by_the_memory_of_the_device() {
    for serial in [false, true] {
        let (mut stub, _, text) = connected(serial);
        let built = Built::new(if serial { "serial" } else { "direct" });
        // Another build of the same name, newer, with one byte changed in the
        // middle; the build without symbols; and the right one.
        built.file("debug-target-stripped", &program(AT, &code(None), false));
        let right = built.file("debug-target", &program(AT, &code(None), true));
        built.file("debug-target-other", &program(AT, &code(Some(312)), true));
        // A copy that a probe made is newer and lies outside the search.
        let copy = built.0.join("probes/debug-target");
        std::fs::write(copy, program(AT, &code(None), true)).unwrap();
        let found = files(&mut stub, &built.0, None).unwrap();
        assert_eq!(found.program, right, "serial {serial}");
        assert_eq!(found.library, None);
        if serial {
            let text = text.0.lock().unwrap().clone();
            assert!(String::from_utf8_lossy(&text).contains("noise + - "));
        }
    }
}

#[test]
fn a_file_of_another_build_is_refused() {
    let (mut stub, _, _) = connected(false);
    let built = Built::new("refused");
    let other = built.file("debug-target", &program(AT, &code(Some(4000)), true));
    let by_search = files(&mut stub, &built.0, None).map(|f| f.program);
    assert!(by_search.unwrap_err().contains("another build"));
    let by_name = files(&mut stub, &built.0, Some(&other)).map(|f| f.program);
    assert!(by_name.unwrap_err().contains("does not fit"));
}

#[test]
fn the_samples_of_a_long_segment_reach_its_end() {
    let pieces = samples(1 << 20);
    assert_eq!(pieces.len(), 1 + SAMPLES);
    assert_eq!(pieces[0], (0, HEAD));
    let &(at, len) = pieces.last().unwrap();
    assert_eq!(at + len, 1 << 20);
    assert!(samples(100).iter().all(|&(at, len)| at + len <= 100));
}

/// The bytes of a debugger reach the stub and its answers come back; one that
/// leaves a serial line without a word is detached for.
#[test]
fn a_session_is_passed_on_and_left_detached() {
    for serial in [false, true] {
        let (mut stub, seen, _) = connected(serial);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut debugger = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let socket = listener.accept().unwrap().0;
        let relayed = std::thread::spawn(move || relay(&mut stub, socket).map(|()| stub.close()));
        debugger.write_all(&packet("qAttached")).unwrap();
        let mut got = Vec::new();
        let mut byte = [0];
        while !got.windows(6).any(|w| w == b"$OK#9a") {
            assert_eq!(debugger.read(&mut byte).unwrap(), 1, "serial {serial}");
            got.push(byte[0]);
        }
        drop(debugger);
        relayed.join().unwrap().unwrap();
        let seen = seen.lock().unwrap().clone();
        let want: &[&str] = if serial {
            &["qAttached", "D"]
        } else {
            &["qAttached"]
        };
        assert_eq!(seen, want);
    }
}

#[test]
fn gdb_gets_the_files_and_the_port() {
    let files = Files {
        program: PathBuf::from("/t/program"),
        library: Some(PathBuf::from("/t/libc.so")),
    };
    let script = Script::read(&b"bt\n"[..]).unwrap();
    assert_eq!(std::fs::read(&script.0).unwrap(), b"bt\n");
    let args = gdb_args(&files, 2345, Some(&script.0));
    for want in [
        "file \"/t/program\"",
        "add-symbol-file \"/t/libc.so\" -o 0",
        "target remote 127.0.0.1:2345",
        &script.0.display().to_string(),
    ] {
        assert!(args.iter().any(|a| a == want), "{want}");
    }
    assert!(!gdb_args(&files, 2345, None).iter().any(|a| a == "-batch"));
    let hand = by_hand(&files, 2345);
    for want in [
        "gdb-remote 127.0.0.1:2345",
        "target modules add /t/libc.so",
        "target modules load --file /t/libc.so --slide 0",
    ] {
        assert!(hand.contains(want), "{want}");
    }
}
