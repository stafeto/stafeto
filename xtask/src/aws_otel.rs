// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask aws image --otel` (#1012): the debug image of EC2 that sends spans of the
//! kernel's IPC calls to CloudWatch. It is the ordinary image with four additions: the kernel
//! with its time stamps, the exporter `traced` with its record in init's table, what init, the
//! process service and the network service need to serve it, and `/etc/otel.conf` with
//! `relay on`. The image is private: its name says `debug-otel` and `aws release` refuses its
//! disk by the mark its init carries.

use crate::ImageProgram;

/// Set by `aws image --otel` before anything is built.
pub const ENV: &str = "STAFETO_OTEL";

/// The bytes only an init built with the feature `aws-otel` carries
/// (`init::table::DEBUG_OTEL_MARK`).
pub const MARK: &[u8] = b"stafeto-debug-otel";

/// One call in `SAMPLE` is kept (docs/aws-monitoring.md says why).
pub const SAMPLE: u32 = 500;

/// The stack of `traced`: the frames of the pass and of the line of counters, with room.
const STACK_SIZE: u32 = 128 * 1024;

pub fn requested() -> bool {
    std::env::var(ENV).as_deref() == Ok("1")
}

/// `/etc/otel.conf` of the image.
pub fn config() -> &'static [u8] {
    static TEXT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| format!("relay on\nservice stafeto\nsample {SAMPLE}\n"))
        .as_bytes()
}

/// Adds the exporter and what serves it to the programs of an image of EC2.
pub fn add(programs: &mut Vec<ImageProgram>) {
    for program in programs.iter_mut() {
        let more = match program.0 {
            "init" => "aws-otel",
            "netd" => "live-ring",
            _ if program.1 == "posix-process-service" => "trace",
            _ => continue,
        };
        if !program.3.contains(&more) {
            let mut features = program.3.to_vec();
            features.push(more);
            program.3 = Box::leak(features.into_boxed_slice());
        }
    }
    if !programs.iter().any(|p| p.0 == "traced") {
        programs.push(("traced", "traced", STACK_SIZE, &["live-ring"]));
    }
}

/// The options `--otel` goes with no other of: a debug image is private and has one purpose.
pub fn check(args: &[String]) -> Result<(), String> {
    const ALONE: [&str; 2] = ["--otel", "--session"];
    let other = args
        .iter()
        .enumerate()
        .filter(|(i, a)| a.starts_with("--") && !(*i > 0 && args[i - 1] == "--session"))
        .find(|(_, a)| !ALONE.contains(&a.as_str()));
    match other {
        Some((_, a)) => Err(format!(
            "--otel makes a private debug image and takes --session alone: {a} is refused"
        )),
        None => Ok(()),
    }
}

/// Why a disk is not published: it holds the mark of an image for its maker alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    /// The debug image of `aws image --otel`.
    DebugOtel,
    /// An image built with `--no-watchdog`.
    Unarmed,
    /// The image of `aws image --debugger`.
    Debugger,
}

impl Mark {
    const ALL: [Mark; 3] = [Mark::DebugOtel, Mark::Unarmed, Mark::Debugger];

    /// The bytes on the disk.
    pub fn bytes(self) -> &'static [u8] {
        match self {
            Mark::DebugOtel => MARK,
            Mark::Unarmed => crate::armed::MARK,
            Mark::Debugger => crate::debug_image::MARK,
        }
    }

    /// The image the disk is of, as a refusal names it.
    pub fn image(self) -> &'static str {
        match self {
            Mark::DebugOtel => "the debug image (`aws image --otel`)",
            Mark::Unarmed => "an image built with --no-watchdog",
            Mark::Debugger => "the image of the debugger (`aws image --debugger`)",
        }
    }
}

/// The mark the file at `path` holds, if any: a disk is read whole, in blocks that overlap by
/// the longest mark's length, so that a mark across two blocks is found.
pub fn marked(path: &std::path::Path) -> Result<Option<Mark>, String> {
    use std::io::Read as _;
    let say = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut file = std::fs::File::open(path).map_err(say)?;
    let mut buffer = vec![0u8; 1 << 20];
    let mut kept = 0;
    let longest = Mark::ALL
        .into_iter()
        .map(|m| m.bytes().len())
        .max()
        .unwrap_or(1);
    loop {
        let n = file.read(&mut buffer[kept..]).map_err(say)?;
        if n == 0 {
            return Ok(None);
        }
        let end = kept + n;
        let holds = |m: &Mark| {
            buffer[..end]
                .windows(m.bytes().len())
                .any(|w| w == m.bytes())
        };
        if let Some(mark) = Mark::ALL.into_iter().find(holds) {
            return Ok(Some(mark));
        }
        kept = end.min(longest - 1);
        buffer.copy_within(end - kept..end, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn the_option_goes_with_the_session_alone() {
        assert_eq!(check(&words("--otel")), Ok(()));
        assert_eq!(check(&words("--otel --session s1")), Ok(()));
        for other in [
            "--public",
            "--publish",
            "--disk x",
            "--layered",
            "--trace",
            "--profile",
            "--wake",
            "--cost",
            "--kind vpn",
        ] {
            assert!(
                check(&words(&format!("--otel {other}"))).is_err(),
                "{other}"
            );
        }
    }

    #[test]
    fn the_mark_is_found_across_two_blocks() {
        let dir = crate::target_dir().join(format!("aws-otel-mark-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("disk.raw");
        for mark in Mark::ALL {
            let mut disk = vec![0u8; 3 << 20];
            std::fs::write(&path, &disk).unwrap();
            assert_eq!(marked(&path), Ok(None));
            let at = (1 << 20) - 5;
            disk[at..at + mark.bytes().len()].copy_from_slice(mark.bytes());
            std::fs::write(&path, &disk).unwrap();
            assert_eq!(marked(&path), Ok(Some(mark)));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_exporter_and_its_servers_are_added_and_nothing_else() {
        let plain = crate::aws_program_list(true, false);
        let mut programs = plain.clone();
        add(&mut programs);
        assert_eq!(programs.len(), plain.len() + 1);
        for (was, is) in plain.iter().zip(&programs) {
            let more: &[&str] = match was.0 {
                "init" => &["aws-otel"],
                "netd" => &["live-ring"],
                _ if was.1 == "posix-process-service" => &["trace"],
                _ => &[],
            };
            assert_eq!((was.0, was.1, was.2), (is.0, is.1, is.2));
            assert_eq!(is.3, [was.3, more].concat(), "{}", was.0);
        }
        assert_eq!(programs.last().unwrap().0, "traced");
    }

    #[test]
    fn a_marked_disk_is_not_released() {
        let dir = crate::target_dir().join(format!("aws-otel-release-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("root.raw");
        for mark in Mark::ALL {
            std::fs::write(&path, [b"disk ".as_slice(), mark.bytes()].concat()).unwrap();
            let refused = crate::aws::refuse_marked(&path).unwrap_err();
            assert!(
                refused.contains(mark.image()) && refused.contains("is not published"),
                "{refused}"
            );
        }
        std::fs::write(&path, b"disk").unwrap();
        assert_eq!(crate::aws::refuse_marked(&path), Ok(()));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
