// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask sd-read-probe` and `sd-read-breaks`: the image of the first run of the SD card
//! driver on a Raspberry Pi 5 (`cargo xtask pi5 --sd-read`) on QEMU's `virt`, whose SD host
//! controller stands for the board's slot. The shell of the board with the reading build of
//! `sd-blk` and its reader (tests/sd-read). The host computes the checksums of the card file
//! and compares; the file must stay as it was.
//!
//! - `plain`: a card with no table of this system: the shell comes up, the whole card is read
//!   and the checksums are the host's, the driver ends twice under reads.
//! - `ours`: a card with a partition of this system: the same, and the partition is named.
//! - `empty`: no card; `bare`: no controller. The shell comes up and the reader finds no disk.

use super::*;
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// The size of the card: a power of two above 2 GiB, so that QEMU's card counts blocks.
const CARD_BYTES: u64 = 4 << 30;
/// What the reader reads, and what one checksum covers.
const READ_BYTES: u64 = 64 << 20;
const RANGE_BYTES: u64 = 4 << 20;
const SECTOR: u64 = 512;
const ONLY_READS: &str = "sd-blk: this build only reads: it serves the whole card for reading";
const READ_ONLY: &str = "sd-read: a WRITE is READ_ONLY";
const STOP_WORD: &str = "sd-blk: the last response word after several blocks: ";
const DONE: &str = "sd-read: done: 131072 sectors, the driver ended 2 times";
const ENDED: &str = "sd-read: ended the driver with reads not yet taken";
const STOPPED: &str = "init: datadisk device stopped and confirmed";

/// A card file of a run, removed with it.
struct Card(PathBuf);

impl Drop for Card {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn open(path: &Path) -> Result<std::fs::File, String> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The last range of the card that the reader reads, and the bytes of it that get a pattern:
/// the backup table of a card of ours lies behind them.
const END_AT: u64 = CARD_BYTES - RANGE_BYTES;
const END_PATTERN: u64 = 3 << 20;

/// `len` bytes of the card: every sector differs from its neighbours, and none is a table this
/// system would take.
fn pattern(mut x: u64, len: u64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len as usize);
    while bytes.len() < len as usize {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        bytes.extend_from_slice(&x.to_le_bytes());
    }
    bytes
}

impl Card {
    /// A card of pattern bytes; `ours` gives it the table of `sd-probe` with a partition of
    /// this system, whose blocks lie past the table within the bytes that are read.
    fn new(what: &str, ours: bool) -> Result<Card, String> {
        let card =
            Card(std::env::temp_dir().join(format!("stafeto-sdr-{}-{what}.img", unique_id())));
        if ours {
            sd_probe::make_card(&card.0, 32 << 20)?;
        } else {
            qemu::store_file(&card.0, CARD_BYTES, true)?;
        }
        // Past the first 8 MiB, where neither table lies.
        let from = 8 << 20;
        let mut file = open(&card.0)?;
        file.seek(SeekFrom::Start(from))
            .and_then(|_| {
                file.write_all(&pattern(0x9E37_79B9_7F4A_7C15, READ_BYTES)[from as usize..])
            })
            .and_then(|()| file.seek(SeekFrom::Start(END_AT)))
            .and_then(|_| file.write_all(&pattern(0x2545_F491_4F6C_DD1D, END_PATTERN)))
            .map_err(|e| format!("{}: {e}", card.0.display()))?;
        Ok(card)
    }

    /// The lines the reader prints for the bytes of this file.
    fn expected(&self) -> Result<Vec<String>, String> {
        let mut file = open(&self.0)?;
        let mut range = vec![0; RANGE_BYTES as usize];
        let sectors = RANGE_BYTES / SECTOR;
        (0..READ_BYTES / RANGE_BYTES)
            .chain([END_AT / RANGE_BYTES])
            .map(|i| {
                file.seek(SeekFrom::Start(i * RANGE_BYTES))
                    .and_then(|_| file.read_exact(&mut range))
                    .map_err(|e| format!("{}: {e}", self.0.display()))?;
                let hex: String = Sha256::digest(&range)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                Ok(format!(
                    "sd-read: {sectors} sectors from {}: sha256 {hex}",
                    i * sectors
                ))
            })
            .collect()
    }

    /// The checksum of the whole file.
    fn whole(&self) -> Result<Vec<u8>, String> {
        let mut file = open(&self.0)?;
        let mut sha = Sha256::new();
        let mut buffer = vec![0; 1 << 20];
        loop {
            let n = file
                .read(&mut buffer)
                .map_err(|e| format!("{}: {e}", self.0.display()))?;
            if n == 0 {
                return Ok(sha.finalize().to_vec());
            }
            sha.update(&buffer[..n]);
        }
    }
}

struct Guest {
    kernel: Artifacts,
    image: PathBuf,
}

impl Guest {
    fn new(name: &'static str, programs: &'static [ImageProgram]) -> Result<Guest, String> {
        Ok(Guest {
            kernel: probe_kernel(programs)?,
            image: build_boot_image(name, programs, BOOT_PROFILE)?,
        })
    }

    /// Boots, waits for the reader to end, then asks the shell for an answer.
    fn run(&self, devices: Vec<String>) -> Result<Vec<String>, String> {
        self.run_until_line(devices, "init: sd-read ended: ", BOOT_TIMEOUT * 4)
    }

    /// Boots, waits for the line that begins with `end`, then asks the shell for an answer.
    fn run_until_line(
        &self,
        devices: Vec<String>,
        end: &str,
        limit: std::time::Duration,
    ) -> Result<Vec<String>, String> {
        let mut cmd = qemu::command(&qemu::VIRT, &self.kernel.image, Some(&self.image));
        cmd.args(qemu::HEADLESS).args(devices);
        let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
        let driven = (|| {
            run.expect_line("the end of the run", |l| l.starts_with(end), limit)?;
            run.send("echo shell-answers-$((40+2))")?;
            run.expect("shell-answers-42", BOOT_TIMEOUT)
        })();
        let outcome = run.stop();
        symbolize::backtrace(&outcome.lines, &self.kernel.elf);
        driven.map(|()| outcome.lines)
    }
}

fn said(lines: &[String]) -> Vec<&String> {
    lines
        .iter()
        .filter(|l| l.starts_with("sd") || l.starts_with("init: "))
        .collect()
}

/// A card read whole, twice ended under reads, the checksums the host's, the file untouched.
fn read(guest: &Guest, what: &str, ours: bool) -> Result<(), String> {
    let card = Card::new(what, ours)?;
    let expected = card.expected()?;
    let before = card.whole()?;
    let lines = guest.run(qemu::sd_card(&card.0))?;
    // A sum that was printed and differs tells more than what failed after it.
    if let Some(wrong) = lines
        .iter()
        .find(|l| l.starts_with("sd-read: ") && l.contains(": sha256 ") && !expected.contains(l))
    {
        return Err(format!("a checksum differs from the host's: {wrong:?}"));
    }
    if let Some(failed) = lines.iter().find(|l| l.starts_with("sd-read: failed")) {
        return Err(failed.clone());
    }
    let partition = if ours {
        "sd-blk: the partition: 65536 sectors at 16384"
    } else {
        "sd-blk: no partition to serve: "
    };
    for wanted in [partition, ONLY_READS, READ_ONLY, STOP_WORD, DONE] {
        if !lines.iter().any(|l| l.starts_with(wanted)) {
            return Err(format!("no line {wanted:?}: {:?}", said(&lines)));
        }
    }
    for wanted in &expected {
        if !lines.iter().any(|l| l == wanted) {
            return Err(format!(
                "a checksum differs from the host's: no line {wanted:?}: {:?}",
                said(&lines)
            ));
        }
    }
    let ends = lines.iter().filter(|l| *l == ENDED).count();
    let stops = lines.iter().filter(|l| *l == STOPPED).count();
    if ends != 2 || stops != 2 {
        return Err(format!(
            "{ends} ends of the driver and {stops} stops, 2 expected"
        ));
    }
    if card.whole()? != before {
        return Err("the card changed".into());
    }
    println!(
        "sd-read-probe {what}: the shell answers, {} checksums are the host's, two ends under reads, the card is as it was: ok",
        expected.len()
    );
    Ok(())
}

/// The shell comes up with no card in the slot, and with no controller.
fn without_card(guest: &Guest) -> Result<(), String> {
    let empty = ["-device", "sdhci-pci,bus=pcie.0,addr=0x3"]
        .map(String::from)
        .to_vec();
    for (what, devices, wanted) in [
        (
            "empty",
            empty,
            ["sd: down: NoCard", "sd-read: no disk, nothing to read"],
        ),
        (
            "bare",
            Vec::new(),
            [
                "init: datadisk did not load: BadState; broken",
                "sd-read: failed: no session",
            ],
        ),
    ] {
        let lines = guest.run(devices)?;
        for line in wanted {
            if !lines.iter().any(|l| l.starts_with(line)) {
                return Err(format!("{what}: no line {line:?}: {:?}", said(&lines)));
            }
        }
        println!("sd-read-probe {what}: the shell answers, the reader finds no disk: ok");
    }
    Ok(())
}

pub fn probe() -> Result<(), String> {
    let guest = guest("boot-pi5-sd-read-qemu.img", pi5::sd_read_qemu_programs())?;
    read(&guest, "plain", false)?;
    read(&guest, "ours", true)?;
    without_card(&guest)
}

fn guest(name: &'static str, programs: &'static [ImageProgram]) -> Result<Guest, String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    Guest::new(name, programs)
}

/// The break of the reading build: a read lands one sector past, and the checksums differ.
pub fn breaks() -> Result<(), String> {
    let guest = guest(pi5::SD_BREAK_IMAGE, pi5::sd_read_break_programs())?;
    const WORDS: &str = "a checksum differs from the host's";
    match read(&guest, "plain", false) {
        Err(said) if said.contains(WORDS) => {
            println!("sd-read-breaks: break-sd-blk-read-shift is caught: {WORDS}");
            Ok(())
        }
        Err(said) => Err(format!(
            "sd-read-breaks: caught with other words than {WORDS:?}: {said}"
        )),
        Ok(()) => Err("sd-read-breaks: break-sd-blk-read-shift is not caught".into()),
    }
}

/// The board has four CPUs, and the witness of the experiment stands on the third.
fn four_cpus(mut devices: Vec<String>) -> Vec<String> {
    devices.extend(["-smp".to_owned(), "4".to_owned()]);
    devices
}

/// The ticks each CPU stood still in the witness's line, CPU 0 first.
fn still(lines: &[String]) -> Result<[u32; 4], String> {
    let line = lines
        .iter()
        .find(|l| l.starts_with("sd-witness: still for "))
        .ok_or("no line of the beats")?;
    let words: Vec<&str> = line.split([' ', ',']).collect();
    let mut out = [0; 4];
    for (cpu, out) in out.iter_mut().enumerate() {
        *out = words
            .iter()
            .position(|w| *w == format!("CPU{cpu}"))
            .and_then(|at| words.get(at + 1)?.parse().ok())
            .ok_or_else(|| format!("no count of CPU{cpu} in {line:?}"))?;
    }
    Ok(out)
}

/// The witness of the experiment on QEMU (stafeto#1747): with a register access planted to never
/// end, with a thread planted to take CPU 0 from the beats, and with one that takes it from init,
/// the console and the power service, it names the last accesses and the CPU. In the last case its
/// lines come out with the report of the kernel's watchdog.
pub fn witness() -> Result<(), String> {
    let stuck: &'static [&'static str] = &["crash", "plant-stuck-access"];
    let hog: &'static [&'static str] = &["crash", "plant-cpu-hog"];
    let has = |lines: &[String], start: &str, end: &str| {
        lines.iter().any(|l| {
            l.starts_with("sd-witness: ")
                && l["sd-witness: ".len()..].starts_with(start)
                && l.ends_with(end)
        })
    };
    let show = |lines: &[String]| {
        for l in lines
            .iter()
            .filter(|l| l.starts_with("sd-witness:") || l.starts_with("stafeto: watchdog"))
        {
            println!("{l}");
        }
    };
    for (image, faults, cpu0_stopped) in [
        (pi5::SD_STUCK_IMAGE, stuck, false),
        (pi5::SD_HOG_IMAGE, hog, true),
    ] {
        let guest = guest(image, pi5::sd_planted_programs(faults))?;
        let card = Card::new("witness", true)?;
        let lines = guest.run_until_line(
            four_cpus(qemu::sd_card(&card.0)),
            "sd-witness: -0 ",
            BOOT_TIMEOUT * 3,
        )?;
        show(&lines);
        let still = still(&lines)?;
        let right = if cpu0_stopped {
            still[0] >= 10 && has(&lines, "-0 ", " done")
        } else {
            still.iter().all(|&n| n < 10) && has(&lines, "-0 ", " begun")
        };
        if !right || !has(&lines, "-7 ", " done") {
            return Err(format!("the witness is wrong: {:?}", said(&lines)));
        }
    }
    let guest = guest(pi5::SD_TOP_IMAGE, pi5::sd_top_programs())?;
    let card = Card::new("witness", true)?;
    let mut cmd = qemu::command(&qemu::VIRT, &guest.kernel.image, Some(&guest.image));
    cmd.args(qemu::HEADLESS)
        .args(four_cpus(qemu::sd_card(&card.0)));
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let driven = run.expect_line(
        "the report of the watchdog",
        |l| l.starts_with("stafeto: watchdog: no feed for "),
        BOOT_TIMEOUT * 3,
    );
    let lines = run.stop().lines;
    show(&lines);
    driven?;
    let report = lines
        .iter()
        .position(|l| l.starts_with("stafeto: watchdog: no feed for "))
        .ok_or("no report of the watchdog")?;
    let before = &lines[..report];
    let held = before
        .iter()
        .rev()
        .find_map(|l| {
            l.strip_prefix("sd-witness: CPU 0 held for ")?
                .strip_suffix(" ms")?
                .parse::<u32>()
                .ok()
        })
        .ok_or("no time of the held CPU before the report")?;
    if still(before)?[0] < 10 || !has(before, "-0 ", "done") || held >= 15_000 {
        return Err(format!("the witness is wrong: {:?}", said(before)));
    }
    println!("sd-witness-probe: the report of the watchdog came {held} ms after CPU 0 was held");
    println!("sd-witness-probe: the witness names a stuck access and a stopped CPU: ok");
    Ok(())
}

/// The experiment of stafeto#1616 on QEMU: every start of every variant succeeds there, the reads
/// are abandoned, and the card is as it was.
pub fn starts() -> Result<(), String> {
    let guest = guest(pi5::SD_STARTS_QEMU_IMAGE, pi5::sd_starts_qemu_programs())?;
    let card = Card::new("starts", true)?;
    let before = card.whole()?;
    let lines = guest.run_until_line(
        four_cpus(qemu::sd_card(&card.0)),
        "sd-diag: starts done: end",
        BOOT_TIMEOUT * 20,
    )?;
    if card.whole()? != before {
        return Err("the card changed".into());
    }
    // The first start of all has no read abandoned before it, so it counts apart from stop Z.
    for (stop, of, apart) in [("Z", 19, 1), ("K", 20, 0)] {
        for wanted in [
            format!(
                "sd-diag: starts done: stop {stop}: 0 failed of {of}, 0 stuck, 0 stops with a reset bit left"
            ),
            format!("sd-diag: starts done: stop {stop}: apart 0 failed of {apart}"),
        ] {
            if !lines.iter().any(|l| l.starts_with(&wanted)) {
                return Err(format!("no line {wanted:?}: {:?}", said(&lines)));
            }
        }
    }
    println!(
        "sd-starts-probe: 40 starts after two kinds of stop succeed, the card is as it was: ok"
    );
    Ok(())
}
