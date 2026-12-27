// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask sd-probe` and `cargo xtask sd-breaks`: the SD card service (services/sd-blk)
//! on QEMU's `virt` with `sdhci-pci` and `sd-card`. The card is a sparse file of 4 GiB with
//! three partitions: a data partition, the one of this system (64 MiB, the disk the service
//! gives) and a package store right behind it. Every run that writes ends with a comparison of
//! the file with a card just made: all outside the partition of this system is the same byte.
//!
//! - `blk`: the probe of the disk service (tests/blk-probe): the pattern written and flushed,
//!   then, in a new run, read back, a CRASH and the restarted service.
//! - `restart`: four writes not yet taken and a CRASH; what was answered is there.
//! - `gone`: the host takes the medium away (`eject` on QEMU's monitor); every operation is IO.
//! - `refused`: no controller, no card, a card with no partition of this system, and one whose
//!   first table is damaged (served read only): neither card changes.
//! - `data`: the data volume on the card (the data probe's two boots), then the machine killed
//!   in the middle of the series (`data-crash` at one point).

use super::*;
use crate::monitor::Monitor;
use datafs::gpt::{self, Device, DeviceError, New, SECTOR};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The size of the card: a power of two above 2 GiB, so that QEMU's card counts blocks.
const CARD_BYTES: u64 = 4 << 30;
/// The first sector of the partition of this system, 8 MiB in.
const OURS_AT: u64 = 16_384;
/// The sectors of the partition behind it.
const BEHIND: u64 = 8192;
/// The sectors of the partition of the block probe: 64 MiB, what the probe expects.
const PROBE_BYTES: u64 = 64 << 20;
const ENDS: &str = "init: blk-probe ended: ";
const ENDED: &str = "init: blk-probe ended: exit code 0, not restarted";
const CARD_LINE: &str = "sd-blk: card of 8388608 sectors, ";
const PARTITION_LINE: &str = "sd-blk: the partition: 131072 sectors at 16384";
const POLLING: &str = "sd-blk: no interrupt, polling";
const WAITING: &str = "blk-probe: waiting for the card to go";
const STOPPED: &str = "init: blk device stopped and confirmed";
const CHANGED: &str = "the card changed outside the partition";

struct File512(std::fs::File);

impl Device for File512 {
    fn sectors(&self) -> u64 {
        CARD_BYTES / SECTOR as u64
    }

    fn read(&mut self, sector: u64, out: &mut [u8]) -> Result<(), DeviceError> {
        self.0
            .seek(SeekFrom::Start(sector * SECTOR as u64))
            .and_then(|_| self.0.read_exact(out))
            .map_err(|_| DeviceError)
    }

    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), DeviceError> {
        self.0
            .seek(SeekFrom::Start(sector * SECTOR as u64))
            .and_then(|_| self.0.write_all(data))
            .map_err(|_| DeviceError)
    }

    fn flush(&mut self) -> Result<(), DeviceError> {
        Ok(())
    }
}

/// A card at `path` whose partition of this system has `bytes` of zeros; `ours` false gives that
/// partition another type.
fn make(path: &Path, bytes: u64, ours: bool) -> Result<(), String> {
    qemu::store_file(path, CARD_BYTES, true)?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let end = OURS_AT + bytes / SECTOR as u64;
    let part = |kind, first, last, name| New {
        kind,
        first,
        last,
        name,
    };
    let kind = if ours {
        sd_window::TYPE_STAFETO
    } else {
        gpt::TYPE_DATA
    };
    let parts = [
        part(gpt::TYPE_DATA, 2048, OURS_AT - 1, "other"),
        part(kind, OURS_AT, end - 1, "stafeto"),
        part(gpt::TYPE_STORE, end, end + BEHIND - 1, "behind"),
    ];
    gpt::create(&mut File512(file), &parts, 0x5d)
        .map_err(|e| format!("the table of {}: {e:?}", path.display()))?;
    Ok(())
}

pub fn make_card(path: &Path, bytes: u64) -> Result<(), String> {
    make(path, bytes, true)
}

/// Every byte of the card at `path` outside the partition of `bytes` is that of a new card.
pub fn outside_unchanged(path: &Path, bytes: u64) -> Result<(), String> {
    let fresh = Card::new("fresh");
    make_card(&fresh.0, bytes)?;
    let from = OURS_AT * SECTOR as u64;
    same(path, &fresh.0, &[(0, from), (from + bytes, CARD_BYTES)])
}

/// The stretches of the two files are equal.
fn same(a: &Path, b: &Path, stretches: &[(u64, u64)]) -> Result<(), String> {
    let open = |p: &Path| std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()));
    let (mut a, mut b) = (open(a)?, open(b)?);
    let (mut left, mut right) = (vec![0; 1 << 20], vec![0; 1 << 20]);
    for &(from, to) in stretches {
        let mut at = from;
        for f in [&mut a, &mut b] {
            f.seek(SeekFrom::Start(from)).map_err(|e| e.to_string())?;
        }
        while at < to {
            let n = (to - at).min(1 << 20) as usize;
            a.read_exact(&mut left[..n]).map_err(|e| e.to_string())?;
            b.read_exact(&mut right[..n]).map_err(|e| e.to_string())?;
            if left[..n] != right[..n] {
                let k = left[..n].iter().zip(&right[..n]).position(|(x, y)| x != y);
                return Err(format!("{CHANGED}, at byte {}", at + k.unwrap_or(0) as u64));
            }
            at += n as u64;
        }
    }
    Ok(())
}

/// A card file of a run, removed with it.
struct Card(PathBuf);

impl Card {
    fn new(what: &str) -> Card {
        Card(std::env::temp_dir().join(format!("stafeto-sd-{}-{what}.img", crate::unique_id())))
    }

    /// The first bytes of the partition of this system: the mark of a mode of the probe.
    fn mark(&self, mark: &[u8]) -> Result<(), String> {
        std::fs::OpenOptions::new()
            .write(true)
            .open(&self.0)
            .and_then(|mut f| {
                f.seek(SeekFrom::Start(OURS_AT * SECTOR as u64))?;
                f.write_all(mark)
            })
            .map_err(|e| format!("{}: {e}", self.0.display()))
    }
}

impl Drop for Card {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The probe's image over the card, the service with `crash` and the break given.
const fn programs(features: &'static [&'static str]) -> [ImageProgram; 4] {
    [
        (
            "init",
            "init",
            INIT_STACK_SIZE,
            &["table-blk-probe", "sd-disk"],
        ),
        ("uart", "uart", UART_STACK_SIZE, &[]),
        ("sd-blk", "sd-blk", blk_probe::BLK_STACK_SIZE, features),
        ("blk-probe", "blk-probe", CHILD_STACK_SIZE, &[]),
    ]
}

pub const PROGRAMS: [ImageProgram; 4] = programs(&["crash"]);
const BREAK_RANGE: [ImageProgram; 4] = programs(&["crash", "break-sd-blk-range"]);
const BREAK_OFFSET: [ImageProgram; 4] = programs(&["crash", "break-sd-blk-write-offset"]);
const BREAK_LOST: [ImageProgram; 4] = programs(&["crash", "break-sd-blk-write-lost"]);
const BREAK_ERROR_OK: [ImageProgram; 4] = programs(&["crash", "break-sd-blk-error-ok"]);
const BREAK_FLUSH: [ImageProgram; 4] = programs(&["crash", "break-sd-blk-flush-forgets"]);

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

    /// The machine with no SD host controller.
    fn bare(&self) -> Command {
        let mut cmd = qemu::command(&qemu::VIRT, &self.kernel.image, Some(&self.image));
        cmd.args(qemu::HEADLESS);
        cmd
    }

    fn command(&self, card: &Card) -> Command {
        let mut cmd = self.bare();
        cmd.args(qemu::sd_card(&card.0));
        cmd
    }

    /// A run until init tells that the probe ended.
    fn run(&self, card: &Card) -> Result<Vec<String>, String> {
        let output = run_until(
            self.command(card),
            BOOT_TIMEOUT * 4,
            Some(ENDS),
            &self.kernel.elf,
        )?;
        Ok(output.lines)
    }
}

/// The probe ended well, with no failure, `starts` starts of the service on the card and every
/// line of `wanted`.
fn verdict(lines: &[String], starts: usize, wanted: &[&str]) -> Result<(), String> {
    if let Some(failed) = lines.iter().find(|l| l.starts_with("blk-probe: failed")) {
        return Err(failed.clone());
    }
    let said = || {
        lines
            .iter()
            .filter(|l| l.starts_with("sd-blk: ") || l.starts_with("blk-probe: "))
            .collect::<Vec<_>>()
    };
    let cards = lines.iter().filter(|l| l.starts_with(CARD_LINE)).count();
    let parts = lines.iter().filter(|l| *l == PARTITION_LINE).count();
    if cards != starts || parts != starts || lines.iter().any(|l| l == POLLING) {
        return Err(format!(
            "{starts} starts of the service on the card expected, with interrupts: {:?}",
            said()
        ));
    }
    blk_probe::probe_lines(lines, wanted)?;
    if !lines.iter().any(|l| l == ENDED) {
        return Err(format!("the probe did not end well: {:?}", said()));
    }
    Ok(())
}

/// The service was restarted, and init stopped the controller of the old instance first.
fn stopped(lines: &[String]) -> Result<(), String> {
    if lines.iter().any(|l| l == STOPPED) {
        Ok(())
    } else {
        Err(format!("no line {STOPPED:?}"))
    }
}

/// The pattern written, read back after a new start, and a restart of the service.
fn blk(programs: &'static [ImageProgram], name: &'static str) -> Result<(), String> {
    let guest = Guest::new(name, programs)?;
    let card = Card::new("blk");
    make_card(&card.0, PROBE_BYTES)?;
    let lines = guest.run(&card)?;
    outside_unchanged(&card.0, PROBE_BYTES)?;
    verdict(&lines, 1, &blk_probe::WRITE_LINES)?;
    let lines = guest.run(&card)?;
    outside_unchanged(&card.0, PROBE_BYTES)?;
    verdict(&lines, 2, &blk_probe::CHECK_LINES)?;
    stopped(&lines)?;
    println!(
        "sd-probe blk: refusals, a pattern of 4 MiB and the partition's tail written and flushed, the same read after a new start of QEMU and a restart of the service, nothing outside the partition changed: ok"
    );
    Ok(())
}

/// Writes in flight and a crash of the service.
fn restart(programs: &'static [ImageProgram], name: &'static str) -> Result<(), String> {
    let guest = Guest::new(name, programs)?;
    let card = Card::new("restart");
    make_card(&card.0, PROBE_BYTES)?;
    card.mark(b"STAFRST1")?;
    let lines = guest.run(&card)?;
    outside_unchanged(&card.0, PROBE_BYTES)?;
    stopped(&lines)?;
    verdict(
        &lines,
        2,
        &[
            "blk-probe: crashed blk with four writes not yet taken",
            "blk-probe: the first FLUSH after the restart: IO",
            "blk-probe: restart under writes: answered sectors kept, writes go on",
        ],
    )?;
    println!(
        "sd-probe restart: writes not yet taken, a crash, init's stop confirmed, the answered writes kept: ok"
    );
    Ok(())
}

/// The medium is taken away under the running service.
fn gone(programs: &'static [ImageProgram], name: &'static str) -> Result<(), String> {
    let guest = Guest::new(name, programs)?;
    let card = Card::new("gone");
    make_card(&card.0, PROBE_BYTES)?;
    card.mark(b"STAFGONE")?;
    let socket = std::env::temp_dir().join(format!("stafeto-sd-{}.mon", crate::unique_id()));
    let mut cmd = guest.command(&card);
    cmd.arg("-monitor")
        .arg(format!("unix:{},server=on,wait=off", socket.display()));
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let driven = (|| {
        let mut monitor = Monitor::connect(&socket, Duration::from_secs(20))?;
        run.expect_line(
            WAITING,
            |l| l == WAITING || l.starts_with(ENDS),
            BOOT_TIMEOUT,
        )?;
        monitor.command("eject -f sd", Duration::from_secs(10))?;
        run.expect_line(ENDS, |l| l.starts_with(ENDS), BOOT_TIMEOUT)
    })();
    let outcome = run.stop();
    let _ = std::fs::remove_file(&socket);
    driven?;
    outside_unchanged(&card.0, PROBE_BYTES)?;
    verdict(
        &outcome.lines,
        1,
        &[WAITING, "blk-probe: a card that is gone is IO"],
    )?;
    println!("sd-probe gone: a card taken out is IO for reads, writes and FLUSH: ok");
    Ok(())
}

/// Cards the service serves nothing of, or only reads: none of them changes.
fn refused() -> Result<(), String> {
    read_only_data()?;
    let guest = Guest::new("boot-sd-refused.img", &PROGRAMS)?;
    without_card(&guest)?;
    for (what, ours, line, probe) in [
        (
            "with no partition of this system",
            false,
            "sd-blk: no partition to serve: NoPartition",
            "blk-probe: failed: a READ before BUFFER was not refused",
        ),
        (
            "with a damaged first table",
            true,
            "sd-blk: the partition: 131072 sectors at 16384, read only: the start table is damaged",
            "blk-probe: sector 0 reads and a WRITE is READ_ONLY",
        ),
    ] {
        let card = Card::new("refused");
        make(&card.0, PROBE_BYTES, ours)?;
        if ours {
            damage_first_table(&card)?;
        }
        let before = Card::new("before");
        make(&before.0, PROBE_BYTES, ours)?;
        if ours {
            std::fs::copy(&card.0, &before.0).map_err(|e| e.to_string())?;
        }
        let lines = guest.run(&card)?;
        let said: Vec<_> = lines
            .iter()
            .filter(|l| l.starts_with("sd-blk: ") || l.starts_with("blk-probe: "))
            .collect();
        // The read only disk ends the probe well; a disk that is refused fails it.
        if !lines.iter().any(|l| l == line)
            || !lines.iter().any(|l| l == probe)
            || lines.iter().any(|l| l == ENDED) != ours
        {
            return Err(format!("a card {what}: {said:?}"));
        }
        same(&card.0, &before.0, &[(0, CARD_BYTES)])?;
        println!("sd-probe refused: a card {what} is left as it is: ok");
    }
    Ok(())
}

/// An empty slot, and a machine with no controller: the client gets no disk.
fn without_card(guest: &Guest) -> Result<(), String> {
    let mut empty = guest.bare();
    empty.args(["-device", "sdhci-pci,bus=pcie.0,addr=0x3"]);
    for (what, cmd, line, probe) in [
        (
            "an empty slot",
            empty,
            "sd: down: NoCard",
            "blk-probe: failed: a READ before BUFFER was not refused",
        ),
        (
            "a machine with no controller",
            guest.bare(),
            "broken",
            "blk-probe: failed: connect to blk",
        ),
    ] {
        let output = run_until(cmd, BOOT_TIMEOUT * 4, Some(ENDS), &guest.kernel.elf)?;
        let lines = output.lines;
        if !lines.iter().any(|l| l.contains(line)) || !lines.iter().any(|l| l == probe) {
            return Err(format!("{what}: {lines:?}"));
        }
        println!("sd-probe refused: {what} gives no disk: ok");
    }
    Ok(())
}

/// The header of the first table goes.
fn damage_first_table(card: &Card) -> Result<(), String> {
    std::fs::OpenOptions::new()
        .write(true)
        .open(&card.0)
        .and_then(|mut f| {
            f.seek(SeekFrom::Start(SECTOR as u64))?;
            f.write_all(&[0; 8])
        })
        .map_err(|e| e.to_string())
}

/// The data file service on a card it may only read, its partition blank: it gives the volume up
/// once, the probe ends, and the card is as it was.
fn read_only_data() -> Result<(), String> {
    let card = Card::new("data-ro");
    make_card(&card.0, PROBE_BYTES)?;
    damage_first_table(&card)?;
    let before = Card::new("data-ro-before");
    std::fs::copy(&card.0, &before.0).map_err(|e| e.to_string())?;
    let lines = data_probe::on_card(|| data_probe::writing_boot(&card.0))?;
    let said: Vec<_> = lines
        .iter()
        .filter(|l| l.starts_with("sd-blk: ") || l.starts_with("datafs") || l.starts_with("data-"))
        .collect();
    for wanted in [
        "datafs: the disk failed or is too small",
        "data-probe: failed: mkdir /w",
    ] {
        if lines.iter().filter(|l| *l == wanted).count() != 1 {
            return Err(format!(
                "a data volume on a card to be read only: no one line {wanted:?}: {said:?}"
            ));
        }
    }
    same(&card.0, &before.0, &[(0, CARD_BYTES)])?;
    println!(
        "sd-probe refused: the data file service gives up a card to be read only once, and leaves it: ok"
    );
    Ok(())
}

/// The data volume on the card: the data probe, and a machine killed in the middle of it.
fn data() -> Result<(), String> {
    data_probe::on_card(|| {
        data_probe::probe()?;
        data_probe::crash(&["200".to_string()])
    })?;
    println!("sd-probe data: the data volume lives on the card: ok");
    Ok(())
}

/// How many runs went on only after xtask woke their QEMU (`qemu::woken`).
fn tell_woken(what: &str) {
    println!(
        "{what}: QEMU slept past a timer and was woken in {} runs",
        qemu::woken()
    );
}

pub fn probe() -> Result<(), String> {
    let rows = all_rows();
    tell_woken("sd-probe");
    rows
}

fn all_rows() -> Result<(), String> {
    blk(&PROGRAMS, "boot-sd-probe.img")?;
    restart(&PROGRAMS, "boot-sd-probe.img")?;
    gone(&PROGRAMS, "boot-sd-probe.img")?;
    refused()?;
    data()
}

type Row = fn(&'static [ImageProgram], &'static str) -> Result<(), String>;

/// A machine that is really silent, stopped before its first instruction (`-S`): the connect
/// to its monitor changes nothing and the run fails at its limit.
fn silent_guest() -> Result<(), String> {
    let guest = Guest::new("boot-sd-silent.img", &PROGRAMS)?;
    let card = Card::new("silent");
    make_card(&card.0, PROBE_BYTES)?;
    let mut cmd = guest.command(&card);
    cmd.arg("-S");
    let before = qemu::woken();
    let output = run_until(cmd, Duration::from_secs(20), Some(ENDS), &guest.kernel.elf)?;
    if !output.timed_out || !output.lines.is_empty() || qemu::woken() != before {
        return Err(format!(
            "sd-breaks: a stopped machine did not fail its run: timed out {}, {:?}",
            output.timed_out, output.lines
        ));
    }
    println!("sd-breaks: a stopped machine fails its run, woken or not");
    Ok(())
}

/// Each break of the service, caught by its row with its words, and a silent machine.
pub fn breaks() -> Result<(), String> {
    silent_guest()?;
    let rows: [(&str, &[ImageProgram], &str, Row, &str); 5] = [
        ("range", &BREAK_RANGE, "boot-sd-range.img", blk, CHANGED),
        (
            "write-offset",
            &BREAK_OFFSET,
            "boot-sd-offset.img",
            blk,
            "blk-probe: failed: the pattern read back differs",
        ),
        (
            "write-lost",
            &BREAK_LOST,
            "boot-sd-lost.img",
            restart,
            "blk-probe: failed: an answered write was lost in the restart",
        ),
        (
            "error-ok",
            &BREAK_ERROR_OK,
            "boot-sd-error-ok.img",
            gone,
            "blk-probe: failed: a card that is gone never gave IO",
        ),
        (
            "flush-forgets",
            &BREAK_FLUSH,
            "boot-sd-flush.img",
            restart,
            "blk-probe: the first FLUSH after the restart: IO",
        ),
    ];
    for (name, programs, image, row, words) in rows {
        match row(programs, image) {
            Err(said) if said.contains(words) => {
                println!("sd-breaks: break-sd-blk-{name} is caught: {words}");
            }
            Err(said) => {
                return Err(format!(
                    "sd-breaks: break-sd-blk-{name}: another failure: {said}"
                ));
            }
            Ok(()) => return Err(format!("sd-breaks: break-sd-blk-{name} is not caught")),
        }
    }
    Ok(())
}
