// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask wlan-probe` and `wlan-breaks`: the Wi-Fi driver of the Raspberry Pi 5
//! (services/wlan, stafeto#1925) on QEMU. The virt machine has no radio chip: the driver drives
//! the SD host controller of the machine, and `radio-power` serves its model of the words. Over
//! an empty slot the controller keeps the bus power off. With an SD memory card in the slot the
//! first command of SDIO gets no answer, as such a card takes none. The chip is recognised on
//! the board alone; the library's host tests show the steps over a model of the chip. Here the
//! rows are the order of the power, the one line of the result and the end of the session after
//! it.

use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, SVC_STACK_SIZE, build_boot_image, pi5,
    probe_kernel, qemu, unique_id,
};
use std::path::PathBuf;
use std::time::Duration;

const IMAGE: &str = "boot-pi5-wlan-qemu.img";
const BREAK_IMAGE: &str = "boot-pi5-wlan-break.img";

const STEP: Duration = Duration::from_secs(90);

/// The line of the end of the session of the power.
const ENDED: &str = "radio-power: WL_ON: its session ended";

fn programs(driver: &'static [&'static str]) -> Vec<ImageProgram> {
    // The probe's table holds the console, the power service and the driver alone.
    let mut programs: Vec<ImageProgram> = pi5::programs()
        .iter()
        .filter(|p| p.0 == "uart")
        .copied()
        .collect();
    programs.insert(
        0,
        (
            "init",
            "init",
            INIT_STACK_SIZE,
            &["table-pi5", "pi5-wlan", "pi5-qemu"],
        ),
    );
    programs.push(("radio-power", "radio-power", SVC_STACK_SIZE, &["model"]));
    programs.push(("wlan", "wlan", pi5::WLAN_STACK_SIZE, driver));
    programs
}

pub fn probe_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| programs(&[]))
}

pub fn break_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| programs(&["break-wlan-early-close"]))
}

/// The size of the card's file, a power of two as QEMU asks. Nothing of it is read.
const CARD_BYTES: u64 = 64 << 20;

/// What stands in the slot, and the failure the driver must tell over it.
#[derive(Clone, Copy)]
enum Slot {
    Empty,
    Memory,
}

impl Slot {
    fn failure(self) -> &'static str {
        match self {
            // The word behind it is the register read back.
            Slot::Empty => "wlan: not recognised: Power(",
            Slot::Memory => "wlan: not recognised: NoAnswer(Timeout)",
        }
    }

    /// The devices of the machine, and the card's file, which lives as long as the run.
    fn devices(self) -> Result<(Vec<String>, Option<Card>), String> {
        Ok(match self {
            Slot::Empty => (
                ["-device", "sdhci-pci,bus=pcie.0,addr=0x3"]
                    .map(String::from)
                    .to_vec(),
                None,
            ),
            Slot::Memory => {
                let card =
                    Card(std::env::temp_dir().join(format!("stafeto-wlan-{}.img", unique_id())));
                std::fs::File::create(&card.0)
                    .and_then(|file| file.set_len(CARD_BYTES))
                    .map_err(|e| format!("wlan-probe: {}: {e}", card.0.display()))?;
                (qemu::sd_card(&card.0), Some(card))
            }
        })
    }
}

/// A card file of a run, removed with it.
struct Card(PathBuf);

impl Drop for Card {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Boots the image and reads the console up to the line `last`.
fn run(
    name: &'static str,
    programs: &'static [ImageProgram],
    slot: Slot,
    last: &str,
) -> Result<Vec<String>, String> {
    pi5::probe_limit("wlan-probe")?;
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    // The service and the driver stand on CPU 2.
    cmd.args(["-smp", "4"]);
    let (devices, _card) = slot.devices()?;
    cmd.args(devices);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let done = run.expect(last, STEP);
    let outcome = run.stop();
    done?;
    Ok(outcome.lines)
}

/// The rows of a run.
fn judge(lines: &[String], slot: Slot) -> Result<(), String> {
    let at = |what: &str| {
        lines
            .iter()
            .position(|l| l.contains(what))
            .ok_or_else(|| format!("wlan-probe: no line {what:?}"))
    };
    let ready = at("radio-power: WL_ON ready")?;
    let first = at("sdio: step ")?;
    let result = at(slot.failure())?;
    let ended = at(ENDED)?;
    if first < ready {
        return Err("wlan-probe: the controller was touched before the power was ready".into());
    }
    if ended < result {
        return Err("wlan-probe: the session of the power ended before the recognition".into());
    }
    let results = lines
        .iter()
        .filter(|l| l.contains("wlan: not recognised") || l.contains("wlan: the chip"))
        .count();
    if results != 1 {
        return Err(format!("wlan-probe: {results} lines of a result"));
    }
    Ok(())
}

pub fn probe() -> Result<(), String> {
    for slot in [Slot::Empty, Slot::Memory] {
        judge(&run(IMAGE, probe_programs(), slot, ENDED)?, slot)?;
        println!(
            "wlan-probe: power, then the controller, one line {:?}, then the session's end: ok",
            slot.failure()
        );
    }
    Ok(())
}

pub fn breaks() -> Result<(), String> {
    // The broken build ends the session first, so the result is the last line.
    let lines = run(
        BREAK_IMAGE,
        break_programs(),
        Slot::Memory,
        Slot::Memory.failure(),
    )?;
    match judge(&lines, Slot::Memory) {
        Err(why) if why.contains("ended before the recognition") => {
            println!("wlan-breaks: break-wlan-early-close is caught: {why}");
            Ok(())
        }
        Err(why) => Err(format!("wlan-breaks: another failure: {why}")),
        Ok(()) => Err("wlan-breaks: break-wlan-early-close was not caught".into()),
    }
}
