// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The load against a model of the chip: its registers, its memory and the order it needs. The
//! firmware and the settings of the tests are made up.

use super::*;
use std::collections::BTreeMap;
use std::format;
use std::string::String;
use std::vec::Vec;

const SDIO_BASE: u32 = 0x1800_2000;
const SDIO_WRAPPER: u32 = 0x1810_2000;
const ARM_BASE: u32 = 0x1800_3000;
const ARM_WRAPPER: u32 = 0x1810_3000;
const RADIO_BASE: u32 = 0x1800_1000;
const RADIO_WRAPPER: u32 = 0x1810_1000;
const LIST: u32 = 0x1810_9000;
/// Five banks of 160 KiB.
const SIZE: u32 = 5 * 20 * 8192;

/// The list of cores: the radio, the SDIO core and the processor, each with registers and a
/// wrapper.
fn list() -> Vec<u32> {
    let mut words = Vec::new();
    for (id, base, wrapper) in [
        (CORE_80211, RADIO_BASE, RADIO_WRAPPER),
        (CORE_SDIO, SDIO_BASE, SDIO_WRAPPER),
        (CORE_ARM_CR4, ARM_BASE, ARM_WRAPPER),
    ] {
        // The bus's core of a revision that has the sleep register.
        let revision = if id == CORE_SDIO { 21 << 24 } else { 0 };
        words.extend([u32::from(id) << 8 | 1, revision | 1 << 14 | 1]);
        words.extend([base | 5, wrapper | 2 << 6 | 5]);
    }
    words.push(0xf);
    words
}

#[derive(Default)]
struct Faults {
    /// The memory keeps another byte than the one written at this offset of the memory.
    flip: Option<u32>,
    ns_per_byte: u64,
    chip: Option<u32>,
    no_alp: bool,
    no_ht: bool,
    no_function2: bool,
    /// The keep-awake bit of the sleep register reads clear.
    asleep: bool,
    /// Each write takes this long once the first 4 KiB are in the memory.
    late_write_ns: u64,
}

struct Model {
    memory: BTreeMap<u32, u8>,
    registers: BTreeMap<u32, u32>,
    gate: Gate,
    awake_writes: Vec<u8>,
    csr: u8,
    enabled: u8,
    released: bool,
    now: u64,
    beat_at: u64,
    longest_silence: u64,
    said: Vec<String>,
    writes: usize,
    faults: Faults,
}

impl Model {
    fn new() -> Model {
        let mut registers = BTreeMap::new();
        // Out of reset with their clocks, the processor running.
        for wrapper in [ARM_WRAPPER, RADIO_WRAPPER, SDIO_WRAPPER] {
            registers.insert(wrapper + IOCTL, CLK);
            registers.insert(wrapper + RESET_CTL, 0);
        }
        Model {
            memory: BTreeMap::new(),
            registers,
            gate: Gate::default(),
            awake_writes: Vec::new(),
            csr: 0,
            enabled: FUNCTION_1,
            released: false,
            now: 0,
            beat_at: 0,
            longest_silence: 0,
            said: Vec::new(),
            writes: 0,
            faults: Faults {
                // The board moved the first 4 KiB, written and read back, in 5.7 ms.
                ns_per_byte: 700,
                ..Faults::default()
            },
        }
    }

    fn register_of(&self, address: u32) -> u32 {
        self.registers.get(&address).copied().unwrap_or(0)
    }

    fn running(&self) -> bool {
        self.register_of(ARM_WRAPPER + RESET_CTL) == 0
            && self.register_of(ARM_WRAPPER + IOCTL) & CPU_HALT == 0
    }

    fn in_memory(address: u32) -> bool {
        (erom::MEMORY_BASE..erom::MEMORY_BASE + SIZE).contains(&address)
    }

    fn bytes(&self, at: u32, len: usize) -> Vec<u8> {
        (0..len as u32)
            .map(|i| self.memory.get(&(at + i)).copied().unwrap_or(0))
            .collect()
    }

    fn transfer(&mut self, address: u32, len: usize) {
        assert!(
            address.is_multiple_of(4) && len.is_multiple_of(4) && len != 0,
            "a transfer of {len} bytes"
        );
        self.now += self.faults.ns_per_byte * len as u64;
    }
}

impl Target for Model {
    type Error = ();

    fn read(&mut self, address: u32, out: &mut [u8]) -> Result<(), ()> {
        self.transfer(address, out.len());
        if Model::in_memory(address) {
            out.copy_from_slice(&self.bytes(address, out.len()));
            return Ok(());
        }
        assert_eq!(out.len(), 4, "a register of another width");
        let word = match address {
            erom::CHIPCOMMON_BASE => self.faults.chip.unwrap_or(CHIP_WORD),
            a if a == erom::CHIPCOMMON_BASE + erom::EROM_POINTER => LIST,
            a if a >= LIST => list()[((a - LIST) / 4) as usize],
            a if a == ARM_BASE + erom::CR4_CAP => 0x32,
            a if a == ARM_BASE + erom::CR4_BANK_INFO => {
                assert!(self.register_of(ARM_BASE + erom::CR4_BANK_INDEX) < 5);
                19
            }
            a => self.register_of(a),
        };
        out.copy_from_slice(&word.to_le_bytes());
        Ok(())
    }

    fn write(&mut self, address: u32, data: &[u8]) -> Result<(), ()> {
        self.transfer(address, data.len());
        if self.memory.len() >= TIMED {
            self.now += self.faults.late_write_ns;
        }
        self.writes += 1;
        let (base, size) = self.gate.memory;
        let in_memory = address >= base
            && u64::from(address) + data.len() as u64 <= u64::from(base) + u64::from(size);
        let register = data.len() == 4 && self.gate.registers.contains(&address);
        let vector = self.gate.vector && address == 0 && data.len() == 4;
        assert!(
            in_memory || register || vector,
            "a write outside the gate at {address:#x}"
        );
        if in_memory || vector {
            assert!(!self.running(), "memory written while the processor runs");
            for (at, &byte) in (address..).zip(data) {
                let flipped = in_memory && self.faults.flip == Some(at - erom::MEMORY_BASE);
                self.memory.insert(at, byte ^ u8::from(flipped));
            }
            return Ok(());
        }
        let word = u32::from_le_bytes(data.try_into().unwrap());
        if address == SDIO_BASE + TO_CHIP_MAILBOX_DATA {
            assert!(
                self.csr & FORCE_HT != 0,
                "the mailbox before the fast clock is forced"
            );
        }
        self.registers.insert(address, word);
        if address == ARM_WRAPPER + IOCTL && self.running() && self.memory.contains_key(&0) {
            self.released = true;
        }
        Ok(())
    }

    fn register(&mut self, function: u32, address: u32, value: Option<u8>) -> Result<u8, ()> {
        self.now += 1_000;
        match (function, address) {
            (1, SLEEP_CSR) => {
                if let Some(value) = value {
                    assert_eq!(self.gate.keep_awake, Some(value), "an unopened write");
                    self.faults.asleep = value & KEEP_AWAKE == 0;
                    self.awake_writes.push(value);
                }
                // Awake, the board reads 0x03.
                Ok(u8::from(!self.faults.asleep) | 0x02)
            }
            (1, CLOCK_CSR) => {
                if let Some(value) = value {
                    if value & FORCE_HT != 0 {
                        assert_eq!(self.gate.force_ht, Some(value), "an unopened force");
                        assert!(self.csr & HT_REQUEST != 0, "forced before HT was asked");
                    }
                    self.csr = value;
                }
                let mut read = self.csr;
                if self.csr & (ALP_REQUEST | FORCE_ALP) != 0 && !self.faults.no_alp {
                    read |= ALP_THERE;
                }
                if self.csr & HT_REQUEST != 0 && self.released && !self.faults.no_ht {
                    read |= HT_THERE;
                }
                Ok(read)
            }
            (1, PULL_UP) => Ok(0),
            (0, CCCR_ENABLE) => {
                let value = value.expect("a read of the enable");
                if value & FUNCTION_2 != 0 {
                    assert!(self.gate.function2, "function 2 through a closed gate");
                    assert!(
                        self.csr & FORCE_HT != 0,
                        "function 2 before the fast clock is forced"
                    );
                    assert_eq!(
                        self.register_of(SDIO_BASE + TO_CHIP_MAILBOX_DATA),
                        PROTOCOL,
                        "function 2 before the mailbox holds the version"
                    );
                }
                self.enabled = value;
                Ok(value)
            }
            (0, CCCR_READY) => Ok(if self.released && !self.faults.no_function2 {
                self.enabled
            } else {
                self.enabled & FUNCTION_1
            }),
            other => panic!("the register {other:?}"),
        }
    }

    fn open(&mut self, gate: &Gate) {
        self.gate = *gate;
    }

    fn now_ns(&mut self) -> u64 {
        self.now
    }

    fn pause(&mut self, ns: u64) {
        self.now += ns;
    }

    fn beat(&mut self) {
        self.longest_silence = self.longest_silence.max(self.now - self.beat_at);
        self.beat_at = self.now;
    }

    fn say(&mut self, line: fmt::Arguments<'_>) {
        self.said.push(format!("{line}"));
    }
}

/// Bytes that no line may hold: the same value all through.
const MARK: u8 = 0xC7;

fn firmware() -> Vec<u8> {
    let mut bytes = std::vec![MARK; 40_001];
    bytes[..4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    bytes
}

fn settings() -> Vec<u8> {
    let mut out = [0; crate::nvram::OUT_MAX];
    let len = crate::nvram::convert(b"made=up\nother=value\n", &mut out).unwrap();
    out[..len].to_vec()
}

fn run(model: &mut Model) -> (Result<(), Failure<()>>, Report) {
    let mut report = Report::default();
    let result = load(model, &firmware(), &settings(), &mut report);
    (result, report)
}

/// The run with a fault: the failure, and nothing it says or returns holds the files' bytes.
fn fails(set: impl FnOnce(&mut Faults)) -> (Failure<()>, Report, Model) {
    let mut model = Model::new();
    set(&mut model.faults);
    let (result, report) = run(&mut model);
    let failure = result.expect_err("a load that had to fail");
    let told = format!("{failure:?} {:?}", model.said).to_lowercase();
    assert!(
        !told.contains("c7, c7") && !told.contains("199, 199") && !told.contains("made"),
        "a line shows data: {told}"
    );
    (failure, report, model)
}

#[test]
fn the_firmware_and_the_settings_are_written_and_the_chip_is_started() {
    let mut model = Model::new();
    let (result, report) = run(&mut model);
    assert_eq!(result, Ok(()), "{:?}", model.said);
    let mut expected = firmware();
    expected.resize(40_004, 0);
    assert_eq!(model.bytes(erom::MEMORY_BASE, 40_004), expected);
    let settings = settings();
    let top = erom::MEMORY_BASE + SIZE - settings.len() as u32;
    assert_eq!(model.bytes(top, settings.len()), settings);
    assert_eq!(model.bytes(0, 4), [0x11, 0x22, 0x33, 0x44]);
    assert!(model.running() && model.released);
    assert_eq!(model.register_of(RADIO_WRAPPER + RESET_CTL), RESET);
    assert_eq!(model.enabled, FUNCTION_1 | FUNCTION_2);
    assert!(report.released.is_some() && report.first_ns != 0);
    assert_eq!(model.said.len(), 2, "{:?}", model.said);
    assert!(model.said[0].ends_with("reads 0x03"), "{:?}", model.said);
    assert!(model.awake_writes.is_empty(), "an awake chip was written");
    assert!(
        model.longest_silence < 100_000_000,
        "{}",
        model.longest_silence
    );
}

#[test]
fn a_byte_the_memory_did_not_keep_stops_the_load_before_the_start() {
    let (failure, report, model) = fails(|f| f.flip = Some(5000));
    assert_eq!(
        failure,
        Failure::Firmware { offset: 5000 },
        "the memory was not compared"
    );
    assert!(report.released.is_none() && !model.running());
    let settings_at = SIZE - settings().len() as u32;
    let (failure, report, _) = fails(|f| f.flip = Some(settings_at + 1));
    assert_eq!(failure, Failure::Settings { offset: 1 });
    assert!(report.released.is_none());
}

#[test]
fn another_chip_gets_no_write() {
    let (failure, _, model) = fails(|f| f.chip = Some(0x1541_4345));
    assert_eq!(failure, Failure::Chip);
    assert_eq!(model.writes, 0);
}

#[test]
fn settings_that_would_lie_over_the_firmware_are_refused() {
    let settings = settings();
    let firmware = std::vec![MARK; SIZE as usize - settings.len() + 4];
    let mut model = Model::new();
    let result = load(&mut model, &firmware, &settings, &mut Report::default());
    assert_eq!(
        result,
        Err(Failure::Room),
        "the settings lie over the firmware"
    );
    assert!(model.memory.is_empty());
    let mut model = Model::new();
    let result = load(
        &mut model,
        &firmware[4..],
        &settings,
        &mut Report::default(),
    );
    assert_eq!(result, Ok(()), "the memory is full to its last byte");
}

#[test]
fn an_upload_that_would_take_too_long_stops_after_its_first_pieces() {
    // 1 ms for a byte: 40 KiB both ways is 80 s.
    let (failure, _, model) = fails(|f| f.ns_per_byte = 1_000_000);
    assert!(
        matches!(failure, Failure::Slow { ms } if ms > 20_000),
        "{failure:?}"
    );
    assert!(model.memory.len() <= TIMED, "{}", model.memory.len());
}

#[test]
fn an_upload_that_grows_slow_stops_at_the_piece_that_passes_the_limit() {
    // The first 4 KiB are fast; each piece after them takes 5 s.
    let (failure, report, model) = fails(|f| f.late_write_ns = 5_000_000_000);
    assert!(
        matches!(failure, Failure::Slow { ms } if ms > 20_000 && ms < 30_000),
        "the passed time was not looked at: {failure:?}"
    );
    assert!(report.released.is_none() && model.memory.len() < 20_000);
}

#[test]
fn a_chip_that_may_sleep_is_told_to_stay_awake_by_one_bit() {
    let mut model = Model::new();
    model.faults.asleep = true;
    let (result, _) = run(&mut model);
    assert_eq!(result, Ok(()), "{:?}", model.said);
    assert!(model.said[0].ends_with("reads 0x02"), "{:?}", model.said);
    assert_eq!(model.awake_writes, [0x03]);
    assert_eq!(model.gate.keep_awake, None);
}

#[test]
fn every_wait_ends_and_beats() {
    for (wait, set, limit) in [
        (Wait::Alp, (|f| f.no_alp = true) as fn(&mut Faults), ALP_NS),
        (Wait::Ht, |f| f.no_ht = true, HT_NS),
        (Wait::Function2, |f| f.no_function2 = true, FUNCTION_NS),
    ] {
        let (failure, _, model) = fails(set);
        assert_eq!(failure, Failure::Timeout(wait));
        assert!(model.now >= limit && model.now < limit + 1_000_000_000);
        assert!(model.longest_silence < 100_000_000, "{wait:?}: silent");
    }
}
