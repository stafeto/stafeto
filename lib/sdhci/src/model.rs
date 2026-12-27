// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A model of the controller and of one SD memory card for the tests: the registers of one slot,
//! the card with its states, the data cache between the program and the DMA, and a clock of its
//! own that only the driver's accesses and waits advance.
//!
//! The model panics on what the driver must never do (a command while the controller is not
//! ready for one, a command that erases or locks a card, a switch of the signal voltage, a write
//! outside the window a test declares), and answers with errors what a real card answers with
//! errors. Faults are switched on by the test (`Faults` and the methods that pull, swap or cut
//! the card).

extern crate std;

use crate::device::{CELL, CELLS_BYTES, Platform, Region, TABLE_BYTES, Wake};
use crate::regs::*;
use core::cell::{RefCell, UnsafeCell};
use core::fmt;
use std::boxed::Box;
use std::collections::BTreeMap;
use std::string::{String, ToString};
use std::vec::Vec;

const SECTOR: usize = 512;
const LINE: usize = 64;
/// The time of one register access.
const ACCESS_NS: u64 = 100;

/// The capabilities the board of the design read: 200 MHz, ADMA2, High Speed, 3.3 V, 64-bit
/// addresses of version 3, a timeout clock of 50 kHz.
pub const CAPS_BOARD: u32 = 0x55EE_C832;

/// The machine and the card of one test.
#[derive(Clone, Copy, Debug)]
pub struct Setup {
    pub caps: u32,
    /// The version field of the controller (2: 3.00).
    pub version: u32,
    /// The firmware left the lines and the card at 1.8 V.
    pub signal_18: bool,
    /// The firmware left the bus power on.
    pub power: bool,
    pub table_pa: u64,
    pub cells_pa: u64,
    pub sectors: u64,
    /// The card answers CMD8 (physical layer 2.00 and later).
    pub if_condition: bool,
    pub high_capacity: bool,
    pub locked: bool,
    pub wide: bool,
    pub switch: bool,
    pub high_speed: bool,
    /// The card has the extension registers, with the performance function.
    pub extension: bool,
    pub cache_on: bool,
    /// The time a card programs what a write gave it.
    pub program_ns: u64,
    /// A card that keeps what it programmed in volatile memory until it is asked for its status
    /// a second time since the last write: a write asks once, so the second time is a FLUSH.
    /// A cut of the power keeps what `survivors` says of the rest.
    pub holds_writes: bool,
}

impl Default for Setup {
    fn default() -> Setup {
        Setup {
            caps: CAPS_BOARD,
            version: 2,
            signal_18: false,
            power: true,
            table_pa: 0x1000_0000,
            cells_pa: 0x1001_0000,
            sectors: 1 << 22,
            if_condition: true,
            high_capacity: true,
            locked: false,
            wide: true,
            switch: true,
            high_speed: true,
            extension: true,
            cache_on: false,
            program_ns: 300_000,
            holds_writes: false,
        }
    }
}

/// What goes wrong. A count of `u32::MAX` never runs out.
#[derive(Clone, Debug, Default)]
pub struct Faults {
    /// Commands (index, times) the card does not answer.
    pub no_answer: Vec<(u8, u32)>,
    /// Commands whose response arrives with a wrong CRC.
    pub response_crc: Vec<(u8, u32)>,
    /// Data blocks with a wrong CRC.
    pub data_crc: u32,
    /// Data CRC errors at any clock above 25 MHz.
    pub data_crc_fast: bool,
    /// An error in a write of many blocks after this many blocks were taken, this many times.
    pub write_stops_at: Option<(u32, u32)>,
    /// ADMA errors.
    pub adma: u32,
    /// The card stays busy after a write until it is reset by CMD0.
    pub stuck_busy: bool,
    /// Writes (times) whose programming fails: the data are not kept and the next CMD13
    /// says so.
    pub program_fails: u32,
    /// A software reset never ends.
    pub reset_stuck: bool,
    /// The card takes a command at once after its clock is enabled.
    pub quick_clock: bool,
    /// The internal clock never becomes stable.
    pub clock_stuck: bool,
    /// ACMD41 stays busy for ever.
    pub never_ready: bool,
    /// Error bits in the card status of the next CMD13.
    pub late_error: u32,
    /// Error bits in the answer to the next Auto CMD12.
    pub stop_error: u32,
}

fn take(list: &mut [(u8, u32)], index: u8) -> bool {
    for (cmd, times) in list {
        if *cmd == index && *times > 0 {
            if *times != u32::MAX {
                *times -= 1;
            }
            return true;
        }
    }
    false
}

fn count_down(times: &mut u32) -> bool {
    let hit = *times > 0;
    if hit && *times != u32::MAX {
        *times -= 1;
    }
    hit
}

const IDLE: u32 = 0;
const READY: u32 = 1;
const IDENT: u32 = 2;
const STBY: u32 = 3;
const TRAN: u32 = 4;
const DATA: u32 = 5;
const RCV: u32 = 6;
const PRG: u32 = 7;

#[derive(Clone, Debug)]
struct Card {
    cid: [u32; 4],
    sectors: u64,
    blocks: BTreeMap<u32, [u8; SECTOR]>,
    state: u32,
    rca: u32,
    /// The lines of the card carry 1.8 V: CMD0 does not change it.
    signal_18: bool,
    wide: bool,
    fast: bool,
    app: bool,
    errors: u32,
    ready_at: Option<u64>,
    busy_until: u64,
    /// What a card that holds writes has for good, and the writes since, in their order.
    durable: BTreeMap<u32, [u8; SECTOR]>,
    journal: Vec<(u32, [u8; SECTOR])>,
    /// The status was asked since the last write.
    asked: bool,
    /// A command arrived garbled and was not carried out: the next status says so.
    command_crc: bool,
}

impl Card {
    fn new(sectors: u64, serial: u32, signal_18: bool) -> Card {
        Card {
            cid: [serial, 0x4D4F_444C, 0x0053_4D30, 0x0074_1234],
            sectors,
            blocks: BTreeMap::new(),
            state: IDLE,
            rca: 0,
            signal_18,
            wide: false,
            fast: false,
            app: false,
            errors: 0,
            ready_at: None,
            busy_until: 0,
            durable: BTreeMap::new(),
            journal: Vec::new(),
            asked: false,
            command_crc: false,
        }
    }

    fn put(&mut self, block: u32, data: [u8; SECTOR], held: bool) {
        self.blocks.insert(block, data);
        if held {
            self.journal.push((block, data));
            self.asked = false;
        } else {
            self.durable.insert(block, data);
        }
    }

    /// The status of the card was asked while it is in no transfer and programs nothing.
    fn asked(&mut self) {
        if self.asked {
            for (block, data) in self.journal.drain(..) {
                self.durable.insert(block, data);
            }
        }
        self.asked = true;
    }

    fn reset(&mut self) {
        self.state = IDLE;
        self.rca = 0;
        self.wide = false;
        self.fast = false;
        self.app = false;
        self.errors = 0;
        self.ready_at = None;
        self.busy_until = 0;
    }

    fn settle(&mut self, now: u64) {
        if self.state == PRG && now >= self.busy_until {
            self.state = TRAN;
        }
    }

    fn status(&mut self) -> u32 {
        let ready = u32::from(self.state != PRG) << 8;
        let status = self.errors | (u32::from(self.command_crc) << 23) | (self.state << 9) | ready;
        self.errors = 0;
        self.command_crc = false;
        status
    }
}

/// The data a command moves.
#[derive(Clone, Debug)]
enum Payload {
    Register(Vec<u8>),
    Read(u32),
    Write(u32),
}

struct Answer {
    response: [u32; 4],
    payload: Option<Payload>,
    /// The busy of an R1b response.
    busy: u64,
}

#[derive(Clone, Debug)]
struct Transfer {
    at: u64,
    payload: Option<Payload>,
    mode: u32,
    command: u8,
    /// The descriptor and the data of a write, as the device saw them when the command came.
    target: Option<(u64, usize)>,
    bytes: Vec<u8>,
}

struct State {
    setup: Setup,
    faults: Faults,
    now: u64,
    block: u32,
    argument: u32,
    /// The last value written to COMMAND, which a diagnosing driver reads back.
    last_command: u32,
    response: [u32; 4],
    host: u32,
    clock: u32,
    status: u32,
    status_enable: u32,
    signal_enable: u32,
    host2: u32,
    adma: u64,
    /// Command inhibit: the status bits and the time they are set.
    command: Option<(u64, u32)>,
    transfer: Option<Transfer>,
    /// A transfer failed: the data lines stay taken and the DMA alive until they are reset.
    dma_alive: bool,
    /// Data of a read lie in a cell and no barrier has come after the status.
    unordered: bool,
    /// Until when the clock must run, after the data of CMD6.
    clocks_owed: u64,
    /// When the card's clock was last enabled, and the commands that came too soon after it.
    clock_on_at: u64,
    lost_commands: u32,
    /// Software reset bits and when they clear.
    resetting: (u32, u64),
    card: Card,
    present: bool,
    /// The device's view of the cells, and what the cache holds of each line.
    ram: Vec<u8>,
    shadow: Vec<u8>,
    /// The table as the device sees it: as it was at the last barrier.
    descriptors: [u8; 16],
    /// A block the device wrote into the uncached page: its place and bytes.
    scratch: Option<(usize, Vec<u8>)>,
    commands: Vec<u8>,
    writes: Vec<(u32, u32)>,
    window: Option<(u32, u32)>,
    log: Vec<String>,
    full_resets: u32,
    /// The commands taken and the sectors programmed so far: the points a cut of the power can
    /// fall on, and the point it falls on.
    points: u64,
    cut_at: Option<u64>,
    cut: bool,
}

#[repr(C, align(4096))]
struct Page(UnsafeCell<[u8; 4096]>);

fn pages(bytes: usize) -> Box<[Page]> {
    (0..bytes.div_ceil(4096))
        .map(|_| Page(UnsafeCell::new([0; 4096])))
        .collect()
}

/// What a cut of the power lets through of the writes a card held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Survive {
    None,
    All,
    /// All but the last this many: the card loses its last writes.
    AllButLast(usize),
    /// Each with the chance of half, from this seed: later writes live where earlier ones are
    /// lost.
    Random(u64),
}

pub struct Model {
    state: RefCell<State>,
    table: Box<[Page]>,
    cells: Box<[Page]>,
}

impl Model {
    pub fn new(setup: Setup) -> Model {
        let mut host = 0;
        if setup.power {
            host = HC_POWER | HC_VOLTS_33;
        }
        let host2 = if setup.signal_18 {
            H2_SIGNAL_18 | H2_UHS_SDR25
        } else {
            0
        };
        Model {
            state: RefCell::new(State {
                setup,
                faults: Faults::default(),
                now: 1_000_000,
                block: 0,
                argument: 0,
                last_command: 0,
                response: [0; 4],
                host,
                // The firmware left the clock running at 50 MHz.
                clock: CLK_INTERNAL | CLK_STABLE | CLK_SD | (2 << 8),
                status: 0,
                status_enable: 0,
                signal_enable: 0,
                host2,
                adma: 0,
                command: None,
                transfer: None,
                dma_alive: false,
                unordered: false,
                clocks_owed: 0,
                clock_on_at: 0,
                lost_commands: 0,
                resetting: (0, 0),
                card: Card::new(setup.sectors, 0x1111_2222, setup.signal_18),
                present: true,
                ram: std::vec![0; CELLS_BYTES],
                shadow: std::vec![0; CELLS_BYTES],
                descriptors: [0; 16],
                scratch: None,
                commands: Vec::new(),
                writes: Vec::new(),
                window: None,
                log: Vec::new(),
                full_resets: 0,
                points: 0,
                cut_at: None,
                cut: false,
            }),
            table: pages(TABLE_BYTES),
            cells: pages(CELLS_BYTES),
        }
    }

    pub fn table(&self) -> Region {
        Region {
            va: self.table.as_ptr() as usize,
            pa: self.state.borrow().setup.table_pa,
            len: TABLE_BYTES,
        }
    }

    pub fn cells(&self) -> Region {
        Region {
            va: self.cells.as_ptr() as usize,
            pa: self.state.borrow().setup.cells_pa,
            len: CELLS_BYTES,
        }
    }

    fn cell_ptr(&self, cell: u8) -> *mut u8 {
        assert!(usize::from(cell) * CELL < CELLS_BYTES);
        // The pages are one allocation of `CELLS_BYTES`.
        (self.cells.as_ptr() as usize + usize::from(cell) * CELL) as *mut u8
    }

    /// The program writes its cell.
    pub fn fill(&self, cell: u8, data: &[u8]) {
        assert!(data.len() <= CELL);
        // SAFETY: the cell is `CELL` bytes of the model's own pages; no borrow of them is
        // alive.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), self.cell_ptr(cell), data.len()) };
    }

    /// What the program reads from its cell.
    pub fn cell(&self, cell: u8, len: usize) -> Vec<u8> {
        assert!(len <= CELL);
        let mut out = std::vec![0; len];
        // SAFETY: as in `fill`.
        unsafe { core::ptr::copy_nonoverlapping(self.cell_ptr(cell), out.as_mut_ptr(), len) };
        out
    }

    pub fn faults(&self, f: impl FnOnce(&mut Faults)) {
        f(&mut self.state.borrow_mut().faults);
    }

    pub fn now(&self) -> u64 {
        self.state.borrow().now
    }

    /// One block of the card.
    pub fn block(&self, block: u32) -> [u8; SECTOR] {
        let s = self.state.borrow();
        s.card.blocks.get(&block).copied().unwrap_or([0; SECTOR])
    }

    pub fn put_block(&self, block: u32, data: [u8; SECTOR]) {
        self.state.borrow_mut().card.put(block, data, false);
    }

    /// The power of the machine goes at the `n`th point from now (0: the next one). A command at
    /// that point is not taken; a sector at it is torn in half. Nothing lands after it.
    pub fn cut_at(&self, n: u64) {
        let mut s = self.state.borrow_mut();
        s.cut_at = Some(s.points + n);
    }

    pub fn is_cut(&self) -> bool {
        self.state.borrow().cut
    }

    /// The points passed so far (`cut_at`).
    pub fn points(&self) -> u64 {
        self.state.borrow().points
    }

    /// The blocks of the card as a new start finds them: all of a card that holds no writes,
    /// otherwise what it has for good and, of the writes since, what `survive` lets through.
    pub fn survivors(&self, survive: Survive) -> BTreeMap<u32, [u8; SECTOR]> {
        let s = self.state.borrow();
        if !s.setup.holds_writes {
            return s.card.blocks.clone();
        }
        let mut blocks = s.card.durable.clone();
        let mut state = match survive {
            Survive::Random(seed) => seed,
            _ => 0,
        };
        for (i, (block, data)) in s.card.journal.iter().enumerate() {
            let keep = match survive {
                Survive::None => false,
                Survive::All => true,
                Survive::AllButLast(n) => i + n < s.card.journal.len(),
                Survive::Random(_) => {
                    state = state
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    state >> 33 & 1 == 1
                }
            };
            if keep {
                blocks.insert(*block, *data);
            }
        }
        blocks
    }

    /// Every block of the card, for good.
    pub fn load(&self, blocks: &BTreeMap<u32, [u8; SECTOR]>) {
        let mut s = self.state.borrow_mut();
        s.card.blocks = blocks.clone();
        s.card.durable = blocks.clone();
        s.card.journal.clear();
    }

    /// The blocks the driver may write: any other write panics.
    pub fn window(&self, first: u32, last: u32) {
        self.state.borrow_mut().window = Some((first, last));
    }

    /// The write commands so far: the first block and the count.
    pub fn writes(&self) -> Vec<(u32, u32)> {
        self.state.borrow().writes.clone()
    }

    /// The indexes of the commands so far.
    pub fn commands(&self) -> Vec<u8> {
        self.state.borrow().commands.clone()
    }

    pub fn log_lines(&self) -> Vec<String> {
        self.state.borrow().log.clone()
    }

    /// The clock the card gets, 0 when stopped.
    pub fn card_clock(&self) -> u64 {
        self.state.borrow().frequency()
    }

    /// Software Reset For All that the driver asked for.
    pub fn full_resets(&self) -> u32 {
        self.state.borrow().full_resets
    }

    /// The card is pulled out: the controller switches its power and clock off (2.2.9).
    pub fn pull_card(&self) {
        let mut s = self.state.borrow_mut();
        s.present = false;
        s.host &= !HC_POWER;
        s.clock &= !CLK_SD;
        s.command = None;
        s.transfer = None;
        let removal = s.status_enable & INT_REMOVAL;
        s.status |= removal;
        s.card.reset();
    }

    /// The same card goes back in.
    pub fn insert_card(&self) {
        let mut s = self.state.borrow_mut();
        s.present = true;
        s.card.signal_18 = false;
    }

    /// The card loses its power for a moment: it forgets everything but its blocks.
    /// A write in work leaves the first half of its blocks on the card and the next one torn.
    pub fn lose_power(&self) {
        let mut s = self.state.borrow_mut();
        if let Some(t) = s.transfer.take() {
            if let Some(Payload::Write(block)) = t.payload {
                let kept = t.bytes.len() / SECTOR / 2;
                for i in 0..=kept {
                    let mut data = s.card.blocks.get(&(block + i as u32)).copied();
                    let data = data.get_or_insert([0; SECTOR]);
                    let n = if i < kept { SECTOR } else { SECTOR / 2 };
                    if let Some(new) = t.bytes.get(i * SECTOR..i * SECTOR + n) {
                        data[..n].copy_from_slice(new);
                        let data = *data;
                        let held = s.setup.holds_writes;
                        s.card.put(block + i as u32, data, held);
                    }
                }
            }
            s.dma_alive = true;
            s.raise(ERR_DATA_TIMEOUT);
        }
        s.card.reset();
    }

    /// The commands that reached the card too soon after its clock was enabled.
    pub fn lost_commands(&self) -> u32 {
        self.state.borrow().lost_commands
    }

    /// The card still programs a write.
    pub fn programming(&self) -> bool {
        let mut s = self.state.borrow_mut();
        let now = s.now;
        s.card.settle(now);
        s.card.state == PRG
    }

    /// Another card in the slot, with no detection.
    pub fn swap_card(&self, serial: u32, sectors: u64) {
        let mut s = self.state.borrow_mut();
        let signal = s.setup.signal_18;
        s.card = Card::new(sectors, serial, signal);
    }
}

impl State {
    fn frequency(&self) -> u64 {
        if self.clock & CLK_SD == 0 || self.host & HC_POWER == 0 {
            return 0;
        }
        let base = u64::from((self.setup.caps >> CAP_BASE_SHIFT) & 0xFF) * 1_000_000;
        let low = u64::from((self.clock >> 8) & 0xFF);
        let n = if self.setup.version >= VERSION_3 {
            low | (u64::from((self.clock >> 6) & 3) << 8)
        } else {
            assert!(low.count_ones() <= 1, "two bits in the 8-bit divisor");
            low
        };
        base / (2 * n).max(1)
    }

    /// Events whose time has come.
    fn tick(&mut self) {
        let now = self.now;
        self.card.settle(now);
        if self.resetting.0 != 0 && now >= self.resetting.1 && !self.faults.reset_stuck {
            self.resetting.0 = 0;
        }
        if let Some((at, bits)) = self.command
            && now >= at
        {
            self.command = None;
            self.status |= bits & (self.status_enable | ERRORS);
        }
        if self.command.is_none() && self.transfer.as_ref().is_some_and(|t| now >= t.at) {
            let t = self.transfer.take().expect("just seen");
            self.complete(t);
        }
    }

    /// A point of the run has come; true when the power is gone at it or before.
    fn point(&mut self) -> bool {
        self.cut |= self.cut_at.is_some_and(|at| self.points >= at);
        self.points += 1;
        self.cut
    }

    fn raise(&mut self, bits: u32) {
        self.status |= bits & self.status_enable;
    }

    /// The bytes of the descriptor, checked against the block registers.
    fn dma_target(&mut self) -> Option<(u64, usize)> {
        let wide = (self.host & (3 << 3)) == HC_DMA_ADMA64;
        assert!(
            wide || (self.host & (3 << 3)) == HC_DMA_ADMA32,
            "no ADMA2 selected"
        );
        assert_eq!(self.adma, self.setup.table_pa, "the descriptor address");
        let word = |i: usize| {
            u32::from_le_bytes(self.descriptors[4 * i..4 * i + 4].try_into().expect("4"))
        };
        let (attr, mut pa) = (word(0), u64::from(word(1)));
        if wide {
            pa |= u64::from(word(2)) << 32;
        }
        let want = (self.block & 0xFFF) as usize * (self.block >> 16) as usize;
        if attr & 0x3F != ADMA_TRAN_END || (attr >> 16) as usize != want {
            return None;
        }
        Some((pa, want))
    }

    fn complete(&mut self, mut t: Transfer) {
        let Some(payload) = t.payload.take() else {
            // The end of the busy of a response.
            self.raise(INT_TRANSFER);
            return;
        };
        let many = t.mode & MODE_MULTI != 0;
        let read = !matches!(payload, Payload::Write(_));
        assert_eq!(
            read,
            t.mode & MODE_READ != 0,
            "the direction of {}",
            t.command
        );
        if count_down(&mut self.faults.adma) || t.target.is_none() {
            self.dma_alive = true;
            self.raise(ERR_ADMA);
            return;
        }
        let (pa, len) = t.target.expect("checked");
        let wide = self.host & HC_WIDTH4 != 0;
        let fast = self.frequency() > 25_000_000;
        if count_down(&mut self.faults.data_crc)
            || (fast && self.faults.data_crc_fast)
            || (matches!(payload, Payload::Read(_) | Payload::Write(_)) && wide != self.card.wide)
        {
            // A read that fails has already put a part into memory.
            if read {
                self.device_write(pa, &std::vec![0xEE; len.min(SECTOR / 2)]);
            }
            self.fail_data(many, read);
            return;
        }
        match payload {
            Payload::Register(bytes) => {
                assert_eq!(bytes.len(), len, "the size of the block of {}", t.command);
                if t.command == 6 {
                    self.clocks_owed = self.now + 8 * 1_000_000_000 / self.frequency();
                }
                self.device_write(pa, &bytes);
            }
            Payload::Read(block) => {
                let mut bytes = Vec::with_capacity(len);
                for i in 0..(len / SECTOR) as u32 {
                    let b = self.card.blocks.get(&(block + i));
                    bytes.extend_from_slice(b.unwrap_or(&[0; SECTOR]));
                }
                self.device_write(pa, &bytes);
                self.unordered |= pa >= self.setup.cells_pa;
                if many && t.mode & MODE_AUTO_CMD12 != 0 {
                    self.auto_stop();
                }
                self.card.state = TRAN;
            }
            Payload::Write(block) => {
                let bytes = t.bytes;
                let mut count = (len / SECTOR) as u32;
                let mut stop = None;
                if let Some((at, times)) = &mut self.faults.write_stops_at
                    && many
                    && *at < count
                    && count_down(times)
                {
                    stop = Some(*at);
                }
                if let Some(at) = stop {
                    count = at;
                }
                let lost = count_down(&mut self.faults.program_fails);
                for i in 0..count {
                    let at = i as usize * SECTOR;
                    let mut data: [u8; SECTOR] =
                        bytes[at..at + SECTOR].try_into().expect("a sector");
                    let gone = self.cut;
                    let torn = !gone && self.point();
                    if torn {
                        let old = self.card.blocks.get(&(block + i)).copied();
                        data[SECTOR / 2..]
                            .copy_from_slice(&old.unwrap_or([0; SECTOR])[SECTOR / 2..]);
                    }
                    if !lost && !gone {
                        self.card.put(block + i, data, self.setup.holds_writes);
                    }
                    if torn || gone {
                        return;
                    }
                }
                if lost {
                    self.card.errors |= 1 << 19;
                }
                if stop.is_some() {
                    self.fail_data(many, read);
                    return;
                }
                if many && t.mode & MODE_AUTO_CMD12 != 0 {
                    self.auto_stop();
                }
                self.card.state = PRG;
                self.card.busy_until = self.now + self.setup.program_ns;
                if self.faults.stuck_busy {
                    self.card.state = PRG;
                    self.card.busy_until = u64::MAX;
                    return;
                }
            }
        }
        self.raise(INT_TRANSFER);
    }

    /// The answer to Auto CMD12 goes into the last word of the response, and the card clears
    /// the error bits it told.
    fn auto_stop(&mut self) {
        let error = core::mem::take(&mut self.faults.stop_error);
        self.response[3] = self.card.status() | error;
    }

    fn fail_data(&mut self, many: bool, read: bool) {
        self.dma_alive = true;
        // A card in a transfer of many blocks waits for CMD12.
        self.card.state = match (many, read) {
            (false, _) => TRAN,
            (true, true) => DATA,
            (true, false) => RCV,
        };
        self.raise(ERR_DATA_CRC);
    }

    fn device_write(&mut self, pa: u64, bytes: &[u8]) {
        let cells = self.setup.cells_pa;
        let table = self.setup.table_pa;
        let len = bytes.len() as u64;
        if pa >= cells && pa + len <= cells + CELLS_BYTES as u64 {
            let at = (pa - cells) as usize;
            self.ram[at..at + bytes.len()].copy_from_slice(bytes);
        } else if pa >= table && pa + len <= table + TABLE_BYTES as u64 {
            self.scratch = Some(((pa - table) as usize, bytes.to_vec()));
        } else {
            panic!("DMA outside the cells and the scratch block: {pa:#x}");
        }
    }

    fn device_read(&mut self, pa: u64, len: usize) -> Vec<u8> {
        let cells = self.setup.cells_pa;
        assert!(
            pa >= cells && pa + len as u64 <= cells + CELLS_BYTES as u64,
            "DMA outside the cells: {pa:#x}"
        );
        let at = (pa - cells) as usize;
        self.ram[at..at + len].to_vec()
    }

    /// The command register was written.
    fn command(&mut self, value: u32) {
        let mode = value & 0xFFFF;
        let command = value >> CMD_SHIFT;
        let index = (command >> CMD_NUMBER_SHIFT) as u8 & 0x3F;
        let kind = command & 3;
        let data = command & CMD_DATA != 0;
        let busy_kind = kind == CMD_RESP_48_BUSY;
        let abort = command & CMD_ABORT == CMD_ABORT;
        assert!(
            self.command.is_none(),
            "CMD{index} while the command line is taken"
        );
        assert!(self.resetting.0 == 0, "CMD{index} while a reset is in work");
        assert!(
            abort || !(data || busy_kind) || self.transfer.is_none(),
            "CMD{index} while the data lines are taken"
        );
        assert!(
            ![11, 27, 32, 33, 38, 42, 56].contains(&index),
            "CMD{index} must never be sent"
        );
        self.commands.push(index);
        if data && (index == 24 || index == 25) {
            let (b, count) = (self.argument, self.block >> 16);
            self.writes.push((b, count));
            if let Some((first, last)) = self.window {
                assert!(
                    b >= first && b + count - 1 <= last,
                    "a write outside the window: {b} {count}"
                );
            }
        }
        let done = self.now + 1_000;
        let fail = |s: &mut State, bits| s.command = Some((done, bits));
        if self.point() {
            return fail(self, ERR_CMD_TIMEOUT);
        }
        // What never reaches the card.
        if !self.present
            || self.frequency() == 0
            || self.card.signal_18 != (self.host2 & H2_SIGNAL_18 != 0)
        {
            return fail(self, ERR_CMD_TIMEOUT);
        }
        // A command in the first 100 clocks after the card's clock was enabled arrives garbled.
        // The real limit is not known: a real card failed at up to 19 clocks and held at 50000.
        if !self.faults.quick_clock
            && self.now < self.clock_on_at + 100 * 1_000_000_000 / self.frequency()
        {
            self.card.command_crc = true;
            self.lost_commands += 1;
            return fail(self, ERR_CMD_TIMEOUT);
        }
        let slow = self.card.state <= IDENT;
        let limit = if slow {
            400_000
        } else if self.card.fast {
            50_000_000
        } else {
            25_000_000
        };
        // Selection is made at the low clock; the clock goes up in the data transfer mode.
        if self.frequency() > limit {
            return fail(self, ERR_CMD_CRC);
        }
        if take(&mut self.faults.no_answer, index) {
            return fail(self, ERR_CMD_TIMEOUT);
        }
        let answer = self.execute(index, self.argument);
        if kind == 0 {
            return fail(self, INT_COMMAND);
        }
        let Some(answer) = answer else {
            return fail(self, ERR_CMD_TIMEOUT);
        };
        if take(&mut self.faults.response_crc, index) {
            return fail(self, ERR_CMD_CRC);
        }
        if index == 12 {
            // The card stops its transfer; the controller's lines are reset apart.
            self.transfer = None;
        }
        // A response of 48 bits fills the first word, one of 136 bits the bits 119:0.
        if kind == CMD_RESP_136 {
            let above = self.response[3] & 0xFF00_0000;
            self.response = answer.response;
            self.response[3] = (self.response[3] & 0x00FF_FFFF) | above;
        } else {
            self.response[0] = answer.response[0];
        }
        self.command = Some((done, INT_COMMAND));
        assert_eq!(data, answer.payload.is_some(), "the data of CMD{index}");
        if data {
            assert!(mode & MODE_DMA != 0, "CMD{index} without DMA");
            let count = self.block >> 16;
            assert_eq!(
                mode & MODE_MULTI != 0,
                count > 1,
                "the block count of CMD{index}"
            );
            assert_eq!(
                mode & MODE_AUTO_CMD12 != 0,
                count > 1,
                "the stop of CMD{index}"
            );
            let target = self.dma_target();
            let bytes = match (&answer.payload, target) {
                (Some(Payload::Write(_)), Some((pa, len))) => self.device_read(pa, len),
                _ => Vec::new(),
            };
            self.transfer = Some(Transfer {
                at: done + 20_000 * u64::from(count),
                payload: answer.payload,
                mode,
                command: index,
                target,
                bytes,
            });
        } else if busy_kind {
            self.transfer = Some(Transfer {
                at: done + answer.busy,
                payload: None,
                mode,
                command: index,
                target: None,
                bytes: Vec::new(),
            });
        }
    }

    /// The card takes a command: None when it does not answer.
    fn execute(&mut self, index: u8, arg: u32) -> Option<Answer> {
        let now = self.now;
        let setup = self.setup;
        let app = core::mem::take(&mut self.card.app);
        let addressed = arg >> 16 == self.card.rca;
        let state = self.card.state;
        let mut payload = None;
        let mut busy = 1_000;
        let response: [u32; 4] = match (index, app) {
            (0, _) => {
                self.card.reset();
                self.transfer = None;
                [0; 4]
            }
            (8, false) if state == IDLE && setup.if_condition => [arg & 0xFFF, 0, 0, 0],
            (55, false) if addressed => {
                self.card.app = true;
                let status = self.card.status() | (1 << 5);
                [status, 0, 0, 0]
            }
            (41, true) if state == IDLE => {
                assert!(arg & (1 << 24) == 0, "ACMD41 asked for a switch of voltage");
                let ready_at = *self.card.ready_at.get_or_insert(now + 20_000_000);
                let mut ocr = 0x00FF_8000;
                if now >= ready_at && !self.faults.never_ready {
                    ocr |= 1 << 31;
                    ocr |= u32::from(setup.high_capacity && arg & (1 << 30) != 0) << 30;
                    self.card.state = READY;
                }
                [ocr, 0, 0, 0]
            }
            (2, false) if state == READY => {
                self.card.state = IDENT;
                self.card.cid
            }
            (3, false) if state == IDENT || state == STBY => {
                self.card.state = STBY;
                self.card.rca = 0x5D5D;
                [self.card.rca << 16, 0, 0, 0]
            }
            (9, false) if state == STBY && addressed => {
                let size = (self.card.sectors / 1024 - 1) as u32;
                let structure = u32::from(setup.high_capacity);
                [0, size << 8, 9 << 8, structure << 22]
            }
            (7, false) if addressed && (state == STBY || state == TRAN) => {
                let mut status = self.card.status();
                if setup.locked {
                    status |= 1 << 25;
                }
                self.card.state = TRAN;
                busy = 10_000;
                [status, 0, 0, 0]
            }
            (13, false) if addressed && state >= STBY => {
                let error = core::mem::take(&mut self.faults.late_error);
                if state == TRAN {
                    self.card.asked();
                }
                [self.card.status() | error, 0, 0, 0]
            }
            (12, false) if state == DATA => {
                self.card.state = TRAN;
                [self.card.status(), 0, 0, 0]
            }
            (12, false) if state == RCV => {
                let status = self.card.status();
                self.card.state = PRG;
                busy = 100_000;
                self.card.busy_until = now + busy;
                [status, 0, 0, 0]
            }
            (6, true) if state == TRAN => {
                self.card.wide = arg & 3 == 2;
                [self.card.status(), 0, 0, 0]
            }
            (51, true) if state == TRAN => {
                let mut scr = std::vec![0u8; 8];
                scr[0] = u8::from(setup.switch) * 2;
                scr[1] = if setup.wide { 0x05 } else { 0x01 };
                scr[3] = u8::from(setup.extension) << 2;
                payload = Some(Payload::Register(scr));
                [self.card.status(), 0, 0, 0]
            }
            (6, false) if state == TRAN => {
                let mut s = std::vec![0u8; 64];
                let can = setup.high_speed;
                s[13] = 0x01 | (u8::from(can) << 1);
                s[16] = if arg & 0xF == 1 && !can {
                    0x0F
                } else {
                    (arg & 0xF) as u8
                };
                s[17] = 1;
                if arg >> 31 != 0 && arg & 0xF == 1 && can {
                    self.card.fast = true;
                }
                payload = Some(Payload::Register(s));
                [self.card.status(), 0, 0, 0]
            }
            (48, false) if state == TRAN && setup.extension => {
                payload = Some(Payload::Register(self.extension(arg)));
                [self.card.status(), 0, 0, 0]
            }
            (17 | 18, false) if state == TRAN => {
                self.card.state = DATA;
                payload = Some(Payload::Read(arg));
                [TRAN << 9 | 1 << 8, 0, 0, 0]
            }
            (24 | 25, false) if state == TRAN => {
                self.card.state = RCV;
                payload = Some(Payload::Write(arg));
                [TRAN << 9 | 1 << 8, 0, 0, 0]
            }
            _ => {
                self.card.errors |= 1 << 22;
                return None;
            }
        };
        Some(Answer {
            response,
            payload,
            busy,
        })
    }

    /// The extension registers: the general information with one function, and the set of the
    /// performance function at page 0 of function 2.
    fn extension(&self, arg: u32) -> Vec<u8> {
        let function = (arg >> 27) & 0xF;
        let address = (arg >> 9) & 0x1_FFFF;
        let mut out = std::vec![0u8; SECTOR];
        if function == 0 && address == 0 {
            out[2] = 0x40;
            out[4] = 1;
            out[16] = 2;
            out[16 + 0x2A] = 1;
            let set: u32 = 2 << 18;
            out[16 + 0x2C..16 + 0x30].copy_from_slice(&set.to_le_bytes());
        } else if function == 2 && address == 260 {
            out[0] = u8::from(self.setup.cache_on);
        } else {
            panic!("a read of an extension register nobody names: {function} {address}");
        }
        out
    }

    fn software_reset(&mut self, bits: u32) {
        if bits & RESET_ALL != 0 {
            self.full_resets += 1;
            self.host = 0;
            self.clock = 0;
            self.status = 0;
            self.status_enable = 0;
            self.signal_enable = 0;
            self.host2 = 0;
            self.command = None;
            self.transfer = None;
            self.dma_alive = false;
        }
        if bits & RESET_CMD != 0 {
            self.command = None;
            self.status &= !INT_COMMAND;
        }
        if bits & RESET_DAT != 0 {
            self.dma_alive = false;
            self.transfer = None;
            self.status &= !INT_TRANSFER;
        }
        self.resetting = (bits, self.now + 1_000);
    }

    fn read(&mut self, offset: u32) -> u32 {
        match offset {
            BLOCK => self.block,
            ARGUMENT => self.argument,
            COMMAND => self.last_command,
            0x10..=0x1C => self.response[((offset - RESPONSE) / 4) as usize],
            PRESENT => {
                let mut v = 0;
                if self.command.is_some() {
                    v |= PS_CMD_INHIBIT;
                }
                if self.transfer.is_some() || self.dma_alive {
                    v |= PS_DAT_INHIBIT | PS_DAT_ACTIVE;
                }
                if self.present {
                    v |= PS_INSERTED;
                }
                v |= PS_DAT;
                if self.present && self.card.state == PRG {
                    v &= !PS_DAT0;
                }
                v
            }
            HOST => self.host,
            CLOCK => {
                let mut v = self.clock & !CLK_STABLE;
                if v & CLK_INTERNAL != 0 && !self.faults.clock_stuck {
                    v |= CLK_STABLE;
                }
                v | self.resetting.0
            }
            STATUS => {
                let error = if self.status & ERRORS != 0 {
                    INT_ERROR
                } else {
                    0
                };
                self.status | error
            }
            STATUS_ENABLE => self.status_enable,
            SIGNAL_ENABLE => self.signal_enable,
            HOST2 => self.host2,
            CAPS => self.setup.caps,
            VERSION => self.setup.version << 16,
            _ => panic!("a read of the register {offset:#x}"),
        }
    }

    fn write(&mut self, offset: u32, value: u32) {
        match offset {
            BLOCK => self.block = value,
            ARGUMENT => self.argument = value,
            COMMAND => {
                self.last_command = value;
                self.command(value)
            }
            HOST => {
                self.host = value;
                if !self.present {
                    self.host &= !HC_POWER;
                }
            }
            CLOCK => {
                let resets = value & RESETS;
                let clock = value & !RESETS;
                let divisor = 0xFFC0;
                assert!(
                    self.clock & CLK_SD == 0
                        || clock & CLK_SD == 0
                        || self.clock & divisor == clock & divisor,
                    "the divisor changed under a running clock"
                );
                assert!(
                    clock & CLK_SD != 0 || self.clock & CLK_SD == 0 || self.now >= self.clocks_owed,
                    "the clock stopped within 8 clocks of a switch"
                );
                if clock & CLK_SD != 0 && self.clock & CLK_SD == 0 {
                    self.clock_on_at = self.now;
                }
                self.clock = clock;
                if resets != 0 {
                    self.software_reset(resets);
                }
            }
            STATUS => self.status &= !value,
            STATUS_ENABLE => {
                self.status_enable = value;
                self.status &= value | ERRORS;
            }
            SIGNAL_ENABLE => self.signal_enable = value,
            HOST2 => self.host2 = value & 0xFFFF_0000,
            ADMA => self.adma = (self.adma & !0xFFFF_FFFF) | u64::from(value),
            ADMA_HIGH => self.adma = (self.adma & 0xFFFF_FFFF) | (u64::from(value) << 32),
            _ => panic!("a write of the register {offset:#x}"),
        }
    }
}

impl Model {
    /// The lines of the cache over `len` bytes at `va`: written back when dirty and, with
    /// `drop`, loaded again from memory.
    fn lines(&self, va: usize, len: usize, drop: bool) {
        let base = self.cells.as_ptr() as usize;
        assert!(va >= base && va + len <= base + CELLS_BYTES, "not a cell");
        let mut s = self.state.borrow_mut();
        let mut at = (va - base) & !(LINE - 1);
        while at < va - base + len {
            let ptr = (base + at) as *mut u8;
            let mut cpu = [0u8; LINE];
            // SAFETY: a line of the model's own pages of cells.
            unsafe { core::ptr::copy_nonoverlapping(ptr, cpu.as_mut_ptr(), LINE) };
            if cpu != s.shadow[at..at + LINE] {
                s.ram[at..at + LINE].copy_from_slice(&cpu);
                s.shadow[at..at + LINE].copy_from_slice(&cpu);
            }
            if drop {
                let ram: [u8; LINE] = s.ram[at..at + LINE].try_into().expect("a line");
                // SAFETY: as above.
                unsafe { core::ptr::copy_nonoverlapping(ram.as_ptr(), ptr, LINE) };
                s.shadow[at..at + LINE].copy_from_slice(&ram);
            }
            at += LINE;
        }
    }

    /// The device writes the scratch block of the uncached page: the program sees it at once.
    fn flush_scratch(&self) {
        let pending = self.state.borrow_mut().scratch.take();
        if let Some((at, bytes)) = pending {
            let ptr = (self.table.as_ptr() as usize + at) as *mut u8;
            // SAFETY: the range was checked against the page when it was kept.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len()) };
        }
    }

    /// Lets the time pass until `wake` or the next thing the machine does.
    pub fn pass(&self, wake: Wake) {
        let mut s = self.state.borrow_mut();
        let now = s.now;
        let mut next = wake.at.min(now + 1_000_000_000);
        if let Some((at, _)) = s.command {
            next = next.min(at);
        } else if let Some(t) = &s.transfer {
            next = next.min(t.at);
        }
        s.now = next.max(now + ACCESS_NS);
        s.tick();
        drop(s);
        self.flush_scratch();
    }
}

impl Platform for &Model {
    fn read32(&self, offset: u32) -> u32 {
        assert!(offset.is_multiple_of(4));
        let value = {
            let mut s = self.state.borrow_mut();
            s.now += ACCESS_NS;
            s.tick();
            s.read(offset)
        };
        self.flush_scratch();
        value
    }

    fn write32(&self, offset: u32, value: u32) {
        assert!(offset.is_multiple_of(4));
        let mut s = self.state.borrow_mut();
        s.now += ACCESS_NS;
        s.tick();
        s.write(offset, value);
    }

    fn now_ns(&self) -> u64 {
        self.state.borrow().now
    }

    fn wmb(&self) {
        let mut copy = [0u8; 16];
        // SAFETY: the first bytes of the model's own table page.
        unsafe {
            core::ptr::copy_nonoverlapping(self.table.as_ptr() as *const u8, copy.as_mut_ptr(), 16)
        };
        self.state.borrow_mut().descriptors = copy;
    }

    fn rmb(&self) {
        self.state.borrow_mut().unordered = false;
    }

    fn clean(&self, va: usize, len: usize) {
        self.lines(va, len, false);
    }

    fn clean_invalidate(&self, va: usize, len: usize) {
        let (unordered, alive) = {
            let s = self.state.borrow();
            (s.unordered, s.dma_alive)
        };
        assert!(!alive, "a cell was given back while the DMA runs");
        assert!(
            !unordered,
            "a cell was dropped before the status was ordered"
        );
        self.lines(va, len, true);
    }

    fn idle(&self, wake: Wake) {
        self.pass(wake);
    }

    fn log(&self, line: fmt::Arguments<'_>) {
        self.state.borrow_mut().log.push(line.to_string());
    }
}
