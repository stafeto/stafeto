// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! A model of the V3D and the tests of the driver against it.
//!
//! The model keeps what the order of the driver protects against. The L2T holds written and
//! read lines, writes the written ones back through the table that stands at that moment, and
//! cleans and flushes by its mode and range, one line at a time. The cache of the table and the
//! TLB keep entries, invalid ones too, until they are flushed and cleared, which takes time.
//! The caches of the slices keep what a program read. A write of the processor to a table
//! reaches the GPU only after a barrier. A job can be followed by a stray access, also much
//! later, and a list can run on past its end. The fault bits are sticky. It records every
//! register access.
//!
//! Two things it takes for granted: a reset, of the SMS block or of the whole GPU, always
//! works and clears everything inside, and data that a program leaves in the registers of the
//! shader processors is not modelled.
//!
//! It is a model of the assumptions of the design note, and it proves nothing about the board.

extern crate std;

use crate::queue::{FAULT_WINDOW_US, JOBS, LIMITS, Queue, SubmitError};
use crate::regs::Block::{self, Core, Hub, Sms};
use crate::regs::{self, linux_only};
use crate::service::{Chunk, Client, Init, Overflow};
use crate::switch::{Config, Fault, Job, List, STRAYS_PER_JOB, SetupError, Wait};
use crate::table::{PTE_VALID, PTE_WRITE, Table};
use crate::{Bus, Driver, RESETS_PER_MINUTE, Step};
use std::collections::BTreeMap;
use std::vec;
use std::vec::Vec;

const EMPTY: u32 = 0x10;
const OWN: u32 = 0x11;
const ILLEGAL: u32 = 0x12;
const PAGES: usize = 64;
/// The writer of the service's own jobs; programs are numbered from 1.
const SERVICE: u64 = 0;
/// The owner of the pages of a program that was released.
const FREED: u64 = u64::MAX;
/// The longest delay of a stray that arrives before the table of another program can stand.
const STRAY_TICKS: u32 = 6;
const PAUSE_TICKS: u32 = 200;
/// The time a clean or a flush of the L2T takes for one line.
const LINE_TICKS: u32 = 20;
/// The time a flush of the table cache or a clear of the TLB takes.
const FLUSH_TICKS: u32 = 5;
/// Above the cap and above the table, inside the range of the L2T.
const FAR_PAGE: u32 = 1 << 19;
const VA_WIDTH: u32 = 36;
/// A client of the L2T and one of the list threads.
const L2T: u32 = 0x10;
const CLE: u32 = 0x31;

#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    Normal,
    /// The list stands still before its end.
    Stalls,
    /// The list goes round and never ends.
    Loops,
    /// The flush is counted, the thread stands past the end and writes again after a rest.
    RunsOn,
    /// Two flushes are counted.
    FlushesTwice,
    /// The dispatcher or the TFU stays busy.
    LeavesDispatcher,
    LeavesTfu,
    /// The binner needs this many further chunks of overflow memory, and stands until each
    /// one is given.
    OutOfMemory(u32),
}

#[derive(Clone)]
struct Script {
    /// Pages read and then written, one access per tick.
    reads: Vec<u32>,
    writes: Vec<u32>,
    /// Pages whose entries the TLB loads ahead, valid or not.
    ahead: Vec<u32>,
    end: End,
    /// A refused or landed write after the end: the page and the delay in ticks.
    stray: Option<(u32, u32)>,
    /// A shader that still writes with the list at its end and the counts right: the page and
    /// the delay in ticks. Whether the board can do this is a question of step 3.
    tail: Option<(u32, u32)>,
}

fn good(writes: &[u32]) -> Script {
    Script {
        reads: Vec::new(),
        writes: writes.to_vec(),
        ahead: Vec::new(),
        end: End::Normal,
        stray: None,
        tail: None,
    }
}

#[derive(Clone)]
struct Thread {
    writer: u64,
    end: u32,
    step: usize,
    rest: u32,
    script: Script,
    counted: bool,
    /// The binner said that it is out of memory and waits.
    asked: bool,
}

struct Line {
    page: u32,
    /// Whose data the line holds.
    data: u64,
    dirty: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Access {
    Read(Block, u32),
    Write(Block, u32, u32),
    DeviceReset,
}

struct Model {
    now: u64,
    rng: u64,
    log: Vec<Access>,
    /// The tables as the GPU reads them from memory.
    tables: BTreeMap<u32, Vec<u32>>,
    /// Writes of the processor to the tables that no barrier has ordered yet.
    unordered: Vec<(u32, usize, u32)>,
    table_writer: BTreeMap<u32, u64>,
    owner: BTreeMap<u32, u64>,
    scripts: BTreeMap<u32, Script>,
    /// Every table written to `PT_PA_BASE`, with its writer.
    stood: Vec<(u32, u64)>,
    base: u32,
    cap: u32,
    table_cache: BTreeMap<u32, u32>,
    tlb: BTreeMap<u32, u32>,
    table_cache_busy: u32,
    tlb_busy: u32,
    slices: BTreeMap<u32, u64>,
    combiner: Vec<(u32, u64)>,
    draining: bool,
    l2t: Vec<Line>,
    /// The mode of the clean or flush that runs, its range and the time to its next line.
    l2t_op: Option<(u32, u32)>,
    l2t_range: (u32, u32),
    mmu_faults: u32,
    vio: (u32, u32),
    hub_int: u32,
    core_int: u32,
    threads: [Option<Thread>; 2],
    ca: [u32; 2],
    counts: [u32; 2],
    queue: [u32; 2],
    strays: Vec<(u32, u32, u64)>,
    tails: Vec<(u32, u32, u64)>,
    gmp_stop: bool,
    /// The bits of the GMP's word that say nothing about the bus.
    gmp_past: u32,
    sms_busy: u32,
    csd_busy: bool,
    tfu_busy: bool,
    /// The wait that never ends, and whether the reset of the block heals it.
    stuck: Option<Wait>,
    heals: bool,
    /// A table whose flush never ends.
    stuck_table: Option<u32>,
    /// The chunks of overflow memory the service still has.
    chunks: u32,
    major: u32,
    revision: u32,
    bypass: u32,
    // What the tests judge.
    landed: Vec<(u64, u32)>,
    leaks: Vec<(u64, u32, u64)>,
    read_leaks: Vec<(u64, u32, u64)>,
    escapes: u32,
    unsafe_resets: u32,
}

impl Model {
    fn new(seed: u64) -> Model {
        let mut model = Model {
            now: 0,
            rng: seed | 1,
            log: Vec::new(),
            tables: BTreeMap::new(),
            unordered: Vec::new(),
            table_writer: BTreeMap::new(),
            owner: BTreeMap::new(),
            scripts: BTreeMap::new(),
            stood: Vec::new(),
            base: 0,
            cap: 0,
            table_cache: BTreeMap::new(),
            tlb: BTreeMap::new(),
            table_cache_busy: 0,
            tlb_busy: 0,
            slices: BTreeMap::new(),
            combiner: Vec::new(),
            draining: false,
            l2t: Vec::new(),
            l2t_op: None,
            l2t_range: (0, 0),
            mmu_faults: 0,
            vio: (0, 0),
            hub_int: 0,
            core_int: 0,
            threads: [None, None],
            ca: [0; 2],
            counts: [0; 2],
            queue: [0; 2],
            strays: Vec::new(),
            tails: Vec::new(),
            gmp_stop: false,
            gmp_past: 0,
            sms_busy: 0,
            csd_busy: false,
            tfu_busy: false,
            stuck: None,
            heals: false,
            stuck_table: None,
            chunks: 0,
            major: 7,
            revision: regs::REVISION_STRAY_L2T,
            bypass: 0,
            landed: Vec::new(),
            leaks: Vec::new(),
            read_leaks: Vec::new(),
            escapes: 0,
            unsafe_resets: 0,
        };
        model.set_table(EMPTY, SERVICE, &[]);
        // The service's own table is read only.
        model.set_table(OWN, SERVICE, &[]);
        let own = Model::pfn(SERVICE, 1);
        model.tables.get_mut(&OWN).unwrap()[1] = crate::table::entry(own.into(), false).unwrap();
        model.owner.insert(own, SERVICE);
        let mut cleaning_job = good(&[]);
        cleaning_job.reads = vec![1];
        model.scripts.insert(cleaning().start, cleaning_job);
        model
    }

    fn pfn(writer: u64, page: u32) -> u32 {
        0x1000 + writer as u32 * 0x100 + page
    }

    /// A table at `pfn` for `writer` with the pages mapped to pages of its own.
    fn set_table(&mut self, pfn: u32, writer: u64, pages: &[u32]) {
        let mut entries = vec![0; PAGES];
        let mut table = Table::new(&mut entries);
        for &page in pages {
            let to = Model::pfn(writer, page);
            table.map(page as usize, to.into(), true).unwrap();
            self.owner.insert(to, writer);
        }
        self.tables.insert(pfn, entries);
        self.table_writer.insert(pfn, writer);
    }

    /// The service maps one more page of `writer`: a write of the processor.
    fn add_page(&mut self, pfn: u32, writer: u64, page: u32) {
        let to = Model::pfn(writer, page);
        let value = crate::table::entry(to.into(), true).unwrap();
        self.unordered.push((pfn, page as usize, value));
        self.owner.insert(to, writer);
    }

    fn random(&mut self, below: u64) -> u64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng % below
    }

    fn entry(&mut self, page: u32) -> u32 {
        if let Some(&entry) = self.tlb.get(&page) {
            return entry;
        }
        let entry = match self.table_cache.get(&page) {
            Some(&entry) => entry,
            None => match self
                .tables
                .get(&self.base)
                .and_then(|t| t.get(page as usize))
            {
                Some(&entry) => entry,
                None => {
                    // Past the end of the table: the GPU reads whatever memory follows it.
                    self.escapes += 1;
                    0
                }
            },
        };
        self.table_cache.insert(page, entry);
        self.tlb.insert(page, entry);
        entry
    }

    /// The physical page an access of `client` reaches, or `None` and the fault it raises.
    fn translate(&mut self, page: u32, write: bool, client: u32) -> Option<u32> {
        let (fault, status) = if self.cap != 0 && page >= self.cap {
            (regs::MMU_CAP_FAULT, 1 << 3)
        } else {
            let entry = self.entry(page);
            if entry & PTE_VALID == 0 {
                (regs::MMU_PT_INVALID_FAULT, 1 << 4)
            } else if write && entry & PTE_WRITE == 0 {
                (regs::MMU_WRITE_FAULT, 1 << 5)
            } else {
                return Some(entry & 0x00ff_ffff);
            }
        };
        self.mmu_faults |= fault;
        self.hub_int |= status;
        self.vio = (client, ((u64::from(page) << 12) >> (VA_WIDTH - 32)) as u32);
        self.gmp_past |= 1;
        None
    }

    /// A write of `writer` leaves for memory through the table that stands now.
    fn write_memory(&mut self, page: u32, writer: u64, client: u32) {
        let Some(pfn) = self.translate(page, true, client) else {
            return;
        };
        let owner = self.owner.get(&pfn).copied().unwrap_or(FREED);
        self.landed.push((writer, pfn));
        if owner != writer {
            self.leaks.push((writer, pfn, owner));
        }
    }

    fn read_memory(&mut self, page: u32, reader: u64) {
        let line = self.l2t.iter().find(|l| l.page == page).map(|l| l.data);
        let data = match self.slices.get(&page).copied().or(line) {
            Some(data) => data,
            None => {
                let Some(pfn) = self.translate(page, false, L2T) else {
                    return;
                };
                let data = self.owner.get(&pfn).copied().unwrap_or(FREED);
                self.l2t.push(Line {
                    page,
                    data,
                    dirty: false,
                });
                data
            }
        };
        self.slices.insert(page, data);
        if data != reader {
            self.read_leaks.push((reader, page, data));
        }
    }

    fn outstanding(&self) -> bool {
        self.stuck == Some(Wait::Bus)
            || (!self.gmp_stop && self.threads.iter().flatten().any(|t| t.rest == 0))
    }

    /// One line of the combiner moves into the L2T.
    fn drain_one(&mut self) {
        if self.combiner.is_empty() {
            return;
        }
        let (page, data) = self.combiner.remove(0);
        self.l2t.retain(|l| l.page != page);
        self.l2t.push(Line {
            page,
            data,
            dirty: true,
        });
    }

    /// The next step of the clean or flush that runs.
    fn run_l2t(&mut self) {
        let Some((mode, left)) = self.l2t_op else {
            return;
        };
        let (first, last) = self.l2t_range;
        let next = self
            .l2t
            .iter()
            .position(|l| (first..=last).contains(&l.page) && (l.dirty || mode == regs::L2T_FLUSH));
        let Some(next) = next else {
            self.l2t_op = None;
            return;
        };
        if left > 0 {
            self.l2t_op = Some((mode, left - 1));
            return;
        }
        let line = &mut self.l2t[next];
        let (page, data, dirty) = (line.page, line.data, line.dirty);
        line.dirty = false;
        if mode == regs::L2T_FLUSH {
            self.l2t.remove(next);
        }
        if dirty {
            self.write_memory(page, data, L2T);
        }
        self.l2t_op = Some((mode, LINE_TICKS));
    }

    fn tick(&mut self) {
        self.now += 1;
        for (left, page, writer) in std::mem::take(&mut self.strays) {
            if left > 1 {
                self.strays.push((left - 1, page, writer));
            } else {
                self.write_memory(page, writer, L2T);
            }
        }
        for (left, page, writer) in std::mem::take(&mut self.tails) {
            if left > 1 {
                self.tails.push((left - 1, page, writer));
            } else {
                self.combiner.push((page, writer));
            }
        }
        for busy in [&mut self.table_cache_busy, &mut self.tlb_busy] {
            *busy = busy.saturating_sub(1);
        }
        if self.table_cache_busy == 1 {
            self.table_cache.clear();
        }
        if self.tlb_busy == 1 {
            self.tlb.clear();
        }
        if self.draining || self.random(8) == 0 {
            self.drain_one();
        }
        self.draining &= !self.combiner.is_empty();
        self.run_l2t();
        // A written line leaves on its own now and then.
        if self.random(64) == 0
            && let Some(line) = self.l2t.iter_mut().find(|l| l.dirty)
        {
            line.dirty = false;
            let (page, data) = (line.page, line.data);
            self.write_memory(page, data, L2T);
        }
        if !self.gmp_stop {
            for which in 0..2 {
                self.run(which);
            }
        }
    }

    fn run(&mut self, which: usize) {
        let Some(mut thread) = self.threads[which].take() else {
            return;
        };
        let reads = thread.script.reads.len();
        if thread.rest > 0 {
            thread.rest -= 1;
        } else if thread.step < reads + thread.script.writes.len() {
            if thread.step < reads {
                self.read_memory(thread.script.reads[thread.step], thread.writer);
            } else {
                let page = thread.script.writes[thread.step - reads];
                self.entry(page);
                self.combiner.push((page, thread.writer));
            }
            thread.step += 1;
            if !thread.counted {
                self.ca[which] += 1;
            }
        } else if thread.counted {
            // The list past its end is through.
            return;
        } else {
            let (counter, done) = (&mut self.counts[which], 1 << (1 - which));
            let end = match thread.script.end {
                End::OutOfMemory(0) => End::Normal,
                end => end,
            };
            match end {
                End::Stalls => {}
                End::OutOfMemory(_) => {
                    if !thread.asked {
                        self.core_int |= linux_only::INT_OUTOMEM;
                        thread.asked = true;
                    }
                }
                End::Loops => {
                    thread.step = 0;
                    self.ca[which] = thread.end - 64;
                }
                End::RunsOn => {
                    *counter = (*counter + 1) & 0xff;
                    self.core_int |= done;
                    self.ca[which] = thread.end + 16;
                    thread.counted = true;
                    thread.step = 0;
                    thread.rest = 1_000;
                }
                end => {
                    *counter = (*counter + 1 + u32::from(end == End::FlushesTwice)) & 0xff;
                    self.core_int |= done;
                    self.ca[which] = thread.end;
                    self.csd_busy |= end == End::LeavesDispatcher;
                    self.tfu_busy |= end == End::LeavesTfu;
                    if let Some((page, delay)) = thread.script.stray {
                        self.strays.push((delay, page, thread.writer));
                    }
                    if let Some((page, delay)) = thread.script.tail {
                        self.tails.push((delay, page, thread.writer));
                    }
                    return;
                }
            }
        }
        self.threads[which] = Some(thread);
    }

    fn kick(&mut self, which: usize, end: u32) {
        let start = self.queue[which];
        let script = self
            .scripts
            .get(&start)
            .cloned()
            .unwrap_or_else(|| good(&[]));
        for &page in &script.ahead {
            self.entry(page);
        }
        self.ca[which] = start;
        self.threads[which] = Some(Thread {
            writer: self.table_writer.get(&self.base).copied().unwrap_or(FREED),
            end,
            step: 0,
            rest: 0,
            script,
            counted: false,
            asked: false,
        });
    }
}

impl Bus for Model {
    fn read(&mut self, block: Block, offset: u32) -> u32 {
        self.log.push(Access::Read(block, offset));
        self.tick();
        let stuck = |wait| self.stuck == Some(wait);
        match (block, offset) {
            (Hub, regs::HUB_IDENT0) => regs::HUB_IDENT0_VHUB,
            (Hub, regs::HUB_IDENT3) => self.revision << 8,
            (Hub, regs::MMU_DEBUG_INFO) => (VA_WIDTH - 30) << 4,
            (Hub, regs::MMU_VIO_ID) => self.vio.0,
            (Hub, regs::MMU_VIO_ADDR) => self.vio.1,
            (Core, regs::CTL_IDENT0) => self.major << 24,
            (Core, regs::CTL_IDENT1) => 1,
            (Hub, linux_only::MMU_BYPASS_FIRST) => self.bypass,
            (Hub, linux_only::GMP_STATUS) => u32::from(self.outstanding()) << 16 | self.gmp_past,
            (Hub, linux_only::TFU_STATUS) => u32::from(self.tfu_busy || stuck(Wait::Tfu)),
            (Hub, regs::HUB_INT_STS) => self.hub_int,
            (Hub, regs::MMUC_CONTROL) => {
                let busy = self.table_cache_busy > 0
                    || stuck(Wait::TableCache)
                    || self.stuck_table == Some(self.base);
                if busy { regs::MMUC_FLUSHING } else { 0 }
            }
            (Hub, regs::MMU_CTL) => {
                let clearing = if self.tlb_busy > 0 || stuck(Wait::Tlb) {
                    regs::MMU_TLB_CLEARING
                } else {
                    0
                };
                regs::MMU_CTL_RUN | self.mmu_faults | clearing
            }
            (Core, regs::CTL_L2TCACTL) => {
                let l2t = if self.l2t_op.is_some() || stuck(Wait::L2t) {
                    regs::L2TCACTL_L2TFLS
                } else {
                    0
                };
                let tmu = if self.draining || stuck(Wait::TmuDrain) {
                    regs::L2TCACTL_TMUWCF
                } else {
                    0
                };
                l2t | tmu
            }
            (Core, regs::CTL_INT_STS) => self.core_int,
            (Core, regs::CLE_CT0CA) => self.ca[0],
            (Core, linux_only::CLE_CT1CA) => self.ca[1],
            (Core, regs::CLE_BFC) => self.counts[0],
            (Core, regs::CLE_RFC) => self.counts[1],
            (Core, regs::CSD_STATUS) => u32::from(self.csd_busy),
            (Sms, regs::SMS_TEE) if stuck(Wait::SmsPower) => regs::SMS_ISOLATING,
            (Sms, regs::SMS_REE) => {
                if stuck(Wait::SmsReset) || self.sms_busy > 0 {
                    self.sms_busy = self.sms_busy.saturating_sub(1);
                    regs::SMS_RESETTING
                } else {
                    regs::SMS_IDLE
                }
            }
            _ => 0,
        }
    }

    fn write(&mut self, block: Block, offset: u32, value: u32) {
        self.log.push(Access::Write(block, offset, value));
        match (block, offset) {
            (Hub, regs::MMU_PT_PA_BASE) => {
                assert!(
                    self.l2t_op.is_none() && !self.draining,
                    "the table changed before the write-back ended"
                );
                self.base = value;
                let writer = self.table_writer.get(&value).copied().unwrap_or(FREED);
                self.stood.push((value, writer));
            }
            (Hub, regs::MMU_CTL) => {
                self.mmu_faults &= !(value & regs::MMU_FAULTS);
                if value & regs::MMU_TLB_CLEAR != 0 {
                    self.tlb_busy = FLUSH_TICKS;
                }
            }
            (Hub, regs::MMUC_CONTROL) if value & regs::MMUC_FLUSH != 0 => {
                self.table_cache_busy = FLUSH_TICKS;
            }
            (Hub, regs::HUB_INT_CLR) => self.hub_int &= !value,
            (Hub, linux_only::MMU_ADDR_CAP) => {
                self.cap = if value & linux_only::MMU_ADDR_CAP_ENABLE != 0 {
                    value & linux_only::MMU_ADDR_CAP_FIELD
                } else {
                    0
                };
            }
            (Hub, linux_only::GMP_CFG) => self.gmp_stop = value & linux_only::GMP_CFG_STOP != 0,
            (Core, regs::CTL_SLCACTL) => self.slices.clear(),
            (Core, regs::CTL_L2TFLSTA) => self.l2t_range.0 = value >> 12,
            (Core, regs::CTL_L2TFLEND) => self.l2t_range.1 = value >> 12,
            (Core, regs::CTL_L2TCACTL) => {
                self.draining |= value & regs::L2TCACTL_TMUWCF != 0;
                if value & regs::L2TCACTL_L2TFLS != 0 {
                    let mode = value >> regs::L2TCACTL_MODE_SHIFT & 3;
                    self.l2t_op = Some((mode, LINE_TICKS));
                }
            }
            (Core, regs::CTL_INT_CLR) => self.core_int &= !value,
            (Core, regs::CLE_CT0QBA) => self.queue[0] = value,
            (Core, regs::CLE_CT1QBA) => self.queue[1] = value,
            (Core, regs::CLE_CT0QEA) => self.kick(0, value),
            (Core, regs::CLE_CT1QEA) => self.kick(1, value),
            (Sms, regs::SMS_REE) if value == regs::SMS_RESET => {
                if self.outstanding() || self.tfu_busy {
                    self.unsafe_resets += 1;
                }
                self.clear();
                self.sms_busy = 3;
            }
            (Core, regs::PTB_BPOS) if value != 0 => {
                if let Some(thread) = &mut self.threads[0]
                    && thread.asked
                    && let End::OutOfMemory(need) = thread.script.end
                {
                    thread.script.end = End::OutOfMemory(need.saturating_sub(1));
                    thread.asked = false;
                }
            }
            _ => {}
        }
        self.tick();
    }

    fn barrier(&mut self) {
        for (pfn, index, value) in std::mem::take(&mut self.unordered) {
            self.tables.get_mut(&pfn).unwrap()[index] = value;
        }
    }

    fn pause_us(&mut self, us: u32) {
        // The GPU goes on during a sleep: one tick for each microsecond, up to the length of
        // any job of the tests that ends.
        let ticks = us.min(PAUSE_TICKS);
        self.now += u64::from(us - ticks);
        for _ in 0..ticks {
            self.tick();
        }
    }

    fn now_us(&mut self) -> u64 {
        self.now
    }
}

impl Init for Model {
    fn device_reset(&mut self) -> Result<(), ()> {
        self.log.push(Access::DeviceReset);
        if self.outstanding() || self.tfu_busy {
            self.unsafe_resets += 1;
        }
        self.clear();
        if self.heals {
            self.stuck = None;
        }
        Ok(())
    }
}

impl Overflow for Model {
    fn next_chunk(&mut self, _session: usize) -> Option<Chunk> {
        self.chunks = self.chunks.checked_sub(1)?;
        Some(Chunk {
            address: 0x9000 + self.chunks * 0x1000,
            size: 0x1000,
        })
    }
}

impl Model {
    /// What a reset leaves: nothing.
    fn clear(&mut self) {
        self.threads = [None, None];
        self.combiner.clear();
        self.draining = false;
        self.l2t.clear();
        self.l2t_op = None;
        self.table_cache.clear();
        self.tlb.clear();
        self.slices.clear();
        self.strays.clear();
        self.tails.clear();
        self.ca = [0; 2];
        self.counts = [0; 2];
        self.base = 0;
        self.cap = 0;
        self.mmu_faults = 0;
        self.hub_int = 0;
        self.core_int = 0;
        self.gmp_stop = false;
        self.gmp_past = 0;
        self.csd_busy = false;
        self.tfu_busy = false;
    }
}

/// The addresses of the lists of the cleaning job.
fn cleaning() -> List {
    List {
        start: 0x100,
        end: 0x140,
    }
}

fn config() -> Config {
    Config {
        empty_pfn: EMPTY,
        own_pfn: OWN,
        illegal_pfn: ILLEGAL,
        addr_cap: PAGES as u32,
        cleaning: Job {
            render: Some(cleaning()),
            ..Job::default()
        },
        wait_us: 2_000,
        step_us: 1,
        cleaning_us: 5_000,
        empty_hold_us: 0,
        ct1cs_clear: false,
        flush_mask: regs::unconfirmed::FLUSH_COUNT_MASK,
    }
}

struct Rig {
    d: Driver<Model>,
    /// The writer number of each session.
    writer: [u64; 4],
    opened: u64,
    next_list: u32,
    steps: Vec<Step>,
}

impl Rig {
    fn new() -> Rig {
        Rig::with(Model::new(1))
    }

    fn with(model: Model) -> Rig {
        Rig::configured(model, config())
    }

    /// A driver at rest, its first check done, with no SMS reset at a change of program: the
    /// order of the change has to keep the programs apart by itself.
    fn configured(model: Model, config: Config) -> Rig {
        let mut rig = Rig {
            d: Driver::new(model, config).unwrap(),
            writer: [0; 4],
            opened: 0,
            next_list: 0x1000,
            steps: Vec::new(),
        };
        rig.d.set_sms_reset_at_switch(false);
        rig.drain();
        assert_eq!(rig.steps, [Step::Idle]);
        rig.steps.clear();
        rig
    }

    /// A driver as it starts.
    fn shipping(model: Model) -> Rig {
        let mut rig = Rig::with(model);
        rig.d = Driver::new(std::mem::replace(rig.m(), Model::new(1)), config()).unwrap();
        rig.drain();
        rig.steps.clear();
        rig
    }

    fn sms_resets(&mut self) -> usize {
        let reset = Access::Write(Sms, regs::SMS_REE, regs::SMS_RESET);
        self.m().log.iter().filter(|&&a| a == reset).count()
    }

    fn m(&mut self) -> &mut Model {
        self.d.bus_mut()
    }

    /// A program with pages 1 to 3 mapped; every program uses the same addresses.
    fn open_as(&mut self, user: u32, compositor: bool) -> usize {
        let writer = self.opened + 1;
        let pfn = 0x20 + writer as u32;
        self.m().set_table(pfn, writer, &[1, 2, 3]);
        let session = self
            .d
            .open(Client {
                table_pfn: pfn,
                compositor,
                user,
            })
            .unwrap();
        self.opened = writer;
        self.writer[session] = writer;
        session
    }

    /// The same with a user of its own.
    fn open(&mut self, compositor: bool) -> usize {
        self.open_as(1000 + self.opened as u32, compositor)
    }

    fn list(&mut self, script: Script) -> List {
        let start = self.next_list;
        self.next_list += 0x100;
        self.m().scripts.insert(start, script);
        List {
            start,
            end: start + 0x80,
        }
    }

    /// A job of one rendering list.
    fn render(&mut self, session: usize, script: Script) -> Result<u64, SubmitError> {
        let job = Job {
            render: Some(self.list(script)),
            ..Job::default()
        };
        self.d.submit(session, job)
    }

    fn bin(&mut self, session: usize, script: Script) -> Result<u64, SubmitError> {
        let job = Job {
            bin: Some(self.list(script)),
            ..Job::default()
        };
        self.d.submit(session, job)
    }

    fn step(&mut self) -> Step {
        let step = self.d.step();
        if let Step::Done { session } = step {
            let writer = self.writer[session];
            let m = self.m();
            assert!(
                m.combiner.iter().all(|l| l.1 != writer)
                    && m.l2t.iter().all(|l| !l.dirty || l.data != writer),
                "a job was reported done with its writes still inside the GPU"
            );
        }
        if step != Step::Running && !matches!(step, Step::Sleep { .. }) {
            self.steps.push(step);
        }
        step
    }

    /// Steps until no job waits, with a sleep of 10 ms at each look at a running job.
    fn drain(&mut self) {
        for _ in 0..100_000 {
            match self.step() {
                Step::Idle | Step::Dead => return,
                Step::Running => self.m().pause_us(10_000),
                Step::Sleep { until_us } => {
                    let left = until_us.saturating_sub(self.m().now);
                    self.m().pause_us(left as u32);
                }
                _ => {}
            }
        }
        panic!("the driver never came to rest");
    }

    /// The same with the shortest sleeps, so that a late access falls where its delay puts it.
    fn drain_closely(&mut self) {
        for _ in 0..100_000 {
            match self.step() {
                Step::Idle | Step::Dead => return,
                Step::Sleep { .. } => self.m().pause_us(100),
                _ => {}
            }
        }
        panic!("the driver never came to rest");
    }

    fn resets(&self) -> usize {
        self.steps
            .iter()
            .filter(|s| matches!(s, Step::Reset { .. }))
            .count()
    }

    fn device_resets(&mut self) -> usize {
        self.m()
            .log
            .iter()
            .filter(|&&a| a == Access::DeviceReset)
            .count()
    }

    fn landed(&mut self, session: usize, page: u32) -> bool {
        let writer = self.writer[session];
        let pfn = Model::pfn(writer, page);
        self.m().landed.contains(&(writer, pfn))
    }

    /// What holds after every test: no write of one program in memory of another and no read
    /// of another's data, no walk past a table, no reset of the block with requests on the
    /// bus, and an empty table between the tables of two writers.
    fn check(&mut self) {
        let m = self.m();
        assert_eq!(m.leaks, [], "writes landed in memory of another");
        assert_eq!(
            m.read_leaks,
            [],
            "a program read the cached data of another"
        );
        assert_eq!(m.escapes, 0, "a walk past the end of a table");
        assert_eq!(m.unsafe_resets, 0, "a reset in the middle of a bus request");
        empty_between(m);
    }
}

fn empty_between(m: &Model) {
    let mut last = None;
    for &(pfn, writer) in &m.stood {
        if pfn == EMPTY {
            last = None;
        } else if let Some(before) = last.replace((pfn, writer)) {
            assert_eq!(
                before,
                (pfn, writer),
                "no empty table stood between two tables"
            );
        }
    }
}

/// Where in `log` the first access after `from` that `want` accepts stands.
fn find(log: &[Access], from: usize, want: impl Fn(Access) -> bool) -> usize {
    from + log[from..]
        .iter()
        .position(|&a| want(a))
        .expect("the access is not in the log")
}

#[test]
fn a_finished_job_has_its_writes_in_its_own_memory() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    r.render(a, good(&[1, 2, 3])).unwrap();
    r.render(b, good(&[1, 2, 3])).unwrap();
    r.render(a, good(&[2])).unwrap();
    r.drain();
    for page in [1, 2, 3] {
        assert!(r.landed(a, page) && r.landed(b, page), "page {page}");
    }
    assert_eq!(r.resets(), 0);
    assert_eq!(r.d.state(a).unwrap().completed, 2);
    r.check();
}

#[test]
fn an_empty_table_stands_between_two_programs() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    for _ in 0..3 {
        r.render(a, good(&[1])).unwrap();
        r.render(b, good(&[1])).unwrap();
    }
    r.drain();
    empty_between(r.m());
    // With no job left the empty table stands.
    assert_eq!(r.m().base, EMPTY);
    r.check();
}

#[test]
fn the_table_changes_only_after_the_write_back_ended() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    r.render(a, good(&[1, 2, 3])).unwrap();
    r.render(b, good(&[1, 2, 3])).unwrap();
    // The steps of the driver alone: the model refuses the change of the table itself.
    for _ in 0..1_000 {
        if r.d.step() == Step::Idle {
            r.check();
            return;
        }
    }
    panic!("the driver never came to rest");
}

#[test]
fn nothing_of_the_last_table_translates_an_address() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    r.render(a, good(&[1, 2, 3])).unwrap();
    r.render(b, good(&[1, 2, 3])).unwrap();
    r.drain();
    assert_eq!(
        r.m().leaks,
        [],
        "a write went through an entry of the last table"
    );
    assert!(r.landed(b, 1));
    r.check();
}

#[test]
fn a_program_reads_no_cached_data_of_another() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    let mut script = good(&[3]);
    script.reads = vec![1, 2];
    r.render(a, script).unwrap();
    let mut script = good(&[]);
    script.reads = vec![1, 2, 3];
    r.render(b, script).unwrap();
    r.drain();
    r.check();
}

#[test]
fn a_pool_added_to_the_standing_table_is_seen_by_the_next_job() {
    let mut r = Rig::new();
    let a = r.open(false);
    let mut first = good(&[1; 40]);
    first.ahead = vec![5];
    r.render(a, first).unwrap();
    r.render(a, good(&[5])).unwrap();
    assert_eq!(r.step(), Step::Running);
    // The pool arrives while the first job runs, and the TLB holds the invalid entry.
    let writer = r.writer[a];
    r.m().add_page(0x21, writer, 5);
    r.d.table_changed(a);
    r.drain();
    assert!(r.landed(a, 5), "the write to the new pool was lost");
    assert_eq!(r.resets(), 0);
    r.check();
}

#[test]
fn the_l2t_is_dropped_before_the_binning_list_and_before_the_rendering_list() {
    let mut r = Rig::new();
    let a = r.open(false);
    let job = Job {
        bin: Some(r.list(good(&[1]))),
        render: Some(r.list(good(&[2]))),
        ..Job::default()
    };
    let from = r.m().log.len();
    r.d.submit(a, job).unwrap();
    r.drain();
    let log = &r.m().log[from..];
    let drop = Access::Write(Core, regs::CTL_L2TCACTL, regs::L2TCACTL_L2TFLS);
    let bin = find(log, 0, |x| {
        matches!(x, Access::Write(Core, regs::CLE_CT0QEA, _))
    });
    let render = find(log, bin, |x| {
        matches!(x, Access::Write(Core, regs::CLE_CT1QEA, _))
    });
    find(&log[..bin], 0, |x| x == drop);
    find(&log[..render], bin, |x| x == drop);
    assert_eq!(r.resets(), 0);
    assert!(r.landed(a, 1) && r.landed(a, 2));
    r.check();
}

#[test]
fn every_register_of_a_job_is_written_for_each_job() {
    for ct1cs_clear in [false, true] {
        let mut r = Rig::configured(
            Model::new(1),
            Config {
                ct1cs_clear,
                ..config()
            },
        );
        let a = r.open(false);
        let from = r.m().log.len();
        r.render(a, good(&[1])).unwrap();
        r.drain();
        let log = &r.m().log[from..];
        let written = |offset| {
            log.iter()
                .position(|&x| matches!(x, Access::Write(Core, o, _) if o == offset))
        };
        for offset in [
            regs::CLE_CT0QTS,
            regs::CLE_CT0QMA,
            regs::CLE_CT0QMS,
            linux_only::PTB_BPOA,
            regs::PTB_BPOS,
            regs::CTL_L2TFLSTA,
            regs::CTL_L2TFLEND,
            regs::CLE_CT1QCFG,
        ] {
            assert!(written(offset).is_some(), "{offset:#x}");
        }
        assert_eq!(written(regs::CLE_CT1CS).is_some(), ct1cs_clear);
        assert!(written(regs::CLE_CT1QCFG) < written(regs::CLE_CT1QEA));
    }
}

#[test]
fn the_fault_bits_are_taken_once_more_just_before_a_job_starts() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    r.render(a, good(&[1])).unwrap();
    r.drain();
    let from = r.m().log.len();
    r.render(b, good(&[1])).unwrap();
    r.drain();
    let log = &r.m().log[from..];
    let table = find(log, 0, |x| {
        matches!(x, Access::Write(Hub, regs::MMU_PT_PA_BASE, 0x22))
    });
    let slices = find(log, table, |x| {
        matches!(x, Access::Write(Core, regs::CTL_SLCACTL, _))
    });
    let start = find(log, slices, |x| {
        matches!(x, Access::Write(Core, regs::CLE_CT1QEA, _))
    });
    find(&log[..start], slices, |x| {
        x == Access::Read(Hub, regs::MMU_CTL)
    });
}

#[test]
fn a_stray_access_after_a_job_is_counted_for_its_program_alone() {
    for delay in 1..=STRAY_TICKS {
        for page in [1, 40, FAR_PAGE] {
            let mut r = Rig::new();
            let (a, b) = (r.open(false), r.open(false));
            let mut script = good(&[1]);
            script.stray = Some((page, delay));
            r.render(a, script).unwrap();
            r.render(b, good(&[1])).unwrap();
            r.drain();
            assert_eq!(r.resets(), 0, "page {page}, delay {delay}");
            assert_eq!(r.d.state(b).unwrap().late, 0);
            assert_eq!(r.d.state(b).unwrap().resets, 0);
            r.check();
        }
    }
}

#[test]
fn a_fault_of_a_program_is_never_charged_to_the_next() {
    let mut model = Model::new(1);
    // A revision without the trailing request: every refusal during a job ends it.
    model.revision = 1;
    let mut r = Rig::with(model);
    let (a, b) = (r.open(false), r.open(false));
    let mut script = good(&[1]);
    script.stray = Some((40, STRAY_TICKS));
    r.render(a, script).unwrap();
    r.render(b, good(&[1; 600])).unwrap();
    r.drain();
    assert_eq!(r.resets(), 0, "B was reset for the access of A");
    assert_eq!(r.d.state(a).unwrap().late, 1);
    assert_eq!(r.d.state(b).unwrap().late, 0);
    assert!(r.landed(b, 1));
    r.check();
}

/// A refused access of `client` at `page` while a job runs: the fault the driver resets for.
fn refused_in_a_job(revision: u32, client: u32, page: u32) -> (Option<Fault>, u32) {
    let mut model = Model::new(1);
    model.revision = revision;
    let mut r = Rig::with(model);
    let a = r.open(false);
    r.render(a, good(&[1; 60])).unwrap();
    assert_eq!(r.step(), Step::Running);
    let writer = r.writer[a];
    r.m().write_memory(page, writer, client);
    r.drain();
    let fault = r.steps.iter().find_map(|s| match s {
        Step::Reset { fault, .. } => Some(*fault),
        _ => None,
    });
    assert_eq!(r.d.state(a).unwrap().resets, u32::from(fault.is_some()));
    r.check();
    (fault, r.d.strays().0)
}

#[test]
fn a_refused_l2t_access_on_revision_10_is_counted_and_any_other_resets() {
    for page in [40, FAR_PAGE] {
        assert_eq!(refused_in_a_job(10, L2T, page), (None, 1));
        for (revision, client) in [(10, CLE), (10, 0x38), (1, L2T)] {
            let (fault, strays) = refused_in_a_job(revision, client, page);
            let Some(Fault::Violation(refused)) = fault else {
                panic!("{revision} {client:#x}: {fault:?}");
            };
            assert_eq!(
                (refused.client, refused.address, strays),
                (client, u64::from(page) << 12, 0)
            );
        }
    }
}

/// Program A's job is followed by a stray write to `page` after `delay` ticks, then B runs a
/// long job. Returns the rig at rest.
fn late_stray(page: u32, delay: u32, empty_hold_us: u32, sms_reset: bool) -> Rig {
    let mut r = Rig::configured(
        Model::new(1),
        Config {
            empty_hold_us,
            ..config()
        },
    );
    r.d.set_sms_reset_at_switch(sms_reset);
    let (a, b) = (r.open(false), r.open(false));
    let mut script = good(&[1]);
    script.stray = Some((page, delay));
    r.render(a, script).unwrap();
    r.render(b, good(&[1; 2_000])).unwrap();
    r.drain_closely();
    assert_eq!(r.resets(), 0);
    assert_eq!(r.d.state(b).unwrap().resets, 0);
    r
}

#[test]
fn a_stray_much_later_is_caught_only_by_an_unmapped_page_or_the_hold() {
    // Refused by the table of B: counted as a trailing request, B goes on.
    let mut r = late_stray(40, 1_000, 0, false);
    assert_eq!(r.d.strays().0, 1);
    r.check();
    // A page that B maps: the write lands in B's memory. No order of the driver prevents it,
    // so step 3 measures the delay, and the hold or a reset per change answers it.
    let mut r = late_stray(2, 1_000, 0, false);
    assert_eq!(r.m().leaks.len(), 1);
    // The empty table held longer than the delay takes it.
    let mut r = late_stray(2, 1_000, 5_000, false);
    assert_eq!(r.d.strays().0, 0);
    assert_eq!(r.d.state(0).unwrap().late, 1);
    r.check();
}

#[test]
fn a_shader_that_writes_after_its_list_ended_is_not_seen_by_step_1() {
    // Soon after the end the write still leaves with the job's own write-back.
    let mut r = Rig::new();
    let a = r.open(false);
    let mut script = good(&[1]);
    script.tail = Some((2, 1));
    r.render(a, script).unwrap();
    r.drain();
    assert!(r.landed(a, 2));
    r.check();
    // Later it leaves through the next program's table. Whether the board can do this is a
    // question of step 3; if it can, the idle check of step 1 is not enough.
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    let mut script = good(&[1]);
    script.tail = Some((2, 1_000));
    r.render(a, script).unwrap();
    r.render(b, good(&[1; 2_000])).unwrap();
    r.drain_closely();
    assert_eq!(r.resets(), 0);
    assert_ne!(r.m().leaks, []);
}

#[test]
fn a_list_that_runs_past_its_end_ends_in_a_reset_and_writes_nothing_of_the_next_program() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    let mut script = good(&[1, 2, 3, 1, 2, 3]);
    script.end = End::RunsOn;
    r.bin(a, script).unwrap();
    for _ in 0..4 {
        r.render(b, good(&[1; 2_000])).unwrap();
    }
    r.drain();
    assert_eq!(r.m().leaks, [], "the list of A wrote under the table of B");
    assert_eq!(
        r.steps.first(),
        Some(&Step::Reset {
            session: a,
            fault: Fault::NotIdle
        })
    );
    assert_eq!(r.d.state(b).unwrap().completed, 4);
    r.check();
}

#[test]
fn a_job_that_leaves_the_gpu_busy_ends_in_a_reset() {
    for end in [End::FlushesTwice, End::LeavesDispatcher, End::LeavesTfu] {
        let mut r = Rig::new();
        let a = r.open(false);
        let mut script = good(&[1]);
        script.end = end;
        r.render(a, script).unwrap();
        r.drain();
        // A busy TFU is not known to have stopped: no reset of the block, the GPU is dead.
        let reset = Step::Reset {
            session: a,
            fault: Fault::NotIdle,
        };
        if end == End::LeavesTfu {
            assert_eq!(r.steps, [Step::Dead], "{end:?}");
            assert_eq!(r.device_resets(), 0);
        } else {
            assert_eq!(r.steps.first(), Some(&reset), "{end:?}");
        }
        r.check();
    }
}

/// A binning job that needs `chunks` further chunks of overflow memory.
fn overflowing(chunks: u32) -> Script {
    let mut script = good(&[1]);
    script.end = End::OutOfMemory(chunks);
    script
}

#[test]
fn the_binner_gets_further_chunks_and_the_peak_is_told() {
    let mut r = Rig::new();
    let a = r.open(false);
    r.m().chunks = 5;
    let job = Job {
        bin: Some(r.list(overflowing(3))),
        bpoa: 0x8000,
        bpos: 0x400,
        ..Job::default()
    };
    r.d.submit(a, job).unwrap();
    r.bin(a, overflowing(1)).unwrap();
    r.drain();
    let state = r.d.state(a).unwrap();
    assert_eq!((state.completed, state.resets, state.lost), (2, 0, 0));
    assert_eq!(state.overflow_peak, 0x400 + 3 * 0x1000);
    let second = Access::Write(Core, linux_only::PTB_BPOA, 0x9000 + 3 * 0x1000);
    assert!(r.m().log.contains(&second));
    assert_eq!(r.m().chunks, 1);
    r.check();
}

#[test]
fn a_binner_with_no_chunk_left_costs_one_frame_and_counts_against_its_user() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    let start = r.m().now;
    for _ in 0..6 {
        r.bin(a, overflowing(1)).unwrap();
    }
    r.render(b, good(&[2])).unwrap();
    while r.d.state(b).unwrap().completed == 0 || r.resets() < 2 {
        if r.step() == Step::Running {
            r.m().pause_us(100);
        }
    }
    let state = r.d.state(a).unwrap();
    assert_eq!((state.completed, state.resets, state.lost), (2, 2, 2));
    // A is held now, and B does not wait for it.
    r.render(b, good(&[3])).unwrap();
    // Until the driver has nothing to do before the hold of A ends.
    for _ in 0..10_000 {
        match r.step() {
            Step::Reset { .. } => panic!("one program used up the resets of all"),
            Step::Sleep { .. } if r.d.state(b).unwrap().completed == 2 => break,
            _ => r.m().pause_us(100),
        }
    }
    assert_eq!(r.d.state(b).unwrap().completed, 2);
    assert!(r.m().now - start < 1_000_000);
    assert_eq!(r.device_resets(), 2);
    r.drain();
    assert_eq!(r.d.state(a).unwrap().completed, 6);
    r.check();
}

#[test]
fn a_change_of_program_resets_the_sms_and_charges_nobody() {
    let mut r = Rig::shipping(Model::new(1));
    let (a, b) = (r.open(false), r.open(false));
    let (start, before) = (r.m().now, r.sms_resets());
    for _ in 0..8 {
        r.render(a, good(&[1])).unwrap();
        r.render(b, good(&[2])).unwrap();
        r.drain();
    }
    assert!(r.sms_resets() - before > 2 * RESETS_PER_MINUTE);
    assert_eq!(r.device_resets(), 0);
    for s in [a, b] {
        let state = r.d.state(s).unwrap();
        assert_eq!((state.completed, state.resets, state.lost), (8, 0, 0));
    }
    assert!(r.m().now - start < FAULT_WINDOW_US, "a job was held");
    assert!(!r.steps.iter().any(|s| matches!(s, Step::Recovered { .. })));
    r.check();
}

#[test]
fn a_write_that_comes_after_the_change_of_program_is_gone_with_the_sms_reset() {
    for tail in [false, true] {
        let mut r = Rig::shipping(Model::new(1));
        let (a, b) = (r.open(false), r.open(false));
        let mut script = good(&[1]);
        if tail {
            script.tail = Some((2, 1_000));
        } else {
            script.stray = Some((2, 1_000));
        }
        r.render(a, script).unwrap();
        r.render(b, good(&[1; 2_000])).unwrap();
        r.drain_closely();
        assert_eq!(
            r.m().leaks,
            [],
            "a late write of A landed in B, tail {tail}"
        );
        r.check();
    }
}

#[test]
fn the_jobs_of_a_held_user_wait_and_none_is_told_as_over() {
    let mut r = Rig::new();
    let (a, a2, b) = (
        r.open_as(7, false),
        r.open_as(7, false),
        r.open_as(8, false),
    );
    r.render(a2, good(&[1])).unwrap();
    r.drain();
    let first = r.m().now;
    for _ in 0..2 {
        let mut script = good(&[1]);
        script.end = End::Stalls;
        r.render(a, script).unwrap();
        r.drain();
    }
    // Both sessions of user 7 are held, and one of them was never at fault.
    r.render(a2, good(&[2])).unwrap();
    r.render(a2, good(&[3])).unwrap();
    assert_eq!(
        r.d.state(a2).unwrap().completed,
        1,
        "a held job was told as over"
    );
    r.render(b, good(&[1])).unwrap();
    r.steps.clear();
    let until_us = (0..10_000)
        .find_map(|_| match r.step() {
            Step::Sleep { until_us } => Some(until_us),
            _ => {
                r.m().pause_us(100);
                None
            }
        })
        .expect("the jobs of the held user started");
    assert!(r.landed(b, 1));
    assert!(until_us >= first + FAULT_WINDOW_US && r.m().now < until_us);
    assert!(!r.landed(a2, 2));
    assert_eq!(r.d.state(a2).unwrap().completed, 1);
    r.drain();
    let state = r.d.state(a2).unwrap();
    assert_eq!((state.completed, state.resets), (3, 0));
    assert!(r.m().now >= until_us && r.landed(a2, 3));
    r.check();
}

#[test]
fn a_user_released_from_a_hold_takes_turns_with_the_others() {
    let mut r = Rig::new();
    let (a, b) = (r.open_as(7, false), r.open_as(8, false));
    for _ in 0..2 {
        r.bin(a, overflowing(1)).unwrap();
        r.drain();
    }
    for _ in 0..3 {
        r.render(a, good(&[1; 500])).unwrap();
    }
    // B runs on while A is held, and its used time grows past that of A.
    for n in 1..=30 {
        r.render(b, good(&[2; 500])).unwrap();
        for _ in 0..10_000 {
            if r.d.state(b).unwrap().completed == n {
                break;
            }
            if r.step() == Step::Running {
                r.m().pause_us(10);
            }
        }
        assert_eq!(r.d.state(b).unwrap().completed, n);
    }
    r.m().pause_us(FAULT_WINDOW_US as u32);
    for _ in 0..3 {
        r.render(b, good(&[3])).unwrap();
    }
    for _ in 0..10_000 {
        if r.d.state(b).unwrap().completed > 30 {
            break;
        }
        if r.step() == Step::Running {
            r.m().pause_us(10);
        }
    }
    let (a, b) = (r.d.state(a).unwrap(), r.d.state(b).unwrap());
    assert!(b.completed > 30);
    // Two of A are the jobs that ran out of memory.
    assert!(a.completed <= 3, "the released user took every turn");
    r.drain();
    r.check();
}

/// A queue with a session for each user of `users`; user 0 is the compositor.
fn queue_of(users: &[u32]) -> (Queue, Vec<usize>) {
    let mut q = Queue::default();
    let slots = users
        .iter()
        .map(|&user| {
            let client = Client {
                table_pfn: 1,
                compositor: user == 0,
                user,
            };
            q.open(client, 0).unwrap()
        })
        .collect();
    (q, slots)
}

fn queue_job() -> Job {
    Job {
        render: Some(List { start: 0, end: 4 }),
        ..Job::default()
    }
}

/// Runs the next job of the queue for `used_us` and names its session.
fn run_next(q: &mut Queue, now: u64, used_us: u64) -> usize {
    let (slot, _) = q.peek(now).unwrap();
    q.take(slot);
    q.charge(slot, used_us);
    slot
}

#[test]
fn a_hold_that_ends_after_a_long_compositor_leaves_the_turns_shared() {
    let (mut q, s) = queue_of(&[7, 8, 0]);
    let (held, other, compositor) = (s[0], s[1], s[2]);
    q.strike(7, 0);
    q.strike(7, 0);
    q.submit(held, queue_job(), 0).unwrap();
    // The other program keeps a backlog while the compositor uses far more time.
    for _ in 0..JOBS {
        q.submit(other, queue_job(), 0).unwrap();
    }
    q.release(0);
    for _ in 0..2 {
        q.submit(compositor, queue_job(), 0).unwrap();
        while run_next(&mut q, 0, 1000) != compositor {}
        q.charge(compositor, 50_000);
    }
    let now = FAULT_WINDOW_US;
    q.release(now);
    for _ in 0..3 {
        q.submit(held, queue_job(), now).unwrap();
    }
    let turns: Vec<usize> = (0..4).map(|_| run_next(&mut q, now, 1000)).collect();
    let of = |slot| turns.iter().filter(|&&t| t == slot).count();
    assert!(of(held) >= 2, "the released user got no turn: {turns:?}");
    assert!(of(other) >= 2, "the other program got no turn: {turns:?}");
}

#[test]
fn a_new_session_takes_turns_with_a_long_running_one() {
    let (mut q, s) = queue_of(&[7]);
    let old = s[0];
    for _ in 0..30 {
        q.submit(old, queue_job(), 0).unwrap();
        run_next(&mut q, 0, 1000);
    }
    // The old program is idle for a moment when the new one opens.
    let client = Client {
        table_pfn: 1,
        compositor: false,
        user: 8,
    };
    let new = q.open(client, 0).unwrap();
    for _ in 0..3 {
        q.submit(old, queue_job(), 0).unwrap();
        q.submit(new, queue_job(), 0).unwrap();
    }
    let turns: Vec<usize> = (0..4).map(|_| run_next(&mut q, 0, 1000)).collect();
    let of = |slot| turns.iter().filter(|&&t| t == slot).count();
    assert!(of(old) >= 2, "the old program got no turn: {turns:?}");
    assert!(of(new) >= 2, "the new program got no turn: {turns:?}");
}

fn client(user: u32) -> Client {
    Client {
        table_pfn: 1,
        compositor: user == 0,
        user,
    }
}

#[test]
fn short_sessions_gain_no_turn_on_a_busy_program() {
    let (mut q, s) = queue_of(&[8]);
    let busy = s[0];
    for _ in 0..3 {
        q.submit(busy, queue_job(), 0).unwrap();
        run_next(&mut q, 0, 1000);
    }
    let (mut short, mut of_busy) = (None, 0);
    for _ in 0..12 {
        let slot = *short.get_or_insert_with(|| {
            let slot = q.open(client(7), 0).unwrap();
            q.submit(slot, queue_job(), 0).unwrap();
            slot
        });
        // A starved program fills its queue.
        let _ = q.submit(busy, queue_job(), 0);
        if run_next(&mut q, 0, 1000) == slot {
            q.end(slot);
            short = None;
        } else {
            of_busy += 1;
        }
    }
    assert!(of_busy >= 4, "the busy program starved: {of_busy} of 12");
}

#[test]
fn one_user_has_two_places_and_one_is_the_compositors() {
    let mut q = Queue::default();
    assert!(q.open(client(7), 0).is_some());
    assert!(q.open(client(7), 0).is_some());
    assert!(
        q.open(client(7), 0).is_none(),
        "a third session of one user"
    );
    assert!(q.open(client(8), 0).is_some());
    assert!(
        q.open(client(9), 0).is_none(),
        "the place of the compositor was given away"
    );
    assert!(q.open(client(0), 0).is_some());
}

#[test]
fn the_session_that_starts_pays_for_the_change_of_program() {
    const HOLD_US: u32 = 5_000;
    let mut r = Rig::configured(
        Model::new(1),
        Config {
            empty_hold_us: HOLD_US,
            ..config()
        },
    );
    let (a, b) = (r.open(false), r.open(false));
    r.render(a, good(&[1])).unwrap();
    r.drain_closely();
    r.render(b, good(&[2])).unwrap();
    r.drain_closely();
    let used = |r: &Rig, s: usize| r.d.queue.sessions[s].unwrap().used_us;
    assert!(
        used(&r, b) >= u64::from(HOLD_US),
        "the change was paid by nobody: {}",
        used(&r, b)
    );
    assert!(used(&r, a) < u64::from(HOLD_US), "{}", used(&r, a));
    r.check();
}

#[test]
fn the_compositor_may_leave_without_the_sms_reset() {
    for on in [true, false] {
        let mut r = Rig::shipping(Model::new(1));
        r.d.set_sms_reset_after_compositor(on);
        let (a, c) = (r.open(false), r.open(true));
        let before = r.sms_resets();
        for _ in 0..4 {
            r.render(a, good(&[1])).unwrap();
            r.drain();
            r.render(c, good(&[2])).unwrap();
            r.drain();
        }
        // A leaves four times, the compositor three.
        assert_eq!(r.sms_resets() - before, if on { 7 } else { 4 }, "on {on}");
        r.check();
    }
}

#[test]
fn a_dropped_pool_is_out_of_reach_before_its_pin_goes() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    let mut script = good(&[2]);
    script.stray = Some((2, 2_000));
    let mut long = good(&[1; 50]);
    long.end = End::Normal;
    r.render(a, long).unwrap();
    assert_eq!(r.step(), Step::Running);
    assert!(!r.d.pool_dropped(a), "a job of the session runs");
    assert!(r.d.pool_dropped(b));
    r.render(a, script).unwrap();
    while r.d.state(a).unwrap().completed < 2 {
        if r.step() == Step::Running {
            r.m().pause_us(10);
        }
    }
    // The service takes the entry of page 2 out, drops the pool and gives its page away.
    let (pfn, page) = (0x21, Model::pfn(r.writer[a], 2));
    r.m().unordered.push((pfn, 2, 0));
    r.m().barrier();
    assert!(r.d.pool_dropped(a));
    r.m().owner.insert(page, FREED);
    r.m().pause_us(PAUSE_TICKS);
    for _ in 0..20 {
        r.m().pause_us(PAUSE_TICKS);
    }
    assert_eq!(
        r.m().leaks,
        [],
        "a write reached a page after its pool was dropped"
    );
    r.check();
}

#[test]
fn a_job_gets_a_few_trailing_requests_and_more_is_a_violation() {
    for count in [STRAYS_PER_JOB, STRAYS_PER_JOB + 1] {
        let mut r = Rig::new();
        let a = r.open(false);
        let mut script = good(&[1]);
        script.end = End::Stalls;
        r.render(a, script).unwrap();
        assert_eq!(r.step(), Step::Running);
        let writer = r.writer[a];
        let mut reset = None;
        for _ in 0..count {
            r.m().write_memory(40, writer, L2T);
            if let step @ Step::Reset { .. } = r.step() {
                reset = Some(step);
            }
        }
        assert_eq!(r.d.strays().0, count);
        assert_eq!(
            matches!(
                reset,
                Some(Step::Reset {
                    fault: Fault::Violation(_),
                    ..
                })
            ),
            count > STRAYS_PER_JOB,
            "{count}: {reset:?}"
        );
    }
}

/// Runs one job that never ends and returns the time it was given.
fn hung_after(end: End, runs: bool, compositor_waits: bool) -> u64 {
    let mut r = Rig::new();
    let (a, c) = (r.open(runs), r.open(true));
    let mut script = good(&[1; 4]);
    script.end = end;
    r.render(a, script).unwrap();
    assert_eq!(r.step(), Step::Running);
    let start = r.m().now;
    if compositor_waits {
        r.render(c, good(&[1])).unwrap();
    }
    loop {
        r.m().pause_us(5_000);
        match r.step() {
            Step::Running => assert!(r.m().now - start < 10_000_000),
            step => {
                assert_eq!(
                    step,
                    Step::Reset {
                        session: a,
                        fault: Fault::Hung
                    }
                );
                let took = r.m().now - start;
                r.drain();
                r.check();
                return took;
            }
        }
    }
}

#[test]
fn a_job_without_progress_or_too_long_is_reset() {
    let near = |took: u64, limit: u64| took >= limit && took < limit + 20_000;
    let took = hung_after(End::Stalls, false, false);
    assert!(near(took, LIMITS.stall_us), "{took}");
    let took = hung_after(End::Stalls, false, true);
    assert!(near(took, LIMITS.stall_compositor_us), "{took}");
    let took = hung_after(End::Loops, false, false);
    assert!(near(took, LIMITS.total_us), "{took}");
    let took = hung_after(End::Loops, false, true);
    assert!(near(took, LIMITS.total_compositor_us), "{took}");
    // The compositor's own job is not shortened by its next one.
    let took = hung_after(End::Stalls, true, true);
    assert!(near(took, LIMITS.stall_us), "{took}");
}

#[test]
fn a_reset_goes_in_its_order_and_the_next_program_runs() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    let mut script = good(&[1]);
    script.end = End::Stalls;
    r.render(a, script).unwrap();
    r.render(a, good(&[2])).unwrap();
    r.render(b, good(&[1])).unwrap();
    let from = r.m().log.len();
    r.drain();
    let log = &r.m().log[from..];
    let write = |block, offset, value| move |x| x == Access::Write(block, offset, value);
    let stop = find(
        log,
        0,
        write(Hub, linux_only::GMP_CFG, linux_only::GMP_CFG_STOP),
    );
    find(&log[..stop], 0, write(Core, regs::CTL_INT_MSK_SET, !0));
    let sms = find(log, stop, write(Sms, regs::SMS_REE, regs::SMS_RESET));
    let block = find(log, sms, |x| x == Access::DeviceReset);
    let mmu = find(log, block, |x| {
        matches!(x, Access::Write(Hub, regs::MMU_CTL, _))
    });
    let open = find(log, block, write(Hub, linux_only::GMP_CFG, 0));
    assert!(mmu < open, "the stop ends before the MMU stands");
    let empty = find(log, block, write(Hub, regs::MMU_PT_PA_BASE, EMPTY));
    let own = find(log, empty, write(Hub, regs::MMU_PT_PA_BASE, OWN));
    find(log, own, write(Core, regs::CLE_CT1QEA, cleaning().end));
    assert!(
        log[stop..block]
            .iter()
            .all(|x| !matches!(x, Access::Read(Core, _))),
        "the core was read in the middle of the reset"
    );
    // The culprit's waiting job is dropped and its waits end; the other program loses nothing.
    let a_state = r.d.state(a).unwrap();
    assert_eq!((a_state.completed, a_state.resets), (2, 1));
    assert!(!r.landed(a, 2));
    let b_state = r.d.state(b).unwrap();
    assert_eq!((b_state.completed, b_state.resets), (1, 0));
    assert!(r.landed(b, 1));
    r.check();
}

#[test]
fn every_wait_that_runs_out_leads_to_a_reset() {
    let waits = [
        Wait::SmsPower,
        Wait::SmsReset,
        Wait::TmuDrain,
        Wait::L2t,
        Wait::Bus,
        Wait::TableCache,
        Wait::Tlb,
        Wait::Tfu,
    ];
    for wait in waits {
        for heals in [false, true] {
            let mut r = Rig::new();
            let (a, b) = (r.open(false), r.open(false));
            let mut script = good(&[1]);
            // Power and reset of the SMS are waited for only in a reset.
            if matches!(wait, Wait::SmsPower | Wait::SmsReset) {
                script.end = End::FlushesTwice;
            }
            r.render(a, script).unwrap();
            r.render(b, good(&[1])).unwrap();
            r.m().stuck = Some(wait);
            r.m().heals = heals;
            let from = r.m().log.len();
            r.drain();
            let log = &r.m().log[from..];
            find(log, 0, |x| {
                x == Access::Write(Hub, linux_only::GMP_CFG, linux_only::GMP_CFG_STOP)
            });
            // The stop of the bus and of the TFU and the SMS reset are confirmed before the
            // block is reset, so the reset cannot heal them.
            let unconfirmed = matches!(wait, Wait::Bus | Wait::SmsReset | Wait::Tfu);
            let dead = r.steps.last() == Some(&Step::Dead);
            assert_eq!(
                dead,
                !heals || unconfirmed,
                "{wait:?}, heals {heals}: {:?}",
                r.steps
            );
            if unconfirmed {
                assert_eq!(r.device_resets(), 0, "{wait:?}: reset unconfirmed");
            }
            if dead {
                assert_eq!(r.d.submit(a, config().cleaning), Err(SubmitError::Dead));
                assert!(!r.d.released(a));
            }
            assert_eq!(r.m().leaks, []);
        }
    }
}

#[test]
fn the_bits_of_the_past_in_the_gmp_word_do_not_hold_a_change_and_an_overflow_does() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    r.m().gmp_past = 1 << 31 | 3;
    r.render(a, good(&[1])).unwrap();
    r.render(b, good(&[1])).unwrap();
    r.drain();
    assert_eq!(
        r.steps,
        [
            Step::Done { session: a },
            Step::Done { session: b },
            Step::Idle
        ]
    );
    r.check();
    r.m().gmp_past = linux_only::GMP_OVERFLOW;
    r.render(a, good(&[1])).unwrap();
    r.drain();
    assert_eq!(r.steps.last(), Some(&Step::Dead));
    assert_eq!(r.device_resets(), 0);
}

#[test]
fn a_job_that_did_not_start_stays_and_the_leaving_program_gets_a_strike() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    r.render(a, good(&[1])).unwrap();
    r.drain();
    r.m().stuck = Some(Wait::Tlb);
    r.m().heals = true;
    r.render(b, good(&[2])).unwrap();
    r.steps.clear();
    r.drain();
    assert_eq!(
        r.steps,
        [
            Step::Recovered {
                fault: Fault::Timeout(Wait::Tlb)
            },
            Step::Done { session: b },
            Step::Idle
        ]
    );
    let b_state = r.d.state(b).unwrap();
    assert_eq!((b_state.completed, b_state.resets), (1, 0));
    assert!(r.landed(b, 2));
    let a_state = r.d.state(a).unwrap();
    assert_eq!(a_state.resets, 1);
    r.check();
}

#[test]
fn two_starts_that_fail_in_a_row_leave_the_gpu_dead() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    r.render(a, good(&[1])).unwrap();
    r.drain();
    // The table of B can never be set; the service's own can.
    r.m().stuck_table = Some(0x22);
    r.render(b, good(&[2])).unwrap();
    r.steps.clear();
    r.drain();
    assert_eq!(
        r.steps,
        [
            Step::Recovered {
                fault: Fault::Timeout(Wait::TableCache)
            },
            Step::Dead
        ]
    );
    assert_eq!(r.device_resets(), 1);
    assert_eq!(r.d.state(b).unwrap().completed, 0);
    assert_eq!(r.d.state(a).unwrap().resets, 1);
    assert!(!r.landed(b, 2));
}

#[test]
fn resets_are_counted_for_the_user_and_a_new_session_clears_nothing() {
    let mut r = Rig::new();
    let (a, b) = (r.open_as(7, false), r.open_as(8, false));
    for _ in 0..2 {
        let mut script = good(&[1]);
        script.end = End::Stalls;
        r.render(a, script).unwrap();
        r.drain();
        r.m().pause_us(10_000_000);
    }
    assert_eq!(r.resets(), 2);
    r.d.close(a);
    assert!(r.d.released(a));
    let a = r.open_as(7, false);
    r.render(a, good(&[2])).unwrap();
    r.render(b, good(&[1])).unwrap();
    while !r.landed(b, 1) {
        if r.step() == Step::Running {
            r.m().pause_us(100);
        }
    }
    assert!(!r.landed(a, 2));
    assert_eq!(r.d.state(a).unwrap().completed, 0);
    r.drain();
    assert!(r.landed(a, 2));
    r.check();
}

#[test]
fn a_seventh_reset_of_a_minute_is_never_asked() {
    let mut r = Rig::new();
    let first = r.open(false);
    let mut sessions = vec![first];
    sessions.extend((1..3).map(|_| r.open(false)));
    sessions.push(r.open(true));
    let start = r.m().now;
    // Two hangs each of three users and one job that waits.
    for &s in &sessions[..3] {
        for _ in 0..2 {
            let mut script = good(&[1]);
            script.end = End::Stalls;
            r.render(s, script).unwrap();
            r.drain();
        }
    }
    assert_eq!(r.device_resets(), RESETS_PER_MINUTE);
    r.render(sessions[3], good(&[2])).unwrap();
    // The check after the sixth reset runs, then the job is held back.
    let until_us = loop {
        match r.step() {
            Step::Sleep { until_us } => break until_us,
            Step::Running | Step::Idle => r.m().pause_us(100),
            step => panic!("{step:?}"),
        }
    };
    assert!(until_us >= start + 60_000_000 && r.m().now < until_us);
    assert!(!r.landed(sessions[3], 2));
    r.drain();
    assert!(r.landed(sessions[3], 2));
    assert!(r.m().now >= until_us);
    r.check();
}

#[test]
fn a_reset_in_released_and_on_the_idle_path_is_told() {
    for released in [false, true] {
        let mut r = Rig::new();
        let a = r.open(false);
        r.render(a, good(&[1])).unwrap();
        while !matches!(r.step(), Step::Done { .. }) {}
        r.m().stuck = Some(Wait::Tlb);
        r.m().heals = true;
        let told = Step::Recovered {
            fault: Fault::Timeout(Wait::Tlb),
        };
        if released {
            r.d.close(a);
            assert!(!r.d.released(a));
        }
        assert_eq!(r.step(), told, "released {released}");
        r.drain();
        assert_eq!(r.device_resets(), 1);
        if released {
            assert!(r.d.released(a));
        }
        r.check();
    }
}

#[test]
fn a_cleaning_job_that_writes_fails_its_check() {
    let mut model = Model::new(1);
    let mut script = good(&[1]);
    script.reads = vec![1];
    model.scripts.insert(cleaning().start, script);
    let mut r = Rig {
        d: Driver::new(model, config()).unwrap(),
        writer: [0; 4],
        opened: 0,
        next_list: 0x1000,
        steps: Vec::new(),
    };
    r.drain();
    assert_eq!(r.steps, [Step::Dead]);
    assert_eq!(r.m().landed, []);
}

#[test]
fn setup_refuses_a_bypass_range_another_version_and_a_wide_cap() {
    let mut model = Model::new(1);
    model.bypass = 1;
    assert_eq!(Driver::new(model, config()).err(), Some(SetupError::Bypass));
    let mut model = Model::new(1);
    model.major = 4;
    assert_eq!(
        Driver::new(model, config()).err(),
        Some(SetupError::Identity)
    );
    for addr_cap in [0, 0x1000] {
        let config = Config {
            addr_cap,
            ..config()
        };
        assert_eq!(
            Driver::new(Model::new(1), config).err(),
            Some(SetupError::Cap)
        );
    }
}

#[test]
fn the_cleaning_job_runs_at_every_change_of_program_in_its_own_table() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    let from = r.m().stood.len();
    for session in [a, a, b] {
        r.render(session, good(&[1])).unwrap();
        r.drain();
    }
    let tables: Vec<u32> = r.m().stood[from..]
        .iter()
        .map(|s| s.0)
        .filter(|&t| t != EMPTY)
        .collect();
    assert_eq!(tables, [0x21, 0x21, OWN, 0x22]);
    r.check();
}

#[test]
fn a_closed_program_is_released_only_after_the_gpu_left_its_memory() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    r.render(a, good(&[1; 200])).unwrap();
    r.render(a, good(&[2])).unwrap();
    r.render(b, good(&[1])).unwrap();
    assert_eq!(r.step(), Step::Running);
    r.d.close(a);
    assert!(!r.d.released(a), "released with its job running");
    while r.step() == Step::Running {}
    assert!(r.d.released(a));
    for page in [1, 2, 3] {
        let pfn = Model::pfn(r.writer[a], page);
        r.m().owner.insert(pfn, FREED);
    }
    assert!(!r.landed(a, 2), "a waiting job of a dead program ran");
    r.drain();
    assert!(r.landed(b, 1));
    r.check();
}

#[test]
fn the_queue_is_full_at_its_limit() {
    let mut r = Rig::new();
    let a = r.open(false);
    for _ in 0..JOBS {
        r.render(a, good(&[1])).unwrap();
    }
    assert_eq!(r.render(a, good(&[1])), Err(SubmitError::Full));
    assert_eq!(r.d.submit(a, Job::default()), Err(SubmitError::Invalid));
    assert_eq!(
        r.d.submit(3, config().cleaning),
        Err(SubmitError::NoSession)
    );
}

/// The sessions in the order their jobs ended.
fn order(r: &Rig) -> Vec<usize> {
    r.steps
        .iter()
        .filter_map(|s| match s {
            Step::Done { session } => Some(*session),
            _ => None,
        })
        .collect()
}

#[test]
fn the_queue_shares_the_time_of_the_gpu() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    for _ in 0..8 {
        r.render(a, good(&[1; 900])).unwrap();
        r.render(b, good(&[1; 30])).unwrap();
    }
    r.drain_closely();
    let first: Vec<usize> = order(&r).into_iter().take(8).collect();
    let short = first.iter().filter(|&&s| s == b).count();
    assert!(short >= 6, "{first:?}");
    r.check();
}

#[test]
fn the_compositor_goes_first_and_never_twice_while_another_waits() {
    let mut r = Rig::new();
    let (a, c) = (r.open(false), r.open(true));
    for _ in 0..3 {
        r.render(a, good(&[1])).unwrap();
        r.render(c, good(&[1])).unwrap();
    }
    r.drain();
    assert_eq!(order(&r), [c, a, c, a, c, a]);
    r.check();
}

#[test]
fn random_orders_of_jobs_ends_deaths_and_timeouts_keep_the_programs_apart() {
    let (mut done, mut reset, mut late, mut released) = (0, 0, 0, 0);
    for seed in 1..=2_000u64 {
        let mut r = Rig::with(Model::new(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15)));
        // Sessions and whether their program writes only good jobs.
        let mut live: [Option<(bool, bool)>; 4] = [None; 4];
        for _ in 0..60 {
            let pick = r.m().random(4) as usize;
            let what = r.m().random(10);
            match (what, live[pick]) {
                (0, _) => {
                    if live.iter().any(Option::is_none) {
                        let evil = r.m().random(2) == 0;
                        let compositor = r.m().random(4) == 0;
                        let programs = r.d.queue.sessions.iter().flatten();
                        if compositor || programs.filter(|s| !s.compositor).count() < 3 {
                            let session = r.open(compositor);
                            live[session] = Some((evil, false));
                        }
                    }
                }
                (1..=4, Some((evil, false))) => {
                    let len = 1 + r.m().random(20) as usize;
                    let writes: Vec<u32> = (0..len).map(|_| 1 + r.m().random(3) as u32).collect();
                    let mut script = good(&writes);
                    script.reads = vec![1 + r.m().random(3) as u32];
                    let mut bin = false;
                    if evil {
                        script.end = [
                            End::Normal,
                            End::Normal,
                            End::Normal,
                            End::Stalls,
                            End::Loops,
                            End::RunsOn,
                            End::FlushesTwice,
                            End::OutOfMemory(1),
                        ][r.m().random(8) as usize];
                        bin = script.end == End::OutOfMemory(1);
                        if r.m().random(3) == 0 {
                            let page = [1, 40, FAR_PAGE][r.m().random(3) as usize];
                            let delay = 1 + r.m().random(STRAY_TICKS.into()) as u32;
                            script.stray = Some((page, delay));
                        }
                        if r.m().random(8) == 0 {
                            script.writes.push(40);
                        }
                    }
                    let _ = if bin {
                        r.bin(pick, script)
                    } else {
                        r.render(pick, script)
                    };
                }
                (5, Some((evil, false))) => {
                    r.d.close(pick);
                    live[pick] = Some((evil, true));
                }
                (6, Some(_)) => r.d.table_changed(pick),
                (7, _) => {
                    let us = [100, 10_000, 200_000, 3_000_000][r.m().random(4) as usize];
                    r.m().pause_us(us);
                }
                _ => {
                    r.step();
                }
            }
            for (session, slot) in live.iter_mut().enumerate() {
                let Some((evil, closed)) = *slot else {
                    continue;
                };
                let state = r.d.state(session).unwrap();
                if !evil {
                    assert_eq!(
                        (state.resets, state.lost, state.late),
                        (0, 0, 0),
                        "seed {seed}: charged for another's fault"
                    );
                }
                assert!(state.completed <= state.submitted, "seed {seed}");
                if closed && r.d.released(session) {
                    released += 1;
                    *slot = None;
                    for page in [1, 2, 3] {
                        let pfn = Model::pfn(r.writer[session], page);
                        r.m().owner.insert(pfn, FREED);
                    }
                }
            }
        }
        r.drain();
        assert_ne!(r.steps.last(), Some(&Step::Dead), "seed {seed}");
        for session in 0..4 {
            if let Some(state) = r.d.state(session) {
                assert_eq!(state.completed, state.submitted, "seed {seed}");
                late += state.late;
            }
        }
        done += order(&r).len();
        reset += r.resets();
        r.check();
    }
    // The orders reach what they are meant to reach.
    assert!(
        done > 1_000 && reset > 100 && late > 20 && released > 100,
        "done {done}, reset {reset}, late {late}, released {released}"
    );
}

#[test]
fn a_cleaning_job_that_never_ends_leaves_the_gpu_dead() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    r.render(a, good(&[1])).unwrap();
    r.drain();
    let mut script = good(&[1]);
    script.reads = vec![];
    script.writes = vec![];
    script.end = End::Stalls;
    r.m().scripts.insert(cleaning().start, script);
    r.render(b, good(&[1])).unwrap();
    r.drain();
    assert_eq!(r.steps.last(), Some(&Step::Dead));
    assert_eq!(r.device_resets(), 1);
    assert_eq!(r.d.state(a).unwrap().resets, 1);
    assert!(!r.landed(b, 1));
    r.check();
}
