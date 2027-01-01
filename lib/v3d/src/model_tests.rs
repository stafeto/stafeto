// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! A model of the V3D and the tests of the driver against it.
//!
//! The model keeps what the order of the driver protects against: the L2T holds written lines
//! and writes them back through the table that stands at that moment; the TLB keeps entries,
//! invalid ones too, until it is cleared; a job can be followed by a stray access with an
//! address of 36 bits; a list can run on past its end; the fault bits are sticky. It records
//! every register access.
//!
//! It is a model of the assumptions of the design note, and it proves nothing about the board:
//! the stray access arrives within [`STRAY_TICKS`] accesses after the end of its job (before
//! the table of another program can stand), and `ADDR_CAP` counts pages.

extern crate std;

use crate::queue::{JOBS, LIMITS, SubmitError};
use crate::regs::Block::{self, Core, Hub, Sms};
use crate::regs::{self, linux_only, unconfirmed};
use crate::switch::{Config, Fault, Job, List, SetupError, Wait};
use crate::table::{PTE_VALID, PTE_WRITE, Table};
use crate::{Bus, Driver, Step};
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
const TFU_STATUS: u32 = 0x0f00;
const STRAY_TICKS: u32 = 6;
const PAUSE_TICKS: u32 = 200;
/// Above the cap and above the table.
const FAR_PAGE: u32 = 1 << 23;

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
}

#[derive(Clone)]
struct Script {
    /// Pages written, one per tick.
    writes: Vec<u32>,
    /// Pages whose entries the TLB loads ahead, valid or not.
    ahead: Vec<u32>,
    end: End,
    /// A stray write after the end: the page and the delay in ticks.
    stray: Option<(u32, u32)>,
}

fn good(writes: &[u32]) -> Script {
    Script {
        writes: writes.to_vec(),
        ahead: Vec::new(),
        end: End::Normal,
        stray: None,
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
    tables: BTreeMap<u32, Vec<u32>>,
    table_writer: BTreeMap<u32, u64>,
    owner: BTreeMap<u32, u64>,
    scripts: BTreeMap<u32, Script>,
    /// Every table written to `PT_PA_BASE`, with its writer.
    stood: Vec<(u32, u64)>,
    base: u32,
    cap: u32,
    tlb: BTreeMap<u32, u32>,
    combiner: Vec<(u32, u64)>,
    l2t: Vec<(u32, u64)>,
    mmu_faults: u32,
    hub_int: u32,
    core_int: u32,
    threads: [Option<Thread>; 2],
    ca: [u32; 2],
    counts: [u32; 2],
    queue: [u32; 2],
    strays: Vec<(u32, u32, u64)>,
    gmp_stop: bool,
    sms_busy: u32,
    csd_busy: bool,
    tfu_busy: bool,
    /// The wait that never ends, and whether the reset of the block heals it.
    stuck: Option<Wait>,
    heals: bool,
    major: u32,
    bypass: u32,
    // What the tests judge.
    landed: Vec<(u64, u32)>,
    leaks: Vec<(u64, u32, u64)>,
    faults_of: BTreeMap<u64, u32>,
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
            table_writer: BTreeMap::new(),
            owner: BTreeMap::new(),
            scripts: BTreeMap::new(),
            stood: Vec::new(),
            base: 0,
            cap: 0,
            tlb: BTreeMap::new(),
            combiner: Vec::new(),
            l2t: Vec::new(),
            mmu_faults: 0,
            hub_int: 0,
            core_int: 0,
            threads: [None, None],
            ca: [0; 2],
            counts: [0; 2],
            queue: [0; 2],
            strays: Vec::new(),
            gmp_stop: false,
            sms_busy: 0,
            csd_busy: false,
            tfu_busy: false,
            stuck: None,
            heals: false,
            major: 7,
            bypass: 0,
            landed: Vec::new(),
            leaks: Vec::new(),
            faults_of: BTreeMap::new(),
            escapes: 0,
            unsafe_resets: 0,
        };
        model.set_table(EMPTY, SERVICE, &[]);
        model.set_table(OWN, SERVICE, &[1]);
        model.scripts.insert(cleaning().start, good(&[1, 1]));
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
        let entry = match self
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
        };
        self.tlb.insert(page, entry);
        entry
    }

    /// A write of `writer` leaves for memory through the table that stands now.
    fn write_memory(&mut self, page: u32, writer: u64) {
        let (fault, status) = if self.cap != 0 && page >= self.cap {
            (regs::MMU_CAP_FAULT, 1 << 3)
        } else {
            let entry = self.entry(page);
            if entry & PTE_VALID == 0 {
                (regs::MMU_PT_INVALID_FAULT, 1 << 4)
            } else if entry & PTE_WRITE == 0 {
                (regs::MMU_WRITE_FAULT, 1 << 5)
            } else {
                let pfn = entry & 0x00ff_ffff;
                let owner = self.owner.get(&pfn).copied().unwrap_or(FREED);
                self.landed.push((writer, pfn));
                if owner != writer {
                    self.leaks.push((writer, pfn, owner));
                }
                return;
            }
        };
        self.mmu_faults |= fault;
        self.hub_int |= status;
        *self.faults_of.entry(writer).or_default() += 1;
    }

    fn outstanding(&self) -> bool {
        self.stuck == Some(Wait::Bus)
            || (!self.gmp_stop && self.threads.iter().flatten().any(|t| t.rest == 0))
    }

    fn tick(&mut self) {
        self.now += 1;
        let mut strays = std::mem::take(&mut self.strays);
        strays.retain_mut(|(left, page, writer)| {
            *left = left.saturating_sub(1);
            if *left == 0 {
                self.write_memory(*page, *writer);
                return false;
            }
            true
        });
        self.strays = strays;
        if !self.combiner.is_empty() && self.random(8) == 0 {
            let line = self.combiner.remove(0);
            self.l2t.push(line);
        }
        if !self.l2t.is_empty() && self.random(16) == 0 {
            let (page, writer) = self.l2t.remove(0);
            self.write_memory(page, writer);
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
        if thread.rest > 0 {
            thread.rest -= 1;
        } else if thread.step < thread.script.writes.len() {
            let page = thread.script.writes[thread.step];
            self.entry(page);
            self.combiner.push((page, thread.writer));
            thread.step += 1;
            if !thread.counted {
                self.ca[which] += 1;
            }
        } else if thread.counted {
            // The list past its end is through.
            return;
        } else {
            let (counter, done) = (&mut self.counts[which], 1 << (1 - which));
            match thread.script.end {
                End::Stalls => {}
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
                    thread.rest = 400;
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
        });
    }

    fn write_back_l2t(&mut self) {
        for (page, writer) in std::mem::take(&mut self.l2t) {
            self.write_memory(page, writer);
        }
    }
}

impl Bus for Model {
    fn read(&mut self, block: Block, offset: u32) -> u32 {
        self.log.push(Access::Read(block, offset));
        self.tick();
        let stuck = |wait| self.stuck == Some(wait);
        match (block, offset) {
            (Hub, regs::HUB_IDENT0) => regs::HUB_IDENT0_VHUB,
            (Core, regs::CTL_IDENT0) => self.major << 24,
            (Core, regs::CTL_IDENT1) => 1,
            (Hub, linux_only::MMU_BYPASS_FIRST) => self.bypass,
            (Hub, linux_only::GMP_STATUS) => u32::from(self.outstanding()),
            (Hub, TFU_STATUS) => u32::from(self.tfu_busy),
            (Hub, regs::HUB_INT_STS) => self.hub_int,
            (Hub, regs::MMUC_CONTROL) if stuck(Wait::TableCache) => regs::MMUC_FLUSHING,
            (Hub, regs::MMU_CTL) => {
                let clearing = if stuck(Wait::Tlb) {
                    regs::MMU_TLB_CLEARING
                } else {
                    0
                };
                regs::MMU_CTL_RUN | self.mmu_faults | clearing
            }
            (Core, regs::CTL_L2TCACTL) => {
                let l2t = if stuck(Wait::L2t) {
                    regs::L2TCACTL_L2TFLS
                } else {
                    0
                };
                let tmu = if stuck(Wait::TmuDrain) {
                    regs::L2TCACTL_TMUWCF
                } else {
                    0
                };
                l2t | tmu
            }
            (Core, regs::CTL_INT_STS) => self.core_int,
            (Core, regs::CLE_CT0CA) => self.ca[0],
            (Core, unconfirmed::CLE_CT1CA) => self.ca[1],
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
                self.base = value;
                let writer = self.table_writer.get(&value).copied().unwrap_or(FREED);
                self.stood.push((value, writer));
            }
            (Hub, regs::MMU_CTL) => {
                self.mmu_faults &= !(value & regs::MMU_FAULTS);
                if value & regs::MMU_TLB_CLEAR != 0 {
                    self.tlb.clear();
                }
            }
            (Hub, regs::HUB_INT_CLR) => self.hub_int &= !value,
            (Hub, linux_only::MMU_ADDR_CAP) => self.cap = value,
            (Hub, linux_only::GMP_CFG) => self.gmp_stop = value & linux_only::GMP_CFG_STOP != 0,
            (Core, regs::CTL_L2TCACTL) => {
                if value & regs::L2TCACTL_TMUWCF != 0 && self.stuck != Some(Wait::TmuDrain) {
                    let mut drained = std::mem::take(&mut self.combiner);
                    self.l2t.append(&mut drained);
                }
                if value & regs::L2TCACTL_L2TFLS != 0 && self.stuck != Some(Wait::L2t) {
                    self.write_back_l2t();
                }
            }
            (Core, regs::CTL_INT_CLR) => self.core_int &= !value,
            (Core, regs::CLE_CT0QBA) => self.queue[0] = value,
            (Core, regs::CLE_CT1QBA) => self.queue[1] = value,
            (Core, regs::CLE_CT0QEA) => self.kick(0, value),
            (Core, regs::CLE_CT1QEA) => self.kick(1, value),
            (Sms, regs::SMS_REE) if value == regs::SMS_RESET => self.sms_busy = 3,
            _ => {}
        }
        self.tick();
    }

    fn barrier(&mut self) {}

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

    fn device_reset(&mut self) -> Result<(), ()> {
        self.log.push(Access::DeviceReset);
        if self.outstanding() {
            self.unsafe_resets += 1;
        }
        self.threads = [None, None];
        self.combiner.clear();
        self.l2t.clear();
        self.tlb.clear();
        self.strays.clear();
        self.ca = [0; 2];
        self.counts = [0; 2];
        self.base = 0;
        self.cap = 0;
        self.mmu_faults = 0;
        self.hub_int = 0;
        self.core_int = 0;
        self.gmp_stop = false;
        self.csd_busy = false;
        self.tfu_busy = false;
        if self.heals {
            self.stuck = None;
        }
        Ok(())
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
        wait_us: 200,
        step_us: 1,
        cleaning_us: 2_000,
        empty_hold_us: 0,
        tfu_status: TFU_STATUS,
        tfu_busy: 1,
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
        Rig {
            d: Driver::new(model, config()).unwrap(),
            writer: [0; 4],
            opened: 0,
            next_list: 0x1000,
            steps: Vec::new(),
        }
    }

    fn m(&mut self) -> &mut Model {
        self.d.bus_mut()
    }

    /// A program with pages 1 to 3 mapped; every program uses the same addresses.
    fn open(&mut self, compositor: bool) -> usize {
        let writer = self.opened + 1;
        let pfn = 0x20 + writer as u32;
        self.m().set_table(pfn, writer, &[1, 2, 3]);
        let session = self.d.open(pfn, compositor).unwrap();
        self.opened = writer;
        self.writer[session] = writer;
        session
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

    fn step(&mut self) -> Step {
        let step = self.d.step();
        if let Step::Done { session } = step {
            let writer = self.writer[session];
            let m = self.m();
            assert!(
                m.combiner.iter().chain(&m.l2t).all(|l| l.1 != writer),
                "a job was reported done with its writes still inside the GPU"
            );
        }
        if step != Step::Running {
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

    fn landed(&mut self, session: usize, page: u32) -> bool {
        let writer = self.writer[session];
        let pfn = Model::pfn(writer, page);
        self.m().landed.contains(&(writer, pfn))
    }

    /// What holds after every test: no write of one program in memory of another, no walk
    /// past a table, no reset of the block with requests on the bus, and an empty table
    /// between the tables of two writers.
    fn check(&mut self) {
        let m = self.m();
        assert_eq!(m.leaks, [], "writes landed in memory of another");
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
fn the_tlb_holds_nothing_of_the_last_program() {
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
fn a_pool_added_to_the_standing_table_is_seen_by_the_next_job() {
    let mut r = Rig::new();
    let a = r.open(false);
    let mut first = good(&[1; 40]);
    first.ahead = vec![5];
    r.render(a, first).unwrap();
    r.render(a, good(&[5])).unwrap();
    assert_eq!(r.step(), Step::Running);
    // The pool arrives while the first job runs, and the TLB holds the invalid entry.
    let (writer, pfn) = (r.writer[a], 0x21);
    let to = Model::pfn(writer, 5);
    r.m().tables.get_mut(&pfn).unwrap()[5] = crate::table::entry(to.into(), true).unwrap();
    r.m().owner.insert(to, writer);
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
    let mut r = Rig::new();
    let a = r.open(false);
    let from = r.m().log.len();
    r.render(a, good(&[1])).unwrap();
    r.drain();
    let log = &r.m().log[from..];
    for offset in [
        regs::CLE_CT0QTS,
        regs::CLE_CT0QMA,
        regs::CLE_CT0QMS,
        unconfirmed::PTB_BPOA,
        regs::PTB_BPOS,
        regs::CTL_L2TFLSTA,
        regs::CTL_L2TFLEND,
    ] {
        find(
            log,
            0,
            |x| matches!(x, Access::Write(Core, o, _) if o == offset),
        );
    }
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
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    // Unmapped and below the cap: the empty table and any other refuse it.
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

#[test]
fn a_list_that_runs_past_its_end_ends_in_a_reset_and_writes_nothing_of_the_next_program() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    let mut script = good(&[1, 2, 3, 1, 2, 3]);
    script.end = End::RunsOn;
    let job = Job {
        bin: Some(r.list(script)),
        ..Job::default()
    };
    r.d.submit(a, job).unwrap();
    for _ in 0..4 {
        r.render(b, good(&[1; 100])).unwrap();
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
        assert_eq!(
            r.steps.first(),
            Some(&Step::Reset {
                session: a,
                fault: Fault::NotIdle
            }),
            "{end:?}"
        );
        r.check();
    }
}

#[test]
fn an_access_out_of_the_table_during_a_job_resets_the_gpu() {
    for page in [40, FAR_PAGE] {
        let mut r = Rig::new();
        let a = r.open(false);
        let mut script = good(&[1; 60]);
        script.stray = None;
        script.end = End::Stalls;
        r.render(a, script).unwrap();
        assert_eq!(r.step(), Step::Running);
        let writer = r.writer[a];
        r.m().write_memory(page, writer);
        assert!(matches!(
            r.step(),
            Step::Reset {
                fault: Fault::Violation(_),
                ..
            }
        ));
        assert_eq!(r.d.state(a).unwrap().resets, 1);
        r.check();
    }
}

/// Runs one job that never ends and returns the time it was given.
fn hung_after(end: End, compositor_waits: bool) -> u64 {
    let mut r = Rig::new();
    let (a, c) = (r.open(false), r.open(true));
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
    let took = hung_after(End::Stalls, false);
    assert!(near(took, LIMITS.stall_us), "{took}");
    let took = hung_after(End::Stalls, true);
    assert!(near(took, LIMITS.stall_compositor_us), "{took}");
    for waits in [false, true] {
        let took = hung_after(End::Loops, waits);
        assert!(near(took, LIMITS.total_us), "{took}");
    }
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
    ];
    for wait in waits {
        for heals in [false, true] {
            let mut r = Rig::new();
            let (a, b) = (r.open(false), r.open(false));
            r.render(a, good(&[1])).unwrap();
            r.render(b, good(&[1])).unwrap();
            r.m().stuck = Some(wait);
            r.m().heals = heals;
            let from = r.m().log.len();
            // Power and reset of the SMS are waited for only in a reset.
            if matches!(wait, Wait::SmsPower | Wait::SmsReset) {
                r.m().tfu_busy = true;
            }
            r.drain();
            let log = &r.m().log[from..];
            find(log, 0, |x| {
                x == Access::Write(Hub, linux_only::GMP_CFG, linux_only::GMP_CFG_STOP)
            });
            let dead = r.steps.last() == Some(&Step::Dead);
            let stays_dead = !heals || matches!(wait, Wait::Bus | Wait::SmsReset);
            assert_eq!(dead, stays_dead, "{wait:?}, heals {heals}: {:?}", r.steps);
            if wait == Wait::Bus || wait == Wait::SmsReset {
                assert!(
                    !r.m().log.contains(&Access::DeviceReset),
                    "{wait:?}: the block was reset with the stop unconfirmed"
                );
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
fn setup_refuses_a_bypass_range_and_another_version() {
    let mut model = Model::new(1);
    model.bypass = 1;
    assert_eq!(Driver::new(model, config()).err(), Some(SetupError::Bypass));
    let mut model = Model::new(1);
    model.major = 4;
    assert_eq!(
        Driver::new(model, config()).err(),
        Some(SetupError::Identity)
    );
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
    r.drain();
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
fn a_program_that_hangs_three_times_has_its_jobs_dropped_for_a_minute() {
    let mut r = Rig::new();
    let (a, b) = (r.open(false), r.open(false));
    for _ in 0..3 {
        let mut script = good(&[1]);
        script.end = End::Stalls;
        r.render(a, script).unwrap();
        r.drain();
    }
    assert_eq!(r.resets(), 3);
    r.render(a, good(&[2])).unwrap();
    r.render(b, good(&[1])).unwrap();
    r.drain();
    let state = r.d.state(a).unwrap();
    assert_eq!((state.submitted, state.completed, state.resets), (4, 4, 4));
    assert!(!r.landed(a, 2));
    assert!(r.landed(b, 1));
    r.m().pause_us(crate::queue::BAN_US as u32);
    r.render(a, good(&[2])).unwrap();
    r.drain();
    assert!(r.landed(a, 2));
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
                        let session = r.open(compositor);
                        live[session] = Some((evil, false));
                    }
                }
                (1..=4, Some((evil, false))) => {
                    let len = 1 + r.m().random(20) as usize;
                    let writes: Vec<u32> = (0..len).map(|_| 1 + r.m().random(3) as u32).collect();
                    let mut script = good(&writes);
                    if evil {
                        script.end = [
                            End::Normal,
                            End::Normal,
                            End::Normal,
                            End::Stalls,
                            End::Loops,
                            End::RunsOn,
                            End::FlushesTwice,
                        ][r.m().random(7) as usize];
                        if r.m().random(3) == 0 {
                            let page = [1, 40, FAR_PAGE][r.m().random(3) as usize];
                            let delay = 1 + r.m().random(STRAY_TICKS.into()) as u32;
                            script.stray = Some((page, delay));
                        }
                        if r.m().random(8) == 0 {
                            script.writes.push(40);
                        }
                    }
                    let _ = r.render(pick, script);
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
                        (state.resets, state.late),
                        (0, 0),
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
    script.end = End::Stalls;
    r.m().scripts.insert(cleaning().start, script);
    r.render(b, good(&[1])).unwrap();
    let from = r.m().log.len();
    r.drain();
    assert_eq!(r.steps.last(), Some(&Step::Dead));
    find(&r.m().log[from..], 0, |x| x == Access::DeviceReset);
    assert!(!r.landed(b, 1));
    r.check();
}
