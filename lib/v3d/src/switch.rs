// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The GPU with one table at a time: the start and the end of a job and the change from one
//! program to another in the order of the design note, 4.4. The L2T writes to memory through
//! the table that stands at that moment, so the order keeps the lines of program A away from
//! the table of program B:
//!
//! 1. the GPU is idle: both list threads at their ends, the flush counts grown by the number
//!    the job announced, the compute dispatcher free ([`Engine::poll`]);
//! 2. the write combiner is drained and the L2T written back (the end of the job);
//! 3. the counts of the bus requests are zero;
//! 4. the empty table, its cache flushed and the TLB cleared;
//! 5. the L2T written back and dropped, then the caches of the slices;
//! 6. the cleaning job of the service in its own table (colour, depth, stencil), then 1 to 5
//!    again; then the counts of the bus requests are zero once more, and the sticky fault
//!    bits of the MMU are read, counted for A and cleared;
//! 7. the table of B, its cache flushed and the TLB cleared.
//!
//! Between two jobs of one program only 1, 2 and 5 run. The L2T is written back and dropped
//! before the binning list and again before the rendering list of a job. Every wait has a
//! time limit; a wait that runs out is a [`Fault`], and the caller resets the GPU.

use crate::Bus;
use crate::regs::Block::{Core, Hub, Sms};
use crate::regs::{self, linux_only, unconfirmed};

/// A control list: the address of its first byte and of the first byte after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct List {
    pub start: u32,
    pub end: u32,
}

/// A job: a binning list, a rendering list or both, and the memory of the binner. The addresses
/// are addresses of the GPU and pass through the table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Job {
    pub bin: Option<List>,
    pub render: Option<List>,
    /// Tile memory of the binner and its size.
    pub qma: u32,
    pub qms: u32,
    /// Tile state, on a page boundary; zero when the job has none.
    pub qts: u32,
    /// Overflow memory of the binner and its size.
    pub bpoa: u32,
    pub bpos: u32,
}

impl Job {
    /// A job has a list, each list ends after its start, and the tile state stands on a page.
    pub fn is_valid(&self) -> bool {
        let lists = [self.bin, self.render];
        (self.bin.is_some() || self.render.is_some())
            && lists.iter().flatten().all(|l| l.start < l.end)
            && self.qts & 0xfff == 0
    }
}

/// A program: a number that no other program of this service ever had, and its table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Program {
    pub id: u64,
    pub table_pfn: u32,
}

/// What the service gives the engine once.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The table with no valid entry.
    pub empty_pfn: u32,
    /// The table of the service's own jobs.
    pub own_pfn: u32,
    /// The page that takes the refused accesses.
    pub illegal_pfn: u32,
    /// The raw value of `ADDR_CAP` (the unit is a question of step 3).
    pub addr_cap: u32,
    /// The job that clears what a program leaves inside the GPU; it also checks the GPU after
    /// a reset.
    pub cleaning: Job,
    /// The longest wait for a register, and the step of the poll.
    pub wait_us: u32,
    pub step_us: u32,
    /// The longest run of the cleaning job.
    pub cleaning_us: u32,
    /// How long the empty table is held between two programs, on top of the steps.
    pub empty_hold_us: u32,
    /// The status register of the texture formatting unit (hub) and its busy bits. Neither
    /// the sources of [`crate::regs`] nor the design note give them yet.
    pub tfu_status: u32,
    pub tfu_busy: u32,
}

/// A wait that ran out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    SmsPower,
    SmsReset,
    TmuDrain,
    L2t,
    Bus,
    TableCache,
    Tlb,
    Cleaning,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Timeout(Wait),
    /// A list ended and the GPU is not idle: a thread away from its end, a count of flushes
    /// other than the job announced, or a busy dispatcher.
    NotIdle,
    /// The MMU refused an access of the running job; the value is the fault bits.
    Violation(u32),
    /// A limit of the running job ran out.
    Hung,
}

/// Why [`Engine::setup`] refuses the GPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupError {
    Identity,
    /// A range of addresses goes past the page table.
    Bypass,
    Fault(Fault),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Poll {
    Running,
    /// The job is over and its writes are in memory.
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Standing {
    Empty,
    Own,
    Program(u64),
}

#[derive(Clone, Copy)]
struct Running {
    job: Job,
    binning: bool,
    /// The counts of binning and rendering flushes before the job.
    #[cfg_attr(feature = "break-idle-by-interrupt", allow(dead_code))]
    counts: [u32; 2],
    /// Where each thread has to stand when the phase ends.
    ends: [u32; 2],
}

pub struct Engine<B: Bus> {
    bus: B,
    config: Config,
    standing: Standing,
    /// The program whose data can be inside the GPU.
    dirty: Option<u64>,
    running: Option<Running>,
    /// Accesses refused after the end of a job: the program and their count, still to be reported.
    late: Option<(u64, u32)>,
    /// The standing table changed since its translations were last flushed.
    stale: bool,
}

impl<B: Bus> Engine<B> {
    pub fn new(bus: B, config: Config) -> Engine<B> {
        Engine {
            bus,
            config,
            standing: Standing::Empty,
            dirty: None,
            running: None,
            late: None,
            stale: false,
        }
    }

    pub fn bus(&self) -> &B {
        &self.bus
    }

    pub fn bus_mut(&mut self) -> &mut B {
        &mut self.bus
    }

    fn wait(&mut self, what: Wait, mut done: impl FnMut(&mut B) -> bool) -> Result<(), Fault> {
        let start = self.bus.now_us();
        loop {
            if done(&mut self.bus) {
                return Ok(());
            }
            if self.bus.now_us().saturating_sub(start) >= u64::from(self.config.wait_us) {
                return Err(Fault::Timeout(what));
            }
            self.bus.pause_us(self.config.step_us);
        }
    }

    /// Powers the block, checks the identity and the bypass range, and sets the MMU up with the
    /// empty table. Used at the start and after each reset.
    pub fn setup(&mut self) -> Result<(), SetupError> {
        self.running = None;
        self.standing = Standing::Empty;
        self.bus
            .write(Sms, regs::SMS_TEE, regs::SMS_CLEAR_POWER_OFF);
        self.wait(Wait::SmsPower, |b| {
            b.read(Sms, regs::SMS_TEE) & regs::SMS_STATE == regs::SMS_IDLE
        })
        .map_err(SetupError::Fault)?;
        let major = self.bus.read(Core, regs::CTL_IDENT0) >> 24;
        let minor = self.bus.read(Core, regs::CTL_IDENT1) & 0xf;
        if self.bus.read(Hub, regs::HUB_IDENT0) != regs::HUB_IDENT0_VHUB || (major, minor) != (7, 1)
        {
            return Err(SetupError::Identity);
        }
        if self.bus.read(Hub, linux_only::MMU_BYPASS_FIRST) != 0
            || self.bus.read(Hub, linux_only::MMU_BYPASS_LAST) != 0
        {
            return Err(SetupError::Bypass);
        }
        self.bus.write(Core, regs::CTL_INT_MSK_SET, !0);
        self.bus.write(Core, regs::CTL_INT_CLR, !0);
        self.bus.write(Hub, unconfirmed::HUB_INT_MSK_SET, !0);
        self.bus.write(Hub, regs::HUB_INT_CLR, !0);
        self.bus.write(Hub, linux_only::GMP_CFG, 0);
        self.bus
            .write(Hub, regs::HUB_AXICFG, regs::HUB_AXICFG_MAX_BURST);
        self.bus.write(
            Hub,
            regs::MMU_ILLEGAL_ADDR,
            self.config.illegal_pfn | regs::MMU_ILLEGAL_ENABLE,
        );
        self.bus
            .write(Hub, linux_only::MMU_ADDR_CAP, self.config.addr_cap);
        self.bus
            .write(Hub, regs::MMU_PT_PA_BASE, self.config.empty_pfn);
        self.bus
            .write(Hub, regs::MMU_CTL, regs::MMU_CTL_RUN | regs::MMU_FAULTS);
        self.bus.write(Hub, regs::MMUC_CONTROL, regs::MMUC_ENABLE);
        self.flush_translations().map_err(SetupError::Fault)?;
        // Only the ends of the lists and the MMU raise the lines; the bits of the shader
        // processors stay masked.
        self.bus.write(
            Core,
            regs::CTL_INT_MSK_CLR,
            unconfirmed::INT_FRDONE | unconfirmed::INT_FLDONE,
        );
        self.bus
            .write(Hub, unconfirmed::HUB_INT_MSK_CLR, regs::HUB_INT_MMU);
        Ok(())
    }

    /// The cache of the table and the TLB hold nothing of an earlier table after this.
    fn flush_translations(&mut self) -> Result<(), Fault> {
        self.bus.barrier();
        self.bus.write(
            Hub,
            regs::MMUC_CONTROL,
            regs::MMUC_ENABLE | regs::MMUC_FLUSH,
        );
        self.wait(Wait::TableCache, |b| {
            b.read(Hub, regs::MMUC_CONTROL) & regs::MMUC_FLUSHING == 0
        })?;
        #[cfg(not(feature = "break-no-tlb-clear"))]
        self.bus
            .write(Hub, regs::MMU_CTL, regs::MMU_CTL_RUN | regs::MMU_TLB_CLEAR);
        self.wait(Wait::Tlb, |b| {
            b.read(Hub, regs::MMU_CTL) & regs::MMU_TLB_CLEARING == 0
        })
    }

    fn set_table(&mut self, pfn: u32) -> Result<(), Fault> {
        self.bus.barrier();
        self.bus.write(Hub, regs::MMU_PT_PA_BASE, pfn);
        self.flush_translations()
    }

    /// The sticky fault bits of the MMU and of the hub status, cleared after the read. The
    /// hub status is read first: an access refused between the two reads shows in `MMU_CTL`,
    /// which is read second and decides what is cleared there.
    fn take_faults(&mut self) -> u32 {
        let status = self.bus.read(Hub, regs::HUB_INT_STS) & regs::HUB_INT_MMU;
        let ctl = self.bus.read(Hub, regs::MMU_CTL) & regs::MMU_FAULTS;
        #[cfg(not(feature = "break-faults-kept"))]
        if ctl != 0 || status != 0 {
            self.bus.write(Hub, regs::MMU_CTL, regs::MMU_CTL_RUN | ctl);
            self.bus.write(Hub, regs::HUB_INT_CLR, regs::HUB_INT_MMU);
        }
        if ctl != 0 { ctl } else { status }
    }

    /// Step 2: the write combiner is drained and the written lines of the L2T reach memory.
    #[cfg(not(feature = "break-no-flush"))]
    fn write_back(&mut self) -> Result<(), Fault> {
        self.bus
            .write(Core, regs::CTL_L2TCACTL, regs::L2TCACTL_TMUWCF);
        self.wait(Wait::TmuDrain, |b| {
            b.read(Core, regs::CTL_L2TCACTL) & regs::L2TCACTL_TMUWCF == 0
        })?;
        self.l2t(regs::L2T_CLEAN)
    }

    fn l2t(&mut self, mode: u32) -> Result<(), Fault> {
        self.bus.write(Core, regs::CTL_L2TFLSTA, 0);
        self.bus.write(Core, regs::CTL_L2TFLEND, !0);
        self.bus.write(
            Core,
            regs::CTL_L2TCACTL,
            regs::L2TCACTL_L2TFLS | mode << regs::L2TCACTL_MODE_SHIFT,
        );
        self.wait(Wait::L2t, |b| {
            b.read(Core, regs::CTL_L2TCACTL) & regs::L2TCACTL_L2TFLS == 0
        })
    }

    /// Step 5.
    fn invalidate(&mut self) -> Result<(), Fault> {
        self.l2t(regs::L2T_FLUSH)?;
        self.bus.write(Core, regs::CTL_SLCACTL, regs::SLCACTL_ALL);
        Ok(())
    }

    /// Steps 3 to 5: the empty table stands and nothing of the last table is cached. Called
    /// between two programs and when no job waits.
    pub fn park(&mut self) -> Result<(), Fault> {
        debug_assert!(self.running.is_none());
        if self.standing == Standing::Empty {
            return Ok(());
        }
        self.wait(Wait::Bus, |b| b.read(Hub, linux_only::GMP_STATUS) == 0)?;
        #[cfg(not(feature = "break-no-empty-table"))]
        self.set_table(self.config.empty_pfn)?;
        #[cfg(feature = "break-no-empty-table")]
        self.flush_translations()?;
        self.invalidate()?;
        self.standing = Standing::Empty;
        Ok(())
    }

    /// Step 6: the cleaning job in the service's own table, and the empty table after it. The
    /// fault bits stay as they are: what is set there belongs to the program that leaves.
    pub fn clean(&mut self) -> Result<(), Fault> {
        self.park()?;
        self.set_table(self.config.own_pfn)?;
        self.standing = Standing::Own;
        self.invalidate()?;
        self.launch(self.config.cleaning);
        let start = self.bus.now_us();
        while self.advance(0)? == Poll::Running {
            if self.bus.now_us().saturating_sub(start) >= u64::from(self.config.cleaning_us) {
                return Err(Fault::Timeout(Wait::Cleaning));
            }
            self.bus.pause_us(self.config.step_us);
        }
        self.park()
    }

    /// Accesses refused since the end of the last job belong to the program of that job.
    fn count_late(&mut self) {
        if self.take_faults() != 0 {
            self.charge_late();
        }
    }

    fn charge_late(&mut self) {
        if let Some(id) = self.dirty {
            let count = match self.late {
                Some((last, count)) if last == id => count,
                _ => 0,
            };
            self.late = Some((id, count.saturating_add(1)));
        }
    }

    /// The program that refused late accesses belong to, and their count.
    pub fn take_late(&mut self) -> Option<(u64, u32)> {
        self.late.take()
    }

    /// The entries of the table of program `id` changed. A switch flushes the translations
    /// itself; the standing table needs it before the next job.
    pub fn table_changed(&mut self, id: u64) {
        if self.standing == Standing::Program(id) {
            self.stale = true;
        }
    }

    /// Starts a job of `program`, with the change of the program before it when another one
    /// ran last. The caller has no job running, takes [`Engine::take_late`] after the call
    /// and has checked [`Job::is_valid`].
    pub fn start(&mut self, program: Program, job: Job) -> Result<(), Fault> {
        debug_assert!(self.running.is_none());
        if self.standing != Standing::Program(program.id) {
            if self.dirty.is_some_and(|last| last != program.id) {
                self.clean()?;
                if self.config.empty_hold_us != 0 {
                    self.bus.pause_us(self.config.empty_hold_us);
                }
            } else {
                self.park()?;
            }
            self.wait(Wait::Bus, |b| b.read(Hub, linux_only::GMP_STATUS) == 0)?;
            self.count_late();
            self.set_table(program.table_pfn)?;
            self.standing = Standing::Program(program.id);
        } else {
            self.count_late();
            if self.stale {
                self.flush_translations()?;
            }
        }
        self.stale = false;
        self.invalidate()?;
        self.dirty = Some(program.id);
        self.launch(job);
        Ok(())
    }

    /// Writes every register of the job that an earlier job could have left, and starts the
    /// first list.
    fn launch(&mut self, job: Job) {
        let qts = if job.qts == 0 {
            0
        } else {
            job.qts | regs::CT0QTS_ENABLE
        };
        self.bus.write(Core, regs::CTL_INT_CLR, !0);
        self.bus.write(Core, regs::CLE_CT0QMA, job.qma);
        self.bus.write(Core, regs::CLE_CT0QMS, job.qms);
        self.bus.write(Core, regs::CLE_CT0QTS, qts);
        self.bus.write(Core, unconfirmed::PTB_BPOA, job.bpoa);
        self.bus.write(Core, regs::PTB_BPOS, job.bpos);
        let counts = [
            self.bus.read(Core, regs::CLE_BFC),
            self.bus.read(Core, regs::CLE_RFC),
        ];
        let ends = [
            match job.bin {
                Some(list) => list.end,
                None => self.bus.read(Core, regs::CLE_CT0CA),
            },
            self.bus.read(Core, unconfirmed::CLE_CT1CA),
        ];
        let running = Running {
            job,
            binning: job.bin.is_some(),
            counts,
            ends,
        };
        self.phase(running);
    }

    /// Starts the list of the phase of `running`.
    fn phase(&mut self, mut running: Running) {
        let (list, start, end) = if running.binning {
            (running.job.bin, regs::CLE_CT0QBA, regs::CLE_CT0QEA)
        } else {
            (running.job.render, regs::CLE_CT1QBA, regs::CLE_CT1QEA)
        };
        let Some(list) = list else {
            return;
        };
        if !running.binning {
            running.ends[1] = list.end;
        }
        self.running = Some(running);
        self.bus.barrier();
        self.bus.write(Core, start, list.start);
        self.bus.write(Core, end, list.end);
    }

    /// Where the two threads stand and where they return to: a change of it is progress.
    pub fn progress(&mut self) -> [u32; 4] {
        [
            self.bus.read(Core, regs::CLE_CT0CA),
            self.bus.read(Core, unconfirmed::CLE_CT1CA),
            self.bus.read(Core, regs::CLE_CT0RA),
            self.bus.read(Core, unconfirmed::CLE_CT1RA),
        ]
    }

    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// Looks at the running job. The interrupt only wakes the caller: the end of a phase is
    /// judged by the flush counts, the two threads, the TFU and the compute dispatcher.
    ///
    /// The fault bits are read first and judged after the end: a stray access that follows a
    /// job can arrive before the caller looks. With the list ended such a bit is counted for
    /// the program (the MMU refused the access); with the list running it is a violation.
    pub fn poll(&mut self) -> Result<Poll, Fault> {
        let faults = match self.running {
            Some(_) => self.take_faults(),
            None => 0,
        };
        self.advance(faults)
    }

    fn advance(&mut self, faults: u32) -> Result<Poll, Fault> {
        let Some(running) = self.running else {
            return Ok(Poll::Done);
        };
        #[cfg(not(feature = "break-idle-by-interrupt"))]
        if !self.ended(running)? {
            return match faults {
                0 => Ok(Poll::Running),
                _ => Err(Fault::Violation(faults)),
            };
        }
        #[cfg(feature = "break-idle-by-interrupt")]
        {
            let bit = if running.binning {
                unconfirmed::INT_FLDONE
            } else {
                unconfirmed::INT_FRDONE
            };
            if self.bus.read(Core, regs::CTL_INT_STS) & bit == 0 {
                return match faults {
                    0 => Ok(Poll::Running),
                    _ => Err(Fault::Violation(faults)),
                };
            }
        }
        if faults != 0 {
            self.charge_late();
        }
        self.bus.write(
            Core,
            regs::CTL_INT_CLR,
            unconfirmed::INT_FRDONE | unconfirmed::INT_FLDONE,
        );
        self.running = None;
        if running.binning && running.job.render.is_some() {
            self.invalidate()?;
            self.phase(Running {
                binning: false,
                ..running
            });
            return Ok(Poll::Running);
        }
        #[cfg(not(feature = "break-no-flush"))]
        self.write_back()?;
        Ok(Poll::Done)
    }

    /// Step 1. `false` while the flush count of the phase stands still; once it moved, the
    /// whole GPU has to be idle within the limit of a register wait, with one flush counted
    /// for each list the job has run.
    #[cfg(not(feature = "break-idle-by-interrupt"))]
    fn ended(&mut self, running: Running) -> Result<bool, Fault> {
        let grown = |b: &mut B| {
            let now = [b.read(Core, regs::CLE_BFC), b.read(Core, regs::CLE_RFC)];
            [0, 1].map(|i| now[i].wrapping_sub(running.counts[i]) & unconfirmed::FLUSH_COUNT_MASK)
        };
        let want = [
            u32::from(running.job.bin.is_some()),
            u32::from(!running.binning),
        ];
        let phase = usize::from(!running.binning);
        if grown(&mut self.bus)[phase] == 0 {
            return Ok(false);
        }
        let (tfu, tfu_busy) = (self.config.tfu_status, self.config.tfu_busy);
        let idle = self.wait(Wait::Bus, |b| {
            b.read(Core, regs::CLE_CT0CA) == running.ends[0]
                && b.read(Core, unconfirmed::CLE_CT1CA) == running.ends[1]
                && b.read(Core, regs::CSD_STATUS) & regs::CSD_STATUS_BUSY == 0
                && b.read(Hub, tfu) & tfu_busy == 0
        });
        if idle.is_err() || grown(&mut self.bus) != want {
            return Err(Fault::NotIdle);
        }
        Ok(true)
    }

    /// Forgets the job that a reset ended.
    pub(crate) fn forget(&mut self) {
        self.running = None;
        self.standing = Standing::Empty;
        self.stale = false;
    }

    /// The reset dropped everything inside the GPU.
    pub(crate) fn forget_dirt(&mut self) {
        self.dirty = None;
    }
}
