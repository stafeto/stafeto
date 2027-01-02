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
//! 3. the counts of the bus requests are zero and the texture formatting unit is idle (both
//!    before every change of table);
//! 4. the empty table, its cache flushed and the TLB cleared;
//! 5. the L2T written back and dropped, then the caches of the slices;
//! 6. the cleaning job of the service in its own table (colour, depth, stencil), then 1 to 5
//!    again; then the counts of the bus requests are zero once more, and the sticky fault
//!    bits of the MMU are read, counted for A and cleared;
//! 7. the table of B, its cache flushed and the TLB cleared.
//!
//! The cleaning job and the hold of the empty table are waited for by the caller from its
//! timer: [`Engine::begin_clean`], [`Engine::poll_clean`], [`Engine::end_clean`] and then
//! [`Engine::start`]. Every other wait is a poll of a register with a short limit.
//!
//! Between two jobs of one program only 1, 2 and 5 run. The L2T is written back and dropped
//! before the binning list and again before the rendering list of a job. Every wait has a
//! time limit; a wait that runs out is a [`Fault`], and the caller resets the GPU.

use crate::Bus;
use crate::regs::Block::{Core, Hub, Sms};
use crate::regs::{self, linux_only};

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

/// A program: a number that no other program of this service ever had, the user it counts
/// for, and its table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Program {
    pub id: u64,
    pub user: u32,
    pub table_pfn: u32,
}

/// What the service gives the engine once.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The table with no valid entry.
    pub empty_pfn: u32,
    /// The table of the service's own jobs. Every entry of it is read only: the cleaning job
    /// is one render list that writes nothing to memory.
    pub own_pfn: u32,
    /// The page that takes the refused accesses.
    pub illegal_pfn: u32,
    /// The value of the field of `ADDR_CAP`, 1 to 0xfff; the enable bit is set by the engine.
    /// The unit is a question of step 3.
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
    /// Whether zero is written to `CT1CS` before each render list (a question of step 3).
    pub ct1cs_clear: bool,
    /// The bits of the flush counts that are compared, see
    /// [`crate::regs::unconfirmed::FLUSH_COUNT_MASK`].
    pub flush_mask: u32,
}

/// Refused trailing requests of the L2T ([`Refused::is_stray`]) that one job is allowed. More
/// of them is a violation.
pub const STRAYS_PER_JOB: u32 = 4;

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
    Tfu,
    Cleaning,
}

/// An access that the MMU refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    /// The fault bits of `MMU_CTL`, or the bits of the hub status when those are clear.
    pub faults: u32,
    /// The client that made the access.
    pub client: u32,
    /// The address of the GPU.
    pub address: u64,
}

impl Refused {
    /// The trailing request of the L2T that revision 10 sends: counted, and no job is ended
    /// for it. The MMU refused it, so it reached no memory.
    pub fn is_stray(&self, revision: u32) -> bool {
        revision == regs::REVISION_STRAY_L2T && self.client < regs::VIO_ID_L2T_END
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Timeout(Wait),
    /// A list ended and the GPU is not idle: a thread away from its end, a count of flushes
    /// other than the job announced, or a busy dispatcher.
    NotIdle,
    /// The MMU refused an access of the running job.
    Violation(Refused),
    /// A limit of the running job ran out.
    Hung,
    /// The binner used up its overflow memory and the service had no further chunk. The job
    /// is lost and the reset is charged like any other.
    OutOfMemory,
    /// A counter of the bus requests overflowed: its zero proves nothing.
    BusOverflow,
}

/// Why [`Engine::setup`] refuses the GPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupError {
    Identity,
    /// A range of addresses goes past the page table.
    Bypass,
    /// `addr_cap` does not fit its field.
    Cap,
    Fault(Fault),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Poll {
    Running,
    /// The job is over and its writes are in memory.
    Done,
    /// The binner stands for want of overflow memory: [`Engine::supply`] gives it more.
    NeedsMemory,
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
    /// Refused trailing requests seen during this job.
    strays: u32,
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
    /// The program that ran last.
    dirty: Option<Program>,
    /// The cleaning job ran after the last job of `dirty`.
    cleaned: bool,
    /// The revision of the GPU and the width of its addresses, read by the setup.
    revision: u32,
    va_width: u32,
    /// Refused trailing requests of the L2T seen while a job ran, and the last of them.
    strays: u32,
    last_stray: Option<Refused>,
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
            cleaned: false,
            revision: 0,
            va_width: 32,
            strays: 0,
            last_stray: None,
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
        self.revision = (self.bus.read(Hub, regs::HUB_IDENT3) >> 8) & 0xff;
        self.va_width = 30 + ((self.bus.read(Hub, regs::MMU_DEBUG_INFO) >> 4) & 0xf);
        if self.config.addr_cap == 0 || self.config.addr_cap > linux_only::MMU_ADDR_CAP_FIELD {
            return Err(SetupError::Cap);
        }
        if self.bus.read(Hub, linux_only::MMU_BYPASS_FIRST) != 0
            || self.bus.read(Hub, linux_only::MMU_BYPASS_LAST) != 0
        {
            return Err(SetupError::Bypass);
        }
        self.bus.write(Core, regs::CTL_INT_MSK_SET, !0);
        self.bus.write(Core, regs::CTL_INT_CLR, !0);
        self.bus.write(Hub, linux_only::HUB_INT_MSK_SET, !0);
        self.bus.write(Hub, regs::HUB_INT_CLR, !0);
        self.bus
            .write(Hub, regs::HUB_AXICFG, regs::HUB_AXICFG_MAX_BURST);
        self.bus.write(
            Hub,
            regs::MMU_ILLEGAL_ADDR,
            self.config.illegal_pfn | regs::MMU_ILLEGAL_ENABLE,
        );
        self.bus.write(
            Hub,
            linux_only::MMU_ADDR_CAP,
            linux_only::MMU_ADDR_CAP_ENABLE | self.config.addr_cap,
        );
        self.bus
            .write(Hub, regs::MMU_PT_PA_BASE, self.config.empty_pfn);
        self.bus
            .write(Hub, regs::MMU_CTL, regs::MMU_CTL_RUN | regs::MMU_FAULTS);
        // A reset leaves the stop of the bus requested; it ends once the MMU stands.
        self.bus.write(Hub, linux_only::GMP_CFG, 0);
        self.bus.write(Hub, regs::MMUC_CONTROL, regs::MMUC_ENABLE);
        self.flush_translations().map_err(SetupError::Fault)?;
        // Only the ends of the lists and the MMU raise the lines; the bits of the shader
        // processors stay masked.
        self.bus.write(
            Core,
            regs::CTL_INT_MSK_CLR,
            linux_only::INT_FRDONE | linux_only::INT_FLDONE | linux_only::INT_OUTOMEM,
        );
        self.bus
            .write(Hub, linux_only::HUB_INT_MSK_CLR, regs::HUB_INT_MMU);
        Ok(())
    }

    /// The writes of the tables to memory are seen by the GPU after this.
    fn barrier(&mut self) {
        #[cfg(not(feature = "break-no-barrier"))]
        self.bus.barrier();
    }

    /// The cache of the table and the TLB hold nothing of an earlier table after this.
    fn flush_translations(&mut self) -> Result<(), Fault> {
        self.barrier();
        #[cfg(not(feature = "break-no-table-cache-flush"))]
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

    /// Step 3: no request of the GPU is on the bus. The texture formatting unit goes past the
    /// counts of the GMP and is asked for itself.
    fn idle_bus(&mut self) -> Result<(), Fault> {
        let mut word = 0;
        self.wait(Wait::Bus, |b| {
            word = b.read(Hub, linux_only::GMP_STATUS);
            word & linux_only::GMP_IDLE_MASK == 0
        })?;
        if word & linux_only::GMP_OVERFLOW != 0 {
            return Err(Fault::BusOverflow);
        }
        self.wait(Wait::Tfu, |b| {
            b.read(Hub, linux_only::TFU_STATUS) & linux_only::TFU_BUSY == 0
        })
    }

    fn set_table(&mut self, pfn: u32) -> Result<(), Fault> {
        self.idle_bus()?;
        self.barrier();
        self.bus.write(Hub, regs::MMU_PT_PA_BASE, pfn);
        self.flush_translations()
    }

    /// The sticky fault bits of the MMU and of the hub status with the client and the address
    /// of the last refused access, cleared after the read. The hub status is read first: an
    /// access refused between the two reads shows in `MMU_CTL`, which is read second and
    /// decides what is cleared there.
    fn take_faults(&mut self) -> Option<Refused> {
        let status = self.bus.read(Hub, regs::HUB_INT_STS) & regs::HUB_INT_MMU;
        let ctl = self.bus.read(Hub, regs::MMU_CTL) & regs::MMU_FAULTS;
        if ctl == 0 && status == 0 {
            return None;
        }
        let client = self.bus.read(Hub, regs::MMU_VIO_ID) & regs::VIO_ID_MASK;
        let low = u64::from(self.bus.read(Hub, regs::MMU_VIO_ADDR));
        let address = if self.va_width >= 32 {
            low << (self.va_width - 32)
        } else {
            low >> (32 - self.va_width)
        };
        #[cfg(not(feature = "break-faults-kept"))]
        {
            self.bus.write(Hub, regs::MMU_CTL, regs::MMU_CTL_RUN | ctl);
            self.bus.write(Hub, regs::HUB_INT_CLR, regs::HUB_INT_MMU);
        }
        Some(Refused {
            faults: if ctl != 0 { ctl } else { status },
            client,
            address,
        })
    }

    /// Step 2: the write combiner is drained and the written lines of the L2T reach memory.
    #[cfg(not(feature = "break-no-flush"))]
    fn write_back(&mut self) -> Result<(), Fault> {
        self.bus
            .write(Core, regs::CTL_L2TCACTL, regs::L2TCACTL_TMUWCF);
        self.wait(Wait::TmuDrain, |b| {
            b.read(Core, regs::CTL_L2TCACTL) & regs::L2TCACTL_TMUWCF == 0
        })?;
        self.l2t_command(regs::L2T_CLEAN);
        #[cfg(not(feature = "break-no-write-back-wait"))]
        self.l2t_wait()?;
        Ok(())
    }

    /// Starts a clean or a flush of the whole L2T.
    fn l2t_command(&mut self, mode: u32) {
        self.bus.write(Core, regs::CTL_L2TFLSTA, 0);
        self.bus.write(Core, regs::CTL_L2TFLEND, !0);
        self.bus.write(
            Core,
            regs::CTL_L2TCACTL,
            regs::L2TCACTL_L2TFLS | mode << regs::L2TCACTL_MODE_SHIFT,
        );
    }

    fn l2t_wait(&mut self) -> Result<(), Fault> {
        self.wait(Wait::L2t, |b| {
            b.read(Core, regs::CTL_L2TCACTL) & regs::L2TCACTL_L2TFLS == 0
        })
    }

    /// Step 5.
    fn invalidate(&mut self) -> Result<(), Fault> {
        #[cfg(not(feature = "break-stale-lines"))]
        self.l2t_command(regs::L2T_FLUSH);
        #[cfg(feature = "break-stale-lines")]
        self.l2t_command(regs::L2T_CLEAN);
        self.l2t_wait()?;
        #[cfg(not(feature = "break-no-slice-invalidate"))]
        self.bus.write(Core, regs::CTL_SLCACTL, regs::SLCACTL_ALL);
        Ok(())
    }

    /// Steps 3 to 5: the empty table stands and nothing of the last table is cached. Called
    /// between two programs and when no job waits.
    pub fn park(&mut self) -> Result<(), Fault> {
        if self.standing == Standing::Empty {
            return Ok(());
        }
        #[cfg(not(feature = "break-no-empty-table"))]
        self.set_table(self.config.empty_pfn)?;
        #[cfg(feature = "break-no-empty-table")]
        self.flush_translations()?;
        self.invalidate()?;
        self.standing = Standing::Empty;
        Ok(())
    }

    /// `true` when a job of program `id` may only start after the cleaning job.
    pub fn needs_clean(&self, id: u64) -> bool {
        !self.cleaned && self.dirty.is_some_and(|last| last.id != id)
    }

    /// The program that ran last.
    pub fn dirty(&self) -> Option<Program> {
        self.dirty
    }

    /// Step 6, first part: the empty table, then the cleaning job in the service's own table.
    /// The fault bits stay as they are: what is set there belongs to the program that leaves.
    pub fn begin_clean(&mut self) -> Result<(), Fault> {
        debug_assert!(self.running.is_none());
        self.park()?;
        self.set_table(self.config.own_pfn)?;
        self.standing = Standing::Own;
        self.invalidate()?;
        self.launch(self.config.cleaning);
        Ok(())
    }

    /// Looks at the cleaning job; the caller holds its time limit.
    pub fn poll_clean(&mut self) -> Result<Poll, Fault> {
        self.advance(None)
    }

    /// Step 6, last part, after the cleaning job is done: the empty table again, then the
    /// fault bits (step 7). With no program leaving (after the setup and after a reset) a
    /// fault is the cleaning job's own and fails the check.
    pub fn end_clean(&mut self) -> Result<(), Fault> {
        self.park()?;
        self.idle_bus()?;
        if self.dirty.is_some() {
            self.count_late();
        } else if let Some(refused) = self.take_faults() {
            return Err(Fault::Violation(refused));
        }
        self.cleaned = true;
        Ok(())
    }

    /// The SMS reset between two programs, after [`Engine::end_clean`]: whatever is still on
    /// its way inside the GPU is gone. The empty table stands after it.
    pub(crate) fn reset_at_switch(&mut self) -> Result<(), Fault> {
        self.count_late();
        crate::reset::sms_reset(&mut self.bus, self.config.wait_us, self.config.step_us).map_err(
            |e| match e {
                crate::reset::ResetError::Stop(wait) => Fault::Timeout(wait),
                _ => Fault::Timeout(Wait::SmsReset),
            },
        )?;
        self.stale = false;
        self.setup().map_err(|e| match e {
            SetupError::Fault(fault) => fault,
            _ => Fault::Timeout(Wait::SmsReset),
        })
    }

    /// Accesses refused since the end of the last job belong to the program of that job.
    fn count_late(&mut self) {
        if self.take_faults().is_some() {
            self.charge_late();
        }
    }

    fn charge_late(&mut self) {
        if let Some(program) = self.dirty {
            let count = match self.late {
                Some((last, count)) if last == program.id => count,
                _ => 0,
            };
            self.late = Some((program.id, count.saturating_add(1)));
        }
    }

    /// The program that refused late accesses belong to, and their count.
    pub fn take_late(&mut self) -> Option<(u64, u32)> {
        self.late.take()
    }

    /// The refused trailing requests of the L2T seen while a job ran, and the last one.
    pub fn strays(&self) -> (u32, Option<Refused>) {
        (self.strays, self.last_stray)
    }

    /// The entries of the table of program `id` changed. A switch flushes the translations
    /// itself; the standing table needs it before the next job.
    pub fn table_changed(&mut self, id: u64) {
        if self.standing == Standing::Program(id) {
            self.stale = true;
        }
    }

    /// Starts a job of `program`. The caller has no job running, has run the cleaning job when
    /// [`Engine::needs_clean`] asks for it, takes [`Engine::take_late`] after the call and
    /// has checked [`Job::is_valid`]. A failure means that the job did not start.
    pub fn start(&mut self, program: Program, job: Job) -> Result<(), Fault> {
        debug_assert!(self.running.is_none());
        debug_assert!(!self.needs_clean(program.id));
        if self.standing != Standing::Program(program.id) {
            self.park()?;
            self.idle_bus()?;
            self.count_late();
            self.set_table(program.table_pfn)?;
            self.standing = Standing::Program(program.id);
        } else if self.stale {
            self.flush_translations()?;
        }
        self.stale = false;
        self.invalidate()?;
        // The last look while the fault bits still belong to the program that leaves.
        self.count_late();
        self.dirty = Some(program);
        self.cleaned = false;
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
        self.bus.write(Core, linux_only::PTB_BPOA, job.bpoa);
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
            self.bus.read(Core, linux_only::CLE_CT1CA),
        ];
        let running = Running {
            job,
            binning: job.bin.is_some(),
            strays: 0,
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
            if self.config.ct1cs_clear {
                self.bus.write(Core, regs::CLE_CT1CS, 0);
            }
            self.bus.write(Core, regs::CLE_CT1QCFG, 0);
        }
        self.running = Some(running);
        self.barrier();
        self.bus.write(Core, start, list.start);
        self.bus.write(Core, end, list.end);
    }

    /// Where the two threads stand and where they return to: a change of it is progress.
    pub fn progress(&mut self) -> [u32; 4] {
        [
            self.bus.read(Core, regs::CLE_CT0CA),
            self.bus.read(Core, linux_only::CLE_CT1CA),
            self.bus.read(Core, regs::CLE_CT0RA),
            self.bus.read(Core, linux_only::CLE_CT1RA),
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
    /// the program (the MMU refused the access); with the list running it is a violation,
    /// except for the trailing request of [`Refused::is_stray`].
    pub fn poll(&mut self) -> Result<Poll, Fault> {
        let faults = match self.running {
            Some(_) => self.take_faults(),
            None => None,
        };
        self.advance(faults)
    }

    fn advance(&mut self, faults: Option<Refused>) -> Result<Poll, Fault> {
        let Some(mut running) = self.running else {
            return Ok(Poll::Done);
        };
        // The causes are cleared before the counts are read: an end that comes after the read
        // raises the line again.
        let causes = self.bus.read(Core, regs::CTL_INT_STS)
            & (linux_only::INT_FRDONE | linux_only::INT_FLDONE | linux_only::INT_OUTOMEM);
        if causes != 0 {
            self.bus.write(Core, regs::CTL_INT_CLR, causes);
        }
        #[cfg(not(feature = "break-idle-by-interrupt"))]
        let ended = self.ended(running)?;
        #[cfg(feature = "break-idle-by-interrupt")]
        let ended = causes
            & if running.binning {
                linux_only::INT_FLDONE
            } else {
                linux_only::INT_FRDONE
            }
            != 0;
        if !ended {
            if let Some(refused) = faults {
                if !refused.is_stray(self.revision) {
                    return Err(Fault::Violation(refused));
                }
                self.strays = self.strays.saturating_add(1);
                self.last_stray = Some(refused);
                running.strays += 1;
                self.running = Some(running);
                if running.strays > STRAYS_PER_JOB {
                    return Err(Fault::Violation(refused));
                }
            }
            if running.binning && causes & linux_only::INT_OUTOMEM != 0 {
                return Ok(Poll::NeedsMemory);
            }
            return Ok(Poll::Running);
        }
        if faults.is_some() {
            self.charge_late();
        }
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

    /// The next chunk of overflow memory for the binner that stands: its address and size.
    pub fn supply(&mut self, address: u32, size: u32) {
        self.barrier();
        self.bus.write(Core, linux_only::PTB_BPOA, address);
        self.bus.write(Core, regs::PTB_BPOS, size);
    }

    /// Step 1. `false` while the flush count of the phase stands still; once it moved, the
    /// whole GPU has to be idle within the limit of a register wait, with one flush counted
    /// for each list the job has run.
    #[cfg(not(feature = "break-idle-by-interrupt"))]
    fn ended(&mut self, running: Running) -> Result<bool, Fault> {
        let mask = self.config.flush_mask;
        let grown = |b: &mut B| {
            let now = [b.read(Core, regs::CLE_BFC), b.read(Core, regs::CLE_RFC)];
            [0, 1].map(|i| now[i].wrapping_sub(running.counts[i]) & mask)
        };
        let want = [
            u32::from(running.job.bin.is_some()),
            u32::from(!running.binning),
        ];
        let phase = usize::from(!running.binning);
        if grown(&mut self.bus)[phase] == 0 {
            return Ok(false);
        }
        let idle = self.wait(Wait::Bus, |b| {
            b.read(Core, regs::CLE_CT0CA) == running.ends[0]
                && b.read(Core, linux_only::CLE_CT1CA) == running.ends[1]
                && b.read(Core, regs::CSD_STATUS) & regs::CSD_STATUS_BUSY == 0
                && b.read(Hub, linux_only::TFU_STATUS) & linux_only::TFU_BUSY == 0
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
        self.cleaned = false;
    }
}
