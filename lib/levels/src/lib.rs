// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The levels of the threads of the services, workers and drivers: one table of what the code
//! writes today (docs/levels.md is the same table in words). A level here is a fixed priority
//! of the kernel's scheduler (1 to 63, higher runs first). A budget is C nanoseconds of the
//! thread's CPU time in each period of T nanoseconds at the thread's own level, and after that
//! the thread works at the level `low` until the next period begins. The table records the
//! levels as they are: `services/init` (the records of its tables), the service loops, the
//! workers and the helpers take the numbers from here, and `cargo xtask`'s host test holds the
//! page `docs/levels.md` to the same rows.
//!
//! A row is a thread, or a thread's role where one program makes several (the loop of a
//! service and its worker). `level` is the level the thread is created at (or stands at when
//! it has no work), `ceiling` the highest level it works at, `other` the second level it moves
//! to by its own rule (`how`), `budget` the thread's budget where it has one.

#![no_std]

/// A nanosecond count of a millisecond.
pub const MS: u64 = 1_000_000;

/// The level the threads of the RAM, pipe and terminal services work at while they have no
/// budget (`free` of the record): the highest level of the POSIX programs.
pub const SERVICE_FREE: u8 = 31;
/// The level a request thread works at once its budget is spent.
pub const SERVICE_LOW: u8 = 32;
/// The period of the budgets of the RAM, pipe and terminal services.
pub const SERVICE_PERIOD_NS: u64 = 5 * MS;
/// The highest level of the POSIX programs (their ceiling).
pub const POSIX_CEILING: u8 = 31;
/// The highest level of the worker thread of init: one under the switch of the network service,
/// which no job of init may hold back. A job for a record with a higher ceiling (the network
/// service's 58) is done at this level.
pub const WORKER_MAX: u8 = 57;
/// The band of the real-time programs: above every service and below init (level 62 stays free).
/// Every thread that runs in it has a budget, and calls from it go to one service at most, whose
/// thread stands in the band on the same CPU (`init::table::check_band`).
pub const BAND_LOW: u8 = 59;
pub const BAND_TOP: u8 = 61;
/// The most the `low` of a budget in the band may be: a program's is among the programs, a
/// service's at `SERVICE_LOW`, where commands of the other CPUs still have a bound.
pub const BAND_PROGRAM_LOW: u8 = POSIX_CEILING;
/// The level of the worker thread of init with no job.
pub const WORKER_IDLE: u8 = 1;
/// How far below its level the process service works for the walks of the terminal.
pub const TTY_STEP_BELOW: u8 = 3;

/// A budget: `c_ns` of each `t_ns` on CPU `cpu` at the thread's level, `low` after that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub cpu: u8,
    pub c_ns: u64,
    pub t_ns: u64,
    pub low: u8,
}

/// How the level of a thread moves, as the code does it today.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// Set when the thread is created; it never moves.
    Fixed,
    /// Stands at its base `level` under its budget and works at the level of the highest request
    /// it serves (`rt::lend`), cut at its ceiling; `other` is the base of a thread whose budget
    /// is refused or has no CPU.
    Lent,
    /// Raised to the level of the client it works for, cut at its ceiling.
    ToClient,
    /// Raises itself to the level of the client it works for and has no budget: the kernel holds
    /// it at the `free` of its record.
    ToClientCut,
    /// Asks for `level` and has no budget: the kernel holds it at the `free` of its record.
    CutAtFree,
    /// Stands at `other` once its budget is bound, at `level` with none.
    WithBudget,
    /// Set by the highest of the jobs it holds or waits for.
    ByJob,
    /// Goes to `other` for the walks of the terminal and back.
    LowersForWalks,
    /// Set by the program itself, within its ceiling (`pthread_setschedparam`).
    Program,
    /// Made at the service's base level, held at `ceiling` (the record's `free`) by the kernel.
    HeldAtFree,
    /// Stands at `level`; its service lends it `other` while a task of the thread is overdue,
    /// and it goes back when the task is done.
    Overdue,
}

impl How {
    /// The words of the page for the way.
    pub const fn label(self) -> &'static str {
        match self {
            How::Fixed => "fixed",
            How::Lent => "base level, lent the level of the highest request it serves",
            How::ToClient => "raised to the client's level",
            How::ToClientCut => {
                "raised to the client's level, held at the free level of its record"
            }
            How::CutAtFree => "asks for this level, held at the free level of its record",
            How::WithBudget => "the other level once the budget is bound",
            How::ByJob => "set by the highest job",
            How::LowersForWalks => "lowered to the other level for terminal walks",
            How::Program => "set by the program within its ceiling",
            How::HeldAtFree => "held at the ceiling by the kernel",
            How::Overdue => "raised to the other level by its service while overdue",
        }
    }
}

/// A thread of the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub name: &'static str,
    pub level: u8,
    pub ceiling: u8,
    /// The second level the thread moves to by its rule, 0 for none.
    pub other: u8,
    pub budget: Option<Budget>,
    pub how: How,
    /// The file that sets the level (from the root of the tree).
    pub set_in: &'static str,
}

impl Row {
    /// The budget of a row that has one (a compile-time error for a row that has none).
    pub const fn budget(&self) -> Budget {
        match self.budget {
            Some(b) => b,
            None => panic!("the row has no budget"),
        }
    }
}

const fn row(
    name: &'static str,
    level: u8,
    ceiling: u8,
    other: u8,
    budget: Option<Budget>,
    how: How,
    set_in: &'static str,
) -> Row {
    Row {
        name,
        level,
        ceiling,
        other,
        budget,
        how,
        set_in,
    }
}

const fn budget(cpu: u8, c_us: u64, t_us: u64, low: u8) -> Option<Budget> {
    Some(Budget {
        cpu,
        c_ns: c_us * 1_000,
        t_ns: t_us * 1_000,
        low,
    })
}

/// The level of an ordinary program (SCHED_OTHER), below every priority of SCHED_FIFO and
/// SCHED_RR (`posix_thread::levels`). Every thread of a service that shares the CPU with the
/// programs on equal terms stands here by this name.
pub const ORDINARY: u8 = 2;
/// The level a worker of the layer service falls to once its budget is spent.
pub const WORKER_LOW: u8 = ORDINARY;

const T5: u64 = 5_000;
const T10: u64 = 10_000;
const T1: u64 = 1_000;
const T25: u64 = 25_000;
const T50: u64 = 50_000;

const RAMFS_T: &str = "services/init/src/table/ramfs.rs";
const PKG_T: &str = "services/init/src/table/pkg.rs";
const NET_T: &str = "services/init/src/table/net.rs";

/// The idle thread of the kernel.
pub const IDLE: Row = row("idle", 0, 0, 0, None, How::Fixed, "kernel/src/idle.rs");
/// The loop of init.
pub const INIT: Row = row(
    "init",
    63,
    63,
    0,
    None,
    How::Fixed,
    "services/init/src/serve.rs",
);
/// The worker thread of init: one above the highest ceiling among its jobs.
pub const INIT_WORKER: Row = row(
    "init-worker",
    WORKER_IDLE,
    WORKER_MAX,
    0,
    None,
    How::ByJob,
    "services/init/src/work.rs",
);
/// The console driver (the PL011, or the 16550 of EC2).
pub const UART: Row = row(
    "uart",
    56,
    56,
    0,
    budget(0, 150, T10, SERVICE_LOW),
    How::Fixed,
    RAMFS_T,
);
/// The loop of the process service.
pub const POSIX: Row = row(
    "posix",
    52,
    52,
    52 - TTY_STEP_BELOW,
    budget(0, 200, T10, SERVICE_LOW),
    How::LowersForWalks,
    RAMFS_T,
);
/// The thread of the process service that closes the objects of images.
pub const POSIX_REAPER: Row = row(
    "posix-reaper",
    32,
    52,
    0,
    None,
    How::CutAtFree,
    "services/process/src/reaper.rs",
);
/// The copy of a program's image for a record of init's table, made on the adopter's thread at
/// the client's level.
pub const POSIX_COPY: Row = row(
    "posix-copy",
    52,
    52,
    0,
    None,
    How::ToClientCut,
    "services/process/src/make.rs",
);
/// The thread of the process service that takes a restarted service's POSIX processes back.
pub const POSIX_REJOINER: Row = row(
    "posix-rejoiner",
    ENTROPY.level,
    ENTROPY.level,
    0,
    None,
    How::CutAtFree,
    "services/process/src/rejoiner.rs",
);
/// The terminal service.
pub const TTY: Row = row(
    "tty",
    50,
    50,
    0,
    budget(0, 75, T5, SERVICE_LOW),
    How::Fixed,
    RAMFS_T,
);
/// The RAM file service.
pub const RAMFS: Row = row(
    "ramfs",
    48,
    48,
    0,
    budget(0, 250, T5, SERVICE_LOW),
    How::Fixed,
    RAMFS_T,
);
/// The thread that maps layers (`rt::mapper`) in the RAM file service.
pub const RAMFS_MAPPER: Row = row(
    "ramfs-mapper",
    1,
    SERVICE_FREE,
    0,
    None,
    How::ToClient,
    "lib/rt/src/mapper.rs",
);
/// The pipe service.
pub const PIPE: Row = row(
    "pipe",
    48,
    48,
    0,
    budget(0, 75, T5, SERVICE_LOW),
    How::Fixed,
    RAMFS_T,
);
/// The thread of the pipe service that registers its root.
pub const PIPE_REGISTRAR: Row = row(
    "pipe-registrar",
    SERVICE_FREE,
    SERVICE_FREE,
    0,
    None,
    How::HeldAtFree,
    "services/pipe/src/main.rs",
);
/// The clock service.
pub const CLOCK: Row = row(
    "clock",
    48,
    48,
    0,
    budget(0, 50, T10, SERVICE_LOW),
    How::Fixed,
    RAMFS_T,
);
/// The power service (EC2 and the Raspberry Pi 5, `services/init/src/table/pi5.rs`). Level 45 is
/// above every program (1 to 31) and above the level a service falls to when its budget is spent
/// (32), so a long computation of a program never stops the feed of the watchdog, and below the
/// core services (48 and up), so a service with no budget that keeps its CPU for good stops it.
/// A service with a budget (posix, clock and entropy among them) that hangs works at 32 once the
/// budget is spent and the feed goes on: init's heartbeat finds it silent. Real-time threads above
/// 45 stand on CPUs 2 and 3, apart from the CPUs of the services.
pub const POWER: Row = row(
    "power",
    45,
    45,
    0,
    None,
    How::Fixed,
    "services/init/src/table/aws.rs",
);
/// The thread of the power service that looks for the reset request once a second
/// (`services/wdog`). It stands below the ordinary programs; the service's step moves it to
/// the level of the service when its last finished look is older than 5 s, so that the request is
/// answered in bounded time even under a busy program.
pub const POWER_POLL: Row = row(
    "power-poll",
    1,
    45,
    45,
    None,
    How::Overdue,
    "services/wdog/src/main.rs",
);
/// The disk service over virtio-blk, and over the second NVMe controller of QEMU's machine.
pub const BLK: Row = row("blk", 39, 39, 0, None, How::Fixed, PKG_T);
/// The disk service over the NVMe controller of EC2.
pub const NVME: Row = row(
    "nvme",
    39,
    39,
    0,
    budget(0, 100, T10, SERVICE_LOW),
    How::Fixed,
    PKG_T,
);
/// The random-number driver (QEMU): one above the entropy service, its client.
pub const RNG: Row = row(
    "rng",
    ENTROPY.level + 1,
    ENTROPY.level + 1,
    0,
    None,
    How::Fixed,
    "services/init/src/table/entropy.rs",
);
/// The switch thread of the network service (with the virtio-net and ENA drivers): above every
/// service without a deadline of its own, below `init` and the console driver. Its period is 1 ms.
pub const NETD_SWITCH: Row = row(
    "netd-switch",
    58,
    58,
    0,
    budget(0, 400, T1, 1),
    How::Fixed,
    NET_T,
);
/// What the wire keeps of each period of the switch thread's kernel budget: its frames, the
/// calls and the return of buffers, 150 us of each millisecond (the measurement of the overload,
/// `docs/levels.md`).
pub const SWITCH_WIRE_RESERVE_NS: u64 = 150_000;
/// The time of each millisecond the switch thread gives to the entries of the consumers' rings,
/// for a thread whose kernel budget is `budget_c_ns` (none: a service of two devices, which keeps
/// the old 800 us): the budget less the reserve of the wire, and at least a quarter of the budget,
/// so that the consumers go at all when the budget is small. The service counts it by the wall
/// time around each entry. Since the change of levels only `init`, the console driver and the
/// interrupts stand above the switch, so the wall time is never less than the thread's own time:
/// the share ends no later than the budget allows.
pub const fn consumer_share_ns(budget_c_ns: Option<u64>) -> u64 {
    match budget_c_ns {
        None => 800_000,
        Some(c) => {
            let by_reserve = c.saturating_sub(SWITCH_WIRE_RESERVE_NS);
            let floor = c / 4;
            if by_reserve > floor {
                by_reserve
            } else {
                floor
            }
        }
    }
}
/// The stack thread of the network service on CPU 0, and the first thread of the service: at the
/// level of the services it calls (the RAM file service at its start-up and for its address
/// settings, the entropy service at its start-up).
pub const NETD_STACK0: Row = row(
    "netd-stack0",
    48,
    NETD_SWITCH.level,
    0,
    budget(0, 200, T1, 1),
    How::Fixed,
    NET_T,
);
/// The thread of the network service that registers its root and then asks the process service
/// whom a CLONE is for (#1837): above the programs, below the loops of the instances.
pub const NETD_ROOTS: Row = row(
    "netd-roots",
    SERVICE_LOW,
    SERVICE_LOW,
    0,
    None,
    How::Fixed,
    "services/netd/src/roots.rs",
);
/// The stack thread of the network service on CPU 1.
pub const NETD_STACK1: Row = row(
    "netd-stack1",
    NETD_STACK0.level,
    NETD_SWITCH.level,
    0,
    budget(1, 200, T1, 1),
    How::Fixed,
    NET_T,
);
/// The switch thread in the image of the frame probe (smaller budgets).
pub const NETD_SWITCH_FRAME: Row = row(
    "netd-switch-frame",
    NETD_SWITCH.level,
    NETD_SWITCH.level,
    0,
    budget(0, 150, T1, 1),
    How::Fixed,
    "services/init/src/table/frame.rs",
);
/// The stack thread on CPU 0 in the image of the frame probe.
pub const NETD_STACK0_FRAME: Row = row(
    "netd-stack0-frame",
    NETD_STACK0.level,
    NETD_SWITCH.level,
    0,
    budget(0, 75, T1, 1),
    How::Fixed,
    "services/init/src/table/frame.rs",
);
/// The stack thread on CPU 1 in the image of the frame probe.
pub const NETD_STACK1_FRAME: Row = row(
    "netd-stack1-frame",
    NETD_STACK0.level,
    NETD_SWITCH.level,
    0,
    budget(1, 75, T1, 1),
    How::Fixed,
    "services/init/src/table/frame.rs",
);
/// The switch thread in the VPN image, which runs on one CPU beside the tunnel service. The
/// split between it and `wgd-data` follows the instructions each takes for a packet in an emulator
/// and is provisional until the data path is measured on the target; the two together take at
/// most 52 % of the CPU, inside 53.5 % with the stack thread.
pub const NETD_SWITCH_VPN: Row = row(
    "netd-switch-vpn",
    NETD_SWITCH.level,
    NETD_SWITCH.level,
    0,
    budget(0, 220, T1, 1),
    How::Fixed,
    NET_T,
);
/// The stack thread in the VPN image: addresses and ARP alone, so its period is long.
pub const NETD_STACK0_VPN: Row = row(
    "netd-stack0-vpn",
    NETD_STACK0.level,
    NETD_SWITCH.level,
    0,
    budget(0, 200, T10, 1),
    How::Fixed,
    NET_T,
);
/// The entropy service: at the level of the network service's first thread, which calls it when
/// the service starts (and starts again when it fails).
pub const ENTROPY: Row = row(
    "entropy",
    48,
    48,
    0,
    budget(0, 50, T10, SERVICE_LOW),
    How::Fixed,
    "services/init/src/table/entropy.rs",
);
/// The loop of the data file service.
pub const DATAFS: Row = row(
    "datafs",
    36,
    36,
    0,
    budget(0, 100, T10, SERVICE_LOW),
    How::Fixed,
    PKG_T,
);
/// The worker thread of the data file service: 33 under its budget. With no budget it stands at
/// the level of the ordinary programs and is lent the level of the highest request it serves
/// (`rt::lend`), up to 33.
pub const DATAFS_WORKER: Row = row(
    "datafs-worker",
    ORDINARY,
    33,
    33,
    budget(1, 3_000, T10, 1),
    How::WithBudget,
    "services/datafs/src/worker.rs",
);
/// The key service of the data volume. It beats for init once a second, and a silence of a minute
/// resets the machine, so it stands above the programs under a budget of 100 us of each 10 ms: a
/// program that never waits cannot silence it. Once the budget is spent it shares the CPU with the
/// ordinary programs. The RP1 service of the Raspberry Pi 5, which beats for init as well, has
/// the same level and budget.
pub const DATAKEY: Row = row(
    "datakey",
    32,
    32,
    0,
    budget(0, 100, T10, ORDINARY),
    How::Fixed,
    PKG_T,
);
/// The loop of the layer service.
pub const LAYERD: Row = row(
    "layerd",
    33,
    34,
    0,
    budget(0, 50, T10, SERVICE_LOW),
    How::Fixed,
    PKG_T,
);
/// The thread of the layer service that copies files up and writes COMPOSITION: at the floor of the
/// services under a budget of 0.5 ms of each 10 ms on CPU 1 (`low` `ORDINARY`: once the budget
/// is spent it shares the CPU round robin with the ordinary programs), and at the level of the
/// highest request it serves while work is queued for it (`rt::lend`). With no budget (a table
/// with no CPU 1) its base is `ORDINARY`.
pub const LAYERD_WORKER: Row = row(
    "layerd-worker",
    33,
    34,
    ORDINARY,
    budget(1, 500, T10, WORKER_LOW),
    How::Lent,
    "services/layerd/src/worker.rs",
);
/// The hasher thread of the layer service: at the floor of the services under its budget, and at
/// the level of the highest request it serves while a job is queued for it (`rt::lend`). With no
/// budget its base is 1: the long sums run when nothing else wants the CPU.
pub const LAYERD_HASHER: Row = row(
    "layerd-hasher",
    33,
    34,
    1,
    budget(1, 1_500, T10, 1),
    How::Lent,
    "services/layerd/src/hasher.rs",
);
/// The data thread of the layer service (#663): the loop posts its reads of the data file service
/// as orders and this thread sends them on its own session. At the floor of the services under a
/// budget of 25 us of each 10 ms on CPU 1 (`low` `ORDINARY`; the 50 us the hasher gave are shared with the
/// change thread), and at the level of the highest request an order is for (`rt::lend`). With no
/// budget (no CPU 1) its base is `ORDINARY`, and the build is lent the level of the highest program
/// that waits for READY.
pub const LAYERD_DATA: Row = row(
    "layerd-data",
    33,
    34,
    ORDINARY,
    budget(1, 25, T10, WORKER_LOW),
    How::Lent,
    "services/layerd/src/datathread.rs",
);
/// The change thread of the layer service (#910): the loop posts its changes of the data file
/// service (and the reads that belong to them) as orders and this thread sends them on a session of
/// its own, so that a read on the other session runs between the steps of a long change. At the floor
/// of the services under a budget of 25 us of each 10 ms on CPU 1 (`low` `ORDINARY`, the other half of the
/// 50 us of the data thread before), and at the level of the request an order is for (`rt::lend`); the
/// commit and the reaper lend 33. With no budget its base is `ORDINARY`.
pub const LAYERD_CHANGES: Row = row(
    "layerd-changes",
    33,
    34,
    ORDINARY,
    budget(1, 25, T10, WORKER_LOW),
    How::Lent,
    "services/layerd/src/changethread.rs",
);
/// The thread of the layer service that registers its root.
pub const LAYERD_REGISTRAR: Row = row(
    "layerd-registrar",
    SERVICE_FREE,
    SERVICE_FREE,
    0,
    None,
    How::HeldAtFree,
    "services/layerd/src/main.rs",
);
/// The live OpenTelemetry exporter (#952), a POSIX program that init starts when `/etc/otel.conf` is
/// to be read: it works at level 2 for 100 us of each 10 ms on CPU 0 and at level 1 for the rest of
/// the period, a share of 1% that no service above it can feel. Without a collector in the file it
/// reads nothing and sleeps. Its ceiling is one above its level: the layer's lock holders of the
/// process sit above its main thread. Each send makes the network service do the TCP work of the
/// connection at its own level (48, on its own budget): about 64 KiB for each 250 ms of calls at
/// the most, and again for each retry (docs/debugging.md, "Live export of spans").
pub const TRACED: Row = row(
    "traced",
    2,
    3,
    0,
    budget(0, 100, T10, 1),
    How::Fixed,
    "services/init/src/table/net.rs",
);
/// The CloudWatch reporter (#1012, services/cwrelay), a POSIX program that init starts at each boot
/// and that ends at once unless the user data opts in. Level 32 stands just above every program
/// (1 to 31), so that its report goes up while programs keep every CPU busy (#1301), under a budget
/// of 500 us of each 25 ms on CPU 0 (2 %) whose `low` is 1: once spent, the program runs only when
/// nothing else does. It delays nothing above level 33, and at 33 (the loop of `layerd`) only while it
/// holds a lock of the layer, within its portion. A program's thread on CPU 0, a
/// SCHED_FIFO one as well, waits for it for 1 ms at most (two portions in a row). The ceiling is one
/// above the level: the layer's lock holders of the process sit above its main thread, and a batch
/// of spans lent by `traced` is served under the same budget.
pub const CWRELAY: Row = row(
    "cwrelay",
    32,
    33,
    0,
    budget(0, 500, T25, 1),
    How::Fixed,
    "services/init/src/table/aws.rs",
);
pub const WGD_MAIN: Row = row("wgd-main", 33, 44, 0, None, How::Fixed, NET_T);
pub const WGD_DATA: Row = row(
    "wgd-data",
    44,
    44,
    0,
    budget(0, 300, T1, 1),
    How::Fixed,
    NET_T,
);
/// The handshake work of the tunnel service. The budget holds what the admission pools hold at
/// the start of a period and what they refill during it (`services/wgd/src/admit.rs`); the
/// period is long so that the held part costs a small share. The size assumes a core that runs
/// at least three instructions in a nanosecond (`SPEEDUP`; Neoverse N1 is estimated at 2.5 to
/// 3.5 and has not been measured). On a slower core the work that the admission lets in needs
/// more than the budget: the thread runs at level 1 until the budget is replenished and the work
/// waits for it.
pub const WGD_SHAKE: Row = row(
    "wgd-shake",
    36,
    44,
    0,
    budget(0, 5500, T50, 1),
    How::Fixed,
    NET_T,
);
/// The package service.
pub const PKGD: Row = row("pkgd", 32, 32, 0, None, How::Fixed, PKG_T);
/// The worker thread of the package service: at the level of the ordinary programs, and lent the
/// level of the request whose job it does (`rt::lend`), up to 30.
pub const PKGD_WORKER: Row = row(
    "pkgd-worker",
    ORDINARY,
    30,
    0,
    None,
    How::Lent,
    "services/pkgd/src/worker.rs",
);
/// The driver of the input device.
pub const INPUT: Row = row(
    "input",
    34,
    34,
    0,
    None,
    How::Fixed,
    "services/init/src/table/input.rs",
);
/// The input service over USB (`services/usb-input`), with a budget: a
/// controller and its devices decide how often it works.
pub const USB_INPUT: Row = row(
    "usb-input",
    34,
    34,
    0,
    budget(0, 100, T10, SERVICE_LOW),
    How::Fixed,
    "services/init/src/table/usb.rs",
);
/// The console on the screen.
pub const SCREEN: Row = row(
    "screen",
    33,
    33,
    0,
    budget(1, 1_000, T10, 1),
    How::Fixed,
    "services/init/src/table/screen.rs",
);
/// The driver of the display.
pub const DISPLAY: Row = row(
    "display",
    33,
    33,
    0,
    None,
    How::Fixed,
    "services/init/src/table/gpu.rs",
);
/// The main thread of the compositor.
pub const COMPOSITOR: Row = row(
    "compositor",
    32,
    32,
    0,
    None,
    How::Fixed,
    "services/init/src/table/comp.rs",
);
/// The thread of the compositor that prepares images, at the level of the top window.
pub const COMPOSITOR_PREP: Row = row(
    "compositor-prep",
    1,
    POSIX_CEILING,
    0,
    None,
    How::ToClient,
    "services/compositor/src/prep.rs",
);
/// The window manager of the desk image, a POSIX process.
pub const DESK: Row = row(
    "desk",
    30,
    31,
    0,
    None,
    How::Fixed,
    "services/init/src/table/desk.rs",
);
/// The main thread of the pin service of the Raspberry Pi 5: at the top of the programs, whose requests
/// it serves. It has no budget: the record's `free` holds it here, under its base in the band.
pub const GPIO: Row = row(
    "gpio",
    POSIX_CEILING,
    BAND_LOW + 1,
    0,
    None,
    How::Fixed,
    "services/init/src/table/pi5.rs",
);
/// Its thread in the band, which a control loop at 59 calls: a write and two reads of the pins. The budget
/// is more than twice what two calls in a row took on a board beside programs that start and end.
pub const GPIO_BAND: Row = row(
    "gpio-band",
    BAND_LOW + 1,
    BAND_LOW + 1,
    0,
    budget(3, 100, T1, SERVICE_LOW),
    How::Fixed,
    "services/init/src/table/pi5.rs",
);
/// The power service of the radio chip of the Raspberry Pi 5 (services/radio-power): a client
/// raises a line once, and the service keeps two times with its timer.
pub const RADIO_POWER: Row = row(
    "radio-power",
    31,
    31,
    0,
    None,
    How::Fixed,
    "services/init/src/table/pi5.rs",
);
/// The Bluetooth driver of the Raspberry Pi 5's radio chip: it starts the chip and ends.
pub const BTHCI: Row = row(
    "bthci",
    31,
    31,
    0,
    budget(0, 300, 10_000, 2),
    How::Fixed,
    "services/init/src/table/pi5.rs",
);
/// The Wi-Fi driver of the Raspberry Pi 5 (services/wlan): it recognises the chip and ends.
/// Level 44 with a budget comes with the data path.
pub const WLAN: Row = row(
    "wlan",
    31,
    31,
    0,
    None,
    How::Fixed,
    "services/init/src/table/pi5.rs",
);
/// The measuring thread of the wake-up latency program (`cargo xtask aws image --wake`), the
/// highest thread a table may name. Its budget is spent only by a fault; then it stands at the top
/// of the programs, above its own load.
pub const WAKE_LATENCY: Row = row(
    "wake-latency",
    BAND_TOP,
    BAND_TOP,
    0,
    budget(0, 100, T1, 30),
    How::Fixed,
    "services/init/src/table/aws.rs",
);
/// The control loop of the Raspberry Pi 5 (tests/ctl-loop): a step of 1 ms that calls `gpio-band`. Once
/// its budget is spent it stands under the pin service's main thread, so the heartbeat goes on.
pub const CTL_LOOP: Row = row(
    "ctl-loop",
    BAND_LOW,
    BAND_LOW,
    0,
    budget(3, 100, T1, 30),
    How::Fixed,
    "services/init/src/table/pi5.rs",
);
/// A POSIX program.
pub const POSIX_PROGRAM: Row = row(
    "posix-program",
    1,
    POSIX_CEILING,
    0,
    None,
    How::Program,
    "services/init/src/table.rs",
);

/// Every row, in the order of the page.
pub const TABLE: &[Row] = &[
    IDLE,
    INIT,
    INIT_WORKER,
    UART,
    POSIX,
    POSIX_REAPER,
    POSIX_COPY,
    POSIX_REJOINER,
    TTY,
    RAMFS,
    RAMFS_MAPPER,
    PIPE,
    PIPE_REGISTRAR,
    CLOCK,
    POWER,
    POWER_POLL,
    BLK,
    NVME,
    USB_INPUT,
    RNG,
    NETD_SWITCH,
    NETD_STACK0,
    NETD_ROOTS,
    NETD_STACK1,
    NETD_SWITCH_FRAME,
    NETD_STACK0_FRAME,
    NETD_STACK1_FRAME,
    NETD_SWITCH_VPN,
    NETD_STACK0_VPN,
    ENTROPY,
    DATAFS,
    DATAFS_WORKER,
    DATAKEY,
    LAYERD,
    LAYERD_WORKER,
    LAYERD_HASHER,
    LAYERD_DATA,
    LAYERD_CHANGES,
    LAYERD_REGISTRAR,
    TRACED,
    CWRELAY,
    WGD_MAIN,
    WGD_DATA,
    WGD_SHAKE,
    PKGD,
    PKGD_WORKER,
    INPUT,
    DISPLAY,
    SCREEN,
    COMPOSITOR,
    COMPOSITOR_PREP,
    DESK,
    GPIO,
    GPIO_BAND,
    CTL_LOOP,
    RADIO_POWER,
    BTHCI,
    WLAN,
    WAKE_LATENCY,
    POSIX_PROGRAM,
];

/// The row named `name`.
pub fn find(name: &str) -> Option<&'static Row> {
    TABLE.iter().find(|r| r.name == name)
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests;
