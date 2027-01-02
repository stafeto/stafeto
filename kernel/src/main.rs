// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The stafeto kernel. Boot, read the device tree and the boot image, set up
//! the kernel's memory, the interrupt controller, the timer and the
//! scheduler, report, and start init from the boot image; init's end ends
//! the run. Test builds run the kernel tests and start no init.

#![no_std]
#![no_main]
// A test image holds half of the kernel tests (ktest::run), so the test
// support the other half uses stands unused in it. The build that ships
// keeps both lints.
#![cfg_attr(feature = "ktest", allow(dead_code, unused_imports))]

#[macro_use]
mod failure;
#[macro_use]
mod console;
#[macro_use]
mod log;
mod arch;
mod boot;
mod budget;
mod channel;
mod cleanup;
mod cmd;
mod debug;
mod idle;
mod init;
mod interrupt;
mod irq;
#[cfg(feature = "ktest")]
mod ktest;
mod local;
mod memory;
mod mm;
mod msi;
mod obj;
mod object;
mod panicking;
mod process;
mod psci;
mod qsbr;
mod sched;
mod session;
mod smp;
#[cfg(feature = "smp-measure")]
mod smpm;
mod stamps;
mod syscall;
mod testpoint;
mod thread;
mod timer;
#[cfg(feature = "uc-portion-time")]
mod uc_time;
mod watchdog;
#[cfg(feature = "window-probe")]
mod window;

use boot::Boot;
use bootimg::Program;
use kboot::bootinfo::GicVersion;
use kcore::PAGE_SIZE;
use kcore::layout::KERNEL_VIRT;
use kcore::must::Must;
use kcore::time::Clock;

#[unsafe(no_mangle)]
extern "C" fn kernel_main(dtb_pa: usize, kernel_pa: usize) -> ! {
    #[cfg(feature = "early-marks")]
    arch::marks::mark(b'D');
    arch::cpu::init_boot();
    arch::exceptions::init();
    qsbr::init();
    mm::aspace::begin();
    kprintln!("stafeto {} booting", env!("CARGO_PKG_VERSION"));
    let boot = boot::collect(dtb_pa, kernel_pa);
    #[cfg(feature = "early-marks")]
    arch::marks::mark(b'E');
    psci::set_conduit(boot.info.psci);
    psci::ask_panic_reset(boot.info.panic_reset);
    watchdog::turn_off(boot.info.watchdog_off);
    #[cfg(feature = "hold-cpu-probe")]
    syscall::probe_hold_from_boot(boot.info.probe_hold);
    // Until the kernel's own tables are built, the allocator sees only the
    // RAM in the GiBs the boot page tables map; the kernel tables are built
    // from that RAM, and the rest of RAM joins the allocator once they are live.
    let rest = mm::phys::init(boot);
    let secondaries = mm::kmap::switch_to_kernel_tables(boot);
    #[cfg(feature = "early-marks")]
    arch::marks::mark(b'F');
    console::set_port(&boot.info);
    #[cfg(feature = "early-marks")]
    arch::marks::mark(b'G');
    let init = boot::init_program(boot);
    arch::user::init();
    mm::phys::add(rest.as_slice());
    mm::aspace::init(boot);
    #[cfg(feature = "early-marks")]
    arch::marks::mark(b'H');
    arch::gic::init(&boot.info);
    #[cfg(feature = "early-marks")]
    arch::marks::mark(b'I');
    memory::forbid(&boot.info);
    let clock = arch::timer::init();
    #[cfg(feature = "early-marks")]
    arch::marks::mark(b'J');
    sched::init(clock);
    idle::init();
    smp::start(boot, &secondaries);
    #[cfg(feature = "early-marks")]
    arch::marks::mark(b'K');
    #[cfg(feature = "stamps")]
    stamps::init(0);
    report(boot, clock, &init);
    smp::sgi_probe();
    smp::lock_probe();
    #[cfg(feature = "console-probe")]
    smp::console_probe();
    smp::qsbr_probe();
    arch::its::selftest();
    #[cfg(feature = "lpi-batch-one")]
    sched::lpi_batch_one();
    #[cfg(feature = "fault-probe")]
    {
        // A window over the console's page leaves a record nobody showed:
        // the report of the fault shows it first, and once (spec 16.1).
        console::window_made(0x0900_0000, 1);
        log_line!("probe-log");
        arch::probe::undefined_instruction();
    }
    #[cfg(feature = "overflow-probe")]
    arch::probe::recurse(0);
    finish(boot, &init)
}

/// The kernel leaves for init (spec 13.3); any end of init, an exit
/// among them, is a panic (process::init_ended).
#[cfg(not(feature = "ktest"))]
fn finish(boot: &Boot, program: &Program) -> ! {
    kprintln!("boot complete");
    let image = boot.info.initrd.must("init came from the boot image");
    init::start(program, image, boot)
}

#[cfg(feature = "ktest")]
fn finish(boot: &Boot, _program: &Program) -> ! {
    ktest::run(boot)
}

fn report(boot: &Boot, clock: Clock, init: &Program) {
    let info = &boot.info;
    for r in info.memory.as_slice() {
        kprintln!("memory     {:#x}..{:#x}", r.base, r.end());
    }
    for r in info.reserved.as_slice() {
        kprintln!("reserved   {:#x}..{:#x}", r.base, r.end());
    }
    if let Some(r) = info.initrd {
        kprintln!("boot image {:#x}..{:#x}", r.base, r.end());
    }
    kprintln!("cpu        MIDR_EL1 {:#x}", arch::registers::midr_el1());
    let ctr = arch::registers::ctr_el0();
    kprintln!(
        "cpu        CTR_EL0 {ctr:#x} IDC {} DIC {}",
        (ctr >> 28) & 1,
        (ctr >> 29) & 1
    );
    let [code, rodata, data] = &init.segments;
    kprintln!(
        "init       entry {:#x}, stack {:#x}, code {:#x?}, rodata {:#x?}, data {:#x?}",
        init.entry,
        init.stack_size,
        code.pages(),
        rodata.pages(),
        data.pages()
    );
    kprintln!("kernel     PA {:#x} at VA {KERNEL_VIRT:#x}", boot.kernel_pa);
    kprintln!(
        "image      {:#x}..{:#x}",
        boot.kernel_image.base,
        boot.kernel_image.end()
    );
    kprintln!("dtb        PA {:#x}", boot.dtb.base);
    // The length of the boot seed the tree holds (spec 13.3); init gets it.
    kprintln!("seed       {} bytes", info.seed.map_or(0, |r| r.size));
    // Whether the tree holds an identity seed or the loader's failure code; no byte of it.
    match (
        info.identity_bad,
        info.identity_failed,
        info.identity_copies.as_slice().len(),
    ) {
        (true, _, _) => kprintln!("identity   malformed in the tree"),
        (_, Some(code), _) => kprintln!("identity   failed, code {code}"),
        (_, None, 0) => kprintln!("identity   none"),
        (_, None, _) => kprintln!("identity   seed present"),
    }
    if let Some(r) = info.uart_pl011 {
        kprintln!("pl011      {:#x}", r.base);
    }
    if let Some(gic) = &info.gic {
        let [d, c] = gic.mapped();
        match gic.version {
            GicVersion::V2 => kprintln!(
                "gic        v2 distributor {:#x}, cpu interface {:#x}",
                d.base,
                c.base
            ),
            GicVersion::V3 => kprintln!(
                "gic        v3 distributor {:#x}, redistributor {:#x}",
                d.base,
                c.base
            ),
        }
        for r in gic.redistributor_windows().skip(1) {
            kprintln!("gic        v3 further redistributor {:#x}", r.base);
        }
    }
    if arch::its::present() {
        kprintln!(
            "its        {:#x}, ITT entry {} bytes, DeviceIDs up to {:#x}",
            info.its.map_or(0, |its| its.regs.base),
            arch::its::itt_entry(),
            arch::its::max_device_id()
        );
    }
    kprintln!("psci       {:?}", info.psci);
    smp::report();
    kprintln!("timer      {} Hz", clock.hz());
    for r in boot.usable.as_slice() {
        kprintln!("usable     {:#x}..{:#x}", r.base, r.end());
    }
    let total: u64 = boot.usable.as_slice().iter().map(|r| r.size).sum();
    report_usable(total, boot.info.memory.as_slice());
    // The other CPUs are up and may use the frames: the count is read in a
    // section.
    let free = {
        let _section = obj::lock();
        mm::phys::free_frames()
    };
    kprintln!("frames     {} MiB free", (free * PAGE_SIZE) >> 20);
    #[cfg(any(
        feature = "cpu1-check-probe",
        feature = "cpu1-overflow-probe",
        feature = "cpu1-guard-probe"
    ))]
    smp::boot_report_done();
}

/// The boot's line of the usable RAM, and one for each range the board keeps back out of its
/// `memory`. At the end of the file for the reason `boot::reserved_and_board` is.
#[inline(always)]
#[cfg_attr(not(feature = "rp1-usb-window"), allow(unused_variables))]
fn report_usable(total: u64, memory: &[kboot::bootinfo::Region]) {
    kprintln!("usable     {} MiB in total", total >> 20);
    #[cfg(feature = "rp1-usb-window")]
    for kept in boot::BOARD_RANGES {
        for r in memory.iter().filter_map(|m| kboot::memmap::clip(*kept, *m)) {
            kprintln!(
                "withheld   {:#x}..{:#x} (RP1 USB, firmware)",
                r.base,
                r.end()
            );
        }
    }
}
