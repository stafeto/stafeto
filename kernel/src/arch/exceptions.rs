// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Exception entry. A system call from EL0 goes to the dispatcher, an
//! interrupt at EL0 to the way out of the kernel, which handles it, and
//! any other synchronous exception at EL0 ends the program's process;
//! every other exception is reported with
//! its registers and stops the kernel. Test builds skip one BRK marker
//! (testpoint::skip_brk) to prove the vectors and the return path work. An
//! entry from EL1 that finds no room on the kernel stack runs on the
//! emergency stack and never returns. The vector table and the trap frame
//! are karch's (karch::exceptions).

use super::registers;
use super::user::UserRegs;
use crate::process::{self, Process};
use crate::thread::{self, Thread};
use abi::{ProcessState, Rights};
use core::fmt::{self, Write};
use core::ptr::NonNull;
use core::sync::atomic::Ordering;
use karch::exceptions::{
    ON_EMERGENCY, ON_EMERGENCY_STACK, TrapFrame, VECTOR_EL0_IRQ, VECTOR_EL0_SYNC, VECTOR_EL1H_SYNC,
    VECTOR_NAMES,
};
use kcore::esr;

pub use karch::exceptions::init;

#[unsafe(no_mangle)]
extern "C" fn handle_exception(frame: &mut TrapFrame, index: u64) {
    let syndrome = registers::esr_el1();
    // Only an entry on the kernel stack may return: after a switch to the
    // emergency stack the vector has no way back to the interrupted SP.
    if index == VECTOR_EL1H_SYNC
        && let Some(imm) = esr::brk_immediate(syndrome)
        && crate::testpoint::skip_brk(imm)
    {
        // A BRK exception returns to the BRK itself; step over it.
        frame.elr += 4;
        return;
    }
    crate::panicking::begin_report();
    let far = registers::far_el1();
    let class = esr::ec(syndrome);
    // The guard page below the stack of the CPU that runs this: in the image
    // for CPU 0, in the CPU's stack slot for the others.
    let block = crate::arch::cpu::this();
    let top = if cfg!(feature = "break-guard-name") {
        // The break: every CPU is taken for the boot one.
        super::symbols::boot_stack().end
    } else {
        block.stack_top()
    };
    let guard = (top - kcore::layout::KERNEL_STACK_SIZE) as u64 - kcore::PAGE_SIZE;
    if index & ON_EMERGENCY_STACK != 0 {
        if ON_EMERGENCY.swap(true, Ordering::Relaxed) {
            crate::panicking::stop()
        }
        // The stack of the CPU that overflowed.
        let top = crate::arch::cpu::this().stack_top();
        kprintln!(
            "kernel stack overflow: no room for the trap frame at SP {:#x} (kernel stack {:#x}..{:#x}); reporting on the emergency stack",
            frame.sp,
            top - kcore::layout::KERNEL_STACK_SIZE,
            top
        );
    } else if matches!(class, esr::EC_DABT_SAME | esr::EC_IABT_SAME)
        && (guard..guard + kcore::PAGE_SIZE).contains(&far)
    {
        match block.index() {
            0 => kprintln!("kernel stack overflow: the guard page at {guard:#x} was hit"),
            n => kprintln!(
                "kernel stack overflow: the guard page of CPU {n}'s stack at {guard:#x} was hit"
            ),
        }
    }
    print_x(&frame.x, &mut crate::console::writer());
    kprintln!(
        "\nsp  {:#018x}  sp_el0 {:#018x}  elr {:#018x}  spsr {:#018x}",
        frame.sp,
        frame.sp_el0,
        frame.elr,
        frame.spsr
    );
    stop(index, syndrome, far, frame.elr)
}

/// Entry from EL0 (vectors.S): the program's registers are in the running
/// thread. Any other synchronous exception than a system call is the
/// program's fault and ends its process (spec 7.9); an interrupt stays
/// pending, and sched::resume acknowledges and handles it first thing; an
/// asynchronous exception that no handler takes is an error of the system
/// and stops the machine. Then the scheduler decides who runs
/// (sched::resume).
#[unsafe(no_mangle)]
extern "C" fn handle_user_exception(regs: *mut UserRegs, index: u64) -> ! {
    let now = crate::sched::entry_started();
    // SAFETY: vectors.S passes the register area of the running thread,
    // the first field of the thread (TPIDR_EL1's block holds it).
    let thread = unsafe { NonNull::new_unchecked(regs.cast::<Thread>()) };
    thread::user_ran(thread, now);
    let syndrome = registers::esr_el1();
    match index {
        VECTOR_EL0_SYNC => match esr::svc_immediate(syndrome) {
            Some(number) => {
                #[cfg(feature = "stamps-detail")]
                // A long call can repeat its SVC after an interrupt poll.
                // SAFETY: this CPU owns the thread from the EL0 entry.
                if unsafe { (*thread.as_ptr()).stamp_call } != u32::from(number) + 1 {
                    // SAFETY: this CPU owns the thread from the EL0 entry.
                    unsafe {
                        (*thread.as_ptr()).stamp_call = u32::from(number) + 1;
                    }
                    crate::stamps::detail(
                        now,
                        abi::STAMP_SYS_IN,
                        u32::from(thread::index(thread)) | (u32::from(number) << 16),
                    );
                }
                #[cfg(feature = "break-detail-sys-out")]
                let id = thread::index(thread);
                crate::syscall::dispatch(thread, number);
                #[cfg(feature = "break-yield-split")]
                if u64::from(number) == abi::Call::Yield as u64 {
                    thread::count_as_user(thread, crate::arch::timer::now() - now);
                }
                #[cfg(feature = "break-detail-sys-out")]
                crate::stamps::detail(
                    crate::arch::timer::now_unordered(),
                    abi::STAMP_SYS_OUT,
                    (u32::from(number) << 16) | u32::from(id),
                );
            }
            None => user_fault(thread, syndrome),
        },
        // PSTATE masks it now, and ISR_EL1 shows it to sched::resume.
        // The thread's stint ends at the entry (spec 8).
        VECTOR_EL0_IRQ => {
            crate::sched::interrupt_entered(now);
            crate::stamps::pc_entered(thread, now);
        }
        // Not the program's fault: PSTATE masks SErrors inside the kernel,
        // so one the kernel caused arrives at EL0 as well; FIQs never reach
        // EL1.
        _ => system_error(thread, index, syndrome),
    }
    crate::sched::resume_inline()
}

/// Whether the fault of `thread`, the running one, enters its entry
/// (kcore::upcall::State::fault): not during a long call, whose way back to
/// its `svc` no entry can precede.
#[inline(never)]
pub fn fault_enters(mut thread: NonNull<Thread>, syndrome: u64, far: u64) -> bool {
    let long = thread::long(thread).is_some();
    // SAFETY: the running thread is alive; only its own entry state changes,
    // under OBJ.
    let upcall = &mut unsafe { thread.as_mut() }.upcall;
    upcall.fault(syndrome, esr::fault_address(syndrome, far), long)
}

/// A touch of a page of a lazy memory object that has no frame yet (kernel
/// decision lazy, 2026-12-21): a translation fault of a data access from EL0
/// at an address the fault register holds. True when the page now has its
/// frame and its descriptor, and the instruction runs again; false for any
/// other fault, and for a touch the quota of the process cannot pay for,
/// which goes the way of a fault outside any mapping. The section is the
/// one of `process::lazy_fault`.
#[inline(never)]
fn lazy_touch(thread: NonNull<Thread>, syndrome: u64, far: u64) -> bool {
    if esr::ec(syndrome) != esr::EC_DABT_LOWER || !esr::is_translation_fault(syndrome) {
        return false;
    }
    let far = esr::fault_address(syndrome, far);
    if far == 0 {
        return false;
    }
    // SAFETY: the running thread is alive and holds its process.
    let p = unsafe { thread.as_ref() }.process();
    crate::testpoint::lazy_pause(p, far);
    crate::obj::serving(crate::obj::ENTRY_LAZY_FAULT);
    // A process that ended meanwhile refuses every touch, and that is no fault
    // of the program. The section that refuses also says so: the end writes
    // the reason and closes the gate in one section, and the gate stays.
    let (resolved, ended) = {
        let _section = crate::obj::lock();
        let resolved = process::lazy_fault(p, far);
        (resolved, !resolved && process::check_alive(p).is_err())
    };
    if !resolved {
        // The way out parks a thread of a gated process, so the instruction
        // does not run again. The ring that asks this CPU to enter goes out
        // after the section that ended the process, and may still be on its
        // way here. The break also hides an interrupt that is pending.
        let broken = cfg!(feature = "break-lazy-ended-fault") && ended;
        if ended && !broken {
            return true;
        }
        // The fault goes on to its entry or to the end of its process, which
        // take OBJ in a stretch of their own, after a poll for an interrupt
        // as between the portions of a long call: with one pending the access
        // is made again, and the fault comes back once it is served.
        crate::sched::entry_polled();
        if crate::arch::irq_pending() && !broken {
            return true;
        }
        crate::sched::entry_started();
    }
    resolved
}

/// A fault of the program at EL0 enters the thread's open entry when the
/// thread asked for faults (`ThreadUpcallControl` Faults): the thread goes
/// on at the entry, with ESR and FAR for `Query` and the faulting PC for
/// `Take` (spec 7.9). Any other fault ends its process (spec 7.9): the reason
/// goes into the process, with FAR only where the fault sets it
/// (kcore::esr::fault_address), and the kernel writes it on one line into
/// its log, which shows it on the port while the kernel has the port
/// (spec 3.2, 16.3); for init, whose end stops the machine, the program's
/// registers follow there. The thread never runs again. In test builds a
/// fault the running test does not expect stops the machine with the full
/// report on the port instead, as before: a mistake in a test program
/// shows at once.
#[cold]
#[inline(never)]
fn user_fault(thread: NonNull<Thread>, syndrome: u64) {
    let far = registers::far_el1();
    if lazy_touch(thread, syndrome, far) {
        return;
    }
    if debugger_takes(thread, syndrome, far) {
        return;
    }
    let entered = fault_enters(thread, syndrome, far);
    #[cfg(feature = "stamps-detail")]
    {
        let class = esr::ec(syndrome);
        let bits = match class {
            esr::EC_IABT_LOWER => syndrome & 63,
            esr::EC_DABT_LOWER => syndrome & 127,
            _ => 0,
        };
        let key = u32::from(thread::index(thread))
            | (u32::from(class) << 16)
            | ((bits as u32) << 22)
            | (u32::from(entered) << 29);
        crate::stamps::detail(crate::arch::timer::now(), abi::STAMP_FAULT, key);
    }
    if entered {
        return;
    }
    if !crate::testpoint::expects_fault() {
        report_el0(thread, "program fault", VECTOR_EL0_SYNC, syndrome, far)
    }
    let far = esr::fault_address(syndrome, far);
    // SAFETY: the running thread is alive and holds its process.
    let (elr, p) = unsafe { (thread.as_ref().regs.elr, thread.as_ref().process()) };
    let class = esr::ec(syndrome);
    log_line!(
        "process fault: {} (EC {class:#x}) ESR={syndrome:#x} FAR={far:#x} ELR={elr:#x}",
        esr::class_name(class)
    );
    if process::is_init(p) {
        // Init's end stops the machine, and the panic shows only the
        // kernel: the program's registers go into the log first, and the
        // panic shows them if nobody did.
        // SAFETY: the running thread is alive; nothing else refers to it now.
        let regs = unsafe { &thread.as_ref().regs };
        crate::log::kernel(|w| print_program(regs, w));
    }
    let reason = ProcessState::Fault {
        esr: syndrome,
        far,
        elr,
    };
    // SAFETY: the running thread is alive.
    let cause = unsafe { thread.as_ref() }.cleanup_level();
    crate::obj::serving(crate::obj::ENTRY_FAULT);
    let _section = crate::obj::lock();
    // SAFETY: the thread's reference keeps the process until the end takes
    // its own; the thread is not used afterwards.
    unsafe { process::end(p, reason, cause) };
}

/// Whether a debug session takes the fault, or the instruction runs again
/// for a page that changed (crate::debug::fault). The look for a session or
/// a shown copy without OBJ is a hint: a session attached after it sees the
/// next fault.
#[inline(never)]
fn debugger_takes(thread: NonNull<Thread>, syndrome: u64, far: u64) -> bool {
    // SAFETY: the running thread is alive and holds its process.
    let (pc, p) = unsafe { (thread.as_ref().regs.elr, thread.as_ref().process()) };
    if process::debug_session(p).is_none()
        && thread::long(thread).is_none()
        && !process::was_patched(p)
    {
        return false;
    }
    crate::obj::serving(crate::obj::ENTRY_FAULT);
    crate::debug::fault(thread, syndrome, esr::fault_address(syndrome, far), pc)
}

/// An asynchronous exception at EL0 that no handler takes: an error of the
/// system, such as an SError from a write of the kernel, which the running
/// program did not cause. The report shows that program all the same, with
/// its number and the device windows it maps (spec 7.9): a write to
/// Device-nGnRE memory is acknowledged early, and its error may come after
/// a switch, so the windows are a hint and name no culprit. The line of the
/// syndrome goes out before the walk of the windows, which reads memory that
/// another CPU may be changing: a fault inside the walk still leaves that
/// line. `begin_report` comes first, with the records of the log that nobody
/// showed and a wait for the port of up to 50 ms. The machine stops.
fn system_error(thread: NonNull<Thread>, index: u64, syndrome: u64) -> ! {
    crate::panicking::begin_report();
    // SAFETY: the running thread is alive and holds its process.
    let running = unsafe { thread.as_ref() }.process();
    let far = registers::far_el1();
    system_error_lines(running, index, syndrome, far, &mut |line| {
        kprintln!("{line}")
    });
    report_el0(thread, "system error", index, syndrome, far)
}

/// The lines of the report of an SError that stand before the program's
/// registers, each to `line`: the vector `index` with what the registers say
/// of it, then the device windows of `running`. An SError writes ESR_EL1 and
/// leaves FAR_EL1 UNKNOWN; a FIQ writes neither.
pub(crate) fn system_error_lines(
    running: NonNull<Process>,
    index: u64,
    syndrome: u64,
    far: u64,
    line: &mut dyn FnMut(fmt::Arguments<'_>),
) {
    let vector = VECTOR_NAMES[(index & 15) as usize];
    // The four vectors of each group: sync, irq, fiq, serror.
    match index & 3 {
        2 => line(format_args!(
            "system error: {vector}, no syndrome: ESR_EL1 and FAR_EL1 are of an earlier exception"
        )),
        3 => line(format_args!(
            "system error: {vector}, ESR={syndrome:#x} FAR={far:#x} (FAR is not valid for an SError)"
        )),
        _ => line(format_args!(
            "system error: {vector}, ESR={syndrome:#x} FAR={far:#x}"
        )),
    }
    print_windows(running, line);
}

/// The windows the report of an SError lists at most.
const WINDOWS_SHOWN: usize = 16;

/// The device windows of `running`, one a line, for the report of an SError.
/// Takes no lock: another CPU may hold one.
fn print_windows(running: NonNull<Process>, line: &mut dyn FnMut(fmt::Arguments<'_>)) {
    let serial = process::serial(running);
    let windows = process::device_windows(running);
    line(format_args!(
        "device windows mapped in the running process {serial}: {windows}; the error is asynchronous and may come from an earlier access"
    ));
    for w in process::windows(running).take(WINDOWS_SHOWN) {
        let rights = if w.rights.contains(Rights::MAP_WRITE) {
            "rw"
        } else {
            "r"
        };
        // The rights of the handle the window was mapped through: the page may be mapped for
        // less.
        line(format_args!(
            "  window va {:#x} pa {:#x} len {:#x} handle {rights}",
            w.va, w.pa, w.len
        ));
    }
    if windows > WINDOWS_SHOWN {
        line(format_args!("  and {} more", windows - WINDOWS_SHOWN));
    }
}

/// Reports an exception taken at EL0 with the program's registers and
/// stops the machine.
fn report_el0(thread: NonNull<Thread>, what: &str, index: u64, syndrome: u64, far: u64) -> ! {
    // SAFETY: the running thread is alive; nothing else refers to it now.
    let regs: &UserRegs = unsafe { &thread.as_ref().regs };
    crate::panicking::begin_report();
    kprintln!("{what} at EL0, thread {:#x}", thread.as_ptr() as usize);
    print_program(regs, &mut crate::console::writer());
    stop(index, syndrome, far, regs.elr)
}

/// A program's registers to `out`: x0-x30, then SP_EL0, ELR, SPSR and
/// TPIDR_EL0 on a line of their own.
fn print_program(regs: &UserRegs, out: &mut dyn Write) {
    print_x(&regs.x, out);
    let _ = writeln!(
        out,
        "\nsp_el0 {:#018x}  elr {:#018x}  spsr {:#018x}  tpidr_el0 {:#018x}",
        regs.sp, regs.elr, regs.spsr, regs.tpidr
    );
}

fn print_x(x: &[u64; 31], out: &mut dyn Write) {
    for (i, v) in x.iter().enumerate() {
        let sep = if i % 4 == 3 { "\n" } else { "  " };
        let _ = write!(out, "x{i:<2} {v:#018x}{sep}");
    }
}

/// The syndrome of the exception of vector `index`, read from ESR_EL1: none for a FIQ, which
/// leaves the register with that of an earlier exception.
pub(crate) fn syndrome_of(index: u64, esr_el1: u64) -> Option<u64> {
    // The four vectors of each group: sync, irq, fiq, serror.
    (index & 3 != 2).then_some(esr_el1)
}

/// Names the fault of an abort and panics with the exception's syndrome.
fn stop(index: u64, syndrome: u64, far: u64, elr: u64) -> ! {
    let vector = VECTOR_NAMES[(index & 15) as usize];
    let Some(syndrome) = syndrome_of(index, syndrome) else {
        ::core::panic!("unexpected exception {vector}: no syndrome, ELR={elr:#x}");
    };
    let class = esr::ec(syndrome);
    if matches!(
        class,
        esr::EC_IABT_LOWER | esr::EC_IABT_SAME | esr::EC_DABT_LOWER | esr::EC_DABT_SAME
    ) {
        match esr::fault_level(syndrome) {
            Some(level) => kprintln!(
                "abort: {} at level {level}, FAR={far:#x}",
                esr::fault_status_name(syndrome)
            ),
            None => kprintln!("abort: {}, FAR={far:#x}", esr::fault_status_name(syndrome)),
        }
    }
    ::core::panic!(
        "unexpected exception {vector}: {} (EC {class:#x}) ESR={syndrome:#x} ELR={elr:#x} FAR={far:#x}",
        esr::class_name(class),
    );
}
