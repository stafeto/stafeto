// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The kernel's console port (spec 3.2): the PL011 the device tree names
//! (BootInfo::uart_pl011), from `set_port` on, once the kernel tables
//! that map it are live; none before, and none on a machine without one,
//! such as Apple VZ. Until then, and with no port, what `kprintln!` says
//! goes into the kernel log (crate::log) as lines of the kernel, which
//! `set_port` shows on the port it found and the console's driver shows
//! otherwise; the kernel picks no platform in its build. Reached through
//! the linear map. A device window over a page of the port takes the port
//! from the kernel while the window lives (spec 9): the kernel log then
//! keeps what the kernel shows, for the port's driver. `kprintln!` writes
//! to the port whoever has it: the boot report, the kernel tests and the
//! reports that end in a panic, which take the port back first
//! (`panicking::take_console`). Only CPU 0 writes to the port (SMP stage 3,
//! decision on the console): what `kprintln!` says on another CPU goes
//! into the kernel log of that CPU, which the console's driver shows with
//! the rings of the other CPUs, and no lock is needed; a report that ends
//! in a panic writes from whichever CPU it is on, once it took the port
//! back (`take_back`). While a device window covers the port CPU 0 writes
//! to the log as well: the port's driver is its only writer. Every write
//! to the port, whole `kprintln!` line or record of the log, goes out under
//! one spin lock (`PORT_LOCK`), so that the bytes of two CPUs never mix in a
//! line: a `kprintln!` line is formatted into a stack buffer first and goes
//! out in one write when it fits. The wait for the lock is at most the
//! lines the other CPUs write ahead, each of up to `LINE` bytes; the panic
//! path waits for it a bounded time and writes without it after that.
//! What goes out on the port is also appended to the boot log (`write_bytes`,
//! crate::log::boot_add) until the first device window over the port or the
//! report of a panic.
//! Interrupts are masked in the kernel: atomics stand for a lock.

use crate::arch::{mmio, timer};
use core::fmt::{self, Write};
use core::sync::atomic::{
    AtomicBool, AtomicU8, AtomicU32, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};
use kboot::bootinfo::{BootInfo, Region};
use kcore::console::{self as rules, FR_TXFF, covers};
use kcore::layout::LINEAR_BASE;

/// Registers of the PL011 by their offsets [R12, G36].
const DR: usize = 0x000;
const FR: usize = 0x018;
const CR: usize = 0x030;
const IMSC: usize = 0x038;
/// UARTEN | TXE | RXE. QEMU transmits without it; real PL011s do not.
const CR_ENABLE: u32 = 0x301;

/// The port's physical address and size; a size of 0 when there is none,
/// as before `set_port`.
static PORT_BASE: AtomicU64 = AtomicU64::new(0);
static PORT_SIZE: AtomicU64 = AtomicU64::new(0);
/// The kind of the port: PL011, or a 16550 with the register shift and
/// access width of its node (byte or 32 bits).
static KIND: AtomicU8 = AtomicU8::new(0);
const PL011: u8 = 0;
const NS16550: u8 = 1;
static SHIFT: AtomicU8 = AtomicU8::new(0);
static WIDTH: AtomicU8 = AtomicU8::new(1);
/// The transmitter of a 16550 gave no room within 1 ms: bytes go to the log
/// only, until the port is set up again.
static STUCK: AtomicBool = AtomicBool::new(false);
/// The device windows alive now that cover a page of the port.
static WINDOWS: AtomicU32 = AtomicU32::new(0);
/// The last such window went: the next write sets the port up again.
static RETURNED: AtomicBool = AtomicBool::new(false);
/// A report that ends in a panic took the port: its CPU writes to it.
static TAKEN: AtomicBool = AtomicBool::new(false);
/// The first device window over the port was made: the boot log takes no more
/// bytes, and giving the port back does not open it again.
static BOOT_CLOSED: AtomicBool = AtomicBool::new(false);
/// The lock of the port: held by the CPU that puts bytes on it.
static PORT_LOCK: AtomicBool = AtomicBool::new(false);
/// A panic waited for `PORT_LOCK` for the whole bound: whoever holds it is
/// stuck, and the panic path writes without it from now on.
static LOCK_GIVEN_UP: AtomicBool = AtomicBool::new(false);

/// The bytes of a line `print` puts out in one piece.
const LINE: usize = 128;

/// Whether this CPU writes to the port: a report that ends in a panic has
/// it, or the kernel has it (no device window covers it) and this is CPU 0.
fn writes_to_port() -> bool {
    port().size > 0
        && (TAKEN.load(Relaxed) || (crate::arch::cpu::this().index() == 0 && is_kernels()))
}

/// The holder of `PORT_LOCK`, or of nothing after a panic gave up the wait.
struct PortHeld(bool);

impl Drop for PortHeld {
    fn drop(&mut self) {
        if self.0 {
            PORT_LOCK.store(false, Release);
        }
    }
}

/// Takes the lock of the port: a spin while the kernel runs, as long as the
/// other CPUs' lines take. A report that ends in a panic waits 50 ms of the
/// counter for it, once; a holder that did not let go by then is stuck, and
/// the report goes on without the lock. The feature `break-port-lock` takes
/// none (xtask smp-console).
fn lock_port() -> PortHeld {
    if cfg!(feature = "break-port-lock") {
        return PortHeld(false);
    }
    let try_take = || {
        PORT_LOCK
            .compare_exchange_weak(false, true, Acquire, Relaxed)
            .is_ok()
    };
    if !TAKEN.load(Relaxed) {
        while !try_take() {
            core::hint::spin_loop();
        }
        return PortHeld(true);
    }
    if LOCK_GIVEN_UP.load(Relaxed) {
        return PortHeld(false);
    }
    let deadline = timer::now().saturating_add(timer::frequency() / 20);
    while !try_take() {
        if timer::now() >= deadline {
            LOCK_GIVEN_UP.store(true, Relaxed);
            return PortHeld(false);
        }
        core::hint::spin_loop();
    }
    PortHeld(true)
}

fn port() -> Region {
    Region {
        base: PORT_BASE.load(Relaxed),
        size: PORT_SIZE.load(Relaxed),
    }
}

/// The address of register `offset` of the port in the linear map, while
/// there is a port.
fn reg(offset: usize) -> Option<usize> {
    let p = port();
    (p.size > 0).then(|| LINEAR_BASE + p.base as usize + offset)
}

fn is_16550() -> bool {
    KIND.load(Relaxed) == NS16550
}

/// Writes `value` to register `offset` of the port, if there is one.
fn write_reg(offset: usize, value: u32) {
    if let Some(addr) = reg(offset) {
        // SAFETY: the port is the PL011 of the device tree, device memory
        // in the linear map, which mm::kmap maps before `set_port`.
        unsafe { mmio::write32(addr, value) }
    }
}

/// Reads register `offset` of the port; 0 without one.
fn read_reg(offset: usize) -> u32 {
    // SAFETY: as in `write_reg`.
    reg(offset).map_or(0, |addr| unsafe { mmio::read32(addr) })
}

/// Register `n` of a 16550 port: `n` shifted by the node's `reg-shift`.
fn ns_reg(n: usize) -> usize {
    LINEAR_BASE + PORT_BASE.load(Relaxed) as usize + (n << SHIFT.load(Relaxed))
}

fn ns_write(n: usize, value: u32) {
    let addr = ns_reg(n);
    // SAFETY: the port is the 16550 of the device tree, device memory in the
    // linear map, which mm::kmap maps before `set_port`; byte or 32-bit
    // access as the node says.
    unsafe {
        if WIDTH.load(Relaxed) == 1 {
            mmio::write8(addr, value as u8)
        } else {
            mmio::write32(addr, value)
        }
    }
}

fn ns_read(n: usize) -> u32 {
    let addr = ns_reg(n);
    // SAFETY: as in `ns_write`.
    unsafe {
        if WIDTH.load(Relaxed) == 1 {
            u32::from(mmio::read8(addr))
        } else {
            mmio::read32(addr)
        }
    }
}

/// The port from now on is the PL011 of the device tree `info` describes,
/// or none (spec 3.2). A port is turned on, and what the kernel said
/// before goes out on it first, in its order (log::show_early). Called
/// once, when the kernel tables, which map that PL011, are live.
pub fn set_port(info: &BootInfo) {
    let (p, kind) = match (info.uart_pl011, info.uart_16550) {
        (Some(p), _) => (p, PL011),
        (None, Some(u)) => {
            SHIFT.store(u.reg_shift, Relaxed);
            WIDTH.store(u.io_width, Relaxed);
            (u.regs, NS16550)
        }
        _ => (Region { base: 0, size: 0 }, PL011),
    };
    KIND.store(kind, Relaxed);
    PORT_BASE.store(p.base, Relaxed);
    PORT_SIZE.store(p.size, Relaxed);
    if p.size > 0 {
        set_up();
        crate::log::show_early();
    }
}

/// Whether the kernel has the port: there is one, and no device window
/// covers it (spec 3.2).
pub fn is_kernels() -> bool {
    port().size > 0 && WINDOWS.load(Relaxed) == 0
}

/// Whether a device window over the `pages` pages from `base` would cover a
/// page of the port (device_window_create refuses one that is write-combined
/// there, spec 9). O(1).
pub fn covers_port(base: u64, pages: u64) -> bool {
    covers(port(), base, pages)
}

/// A device window over the `pages` pages from `base` was made
/// (memory::create_window): one that covers a page of the port takes the
/// port from the kernel (spec 3.2, 9). O(1).
pub fn window_made(base: u64, pages: u64) {
    if covers(port(), base, pages) {
        BOOT_CLOSED.store(true, Relaxed);
        WINDOWS.fetch_add(1, Relaxed);
    }
}

/// A device window over the `pages` pages from `base` went, with its last
/// portion of cleanup (memory::clean): the last one that covered a page of
/// the port gives the port back, and the next write of the kernel sets it
/// up again (spec 3.2). O(1).
pub fn window_gone(base: u64, pages: u64) {
    if covers(port(), base, pages) && WINDOWS.fetch_sub(1, Relaxed) == 1 {
        RETURNED.store(true, Relaxed);
    }
}

/// Sets the port up for the kernel (spec 3.2, 16.1): the transmitter and
/// the receiver on, as a driver that died may have left them off, and its
/// interrupts masked, as it may have left them open.
fn set_up() {
    if is_16550() {
        // No interrupts, 8N1 with the divisor latch closed: a driver that
        // died may have left the port in the divisor mode. The divisor and
        // the FIFOs are the firmware's.
        ns_write(rules::REG_IER, 0);
        ns_write(rules::REG_LCR, rules::LCR_8N1);
        STUCK.store(false, Relaxed);
    } else {
        write_reg(CR, CR_ENABLE);
        write_reg(IMSC, 0);
    }
}

/// A report that ends in a panic takes the port, whoever has it (spec
/// 16.1, panicking::take_console).
pub fn take_back() {
    TAKEN.store(true, Relaxed);
    RETURNED.store(false, Relaxed);
    set_up();
}

fn putc(byte: u8) {
    let Some(dr) = reg(DR) else { return };
    while read_reg(FR) & FR_TXFF != 0 {}
    // SAFETY: as in `write_reg`.
    unsafe { mmio::write32(dr, u32::from(byte)) };
}

/// One byte to a 16550: at most 1 ms for room, then the byte is lost and
/// the port is marked stuck until the next set-up (spec 3.2).
fn putc_16550(byte: u8) {
    if STUCK.load(Relaxed) {
        return;
    }
    let deadline = timer::now().saturating_add(timer::frequency() / 1000);
    if !rules::wait_room(|| ns_read(rules::REG_LSR), || timer::now() >= deadline) {
        STUCK.store(true, Relaxed);
        return;
    }
    ns_write(rules::REG_THR, u32::from(byte));
}

/// Writes `bytes` to the port as they are, but for a CR before each LF,
/// waiting for room in the transmit FIFO, all of them under the lock of the
/// port: no other CPU's bytes come between them. The port is set up first
/// when the last window over it went since the last write (spec 3.2).
/// Nothing without a port.
pub fn write_bytes(bytes: &[u8]) {
    let held = lock_port();
    // Read before the bytes go out: a window another CPU makes while this write runs leaves the
    // whole line on the port and in the log.
    let closed = BOOT_CLOSED.load(Relaxed);
    put_bytes(bytes);
    // The boot log keeps what the kernel put on its port until a driver took
    // it (spec 3.2): under the port's lock, so its order is the port's, and
    // only with the lock really held, with no report that ends in a panic
    // writing and no device window made when the write began. O(LINE).
    if held.0 && port().size > 0 && !TAKEN.load(Relaxed) && !closed {
        crate::log::boot_add(bytes);
    }
}

/// The bytes of `write_bytes`, with the lock taken.
fn put_bytes(bytes: &[u8]) {
    if RETURNED.swap(false, Relaxed) {
        set_up();
    }
    if is_16550() {
        for &b in bytes {
            if b == b'\n' {
                putc_16550(b'\r');
            }
            putc_16550(b);
        }
        return;
    }
    for &b in bytes {
        if b == b'\n' {
            putc(b'\r');
        }
        putc(b);
    }
}

/// Waits up to 10 ms of the counter for the port's transmitter to go idle
/// (spec 16.1): what the FIFO holds goes out before the machine powers
/// off. QEMU never shows the transmitter busy.
pub fn drain() {
    let deadline = timer::now().saturating_add(timer::frequency() / 100);
    if is_16550() {
        if !STUCK.load(Relaxed) {
            rules::drain_16550(|| ns_read(rules::REG_LSR), || timer::now() >= deadline);
        }
        return;
    }
    kcore::console::drain(|| read_reg(FR), || timer::now() >= deadline);
}

struct Console;

impl Write for Console {
    /// To the port; with none, into the kernel log as text of the kernel
    /// (spec 3.2, 16.3).
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if writes_to_port() {
            write_bytes(s.as_bytes());
        } else {
            crate::log::kernel(|w| {
                let _ = w.write_str(s);
            });
        }
        Ok(())
    }
}

/// A writer to the port, for text that goes there as `kprintln!` sends it.
pub fn writer() -> impl Write {
    Console
}

/// A line on its way to the port: formatted here, outside the lock, so that
/// what the arguments do while they format (a panic of a `Display`, a long
/// wait) never holds the port. A line longer than `LINE` goes out in pieces
/// of `LINE`.
struct Line {
    buf: [u8; LINE],
    len: usize,
}

impl Line {
    fn flush(&mut self) {
        if self.len > 0 {
            write_bytes(&self.buf[..self.len]);
            self.len = 0;
        }
    }
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut rest = s.as_bytes();
        while !rest.is_empty() {
            let n = rest.len().min(LINE - self.len);
            self.buf[self.len..self.len + n].copy_from_slice(&rest[..n]);
            self.len += n;
            rest = &rest[n..];
            if self.len == LINE {
                self.flush();
            }
        }
        Ok(())
    }
}

/// `args` to the port, in one write under the port's lock when they fit
/// `LINE` bytes; with no port for this CPU, into the kernel log as one text
/// of the kernel, in as few records as it fills (spec 3.2, 16.3).
pub fn print(args: fmt::Arguments<'_>) {
    if writes_to_port() {
        let mut line = Line {
            buf: [0; LINE],
            len: 0,
        };
        let _ = line.write_fmt(args);
        line.flush();
    } else {
        crate::log::kernel(|w| {
            let _ = w.write_fmt(args);
        });
    }
}

/// A line to the port, or into the kernel log without one: one write of
/// the text and its newline, so that a line takes as few records as it
/// can (spec 16.3).
macro_rules! kprintln {
    () => {
        $crate::console::print(format_args!("\n"))
    };
    ($($arg:tt)*) => {
        $crate::console::print(format_args!("{}\n", format_args!($($arg)*)))
    };
}
