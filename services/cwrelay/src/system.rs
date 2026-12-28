// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The figures of the system for one report (#1274), from what the program holds already: the
//! kernel's call that needs no handle (CPU time), the list of the process service (processes,
//! threads, the pool of memory), STATS of the network service and of the data file service. Of the list only the sums stay:
//! the names, numbers and users of processes are dropped as each record is read and reach no
//! log and no metric. A source that does not answer leaves its figures out of the report and
//! is counted; no service waits for the reporter.

use core::cell::UnsafeCell;
use core::ffi::{CStr, c_char};
use otlp_metrics::{
    CPUS, Connections, Cpu, Memory, Net, Now, Processes, Resource, Said, Service, Snapshot, State,
    Volume, names,
};

/// The body of one report.
const BODY: usize = 32 * 1024;

struct Kept {
    state: State,
    snapshot: Snapshot,
    source_errors: u64,
    body: [u8; BODY],
}

struct Cell(UnsafeCell<Kept>);

// SAFETY: only the C `main` thread calls `relay_metrics`.
unsafe impl Sync for Cell {}

static KEPT: Cell = Cell(UnsafeCell::new(Kept {
    state: State::NEW,
    snapshot: Snapshot::NEW,
    source_errors: 0,
    body: [0; BODY],
}));

/// What one call of `relay_metrics` gave.
#[repr(C)]
pub struct Report {
    body: *const u8,
    /// 0 when the request did not fit.
    length: usize,
    collect_us: u64,
    processes: u64,
    source_errors: u64,
}

fn cpus(s: &mut Snapshot) -> bool {
    let Ok(first) = rt::sys::cpu_info(0) else {
        return false;
    };
    let count = (first.cpus as usize).min(CPUS);
    let ns = rt::time::ticks_to_ns;
    for index in 0..count {
        let Ok(info) = rt::sys::cpu_info(index as u64) else {
            return false;
        };
        let (system, idle) = (info.system.min(info.since), info.idle.min(info.since));
        s.cpus[index] = Cpu {
            since_ns: ns(info.since),
            // What is neither asleep nor in entries: the programs, and the kernel between
            // entries.
            user_ns: ns(info.since.saturating_sub(system).saturating_sub(idle)),
            system_ns: ns(system),
            idle_ns: ns(idle),
        };
    }
    s.cpu_count = count;
    true
}

/// The processes and the pool of memory; false when the process service did not answer.
fn processes(s: &mut Snapshot) -> bool {
    let mut n = Processes::default();
    let mut cursor = 0;
    // Each step moves the cursor on, over at most the records of the table.
    for _ in 0..=proto_process::RECORDS {
        let Ok((next, found, pool)) = posix_abi::process::list(cursor) else {
            return false;
        };
        if let Some(l) = found {
            // The states of `proto_process::Listing`.
            match l.state {
                1 => n.stopped += 1,
                2 => n.defunct += 1,
                3 => n.sleeping += 1,
                _ => n.running += 1,
            }
            // A zombie has no thread; a process whose layer set no mask has its main thread.
            if l.state != 2 {
                n.threads += u64::from(l.threads.count_ones().max(1));
            }
        }
        match next {
            Some(next) => cursor = next,
            None => {
                s.memory = Some(Memory {
                    used: pool.total.saturating_sub(pool.free),
                    available: pool.free,
                });
                s.processes = Some(n);
                return true;
            }
        }
    }
    false
}

fn network(s: &mut Snapshot) -> bool {
    let Some(stats) = posix_abi::net::stats() else {
        return false;
    };
    let c = stats.connections;
    // Nothing counted yet: no series in this report, since zeros would read as a drop.
    s.connections = stats.counted.then(|| Connections {
        states: [
            c.listen,
            c.established,
            c.syn_received,
            c.close_wait,
            c.time_wait,
        ]
        .map(u64::from),
        flows: u64::from(c.flows),
    });
    // A driver that counts nothing: no series, and no error.
    s.net = stats.present.then_some(Net {
        start_ns: stats.start_ns,
        rx_bytes: stats.rx_bytes,
        tx_bytes: stats.tx_bytes,
        rx_packets: stats.rx_packets,
        tx_packets: stats.tx_packets,
        rx_dropped: stats.rx_dropped,
        tx_dropped: stats.tx_dropped,
    });
    true
}

/// Init's figures of its services, from the page init maps read-only; false for a page that is
/// not ready or has another layout.
fn services(s: &mut Snapshot) -> bool {
    use proto_init::status;
    // SAFETY: init maps the page read-only before this program starts; every field is an atomic.
    let page = unsafe { &*(status::AT as *const status::Page) };
    let mut cells = [status::Service::default(); status::CELLS];
    let Some(count) = page.read(&mut cells) else {
        return false;
    };
    for (out, cell) in s.services.iter_mut().zip(&cells[..count]) {
        *out = Service {
            name: cell.name,
            restarts: cell.restarts,
            overruns: cell.overruns,
        };
    }
    s.service_count = count.min(s.services.len());
    true
}

/// STATS of the data file service; false when it did not answer, or has a disk and no volume.
fn volume(s: &mut Snapshot) -> bool {
    let stats = match crate::volume::stats() {
        Ok(Some(stats)) => stats,
        // No data file service in this system.
        Ok(None) => return true,
        Err(()) => return false,
    };
    s.volume = stats.mounted.then_some(Volume {
        start_ns: stats.start_ns,
        read_bytes: stats.read_bytes,
        write_bytes: stats.write_bytes,
        read_operations: stats.read_operations,
        write_operations: stats.write_operations,
        space: stats
            .space
            .then_some([stats.used, stats.free, stats.reserved]),
    });
    stats.mounted || !stats.disk
}

/// The reporter starts now: the start of its own counters.
#[unsafe(no_mangle)]
extern "C" fn relay_started() {
    // SAFETY: one thread calls in, one call at a time.
    let kept = unsafe { &mut *KEPT.0.get() };
    kept.state.started(rt::time::ticks_to_ns(rt::time::now()));
}

/// Collects the figures and writes the request: `own` is the reporter's counters but the last,
/// `source_errors`, which this side keeps; `unix_ns` the calendar time now.
#[unsafe(no_mangle)]
extern "C" fn relay_metrics(
    own: *const u64,
    instance: *const c_char,
    region: *const c_char,
    unix_ns: u64,
    out: *mut Report,
) {
    // SAFETY: one thread calls in, one call at a time.
    let kept = unsafe { &mut *KEPT.0.get() };
    let began = rt::time::now();
    kept.snapshot = Snapshot::NEW;
    let s = &mut kept.snapshot;
    for answered in [cpus(s), processes(s), network(s), services(s), volume(s)] {
        kept.source_errors += u64::from(!answered);
    }
    let ended = rt::time::now();
    // The two clocks of one moment: the caller read `unix_ns` just before the call, and
    // `began` is read on entry. A collection that is held off moves no start.
    let now = Now {
        unix_ns,
        mono_ns: rt::time::ticks_to_ns(began),
    };
    let mut values = [0; names::OWN.len()];
    let given = names::OWN.len() - 1;
    // SAFETY: the C side passes the counters before `source_errors` and two C strings.
    let (instance, region) = unsafe {
        values[..given].copy_from_slice(core::slice::from_raw_parts(own, given));
        (CStr::from_ptr(instance), CStr::from_ptr(region))
    };
    values[given] = kept.source_errors;
    let resource = Resource {
        instance: instance.to_str().unwrap_or(""),
        region: region.to_str().unwrap_or(""),
    };
    let length = otlp_metrics::encode(
        &mut kept.body,
        resource,
        &mut kept.state,
        now,
        &kept.snapshot,
        &values,
    );
    let report = Report {
        body: kept.body.as_ptr(),
        length: length.unwrap_or(0),
        collect_us: rt::time::ticks_to_ns(ended.saturating_sub(began)) / 1000,
        processes: kept
            .snapshot
            .processes
            .map_or(0, |p| p.running + p.sleeping + p.stopped + p.defunct),
        source_errors: kept.source_errors,
    };
    // SAFETY: the C side passes a report to write.
    unsafe { out.write(report) };
}

struct SaidCell(UnsafeCell<Said>);

// SAFETY: only the C `main` thread calls `relay_partial_reason`.
unsafe impl Sync for SaidCell {}

static SAID: SaidCell = SaidCell(UnsafeCell::new(Said::NEW));

/// The console line for an answer `body` that took a request in part, into `out` as a C string;
/// 0 when this reason was said before (`otlp_metrics::reason`).
///
/// # Safety
///
/// `body` holds `length` bytes, `out` holds `capacity`, and only the C `main` thread calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn relay_partial_reason(
    body: *const u8,
    length: usize,
    out: *mut u8,
    capacity: usize,
) -> usize {
    if body.is_null() || out.is_null() || capacity == 0 {
        return 0;
    }
    // SAFETY: the caller's buffers have these sizes and do not overlap; one thread calls.
    let (body, out, said) = unsafe {
        (
            core::slice::from_raw_parts(body, length),
            core::slice::from_raw_parts_mut(out, capacity),
            &mut *SAID.0.get(),
        )
    };
    let written = otlp_metrics::reason(said, body, &mut out[..capacity - 1]);
    out[written] = 0;
    written
}
